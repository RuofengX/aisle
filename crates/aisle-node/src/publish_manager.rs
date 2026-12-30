//! `aisled` 发布编排核心：把信任验签、源码 bundle 校验与检出、沙箱离线构建、不可变产物安装、
//! `RevisionController` / `IngressProxy` 与 `AdminService` 发布 RPC 串成真实闭环。
//!
//! 不变式：
//! - 信任与签名、bundle BLAKE3、`git bundle verify`、`checkout HEAD == commit_oid`、版本单调性
//!   任一失败都在拉起应用进程前返回非 OK `Status`；绝不伪造构建、拉取或就绪成功。
//! - bundle 先复制进节点私有 `<data_dir>/publish/...` 目录并复核 BLAKE3 后再交给 git，避免外部文件 TOCTOU。
//! - 离线构建失败或候选实例未就绪返回 `FailedPrecondition` 并附原因；`RevisionController` 保证旧版
//!   Revision 与其流量计划保持不变。
//!
//! HTTP 入口约定（供对接与 `IMPLEMENTATION_STATUS.md` 引用）：
//! - `GetStatusResponse.http_ingress_addr` 返回裸回环 `ip:port`（例如 `"127.0.0.1:54321"`，**不带** `http://` 前缀）；
//! - 客户端拼接为 `http://<http_ingress_addr>/<app_id>/<service>/<path>`，或请求任意路径并携带请求头
//!   `x-aisle-app-id: <app_id>`、`x-aisle-service: <service>`（此时完整 path+query 原样转发给后端实例）。

use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use aisle_proto::admin::v1 as pb;
use aisle_publish::blob::blake3_file;
use aisle_publish::builder::{install_immutable_revision, Builder};
use aisle_publish::compose::TrafficTarget;
use aisle_publish::descriptor::{ReleaseDescriptor, ReleaseHistory};
use aisle_publish::git::{BundleMode, GitOps, GixRepo};
use iroh_blobs::ticket::BlobTicket;
use aisle_publish::orchestrator::{
    IngressProxy, RevisionController, RevisionControllerConfig, RevisionDeploySpec,
};
use aisle_publish::revision::{Revision, RevisionName, RevisionState, TrafficPlan, TrafficWeight};
use aisle_publish::sandbox::{cancel_pair, LocalProcessSandbox, SandboxSpec};
use tonic::{Code, Status};

use crate::publish_launcher::SupervisedSandboxLauncher;
use crate::publish_trust::verify_publisher_signature;
use crate::state::{SharedState, now_unix_ms};

const MAX_REVISION_SEQ_REPLICAS_CAP: u32 = 8;
const BUILD_TIMEOUT_SECS: u64 = 180;

#[derive(Clone)]
struct ControllerEntry {
    controller: RevisionController,
    app_id: String,
    service: String,
    version: String,
    source_blob_hash: String,
}

/// `PublishApp` / `SubmitRelease` 归一化后的输入。
pub struct ReleaseSubmitInput {
    pub compose_path: String,
    pub app_filter: String,
    pub no_wait: bool,
    pub descriptor_bytes: Vec<u8>,
    pub minisig: String,
    pub compose_json: Vec<u8>,
    pub source_bundle_path: String,
    pub bundle_ticket: String,
}

struct PreparedRelease {
    descriptor: ReleaseDescriptor,
    service_plans: Vec<ServicePlan>,
}

#[derive(Debug, Clone)]
struct ServicePlan {
    service: String,
    raw_command: Vec<String>,
    env: BTreeMap<String, String>,
    workdir: PathBuf,
    min_scale: u32,
    max_scale: u32,
    traffic: Vec<TrafficTarget>,
}

pub struct PublishManager {
    state: Arc<SharedState>,
    config_trusted_keys: Vec<String>,
    data_dir: PathBuf,
    launcher: Arc<SupervisedSandboxLauncher>,
    proxy: IngressProxy,
    controllers: StdMutex<BTreeMap<(String, String), ControllerEntry>>,
    history: StdMutex<ReleaseHistory>,
    op_lock: tokio::sync::Mutex<()>,
}

impl PublishManager {
    pub fn new(
        state: Arc<SharedState>,
        config_trusted_keys: Vec<String>,
        proxy: IngressProxy,
    ) -> Arc<Self> {
        let data_dir = state
            .data_dir
            .canonicalize()
            .unwrap_or_else(|_| state.data_dir.clone());
        let launcher = Arc::new(SupervisedSandboxLauncher::new(state.clone()));
        Arc::new(Self {
            state,
            config_trusted_keys,
            data_dir,
            launcher,
            proxy,
            controllers: StdMutex::new(BTreeMap::new()),
            history: StdMutex::new(ReleaseHistory::new()),
            op_lock: tokio::sync::Mutex::new(()),
        })
    }

    pub fn launcher(&self) -> Arc<SupervisedSandboxLauncher> {
        self.launcher.clone()
    }

    /// 停机时先停掉所有 RevisionController 管理的应用子进程。
    pub async fn shutdown_all(&self) {
        let controllers: Vec<RevisionController> = {
            let map = self.controllers.lock().unwrap_or_else(|e| e.into_inner());
            map.values().map(|e| e.controller.clone()).collect()
        };
        for controller in controllers {
            let _ = controller.shutdown().await;
        }
        self.controllers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    fn emit_revision_event(
        &self,
        app_id: &str,
        service: &str,
        revision_name: &str,
        phase: pb::RevisionPhase,
        progress: u32,
        healthy: bool,
        ready_replicas: u32,
        source_hash: &str,
        failure_reason: &str,
    ) {
        let ev = pb::WatchEvent {
            event: Some(pb::watch_event::Event::RevisionStatus(pb::RevisionStatus {
                app_id: app_id.to_string(),
                service: service.to_string(),
                revision_name: revision_name.to_string(),
                endpoint_id_hex: self.state.endpoint_id_hex.clone(),
                phase: phase as i32,
                progress_percent: progress,
                source_hash_hex: source_hash.to_string(),
                desired_replicas: ready_replicas.max(1),
                ready_replicas,
                healthy,
                restart_count: 0,
                cpu_millis: 0,
                memory_bytes: 0,
                failure_reason: failure_reason.to_string(),
            })),
            timestamp_unix_ms: now_unix_ms(),
        };
        let _ = self.state.events.send(ev);
    }

    fn emit_traffic_event(&self, app_id: &str, plan: &aisle_publish::revision::TrafficPlan) {
        let splits = plan
            .weights
            .iter()
            .map(|w| pb::TrafficSplit {
                revision_name: w.revision.0.clone(),
                percent: w.percent as u32,
            })
            .collect();
        let ev = pb::WatchEvent {
            event: Some(pb::watch_event::Event::Traffic(pb::TrafficUpdate {
                app_id: app_id.to_string(),
                splits,
            })),
            timestamp_unix_ms: now_unix_ms(),
        };
        let _ = self.state.events.send(ev);
    }

    /// 新 Watch 订阅建立时的当前 Ready Revision 快照（让 CLI `wait_for_publish` 订阅后立即可见）。
    pub fn watch_ready_snapshot(&self, app_id_filter: &str) -> Vec<pb::WatchEvent> {
        let entries: Vec<ControllerEntry> = self
            .controllers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|e| app_id_filter.is_empty() || e.app_id == app_id_filter)
            .cloned()
            .collect();
        let mut out = Vec::new();
        for entry in entries {
            for rev in entry.controller.revisions() {
                if !rev.state.is_ready() {
                    continue;
                }
                out.push(pb::WatchEvent {
                    event: Some(pb::watch_event::Event::RevisionStatus(pb::RevisionStatus {
                        app_id: entry.app_id.clone(),
                        service: entry.service.clone(),
                        revision_name: rev.name.0.clone(),
                        endpoint_id_hex: self.state.endpoint_id_hex.clone(),
                        phase: pb::RevisionPhase::Ready as i32,
                        progress_percent: 100,
                        source_hash_hex: entry.source_blob_hash.clone(),
                        desired_replicas: rev.replicas,
                        ready_replicas: rev.replicas,
                        healthy: true,
                        restart_count: 0,
                        cpu_millis: 0,
                        memory_bytes: 0,
                        failure_reason: String::new(),
                    })),
                    timestamp_unix_ms: now_unix_ms(),
                });
            }
            if let Some(plan) = entry.controller.current_plan() {
                let splits = plan
                    .weights
                    .iter()
                    .map(|w| pb::TrafficSplit {
                        revision_name: w.revision.0.clone(),
                        percent: w.percent as u32,
                    })
                    .collect();
                out.push(pb::WatchEvent {
                    event: Some(pb::watch_event::Event::Traffic(pb::TrafficUpdate {
                        app_id: entry.app_id.clone(),
                        splits,
                    })),
                    timestamp_unix_ms: now_unix_ms(),
                });
            }
        }
        out
    }

    /// 只读前置校验：descriptor 格式、Minisign 信任验签、compose 目标服务与版本单调性。
    fn prepare_and_verify(&self, input: &ReleaseSubmitInput) -> Result<PreparedRelease, Status> {
        if input.descriptor_bytes.is_empty() {
            return Err(Status::invalid_argument("expected_descriptor 不能为空"));
        }
        let descriptor = ReleaseDescriptor::from_canonical_bytes(&input.descriptor_bytes)
            .map_err(|e| Status::invalid_argument(format!("发布描述格式/字段校验失败: {e}")))?;

        verify_publisher_signature(
            &self.state.state_dir,
            &self.config_trusted_keys,
            &input.descriptor_bytes,
            &input.minisig,
        )?;

        let compose_value = load_compose_value(&input.compose_json, &input.compose_path)?;
        let service_plans = extract_service_plans(
            compose_value.as_ref(),
            &descriptor.app_id,
            &input.app_filter,
            &self.data_dir,
            compose_value.is_none(),
        )?;

        let history = self.history.lock().unwrap_or_else(|e| e.into_inner());
        let mut max_seq = history
            .list(&descriptor.app_id)
            .iter()
            .map(|d| d.revision_seq)
            .max()
            .unwrap_or(0);
        for entry in self.controllers.lock().unwrap_or_else(|e| e.into_inner()).values() {
            if entry.app_id != descriptor.app_id {
                continue;
            }
            for rev in entry.controller.revisions() {
                max_seq = max_seq.max(rev.revision_seq);
            }
        }
        if descriptor.revision_seq < max_seq {
            return Err(Status::failed_precondition(format!(
                "版本回退拒绝：应用 `{}` 当前已发布 revision_seq={max_seq}，本次发布 revision_seq={} 小于当前版本序号",
                descriptor.app_id, descriptor.revision_seq
            )));
        }
        descriptor
            .check_no_regress(&history)
            .map_err(|e| Status::failed_precondition(format!("版本策略拒绝: {e}")))?;

        Ok(PreparedRelease { descriptor, service_plans })
    }

    /// 前置校验已通过后的真实 bundle 拉取/哈希/解包/构建/部署。
    async fn execute_release(
        &self,
        input: &ReleaseSubmitInput,
        prepared: &PreparedRelease,
    ) -> Result<AppPublishOutcome, Status> {
        let descriptor = &prepared.descriptor;
        let app_id = descriptor.app_id.clone();
        let commit_oid = descriptor.commit_oid.clone();
        let rev_name = RevisionName::new(&commit_oid, &descriptor.build_digest);

        for plan in &prepared.service_plans {
            self.emit_revision_event(
                &app_id,
                &plan.service,
                &rev_name.0,
                pb::RevisionPhase::Building,
                5,
                false,
                0,
                &descriptor.source_blob_hash,
                "",
            );
        }

        let result = self
            .execute_release_inner(input, prepared, &rev_name)
            .await;

        match &result {
            Ok(outcome) => {
                self.history
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .record(descriptor.clone());
                for (svc, _) in &outcome.deployed_services {
                    self.emit_traffic_event_for(&app_id, svc);
                }
            }
            Err(st) => {
                for plan in &prepared.service_plans {
                    self.emit_revision_event(
                        &app_id,
                        &plan.service,
                        &rev_name.0,
                        pb::RevisionPhase::Failed,
                        100,
                        false,
                        0,
                        &descriptor.source_blob_hash,
                        st.message(),
                    );
                }
            }
        }
        result
    }

    fn emit_traffic_event_for(&self, app_id: &str, service: &str) {
        let controller = {
            self.controllers
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&(app_id.to_string(), service.to_string()))
                .map(|e| e.controller.clone())
        };
        if let Some(c) = controller {
            if let Some(plan) = c.current_plan() {
                self.emit_traffic_event(app_id, &plan);
            }
        }
    }

    async fn execute_release_inner(
        &self,
        input: &ReleaseSubmitInput,
        prepared: &PreparedRelease,
        rev_name: &RevisionName,
    ) -> Result<AppPublishOutcome, Status> {
        let descriptor = &prepared.descriptor;
        let app_id = &descriptor.app_id;
        let commit_oid = &descriptor.commit_oid;
        let publish_dir = self
            .data_dir
            .join("publish")
            .join(app_id)
            .join(descriptor.revision_seq.to_string());
        std::fs::create_dir_all(&publish_dir)
            .map_err(|e| Status::internal(format!("创建私有发布目录失败: {e}")))?;

        // 1. 获取 bundle 原始字节并核对 BLAKE3，落到节点私有副本（防外部文件 TOCTOU）。
        let bundle_src_path = input.source_bundle_path.trim().to_string();
        let ticket_str = input.bundle_ticket.trim().to_string();
        let expected_hash = descriptor.source_blob_hash.clone();
        let ticket_bytes = if bundle_src_path.is_empty() && !ticket_str.is_empty() {
            Some(
                self.fetch_ticket_bundle(&ticket_str, &expected_hash, app_id, descriptor.revision_seq)
                    .await?,
            )
        } else {
            None
        };

        let commit_for_bundle = commit_oid.clone();
        let publish_dir_for_bundle = publish_dir.clone();
        let source_hints = extract_source_hints(input);

        let private_bundle = tokio::task::spawn_blocking(move || {
            resolve_and_verify_bundle(
                &bundle_src_path,
                ticket_bytes,
                &source_hints,
                &commit_for_bundle,
                &expected_hash,
                &publish_dir_for_bundle,
            )
        })
        .await
        .map_err(|e| Status::internal(format!("bundle 校验任务 join 失败: {e}")))??;

        // 已验证 bundle 同步导入本节点 FsStore，便于其它成员后续从本节点拉取。
        if let Some(blob_node) = self.state.blob_node() {
            match tokio::fs::read(&private_bundle).await {
                Ok(verified) => {
                    let tag = format!("bundle-{}", descriptor.source_blob_hash);
                    if let Err(e) = blob_node.put_bytes(&verified, tag.as_bytes()).await {
                        tracing::warn!(error = %e, "failed to seed verified bundle into local blob store");
                    }
                }
                Err(e) => tracing::warn!(error = %e, "failed to read verified bundle for blob seeding"),
            }
        }

        // 2. git bundle verify + 临时目录 checkout 核对 rev-parse HEAD == commit_oid 后落位。
        let src_dir = checkout_bundle_source(
            private_bundle.clone(),
            publish_dir.clone(),
            commit_oid.clone(),
        )
        .await?;

        // 3. 沙箱离线构建（180s 超时，环境清理由 LocalProcessSandbox 负责）。
        let has_lockfile = src_dir.join("Cargo.lock").is_file();
        let has_justfile = src_dir.join("justfile").exists() || src_dir.join("Justfile").exists();
        if !has_lockfile && !has_justfile {
            return Err(Status::failed_precondition(format!(
                "commit {commit_oid} 未提交 Cargo.lock，无法执行 --locked 离线构建；请提交 Cargo.lock 后重新发布"
            )));
        }

        for plan in &prepared.service_plans {
            self.emit_revision_event(
                app_id,
                &plan.service,
                &rev_name.0,
                pb::RevisionPhase::Building,
                40,
                false,
                0,
                &descriptor.source_blob_hash,
                "",
            );
        }

        let sandbox = LocalProcessSandbox::new();
        let builder = Builder::new(&sandbox);
        let mut sb_spec = SandboxSpec::build_default(&src_dir);
        sb_spec.timeout = Duration::from_secs(BUILD_TIMEOUT_SECS);
        sb_spec.deny_network = true;
        let (cancel_token, _cancel_handle) = cancel_pair();

        let build_out = builder
            .build(&src_dir, None, sb_spec, None, &cancel_token)
            .await
            .map_err(|e| Status::failed_precondition(format!("沙箱离线构建失败（旧版不受影响）: {e}")))?;

        let binary_blake3 = blake3_file(&build_out.binary.path)
            .map_err(|e| Status::internal(format!("计算构建产物 BLAKE3 失败: {e}")))?;
        let revision_root = self.data_dir.join("revisions");
        let installed = install_immutable_revision(
            &revision_root,
            commit_oid,
            &descriptor.build_digest,
            &build_out.binary,
            &build_out.binary.path,
        )
        .map_err(|e| Status::failed_precondition(format!("安装不可变产物失败: {e}")))?;
        if installed.binary_blake3 != binary_blake3 {
            return Err(Status::failed_precondition(format!(
                "不可变产物目录 {} 中已存在同名但内容不同的二进制，拒绝覆写或误用",
                installed.dir.display()
            )));
        }
        let program_abs = installed.binary_path.canonicalize().map_err(|e| {
            Status::internal(format!("解析不可变二进制路径失败: {e}"))
        })?;

        // 4. 按服务部署 RevisionController。
        let mut revision_names = Vec::new();
        let mut deployed_services = Vec::new();
        let mut failures = Vec::new();

        for plan in &prepared.service_plans {
            let controller = self.get_or_create_controller(
                app_id,
                &plan.service,
                &descriptor.version,
                &descriptor.source_blob_hash,
            );

            let mut program = program_abs.clone();
            let mut args = Vec::new();
            if !plan.raw_command.is_empty() {
                let first = &plan.raw_command[0];
                let bin_name = installed.binary_name.as_str();
                if first.starts_with("./") || first == bin_name {
                    program = program_abs.clone();
                } else {
                    program = PathBuf::from(first);
                }
                args = plan.raw_command[1..].to_vec();
            }

            let rev = Revision {
                name: rev_name.clone(),
                commit_oid: commit_oid.clone(),
                build_digest: descriptor.build_digest.clone(),
                revision_seq: descriptor.revision_seq,
                version: descriptor.version.clone(),
                state: RevisionState::Building,
                replicas: 0,
            };
            let traffic = build_deploy_traffic_plan(&controller, &plan.traffic, &rev_name)?;
            let spec = RevisionDeploySpec {
                revision: rev,
                program,
                args,
                workdir: plan.workdir.clone(),
                env: plan.env.clone(),
                min_scale: plan.min_scale,
                max_scale: plan.max_scale,
                traffic,
                max_memory_bytes: None,
                sandbox_allow_tcp_ports: Vec::new(),
            };

            self.emit_revision_event(
                app_id,
                &plan.service,
                &rev_name.0,
                pb::RevisionPhase::Pending,
                80,
                false,
                0,
                &descriptor.source_blob_hash,
                "",
            );

            match controller.deploy(spec).await {
                Ok(deployed_rev) => match &deployed_rev.state {
                    RevisionState::Ready => {
                        self.emit_revision_event(
                            app_id,
                            &plan.service,
                            &rev_name.0,
                            pb::RevisionPhase::Ready,
                            100,
                            true,
                            deployed_rev.replicas,
                            &descriptor.source_blob_hash,
                            "",
                        );
                        if !revision_names.contains(&rev_name.0) {
                            revision_names.push(rev_name.0.clone());
                        }
                        deployed_services.push((plan.service.clone(), deployed_rev.name.0.clone()));
                    }
                    RevisionState::Failed { reason } => {
                        failures.push(format!(
                            "服务 `{}` 的 Revision `{rev_name}` 未就绪：{reason}",
                            plan.service
                        ));
                    }
                    other => {
                        failures.push(format!(
                            "服务 `{}` 的 Revision `{rev_name}` 处于非预期状态 {other:?}",
                            plan.service
                        ));
                    }
                },
                Err(e) => {
                    let msg = format!("{e}");
                    let reason = format!("服务 `{}` 的 Revision `{rev_name}` 部署失败：{msg}", plan.service);
                    self.emit_revision_event(
                        app_id,
                        &plan.service,
                        &rev_name.0,
                        pb::RevisionPhase::Failed,
                        100,
                        false,
                        0,
                        &descriptor.source_blob_hash,
                        &msg,
                    );
                    failures.push(reason);
                }
            }
        }

        if !failures.is_empty() {
            return Err(Status::failed_precondition(format!(
                "发布未就绪（旧版 Revision 与流量保持不变）：{}",
                failures.join("；")
            )));
        }

        Ok(AppPublishOutcome {
            app_id: app_id.clone(),
            version: descriptor.version.clone(),
            commit_oid: commit_oid.clone(),
            revision_names,
            deployed_services,
        })
    }

    /// 通过真实 iroh-blobs 协议按 `BlobTicket` 从远端 provider 拉取 bundle，并核对签名描述里的 BLAKE3。
    async fn fetch_ticket_bundle(
        &self,
        bundle_ticket: &str,
        expected_hash: &str,
        app_id: &str,
        revision_seq: u64,
    ) -> Result<Vec<u8>, Status> {
        let ticket = BlobTicket::from_str(bundle_ticket)
            .map_err(|e| Status::invalid_argument(format!("bundle_ticket 不是合法的 BlobTicket: {e}")))?;
        let blob_node = self
            .state
            .blob_node()
            .ok_or_else(|| Status::failed_precondition("本节点 iroh-blobs 服务尚未就绪，无法按 bundle_ticket 拉取"))?;
        let tag = format!("fetch-{app_id}-{revision_seq}-{}", ticket.hash());
        let fetched = tokio::time::timeout(
            Duration::from_secs(45),
            blob_node.get_and_pin(&ticket, tag.as_bytes()),
        )
        .await
        .map_err(|_| Status::failed_precondition("bundle_ticket 跨机拉取超时（45s）"))?
        .map_err(|e| Status::failed_precondition(format!("bundle_ticket 跨 iroh-blobs 拉取失败: {e}")))?;

        let actual_hash = blake3::hash(&fetched).to_hex().to_string();
        if actual_hash != expected_hash {
            return Err(Status::permission_denied(format!(
                "bundle_ticket 拉取内容的 BLAKE3 与签名描述不符：期望 {expected_hash}，实际 {actual_hash}，拒绝构建"
            )));
        }
        Ok(fetched)
    }

    fn get_or_create_controller(
        &self,
        app_id: &str,
        service: &str,
        version: &str,
        source_blob_hash: &str,
    ) -> RevisionController {
        let mut map = self.controllers.lock().unwrap_or_else(|e| e.into_inner());
        let key = (app_id.to_string(), service.to_string());
        if let Some(entry) = map.get_mut(&key) {
            entry.version = version.to_string();
            entry.source_blob_hash = source_blob_hash.to_string();
            return entry.controller.clone();
        }
        let controller = RevisionController::with_config(
            app_id.to_string(),
            service.to_string(),
            self.launcher.clone(),
            self.proxy.clone(),
            RevisionControllerConfig {
                ready_timeout: Duration::from_secs(25),
                stop_grace: Duration::from_secs(2),
                stop_on_rollback: true,
            },
        );
        map.insert(
            key,
            ControllerEntry {
                controller: controller.clone(),
                app_id: app_id.to_string(),
                service: service.to_string(),
                version: version.to_string(),
                source_blob_hash: source_blob_hash.to_string(),
            },
        );
        controller
    }

    /// `PublishApp` RPC 实现入口。
    pub async fn publish_app(
        self: &Arc<Self>,
        req: pb::AppPublishRequest,
    ) -> Result<pb::AppPublishReply, Status> {
        let input = ReleaseSubmitInput {
            compose_path: req.compose_path,
            app_filter: req.app_filter,
            no_wait: req.no_wait,
            descriptor_bytes: req.expected_descriptor,
            minisig: req.minisig_signature,
            compose_json: req.compose_json,
            source_bundle_path: req.source_bundle_path,
            bundle_ticket: req.bundle_ticket,
        };
        self.submit_prepared(input).await.map(|(reply, _)| reply)
    }

    async fn submit_prepared(
        self: &Arc<Self>,
        input: ReleaseSubmitInput,
    ) -> Result<(pb::AppPublishReply, bool), Status> {
        if input.no_wait {
            // 即使异步执行，信任与签名、版本单调性仍在提交前同步拦截。
            let prepared = self.prepare_and_verify(&input)?;
            let rev_name = RevisionName::new(&prepared.descriptor.commit_oid, &prepared.descriptor.build_digest);
            let reply = pb::AppPublishReply {
                app_id: prepared.descriptor.app_id.clone(),
                version: prepared.descriptor.version.clone(),
                commit_oid: prepared.descriptor.commit_oid.clone(),
                revision_names: vec![rev_name.0.clone()],
                wait_required: true,
            };
            let me = Arc::clone(self);
            tokio::spawn(async move {
                let _guard = me.op_lock.lock().await;
                if let Err(st) = me.execute_release(&input, &prepared).await {
                    tracing::warn!(code = ?st.code(), msg = %st.message(), "background no_wait publish failed");
                    me.state.emit_log_event(
                        &prepared.descriptor.app_id,
                        format!("publish_failed revision={rev_name} reason={}", st.message()),
                    );
                }
            });
            return Ok((reply, true));
        }

        let _guard = self.op_lock.lock().await;
        let prepared = self.prepare_and_verify(&input)?;
        let outcome = self.execute_release(&input, &prepared).await?;
        Ok((
            pb::AppPublishReply {
                app_id: outcome.app_id,
                version: outcome.version,
                commit_oid: outcome.commit_oid,
                revision_names: outcome.revision_names,
                wait_required: false,
            },
            false,
        ))
    }

    /// `SubmitRelease` RPC 实现入口：复用与 `PublishApp` 完全一致的内部提交逻辑。
    pub async fn submit_release(
        self: &Arc<Self>,
        req: pb::SubmitReleaseRequest,
    ) -> Result<pb::SubmitReleaseResponse, Status> {
        if let Ok(d) = serde_json::from_slice::<ReleaseDescriptor>(&req.release_descriptor_json) {
            if !req.app_id.is_empty() && req.app_id != d.app_id {
                return Ok(pb::SubmitReleaseResponse {
                    revision_name: String::new(),
                    accepted: false,
                    rejection_reason: format!("请求 app_id `{}` 与描述 `{}` 不一致", req.app_id, d.app_id),
                });
            }
            if req.revision_seq != 0 && req.revision_seq != d.revision_seq {
                return Ok(pb::SubmitReleaseResponse {
                    revision_name: String::new(),
                    accepted: false,
                    rejection_reason: "请求 revision_seq 与描述不一致".to_string(),
                });
            }
        }

        let predicted_rev = serde_json::from_slice::<ReleaseDescriptor>(&req.release_descriptor_json)
            .ok()
            .map(|d| RevisionName::new(&d.commit_oid, &d.build_digest).0)
            .unwrap_or_default();

        let input = ReleaseSubmitInput {
            compose_path: String::new(),
            app_filter: String::new(),
            no_wait: false,
            descriptor_bytes: req.release_descriptor_json,
            minisig: req.minisig,
            compose_json: req.compose_desired_state_json,
            source_bundle_path: req.source_bundle_path,
            bundle_ticket: req.bundle_ticket,
        };

        match self.submit_prepared(input).await {
            Ok((reply, _)) => Ok(pb::SubmitReleaseResponse {
                revision_name: reply.revision_names.first().cloned().unwrap_or(predicted_rev),
                accepted: true,
                rejection_reason: String::new(),
            }),
            Err(st) => Ok(pb::SubmitReleaseResponse {
                revision_name: predicted_rev,
                accepted: false,
                rejection_reason: format!("{:?}: {}", st.code(), st.message()),
            }),
        }
    }

    /// `GetAppsStatus` RPC：从 `RevisionController` 真实 revisions/plan/instances 投影。
    pub fn get_apps_status(&self, app_filter: &str) -> pb::AppsStatusResponse {
        let entries: Vec<ControllerEntry> = self
            .controllers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();

        struct AppAgg {
            version: String,
            max_seq: u64,
            revisions: Vec<pb::AppRevisionStatus>,
            traffic: BTreeMap<String, u32>,
        }
        let mut by_app: BTreeMap<String, AppAgg> = BTreeMap::new();

        for entry in entries {
            if !app_filter.is_empty()
                && entry.app_id != app_filter
                && format!("{}/{}", entry.app_id, entry.service) != app_filter
            {
                continue;
            }
            let revs = entry.controller.revisions();
            let entry_max_seq = revs.iter().map(|r| r.revision_seq).max().unwrap_or(0);
            let agg = by_app.entry(entry.app_id.clone()).or_insert_with(|| AppAgg {
                version: entry.version.clone(),
                max_seq: 0,
                revisions: Vec::new(),
                traffic: BTreeMap::new(),
            });
            if entry_max_seq >= agg.max_seq {
                agg.max_seq = entry_max_seq;
                agg.version = entry.version.clone();
            }

            if let Some(plan) = entry.controller.current_plan() {
                for w in plan.weights {
                    agg.traffic.insert(w.revision.0, w.percent as u32);
                }
            }

            for rev in revs {
                let (status, progress, health, failure_reason) = match &rev.state {
                    RevisionState::Building => ("Building", 20, "starting".to_string(), String::new()),
                    RevisionState::Pending => ("Pending", 70, "starting".to_string(), String::new()),
                    RevisionState::Ready => ("Ready", 100, "healthy".to_string(), String::new()),
                    RevisionState::Failed { reason } => {
                        ("Failed", 100, "failed".to_string(), reason.clone())
                    }
                };
                agg.revisions.push(pb::AppRevisionStatus {
                    revision_name: rev.name.0,
                    service: entry.service.clone(),
                    node_endpoint_id: self.state.endpoint_id_hex.clone(),
                    status: status.to_string(),
                    source_blob_hash: entry.source_blob_hash.clone(),
                    build_progress_percent: progress,
                    replicas_assigned: rev.replicas,
                    health,
                    restarts: 0,
                    cpu_millis: 0,
                    memory_bytes: 0,
                    failure_reason,
                });
            }
        }

        let apps = by_app
            .into_iter()
            .map(|(app_id, mut agg)| {
                agg.revisions.sort_by(|a, b| {
                    (&a.service, &a.revision_name).cmp(&(&b.service, &b.revision_name))
                });
                pb::AppStatusEntry {
                    app_id,
                    version: agg.version,
                    revisions: agg.revisions,
                    traffic_percent: agg.traffic,
                }
            })
            .collect();
        pb::AppsStatusResponse { apps }
    }

    /// `RollbackApp` RPC：切流回指定旧 Ready Revision（或最近历史版本）。
    pub async fn rollback_app(
        &self,
        req: pb::AppRollbackRequest,
    ) -> Result<pb::AppRollbackReply, Status> {
        let _guard = self.op_lock.lock().await;
        let targets: Vec<(String, RevisionController)> = {
            let map = self.controllers.lock().unwrap_or_else(|e| e.into_inner());
            map.values()
                .filter(|e| {
                    !req.app.is_empty()
                        && (e.app_id == req.app
                            || format!("{}/{}", e.app_id, e.service) == req.app)
                })
                .map(|e| (e.app_id.clone(), e.controller.clone()))
                .collect()
        };
        if targets.is_empty() {
            return Err(Status::failed_precondition(format!(
                "未找到应用 `{}` 已发布的服务控制器，无法回滚",
                req.app
            )));
        }

        let mut active_revision = String::new();
        let mut traffic_percent: BTreeMap<String, u32> = BTreeMap::new();
        for (app_id, controller) in targets {
            let plan = if req.revision_name.trim().is_empty() {
                controller.rollback_to_previous().await.map_err(|e| {
                    Status::failed_precondition(format!("回滚到上一版本失败: {e}"))
                })?
            } else {
                let mut target = RevisionName(req.revision_name.trim().to_string());
                if controller.revision(&target).is_none() {
                    let needle = req.revision_name.trim();
                    let candidates: Vec<_> = controller
                        .revisions()
                        .into_iter()
                        .filter(|r| {
                            r.name.0.starts_with(needle)
                                || r.commit_oid == needle
                                || r.commit_oid.starts_with(needle)
                        })
                        .collect();
                    if candidates.len() == 1 {
                        target = candidates[0].name.clone();
                    }
                }
                if active_revision.is_empty() {
                    active_revision = target.0.clone();
                }
                controller.rollback(&target).await.map_err(|e| {
                    Status::failed_precondition(format!("回滚到 `{target}` 失败: {e}"))
                })?
            };
            if active_revision.is_empty() {
                active_revision = plan
                    .weights
                    .first()
                    .map(|w| w.revision.0.clone())
                    .unwrap_or_default();
            }
            for w in &plan.weights {
                traffic_percent.insert(w.revision.0.clone(), w.percent as u32);
            }
            self.emit_traffic_event(&app_id, &plan);
        }

        Ok(pb::AppRollbackReply {
            app: req.app,
            active_revision,
            traffic_percent,
        })
    }

    /// `DownApp` RPC：停掉匹配应用的所有实例与控制器，可选清理应用私有数据子目录。
    pub async fn down_app(&self, req: pb::AppDownRequest) -> Result<pb::AppDownReply, Status> {
        let _guard = self.op_lock.lock().await;

        // 若只给了 compose_path，尽力从 compose 文件解析 app_id 或服务名集合。
        let mut compose_app_id = String::new();
        let mut compose_services: Vec<String> = Vec::new();
        if !req.compose_path.trim().is_empty() {
            if let Ok(Some(val)) = load_compose_value(&[], &req.compose_path) {
                if let Some(n) = val.get("name").and_then(|v| v.as_str()) {
                    compose_app_id = n.to_string();
                }
                if let Some(services) = val.get("services").and_then(|v| v.as_object()) {
                    for k in services.keys() {
                        compose_services.push(k.clone());
                    }
                    if compose_app_id.is_empty() {
                        if let Some(first) = compose_services.first() {
                            compose_app_id = first.clone();
                        }
                    }
                }
            }
        }

        let matched_keys: Vec<(String, String)> = {
            let map = self.controllers.lock().unwrap_or_else(|e| e.into_inner());
            map.keys()
                .filter(|(app_id, service)| {
                    if !req.app.trim().is_empty() {
                        app_id == req.app.trim()
                            || format!("{app_id}/{service}") == req.app.trim()
                    } else if !compose_app_id.is_empty() {
                        app_id == &compose_app_id || compose_services.contains(service)
                    } else {
                        false
                    }
                })
                .cloned()
                .collect()
        };

        if matched_keys.is_empty() && req.app.trim().is_empty() && compose_app_id.is_empty() {
            return Err(Status::invalid_argument(
                "DownApp 需要 app 或有效的 compose_path 以明确下线目标",
            ));
        }

        let mut stopped_apps = Vec::new();
        let mut stopped_instances = 0u32;
        for key in matched_keys {
            let entry = {
                self.controllers
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&key)
            };
            if let Some(entry) = entry {
                for rev in entry.controller.revisions() {
                    stopped_instances += entry.controller.instances(&rev.name).len() as u32;
                }
                let _ = entry.controller.shutdown().await;
                if !stopped_apps.contains(&entry.app_id) {
                    stopped_apps.push(entry.app_id.clone());
                }
                self.state.emit_log_event(
                    &entry.app_id,
                    format!("app_down service={} stopped", entry.service),
                );
            }
        }

        if req.purge_data {
            for app_id in &stopped_apps {
                self.purge_app_private_data(app_id)?;
            }
        }

        Ok(pb::AppDownReply {
            stopped_apps,
            stopped_instances,
        })
    }

    /// 仅允许删除 `<data_dir>/apps/<app_id>` 这一直接子目录，且 canonical 后严格受限于 apps 根目录。
    fn purge_app_private_data(&self, app_id: &str) -> Result<(), Status> {
        if app_id.is_empty()
            || app_id == "."
            || app_id == ".."
            || !app_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
        {
            return Err(Status::invalid_argument(format!("非法 app_id `{app_id}`，拒绝清理数据")));
        }
        let root = self.data_dir.join("apps");
        std::fs::create_dir_all(&root).map_err(|e| {
            Status::internal(format!("创建应用数据根目录失败: {e}"))
        })?;
        let root_canon = root.canonicalize().map_err(|e| {
            Status::internal(format!("解析应用数据根目录失败: {e}"))
        })?;
        let target = root_canon.join(app_id);
        let md = match std::fs::symlink_metadata(&target) {
            Ok(md) => md,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(Status::internal(format!("stat {} 失败: {e}", target.display()))),
        };
        if md.file_type().is_symlink() || !md.is_dir() || md.uid() != unsafe { libc::geteuid() } {
            return Err(Status::permission_denied(format!(
                "应用数据目录 {} 非本用户拥有的真实目录，拒绝删除",
                target.display()
            )));
        }
        let target_canon = target.canonicalize().map_err(|e| {
            Status::permission_denied(format!("解析待删除目录失败: {e}"))
        })?;
        if target_canon == root_canon || target_canon.parent() != Some(root_canon.as_path()) {
            return Err(Status::permission_denied(
                "待删除路径不在 daemon app data 根目录的直接子目录范围内，拒绝删除",
            ));
        }
        std::fs::remove_dir_all(&target_canon).map_err(|e| {
            Status::internal(format!("删除应用私有数据目录 {} 失败: {e}", target_canon.display()))
        })?;
        Ok(())
    }
}

pub struct AppPublishOutcome {
    pub app_id: String,
    pub version: String,
    pub commit_oid: String,
    pub revision_names: Vec<String>,
    deployed_services: Vec<(String, String)>,
}

fn load_compose_value(compose_json: &[u8], compose_path: &str) -> Result<Option<serde_json::Value>, Status> {
    if !compose_json.is_empty() {
        let v: serde_json::Value = serde_json::from_slice(compose_json)
            .map_err(|e| Status::invalid_argument(format!("compose_json 不是合法 JSON: {e}")))?;
        return Ok(Some(v));
    }
    if compose_path.trim().is_empty() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(compose_path.trim())
        .map_err(|e| Status::invalid_argument(format!("读取 compose_path `{compose_path}` 失败: {e}")))?;
    let t = text.trim_start();
    let v = if t.starts_with('{') {
        serde_json::from_str::<serde_json::Value>(&text)
            .map_err(|e| Status::invalid_argument(format!("解析 compose JSON 失败: {e}")))?
    } else {
        let yaml: serde_yaml_ng::Value = serde_yaml_ng::from_str(&text)
            .map_err(|e| Status::invalid_argument(format!("解析 compose YAML 失败: {e}")))?;
        serde_json::to_value(yaml)
            .map_err(|e| Status::invalid_argument(format!("YAML 转 JSON 失败: {e}")))?
    };
    Ok(Some(v))
}

fn u64_field(v: Option<&serde_json::Value>) -> Option<u64> {
    v.and_then(|x| {
        if let Some(n) = x.as_u64() {
            Some(n)
        } else if let Some(s) = x.as_str() {
            s.parse().ok()
        } else {
            None
        }
    })
}

fn extract_service_plans(
    compose_value: Option<&serde_json::Value>,
    app_id: &str,
    app_filter: &str,
    data_dir: &Path,
    allow_synthetic_default: bool,
) -> Result<Vec<ServicePlan>, Status> {
    let mut out = Vec::new();
    if let Some(services) = compose_value
        .and_then(|v| v.get("services"))
        .and_then(|v| v.as_object())
    {
        for (service, svc_val) in services {
            if service.is_empty()
                || !service.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return Err(Status::invalid_argument(format!("非法服务名 `{service}`")));
            }
            if !app_filter.is_empty() && app_filter != app_id && app_filter != service {
                continue;
            }
            if !app_filter.is_empty() && app_filter != app_id && app_filter != service {
                continue;
            }

            let raw_command: Vec<String> = match svc_val.get("command") {
                Some(serde_json::Value::Array(arr)) => arr
                    .iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect(),
                Some(serde_json::Value::String(s)) if !s.trim().is_empty() => {
                    s.split_whitespace().map(str::to_string).collect()
                }
                _ => Vec::new(),
            };

            let mut env = BTreeMap::new();
            if let Some(map) = svc_val.get("environment").and_then(|v| v.as_object()) {
                for (k, v) in map {
                    let val_str = match v {
                        serde_json::Value::String(s) => Some(s.clone()),
                        serde_json::Value::Number(n) => Some(n.to_string()),
                        serde_json::Value::Bool(b) => Some(b.to_string()),
                        _ => None,
                    };
                    if let Some(s) = val_str {
                        env.insert(k.clone(), s);
                    }
                }
            }

            let scale_obj = svc_val.get("x-aisle").and_then(|x| x.get("scale"));
            let scale_min = u64_field(scale_obj.and_then(|s| s.get("min-scale")))
                .or_else(|| u64_field(scale_obj.and_then(|s| s.get("min_scale"))));
            // `deploy.replicas` 可以是整数或 `"N%"`：前者兼顾本地副本数，
            // 后者是**节点级**放置比例（每个合格节点 1 个实例），由
            // `desired_sync` 的放置集合体现，本地副本数回退为 1。
            let replicas = u64_field(svc_val.pointer("/deploy/replicas"));
            let min_scale = scale_min.or(replicas).unwrap_or(1).min(MAX_REVISION_SEQ_REPLICAS_CAP as u64) as u32;
            let max_scale = u64_field(scale_obj.and_then(|s| s.get("max-scale")))
                .or_else(|| u64_field(scale_obj.and_then(|s| s.get("max_scale"))))
                .unwrap_or(min_scale as u64)
                .min(MAX_REVISION_SEQ_REPLICAS_CAP as u64) as u32;
            let max_scale = max_scale.max(min_scale);

            let traffic = parse_traffic_targets(svc_val.pointer("/x-aisle/traffic"))?;

            let workdir = data_dir
                .join("apps")
                .join(app_id)
                .join(service)
                .join("workdir");
            out.push(ServicePlan {
                service: service.clone(),
                raw_command,
                env,
                workdir,
                min_scale,
                max_scale,
                traffic,
            });
        }
    } else if allow_synthetic_default {
        out.push(ServicePlan {
            service: "default".to_string(),
            raw_command: Vec::new(),
            env: BTreeMap::new(),
            workdir: data_dir.join("apps").join(app_id).join("default").join("workdir"),
            min_scale: 1,
            max_scale: 1,
            traffic: Vec::new(),
        });
    } else {
        return Err(Status::invalid_argument("compose 缺少非空 `services` 映射"));
    }

    if out.is_empty() {
        return Err(Status::invalid_argument(format!(
            "`app_filter={app_filter}` 未匹配到 compose 中任何目标服务"
        )));
    }
    Ok(out)
}

fn parse_traffic_targets(value: Option<&serde_json::Value>) -> Result<Vec<TrafficTarget>, Status> {
    let Some(value) = value else { return Ok(Vec::new()) };
    if value.is_null() {
        return Ok(Vec::new());
    }
    let arr = value
        .as_array()
        .ok_or_else(|| Status::invalid_argument("x-aisle.traffic 必须是数组"))?;
    if arr.is_empty() {
        return Ok(Vec::new());
    }

    let mut out = Vec::with_capacity(arr.len());
    let mut sum = 0u32;
    let mut latest_count = 0usize;
    for item in arr {
        let mut v = item.clone();
        if let Some(obj) = v.as_object_mut() {
            if let Some(val) = obj.remove("revision_name") {
                obj.entry("revisionName".to_string()).or_insert(val);
            }
            if let Some(val) = obj.remove("latest_revision") {
                obj.entry("latestRevision".to_string()).or_insert(val);
            }
        }
        let t: TrafficTarget = serde_json::from_value(v)
            .map_err(|e| Status::invalid_argument(format!("x-aisle.traffic 条目格式错误: {e}")))?;
        if t.percent > 100 {
            return Err(Status::invalid_argument("x-aisle.traffic.percent 不能超过 100"));
        }
        match (t.latest_revision, t.revision_name.as_ref()) {
            (true, Some(_)) => {
                return Err(Status::invalid_argument(
                    "x-aisle.traffic 条目不能同时设置 latestRevision 与 revisionName",
                ));
            }
            (false, None) => {
                return Err(Status::invalid_argument(
                    "x-aisle.traffic 条目必须设置 latestRevision 或 revisionName",
                ));
            }
            (true, None) => latest_count += 1,
            (false, Some(name)) if name.trim().is_empty() => {
                return Err(Status::invalid_argument("x-aisle.traffic.revisionName 不能为空"));
            }
            _ => {}
        }
        sum += t.percent as u32;
        out.push(t);
    }
    if sum != 100 {
        return Err(Status::invalid_argument(format!(
            "x-aisle.traffic 的 percent 总和必须为 100，当前为 {sum}"
        )));
    }
    if latest_count > 1 {
        return Err(Status::invalid_argument("x-aisle.traffic 中 latestRevision 最多出现一次"));
    }
    Ok(out)
}

fn build_deploy_traffic_plan(
    controller: &RevisionController,
    targets: &[TrafficTarget],
    candidate: &RevisionName,
) -> Result<Option<TrafficPlan>, Status> {
    if targets.is_empty() {
        return Ok(None);
    }
    let existing = controller.revisions();
    let mut weights: Vec<TrafficWeight> = Vec::new();
    for t in targets {
        let resolved = if t.latest_revision {
            candidate.clone()
        } else {
            let needle = t.revision_name.as_deref().unwrap_or("").trim();
            if needle == candidate.0 {
                candidate.clone()
            } else {
                let exact: Vec<_> = existing.iter().filter(|r| r.name.0 == needle).collect();
                let matched: &Revision = if exact.len() == 1 {
                    &exact[0]
                } else {
                    let loose: Vec<_> = existing
                        .iter()
                        .filter(|r| {
                            r.commit_oid == needle
                                || r.commit_oid.starts_with(needle)
                                || r.name.0.starts_with(needle)
                        })
                        .collect();
                    if loose.len() != 1 {
                        return Err(Status::invalid_argument(format!(
                            "x-aisle.traffic.revisionName `{needle}` 未唯一匹配已部署的 Revision"
                        )));
                    }
                    &loose[0]
                };
                if !matched.state.is_ready() {
                    return Err(Status::invalid_argument(format!(
                        "x-aisle.traffic.revisionName `{needle}` 指向的 Revision 不是 Ready"
                    )));
                }
                matched.name.clone()
            }
        };

        if let Some(entry) = weights.iter_mut().find(|w| w.revision == resolved) {
            entry.percent = ((entry.percent as u16) + (t.percent as u16)) as u8;
        } else {
            weights.push(TrafficWeight {
                revision: resolved,
                percent: t.percent,
                tag: t.tag.clone(),
            });
        }
    }
    let plan = TrafficPlan { weights };
    plan.validate()
        .map_err(|e| Status::invalid_argument(format!("无效灰度流量计划: {e}")))?;
    Ok(Some(plan))
}

fn extract_source_hints(input: &ReleaseSubmitInput) -> Vec<PathBuf> {
    let mut hints = Vec::new();
    if !input.compose_path.trim().is_empty() {
        let p = PathBuf::from(input.compose_path.trim());
        hints.push(p.parent().map(Path::to_path_buf).unwrap_or(p));
    }
    if let Ok(Some(val)) = load_compose_value(&input.compose_json, &input.compose_path) {
        if let Some(services) = val.get("services").and_then(|v| v.as_object()) {
            for svc in services.values() {
                if let Some(src) = svc
                    .get("x-aisle")
                    .and_then(|x| x.get("source"))
                    .and_then(|s| s.as_str())
                {
                    let t = src.trim();
                    if !t.is_empty() && Path::new(t).is_dir() {
                        hints.push(PathBuf::from(t));
                    }
                }
            }
        }
    }
    hints
}

fn resolve_and_verify_bundle(
    source_bundle_path: &str,
    ticket_bytes: Option<Vec<u8>>,
    source_hints: &[PathBuf],
    commit_oid: &str,
    expected_hash: &str,
    publish_dir: &Path,
) -> Result<PathBuf, Status> {
    std::fs::create_dir_all(publish_dir).map_err(|e| {
        Status::internal(format!("创建私有发布目录失败: {e}"))
    })?;

    let raw_bytes = if let Some(bytes) = ticket_bytes {
        bytes
    } else if !source_bundle_path.is_empty() {
        let meta = std::fs::metadata(source_bundle_path).map_err(|e| {
            Status::invalid_argument(format!("读取 source_bundle_path `{source_bundle_path}` 失败: {e}"))
        })?;
        if !meta.is_file() {
            return Err(Status::invalid_argument(format!("source_bundle_path `{source_bundle_path}` 不是普通文件")));
        }
        std::fs::read(source_bundle_path).map_err(|e| {
            Status::invalid_argument(format!("读取源码 bundle 失败: {e}"))
        })?
    } else {
        // 同机开发回退：在本机干净 Git 仓库中生成 bundle，且仍必须核对 source_blob_hash。
        let mut last_err = String::from("未找到可用的本机 Git 仓库");
        let mut found_bytes = None;
        for hint in source_hints {
            let Ok(repo) = GixRepo::open(hint) else { continue };
            match repo.worktree_is_clean() {
                Ok(true) => {}
                Ok(false) => {
                    last_err = format!("本地仓库 {} 工作树不干净", hint.display());
                    continue;
                }
                Err(e) => {
                    last_err = format!("检查工作树干净失败: {e}");
                    continue;
                }
            }
            match repo.head_commit() {
                Ok(head) if head == commit_oid => {}
                Ok(head) => {
                    last_err = format!("本地仓库 HEAD {head} 与描述 commit_oid {commit_oid} 不符");
                    continue;
                }
                Err(e) => {
                    last_err = format!("读取本地 HEAD 失败: {e}");
                    continue;
                }
            }
            let git = GitOps::new();
            let gen_path = publish_dir.join("local-generated.bundle");
            match git.create_bundle(
                hint,
                &gen_path,
                BundleMode::Full { tip: commit_oid.to_string() },
            ) {
                Ok(_) => match std::fs::read(&gen_path) {
                    Ok(b) => {
                        found_bytes = Some(b);
                        break;
                    }
                    Err(e) => last_err = format!("读取生成的本地 bundle 失败: {e}"),
                },
                Err(e) => last_err = format!("生成 git bundle 失败: {e}"),
            }
        }
        found_bytes.ok_or_else(|| {
            Status::failed_precondition(format!(
                "未提供 source_bundle_path（本机 bundle 文件路径），且无法通过 compose_path 本地干净 Git 仓库回退生成匹配 bundle：{last_err}"
            ))
        })?
    };

    let actual_hash = blake3::hash(&raw_bytes).to_hex().to_string();
    if actual_hash != expected_hash {
        return Err(Status::invalid_argument(format!(
            "源码 bundle BLAKE3 哈希与签名描述不符：期望 {expected_hash}，实际 {actual_hash}，拒绝拉取构建"
        )));
    }

    // 写入节点私有文件，重新读回核对后再交给 git（防外部路径 TOCTOU）。
    let dest = publish_dir.join("source.bundle");
    let tmp = publish_dir.join(format!("source.bundle.tmp-{}", std::process::id()));
    std::fs::write(&tmp, &raw_bytes).map_err(|e| {
        Status::internal(format!("写入私有 bundle 副本失败: {e}"))
    })?;
    std::fs::rename(&tmp, &dest).map_err(|e| {
        Status::internal(format!("落位私有 bundle 副本失败: {e}"))
    })?;
    let verify_bytes = std::fs::read(&dest)
        .map_err(|e| Status::internal(format!("复读私有 bundle 副本失败: {e}")))?;
    if blake3::hash(&verify_bytes).to_hex().as_str() != expected_hash {
        return Err(Status::internal("私有 bundle 副本哈希复核不一致"));
    }
    Ok(dest)
}

async fn checkout_bundle_source(
    bundle_path: PathBuf,
    publish_dir: PathBuf,
    commit_oid: String,
) -> Result<PathBuf, Status> {
    tokio::task::spawn_blocking(move || {
        let git = GitOps::new();
        let (ok, _, stderr) = git
            .verify_output(&bundle_path, None)
            .map_err(|e| Status::failed_precondition(format!("git bundle verify 执行失败: {e}")))?;
        if !ok.success() {
            return Err(Status::failed_precondition(format!(
                "源码 bundle 未通过 `git bundle verify`（非全量或已损坏）：{}",
                stderr.trim()
            )));
        }

        let src_target = publish_dir.join("src");
        if src_target.join(".git").exists() {
            if let Ok(repo) = GixRepo::open(&src_target) {
                if repo.head_commit().map(|h| h == commit_oid).unwrap_or(false) {
                    return Ok(src_target);
                }
            }
        }

        let staging = publish_dir.join(format!(".src-staging-{}", std::process::id()));
        if staging.exists() {
            let _ = std::fs::remove_dir_all(&staging);
        }
        if let Err(e) = git.extract_bundle_commit(&bundle_path, &staging, &commit_oid, None) {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(Status::invalid_argument(format!(
                "从 bundle 解包提交 {commit_oid} 失败: {e}"
            )));
        }

        let gix_head = GixRepo::open(&staging).and_then(|r| r.head_commit());
        let git_head = std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&staging)
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .ok()
            .and_then(|o| if o.status.success() { Some(String::from_utf8_lossy(&o.stdout).trim().to_string()) } else { None });

        if gix_head.as_deref().ok() != Some(commit_oid.as_str()) || git_head.as_deref() != Some(commit_oid.as_str()) {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(Status::invalid_argument(format!(
                "bundle 检出的 HEAD（gix={gix_head:?}, git={git_head:?}）与期望 commit_oid {commit_oid} 不一致"
            )));
        }

        if src_target.exists() {
            std::fs::remove_dir_all(&src_target).map_err(|e| {
                Status::internal(format!("替换旧源码检出目录失败: {e}"))
            })?;
        }
        std::fs::rename(&staging, &src_target).map_err(|e| {
            Status::internal(format!("落位源码检出目录失败: {e}"))
        })?;
        Ok(src_target)
    })
    .await
    .map_err(|e| Status::internal(format!("bundle 检出任务 join 失败: {e}")))?
}

/// 供 tonic `Code` 可读性（仅本模块内使用）。
#[allow(dead_code)]
fn _code_label(c: Code) -> &'static str {
    match c {
        Code::Ok => "OK",
        _ => "ERR",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traffic_targets_accept_snake_and_camel_case_and_validate_sum() {
        let v: serde_json::Value = serde_json::from_str(
            r#"[
                {"percent": 70, "revision_name": "rev-1"},
                {"percent": 30, "latest_revision": true}
            ]"#,
        )
        .unwrap();
        let targets = parse_traffic_targets(Some(&v)).unwrap();
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].revision_name.as_deref(), Some("rev-1"));
        assert!(targets[1].latest_revision);

        let bad: serde_json::Value = serde_json::from_str(
            r#"[{"percent": 50, "latestRevision": true}]"#,
        )
        .unwrap();
        assert_eq!(parse_traffic_targets(Some(&bad)).unwrap_err().code(), Code::InvalidArgument);
        assert_eq!(parse_traffic_targets(None).unwrap(), Vec::new());
    }
}
