//! 发布期望状态经 `LoroStore`（key `desired/<app_id>`）跨节点同步与幂等放置收敛。
//!
//! 放置规则（所有节点用同一份确定性函数计算，输入为 `LoroStore` 中汇聚的各节点 `node_labels/<hex>`
//! 与成员表，保证不同节点得出一致的目标节点集合）：
//! 1. 候选池 = 当前 `Membership` 全部 live 成员 ∪ {本机, origin}，按 `endpoint_id` hex 字典序升序排序。
//! 2. 按 `Deploy.constraints` 过滤候选节点：`node.labels.<k>` 的 `Eq`/`Ne` 匹配本机/候选标签
//!    （`Eq` 要求标签存在且相等；`Ne` 在标签缺失或不等时成立，与 `aisle_publish::publisher` 一致）。
//! 3. `replicas` 与 `constraints` 均未指定：期望目标 = `{origin}`（保持「发到哪台哪台一定跑」）。
//!    仅有 `constraints`、未指定 `replicas`：期望目标 = 全部满足约束的候选节点（origin 满足约束时自然在内）。
//!    指定 `replicas = R`：先取过滤后前 `min(R, 候选数)` 个节点；若 origin 满足约束但不在前 R 内，
//!    移除当前最后一个并以 origin 替换（集合大小保持 `min(R, 候选数)`，origin 得以保留且总数不超 R）。
//! 4. 非放置目标节点只停止「本同步通道拉起的实例」（内存 `managed_apps` 记录）或 origin 自己的实例，
//!    不乱停其它来源手工启动的实例。非 origin 的放置节点用 `bundle_ticket` 跨机拉取 bundle，
//!    并把本地 compose 副本数收敛为 1（每个目标节点 1 个本地副本，集群总本地实例数与放置目标数一致，
//!    避免每个目标节点再各拉 R 个进程造成 R² 膨胀）。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use aisle_proto::admin::v1 as pb;
use aisle_publish::compose::{ConstraintOp, NodeConstraint, Replicas};
use aisle_publish::descriptor::ReleaseDescriptor;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::state::{SharedState, now_unix_ms};

pub const DESIRED_KEY_PREFIX: &str = "desired/";
pub const NODE_LABELS_KEY_PREFIX: &str = "node_labels/";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DesiredAction {
    Deploy,
    Rollback,
    Down,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesiredRecord {
    pub app_id: String,
    pub action: DesiredAction,
    pub version: String,
    pub revision_name: String,
    pub revision_seq: u64,
    pub commit_oid: String,
    pub descriptor_bytes: Vec<u8>,
    pub minisig: String,
    pub compose_json: Vec<u8>,
    pub app_filter: String,
    pub source_bundle_path: String,
    pub bundle_ticket: String,
    pub replicas: Option<Replicas>,
    pub constraints: Vec<NodeConstraint>,
    pub traffic_percent: BTreeMap<String, u32>,
    pub origin_endpoint_hex: String,
    pub updated_at_unix_ms: i64,
}

fn desired_key(app_id: &str) -> String {
    format!("{DESIRED_KEY_PREFIX}{app_id}")
}

fn node_labels_key(endpoint_hex: &str) -> String {
    format!("{NODE_LABELS_KEY_PREFIX}{}", endpoint_hex.to_ascii_lowercase())
}

/// 将节点本地 `state.labels` 写入 `LoroStore` `node_labels/<hex>` 供其它节点做约束放置。
pub fn write_local_labels_to_store(state: &SharedState) {
    let Some(store) = state.sync_store.read().unwrap_or_else(|e| e.into_inner()).clone() else {
        return;
    };
    let labels = state.labels.read().unwrap_or_else(|e| e.into_inner()).clone();
    if let Ok(bytes) = serde_json::to_vec(&labels) {
        if let Err(e) = store.put(&node_labels_key(&state.endpoint_id_hex), &bytes) {
            tracing::debug!(error = %e, "write local node labels to LoroStore failed");
        }
    }
}

fn load_node_labels(store: &aisle_sync::LoroStore, state: &SharedState, hex: &str) -> BTreeMap<String, String> {
    if hex.eq_ignore_ascii_case(&state.endpoint_id_hex) {
        return state.labels.read().unwrap_or_else(|e| e.into_inner()).clone();
    }
    if let Ok(Some(bytes)) = store.get(&node_labels_key(hex)) {
        if let Ok(map) = serde_json::from_slice::<BTreeMap<String, String>>(&bytes) {
            return map;
        }
    }
    BTreeMap::new()
}

/// `NodeConstraint` 匹配：`Eq` 标签须存在且相等；`Ne` 标签缺失或不等即成立（与 `aisle-publish` 一致）。
pub fn matches_constraints(
    labels: &BTreeMap<String, String>,
    constraints: &[NodeConstraint],
) -> bool {
    constraints.iter().all(|c| {
        let key = c.label.strip_prefix("node.labels.").unwrap_or(&c.label);
        let actual = labels.get(key);
        match c.op {
            ConstraintOp::Eq => actual.is_some_and(|v| v == &c.value),
            ConstraintOp::Ne => actual.map(|v| v != &c.value).unwrap_or(true),
        }
    })
}

/// 纯函数：计算期望放置目标节点集合（大小规则与 origin 保留规则见模块文档）。
pub fn compute_placement_set(
    local_endpoint_hex: &str,
    origin_endpoint_hex: &str,
    replicas: Option<Replicas>,
    constraints: &[NodeConstraint],
    member_hexes: &[String],
    labels_of: &dyn Fn(&str) -> BTreeMap<String, String>,
) -> BTreeSet<String> {
    let mut pool: BTreeSet<String> = member_hexes
        .iter()
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .collect();
    if !origin_endpoint_hex.trim().is_empty() {
        pool.insert(origin_endpoint_hex.trim().to_ascii_lowercase());
    }
    if !local_endpoint_hex.trim().is_empty() {
        pool.insert(local_endpoint_hex.trim().to_ascii_lowercase());
    }

    let origin = origin_endpoint_hex.trim().to_ascii_lowercase();
    if constraints.is_empty() {
        if replicas.is_none() {
            return BTreeSet::from([origin]);
        }
    }

    let eligible: Vec<String> = pool
        .iter()
        .filter(|hex| matches_constraints(&labels_of(hex), constraints))
        .cloned()
        .collect();

    let Some(r_requested) = replicas else {
        return eligible.into_iter().collect();
    };

    let r = r_requested.resolve_node_count(eligible.len());
    let mut selected: BTreeSet<String> = eligible.iter().take(r).cloned().collect();
    let origin_eligible = !origin.is_empty() && eligible.contains(&origin);
    if origin_eligible && !selected.contains(&origin) {
        if r == 0 {
            selected.insert(origin);
        } else if let Some(last) = selected.iter().next_back().cloned() {
            selected.remove(&last);
            selected.insert(origin);
        }
    }
    selected
}

fn parse_constraint_str(raw: &str) -> Option<NodeConstraint> {
    let s = raw.trim();
    let (lhs, op, rhs) = if let Some((l, r)) = s.split_once("==") {
        (l, ConstraintOp::Eq, r)
    } else if let Some((l, r)) = s.split_once("!=") {
        (l, ConstraintOp::Ne, r)
    } else {
        return None;
    };
    let lhs = lhs.trim();
    let label = lhs.strip_prefix("node.labels.").unwrap_or(lhs).trim();
    let value = rhs.trim();
    if label.is_empty() || value.is_empty() {
        return None;
    }
    Some(NodeConstraint {
        label: label.to_string(),
        op,
        value: value.to_string(),
    })
}

/// 从 compose JSON（或 YAML compose_path）提取 `deploy.replicas`（整数或百分比）
/// 与 `deploy.placement.constraints`。
pub fn extract_deploy_params(
    compose_json: &[u8],
    compose_path: &str,
) -> (Option<Replicas>, Vec<NodeConstraint>) {
    let value: Option<serde_json::Value> = if !compose_json.is_empty() {
        serde_json::from_slice(compose_json).ok()
    } else if !compose_path.trim().is_empty() {
        fs::read_to_string(compose_path.trim()).ok().and_then(|text| {
            let t = text.trim_start();
            if t.starts_with('{') {
                serde_json::from_str(&text).ok()
            } else {
                serde_yaml_ng::from_str::<serde_yaml_ng::Value>(&text)
                    .ok()
                    .and_then(|v| serde_json::to_value(v).ok())
            }
        })
    } else {
        None
    };
    let Some(val) = value else { return (None, Vec::new()) };
    let mut replicas = None;
    let mut constraints_set: BTreeSet<(String, u8, String)> = BTreeSet::new();
    if let Some(services) = val.get("services").and_then(|s| s.as_object()) {
        for svc in services.values() {
            let deploy = svc.get("deploy");
            if replicas.is_none() {
                replicas = deploy.and_then(|d| d.get("replicas")).and_then(parse_replicas_json);
            }
            if let Some(arr) = deploy
                .and_then(|d| d.get("placement"))
                .and_then(|p| p.get("constraints"))
                .and_then(|c| c.as_array())
            {
                for item in arr {
                    if let Some(text) = item.as_str() {
                        if let Some(c) = parse_constraint_str(text) {
                            let op_tag = if c.op == ConstraintOp::Ne { 1u8 } else { 0u8 };
                            constraints_set.insert((c.label, op_tag, c.value));
                        }
                    }
                }
            }
        }
    }
    let constraints = constraints_set
        .into_iter()
        .map(|(label, op_tag, value)| NodeConstraint {
            label,
            op: if op_tag == 1 { ConstraintOp::Ne } else { ConstraintOp::Eq },
            value,
        })
        .collect();
    (replicas, constraints)
}

/// 解析 compose JSON 里的 `deploy.replicas`：整数或 `"N%"` 字符串。
fn parse_replicas_json(v: &serde_json::Value) -> Option<Replicas> {
    if let Some(n) = v.as_u64() {
        return u32::try_from(n).ok().filter(|n| *n >= 1).map(Replicas::Absolute);
    }
    v.as_str().and_then(Replicas::parse_percent)
}

/// 将每个目标节点本地运行的 compose 副本数收敛为 1（集群副本数由放置节点集合表达）。
pub fn single_replica_compose_json(compose_json: &[u8]) -> Vec<u8> {
    let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(compose_json) else {
        return compose_json.to_vec();
    };
    if let Some(services) = val.get_mut("services").and_then(|s| s.as_object_mut()) {
        for svc in services.values_mut() {
            let Some(obj) = svc.as_object_mut() else { continue };
            let deploy = obj.entry("deploy").or_insert_with(|| serde_json::json!({}));
            if let Some(d) = deploy.as_object_mut() {
                d.insert("replicas".to_string(), serde_json::json!(1));
            }
            if let Some(x_aisle) = obj.get_mut("x-aisle").and_then(|x| x.as_object_mut()) {
                let scale = x_aisle.entry("scale").or_insert_with(|| serde_json::json!({}));
                if let Some(sc) = scale.as_object_mut() {
                    sc.insert("min-scale".to_string(), serde_json::json!(1));
                    sc.remove("min_scale");
                    sc.remove("minScale");
                }
            }
        }
    }
    serde_json::to_vec(&val).unwrap_or_else(|_| compose_json.to_vec())
}

fn load_existing_record(state: &SharedState, key: &str) -> Option<DesiredRecord> {
    let store = state.sync_store.read().unwrap_or_else(|e| e.into_inner()).clone()?;
    let bytes = store.get(&desired_key(key)).ok().flatten()?;
    serde_json::from_slice(&bytes).ok()
}

async fn put_desired_record(state: &SharedState, mut rec: DesiredRecord) {
    if rec.app_id.trim().is_empty() {
        return;
    }
    let Some(store) = state.sync_store.read().unwrap_or_else(|e| e.into_inner()).clone() else {
        return;
    };
    let existing_ts = load_existing_record(state, &rec.app_id)
        .map(|prev| prev.updated_at_unix_ms)
        .unwrap_or(0);
    rec.origin_endpoint_hex = state.endpoint_id_hex.clone();
    rec.updated_at_unix_ms = now_unix_ms().max(existing_ts.saturating_add(1));
    write_local_labels_to_store(state);
    let key = desired_key(&rec.app_id);
    match serde_json::to_vec(&rec) {
        Ok(bytes) => {
            if let Err(e) = store.put(&key, &bytes) {
                tracing::warn!(error = %e, app = %rec.app_id, "write desired record to LoroStore failed");
            } else {
                state.desired_notify.notify_one();
            }
        }
        Err(e) => tracing::warn!(error = %e, "serialize desired record failed"),
    }
}

async fn origin_bundle_ticket(
    state: &SharedState,
    app_id: &str,
    revision_seq: u64,
    fallback_ticket: &str,
) -> String {
    let Some(blob_node) = state.blob_node() else {
        return fallback_ticket.to_string();
    };
    let data_root = state.data_dir.canonicalize().unwrap_or_else(|_| state.data_dir.clone());
    let path = data_root
        .join("publish")
        .join(app_id)
        .join(revision_seq.to_string())
        .join("source.bundle");
    if let Ok(bytes) = tokio::fs::read(&path).await {
        let tag = format!("desired-bundle-{app_id}-{revision_seq}");
        if let Ok(ticket) = blob_node.put_bytes(&bytes, tag.as_bytes()).await {
            return ticket.to_string();
        }
    }
    fallback_ticket.to_string()
}

fn app_key_of(raw: &str) -> String {
    raw.trim().split('/').next().unwrap_or(raw.trim()).to_string()
}

/// `PublishApp` 本地成功后写入 `desired/<app_id>`。
pub async fn record_publish_success(
    state: &SharedState,
    req: &pb::AppPublishRequest,
    reply: &pb::AppPublishReply,
) {
    if reply.app_id.trim().is_empty() {
        return;
    }
    let desc = ReleaseDescriptor::from_canonical_bytes(&req.expected_descriptor).ok();
    let revision_seq = desc.as_ref().map(|d| d.revision_seq).unwrap_or(0);
    let (replicas, constraints) = extract_deploy_params(&req.compose_json, &req.compose_path);
    let bundle_ticket = origin_bundle_ticket(state, &reply.app_id, revision_seq, &req.bundle_ticket).await;
    put_desired_record(state, DesiredRecord {
        app_id: reply.app_id.clone(),
        action: DesiredAction::Deploy,
        version: reply.version.clone(),
        revision_name: reply.revision_names.first().cloned().unwrap_or_default(),
        revision_seq,
        commit_oid: reply.commit_oid.clone(),
        descriptor_bytes: req.expected_descriptor.clone(),
        minisig: req.minisig_signature.clone(),
        compose_json: req.compose_json.clone(),
        app_filter: req.app_filter.clone(),
        source_bundle_path: req.source_bundle_path.clone(),
        bundle_ticket,
        replicas,
        constraints,
        traffic_percent: BTreeMap::new(),
        origin_endpoint_hex: state.endpoint_id_hex.clone(),
        updated_at_unix_ms: now_unix_ms(),
    })
    .await;
}

/// `SubmitRelease` 本地被接受后写入 `desired/<app_id>`。
pub async fn record_release_success(
    state: &SharedState,
    req: &pb::SubmitReleaseRequest,
    reply: &pb::SubmitReleaseResponse,
) {
    if !reply.accepted {
        return;
    }
    let desc = ReleaseDescriptor::from_canonical_bytes(&req.release_descriptor_json)
        .ok()
        .or_else(|| serde_json::from_slice::<ReleaseDescriptor>(&req.release_descriptor_json).ok());
    let app_id = if !req.app_id.trim().is_empty() {
        req.app_id.trim().to_string()
    } else {
        desc.as_ref().map(|d| d.app_id.clone()).unwrap_or_default()
    };
    if app_id.is_empty() {
        return;
    }
    let revision_seq = desc.as_ref().map(|d| d.revision_seq).unwrap_or(req.revision_seq);
    let commit_oid = if !req.commit_oid.trim().is_empty() {
        req.commit_oid.clone()
    } else {
        desc.as_ref().map(|d| d.commit_oid.clone()).unwrap_or_default()
    };
    let (replicas, constraints) = extract_deploy_params(&req.compose_desired_state_json, "");
    let bundle_ticket = origin_bundle_ticket(state, &app_id, revision_seq, &req.bundle_ticket).await;
    put_desired_record(state, DesiredRecord {
        app_id,
        action: DesiredAction::Deploy,
        version: req.version.clone(),
        revision_name: reply.revision_name.clone(),
        revision_seq,
        commit_oid,
        descriptor_bytes: req.release_descriptor_json.clone(),
        minisig: req.minisig.clone(),
        compose_json: req.compose_desired_state_json.clone(),
        app_filter: String::new(),
        source_bundle_path: req.source_bundle_path.clone(),
        bundle_ticket,
        replicas,
        constraints,
        traffic_percent: BTreeMap::new(),
        origin_endpoint_hex: state.endpoint_id_hex.clone(),
        updated_at_unix_ms: now_unix_ms(),
    })
    .await;
}

/// `RollbackApp` 本地成功后写入期望回滚记录（复用已有 Deploy 记录的拉取上下文）。
pub async fn record_rollback_success(
    state: &SharedState,
    req: &pb::AppRollbackRequest,
    reply: &pb::AppRollbackReply,
) {
    let app_id = app_key_of(if req.app.trim().is_empty() { &reply.app } else { &req.app });
    if app_id.is_empty() {
        return;
    }
    let prev = load_existing_record(state, &app_id);
    let mut rec = prev.unwrap_or(DesiredRecord {
        app_id: app_id.clone(),
        action: DesiredAction::Rollback,
        version: String::new(),
        revision_name: String::new(),
        revision_seq: 0,
        commit_oid: String::new(),
        descriptor_bytes: Vec::new(),
        minisig: String::new(),
        compose_json: Vec::new(),
        app_filter: String::new(),
        source_bundle_path: String::new(),
        bundle_ticket: String::new(),
        replicas: None,
        constraints: Vec::new(),
        traffic_percent: BTreeMap::new(),
        origin_endpoint_hex: state.endpoint_id_hex.clone(),
        updated_at_unix_ms: 0,
    });
    rec.action = DesiredAction::Rollback;
    rec.revision_name = reply.active_revision.clone();
    rec.traffic_percent = reply.traffic_percent.clone().into_iter().collect();
    put_desired_record(state, rec).await;
}

/// `DownApp` 本地成功后写入期望 Down 记录。
pub async fn record_down_success(
    state: &SharedState,
    req: &pb::AppDownRequest,
    reply: &pb::AppDownReply,
) {
    let mut app_id = app_key_of(&req.app);
    if app_id.is_empty() {
        app_id = reply.stopped_apps.first().map(|s| app_key_of(s)).unwrap_or_default();
    }
    if app_id.is_empty() && !req.compose_path.trim().is_empty() {
        if let Ok(text) = fs::read_to_string(req.compose_path.trim()) {
            if let Ok(yval) = serde_yaml_ng::from_str::<serde_yaml_ng::Value>(&text) {
                if let Ok(jval) = serde_json::to_value(yval) {
                    if let Some(n) = jval.get("name").and_then(|v| v.as_str()) {
                        app_id = n.to_string();
                    }
                }
            }
        }
    }
    if app_id.is_empty() {
        return;
    }
    let prev = load_existing_record(state, &app_id);
    let mut rec = prev.unwrap_or(DesiredRecord {
        app_id: app_id.clone(),
        action: DesiredAction::Down,
        version: String::new(),
        revision_name: String::new(),
        revision_seq: 0,
        commit_oid: String::new(),
        descriptor_bytes: Vec::new(),
        minisig: String::new(),
        compose_json: Vec::new(),
        app_filter: String::new(),
        source_bundle_path: String::new(),
        bundle_ticket: String::new(),
        replicas: None,
        constraints: Vec::new(),
        traffic_percent: BTreeMap::new(),
        origin_endpoint_hex: state.endpoint_id_hex.clone(),
        updated_at_unix_ms: 0,
    });
    rec.action = DesiredAction::Down;
    put_desired_record(state, rec).await;
}

struct BackoffEntry {
    failures: u32,
    next_attempt_at: Instant,
}

struct DesiredConverger {
    state: Arc<SharedState>,
    app_locks: StdMutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>>,
    managed_apps: StdMutex<BTreeSet<String>>,
    backoff: StdMutex<BTreeMap<String, BackoffEntry>>,
}

impl DesiredConverger {
    fn app_lock(&self, app_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.app_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(app_id.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    fn in_backoff(&self, app_id: &str) -> bool {
        self.backoff
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(app_id)
            .is_some_and(|b| Instant::now() < b.next_attempt_at)
    }

    fn clear_backoff(&self, app_id: &str) {
        self.backoff.lock().unwrap_or_else(|e| e.into_inner()).remove(app_id);
    }

    fn note_failure(&self, app_id: &str) -> Duration {
        let mut map = self.backoff.lock().unwrap_or_else(|e| e.into_inner());
        let failures = map.get(app_id).map(|b| b.failures).unwrap_or(0).saturating_add(1).min(10);
        let secs = (2u64 << (failures - 1).min(4)).min(30);
        let d = Duration::from_secs(secs);
        map.insert(app_id.to_string(), BackoffEntry { failures, next_attempt_at: Instant::now() + d });
        d
    }

    fn compute_local_placement(&self, rec: &DesiredRecord) -> BTreeSet<String> {
        let member_hexes: Vec<String> = self
            .state
            .membership
            .live_members()
            .into_iter()
            .map(|m| hex::encode(m.node.as_bytes()))
            .collect();
        let store = self.state.sync_store.read().unwrap_or_else(|e| e.into_inner()).clone();
        let state_ref = &self.state;
        let labels_of = |hex: &str| -> BTreeMap<String, String> {
            match &store {
                Some(s) => load_node_labels(s, state_ref, hex),
                None if hex.eq_ignore_ascii_case(&state_ref.endpoint_id_hex) => state_ref
                    .labels
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone(),
                None => BTreeMap::new(),
            }
        };
        compute_placement_set(
            &self.state.endpoint_id_hex,
            &rec.origin_endpoint_hex,
            rec.replicas,
            &rec.constraints,
            &member_hexes,
            &labels_of,
        )
    }

    async fn reconcile(self: Arc<Self>, rec: DesiredRecord) {
        if rec.app_id.trim().is_empty() || (rec.action == DesiredAction::Deploy && rec.bundle_ticket.trim().is_empty()) {
            return;
        }
        let lock = self.app_lock(&rec.app_id);
        let Ok(_guard) = lock.try_lock_owned() else {
            return;
        };
        if self.in_backoff(&rec.app_id) {
            return;
        }
        let pm = self
            .state
            .publish_manager
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(pm) = pm else { return };

        let status = pm.get_apps_status(&rec.app_id);
        let local_apps: Vec<_> = status
            .apps
            .iter()
            .filter(|a| a.app_id == rec.app_id || rec.app_filter.is_empty() || a.app_id == rec.app_filter)
            .collect();

        match rec.action {
            DesiredAction::Deploy => {
                let placement = self.compute_local_placement(&rec);
                let should_run_here = placement.contains(&self.state.endpoint_id_hex);
                let is_managed = self
                    .managed_apps
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains(&rec.app_id);

                if should_run_here {
                    let ready_expected = local_apps.iter().any(|a| {
                        a.revisions.iter().any(|r| {
                            r.status == "Ready"
                                && (if rec.revision_name.is_empty() {
                                    rec.version.is_empty() || a.version == rec.version
                                } else {
                                    r.revision_name == rec.revision_name
                                })
                        })
                    });
                    if ready_expected {
                        self.clear_backoff(&rec.app_id);
                        return;
                    }

                    let compose_json = single_replica_compose_json(&rec.compose_json);
                    let source_bundle_path = if self.state.endpoint_id_hex == rec.origin_endpoint_hex
                        && !rec.source_bundle_path.is_empty()
                        && Path::new(rec.source_bundle_path.trim()).exists()
                    {
                        rec.source_bundle_path.clone()
                    } else {
                        String::new()
                    };
                    let req = pb::AppPublishRequest {
                        compose_path: String::new(),
                        app_filter: rec.app_filter.clone(),
                        no_wait: false,
                        expected_descriptor: rec.descriptor_bytes.clone(),
                        minisig_signature: rec.minisig.clone(),
                        compose_json,
                        source_bundle_path,
                        bundle_ticket: rec.bundle_ticket.clone(),
                    };
                    match pm.publish_app(req).await {
                        Ok(_) => {
                            self.managed_apps.lock().unwrap_or_else(|e| e.into_inner()).insert(rec.app_id.clone());
                            self.clear_backoff(&rec.app_id);
                            self.state.emit_log_event(&rec.app_id, format!(
                                "desired_sync_deployed revision={} origin={}", rec.revision_name, rec.origin_endpoint_hex
                            ));
                        }
                        Err(st) => {
                            let backoff = self.note_failure(&rec.app_id);
                            tracing::warn!(
                                app = %rec.app_id,
                                code = ?st.code(),
                                reason = %st.message(),
                                backoff_ms = backoff.as_millis() as u64,
                                "desired convergence publish failed"
                            );
                        }
                    }
                } else if is_managed && !local_apps.is_empty() {
                    let req = pb::AppDownRequest {
                        compose_path: String::new(),
                        app: rec.app_id.clone(),
                        purge_data: false,
                    };
                    match pm.down_app(req).await {
                        Ok(_) => {
                            self.managed_apps.lock().unwrap_or_else(|e| e.into_inner()).remove(&rec.app_id);
                            self.clear_backoff(&rec.app_id);
                            self.state.emit_log_event(&rec.app_id, "desired_sync_stopped_not_placed");
                        }
                        Err(st) => {
                            let backoff = self.note_failure(&rec.app_id);
                            tracing::warn!(app = %rec.app_id, reason = %st.message(), backoff_ms = backoff.as_millis() as u64, "desired convergence down failed");
                        }
                    }
                }
            }
            DesiredAction::Down => {
                let is_origin = self.state.endpoint_id_hex == rec.origin_endpoint_hex;
                let is_managed = self
                    .managed_apps
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains(&rec.app_id);
                if !(is_managed || is_origin) {
                    return;
                }
                if local_apps.is_empty() {
                    self.managed_apps.lock().unwrap_or_else(|e| e.into_inner()).remove(&rec.app_id);
                    self.clear_backoff(&rec.app_id);
                    return;
                }
                let req = pb::AppDownRequest {
                    compose_path: String::new(),
                    app: rec.app_id.clone(),
                    purge_data: false,
                };
                match pm.down_app(req).await {
                    Ok(_) => {
                        self.managed_apps.lock().unwrap_or_else(|e| e.into_inner()).remove(&rec.app_id);
                        self.clear_backoff(&rec.app_id);
                    }
                    Err(st) => {
                        let backoff = self.note_failure(&rec.app_id);
                        tracing::warn!(app = %rec.app_id, reason = %st.message(), backoff_ms = backoff.as_millis() as u64, "desired sync down failed");
                    }
                }
            }
            DesiredAction::Rollback => {
                // Rollback 只对本地已有该应用控制器/历史 Revision 的节点生效（不把回滚当作新部署）。
                if local_apps.is_empty() {
                    return;
                }
                let already = local_apps.iter().any(|a| {
                    (!rec.traffic_percent.is_empty() && a.traffic_percent == rec.traffic_percent)
                        || (!rec.revision_name.is_empty()
                            && a.traffic_percent.get(&rec.revision_name).is_some_and(|w| *w > 0))
                });
                if already {
                    self.clear_backoff(&rec.app_id);
                    return;
                }
                let req = pb::AppRollbackRequest {
                    app: rec.app_id.clone(),
                    revision_name: rec.revision_name.clone(),
                };
                match pm.rollback_app(req).await {
                    Ok(_) => self.clear_backoff(&rec.app_id),
                    Err(st) => {
                        let backoff = self.note_failure(&rec.app_id);
                        tracing::debug!(app = %rec.app_id, reason = %st.message(), backoff_ms = backoff.as_millis() as u64, "desired sync rollback failed");
                    }
                }
            }
        }
    }
}

fn list_desired_records(state: &SharedState) -> Vec<DesiredRecord> {
    let store = state.sync_store.read().unwrap_or_else(|e| e.into_inner()).clone();
    let Some(store) = store else { return Vec::new() };
    let Ok(keys) = store.keys() else { return Vec::new() };
    let mut out = Vec::new();
    for key in keys {
        let Some(_rest) = key.strip_prefix(DESIRED_KEY_PREFIX) else { continue };
        if let Ok(Some(bytes)) = store.get(&key) {
            if let Ok(rec) = serde_json::from_slice::<DesiredRecord>(&bytes) {
                out.push(rec);
            }
        }
    }
    out
}

/// 后台期望状态收敛循环：每 1.5s 扫描一次 `desired/`，收到本机立即触发信号时立刻扫描；
/// 同 app 通过 per-app `try_lock_owned` 保证绝不并发重入，并按期清理完成的子任务。
pub async fn run_desired_loop(
    state: Arc<SharedState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let converger = Arc::new(DesiredConverger {
        state: state.clone(),
        app_locks: StdMutex::new(BTreeMap::new()),
        managed_apps: StdMutex::new(BTreeSet::new()),
        backoff: StdMutex::new(BTreeMap::new()),
    });
    write_local_labels_to_store(&state);

    let mut children: JoinSet<()> = JoinSet::new();
    let mut ticker = tokio::time::interval(Duration::from_millis(1500));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        let spawn_round = tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    false
                } else {
                    true
                }
            }
            _ = ticker.tick() => true,
            _ = state.desired_notify.notified() => true,
        };
        if !spawn_round && *shutdown_rx.borrow() {
            break;
        }
        if shutdown_rx.is_closed() {
            break;
        }

        // 停机广播已置 true 时不再派发新任务。
        if *shutdown_rx.borrow() {
            break;
        }

        while children.try_join_next().is_some() {}
        write_local_labels_to_store(&state);
        for rec in list_desired_records(&state) {
            let c = converger.clone();
            children.spawn(async move {
                c.reconcile(rec).await;
            });
        }
    }

    // 停机：先给正在执行的收敛最多 5s 完成，再 abort 剩余子任务并回收。
    let drain = async {
        while children.join_next().await.is_some() {}
    };
    if tokio::time::timeout(Duration::from_secs(5), drain).await.is_err() {
        children.abort_all();
        while children.join_next().await.is_some() {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn constraint(label: &str, op: ConstraintOp, value: &str) -> NodeConstraint {
        NodeConstraint { label: label.into(), op, value: value.into() }
    }

    #[test]
    fn placement_default_origin_only_and_replica_count() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let c = "c".repeat(64);
        let members = vec![c.clone(), a.clone(), b.clone()];
        let empty_labels = labels(&[]);
        let lookup = |_h: &str| empty_labels.clone();

        // 无 replicas 无约束：只在 origin。
        let p = compute_placement_set(&b, &b, None, &[], &members, &lookup);
        assert_eq!(p, BTreeSet::from([b.clone()]));

        // replicas=2：a < b < c 排序，origin=b 不在前 2（其实 b 在前 2）换 origin=d 测试替换最后一名。
        let d = "d".repeat(64);
        let p2 = compute_placement_set(&d, &d, Some(Replicas::Absolute(2)), &[], &members, &lookup);
        assert_eq!(p2.len(), 2);
        assert!(p2.contains(&d), "origin 保留在放置集合内");
        assert!(p2.contains(&a));
        assert!(!p2.contains(&b) && !p2.contains(&c), "origin 替换最后一个候选节点");

        // origin=a 本就在前 R 内时不替换。
        let p3 = compute_placement_set(&a, &a, Some(Replicas::Absolute(2)), &[], &members, &lookup);
        assert_eq!(p3, BTreeSet::from([a.clone(), b.clone()]));

        // replicas 大于候选数时取 min(R, N)。
        let p4 = compute_placement_set(&a, &a, Some(Replicas::Absolute(10)), &[], &members, &lookup);
        assert_eq!(p4.len(), 3);
    }

    #[test]
    fn placement_percent_of_eligible_nodes_and_100_percent_is_every_node() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let c = "c".repeat(64);
        let d = "d".repeat(64);
        let members = vec![a.clone(), b.clone(), c.clone(), d.clone()];
        let empty_labels = labels(&[]);
        let lookup = |_h: &str| empty_labels.clone();

        // 100% = 每个合格节点都部署（与 origin 无关）。
        let all = compute_placement_set(&a, &b, Some(Replicas::Percent(100)), &[], &members, &lookup);
        assert_eq!(all.len(), 4);
        assert_eq!(all, BTreeSet::from([a.clone(), b.clone(), c.clone(), d.clone()]));

        // 50% of 4 = 2 个节点（ceil(4*50/100)=2），并保留 origin。
        let half = compute_placement_set(&d, &d, Some(Replicas::Percent(50)), &[], &members, &lookup);
        assert_eq!(half.len(), 2);
        assert!(half.contains(&d), "origin 保留在放置集合内");

        // 25% of 3 = ceil(0.75) = 1 个节点。
        let one = compute_placement_set(&a, &a, Some(Replicas::Percent(25)), &[], &members[..3], &lookup);
        assert_eq!(one.len(), 1);
        assert!(one.contains(&a));

        // 非零百分比在候选非空时至少 1 个（1% of 3 → 1）。
        let min_one = compute_placement_set(&b, &b, Some(Replicas::Percent(1)), &[], &members[..3], &lookup);
        assert_eq!(min_one.len(), 1);
        assert!(min_one.contains(&b));

        // 百分比也按 `constraints` 过滤后的候选数计算：只有 2 个满足 role==api，
        // 100% 就只覆盖这 2 个（不会把不满足约束的算进来）。
        let mut all_labels = std::collections::HashMap::new();
        all_labels.insert(a.clone(), labels(&[("role", "api")]));
        all_labels.insert(b.clone(), labels(&[("role", "api")]));
        all_labels.insert(c.clone(), labels(&[("role", "web")]));
        let cs = vec![constraint("role", ConstraintOp::Eq, "api")];
        let pct = compute_placement_set(
            &a,
            &a,
            Some(Replicas::Percent(100)),
            &cs,
            &members[..3],
            &|h| all_labels.get(h).cloned().unwrap_or_default(),
        );
        assert_eq!(pct, BTreeSet::from([a.clone(), b.clone()]));

        // 候选为空（全被约束过滤掉）→ 空集合（包括 100%）。
        let none = compute_placement_set(&a, &a, Some(Replicas::Percent(100)), &cs, &[], &|_| labels(&[]));
        assert!(none.is_empty());

        // 换算规则单测：绝对个数与百分比都不能超过候选数。
        assert_eq!(Replicas::Absolute(10).resolve_node_count(3), 3);
        assert_eq!(Replicas::Percent(100).resolve_node_count(3), 3);
        assert_eq!(Replicas::Percent(50).resolve_node_count(3), 2);
        assert_eq!(Replicas::Percent(50).resolve_node_count(1), 1);
        assert_eq!(Replicas::Percent(100).resolve_node_count(0), 0);
        assert_eq!(Replicas::parse_percent("100%"), Some(Replicas::Percent(100)));
        assert_eq!(Replicas::parse_percent(" 50 % "), Some(Replicas::Percent(50)));
        assert_eq!(Replicas::parse_percent("0%"), None);
        assert_eq!(Replicas::parse_percent("101%"), None);
        assert_eq!(Replicas::parse_percent("50"), None);
        assert_eq!(Replicas::parse_percent("abc%"), None);
    }

    #[test]
    fn placement_constraints_eq_ne_and_label_sync() {
        let a = "a".repeat(64);
        let b = "b".repeat(64);
        let c = "c".repeat(64);
        let members = vec![a.clone(), b.clone(), c.clone()];
        let mut all = std::collections::HashMap::new();
        all.insert(a.clone(), labels(&[("role", "api")]));
        all.insert(b.clone(), labels(&[("role", "gpu")]));
        all.insert(c.clone(), labels(&[]));

        let cs = vec![constraint("role", ConstraintOp::Eq, "gpu")];
        let p = compute_placement_set(&b, &a, Some(Replicas::Absolute(2)), &cs, &members, &|h| all.get(h).cloned().unwrap_or_default());
        assert_eq!(p, BTreeSet::from([b.clone()]), "只有 b 满足 role==gpu，origin=a 不满足约束不强行加入");

        let ne_cs = vec![constraint("role", ConstraintOp::Ne, "gpu")];
        let p_ne = compute_placement_set(&b, &b, Some(Replicas::Absolute(5)), &ne_cs, &members, &|h| all.get(h).cloned().unwrap_or_default());
        assert_eq!(p_ne, BTreeSet::from([a.clone(), c.clone()]), "Ne 包含标签缺失的 c 与不等的 a，不含 gpu 的 b");

        // origin=b 满足约束但排序在 a 后：replicas=1 时 origin=b 替换 a。
        let cs_b = vec![constraint("zone", ConstraintOp::Eq, "z1")];
        all.insert(a.clone(), labels(&[("zone", "z1")]));
        all.insert(b.clone(), labels(&[("zone", "z1")]));
        let one = compute_placement_set(&b, &b, Some(Replicas::Absolute(1)), &cs_b, &members, &|h| all.get(h).cloned().unwrap_or_default());
        assert_eq!(one, BTreeSet::from([b]));
    }

    #[test]
    fn extract_deploy_params_and_single_replica_compose() {
        let compose = br#"{
            "name": "demo",
            "services": {
                "api": {
                    "command": ["./demo-svc"],
                    "deploy": {"replicas": 2, "placement": {"constraints": ["node.labels.zone == z1", "node.labels.arch != arm"]}}
                }
            }
        }"#;
        let (replicas, cs) = extract_deploy_params(compose, "");
        assert_eq!(replicas, Some(Replicas::Absolute(2)));
        assert_eq!(cs.len(), 2);
        let zone_c = cs.iter().find(|c| c.label == "zone").expect("zone constraint");
        assert_eq!(zone_c.op, ConstraintOp::Eq);
        let arch_c = cs.iter().find(|c| c.label == "arch").expect("arch constraint");
        assert_eq!(arch_c.op, ConstraintOp::Ne);

        // 百分比写法：`"100%"`（字符串）被解析为 Percent(100)。
        let pct_compose = br#"{
            "services": {"api": {"deploy": {"replicas": "100%"}}}
        }"#;
        let (pct, pct_cs) = extract_deploy_params(pct_compose, "");
        assert_eq!(pct, Some(Replicas::Percent(100)));
        assert!(pct_cs.is_empty());

        let one = single_replica_compose_json(compose);
        let v: serde_json::Value = serde_json::from_slice(&one).unwrap();
        assert_eq!(v.pointer("/services/api/deploy/replicas").and_then(|x| x.as_u64()), Some(1));
    }
}
