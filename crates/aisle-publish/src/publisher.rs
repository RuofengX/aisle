//! 发布与接收编排：从编排文件到不可变 `Revision` 的完整链路。
//!
//! 发布方（`aisle app publish`）：
//! 1. 解析并校验 `compose.yaml`；
//! 2. 解析本地 Git 仓库到完整 commit OID，生成全量或增量 `git bundle`；
//! 3. 可选 `cargo vendor --locked` 生成离线依赖包；
//! 4. bundle 与 vendor 包存入 `BlobStore`（内容寻址），得 BLAKE3 哈希；
//! 5. 构造规范发布描述 JSON，算 `build_digest`，校验版本不回退；
//! 6. 用 Minisign Ed25519 签名。
//!
//! 接收方（目标节点）：
//! 1. 验 `.minisig` + `PublisherPolicy`（`signing`）；
//! 2. 拉对应 blob，核对 BLAKE3；校验 bundle 并检出 `commit_oid`；
//! 3. 校验本机策略与权限审批；
//! 4. 沙箱构建，安装不可变 `Revision`。

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::blob::{blake3_hex, verify_bytes, BlobStore};
use crate::builder::{install_immutable_revision, Builder, InstalledRevision};
use crate::compose::{ComposeFile, Service};
use crate::descriptor::{ReleaseDescriptor, ReleaseHistory, FORMAT_VERSION};
use crate::git::{backend_for, Backend, BundleMode, GitOps, GixRepo};
use crate::sandbox::{cancel_pair, BuildSandbox, CancelToken, LogSink, SandboxSpec};
use crate::signing::{
    verify_descriptor_binding, verify_release_signature, CapabilityDecision, PublisherPolicy,
    ReleaseSigner, SignedRelease,
};
use crate::{Error, Result};

/// 发布输入参数。
#[derive(Debug, Clone)]
pub struct PublishRequest {
    /// 应用标识（`app_id`）。
    pub app_id: String,
    /// 语义化版本。
    pub version: String,
    /// 发布者单调递增的发布序号。
    pub revision_seq: u64,
    /// 本地 Git 仓库路径。
    pub repo_dir: PathBuf,
    /// 要发布的 revspec（分支/tag/OID）；解析后固定到完整 commit OID。
    pub revspec: String,
    /// 增量 bundle 的前置 commit OID（已在网络中发布过）；`None` 发全量。
    pub base_commit: Option<String>,
    /// 是否启用 `cargo vendor --locked`（默认开启）。
    pub vendor: bool,
    /// 工作目录（放临时 bundle 与 vendor 归档）。
    pub work_dir: PathBuf,
    /// 编排文件内容（用于计算 `build_digest` 与提取 `requested_capabilities`）。
    pub compose: ComposeFile,
    /// 服务名（选 `compose.services` 中的一项）。
    pub service: String,
}

/// 一次发布产出的信封。
#[derive(Debug, Clone)]
pub struct PublishedEnvelope {
    pub descriptor: ReleaseDescriptor,
    pub signed: SignedRelease,
    pub bundle_path: PathBuf,
    pub bundle_heads: Vec<crate::git::BundleHead>,
    pub vendor_archive: Option<PathBuf>,
    /// 实际走的命令（TUI/日志展示与“绝不自写 bundle 格式”的可审计性）。
    pub bundle_backend: Backend,
}

/// 发布失败原因（供旧 Revision 继续服务）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishFailure {
    Compose(String),
    Git(String),
    Vendor(String),
    Blob(String),
    Signing(String),
    VersionPolicy(String),
    Other(String),
}

/// 执行发布步骤（到签名完成为止）。
///
/// 不依赖节点同步/广播：调用方拿到 `PublishedEnvelope` 后自行提交给 `aisled`。
pub async fn publish(
    req: &PublishRequest,
    blobs: &dyn BlobStore,
    signer: &dyn ReleaseSigner,
    history: &ReleaseHistory,
    log_sink: Option<LogSink>,
) -> Result<PublishedEnvelope> {
    let emit = |line: String| {
        if let Some(sink) = &log_sink {
            sink(crate::sandbox::LogLine {
                stream: crate::sandbox::LogStream::Publisher,
                line,
            });
        }
    };

    // 1. 服务必须存在，并取出申请能力与命令。
    let service = req
        .compose
        .services
        .get(&req.service)
        .ok_or_else(|| Error::Compose(format!("编排文件里没有服务 `{}`", req.service)))?;

    // 2. 解析 commit OID（gix，绝不只记分支名）并检查工作树干净。
    let repo = GixRepo::open(&req.repo_dir)?;
    let commit_oid = repo.resolve_commit(&req.revspec)?;
    emit(format!("解析提交 {commit_oid}（来自 `{}`）", req.revspec));
    let head_oid = repo.head_commit()?;
    if head_oid != commit_oid {
        return Err(Error::Git(format!(
            "发布必须固定到当前 HEAD 提交：{commit_oid} != HEAD {head_oid}（请先 checkout 或直接发布 HEAD）"
        )));
    }
    if !repo.worktree_is_clean()? {
        return Err(Error::Git(
            "工作树不干净（有未提交修改或 untracked 文件），拒绝发布；请先提交干净后再发布"
                .into(),
        ));
    }
    if let Some(base) = &req.base_commit {
        if !repo.has_commit(base)? {
            return Err(Error::Git(format!("增量 bundle 的前置 {base} 不存在")));
        }
        if !repo.is_ancestor(base, &commit_oid)? {
            return Err(Error::Git(format!(
                "增量前置 {base} 不是 {commit_oid} 的祖先"
            )));
        }
    }

    // 3. 生成 git bundle（全量/增量）。bundle 文件格式的生成总是回退 git CLI。
    let git = GitOps::new();
    if backend_for("bundle-create-incremental") != Backend::GitCli {
        return Err(Error::GitCapability(
            "bundle 生成路径必须与能力矩阵一致（当前矩阵指定 git CLI）".into(),
        ));
    }
    let bundle_path = req.work_dir.join(format!("source-{commit_oid}.bundle"));
    let mode = match &req.base_commit {
        Some(base) => BundleMode::Incremental {
            base: base.clone(),
            tip: commit_oid.clone(),
        },
        None => BundleMode::Full {
            tip: commit_oid.clone(),
        },
    };
    let created = git.create_bundle(&req.repo_dir, &bundle_path, mode.clone())?;
    // 自己生成的 bundle 先 verify，避免把坏包写入 blob 存储。
    let verified = match &mode {
        BundleMode::Incremental { base, .. } => {
            // 需要前置的仓库：使用源仓库（它包含 base）。
            git.verify_bundle(&bundle_path, Some(&req.repo_dir))?
                .prerequisites
                .iter()
                .any(|p| p == base)
                .then_some(())
                .ok_or_else(|| Error::Git(format!("增量 bundle 未声明前置 {base}")))?;
            git.list_heads(&bundle_path)?
        }
        BundleMode::Full { .. } => git.verify_bundle(&bundle_path, None)?.heads,
    };
    emit(format!(
        "生成 {} bundle，{} 个头",
        if req.base_commit.is_some() { "增量" } else { "全量" },
        verified.len()
    ));

    // 4. 可选 vendor 包。
    let vendor_archive = if req.vendor {
        // 解出 commit 的干净工作树去 vendor，不动用户仓库。
        let vendor_src_root = req.work_dir.join(format!("vendor-src-{commit_oid}"));
        let dest = vendor_src_root.clone();
        std::fs::create_dir_all(vendor_src_root.parent().unwrap_or(Path::new(".")))?;
        // 临时克隆源仓库并 checkout 到 commit。
        let work = tempfile::tempdir()?;
        let base_source = req.base_commit.as_ref().map(|b| crate::git::BaseSource {
            repo: req.repo_dir.clone(),
            commit_oid: b.clone(),
        });
        git.extract_bundle_commit(
            &bundle_path,
            &dest,
            &commit_oid,
            base_source.as_ref(),
        )
        .map_err(|e| Error::Vendor(format!("为 vendor 解出干净工作树失败: {e}")))?;
        let out_dir = req.work_dir.join("vendor-out");
        let vendored = crate::vendor::vendor_and_pack("cargo", &dest, &out_dir).map_err(|e| {
            Error::Vendor(format!("cargo vendor 失败: {e}"))
        })?;
        let _ = work;
        let _ = std::fs::remove_dir_all(&dest);
        emit("已生成 vendor.tar.gz".into());
        Some(vendored.archive_path)
    } else {
        None
    };

    // 5. 存入 BlobStore，得内容寻址哈希。
    let source_blob_hash = blobs.put_file(&bundle_path).await?;
    let vendor_blob_hash = match &vendor_archive {
        Some(p) => Some(blobs.put_file(p).await?),
        None => None,
    };
    emit(format!("源码 blob {source_blob_hash}"));

    // 6. build_digest：构建相关配置与 justfile 内容 + 编排文件规范字节的哈希。
    let build_digest = compute_build_digest(req, service)?;

    // 7. 构造并校验描述（版本不回退）。
    let descriptor = ReleaseDescriptor {
        format_version: FORMAT_VERSION,
        app_id: req.app_id.clone(),
        version: req.version.clone(),
        revision_seq: req.revision_seq,
        commit_oid: commit_oid.clone(),
        source_blob_hash: source_blob_hash.clone(),
        vendor_blob_hash: vendor_blob_hash.clone(),
        build_digest: build_digest.clone(),
        requested_capabilities: service.x_aisle.capabilities.flatten(),
    };
    descriptor.validate()?;
    descriptor.check_no_regress(history)?;
    let bytes = descriptor.canonical_bytes()?;
    let signed = signer.sign(&bytes).await?;
    signed.verify_signature()?;
    verify_descriptor_binding(&signed, &descriptor)?;
    emit(format!("已签名发布描述（{}）", signed.public_key.to_hex()));

    Ok(PublishedEnvelope {
        descriptor,
        signed,
        bundle_path,
        bundle_heads: created.heads,
        vendor_archive,
        bundle_backend: Backend::GitCli,
    })
}

/// 计算 `build_digest`：对构建有影响的全部内容做哈希。
///
/// 包含：编排文件规范字节（含 `service` 的 `x-aisle` 配置）、源仓库的 `justfile`
/// 内容（如有）、`Cargo.toml`/`Cargo.lock`/`.cargo/config.toml`/`rust-toolchain.toml`。
///
/// 从源仓库当前工作树读取（发布端已保证干净且 HEAD == commit_oid）。
pub fn compute_build_digest(req: &PublishRequest, service: &Service) -> Result<String> {
    let mut hasher = blake3::Hasher::new();
    // 1. 编排文件中该服务的规范字节。
    hasher.update(b"compose-service\0");
    hasher.update(
        serde_json::to_string(service)
            .map_err(Error::serde)?
            .as_bytes(),
    );
    hasher.update(b"\0");
    // 2. 仓库内影响构建的文件（存在则计入，不存在记 0 字节标记）。
    let repo_root = &req.repo_dir;
    for file in [
        "justfile",
        "Justfile",
        "Cargo.toml",
        "Cargo.lock",
        ".cargo/config.toml",
        "rust-toolchain.toml",
        "rust-toolchain",
    ] {
        hasher.update(file.as_bytes());
        hasher.update(b":");
        let path = repo_root.join(file);
        if path.is_file() {
            let bytes = std::fs::read(&path)?;
            hasher.update(&bytes);
        } else {
            hasher.update(b"<missing>");
        }
        hasher.update(b"\0");
    }
    let digest = hasher.finalize().to_hex().to_string();
    // 确认是合法 64 位 hex。
    Ok(digest)
}

/// 目标节点接收并构建发布：验签 → 策略 → 拉 blob → 校验哈希 → 检 bundle 并检出 →
/// 审批权限 → 沙箱构建 → 安装不可变 `Revision`。
///
/// 任何一步失败都返回 `Err`，调用方应把新 `Revision` 标 `Failed` 并保留旧版本继续服务。
pub struct Receiver<'a> {
    pub blobs: &'a dyn BlobStore,
    pub policy: &'a dyn PublisherPolicy,
    pub sandbox: &'a dyn BuildSandbox,
    /// 不可变 `Revision` 根目录：`<data_dir>/revisions`。
    pub revision_root: PathBuf,
    /// 临时工作目录根。
    pub work_root: PathBuf,
    /// 本机节点标签，供放置约束评估。
    pub node_labels: std::collections::BTreeMap<String, String>,
    /// 增量 bundle 的前置来源：本机已存在的仓库（含前置提交）与前置 commit OID。
    /// 全量 bundle 为 `None`。
    pub base_source: Option<crate::git::BaseSource>,
}

/// 接收构建成功的结果。
#[derive(Debug, Clone)]
pub struct ReceivedRevision {
    pub signed: SignedRelease,
    pub key: crate::signing::ReleaseKey,
    pub descriptor: ReleaseDescriptor,
    pub installed: InstalledRevision,
    pub worktree: PathBuf,
}

impl<'a> Receiver<'a> {
    /// 验证并构建一份已签名发布（原有逻辑：直接使用描述中的 bundle 与 `self.base_source` 检出）。
    pub async fn receive(
        &self,
        signed: &SignedRelease,
        expected_service: &Service,
        spec: SandboxSpec,
        sink: Option<LogSink>,
        cancel: &CancelToken,
    ) -> Result<ReceivedRevision> {
        self.receive_inner(signed, expected_service, spec, sink, cancel, None)
            .await
    }

    /// 验证并构建一份已签名发布：若增量 bundle 缺少前置 prerequisites 且本地仓库无法提供，
    /// 自动通过 `upstream` 向上游请求全量 bundle 回退，校验自包含后检出 `commit_oid` 构建。
    pub async fn receive_with_bundle_fallback(
        &self,
        signed: &SignedRelease,
        expected_service: &Service,
        spec: SandboxSpec,
        sink: Option<LogSink>,
        cancel: &CancelToken,
        upstream: &dyn crate::git::UpstreamBundleSource,
    ) -> Result<ReceivedRevision> {
        self.receive_inner(signed, expected_service, spec, sink, cancel, Some(upstream))
            .await
    }

    async fn receive_inner(
        &self,
        signed: &SignedRelease,
        expected_service: &Service,
        spec: SandboxSpec,
        sink: Option<LogSink>,
        cancel: &CancelToken,
        upstream: Option<&dyn crate::git::UpstreamBundleSource>,
    ) -> Result<ReceivedRevision> {
        // 1. 验签 + 策略登记。
        let key = verify_release_signature(signed, self.policy).await?;

        // 2. 从规范字节反序列化描述并校验绑定（防止签名一份、描述另一份）。
        let descriptor = ReleaseDescriptor::from_canonical_bytes(&signed.descriptor_bytes)?;
        verify_descriptor_binding(signed, &descriptor)?;

        // 3. 本机策略允许构建运行，并且申请权限通过本机审批。
        if !self.policy.allows_local_build(&key, &descriptor.app_id).await? {
            return Err(Error::Signing(format!(
                "本机策略不允许应用 `{}` 在本机构建运行",
                descriptor.app_id
            )));
        }
        // 编排文件里声明的能力必须与发布描述一致（防描述与清单不符）。
        let expected_caps = expected_service.x_aisle.capabilities.flatten();
        if expected_caps != descriptor.requested_capabilities {
            return Err(Error::Descriptor(
                "发布描述的 requested_capabilities 与编排文件清单不一致".into(),
            ));
        }
        match self
            .policy
            .approves_capabilities(&key, &descriptor.app_id, &descriptor.requested_capabilities)
            .await?
        {
            CapabilityDecision::Approved => {}
            CapabilityDecision::Pending { missing } => {
                return Err(Error::Signing(format!(
                    "申请的权限尚未批准，待审批: {}",
                    missing.join(", ")
                )))
            }
            CapabilityDecision::Denied { reason } => {
                return Err(Error::Signing(format!("权限申请被拒绝: {reason}")))
            }
        }

        // 4. 拉源码 bundle 并核对 BLAKE3。
        let bundle_path = self.work_root.join(format!(
            "source-{}.bundle",
            descriptor.source_blob_hash
        ));
        self.blobs
            .get_file(&descriptor.source_blob_hash, &bundle_path)
            .await?;
        let git = GitOps::new();
        let worktree = self.work_root.join(format!(
            "src-{}-{}",
            descriptor.commit_oid, descriptor.build_digest
        ));
        if let Some(upstream) = upstream {
            // 带回退路径：优先尝试本地 `base_source.repo` 提供前置，不足则向上游拉全量。
            let local_repo = self.base_source.as_ref().map(|b| b.repo.as_path());
            let pulled = crate::git::pull_bundle_with_fallback(
                &git,
                &bundle_path,
                &worktree,
                &descriptor.commit_oid,
                &descriptor.app_id,
                local_repo,
                upstream,
            )
            .await
            .map_err(|e| Error::Git(format!("拉取并检出 bundle 失败（含全量回退）: {e}")))?;
            if pulled.commit_oid != descriptor.commit_oid {
                return Err(Error::Git("回退后 commit 与发布描述不符".into()));
            }
        } else {
            git.extract_bundle_commit(
                &bundle_path,
                &worktree,
                &descriptor.commit_oid,
                self.base_source.as_ref(),
            )
            .map_err(|e| Error::Git(format!("从 bundle 检出 commit 失败: {e}")))?;
            let repo = GixRepo::open(&worktree)?;
            let head = repo.head_commit()?;
            if head != descriptor.commit_oid {
                return Err(Error::Git(format!(
                    "检出的 HEAD {head} 不等于发布描述中的 commit_oid {}",
                    descriptor.commit_oid
                )));
            }
        }

        // 6. vendor 包（如有）。
        let vendor_archive = match &descriptor.vendor_blob_hash {
            Some(h) => {
                let p = self.work_root.join(format!("vendor-{h}.tar.gz"));
                self.blobs.get_file(h, &p).await?;
                Some(p)
            }
            None => None,
        };

        // 7. 沙箱构建。
        let builder = Builder::new(self.sandbox);
        let build_out = builder
            .build(
                &worktree,
                vendor_archive.as_deref(),
                spec,
                sink,
                cancel,
            )
            .await?;

        // 8. 安装不可变 Revision 目录。
        let installed = install_immutable_revision(
            &self.revision_root,
            &descriptor.commit_oid,
            &descriptor.build_digest,
            &build_out.binary,
            &build_out.binary.path,
        )?;

        Ok(ReceivedRevision {
            signed: signed.clone(),
            key,
            descriptor,
            installed,
            worktree,
        })
    }
}

/// 确认 blob 字节与描述哈希一致（低层辅助，供上层单独校验）。
pub fn check_blob(expected: &str, bytes: &[u8]) -> Result<()> {
    verify_bytes(expected, bytes)
}

/// 计算字节的 BLAKE3（供外部核对 vendor/source 哈希）。
pub fn hash_bytes(bytes: &[u8]) -> String {
    blake3_hex(bytes)
}

/// 节点能否满足服务的放置约束（标签匹配）。
pub fn node_matches_constraints(
    node_labels: &std::collections::BTreeMap<String, String>,
    service: &Service,
) -> bool {
    for c in &service.deploy.constraints {
        let actual = node_labels.get(&c.label);
        let ok = match c.op {
            crate::compose::ConstraintOp::Eq => actual.map(|v| v == &c.value).unwrap_or(false),
            crate::compose::ConstraintOp::Ne => actual.map(|v| v != &c.value).unwrap_or(true),
        };
        if !ok {
            return false;
        }
    }
    true
}

/// 发布失败时的旧版本保护：返回当前仍应对外服务的稳定 `Revision`。
///
/// 语义上是纯查询：新发布失败绝不修改当前流量计划；本函数只用于上层做断言与日志。
pub fn keep_old_revision(
    set: &crate::revision::AppRevisionSet,
) -> Option<crate::revision::RevisionName> {
    set.stable().cloned().or_else(|| {
        set.latest_ready().map(|r| r.name.clone())
    })
}

/// 用于测试的发布请求构造（临时仓库、最小编排）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishSummary {
    pub app_id: String,
    pub version: String,
    pub commit_oid: String,
    pub source_blob_hash: String,
    pub build_digest: String,
    pub revision_name: String,
}

impl From<&PublishedEnvelope> for PublishSummary {
    fn from(e: &PublishedEnvelope) -> Self {
        Self {
            app_id: e.descriptor.app_id.clone(),
            version: e.descriptor.version.clone(),
            commit_oid: e.descriptor.commit_oid.clone(),
            source_blob_hash: e.descriptor.source_blob_hash.clone(),
            build_digest: e.descriptor.build_digest.clone(),
            revision_name: format!(
                "{}-{}",
                e.descriptor.commit_oid, e.descriptor.build_digest
            ),
        }
    }
}

/// 构建沙箱规格工厂（供上层统一默认 15 分钟超时）。
pub fn build_spec_for(workdir: &Path, env: &std::collections::BTreeMap<String, String>) -> SandboxSpec {
    let mut spec = SandboxSpec::build_default(workdir);
    spec.timeout = Duration::from_secs(15 * 60);
    spec.env = env.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    spec
}

/// 取消令牌快捷构造。
pub fn new_cancel() -> (CancelToken, crate::sandbox::CancelHandle) {
    cancel_pair()
}
