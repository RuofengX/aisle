//! 沙箱构建：justfile 优先，回退标准 Cargo，产物定位不硬编码路径。
//!
//! 流程（`publish.md` §4）：
//! 1. 在干净临时工作目录（已 `git clone` bundle 并 `checkout --detach commit`）里，
//!    若提供 vendor 归档则解包（含 `.cargo/config.toml` source replacement）；
//! 2. 有 `justfile` 时跑 `just --working-directory <src_dir> build`，否则回退
//!    `cargo build --release --locked --frozen`；
//! 3. 用 `cargo metadata --format-version 1` 解析 `target_directory` 与二进制目标名；
//! 4. 将二进制复制到不可变目录 `revisions/<commit_oid>-<build_digest>/<binary>`，
//!    计算并记录二进制 BLAKE3。

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use serde::Deserialize;

use crate::blob::blake3_file;
use crate::sandbox::{BuildSandbox, CancelToken, LogSink, ProcessOutcome, SandboxSpec};
use crate::vendor::unpack_vendor;
use crate::{Error, Result};

/// `cargo metadata` 里我们关心的最小子集。
#[derive(Debug, Deserialize)]
struct Metadata {
    target_directory: PathBuf,
    packages: Vec<MetaPackage>,
    resolve: Option<MetaResolve>,
}

#[derive(Debug, Deserialize)]
struct MetaPackage {
    id: String,
    #[allow(dead_code)]
    name: String,
    targets: Vec<MetaTarget>,
}

#[derive(Debug, Deserialize)]
struct MetaTarget {
    name: String,
    kind: Vec<String>,
    #[allow(dead_code)]
    src_path: PathBuf,
}

#[derive(Debug, Deserialize)]
struct MetaResolve {
    root: Option<String>,
}

/// 构建命令选择结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildStrategy {
    Just,
    Cargo,
}

/// 构建产物定位结果。
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct BuiltBinary {
    /// 产物名（目标名）。
    pub name: String,
    /// 原始产物路径（`target_directory` 下）。
    pub path: PathBuf,
    /// 可执行程序是否来自 workspace 成员（防止构建出外部依赖的 binary）。
    pub package_id: String,
}

/// 一次完整构建的结果。
#[derive(Debug, Clone)]
pub struct BuildOutput {
    pub strategy: BuildStrategy,
    pub binary: BuiltBinary,
    pub logs: Vec<crate::sandbox::LogLine>,
}

/// 构建器（可注入沙箱子进程能力）。
pub struct Builder<'a> {
    sandbox: &'a dyn BuildSandbox,
    cargo_program: String,
    just_program: String,
}

impl<'a> Builder<'a> {
    pub fn new(sandbox: &'a dyn BuildSandbox) -> Self {
        Self {
            sandbox,
            cargo_program: "cargo".into(),
            just_program: "just".into(),
        }
    }

    pub fn with_programs(mut self, cargo: impl Into<String>, just: impl Into<String>) -> Self {
        self.cargo_program = cargo.into();
        self.just_program = just.into();
        self
    }

    /// 在 `workdir` 里执行构建并返回产物定位信息。
    ///
    /// `workdir` 必须是干净临时目录（由 `git.extract_bundle_commit` 生成）；若存在
    /// `vendor_archive` 则先解包。
    pub async fn build(
        &self,
        workdir: &Path,
        vendor_archive: Option<&Path>,
        mut spec: SandboxSpec,
        sink: Option<LogSink>,
        cancel: &CancelToken,
    ) -> Result<BuildOutput> {
        spec.workdir = workdir.to_path_buf();
        if let Some(archive) = vendor_archive {
            unpack_vendor(archive, workdir)?;
        }
        // 确保离线构建：有 vendor 时 --frozen 必然生效；无 vendor 时也加 --locked。
        let has_justfile = workdir.join("justfile").exists() || workdir.join("Justfile").exists();
        let (strategy, program, args) = if has_justfile {
            (
                BuildStrategy::Just,
                self.just_program.clone(),
                vec![
                    "--working-directory".to_string(),
                    workdir.to_string_lossy().to_string(),
                    "build".to_string(),
                ],
            )
        } else {
            (
                BuildStrategy::Cargo,
                self.cargo_program.clone(),
                vec![
                    "build".to_string(),
                    "--release".to_string(),
                    "--locked".to_string(),
                    "--frozen".to_string(),
                ],
            )
        };
        let outcome = self.sandbox.run(&program, &args, &spec, sink, cancel).await?;
        if !outcome.success {
            return Err(Error::Build(format!(
                "`{program} {}` 失败，退出码 {:?}\n{}",
                args.join(" "),
                outcome.status_code,
                tail_logs(&outcome)
            )));
        }

        // 用 cargo metadata 定位 target_directory 与二进制目标名（不硬编码 target/release/xxx）。
        let metadata_args = vec![
            "metadata".to_string(),
            "--format-version".to_string(),
            "1".to_string(),
            "--no-deps".to_string(),
        ];
        let meta_outcome = self
            .sandbox
            .run(&self.cargo_program, &metadata_args, &spec, None, cancel)
            .await?;
        if !meta_outcome.success {
            return Err(Error::Build(format!(
                "`{} metadata` 失败，退出码 {:?}\n{}",
                self.cargo_program,
                meta_outcome.status_code,
                tail_logs(&meta_outcome)
            )));
        }
        let metadata_json: String = meta_outcome
            .logs
            .iter()
            .filter(|l| l.stream == crate::sandbox::LogStream::Stdout)
            .map(|l| l.line.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let metadata: Metadata = serde_json::from_str(&metadata_json)
            .map_err(|e| Error::Build(format!("解析 cargo metadata 失败: {e}")))?;
        let binary = locate_binary(&metadata)?;
        let mut logs = outcome.logs;
        // 不把 metadata JSON 当日志展示，只保留构建日志。
        logs.shrink_to_fit();
        Ok(BuildOutput {
            strategy,
            binary,
            logs,
        })
    }
}

fn tail_logs(outcome: &ProcessOutcome) -> String {
    let total = outcome.logs.len();
    let start = total.saturating_sub(40);
    outcome
        .logs
        .iter()
        .skip(start)
        .map(|l| format!("[{:?}] {}", l.stream, l.line))
        .collect::<Vec<_>>()
        .join("\n")
}

/// 从 `cargo metadata` 结果里定位可执行产物（支持单 binary 或多 binary）。
fn locate_binary(meta: &Metadata) -> Result<BuiltBinary> {
    let mut candidates: Vec<BuiltBinary> = Vec::new();
    for pkg in &meta.packages {
        for target in &pkg.targets {
            if target.kind.iter().any(|k| k == "bin") {
                let path = meta
                    .target_directory
                    .join("release")
                    .join(format!("{}{}", target.name, std::env::consts::EXE_SUFFIX));
                candidates.push(BuiltBinary {
                    name: target.name.clone(),
                    path,
                    package_id: pkg.id.clone(),
                });
            }
        }
    }
    if candidates.is_empty() {
        return Err(Error::Build(
            "cargo metadata 未找到任何 bin 目标（应用必须是可执行程序）".into(),
        ));
    }
    if candidates.len() == 1 {
        return Ok(candidates.remove(0));
    }
    // 多 bin 时优先 resolve.root 属于的包；否则要求单一。
    if let Some(root) = meta.resolve.as_ref().and_then(|r| r.root.as_ref()) {
        let mut root_bins: Vec<BuiltBinary> = candidates
            .iter()
            .filter(|c| &c.package_id == root)
            .cloned()
            .collect();
        if root_bins.len() == 1 {
            return Ok(root_bins.remove(0));
        }
    }
    Err(Error::Build(format!(
        "找到 {} 个 bin 目标，无法唯一确定产物；请在 compose 里用 command 指定或确保工作区只有一个可执行目标",
        candidates.len()
    )))
}

/// 将构建出的二进制复制到不可变 `Revision` 目录，返回目录与二进制位置。
///
/// 目标目录：`revisions/<commit_oid>-<build_digest>/<binary_name>`。
/// 若目录已存在（同 commit 同 build_digest 重复构建），直接复用，不覆写（不可变）。
pub fn install_immutable_revision(
    revision_root: &Path,
    commit_oid: &str,
    build_digest: &str,
    binary: &BuiltBinary,
    source_path: &Path,
) -> Result<InstalledRevision> {
    let dir_name = format!("{commit_oid}-{build_digest}");
    let dest_dir = revision_root.join(&dir_name);
    std::fs::create_dir_all(&dest_dir)?;
    let dest_path = dest_dir.join(&binary.name);
    if !dest_path.exists() {
        std::fs::copy(source_path, &dest_path).map_err(|e| {
            Error::Build(format!(
                "复制产物 {} 到不可变目录失败: {e}",
                source_path.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dest_path, std::fs::Permissions::from_mode(0o755))?;
        }
    }
    let binary_blake3 = blake3_file(&dest_path)?;
    Ok(InstalledRevision {
        dir: dest_dir,
        binary_path: dest_path,
        binary_name: binary.name.clone(),
        binary_blake3,
    })
}

/// 已落盘的不可变 Revision 产物信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledRevision {
    pub dir: PathBuf,
    pub binary_path: PathBuf,
    pub binary_name: String,
    pub binary_blake3: String,
}

/// `just` 不可用时的回退标记。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JustAvailability {
    Available,
    Unavailable,
}

/// 探测 `just` 是否可用（用于在日志中明确告知回退到 cargo）。
pub fn probe_just() -> JustAvailability {
    match std::process::Command::new("just")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
    {
        Ok(s) if s.success() => JustAvailability::Available,
        _ => JustAvailability::Unavailable,
    }
}

/// 可注入的构建入口（供上层 `publisher` 与测试使用）。
#[async_trait]
pub trait BuildStep: Send + Sync {
    async fn build(
        &self,
        workdir: &Path,
        vendor_archive: Option<&Path>,
        spec: SandboxSpec,
        sink: Option<LogSink>,
        cancel: &CancelToken,
    ) -> Result<BuildOutput>;
}
