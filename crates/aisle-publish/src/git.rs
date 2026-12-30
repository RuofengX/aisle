//! Git 操作：`gix` 优先，`git` CLI 明确回退。
//!
//! 执行规则（ADR 0008）：
//! - 仓库打开、HEAD/commit 解析、祖先判定、工作树干净检查、对象存在性 **全部用 `gix`**；
//! - `.gitbundle` 文件格式的 **生成与校验、解包（fetch/clone）** 回退标准 `git` CLI：
//!   `gix 0.91` 中 `gix-pack::Bundle` 是 packfile 封装而非 Git bundle 文件，社区读取提案
//!   #2633 未合入且也不含生成/verify。绝不手写 bundle 头或 pack 编码器。
//!
//! 下面的 `BUNDLE_CAPABILITY_MATRIX` 把每个操作的实测选择写死在代码里，并有测试
//! （`tests/bundle_matrix.rs`）实际跑一遍验证：`gix::open(bundle)` 失败（证明 gix 不认 bundle），
//! 而 `git bundle verify/list-heads/fetch` 成功。后续 `gix` 升级补齐后再切默认路径。

use std::path::{Path, PathBuf};
use std::process::Command;

use async_trait::async_trait;

use crate::Error;
use crate::Result;

/// 某个 Git 操作由哪个后端实现。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    /// 纯 Rust `gix` 库内嵌完成。
    Gix,
    /// 回退标准 `git` CLI 子进程。
    GitCli,
}

/// 单个能力的实测结果。
pub struct BundleCapability {
    pub op: &'static str,
    pub backend: Backend,
    pub reason: &'static str,
}

/// `gix 0.91` 的 bundle 支持矩阵（实测写死，升级 gix 后重跑 `bundle_matrix` 测试再改）。
pub const BUNDLE_CAPABILITY_MATRIX: &[BundleCapability] = &[
    BundleCapability {
        op: "open-repository",
        backend: Backend::Gix,
        reason: "gix::open 直接读 .git/objects 与 refs",
    },
    BundleCapability {
        op: "resolve-commit",
        backend: Backend::Gix,
        reason: "gix rev_parse_single / find_commit",
    },
    BundleCapability {
        op: "is-ancestor",
        backend: Backend::Gix,
        reason: "gix Repository::is_ancestor",
    },
    BundleCapability {
        op: "worktree-clean",
        backend: Backend::Gix,
        reason: "gix status 含 untracked 目录遍历",
    },
    BundleCapability {
        op: "bundle-create-full",
        backend: Backend::GitCli,
        reason: "gix 0.91 无 Git bundle 文件封装 API，gix-pack::Bundle 是 packfile 封装",
    },
    BundleCapability {
        op: "bundle-create-incremental",
        backend: Backend::GitCli,
        reason: "gix 0.91 无带 prerequisites 的 bundle 生成",
    },
    BundleCapability {
        op: "bundle-verify",
        backend: Backend::GitCli,
        reason: "gix 0.91 无 bundle verify（提案 #2633 未合入）",
    },
    BundleCapability {
        op: "bundle-list-heads",
        backend: Backend::GitCli,
        reason: "gix 0.91 无 bundle 文件头读取 API",
    },
    BundleCapability {
        op: "bundle-fetch",
        backend: Backend::GitCli,
        reason: "gix 不能从 .gitbundle 文件读取对象，需先 `git fetch <bundle>`",
    },
];

/// 查矩阵中某操作选定的后端。
pub fn backend_for(op: &str) -> Backend {
    BUNDLE_CAPABILITY_MATRIX
        .iter()
        .find(|c| c.op == op)
        .map(|c| c.backend)
        .unwrap_or_else(|| panic!("操作 `{op}` 未在能力矩阵中登记"))
}

/// 以 `gix` 打开一个 Git 仓库（工作树或裸仓库）。
pub struct GixRepo {
    repo: gix::Repository,
}

impl GixRepo {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let repo = gix::open(path.as_ref())
            .map_err(|e| Error::Git(format!("gix 打开仓库 {} 失败: {e}", path.as_ref().display())))?;
        Ok(Self { repo })
    }

    /// 解析任意 revspec（如 `HEAD`、分支名、短 OID）到完整 commit OID（小写 hex）。
    ///
    /// 发布单元固定到 commit OID，绝不只记录分支名，所以返回值必须是完整哈希。
    pub fn resolve_commit(&self, spec: &str) -> Result<String> {
        let id = self
            .repo
            .rev_parse_single(spec)
            .map_err(|e| Error::Git(format!("gix 解析 `{spec}` 失败: {e}")))?;
        let object = id
            .object()
            .map_err(|e| Error::Git(format!("gix 读取对象 `{spec}` 失败: {e}")))?;
        let commit = object
            .peel_to_commit()
            .map_err(|e| Error::Git(format!("`{spec}` 不是指向 commit 的引用: {e}")))?;
        Ok(commit.id().detach().to_string())
    }

    /// HEAD 指向的 commit OID。
    pub fn head_commit(&self) -> Result<String> {
        let id = self
            .repo
            .head_id()
            .map_err(|e| Error::Git(format!("gix 读取 HEAD 失败: {e}")))?;
        let commit = self
            .repo
            .find_commit(id.detach())
            .map_err(|e| Error::Git(format!("gix 读取 HEAD commit 失败: {e}")))?;
        Ok(commit.id().detach().to_string())
    }

    /// 对象是否存在且为 commit。
    pub fn has_commit(&self, oid: &str) -> Result<bool> {
        let object_id = gix::hash::ObjectId::from_hex(oid.as_bytes())
            .map_err(|e| Error::Git(format!("无效 OID `{oid}`: {e}")))?;
        match self.repo.try_find_object(object_id) {
            Ok(Some(obj)) => Ok(obj.kind == gix::object::Kind::Commit),
            Ok(None) => Ok(false),
            Err(e) => Err(Error::Git(format!("gix 查对象失败: {e}"))),
        }
    }

    /// `ancestor` 是否为 `descendant` 的祖先（含相等）。
    pub fn is_ancestor(&self, ancestor: &str, descendant: &str) -> Result<bool> {
        let a = gix::hash::ObjectId::from_hex(ancestor.as_bytes())
            .map_err(|e| Error::Git(format!("无效 OID `{ancestor}`: {e}")))?;
        let b = gix::hash::ObjectId::from_hex(descendant.as_bytes())
            .map_err(|e| Error::Git(format!("无效 OID `{descendant}`: {e}")))?;
        self.repo
            .is_ancestor(a, b)
            .map_err(|e| Error::Git(format!("gix 祖先判定失败: {e}")))
    }

    /// 工作树是否完全干净：无已跟踪修改/暂存变动，也无 untracked 文件。
    pub fn worktree_is_clean(&self) -> Result<bool> {
        let platform = self
            .repo
            .status(gix::progress::Discard)
            .map_err(|e| Error::Git(format!("gix status 初始化失败: {e}")))?;
        let platform = platform.untracked_files(gix::status::UntrackedFiles::Files);
        let iter = platform
            .into_iter(None::<gix::bstr::BString>)
            .map_err(|e| Error::Git(format!("gix status 遍历失败: {e}")))?;
        for item in iter {
            item.map_err(|e| Error::Git(format!("gix status 项失败: {e}")))?;
            return Ok(false);
        }
        Ok(true)
    }

    /// 仓库工作树根目录（若是裸仓库则返回 Err，发布需要工作树）。
    pub fn work_dir(&self) -> Result<PathBuf> {
        self.repo
            .workdir()
            .map(|p| p.to_path_buf())
            .ok_or_else(|| Error::Git("仓库没有工作树（裸仓库）".into()))
    }
}

/// bundle 生成模式。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleMode {
    /// 全量 bundle：包含 `tip` 可达的全部提交历史。
    Full { tip: String },
    /// 增量 bundle：以 `base` 为前置条件，只包含 `base..tip` 的新增对象。
    Incremental { base: String, tip: String },
}

/// `git bundle list-heads` 解析出的一个头。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleHead {
    pub oid: String,
    pub name: String,
}

/// 生成的 bundle 信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreatedBundle {
    pub path: PathBuf,
    pub mode: BundleMode,
    pub heads: Vec<BundleHead>,
}

/// bundle 文件验证结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedBundle {
    pub heads: Vec<BundleHead>,
    /// 增量 bundle 的前置提交（全量 bundle 为空）。
    pub prerequisites: Vec<String>,
}

/// 发布用 Git 操作入口：`gix` 读仓库，`git` CLI 处理 bundle 文件。
pub struct GitOps {
    /// `git` CLI 可执行文件名（默认 `git`，可覆盖以测试缺失场景）。
    git_program: String,
}

impl Default for GitOps {
    fn default() -> Self {
        Self {
            git_program: "git".into(),
        }
    }
}

impl GitOps {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_git_program(program: impl Into<String>) -> Self {
        Self {
            git_program: program.into(),
        }
    }

    fn run(&self, args: &[&str], cwd: Option<&Path>) -> Result<std::process::Output> {
        let mut cmd = Command::new(&self.git_program);
        cmd.args(args);
        // 禁止交互、禁止读用户全局配置影响的钩子行为。
        cmd.env("GIT_TERMINAL_PROMPT", "0");
        cmd.env("GIT_CONFIG_NOSYSTEM", "1");
        if let Some(cwd) = cwd {
            cmd.current_dir(cwd);
        }
        cmd.output().map_err(|e| {
            Error::Command {
                command: format!("{} {}", self.git_program, args.join(" ")),
                code: None,
                stderr: format!("无法启动 git 子进程（`git` CLI 是 bundle 生成/校验/解包的明确回退依赖）: {e}"),
            }
        })
    }

    fn run_ok(&self, args: &[&str], cwd: Option<&Path>) -> Result<String> {
        let out = self.run(args, cwd)?;
        if !out.status.success() {
            return Err(Error::Command {
                command: format!("{} {}", self.git_program, args.join(" ")),
                code: out.status.code(),
                stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }

    /// 生成全量或增量 bundle。
    ///
    /// 在一个临时裸仓库里先 `git fetch <source_repo> <tip>`（以及增量时 `<base>`），
    /// 再 `git bundle create` 出 `refs/aisle/publish`。这样不会往用户仓库里写任何临时
    /// ref。若源仓库里已经有 `refs/aisle/publish` 等，也无需关心。
    pub fn create_bundle(
        &self,
        source_repo: &Path,
        out_path: &Path,
        mode: BundleMode,
    ) -> Result<CreatedBundle> {
        let (tip, base) = match &mode {
            BundleMode::Full { tip } => (tip.clone(), None),
            BundleMode::Incremental { base, tip } => (tip.clone(), Some(base.clone())),
        };
        let work = tempfile::tempdir()?;
        let bare = work.path().join("bundle-work.git");
        std::fs::create_dir_all(&bare)?;
        self.run_ok(&["init", "--bare", "-q"], Some(&bare))?;
        self.run_ok(
            &[
                "--git-dir",
                bare.to_str().unwrap(),
                "fetch",
                "--no-tags",
                "--quiet",
                source_repo.to_str().unwrap(),
                &tip,
            ],
            None,
        )?;
        self.run_ok(
            &[
                "--git-dir",
                bare.to_str().unwrap(),
                "update-ref",
                "refs/aisle/publish",
                &tip,
            ],
            None,
        )?;
        let rev_range;
        let spec: &str = if let Some(base) = &base {
            self.run_ok(
                &[
                    "--git-dir",
                    bare.to_str().unwrap(),
                    "update-ref",
                    "refs/aisle/base",
                    base,
                ],
                None,
            )?;
            rev_range = "refs/aisle/base..refs/aisle/publish".to_string();
            &rev_range
        } else {
            "refs/aisle/publish"
        };
        if let Some(parent) = out_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        self.run_ok(
            &[
                "--git-dir",
                bare.to_str().unwrap(),
                "bundle",
                "create",
                "-q",
                out_path.to_str().unwrap(),
                spec,
            ],
            None,
        )?;
        let heads = self.list_heads(out_path)?;
        Ok(CreatedBundle {
            path: out_path.to_path_buf(),
            mode,
            heads,
        })
    }

    /// `git bundle list-heads`。
    pub fn list_heads(&self, bundle: &Path) -> Result<Vec<BundleHead>> {
        let out = self.run_ok(
            &["bundle", "list-heads", bundle.to_str().unwrap()],
            None,
        )?;
        let mut heads = Vec::new();
        for line in out.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Some((oid, name)) = line.split_once(' ') else {
                continue;
            };
            heads.push(BundleHead {
                oid: oid.to_string(),
                name: name.to_string(),
            });
        }
        Ok(heads)
    }

    /// `git bundle verify`。检查对象完整性与前置提交。
    ///
    /// 对增量 bundle，`verify` 需要前置提交存在；传 `repo_with_prereqs` 指定已含前置的
    /// 仓库目录。不传则在空目录里执行，若 bundle 带 prerequisites 会报缺失。
    pub fn verify_bundle(&self, bundle: &Path, repo_with_prereqs: Option<&Path>) -> Result<VerifiedBundle> {
        let args = [
            "bundle",
            "verify",
            bundle.to_str().unwrap(),
        ];
        if let Some(repo) = repo_with_prereqs {
            // 在指定仓库内执行，以便找到前置对象。
            self.run_ok(&args, Some(repo))?;
        } else {
            // 必须在某仓库内执行；用一个空临时仓库，全量 bundle 应通过。
            let work = tempfile::tempdir()?;
            self.run_ok(&["init", "-q"], Some(work.path()))?;
            let out = self.run(&args, Some(work.path()))?;
            if !out.status.success() {
                return Err(Error::Command {
                    command: format!("{}", args.join(" ")),
                    code: out.status.code(),
                    stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
                });
            }
        }
        let heads = self.list_heads(bundle)?;
        let text = self.run_ok(
            &["bundle", "verify", bundle.to_str().unwrap()],
            repo_with_prereqs,
        )
        .unwrap_or_default();
        // 解析 “需要这个引用” / “requires these references” 行后的 OID。
        let prereqs = parse_prerequisites(&text);
        Ok(VerifiedBundle {
            heads,
            prerequisites: prereqs,
        })
    }

    /// 把 bundle 中的指定 commit 检出到 `dest_dir`（干净工作树）。
    ///
    /// 流程：临时仓库 `git fetch <bundle> <head>:refs/aisle/publish`（增量 bundle 需要
    /// `base_repo` 提供前置提交，先用 `git fetch <base_repo> <base_oid>` 拉进来），
    /// 校验 `commit_oid` 是该仓库里的 commit，然后 `git clone` 到 `dest_dir` 并
    /// `checkout --detach <commit_oid>`。
    pub fn extract_bundle_commit(
        &self,
        bundle: &Path,
        dest_dir: &Path,
        commit_oid: &str,
        base_source: Option<&BaseSource>,
    ) -> Result<PathBuf> {
        let work = tempfile::tempdir()?;
        let stage = work.path().join("stage.git");
        std::fs::create_dir_all(&stage)?;
        self.run_ok(&["init", "-q"], Some(&stage))?;

        if let Some(base) = base_source {
            self.run_ok(
                &[
                    "fetch",
                    "--no-tags",
                    "--quiet",
                    base.repo.to_str().unwrap(),
                    &base.commit_oid,
                ],
                Some(&stage),
            )?;
        }

        // 找到 bundle 里可用的头（优先 refs/aisle/publish，否则第一个）。
        let heads = self.list_heads(bundle)?;
        let head = heads
            .iter()
            .find(|h| h.name == "refs/aisle/publish")
            .or_else(|| heads.first())
            .ok_or_else(|| Error::Git("bundle 不包含任何头".into()))?;
        let refspec = format!("{}:refs/aisle/publish", head.name);
        self.run_ok(
            &[
                "fetch",
                "--no-tags",
                "--quiet",
                bundle.to_str().unwrap(),
                &refspec,
            ],
            Some(&stage),
        )?;
        // 确保目标 commit 在对象库里且是 commit。
        let kind = self.run_ok(&["cat-file", "-t", commit_oid], Some(&stage))?;
        if kind.trim() != "commit" {
            return Err(Error::Git(format!(
                "bundle 中 `{commit_oid}` 不是 commit（实际为 `{}`）",
                kind.trim()
            )));
        }
        if dest_dir.exists() {
            std::fs::remove_dir_all(dest_dir)?;
        }
        if let Some(parent) = dest_dir.parent() {
            std::fs::create_dir_all(parent)?;
        }
        self.run_ok(
            &[
                "clone",
                "--no-checkout",
                "--quiet",
                stage.to_str().unwrap(),
                dest_dir.to_str().unwrap(),
            ],
            None,
        )?;
        self.run_ok(
            &["checkout", "--detach", "--quiet", commit_oid],
            Some(dest_dir),
        )?;
        Ok(dest_dir.to_path_buf())
    }
}

/// 增量 bundle 的前置来源：某仓库里已有的 base commit。
pub struct BaseSource {
    pub repo: PathBuf,
    pub commit_oid: String,
}

/// 上游全量 bundle 来源接口（对应向网络中已持有完整历史的发布节点/元数据同步请求全量 bundle）。
///
/// 返回的是 `.gitbundle` 标准文件原始字节。拉取方收到后**不信任上游说法**：必须自己
/// 在空仓库做 `git bundle verify`（确认无 prerequisites）并 checkout 出描述中的
/// `commit_oid` 且核对 HEAD 一致，否则一律拒绝。
#[async_trait]
pub trait UpstreamBundleSource: Send + Sync {
    async fn fetch_full_bundle(&self, app_id: &str, commit_oid: &str) -> crate::Result<Vec<u8>>;
}

/// bundle 拉取（含自动回退）的结果。
#[derive(Debug, Clone)]
pub struct PulledCheckout {
    pub worktree: PathBuf,
    pub commit_oid: String,
    /// 实际用于检出源码的 bundle 文件路径。
    pub used_bundle_path: PathBuf,
    /// 是否因增量 bundle 缺前置而回退使用了上游全量 bundle。
    pub used_fallback: bool,
}

impl GitOps {
    /// 在指定目录（或临时空仓库）执行 `git bundle verify`，返回退出码、stdout、stderr。
    pub fn verify_output(&self, bundle: &Path, repo: Option<&Path>) -> Result<(std::process::ExitStatus, String, String)> {
        let tmp;
        let cwd = match repo {
            Some(p) => p,
            None => {
                tmp = tempfile::tempdir()?;
                self.run_ok(&["init", "-q"], Some(tmp.path()))?;
                tmp.path()
            }
        };
        let out = self.run(
            &["bundle", "verify", bundle.to_str().unwrap()],
            Some(cwd),
        )?;
        Ok((
            out.status,
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        ))
    }
}

/// 拉取 bundle 并在缺前置时自动向上游请求全量 bundle 回退，最终检出 `commit_oid`。
///
/// 决策规则：
/// 1. 先在隔离空仓库跑 `git bundle verify`：若通过（全量 bundle），直接解包并核对 `commit_oid`；
/// 2. 若失败且本地仓库 `local_repo_with_prereqs` 能满足前置（在该仓库里 verify 通过且解包
///    checkout 出的 HEAD 恰为 `commit_oid`），使用本地前置直接解包，不消耗上游全量流量；
/// 3. 仍无法满足（增量缺前置 / 本地前置不匹配）→ 调用 `upstream.fetch_full_bundle` 回退全量；
/// 4. **回退后严格校验**：全量 bundle 必须在空仓库 `git bundle verify` 成功（无任何
///    prerequisites，杜绝上游拿另一个增量包冒充全量），且解包后 commit 存在、checkout
///    后 HEAD == `commit_oid`。任一不满足即清理目标目录并报错。
pub async fn pull_bundle_with_fallback(
    git: &GitOps,
    initial_bundle: &Path,
    dest_dir: &Path,
    commit_oid: &str,
    app_id: &str,
    local_repo_with_prereqs: Option<&Path>,
    upstream: &dyn UpstreamBundleSource,
) -> Result<PulledCheckout> {
    // 1. 全量或本地自足：先在空仓库 verify。
    let (status, _, _) = git.verify_output(initial_bundle, None)?;
    if status.success() {
        let path = checkout_and_verify_head(git, initial_bundle, dest_dir, commit_oid, None)?;
        return Ok(PulledCheckout {
            worktree: path,
            commit_oid: commit_oid.to_string(),
            used_bundle_path: initial_bundle.to_path_buf(),
            used_fallback: false,
        });
    }

    // 2. 增量缺前置：尝试用本地仓库的前置满足（验证前置确实能解出目标 commit）。
    if let Some(local_repo) = local_repo_with_prereqs {
        let (local_status, _, _) = git.verify_output(initial_bundle, Some(local_repo))?;
        if local_status.success() {
            // 找到本地仓库里对应的前置 commit 用于解包时先注入。
            if let Some(base_oid) = first_prereq_oid(git, initial_bundle) {
                if git.run_ok(&["cat-file", "-t", &base_oid], Some(local_repo)).map(|s| s.trim() == "commit").unwrap_or(false) {
                    let base = BaseSource {
                        repo: local_repo.to_path_buf(),
                        commit_oid: base_oid,
                    };
                    if let Ok(path) = checkout_and_verify_head(
                        git,
                        initial_bundle,
                        dest_dir,
                        commit_oid,
                        Some(&base),
                    ) {
                        return Ok(PulledCheckout {
                            worktree: path,
                            commit_oid: commit_oid.to_string(),
                            used_bundle_path: initial_bundle.to_path_buf(),
                            used_fallback: false,
                        });
                    }
                }
            }
        }
    }

    // 3. 回退：向上游请求全量 bundle。
    let full_bytes = upstream.fetch_full_bundle(app_id, commit_oid).await?;
    if full_bytes.is_empty() {
        return Err(Error::Git("上游回退返回了空的全量 bundle".into()));
    }
    let full_path = initial_bundle
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!("full-fallback-{commit_oid}.bundle"));
    std::fs::write(&full_path, &full_bytes)?;

    // 4. 严格验证全量自包含：必须在空仓库 verify 通过（无 prerequisites）。
    let (full_status, _, full_stderr) = git.verify_output(&full_path, None)?;
    if !full_status.success() {
        let _ = std::fs::remove_dir_all(dest_dir);
        return Err(Error::Git(format!(
            "上游回退的全量 bundle 未通过自包含校验（可能伪造了错误前置或仍是增量包）: {}",
            full_stderr.trim()
        )));
    }

    // 解包并核对目标 commit（失败时 checkout_and_verify_head 内部清理 dest_dir）。
    let path = checkout_and_verify_head(git, &full_path, dest_dir, commit_oid, None)?;
    Ok(PulledCheckout {
        worktree: path,
        commit_oid: commit_oid.to_string(),
        used_bundle_path: full_path,
        used_fallback: true,
    })
}

fn checkout_and_verify_head(
    git: &GitOps,
    bundle: &Path,
    dest_dir: &Path,
    commit_oid: &str,
    base: Option<&BaseSource>,
) -> Result<PathBuf> {
    if let Err(e) = git.extract_bundle_commit(bundle, dest_dir, commit_oid, base) {
        let _ = std::fs::remove_dir_all(dest_dir);
        return Err(e);
    }
    let repo = GixRepo::open(dest_dir)?;
    let head = repo.head_commit()?;
    if head != commit_oid {
        let _ = std::fs::remove_dir_all(dest_dir);
        return Err(Error::Git(format!(
            "bundle 检出 HEAD {head} 与期望 commit_oid {commit_oid} 不符，拒绝使用"
        )));
    }
    Ok(dest_dir.to_path_buf())
}

/// 从 `git bundle verify` 输出里提取声明的第一个前置 OID（40 位十六进制）。
///
/// git 的 verify 输出（无论中英文 locale）里，prerequisite 段下面每行都以 40 位 OID
/// 开头；heads 段下面每行是 `OID refname`。全量 bundle 的前置段不存在。
fn first_prereq_oid(git: &GitOps, bundle: &Path) -> Option<String> {
    let tmp = tempfile::tempdir().ok()?;
    git.run_ok(&["init", "-q"], Some(tmp.path())).ok()?;
    let (_, stdout, stderr) = git.verify_output(bundle, Some(tmp.path())).ok()?;
    // 优先 stderr（缺前置时 git 把缺失的 OID 打到 stderr）；格式如 `错误：<oid>` 或裸 `<oid>`。
    for text in [&stderr, &stdout] {
        for line in text.lines() {
            for tok in line.split(|c: char| !c.is_ascii_hexdigit()) {
                if tok.len() == 40 && tok.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Some(tok.to_string());
                }
            }
        }
    }
    None
}


fn parse_prerequisites(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut take_next = false;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if take_next {
            if is_oid_line(line) {
                out.push(line.to_string());
            }
            take_next = false;
            continue;
        }
        // git 的英文/中文输出：“requires these references:” / “需要这些引用” / “这个捆绑包需要这个引用”。
        if line.ends_with(':') || line.ends_with('：') || line.contains("requires these") {
            take_next = true;
        }
    }
    out
}

fn is_oid_line(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}
