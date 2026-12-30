//! `gix` 0.91 的 Git bundle 能力矩阵实测。
//!
//! 验证 ADR 0008 的如实边界：
//! - `gix` 支持：仓库打开、commit 解析、祖先判定、工作树干净检查；
//! - `gix` 不认 `.gitbundle` 文件（`gix::open(bundle)` 失败）；
//! - 标准 `git` CLI 支持：全量/增量 bundle 生成、verify、list-heads、fetch/clone 检出。
//!
//! 这套断言固定了“凡 gix 实测支持走 gix，未覆盖的 bundle 文件封装/校验/解包回退
//! git CLI，绝不自写 bundle 格式”的实现选择。

use std::path::PathBuf;
use std::process::Command;

use aisle_publish::git::{backend_for, Backend, BundleMode, GitOps, GixRepo, BUNDLE_CAPABILITY_MATRIX};

fn git(dir: &std::path::Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .expect("git 可用（本 crate 的明确回退依赖）");
    assert!(
        out.status.success(),
        "git {:?} 失败: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

/// 建一个有两枚提交的临时仓库，返回 (目录, c1, c2)。
fn init_repo() -> (tempfile::TempDir, PathBuf, String, String) {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("src");
    std::fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["config", "user.email", "test@aisle.local"]);
    git(&repo, &["config", "user.name", "aisle-test"]);
    std::fs::write(repo.join("a.txt"), "one\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "c1"]);
    let c1 = git(&repo, &["rev-parse", "HEAD"]).trim().to_string();
    std::fs::write(repo.join("b.txt"), "two\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "c2"]);
    let c2 = git(&repo, &["rev-parse", "HEAD"]).trim().to_string();
    (dir, repo, c1, c2)
}

#[test]
fn matrix_declares_git_cli_for_bundle_format_ops() {
    // 矩阵必须显式声明：bundle 文件格式相关的 4 个操作全部回退 git CLI。
    assert_eq!(backend_for("bundle-create-full"), Backend::GitCli);
    assert_eq!(backend_for("bundle-create-incremental"), Backend::GitCli);
    assert_eq!(backend_for("bundle-verify"), Backend::GitCli);
    assert_eq!(backend_for("bundle-fetch"), Backend::GitCli);
    // 而仓库读取类操作全部用 gix。
    assert_eq!(backend_for("open-repository"), Backend::Gix);
    assert_eq!(backend_for("resolve-commit"), Backend::Gix);
    assert_eq!(backend_for("is-ancestor"), Backend::Gix);
    assert_eq!(backend_for("worktree-clean"), Backend::Gix);
    assert_eq!(BUNDLE_CAPABILITY_MATRIX.len(), 9, "每个登记的能力都必须有实测理由");
}

#[test]
fn gix_reads_repository_commit_and_ancestry() {
    let (_dir, repo, c1, c2) = init_repo();
    let gix_repo = GixRepo::open(&repo).unwrap();
    assert_eq!(gix_repo.resolve_commit("HEAD").unwrap(), c2);
    assert_eq!(gix_repo.resolve_commit("HEAD~1").unwrap(), c1);
    assert_eq!(gix_repo.head_commit().unwrap(), c2);
    assert!(gix_repo.has_commit(&c1).unwrap());
    assert!(gix_repo.is_ancestor(&c1, &c2).unwrap());
    assert!(!gix_repo.is_ancestor(&c2, &c1).unwrap());
    // 工作树干净；加一个 untracked 文件立刻变脏（untracked 也算脏）。
    assert!(gix_repo.worktree_is_clean().unwrap());
    std::fs::write(repo.join("untracked.txt"), "x").unwrap();
    assert!(!gix_repo.worktree_is_clean().unwrap());
}

#[test]
fn gix_does_not_understand_git_bundle_file() {
    let (dir, repo, _c1, c2) = init_repo();
    let bundle = dir.path().join("full.bundle");
    let ops = GitOps::new();
    ops.create_bundle(&repo, &bundle, BundleMode::Full { tip: c2.clone() })
        .unwrap();
    // gix 0.91 无 bundle 文件读取能力：直接 open 必然失败。
    let err = match gix::open(&bundle) {
        Ok(_) => panic!("gix 不应能直接打开 .gitbundle（否则更新能力矩阵）"),
        Err(e) => e,
    };
    assert!(
        !err.to_string().is_empty(),
        "gix 拒绍 bundle 文件的原因需要可读"
    );
    // 回退的 git CLI 能处理它。
    let out = Command::new("git")
        .args(["bundle", "list-heads", bundle.to_str().unwrap()])
        .current_dir(&repo)
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains(&c2), "list-heads 应包含 tip OID: {text}");
}

#[test]
fn full_and_incremental_bundles_create_verify_and_extract() {
    let (dir, repo, c1, c2) = init_repo();
    let ops = GitOps::new();

    // 1. 全量 bundle。
    let full = dir.path().join("full.bundle");
    let created = ops
        .create_bundle(&repo, &full, BundleMode::Full { tip: c2.clone() })
        .unwrap();
    assert_eq!(created.heads.len(), 1);
    assert_eq!(created.heads[0].oid, c2);
    let verified = ops.verify_bundle(&full, None).unwrap();
    assert!(verified.prerequisites.is_empty(), "全量 bundle 不带前置");
    assert!(verified.heads.iter().any(|h| h.oid == c2));

    // 从全量 bundle 检出到干净工作目录（gix 读，git CLI 解包）。
    let out_full = dir.path().join("checkout-full");
    ops.extract_bundle_commit(&full, &out_full, &c2, None)
        .unwrap();
    let checked = GixRepo::open(&out_full).unwrap();
    assert_eq!(checked.head_commit().unwrap(), c2);
    assert!(checked.has_commit(&c1).unwrap(), "全量 bundle 应包含完整历史");
    assert!(checked.worktree_is_clean().unwrap());
    assert_eq!(std::fs::read_to_string(out_full.join("b.txt")).unwrap(), "two\n");

    // 2. 增量 bundle：以 c1 为前置。
    let inc = dir.path().join("inc.bundle");
    ops.create_bundle(
        &repo,
        &inc,
        BundleMode::Incremental {
            base: c1.clone(),
            tip: c2.clone(),
        },
    )
    .unwrap();
    // verify 需要前置提交存在：在源仓库里校验，且必须解析出前置 c1。
    let verified_inc = ops.verify_bundle(&inc, Some(&repo)).unwrap();
    assert!(
        verified_inc.prerequisites.iter().any(|p| p == &c1),
        "增量 bundle 必须声明前置 {c1}: {:?}",
        verified_inc.prerequisites
    );
    // 在空仓库里校验增量 bundle 必定失败（缺前置）——明确回退行为。
    assert!(ops.verify_bundle(&inc, None).is_err());

    // 检出增量 bundle：先注入前置 c1，再解包。
    let out_inc = dir.path().join("checkout-inc");
    let base = aisle_publish::git::BaseSource {
        repo: repo.clone(),
        commit_oid: c1.clone(),
    };
    ops.extract_bundle_commit(&inc, &out_inc, &c2, Some(&base))
        .unwrap();
    let checked_inc = GixRepo::open(&out_inc).unwrap();
    assert_eq!(checked_inc.head_commit().unwrap(), c2);
    assert!(checked_inc.has_commit(&c1).unwrap());
    assert_eq!(std::fs::read_to_string(out_inc.join("b.txt")).unwrap(), "two\n");
}
