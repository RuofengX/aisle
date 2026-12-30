//! 增量 bundle 缺 prerequisites 时自动向上游请求全量 bundle 回退测试。
//!
//! 验证：
//! 1. 本地无前置时增量 bundle 无法解包，回退全量后成功 checkout 目标 `commit_oid`；
//! 2. 本地已有前置仓库时不触发上游回退（节省流量）；
//! 3. 伪造/错误前置或投毒上游响应一律被拒且不留下可执行工作树。

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
mod common;

use aisle_publish::git::{
    pull_bundle_with_fallback, BundleMode, GitOps, GixRepo, UpstreamBundleSource,
};

struct MockUpstream {
    response: std::result::Result<Vec<u8>, String>,
    calls: Mutex<Vec<(String, String)>>,
}

impl MockUpstream {
    fn with_bytes(bytes: Vec<u8>) -> Arc<Self> {
        Arc::new(Self {
            response: Ok(bytes),
            calls: Mutex::new(Vec::new()),
        })
    }
    fn with_error(msg: &str) -> Arc<Self> {
        Arc::new(Self {
            response: Err(msg.into()),
            calls: Mutex::new(Vec::new()),
        })
    }
}

#[async_trait]
impl UpstreamBundleSource for MockUpstream {
    async fn fetch_full_bundle(&self, app_id: &str, commit_oid: &str) -> aisle_publish::Result<Vec<u8>> {
        self.calls.lock().unwrap().push((app_id.to_string(), commit_oid.to_string()));
        self.response
            .clone()
            .map_err(aisle_publish::Error::Git)
    }
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .output()
        .unwrap();
    assert!(out.status.success(), "git {:?}: {}", args, String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).to_string()
}

struct RepoFixture {
    _dir: tempfile::TempDir,
    repo: PathBuf,
    c1: String,
    c2: String,
    c3: String,
    inc_bundle: PathBuf,
    full_c3_bundle: PathBuf,
    full_c1_bundle: PathBuf,
}

fn fixture() -> RepoFixture {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path().join("src");
    std::fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["config", "user.email", "t@aisle.local"]);
    git(&repo, &["config", "user.name", "t"]);
    std::fs::write(repo.join("a.txt"), "v1\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "c1"]);
    let c1 = git(&repo, &["rev-parse", "HEAD"]).trim().to_string();

    std::fs::write(repo.join("a.txt"), "v2\n").unwrap();
    git(&repo, &["commit", "-qam", "c2"]);
    let c2 = git(&repo, &["rev-parse", "HEAD"]).trim().to_string();

    std::fs::write(repo.join("b.txt"), "v3\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "c3"]);
    let c3 = git(&repo, &["rev-parse", "HEAD"]).trim().to_string();

    let ops = GitOps::new();
    let inc_bundle = dir.path().join("inc-c2-c3.bundle");
    ops.create_bundle(
        &repo,
        &inc_bundle,
        BundleMode::Incremental {
            base: c2.clone(),
            tip: c3.clone(),
        },
    )
    .unwrap();
    let full_c3_bundle = dir.path().join("full-c3.bundle");
    ops.create_bundle(
        &repo,
        &full_c3_bundle,
        BundleMode::Full { tip: c3.clone() },
    )
    .unwrap();
    let full_c1_bundle = dir.path().join("full-c1.bundle");
    ops.create_bundle(
        &repo,
        &full_c1_bundle,
        BundleMode::Full { tip: c1.clone() },
    )
    .unwrap();

    RepoFixture {
        _dir: dir,
        repo,
        c1,
        c2,
        c3,
        inc_bundle,
        full_c3_bundle,
        full_c1_bundle,
    }
}

#[tokio::test]
async fn missing_prereq_falls_back_to_full_and_local_prereq_avoids_fallback() {
    let fx = fixture();
    let git_ops = GitOps::new();
    let dest = fx._dir.path().join("receiver-checkout");

    // 前置确认：不提供前置仓库时，增量 bundle 在空仓库 verify 失败、直接解包失败。
    assert!(git_ops.verify_bundle(&fx.inc_bundle, None).is_err());
    assert!(git_ops
        .extract_bundle_commit(&fx.inc_bundle, &dest, &fx.c3, None)
        .is_err());

    // 1. 无本地前置 + 上游提供正确全量 bundle：自动回退成功。
    let upstream = MockUpstream::with_bytes(std::fs::read(&fx.full_c3_bundle).unwrap());
    let pulled = pull_bundle_with_fallback(
        &git_ops,
        &fx.inc_bundle,
        &dest,
        &fx.c3,
        "team.app",
        None,
        upstream.as_ref(),
    )
    .await
    .expect("缺前置回退全量应成功");
    assert!(pulled.used_fallback, "确实走了全量回退");
    assert_eq!(pulled.commit_oid, fx.c3);
    let repo = GixRepo::open(&pulled.worktree).unwrap();
    assert_eq!(repo.head_commit().unwrap(), fx.c3);
    assert!(repo.has_commit(&fx.c1).unwrap(), "全量包应包含完整历史 c1");
    assert!(repo.has_commit(&fx.c2).unwrap(), "全量包应包含完整历史 c2");
    assert!(repo.worktree_is_clean().unwrap());
    assert_eq!(std::fs::read_to_string(dest.join("a.txt")).unwrap(), "v2\n");
    assert_eq!(std::fs::read_to_string(dest.join("b.txt")).unwrap(), "v3\n");
    {
        let calls = upstream.calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0], ("team.app".to_string(), fx.c3.clone()));
    }

    // 2. 本地已有含前置的仓库（git fetch 过 c2 所在历史）：用本地前置解增量，不请求上游。
    let local_base_repo = fx._dir.path().join("local-with-base");
    Command::new("git")
        .args(["clone", "--no-checkout", "-q"])
        .arg(&fx.repo)
        .arg(&local_base_repo)
        .status()
        .unwrap();
    // 截断到 c2（不含 c3 即可模拟只有 c2 前置；由于 clone 了全部，HEAD 不重要，bundle 自带增量）。
    git(&local_base_repo, &["checkout", "--detach", "-q", &fx.c2]);
    let dest_local = fx._dir.path().join("receiver-local-base");
    let upstream2 = MockUpstream::with_bytes(std::fs::read(&fx.full_c3_bundle).unwrap());
    let pulled_local = pull_bundle_with_fallback(
        &git_ops,
        &fx.inc_bundle,
        &dest_local,
        &fx.c3,
        "team.app",
        Some(&local_base_repo),
        upstream2.as_ref(),
    )
    .await
    .unwrap();
    assert!(!pulled_local.used_fallback, "本地前置满足时不应回退全量");
    assert_eq!(upstream2.calls.lock().unwrap().len(), 0);
    assert_eq!(GixRepo::open(&dest_local).unwrap().head_commit().unwrap(), fx.c3);
}

#[tokio::test]
async fn forged_wrong_prerequisite_or_poisoned_full_bundle_is_rejected() {
    let fx = fixture();
    let git_ops = GitOps::new();

    // 场景 A：上游拿增量 bundle 冒充「全量」返回（仍声明前置 prerequisites）→ 拒绝。
    let fake_full_up = MockUpstream::with_bytes(std::fs::read(&fx.inc_bundle).unwrap());
    let dest_a = fx._dir.path().join("dest-a");
    let err = pull_bundle_with_fallback(
        &git_ops,
        &fx.inc_bundle,
        &dest_a,
        &fx.c3,
        "team.app",
        None,
        fake_full_up.as_ref(),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("自包含") || err.to_string().contains("前置"), "{err}");
    assert!(!dest_a.exists(), "被拒后不能留下工作树目录");

    // 场景 B：上游返回一个不含目标 commit 的合法全量 bundle（错误/伪造响应）→ 拒绝。
    let wrong_commit_up = MockUpstream::with_bytes(std::fs::read(&fx.full_c1_bundle).unwrap());
    let dest_b = fx._dir.path().join("dest-b");
    let err = pull_bundle_with_fallback(
        &git_ops,
        &fx.inc_bundle,
        &dest_b,
        &fx.c3,
        "team.app",
        None,
        wrong_commit_up.as_ref(),
    )
    .await
    .unwrap_err();
    assert!(!dest_b.exists(), "目标 commit 不存在被拒后不能留下目录: {err}");

    // 场景 C：上游返回被篡改字节的全量 bundle（pack 损坏）→ verify 失败拒绝。
    let mut tampered = std::fs::read(&fx.full_c3_bundle).unwrap();
    let idx = tampered.len() - 30;
    tampered[idx] ^= 0x55;
    let tampered_up = MockUpstream::with_bytes(tampered);
    let dest_c = fx._dir.path().join("dest-c");
    assert!(pull_bundle_with_fallback(
        &git_ops,
        &fx.inc_bundle,
        &dest_c,
        &fx.c3,
        "team.app",
        None,
        tampered_up.as_ref(),
    )
    .await
    .is_err());
    assert!(!dest_c.exists());

    // 场景 D：伪造本地前置已满足（传一个不含 c2 的仓库作 local_repo）+ 上游返回带不同前置的增量包
    // （用 c1..c3 的前置构造一个前置不是 c2 的 bundle，冒充回退结果）：仍被拒。
    let inc_from_c1 = fx._dir.path().join("inc-c1-c3.bundle");
    git_ops
        .create_bundle(
            &fx.repo,
            &inc_from_c1,
            BundleMode::Incremental {
                base: fx.c1.clone(),
                tip: fx.c3.clone(),
            },
        )
        .unwrap();
    // 本地仓库只有一个全新无关 commit，完全不包含 bundle 需要的 c2 前置。
    let wrong_local_repo = fx._dir.path().join("wrong-local");
    std::fs::create_dir_all(&wrong_local_repo).unwrap();
    git(&wrong_local_repo, &["init", "-q"]);
    git(&wrong_local_repo, &["config", "user.email", "x@y.z"]);
    git(&wrong_local_repo, &["config", "user.name", "x"]);
    std::fs::write(wrong_local_repo.join("x"), "x").unwrap();
    git(&wrong_local_repo, &["add", "."]);
    git(&wrong_local_repo, &["commit", "-qm", "unrelated"]);

    // D1: 上游返回另一个仍带前置的增量包（c1 作为前置而非原 c2），当作全量回包 → 空仓库 verify 必失败拒绝。
    let other_prereq_up = MockUpstream::with_bytes(std::fs::read(&inc_from_c1).unwrap());
    let dest_d1 = fx._dir.path().join("dest-d1");
    assert!(pull_bundle_with_fallback(
        &git_ops,
        &fx.inc_bundle,
        &dest_d1,
        &fx.c3,
        "team.app",
        Some(&wrong_local_repo), // 伪造本地有前置，实际不含
        other_prereq_up.as_ref(),
    )
    .await
    .is_err());
    assert!(!dest_d1.exists());

    // D2: 上游直接报错不可用 → 整体报错，不返回未验证的工作树。
    let down_up = MockUpstream::with_error("上游节点离线");
    assert!(pull_bundle_with_fallback(
        &git_ops,
        &fx.inc_bundle,
        &fx._dir.path().join("dest-d2"),
        &fx.c3,
        "team.app",
        Some(&wrong_local_repo),
        down_up.as_ref(),
    )
    .await
    .is_err());
    assert!(!fx._dir.path().join("dest-d2").exists());
}

/// 端到端：`Receiver` 用 `receive_with_bundle_fallback` 在本地无前置时通过上游全量
/// bundle 回退检出增量发布的目标 commit 并完成真实沙箱构建。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receiver_end_to_end_uses_upstream_full_bundle_fallback() {
    use aisle_publish::blob::LocalBlobStore;
    use aisle_publish::publisher::{publish, Receiver};
    use aisle_publish::sandbox::{cancel_pair, LocalProcessSandbox, SandboxSpec};
    use aisle_publish::signing::MinisignKeyPairSigner;

    let (work, repo, _c1, _c2) = common::git_repo_with_fixture();
    let blobs = LocalBlobStore::new(work.path().join("blobs")).unwrap();
    let signer = MinisignKeyPairSigner::generate_ephemeral().unwrap();
    let history = common::ReleaseHistory::new();
    let pub_work = work.path().join("pub");

    // 先发全量 1.0.0（c2），再新建 commit c3 发增量 1.1.0（前置为 HEAD~1 即 c2）。
    let req1 = common::request(&pub_work, &repo, "1.0.0", 1, None);
    publish(&req1, &blobs, &signer, &history, None).await.unwrap();

    std::fs::write(repo.join("v2-marker.txt"), "delta content\n").unwrap();
    common::git(&repo, &["add", "."]);
    common::git(&repo, &["commit", "-qm", "c3"]);
    let parent_oid = common::git(&repo, &["rev-parse", "HEAD~1"]).trim().to_string();
    let inc_req = common::request(&pub_work, &repo, "1.1.0", 2, Some(parent_oid.clone()));
    let inc_env = publish(&inc_req, &blobs, &signer, &history, None).await.unwrap();

    // 上游提供目标 commit 的合法全量 bundle；接收方本地无 base_source 前置。
    let full_path = work.path().join("full-for-upstream.bundle");
    GitOps::new()
        .create_bundle(&repo, &full_path, BundleMode::Full { tip: inc_env.descriptor.commit_oid.clone() })
        .unwrap();
    struct StaticFullUp(Vec<u8>);
    #[async_trait]
    impl UpstreamBundleSource for StaticFullUp {
        async fn fetch_full_bundle(&self, _app: &str, _commit: &str) -> aisle_publish::Result<Vec<u8>> {
            Ok(self.0.clone())
        }
    }

    let policy = common::TrustList(vec![signer.public_key()]);
    let sandbox = LocalProcessSandbox::new();
    let receive_root = work.path().join("recv");
    let receiver = Receiver {
        blobs: &blobs,
        policy: &policy,
        sandbox: &sandbox,
        revision_root: work.path().join("revisions"),
        work_root: receive_root.clone(),
        node_labels: Default::default(),
        base_source: None, // 明确无本地前置，必须走上游全量回退
    };
    let svc = inc_req.compose.services.get("api").unwrap().clone();
    let (cancel, _h) = cancel_pair();
    let mut spec = SandboxSpec::build_default(&receive_root);
    spec.timeout = std::time::Duration::from_secs(240);
    let up = StaticFullUp(std::fs::read(&full_path).unwrap());
    let received = receiver
        .receive_with_bundle_fallback(&inc_env.signed, &svc, spec, None, &cancel, &up)
        .await
        .expect("无本地前置时 Receiver 通过上游全量回退完成离线构建");
    assert!(received.installed.binary_path.exists());
    assert!(received.worktree.join("v2-marker.txt").exists(), "检出的源码确实来自增量发布的新 commit");
}
