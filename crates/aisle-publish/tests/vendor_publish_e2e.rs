//! vendor=true 全链路端到端：cargo vendor 打包 → blob → 描述哈希 → 沙箱离线 --frozen 构建。

mod common;
use common::*;
use std::process::Command;
use aisle_publish::blob::LocalBlobStore;
use aisle_publish::publisher::{publish, Receiver};
use aisle_publish::sandbox::{cancel_pair, LocalProcessSandbox};
use aisle_publish::signing::MinisignKeyPairSigner;
use aisle_publish::descriptor::ReleaseHistory;

/// 验证 vendor=true 时：发布端生成 vendor blob 并写入 `vendor_blob_hash`，
/// 接收端拉取并校验 BLAKE3，解入沙箱工作树后用 `--frozen` 完全离线构建成功。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn end_to_end_vendor_blob_offline_frozen_build() {
    let (work, repo, _c1, _c2) = git_repo_with_fixture();
    // 在仓库里加一个真实依赖，提交。
    let mut cargo_toml = std::fs::read_to_string(repo.join("Cargo.toml")).unwrap();
    cargo_toml.push_str("libc = \"=0.2.192\"\n");
    std::fs::write(repo.join("Cargo.toml"), cargo_toml).unwrap();
    let st = Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(&repo)
        .status()
        .unwrap();
    assert!(st.success());
    git(&repo, &["add", "Cargo.toml", "Cargo.lock"]);
    git(&repo, &["commit", "-qm", "add-libc"]);

    let blobs = LocalBlobStore::new(work.path().join("blobs")).unwrap();
    let signer = MinisignKeyPairSigner::generate_ephemeral().unwrap();
    let history = ReleaseHistory::new();
    let pub_work = work.path().join("pub-vendor");
    let mut req = request(&pub_work, &repo, "1.0.0", 1, None);
    req.vendor = true;

    let env = publish(&req, &blobs, &signer, &history, None)
        .await
        .expect("带 vendor 的发布应成功");
    let vendor_hash = env
        .descriptor
        .vendor_blob_hash
        .as_ref()
        .expect("vendor_blob_hash 必须写入发布描述");
    assert_eq!(vendor_hash.len(), 64);
    assert!(env.vendor_archive.as_ref().unwrap().exists());

    // 接收端用新独立工作目录（模拟全新节点），通过 Receiver 完成 --frozen 离线构建。
    let policy = TrustList(vec![signer.public_key()]);
    let sandbox = LocalProcessSandbox::new();
    let receiver = Receiver {
        blobs: &blobs,
        policy: &policy,
        sandbox: &sandbox,
        revision_root: work.path().join("revisions-vendor"),
        work_root: work.path().join("recv-vendor"),
        node_labels: Default::default(),
        base_source: None,
    };
    let svc = req.compose.services.get("api").unwrap().clone();
    let (cancel, _h) = cancel_pair();
    let spec = sandbox_spec(&work.path().join("recv-vendor"));
    let received = receiver
        .receive(&env.signed, &svc, spec, None, &cancel)
        .await
        .expect("带 vendor 的接收端应离线构建成功");
    assert_eq!(received.descriptor.vendor_blob_hash, Some(vendor_hash.clone()));
    assert!(received.worktree.join(".cargo/config.toml").exists());
    assert!(received.worktree.join("vendor/libc").is_dir());
    assert!(received.installed.binary_path.exists());
}
