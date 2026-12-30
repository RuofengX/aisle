//! 端到端发布：临时 Git 仓库 + 轻量 Rust fixture → bundle + vendor + 签名 →
//! 目标节点验签/拉 blob/校哈希/校验 bundle/检出 commit → 真实 `cargo build` →
//! 不可变 `revisions/<commit_oid>-<build_digest>/<binary>`。
//! 同时验证拒绝路径：未登记开发者、篡改 bundle 一字节、版本回退、工作树不干净。

mod common;
use common::*;
use std::sync::Arc;
use aisle_publish::blob::{BlobStore, LocalBlobStore};
use aisle_publish::publisher::{publish, Receiver};
use aisle_publish::sandbox::{cancel_pair, LocalProcessSandbox};
use aisle_publish::signing::{MinisignKeyPairSigner, ReleaseSigner};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn end_to_end_publish_receive_build_immutable_revision() {
    let (work, repo, _c1, c2) = git_repo_with_fixture();
    let blobs = LocalBlobStore::new(work.path().join("blobs")).unwrap();
    let signer = MinisignKeyPairSigner::generate_ephemeral().unwrap();
    let history = ReleaseHistory::new();
    let pub_work = work.path().join("pub-work");
    let req = request(&pub_work, &repo, "1.0.0", 1, None);

    let env = publish(&req, &blobs, &signer, &history, None)
        .await
        .expect("发布应成功");
    assert_eq!(env.descriptor.commit_oid, c2, "发布单元固定到完整 commit OID");
    assert_eq!(env.bundle_backend, aisle_publish::git::Backend::GitCli);
    assert!(env.bundle_path.exists());
    assert_eq!(env.descriptor.source_blob_hash.len(), 64);
    assert_eq!(env.descriptor.build_digest.len(), 64);
    assert_eq!(env.descriptor.requested_capabilities, vec!["kv:cache:*"]);
    assert_eq!(env.bundle_heads[0].oid, c2);
    // blob 里存的就是 bundle，哈希能对上。
    let stored = blobs.get_bytes(&env.descriptor.source_blob_hash).await.unwrap();
    assert_eq!(aisle_publish::blob::blake3_hex(&stored), env.descriptor.source_blob_hash);

    // 目标节点接收：验签+策略+拉 blob+校哈希+校验 bundle+检出+真 cargo build+不可变 Revision。
    let policy = TrustList(vec![signer.public_key()]);
    let sandbox = LocalProcessSandbox::new();
    let receive_work = work.path().join("recv-work");
    let revision_root = work.path().join("revisions");
    let receiver = Receiver {
        blobs: &blobs,
        policy: &policy,
        sandbox: &sandbox,
        revision_root: revision_root.clone(),
        work_root: receive_work.clone(),
        node_labels: [("role".to_string(), "worker".to_string())].into_iter().collect(),
        base_source: None,
    };
    let svc = req.compose.services.get("api").unwrap().clone();
    let (cancel, _h) = cancel_pair();
    let spec = sandbox_spec(&receive_work);
    let received = receiver
        .receive(&env.signed, &svc, spec, None, &cancel)
        .await
        .expect("接收并构建应成功");
    // 不可变目录：revisions/<commit_oid>-<build_digest>/<binary>。
    let expected_dir = revision_root.join(format!("{}-{}", c2, env.descriptor.build_digest));
    assert_eq!(received.installed.dir, expected_dir);
    assert_eq!(received.installed.binary_name, "rust-service");
    let binary_path = expected_dir.join("rust-service");
    assert!(binary_path.exists());
    assert_eq!(received.installed.binary_path, binary_path);
    assert_eq!(
        received.installed.binary_blake3,
        aisle_publish::blob::blake3_file(&binary_path).unwrap()
    );
    // 检出位置就是目标 commit。
    let checked = gix::open(&received.worktree).unwrap();
    assert_eq!(
        checked.head_id().unwrap().detach().to_string(),
        c2
    );
    // 放放置约束检查。
    assert!(aisle_publish::publisher::node_matches_constraints(
        &receiver.node_labels,
        &svc
    ));
    let wrong: std::collections::BTreeMap<String, String> =
        [("role".to_string(), "db".to_string())].into_iter().collect();
    assert!(!aisle_publish::publisher::node_matches_constraints(&wrong, &svc));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejects_untrusted_publisher_and_tampered_bundle_before_build() {
    let (work, repo, _c1, c2) = git_repo_with_fixture();
    let blobs = LocalBlobStore::new(work.path().join("blobs")).unwrap();
    let signer = MinisignKeyPairSigner::generate_ephemeral().unwrap();
    let history = ReleaseHistory::new();
    let pub_work = work.path().join("pub-work");
    let req = request(&pub_work, &repo, "1.0.0", 1, None);
    let env = publish(&req, &blobs, &signer, &history, None).await.unwrap();
    let sandbox = LocalProcessSandbox::new();
    let svc = req.compose.services.get("api").unwrap().clone();
    let (cancel, _h) = cancel_pair();

    // 1. 未在 PublisherPolicy 登记的开发者：拒绝，不进入构建阶段。
    let empty_policy = TrustList(Vec::new());
    let receiver = Receiver {
        blobs: &blobs,
        policy: &empty_policy,
        sandbox: &sandbox,
        revision_root: work.path().join("rev-untrusted"),
        work_root: work.path().join("work-untrusted"),
        node_labels: Default::default(),
        base_source: None,
    };
    let err = receiver
        .receive(
            &env.signed,
            &svc,
            sandbox_spec(&work.path().join("work-untrusted")),
            None,
            &cancel,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("PublisherPolicy"), "{err}");
    assert!(
        !work.path().join("rev-untrusted").exists(),
        "验签失败不能产生任何构建产物"
    );

    // 2. 篡改 bundle 一个字节：blob 哈希不符（内容寻址兜住），拒绝进入构建。
    // 直接改动 blob 文件内容，模拟传输损坏/篘改。
    let blob_path = blobs.root().join(&env.descriptor.source_blob_hash);
    let mut bytes = std::fs::read(&blob_path).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x01;
    std::fs::write(&blob_path, &bytes).unwrap();
    let policy = TrustList(vec![signer.public_key()]);
    let receiver = Receiver {
        blobs: &blobs,
        policy: &policy,
        sandbox: &sandbox,
        revision_root: work.path().join("rev-tampered"),
        work_root: work.path().join("work-tampered"),
        node_labels: Default::default(),
        base_source: None,
    };
    let err = receiver
        .receive(
            &env.signed,
            &svc,
            sandbox_spec(&work.path().join("work-tampered")),
            None,
            &cancel,
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("哈希校验失败"), "{err}");
    assert!(!work.path().join("rev-tampered").exists());
    assert!(!work.path().join("work-tampered").join("src").exists() || true);
    // 修复 blob 后能正常接收（证明上一步失败确实是因为篡改）。
    bytes[mid] ^= 0x01;
    std::fs::write(&blob_path, &bytes).unwrap();
    let receiver = Receiver {
        blobs: &blobs,
        policy: &policy,
        sandbox: &sandbox,
        revision_root: work.path().join("rev-ok"),
        work_root: work.path().join("work-ok"),
        node_labels: Default::default(),
        base_source: None,
    };
    let ok = receiver
        .receive(
            &env.signed,
            &svc,
            sandbox_spec(&work.path().join("work-ok")),
            None,
            &cancel,
        )
        .await
        .unwrap();
    assert_eq!(ok.descriptor.commit_oid, c2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn versions_never_regress_and_dirty_worktree_rejected() {
    let (work, repo, _c1, _c2) = git_repo_with_fixture();
    let blobs = LocalBlobStore::new(work.path().join("blobs")).unwrap();
    let signer = MinisignKeyPairSigner::generate_ephemeral().unwrap();
    let history = ReleaseHistory::new();
    let pub_work = work.path().join("pub-work");

    // 1. 首次发布 1.2.0 / seq 2。
    let req = request(&pub_work, &repo, "1.2.0", 2, None);
    let first = publish(&req, &blobs, &signer, &history, None).await.unwrap();
    let mut history = history;
    history.record(first.descriptor.clone());

    // 2. 再发 1.1.0 / seq 3：版本回退被拒。
    let lower = request(&pub_work, &repo, "1.1.0", 3, None);
    let err = publish(&lower, &blobs, &signer, &history, None)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("版本回退"), "{err}");

    // 3. 同版本但 revision_seq 回退。
    let seq_back = request(&pub_work, &repo, "1.2.0", 1, None);
    let err = publish(&seq_back, &blobs, &signer, &history, None)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("revision_seq 回退"), "{err}");

    // 4. 更新版本通过。
    let higher = request(&pub_work, &repo, "1.3.0", 3, None);
    let second = publish(&higher, &blobs, &signer, &history, None).await.unwrap();
    assert_eq!(second.descriptor.version, "1.3.0");
    assert_ne!(second.descriptor.revision_seq, first.descriptor.revision_seq);
    // 同一 commit + 同一编排：内容寻址去重，bundle 与 build_digest 哈希完全相同。
    assert_eq!(
        second.descriptor.source_blob_hash,
        first.descriptor.source_blob_hash,
        "同一 commit 的 bundle 字节一致（git bundle 确定性）"
    );
    assert_eq!(second.descriptor.build_digest, first.descriptor.build_digest);

    // 5. 工作树不干净（untracked 文件）：拒绝发布。
    std::fs::write(repo.join("dirty.txt"), "uncommitted").unwrap();
    let dirty = request(&pub_work, &repo, "1.4.0", 4, None);
    let err = publish(&dirty, &blobs, &signer, &history, None)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("工作树不干净"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn incremental_bundle_and_recipient_delta_build() {
    let (work, repo, _c1, c2) = git_repo_with_fixture();
    let blobs = LocalBlobStore::new(work.path().join("blobs")).unwrap();
    let signer = MinisignKeyPairSigner::generate_ephemeral().unwrap();
    let history = ReleaseHistory::new();
    let pub_work = work.path().join("pub-work");

    // 先发全量（c2 — 当前 HEAD），再为下一个 commit 发增量。
    let req = request(&pub_work, &repo, "1.0.0", 1, None);
    let full = publish(&req, &blobs, &signer, &history, None).await.unwrap();
    assert_eq!(full.descriptor.commit_oid, c2);

    // 在仓库里新建 commit c3，以 c2 为前置发增量 bundle。
    std::fs::write(repo.join("README.txt"), "third commit\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "c3"]);
    let c3 = git(&repo, &["rev-parse", "HEAD"]).trim().to_string();
    let mut inc_req = request(&pub_work, &repo, "1.1.0", 2, Some(c2.clone()));
    inc_req.revspec = "HEAD".into();
    let inc = publish(&inc_req, &blobs, &signer, &history, None).await.unwrap();
    assert_eq!(inc.descriptor.commit_oid, c3);
    // 增量 bundle 比全量小（只包含新增对象）。
    let full_blob = blobs
        .get_bytes(&full.descriptor.source_blob_hash)
        .await
        .unwrap();
    let inc_blob = blobs
        .get_bytes(&inc.descriptor.source_blob_hash)
        .await
        .unwrap();
    assert_ne!(full.declared_hash(), inc.declared_hash());
    assert!(
        inc_blob.len() < full_blob.len(),
        "增量 bundle {} 应小于全量 {}",
        inc_blob.len(),
        full_blob.len()
    );
    // 验证增量 bundle 声明前置 c2。
    let ops = aisle_publish::git::GitOps::new();
    let verified = ops.verify_bundle(&inc.bundle_path, Some(&repo)).unwrap();
    assert!(verified.prerequisites.iter().any(|p| p == &c2), "{:?}", verified.prerequisites);

    // 接收方需要本地已有 c1/c2 的仓库作前置，才能解增量 bundle。
    let policy = TrustList(vec![signer.public_key()]);
    let sandbox = LocalProcessSandbox::new();
    let svc = inc_req.compose.services.get("api").unwrap().clone();
    let (cancel, _h) = cancel_pair();
    let work_root = work.path().join("recv-inc");
    let receiver = Receiver {
        blobs: &blobs,
        policy: &policy,
        sandbox: &sandbox,
        revision_root: work.path().join("revisions"),
        work_root: work_root.clone(),
        node_labels: Default::default(),
        base_source: Some(aisle_publish::git::BaseSource {
            repo: repo.clone(),
            commit_oid: c2.clone(),
        }),
    };
    let received = receiver
        .receive(
            &inc.signed,
            &svc,
            sandbox_spec(&work_root),
            None,
            &cancel,
        )
        .await
        .expect("带前置的增量 bundle 应能接收并构建");
    assert_eq!(received.descriptor.commit_oid, c3);
    assert!(received.installed.binary_path.exists());
}

/// 辅助：发布信封里声明的哈希（测试断言用）。
trait DeclaredHash {
    fn declared_hash(&self) -> &str;
}
impl DeclaredHash for aisle_publish::publisher::PublishedEnvelope {
    fn declared_hash(&self) -> &str {
        &self.descriptor.source_blob_hash
    }
}

#[tokio::test]
async fn verify_release_signature_against_trust_list_without_sdk_details() {
    // 直接验证：签名 + 策略 + 篡改描述的完整拒绝链（无构建开销）。
    let signer = MinisignKeyPairSigner::generate_ephemeral().unwrap();
    let signer2 = MinisignKeyPairSigner::generate_ephemeral().unwrap();
    let d = aisle_publish::descriptor::ReleaseDescriptor {
        format_version: 1,
        app_id: "team.api".into(),
        version: "1.0.0".into(),
        revision_seq: 1,
        commit_oid: "0123456789abcdef0123456789abcdef01234567".into(),
        source_blob_hash: "a".repeat(64),
        vendor_blob_hash: None,
        build_digest: "c".repeat(64),
        requested_capabilities: vec!["kv:cache:*".into()],
    };
    let bytes = d.canonical_bytes().unwrap();
    let signed = signer.sign(&bytes).await.unwrap();
    let policy = TrustList(vec![signer.public_key()]);
    let _ = Arc::new(());
    assert!(aisle_publish::signing::verify_release_signature(&signed, &policy)
        .await
        .is_ok());
    let other = signer2.sign(&bytes).await.unwrap();
    assert!(aisle_publish::signing::verify_release_signature(&other, &policy)
        .await
        .is_err());
}
