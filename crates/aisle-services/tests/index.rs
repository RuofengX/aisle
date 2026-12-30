//! 软件源索引：只接受验签通过的发布描述，并保持版本序号单调递增。

use std::io::Cursor;

use aisle_sdk::PublisherPolicy;
use aisle_sdk::release::ReleaseDescriptor;
use aisle_services::{MemoryBackend, SoftwareIndex};
use minisign::{KeyAlgorithm, KeyPair, sign};

fn keypair() -> KeyPair {
    KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap()
}

fn signed(desc: &ReleaseDescriptor, kp: &KeyPair) -> (Vec<u8>, String) {
    let bytes = desc.canonical_bytes().unwrap();
    let sig = sign(
        Some(&kp.pk),
        &kp.sk,
        Cursor::new(&bytes),
        Some("timestamp:1700000000\tfile:release.json"),
        Some("signature from test release key"),
    )
    .unwrap();
    (bytes, sig.to_string())
}

fn descriptor(app: &str, seq: u64) -> ReleaseDescriptor {
    ReleaseDescriptor {
        format_version: 1,
        app_id: app.into(),
        version: format!("0.1.{seq}"),
        revision_seq: seq,
        commit_oid: format!("{:040x}", seq),
        source_blob_hash: Some("cc".repeat(32)),
        vendor_blob_hash: None,
        build_digest: "dd".repeat(32),
        requested_capabilities: vec!["services:inventory".into()],
    }
}

#[tokio::test]
async fn signed_release_is_indexed_and_unsigned_or_tampered_is_rejected() {
    let kp = keypair();
    let pk = kp.pk.to_base64();
    let mut policy = PublisherPolicy::new();
    policy.trust_publisher_key(&pk);
    let index: SoftwareIndex<MemoryBackend> = SoftwareIndex::new(MemoryBackend::new(), policy);
    assert_eq!(index.trusted_keys(), vec![pk.clone()]);
    assert!(index.latest("demo").await.unwrap().is_none());
    assert!(index.latest_seq("demo").await.unwrap().is_none());

    // 验签通过 → 入索引。
    let desc = descriptor("demo", 1);
    let (bytes, sig) = signed(&desc, &kp);
    let verified = index.publish(&bytes, &sig, &pk).await.expect("publish");
    assert_eq!(verified.descriptor, desc);

    let latest = index.latest("demo").await.unwrap().expect("latest");
    assert_eq!(latest.descriptor.revision_seq, 1);
    assert_eq!(latest.public_key, pk);
    assert!(latest.verified);
    assert_eq!(index.latest_seq("demo").await.unwrap(), Some(1));
    assert!(index.get("demo", 1).await.unwrap().is_some());
    assert!(index.get("demo", 2).await.unwrap().is_none());

    // 未登记密钥签名的发布被拒（不进入索引）。
    let stranger = keypair();
    let desc2 = descriptor("demo", 2);
    let (bytes2, sig2) = signed(&desc2, &stranger);
    let err = index
        .publish(&bytes2, &sig2, &stranger.pk.to_base64())
        .await
        .expect_err("untrusted key");
    assert!(matches!(
        err,
        aisle_services::backend::BackendError::PermissionDenied(_)
    ));

    // 篡改描述字节 → 验签失败。
    let mut tampered = bytes.clone();
    tampered[3] ^= 1;
    let desc_dup = descriptor("demo", 3);
    let (bytes3, sig3) = signed(&desc_dup, &kp);
    assert!(index.publish(&tampered, &sig3, &pk).await.is_err());
    assert!(
        index
            .publish(&bytes3, "not a signature", &pk)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn revision_seq_must_be_strictly_monotonic() {
    let kp = keypair();
    let pk = kp.pk.to_base64();
    let mut policy = PublisherPolicy::new();
    policy.trust_publisher_key(&pk);
    let index: SoftwareIndex<MemoryBackend> = SoftwareIndex::new(MemoryBackend::new(), policy);
    let (bytes1, sig1) = signed(&descriptor("demo", 5), &kp);
    index.publish(&bytes1, &sig1, &pk).await.unwrap();

    // 同 seq 或回退都拒。
    let (same, sig_same) = signed(&descriptor("demo", 5), &kp);
    assert!(index.publish(&same, &sig_same, &pk).await.is_err());
    let (older, sig_older) = signed(&descriptor("demo", 4), &kp);
    assert!(index.publish(&older, &sig_older, &pk).await.is_err());

    // 递增通过，列表升序。
    let (newer, sig_newer) = signed(&descriptor("demo", 6), &kp);
    index.publish(&newer, &sig_newer, &pk).await.unwrap();
    let list = index.list("demo").await.unwrap();
    assert_eq!(
        list.iter()
            .map(|e| e.descriptor.revision_seq)
            .collect::<Vec<_>>(),
        vec![5, 6]
    );
    assert_eq!(index.latest_seq("demo").await.unwrap(), Some(6));

    // 另一个 app 独立序号，不受 demo 影响。
    let (other, sig_other) = signed(&descriptor("other-app", 1), &kp);
    index.publish(&other, &sig_other, &pk).await.unwrap();
    assert_eq!(index.latest_seq("other-app").await.unwrap(), Some(1));
}
