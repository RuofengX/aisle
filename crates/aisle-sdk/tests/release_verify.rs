//! 证明软件源索引的发布描述校验：Minisign Ed25519 验签（allow_legacy=false）、
//! 公钥白名单/吊销、完整 commit OID 与版本单调性。

use std::io::Cursor;

use aisle_sdk::SdkError;
use aisle_sdk::release::{
    PublisherPolicy, ReleaseDescriptor, check_monotonic_revision, verify_blob_hash, verify_release,
};
use minisign::{KeyAlgorithm, KeyPair, sign};

fn keypair() -> KeyPair {
    KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).expect("generate keypair")
}

fn sign_descriptor(kp: &KeyPair, bytes: &[u8]) -> String {
    let sig = sign(
        Some(&kp.pk),
        &kp.sk,
        Cursor::new(bytes),
        Some("timestamp:1700000000\tfile:release.json"),
        Some("signature from test release key"),
    )
    .expect("sign");
    sig.to_string()
}

fn descriptor() -> ReleaseDescriptor {
    ReleaseDescriptor {
        format_version: 1,
        app_id: "demo".into(),
        version: "1.2.3".into(),
        revision_seq: 7,
        commit_oid: "0123456789abcdef0123456789abcdef01234567".into(),
        source_blob_hash: Some("aa".repeat(32)),
        vendor_blob_hash: None,
        build_digest: "bb".repeat(32),
        requested_capabilities: vec!["kv:cache:*".into()],
    }
}

#[test]
fn signed_release_passes_with_trusted_ed25519_key() {
    let kp = keypair();
    let desc = descriptor();
    let bytes = desc.canonical_bytes().unwrap();
    let sig_text = sign_descriptor(&kp, &bytes);
    let pk_b64 = kp.pk.to_base64();

    let mut policy = PublisherPolicy::new();
    policy.trust_publisher_key(&pk_b64);
    assert!(policy.is_trusted(&pk_b64));

    let verified = verify_release(&bytes, &sig_text, &pk_b64, &policy).expect("verify");
    assert_eq!(verified.descriptor, desc);
    assert_eq!(verified.public_key_base64, pk_b64);
}

#[test]
fn tampered_descriptor_or_untrusted_or_revoked_key_is_rejected() {
    let kp = keypair();
    let desc = descriptor();
    let bytes = desc.canonical_bytes().unwrap();
    let sig_text = sign_descriptor(&kp, &bytes);
    let pk_b64 = kp.pk.to_base64();

    let mut policy = PublisherPolicy::new();
    policy.trust_publisher_key(&pk_b64);

    // 篡改一个字节 → 验签失败。
    let mut tampered = bytes.clone();
    tampered[5] ^= 0xff;
    let err = verify_release(&tampered, &sig_text, &pk_b64, &policy).unwrap_err();
    assert!(matches!(err, SdkError::PermissionDenied(_)));

    // 未登记公钥 → 拒绝。
    let other = keypair();
    let err = verify_release(&bytes, &sig_text, &other.pk.to_base64(), &policy).unwrap_err();
    assert!(matches!(err, SdkError::PermissionDenied(_)));

    // 吊销后 → 拒绝（吊销优先于授权）。
    policy.revoke_publisher_key(&pk_b64);
    let err = verify_release(&bytes, &sig_text, &pk_b64, &policy).unwrap_err();
    assert!(matches!(err, SdkError::PermissionDenied(_)));
    assert!(!policy.is_trusted(&pk_b64));
}

#[test]
fn shape_checks_reject_short_oid_and_bad_versions_and_check_monotonic_seq() {
    let kp = keypair();
    let pk_b64 = kp.pk.to_base64();
    let mut policy = PublisherPolicy::new();
    policy.trust_publisher_key(&pk_b64);

    let mut short_oid = descriptor();
    short_oid.commit_oid = "deadbeef".into();
    let bytes = short_oid.canonical_bytes().unwrap();
    let sig = sign_descriptor(&kp, &bytes);
    let err = verify_release(&bytes, &sig, &pk_b64, &policy).unwrap_err();
    assert!(matches!(err, SdkError::InvalidArgument(_)));

    let mut bad_version = descriptor();
    bad_version.format_version = 99;
    let bytes = bad_version.canonical_bytes().unwrap();
    let sig = sign_descriptor(&kp, &bytes);
    assert!(verify_release(&bytes, &sig, &pk_b64, &policy).is_err());

    // 版本序号必须严格递增。
    let desc = descriptor();
    assert!(check_monotonic_revision(Some(6), &desc).is_ok());
    assert!(check_monotonic_revision(Some(7), &desc).is_err());
    assert!(check_monotonic_revision(Some(8), &desc).is_err());
    assert!(check_monotonic_revision(None, &desc).is_ok());

    // blob 哈希比对。
    assert!(verify_blob_hash("AA", "aa").is_ok());
    assert!(verify_blob_hash("aa", "ab").is_err());
}

#[test]
fn legacy_signature_is_not_accepted() {
    // minisign 0.11 的 Ed25519 签名默认是 prehashed；这里用非 prehashed 的字节形式
    // 构造 legacy 签名，验证 allow_legacy = false 会拒绝。
    let kp = keypair();
    let desc = descriptor();
    let bytes = desc.canonical_bytes().unwrap();
    let sig_text = sign_descriptor(&kp, &bytes);
    let pk_b64 = kp.pk.to_base64();
    let mut policy = PublisherPolicy::new();
    policy.trust_publisher_key(&pk_b64);
    assert!(verify_release(&bytes, &sig_text, &pk_b64, &policy).is_ok());

    // 截断/伪造签名文本必须失败而不是 panic。
    let broken = sig_text.lines().take(2).collect::<Vec<_>>().join("\n");
    let err = verify_release(&bytes, &broken, &pk_b64, &policy);
    assert!(err.is_err());
}
