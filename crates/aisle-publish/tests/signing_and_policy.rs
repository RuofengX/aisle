//! Minisign Ed25519 签名验签、PublisherPolicy 信任绑定与篡改拦截。

use std::sync::Mutex;

use async_trait::async_trait;
use aisle_publish::descriptor::{ReleaseDescriptor, FORMAT_VERSION};
use aisle_publish::signing::{
    verify_descriptor_binding, verify_release_signature, CapabilityDecision, MinisignKeyPairSigner,
    PublisherPolicy, ReleaseKey, ReleaseSigner, SignedRelease,
};

fn descriptor() -> ReleaseDescriptor {
    ReleaseDescriptor {
        format_version: FORMAT_VERSION,
        app_id: "team.api".into(),
        version: "1.0.0".into(),
        revision_seq: 1,
        commit_oid: "0123456789abcdef0123456789abcdef01234567".into(),
        source_blob_hash: "a".repeat(64),
        vendor_blob_hash: None,
        build_digest: "c".repeat(64),
        requested_capabilities: vec!["kv:cache:*".into()],
    }
}

/// 测试用策略：只信任登记的公钥，权限按 allow list 判定。
struct TestPolicy {
    trusted: Vec<ReleaseKey>,
    revoked: Mutex<Vec<ReleaseKey>>,
    allowed_caps: Vec<String>,
    allow_local_build: bool,
}

impl TestPolicy {
    fn trusting(key: ReleaseKey) -> Self {
        Self {
            trusted: vec![key],
            revoked: Mutex::new(Vec::new()),
            allowed_caps: vec!["kv:cache:*".into()],
            allow_local_build: true,
        }
    }
}

#[async_trait]
impl PublisherPolicy for TestPolicy {
    async fn is_release_key_trusted(&self, key: &ReleaseKey) -> aisle_publish::Result<bool> {
        if self.revoked.lock().unwrap().contains(key) {
            return Ok(false);
        }
        Ok(self.trusted.contains(key))
    }

    async fn allows_local_build(&self, _key: &ReleaseKey, _app_id: &str) -> aisle_publish::Result<bool> {
        Ok(self.allow_local_build)
    }

    async fn approves_capabilities(
        &self,
        key: &ReleaseKey,
        app_id: &str,
        capabilities: &[String],
    ) -> aisle_publish::Result<CapabilityDecision> {
        if app_id == "denied.app" {
            return Ok(CapabilityDecision::Denied {
                reason: "本机策略禁止".into(),
            });
        }
        let missing: Vec<String> = capabilities
            .iter()
            .filter(|c| !self.allowed_caps.contains(c))
            .cloned()
            .collect();
        let _ = key;
        if missing.is_empty() {
            Ok(CapabilityDecision::Approved)
        } else {
            Ok(CapabilityDecision::Pending { missing })
        }
    }
}

#[tokio::test]
async fn sign_verify_and_trust_policy_binding() {
    let signer = MinisignKeyPairSigner::generate_ephemeral().unwrap();
    let d = descriptor();
    let bytes = d.canonical_bytes().unwrap();
    let signed: SignedRelease = signer.sign(&bytes).await.unwrap();

    // 1. 验签成功，返回完整公钥。
    let key = signed.verify_signature().unwrap();
    assert_eq!(key, signer.public_key());
    assert_eq!(key.0.len(), 32);

    // 2. 已登记的发布钥通过策略。
    let policy = TestPolicy::trusting(key.clone());
    let verified = verify_release_signature(&signed, &policy).await.unwrap();
    assert_eq!(verified, key);

    // 3. 未在 PublisherPolicy 登记的开发者的合法签名被拒。
    let other_signer = MinisignKeyPairSigner::generate_ephemeral().unwrap();
    let other_signed = other_signer.sign(&bytes).await.unwrap();
    assert!(other_signed.verify_signature().is_ok(), "签名本身合法");
    let err = verify_release_signature(&other_signed, &policy).await.unwrap_err();
    assert!(err.to_string().contains("PublisherPolicy"), "{err}");

    // 4. 吊销后即使登记也被拒。
    policy.revoked.lock().unwrap().push(key.clone());
    let err = verify_release_signature(&signed, &policy).await.unwrap_err();
    assert!(err.to_string().contains("PublisherPolicy"), "{err}");
}

#[tokio::test]
async fn tampered_descriptor_or_signature_is_rejected() {
    let signer = MinisignKeyPairSigner::generate_ephemeral().unwrap();
    let d = descriptor();
    let bytes = d.canonical_bytes().unwrap();
    let signed = signer.sign(&bytes).await.unwrap();
    let key = signed.verify_signature().unwrap();
    let policy = TestPolicy::trusting(key);

    // 篡改描述字节（把能力列表改成更宽的权限）：签名不再匹配。
    let mut tampered = signed.clone();
    tampered.descriptor_bytes = String::from_utf8(bytes)
        .unwrap()
        .replace("kv:cache:*", "db:orders_db")
        .into_bytes();
    assert!(tampered.verify_signature().is_err());
    assert!(verify_release_signature(&tampered, &policy).await.is_err());

    // 篡改 .minisig 一个字节：验签失败。
    let mut bad_sig = signed.clone();
    let mut chars: Vec<char> = bad_sig.signature.chars().collect();
    let idx = chars.iter().position(|c| *c != '\n').unwrap() + 5;
    chars[idx] = if chars[idx] == 'A' { 'B' } else { 'A' };
    bad_sig.signature = chars.into_iter().collect();
    assert!(bad_sig.verify_signature().is_err());

    // 描述字节与规范序列化不一致（非规范序列化/多一个空格）：绑定检查拒绝。
    let mut non_canonical = signed.clone();
    let mut pretty = String::from_utf8(signed.descriptor_bytes.clone()).unwrap();
    pretty.insert(1, '\n');
    non_canonical.descriptor_bytes = pretty.into_bytes();
    assert!(verify_descriptor_binding(&non_canonical, &d).is_err());
    assert!(verify_descriptor_binding(&signed, &d).is_ok());
}

#[tokio::test]
async fn non_ed25519_not_accepted_and_key_reconstruction() {
    // PublicKey 盒 → 32 字节完整公钥 → hex，不丢字节；keynum 不在信任判断内。
    let signer = MinisignKeyPairSigner::generate_ephemeral().unwrap();
    let key = signer.public_key();
    let hex = key.to_hex();
    assert_eq!(hex.len(), 64);
    let restored = ReleaseKey::from_hex(&hex).unwrap();
    assert_eq!(restored, key);

    // 公钥盒可导出并重新加载（minisign -G 格式），且重新解析后公钥一致。
    let pk_box = signer.public_key_box().unwrap();
    let lines: Vec<&str> = pk_box.lines().collect();
    assert_eq!(lines.len(), 2, "标准 Minisign 公钥盒为两行: {pk_box:?}");
    assert!(lines[0].contains("minisign public key"), "{pk_box}");
    assert!(lines[1].starts_with("RW"), "Ed25519 公钥 base64 以 RW 开头: {pk_box}");
    let parsed = minisign::PublicKey::from_box(
        minisign::PublicKeyBox::from_string(&pk_box).unwrap(),
    )
    .unwrap();
    assert_eq!(ReleaseKey::from_minisign(&parsed), key);
}

#[tokio::test]
async fn capability_approval_decisions() {
    let signer = MinisignKeyPairSigner::generate_ephemeral().unwrap();
    let key = signer.public_key();
    let policy = TestPolicy::trusting(key.clone());
    assert_eq!(
        policy
            .approves_capabilities(&key, "team.api", &["kv:cache:*".into()])
            .await
            .unwrap(),
        CapabilityDecision::Approved
    );
    assert_eq!(
        policy
            .approves_capabilities(&key, "team.api", &["db:orders_db".into()])
            .await
            .unwrap(),
        CapabilityDecision::Pending {
            missing: vec!["db:orders_db".into()]
        }
    );
    assert!(matches!(
        policy
            .approves_capabilities(&key, "denied.app", &[])
            .await
            .unwrap(),
        CapabilityDecision::Denied { .. }
    ));
}
