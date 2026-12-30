//! 发布签名与信任：标准 Minisign Ed25519 签名 + `PublisherPolicy` 注入校验。
//!
//! 验签顺序（与 `authz.md` §6 一致）：
//! 1. 验 `.minisig` 签名（`allow_legacy = false`），取得签名公钥完整字节；
//! 2. 查该公钥是否在根钥签发的 `PublisherPolicy` 里（`release_key` fact）且未被吊销。
//!
//! 本模块不引 `biscuit-auth`：策略查找通过 `PublisherPolicy` trait 注入，生产由
//! `aisle-authz` 的 Biscuit `PublisherPolicy` 适配器实现。

use async_trait::async_trait;
use minisign::{KeyAlgorithm, KeyPair, PublicKey, PublicKeyBox, SecretKey, SecretKeyBox, SignatureBox};

use crate::descriptor::ReleaseDescriptor;
use crate::{Error, Result};

/// 开发者发布钥的完整公钥字节（32 字节 Ed25519 公钥体，不含 keynum）。
///
/// 信任绑定看完整公钥（`release_key` fact 存的是完整 hex），不靠 8 字节短 key ID。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReleaseKey(pub [u8; 32]);

impl ReleaseKey {
    pub fn to_hex(&self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn from_hex(hex: &str) -> Result<Self> {
        let bytes = hex_decode(hex)?;
        if bytes.len() != 32 {
            return Err(Error::Signing(format!(
                "发布公钥必须为 32 字节，实际 {} 字节",
                bytes.len()
            )));
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Ok(Self(out))
    }

    /// 从 Minisign 公钥提取公钥体（取 `to_bytes()` 末尾 32 字节）。
    pub fn from_minisign(pk: &PublicKey) -> Self {
        let bytes = pk.to_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes[bytes.len() - 32..]);
        Self(out)
    }
}

/// 签名好的发布信封：规范描述字节 + 标准 `.minisig` 文本 + 签名者公钥。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRelease {
    /// 被签名的规范 JSON 字节。
    pub descriptor_bytes: Vec<u8>,
    /// 标准 Minisign `.minisig` 文本。
    pub signature: String,
    /// 签名者完整公钥（Minisign 公钥盒单行文本，含算法头与 keynum）。
    pub public_key_box: String,
    /// 签名者公钥体（32 字节），用于查 `PublisherPolicy`。
    pub public_key: ReleaseKey,
}

impl SignedRelease {
    /// 验证 `.minisig` 签名与公钥盒一致，返回公钥体。
    ///
    /// `allow_legacy = false`：拒绝旧版非预哈希签名。
    pub fn verify_signature(&self) -> Result<ReleaseKey> {
        let pk = self.parse_public_key()?;
        let sig_box = SignatureBox::from_string(&self.signature)
            .map_err(|e| Error::Signing(format!("解析 .minisig 失败: {e}")))?;
        if sig_box.algorithm() != KeyAlgorithm::Ed25519 || pk.algorithm() != KeyAlgorithm::Ed25519 {
            return Err(Error::Signing(
                "只接受 Minisign Ed25519 签名与公钥".into(),
            ));
        }
        let mut reader = std::io::Cursor::new(self.descriptor_bytes.as_slice());
        minisign::verify(&pk, &sig_box, &mut reader, true, false, false)
            .map_err(|e| Error::Signing(format!("Minisign 验签失败: {e}")))?;
        let actual = ReleaseKey::from_minisign(&pk);
        if actual != self.public_key {
            return Err(Error::Signing(
                "签名公钥与信封声明的公钥不一致".into(),
            ));
        }
        Ok(actual)
    }

    fn parse_public_key(&self) -> Result<PublicKey> {
        let pk_box = PublicKeyBox::from_string(&self.public_key_box)
            .map_err(|e| Error::Signing(format!("解析公钥盒失败: {e}")))?;
        PublicKey::from_box(pk_box).map_err(|e| Error::Signing(format!("解析公钥失败: {e}")))
    }
}

/// 开发者签名能力（注入）：生产用 `minisign` 私钥文件（scrypt 加密）。
#[async_trait]
pub trait ReleaseSigner: Send + Sync {
    async fn sign(&self, descriptor_bytes: &[u8]) -> Result<SignedRelease>;
}

/// 本机 Minisign 密钥对实现。
pub struct MinisignKeyPairSigner {
    keypair: KeyPair,
}

impl MinisignKeyPairSigner {
    /// 生成一个新的未加密密钥对（测试/临时发布用）。
    pub fn generate_ephemeral() -> Result<Self> {
        let kp = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519)
            .map_err(|e| Error::Signing(format!("生成 Minisign 密钥失败: {e}")))?;
        Ok(Self { keypair: kp })
    }

    /// 从密钥盒文本加载；`password` 为 `Some` 时解加密钥。
    pub fn from_secret_key_box(text: &str, password: Option<&str>) -> Result<Self> {
        let sk_box = SecretKeyBox::from_string(text)
            .map_err(|e| Error::Signing(format!("解析私钥盒失败: {e}")))?;
        let sk = SecretKey::from_box(sk_box, password.map(|p| p.to_string()))
            .map_err(|e| Error::Signing(format!("解加密钥失败: {e}")))?;
        let pk = PublicKey::from_secret_key(&sk)
            .map_err(|e| Error::Signing(format!("推导公钥失败: {e}")))?;
        Ok(Self {
            keypair: KeyPair { pk, sk },
        })
    }

    pub fn public_key(&self) -> ReleaseKey {
        ReleaseKey::from_minisign(&self.keypair.pk)
    }

    /// 导出完整的 Minisign 公钥盒文本（供 `PublisherPolicy` 注册）。
    pub fn public_key_box(&self) -> Result<String> {
        let b = self
            .keypair
            .pk
            .to_box()
            .map_err(|e| Error::Signing(format!("导出公钥失败: {e}")))?;
        Ok(b.into_string())
    }
}

#[async_trait]
impl ReleaseSigner for MinisignKeyPairSigner {
    async fn sign(&self, descriptor_bytes: &[u8]) -> Result<SignedRelease> {
        let mut reader = std::io::Cursor::new(descriptor_bytes);
        let sig_box = minisign::sign(
            Some(&self.keypair.pk),
            &self.keypair.sk,
            &mut reader,
            None,
            None,
        )
        .map_err(|e| Error::Signing(format!("Minisign 签名失败: {e}")))?;
        Ok(SignedRelease {
            descriptor_bytes: descriptor_bytes.to_vec(),
            signature: sig_box.into_string(),
            public_key_box: self.public_key_box()?,
            public_key: self.public_key(),
        })
    }
}

/// 根钥签发的 `PublisherPolicy` 视图（生产由 Biscuit 适配器实现）。
#[async_trait]
pub trait PublisherPolicy: Send + Sync {
    /// 该发布钥是否被当前策略信任且未被吊销。
    async fn is_release_key_trusted(&self, key: &ReleaseKey) -> Result<bool>;
    /// 本机策略是否允许该开发者/该应用在本机构建运行。
    async fn allows_local_build(&self, key: &ReleaseKey, app_id: &str) -> Result<bool>;
    /// 申请的权限是否已获本机审批（自动策略命中或人工批准）。
    async fn approves_capabilities(
        &self,
        key: &ReleaseKey,
        app_id: &str,
        capabilities: &[String],
    ) -> Result<CapabilityDecision>;
}

/// 权限审批结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityDecision {
    /// 全部批准。
    Approved,
    /// 部分或全部待人工审批；带上未批准列表供 TUI 展示。
    Pending { missing: Vec<String> },
    /// 明确拒绝。
    Denied { reason: String },
}

/// 验证完整信任链的第一段：签名 + 策略登记。
///
/// 返回签名公钥（完整字节）；后续 blob 哈希与 bundle 校验在 `publisher.rs`。
pub async fn verify_release_signature(
    signed: &SignedRelease,
    policy: &dyn PublisherPolicy,
) -> Result<ReleaseKey> {
    let key = signed.verify_signature()?;
    if !policy.is_release_key_trusted(&key).await? {
        return Err(Error::Signing(format!(
            "发布公钥 {} 未在 PublisherPolicy 中登记或已被吊销",
            key.to_hex()
        )));
    }
    Ok(key)
}

/// 验证描述字节确实等于规范序列化结果（防“签名一份、执行另一份”）。
pub fn verify_descriptor_binding(
    signed: &SignedRelease,
    descriptor: &ReleaseDescriptor,
) -> Result<()> {
    let canonical = descriptor.canonical_bytes()?;
    if canonical != signed.descriptor_bytes {
        return Err(Error::Signing(
            "发布描述字节与规范序列化结果不一致（可能被篡改或非规范序列化）".into(),
        ));
    }
    Ok(())
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        return Err(Error::Signing("十六进制长度必须为偶数".into()));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push(hi << 4 | lo);
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(Error::Signing(format!("非法十六进制字符 `{}`", b as char))),
    }
}
