//! release 模块：发布描述（Release Descriptor）与 Minisign Ed25519 签名验证。
//!
//! 对应 `publish.md` §3 与 `authz.md` §6：
//! - 发布描述是字段固定的规范化 JSON；
//! - 签名是标准 Minisign `.minisig`（显式 `KeyAlgorithm::Ed25519`）；
//! - 验证顺序：验签（`allow_legacy = false`，完整公钥匹配）→ 查开发者发布公钥在
//!   `PublisherPolicy` 白名单且未吊销 → 版本单调不回退。

use std::collections::BTreeSet;

use minisign_verify::{PublicKey, Signature};
use serde::{Deserialize, Serialize};

use crate::error::{Result, SdkError};

/// 当前发布描述格式版本。
pub const RELEASE_FORMAT_VERSION: u32 = 1;

/// 规范发布描述 JSON（字段固定，供 Minisign 对原始字节签名）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseDescriptor {
    pub format_version: u32,
    pub app_id: String,
    pub version: String,
    pub revision_seq: u64,
    pub commit_oid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_blob_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vendor_blob_hash: Option<String>,
    pub build_digest: String,
    #[serde(default)]
    pub requested_capabilities: Vec<String>,
}

impl ReleaseDescriptor {
    /// 校验字段形状（不涉及签名）：版本格式、commit OID 是否为完整十六进制哈希、
    /// 必需哈希是否存在。
    pub fn validate_shape(&self) -> Result<()> {
        if self.format_version != RELEASE_FORMAT_VERSION {
            return Err(SdkError::InvalidArgument(format!(
                "unsupported release format_version {}",
                self.format_version
            )));
        }
        if self.app_id.trim().is_empty() {
            return Err(SdkError::InvalidArgument(
                "app_id must not be empty".to_string(),
            ));
        }
        if self.version.trim().is_empty() {
            return Err(SdkError::InvalidArgument(
                "version must not be empty".to_string(),
            ));
        }
        if !is_full_hex_oid(&self.commit_oid) {
            return Err(SdkError::InvalidArgument(format!(
                "commit_oid must be a full git object id, got {:?}",
                self.commit_oid
            )));
        }
        if self
            .source_blob_hash
            .as_deref()
            .map(str::is_empty)
            .unwrap_or(true)
        {
            return Err(SdkError::InvalidArgument(
                "source_blob_hash is required".to_string(),
            ));
        }
        if self.build_digest.trim().is_empty() {
            return Err(SdkError::InvalidArgument(
                "build_digest must not be empty".to_string(),
            ));
        }
        Ok(())
    }

    /// 序列化为规范原始字节（用于签名与验签）。
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self)
            .map_err(|e| SdkError::InvalidArgument(format!("serialize release descriptor: {e}")))
    }
}

fn is_full_hex_oid(oid: &str) -> bool {
    (oid.len() == 40 || oid.len() == 64) && oid.bytes().all(|b| b.is_ascii_hexdigit())
}

/// 开发者发布公钥策略：白名单 + 吊销集合（只增）。
///
/// 完整公钥（Base64，minisign `0x45 0x64/0x45 0x44` Ed25519 前缀）作为信任锚，
/// 不依赖 8 字节短 key ID。
#[derive(Debug, Clone, Default)]
pub struct PublisherPolicy {
    allowed: BTreeSet<String>,
    revoked: BTreeSet<String>,
}

impl PublisherPolicy {
    /// 新建空策略。
    pub fn new() -> Self {
        Self::default()
    }

    /// 登记一个受信任的开发者发布公钥（完整 Base64）。
    pub fn trust_publisher_key(&mut self, public_key_base64: &str) {
        self.allowed.insert(normalize_key(public_key_base64));
    }

    /// 吊销一个发布公钥；吊销优先于授权。
    pub fn revoke_publisher_key(&mut self, public_key_base64: &str) {
        self.revoked.insert(normalize_key(public_key_base64));
    }

    /// 公钥是否在白名单且未吊销。
    pub fn is_trusted(&self, public_key_base64: &str) -> bool {
        let key = normalize_key(public_key_base64);
        self.allowed.contains(&key) && !self.revoked.contains(&key)
    }

    /// 已知公钥列表（供索引索引查询）。
    pub fn allowed_keys(&self) -> impl Iterator<Item = &str> {
        self.allowed.iter().map(|s| s.as_str())
    }
}

fn normalize_key(key: &str) -> String {
    key.trim()
        .split_whitespace()
        .last()
        .unwrap_or("")
        .to_string()
}

/// 签名验证结果：签名公钥完整 Base64。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRelease {
    pub descriptor: ReleaseDescriptor,
    pub public_key_base64: String,
}

/// 按 `publish.md` §3 验证发布描述与 `.minisig` 签名。
///
/// - 显式要求标准 Minisign Ed25519 公钥与签名（`allow_legacy = false`）；
/// - 核对完整公钥匹配签名（`minisign-verify` 内部比对 key_id + Ed25519 验签）；
/// - 核对公钥在 `PublisherPolicy` 白名单且未吊销；
/// - 核对发布描述字段形状。
pub fn verify_release(
    descriptor_bytes: &[u8],
    signature_text: &str,
    publisher_public_key_base64: &str,
    policy: &PublisherPolicy,
) -> Result<VerifiedRelease> {
    let public_key_b64 = normalize_key(publisher_public_key_base64);
    if !policy.is_trusted(&public_key_b64) {
        return Err(SdkError::PermissionDenied(
            "publisher key is not trusted or has been revoked".to_string(),
        ));
    }
    let public_key = PublicKey::from_base64(&public_key_b64)
        .map_err(|e| SdkError::InvalidArgument(format!("invalid minisign public key: {e}")))?;
    let signature = Signature::decode(signature_text)
        .map_err(|e| SdkError::InvalidArgument(format!("invalid minisign signature: {e}")))?;
    public_key
        .verify(descriptor_bytes, &signature, false)
        .map_err(|e| SdkError::PermissionDenied(format!("release signature invalid: {e}")))?;
    let descriptor: ReleaseDescriptor = serde_json::from_slice(descriptor_bytes)
        .map_err(|e| SdkError::InvalidArgument(format!("parse release descriptor: {e}")))?;
    descriptor.validate_shape()?;
    Ok(VerifiedRelease {
        descriptor,
        public_key_base64: public_key_b64,
    })
}

/// 版本单调性：同一 `app_id` 的新发布 `revision_seq` 必须严格大于已知值。
pub fn check_monotonic_revision(
    previous_seq: Option<u64>,
    descriptor: &ReleaseDescriptor,
) -> Result<()> {
    if let Some(prev) = previous_seq {
        if descriptor.revision_seq <= prev {
            return Err(SdkError::InvalidArgument(format!(
                "revision_seq {} does not advance past known {}",
                descriptor.revision_seq, prev
            )));
        }
    }
    Ok(())
}

/// 校验源码 bundle 的 BLAKE3 哈希（32 字节 hex）与描述一致。
pub fn verify_blob_hash(declared_hash: &str, actual_hash_hex: &str) -> Result<()> {
    let declared = declared_hash.trim().to_ascii_lowercase();
    let actual = actual_hash_hex.trim().to_ascii_lowercase();
    if declared.is_empty() || declared != actual {
        return Err(SdkError::PermissionDenied(format!(
            "blob hash mismatch: declared {declared}, actual {actual}"
        )));
    }
    Ok(())
}
