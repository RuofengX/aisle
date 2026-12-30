//! Ed25519 密钥与 `iroh` `EndpointId` 的转换辅助。
//!
//! `iroh` 的 `EndpointId` 就是 Ed25519 公钥的 32 字节压缩编码；本模块提供
//! `EndpointId`、`ed25519-dalek::VerifyingKey`、十六进制字符串、z-base-32 域名
//! 之间的显式转换，以及统一的签名/验签薄封装。
//!
//! 不做任何“新密钥格式”：所有字节序列都与 Ed25519 标准编码一致。

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use iroh_base::PublicKey;
pub use iroh_base::SecretKey;

/// iroh 节点公钥身份（Ed25519 公钥的 32 字节压缩编码）。
pub type EndpointId = PublicKey;

/// Ed25519 公钥与种子长度（字节）。
pub const PUBLIC_KEY_LEN: usize = 32;
/// Ed25519 签名长度（字节）。
pub const SIGNATURE_LEN: usize = 64;

/// 密钥/签名解析或转换失败。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// 输入字节长度不是 32。
    #[error("expected 32 bytes for an Ed25519 key, got {0}")]
    InvalidKeyLength(usize),
    /// 字节不是合法的 Ed25519 曲线点或种子。
    #[error("invalid Ed25519 key bytes: {0}")]
    InvalidKey(String),
    /// 输入字符串既不是 64 位 hex 也不是合法的 z-base-32。
    #[error("invalid key encoding: {0}")]
    InvalidEncoding(String),
    /// 签名长度不是 64。
    #[error("expected 64 bytes for an Ed25519 signature, got {0}")]
    InvalidSignatureLength(usize),
    /// 签名验证失败。
    #[error("signature verification failed")]
    InvalidSignature,
}

/// 从 32 字节公钥构造 `EndpointId`。
///
/// # Errors
///
/// 字节不是合法 Ed25519 公钥时返回 [`KeyError`]。
pub fn endpoint_id_from_bytes(bytes: &[u8]) -> Result<EndpointId, KeyError> {
    let arr: [u8; PUBLIC_KEY_LEN] = bytes
        .try_into()
        .map_err(|_| KeyError::InvalidKeyLength(bytes.len()))?;
    EndpointId::from_bytes(&arr).map_err(|e| KeyError::InvalidKey(e.to_string()))
}

/// 从 `ed25519-dalek` 公钥构造 `EndpointId`。
pub fn endpoint_id_of_verifying(key: &VerifyingKey) -> EndpointId {
    // VerifyingKey 已保证是合法曲线点，from_bytes 不会失败。
    EndpointId::from_verifying_key(*key)
}

/// 将 `EndpointId` 转为 `ed25519-dalek` 公钥。
pub fn verifying_key_of(id: &EndpointId) -> VerifyingKey {
    id.as_verifying_key()
}

/// 返回 `EndpointId` 的 32 字节原始公钥。
pub fn endpoint_id_to_bytes(id: &EndpointId) -> [u8; PUBLIC_KEY_LEN] {
    *id.as_bytes()
}

/// 返回 `EndpointId` 的小写十六进制（64 字符），与 Biscuit 成员令牌的 `node("…")` 一致。
pub fn endpoint_id_to_hex(id: &EndpointId) -> String {
    hex::encode(id.as_bytes())
}

/// 从十六进制（64 位、大小写不敏感）解析 `EndpointId`。
///
/// # Errors
///
/// 长度或字符不合法、或不是合法 Ed25519 曲线点时返回 [`KeyError`]。
pub fn endpoint_id_from_hex(s: &str) -> Result<EndpointId, KeyError> {
    let raw = hex::decode(s).map_err(|_| KeyError::InvalidEncoding(format!("not hex: {s}")))?;
    if raw.len() != PUBLIC_KEY_LEN {
        return Err(KeyError::InvalidKeyLength(raw.len()));
    }
    endpoint_id_from_bytes(&raw)
}

/// 将 `EndpointId` 编为 z-base-32（pkarr 域名的标准编码）。
pub fn endpoint_id_to_z32(id: &EndpointId) -> String {
    id.to_z32()
}

/// 从 z-base-32 解析 `EndpointId`。
///
/// # Errors
///
/// 编码或曲线点不合法时返回 [`KeyError`]。
pub fn endpoint_id_from_z32(s: &str) -> Result<EndpointId, KeyError> {
    EndpointId::from_z32(s).map_err(|e| KeyError::InvalidEncoding(e.to_string()))
}

/// 用 `iroh` 节点密钥对消息签名，返回 64 字节标准 Ed25519 签名。
pub fn sign(secret: &SecretKey, message: &[u8]) -> [u8; SIGNATURE_LEN] {
    secret.sign(message).to_bytes()
}

/// 用 `EndpointId` 验证 64 字节标准 Ed25519 签名。
///
/// 使用 `verify_strict`，拒绝非规范编码与低阶公钥。
///
/// # Errors
///
/// 签名长度不合法或验签失败时返回 [`KeyError`]。
pub fn verify(signer: &EndpointId, message: &[u8], signature: &[u8]) -> Result<(), KeyError> {
    let sig_bytes: [u8; SIGNATURE_LEN] = signature
        .try_into()
        .map_err(|_| KeyError::InvalidSignatureLength(signature.len()))?;
    let sig = Signature::from_bytes(&sig_bytes);
    verifying_key_of(signer)
        .verify_strict(message, &sig)
        .map_err(|_| KeyError::InvalidSignature)
}

/// 由 32 字节种子构造 `ed25519-dalek` 签名密钥，便于与 Biscuit/Minisi 公钥互通。
///
/// # Errors
///
/// 长度不对时返回 [`KeyError`]。
pub fn signing_key_from_seed(seed: &[u8]) -> Result<SigningKey, KeyError> {
    let arr: [u8; PUBLIC_KEY_LEN] = seed
        .try_into()
        .map_err(|_| KeyError::InvalidKeyLength(seed.len()))?;
    Ok(SigningKey::from_bytes(&arr))
}

/// 用 32 字节种子构造 `iroh` 节点密钥。
///
/// # Errors
///
/// 长度不对时返回 [`KeyError`]。
pub fn secret_key_from_seed(seed: &[u8]) -> Result<SecretKey, KeyError> {
    let arr: [u8; PUBLIC_KEY_LEN] = seed
        .try_into()
        .map_err(|_| KeyError::InvalidKeyLength(seed.len()))?;
    Ok(SecretKey::from_bytes(&arr))
}

/// 用 `ed25519-dalek` 签名密钥对消息签名（返回标准 64 字节）。
pub fn sign_with(signing_key: &SigningKey, message: &[u8]) -> [u8; SIGNATURE_LEN] {
    signing_key.sign(message).to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_id_hex_roundtrip() {
        let secret = SecretKey::generate();
        let id = secret.public();
        let hex_s = endpoint_id_to_hex(&id);
        assert_eq!(hex_s.len(), 64);
        assert_eq!(endpoint_id_from_hex(&hex_s).unwrap(), id);
        assert_eq!(endpoint_id_from_hex(&hex_s.to_uppercase()).unwrap(), id);
        assert_eq!(
            endpoint_id_from_bytes(&endpoint_id_to_bytes(&id)).unwrap(),
            id
        );
    }

    #[test]
    fn endpoint_id_z32_roundtrip() {
        let id = SecretKey::generate().public();
        let z = endpoint_id_to_z32(&id);
        assert_eq!(endpoint_id_from_z32(&z).unwrap(), id);
        assert_eq!(z.len(), 52);
    }

    #[test]
    fn rejects_bad_lengths_and_encodings() {
        assert!(matches!(
            endpoint_id_from_bytes(&[0u8; 31]),
            Err(KeyError::InvalidKeyLength(31))
        ));
        assert!(matches!(
            endpoint_id_from_hex("zz"),
            Err(KeyError::InvalidEncoding(_))
        ));
        assert!(matches!(
            endpoint_id_from_hex(&"00".repeat(31)),
            Err(KeyError::InvalidKeyLength(31))
        ));
    }

    #[test]
    fn iroh_signature_verifies_against_endpoint_id() {
        let secret = SecretKey::generate();
        let id = secret.public();
        let msg = b"aisle member lease";
        let sig = sign(&secret, msg);
        assert_eq!(sig.len(), SIGNATURE_LEN);
        verify(&id, msg, &sig).unwrap();

        // 篡改消息、篡改签名、换成另一个公钥都应失败。
        assert!(matches!(
            verify(&id, b"other", &sig),
            Err(KeyError::InvalidSignature)
        ));
        let mut bad = sig;
        bad[0] ^= 0x40;
        assert_eq!(verify(&id, msg, &bad), Err(KeyError::InvalidSignature));
        let other = SecretKey::generate().public();
        assert_eq!(verify(&other, msg, &sig), Err(KeyError::InvalidSignature));
    }

    #[test]
    fn signature_must_be_64_bytes() {
        let id = SecretKey::generate().public();
        assert!(matches!(
            verify(&id, b"x", &[0u8; 63]),
            Err(KeyError::InvalidSignatureLength(63))
        ));
    }

    #[test]
    fn seed_maps_to_same_public_key_across_libraries() {
        // 验收点：32 字节种子能直接转为 iroh 密钥与 ed25519-dalek 密钥，且公钥相同。
        let seed = [7u8; 32];
        let iroh_sk = secret_key_from_seed(&seed).unwrap();
        let dalek_sk = signing_key_from_seed(&seed).unwrap();
        assert_eq!(
            endpoint_id_of_verifying(&dalek_sk.verifying_key()),
            iroh_sk.public()
        );
        assert_eq!(
            verifying_key_of(&iroh_sk.public()),
            dalek_sk.verifying_key()
        );

        // 两路签名可互相验证。
        let msg = b"role separation";
        let s1 = sign(&iroh_sk, msg);
        let s2 = sign_with(&dalek_sk, msg);
        verify(&iroh_sk.public(), msg, &s2).unwrap();
        verify(&iroh_sk.public(), msg, &s1).unwrap();
    }

    #[test]
    fn seed_length_is_checked() {
        assert!(matches!(
            secret_key_from_seed(&[0u8; 31]),
            Err(KeyError::InvalidKeyLength(31))
        ));
        assert!(matches!(
            signing_key_from_seed(&[0u8; 33]),
            Err(KeyError::InvalidKeyLength(33))
        ));
    }
}
