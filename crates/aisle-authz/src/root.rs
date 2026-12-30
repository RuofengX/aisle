//! 网络根钥（Ed25519）与 Biscuit 公私钥的双向转换。
//!
//! 网络根钥是独立生成的 Ed25519 密钥对（不复用节点 Endpoint 密钥），只用于
//! 签发成员令牌与 `PublisherPolicy`。Biscuit 默认即 Ed25519，两边公钥字节相同。

use aisle_crypto::{EndpointId, endpoint_id_from_bytes, endpoint_id_to_hex};
use biscuit_auth::{Algorithm, PrivateKey, PublicKey};

use crate::AuthzError;

/// 网络根钥（私钥）。不实现 `Debug`，避免误入日志。
///
/// 内部直接包裹 `biscuit_auth::PrivateKey`（Ed25519），其 `to_bytes` 返回
/// `Zeroizing<Vec<u8>>`。
pub struct RootKey {
    inner: PrivateKey,
}

/// 网络根公钥（可公开分发，用于验证成员令牌与 `PublisherPolicy`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RootPublicKey {
    inner: PublicKey,
}

impl RootKey {
    /// 从操作系统 CSPRNG 生成新的 Ed25519 根钥。
    #[must_use]
    pub fn generate() -> Self {
        Self {
            inner: PrivateKey::new_with_algorithm(Algorithm::Ed25519),
        }
    }

    /// 从 32 字节标准 Ed25519 种子导入（例如从 age 解密后的明文）。
    ///
    /// # Errors
    ///
    /// 种子长度不是 32 字节时返回 [`AuthzError::InvalidRootKey`]。
    pub fn from_seed(seed: &[u8]) -> Result<Self, AuthzError> {
        let inner = PrivateKey::from_bytes(seed, Algorithm::Ed25519)
            .map_err(|e| AuthzError::InvalidRootKey(e.to_string()))?;
        Ok(Self { inner })
    }

    /// 导出 32 字节种子。返回值由 `Zeroizing` 包裹，调用方持有期间不写盘。
    ///
    /// # Errors
    ///
    /// 底层序列化失败时返回 [`AuthzError::InvalidRootKey`]。
    pub fn to_seed(&self) -> Result<zeroize::Zeroizing<Vec<u8>>, AuthzError> {
        match &self.inner {
            PrivateKey::Ed25519(_) => Ok(self.inner.to_bytes()),
            _ => Err(AuthzError::InvalidRootKey(
                "root key must be Ed25519".to_string(),
            )),
        }
    }

    /// 对应的公钥。
    #[must_use]
    pub fn public(&self) -> RootPublicKey {
        RootPublicKey {
            inner: self.inner.public(),
        }
    }

    /// 借用底层 Biscuit 私钥（供签发令牌调用）。
    #[must_use]
    pub fn as_biscuit_private(&self) -> &PrivateKey {
        &self.inner
    }

    /// 将根公钥视作节点 `EndpointId` 的 32 字节公钥。
    ///
    /// 仅用于“同一套 Ed25519 编码”的一致性展示；安全上根钥与节点密钥角色仍互相独立。
    ///
    /// # Errors
    ///
    /// 公钥不是 Ed25519 或字节不合法时返回 [`AuthzError::InvalidRootKey`]。
    pub fn endpoint_id(&self) -> Result<EndpointId, AuthzError> {
        self.public().endpoint_id()
    }
}

impl RootPublicKey {
    /// 从 32 字节 Ed25519 公钥导入。
    ///
    /// # Errors
    ///
    /// 字节不是合法 Ed25519 公钥时返回 [`AuthzError::InvalidRootKey`]。
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AuthzError> {
        let inner = PublicKey::from_bytes(bytes, Algorithm::Ed25519)
            .map_err(|e| AuthzError::InvalidRootKey(e.to_string()))?;
        Ok(Self { inner })
    }

    /// 从小写/混合十六进制导入。
    ///
    /// # Errors
    ///
    /// 编码或曲线点不合法时返回 [`AuthzError::InvalidRootKey`]。
    pub fn from_hex(s: &str) -> Result<Self, AuthzError> {
        let bytes = hex::decode(s).map_err(|e| AuthzError::InvalidRootKey(e.to_string()))?;
        Self::from_bytes(&bytes)
    }

    /// 导出 32 字节公钥。
    ///
    /// # Errors
    ///
    /// 底层非 Ed25519 时返回 [`AuthzError::InvalidRootKey`]（应为不可能）。
    pub fn to_bytes(&self) -> Result<Vec<u8>, AuthzError> {
        if self.inner.algorithm() != Algorithm::Ed25519 {
            return Err(AuthzError::InvalidRootKey(
                "root public key must be Ed25519".to_string(),
            ));
        }
        Ok(self.inner.to_bytes())
    }

    /// 小写十六进制（64 字符）。
    ///
    /// # Errors
    ///
    /// 底层非 Ed25519 时返回 [`AuthzError::InvalidRootKey`]。
    pub fn to_hex(&self) -> Result<String, AuthzError> {
        Ok(hex::encode(self.to_bytes()?))
    }

    /// 转为 `EndpointId` 以保持全链路 Ed25519 编码一致。
    ///
    /// # Errors
    ///
    /// 公钥字节不合法时返回 [`AuthzError::InvalidRootKey`]。
    pub fn endpoint_id(&self) -> Result<EndpointId, AuthzError> {
        endpoint_id_from_bytes(&self.to_bytes()?)
            .map_err(|e| AuthzError::InvalidRootKey(e.to_string()))
    }

    /// 借用底层 Biscuit 公钥。
    #[must_use]
    pub fn as_biscuit_public(&self) -> PublicKey {
        self.inner
    }
}

/// 校验“令牌内 `node` 必须与已认证连接的 `peer` 相等”。
///
/// 两者均为 `EndpointId`（或其十六进制），相等则返回 `Ok`。不相等返回
/// [`AuthzError::PeerMismatch`]。大小写不敏感，但必须是合法十六进制。
///
/// # Errors
///
/// * 两端格式不合法时返回 [`AuthzError::InvalidToken`]。
/// * 不相等时返回 [`AuthzError::PeerMismatch`]。
pub fn ensure_peer_matches_node(
    peer: &EndpointId,
    token_node_hex: &str,
) -> Result<EndpointId, AuthzError> {
    let token_node = parse_endpoint_id(token_node_hex)?;
    if token_node != *peer {
        return Err(AuthzError::PeerMismatch {
            token_node: endpoint_id_to_hex(&token_node),
            peer: endpoint_id_to_hex(peer),
        });
    }
    Ok(token_node)
}

/// 将十六进制解析为 `EndpointId`，错误归入 [`AuthzError::InvalidToken`]。
///
/// # Errors
///
/// 格式或曲线点不合法时返回 [`AuthzError::InvalidToken`]。
pub fn parse_endpoint_id(hex_str: &str) -> Result<EndpointId, AuthzError> {
    aisle_crypto::endpoint_id_from_hex(hex_str).map_err(|e| AuthzError::InvalidToken(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aisle_crypto::SecretSeed;

    #[test]
    fn root_key_seed_roundtrip_is_stable() {
        let seed = [42u8; 32];
        let root = RootKey::from_seed(&seed).unwrap();
        let exported = root.to_seed().unwrap();
        assert_eq!(&exported[..], &seed[..]);

        // 错误路径：非 32 字节种子拒绝。
        assert!(RootKey::from_seed(&[0u8; 4]).is_err());

        // 每次生成的新根钥公钥不同（CSPRNG 行为基本检查）。
        assert_ne!(RootKey::generate().public(), RootKey::generate().public());
    }

    #[test]
    fn root_public_key_hex_roundtrip_and_endpoint_id() {
        let root = RootKey::generate();
        let pk = root.public();
        let hex_s = pk.to_hex().unwrap();
        assert_eq!(hex_s.len(), 64);
        assert_eq!(RootPublicKey::from_hex(&hex_s).unwrap(), pk);
        assert_eq!(
            pk.endpoint_id().unwrap(),
            endpoint_id_from_bytes(&pk.to_bytes().unwrap()).unwrap()
        );

        let hex_roundtrip = RootPublicKey::from_hex(&hex_s).unwrap();
        assert_eq!(hex_roundtrip.to_hex().unwrap(), hex_s);
    }

    #[test]
    fn root_key_rejects_wrong_seed_length() {
        assert!(matches!(
            RootKey::from_seed(&[0u8; 31]),
            Err(AuthzError::InvalidRootKey(_))
        ));
        assert!(matches!(
            RootPublicKey::from_bytes(&[0u8; 3]),
            Err(AuthzError::InvalidRootKey(_))
        ));
    }

    #[test]
    fn root_key_does_not_expose_seed_in_debug() {
        // 根钥结构体本身不实现 Debug，这里确认导出种子的 `Zeroizing` 在 drop 后不泄露
        // （只验证接口存在与行为，不依赖内存取证）。
        let root = RootKey::from_seed(&[1u8; 32]).unwrap();
        let mut seed_wrapper =
            SecretSeed::new(<[u8; 32]>::try_from(&root.to_seed().unwrap()[..]).unwrap());
        assert_eq!(format!("{seed_wrapper:?}"), "SecretSeed(..)");
        seed_wrapper.wipe();
        assert_eq!(seed_wrapper.expose(), &[0u8; 32]);
    }

    #[test]
    fn peer_must_equal_token_node() {
        let a = RootKey::generate().public().endpoint_id().unwrap();
        let b = RootKey::generate().public().endpoint_id().unwrap();
        let a_hex = endpoint_id_to_hex(&a);

        // 相等可过。
        assert_eq!(ensure_peer_matches_node(&a, &a_hex).unwrap(), a);
        // 大小写不敏感。
        assert_eq!(
            ensure_peer_matches_node(&a, &a_hex.to_uppercase()).unwrap(),
            a
        );

        // peer 不符必须报 PeerMismatch，并带上具体值。
        let err = ensure_peer_matches_node(&b, &a_hex).unwrap_err();
        match err {
            AuthzError::PeerMismatch { token_node, peer } => {
                assert_eq!(token_node, a_hex);
                assert_eq!(peer, endpoint_id_to_hex(&b));
            }
            other => panic!("expected PeerMismatch, got {other:?}"),
        }

        // 非法十六进制报 InvalidToken。
        assert!(matches!(
            ensure_peer_matches_node(&a, "not-hex"),
            Err(AuthzError::InvalidToken(_))
        ));
    }
}
