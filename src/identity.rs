//! 节点身份、入网凭证与信任集。
//!
//! 节点身份是 Ed25519 密钥对，公钥即节点标识。
//! 链路的加密身份是 Noise 的 X25519 静态密钥，两把钥匙由签发者签名的一张
//! 入网凭证绑定起来：凭证说「这个 X25519 密钥属于这个节点、属于这个网络」。

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as DhPublicKey, StaticSecret};
use zeroize::Zeroizing;

/// 公钥长度。
pub const KEY_LEN: usize = 32;
/// 签名长度。
pub const SIG_LEN: usize = 64;

const MEMBERSHIP_TAG: &[u8] = b"aisle/membership/v1";

/// [u8; 64] 的 serde 适配。serde 只给长度 32 及以下的数组实现了 Deserialize。
pub mod sig64 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &[u8; 64], ser: S) -> Result<S::Ok, S::Error> {
        serde::Serialize::serialize(&value[..], ser)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<[u8; 64], D::Error> {
        let raw: Vec<u8> = Deserialize::deserialize(de)?;
        raw.as_slice()
            .try_into()
            .map_err(|_| serde::de::Error::custom("签名长度不是 64"))
    }
}

/// 节点公钥。网络里的唯一标识。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PublicId(pub [u8; KEY_LEN]);

impl PublicId {
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(text: &str) -> Result<Self, CredError> {
        let raw = hex::decode(text.trim()).map_err(|_| CredError::Malformed)?;
        let array: [u8; KEY_LEN] = raw.as_slice().try_into().map_err(|_| CredError::Malformed)?;
        Ok(Self(array))
    }

    fn verifying_key(&self) -> Result<VerifyingKey, CredError> {
        VerifyingKey::from_bytes(&self.0).map_err(|_| CredError::Malformed)
    }
}

impl std::fmt::Debug for PublicId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl std::fmt::Display for PublicId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// 节点密钥对。签名钥给身份，DH 钥给链路。
#[derive(Clone)]
pub struct NodeKeys {
    signing: SigningKey,
    dh: StaticSecret,
}

impl std::fmt::Debug for NodeKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeKeys").field("id", &self.id()).finish()
    }
}

impl NodeKeys {
    pub fn generate() -> Self {
        Self {
            signing: SigningKey::generate(&mut OsRng),
            dh: StaticSecret::random_from_rng(OsRng),
        }
    }

    /// 落盘形式：签名钥种子 32 字节 + DH 私钥 32 字节。
    pub fn to_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0u8; 64]);
        out[..KEY_LEN].copy_from_slice(&self.signing.to_bytes());
        out[KEY_LEN..].copy_from_slice(&self.dh.to_bytes());
        out
    }

    pub fn from_bytes(raw: &[u8; 64]) -> Self {
        let seed: [u8; KEY_LEN] = raw[..KEY_LEN].try_into().expect("长度已由调用方保证");
        let secret: [u8; KEY_LEN] = raw[KEY_LEN..].try_into().expect("长度已由调用方保证");
        Self {
            signing: SigningKey::from_bytes(&seed),
            dh: StaticSecret::from(secret),
        }
    }

    pub fn id(&self) -> PublicId {
        PublicId(self.signing.verifying_key().to_bytes())
    }

    pub fn dh_public(&self) -> [u8; KEY_LEN] {
        DhPublicKey::from(&self.dh).to_bytes()
    }

    pub fn dh_secret(&self) -> Zeroizing<[u8; KEY_LEN]> {
        Zeroizing::new(self.dh.to_bytes())
    }

    pub fn sign(&self, message: &[u8]) -> [u8; SIG_LEN] {
        self.signing.sign(message).to_bytes()
    }
}

/// 验签。
pub fn verify_signature(issuer: &PublicId, message: &[u8], signature: &[u8; SIG_LEN]) -> bool {
    match issuer.verifying_key() {
        Ok(key) => key.verify(message, &Signature::from_bytes(signature)).is_ok(),
        Err(_) => false,
    }
}

/// 入网凭证正文。签发者签名覆盖这一段。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MembershipBody {
    pub network: String,
    pub node: PublicId,
    pub dh: [u8; KEY_LEN],
    pub name: String,
    /// unix 秒。0 表示不过期。
    pub not_after: u64,
}

impl MembershipBody {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut out = MEMBERSHIP_TAG.to_vec();
        out.extend(postcard::to_allocvec(self).expect("序列化不会失败"));
        out
    }
}

/// 入网凭证：签发者对「某节点的两把钥匙属于本网络」的签名。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Membership {
    pub body: MembershipBody,
    pub issuer: PublicId,
    #[serde(with = "sig64")]
    pub sig: [u8; SIG_LEN],
}

impl Membership {
    pub fn issue(body: MembershipBody, issuer: &NodeKeys) -> Self {
        let sig = issuer.sign(&body.signing_bytes());
        Self {
            body,
            issuer: issuer.id(),
            sig,
        }
    }

    /// 验签、校验网络、校验有效期。不看链路。
    pub fn verify(&self, trust: &Trust, now: u64) -> Result<(), CredError> {
        if self.body.network != trust.network {
            return Err(CredError::Network);
        }
        if !trust.is_issuer(&self.issuer) {
            return Err(CredError::Issuer);
        }
        if !verify_signature(&self.issuer, &self.body.signing_bytes(), &self.sig) {
            return Err(CredError::Signature);
        }
        if self.body.not_after != 0 && now > self.body.not_after {
            return Err(CredError::Expired);
        }
        Ok(())
    }

    /// 凭证里绑的 DH 公钥是不是这一把。
    pub fn binds(&self, dh: &[u8; KEY_LEN]) -> bool {
        &self.body.dh == dh
    }
}

/// 信任集：网络名加受信任签发者公钥。
///
/// v0 的签发者只有建网者自己。委派签发者（根签发给管理节点）在 M3 落地。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Trust {
    pub network: String,
    pub issuers: Vec<PublicId>,
}

impl Trust {
    pub fn new(network: &str, issuer: PublicId) -> Self {
        Self {
            network: network.to_string(),
            issuers: vec![issuer],
        }
    }

    pub fn is_issuer(&self, id: &PublicId) -> bool {
        self.issuers.iter().any(|item| item == id)
    }

    pub fn add_issuer(&mut self, id: PublicId) {
        if !self.is_issuer(&id) {
            self.issuers.push(id);
        }
    }
}

/// 凭证类错误。全栈共用。
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CredError {
    /// 字节不符合格式。
    #[error("字节格式不合法")]
    Malformed,
    /// 网络名不匹配。
    #[error("网络名不匹配")]
    Network,
    /// 签发者不在信任集。
    #[error("签发者不在信任集")]
    Issuer,
    /// 签名无效。
    #[error("签名无效")]
    Signature,
    /// 已过期。
    #[error("凭证已过期")]
    Expired,
    /// 凭证绑定的 DH 公钥与链路不符。
    #[error("凭证绑定的 DH 公钥与链路不符")]
    DhMismatch,
    /// 入网码已被用过。
    #[error("入网码已被用过")]
    Replayed,
    /// 入网请求的自证签名无效。
    #[error("入网请求的自证签名无效")]
    ClaimProof,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (NodeKeys, Trust) {
        let issuer = NodeKeys::generate();
        let trust = Trust::new("home", issuer.id());
        (issuer, trust)
    }

    fn member(issuer: &NodeKeys, keys: &NodeKeys) -> Membership {
        Membership::issue(
            MembershipBody {
                network: "home".to_string(),
                node: keys.id(),
                dh: keys.dh_public(),
                name: "n1".to_string(),
                not_after: 0,
            },
            issuer,
        )
    }

    #[test]
    fn 合法凭证通过校验() {
        let (issuer, trust) = setup();
        let keys = NodeKeys::generate();
        let membership = member(&issuer, &keys);
        assert!(membership.verify(&trust, 100).is_ok());
        assert!(membership.binds(&keys.dh_public()));
    }

    #[test]
    fn 换一把_dh_钥即失败() {
        let (issuer, _trust) = setup();
        let keys = NodeKeys::generate();
        let other = NodeKeys::generate();
        let membership = member(&issuer, &keys);
        assert!(!membership.binds(&other.dh_public()));
    }

    #[test]
    fn 改动正文即签名失效() {
        let (issuer, _trust) = setup();
        let keys = NodeKeys::generate();
        let mut membership = member(&issuer, &keys);
        membership.body.name = "冒名".to_string();
        assert_eq!(membership.verify(&_trust, 100).err(), Some(CredError::Signature));
    }

    #[test]
    fn 过期即拒绝() {
        let (issuer, trust) = setup();
        let keys = NodeKeys::generate();
        let membership = Membership::issue(
            MembershipBody {
                network: "home".to_string(),
                node: keys.id(),
                dh: keys.dh_public(),
                name: "n1".to_string(),
                not_after: 50,
            },
            &issuer,
        );
        assert_eq!(membership.verify(&trust, 60).err(), Some(CredError::Expired));
    }

    #[test]
    fn 别的网络即拒绝() {
        let (issuer, _) = setup();
        let keys = NodeKeys::generate();
        let membership = member(&issuer, &keys);
        let other_trust = Trust::new("work", issuer.id());
        assert_eq!(membership.verify(&other_trust, 100).err(), Some(CredError::Network));
    }
}
