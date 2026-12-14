//! 入网码。
//!
//! 入网码是一条由签发者签名的授权：允许持码者凭自己的公钥换一张入网凭证。
//! 码里不含持码者公钥（签发时还不知道对方是谁），所以它是一条无记名凭证。
//! 风险与缓解：
//! - 单次使用：签发端记已用 nonce，重放直接拒。
//! - 有效期短：缺省一小时，适合当面临时给朋友。
//! - 分发靠人：当面抄、二维码、可信的聊天渠道，不走网络广播。
//! 码泄露且被抢先兑换，损失是「一台陌生设备进了网络」。因此高价值网络应当
//! 用硬件根档（M3）：签发前需要按下 passkey。

use std::collections::BTreeMap;

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::identity::{
    sig64, verify_signature, CredError, Membership, MembershipBody, NodeKeys, PublicId, Trust,
    KEY_LEN, SIG_LEN,
};

const AUTH_KEY_TAG: &[u8] = b"aisle/authkey/v1";
const CLAIM_TAG: &[u8] = b"aisle/claim/v1";
const CODE_PREFIX: &str = "aisle-";

/// 入网码正文。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthKeyBody {
    pub network: String,
    pub nonce: [u8; 8],
    /// unix 秒。
    pub not_after: u64,
    pub label: String,
}

impl AuthKeyBody {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut out = AUTH_KEY_TAG.to_vec();
        out.extend(postcard::to_allocvec(self).expect("序列化不会失败"));
        out
    }
}

/// 一条签好名的入网码。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuthKey {
    pub body: AuthKeyBody,
    pub issuer: PublicId,
    #[serde(with = "sig64")]
    pub sig: [u8; SIG_LEN],
}

impl AuthKey {
    pub fn issue(body: AuthKeyBody, issuer: &NodeKeys) -> Self {
        let sig = issuer.sign(&body.signing_bytes());
        Self {
            body,
            issuer: issuer.id(),
            sig,
        }
    }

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

    /// 给码加上可读分组，便于手抄。
    pub fn encode(&self) -> String {
        let raw = postcard::to_allocvec(self).expect("序列化不会失败");
        let text = base32::encode(base32::Alphabet::Crockford, &raw).to_lowercase();
        let mut out = String::with_capacity(text.len() + text.len() / 4 + CODE_PREFIX.len() + 1);
        out.push_str(CODE_PREFIX);
        for (index, ch) in text.chars().enumerate() {
            if index > 0 && index % 4 == 0 {
                out.push('-');
            }
            out.push(ch);
        }
        out
    }

    pub fn decode(text: &str) -> Result<Self, CredError> {
        let lowered = text.trim().to_lowercase();
        let body = lowered.strip_prefix(CODE_PREFIX).unwrap_or(&lowered);
        let cleaned: String = body
            .chars()
            .filter(|ch| *ch != '-' && !ch.is_whitespace())
            .collect();
        let raw = base32::decode(base32::Alphabet::Crockford, &cleaned.to_uppercase())
            .ok_or(CredError::Malformed)?;
        postcard::from_bytes(&raw).map_err(|_| CredError::Malformed)
    }
}

/// 入网请求。持码者自证拥有所声明的两把钥匙。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Claim {
    pub auth: AuthKey,
    pub node: PublicId,
    pub dh: [u8; KEY_LEN],
    pub name: String,
    #[serde(with = "sig64")]
    pub proof: [u8; SIG_LEN],
}

fn claim_bytes(nonce: &[u8; 8], node: &PublicId, dh: &[u8; KEY_LEN], name: &str) -> Vec<u8> {
    let mut out = CLAIM_TAG.to_vec();
    out.extend(nonce);
    out.extend(node.as_bytes());
    out.extend(dh);
    out.extend(postcard::to_allocvec(name).expect("序列化不会失败"));
    out
}

impl Claim {
    pub fn new(auth: AuthKey, keys: &NodeKeys, name: &str) -> Self {
        let node = keys.id();
        let dh = keys.dh_public();
        let proof = keys.sign(&claim_bytes(&auth.body.nonce, &node, &dh, name));
        Self {
            auth,
            node,
            dh,
            name: name.to_string(),
            proof,
        }
    }

    pub fn verify_proof(&self) -> bool {
        verify_signature(
            &self.node,
            &claim_bytes(&self.auth.body.nonce, &self.node, &self.dh, &self.name),
            &self.proof,
        )
    }
}

/// 签发端。持有签发者私钥与已用码记录。
pub struct Issuer {
    keys: NodeKeys,
    trust: Trust,
    used: BTreeMap<[u8; 8], u64>,
    member_ttl_secs: u64,
}

impl Issuer {
    pub fn new(keys: NodeKeys, trust: Trust) -> Self {
        Self {
            keys,
            trust,
            used: BTreeMap::new(),
            member_ttl_secs: 0,
        }
    }

    pub fn trust(&self) -> &Trust {
        &self.trust
    }

    pub fn id(&self) -> PublicId {
        self.keys.id()
    }

    /// 生成一条入网码。
    pub fn auth_key(&self, label: &str, ttl_secs: u64, now: u64) -> AuthKey {
        let mut nonce = [0u8; 8];
        OsRng.fill_bytes(&mut nonce);
        AuthKey::issue(
            AuthKeyBody {
                network: self.trust.network.clone(),
                nonce,
                not_after: now.saturating_add(ttl_secs),
                label: label.to_string(),
            },
            &self.keys,
        )
    }

    /// 兑换入网码，签发成员凭证。
    ///
    /// 调用方必须先确认 claim 里的 dh 与本条链路的 Noise 静态公钥一致，
    /// 否则凭证可能绑到别人头上。
    pub fn redeem(&mut self, claim: &Claim, now: u64) -> Result<Membership, CredError> {
        claim.auth.verify(&self.trust, now)?;
        if self.used.contains_key(&claim.auth.body.nonce) {
            return Err(CredError::Replayed);
        }
        if !claim.verify_proof() {
            return Err(CredError::ClaimProof);
        }
        self.used.insert(claim.auth.body.nonce, now);
        let not_after = if self.member_ttl_secs == 0 {
            0
        } else {
            now.saturating_add(self.member_ttl_secs)
        };
        Ok(Membership::issue(
            MembershipBody {
                network: self.trust.network.clone(),
                node: claim.node,
                dh: claim.dh,
                name: claim.name.clone(),
                not_after,
            },
            &self.keys,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (Issuer, Trust) {
        let keys = NodeKeys::generate();
        let trust = Trust::new("home", keys.id());
        (Issuer::new(keys, trust.clone()), trust)
    }

    #[test]
    fn 入网码可以编码再解码() {
        let (issuer, _) = setup();
        let key = issuer.auth_key("朋友", 3600, 1000);
        let text = key.encode();
        let back = AuthKey::decode(&text).expect("应当可解码");
        assert_eq!(back.body.nonce, key.body.nonce);
        assert_eq!(back.body.label, "朋友");
    }

    #[test]
    fn 兑换成功后码失效() {
        let (mut issuer, trust) = setup();
        let key = issuer.auth_key("朋友", 3600, 1000);
        let guest = NodeKeys::generate();
        let claim = Claim::new(key, &guest, "guest");
        let membership = issuer.redeem(&claim, 1000).expect("首次应当成功");
        assert!(membership.verify(&trust, 1000).is_ok());
        assert_eq!(membership.body.node, guest.id());
        assert_eq!(issuer.redeem(&claim, 1000).err(), Some(CredError::Replayed));
    }

    #[test]
    fn 过期码拒绝() {
        let (mut issuer, _) = setup();
        let key = issuer.auth_key("朋友", 60, 1000);
        let guest = NodeKeys::generate();
        let claim = Claim::new(key, &guest, "guest");
        assert_eq!(issuer.redeem(&claim, 2000).err(), Some(CredError::Expired));
    }

    #[test]
    fn 冒名请求被拒() {
        let (mut issuer, _) = setup();
        let key = issuer.auth_key("朋友", 3600, 1000);
        let guest = NodeKeys::generate();
        let other = NodeKeys::generate();
        let mut claim = Claim::new(key, &guest, "guest");
        claim.node = other.id();
        assert_eq!(issuer.redeem(&claim, 1000).err(), Some(CredError::ClaimProof));
    }

    #[test]
    fn 网络名不符的码被拒() {
        let keys = NodeKeys::generate();
        let work = Trust::new("work", keys.id());
        let issuer = Issuer::new(keys, work.clone());
        let key = issuer.auth_key("朋友", 3600, 1000);
        assert!(key.verify(&work, 1000).is_ok());
        let home = Trust::new("home", work.issuers[0]);
        assert_eq!(key.verify(&home, 1000).err(), Some(CredError::Network));
    }
}
