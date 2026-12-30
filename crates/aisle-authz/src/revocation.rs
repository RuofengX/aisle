//! 基于官方 `revocation_identifiers()` 原始字节的吊销集合。
//!
//! 依据：
//! * docs/prd/authz.md §4 — 取官方 `revocation_identifiers()` 返回的全部块
//!   吊销标识原始字节（`Vec<Vec<u8>>`），**不比较 Base64 字符串**。
//! * 任一标识命中即拒绝；吊销 authority 块的标识会连带使所有派生令牌失效，
//!   因为 `revocation_identifiers()` 同时包含每个块的标识，而子令牌继承了
//!   父令牌全部块的标识。
//! * 吊销集是只增集合（`crdts::GSet`），本 crate 只做只读快照查询，不引入
//!   网络同步。

use std::collections::HashSet;

use biscuit_auth::Biscuit;

use crate::AuthzError;

/// 本地吊销集快照。
///
/// 由 `aisle-sync` 的 `crdts::GSet` 同步层或本机管理面维护，传入验证函数。
/// 内部用 `HashSet<Vec<u8>>` 保存原始字节，支持无成本查询。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RevocationSet {
    ids: HashSet<Vec<u8>>,
}

impl RevocationSet {
    /// 创建空吊销集。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 从迭代器构造（例如从同步层的 `GSet` 投影）。
    #[must_use]
    pub fn from_identifiers<I, B>(ids: I) -> Self
    where
        I: IntoIterator<Item = B>,
        B: AsRef<[u8]>,
    {
        Self {
            ids: ids.into_iter().map(|b| b.as_ref().to_vec()).collect(),
        }
    }

    /// 加入一个原始吊销标识（只增）。已存在时不报错。
    pub fn insert(&mut self, id: impl AsRef<[u8]>) {
        self.ids.insert(id.as_ref().to_vec());
    }

    /// 加入另一个集合的全部标识（只增）。
    pub fn extend(&mut self, other: &Self) {
        self.ids.extend(other.ids.iter().cloned());
    }

    /// 是否包含某个原始标识。
    #[must_use]
    pub fn contains(&self, id: &[u8]) -> bool {
        self.ids.contains(id)
    }

    /// 当前标识数量。
    #[must_use]
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// 只读遍历所有原始吊销标识（供同步层做 GSet 合并，不外泄可变引用）。
    pub fn iter(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.ids.iter()
    }

    /// 导出为 `Vec<Vec<u8>>` 快照（顺序不作保证）。
    #[must_use]
    pub fn to_vec(&self) -> Vec<Vec<u8>> {
        self.ids.iter().cloned().collect()
    }

    /// 是否为空。
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// 返回任意一个命中的标识（便于审计日志）。
    #[must_use]
    pub fn first_match<'a>(&self, ids: &'a [Vec<u8>]) -> Option<&'a Vec<u8>> {
        ids.iter().find(|id| self.ids.contains(*id))
    }

    /// 将 `Biscuit` 的所有块吊销标识加入集合（用于“吊销这个令牌及其后代”）。
    ///
    /// 注意：只要加入 authority 块的标识，所有派生令牌就会因
    /// `revocation_identifiers()` 包含 authority 标识而失效。
    pub fn insert_token_identifiers<K: biscuit_auth::SerializePrivateKey>(
        &mut self,
        token: &Biscuit<K>,
    ) {
        for id in token.revocation_identifiers() {
            self.ids.insert(id);
        }
    }
}

/// 检查令牌的全部吊销标识，任一命中即返回 [`AuthzError::Revoked`]。
///
/// `revocation_ids` 必须直接来自官方 `Biscuit::revocation_identifiers()`，
/// 不能是自己编码或 Base64 文本。
///
/// # Errors
///
/// 命中本地吊销集时返回 [`AuthzError::Revoked`]。
pub fn ensure_not_revoked(
    revocation_ids: &[Vec<u8>],
    revoked: &RevocationSet,
) -> Result<(), AuthzError> {
    if revoked.first_match(revocation_ids).is_some() {
        return Err(AuthzError::Revoked);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use biscuit_auth::{Biscuit, builder::*};

    fn make_token(root: &biscuit_auth::PrivateKey) -> Biscuit {
        Biscuit::builder()
            .fact(fact("node", &[string(&"00".repeat(32))]))
            .unwrap()
            .build(root)
            .unwrap()
    }

    #[test]
    fn raw_bytes_match_not_base64_text() {
        let root = biscuit_auth::PrivateKey::new();
        let token = make_token(&root);
        let ids = token.revocation_identifiers();
        assert_eq!(ids.len(), 1);
        assert!(!ids[0].is_empty());

        // 用原始字节命中。
        let mut set = RevocationSet::new();
        set.insert(&ids[0]);
        assert_eq!(ensure_not_revoked(&ids, &set), Err(AuthzError::Revoked));

        // 用 Base64 文本（而不是原始字节）不得命中。
        let text = base64_text(&ids[0]);
        assert!(!set.contains(text.as_bytes()));
        assert!(ensure_not_revoked(&ids, &set).is_err());

        // 另一个无关标识不命中。
        let mut other = RevocationSet::new();
        other.insert(b"unrelated".as_slice());
        assert!(ensure_not_revoked(&ids, &other).is_ok());
    }

    /// 不引入 base64 crate，手写一个仅测试用的 Base64 编码来模拟“比较文本”。
    fn base64_text(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = *chunk.get(1).unwrap_or(&0) as u32;
            let b2 = *chunk.get(2).unwrap_or(&0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((n >> 6) & 63) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(n & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    #[test]
    fn revoking_authority_invalidates_derived_tokens() {
        let root = biscuit_auth::PrivateKey::new();
        let parent = make_token(&root);
        let child = parent
            .append(BlockBuilder::new().check("check if true").unwrap())
            .unwrap();

        let parent_ids = parent.revocation_identifiers();
        let child_ids = child.revocation_identifiers();
        assert_eq!(parent_ids.len(), 1);
        assert_eq!(child_ids.len(), 2);
        // 子令牌的第一个标识就是 authority 块标识（与父令牌相同）。
        assert_eq!(child_ids[0], parent_ids[0]);

        // 只吊销 authority 标识；父子令牌都失效。
        let mut set = RevocationSet::new();
        set.insert(&parent_ids[0]);
        assert_eq!(
            ensure_not_revoked(&parent_ids, &set),
            Err(AuthzError::Revoked)
        );
        assert_eq!(
            ensure_not_revoked(&child_ids, &set),
            Err(AuthzError::Revoked)
        );

        // 只吊销子块标识；父令牌仍有效。
        let mut set2 = RevocationSet::new();
        set2.insert(&child_ids[1]);
        assert!(ensure_not_revoked(&parent_ids, &set2).is_ok());
        assert_eq!(
            ensure_not_revoked(&child_ids, &set2),
            Err(AuthzError::Revoked)
        );
    }

    #[test]
    fn insert_token_identifiers_covers_all_blocks() {
        let root = biscuit_auth::PrivateKey::new();
        let token = make_token(&root)
            .append(BlockBuilder::new().check("check if true").unwrap())
            .unwrap();
        let mut set = RevocationSet::new();
        set.insert_token_identifiers(&token);
        assert_eq!(set.len(), token.block_count());
    }

    #[test]
    fn set_is_monotonic_and_mergeable() {
        let mut a = RevocationSet::from_identifiers([b"x".as_slice(), b"y".as_slice()]);
        let b = RevocationSet::from_identifiers([b"y".as_slice(), b"z".as_slice()]);
        a.extend(&b);
        assert_eq!(a.len(), 3);
        assert!(a.contains(b"x") && a.contains(b"y") && a.contains(b"z"));
        assert!(!a.is_empty());
    }
}
