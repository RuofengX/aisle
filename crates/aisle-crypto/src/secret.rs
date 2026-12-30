//! 秘密字节的清零与恒定时间比较辅助。
//!
//! 用 `zeroize` 的官方实现，不自造清零逻辑。

use zeroize::{Zeroize, ZeroizeOnDrop};

/// 32 字节 Ed25519 种子包装：不实现 `Debug`/`Clone`，`Drop` 时自动清零。
///
/// 根钥、节点密钥与发布钥都以种子形式短暂存在内存中，用完即丢弃。
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretSeed([u8; 32]);

impl SecretSeed {
    /// 从 32 字节原始种子构造。
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// 短暂借出种子字节，调用方不得将其长期保存或写盘。
    #[must_use]
    pub const fn expose(&self) -> &[u8; 32] {
        &self.0
    }

    /// 手动立即清零（不依赖 `Drop` 时机）。
    pub fn wipe(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for SecretSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretSeed(..)")
    }
}

/// 清零任意可变字节缓冲区。
///
/// 对应 `zeroize_derive` 无法覆盖的场景（例如从临时 `Vec<u8>` 解密出的明文）。
pub fn zeroize_bytes(bytes: &mut [u8]) {
    bytes.zeroize();
}

/// 清零字符串内容（先将字节清零，再置空）。
///
/// 用于口令等短时字符输入。注意：已经拷贝出去的 `String` 拷贝不在控制范围内。
pub fn zeroize_string(s: &mut String) {
    // SAFETY: 不需要 unsafe，直接使用 zeroize 对 String 的实现。
    s.zeroize();
}

/// 恒定时间字节比较，避免通过提前返回泄露秘密内容。
///
/// 长度不同直接返回 `false`（长度本身不是秘密）。
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_seed_debug_is_redacted() {
        let seed = SecretSeed::new([9u8; 32]);
        assert_eq!(format!("{seed:?}"), "SecretSeed(..)");
        assert_eq!(seed.expose(), &[9u8; 32]);
    }

    #[test]
    fn secret_seed_wipe_clears_bytes() {
        let mut seed = SecretSeed::new([1u8; 32]);
        seed.wipe();
        assert_eq!(seed.expose(), &[0u8; 32]);
    }

    #[test]
    fn zeroize_helpers_clear_buffers() {
        let mut b = vec![5u8; 16];
        zeroize_bytes(&mut b);
        assert!(b.iter().all(|&x| x == 0));

        let mut s = String::from("hunter2");
        zeroize_string(&mut s);
        assert!(s.is_empty());
    }

    #[test]
    fn ct_eq_matches_equality() {
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"ab"));
    }
}
