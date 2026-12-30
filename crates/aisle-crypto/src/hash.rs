//! BLAKE3 内容哈希。
//!
//! 直接复用 `blake3` 的标准实现，不做自造截断或编码：对外显示统一为 64 位小写
//! 十六进制字符串，与 `iroh-blobs` 的 `Hash` 文本形式一致。

use std::fmt;
use std::io::{self, Read};
use std::str::FromStr;

/// BLAKE3 哈希的字节长度。
pub const CONTENT_HASH_LEN: usize = 32;

/// 内容哈希（BLAKE3-256 原始字节）。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ContentHash([u8; CONTENT_HASH_LEN]);

/// 解析十六进制内容哈希失败。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HashParseError {
    /// 十六进制字符串长度不是 64。
    #[error("expected {CONTENT_HASH_LEN} bytes of hex-encoded BLAKE3 hash, got {0} hex characters")]
    InvalidLength(usize),
    /// 字符串包含非十六进制字符。
    #[error("invalid hex in BLAKE3 hash")]
    InvalidHex,
}

impl ContentHash {
    /// 由 32 字节原始摘要构造。
    pub const fn from_bytes(bytes: [u8; CONTENT_HASH_LEN]) -> Self {
        Self(bytes)
    }

    /// 返回 32 字节原始摘要。
    pub const fn as_bytes(&self) -> &[u8; CONTENT_HASH_LEN] {
        &self.0
    }

    /// 64 位小写十六进制。
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// 从 64 位十六进制解析。
    pub fn from_hex(s: &str) -> Result<Self, HashParseError> {
        let bytes = hex::decode(s).map_err(|_| {
            if s.len() != CONTENT_HASH_LEN * 2 {
                HashParseError::InvalidLength(s.len())
            } else {
                HashParseError::InvalidHex
            }
        })?;
        let bytes: [u8; CONTENT_HASH_LEN] = bytes
            .try_into()
            .map_err(|_| HashParseError::InvalidLength(s.len()))?;
        Ok(Self(bytes))
    }

    /// 对内存字节计算 BLAKE3。
    pub fn of(data: &[u8]) -> Self {
        Self(*blake3::hash(data).as_bytes())
    }

    /// 对流式读取全部字节计算 BLAKE3，用固定大小缓冲避免一次性占用大内存。
    pub fn of_reader<R: Read>(mut reader: R) -> io::Result<Self> {
        let mut hasher = blake3::Hasher::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let read = reader.read(&mut buf)?;
            if read == 0 {
                break;
            }
            hasher.update(&buf[..read]);
        }
        Ok(Self(*hasher.finalize().as_bytes()))
    }
}

impl fmt::Display for ContentHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

impl fmt::Debug for ContentHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ContentHash({})", self.to_hex())
    }
}

impl FromStr for ContentHash {
    type Err = HashParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl From<[u8; CONTENT_HASH_LEN]> for ContentHash {
    fn from(bytes: [u8; CONTENT_HASH_LEN]) -> Self {
        Self(bytes)
    }
}

/// 计算内存字节的 BLAKE3 哈希。
#[must_use]
pub fn hash(data: &[u8]) -> ContentHash {
    ContentHash::of(data)
}

/// 流式计算 BLAKE3 哈希。
///
/// # Errors
///
/// 底层读取失败时返回 [`io::Error`]。
pub fn hash_reader<R: Read>(reader: R) -> io::Result<ContentHash> {
    ContentHash::of_reader(reader)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_blake3_vector() {
        // BLAKE3 官方测试向量：空输入。
        let expected = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262";
        assert_eq!(hash(b"").to_hex(), expected);
        assert_eq!(hash(b"").as_bytes().len(), CONTENT_HASH_LEN);
    }

    #[test]
    fn blake3_known_abc_vector() {
        // BLAKE3 官方测试向量：输入 "abc"。
        assert_eq!(
            hash(b"abc").to_hex(),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
    }

    #[test]
    fn hex_roundtrip_and_parse_errors() {
        let h = hash(b"aisle");
        let s = h.to_hex();
        assert_eq!(s.len(), 64);
        assert_eq!(s, s.to_lowercase());
        assert_eq!(ContentHash::from_hex(&s).unwrap(), h);
        assert_eq!(s.parse::<ContentHash>().unwrap(), h);

        assert!(matches!(
            ContentHash::from_hex("abc"),
            Err(HashParseError::InvalidLength(3))
        ));
        assert!(matches!(
            ContentHash::from_hex(&"z".repeat(64)),
            Err(HashParseError::InvalidHex)
        ));
    }

    #[test]
    fn reader_matches_slice() {
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        let from_slice = hash(&data);
        let from_reader = hash_reader(data.as_slice()).unwrap();
        assert_eq!(from_slice, from_reader);
    }

    #[test]
    fn one_bit_change_changes_hash() {
        let mut a = vec![0u8; 1024];
        let h1 = hash(&a);
        a[1023] ^= 1;
        let h2 = hash(&a);
        assert_ne!(h1, h2);
    }
}

/// 域分隔字符串：L3 虚拟网络前缀派生（`docs/prd/vpn-app.md` §3）。
const VIRTUAL_PREFIX_DOMAIN: &[u8] = b"aisle/virtual-prefix/v1\0";

/// 由网络名与集群根公钥确定性派生虚拟 IPv6 网络前缀（高 64 位）。
///
/// 规则：`BLAKE3(b"aisle/virtual-prefix/v1\0" || root_key_bytes || 0 || network_name)`
/// 的前 8 字节（大端），高字节强制 `0xfd`（IPv6 ULA `fd00::/8`，与 PRD 的
/// `fd00:xxxx::/64` 一致），保留低 56 位摘要，因此结果非 0 且同集群所有节点
/// （共享网络名与根公钥）算出同一值，跨重启稳定。配置里的显式前缀优先于此。
pub fn virtual_prefix_from_network(network_name: &str, root_key_bytes: &[u8]) -> u64 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(VIRTUAL_PREFIX_DOMAIN);
    hasher.update(root_key_bytes);
    hasher.update(b"\0");
    hasher.update(network_name.as_bytes());
    let digest = hasher.finalize();
    let raw = u64::from_be_bytes(digest.as_bytes()[..8].try_into().expect("8 bytes"));
    0xfd00_0000_0000_0000 | (raw & 0x00ff_ffff_ffff_ffff)
}

#[cfg(test)]
mod virtual_prefix_tests {
    use super::virtual_prefix_from_network;

    #[test]
    fn virtual_prefix_is_deterministic_ula_and_input_sensitive() {
        let key = [7u8; 32];
        let p = virtual_prefix_from_network("dev-cluster", &key);
        assert_eq!(p, virtual_prefix_from_network("dev-cluster", &key));
        assert_ne!(p, 0);
        assert_eq!(p >> 56, 0xfd, "high byte must be 0xfd (ULA)");
        assert_ne!(p, virtual_prefix_from_network("other-cluster", &key));
        assert_ne!(p, virtual_prefix_from_network("dev-cluster", &[8u8; 32]));
    }
}
