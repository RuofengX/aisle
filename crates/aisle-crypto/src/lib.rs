//! aisle S1：密码学与身份编码的薄封装。
//!
//! 本 crate 只做三件事，不定义任何新协议或新密文格式：
//!
//! 1. **BLAKE3 内容哈希**（[`hash`] / [`ContentHash`]），与 `iroh-blobs` 使用的哈希一致。
//! 2. **Ed25519 与 `iroh` `EndpointId` 之间的零歧义转换**，以及统一的
//!    签名/验签辅助（[`sign`] / [`verify`]）。`EndpointId` 就是 Ed25519 公钥本身，
//!    所有密钥角色都复用这一编码。
//! 3. **秘密清零与恒定时间比较**（[`SecretSeed`] / [`ct_eq`] / [`zeroize_bytes`]）。
//!
//! 不负责：网络、Biscuit 令牌策略、age 密文格式、Minisign 签名。这些分别由
//! `aisle-authz` 调用成熟 crate 完成。

#![forbid(unsafe_code)]

mod hash;
mod keys;
mod secret;

pub use hash::{
    CONTENT_HASH_LEN, ContentHash, HashParseError, hash, hash_reader,
    virtual_prefix_from_network,
};
pub use keys::{
    EndpointId, KeyError, PUBLIC_KEY_LEN, SIGNATURE_LEN, SecretKey, endpoint_id_from_bytes,
    endpoint_id_from_hex, endpoint_id_from_z32, endpoint_id_of_verifying, endpoint_id_to_bytes,
    endpoint_id_to_hex, endpoint_id_to_z32, secret_key_from_seed, sign, sign_with,
    signing_key_from_seed, verify, verifying_key_of,
};
pub use secret::{SecretSeed, ct_eq, zeroize_bytes, zeroize_string};
