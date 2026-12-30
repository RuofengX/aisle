# aisle-crypto（S1）

只做基础密码学薄封装与编码转换，不定义新协议，不依赖其他内部 crate。

## 公开 API（`aisle_crypto::*`）

- **BLAKE3 哈希**（`hash.rs`）：`ContentHash`（`from_bytes` / `as_bytes` / `to_hex` / `from_hex` / `of` / `of_reader`）、`hash(&[u8])`、`hash_reader`，常量 `CONTENT_HASH_LEN = 32`。
- **Ed25519 与 `EndpointId` 转换与验签**（`keys.rs`）：
  - 类型：`EndpointId`（`iroh_base::PublicKey` 别名）、`SecretKey`（`iroh_base::SecretKey`）、`KeyError`。
  - 转换：`endpoint_id_from_bytes`、`endpoint_id_from_hex`、`endpoint_id_to_bytes`、`endpoint_id_to_hex`（小写 64 hex，用于 `node(...)`）、`endpoint_id_to_z32`、`endpoint_id_from_z32`、`endpoint_id_of_verifying`、`verifying_key_of`。
  - 签名/验签：`sign(&SecretKey, msg)`、`sign_with(&SigningKey, msg)`、`verify(&EndpointId, msg, sig)`（`verify_strict`）。
  - 种子导入：`secret_key_from_seed`、`signing_key_from_seed`（32 字节种子在 iroh 与 `ed25519-dalek` 之间映射到同一公钥）。
  - 常量：`PUBLIC_KEY_LEN = 32`、`SIGNATURE_LEN = 64`。
- **内存清零辅助**（`secret.rs`）：`SecretSeed`（Drop 自动清零、不打印秘密）、`zeroize_bytes`、`zeroize_string`、`ct_eq`（恒定时间比较）。

## 测试

`cargo test -p aisle-crypto`（16 个单元测试：官方测试向量、编码 roundtrip、跨库公钥一致、篡改验签失败、清零与 ct_eq 等）。
