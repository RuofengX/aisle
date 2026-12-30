# aisle-authz（S5）

纯离线权限与签名验证库。只依赖内部 crate `aisle-crypto`；外部用 `biscuit-auth` 7.1（Ed25519）、`minisign` 0.11 / `minisign-verify` 0.3、`age` 0.13、`tonic` 0.14。不发起网络连接，吊销集与时间由调用方传入。

## 公开 API

### 根钥与身份（`root`）
- `RootKey`：`generate`、`from_seed`、`to_seed`（`Zeroizing<Vec<u8>>`）、`public`、`as_biscuit_private`（不实现 `Debug`）。
- `RootPublicKey`：`from_bytes`、`from_hex`、`to_bytes`、`to_hex`、`as_biscuit_public`。
- `ensure_peer_matches_node(peer: &EndpointId, node_hex: &str)`、`parse_endpoint_id`。

### 限额与吊销（`limits`、`revocation`）
- `AuthzLimits::strict()`：仅 `Algorithm::Ed25519`、64 KiB、8 块、`max_steps = 10_000`、禁止第三方外部签名块；支持 `with_max_steps` / `with_max_blocks` / `with_max_token_size`。
- `RevocationSet`：`insert`（原始字节）、`insert_token_identifiers`、`from_identifiers`、`extend`、`contains`、`first_match`。
- `ensure_not_revoked`：任一官方 `revocation_identifiers()` 原始字节命中即拒绝（比较原始 `Vec<u8>`，绝不比较 Base64 字符串）。

### 成员令牌（`member`）
- `issue_member_token(root, node, name, groups, now_unix, ttl_seconds)` — 写入 `node`、`name`（可选）、`group`（多个）与官方 `check_expiration_date`。
- `verify_member_token` / `verify_member_token_with_limits` / `verify_member_token_base64`：严格限额验签 → 吊销检查 → `peer == node`（Rust 快检 + Datalog `peer($p), node($p) trusting authority`）→ TTL。
- `parse_member_claims` → `MemberClaims { node, name, groups, expires_at_unix, revocation_ids, block_count }`。

### 能力令牌与衰减（`capability`）
- `issue_capability_token(root, &CapabilityQuery)` — 写入 `node`、`app`、`right(命名空间前缀, 操作)` 与 TTL。
- 离线衰减：`attenuate_resource_prefix`、`attenuate_operation`、`attenuate_expiration`（均基于 `append` 追加 `check`，只能收紧；策略只信任 authority 的 `right`，衰减块里 append 假 `right` 无效）；`seal_capability_token`（官方 `seal()`）。
- `verify_capability_token` / `verify_capability_token_with_limits` / `verify_capability_token_base64` → `CapabilityClaims`（含 `sealed` 标识）。
- gRPC 承载辅助：`encode_token_base64`、`decode_authorization_header`（`Bearer <biscuit>`）、`extract_bearer_from_metadata(&MetadataMap)`。

### 本机策略与双侧授权（`policy`）
- `LocalPolicy`：默认拒绝；`allow(LocalGrant)` / `with_grant`、`deny_peer`（本机黑名单）；`check_shell` / `approve_shell`（裸 shell 默认拒绝，必须本机主人显式批准且租约 ≤ 15 分钟 `MAX_SHELL_LEASE_SECONDS`）。
- `authorize_local`（本机单侧）、`authorize_effective` / `evaluate_effective`（双侧授权交集，本机有一票否决权），参数上下文为 `VerifyContext { root, peer, revoked, now_unix }`。
- `impl From<AuthzError> for tonic::Status`：标准 `UNAUTHENTICATED` / `PERMISSION_DENIED` / `RESOURCE_EXHAUSTED` 映射。

### 发布信任与 Minisign（`publisher`）
- `issue_publisher_policy` / `verify_publisher_policy` — 根钥签发与离线验证（`release_key("<完整32字节公钥 hex>")`、`policy_epoch`、可选 TTL），只信任 `authority` 作用域。
- `PublisherPolicySet::apply` — 按 `policy_epoch` 大者胜合并可信发布者策略。
- `verify_minisign_ed25519` — 双重验签（`minisign` 0.11 与 `minisign-verify` 0.3），强制 `KeyAlgorithm::Ed25519` 与 `allow_legacy = false`（`is_prehashed()`），以完整 32 字节公钥做密码学验签而非 8 字节 key ID。
- `verify_release_signature` / `verify_release_with_policy`（配 `ReleaseCheckContext`） — 核对 bundle BLAKE3、开发者签名与策略信任、`revision_seq` 不回退、本机策略允许。

### 密钥文件包裹（`keywrap`）
- `encrypt_seed_scrypt` / `encrypt_seed_scrypt_with_work_factor` / `decrypt_seed_scrypt`（返回 `SecretSeed`，错误口令返回 `KeywrapError::Decrypt`）。
- `generate_pq_identity` → `PqKeyPair`（`age1pq...` recipient 与 `AGE-SECRET-KEY-...` identity）、`encrypt_seed_pq` / `decrypt_seed_pq`。
- `wrap_seed_dual` / `wrap_seed_dual_with_work_factor` → `DualWrappedSeed`（两个独立的平行标准 age 文件，`root-key.pass.age` 与 `root-key.recovery.age`），`write_to_dir` 与 `write_secret_file_atomic` 以 `0600` 权限原子写入。

## 测试

`cargo test -p aisle-authz` — 49 个单元测试覆盖：伪造/篡改签名、peer 不符、过期、超字节/超块数/非 Ed25519 算法拒绝、`max_steps` 超限、权限衰减与封口（seal）、防止 append `right` 提权、祖先吊销与原始字节吊销、本机否决与 shell 15 分钟上限、发布者不信任与完整公钥绑定、legacy/SLH-DSA 拒绝、bundle 篡改与版本回退、`policy_epoch` 大者胜、age 口令（含生产默认 work factor）与 `age1pq` 双路恢复。
