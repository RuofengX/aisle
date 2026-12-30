//! aisle S5：纯离线权限与签名验证库。
//!
//! 本 crate 不打开任何 socket、不读写网络，也不自己发起同步。输入全部由调用方
//! 传入（令牌字节、已认证连接对端的 `EndpointId`、本机当前时间、本地吊销集快照、
//! 本机策略），输出为可审计的 `Claims` 或带明确原因的 [`AuthzError`]。
//!
//! 模块划分：
//!
//! * [`limits`] — `DeserializationLimits` / `AuthorizerLimits` 安全红线参数。
//! * [`root`] — 网络根钥（Ed25519）与 Biscuit 签发/验证公共封装。
//! * [`revocation`] — 基于官方 `revocation_identifiers()` 原始字节的只增吊销集。
//! * [`member`] — 成员令牌（`node` / `name` / `group` / TTL）。
//! * [`capability`] — 能力令牌、离线衰减（append/seal）、验权。
//! * [`publisher`] — `PublisherPolicy`（Biscuit）与 Minisign Ed25519 发布验签。
//! * [`policy`] — 本机策略与本侧授权交集（本机总有一票否决权）。
//! * [`keywrap`] — age 0.13 scrypt 口令与 `age1pq` 双包裹密钥文件辅助。
//!
//! 安全红线（全部写进实现并由单元测试覆盖）：
//! * Biscuit 反序列化必领 `DeserializationLimits`：限制字节/块数，签名算法
//!   仅允许 `Algorithm::Ed25519`。
//! * `AuthorizerLimits` 限制 `max_steps`，不以机器负载敏感的毫秒超时为主。
//! * 策略事实域显式声明 `trusting authority`。
//! * 验证时注入 iroh TLS 已认证的 `peer(...)`，策略要求 `peer($p)` 与 `node($p)`
//!   相等，防令牌被别的机器偷用。

#![forbid(unsafe_code)]

pub mod capability;
pub mod keywrap;
pub mod yubikey;
pub mod limits;
pub mod member;
pub mod policy;
pub mod publisher;
pub mod revocation;
pub mod root;

pub use capability::{
    CapabilityClaims, CapabilityQuery, CapabilityRequest, attenuate_expiration,
    attenuate_operation, attenuate_resource_prefix, decode_authorization_header,
    encode_token_base64, extract_bearer_from_metadata, issue_capability_token,
    seal_capability_token, verify_capability_token, verify_capability_token_base64,
    verify_capability_token_with_limits,
};
pub use keywrap::{
    DualWrappedSeed, KeywrapError, PqKeyPair, decrypt_seed_pq, decrypt_seed_scrypt,
    encrypt_seed_pq, encrypt_seed_scrypt, encrypt_seed_scrypt_with_work_factor,
    generate_pq_identity, wrap_seed_dual, wrap_seed_dual_with_work_factor,
    write_secret_file_atomic,
};
pub use limits::{AuthzLimits, MAX_TOKEN_BYTES};
pub use member::{
    MemberClaims, decode_base64_url_safe, issue_member_token, parse_member_claims,
    verify_member_token, verify_member_token_base64, verify_member_token_with_limits,
};
pub use policy::{
    CAP_DB_NAMESPACE, CAP_KV_PREFIX, CAP_METHOD, CAP_PATH_PREFIX, CAP_SHELL, Decision, LocalGrant,
    LocalPolicy, MAX_SHELL_LEASE_SECONDS, ShellApproval, ShellError, VerifyContext,
    authorize_effective, authorize_local, evaluate_effective,
};
pub use publisher::{
    PublisherPolicyClaims, PublisherPolicySet, RELEASE_DESCRIPTOR_FORMAT_VERSION,
    ReleaseCheckContext, ReleaseClaims, ReleaseError, TrustedReleaseKey, VerifiedRelease,
    issue_publisher_policy, verify_minisign_ed25519, verify_publisher_policy,
    verify_release_signature, verify_release_with_policy,
};
pub use revocation::{RevocationSet, ensure_not_revoked};
pub use root::{RootKey, RootPublicKey, ensure_peer_matches_node};

use thiserror::Error;

/// 验证过程的统一错误类型。每个变体都对应一条可测试的安全红线。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AuthzError {
    /// 令牌序列化/格式/签名/限额不合法（包含 DeserializationLimits 拒绝）。
    #[error("invalid token: {0}")]
    InvalidToken(String),
    /// 令牌已被本地吊销集命中（可能是 authority 块或任一派生块）。
    #[error("token is revoked (matched revocation identifier)")]
    Revoked,
    /// 令牌中的 `node` 与已认证连接的 `peer` 不相等。
    #[error("token peer mismatch: token is bound to {token_node}, connection is from {peer}")]
    PeerMismatch {
        /// 令牌里 `node(...)` 的值。
        token_node: String,
        /// iroh TLS 已认证的远端 `EndpointId` 小写十六进制。
        peer: String,
    },
    /// 令牌未携带可解析的过期时间。
    #[error("token has no expiration time")]
    MissingExpiry,
    /// 令牌已过期。
    #[error("token expired at {expires_at_unix} (now {now_unix})")]
    Expired {
        /// 过期 Unix 秒。
        expires_at_unix: i64,
        /// 当前 Unix 秒。
        now_unix: i64,
    },
    /// Datalog 策略未授予所需权限。
    #[error("authorization denied: {0}")]
    Denied(String),
    /// Datalog 计算超出 `AuthorizerLimits`（如 max_steps）。
    #[error("authorizer limit exceeded: {0}")]
    RunLimit(String),
    /// 根公钥缺失或解析失败。
    #[error("invalid root key: {0}")]
    InvalidRootKey(String),
    /// 令牌签发/追加失败。
    #[error("token issuing failed: {0}")]
    IssueFailed(String),
    /// 本机策略未允许该操作（本机否决）。
    #[error("local policy denied: {0}")]
    LocalDenied(String),
    /// 底层读取错误（例如流式读取密钥文件）。
    #[error("i/o error: {0}")]
    Io(String),
}
