//! 开发者发布信任（`PublisherPolicy` Biscuit）与 Minisign Ed25519 签名验证。
//!
//! 依据：
//! * docs/prd/authz.md §6 — 发布描述为固定字段的规范化 JSON，用 Minisign
//!   Ed25519 签名产生标准 `.minisig`（显式 `KeyAlgorithm::Ed25519`，
//!   `allow_legacy = false`）。信任绑定不靠 8 字节短 key ID：根钥签发的
//!   `PublisherPolicy`（Biscuit）包含 `release_key("<完整公钥 hex>")`。
//! * 验证顺序：验 Minisign 签名（含完整公钥匹配）→ 查该公钥在
//!   `PublisherPolicy` 中且未吊销 → 核对发布描述里的 bundle BLAKE3 与实际
//!   拉取的 bundle 一致 → 核对版本不回退 → 本机策略允许。
//!
//! 为什么用完整 32 字节公钥做密码学验签：
//! Minisign `.minisig` 中只内嵌 8 字节 key ID，而 `PublisherPolicy` 记录完整
//! 32 字节 Ed25519 公钥。验证时用 `PublisherPolicy` 里的完整 32 字节公钥来构
//! 造验签公钥对象（keynum 字段仅用于满足 minisign 的头部一致性检查，不作为
//! 信任依据）。因此即使伪造者碰撞了 8 字节 keynum，Ed25519 验签也必然失败。

use std::io::Cursor;

use biscuit_auth::Biscuit;
use biscuit_auth::builder::{AuthorizerBuilder, fact, string};
use biscuit_auth::builder_ext::BuilderExt;
use minisign::{KeyAlgorithm, PublicKey, SignatureBox};
use serde::Deserialize;

use crate::AuthzError;
use crate::limits::AuthzLimits;
use crate::policy::LocalPolicy;
use crate::revocation::{RevocationSet, ensure_not_revoked};
use crate::root::RootKey;
use crate::root::RootPublicKey;

/// 发布描述 `format_version` 的当前固定值。
pub const RELEASE_DESCRIPTOR_FORMAT_VERSION: u32 = 1;

/// `PublisherPolicy` 中的发布者公钥事实名。
pub const FACT_RELEASE_KEY: &str = "release_key";
/// 策略版本号事实名。
pub const FACT_POLICY_EPOCH: &str = "policy_epoch";

/// 已验证 `PublisherPolicy` 中提取的可信开发者公钥。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TrustedReleaseKey {
    /// 完整 32 字节 Ed25519 公钥。
    pub public_key_bytes: [u8; 32],
    /// 小写十六进制（64 字符），与 `release_key` fact 一致。
    pub hex: String,
    /// 该策略的策略版本号。
    pub policy_epoch: i64,
}

/// 经过完整验证（根签名、限额、未吊销、未过期、Datalog check）的 `PublisherPolicy` 声明。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublisherPolicyClaims {
    /// 策略声明的可信开发者完整 Ed25519 公钥 hex（去重排序）。
    pub release_keys: Vec<String>,
    /// 策略版本号（缺省为 0）。
    pub policy_epoch: i64,
    /// 可选的策略过期 Unix 秒。
    pub expires_at_unix: Option<i64>,
    /// 策略令牌的原始吊销标识。
    pub revocation_ids: Vec<Vec<u8>>,
}

impl PublisherPolicyClaims {
    /// 将 `release_key` hex 解析为完整 32 字节公钥结构。
    ///
    /// # Errors
    ///
    /// 如果某个 hex 不合法（正常验证路径不会触发），返回 [`AuthzError::InvalidToken`]。
    pub fn trusted_keys(&self) -> Result<Vec<TrustedReleaseKey>, AuthzError> {
        let mut out = Vec::with_capacity(self.release_keys.len());
        for h in &self.release_keys {
            out.push(TrustedReleaseKey {
                public_key_bytes: parse_full_ed25519_hex(h).map_err(AuthzError::InvalidToken)?,
                hex: h.clone(),
                policy_epoch: self.policy_epoch,
            });
        }
        Ok(out)
    }
}

/// 签发一张 `PublisherPolicy`（Biscuit，authority 块包含 `release_key` 与 `policy_epoch`）。
///
/// # Errors
///
/// 当某个 `release_key_hex` 不是 32 字节 hex 或 Datalog 构建失败时返回错误。
pub fn issue_publisher_policy(
    root: &RootKey,
    release_key_hexes: &[&str],
    policy_epoch: i64,
    now_unix: i64,
    ttl_seconds: Option<i64>,
) -> Result<Biscuit, AuthzError> {
    let mut builder = Biscuit::builder()
        .fact(fact(
            FACT_POLICY_EPOCH,
            &[biscuit_auth::builder::int(policy_epoch)],
        ))
        .map_err(|e| AuthzError::IssueFailed(e.to_string()))?;
    for k in release_key_hexes {
        let key = parse_full_ed25519_hex(k).map_err(AuthzError::IssueFailed)?;
        let canonical = hex::encode(key);
        builder = builder
            .fact(fact(FACT_RELEASE_KEY, &[string(&canonical)]))
            .map_err(|e| AuthzError::IssueFailed(e.to_string()))?;
    }
    if let Some(ttl) = ttl_seconds {
        let exp = now_unix
            .checked_add(ttl)
            .ok_or_else(|| AuthzError::IssueFailed("policy ttl overflow".to_string()))?;
        let exp = u64::try_from(exp)
            .map_err(|_| AuthzError::IssueFailed("negative policy expiry".to_string()))?;
        builder = builder
            .check_expiration_date(std::time::UNIX_EPOCH + std::time::Duration::from_secs(exp));
    }
    builder
        .build(root.as_biscuit_private())
        .map_err(|e| AuthzError::IssueFailed(e.to_string()))
}

/// 离线验证 `PublisherPolicy`：根公钥验签 + 严格限额 + 吊销 + TTL + Datalog。
///
/// `PublisherPolicy` 是治理策略而非连接凭证，因此**不要求** `node`/`peer` 事实，
/// 但其中的 `release_key` 必须来自 `authority` 作用域（不信任后续 append 伪造的 `release_key`）。
///
/// # Errors
///
/// 返回具体 [`AuthzError`]。
pub fn verify_publisher_policy(
    policy_bytes: &[u8],
    root: &RootPublicKey,
    revoked: &RevocationSet,
    now_unix: i64,
) -> Result<PublisherPolicyClaims, AuthzError> {
    let limits = AuthzLimits::strict();
    let token = Biscuit::from_with_limits(
        policy_bytes,
        root.as_biscuit_public(),
        &limits.deserialization,
    )
    .map_err(|e| AuthzError::InvalidToken(e.to_string()))?;

    let revocation_ids = token.revocation_identifiers();
    ensure_not_revoked(&revocation_ids, revoked)?;

    let now_u64 = u64::try_from(now_unix)
        .map_err(|_| AuthzError::InvalidToken("negative now_unix".to_string()))?;
    // 只读 authority 块的事实。
    let mut query_authorizer = AuthorizerBuilder::new()
        .scope(biscuit_auth::builder::Scope::Authority)
        .set_limits(limits.run.clone())
        .build(&token)
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?;

    let key_rows: Vec<(String,)> = query_authorizer
        .query_all("release_key($k) <- release_key($k) trusting authority")
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?;
    let mut release_keys = Vec::with_capacity(key_rows.len());
    for (k,) in key_rows {
        let key_bytes = parse_full_ed25519_hex(&k).map_err(AuthzError::InvalidToken)?;
        release_keys.push(hex::encode(key_bytes));
    }
    release_keys.sort();
    release_keys.dedup();

    let epoch_rows: Vec<(i64,)> = query_authorizer
        .query_all("policy_epoch($e) <- policy_epoch($e) trusting authority")
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?;
    // 若策略声明多个 epoch，取最大者（版本号大者胜）。
    let policy_epoch = epoch_rows.into_iter().map(|(e,)| e).max().unwrap_or(0);

    // TTL 可选：提取 `check_expiration_date` 生成的时间上界。
    let expires_at_unix = extract_policy_expiry(&token, &limits)?;
    if let Some(exp) = expires_at_unix
        && now_unix > exp
    {
        return Err(AuthzError::Expired {
            expires_at_unix: exp,
            now_unix,
        });
    }

    // 完整 Authorizer 执行所有块上的 Datalog check（含 policy TTL check）。
    // 若无 release_key（空策略）也用 allow if true 让 check 仍被执行。
    let policy_str = if release_keys.is_empty() {
        "allow if true trusting authority"
    } else {
        "allow if release_key($k) trusting authority"
    };
    let mut authorizer = AuthorizerBuilder::new()
        .fact(fact("time", &[biscuit_auth::builder::Term::Date(now_u64)]))
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?
        .policy(policy_str)
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?
        .set_limits(limits.run.clone())
        .build(&token)
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?;
    authorizer.authorize().map_err(|e| match e {
        biscuit_auth::error::Token::RunLimit(l) => AuthzError::RunLimit(l.to_string()),
        other => AuthzError::Denied(other.to_string()),
    })?;

    Ok(PublisherPolicyClaims {
        release_keys,
        policy_epoch,
        expires_at_unix,
        revocation_ids,
    })
}

fn extract_policy_expiry(token: &Biscuit, limits: &AuthzLimits) -> Result<Option<i64>, AuthzError> {
    let authorizer = AuthorizerBuilder::new()
        .set_limits(limits.run.clone())
        .build(token)
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?;
    let (_, _, checks, _) = authorizer.dump();
    let mut symbols = biscuit_auth::datalog::SymbolTable::new();
    let mut min_exp: Option<i64> = None;
    for check in &checks {
        for query in &check.queries {
            if !query.body.iter().any(|p| p.name == "time") {
                continue;
            }
            for expr in &query.expressions {
                use biscuit_auth::builder::Convert as _;
                use biscuit_auth::datalog::{Binary as DlBinary, Op as DlOp, Term as DlTerm};
                let dl_expr: biscuit_auth::datalog::Expression = expr.convert(&mut symbols);
                if let [
                    DlOp::Value(DlTerm::Variable(_)),
                    DlOp::Value(DlTerm::Date(d)),
                    DlOp::Binary(DlBinary::LessOrEqual),
                ] = dl_expr.ops.as_slice()
                {
                    let d = i64::try_from(*d).map_err(|_| {
                        AuthzError::InvalidToken("policy expiry too large".to_string())
                    })?;
                    min_exp = Some(min_exp.map_or(d, |cur| cur.min(d)));
                }
            }
        }
    }
    Ok(min_exp)
}

fn parse_full_ed25519_hex(hex_str: &str) -> Result<[u8; 32], String> {
    if hex_str.len() != 64 {
        return Err(format!(
            "release_key must be 64 hex chars (32-byte full Ed25519 public key), got {}",
            hex_str.len()
        ));
    }
    let bytes = hex::decode(hex_str).map_err(|e| format!("invalid hex in release_key: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "invalid key length".to_string())?;
    // 确认是可解析的 Ed25519 曲线点。
    aisle_crypto::endpoint_id_from_bytes(&arr)
        .map_err(|e| format!("invalid Ed25519 release_key: {e}"))?;
    Ok(arr)
}

/// 多份 `PublisherPolicy` 的可信发布者集合，按 `policy_epoch` 大者胜合并。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PublisherPolicySet {
    policy_epoch: i64,
    keys: Vec<TrustedReleaseKey>,
}

impl PublisherPolicySet {
    /// 创建空策略集（未信任任何发布者）。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 应用一份已验证的 `PublisherPolicy`。
    ///
    /// 冲突规则：仅当 `claims.policy_epoch >= self.policy_epoch` 时替换当前策略
    /// （版本号大的策略覆盖旧的；更旧版本号的策略被忽略并返回 `false`）。
    pub fn apply(&mut self, claims: &PublisherPolicyClaims) -> Result<bool, AuthzError> {
        if claims.policy_epoch < self.policy_epoch {
            return Ok(false);
        }
        self.keys = claims.trusted_keys()?;
        self.policy_epoch = claims.policy_epoch;
        Ok(true)
    }

    /// 当前生效的策略版本号。
    #[must_use]
    pub fn policy_epoch(&self) -> i64 {
        self.policy_epoch
    }

    /// 当前信任的全部开发者公钥。
    #[must_use]
    pub fn keys(&self) -> &[TrustedReleaseKey] {
        &self.keys
    }

    /// 该公钥是否在信任表中。
    #[must_use]
    pub fn trusts_key(&self, public_key_bytes: &[u8; 32]) -> bool {
        self.keys
            .iter()
            .any(|k| &k.public_key_bytes == public_key_bytes)
    }

    /// 从单个已验证策略构造集合。
    ///
    /// # Errors
    ///
    /// 当 `release_keys` hex 不合法时返回 [`AuthzError`]。
    pub fn from_claims(claims: &PublisherPolicyClaims) -> Result<Self, AuthzError> {
        let mut set = Self::new();
        set.apply(claims)?;
        Ok(set)
    }
}

/// Minisign / 发布验证错误。
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReleaseError {
    /// `.minisig` 文本格式损坏。
    #[error("invalid .minisig format: {0}")]
    InvalidSignatureFormat(String),
    /// 签名算法不是 Ed25519（例如 SLH-DSA）。
    #[error("unexpected minisign key algorithm: expected Ed25519")]
    UnsupportedKeyAlgorithm,
    /// 非预哈希的旧式签名（legacy mode），`allow_legacy = false` 拒绝。
    #[error("legacy (non-prehashed) minisign signature rejected (allow_legacy=false)")]
    LegacySignatureRejected,
    /// 签名在指定公钥下验签失败（伪造或数据被篡改）。
    #[error("minisign signature verification failed")]
    InvalidSignature,
    /// 签名未通过当前 `PublisherPolicy` 中任一可信开发者公钥验证。
    ///
    /// 覆盖两种情况（`minisig` 本身不携带完整公钥，二者在此等价拒绝）：
    /// 签名来自未在策略中登记的开发者的合法签名，或签名本身被伪造。
    #[error("release signature did not verify under any trusted key in PublisherPolicy")]
    PublisherNotTrusted,
    /// `PublisherPolicy` 验证失败或缺失。
    #[error("publisher policy invalid: {0}")]
    PublisherPolicyInvalid(String),
    /// 发布描述 JSON 解析失败或字段不符合固定 schema。
    #[error("invalid release descriptor: {0}")]
    InvalidDescriptor(String),
    /// 发布描述 `format_version` 不受支持。
    #[error("unsupported release format_version {0}")]
    UnsupportedFormatVersion(u32),
    /// 拉取的源码 bundle BLAKE3 哈希与发布描述声明不符（bundle 被篡改）。
    #[error("source bundle hash mismatch: expected {expected}, actual {actual}")]
    BundleHashMismatch {
        /// 发布描述中声明的 BLAKE3 hex。
        expected: String,
        /// 实际拉取字节算出的 BLAKE3 hex。
        actual: String,
    },
    /// 发布序号低于已发布过的序号（版本回退）。
    #[error("revision_seq regression: new {new_seq} is older than last {last_seq}")]
    VersionRegression {
        /// 本次序号。
        new_seq: u64,
        /// 上次已发布的序号。
        last_seq: u64,
    },
    /// 本机策略不允许该开发者/应用在本机构建运行。
    #[error("local policy rejected release: {0}")]
    LocalPolicyDenied(String),
}

/// 使用 Minisign 官方库与 `minisign-verify` 双重验证 Ed25519 签名。
///
/// 安全参数写死：
/// * `allow_legacy = false`（两处都传 `false`）。
/// * 仅接受 `KeyAlgorithm::Ed25519` 与 `is_prehashed()`。
/// * 用传入的**完整 32 字节** Ed25519 公钥做密码学验签。
///
/// # Errors
///
/// 格式/算法/legacy/验签失败分别返回对应 [`ReleaseError`] 变体。
pub fn verify_minisign_ed25519(
    data: &[u8],
    minisig_text: &str,
    full_ed25519_pubkey: &[u8; 32],
) -> Result<(), ReleaseError> {
    let sig_box = SignatureBox::from_string(minisig_text)
        .map_err(|e| ReleaseError::InvalidSignatureFormat(e.to_string()))?;
    if sig_box.algorithm() != KeyAlgorithm::Ed25519 {
        return Err(ReleaseError::UnsupportedKeyAlgorithm);
    }
    if !sig_box.is_prehashed() {
        return Err(ReleaseError::LegacySignatureRejected);
    }

    // 构造标准 42 字节 minisign 公钥编码：`Ed` + 8 字节 keynum + 32 字节完整公钥。
    let keynum = sig_box.keynum();
    if keynum.len() != 8 {
        return Err(ReleaseError::InvalidSignatureFormat(
            "minisign keynum must be 8 bytes".to_string(),
        ));
    }
    let mut pk_bytes = Vec::with_capacity(42);
    pk_bytes.extend_from_slice(b"Ed");
    pk_bytes.extend_from_slice(keynum);
    pk_bytes.extend_from_slice(full_ed25519_pubkey);

    let pk = PublicKey::from_bytes(&pk_bytes)
        .map_err(|e| ReleaseError::InvalidSignatureFormat(e.to_string()))?;
    // `allow_legacy = false`；`quiet = true`, `output = false`。
    minisign::verify(&pk, &sig_box, Cursor::new(data), true, false, false)
        .map_err(|_| ReleaseError::InvalidSignature)?;

    // 第二重独立实现（`minisign-verify` 0.3，`allow_legacy = false`）。
    let mv_pk = minisign_verify::PublicKey::from_base64(&encode_base64_std(&pk_bytes))
        .map_err(|_| ReleaseError::InvalidSignatureFormat("invalid minisign pk".to_string()))?;
    let mv_sig = minisign_verify::Signature::decode(minisig_text)
        .map_err(|e| ReleaseError::InvalidSignatureFormat(e.to_string()))?;
    mv_pk
        .verify(data, &mv_sig, false)
        .map_err(|_| ReleaseError::InvalidSignature)?;

    Ok(())
}

fn encode_base64_std(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for c in bytes.chunks(3) {
        let n = ((c[0] as u32) << 16)
            | ((*c.get(1).unwrap_or(&0) as u32) << 8)
            | (*c.get(2).unwrap_or(&0) as u32);
        s.push(T[((n >> 18) & 63) as usize] as char);
        s.push(T[((n >> 12) & 63) as usize] as char);
        s.push(if c.len() > 1 {
            T[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        s.push(if c.len() > 2 {
            T[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    s
}

/// 发布描述 JSON 的固定字段（docs/prd/publish.md §3）。
///
/// 使用 `#[serde(deny_unknown_fields)]` 强制字段集合固定，不偷偷加私有字段。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseClaims {
    /// 格式版本（当前固定为 1）。
    pub format_version: u32,
    /// 应用标识。
    pub app_id: String,
    /// 语义化版本字符串。
    pub version: String,
    /// 发布者单调递增发布序号。
    pub revision_seq: u64,
    /// 完整 Git commit OID（40 位 hex，SHA-1 Git 仓库）。
    pub commit_oid: String,
    /// 源码 bundle 在 `iroh-blobs` 中的 BLAKE3 哈希（64 位 hex）。
    pub source_blob_hash: String,
    /// 可选 vendor 包的 BLAKE3 哈希。
    #[serde(default)]
    pub vendor_blob_hash: Option<String>,
    /// 构建配置摘要。
    pub build_digest: String,
    /// 申请权限列表（JSON 值数组，供审批预览）。
    pub requested_capabilities: Vec<serde_json::Value>,
}

impl ReleaseClaims {
    /// 解析并校验字段固定格式。
    ///
    /// # Errors
    ///
    /// JSON 解析失败、未知字段、版本不符或哈希字段长度不合法时返回 [`ReleaseError`]。
    pub fn from_json(descriptor_json: &[u8]) -> Result<Self, ReleaseError> {
        let claims: Self = serde_json::from_slice(descriptor_json)
            .map_err(|e| ReleaseError::InvalidDescriptor(e.to_string()))?;
        if claims.format_version != RELEASE_DESCRIPTOR_FORMAT_VERSION {
            return Err(ReleaseError::UnsupportedFormatVersion(
                claims.format_version,
            ));
        }
        if claims.app_id.trim().is_empty() || claims.version.trim().is_empty() {
            return Err(ReleaseError::InvalidDescriptor(
                "app_id and version must not be empty".to_string(),
            ));
        }
        if claims.commit_oid.len() != 40
            || !claims.commit_oid.bytes().all(|c| c.is_ascii_hexdigit())
        {
            return Err(ReleaseError::InvalidDescriptor(
                "commit_oid must be 40 hex chars (full Git commit OID)".to_string(),
            ));
        }
        for (field, val) in [
            ("source_blob_hash", Some(&claims.source_blob_hash)),
            ("build_digest", Some(&claims.build_digest)),
            ("vendor_blob_hash", claims.vendor_blob_hash.as_ref()),
        ] {
            if let Some(v) = val
                && (v.len() != 64 || !v.bytes().all(|c| c.is_ascii_hexdigit()))
            {
                return Err(ReleaseError::InvalidDescriptor(format!(
                    "{field} must be a 64-char BLAKE3 hex string"
                )));
            }
        }
        Ok(claims)
    }
}

/// 验证开发者签名 + 信任关系（第 1、2 步），返回匹配的 `TrustedReleaseKey`。
///
/// # Errors
///
/// 签名格式/算法/legacy 问题或没有任何可信策略密钥通过验签时返回 [`ReleaseError`]。
pub fn verify_release_signature(
    descriptor_json: &[u8],
    minisig_text: &str,
    policies: &PublisherPolicySet,
) -> Result<TrustedReleaseKey, ReleaseError> {
    // 先做结构、算法与 legacy 预检，使“格式/算法错误”与“不被信任”错误可区分。
    let sig_box = SignatureBox::from_string(minisig_text)
        .map_err(|e| ReleaseError::InvalidSignatureFormat(e.to_string()))?;
    if sig_box.algorithm() != KeyAlgorithm::Ed25519 {
        return Err(ReleaseError::UnsupportedKeyAlgorithm);
    }
    if !sig_box.is_prehashed() {
        return Err(ReleaseError::LegacySignatureRejected);
    }

    // 依次尝试每个策略登记的可信开发者的完整公钥。若某个 keynum 与签名匹配且
    // 完整公钥验签失败（例如 keynum 碰撞或伪造），继续尝试其他可信公钥，最终
    // 都不通过则拒绝。
    for key in policies.keys() {
        if let Ok(()) =
            verify_minisign_ed25519(descriptor_json, minisig_text, &key.public_key_bytes)
        {
            return Ok(key.clone());
        }
    }
    Err(ReleaseError::PublisherNotTrusted)
}

/// 完整发布校验上下文。
pub struct ReleaseCheckContext<'a> {
    /// 已验证的开发者信任集合。
    pub policies: &'a PublisherPolicySet,
    /// 实际从 `iroh-blobs` 拉取的源码 bundle 字节（用于 BLAKE3 核对）。
    pub actual_bundle: &'a [u8],
    /// 该应用此前已发布的最大 `revision_seq`（用于版本不回退校验；首次发布为 None）。
    pub last_revision_seq: Option<u64>,
    /// 可选的目标机本机策略（传入则同时执行本机审批检查）。
    pub local_policy: Option<&'a LocalPolicy>,
    /// 本机当前 Unix 秒（用于本机策略中限时授权的过期判断）。
    pub now_unix: i64,
}

/// 通过全部发布校验后的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRelease {
    /// 解析出的发布描述。
    pub release: ReleaseClaims,
    /// 验证通过的开发者完整公钥。
    pub developer: TrustedReleaseKey,
}

/// 完整发布验证（docs/prd/publish.md §3 的全部顺序）：
///
/// 1. 验 Minisign Ed25519 签名（`allow_legacy = false`、完整公钥匹配）与
///    `PublisherPolicy` 信任关系。
/// 2. 核对发布描述里的 `source_blob_hash` 与实际拉取的 bundle 的 BLAKE3 一致。
/// 3. 核对 `revision_seq` 不回退。
/// 4. 若提供了本机策略，确认本机允许该应用在本机 `build`。
///
/// # Errors
///
/// 任一步失败返回具体 [`ReleaseError`]。
pub fn verify_release_with_policy(
    descriptor_json: &[u8],
    minisig_text: &str,
    context: &ReleaseCheckContext<'_>,
) -> Result<VerifiedRelease, ReleaseError> {
    // 先核对 bundle 哈希（在进构建沙箱前尽早发现损坏或篡改），再验签名信任与版本。
    let release = ReleaseClaims::from_json(descriptor_json)?;
    let actual_hash = aisle_crypto::hash(context.actual_bundle).to_hex();
    if !actual_hash.eq_ignore_ascii_case(&release.source_blob_hash) {
        return Err(ReleaseError::BundleHashMismatch {
            expected: release.source_blob_hash.to_lowercase(),
            actual: actual_hash,
        });
    }

    let developer = verify_release_signature(descriptor_json, minisig_text, context.policies)?;

    if let Some(last_seq) = context.last_revision_seq
        && release.revision_seq < last_seq
    {
        return Err(ReleaseError::VersionRegression {
            new_seq: release.revision_seq,
            last_seq,
        });
    }

    if let Some(local) = context.local_policy {
        let req = crate::capability::CapabilityRequest {
            resource: release.app_id.clone(),
            operation: "build".to_string(),
        };
        local
            .authorize_local_request("publish", &req, context.now_unix)
            .map_err(|e| ReleaseError::LocalPolicyDenied(e.to_string()))?;
    }

    Ok(VerifiedRelease { release, developer })
}

#[cfg(test)]
mod tests {
    use super::*;
    use minisign::{KeyAlgorithm, KeyPair};

    fn developer_key() -> (KeyPair, String) {
        let kp = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
        let raw = kp.pk.to_bytes();
        assert_eq!(raw.len(), 42);
        assert_eq!(&raw[..2], b"Ed");
        // 最后 32 字节即完整 Ed25519 公钥。
        let full_hex = hex::encode(&raw[10..42]);
        assert_eq!(full_hex.len(), 64);
        (kp, full_hex)
    }

    fn sign_descriptor(kp: &KeyPair, json: &[u8]) -> String {
        minisign::sign(
            Some(&kp.pk),
            &kp.sk,
            Cursor::new(json),
            Some("timestamp:1800000000"),
            Some("aisle release"),
        )
        .unwrap()
        .to_string()
    }

    fn descriptor(bundle: &[u8], revision_seq: u64) -> Vec<u8> {
        let hash_hex = aisle_crypto::hash(bundle).to_hex();
        serde_json::json!({
            "format_version": 1,
            "app_id": "demo-http",
            "version": "1.0.0",
            "revision_seq": revision_seq,
            "commit_oid": "0123456789abcdef0123456789abcdef01234567",
            "source_blob_hash": hash_hex,
            "vendor_blob_hash": null,
            "build_digest": "a".repeat(64),
            "requested_capabilities": [
                {"kind": "kv_prefix", "resource": "demo:*"}
            ]
        })
        .to_string()
        .into_bytes()
    }

    fn policy_for(root: &RootKey, keys: &[&str], epoch: i64) -> PublisherPolicySet {
        let b = issue_publisher_policy(root, keys, epoch, 1_800_000_000, Some(3600)).unwrap();
        let claims = verify_publisher_policy(
            &b.to_vec().unwrap(),
            &root.public(),
            &RevocationSet::new(),
            1_800_000_000,
        )
        .unwrap();
        PublisherPolicySet::from_claims(&claims).unwrap()
    }

    #[test]
    fn signed_release_passes_full_verification() {
        let root = RootKey::generate();
        let (dev, dev_hex) = developer_key();
        let policies = policy_for(&root, &[&dev_hex], 1);

        let bundle = b"# git bundle header\nV1 git bundle content";
        let json = descriptor(bundle, 1);
        let minisig = sign_descriptor(&dev, &json);

        let verified = verify_release_with_policy(
            &json,
            &minisig,
            &ReleaseCheckContext {
                policies: &policies,
                actual_bundle: bundle,
                last_revision_seq: None,
                local_policy: None,
                now_unix: 1_800_000_100,
            },
        )
        .unwrap();
        assert_eq!(verified.release.app_id, "demo-http");
        assert_eq!(verified.developer.hex, dev_hex);
    }

    #[test]
    fn untrusted_developer_with_valid_signature_is_rejected() {
        let root = RootKey::generate();
        let (dev_a, dev_a_hex) = developer_key();
        let (dev_b, _dev_b_hex) = developer_key();

        // PublisherPolicy 只信任开发者 A。
        let policies = policy_for(&root, &[&dev_a_hex], 1);

        // 开发者 B 做了合法签名。
        let bundle = b"source bundle";
        let json = descriptor(bundle, 1);
        let minisig_b = sign_descriptor(&dev_b, &json);

        assert!(matches!(
            verify_release_with_policy(
                &json,
                &minisig_b,
                &ReleaseCheckContext {
                    policies: &policies,
                    actual_bundle: bundle,
                    last_revision_seq: None,
                    local_policy: None,
                    now_unix: 1_800_000_100,
                }
            ),
            Err(ReleaseError::PublisherNotTrusted)
        ));

        // 对照：策略加入 B 后同样签名验证通过（证明不是签名或描述有问题）。
        let policies2 = policy_for(&root, &[&dev_a_hex, &_dev_b_hex], 2);
        assert!(verify_release_signature(&json, &minisig_b, &policies2).is_ok());
        // 对照：A 签名自然也通过。
        let minisig_a = sign_descriptor(&dev_a, &json);
        assert!(verify_release_signature(&json, &minisig_a, &policies).is_ok());
    }

    #[test]
    fn tampered_bundle_fails_blake3_check() {
        let root = RootKey::generate();
        let (dev, dev_hex) = developer_key();
        let policies = policy_for(&root, &[&dev_hex], 1);

        let bundle = vec![b'A'; 4096];
        let json = descriptor(&bundle, 1);
        let minisig = sign_descriptor(&dev, &json);

        // 只篡改 bundle 的最后一个字节，发布描述与签名不变。
        let mut tampered = bundle.clone();
        let n = tampered.len();
        tampered[n - 1] ^= 1;

        assert!(matches!(
            verify_release_with_policy(
                &json,
                &minisig,
                &ReleaseCheckContext {
                    policies: &policies,
                    actual_bundle: &tampered,
                    last_revision_seq: None,
                    local_policy: None,
                    now_unix: 1_800_000_100,
                }
            ),
            Err(ReleaseError::BundleHashMismatch { .. })
        ));
    }

    #[test]
    fn tampered_descriptor_breaks_minisign_signature() {
        let root = RootKey::generate();
        let (dev, dev_hex) = developer_key();
        let policies = policy_for(&root, &[&dev_hex], 1);

        let bundle = b"original source";
        let mut json = descriptor(bundle, 1);
        let minisig = sign_descriptor(&dev, &json);

        // 修改 JSON 中的一个字节（version 由 1.0.0 改为 1.0.1）。
        let pos = json.windows(5).position(|w| w == b"1.0.0").unwrap();
        json[pos + 4] = b'1';

        assert!(matches!(
            verify_release_signature(&json, &minisig, &policies),
            Err(ReleaseError::PublisherNotTrusted)
        ));

        // 修改 .minisig 本身签名内容也失败。
        let mut sig_lines: Vec<String> = minisig.lines().map(|s| s.to_string()).collect();
        let line = &mut sig_lines[1];
        line.replace_range(20..20, "X"); // 破坏 base64 对齐
        let bad_sig = sig_lines.join("\n");
        assert!(
            verify_minisign_ed25519(&json, &bad_sig, &parse_full_ed25519_hex(&dev_hex).unwrap())
                .is_err()
        );
    }

    #[test]
    fn full_public_key_binding_beats_keynum_collision() {
        // 由于我们在构造 minisign 公钥时直接使用签名的 keynum（8 字节），
        // keynum 字段总是匹配。因此只有完整 32 字节公钥决定密码学验签是否通过。
        let (dev, _dev_hex) = developer_key();
        let (other, _) = developer_key();
        let data = b"important release descriptor";
        let minisig = sign_descriptor(&dev, data);

        let other_full = &other.pk.to_bytes()[10..42];
        let other_arr: [u8; 32] = other_full.try_into().unwrap();

        // 换成另一个完整公钥（即使 keynum 头部已匹配），Ed25519 验签仍失败。
        assert_eq!(
            verify_minisign_ed25519(data, &minisig, &other_arr),
            Err(ReleaseError::InvalidSignature)
        );
    }

    #[test]
    fn legacy_and_non_ed25519_signatures_are_rejected() {
        // 1) 构造 legacy（未预哈希）Ed25519 `.minisig`：sig_alg 为 "Ed" 而非 "ED"。
        let dev = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
        let raw_sk = dev.sk.to_bytes();
        // 从标准密钥直接签原始字节构造 Ed25519 签名（legacy 签的是消息本体）。
        let data = b"legacy payload";
        let seed = &raw_sk[62..94]; // keynum_sk.sk 位于偏移 62，前 32 字节是 Ed25519 seed
        let dalek = aisle_crypto::signing_key_from_seed(seed).unwrap();
        assert_eq!(dalek.verifying_key().to_bytes().to_vec(), raw_sk[94..126]);
        let sig_bytes = aisle_crypto::sign_with(&dalek, data).to_vec();

        let mut line2_bytes = Vec::with_capacity(10 + 64);
        line2_bytes.extend_from_slice(b"Ed");
        line2_bytes.extend_from_slice(dev.pk.keynum());
        line2_bytes.extend_from_slice(&sig_bytes);

        // trusted comment + global_sig（借用局部 String，不泄漏内存）。
        let global = minisign::sign(
            Some(&dev.pk),
            &dev.sk,
            Cursor::new(data),
            Some("timestamp:1800000000"),
            Some("legacy"),
        )
        .unwrap();
        let global_string = global.to_string();
        let global_lines: Vec<&str> = global_string.lines().collect();
        let legacy_minisig = format!(
            "untrusted comment: legacy test\n{}\ntrusted comment: timestamp:1800000000\n{}",
            encode_base64_std(&line2_bytes),
            global_lines[3]
        );

        let full: [u8; 32] = dev.pk.to_bytes()[10..42].try_into().unwrap();
        let sb = SignatureBox::from_string(&legacy_minisig).unwrap();
        assert!(!sb.is_prehashed());
        assert_eq!(
            verify_minisign_ed25519(data, &legacy_minisig, &full),
            Err(ReleaseError::LegacySignatureRejected)
        );

        // 2) SLH-DSA 算法签名被拒绝（我们只接受 Ed25519）。
        let mut slh_line2 = Vec::with_capacity(10 + 64);
        slh_line2.extend_from_slice(b"SL");
        slh_line2.extend_from_slice(&[1u8; 8]);
        // SLH-DSA 签名长度必须恰好是 minisign 定义的 7856 字节才能通过编码解析。
        let slh_sig_len = 7856usize;
        slh_line2.resize(10 + slh_sig_len, 0u8);
        let slh_minisig = format!(
            "untrusted comment: slh test\n{}\ntrusted comment: test",
            encode_base64_std(&slh_line2)
        );
        assert_eq!(
            verify_minisign_ed25519(data, &slh_minisig, &full),
            Err(ReleaseError::UnsupportedKeyAlgorithm)
        );
    }

    #[test]
    fn publisher_policy_security_revocation_and_trusting_authority() {
        let root = RootKey::generate();
        let (_dev, dev_hex) = developer_key();
        let (_other, other_hex) = developer_key();
        let now = 1_800_000_000;

        // 伪造：别的根钥签的 PublisherPolicy。
        let evil_root = RootKey::generate();
        let fake_policy = issue_publisher_policy(&evil_root, &[&other_hex], 1, now, None).unwrap();
        assert!(
            verify_publisher_policy(
                &fake_policy.to_vec().unwrap(),
                &root.public(),
                &RevocationSet::new(),
                now
            )
            .is_err()
        );

        // 吊销：PublisherPolicy 被吊销后拒绝。
        let good = issue_publisher_policy(&root, &[&dev_hex], 1, now, Some(60)).unwrap();
        let mut revoked = RevocationSet::new();
        revoked.insert(&good.revocation_identifiers()[0]);
        assert_eq!(
            verify_publisher_policy(&good.to_vec().unwrap(), &root.public(), &revoked, now),
            Err(AuthzError::Revoked)
        );

        // 过期。
        assert!(matches!(
            verify_publisher_policy(
                &good.to_vec().unwrap(),
                &root.public(),
                &RevocationSet::new(),
                now + 61
            ),
            Err(AuthzError::Expired { .. })
        ));

        // 攻击者在 PublisherPolicy 上 append 一个假的 release_key 事实，不能被信任（trusting authority）。
        let appended = good
            .append(
                biscuit_auth::BlockBuilder::new()
                    .fact(fact(FACT_RELEASE_KEY, &[string(&other_hex)]))
                    .unwrap(),
            )
            .unwrap();
        let claims = verify_publisher_policy(
            &appended.to_vec().unwrap(),
            &root.public(),
            &RevocationSet::new(),
            now + 10,
        )
        .unwrap();
        assert_eq!(claims.release_keys, vec![dev_hex]);
        assert!(!claims.release_keys.contains(&other_hex));

        // 非 32 字节公钥（短 key ID）签发直接拒绝。
        assert!(issue_publisher_policy(&root, &["abcd"], 1, now, None).is_err());
    }

    #[test]
    fn policy_epoch_larger_wins() {
        let root = RootKey::generate();
        let (_a, a_hex) = developer_key();
        let (_b, b_hex) = developer_key();

        let mut set = PublisherPolicySet::new();
        let p2 = verify_publisher_policy(
            &issue_publisher_policy(&root, &[&a_hex], 2, 1_800_000_000, None)
                .unwrap()
                .to_vec()
                .unwrap(),
            &root.public(),
            &RevocationSet::new(),
            1_800_000_000,
        )
        .unwrap();
        assert!(set.apply(&p2).unwrap());
        assert_eq!(set.policy_epoch(), 2);

        // 旧 epoch=1（信任 a+b）不能覆盖新策略，b 不会被“加回来”。
        let p1 = verify_publisher_policy(
            &issue_publisher_policy(&root, &[&a_hex, &b_hex], 1, 1_800_000_000, None)
                .unwrap()
                .to_vec()
                .unwrap(),
            &root.public(),
            &RevocationSet::new(),
            1_800_000_000,
        )
        .unwrap();
        assert!(!set.apply(&p1).unwrap());
        assert_eq!(set.policy_epoch(), 2);
        assert!(set.keys().iter().all(|k| k.hex == a_hex));

        // epoch=3 可以替换。
        let p3 = verify_publisher_policy(
            &issue_publisher_policy(&root, &[&b_hex], 3, 1_800_000_000, None)
                .unwrap()
                .to_vec()
                .unwrap(),
            &root.public(),
            &RevocationSet::new(),
            1_800_000_000,
        )
        .unwrap();
        assert!(set.apply(&p3).unwrap());
        assert_eq!(set.policy_epoch(), 3);
        assert_eq!(set.keys()[0].hex, b_hex);
    }

    #[test]
    fn version_regression_and_descriptor_schema_checks() {
        let root = RootKey::generate();
        let (dev, dev_hex) = developer_key();
        let policies = policy_for(&root, &[&dev_hex], 1);
        let bundle = b"bundle";
        let json = descriptor(bundle, 2);
        let minisig = sign_descriptor(&dev, &json);

        // last=5, 新发布 revision_seq=2 回退拒绝。
        assert!(matches!(
            verify_release_with_policy(
                &json,
                &minisig,
                &ReleaseCheckContext {
                    policies: &policies,
                    actual_bundle: bundle,
                    last_revision_seq: Some(5),
                    local_policy: None,
                    now_unix: 1_800_000_100,
                }
            ),
            Err(ReleaseError::VersionRegression {
                new_seq: 2,
                last_seq: 5
            })
        ));

        // last=2 幂等重发允许通过。
        assert!(
            verify_release_with_policy(
                &json,
                &minisig,
                &ReleaseCheckContext {
                    policies: &policies,
                    actual_bundle: bundle,
                    last_revision_seq: Some(2),
                    local_policy: None,
                    now_unix: 1_800_000_100,
                }
            )
            .is_ok()
        );

        // 未知字段（deny_unknown_fields）拒绝。
        let bad_json = serde_json::json!({
            "format_version": 1,
            "app_id": "a",
            "version": "1.0.0",
            "revision_seq": 1,
            "commit_oid": "0123456789abcdef0123456789abcdef01234567",
            "source_blob_hash": "a".repeat(64),
            "build_digest": "b".repeat(64),
            "requested_capabilities": [],
            "rogue_field": true
        });
        assert!(matches!(
            ReleaseClaims::from_json(bad_json.to_string().as_bytes()),
            Err(ReleaseError::InvalidDescriptor(_))
        ));

        // format_version != 1 拒绝。
        let wrong_ver = serde_json::json!({
            "format_version": 99,
            "app_id": "a",
            "version": "1.0.0",
            "revision_seq": 1,
            "commit_oid": "0123456789abcdef0123456789abcdef01234567",
            "source_blob_hash": "a".repeat(64),
            "build_digest": "b".repeat(64),
            "requested_capabilities": []
        });
        assert!(matches!(
            ReleaseClaims::from_json(wrong_ver.to_string().as_bytes()),
            Err(ReleaseError::UnsupportedFormatVersion(99))
        ));
    }
}
