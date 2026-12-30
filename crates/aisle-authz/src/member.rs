//! 成员令牌（标准 Biscuit，由网络根钥签发）。
//!
//! authority 块固定谓词（应用 schema 约定，线格式完全由 Biscuit 标准决定）：
//! * `node("<EndpointId 小写 hex>")` — 绑定持有该节点的公钥。
//! * `name("<可读名>")` — 可读名（可选）。
//! * `group("<组名>")` — 成员组标签（可多个）。
//! * `check if time($t), $t <= <过期时间>` — TTL。
//!
//! 验证红线：
//! 1. 用 `Biscuit::from_with_limits` + 严格 `DeserializationLimits`
//!    （仅 Ed25519、64KiB、8 块）。
//! 2. 构建 `Authorizer` 时设 `AuthorizerLimits`（`max_steps`）。
//! 3. policy 显式使用 `trusting authority` 作用域，并注入已认证连接的
//!    `peer("<remote_id hex>")`，要求 `peer($p)` 与 `node($p)` 相等。
//! 4. 先查吊销集（官方原始字节），再执行 Datalog。
//! 5. 校验 TTL（用调用方传入的 `now_unix`，不依赖验证机本地时钟漂移）。

use aisle_crypto::{EndpointId, endpoint_id_to_hex};
use biscuit_auth::Biscuit;
use biscuit_auth::builder::{AuthorizerBuilder, Scope, fact, string};
use biscuit_auth::builder_ext::BuilderExt;
use biscuit_auth::datalog::{Binary as DlBinary, Op as DlOp, Term as DlTerm};

use crate::AuthzError;
use crate::limits::AuthzLimits;
use crate::revocation::{RevocationSet, ensure_not_revoked};
use crate::root::{RootKey, RootPublicKey, ensure_peer_matches_node, parse_endpoint_id};

/// 成员令牌的 authority 块固定 schema 名称。
pub const FACT_NODE: &str = "node";
/// 可读名事实名。
pub const FACT_NAME: &str = "name";
/// 组标签事实名。
pub const FACT_GROUP: &str = "group";

/// 已通过签名、限额、TTL、peer 绑定与 Datalog 检查的成员声明。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberClaims {
    /// 令牌绑定的节点 EndpointId（小写 hex）。
    pub node: EndpointId,
    /// 可读名（若令牌中存在）。
    pub name: Option<String>,
    /// 全部组标签（去重、保持稳定顺序）。
    pub groups: Vec<String>,
    /// 令牌过期 Unix 秒（来自 `time` 检查）。
    pub expires_at_unix: i64,
    /// 令牌的块吊销标识原始字节（顺序即块序，0 为 authority）。
    pub revocation_ids: Vec<Vec<u8>>,
    /// 块数量（至少 1）。
    pub block_count: usize,
}

impl MemberClaims {
    /// 是否属于某组。
    #[must_use]
    pub fn is_in_group(&self, group: &str) -> bool {
        self.groups.iter().any(|g| g == group)
    }

    /// 是否已过期（`now_unix` 为调用方传入的当前 Unix 秒）。
    #[must_use]
    pub fn is_expired(&self, now_unix: i64) -> bool {
        now_unix > self.expires_at_unix
    }
}

/// 签发一张成员令牌（authority 块带 `node`/`name`/`group` 与 TTL check）。
///
/// `ttl_seconds` 相对 `now_unix` 计算过期时间。返回标准 Biscuit 令牌。
///
/// # Errors
///
/// 如果 Datalog 表达式构造失败（例如 `ttl_seconds` 导致溢出），返回
/// [`AuthzError::IssueFailed`]。
pub fn issue_member_token(
    root: &RootKey,
    node: &EndpointId,
    name: Option<&str>,
    groups: &[&str],
    now_unix: i64,
    ttl_seconds: i64,
) -> Result<Biscuit, AuthzError> {
    let expires_at = now_unix
        .checked_add(ttl_seconds)
        .ok_or_else(|| AuthzError::IssueFailed("ttl overflow".to_string()))?;
    if expires_at < 0 {
        return Err(AuthzError::IssueFailed(
            "expiry before unix epoch".to_string(),
        ));
    }
    let expires_at_u64 = u64::try_from(expires_at)
        .map_err(|_| AuthzError::IssueFailed("negative expiry".to_string()))?;

    let mut builder = Biscuit::builder()
        .fact(fact(FACT_NODE, &[string(&endpoint_id_to_hex(node))]))
        .map_err(|e| AuthzError::IssueFailed(e.to_string()))?;
    if let Some(name) = name {
        builder = builder
            .fact(fact(FACT_NAME, &[string(name)]))
            .map_err(|e| AuthzError::IssueFailed(e.to_string()))?;
    }
    for group in groups {
        builder = builder
            .fact(fact(FACT_GROUP, &[string(group)]))
            .map_err(|e| AuthzError::IssueFailed(e.to_string()))?;
    }
    // 官方 `BuilderExt::check_expiration_date` 生成的正是
    // `check if time($time), $time <= <exp>`。
    builder = builder.check_expiration_date(
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(expires_at_u64),
    );

    builder
        .build(root.as_biscuit_private())
        .map_err(|e| AuthzError::IssueFailed(e.to_string()))
}

/// 从已解析的 `Biscuit` 中提取成员声明（不验签、不验 TTL、不查吊销）。
///
/// 只读 authority 块的 `node`/`name`/`group` 与 TTL check 的过期时间。
///
/// # Errors
///
/// 缺少 `node` 或 `node` 不是合法 `EndpointId` 时返回 [`AuthzError::InvalidToken`]。
pub fn parse_member_claims(token: &Biscuit) -> Result<MemberClaims, AuthzError> {
    let mut authorizer = AuthorizerBuilder::new()
        .scope(Scope::Authority)
        .set_limits(crate::limits::strict_run_limits())
        .build(token)
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?;

    let nodes: Vec<(String,)> = authorizer
        .query_all("node($n) <- node($n) trusting authority")
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?;
    if nodes.is_empty() {
        return Err(AuthzError::InvalidToken(
            "member token has no node fact".to_string(),
        ));
    }
    if nodes.len() > 1 {
        return Err(AuthzError::InvalidToken(
            "member token has multiple node facts".to_string(),
        ));
    }
    let node = parse_endpoint_id(&nodes[0].0)?;

    let names: Vec<(String,)> = authorizer
        .query_all("name($n) <- name($n) trusting authority")
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?;
    if names.len() > 1 {
        return Err(AuthzError::InvalidToken(
            "member token has multiple name facts".to_string(),
        ));
    }
    let name = names.into_iter().next().map(|(n,)| n);

    let groups: Vec<(String,)> = authorizer
        .query_all("group($g) <- group($g) trusting authority")
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?;
    let mut group_list: Vec<String> = groups.into_iter().map(|(g,)| g).collect();
    group_list.sort();
    group_list.dedup();

    let expires_at_unix = extract_expiration_unix(token)?;

    Ok(MemberClaims {
        node,
        name,
        groups: group_list,
        expires_at_unix,
        revocation_ids: token.revocation_identifiers(),
        block_count: token.block_count(),
    })
}

/// 从令牌的全部 `check` 中结构性地提取 `time($t), $t <= <date>` 过期时间。
///
/// 使用 `Authorizer::dump()` 拿到官方 `Check` AST，并逐条匹配官方
/// `check_expiration_date` 生成的表达式形态，不解析字符串、不猜时钟。
/// 如果多个块都有 TTL check，取最小的过期时间（最严限制）。
///
/// # Errors
///
/// 令牌没有任何 TTL 上界 check 时返回 [`AuthzError::MissingExpiry`]。
pub(crate) fn extract_expiration_unix(token: &Biscuit) -> Result<i64, AuthzError> {
    let authorizer = AuthorizerBuilder::new()
        .set_limits(crate::limits::strict_run_limits())
        .build(token)
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?;
    // 预热一下，让 `dump` 的结构与正常运行时一致（dump 不依赖 world 状态）。
    let (_, _, checks, _) = authorizer.dump();
    let mut symbols = biscuit_auth::datalog::SymbolTable::new();
    let mut min_exp: Option<i64> = None;
    for check in &checks {
        for query in &check.queries {
            let has_time_pred = query.body.iter().any(|p| p.name == "time");
            if !has_time_pred {
                continue;
            }
            for expr in &query.expressions {
                use biscuit_auth::builder::Convert as _;
                let dl_expr: biscuit_auth::datalog::Expression = expr.convert(&mut symbols);
                if let [
                    DlOp::Value(DlTerm::Variable(_)),
                    DlOp::Value(DlTerm::Date(d)),
                    DlOp::Binary(DlBinary::LessOrEqual),
                ] = dl_expr.ops.as_slice()
                {
                    let d = i64::try_from(*d)
                        .map_err(|_| AuthzError::InvalidToken("expiry too large".to_string()))?;
                    min_exp = Some(min_exp.map_or(d, |cur| cur.min(d)));
                }
            }
        }
    }
    min_exp.ok_or(AuthzError::MissingExpiry)
}

/// 验证成员令牌的 Base64 URL-safe 文本形式（例如 gRPC `authorization: Bearer …`）。
///
/// # Errors
///
/// 同 [`verify_member_token`]，外加 Base64 不合法时的 [`AuthzError::InvalidToken`]。
pub fn verify_member_token_base64(
    token_base64: &str,
    root: &RootPublicKey,
    peer: &EndpointId,
    revoked: &RevocationSet,
    now_unix: i64,
) -> Result<MemberClaims, AuthzError> {
    let bytes = decode_base64_url_safe(token_base64)?;
    verify_member_token(&bytes, root, peer, revoked, now_unix)
}

/// 解码标准 Base64 URL-safe（可带或不带 padding）。
///
/// 仅使用 `biscuit-auth` 内部同一编码规范，不自己发明格式。
///
/// # Errors
///
/// 含非法 Base64 字符时返回 [`AuthzError::InvalidToken`]。
pub fn decode_base64_url_safe(s: &str) -> Result<Vec<u8>, AuthzError> {
    let s = s.trim();
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for c in s.bytes() {
        let v: u32 = match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a' + 26) as u32,
            b'0'..=b'9' => (c - b'0' + 52) as u32,
            b'-' => 62,
            b'_' => 63,
            b'=' => continue,
            b'+' => 62, // 也容忍标准 Base64 字符集
            b'/' => 63,
            _ => {
                return Err(AuthzError::InvalidToken(
                    "invalid base64 character".to_string(),
                ));
            }
        };
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

/// 验证成员令牌（完整红线）：限额反序列化 → 吊销检查 → peer 绑定 → Datalog
/// 授权（`trusting authority`）→ TTL 检查。
///
/// `peer` 必须来自 iroh TLS 已认证的 `conn.remote_id()`，不能由客户端自报。
/// `now_unix` 由调用方传入（Unix 秒），用于 TTL 判断。
///
/// # Errors
///
/// 任何不满足红线的状况都返回具体变体，详见 [`AuthzError`]。
pub fn verify_member_token(
    token_bytes: &[u8],
    root: &RootPublicKey,
    peer: &EndpointId,
    revoked: &RevocationSet,
    now_unix: i64,
) -> Result<MemberClaims, AuthzError> {
    verify_member_token_with_limits(
        token_bytes,
        root,
        peer,
        revoked,
        now_unix,
        &AuthzLimits::strict(),
    )
}

/// 同 [`verify_member_token`]，可显式传入限额（用于单元测试超限场景或治理配置）。
///
/// # Errors
///
/// 同 [`verify_member_token`]。
pub fn verify_member_token_with_limits(
    token_bytes: &[u8],
    root: &RootPublicKey,
    peer: &EndpointId,
    revoked: &RevocationSet,
    now_unix: i64,
    limits: &AuthzLimits,
) -> Result<MemberClaims, AuthzError> {
    let token = Biscuit::from_with_limits(
        token_bytes,
        root.as_biscuit_public(),
        &limits.deserialization,
    )
    .map_err(|e| AuthzError::InvalidToken(e.to_string()))?;

    // 1) 吊销先于授权（冲突规则：吊销优先）。
    let revocation_ids = token.revocation_identifiers();
    ensure_not_revoked(&revocation_ids, revoked)?;

    // 2) 读 schema 事实（只读 authority 块）。
    let claims = parse_member_claims(&token)?;

    // 3) 先在 Rust 侧快速校验 peer == node（防偷用），再由下面的 Datalog
    //    策略双重校验。两者任一不通过都拒绝。
    let _ = ensure_peer_matches_node(peer, &endpoint_id_to_hex(&claims.node))?;
    let peer_hex = endpoint_id_to_hex(peer);

    // 4) Datalog 授权：注入已认证连接的 `peer` 与调用方提供的 `time`，policy
    //    显式使用 `trusting authority`，要求 `peer($p)` 与 `node($p)` 相等。
    let now_u64 = u64::try_from(now_unix)
        .map_err(|_| AuthzError::InvalidToken("negative now_unix".to_string()))?;
    let mut authorizer = AuthorizerBuilder::new()
        .fact(fact("peer", &[string(&peer_hex)]))
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?
        .fact(fact("time", &[biscuit_auth::builder::Term::Date(now_u64)]))
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?
        .policy("allow if peer($p), node($p) trusting authority")
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?
        .set_limits(limits.run.clone())
        .build(&token)
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?;

    // Datalog 会同时执行 TTL check；先给 Rust 侧明确错误变体，便于调用方区分。
    if claims.is_expired(now_unix) {
        return Err(AuthzError::Expired {
            expires_at_unix: claims.expires_at_unix,
            now_unix,
        });
    }
    authorizer.authorize().map_err(|e| match e {
        biscuit_auth::error::Token::RunLimit(limit) => AuthzError::RunLimit(limit.to_string()),
        other => AuthzError::Denied(other.to_string()),
    })?;

    Ok(claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aisle_crypto::EndpointId;
    use aisle_crypto::SecretKey;
    use biscuit_auth::builder::{Algorithm, BlockBuilder};

    const NOW: i64 = 1_800_000_000;

    fn two_nodes() -> (EndpointId, EndpointId) {
        (
            SecretKey::generate().public(),
            SecretKey::generate().public(),
        )
    }

    fn valid_member(root: &RootKey, node: &EndpointId, ttl: i64) -> Vec<u8> {
        issue_member_token(root, node, Some("node-a"), &["admins", "cache"], NOW, ttl)
            .unwrap()
            .to_vec()
            .unwrap()
    }

    #[test]
    fn valid_member_token_passes_and_exposes_claims() {
        let root = RootKey::generate();
        let (a, _) = two_nodes();
        let bytes = valid_member(&root, &a, 3600);
        let claims =
            verify_member_token(&bytes, &root.public(), &a, &RevocationSet::new(), NOW + 100)
                .unwrap();
        assert_eq!(claims.node, a);
        assert_eq!(claims.name.as_deref(), Some("node-a"));
        assert!(claims.is_in_group("admins") && claims.is_in_group("cache"));
        assert!(!claims.is_in_group("unknown"));
        assert_eq!(claims.expires_at_unix, NOW + 3600);
        assert!(!claims.is_expired(NOW + 3600));
        assert!(claims.is_expired(NOW + 3601));
        assert_eq!(claims.block_count, 1);
    }

    #[test]
    fn stolen_token_fails_when_peer_is_different_node() {
        let root = RootKey::generate();
        let (owner, thief) = two_nodes();
        // 令牌本身签名完全合法、未过期，但被另一台机器拿去连接。
        let bytes = valid_member(&root, &owner, 3600);
        let err = verify_member_token(&bytes, &root.public(), &thief, &RevocationSet::new(), NOW)
            .unwrap_err();
        assert!(
            matches!(err, AuthzError::PeerMismatch { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn expired_member_token_is_rejected() {
        let root = RootKey::generate();
        let (a, _) = two_nodes();
        let bytes = valid_member(&root, &a, 60);
        let err = verify_member_token(&bytes, &root.public(), &a, &RevocationSet::new(), NOW + 61)
            .unwrap_err();
        assert_eq!(
            err,
            AuthzError::Expired {
                expires_at_unix: NOW + 60,
                now_unix: NOW + 61
            }
        );
        // 边界：恰好在 expires_at 一秒时仍有效。
        assert!(
            verify_member_token(&bytes, &root.public(), &a, &RevocationSet::new(), NOW + 60)
                .is_ok()
        );
    }

    #[test]
    fn forged_and_tampered_tokens_are_rejected() {
        let root = RootKey::generate();
        let evil_root = RootKey::generate();
        let (a, _) = two_nodes();

        // 另一把根钥签发的合法成员令牌。
        let forged = valid_member(&evil_root, &a, 3600);
        assert!(matches!(
            verify_member_token(&forged, &root.public(), &a, &RevocationSet::new(), NOW),
            Err(AuthzError::InvalidToken(_))
        ));

        // 翻转字节篡改。
        let mut tampered = valid_member(&root, &a, 3600);
        let last = tampered.len() - 10;
        tampered[last] ^= 0x01;
        assert!(matches!(
            verify_member_token(&tampered, &root.public(), &a, &RevocationSet::new(), NOW),
            Err(AuthzError::InvalidToken(_))
        ));

        // 垃圾字节。
        assert!(matches!(
            verify_member_token(
                b"not-a-biscuit",
                &root.public(),
                &a,
                &RevocationSet::new(),
                NOW
            ),
            Err(AuthzError::InvalidToken(_))
        ));
    }

    #[test]
    fn oversize_token_and_excess_blocks_are_rejected() {
        let root = RootKey::generate();
        let (a, _) = two_nodes();
        // 构造一个大于 64 KiB 的令牌（超大 group 字符串）。
        let big_group = "g".repeat(70 * 1024);
        let big = issue_member_token(&root, &a, None, &[&big_group], NOW, 3600)
            .unwrap()
            .to_vec()
            .unwrap();
        assert!(big.len() > MAX_TOKEN_BYTES_FOR_TEST);
        assert!(matches!(
            verify_member_token(&big, &root.public(), &a, &RevocationSet::new(), NOW),
            Err(AuthzError::InvalidToken(_))
        ));

        // 超出 8 块限制：追加 8 个块（总共 9 块）。
        let mut token = issue_member_token(&root, &a, None, &[], NOW, 3600).unwrap();
        for i in 0..8 {
            let block = BlockBuilder::new().code(format!("note({i});")).unwrap();
            token = token.append(block).unwrap();
        }
        let bytes = token.to_vec().unwrap();
        assert_eq!(token.block_count(), 9);
        assert!(matches!(
            verify_member_token(&bytes, &root.public(), &a, &RevocationSet::new(), NOW),
            Err(AuthzError::InvalidToken(_))
        ));
    }

    const MAX_TOKEN_BYTES_FOR_TEST: usize = crate::limits::MAX_TOKEN_BYTES;

    #[test]
    fn non_ed25519_signing_algorithm_is_rejected() {
        // 用 P-256 密钥签发的 Biscuit：即使根公钥与私钥匹配，
        // strict_deserialization_limits 的 allowed_internal_signing_algorithms
        // 仅允许 Ed25519，也必须拒绝。
        let p256_root = biscuit_auth::PrivateKey::new_with_algorithm(Algorithm::Secp256r1);
        let token = Biscuit::builder()
            .fact(fact("node", &[string("00")]))
            .unwrap()
            .build(&p256_root)
            .unwrap()
            .to_vec()
            .unwrap();

        let limits = AuthzLimits::strict().deserialization;
        let err = Biscuit::from_with_limits(&token, p256_root.public(), &limits)
            .expect_err("P-256 token must be rejected by limits");
        assert!(
            format!("{err}").contains("algorithm")
                || format!("{err:?}").contains("InternalSigningAlgorithm"),
            "got {err:?}"
        );
    }

    #[test]
    fn max_steps_limit_stops_expensive_datalog() {
        let root = RootKey::generate();
        let (a, _) = two_nodes();
        let base = issue_member_token(&root, &a, None, &["g"], NOW, 3600).unwrap();
        // 追加复杂衰减规则，消耗大量推导步数。
        let block = BlockBuilder::new()
            .code(
                r#"
                item("a"); item("b"); item("c"); item("d");
                pair($x, $y) <- item($x), item($y) trusting previous;
                pair2($x, $y, $z) <- pair($x, $y), pair($y, $z) trusting previous;
                triple($x, $y, $z, $w) <- pair2($x, $y, $z), pair($z, $w) trusting previous;
                check if triple($a, $b, $c, $d), $a == "a", $d == "d" trusting previous;
                "#,
            )
            .unwrap();
        let heavy = base.append(block).unwrap().to_vec().unwrap();

        // 默认 10_000 步对普通成员令牌够用。
        assert!(
            verify_member_token(&heavy, &root.public(), &a, &RevocationSet::new(), NOW).is_ok()
        );

        // 严格限制 max_steps = 2 时触发 RunLimit。
        let tiny = AuthzLimits::strict().with_max_steps(2);
        let err = verify_member_token_with_limits(
            &heavy,
            &root.public(),
            &a,
            &RevocationSet::new(),
            NOW,
            &tiny,
        )
        .unwrap_err();
        assert!(matches!(err, AuthzError::RunLimit(_)), "got {err:?}");
    }

    #[test]
    fn revoking_authority_revokes_membership() {
        let root = RootKey::generate();
        let (a, _) = two_nodes();
        let token = issue_member_token(&root, &a, None, &[], NOW, 3600).unwrap();
        let authority_id = token.revocation_identifiers()[0].clone();

        let mut revoked = RevocationSet::new();
        revoked.insert(&authority_id);
        assert_eq!(
            verify_member_token(&token.to_vec().unwrap(), &root.public(), &a, &revoked, NOW),
            Err(AuthzError::Revoked)
        );
    }

    #[test]
    fn missing_node_or_missing_ttl_is_rejected() {
        let root = RootKey::generate();
        let (a, _) = two_nodes();
        // 没有 node 事实。
        let no_node = Biscuit::builder()
            .check_expiration_date(
                std::time::UNIX_EPOCH + std::time::Duration::from_secs((NOW + 60) as u64),
            )
            .build(root.as_biscuit_private())
            .unwrap()
            .to_vec()
            .unwrap();
        assert!(matches!(
            verify_member_token(&no_node, &root.public(), &a, &RevocationSet::new(), NOW),
            Err(AuthzError::InvalidToken(_))
        ));

        // 没有 TTL 检查（用构造 builder 签发的永不过期 node 令牌）。
        let no_ttl = Biscuit::builder()
            .fact(fact("node", &[string(&endpoint_id_to_hex(&a))]))
            .unwrap()
            .build(root.as_biscuit_private())
            .unwrap()
            .to_vec()
            .unwrap();
        assert_eq!(
            verify_member_token(&no_ttl, &root.public(), &a, &RevocationSet::new(), NOW),
            Err(AuthzError::MissingExpiry)
        );
    }

    #[test]
    fn member_token_base64_roundtrip_works() {
        let root = RootKey::generate();
        let (a, _) = two_nodes();
        let token = issue_member_token(&root, &a, None, &["g"], NOW, 60).unwrap();
        let b64 = token.to_base64().unwrap();
        let claims =
            verify_member_token_base64(&b64, &root.public(), &a, &RevocationSet::new(), NOW)
                .unwrap();
        assert_eq!(claims.node, a);

        // 垃圾 base64 报错。
        assert!(
            verify_member_token_base64(
                "!!!not-base64!!!",
                &root.public(),
                &a,
                &RevocationSet::new(),
                NOW
            )
            .is_err()
        );
    }
}
