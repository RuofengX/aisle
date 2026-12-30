//! 应用能力令牌（标准 Biscuit）与离线权限衰减。
//!
//! 能力令牌的 authority 块（由根钥或 aisled 签发）携带：
//! * `node("<EndpointId hex>")` — 绑定持有节点（用于 peer 校验）。
//! * `app("<app_id>")` — 应用标识。
//! * `right("<资源命名空间前缀>", "<操作>")` — 每条权限一对命名空间前缀/操作。
//! * `check if time($t), $t <= <过期时间>` — 短 TTL（10~15 分钟，SDK 自动续签）。
//!
//! 衰减（`append`）只能收紧，不能放大：
//! * 追加资源前缀 check（`check_resource_prefix`）限制可读写的路径/前缀。
//! * 追加操作 check（`check_operation`）只允许特定操作（如 `read`）。
//! * 追加更早的过期时间（`check_expiration_date`）缩短有效期。
//! * 不再允许转授时调用官方 `Biscuit::seal()`。
//!
//! 验证时用严格 `DeserializationLimits` + `AuthorizerLimits`，并在 Datalog 中
//! 同时要求：令牌 authority 包含请求所需的 `right(resource, operation)`，
//! 且所有衰减 check 都通过。衰减块里的 check 只能收紧，无法放宽原有权限。

use aisle_crypto::{EndpointId, endpoint_id_to_hex};
use biscuit_auth::builder::{AuthorizerBuilder, Scope, fact, string};
use biscuit_auth::builder_ext::BuilderExt;
use biscuit_auth::{Biscuit, BlockBuilder};

use crate::limits::AuthzLimits;
use crate::revocation::{RevocationSet, ensure_not_revoked};
use crate::root::{RootKey, RootPublicKey, ensure_peer_matches_node, parse_endpoint_id};
use crate::{AuthzError, member};

/// 能力令牌 authority 块的权限事实名。
pub const FACT_RIGHT: &str = "right";

/// 一次具体请求想要执行的资源/操作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityRequest {
    /// 资源命名空间（如 `db:orders`、`kv:cache:users:`、`svc:image-gen` 或路径 `/data/a`）。
    pub resource: String,
    /// 操作（如 `read`、`write`、`Render`）。
    pub operation: String,
}

/// 签发能力令牌时的权限声明。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityQuery {
    /// 权限列表。
    pub rights: Vec<CapabilityRequest>,
    /// 令牌绑定到的节点 `EndpointId`（写入 `node` fact，供 peer 校验）。
    pub node: EndpointId,
    /// 应用/实例标识（写入 `app` fact）。
    pub app_id: String,
    /// 过期 Unix 秒。
    pub expires_at_unix: i64,
}

/// 已通过全部验证的能力令牌声明。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityClaims {
    /// 令牌绑定的节点（`node` fact）。
    pub node: EndpointId,
    /// 应用标识（`app` fact，若存在）。
    pub app_id: String,
    /// 令牌 authority 内全部 `right(resource, operation)`（原始上限）。
    pub rights: Vec<CapabilityRequest>,
    /// 过期 Unix 秒（取全部时间 check 的最严值）。
    pub expires_at_unix: i64,
    /// 块吊销标识原始字节。
    pub revocation_ids: Vec<Vec<u8>>,
    /// 块数（>1 则经过衰减）。
    pub block_count: usize,
    /// 是否已封口（不可再衰减）。
    pub sealed: bool,
}

/// 签发能力令牌。
///
/// # Errors
///
/// Datalog 构造或签名失败时返回 [`AuthzError::IssueFailed`]。
pub fn issue_capability_token(
    issuer: &RootKey,
    query: &CapabilityQuery,
) -> Result<Biscuit, AuthzError> {
    if query.expires_at_unix < 0 {
        return Err(AuthzError::IssueFailed("negative expiry".to_string()));
    }
    let expires_at_u64 = u64::try_from(query.expires_at_unix)
        .map_err(|_| AuthzError::IssueFailed("negative expiry".to_string()))?;

    let mut builder = Biscuit::builder()
        .fact(fact("node", &[string(&endpoint_id_to_hex(&query.node))]))
        .map_err(|e| AuthzError::IssueFailed(e.to_string()))?
        .fact(fact("app", &[string(&query.app_id)]))
        .map_err(|e| AuthzError::IssueFailed(e.to_string()))?;
    for right in &query.rights {
        builder = builder
            .fact(fact(
                FACT_RIGHT,
                &[string(&right.resource), string(&right.operation)],
            ))
            .map_err(|e| AuthzError::IssueFailed(e.to_string()))?;
    }
    builder = builder.check_expiration_date(
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(expires_at_u64),
    );
    builder
        .build(issuer.as_biscuit_private())
        .map_err(|e| AuthzError::IssueFailed(e.to_string()))
}

/// 将令牌序列化为标准 URL-safe Base64（用于 gRPC `authorization: Bearer …`）。
///
/// # Errors
///
/// 序列化失败时返回 [`AuthzError::InvalidToken`]。
pub fn encode_token_base64(token: &Biscuit) -> Result<String, AuthzError> {
    token
        .to_base64()
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))
}

/// 从 gRPC metadata `authorization` 值提取标准 Biscuit URL-safe Base64 字符串。
///
/// 接受标准 `Bearer <biscuit-url-safe-base64>`（前缀大小写不敏感）；无前缀时也接受
/// 裸 Base64（例如内部调用已剥离 scheme）。
///
/// # Errors
///
/// 内容为空时返回 [`AuthzError::InvalidToken`]。
pub fn decode_authorization_header(header: &str) -> Result<String, AuthzError> {
    let trimmed = header.trim();
    if trimmed.is_empty() {
        return Err(AuthzError::InvalidToken(
            "empty authorization metadata".to_string(),
        ));
    }
    let b64 = match trimmed.split_once(|c: char| c.is_whitespace()) {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("bearer") => rest.trim(),
        _ if trimmed.eq_ignore_ascii_case("bearer") => {
            return Err(AuthzError::InvalidToken("empty bearer token".to_string()));
        }
        _ => trimmed,
    };
    if b64.is_empty() {
        return Err(AuthzError::InvalidToken("empty bearer token".to_string()));
    }
    Ok(b64.to_string())
}

/// 权限衰减：追加一个只允许资源前缀的 `check`（只能收紧）。
///
/// 使用官方 `BuilderExt::check_resource_prefix(prefix)`，生成标准
/// `check if resource($r), $r.starts_with("…")`。
///
/// # Errors
///
/// 令牌已封口或 Datalog 构造失败时返回 [`AuthzError::IssueFailed`]。
pub fn attenuate_resource_prefix(token: &Biscuit, prefix: &str) -> Result<Biscuit, AuthzError> {
    token
        .append(BlockBuilder::new().check_resource_prefix(prefix))
        .map_err(|e| AuthzError::IssueFailed(e.to_string()))
}

/// 权限衰减：追加一个只允许特定操作的 `check`。
///
/// 使用官方 `BuilderExt::check_operation(op)`。
///
/// # Errors
///
/// 令牌已封口或构造失败时返回 [`AuthzError::IssueFailed`]。
pub fn attenuate_operation(token: &Biscuit, operation: &str) -> Result<Biscuit, AuthzError> {
    token
        .append(BlockBuilder::new().check_operation(operation))
        .map_err(|e| AuthzError::IssueFailed(e.to_string()))
}

/// 权限衰减：追加一个更早的过期时间 check。
///
/// # Errors
///
/// `expires_at_unix` 为负、令牌已封口或构造失败时返回 [`AuthzError::IssueFailed`]。
pub fn attenuate_expiration(token: &Biscuit, expires_at_unix: i64) -> Result<Biscuit, AuthzError> {
    let exp = u64::try_from(expires_at_unix)
        .map_err(|_| AuthzError::IssueFailed("negative expiry".to_string()))?;
    let block = BlockBuilder::new()
        .check_expiration_date(std::time::UNIX_EPOCH + std::time::Duration::from_secs(exp));
    token
        .append(block)
        .map_err(|e| AuthzError::IssueFailed(e.to_string()))
}

/// 官方 `seal()`：使令牌不能再被 append（不再允许转授）。
///
/// # Errors
///
/// 已封口或底层出错时返回 [`AuthzError::IssueFailed`]。
pub fn seal_capability_token(token: &Biscuit) -> Result<Biscuit, AuthzError> {
    token
        .seal()
        .map_err(|e| AuthzError::IssueFailed(e.to_string()))
}

/// 从 `authorization: Bearer …` 文本直接验证能力令牌。
///
/// # Errors
///
/// 见 [`verify_capability_token`] 与 [`decode_authorization_header`]。
pub fn verify_capability_token_base64(
    authorization_header: &str,
    root: &RootPublicKey,
    peer: &EndpointId,
    revoked: &RevocationSet,
    now_unix: i64,
    request: &CapabilityRequest,
) -> Result<CapabilityClaims, AuthzError> {
    let b64 = decode_authorization_header(authorization_header)?;
    let bytes = member::decode_base64_url_safe(&b64)?;
    verify_capability_token(&bytes, root, peer, revoked, now_unix, request)
}

/// 验证能力令牌并检查请求的 `(resource, operation)` 是否被允许。
///
/// 验证顺序（严格按安全红线）：
/// 1. `Biscuit::from_with_limits`（仅 Ed25519、字节/块数/每块限额）。
/// 2. 官方 `revocation_identifiers()` 原始字节查询本地吊销集（吊销优先于授权）。
/// 3. 注入 `peer`（已认证连接身份）、`time(now_unix)` 与请求的
///    `resource`/`operation` 到 `Authorizer`（带 `AuthorizerLimits`）。
/// 4. Datalog 策略：`allow if right($res, $op), resource($res), operation($op),
///    peer($p), node($p) trusting authority` —— 权限事实必须来自 `authority`
///    作用域，令牌里 `node` 必须等于 `peer`，同时所有块上的 `check` 都须成立。
/// 5. 额外做一次 Rust 侧 TTL 检查，给出明确的 `Expired` 错误变体。
///
/// # Errors
///
/// 任何红线不满足即返回具体 [`AuthzError`]。
pub fn verify_capability_token(
    token_bytes: &[u8],
    root: &RootPublicKey,
    peer: &EndpointId,
    revoked: &RevocationSet,
    now_unix: i64,
    request: &CapabilityRequest,
) -> Result<CapabilityClaims, AuthzError> {
    verify_capability_token_with_limits(
        token_bytes,
        root,
        peer,
        revoked,
        now_unix,
        request,
        &AuthzLimits::strict(),
    )
}

/// 同 [`verify_capability_token`]，显式传入限额。
///
/// # Errors
///
/// 同 [`verify_capability_token`]。
pub fn verify_capability_token_with_limits(
    token_bytes: &[u8],
    root: &RootPublicKey,
    peer: &EndpointId,
    revoked: &RevocationSet,
    now_unix: i64,
    request: &CapabilityRequest,
    limits: &AuthzLimits,
) -> Result<CapabilityClaims, AuthzError> {
    let token = Biscuit::from_with_limits(
        token_bytes,
        root.as_biscuit_public(),
        &limits.deserialization,
    )
    .map_err(|e| AuthzError::InvalidToken(e.to_string()))?;

    let revocation_ids = token.revocation_identifiers();
    ensure_not_revoked(&revocation_ids, revoked)?;

    // 提取 `node`/`app` 与 `right` 列表（在跑完整 authorize 前，用于快速给出明确
    // 的 PeerMismatch 和 Expired 错误，之后再由 Datalog 做真正的授权判定）。
    let (node, app_id, rights) = inspect_claims(&token, &limits.run)?;
    let _ = ensure_peer_matches_node(peer, &endpoint_id_to_hex(&node))?;

    // TTL 检查：以官方 check 提取出的最严过期时间为准，同时 Datalog 也会跑所有
    // 时间 check。
    let expires_at_unix = extract_min_expiration(&token, &limits.run)?;
    if now_unix > expires_at_unix {
        return Err(AuthzError::Expired {
            expires_at_unix,
            now_unix,
        });
    }

    // 构建完整 Authorizer（带 limits、peer/time/resource/operation 事实与 policy）。
    let peer_hex = endpoint_id_to_hex(peer);
    let now_u64 = u64::try_from(now_unix)
        .map_err(|_| AuthzError::InvalidToken("negative now_unix".to_string()))?;

    let mut authorizer = AuthorizerBuilder::new()
        .fact(fact("peer", &[string(&peer_hex)]))
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?
        .fact(fact("time", &[biscuit_auth::builder::Term::Date(now_u64)]))
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?
        .fact(fact("resource", &[string(&request.resource)]))
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?
        .fact(fact("operation", &[string(&request.operation)]))
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?
        .policy(
            "allow if right($prefix, $op), resource($res), $res.starts_with($prefix), operation($op), peer($p), node($p) trusting authority",
        )
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?
        .set_limits(limits.run.clone())
        .build(&token)
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?;

    authorizer.authorize().map_err(|e| match e {
        biscuit_auth::error::Token::RunLimit(l) => AuthzError::RunLimit(l.to_string()),
        other => AuthzError::Denied(other.to_string()),
    })?;

    // 已封口状态通过官方 API 判断：对已封口令牌调用 `seal()` 返回 `AlreadySealed`。
    let sealed = matches!(token.seal(), Err(biscuit_auth::error::Token::AlreadySealed));

    Ok(CapabilityClaims {
        node,
        app_id,
        rights,
        expires_at_unix,
        revocation_ids,
        block_count: token.block_count(),
        sealed,
    })
}

fn inspect_claims(
    token: &Biscuit,
    run_limits: &biscuit_auth::AuthorizerLimits,
) -> Result<(EndpointId, String, Vec<CapabilityRequest>), AuthzError> {
    let mut authorizer = AuthorizerBuilder::new()
        .scope(Scope::Authority)
        .set_limits(run_limits.clone())
        .build(token)
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?;

    let nodes: Vec<(String,)> = authorizer
        .query_all("node($n) <- node($n) trusting authority")
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?;
    if nodes.len() != 1 {
        return Err(AuthzError::InvalidToken(
            "capability token must have exactly one node fact".to_string(),
        ));
    }
    let node = parse_endpoint_id(&nodes[0].0)?;

    let apps: Vec<(String,)> = authorizer
        .query_all("app($a) <- app($a) trusting authority")
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?;
    let app_id = apps.into_iter().next().map(|(a,)| a).unwrap_or_default();

    let mut rights: Vec<CapabilityRequest> = authorizer
        .query_all::<_, (String, String), _>("right($r, $o) <- right($r, $o) trusting authority")
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?
        .into_iter()
        .map(|(resource, operation)| CapabilityRequest {
            resource,
            operation,
        })
        .collect();
    rights.sort_by(|a, b| (&a.resource, &a.operation).cmp(&(&b.resource, &b.operation)));
    rights.dedup();

    Ok((node, app_id, rights))
}

/// 从令牌的所有块 check 中提取 `time($t), $t <= <date>` 的最小过期时间。
pub(crate) fn extract_min_expiration(
    token: &Biscuit,
    run_limits: &biscuit_auth::AuthorizerLimits,
) -> Result<i64, AuthzError> {
    let _ = run_limits;
    crate::member::extract_expiration_unix(token)
}

/// 从 tonic gRPC `MetadataMap` 中提取 `authorization: Bearer <biscuit>` 并解码原始字节。
///
/// 使用标准 `authorization` metadata 与标准 URL-safe Base64，不自造头部名。
/// 调用方拿到字节后再交给 [`verify_capability_token`]（并传入已认证连接的 peer）。
///
/// # Errors
///
/// 缺少 `authorization` 头、非 ASCII、或 Base64 解码失败时返回 [`AuthzError::InvalidToken`]。
pub fn extract_bearer_from_metadata(
    metadata: &tonic::metadata::MetadataMap,
) -> Result<Vec<u8>, AuthzError> {
    let value = metadata
        .get("authorization")
        .ok_or_else(|| AuthzError::InvalidToken("missing authorization metadata".to_string()))?;
    let s = value.to_str().map_err(|_| {
        AuthzError::InvalidToken("authorization metadata is not valid ASCII".to_string())
    })?;
    let b64 = decode_authorization_header(s)?;
    member::decode_base64_url_safe(&b64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aisle_crypto::SecretKey;

    const NOW: i64 = 1_800_000_000;

    fn req(res: &str, op: &str) -> CapabilityRequest {
        CapabilityRequest {
            resource: res.to_string(),
            operation: op.to_string(),
        }
    }

    /// PRD 验收 3：令牌最初允许目录读写，持有者离线收窄为「子目录只读」，
    /// 读子目录成功、写文件或读父目录失败。
    #[test]
    fn attenuate_to_subdir_readonly_and_verify() {
        let root = RootKey::generate();
        let peer = SecretKey::generate().public();
        let token = issue_capability_token(
            &root,
            &CapabilityQuery {
                rights: vec![
                    req("/data", "read"),
                    req("/data", "write"),
                    req("/data/sub", "read"),
                    req("/data/sub", "write"),
                ],
                node: peer,
                app_id: "app-1".to_string(),
                expires_at_unix: NOW + 900,
            },
        )
        .unwrap();

        // 未衰减时读写目录都允许。
        let original = token.to_vec().unwrap();
        assert!(
            verify_capability_token(
                &original,
                &root.public(),
                &peer,
                &RevocationSet::new(),
                NOW,
                &req("/data", "write")
            )
            .is_ok()
        );

        // 离线衰减：只能访问 `/data/sub/` 前缀，且只能 `read`。
        let narrowed = attenuate_resource_prefix(&token, "/data/sub/").unwrap();
        let narrowed = attenuate_operation(&narrowed, "read").unwrap();
        let narrowed_bytes = narrowed.to_vec().unwrap();

        let claims = verify_capability_token(
            &narrowed_bytes,
            &root.public(),
            &peer,
            &RevocationSet::new(),
            NOW,
            &req("/data/sub/a.txt", "read"),
        )
        .unwrap();
        assert_eq!(claims.block_count, 3);
        assert_eq!(claims.node, peer);
        assert_eq!(claims.app_id, "app-1");
        assert!(!claims.sealed);

        // 写子目录文件失败。
        assert!(matches!(
            verify_capability_token(
                &narrowed_bytes,
                &root.public(),
                &peer,
                &RevocationSet::new(),
                NOW,
                &req("/data/sub/a.txt", "write")
            ),
            Err(AuthzError::Denied(_))
        ));
        // 读父目录失败。
        assert!(matches!(
            verify_capability_token(
                &narrowed_bytes,
                &root.public(),
                &peer,
                &RevocationSet::new(),
                NOW,
                &req("/data/other.txt", "read")
            ),
            Err(AuthzError::Denied(_))
        ));
        // 权限单调性：子令牌被重新包装也无法让父令牌原本没给的权限成立。
        // 继续衰减到只读单文件前缀。
        let narrower = attenuate_resource_prefix(&narrowed, "/data/sub/only/")
            .unwrap()
            .to_vec()
            .unwrap();
        assert!(
            verify_capability_token(
                &narrower,
                &root.public(),
                &peer,
                &RevocationSet::new(),
                NOW,
                &req("/data/sub/only/x", "read")
            )
            .is_ok()
        );
        assert!(
            verify_capability_token(
                &narrower,
                &root.public(),
                &peer,
                &RevocationSet::new(),
                NOW,
                &req("/data/sub/a.txt", "read")
            )
            .is_err()
        );
    }

    #[test]
    fn attacker_cannot_append_new_right_facts_to_escalate() {
        let root = RootKey::generate();
        let peer = SecretKey::generate().public();
        let token = issue_capability_token(
            &root,
            &CapabilityQuery {
                rights: vec![req("kv:public", "read")],
                node: peer,
                app_id: "app".to_string(),
                expires_at_unix: NOW + 600,
            },
        )
        .unwrap();

        // 恶意持有者尝试在衰减块里 append 一个 right("db:secret", "write") 事实！
        let malicious_block = biscuit_auth::BlockBuilder::new()
            .fact(biscuit_auth::builder::fact(
                "right",
                &[
                    biscuit_auth::builder::string("db:secret"),
                    biscuit_auth::builder::string("write"),
                ],
            ))
            .unwrap();
        let evil = token.append(malicious_block).unwrap().to_vec().unwrap();

        // 仍然拒绝：right 只在 trusting authority 范围内被信任，衰减块只能加 check 不能扩权。
        assert!(matches!(
            verify_capability_token(
                &evil,
                &root.public(),
                &peer,
                &RevocationSet::new(),
                NOW,
                &req("db:secret", "write")
            ),
            Err(AuthzError::Denied(_))
        ));
    }

    #[test]
    fn seal_prevents_further_attenuation_but_still_verifies() {
        let root = RootKey::generate();
        let peer = SecretKey::generate().public();
        let token = issue_capability_token(
            &root,
            &CapabilityQuery {
                rights: vec![req("svc:image-gen", "Render")],
                node: peer,
                app_id: "caller".to_string(),
                expires_at_unix: NOW + 600,
            },
        )
        .unwrap();

        let sealed = seal_capability_token(&token).unwrap();
        // 已封口不能再 append。
        assert!(attenuate_operation(&sealed, "OtherMethod").is_err());

        let claims = verify_capability_token(
            &sealed.to_vec().unwrap(),
            &root.public(),
            &peer,
            &RevocationSet::new(),
            NOW,
            &req("svc:image-gen", "Render"),
        )
        .unwrap();
        assert!(claims.sealed);
    }

    #[test]
    fn attenuated_expiration_shortens_ttl_and_old_time_fails() {
        let root = RootKey::generate();
        let peer = SecretKey::generate().public();
        let token = issue_capability_token(
            &root,
            &CapabilityQuery {
                rights: vec![req("db:orders", "query")],
                node: peer,
                app_id: "dbclient".to_string(),
                expires_at_unix: NOW + 3600,
            },
        )
        .unwrap();

        let short = attenuate_expiration(&token, NOW + 120)
            .unwrap()
            .to_vec()
            .unwrap();
        assert!(
            verify_capability_token(
                &short,
                &root.public(),
                &peer,
                &RevocationSet::new(),
                NOW + 119,
                &req("db:orders", "query")
            )
            .is_ok()
        );
        assert_eq!(
            verify_capability_token(
                &short,
                &root.public(),
                &peer,
                &RevocationSet::new(),
                NOW + 121,
                &req("db:orders", "query")
            ),
            Err(AuthzError::Expired {
                expires_at_unix: NOW + 120,
                now_unix: NOW + 121
            })
        );
    }

    #[test]
    fn ancestor_revocation_invalidates_all_derived_capability_tokens() {
        let root = RootKey::generate();
        let peer = SecretKey::generate().public();
        let parent = issue_capability_token(
            &root,
            &CapabilityQuery {
                rights: vec![req("kv:cache", "read")],
                node: peer,
                app_id: "app".to_string(),
                expires_at_unix: NOW + 600,
            },
        )
        .unwrap();
        let child = attenuate_operation(&parent, "read").unwrap();

        // 吊销父令牌 authority 块的原始字节标识。
        let mut revoked = RevocationSet::new();
        revoked.insert(&parent.revocation_identifiers()[0]);

        assert_eq!(
            verify_capability_token(
                &child.to_vec().unwrap(),
                &root.public(),
                &peer,
                &revoked,
                NOW,
                &req("kv:cache", "read")
            ),
            Err(AuthzError::Revoked)
        );
        assert_eq!(
            verify_capability_token(
                &parent.to_vec().unwrap(),
                &root.public(),
                &peer,
                &revoked,
                NOW,
                &req("kv:cache", "read")
            ),
            Err(AuthzError::Revoked)
        );

        // 若只吊销子块的标识，父令牌未失效、子令牌失效（证明查询的是精确块 ID）。
        let mut revoke_child_only = RevocationSet::new();
        revoke_child_only.insert(&child.revocation_identifiers()[1]);
        assert!(
            verify_capability_token(
                &parent.to_vec().unwrap(),
                &root.public(),
                &peer,
                &revoke_child_only,
                NOW,
                &req("kv:cache", "read")
            )
            .is_ok()
        );
        assert_eq!(
            verify_capability_token(
                &child.to_vec().unwrap(),
                &root.public(),
                &peer,
                &revoke_child_only,
                NOW,
                &req("kv:cache", "read")
            ),
            Err(AuthzError::Revoked)
        );
    }

    #[test]
    fn capability_peer_mismatch_and_forged_root_fail() {
        let root = RootKey::generate();
        let evil_root = RootKey::generate();
        let owner = SecretKey::generate().public();
        let thief = SecretKey::generate().public();

        let token = issue_capability_token(
            &root,
            &CapabilityQuery {
                rights: vec![req("r", "read")],
                node: owner,
                app_id: "a".to_string(),
                expires_at_unix: NOW + 60,
            },
        )
        .unwrap()
        .to_vec()
        .unwrap();

        assert!(matches!(
            verify_capability_token(
                &token,
                &root.public(),
                &thief,
                &RevocationSet::new(),
                NOW,
                &req("r", "read")
            ),
            Err(AuthzError::PeerMismatch { .. })
        ));
        assert!(matches!(
            verify_capability_token(
                &token,
                &evil_root.public(),
                &owner,
                &RevocationSet::new(),
                NOW,
                &req("r", "read")
            ),
            Err(AuthzError::InvalidToken(_))
        ));
    }

    #[test]
    fn authorization_header_bearer_format_is_parsed() {
        let b64 = "QUJD";
        assert_eq!(
            decode_authorization_header(&format!("Bearer {b64}")).unwrap(),
            b64
        );
        assert_eq!(
            decode_authorization_header(&format!("bearer {b64}")).unwrap(),
            b64
        );
        assert_eq!(decode_authorization_header(b64).unwrap(), b64);
        assert!(decode_authorization_header("").is_err());
        assert!(decode_authorization_header("Bearer ").is_err());

        // 配合真实令牌走 Bearer 通道验证。
        let root = RootKey::generate();
        let peer = SecretKey::generate().public();
        let token = issue_capability_token(
            &root,
            &CapabilityQuery {
                rights: vec![req("kv:a", "read")],
                node: peer,
                app_id: "app".to_string(),
                expires_at_unix: NOW + 60,
            },
        )
        .unwrap();
        let header = format!("Bearer {}", encode_token_base64(&token).unwrap());
        assert!(
            verify_capability_token_base64(
                &header,
                &root.public(),
                &peer,
                &RevocationSet::new(),
                NOW,
                &req("kv:a", "read")
            )
            .is_ok()
        );
    }

    #[test]
    fn tonic_metadata_bearer_extraction() {
        let root = RootKey::generate();
        let peer = SecretKey::generate().public();
        let token = issue_capability_token(
            &root,
            &CapabilityQuery {
                rights: vec![req("svc:echo", "Ping")],
                node: peer,
                app_id: "app".to_string(),
                expires_at_unix: NOW + 60,
            },
        )
        .unwrap();
        let b64 = encode_token_base64(&token).unwrap();

        let mut metadata = tonic::metadata::MetadataMap::new();
        metadata.insert(
            "authorization",
            tonic::metadata::MetadataValue::try_from(format!("Bearer {b64}")).unwrap(),
        );
        let raw = extract_bearer_from_metadata(&metadata).unwrap();
        assert_eq!(raw, token.to_vec().unwrap());
        assert!(
            verify_capability_token(
                &raw,
                &root.public(),
                &peer,
                &RevocationSet::new(),
                NOW,
                &req("svc:echo", "Ping")
            )
            .is_ok()
        );

        // 空 metadata 返回 InvalidToken。
        assert!(extract_bearer_from_metadata(&tonic::metadata::MetadataMap::new()).is_err());
    }
}
