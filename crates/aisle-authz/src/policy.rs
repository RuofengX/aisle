//! 本机策略（目标电脑主人的策略）与“双侧授权”交集。
//!
//! 依据：
//! * PRD §2.3 — 一次跨机调用的生效权限 = 调用方所持能力令牌允许的权限 ∩
//!   目标电脑本机策略允许的权限。本机主人永远有一票否决权。
//! * docs/prd/authz.md §5 — 默认受控能力四类：`db_namespace` / `kv_prefix` /
//!   `method`（服务 RPC）/ `path_prefix`（白名单目录）。
//! * **裸 shell（`shell`）默认拒绝**，必须本机主人显式批准，且绑定不超过
//!   **15 分钟**（900 秒）的短时租约，过期自动失效。

use aisle_crypto::{EndpointId, endpoint_id_to_hex};

use crate::AuthzError;
use crate::capability::{CapabilityRequest, verify_capability_token_with_limits};
use crate::limits::AuthzLimits;
use crate::revocation::RevocationSet;
use crate::root::{RootPublicKey, parse_endpoint_id};

/// 裸 shell 租约最大长度（秒）：15 分钟。
pub const MAX_SHELL_LEASE_SECONDS: i64 = 15 * 60;

/// 受控能力的命名空间类型。
pub const CAP_DB_NAMESPACE: &str = "db_namespace";
pub const CAP_KV_PREFIX: &str = "kv_prefix";
pub const CAP_METHOD: &str = "method";
pub const CAP_PATH_PREFIX: &str = "path_prefix";
pub const CAP_SHELL: &str = "shell";

/// 本机策略允许的一条能力规则。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalGrant {
    /// 能力类型（`db_namespace` / `kv_prefix` / `method` / `path_prefix` / `shell`）。
    pub kind: String,
    /// 允许的资源（支持精确匹配或前缀通配，如 `cache:*`、`/data/shared/*`）。
    pub resource: String,
    /// 允许的操作列表；空列表表示只允许非 shell 的任意操作（shell 仍需显式租约）。
    pub operations: Vec<String>,
    /// 本条授权的可选过期 Unix 秒；`None` 表示本机配置长期有效（除非本机主人撤销）。
    pub expires_at_unix: Option<i64>,
}

impl LocalGrant {
    /// 判断本规则是否覆盖给定的能力请求（`now_unix` 为当前时间）。
    #[must_use]
    pub fn covers(&self, req: &CapabilityRequest, kind: &str, now_unix: i64) -> bool {
        if self.kind != kind {
            return false;
        }
        if let Some(exp) = self.expires_at_unix
            && now_unix > exp
        {
            return false;
        }
        if !resource_matches(&self.resource, &req.resource) {
            return false;
        }
        if self.operations.is_empty() {
            return true;
        }
        self.operations.iter().any(|op| op == &req.operation)
    }
}

/// 本机主人对裸 shell 的一次显式批准（带短租约）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellApproval {
    /// 允许执行的任务/命令模式。
    pub command_pattern: String,
    /// 租约过期 Unix 秒。
    pub expires_at_unix: i64,
    /// 本机主人批准时刻（用于校验租约长度不超过 15 分钟）。
    pub approved_at_unix: i64,
}

impl ShellApproval {
    /// 校验批准在 `now_unix` 时刻是否有效（过期或租约超长均无效）。
    #[must_use]
    pub fn is_valid_at(&self, now_unix: i64) -> bool {
        if self.expires_at_unix <= self.approved_at_unix {
            return false;
        }
        if self.expires_at_unix - self.approved_at_unix > MAX_SHELL_LEASE_SECONDS {
            return false;
        }
        now_unix <= self.expires_at_unix && now_unix >= self.approved_at_unix
    }

    /// 允许的时长是否合法（不超过 15 分钟）。
    ///
    /// # Errors
    ///
    /// 租约超 15 分钟或非正数时返回 [`ShellError::LeaseTooLong`]。
    pub fn validate_lease(approved_at_unix: i64, expires_at_unix: i64) -> Result<(), ShellError> {
        if expires_at_unix <= approved_at_unix
            || expires_at_unix - approved_at_unix > MAX_SHELL_LEASE_SECONDS
        {
            return Err(ShellError::LeaseTooLong {
                requested_seconds: expires_at_unix - approved_at_unix,
                max_seconds: MAX_SHELL_LEASE_SECONDS,
            });
        }
        Ok(())
    }
}

/// 与裸 shell 批准相关的错误。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ShellError {
    /// 租约长度超过 15 分钟或不是正数。
    #[error("shell lease {requested_seconds}s is invalid or exceeds max {max_seconds}s")]
    LeaseTooLong {
        /// 请求租约秒数。
        requested_seconds: i64,
        /// 最大允许秒数。
        max_seconds: i64,
    },
    /// 本机主人未显式批准该 shell 任务。
    #[error("bare shell is denied by default and has no local owner approval")]
    NotApproved,
    /// 批准已过期。
    #[error("shell approval lease expired")]
    LeaseExpired,
}

/// 目标电脑的本机策略（owner policy）。
///
/// 采用**默认拒绝**（fail-closed）：只有在本机策略里显式匹配到的能力才允许。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalPolicy {
    grants: Vec<LocalGrant>,
    shell_approvals: Vec<ShellApproval>,
    /// 显式拒绝的源节点 EndpointId hex 黑名单（本机主人可直接拉黑某台电脑）。
    denied_peers: Vec<String>,
    /// 本机策略版本号（`policy_epoch`）。
    pub policy_epoch: u64,
}

impl LocalPolicy {
    /// 创建空的本机策略（默认拒绝一切，包括裸 shell）。
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// 追加一条本机允许规则。
    pub fn allow(&mut self, grant: LocalGrant) -> &mut Self {
        self.grants.push(grant);
        self
    }

    /// 用 builder 风格添加允许规则。
    #[must_use]
    pub fn with_grant(mut self, grant: LocalGrant) -> Self {
        self.grants.push(grant);
        self
    }

    /// 将某节点加入本机拒绝名单（本机一票否决）。
    ///
    /// # Errors
    ///
    /// `peer_hex` 不是合法 `EndpointId` hex 时返回 [`AuthzError::InvalidToken`]。
    pub fn deny_peer(&mut self, peer_hex: &str) -> Result<&mut Self, AuthzError> {
        let id = parse_endpoint_id(peer_hex)?;
        let canonical = endpoint_id_to_hex(&id);
        if !self.denied_peers.contains(&canonical) {
            self.denied_peers.push(canonical);
        }
        Ok(self)
    }

    /// 添加一条裸 shell 的本机主人批准（自动校验租约不超过 15 分钟）。
    ///
    /// # Errors
    ///
    /// 租约超 15 分钟时返回 [`ShellError::LeaseTooLong`]。
    pub fn approve_shell(
        &mut self,
        command_pattern: impl Into<String>,
        approved_at_unix: i64,
        expires_at_unix: i64,
    ) -> Result<&mut Self, ShellError> {
        ShellApproval::validate_lease(approved_at_unix, expires_at_unix)?;
        self.shell_approvals.push(ShellApproval {
            command_pattern: command_pattern.into(),
            expires_at_unix,
            approved_at_unix,
        });
        Ok(self)
    }

    /// 校验本机策略对 `(kind, req)` 的授权（纯本机视角，不看令牌）。
    ///
    /// # Errors
    ///
    /// 本机未允许时返回 [`AuthzError::LocalDenied`]。
    pub fn authorize_local_request(
        &self,
        kind: &str,
        req: &CapabilityRequest,
        now_unix: i64,
    ) -> Result<(), AuthzError> {
        if kind == CAP_SHELL {
            return self.check_shell(&req.resource, now_unix);
        }
        if self.grants.iter().any(|g| g.covers(req, kind, now_unix)) {
            Ok(())
        } else {
            Err(AuthzError::LocalDenied(format!(
                "kind={kind}, resource={}, operation={} is not in local policy",
                req.resource, req.operation
            )))
        }
    }

    /// 校验裸 shell：必须本机主人显式批准且租约未过期、不超过 15 分钟。
    ///
    /// # Errors
    ///
    /// 未批准、命令模式不符、租约超长或过期时返回 [`AuthzError::LocalDenied`]。
    pub fn check_shell(&self, command: &str, now_unix: i64) -> Result<(), AuthzError> {
        let mut saw_matching_but_expired = false;
        let mut saw_invalid_lease = false;
        for approval in &self.shell_approvals {
            if !resource_matches(&approval.command_pattern, command) {
                continue;
            }
            if now_unix > approval.expires_at_unix {
                saw_matching_but_expired = true;
                continue;
            }
            if !approval.is_valid_at(now_unix) {
                saw_invalid_lease = true;
                continue;
            }
            return Ok(());
        }
        if saw_matching_but_expired {
            return Err(AuthzError::LocalDenied(
                ShellError::LeaseExpired.to_string(),
            ));
        }
        if saw_invalid_lease {
            return Err(AuthzError::LocalDenied(
                ShellError::LeaseTooLong {
                    requested_seconds: MAX_SHELL_LEASE_SECONDS + 1,
                    max_seconds: MAX_SHELL_LEASE_SECONDS,
                }
                .to_string(),
            ));
        }
        Err(AuthzError::LocalDenied(ShellError::NotApproved.to_string()))
    }

    /// 判断某连接对端是否被本机拉黑。
    #[must_use]
    pub fn is_peer_denied(&self, peer_hex: &str) -> bool {
        self.denied_peers.iter().any(|p| p == peer_hex)
    }

    /// 本机已配置的规则数（不含 shell 批准）。
    #[must_use]
    pub fn grant_count(&self) -> usize {
        self.grants.len()
    }
}

fn resource_matches(pattern: &str, value: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        value.starts_with(prefix)
    } else {
        pattern == value
    }
}

/// 双侧授权的裁决结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    /// 是否允许执行。
    pub allowed: bool,
    /// 人类可读的理由（用于审计日志与 TUI 展示）。
    pub reason: String,
}

impl Decision {
    fn allow() -> Self {
        Self {
            allowed: true,
            reason: "token allowed and local policy allowed (intersection)".to_string(),
        }
    }

    fn deny(reason: impl Into<String>) -> Self {
        Self {
            allowed: false,
            reason: reason.into(),
        }
    }
}

/// 本机单侧授权（只检查本机策略，不验证令牌）。
///
/// # Errors
///
/// 本机策略不允许时返回 [`AuthzError::LocalDenied`]。
pub fn authorize_local(
    local: &LocalPolicy,
    kind: &str,
    req: &CapabilityRequest,
    now_unix: i64,
) -> Result<(), AuthzError> {
    local.authorize_local_request(kind, req, now_unix)
}

/// 跨机调用的已认证上下文（来自 iroh TLS 与本地吊销快照）。
#[derive(Debug, Clone, Copy)]
pub struct VerifyContext<'a> {
    /// 网络根公钥。
    pub root: &'a RootPublicKey,
    /// 已从 iroh TLS 认证的连接对端 `EndpointId`（绝不取客户端自报字段）。
    pub peer: &'a EndpointId,
    /// 本地当前吊销集只读快照。
    pub revoked: &'a RevocationSet,
    /// 当前 Unix 秒。
    pub now_unix: i64,
}

/// **双侧授权**：允许执行 ⇔ 能力令牌验证通过 ∧ 目标电脑本机策略允许。
///
/// 本机策略拥有一票否决权：即使令牌允许（甚至更大权限），只要本机策略拒绝，
/// 结果一律拒绝。吊销优先级高于一切。
///
/// # Errors
///
/// 返回具体拒绝原因 [`AuthzError`]。本机否决返回 [`AuthzError::LocalDenied`]；
/// 令牌侧失败返回令牌侧的具体错误。
pub fn authorize_effective(
    token_bytes: &[u8],
    ctx: &VerifyContext<'_>,
    kind: &str,
    req: &CapabilityRequest,
    local: &LocalPolicy,
    limits: &AuthzLimits,
) -> Result<(), AuthzError> {
    // 1) 先验令牌本身（签名、限额、吊销、peer 绑定、TTL、Datalog 权限），
    //    不在令牌无效时泄露本机策略细节。
    verify_capability_token_with_limits(
        token_bytes,
        ctx.root,
        ctx.peer,
        ctx.revoked,
        ctx.now_unix,
        req,
        limits,
    )?;

    // 2) 本机一票否决：黑名单或本机策略拒绝时，即使令牌允许也不执行。
    if local.is_peer_denied(&endpoint_id_to_hex(ctx.peer)) {
        return Err(AuthzError::LocalDenied(format!(
            "peer {} is blacklisted by local owner policy",
            endpoint_id_to_hex(ctx.peer)
        )));
    }
    local.authorize_local_request(kind, req, ctx.now_unix)
}

/// 与 `authorize_effective` 相同的验证，但返回 [`Decision`] 而不抛 Err，便于 UI 展示。
#[must_use]
pub fn evaluate_effective(
    token_bytes: &[u8],
    ctx: &VerifyContext<'_>,
    kind: &str,
    req: &CapabilityRequest,
    local: &LocalPolicy,
) -> Decision {
    match authorize_effective(token_bytes, ctx, kind, req, local, &AuthzLimits::strict()) {
        Ok(()) => Decision::allow(),
        Err(e) => Decision::deny(e.to_string()),
    }
}

/// 将 `AuthzError` 映射为标准 gRPC `tonic::Status`（遵循 docs/prd/svc.md §8 与
/// docs/prd/authz.md：认证失败返回 `UNAUTHENTICATED`，权限拒绝返回
/// `PERMISSION_DENIED`，内部错误不泄露敏感细节）。
impl From<AuthzError> for tonic::Status {
    fn from(err: AuthzError) -> Self {
        match err {
            AuthzError::InvalidToken(_)
            | AuthzError::Expired { .. }
            | AuthzError::MissingExpiry
            | AuthzError::InvalidRootKey(_) => tonic::Status::unauthenticated(err.to_string()),
            AuthzError::Revoked
            | AuthzError::PeerMismatch { .. }
            | AuthzError::Denied(_)
            | AuthzError::LocalDenied(_) => tonic::Status::permission_denied(err.to_string()),
            AuthzError::RunLimit(_) => tonic::Status::resource_exhausted(err.to_string()),
            AuthzError::IssueFailed(_) | AuthzError::Io(_) => {
                tonic::Status::internal("token processing error")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability::{CapabilityQuery, issue_capability_token};
    use aisle_crypto::EndpointId;
    use aisle_crypto::SecretKey;

    const NOW: i64 = 1_800_000_000;

    fn req(res: &str, op: &str) -> CapabilityRequest {
        CapabilityRequest {
            resource: res.to_string(),
            operation: op.to_string(),
        }
    }

    fn issue(
        root: &crate::root::RootKey,
        peer: &EndpointId,
        rights: Vec<CapabilityRequest>,
    ) -> Vec<u8> {
        issue_capability_token(
            root,
            &CapabilityQuery {
                rights,
                node: *peer,
                app_id: "app-x".to_string(),
                expires_at_unix: NOW + 600,
            },
        )
        .unwrap()
        .to_vec()
        .unwrap()
    }

    #[test]
    fn both_sides_must_allow_and_local_has_veto() {
        let root = crate::root::RootKey::generate();
        let peer = SecretKey::generate().public();
        // 令牌允许较宽的 /data 前缀写权限。
        let token = issue(
            &root,
            &peer,
            vec![
                req("/data", "read"),
                req("/data", "write"),
                req("/data/sub/a", "write"),
            ],
        );

        let mut local = LocalPolicy::new();
        local.allow(LocalGrant {
            kind: "path_prefix".to_string(),
            resource: "/data/sub/*".to_string(),
            operations: vec!["read".to_string(), "write".to_string()],
            expires_at_unix: None,
        });

        let root_pk = root.public();
        let revoked = RevocationSet::new();
        let ctx = VerifyContext {
            root: &root_pk,
            peer: &peer,
            revoked: &revoked,
            now_unix: NOW,
        };

        // 交集：子目录写允许。
        assert!(
            authorize_effective(
                &token,
                &ctx,
                "path_prefix",
                &req("/data/sub/a", "write"),
                &local,
                &AuthzLimits::strict()
            )
            .is_ok()
        );

        // 令牌虽允许 `/data`，但本机策略未允许 `/data` 写 -> 本机一票否决！
        let err = authorize_effective(
            &token,
            &ctx,
            "path_prefix",
            &req("/data", "write"),
            &local,
            &AuthzLimits::strict(),
        )
        .unwrap_err();
        assert!(matches!(err, AuthzError::LocalDenied(_)));

        // evaluate_effective 同样给出 allowed=false 和原因。
        let decision =
            evaluate_effective(&token, &ctx, "path_prefix", &req("/data", "write"), &local);
        assert!(!decision.allowed);
        assert!(!decision.reason.is_empty());

        // 本机允许但令牌不允许（例如操作未授权 delete）同样拒绝。
        local.allow(LocalGrant {
            kind: "path_prefix".to_string(),
            resource: "/data/sub/a".to_string(),
            operations: vec!["delete".to_string()],
            expires_at_unix: None,
        });
        assert!(matches!(
            authorize_effective(
                &token,
                &ctx,
                "path_prefix",
                &req("/data/sub/a", "delete"),
                &local,
                &AuthzLimits::strict()
            ),
            Err(AuthzError::Denied(_))
        ));
    }

    #[test]
    fn local_blacklist_blocks_even_valid_token() {
        let root = crate::root::RootKey::generate();
        let peer = SecretKey::generate().public();
        let token = issue(&root, &peer, vec![req("orders_db", "query")]);
        let mut local = LocalPolicy::new().with_grant(LocalGrant {
            kind: CAP_DB_NAMESPACE.to_string(),
            resource: "orders_*".to_string(),
            operations: vec!["query".to_string()],
            expires_at_unix: None,
        });
        assert!(authorize_local(&local, CAP_DB_NAMESPACE, &req("orders_db", "query"), NOW).is_ok());

        local.deny_peer(&endpoint_id_to_hex(&peer)).unwrap();
        assert!(local.is_peer_denied(&endpoint_id_to_hex(&peer)));
        let root_pk = root.public();
        let revoked = RevocationSet::new();
        let ctx = VerifyContext {
            root: &root_pk,
            peer: &peer,
            revoked: &revoked,
            now_unix: NOW,
        };
        assert!(matches!(
            authorize_effective(
                &token,
                &ctx,
                CAP_DB_NAMESPACE,
                &req("orders_db", "query"),
                &local,
                &AuthzLimits::strict()
            ),
            Err(AuthzError::LocalDenied(_))
        ));
    }

    #[test]
    fn local_grant_expiry_is_enforced() {
        let local = LocalPolicy::new().with_grant(LocalGrant {
            kind: CAP_KV_PREFIX.to_string(),
            resource: "cache:*".to_string(),
            operations: vec!["get".to_string()],
            expires_at_unix: Some(NOW + 50),
        });
        assert!(authorize_local(&local, CAP_KV_PREFIX, &req("cache:x", "get"), NOW).is_ok());
        assert!(authorize_local(&local, CAP_KV_PREFIX, &req("cache:x", "get"), NOW + 51).is_err());
        // 未匹配前缀 `cache2:` 不被允许。
        assert!(authorize_local(&local, CAP_KV_PREFIX, &req("cache2:x", "get"), NOW).is_err());
    }

    #[test]
    fn bare_shell_denied_by_default_and_capped_at_15_minutes() {
        let mut local = LocalPolicy::new();
        // 默认拒绝。
        assert!(local.check_shell("ls /tmp", NOW).is_err());
        assert!(authorize_local(&local, CAP_SHELL, &req("ls /tmp", "exec"), NOW).is_err());

        // 租约超过 15 分钟直接拒绝批准。
        assert_eq!(
            ShellApproval::validate_lease(NOW, NOW + 901),
            Err(ShellError::LeaseTooLong {
                requested_seconds: 901,
                max_seconds: 900
            })
        );
        assert!(local.approve_shell("cargo *", NOW, NOW + 1200).is_err());

        // 合法 15 分钟内租约批准生效，到期立即失效。
        local.approve_shell("cargo *", NOW, NOW + 900).unwrap();
        assert!(local.check_shell("cargo build --release", NOW).is_ok());
        assert!(
            local
                .check_shell("cargo build --release", NOW + 900)
                .is_ok()
        );
        assert!(
            local
                .check_shell("cargo build --release", NOW + 901)
                .is_err()
        );
        assert!(matches!(
            local.check_shell("rm -rf /", NOW + 100),
            Err(AuthzError::LocalDenied(_))
        ));
    }

    #[test]
    fn shell_expired_approval_does_not_block_newer_valid_approval() {
        let mut local = LocalPolicy::new();
        local
            .approve_shell("cargo *", NOW - 2000, NOW - 1500)
            .unwrap();
        local.approve_shell("cargo *", NOW, NOW + 600).unwrap();
        assert!(local.check_shell("cargo test", NOW).is_ok());
    }

    #[test]
    fn authz_error_maps_to_standard_grpc_status() {
        use tonic::Code;
        assert_eq!(
            tonic::Status::from(AuthzError::Revoked).code(),
            Code::PermissionDenied
        );
        assert_eq!(
            tonic::Status::from(AuthzError::PeerMismatch {
                token_node: "a".into(),
                peer: "b".into()
            })
            .code(),
            Code::PermissionDenied
        );
        assert_eq!(
            tonic::Status::from(AuthzError::Expired {
                expires_at_unix: 1,
                now_unix: 2
            })
            .code(),
            Code::Unauthenticated
        );
        assert_eq!(
            tonic::Status::from(AuthzError::LocalDenied("no".into())).code(),
            Code::PermissionDenied
        );
        assert_eq!(
            tonic::Status::from(AuthzError::RunLimit("steps".into())).code(),
            Code::ResourceExhausted
        );
    }
}
