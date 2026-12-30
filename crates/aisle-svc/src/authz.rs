//! 服务端 ACL 接入：tonic `Interceptor` + 注入的 [`AuthVerifier`]。
//!
//! 验证流程（对应 `docs/prd/svc.md` 第 8 节）：
//! 1. 从 metadata `authorization` 解析 `Bearer <base64 biscuit>`（缺失/格式错 → `UNAUTHENTICATED`）；
//! 2. 从连接的 `ConnectInfo` 取已认证对端 `PeerId`（不信任客户端自报），注入 `peer(...)`；
//! 3. 注入 `service(...)`、`method(...)` 与当前时间，离线执行策略 + 查吊销集 + 核对 TTL；
//! 4. `peer` 与令牌 `node(...)` 不符 → `PERMISSION_DENIED`；过期/吊销/伪造签名 → `UNAUTHENTICATED`；
//! 5. 通过后把已验证的 [`VerifiedClaims`] 写入 `request.extensions_mut()` 供业务读取。
//!
//! 已验证令牌按令牌哈希做短时内存缓存，缓存时间绝不超过令牌剩余 TTL，
//! 避免每次 RPC 重跑完整 Datalog。验签与缓存未命中验证可在专用 worker 中执行。

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use biscuit_auth::builder::{Algorithm, AuthorizerBuilder, BiscuitBuilder};
use biscuit_auth::{Biscuit, PrivateKey, PublicKey};
use dashmap::DashMap;
use tokio::sync::RwLock;
use tonic::{Request, Status};

use crate::transport::PeerId;

/// 认证/授权错误：由 [`AuthError::into_status`] 映射为标准 gRPC 状态码。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    #[error("缺少 authorization 元数据")]
    MissingToken,
    #[error("authorization 元数据格式非法（需 Bearer <biscuit>）")]
    MalformedAuthorization,
    #[error("令牌格式/限额校验失败")]
    InvalidToken,
    #[error("令牌签名验证失败")]
    InvalidSignature,
    #[error("令牌已过期")]
    Expired,
    #[error("令牌已被吊销")]
    Revoked,
    #[error("缺少已认证连接对端身份")]
    MissingPeer,
    #[error("令牌不属于当前连接对端节点")]
    PeerMismatch,
    #[error("未授予该服务/方法的权限")]
    NotAuthorized,
    #[error("内部错误: {0}")]
    Internal(String),
}

impl AuthError {
    /// 标准 gRPC 状态码映射。
    pub fn into_status(self) -> Status {
        let message = self.to_string();
        match self {
            AuthError::MissingToken
            | AuthError::MalformedAuthorization
            | AuthError::InvalidToken
            | AuthError::InvalidSignature
            | AuthError::Expired
            | AuthError::Revoked
            | AuthError::MissingPeer => Status::unauthenticated(message),
            AuthError::PeerMismatch | AuthError::NotAuthorized => {
                Status::permission_denied(message)
            }
            AuthError::Internal(_) => Status::internal(message),
        }
    }
}

/// 一次待验证的 RPC 上下文。
#[derive(Debug, Clone)]
pub struct AuthRequest {
    /// 令牌原始字节（已从 Bearer base64 解码）。
    pub token: Vec<u8>,
    /// 令牌的 `Bearer` 原始 base64 文本，做哈希用。
    pub token_text: String,
    /// 由连接 `ConnectInfo` 提供的已认证对端节点。
    pub peer: PeerId,
    pub service: String,
    pub method: String,
    /// 当前 Unix 秒。
    pub now_unix_s: u64,
}

/// 验证通过后写入 `request.extensions()` 的声明。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedClaims {
    pub peer: PeerId,
    pub node: String,
    pub groups: Vec<String>,
    pub rights: Vec<(String, String)>,
    /// 令牌剩余 TTL（验证时刻的本地估算）；`None` 表示无法确定，则不入缓存。
    pub remaining_ttl: Option<Duration>,
    /// 令牌哈希（十六进制 SHA-256）。
    pub token_hash: String,
}

impl VerifiedClaims {
    /// 权限判定：`right(service, method)`，支持通配符 `*`。
    pub fn allows(&self, service: &str, method: &str) -> bool {
        self.rights.iter().any(|(resource, op)| {
            (resource == service || resource == "*") && (op == method || op == "*")
        })
    }
}

pub type BoxAuthFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// 可注入的验证器：生产环境用 [`BiscuitAuthz`] 做离线 Biscuit 验证；
/// 上层可以用自己的实现替换（例如接入 `aisle-authz`）。
pub trait AuthVerifier: Send + Sync {
    fn verify<'a>(
        &'a self,
        request: AuthRequest,
    ) -> BoxAuthFuture<'a, Result<VerifiedClaims, AuthError>>;
}

/// 可注入的时钟（Unix 秒），测试用于边界。
pub trait AuthClock: Send + Sync {
    fn now_unix_s(&self) -> u64;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemAuthClock;

impl AuthClock for SystemAuthClock {
    fn now_unix_s(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }
}

/// 已验证令牌的短时缓存（令牌哈希 → 已验证声明与到期时刻）。
///
/// 缓存项到期时间 = `min(now + max_entry_ttl, now + 令牌剩余 TTL)`；
/// 到达到期时刻立即失效（边界为 `now >= expires_at` 即失效）。
pub struct VerifiedCache {
    entries: DashMap<String, CacheEntry>,
    max_ttl: Duration,
    clock: Arc<dyn AuthClock>,
}

impl std::fmt::Debug for VerifiedCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedCache")
            .field("len", &self.entries.len())
            .field("max_ttl", &self.max_ttl)
            .finish()
    }
}

#[derive(Debug, Clone)]
struct CacheEntry {
    claims: VerifiedClaims,
    expires_at_unix_ms: u128,
}

impl VerifiedCache {
    pub fn new(max_ttl: Duration, clock: Arc<dyn AuthClock>) -> Self {
        Self {
            entries: DashMap::new(),
            max_ttl,
            clock,
        }
    }

    fn now_ms(&self) -> u128 {
        self.clock.now_unix_s() as u128 * 1000
    }

    /// 按 `(token_hash, peer, service, method)` 查缓存。
    pub fn get(
        &self,
        token_hash: &str,
        peer: PeerId,
        service: &str,
        method: &str,
    ) -> Option<VerifiedClaims> {
        let key = cache_key(token_hash, peer, service, method);
        let now = self.now_ms();
        if let Some(entry) = self.entries.get(&key) {
            if now < entry.expires_at_unix_ms {
                return Some(entry.claims.clone());
            }
            drop(entry);
            self.entries.remove_if(&key, |_, e| now >= e.expires_at_unix_ms);
        }
        None
    }

    /// 缓存一次成功验证；有效期不超过 `max_ttl` 与令牌剩余 TTL 的较小值。
    pub fn insert(&self, req: &AuthRequest, claims: &VerifiedClaims) {
        let Some(remaining) = claims.remaining_ttl else {
            return;
        };
        let ttl = remaining.min(self.max_ttl);
        if ttl.is_zero() {
            return;
        }
        let key = cache_key(&claims.token_hash, req.peer, &req.service, &req.method);
        let expires_at_unix_ms = self.now_ms() + ttl.as_millis();
        self.entries.insert(
            key,
            CacheEntry {
                claims: claims.clone(),
                expires_at_unix_ms,
            },
        );
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 清理过期缓存项。
    pub fn purge_expired(&self) -> usize {
        let now = self.now_ms();
        let before = self.entries.len();
        self.entries.retain(|_, e| now < e.expires_at_unix_ms);
        before - self.entries.len()
    }
}

fn cache_key(token_hash: &str, peer: PeerId, service: &str, method: &str) -> String {
    format!("{}|{}|{}|{}", token_hash, peer.to_hex(), service, method)
}

/// 离线 Biscuit 验证器：
/// - 反序列化限额：最大 64 KiB、最大 8 块、仅允许 Ed25519；
/// - 运行限额：`max_steps = 10_000`；
/// - 吊销集：用 `revocation_identifiers()` 原始字节查询；
/// - 策略作用域显式 `trusting authority`；
/// - 注入 `peer(...)` 与令牌 `node(...)` 比对。
#[derive(Clone)]
pub struct BiscuitAuthz {
    root_public_key: PublicKey,
    revocations: Arc<RwLock<HashSet<Vec<u8>>>>,
    clock: Arc<dyn AuthClock>,
    limits: biscuit_auth::DeserializationLimits,
    authorizer_limits: biscuit_auth::AuthorizerLimits,
}

impl std::fmt::Debug for BiscuitAuthz {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BiscuitAuthz")
            .field("root", &self.root_public_key.to_bytes_hex())
            .finish()
    }
}

impl BiscuitAuthz {
    /// 根公钥取自网络根钥 Ed25519 公钥字节。
    pub fn new(
        root_public_key: PublicKey,
        revocations: Arc<RwLock<HashSet<Vec<u8>>>>,
        clock: Arc<dyn AuthClock>,
    ) -> Self {
        let mut limits = biscuit_auth::DeserializationLimits::allow_everything();
        limits.max_token_size = 64 * 1024;
        limits.max_blocks = 8;
        limits.allowed_internal_signing_algorithms = Some(HashSet::from([Algorithm::Ed25519]));
        limits.allowed_external_signing_algorithms = Some(HashSet::from([Algorithm::Ed25519]));
        let authorizer_limits = biscuit_auth::AuthorizerLimits {
            max_steps: 10_000,
            max_time: Duration::from_millis(50),
            ..Default::default()
        };
        Self {
            root_public_key,
            revocations,
            clock,
            limits,
            authorizer_limits,
        }
    }

    pub fn limits(&self) -> &biscuit_auth::DeserializationLimits {
        &self.limits
    }

    pub fn authorizer_limits(&self) -> &biscuit_auth::AuthorizerLimits {
        &self.authorizer_limits
    }
}

impl AuthVerifier for BiscuitAuthz {
    fn verify<'a>(
        &'a self,
        request: AuthRequest,
    ) -> BoxAuthFuture<'a, Result<VerifiedClaims, AuthError>> {
        Box::pin(async move {
            let token_text = request.token_text.clone();
            // 限额反序列化 + 验签（签名无效 / 超限均拒绝）。
            let biscuit = Biscuit::from_base64_with_limits(
                &token_text,
                &self.root_public_key,
                &self.limits,
            )
            .map_err(|err| match err {
                biscuit_auth::error::Token::Format(
                    biscuit_auth::error::Format::Signature(_)
                    | biscuit_auth::error::Format::SealedSignature,
                ) => AuthError::InvalidSignature,
                _ => AuthError::InvalidToken,
            })?;

            // 吊销：任一块的吊销标识在吊销集中即失效。
            {
                let revoked = self.revocations.read().await;
                if !revoked.is_empty() {
                    for id in biscuit.revocation_identifiers() {
                        if revoked.contains(&id) {
                            return Err(AuthError::Revoked);
                        }
                    }
                }
            }

            let now_s = self.clock.now_unix_s();
            let peer_hex = request.peer.to_hex();
            let time = SystemTime::UNIX_EPOCH + Duration::from_secs(now_s);

            // 第一个 authorizer 负责注入环境事实并执行策略/检查。
            // 注入 `peer(...)` 与令牌 `node(...)` 比对。
            // 注意：Biscuit 的 `trusting authority` 是查询末尾作用域子句。
            let policy_code = r#"
                permit("ok") <- node($n), peer($p), right($r, $o), service($s), method($m), $n == $p, $r == $s, $o == $m trusting authority;
                permit("ok") <- node($n), peer($p), right("*", $o), method($m), $n == $p, $o == $m trusting authority;
                permit("ok") <- node($n), peer($p), right($r, "*"), service($s), $n == $p, $r == $s trusting authority;

                allow if permit("ok");
                deny if true;
            "#;
            let mut authorizer = AuthorizerBuilder::new()
                .fact(biscuit_auth::builder::fact(
                    "peer",
                    &[biscuit_auth::builder::string(&peer_hex)],
                ))
                .map_err(|e| AuthError::Internal(e.to_string()))?
                .fact(biscuit_auth::builder::fact(
                    "service",
                    &[biscuit_auth::builder::string(&request.service)],
                ))
                .map_err(|e| AuthError::Internal(e.to_string()))?
                .fact(biscuit_auth::builder::fact(
                    "method",
                    &[biscuit_auth::builder::string(&request.method)],
                ))
                .map_err(|e| AuthError::Internal(e.to_string()))?
                .fact(biscuit_auth::builder::fact(
                    "time",
                    &[biscuit_auth::builder::date(&time)],
                ))
                .map_err(|e| AuthError::Internal(e.to_string()))?
                .code(policy_code)
                .map_err(|e| AuthError::Internal(e.to_string()))?
                .set_limits(self.authorizer_limits.clone())
                .build(&biscuit)
                .map_err(|_| AuthError::InvalidToken)?;

            // query 只跑 facts/rules 而不执行 checks，可先提取 claims 并判断过期与绑定。
            let nodes: Vec<(String,)> = authorizer
                .query("node($n) <- node($n) trusting authority")
                .map_err(|_| AuthError::InvalidToken)?;
            let node = nodes
                .into_iter()
                .next()
                .map(|(n,)| n)
                .ok_or(AuthError::InvalidToken)?;
            if node != peer_hex {
                return Err(AuthError::PeerMismatch);
            }

            let expirations: Vec<(i64,)> = authorizer
                .query("expires_at($e) <- expires_at($e) trusting authority")
                .map_err(|_| AuthError::InvalidToken)?;
            let mut remaining_ttl: Option<Duration> = None;
            if let Some((exp_s,)) = expirations.into_iter().min_by_key(|(e,)| *e) {
                if exp_s <= now_s as i64 {
                    return Err(AuthError::Expired);
                }
                remaining_ttl = Some(Duration::from_secs((exp_s as u64).saturating_sub(now_s)));
            }

            let groups: Vec<String> = authorizer
                .query("group($g) <- group($g) trusting authority")
                .map_err(|_| AuthError::InvalidToken)?
                .into_iter()
                .map(|(g,): (String,)| g)
                .collect();
            let rights: Vec<(String, String)> = authorizer
                .query::<_, (String, String), _>(
                    "right($r, $o) <- right($r, $o) trusting authority",
                )
                .map_err(|_| AuthError::InvalidToken)?;

            match authorizer.authorize() {
                Ok(_) => {}
                Err(biscuit_auth::error::Token::FailedLogic(
                    biscuit_auth::error::Logic::NoMatchingPolicy { .. }
                    | biscuit_auth::error::Logic::Unauthorized { .. },
                )) => return Err(AuthError::NotAuthorized),
                Err(biscuit_auth::error::Token::RunLimit(_)) => {
                    return Err(AuthError::InvalidToken)
                }
                Err(_) => return Err(AuthError::InvalidToken),
            }

            let claims = VerifiedClaims {
                peer: request.peer,
                node,
                groups,
                rights,
                remaining_ttl,
                token_hash: crate::lease::sha256_hex(token_text.as_bytes()),
            };
            Ok(claims)
        })
    }
}

/// tonic 拦截器上下文：注入的验证器 + 缓存 + 时钟。
#[derive(Clone)]
pub struct AuthInterceptorState {
    verifier: Arc<dyn AuthVerifier>,
    cache: Arc<VerifiedCache>,
    clock: Arc<dyn AuthClock>,
}

impl std::fmt::Debug for AuthInterceptorState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthInterceptorState")
            .field("cache_len", &self.cache.len())
            .finish()
    }
}

impl AuthInterceptorState {
    pub fn new(verifier: Arc<dyn AuthVerifier>, cache: VerifiedCache, clock: Arc<dyn AuthClock>) -> Self {
        Self {
            verifier,
            cache: Arc::new(cache),
            clock,
        }
    }

    pub fn cache(&self) -> &VerifiedCache {
        &self.cache
    }

    /// 从元数据解析 `Bearer <biscuit>`。
    pub fn extract_token(metadata: &tonic::metadata::MetadataMap) -> Result<(String, Vec<u8>), AuthError> {
        let value = metadata
            .get("authorization")
            .ok_or(AuthError::MissingToken)?;
        let text = value.to_str().map_err(|_| AuthError::MalformedAuthorization)?;
        let token_b64 = text
            .strip_prefix("Bearer ")
            .or_else(|| text.strip_prefix("bearer "))
            .ok_or(AuthError::MalformedAuthorization)?
            .trim();
        if token_b64.is_empty() {
            return Err(AuthError::MalformedAuthorization);
        }
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(token_b64)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(token_b64))
            .map_err(|_| AuthError::MalformedAuthorization)?;
        Ok((token_b64.to_string(), bytes))
    }

    /// 异步验证一次请求：先查缓存（命中即不重跑 Datalog），否则调用验证器并写入缓存。
    pub async fn authenticate(
        &self,
        token_text: String,
        token_bytes: Vec<u8>,
        peer: Option<PeerId>,
        service: &str,
        method: &str,
    ) -> Result<VerifiedClaims, AuthError> {
        let peer = peer.ok_or(AuthError::MissingPeer)?;
        let token_hash = crate::lease::sha256_hex(token_text.as_bytes());
        if let Some(claims) = self.cache.get(&token_hash, peer, service, method) {
            return Ok(claims);
        }
        let now_unix_s = self.clock.now_unix_s();
        let req = AuthRequest {
            token: token_bytes,
            token_text,
            peer,
            service: service.to_string(),
            method: method.to_string(),
            now_unix_s,
        };
        let claims = self.verifier.verify(req.clone()).await?;
        if !claims.allows(service, method) {
            return Err(AuthError::NotAuthorized);
        }
        self.cache.insert(&req, &claims);
        Ok(claims)
    }

    /// 同步版本（供 tonic `Interceptor` 使用）。
    ///
    /// 验证在专用 worker 线程执行，不占用 tokio 网络 IO 线程跑 Datalog。
    pub fn authenticate_blocking(
        &self,
        token_text: String,
        token_bytes: Vec<u8>,
        peer: Option<PeerId>,
        service: &str,
        method: &str,
    ) -> Result<VerifiedClaims, AuthError> {
        let peer = peer.ok_or(AuthError::MissingPeer)?;
        let token_hash = crate::lease::sha256_hex(token_text.as_bytes());
        if let Some(claims) = self.cache.get(&token_hash, peer, service, method) {
            return Ok(claims);
        }
        let now_unix_s = self.clock.now_unix_s();
        let req = AuthRequest {
            token: token_bytes,
            token_text,
            peer,
            service: service.to_string(),
            method: method.to_string(),
            now_unix_s,
        };
        let verifier = self.verifier.clone();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let req_for_worker = req.clone();
        let service_owned = service.to_string();
        let method_owned = method.to_string();
        let join = std::thread::Builder::new()
            .name("aisle-svc-authz".into())
            .spawn(move || {
                let result = futures::executor::block_on(verifier.verify(req_for_worker));
                let _ = tx.send(result);
                let _ = (service_owned, method_owned);
            });
        if join.is_err() {
            return Err(AuthError::Internal("无法启动验证 worker".into()));
        }
        let claims = rx
            .recv()
            .map_err(|_| AuthError::Internal("验证 worker 意外退出".into()))??;
        if !claims.allows(service, method) {
            return Err(AuthError::NotAuthorized);
        }
        self.cache.insert(&req, &claims);
        Ok(claims)
    }
}

/// tonic `Interceptor` 实现。
///
/// 用生成的 `FooServer::with_interceptor(impl, interceptor)` 挂载，或者直接用
/// [`crate::server::SvcServer`] 装配（已自动挂上健康服务与拦截器）。
#[derive(Clone)]
pub struct BiscuitInterceptor {
    state: AuthInterceptorState,
    default_service: Option<String>,
    default_method: Option<String>,
}

impl std::fmt::Debug for BiscuitInterceptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BiscuitInterceptor").finish()
    }
}

impl BiscuitInterceptor {
    pub fn new(state: AuthInterceptorState) -> Self {
        Self {
            state,
            default_service: None,
            default_method: None,
        }
    }

    /// 如果生成的客户端没有把 `GrpcMethod` 扩展带上（例如外部语言客户端或服务端拦截器），
    /// 可显式指定默认资源服务名与方法名。服务端场景推荐用
    /// [`crate::server::with_auth`]（自动从 URI 解析服务与方法名）。
    pub fn with_default_service(mut self, service: impl Into<String>) -> Self {
        self.default_service = Some(service.into());
        self
    }

    pub fn with_default_method(mut self, method: impl Into<String>) -> Self {
        self.default_method = Some(method.into());
        self
    }

    fn resolve_method<'a>(&'a self, request: &'a Request<()>) -> (String, String) {
        if let Some(grpc_method) = request.extensions().get::<tonic::GrpcMethod<'_>>() {
            return (
                grpc_method.service().to_string(),
                grpc_method.method().to_string(),
            );
        }
        (
            self.default_service.clone().unwrap_or_default(),
            self.default_method.clone().unwrap_or_default(),
        )
    }

    /// 供 [`crate::server::SvcServer`] 使用：在异步服务层（已拿到 `http::Request`
    /// 路径）执行同一套验证逻辑并插入 claims。
    pub async fn verify_http_request(
        &self,
        service: &str,
        method: &str,
        peer: Option<PeerId>,
        metadata: &tonic::metadata::MetadataMap,
    ) -> Result<VerifiedClaims, AuthError> {
        let (token_text, token_bytes) = AuthInterceptorState::extract_token(metadata)?;
        self.state
            .authenticate(token_text, token_bytes, peer, service, method)
            .await
    }
}

impl tonic::service::Interceptor for BiscuitInterceptor {
    fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
        let (service, method) = self.resolve_method(&request);
        let peer = request
            .extensions()
            .get::<crate::transport::PeerConnectInfo>()
            .map(|info| info.peer);
        let (token_text, token_bytes) = AuthInterceptorState::extract_token(request.metadata())
            .map_err(AuthError::into_status)?;
        let claims = self
            .state
            .authenticate_blocking(token_text, token_bytes, peer, &service, &method)
            .map_err(AuthError::into_status)?;
        request.extensions_mut().insert(claims);
        Ok(request)
    }
}

/// 生成一张测试/演示用的能力令牌（authority 块）：
/// `node(<peer hex>)`、`group(...)`、`right(...)`、`expires_at(<unix 秒>)`，
/// 并附加 `check if time($t), $t <= <expires_at>`。
pub fn build_capability_token(
    root: &PrivateKey,
    peer: PeerId,
    groups: &[&str],
    rights: &[(&str, &str)],
    expires_at_unix_s: u64,
) -> Result<String, AuthError> {
    let mut builder = BiscuitBuilder::new()
        .fact(biscuit_auth::builder::fact(
            "node",
            &[biscuit_auth::builder::string(&peer.to_hex())],
        ))
        .map_err(|e| AuthError::Internal(e.to_string()))?;
    for g in groups {
        builder = builder
            .fact(biscuit_auth::builder::fact(
                "group",
                &[biscuit_auth::builder::string(g)],
            ))
            .map_err(|e| AuthError::Internal(e.to_string()))?;
    }
    for (resource, op) in rights {
        builder = builder
            .fact(biscuit_auth::builder::fact(
                "right",
                &[
                    biscuit_auth::builder::string(resource),
                    biscuit_auth::builder::string(op),
                ],
            ))
            .map_err(|e| AuthError::Internal(e.to_string()))?;
    }
    builder = builder
        .fact(biscuit_auth::builder::fact(
            "expires_at",
            &[biscuit_auth::builder::int(expires_at_unix_s as i64)],
        ))
        .map_err(|e| AuthError::Internal(e.to_string()))?;
    let expiration = SystemTime::UNIX_EPOCH + Duration::from_secs(expires_at_unix_s);
    let builder = biscuit_auth::builder_ext::BuilderExt::check_expiration_date(builder, expiration);
    let biscuit = builder
        .build(root)
        .map_err(|e| AuthError::Internal(e.to_string()))?;
    biscuit
        .to_base64()
        .map_err(|e| AuthError::Internal(e.to_string()))
}

/// 生成一个带自定义 Datalog 代码的 token（测试用）。
pub fn build_token_from_code(root: &PrivateKey, code: &str) -> Result<Biscuit, AuthError> {
    let builder = BiscuitBuilder::new()
        .code(code)
        .map_err(|e| AuthError::Internal(e.to_string()))?;
    builder
        .build(root)
        .map_err(|e| AuthError::Internal(e.to_string()))
}

/// 便利方法：把已验证令牌的声明转换成 `HashMap` 供扩展使用。
pub fn claims_summary(claims: &VerifiedClaims) -> HashMap<String, String> {
    let mut map = HashMap::new();
    map.insert("peer".into(), claims.peer.to_hex());
    map.insert("node".into(), claims.node.clone());
    map.insert("groups".into(), claims.groups.join(","));
    map.insert("token_hash".into(), claims.token_hash.clone());
    map
}

/// 客户端自动附带凭证拦截器：每次请求从 `TokenProvider` 取短时能力令牌，
/// 放进标准 gRPC metadata `authorization: Bearer <biscuit>`。
/// 若调用方已显式设置了 `authorization`（或自带 `x-idempotency-key`），保留不覆盖。
pub trait TokenProvider: Send + Sync {
    fn token_base64(&self) -> Result<String, AuthError>;
}

impl<F> TokenProvider for F
where
    F: Fn() -> Result<String, AuthError> + Send + Sync,
{
    fn token_base64(&self) -> Result<String, AuthError> {
        self()
    }
}

#[derive(Clone)]
pub struct BearerTokenInterceptor {
    provider: Arc<dyn TokenProvider>,
}

impl std::fmt::Debug for BearerTokenInterceptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BearerTokenInterceptor").finish()
    }
}

impl BearerTokenInterceptor {
    pub fn new(provider: Arc<dyn TokenProvider>) -> Self {
        Self { provider }
    }
}

impl tonic::service::Interceptor for BearerTokenInterceptor {
    fn call(&mut self, mut request: Request<()>) -> Result<Request<()>, Status> {
        if !request.metadata().contains_key("authorization") {
            let token = self.provider.token_base64().map_err(AuthError::into_status)?;
            let value = format!("Bearer {token}")
                .parse()
                .map_err(|_| Status::internal("构造 authorization 元数据失败"))?;
            request.metadata_mut().insert("authorization", value);
        }
        Ok(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use tonic::service::Interceptor;

    struct FixedClock(Arc<AtomicU64>);
    impl AuthClock for FixedClock {
        fn now_unix_s(&self) -> u64 {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    fn build_state(
        root: &PrivateKey,
        revocations: Arc<tokio::sync::RwLock<HashSet<Vec<u8>>>>,
        now: Arc<AtomicU64>,
    ) -> AuthInterceptorState {
        let clock: Arc<dyn AuthClock> = Arc::new(FixedClock(now));
        let verifier = Arc::new(BiscuitAuthz::new(root.public(), revocations, clock.clone()));
        AuthInterceptorState::new(verifier, VerifiedCache::new(Duration::from_secs(60), clock.clone()), clock)
    }

    #[tokio::test]
    async fn interceptor_verifies_peer_writes_claims_and_enforces_ttl() {
        let root = PrivateKey::new();
        let revocations = Arc::new(tokio::sync::RwLock::new(HashSet::new()));
        let now = Arc::new(AtomicU64::new(1_700_000_000));
        let state = build_state(&root, revocations.clone(), now.clone());
        let peer_id = PeerId([42u8; 32]);

        let token = build_capability_token(
            &root,
            peer_id,
            &["admin"],
            &[("svc.images", "Render")],
            now.load(std::sync::atomic::Ordering::SeqCst) + 2,
        )
        .unwrap();

        let mut interceptor = BiscuitInterceptor::new(state.clone())
            .with_default_service("svc.images")
            .with_default_method("Render");

        let mut request = Request::new(());
        request
            .metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        request.extensions_mut().insert(crate::transport::PeerConnectInfo { peer: peer_id });

        let intercepted = interceptor.call(request).expect("有效令牌应通过拦截器");
        let claims = intercepted
            .extensions()
            .get::<VerifiedClaims>()
            .expect("拦截器必须把已验证 claims 写入 extensions");
        assert_eq!(claims.peer, peer_id);
        assert!(claims.groups.contains(&"admin".to_string()));

        // 伪造其他 peer：即使令牌签名正确，也必须 PERMISSION_DENIED
        let mut forged = Request::new(());
        forged
            .metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        forged
            .extensions_mut()
            .insert(crate::transport::PeerConnectInfo { peer: PeerId([43u8; 32]) });
        assert_eq!(
            interceptor.call(forged).unwrap_err().code(),
            tonic::Code::PermissionDenied
        );

        // 过期后（TTL 边界）：缓存也按 TTL 到期，重新验证返回 UNAUTHENTICATED
        now.store(1_700_000_002, std::sync::atomic::Ordering::SeqCst);
        let mut expired = Request::new(());
        expired
            .metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
        expired
            .extensions_mut()
            .insert(crate::transport::PeerConnectInfo { peer: peer_id });
        assert_eq!(
            interceptor.call(expired).unwrap_err().code(),
            tonic::Code::Unauthenticated
        );

        // 吊销：把 revocation id 加入吊销集后，即使用未过期的新令牌也 UNAUTHENTICATED
        now.store(1_700_000_001, std::sync::atomic::Ordering::SeqCst);
        let token2 = build_capability_token(
            &root,
            peer_id,
            &[],
            &[("svc.images", "Render")],
            1_700_000_100,
        )
        .unwrap();
        let parsed = Biscuit::from_base64(&token2, root.public()).unwrap();
        revocations.write().await.insert(parsed.revocation_identifiers()[0].clone());
        let mut req_revoked = Request::new(());
        req_revoked
            .metadata_mut()
            .insert("authorization", format!("Bearer {token2}").parse().unwrap());
        req_revoked
            .extensions_mut()
            .insert(crate::transport::PeerConnectInfo { peer: peer_id });
        assert_eq!(
            interceptor.call(req_revoked).unwrap_err().code(),
            tonic::Code::Unauthenticated
        );
    }

    #[test]
    fn cache_key_isolation_by_peer_and_method() {
        let now = Arc::new(AtomicU64::new(1000));
        let clock: Arc<dyn AuthClock> = Arc::new(FixedClock(now.clone()));
        let cache = VerifiedCache::new(Duration::from_secs(10), clock);
        let claims = VerifiedClaims {
            peer: PeerId([1u8; 32]),
            node: "a".into(),
            groups: vec![],
            rights: vec![("s".into(), "m".into())],
            remaining_ttl: Some(Duration::from_secs(2)),
            token_hash: "hash1".into(),
        };
        let req = AuthRequest {
            token: b"t".to_vec(),
            token_text: "t".into(),
            peer: PeerId([1u8; 32]),
            service: "s".into(),
            method: "m".into(),
            now_unix_s: 1000,
        };
        cache.insert(&req, &claims);
        assert!(cache.get("hash1", PeerId([1u8; 32]), "s", "m").is_some());
        assert!(cache.get("hash1", PeerId([2u8; 32]), "s", "m").is_none());
        assert!(cache.get("hash1", PeerId([1u8; 32]), "s", "other").is_none());
        // 边界：now 恰好到 expires_at（1000*1000 + 2000ms）即失效
        now.store(1002, std::sync::atomic::Ordering::SeqCst);
        assert!(cache.get("hash1", PeerId([1u8; 32]), "s", "m").is_none());
        assert_eq!(cache.purge_expired(), 0, "过期项在 get 时已移除");
    }
}
