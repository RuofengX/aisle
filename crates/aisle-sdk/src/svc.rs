//! svc 模块：标准 tonic 客户端通道封装、p2c 负载均衡、令牌注入与幂等重试。
//!
//! 严格遵循 `svc.md` §7：
//! - 不使用 `Channel::balance_channel`（内部硬编码走裸 TCP connector）；
//! - 每个健康副本各建一条 `tonic::transport::Channel`（经 [`crate::transport::TonicStreamConnector`]
//!   拨本机/iroh 流），再用 `tower::balance::p2c::Balance` 聚合；
//! - 令牌从 [`AppContext`] 自动注入 `authorization` metadata；
//! - 幂等 unary 重试由 [`RetryExecutor`] 显式实现（tonic body 不可 Clone，不能用
//!   `tower::retry::RetryLayer`），只对安全状态码重试并用 `TpsBudget` 限流。

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio_stream::wrappers::ReceiverStream;
use tower::buffer::Buffer;
use tower::discover::Change;
use tower::load::{CompleteOnResponse, PendingRequests};
use tower::retry::budget::{Budget, TpsBudget};
use tower::{BoxError, Service};

use crate::app::AppContext;
use crate::error::{Result, SdkError};
use crate::proto::aisle::runtime::v1::ChannelEndpoint;
use crate::transport::connect_stream_channel;

/// 幂等键 metadata：既用于服务端去重，也用于客户端判定可重试。
pub const IDEMPOTENCY_KEY_METADATA: &str = "x-idempotency-key";
/// 单次调用默认总 deadline。
pub const DEFAULT_CALL_DEADLINE: Duration = Duration::from_secs(10);
/// 默认最大尝试次数（含首次）。
pub const DEFAULT_MAX_ATTEMPTS: usize = 3;

/// 单个健康副本的 tonic `Channel` + 待处理请求负载跟踪。
type EndpointService = PendingRequests<tonic::transport::Channel, CompleteOnResponse>;
/// 可克隆、可直接传给标准生成客户端的通道服务。
type Buffered = tower::util::BoxCloneService<
    http::Request<tonic::body::Body>,
    http::Response<tonic::body::Body>,
    BoxError,
>;

/// 幂等 unary 重试执行器：显式管理 deadline、退避与 `TpsBudget`。
///
/// tonic 的 HTTP body 不可 `Clone`，因此不能用 `tower::retry::RetryLayer`。业务侧
/// 以闭包形式提供“每次尝试重建请求”的调用函数，本执行器负责：
/// - 非幂等调用只尝试一次；
/// - 仅对 `UNAVAILABLE` 与带 `Retry-After` 的 `RESOURCE_EXHAUSTED` 重试；
/// - 指数退避（50/100/200ms）叠加随机抖动，总耗时受 deadline 封顶；
/// - `TpsBudget` 限制重试风暴。
pub struct RetryExecutor {
    budget: Arc<TpsBudget>,
    rng_state: Mutex<u64>,
}

impl Default for RetryExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl RetryExecutor {
    /// 创建默认重试执行器。
    pub fn new() -> Self {
        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E37_79B9_7F4A_7C15)
            | 1;
        Self {
            budget: Arc::new(TpsBudget::new(Duration::from_secs(10), 10, 0.2)),
            rng_state: Mutex::new(seed),
        }
    }

    fn next_jitter_millis(&self) -> u64 {
        let mut guard = self.rng_state.lock().expect("rng lock");
        let mut x = *guard;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        *guard = x;
        let value = x.wrapping_mul(0x2545_F491_4F6C_DD1D);
        value % 25
    }

    /// 判断一个 gRPC 状态是否安全可重试。
    pub fn retryable_status(status: &tonic::Status) -> bool {
        match status.code() {
            tonic::Code::Unavailable => true,
            tonic::Code::ResourceExhausted => status.metadata().get("retry-after").is_some(),
            _ => false,
        }
    }

    /// 执行一个幂等或非幂等的 unary 调用。
    ///
    /// `call` 每次被调用时都必须构造一个全新的请求（含相同幂等键）；`idempotent`
    /// 为 `false` 时只调用一次。返回最后一次尝试的结果。
    pub async fn unary<Resp, Fut, Call>(
        &self,
        idempotent: bool,
        deadline: Duration,
        mut call: Call,
    ) -> std::result::Result<tonic::Response<Resp>, SdkError>
    where
        Call: FnMut() -> Fut,
        Fut: Future<Output = std::result::Result<tonic::Response<Resp>, tonic::Status>>,
    {
        let started = Instant::now();
        let max_attempts = if idempotent { DEFAULT_MAX_ATTEMPTS } else { 1 };
        let mut attempt = 0usize;
        loop {
            attempt += 1;
            self.budget.deposit();
            let result = match tokio::time::timeout_at((started + deadline).into(), call()).await {
                Ok(r) => r,
                Err(_) => {
                    return Err(SdkError::Runtime(tonic::Status::deadline_exceeded(
                        "call deadline exceeded across retries",
                    )));
                }
            };
            let status = match result {
                Ok(resp) => return Ok(resp),
                Err(status) => status,
            };
            let retryable = RetryExecutor::retryable_status(&status);
            let has_attempts = attempt < max_attempts;
            let time_left = started.elapsed() + Duration::from_millis(50) < deadline;
            if !idempotent || !retryable || !has_attempts || !time_left || !self.budget.withdraw() {
                return Err(SdkError::from(status));
            }
            // 50ms、100ms、200ms 指数退避 + 抖动。
            let base = 50u64.saturating_mul(1u64 << (attempt - 1).min(4));
            let backoff = Duration::from_millis(base + self.next_jitter_millis());
            tokio::time::sleep(backoff.min(deadline.saturating_sub(started.elapsed()))).await;
        }
    }
}

/// 服务通道包装器：已接入流桥、p2c 负载均衡与令牌拦截器的标准 tonic 通道。
///
/// 可直接传给由 `tonic-prost-build` 从 `.proto` 生成的 `FooClient::new(channel)`；
/// 本包装器实现 `tower::Service<http::Request<tonic::body::Body>>`，因而自动满足
/// `tonic::client::GrpcService<tonic::body::Body>`。
#[derive(Clone)]
pub struct SvcChannel {
    inner: Buffered,
    token: Arc<RwLock<String>>,
}

impl std::fmt::Debug for SvcChannel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SvcChannel").finish()
    }
}

impl SvcChannel {
    /// 查询服务目录并为全部健康副本建立 p2c 聚合通道。
    pub async fn connect(ctx: &AppContext, service_name: &str) -> Result<Self> {
        let endpoints = ctx.service_endpoints(service_name).await?;
        if endpoints.is_empty() {
            return Err(SdkError::NoEndpoint(service_name.to_string()));
        }
        Self::from_endpoints(ctx, &endpoints)
    }

    /// 仅用给定副本集合构造通道（目录增量更新或测试用）。
    pub fn from_endpoints(ctx: &AppContext, endpoints: &[ChannelEndpoint]) -> Result<Self> {
        if endpoints.is_empty() {
            return Err(SdkError::NoEndpoint("(empty endpoint list)".to_string()));
        }
        let (tx, rx) = tokio::sync::mpsc::channel::<
            std::result::Result<Change<String, EndpointService>, BoxError>,
        >(32);
        for endpoint in endpoints {
            let address = endpoint.address.clone();
            let channel = connect_stream_channel(ctx.dialer(), &address);
            let service = PendingRequests::new(channel, CompleteOnResponse::default());
            let key = format!("{}@{}", endpoint.instance_id, endpoint.endpoint_id);
            // 通道容量足够容纳初始快照；后续目录变更可继续通过 sender 增量投递。
            let _ = tx.try_send(Ok(Change::Insert(key, service)));
        }
        let discover = ReceiverStream::new(rx);
        let balance = tower::balance::p2c::Balance::new(discover);
        let inner = tower::util::BoxCloneService::new(Buffer::new(balance, 64));
        Ok(Self {
            inner,
            token: ctx.token_cell(),
        })
    }

    /// 当前令牌快照（测试用）。
    pub fn current_authorization(&self) -> String {
        self.token.read().expect("token lock").clone()
    }

    fn inject_authorization(&self, request: &mut http::Request<tonic::body::Body>) {
        let guard = self.token.read().expect("token lock");
        if guard.is_empty() {
            return;
        }
        if let Ok(value) = http::HeaderValue::from_str(&guard) {
            request
                .headers_mut()
                .insert(http::header::AUTHORIZATION, value);
        }
    }
}

impl Service<http::Request<tonic::body::Body>> for SvcChannel {
    type Response = http::Response<tonic::body::Body>;
    type Error = BoxError;
    type Future = <Buffered as Service<http::Request<tonic::body::Body>>>::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        Service::poll_ready(&mut self.inner, cx)
    }

    fn call(&mut self, mut request: http::Request<tonic::body::Body>) -> Self::Future {
        self.inject_authorization(&mut request);
        Service::call(&mut self.inner, request)
    }
}

/// 生成可直接写入 metadata 的幂等键值，用于幂等 unary 调用。
pub fn new_idempotency_key() -> String {
    uuid::Uuid::now_v7().to_string()
}

/// 为 `tonic::Request` 附加幂等键 metadata（若尚不存在）。
pub fn attach_idempotency_key<T>(request: &mut tonic::Request<T>, key: &str) -> Result<()> {
    let value = tonic::metadata::MetadataValue::try_from(key)
        .map_err(|_| SdkError::InvalidArgument("idempotency key is not valid metadata".into()))?;
    request
        .metadata_mut()
        .insert(IDEMPOTENCY_KEY_METADATA, value);
    Ok(())
}

/// 一个 `Pin<Box<...>>` 的别名，避免外部用户引入复杂类型签名。
pub type BoxedFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// 客户端令牌拦截器：从 [`AppContext`] 的共享令牌缓存注入 `authorization` metadata。
///
/// 拦截器只读缓存快照，不阻塞；令牌续签后下一次调用自动使用新值。
#[derive(Clone)]
pub struct AuthInterceptor {
    authorization: Arc<RwLock<String>>,
}

impl AuthInterceptor {
    /// 绑定共享的 `Bearer <token>` 缓存。
    pub fn new(authorization: Arc<RwLock<String>>) -> Self {
        Self { authorization }
    }

    /// 从 `AppContext` 构造。
    pub fn for_context(ctx: &AppContext) -> Self {
        Self::new(ctx.token_cell())
    }
}

impl tonic::service::Interceptor for AuthInterceptor {
    fn call(
        &mut self,
        mut request: tonic::Request<()>,
    ) -> std::result::Result<tonic::Request<()>, tonic::Status> {
        let value = self
            .authorization
            .read()
            .map_err(|_| tonic::Status::unauthenticated("authorization cache poisoned"))?
            .clone();
        if !value.is_empty() {
            let metadata =
                tonic::metadata::MetadataValue::try_from(value.as_str()).map_err(|_| {
                    tonic::Status::unauthenticated(
                        "authorization token is not valid metadata ascii",
                    )
                })?;
            request.metadata_mut().insert("authorization", metadata);
        }
        Ok(request)
    }
}

/// 标准生成客户端配合 [`AuthInterceptor`] 后的具体类型。
pub type AuthedService =
    tonic::service::interceptor::InterceptedService<tonic::transport::Channel, AuthInterceptor>;
