//! 类型化 unary 幂等重试。
//!
//! 严格遵守 `docs/prd/svc.md` 第 7 节：
//! - **不**用 `tower::retry::RetryLayer`（tonic HTTP body 不可 `Clone`）；
//! - 只对幂等方法重试：`.proto`/注册表声明 `idempotent`，或请求带标准元数据 `x-idempotency-key`；
//! - 只对安全状态码重试：`UNAVAILABLE`，以及带 `Retry-After` 元数据的 `RESOURCE_EXHAUSTED`；
//! - `PERMISSION_DENIED`、`INVALID_ARGUMENT`、`UNAUTHENTICATED` 等业务/权限错误绝不重试；
//! - 重试频率受 [`tower::retry::budget::TpsBudget`] 限制；退避为带随机抖动的指数退避；
//! - 所有尝试总耗时受统一 deadline 封顶；
//! - 流式 RPC 不提供重试入口（不会重复消费）。

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tonic::metadata::MetadataMap;
use tonic::{Code, Request, Response, Status};
use tower::retry::budget::{Budget, TpsBudget};

/// 请求 metadata 中约定俗成的幂等键字段。
pub const IDEMPOTENCY_KEY: &str = "x-idempotency-key";

/// 重试中约定的服务端限流提示元数据。
pub const RETRY_AFTER: &str = "retry-after";

/// 一个 RPC 方法的幂等声明。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodDescriptor {
    pub service: &'static str,
    pub method: &'static str,
    /// 相当于 `.proto` 方法选项或 SDK 注册表里的 `idempotent = true`。
    pub idempotent: bool,
}

impl MethodDescriptor {
    pub const fn new(service: &'static str, method: &'static str, idempotent: bool) -> Self {
        Self {
            service,
            method,
            idempotent,
        }
    }
}

/// 重试配置：预算 + 退避 + 总 deadline。
#[derive(Clone)]
pub struct RetryConfig {
    pub budget: Arc<TpsBudget>,
    pub base_backoff: Duration,
    pub max_backoff: Duration,
    pub max_attempts: u32,
    pub total_deadline: Duration,
}

impl std::fmt::Debug for RetryConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetryConfig")
            .field("base_backoff", &self.base_backoff)
            .field("max_backoff", &self.max_backoff)
            .field("max_attempts", &self.max_attempts)
            .field("total_deadline", &self.total_deadline)
            .finish()
    }
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            budget: Arc::new(TpsBudget::default()),
            base_backoff: Duration::from_millis(50),
            max_backoff: Duration::from_millis(800),
            max_attempts: 4,
            total_deadline: Duration::from_secs(5),
        }
    }
}

impl RetryConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_budget(mut self, budget: Arc<TpsBudget>) -> Self {
        self.budget = budget;
        self
    }

    pub fn with_backoff(mut self, base: Duration, max: Duration) -> Self {
        self.base_backoff = base;
        self.max_backoff = max;
        self
    }

    pub fn with_max_attempts(mut self, max: u32) -> Self {
        self.max_attempts = max.max(1);
        self
    }

    pub fn with_total_deadline(mut self, deadline: Duration) -> Self {
        self.total_deadline = deadline;
        self
    }
}

/// 重试决策结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryDecision {
    /// 不重试，直接返回错误。
    NoRetry,
    /// 允许重试。
    Retry,
}

/// 判定一个响应错误是否可重试。
///
/// * `UNAVAILABLE` 可重试；
/// * 带 `Retry-After` 的 `RESOURCE_EXHAUSTED` 可重试；
/// * 其余（包括不带 `Retry-After` 的 `RESOURCE_EXHAUSTED`）不重试。
pub fn classify_status(status: &Status) -> RetryDecision {
    match status.code() {
        Code::Unavailable => RetryDecision::Retry,
        Code::ResourceExhausted => {
            if retry_after(status.metadata()).is_some() {
                RetryDecision::Retry
            } else {
                RetryDecision::NoRetry
            }
        }
        _ => RetryDecision::NoRetry,
    }
}

/// 解析 `Retry-After` 元数据（秒或 HTTP-date），返回建议等待时长。
pub fn retry_after(metadata: &MetadataMap) -> Option<Duration> {
    let value = metadata.get(RETRY_AFTER)?;
    let text = value.to_str().ok()?.trim();
    if let Ok(secs) = text.parse::<u64>() {
        return Some(Duration::from_secs(secs));
    }
    if let Ok(system_time) = httpdate::parse_http_date(text) {
        let now = std::time::SystemTime::now();
        return system_time.duration_since(now).ok();
    }
    None
}

/// 判定请求是否带幂等键 metadata。
pub fn has_idempotency_key(metadata: &MetadataMap) -> bool {
    metadata
        .get(IDEMPOTENCY_KEY)
        .and_then(|v| v.to_str().ok())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
}

/// 某次调用是否可重试：方法声明幂等，或请求带幂等键。
pub fn is_retryable_call(descriptor: &MethodDescriptor, metadata: &MetadataMap) -> bool {
    descriptor.idempotent || has_idempotency_key(metadata)
}

/// 计算第 `attempt`（从 0 开始）次重试的带抖动退避。
///
/// 退避以 `base * 2^attempt` 为基准，限制在 `max_backoff` 内，再叠加 ±25% 抖动。
/// 用确定性 `rng` 参数以便测试。
pub fn jittered_backoff(
    base: Duration,
    max: Duration,
    attempt: u32,
    rng: &mut impl FnMut() -> f64,
) -> Duration {
    let factor = 1u32.checked_shl(attempt.min(16)).unwrap_or(u32::MAX);
    let raw = base.saturating_mul(factor).min(max);
    let jitter = rng();
    let millis = raw.as_secs_f64() * (0.75 + 0.5 * jitter.clamp(0.0, 1.0));
    Duration::from_secs_f64(millis).min(max)
}

/// 重试结果：返回值与已尝试次数。
#[derive(Debug)]
pub struct RetryOutcome<T> {
    pub result: Result<T, Status>,
    pub attempts: u32,
}

/// 执行一次带幂等重试语义的类型化 unary 调用。
///
/// * `make_request` 每次尝试生成一个全新的 `Request`（避免 body clone）；
/// * `call` 把请求交给生成的 tonic 客户端 unary 方法；
/// * 非幂等或错误不可重试时，**只调用一次**，绝不重发。
///
/// 总耗时超过 `config.total_deadline` 时停止重试；若已经耗尽 deadline，返回
/// `DEADLINE_EXCEEDED`。
pub async fn unary_with_retry<Req, Resp, MakeReq, Call, Fut>(
    config: &RetryConfig,
    descriptor: &MethodDescriptor,
    make_request: MakeReq,
    call: Call,
) -> RetryOutcome<Response<Resp>>
where
    MakeReq: FnMut() -> Request<Req>,
    Call: FnMut(Request<Req>) -> Fut,
    Fut: Future<Output = Result<Response<Resp>, Status>>,
{
    unary_retry_inner(config, descriptor, make_request, call, None).await
}

/// 带观察钩子的重试调用：在每次尝试前调用 `on_attempt(attempt_index)`
///（`0` = 首次尝试前，`1` = 第一次重试前），便于测试断言尝试次数与故障注入。
pub async fn unary_with_retry_and_hook<Req, Resp, MakeReq, Call, Fut, Hook>(
    config: &RetryConfig,
    descriptor: &MethodDescriptor,
    make_request: MakeReq,
    call: Call,
    on_attempt: Option<Hook>,
) -> RetryOutcome<Response<Resp>>
where
    MakeReq: FnMut() -> Request<Req>,
    Call: FnMut(Request<Req>) -> Fut,
    Fut: Future<Output = Result<Response<Resp>, Status>>,
    Hook: FnMut(u32),
{
    let mut hook = on_attempt;
    unary_retry_inner(
        config,
        descriptor,
        make_request,
        call,
        hook.as_mut().map(|h| h as &mut dyn FnMut(u32)),
    )
    .await
}

async fn unary_retry_inner<Req, Resp, MakeReq, Call, Fut>(
    config: &RetryConfig,
    descriptor: &MethodDescriptor,
    mut make_request: MakeReq,
    mut call: Call,
    mut on_attempt: Option<&mut dyn FnMut(u32)>,
) -> RetryOutcome<Response<Resp>>
where
    MakeReq: FnMut() -> Request<Req>,
    Call: FnMut(Request<Req>) -> Fut,
    Fut: Future<Output = Result<Response<Resp>, Status>>,
{
    let deadline = Instant::now() + config.total_deadline;
    let mut attempts: u32 = 0;
    let first_request = make_request();
    let retryable = is_retryable_call(descriptor, first_request.metadata());
    // 初次请求存入预算（后续每次重试尝试 withdraw）。
    config.budget.deposit();
    drop(first_request);


    loop {
        if let Some(hook) = on_attempt.as_mut() {
            hook(attempts);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let status = Status::deadline_exceeded("重试总 deadline 已耗尽");
            return RetryOutcome {
                result: Err(status),
                attempts,
            };
        }
        attempts += 1;
        let request = make_request();
        // 单次尝试同样受总 deadline 封顶：即使 p2c 因无健康副本而 poll_ready 挂起，
        // 也会及时返回 DEADLINE_EXCEEDED。
        let result = match tokio::time::timeout(remaining, call(request)).await {
            Ok(result) => result,
            Err(_) => {
                return RetryOutcome {
                    result: Err(Status::deadline_exceeded("unary 调用总 deadline 已耗尽")),
                    attempts,
                }
            }
        };
        match result {
            Ok(response) => {
                return RetryOutcome {
                    result: Ok(response),
                    attempts,
                }
            }
            Err(status) => {
                let decision = if retryable {
                    classify_status(&status)
                } else {
                    RetryDecision::NoRetry
                };
                if decision == RetryDecision::NoRetry {
                    return RetryOutcome {
                        result: Err(status),
                        attempts,
                    };
                }
                // 已到最大次数或预算耗尽或总 deadline 将到：直接返回。
                let now = Instant::now();
                if attempts >= config.max_attempts || now >= deadline {
                    return RetryOutcome {
                        result: Err(status),
                        attempts,
                    };
                }
                if !config.budget.withdraw() {
                    return RetryOutcome {
                        result: Err(status),
                        attempts,
                    };
                }
                // 计算退避：RESOURCE_EXHAUSTED 尊重 Retry-After，但不小于抖动退避。
                let mut rng = || rand::random::<f64>();
                let mut delay = jittered_backoff(
                    config.base_backoff,
                    config.max_backoff,
                    attempts - 1,
                    &mut rng,
                );
                if status.code() == Code::ResourceExhausted {
                    if let Some(after) = retry_after(status.metadata()) {
                        delay = delay.max(after.min(config.max_backoff));
                    }
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return RetryOutcome {
                        result: Err(status),
                        attempts,
                    };
                }
                if delay >= remaining {
                    // 等待也无法在总 deadline 内重试；返回原错误（或 deadline？）。
                    // 按 PRD，总耗时受外层 deadline 封顶：这里返回 DEADLINE_EXCEEDED。
                    return RetryOutcome {
                        result: Err(Status::deadline_exceeded(
                            "重试总 deadline 已耗尽",
                        )),
                        attempts,
                    };
                }
                tokio::time::sleep(delay).await;
                drop(status);
            }
        }
    }
}

/// 为方便调用方构造预算：默认 `TpsBudget`（10s 窗口、最少 10/s、0.2 重试比例）。
pub fn default_budget() -> Arc<TpsBudget> {
    Arc::new(TpsBudget::default())
}
