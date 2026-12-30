//! `tonic-health` 状态管理、健康 Watch 复核与优雅上下线。
//!
//! 生命周期与 `docs/prd/svc.md` 第 6 节一致：
//! - 启动完成并报 `SERVING` 后才把租约标记为可路由；
//! - 优雅下线先把健康状态改为 `NOT_SERVING`，停止接收新连接，
//!   给在途请求最多 N 秒（默认 30s）完成，然后关闭连接、停止续租退出；
//! - 客户端可定期用 `Watch` 复核重要副本是否仍存活。

use std::time::Duration;

use tokio::sync::watch;
use tokio_stream::StreamExt;
use tonic::transport::Channel;
use tonic::{Request, Status};
use tonic_health::ServingStatus;
use tonic_health::pb::health_check_response::ServingStatus as PbServingStatus;
use tonic_health::pb::health_client::HealthClient;
use tonic_health::pb::HealthCheckRequest;
use tonic_health::server::{HealthReporter, HealthService};
use tonic_health::pb::health_server::HealthServer;

/// 优雅下线配置：在途请求最多等待 `drain_timeout`（默认 30s）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GracefulConfig {
    pub drain_timeout: Duration,
}

impl Default for GracefulConfig {
    fn default() -> Self {
        Self {
            drain_timeout: Duration::from_secs(30),
        }
    }
}

impl GracefulConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_drain_timeout(mut self, timeout: Duration) -> Self {
        self.drain_timeout = timeout;
        self
    }
}

/// 本地健康状态门（与 `HealthReporter` 同步），用来决定租约是否可路由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceHealth {
    Unknown,
    Serving,
    NotServing,
}

impl From<ServiceHealth> for ServingStatus {
    fn from(value: ServiceHealth) -> Self {
        match value {
            ServiceHealth::Unknown => ServingStatus::Unknown,
            ServiceHealth::Serving => ServingStatus::Serving,
            ServiceHealth::NotServing => ServingStatus::NotServing,
        }
    }
}

/// 可克隆的健康状态控制器：更新 tonic-health 上报状态并保留本地快照。
#[derive(Clone)]
pub struct HealthController {
    reporter: HealthReporter,
    service_name: String,
    state: watch::Sender<ServiceHealth>,
}

impl std::fmt::Debug for HealthController {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HealthController")
            .field("service_name", &self.service_name)
            .finish()
    }
}

impl HealthController {
    /// 创建控制器与对应的 `HealthServer`（可直接 `add_service` 到 tonic Router）。
    pub fn new(service_name: impl Into<String>) -> (Self, HealthServer<HealthService>) {
        let service_name = service_name.into();
        let reporter = HealthReporter::new();
        let server = HealthServer::new(HealthService::from_health_reporter(reporter.clone()));
        let (state, _) = watch::channel(ServiceHealth::Unknown);
        (
            Self {
                reporter,
                service_name,
                state,
            },
            server,
        )
    }

    pub fn service_name(&self) -> &str {
        &self.service_name
    }

    pub fn reporter(&self) -> HealthReporter {
        self.reporter.clone()
    }

    /// 再从同一个 reporter 构造一个 `HealthServer`（共享状态），可挂到任意 Router。
    pub fn server(&self) -> HealthServer<HealthService> {
        HealthServer::new(HealthService::from_health_reporter(self.reporter.clone()))
    }

    pub fn state(&self) -> ServiceHealth {
        *self.state.borrow()
    }

    /// 订阅本地健康状态变化。
    pub fn subscribe(&self) -> watch::Receiver<ServiceHealth> {
        self.state.subscribe()
    }

    /// 标记 `SERVING`：上报 tonic-health 并更新本地快照。
    pub async fn set_serving(&self) {
        self.reporter
            .set_service_status(self.service_name.as_str(), ServingStatus::Serving)
            .await;
        self.state.send_replace(ServiceHealth::Serving);
    }

    /// 标记 `NOT_SERVING`：上报 tonic-health 并更新本地快照。
    pub async fn set_not_serving(&self) {
        self.reporter
            .set_service_status(self.service_name.as_str(), ServingStatus::NotServing)
            .await;
        self.state.send_replace(ServiceHealth::NotServing);
    }

    /// 等待健康状态变为 `SERVING`，带超时；超时返回 `DEADLINE_EXCEEDED`。
    pub async fn wait_serving(&self, timeout: Duration) -> Result<(), Status> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.state() == ServiceHealth::Serving {
                return Ok(());
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(Status::deadline_exceeded("等待服务变为 SERVING 超时"));
            }
            let mut rx = self.state.subscribe();
            match tokio::time::timeout(remaining, rx.changed()).await {
                Ok(Ok(())) => continue,
                Ok(Err(_)) => return Err(Status::failed_precondition("健康状态通道已关闭")),
                Err(_) => return Err(Status::deadline_exceeded("等待服务变为 SERVING 超时")),
            }
        }
    }
}

/// 一次健康 `Check` 的结果。
pub async fn check_health(channel: Channel, service_name: &str) -> Result<ServiceHealth, Status> {
    let mut client = HealthClient::new(channel);
    let response = client
        .check(Request::new(HealthCheckRequest {
            service: service_name.to_string(),
        }))
        .await?;
    let status = response
        .into_inner()
        .status
        .try_into()
        .unwrap_or(PbServingStatus::Unknown);
    Ok(match status {
        PbServingStatus::Serving => ServiceHealth::Serving,
        PbServingStatus::NotServing => ServiceHealth::NotServing,
        _ => ServiceHealth::Unknown,
    })
}

/// 客户端健康 `Watch` 复核。返回第一个状态与后续变化流。
pub async fn watch_health(
    channel: Channel,
    service_name: &str,
) -> Result<(ServiceHealth, tokio_stream::wrappers::ReceiverStream<ServiceHealth>), Status> {
    let mut client = HealthClient::new(channel);
    let response = client
        .watch(Request::new(HealthCheckRequest {
            service: service_name.to_string(),
        }))
        .await?;
    let mut stream = response.into_inner();
    let first = stream.next().await.ok_or_else(|| Status::unavailable("健康 Watch 流提前关闭"))??;
    let first_state = match first.status.try_into().unwrap_or(PbServingStatus::Unknown) {
        PbServingStatus::Serving => ServiceHealth::Serving,
        PbServingStatus::NotServing => ServiceHealth::NotServing,
        _ => ServiceHealth::Unknown,
    };
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    tokio::spawn(async move {
        while let Some(item) = stream.next().await {
            let Ok(msg) = item else { break };
            let state = match msg.status.try_into().unwrap_or(PbServingStatus::Unknown) {
                PbServingStatus::Serving => ServiceHealth::Serving,
                PbServingStatus::NotServing => ServiceHealth::NotServing,
                _ => ServiceHealth::Unknown,
            };
            if tx.send(state).await.is_err() {
                break;
            }
        }
    });
    Ok((first_state, tokio_stream::wrappers::ReceiverStream::new(rx)))
}

/// 等待优雅下线的在途请求排空：
/// 调用方先设为 `NOT_SERVING` 并停止接受新连接，再用本函数等待指定时长。
/// 返回 `true` 表示在时限内排空，`false` 表示超时但仍继续关闭。
pub async fn drain_with_timeout(
    mut in_flight_done: std::pin::Pin<&mut (dyn std::future::Future<Output = ()> + Send)>,
    timeout: Duration,
) -> bool {
    tokio::time::timeout(timeout, &mut in_flight_done).await.is_ok()
}
