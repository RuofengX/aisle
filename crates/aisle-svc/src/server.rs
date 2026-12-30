//! 服务端装配：把 tonic 生成的服务、ACL 拦截与 `tonic-health` 健康服务、
//! 以及 `aisle-net` 的入站流桥接在一起，并提供优雅下线。

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use tonic::body::Body;
use tonic::server::NamedService;
use tonic::service::Routes;
use tonic::transport::{Server, server::Router};

use crate::authz::AuthInterceptorState;
use crate::health::{GracefulConfig, HealthController};
use crate::transport::{PeerConnectInfo, PeerIo, ServerTransport};

/// 服务资源名映射：把 gRPC 服务全名映射为策略中使用的资源名（如 `demo`）。
pub type ResourceNameMapper = Box<dyn Fn(&str) -> String + Send + Sync>;

/// 服务端认证层状态：验证器 + 资源名映射。
#[derive(Clone)]
pub struct AuthLayerState {
    auth: AuthInterceptorState,
    mapper: std::sync::Arc<ResourceNameMapper>,
}

impl std::fmt::Debug for AuthLayerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthLayerState").finish()
    }
}

impl AuthLayerState {
    /// 默认资源名 = gRPC 服务全名（如 `aisle.svc.v1.Echo`）。
    pub fn new(auth: AuthInterceptorState) -> Self {
        Self {
            auth,
            mapper: std::sync::Arc::new(Box::new(|name: &str| name.to_string())),
        }
    }

    /// 自定义资源名（例如把所有请求映射到逻辑服务名 `demo`）。
    pub fn with_resource(
        auth: AuthInterceptorState,
        resource: impl Into<String>,
    ) -> Self {
        let resource = resource.into();
        Self {
            auth,
            mapper: std::sync::Arc::new(Box::new(move |_name: &str| resource.clone())),
        }
    }

    pub fn with_mapper(mut self, mapper: impl Fn(&str) -> String + Send + Sync + 'static) -> Self {
        self.mapper = std::sync::Arc::new(Box::new(mapper));
        self
    }
}

/// 包裹任意 tonic 生成服务：从 gRPC 路径解析 `service`/`method`，
/// 从 `ConnectInfo` 取已认证对端 `PeerId`，执行异步 Biscuit 验证，
/// 成功后把 [`crate::authz::VerifiedClaims`] 插入请求扩展。
#[derive(Clone)]
pub struct AuthService<S> {
    inner: S,
    state: AuthLayerState,
}

impl<S> std::fmt::Debug for AuthService<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthService").finish()
    }
}

impl<S> AuthService<S> {
    pub fn new(inner: S, state: AuthLayerState) -> Self {
        Self { inner, state }
    }
}

impl<S> NamedService for AuthService<S>
where
    S: NamedService,
{
    const NAME: &'static str = S::NAME;
}

/// 从 gRPC HTTP 路径 `/package.Service/Method` 解析服务名与方法名。
fn parse_grpc_path(path: &str) -> (String, String) {
    let trimmed = path.trim_start_matches('/');
    match trimmed.split_once('/') {
        Some((service, method)) => (service.to_string(), method.to_string()),
        None => (trimmed.to_string(), String::new()),
    }
}

impl<S, B> tower::Service<http::Request<B>> for AuthService<S>
where
    S: tower::Service<http::Request<B>, Response = http::Response<Body>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Into<Box<dyn std::error::Error + Send + Sync>> + Send,
    B: Send + 'static,
{
    type Response = http::Response<Body>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: http::Request<B>) -> Self::Future {
        let state = self.state.clone();
        let mut inner = self.inner.clone();
        Box::pin(async move {
            let (service_raw, method) = parse_grpc_path(req.uri().path());
            let resource = (state.mapper)(&service_raw);
            let peer = req
                .extensions()
                .get::<PeerConnectInfo>()
                .map(|info| info.peer);
            let metadata = tonic::metadata::MetadataMap::from_headers(req.headers().clone());
            let (token_text, token_bytes) = match AuthInterceptorState::extract_token(&metadata) {
                Ok(pair) => pair,
                Err(err) => {
                    return Ok(err.into_status().into_http::<Body>());
                }
            };
            let claims = match state
                .auth
                .authenticate(token_text, token_bytes, peer, &resource, &method)
                .await
            {
                Ok(claims) => claims,
                Err(err) => return Ok(err.into_status().into_http::<Body>()),
            };
            let mut req = req;
            req.extensions_mut().insert(claims);
            inner.call(req).await
        })
    }
}


/// 入站流适配器：把 `ServerTransport::incoming` 的 `AcceptedStream` 转为 tonic 的 `PeerIo`。
struct IncomingAdapter {
    inner: Pin<Box<dyn futures_core::Stream<Item = std::io::Result<crate::transport::AcceptedStream>> + Send>>,
}

impl futures_core::Stream for IncomingAdapter {
    type Item = std::io::Result<PeerIo>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.inner.as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(accepted))) => Poll::Ready(Some(Ok(PeerIo::new(
                accepted.peer,
                accepted.stream,
            )))),
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(err))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// 服务端错误。
#[derive(Debug, thiserror::Error)]
pub enum ServerError {
    #[error("tonic 服务端错误: {0}")]
    Tonic(#[from] tonic::transport::Error),
}

/// 挂载了健康检查与 ACL 拦截的服务端。
///
/// 用法：
/// 1. `SvcServerBuilder::new(health)` 创建；
/// 2. 对每个生成的 tonic 服务调用 `add_service(AuthService::new(svc, auth_state))`；
/// 3. `serve_on_transport(transport, shutdown)` 启动。
pub struct SvcServer {
    health: HealthController,
    router: Option<Router>,
}

impl std::fmt::Debug for SvcServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SvcServer")
            .field("service", &self.health.service_name())
            .finish()
    }
}

impl SvcServer {
    /// 创建服务端，并自动挂载 `grpc.health.v1.Health` 服务。
    pub fn new(health: HealthController) -> Self {
        let builder = Server::builder()
            .concurrency_limit_per_connection(256)
            .load_shed(true)
            .add_service(health.server());
        Self {
            health,
            router: Some(builder),
        }
    }

    /// 添加一个业务服务：可以直接传生成的 `XxxServer`（内部挂 `AuthService`），
    /// 也可以传 `XxxServer::with_interceptor(impl, BiscuitInterceptor)`。
    pub fn add_service<S>(mut self, svc: S) -> Self
    where
        S: tower::Service<http::Request<Body>, Error = Infallible>
            + NamedService
            + Clone
            + Send
            + Sync
            + 'static,
        S::Response: axum::response::IntoResponse,
        S::Future: Send + 'static,
    {
        if let Some(router) = self.router.take() {
            self.router = Some(router.add_service(svc));
        }
        self
    }

    /// 在给定入站传输上服务，直到 `shutdown` 完成。
    ///
    /// `shutdown` 触发后：先把健康状态改为 `NOT_SERVING`、不再接受新连接，
    /// 再给在途请求最多 `drain_complete`（或 `graceful.drain_timeout`）完成处理，
    /// 最后关闭连接。
    pub async fn serve_on_transport(
        self,
        transport: std::sync::Arc<dyn ServerTransport>,
        graceful: GracefulConfig,
        shutdown: impl Future<Output = ()> + Send + 'static,
    ) -> Result<(), ServerError> {
        self.serve_on_transport_with_drain(transport, graceful, shutdown, None)
            .await
    }

    /// 带在途排空信号的服务入口：调用方在在途请求全部完成时触发 `drain_complete`，
    /// 否则最多等待 `graceful.drain_timeout`。
    pub async fn serve_on_transport_with_drain(
        self,
        transport: std::sync::Arc<dyn ServerTransport>,
        graceful: GracefulConfig,
        shutdown: impl Future<Output = ()> + Send + 'static,
        drain_complete: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
    ) -> Result<(), ServerError> {
        let Some(router) = self.router else {
            return Ok(());
        };
        let incoming = IncomingAdapter {
            inner: transport.incoming(),
        };
        let health = self.health.clone();
        let graceful_signal = async move {
            shutdown.await;
            health.set_not_serving().await;
            match drain_complete {
                Some(drain) => {
                    let _ = tokio::time::timeout(graceful.drain_timeout, drain).await;
                }
                None => {
                    tokio::time::sleep(graceful.drain_timeout).await;
                }
            }
        };
        router
            .serve_with_incoming_shutdown(incoming, graceful_signal)
            .await?;
        Ok(())
    }
}

/// 为路由层提供 `Routes` 快捷构建（供需要手动调用 `Router` API 的上层）。
pub fn routes_with_health(
    health: HealthController,
    services: Vec<Box<dyn FnOnce(Routes) -> Routes + Send>>,
) -> Routes {
    let routes = Routes::new(health.server());
    services.into_iter().fold(routes, |routes, add| add(routes))
}

/// 手动构建一个已包 ACL 的生成服务包装器。
pub fn with_auth<S>(svc: S, auth: AuthInterceptorState) -> AuthService<S> {
    AuthService::new(svc, AuthLayerState::new(auth))
}

/// 手动构建一个已包 ACL、并把资源名映射到逻辑服务名的生成服务包装器。
pub fn with_auth_resource<S>(svc: S, auth: AuthInterceptorState, resource: &str) -> AuthService<S> {
    AuthService::new(svc, AuthLayerState::with_resource(auth, resource))
}
