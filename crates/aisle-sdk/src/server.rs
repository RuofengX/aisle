//! svc 服务端桥接：把标准 tonic 生成服务挂载到字节流上，自动带 `tonic-health` 与 ACL 层。
//!
//! 对应 `svc.md` §4/§6/§8：
//! - 使用 [`crate::transport::AdapterDuplex`] 作为 tonic `serve_with_incoming` 的连接
//!   IO（实现 `Connected`，把已认证 `peer_endpoint_id` 放进连接的 `ConnectInfo`）；
//! - 自动挂载 `tonic-health` 的 `HealthReporter` 与 `HealthServer`，健康检查协议
//!   默认对成员开放，业务服务在方法执行前经 `AclLayer` 拦截；
//! - ACL 从 `authorization` 提取 Biscuit 令牌、从请求 extensions 取已认证连接对端
//!   `PeerConnectInfo`，核对通过后把 `VerifiedCaller` 写入 extensions；失败返回
//!   标准 `UNAUTHENTICATED` / `PERMISSION_DENIED` gRPC 状态码；
//! - 并发、过载与超时使用 tonic 内置 `concurrency_limit_per_connection` / `load_shed`
//!   / `timeout`。

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tonic::body::Body;
use tonic::metadata::MetadataMap;
use tonic::server::NamedService;
use tonic::service::Routes;
use tonic::transport::Server;
use tonic_health::ServingStatus;
use tonic_health::server::HealthReporter;
use tower::{BoxError, Layer, Service};

use crate::error::{Result, SdkError};
use crate::transport::{AdapterDuplex, PeerConnectInfo};

/// ACL 校验通过后写入 `request.extensions_mut()` 的调用方身份。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCaller {
    pub node: String,
    pub token_hash_hex: String,
}

/// 服务端 ACL 回调：输入 metadata、已认证连接对端上下文与方法路径（如 `/foo.v1.Foo/Echo`）。
///
/// 生产由 `aisled` 用 `aisle-authz` 实现（离线 Datalog + 吊销集 + 目标本机策略）；
/// 测试或嵌入方可传入闭包实现。
pub trait ServerAcl: Send + Sync + 'static {
    fn authorize(
        &self,
        metadata: &MetadataMap,
        peer: Option<&PeerConnectInfo>,
        method_path: &str,
    ) -> std::result::Result<VerifiedCaller, tonic::Status>;
}

impl<F> ServerAcl for F
where
    F: Fn(
            &MetadataMap,
            Option<&PeerConnectInfo>,
            &str,
        ) -> std::result::Result<VerifiedCaller, tonic::Status>
        + Send
        + Sync
        + 'static,
{
    fn authorize(
        &self,
        metadata: &MetadataMap,
        peer: Option<&PeerConnectInfo>,
        method_path: &str,
    ) -> std::result::Result<VerifiedCaller, tonic::Status> {
        (self)(metadata, peer, method_path)
    }
}

#[derive(Clone)]
struct AclLayer {
    acl: Arc<dyn ServerAcl>,
    health_service_name: String,
}

impl AclLayer {
    fn new(acl: Arc<dyn ServerAcl>) -> Self {
        Self {
            acl,
            health_service_name: "grpc.health.v1.Health".to_string(),
        }
    }
}

impl<S> Layer<S> for AclLayer {
    type Service = AclService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AclService {
            inner,
            acl: self.acl.clone(),
            health_service_name: self.health_service_name.clone(),
        }
    }
}

#[derive(Clone)]
struct AclService<S> {
    inner: S,
    acl: Arc<dyn ServerAcl>,
    health_service_name: String,
}

impl<S> Service<http::Request<Body>> for AclService<S>
where
    S: Service<
            http::Request<Body>,
            Response = http::Response<Body>,
            Error = std::convert::Infallible,
        > + Clone
        + Send
        + 'static,
    S::Future: Send,
{
    type Response = http::Response<Body>;
    type Error = std::convert::Infallible;
    type Future = Pin<
        Box<
            dyn Future<Output = std::result::Result<Self::Response, std::convert::Infallible>>
                + Send,
        >,
    >;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        Service::poll_ready(&mut self.inner, cx)
    }

    fn call(&mut self, mut req: http::Request<Body>) -> Self::Future {
        let path = req.uri().path().to_string();
        let service_name = path
            .trim_start_matches('/')
            .split('/')
            .next()
            .unwrap_or("")
            .to_string();
        // 官方 gRPC 健康检查走成员准入即可；业务方法必须过 ACL。
        if service_name == self.health_service_name {
            return Box::pin(self.inner.call(req));
        }
        let metadata = MetadataMap::from_headers(req.headers().clone());
        let peer = req.extensions().get::<PeerConnectInfo>().cloned();
        let mut inner = self.inner.clone();
        match self.acl.authorize(&metadata, peer.as_ref(), &path) {
            Ok(caller) => {
                req.extensions_mut().insert(caller);
                Box::pin(async move { inner.call(req).await })
            }
            Err(status) => {
                let response = status.into_http::<Body>();
                Box::pin(async move { Ok(response) })
            }
        }
    }
}

/// 便捷示例级 `ServerAcl` 闭包工厂：解析 `authorization: Bearer <token>` 并核对连接
/// `peer` 绑定（完整 Biscuit 离线验证由 `aisled` 接入 `aisle-authz` 完成）。
pub fn bearer_acl_closure(
    expected_token: Option<String>,
    expected_peer: Option<String>,
) -> impl ServerAcl {
    move |metadata: &MetadataMap,
          peer: Option<&PeerConnectInfo>,
          _path: &str|
          -> std::result::Result<VerifiedCaller, tonic::Status> {
        let raw = metadata
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| tonic::Status::unauthenticated("missing authorization"))?;
        let token = raw.strip_prefix("Bearer ").map(str::trim).unwrap_or("");
        if token.is_empty() {
            return Err(tonic::Status::unauthenticated("missing bearer token"));
        }
        if let Some(expected) = &expected_token {
            if token != expected {
                return Err(tonic::Status::permission_denied("invalid capability token"));
            }
        }
        if let Some(expected) = &expected_peer {
            let actual = peer.map(|p| p.endpoint_id.as_str()).unwrap_or("");
            if actual != expected {
                return Err(tonic::Status::permission_denied(
                    "token node does not match authenticated connection peer",
                ));
            }
        }
        Ok(VerifiedCaller {
            node: peer.map(|p| p.endpoint_id.clone()).unwrap_or_default(),
            token_hash_hex: sha256_hex(token.as_bytes()),
        })
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// `ctx.svc_server()` 返回的构建器：挂载标准生成服务 + 健康检查 + ACL，
/// 并在任意双向字节流（如 iroh `aisle/grpc/1` 或本机 socket）上启动 tonic 服务。
pub struct SvcServerBuilder {
    routes_builder: tonic::service::RoutesBuilder,
    health_reporter: HealthReporter,
    acl: Option<Arc<dyn ServerAcl>>,
    concurrency_limit_per_connection: usize,
    load_shed: bool,
    timeout: std::time::Duration,
}

impl std::fmt::Debug for SvcServerBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SvcServerBuilder")
            .field("has_acl", &self.acl.is_some())
            .field(
                "concurrency_limit_per_connection",
                &self.concurrency_limit_per_connection,
            )
            .field("load_shed", &self.load_shed)
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl SvcServerBuilder {
    /// 创建并自动挂载 `tonic-health`（整体状态初始为 `SERVING`）。
    pub fn new() -> Self {
        let (reporter, health_server) = tonic_health::server::health_reporter();
        let mut routes_builder = tonic::service::RoutesBuilder::default();
        routes_builder.add_service(health_server);
        Self {
            routes_builder,
            health_reporter: reporter,
            acl: None,
            concurrency_limit_per_connection: 128,
            load_shed: true,
            timeout: std::time::Duration::from_secs(30),
        }
    }

    /// 挂载一个由 `tonic-prost-build` 生成的服务（如 `FooServer::new(impl)`）。
    pub fn add_service<S>(mut self, service: S) -> Self
    where
        S: Service<http::Request<Body>, Error = std::convert::Infallible>
            + NamedService
            + Clone
            + Send
            + Sync
            + 'static,
        S::Response: axum::response::IntoResponse,
        S::Future: Send + 'static,
    {
        self.routes_builder.add_service(service);
        self
    }

    /// 设置 ACL 拦截器（业务方法执行前强制检查能力令牌与 peer 绑定）。
    pub fn with_acl(mut self, acl: impl ServerAcl) -> Self {
        self.acl = Some(Arc::new(acl));
        self
    }

    /// 设置每个连接并发上限（tonic 内置 `concurrency_limit_per_connection`）。
    pub fn concurrency_limit_per_connection(mut self, limit: usize) -> Self {
        self.concurrency_limit_per_connection = limit;
        self
    }

    /// 开启/关闭过载拒绝（tonic 内置 `load_shed`）。
    pub fn load_shed(mut self, enabled: bool) -> Self {
        self.load_shed = enabled;
        self
    }

    /// 设置请求超时（tonic 内置 `timeout`）。
    pub fn timeout(mut self, timeout: std::time::Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// 健康状态句柄，用于运行时切换 `SERVING` / `NOT_SERVING`。
    pub fn health_reporter(&self) -> HealthReporter {
        self.health_reporter.clone()
    }

    /// 在给定字节流输入上运行 tonic 服务，直到 `shutdown` 完成或输入流结束。
    ///
    /// `incoming` 每一项是一条已认证对端连接的 `AdapterDuplex`（`poll_shutdown`
    /// 触发底层 FIN），也兼容其他实现 `AsyncRead + AsyncWrite + Connected` 的连接。
    pub async fn serve_on_stream<S, I, F>(
        self,
        incoming: I,
        shutdown: F,
    ) -> std::result::Result<(), BoxError>
    where
        I: tokio_stream::Stream<Item = std::result::Result<S, io::Error>> + Send + 'static,
        S: tokio::io::AsyncRead
            + tokio::io::AsyncWrite
            + tonic::transport::server::Connected
            + Unpin
            + Send
            + 'static,
        F: Future<Output = ()> + Send + 'static,
    {
        let routes: Routes = self.routes_builder.routes();
        match self.acl {
            Some(acl) => Server::builder()
                .concurrency_limit_per_connection(self.concurrency_limit_per_connection)
                .load_shed(self.load_shed)
                .timeout(self.timeout)
                .layer(AclLayer::new(acl))
                .serve_with_incoming_shutdown(routes, incoming, shutdown)
                .await
                .map_err(|e| Box::new(e) as BoxError),
            None => Server::builder()
                .concurrency_limit_per_connection(self.concurrency_limit_per_connection)
                .load_shed(self.load_shed)
                .timeout(self.timeout)
                .serve_with_incoming_shutdown(routes, incoming, shutdown)
                .await
                .map_err(|e| Box::new(e) as BoxError),
        }
    }

    /// 在服务名对应的 `tonic-health` 状态上标记 `SERVING` 并运行，退出后置 `NOT_SERVING`。
    pub async fn serve_with_health<F>(
        self,
        health_name: &str,
        incoming: impl tokio_stream::Stream<Item = std::result::Result<AdapterDuplex, io::Error>>
        + Send
        + 'static,
        shutdown: F,
    ) -> Result<()>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.health_reporter
            .set_service_status(health_name.to_string(), ServingStatus::Serving)
            .await;
        let reporter = self.health_reporter.clone();
        let health_name_owned = health_name.to_string();
        let result = self
            .serve_on_stream(incoming, shutdown)
            .await
            .map_err(|e| SdkError::Transport(format!("tonic stream server failed: {e}")));
        reporter
            .set_service_status(health_name_owned, ServingStatus::NotServing)
            .await;
        result
    }
}

impl Default for SvcServerBuilder {
    fn default() -> Self {
        Self::new()
    }
}
