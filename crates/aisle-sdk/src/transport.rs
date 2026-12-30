//! 传输解耦层：trait 驱动拨号与真实 tonic 适配。
//!
//! SDK 不直接依赖 iroh 或 `aisled` 内部 crate。上层（`aisled` 运行时、本机代理或
//! 测试替身）实现 [`StreamDialer`] 提供已加密的字节流；本文件把任意
//! `AsyncRead + AsyncWrite` 流适配成标准 `tonic` 客户端 connector 与服务端流。

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http::Uri;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tonic::transport::server::Connected;
use tower::Service;

use crate::error::{Result, SdkError};

/// 一条可复用的双向字节流（已由底层完成加密与成员准入）。
///
/// 只要求 tokio 标准 `AsyncRead` / `AsyncWrite`；iroh QUIC 双向流、本机 Unix
/// socket、本机 TCP 代理和内存测试流都可以直接实现。
pub trait DuplexStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T> DuplexStream for T where T: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

/// 拨号器：把逻辑地址（副本地址、本机代理名或 UDS 路径）变成一条已加密对流。
///
/// 这是 SDK 与 `aisle-net` / `aisled` 的唯一接口。生产实现由 `aisled` 注入
/// （iroh `aisle/grpc/1` 双向流或本机代理流）；测试实现可返回内存流。
pub trait StreamDialer: Send + Sync + 'static {
    fn dial(
        &self,
        address: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Box<dyn DuplexStream>>> + Send + '_>>;
}

impl<D: StreamDialer> StreamDialer for Arc<D> {
    fn dial(
        &self,
        address: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Box<dyn DuplexStream>>> + Send + '_>> {
        (**self).dial(address)
    }
}

/// 本机 Unix socket 拨号器（开发者手工运行回退路径与 UDS 代理）。
#[derive(Debug, Clone)]
pub struct UnixSocketDialer {
    default_path: Option<String>,
}

impl UnixSocketDialer {
    /// 使用指定或默认本机管理 socket 路径。
    pub fn new(default_path: Option<String>) -> Self {
        Self { default_path }
    }
}

impl StreamDialer for UnixSocketDialer {
    fn dial(
        &self,
        address: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Box<dyn DuplexStream>>> + Send + '_>> {
        let target = if address.is_empty() {
            self.default_path.clone().unwrap_or_default()
        } else {
            address.to_string()
        };
        Box::pin(async move {
            if target.is_empty() {
                return Err(SdkError::NotConnected(
                    "no stream address and no runtime socket path".to_string(),
                ));
            }
            #[cfg(unix)]
            {
                let stream = tokio::net::UnixStream::connect(&target)
                    .await
                    .map_err(|e| SdkError::Transport(format!("unix {target}: {e}")))?;
                Ok(Box::new(stream) as Box<dyn DuplexStream>)
            }
            #[cfg(not(unix))]
            {
                Err(SdkError::Transport(format!(
                    "unix sockets unavailable on this platform: {target}"
                )))
            }
        })
    }
}

/// 对端连接上下文：服务端拦截器据此拿到已认证节点与实例信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerConnectInfo {
    /// 已认证远端节点 `EndpointId`（iroh 公钥 hex 或测试替身标识）。
    pub endpoint_id: String,
    /// 该条流绑定的应用实例 id（本机私有通道时有值）。
    pub instance_id: Option<String>,
}

impl Connected for AdapterDuplex {
    type ConnectInfo = PeerConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.info.clone()
    }
}

/// 把任意 [`DuplexStream`] 包装成 tonic 服务端可直接接受的连接 IO。
///
/// 转发 `poll_shutdown` 以发送 QUIC FIN / 半关闭；不做任何协议改写。
pub struct AdapterDuplex {
    inner: Box<dyn DuplexStream>,
    info: PeerConnectInfo,
}

impl AdapterDuplex {
    /// 绑定对端上下文。
    pub fn new(inner: Box<dyn DuplexStream>, info: PeerConnectInfo) -> Self {
        Self { inner, info }
    }
}

impl std::fmt::Debug for AdapterDuplex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdapterDuplex")
            .field("info", &self.info)
            .finish()
    }
}

impl AsyncRead for AdapterDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.inner), cx, buf)
    }
}

impl AsyncWrite for AdapterDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.inner), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.inner), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.inner), cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write_vectored(Pin::new(&mut self.inner), cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        AsyncWrite::is_write_vectored(&self.inner)
    }
}

/// tonic 客户端 connector：每次建连向 [`StreamDialer`] 要一条新流。
///
/// 生成的 `Channel` 内部会把它接到 `hyper` 的 HTTP/2 连接上；因为底层流已完成
/// TLS，Endpoint 必须使用 `http://`。
#[derive(Clone)]
pub struct TonicStreamConnector {
    dialer: Arc<dyn StreamDialer>,
    address: String,
}

impl TonicStreamConnector {
    /// 创建 connector。
    pub fn new(dialer: Arc<dyn StreamDialer>, address: impl Into<String>) -> Self {
        Self {
            dialer,
            address: address.into(),
        }
    }
}

impl Service<Uri> for TonicStreamConnector {
    type Response = TokioIo<Box<dyn DuplexStream>>;
    type Error = SdkError;
    type Future =
        Pin<Box<dyn Future<Output = std::result::Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _uri: Uri) -> Self::Future {
        let dialer = self.dialer.clone();
        let address = self.address.clone();
        Box::pin(async move {
            let stream = dialer.dial(&address).await?;
            Ok(TokioIo::new(stream))
        })
    }
}

/// 用给定拨号器为某个副本地址建立一条标准 tonic `Channel`（惰性连接）。
///
/// 规则来自 `svc.md`：绝不用 `Channel::balance_channel`（它会走裸 TCP），而是每个
/// 副本各建一条 `Channel`，再交给 `tower::balance::p2c` 聚合。
pub fn connect_stream_channel(
    dialer: Arc<dyn StreamDialer>,
    address: &str,
) -> tonic::transport::Channel {
    let endpoint = tonic::transport::Endpoint::from_static("http://aisle.local")
        .connect_timeout(std::time::Duration::from_secs(5));
    endpoint.connect_with_connector_lazy(TonicStreamConnector::new(dialer, address))
}

/// 把一条已连接的流包装成 `tonic::transport::Channel`（用于本机私有 fd 通道）。
pub async fn channel_from_stream(
    stream: Box<dyn DuplexStream>,
    timeout: Option<std::time::Duration>,
) -> Result<tonic::transport::Channel> {
    let mut endpoint = tonic::transport::Endpoint::from_static("http://aisle.local");
    if let Some(t) = timeout {
        endpoint = endpoint.timeout(t);
    }
    let dialed = Arc::new(std::sync::Mutex::new(Some(stream)));
    let connector = tower::service_fn(move |_: Uri| {
        let taken = dialed.lock().expect("dialer lock").take();
        async move {
            match taken {
                Some(s) => Ok::<_, SdkError>(TokioIo::new(s)),
                None => Err(SdkError::Transport("stream already consumed".to_string())),
            }
        }
    });
    endpoint
        .connect_with_connector(connector)
        .await
        .map_err(|e| SdkError::Transport(format!("connect tonic channel: {e}")))
}

/// 内存双向流对（测试与进程内替身用，行为与真实 QUIC 流一致）。
pub fn memory_stream_pair(buffer: usize) -> (tokio::io::DuplexStream, tokio::io::DuplexStream) {
    tokio::io::duplex(buffer)
}
