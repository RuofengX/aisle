//! 传输与通道工厂抽象：把 `aisle-net` 的 iroh `Duplex` 流桥接进 tonic，
//! 同时用 `tower::balance::p2c` 在服务目录副本间做负载均衡。
//!
//! 这里不依赖 `aisle-net`，只定义 `Duplex` 与流提供者接口，由上层注入。
//! 严禁使用 `tonic::transport::Channel::balance_channel`：它内部硬编码 TCP
//! `http_connector`，会绕过 iroh 加密流。

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures_core::Stream;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tonic::transport::{Channel, Endpoint, server::Connected};
use tower::Service;
use tower::discover::Change;
use tower::load::PendingRequests;
use tower::load::completion::CompleteOnResponse;

use crate::lease::{DirectoryEvent, LeaseDirectory};

/// 节点的 Ed25519 公钥（与 iroh `EndpointId` 编码一致）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct PeerId(pub [u8; 32]);

impl PeerId {
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        let arr: [u8; 32] = bytes.try_into().ok()?;
        Some(PeerId(arr))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(hex_str: &str) -> Option<Self> {
        let bytes = hex::decode(hex_str).ok()?;
        Self::from_slice(&bytes)
    }
}

/// 由 `aisle-net` 提供的、已建立并认证对端身份的字节流。
///
/// 实际实现（iroh `SendStream` + `RecvStream` 组合）由上层提供，本 crate 不依赖它。
pub trait Duplex: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

impl<T> Duplex for T where T: AsyncRead + AsyncWrite + Send + Unpin + 'static {}

/// 类型擦除后的双工流。
pub type BoxDuplex = Box<dyn Duplex>;

/// 异步流打开器：把 `(目标 PeerId) -> Duplex` 桥接到 tonic connector。
pub trait ClientTransport: Send + Sync + 'static {
    /// 打开一条到目标节点的已认证双工流。
    fn open(&self, peer: PeerId) -> Pin<Box<dyn std::future::Future<Output = io::Result<BoxDuplex>> + Send + '_>>;
}

/// 服务端接受的单条已认证连接。
pub struct AcceptedStream {
    pub peer: PeerId,
    pub stream: BoxDuplex,
}

impl std::fmt::Debug for AcceptedStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcceptedStream")
            .field("peer", &self.peer)
            .finish()
    }
}

/// 服务端入站连接流提供者（对应 `Server::serve_with_incoming`）。
pub trait ServerTransport: Send + Sync + 'static {
    fn incoming(&self) -> Pin<Box<dyn Stream<Item = io::Result<AcceptedStream>> + Send>>;
}

/// 连接级已认证对端信息，经 `Connected` 注入请求 extensions。
/// tonic 拦截器从 `ConnectInfo` 取它，而绝不信任客户端自报身份。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerConnectInfo {
    pub peer: PeerId,
}

/// tonic 服务端接受的双工流包装：保留已认证对端 `PeerId`。
pub struct PeerIo {
    inner: BoxDuplex,
    peer: PeerId,
}

impl PeerIo {
    pub fn new(peer: PeerId, stream: BoxDuplex) -> Self {
        Self { inner: stream, peer }
    }

    pub fn peer(&self) -> PeerId {
        self.peer
    }
}

impl AsyncRead for PeerIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PeerIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

impl Connected for PeerIo {
    type ConnectInfo = PeerConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        PeerConnectInfo { peer: self.peer }
    }
}

/// tonic connector：每次建链调 `ClientTransport::open`，返回 `TokioIo` 包装的流。
#[derive(Clone)]
pub struct PeerConnector {
    transport: std::sync::Arc<dyn ClientTransport>,
    peer: PeerId,
}

impl PeerConnector {
    pub fn new(transport: std::sync::Arc<dyn ClientTransport>, peer: PeerId) -> Self {
        Self { transport, peer }
    }
}

impl Service<http::Uri> for PeerConnector {
    type Response = TokioIo<BoxDuplex>;
    type Error = io::Error;
    type Future = Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _uri: http::Uri) -> Self::Future {
        let transport = self.transport.clone();
        let peer = self.peer;
        Box::pin(async move {
            let stream = transport.open(peer).await?;
            Ok(TokioIo::new(stream))
        })
    }
}

/// 单副本 `Channel` 配置：超时与并发限制使用 tonic 内置配置项，不外包给猜测。
#[derive(Debug, Clone, Default)]
pub struct ChannelConfig {
    pub request_timeout: Option<std::time::Duration>,
    pub connect_timeout: Option<std::time::Duration>,
    pub concurrency_limit: Option<usize>,
    pub buffer_size: Option<usize>,
}

impl ChannelConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_request_timeout(mut self, d: std::time::Duration) -> Self {
        self.request_timeout = Some(d);
        self
    }

    pub fn with_connect_timeout(mut self, d: std::time::Duration) -> Self {
        self.connect_timeout = Some(d);
        self
    }

    pub fn with_concurrency_limit(mut self, n: usize) -> Self {
        self.concurrency_limit = Some(n);
        self
    }

    pub fn with_buffer_size(mut self, n: usize) -> Self {
        self.buffer_size = Some(n);
        self
    }
}

/// 按 `PeerId` 创建独立 `tonic::transport::Channel` 的工厂。
///
/// 每个健康副本各建一条 Channel；目录变更时由 [`DirectoryDiscover`] 增删。
#[derive(Clone)]
pub struct ChannelFactory {
    transport: std::sync::Arc<dyn ClientTransport>,
    config: ChannelConfig,
}

impl std::fmt::Debug for ChannelFactory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelFactory").finish()
    }
}

impl ChannelFactory {
    pub fn new(transport: std::sync::Arc<dyn ClientTransport>, config: ChannelConfig) -> Self {
        Self { transport, config }
    }

    /// 延迟连接（首次调用才真正 `open_bi`），使用 `http://` 避免在 iroh 加密流上再套 TLS。
    pub fn channel_for(&self, peer: PeerId) -> Channel {
        let mut endpoint = Endpoint::from_static("http://aisle.local");
        if let Some(timeout) = self.config.request_timeout {
            endpoint = endpoint.timeout(timeout);
        }
        if let Some(t) = self.config.connect_timeout {
            endpoint = endpoint.connect_timeout(t);
        }
        if let Some(limit) = self.config.concurrency_limit {
            endpoint = endpoint.concurrency_limit(limit);
        }
        if let Some(size) = self.config.buffer_size {
            endpoint = endpoint.buffer_size(size);
        }
        endpoint.connect_with_connector_lazy(PeerConnector::new(self.transport.clone(), peer))
    }
}

/// 均衡器看到的副本键：实例标识 + 节点公钥，避免不同实例复用同名。
pub fn replica_key(instance_id: &str, peer: PeerId) -> String {
    format!("{}@{}@{}", instance_id, peer.to_hex(), rand::random::<u16>())
}

type ReplicaService = PendingRequests<Channel, CompleteOnResponse>;

/// 目录驱动的 `Discover`：把租约增删同步为 `Change::Insert/Remove`。
///
/// 每个副本包 `PendingRequests`，让 p2c 能感知在途请求数量。
pub struct DirectoryDiscover {
    service: String,
    directory: LeaseDirectory,
    factory: ChannelFactory,
    rx: tokio::sync::broadcast::Receiver<DirectoryEvent>,
    pending: std::collections::VecDeque<Result<Change<String, ReplicaService>, std::convert::Infallible>>,
    /// instance_id -> (key, peer)
    live: std::collections::HashMap<String, (String, PeerId)>,
}

impl DirectoryDiscover {
    pub fn new(service: impl Into<String>, directory: LeaseDirectory, factory: ChannelFactory) -> Self {
        let service = service.into();
        let rx = directory.subscribe();
        let mut discover = Self {
            service,
            directory,
            factory,
            rx,
            pending: std::collections::VecDeque::new(),
            live: std::collections::HashMap::new(),
        };
        discover.push_snapshot();
        discover
    }

    fn push_snapshot(&mut self) {
        let instances = self.directory.healthy_instances(&self.service);
        let mut current = std::collections::HashMap::new();
        for inst in instances {
            let instance_id = inst.lease.instance_id.clone();
            let key = replica_key(&instance_id, inst.endpoint);
            let channel = self.factory.channel_for(inst.endpoint);
            self.pending.push_back(Ok(Change::Insert(
                key.clone(),
                PendingRequests::new(channel, CompleteOnResponse::default()),
            )));
            current.insert(instance_id, (key, inst.endpoint));
        }
        // 旧副本已不在快照里则发出移除
        let stale: Vec<(String, String)> = self
            .live
            .iter()
            .filter(|(inst, _)| !current.contains_key(*inst))
            .map(|(inst, (key, _))| (inst.clone(), key.clone()))
            .collect();
        for (inst, key) in stale {
            self.live.remove(&inst);
            self.pending.push_back(Ok(Change::Remove(key)));
        }
        self.live = current;
    }

    fn handle_event(&mut self, event: DirectoryEvent) {
        match event {
            DirectoryEvent::Upsert {
                service,
                instance_id,
                endpoint,
            } => {
                if service != self.service {
                    return;
                }
                if let Some((_, old_peer)) = self.live.get(&instance_id) {
                    if *old_peer == endpoint {
                        return;
                    }
                    if let Some((key, _)) = self.live.remove(&instance_id) {
                        self.pending.push_back(Ok(Change::Remove(key)));
                    }
                }
                let key = replica_key(&instance_id, endpoint);
                let channel = self.factory.channel_for(endpoint);
                self.pending.push_back(Ok(Change::Insert(
                    key.clone(),
                    PendingRequests::new(channel, CompleteOnResponse::default()),
                )));
                self.live.insert(instance_id, (key, endpoint));
            }
            DirectoryEvent::Remove {
                service,
                instance_id,
            } => {
                if service != self.service {
                    return;
                }
                if let Some((key, _)) = self.live.remove(&instance_id) {
                    self.pending.push_back(Ok(Change::Remove(key)));
                }
            }
        }
    }
}

impl Stream for DirectoryDiscover {
    type Item = Result<Change<String, ReplicaService>, std::convert::Infallible>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if let Some(change) = this.pending.pop_front() {
            return Poll::Ready(Some(change));
        }
        loop {
            match this.rx.try_recv() {
                Ok(event) => {
                    this.handle_event(event);
                    if let Some(change) = this.pending.pop_front() {
                        return Poll::Ready(Some(change));
                    }
                }
                Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {
                    this.push_snapshot();
                    if let Some(change) = this.pending.pop_front() {
                        return Poll::Ready(Some(change));
                    }
                }
                Err(tokio::sync::broadcast::error::TryRecvError::Closed) => {
                    return Poll::Ready(None);
                }
                Err(tokio::sync::broadcast::error::TryRecvError::Empty) => break,
            }
        }
        // 在作用域内轮询 recv 注册 waker，再释放对 rx 的借用。
        let polled = {
            let fut = this.rx.recv();
            futures_util::pin_mut!(fut);
            match Future::poll(fut.as_mut(), cx) {
                Poll::Ready(result) => Some(result),
                Poll::Pending => None,
            }
        };
        match polled {
            Some(Ok(event)) => {
                this.handle_event(event);
                Poll::Ready(this.pending.pop_front())
            }
            Some(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                this.push_snapshot();
                Poll::Ready(this.pending.pop_front())
            }
            Some(Err(tokio::sync::broadcast::error::RecvError::Closed)) => Poll::Ready(None),
            None => Poll::Pending,
        }
    }
}

/// 用 `tower::balance::p2c` 聚合目录副本的均衡器。
///
/// 直接传给 tonic 生成客户端的 `FooClient::new(balancer)`；绝不使用 `balance_channel`。
pub type BalancedService =
    tower::balance::p2c::Balance<DirectoryDiscover, http::Request<tonic::body::Body>>;

/// 均衡器内部服务的响应 Future 类型。
pub type BalancedFuture =
    <BalancedService as Service<http::Request<tonic::body::Body>>>::Future;

/// 可克隆的均衡通道：`Buffer` 包住 p2c 均衡器，使其能直接传给 tonic 生成客户端
/// （`FooClient::new(channel)` 需要通道可 `Clone` 供多次调用）。
///
/// 内部仍是 `tower::balance::p2c::Balance + DirectoryDiscover`，
/// 副本集合随目录事件增删，**不**走 `Channel::balance_channel`。
pub type BalancedChannel =
    tower::buffer::Buffer<http::Request<tonic::body::Body>, BalancedFuture>;

/// 为逻辑服务名创建随目录增删副本的 p2c 均衡服务（不可克隆）。
pub fn balanced_service(
    directory: LeaseDirectory,
    service: impl Into<String>,
    factory: ChannelFactory,
) -> BalancedService {
    let discover = DirectoryDiscover::new(service, directory, factory);
    tower::balance::p2c::Balance::new(discover)
}

/// 创建可克隆的均衡通道（推荐的客户端用法）。
///
/// 必须在 tokio runtime 内调用（`Buffer::new` 会 spawn worker）。
pub fn balanced_channel(
    directory: LeaseDirectory,
    service: impl Into<String>,
    factory: ChannelFactory,
) -> BalancedChannel {
    let balancer = balanced_service(directory, service, factory);
    tower::buffer::Buffer::new(balancer, 1024)
}

/// `tokio::io::DuplexStream` 直接桥接测试用的最小通道；真实场景用 [`PeerIo`]。
pub fn local_duplex_pair(buf: usize) -> (tokio::io::DuplexStream, tokio::io::DuplexStream) {
    tokio::io::duplex(buf)
}

pub use local::{LocalEndpoint, LocalNetwork};

/// 内存本机网络：仅用于测试与本地验证，模拟 iroh 对等流与成员断连。
pub mod local {
    use super::*;
    use dashmap::DashMap;
    use std::sync::Arc;
    use tokio::sync::mpsc;

    type SharedSender = mpsc::Sender<(PeerId, BoxDuplex)>;
    type Receiver = mpsc::Receiver<(PeerId, BoxDuplex)>;

    /// 内存对等网络：按 `PeerId` 注册监听端点，`open` 创建一对本机双工流。
    #[derive(Clone, Default)]
    pub struct LocalNetwork {
        senders: Arc<DashMap<PeerId, SharedSender>>,
    }

    impl std::fmt::Debug for LocalNetwork {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("LocalNetwork").finish()
        }
    }

    impl LocalNetwork {
        pub fn new() -> Self {
            Self::default()
        }

        /// 为某节点注册一个本地端点（同时可作服务端与客户端）。
        pub fn endpoint(&self, peer: PeerId) -> LocalEndpoint {
            let (tx, rx) = mpsc::channel(64);
            self.senders.insert(peer, tx);
            LocalEndpoint {
                peer,
                net: self.clone(),
                incoming: std::sync::Mutex::new(Some(rx)),
            }
        }

        /// 模拟节点进程被杀：断开其入站连接。
        pub fn kill(&self, peer: PeerId) {
            self.senders.remove(&peer);
        }

        pub fn is_alive(&self, peer: PeerId) -> bool {
            self.senders.contains_key(&peer)
        }
    }

    /// 本地端点：`LocalEndpoint` 实现 `ClientTransport` 与 `ServerTransport`。
    pub struct LocalEndpoint {
        peer: PeerId,
        net: LocalNetwork,
        incoming: std::sync::Mutex<Option<Receiver>>,
    }

    impl std::fmt::Debug for LocalEndpoint {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("LocalEndpoint").field("peer", &self.peer).finish()
        }
    }

    impl LocalEndpoint {
        pub fn peer(&self) -> PeerId {
            self.peer
        }
    }

    impl Drop for LocalEndpoint {
        fn drop(&mut self) {
            self.net.senders.remove(&self.peer);
        }
    }

    impl ClientTransport for LocalEndpoint {
        fn open(&self, peer: PeerId) -> Pin<Box<dyn std::future::Future<Output = io::Result<BoxDuplex>> + Send + '_>> {
            let net = self.net.clone();
            let caller_peer = self.peer;
            Box::pin(async move {
                let sender = {
                    let entry = net.senders.get(&peer);
                    match entry {
                        Some(s) => s.clone(),
                        None => {
                            return Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                "对端节点不可达或进程已退出",
                            ))
                        }
                    }
                };
                let (client, server) = tokio::io::duplex(64 * 1024);
                let server: BoxDuplex = Box::new(server);
                if sender.send((caller_peer, server)).await.is_err() {
                    net.senders.remove(&peer);
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "对端节点已停止接受连接",
                    ));
                }
                let client: BoxDuplex = Box::new(client);
                Ok(client)
            })
        }
    }

    struct IncomingStream {
        rx: Receiver,
    }

    impl Stream for IncomingStream {
        type Item = io::Result<AcceptedStream>;

        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some((caller_peer, stream))) => {
                    Poll::Ready(Some(Ok(AcceptedStream {
                        peer: caller_peer,
                        stream,
                    })))
                }
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            }
        }
    }

    impl ServerTransport for LocalEndpoint {
        fn incoming(&self) -> Pin<Box<dyn Stream<Item = io::Result<AcceptedStream>> + Send>> {
            // 入站通道只交付一次；若重复调用则返回空流（不 panic）。
            let rx = self.incoming.lock().ok().and_then(|mut guard| guard.take());
            match rx {
                Some(rx) => Box::pin(IncomingStream { rx }),
                None => Box::pin(futures_util::stream::empty()),
            }
        }
    }
}
