//! `aisle-svc` 生产传输桥：把微服务 gRPC（`ClientTransport` / `ServerTransport`）跑在
//! `aisle-net` 已加密的 iroh 双向流上（默认 ALPN `b"aisle/grpc/1"`）。
//!
//! 安全模型：
//! - 服务端 `PeerId` 只取 iroh QUIC/TLS 已认证的 `conn.remote_id()`，客户端无法在字节流里自报身份。
//! - 配置了 `Membership` 时，客户端主动检查目标成员身份，服务端处理函数二次检查来源成员身份。
//! - gRPC `AuthService`（`with_auth_resource`）从请求 `ConnectInfo` 读 `PeerConnectInfo`，
//!   配合 `BiscuitAuthz` 校验 Biscuit 令牌的 `node == peer` 与 `right` 资源/方法权限。

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use aisle_net::{ConnectInfo, Duplex, Membership};
use aisle_svc::transport::{
    AcceptedStream, BoxDuplex, ClientTransport, PeerIo, ServerTransport,
};
use aisle_svc::transport::PeerId;
use iroh::endpoint::Connection;
use iroh::{Endpoint, EndpointAddr};
use tokio::sync::mpsc;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::UnboundedReceiverStream;

/// 根据已认证 `PeerId` 解析 iroh 目标地址（地址发现或带外地址表注入）。
pub trait PeerResolver: Send + Sync {
    fn resolve(&self, peer: &PeerId) -> Option<EndpointAddr>;
}

impl<F> PeerResolver for F
where
    F: Fn(&PeerId) -> Option<EndpointAddr> + Send + Sync,
{
    fn resolve(&self, peer: &PeerId) -> Option<EndpointAddr> {
        self(peer)
    }
}

fn endpoint_id_of(peer: &PeerId) -> io::Result<iroh::EndpointId> {
    iroh::PublicKey::from_bytes(&peer.0).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
}

pub fn peer_id_from_endpoint(id: iroh::EndpointId) -> PeerId {
    PeerId(*id.as_bytes())
}

/// 静态地址解析表（配合 `MemoryLookup` 或测试预分配回环地址使用）。
#[derive(Debug, Default, Clone)]
pub struct StaticPeerResolver {
    addrs: Arc<std::sync::RwLock<HashMap<PeerId, EndpointAddr>>>,
}

impl StaticPeerResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, peer: PeerId, addr: EndpointAddr) {
        self.addrs.write().unwrap_or_else(|e| e.into_inner()).insert(peer, addr);
    }
}

impl PeerResolver for StaticPeerResolver {
    fn resolve(&self, peer: &PeerId) -> Option<EndpointAddr> {
        self.addrs.read().unwrap_or_else(|e| e.into_inner()).get(peer).cloned()
    }
}

/// 客户端传输：按目标成员 `PeerId` 连接 iroh ALPN 并打开一条双向流。
#[derive(Clone)]
pub struct IrohClientTransport {
    endpoint: Endpoint,
    alpn: Vec<u8>,
    resolver: Arc<dyn PeerResolver>,
    membership: Option<Arc<Membership>>,
}

impl std::fmt::Debug for IrohClientTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohClientTransport").field("alpn", &self.alpn).finish()
    }
}

impl IrohClientTransport {
    pub fn new(
        endpoint: Endpoint,
        alpn: impl Into<Vec<u8>>,
        resolver: Arc<dyn PeerResolver>,
    ) -> Self {
        Self { endpoint, alpn: alpn.into(), resolver, membership: None }
    }

    pub fn with_membership(mut self, membership: Arc<Membership>) -> Self {
        self.membership = Some(membership);
        self
    }
}

impl ClientTransport for IrohClientTransport {
    fn open(&self, peer: PeerId) -> Pin<Box<dyn std::future::Future<Output = io::Result<BoxDuplex>> + Send + '_>> {
        let endpoint = self.endpoint.clone();
        let alpn = self.alpn.clone();
        let resolver = self.resolver.clone();
        let membership = self.membership.clone();
        Box::pin(async move {
            let remote_id = endpoint_id_of(&peer)?;
            if let Some(m) = &membership {
                if !m.is_member(remote_id) {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "target peer is not a member"));
                }
            }
            let addr = resolver.resolve(&peer).unwrap_or_else(|| EndpointAddr::new(remote_id));
            let conn = endpoint
                .connect(addr, &alpn)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, format!("iroh connect failed: {e}")))?;
            if conn.remote_id() != remote_id {
                return Err(io::Error::new(io::ErrorKind::Other, "connected peer EndpointId mismatch"));
            }
            let (send, recv) = conn.open_bi().await.map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))?;
            let stream = Duplex::new(send, recv, ConnectInfo::direct(remote_id));
            Ok(Box::new(stream) as BoxDuplex)
        })
    }
}

/// 服务端入站传输：把 iroh `ProtocolHandler` 收到的每条已认证双向流投递给 tonic。
#[derive(Clone)]
pub struct IrohServerTransport {
    sender: mpsc::UnboundedSender<io::Result<AcceptedStream>>,
    receiver: Arc<Mutex<Option<UnboundedReceiverStream<io::Result<AcceptedStream>>>>>,
}

impl std::fmt::Debug for IrohServerTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohServerTransport").finish()
    }
}

impl IrohServerTransport {
    pub fn new() -> Self {
        let (sender, receiver) = mpsc::unbounded_channel();
        Self {
            sender,
            receiver: Arc::new(Mutex::new(Some(UnboundedReceiverStream::new(receiver)))),
        }
    }

    pub fn protocol(&self, membership: Option<Arc<Membership>>) -> IrohSvcProtocol {
        IrohSvcProtocol { sender: self.sender.clone(), membership }
    }
}

impl Default for IrohServerTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerTransport for IrohServerTransport {
    fn incoming(&self) -> Pin<Box<dyn futures_core::Stream<Item = io::Result<AcceptedStream>> + Send>> {
        let stream = self
            .receiver
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        match stream {
            Some(s) => Box::pin(s),
            None => Box::pin(tokio_stream::empty()),
        }
    }
}

/// `aisle/grpc/1`（或指定业务 ALPN）的 iroh `ProtocolHandler`。
#[derive(Debug, Clone)]
pub struct IrohSvcProtocol {
    sender: mpsc::UnboundedSender<io::Result<AcceptedStream>>,
    membership: Option<Arc<Membership>>,
}

impl iroh::protocol::ProtocolHandler for IrohSvcProtocol {
    async fn accept(&self, conn: Connection) -> Result<(), iroh::protocol::AcceptError> {
        let remote_id = conn.remote_id();
        if let Some(m) = &self.membership {
            if !m.is_member(remote_id) {
                conn.close(1u32.into(), b"not a member");
                return Ok(());
            }
        }
        let peer = peer_id_from_endpoint(remote_id);
        loop {
            match conn.accept_bi().await {
                Ok((send, recv)) => {
                    let stream = Duplex::new(send, recv, ConnectInfo::direct(remote_id));
                    if self.sender.send(Ok(AcceptedStream { peer, stream: Box::new(stream) })).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        Ok(())
    }
}

/// 把 `AcceptedStream` 流映射成 `PeerIo`（携带 `PeerConnectInfo` extensions 给 tonic `AuthService`）。
pub fn peer_io_stream(
    incoming: Pin<Box<dyn futures_core::Stream<Item = io::Result<AcceptedStream>> + Send>>,
) -> Pin<Box<dyn futures_core::Stream<Item = io::Result<PeerIo>> + Send>> {
    Box::pin(incoming.map(|item| match item {
        Ok(acc) => Ok(PeerIo::new(acc.peer, acc.stream)),
        Err(e) => Err(e),
    }))
}

/// 客户端传输：经 `aisle/net/1` `NetTunnel.Relay` 隧道连接目标成员上的业务 ALPN。
#[derive(Clone)]
pub struct TunneledClientTransport {
    local: iroh::EndpointId,
    alpn: Vec<u8>,
    routes: Arc<dyn aisle_net::RouteResolver>,
    transport: Arc<dyn aisle_net::relay::NetTransport>,
    max_hops: u32,
    membership: Option<Arc<Membership>>,
}

impl std::fmt::Debug for TunneledClientTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunneledClientTransport").field("alpn", &self.alpn).field("max_hops", &self.max_hops).finish()
    }
}

impl TunneledClientTransport {
    pub fn new(
        local: iroh::EndpointId,
        alpn: impl Into<Vec<u8>>,
        routes: Arc<dyn aisle_net::RouteResolver>,
        transport: Arc<dyn aisle_net::relay::NetTransport>,
        max_hops: u32,
    ) -> Self {
        Self { local, alpn: alpn.into(), routes, transport, max_hops, membership: None }
    }

    pub fn with_membership(mut self, membership: Arc<Membership>) -> Self {
        self.membership = Some(membership);
        self
    }
}

impl ClientTransport for TunneledClientTransport {
    fn open(&self, peer: PeerId) -> Pin<Box<dyn std::future::Future<Output = io::Result<BoxDuplex>> + Send + '_>> {
        let local = self.local;
        let alpn = self.alpn.clone();
        let routes = self.routes.clone();
        let transport = self.transport.clone();
        let max_hops = self.max_hops;
        let membership = self.membership.clone();
        Box::pin(async move {
            let remote_id = endpoint_id_of(&peer)?;
            if let Some(m) = &membership {
                if !m.is_member(remote_id) {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "target peer is not a member"));
                }
            }
            let stream = aisle_net::relay::connect_tunneled(
                local, remote_id, &alpn, routes.as_ref(), transport.as_ref(), max_hops,
            ).await?;
            Ok(Box::new(stream) as BoxDuplex)
        })
    }
}

/// 目标节点的本地 `LocalDialer`：按解析闭包把隧道到达的业务流转发到本机回环 `host:port`。
pub struct LocalTcpDialer<F>
where
    F: Fn(&[u8], &ConnectInfo) -> Option<String> + Send + Sync + 'static,
{
    resolve: F,
}

impl<F> LocalTcpDialer<F>
where
    F: Fn(&[u8], &ConnectInfo) -> Option<String> + Send + Sync + 'static,
{
    pub fn new(resolve: F) -> Self {
        Self { resolve }
    }
}

impl<F> std::fmt::Debug for LocalTcpDialer<F>
where
    F: Fn(&[u8], &ConnectInfo) -> Option<String> + Send + Sync + 'static,
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalTcpDialer").finish()
    }
}

impl<F> aisle_net::relay::LocalDialer for LocalTcpDialer<F>
where
    F: Fn(&[u8], &ConnectInfo) -> Option<String> + Send + Sync + 'static,
{
    fn dial_local(
        &self,
        alpn: Vec<u8>,
        info: ConnectInfo,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<aisle_net::relay::BoxByteStream>> + Send>> {
        let target = (self.resolve)(&alpn, &info);
        Box::pin(async move {
            let Some(target) = target else {
                return Err(io::Error::new(io::ErrorKind::NotFound, "no local backend for requested ALPN"));
            };
            let socket: std::net::SocketAddr = target.parse().map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "local backend must be socket addr"))?;
            if !socket.ip().is_loopback() {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "local backend must be loopback"));
            }
            let stream = tokio::net::TcpStream::connect(socket).await?;
            Ok(Box::new(stream) as aisle_net::relay::BoxByteStream)
        })
    }
}
