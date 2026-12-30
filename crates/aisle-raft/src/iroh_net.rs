//! Raft transport over encrypted iroh QUIC bi-streams on ALPN `b"aisle/raft/1"` — no business
//! TCP listener required.
//!
//! ## Identity and anti-spoofing model
//!
//! - In iroh mode every voter's `RaftNode.addr` is its **lowercase 64-char hex `EndpointId`** (not
//!   a socket address), and `RaftNode.endpoint_pubkey` is the real 32-byte Ed25519 `EndpointId`
//!   public key.
//! - Outbound: [`IrohDuplexConnector`] parses `node.addr` into an `EndpointId`, resolves an
//!   `EndpointAddr` through the optional resolver (or the endpoint's configured iroh address
//!   lookup, e.g. `MemoryLookup`, via `EndpointAddr::new(peer_id)`), dials `endpoint.connect(addr,
//!   b"aisle/raft/1")`, verifies `conn.remote_id() == peer_id`, and opens an independent bi-stream
//!   per tonic HTTP/2 channel (`ChannelKind` isolation is already handled by
//!   `DuplexStreamConnectorChannelFactory` / `AisleNetworkFactory`).
//! - Inbound: [`IrohRaftProtocol`] is an iroh `ProtocolHandler` registered on the host's
//!   `iroh::protocol::Router` (`router.accept(RAFT_IROH_ALPN, handler)`). It optionally filters
//!   non-members via an `aisle_net::Membership` table, then bridges each accepted iroh connection's
//!   bi-streams (`aisle_net::duplex_incoming`) into a tonic HTTP/2 server running
//!   `AisleRaftTransportServer`.
//! - Peer identity is taken **only** from TLS `conn.remote_id()`: each accepted bi-stream is
//!   wrapped in [`RaftIrohStream`] whose `Connected::ConnectInfo = AuthenticatedPeerId`. Tonic
//!   inserts that `AuthenticatedPeerId` value directly into each request's `extensions()`, so
//!   `ExtensionPeerIdentity` extracts it and `StrictPeerAuthenticator` enforces both:
//!   1. `transport_peer_pubkey == envelope.sender_pubkey` (TLS peer == claimed sender key), and
//!   2. `sender_pubkey` matches `sender_node_id`'s `endpoint_pubkey` in Raft membership.
//!   Wire headers and `sender_pubkey` fields alone can never impersonate another voter.
//!
//! ## Hosting in `aisled`
//!
//! ```ignore
//! let started = AisleNode::start_iroh(config, endpoint.clone()).await?;
//! let router = iroh::protocol::Router::builder(endpoint.clone())
//!     .accept(RAFT_IROH_ALPN, started.protocol.clone())
//!     .spawn();
//! let voters = ...; // (node_id, node.node.clone()) with node.addr = EndpointId hex
//! started.db.initialize_voters(&voters).await?;
//! // Graceful teardown: `started.stop().await` (stops Raft, WAL writer, connections, sessions),
//! // then `router.shutdown().await` and `endpoint.close().await` by the host.
//! ```

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::StreamExt;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::EndpointId;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tonic::transport::server::Connected;
use tonic::transport::Server;

use aisle_net::{ConnectInfo as NetConnectInfo, Duplex, Membership};

use crate::db::{open_raft_core, AisleNode, AisleNodeConfig};
use crate::error::RaftHostError;
use crate::network::{
    proto, AisleRaftService, AsyncDuplex, ChannelKind, DuplexStreamConnector,
    DuplexStreamConnectorChannelFactory, ExtensionPeerIdentity, RaftChannelFactory,
    StrictPeerAuthenticator,
};
use crate::types::RaftNode;

/// Raft gRPC protocol ALPN over iroh (`b"aisle/raft/1"`, identical to `aisle_net::alpn::RAFT`).
pub const RAFT_IROH_ALPN: &[u8] = b"aisle/raft/1";

/// Lowercase 64-char hex encoding of an iroh `EndpointId` (used in `RaftNode.addr`).
pub fn endpoint_id_hex(id: &EndpointId) -> String {
    let mut out = String::with_capacity(64);
    for b in id.as_bytes() {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Optional address resolver mapping a peer's `EndpointId` to a full `EndpointAddr` (containing
/// direct IP addresses / relay URL). When omitted or returning `None`, dialing falls back to
/// `EndpointAddr::new(peer_id)` so iroh's configured address lookup (`MemoryLookup`, etc.) runs.
pub type IrohAddrResolver = Arc<dyn Fn(EndpointId) -> Option<iroh::EndpointAddr> + Send + Sync>;

/// [`DuplexStreamConnector`] that opens iroh bi-streams on ALPN `b"aisle/raft/1"`.
#[derive(Clone)]
pub struct IrohDuplexConnector {
    endpoint: iroh::Endpoint,
    resolver: Option<IrohAddrResolver>,
}

impl std::fmt::Debug for IrohDuplexConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohDuplexConnector")
            .field("local_endpoint_id", &self.endpoint.id())
            .field("has_resolver", &self.resolver.is_some())
            .finish()
    }
}

impl IrohDuplexConnector {
    pub fn new(endpoint: iroh::Endpoint) -> Self {
        Self { endpoint, resolver: None }
    }

    pub fn with_resolver(endpoint: iroh::Endpoint, resolver: IrohAddrResolver) -> Self {
        Self { endpoint, resolver: Some(resolver) }
    }

    pub fn endpoint(&self) -> &iroh::Endpoint {
        &self.endpoint
    }
}

impl DuplexStreamConnector for IrohDuplexConnector {
    fn open(
        &self,
        node: &RaftNode,
        _kind: ChannelKind,
    ) -> Pin<Box<dyn Future<Output = io::Result<Box<dyn AsyncDuplex>>> + Send + '_>> {
        let endpoint = self.endpoint.clone();
        let resolver = self.resolver.clone();
        let addr_raw = node.addr.clone();
        Box::pin(async move {
            let peer_id: EndpointId = addr_raw.trim().parse().map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("RaftNode.addr is not a valid iroh EndpointId (`{addr_raw}`): {e}"),
                )
            })?;
            let target_addr = resolver
                .as_ref()
                .and_then(|r| r(peer_id))
                .unwrap_or_else(|| iroh::EndpointAddr::new(peer_id));

            let conn = tokio::time::timeout(
                Duration::from_secs(10),
                endpoint.connect(target_addr, RAFT_IROH_ALPN),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("iroh connect to {peer_id} timed out")))?
            .map_err(|e| io::Error::new(io::ErrorKind::ConnectionRefused, format!("iroh connect to {peer_id} failed: {e}")))?;

            if conn.remote_id() != peer_id {
                conn.close(1u32.into(), b"remote EndpointId mismatch");
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "iroh TLS remote_id does not match target EndpointId",
                ));
            }

            let (send, recv) = conn
                .open_bi()
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, format!("iroh open_bi failed: {e}")))?;
            let info = NetConnectInfo::direct(conn.remote_id());
            Ok(Box::new(Duplex::new(send, recv, info)) as Box<dyn AsyncDuplex>)
        })
    }
}

/// One accepted iroh bi-stream carrying gRPC/HTTP-2, exposing the TLS-authenticated remote id
/// to tonic request extensions via `Connected<ConnectInfo = AuthenticatedPeerId>`.
#[derive(Debug)]
pub struct RaftIrohStream {
    inner: Duplex,
    peer_id: EndpointId,
}

impl RaftIrohStream {
    pub fn from_duplex(d: Duplex) -> Self {
        let peer_id = d.connect_info().peer_endpoint_id;
        Self { inner: d, peer_id }
    }

    pub fn from_bi(peer_id: EndpointId, send: SendStream, recv: RecvStream) -> Self {
        Self {
            inner: Duplex::new(send, recv, NetConnectInfo::direct(peer_id)),
            peer_id,
        }
    }

    pub fn peer_id(&self) -> EndpointId {
        self.peer_id
    }
}

impl AsyncRead for RaftIrohStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for RaftIrohStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl Connected for RaftIrohStream {
    type ConnectInfo = crate::network::AuthenticatedPeerId;

    fn connect_info(&self) -> Self::ConnectInfo {
        crate::network::AuthenticatedPeerId(*self.peer_id.as_bytes())
    }
}

struct IrohProtocolShared {
    connections: StdMutex<Vec<Connection>>,
    shutdown_tx: tokio::sync::watch::Sender<bool>,
}

impl IrohProtocolShared {
    fn close_all(&self) {
        let _ = self.shutdown_tx.send(true);
        let conns: Vec<Connection> = self
            .connections
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .drain(..)
            .collect();
        for c in conns {
            c.close(0u32.into(), b"aisle raft node stopped");
        }
    }
}

/// iroh `ProtocolHandler` serving Raft gRPC (`AisleRaftService`) over `b"aisle/raft/1"` bi-streams.
///
/// Cheap to clone; clones share active-connection tracking and the shutdown signal. Register
/// directly on the host `iroh::protocol::Router` with ALPN `RAFT_IROH_ALPN`.
#[derive(Clone)]
pub struct IrohRaftProtocol {
    service: AisleRaftService,
    membership: Option<Arc<Membership>>,
    shared: Arc<IrohProtocolShared>,
}

impl std::fmt::Debug for IrohRaftProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohRaftProtocol")
            .field("has_membership_filter", &self.membership.is_some())
            .finish_non_exhaustive()
    }
}

impl IrohRaftProtocol {
    /// Build a protocol handler serving `service` with strict envelope auth
    /// (`StrictPeerAuthenticator` + `ExtensionPeerIdentity`, already configured inside
    /// `AisleNode::start_iroh`). Without a `Membership` filter, all ALPN-authenticated TLS peers
    /// may open streams, and per-RPC `StrictPeerAuthenticator` still enforces that
    /// `transport_peer_pubkey` equals `sender_pubkey` and belongs to Raft membership.
    pub fn new(service: AisleRaftService) -> Self {
        Self::build(service, None)
    }

    /// Like [`Self::new`], additionally rejecting any connection whose TLS `remote_id()` is not
    /// currently in the given `aisle_net::Membership` table before opening the gRPC server.
    pub fn with_membership(service: AisleRaftService, membership: Arc<Membership>) -> Self {
        Self::build(service, Some(membership))
    }

    fn build(service: AisleRaftService, membership: Option<Arc<Membership>>) -> Self {
        let (shutdown_tx, _) = tokio::sync::watch::channel(false);
        Self {
            service,
            membership,
            shared: Arc::new(IrohProtocolShared {
                connections: StdMutex::new(Vec::new()),
                shutdown_tx,
            }),
        }
    }

    pub fn alpn() -> &'static [u8] {
        RAFT_IROH_ALPN
    }

    pub fn service(&self) -> &AisleRaftService {
        &self.service
    }

    /// Close all currently tracked iroh Raft connections and stop serving new streams on them.
    /// Idempotent; called automatically by `AisleNode::stop` for `start_iroh` nodes and by
    /// `ProtocolHandler::shutdown` on Router shutdown.
    pub fn close_connections(&self) {
        self.shared.close_all();
    }
}

impl ProtocolHandler for IrohRaftProtocol {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        if conn.alpn() != RAFT_IROH_ALPN {
            conn.close(1u32.into(), b"unexpected alpn");
            return Ok(());
        }
        let remote_id = conn.remote_id();
        if let Some(m) = &self.membership {
            if !m.is_member(remote_id) {
                conn.close(2u32.into(), b"peer is not in cluster membership");
                return Ok(());
            }
        }
        if *self.shared.shutdown_tx.borrow() {
            conn.close(0u32.into(), b"node shutting down");
            return Ok(());
        }

        let stable_id = conn.stable_id();
        {
            let mut guard = self.shared.connections.lock().unwrap_or_else(|p| p.into_inner());
            guard.retain(|c| c.close_reason().is_none());
            guard.push(conn.clone());
        }

        struct ConnUnlink {
            shared: Arc<IrohProtocolShared>,
            stable_id: usize,
        }
        impl Drop for ConnUnlink {
            fn drop(&mut self) {
                let mut guard = self.shared.connections.lock().unwrap_or_else(|p| p.into_inner());
                guard.retain(|c| c.stable_id() != self.stable_id);
            }
        }
        let _unlink = ConnUnlink { shared: self.shared.clone(), stable_id };

        let incoming = aisle_net::duplex_incoming(conn.clone())
            .map(|item| item.map(RaftIrohStream::from_duplex));

        let tonic_svc = proto::aisle_raft_transport_server::AisleRaftTransportServer::new(
            self.service.clone(),
        )
        .max_decoding_message_size(128 * 1024 * 1024)
        .max_encoding_message_size(128 * 1024 * 1024);

        let mut shutdown_rx = self.shared.shutdown_tx.subscribe();
        let conn_closed = conn.closed();
        let shutdown_signal = async move {
            tokio::select! {
                _ = conn_closed => {}
                _ = async {
                    while !*shutdown_rx.borrow() {
                        if shutdown_rx.changed().await.is_err() {
                            break;
                        }
                    }
                } => {}
            }
        };

        if let Err(e) = Server::builder()
            .add_service(tonic_svc)
            .serve_with_incoming_shutdown(incoming, shutdown_signal)
            .await
        {
            // Connection closed / shutdown is expected; log at debug level for diagnostics.
            tracing::debug!(peer = %remote_id, error = %e, "iroh raft gRPC server exited");
        }
        Ok(())
    }

    async fn shutdown(&self) {
        self.close_connections();
    }
}

/// Options for [`AisleNode::start_iroh_with_options`].
#[derive(Default, Clone)]
pub struct IrohNodeOptions {
    /// Custom iroh duplex connector (e.g. with a custom `IrohAddrResolver`). Defaults to an
    /// `IrohDuplexConnector` on the passed `endpoint`.
    pub connector: Option<Arc<IrohDuplexConnector>>,
    /// Custom channel factory overriding the default `DuplexStreamConnectorChannelFactory`.
    pub channel_factory: Option<Arc<dyn RaftChannelFactory>>,
    /// Optional `aisle-net` `Membership` filter applied at connection accept time.
    pub membership: Option<Arc<Membership>>,
}

/// Result of starting an iroh-mode `AisleNode`: the running node plus the `IrohRaftProtocol`
/// handler that MUST be registered on the node's iroh `Router` for ALPN `b"aisle/raft/1"`.
///
/// `Deref` to `AisleNode` allows direct access to `.db`, `.raft`, `.node`, `.node_id`, etc.
pub struct IrohRaftNodeHandle {
    pub node: AisleNode,
    pub protocol: IrohRaftProtocol,
}

impl std::ops::Deref for IrohRaftNodeHandle {
    type Target = AisleNode;

    fn deref(&self) -> &Self::Target {
        &self.node
    }
}

impl std::fmt::Debug for IrohRaftNodeHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohRaftNodeHandle")
            .field("node", &self.node)
            .finish()
    }
}

impl IrohRaftNodeHandle {
    /// A clone of the protocol handler to pass to `RouterBuilder::accept(RAFT_IROH_ALPN, ...)`.
    pub fn protocol_handler(&self) -> IrohRaftProtocol {
        self.protocol.clone()
    }

    /// Convenience accessor for the Raft membership node descriptor (`node.node`).
    pub fn raft_node(&self) -> &RaftNode {
        &self.node.node
    }

    /// Gracefully stop Raft, WAL writer, session reaper and active iroh Raft connections.
    pub async fn stop(self) {
        self.node.stop().await
    }
}

impl AisleNode {
    /// Start an `AisleNode` whose Raft transport runs entirely over iroh bi-streams on
    /// `b"aisle/raft/1"` (no TCP listener is bound).
    ///
    /// - `node.addr` is `endpoint.id()` in lowercase hex (64 chars); `RaftNode.endpoint_pubkey`
    ///   is `*endpoint.id().as_bytes()` (`config.endpoint_pubkey` and `config.bind_addr` are
    ///   ignored for address/identity purposes).
    /// - Outbound Raft channels dial via `IrohDuplexConnector` on `endpoint`.
    /// - Authentication is `StrictPeerAuthenticator` + `ExtensionPeerIdentity` backed by TLS
    ///   `conn.remote_id()` inserted via `RaftIrohStream` `Connected`.
    ///
    /// Returns `IrohRaftNodeHandle { node, protocol }`; the caller MUST register `protocol`
    /// on an `iroh::protocol::Router` (`Router::builder(endpoint).accept(RAFT_IROH_ALPN, handle.protocol.clone()).spawn()`).
    pub async fn start_iroh(
        config: AisleNodeConfig,
        endpoint: iroh::Endpoint,
    ) -> Result<IrohRaftNodeHandle, RaftHostError> {
        Self::start_iroh_with_options(config, endpoint, IrohNodeOptions::default()).await
    }

    pub async fn start_iroh_with_options(
        config: AisleNodeConfig,
        endpoint: iroh::Endpoint,
        options: IrohNodeOptions,
    ) -> Result<IrohRaftNodeHandle, RaftHostError> {
        let endpoint_pubkey: [u8; 32] = *endpoint.id().as_bytes();
        let addr_hex = endpoint_id_hex(&endpoint.id());
        let node = RaftNode::new(endpoint_pubkey, addr_hex);

        let connector = options
            .connector
            .clone()
            .unwrap_or_else(|| Arc::new(IrohDuplexConnector::new(endpoint.clone())));
        let channel_factory: Arc<dyn RaftChannelFactory> = match options.channel_factory.clone() {
            Some(cf) => cf,
            None => Arc::new(DuplexStreamConnectorChannelFactory::new(connector)),
        };

        let core = open_raft_core(
            &config,
            node.clone(),
            channel_factory,
            Arc::new(StrictPeerAuthenticator),
            Arc::new(ExtensionPeerIdentity),
        )
        .await?;

        let protocol = match options.membership.clone() {
            Some(m) => IrohRaftProtocol::with_membership(core.service.clone(), m),
            None => IrohRaftProtocol::new(core.service.clone()),
        };

        // No TCP listener and no TCP tonic server task; Raft RPCs arrive via IrohRaftProtocol on Router.
        let (stop_tx, _) = tokio::sync::watch::channel(false);
        let handle = AisleNode {
            node_id: config.node_id,
            group_id: config.group_id,
            node,
            raft: core.raft,
            db: core.db,
            data_dir: config.data_dir,
            service: core.service,
            server_shutdown: stop_tx,
            server_task: None,
            wal_shutdown: core.wal_shutdown,
            iroh_protocol: Some(protocol.clone()),
        };
        Ok(IrohRaftNodeHandle { node: handle, protocol })
    }

    /// Start a Raft voter that registers into a **shared** `AisleRaftService` (so
    /// multiple local groups are served by ONE `IrohRaftProtocol` on `aisle/raft/1`)
    /// without binding any TCP listener. `AisleNode::stop` only unregisters this
    /// node's own `group_id` from `shared_service`.
    pub async fn start_iroh_with_shared_service(
        config: AisleNodeConfig,
        endpoint: iroh::Endpoint,
        shared_service: crate::network::AisleRaftService,
        options: IrohNodeOptions,
    ) -> Result<AisleNode, RaftHostError> {
        let endpoint_pubkey: [u8; 32] = *endpoint.id().as_bytes();
        let node = RaftNode::new(endpoint_pubkey, endpoint_id_hex(&endpoint.id()));
        let connector = options
            .connector
            .clone()
            .unwrap_or_else(|| Arc::new(IrohDuplexConnector::new(endpoint.clone())));
        let channel_factory: Arc<dyn crate::network::RaftChannelFactory> = match options.channel_factory.clone() {
            Some(cf) => cf,
            None => Arc::new(DuplexStreamConnectorChannelFactory::new(connector)),
        };
        let core = open_raft_core(
            &config,
            node.clone(),
            channel_factory,
            Arc::new(StrictPeerAuthenticator),
            Arc::new(ExtensionPeerIdentity),
        )
        .await?;

        shared_service
            .register_group(
                config.group_id,
                core.raft.clone(),
                config.node_id,
                endpoint_pubkey,
                config.data_dir.join("snapshot_inbox"),
                Some(core.db.forward_handler()),
            )
            .await;

        let (stop_tx, _) = tokio::sync::watch::channel(false);
        Ok(AisleNode {
            node_id: config.node_id,
            group_id: config.group_id,
            node,
            raft: core.raft,
            db: core.db,
            data_dir: config.data_dir,
            service: shared_service,
            server_shutdown: stop_tx,
            server_task: None,
            wal_shutdown: core.wal_shutdown,
            iroh_protocol: None,
        })
    }
}
