//! Hop-by-hop generic byte-stream relay and client `connect(target, alpn)`.
//!
//! Wire protocol: standard gRPC bidirectional streaming (`aisle.net.v1.NetTunnel`,
//! `proto/net.proto`) carried on the fixed `aisle/net/1` ALPN. Relays never parse
//! the inner protocol (gRPC/HTTP2, RESP, ...).
//!
//! Trust model (ADR 0007):
//! - Only member links reach the relay: `after_handshake` already rejected
//!   non-members and `RelayService` re-checks the TLS remote id against the local
//!   membership table (defense in depth for tests and direct server use).
//! - The first hop fills `origin` from the TLS `remote_id` when it is empty. Later
//!   hops accept a non-empty `origin` from an admitted member upstream, while the
//!   actual `previous_hop` is always the TLS-authenticated neighbour, never a
//!   value from the wire.
//! - There is no intermediate path list and no `seen` set: the header carries only
//!   the final target, the requested ALPN, the origin member, and a remaining-hop
//!   budget decremented at each hop. Loops terminate when the budget hits zero.
//! - Direct business ALPN connections derive their metadata from TLS alone; only
//!   relayed streams get `origin`/`previous_hop` set.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};

use iroh::endpoint::{Connection, RecvStream, SendStream};
use iroh::{Endpoint, EndpointAddr, EndpointId, PublicKey, RelayMode};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio_stream::wrappers::UnboundedReceiverStream;
use tonic::{Request, Status, Streaming};

use crate::alpn;
use crate::babel::BabelRouteTable;
use crate::duplex::{ConnectInfo, grpc_channel};
use crate::membership::Membership;
use crate::net_proto::net_tunnel_client::NetTunnelClient;
use crate::net_proto::net_tunnel_server::{NetTunnel, NetTunnelServer};
use crate::net_proto::{
    BabelEnvelope, IpPacket, RelayClose, RelayData, RelayFrame, RelayHeader, relay_frame::Frame,
};
use crate::routing::{DirectOrRouted, RouteResolver, resolve_target};

/// Default remaining-hop budget for a relayed stream.
pub const DEFAULT_MAX_HOPS: u32 = 16;

/// Outbound frame sink for one direction of a relayed stream.
pub type FrameSender = UnboundedSender<RelayFrame>;
/// Inbound frame source for one direction of a relayed stream. Errors surface as
/// gRPC status values from the peer or the local transport.
pub type FrameReceiver = UnboundedReceiver<Result<RelayFrame, Status>>;

/// A pair of frame channels forming one bidirectional relay conversation.
pub struct FrameDuplex {
    pub tx: FrameSender,
    pub rx: FrameReceiver,
}

/// Bidirectional frame channels for `NetTunnel.Babel` (used by Babel driver).
#[derive(Debug)]
pub struct BabelFramesDuplex {
    pub tx: tokio::sync::mpsc::UnboundedSender<BabelEnvelope>,
    pub rx: tokio::sync::mpsc::UnboundedReceiver<Result<BabelEnvelope, Status>>,
}

/// Outbound sink for one `NetTunnel.Packet` stream: every `IpPacket` sent here
/// is written to the peer on that stream.
pub type PacketSender = UnboundedSender<IpPacket>;
/// Inbound source for one `NetTunnel.Packet` stream. Errors surface as gRPC
/// status values from the peer or the local transport.
pub type PacketReceiver = UnboundedReceiver<Result<IpPacket, Status>>;

/// Bidirectional packet channels for `NetTunnel.Packet` on `aisle/net/1`.
///
/// The peer on the far end is always the TLS-authenticated member that the
/// stream was dialled to or accepted from; no identity travels in the frames.
#[derive(Debug)]
pub struct PacketDuplex {
    pub tx: PacketSender,
    pub rx: PacketReceiver,
}

/// Injected per-packet decision handler for the `NetTunnel.Packet` server.
///
/// `aisled` implements this to run [`crate::routing::forward_ipv6_to`] with its
/// Babel route table and membership: it may forward the packet onward (via its
/// own `NetTransport::open_packet`), deliver it to a local app tunnel, or drop
/// and count it. `reply` writes packets back to `upstream` on the *same*
/// stream (for example a packet delivered locally whose answer is addressed
/// back to that member). Implementations must not block: the pump awaits no
/// reply and runs on the connection's task.
pub trait PacketHandler: Send + Sync + 'static {
    fn handle_packet(&self, upstream: EndpointId, packet: Vec<u8>, reply: &PacketSender);
}

/// Object-safe tokio byte stream.
pub trait ByteStream: AsyncRead + AsyncWrite + Unpin + Send + 'static {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + 'static> ByteStream for T {}
/// Boxed byte stream handed to applications (tonic connector, RESP, ...).
pub type BoxByteStream = Box<dyn ByteStream>;

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Injected transport that opens iroh connections to peers.
///
/// Production implementation: [`IrohNetTransport`]. Tests can substitute an
/// in-memory implementation to simulate a topology without sockets.
pub trait NetTransport: Send + Sync + 'static {
    /// Open a `NetTunnel.Relay` gRPC bidi stream to `peer` using `alpn`.
    fn open_frames(
        &self,
        peer: EndpointId,
        alpn: Vec<u8>,
    ) -> BoxFuture<'static, io::Result<FrameDuplex>>;

    /// Open one raw iroh bidirectional stream to `peer` on `alpn` (direct path).
    fn open_bytes(
        &self,
        peer: EndpointId,
        alpn: Vec<u8>,
    ) -> BoxFuture<'static, io::Result<BoxByteStream>>;

    /// Open a `NetTunnel.Babel` gRPC bidi stream to `peer` on `alpn` (default NET ALPN).
    /// Default implementation is unsupported so custom non-gRPC test transports
    /// can opt out without boilerplate.
    fn open_babel(
        &self,
        _peer: EndpointId,
        _alpn: Vec<u8>,
    ) -> BoxFuture<'static, io::Result<BabelFramesDuplex>> {
        Box::pin(async move {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "transport does not support Babel gRPC streams",
            ))
        })
    }

    /// Open a `NetTunnel.Packet` gRPC bidi stream to `peer` on `alpn` (default
    /// NET ALPN). Default implementation is unsupported so non-gRPC test
    /// transports can opt out without boilerplate.
    fn open_packet(
        &self,
        _peer: EndpointId,
        _alpn: Vec<u8>,
    ) -> BoxFuture<'static, io::Result<PacketDuplex>> {
        Box::pin(async move {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "transport does not support L3 packet gRPC streams",
            ))
        })
    }
}

/// Injected local delivery for a stream whose final target is this node.
///
/// The implementation must hand `info` (authenticated upstream, origin, previous
/// hop) to the local protocol handler so its `ConnectInfo` reflects the relayed
/// path. For gRPC, it serves the local tonic service on a stream that reports
/// `info` through tonic's `Connected` trait.
pub trait LocalDialer: Send + Sync + 'static {
    fn dial_local(
        &self,
        alpn: Vec<u8>,
        info: ConnectInfo,
    ) -> BoxFuture<'static, io::Result<BoxByteStream>>;
}

/// Hop-by-hop relay service implementing the generated `NetTunnel` gRPC server.
#[derive(Clone)]
pub struct RelayService {
    local: EndpointId,
    membership: Arc<Membership>,
    resolver: Arc<dyn RouteResolver>,
    transport: Arc<dyn NetTransport>,
    local_dialer: Arc<dyn LocalDialer>,
    max_hops: u32,
    babel: Option<Arc<BabelRouteTable>>,
    packet_handler: Option<Arc<dyn PacketHandler>>,
}

impl std::fmt::Debug for RelayService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayService")
            .field("local", &self.local)
            .field("max_hops", &self.max_hops)
            .finish()
    }
}

impl RelayService {
    pub fn new(
        local: EndpointId,
        membership: Arc<Membership>,
        resolver: Arc<dyn RouteResolver>,
        transport: Arc<dyn NetTransport>,
        local_dialer: Arc<dyn LocalDialer>,
    ) -> Self {
        Self {
            local,
            membership,
            resolver,
            transport,
            local_dialer,
            max_hops: DEFAULT_MAX_HOPS,
            babel: None,
            packet_handler: None,
        }
    }

    /// Attach the injected L3 packet handler serving `NetTunnel.Packet`.
    pub fn with_packet_handler(mut self, handler: Arc<dyn PacketHandler>) -> Self {
        self.packet_handler = Some(handler);
        self
    }

    /// Attach a `BabelRouteTable` so `NetTunnel.Babel` on `aisle/net/1` drives
    /// Babel route exchange with authenticated member neighbours.
    pub fn with_babel(mut self, babel: Arc<BabelRouteTable>) -> Self {
        self.babel = Some(babel);
        self
    }

    /// Override the default remaining-hop budget.
    pub fn with_max_hops(mut self, max_hops: u32) -> Self {
        self.max_hops = max_hops.max(1);
        self
    }

    pub fn local(&self) -> EndpointId {
        self.local
    }

    /// A tonic `Server` service for registering this relay on the NET ALPN.
    pub fn into_server(self) -> NetTunnelServer<Self> {
        NetTunnelServer::new(self)
    }

    /// Validate and normalise an incoming relay header.
    ///
    /// Returns `(target, origin, remaining_hops, alpn)`.
    fn parse_header(
        &self,
        header: &RelayHeader,
        upstream: EndpointId,
    ) -> Result<(EndpointId, EndpointId, u32, Vec<u8>), Status> {
        let target = PublicKey::from_bytes(
            &header
                .target_endpoint_id
                .as_slice()
                .try_into()
                .map_err(|_| Status::invalid_argument("target endpoint id must be 32 bytes"))?,
        )
        .map_err(|_| Status::invalid_argument("invalid target endpoint id"))?;
        if header.alpn.is_empty() {
            return Err(Status::invalid_argument("relay header ALPN is empty"));
        }
        if header.remaining_hops == 0 {
            return Err(Status::resource_exhausted("relay hop budget exhausted"));
        }
        let origin = if header.origin_endpoint_id.is_empty() {
            // First hop: the authenticated member that opened this relay stream is
            // the origin. A peer can never claim to be someone else here.
            upstream
        } else {
            PublicKey::from_bytes(
                header
                    .origin_endpoint_id
                    .as_slice()
                    .try_into()
                    .map_err(|_| Status::invalid_argument("origin endpoint id must be 32 bytes"))?,
            )
            .map_err(|_| Status::invalid_argument("invalid origin endpoint id"))?
        };
        Ok((target, origin, header.remaining_hops, header.alpn.clone()))
    }
}

#[tonic::async_trait]
impl NetTunnel for RelayService {
    type RelayStream = UnboundedReceiverStream<Result<RelayFrame, Status>>;
    type BabelStream =
        std::pin::Pin<Box<dyn tokio_stream::Stream<Item = Result<BabelEnvelope, Status>> + Send>>;
    type PacketStream =
        std::pin::Pin<Box<dyn tokio_stream::Stream<Item = Result<IpPacket, Status>> + Send>>;

    async fn packet(
        &self,
        request: Request<Streaming<IpPacket>>,
    ) -> Result<tonic::Response<Self::PacketStream>, Status> {
        let info = request
            .extensions()
            .get::<ConnectInfo>()
            .ok_or_else(|| Status::unauthenticated("packet stream missing ConnectInfo"))?
            .clone();
        let upstream = info.peer_endpoint_id;
        if !self.membership.is_member(upstream) {
            return Err(Status::permission_denied(
                "packet upstream is not a member of this network",
            ));
        }
        let Some(handler) = self.packet_handler.clone() else {
            return Err(Status::unavailable(
                "L3 packet forwarding is not enabled on this node",
            ));
        };
        let (reply_tx, reply_rx) = tokio::sync::mpsc::unbounded_channel::<IpPacket>();
        tokio::spawn(pump_packet(handler, upstream, request.into_inner(), reply_tx));
        // Wrap the plain `IpPacket` sink as a tonic result stream.
        let stream = futures_util::stream::unfold(reply_rx, |mut rx| async move {
            rx.recv().await.map(|pkt| (Ok(pkt), rx))
        });
        Ok(tonic::Response::new(Box::pin(stream)))
    }

    async fn babel(
        &self,
        request: Request<Streaming<BabelEnvelope>>,
    ) -> Result<tonic::Response<Self::BabelStream>, Status> {
        let info = request
            .extensions()
            .get::<ConnectInfo>()
            .ok_or_else(|| Status::unauthenticated("Babel stream missing ConnectInfo"))?
            .clone();
        let upstream = info.peer_endpoint_id;
        if !self.membership.is_member(upstream) {
            return Err(Status::permission_denied(
                "Babel upstream is not a member of this network",
            ));
        }
        let Some(babel) = &self.babel else {
            return Err(Status::unavailable(
                "Babel routing is not enabled on this node",
            ));
        };
        let sub = babel
            .open_neighbor_stream(upstream)
            .await
            .map_err(|e| Status::permission_denied(format!("Babel neighbour rejected: {e}")))?;
        let (out_tx, out_rx) =
            tokio::sync::mpsc::unbounded_channel::<Result<BabelEnvelope, Status>>();
        let table = babel.clone();
        tokio::spawn(pump_babel(
            sub,
            upstream,
            table,
            request.into_inner(),
            out_tx,
        ));
        let stream = UnboundedReceiverStream::new(out_rx);
        Ok(tonic::Response::new(Box::pin(stream)))
    }

    async fn relay(
        &self,
        request: Request<Streaming<RelayFrame>>,
    ) -> Result<tonic::Response<Self::RelayStream>, Status> {
        let info = request
            .extensions()
            .get::<ConnectInfo>()
            .ok_or_else(|| Status::unauthenticated("relay stream missing ConnectInfo"))?
            .clone();
        let upstream = info.peer_endpoint_id;
        if !self.membership.is_member(upstream) {
            return Err(Status::permission_denied(
                "relay upstream is not a member of this network",
            ));
        }

        let mut upstream_stream = request.into_inner();
        let first = upstream_stream
            .message()
            .await?
            .ok_or_else(|| Status::invalid_argument("relay stream ended before header"))?;
        let Some(Frame::Header(header)) = first.frame else {
            return Err(Status::invalid_argument(
                "first relay frame must be a RelayHeader",
            ));
        };
        let (target, origin, remaining_hops, requested_alpn) =
            self.parse_header(&header, upstream)?;
        if remaining_hops > self.max_hops {
            return Err(Status::invalid_argument(
                "remaining_hops exceeds local maximum",
            ));
        }

        let (upstream_tx, upstream_rx) = unbounded_channel::<Result<RelayFrame, Status>>();

        if target == self.local {
            let local_info = ConnectInfo::relayed_with_parameters(
                upstream,
                origin,
                upstream,
                header.parameters.clone(),
            );
            let local = self
                .local_dialer
                .dial_local(requested_alpn, local_info)
                .await
                .map_err(|e| Status::unavailable(format!("local service unavailable: {e}")))?;
            tokio::spawn(pump_local(upstream_stream, upstream_tx, local));
            return Ok(tonic::Response::new(UnboundedReceiverStream::new(
                upstream_rx,
            )));
        }

        // Forward to the next hop selected by the injected route table.
        let next_hop = match resolve_target(self.resolver.as_ref(), self.local, target) {
            DirectOrRouted::Unreachable => {
                return Err(Status::unavailable("no route to target"));
            }
            DirectOrRouted::Direct => target,
            DirectOrRouted::Routed(hop) => hop.neighbor,
        };
        if remaining_hops <= 1 {
            return Err(Status::resource_exhausted(
                "remaining hop budget exhausted before reaching target",
            ));
        }
        let downstream = self
            .transport
            .open_frames(next_hop, alpn::NET.to_vec())
            .await
            .map_err(|e| Status::unavailable(format!("next hop unreachable: {e}")))?;

        // next hop: final target unchanged, ALPN unchanged, origin unchanged (filled by the first hop), parameters unchanged, budget decremented by one.
        let next_header = RelayHeader {
            target_endpoint_id: target.as_bytes().to_vec(),
            remaining_hops: remaining_hops - 1,
            alpn: requested_alpn,
            origin_endpoint_id: origin.as_bytes().to_vec(),
            parameters: header.parameters.clone(),
        };
        downstream
            .tx
            .send(RelayFrame {
                frame: Some(Frame::Header(next_header)),
            })
            .map_err(|_| Status::unavailable("next hop relay stream closed"))?;

        tokio::spawn(pump_forward(upstream_stream, upstream_tx, downstream));
        Ok(tonic::Response::new(UnboundedReceiverStream::new(
            upstream_rx,
        )))
    }
}

/// Read inbound `NetTunnel.Packet` frames and hand each raw IPv6 packet to the
/// injected handler, which decides forwarding/delivery/drop. The `reply` sink
/// is passed so the handler can write packets back to `upstream`.
async fn pump_packet(
    handler: Arc<dyn PacketHandler>,
    upstream: EndpointId,
    mut inbound: Streaming<IpPacket>,
    reply_tx: tokio::sync::mpsc::UnboundedSender<IpPacket>,
) {
    loop {
        match inbound.message().await {
            Ok(Some(pkt)) => {
                handler.handle_packet(upstream, pkt.packet, &reply_tx);
            }
            Ok(None) => break,
            Err(_) => break,
        }
    }
}

/// Pump Babel datagrams between one neighbour's gRPC bidi stream and its
/// subscription on the local Babel engine. On stream end (or error), the
/// subscription is closed, removing the neighbour interface when its last
/// stream closes.
async fn pump_babel(
    mut sub: crate::babel::NeighborSubscription,
    upstream: EndpointId,
    table: Arc<BabelRouteTable>,
    mut inbound: Streaming<BabelEnvelope>,
    out_tx: tokio::sync::mpsc::UnboundedSender<Result<BabelEnvelope, Status>>,
) {
    loop {
        tokio::select! {
            biased;
            outgoing = sub.recv() => {
                match outgoing {
                    Some(env) => {
                        if out_tx.send(Ok(env)).is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            incoming = inbound.message() => {
                match incoming {
                    Ok(Some(env)) => {
                        if table.receive_bytes(upstream, &env.packet, 0).await.is_err() {
                            // Member-sent malformed datagrams are ignored (non-members
                            // were rejected before this task was spawned).
                        }
                    }
                    Ok(None) | Err(_) => break,
                }
            }
        }
    }
    drop(out_tx);
    drop(sub);
}

/// Forward frames between an upstream gRPC stream and a downstream frame duplex.
/// Payloads are opaque; relays never parse the inner protocol.
async fn pump_forward(
    mut upstream: Streaming<RelayFrame>,
    upstream_tx: UnboundedSender<Result<RelayFrame, Status>>,
    downstream: FrameDuplex,
) {
    let mut down_tx = Some(downstream.tx);
    let mut down_rx = downstream.rx;
    let mut up_open = true;
    let mut down_open = true;
    let upstream_tx = Some(upstream_tx);
    while up_open || down_open {
        tokio::select! {
            biased;
            msg = upstream.message(), if up_open => {
                match msg {
                    Ok(Some(frame)) => match frame.frame {
                        Some(Frame::Data(_)) | Some(Frame::Close(_)) => {
                            if let Some(tx) = &down_tx {
                                if tx.send(frame).is_err() {
                                    up_open = false;
                                }
                            }
                        }
                        Some(Frame::Header(_)) => {
                            if let Some(tx) = &upstream_tx {
                                let _ = tx.send(Err(Status::invalid_argument("duplicate relay header")));
                            }
                            up_open = false;
                            down_open = false;
                        }
                        None => {}
                    },
                    Ok(None) => {
                        // Upstream finished sending: half-close downstream.
                        down_tx = None;
                        up_open = false;
                    }
                    Err(status) => {
                        if let Some(tx) = &upstream_tx {
                            let _ = tx.send(Err(status));
                        }
                        up_open = false;
                        down_open = false;
                    }
                }
            }
            item = down_rx.recv(), if down_open => {
                match item {
                    Some(Ok(RelayFrame { frame: Some(Frame::Data(data)) })) => {
                        if let Some(tx) = &upstream_tx {
                            let _ = tx.send(Ok(RelayFrame { frame: Some(Frame::Data(data)) }));
                        }
                    }
                    Some(Ok(RelayFrame { frame: Some(Frame::Close(close)) })) => {
                        if let Some(tx) = &upstream_tx {
                            let _ = tx.send(Ok(RelayFrame { frame: Some(Frame::Close(close)) }));
                        }
                    }
                    Some(Ok(_)) => {}
                    Some(Err(status)) => {
                        if let Some(tx) = &upstream_tx {
                            let _ = tx.send(Err(status));
                        }
                        down_open = false;
                        up_open = false;
                    }
                    None => down_open = false,
                }
            }
        }
    }
}

/// Deliver a tunnelled stream to a local protocol handler at the final target.
async fn pump_local(
    mut upstream: Streaming<RelayFrame>,
    upstream_tx: UnboundedSender<Result<RelayFrame, Status>>,
    local: BoxByteStream,
) {
    let (mut reader, mut writer) = tokio::io::split(local);
    let up_to_local = async move {
        loop {
            match upstream.message().await {
                Ok(Some(RelayFrame {
                    frame: Some(Frame::Data(data)),
                })) => {
                    if writer.write_all(&data.payload).await.is_err() {
                        break;
                    }
                }
                Ok(Some(RelayFrame {
                    frame: Some(Frame::Close(_)),
                })) => break,
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(_) => break,
            }
        }
        let _ = writer.shutdown().await;
    };
    let local_to_up = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    let frame = RelayFrame {
                        frame: Some(Frame::Data(RelayData {
                            payload: buf[..n].to_vec(),
                        })),
                    };
                    if upstream_tx.send(Ok(frame)).is_err() {
                        return;
                    }
                }
                Err(e) => {
                    let _ = upstream_tx.send(Err(Status::unavailable(format!(
                        "local target stream failed: {e}"
                    ))));
                    return;
                }
            }
        }
        let _ = upstream_tx.send(Ok(RelayFrame {
            frame: Some(Frame::Close(RelayClose {
                reason: "eof".into(),
            })),
        }));
    };
    tokio::join!(up_to_local, local_to_up);
}

/// Byte stream view of a relayed tunnel (client side).
pub struct RelayByteStream {
    tx: FrameSender,
    rx: FrameReceiver,
    buf: Vec<u8>,
    eof: bool,
}

impl RelayByteStream {
    pub fn new(tx: FrameSender, rx: FrameReceiver) -> Self {
        Self {
            tx,
            rx,
            buf: Vec::new(),
            eof: false,
        }
    }
}

impl std::fmt::Debug for RelayByteStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayByteStream")
            .field("buffered", &self.buf.len())
            .field("eof", &self.eof)
            .finish()
    }
}

impl AsyncRead for RelayByteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.buf.is_empty() {
                let n = self.buf.len().min(buf.remaining());
                buf.put_slice(&self.buf[..n]);
                self.buf.drain(..n);
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(status))) => {
                    self.eof = true;
                    return Poll::Ready(Err(io::Error::other(format!(
                        "relay stream error: {status}"
                    ))));
                }
                Poll::Ready(Some(Ok(frame))) => match frame.frame {
                    Some(Frame::Data(data)) => self.buf.extend_from_slice(&data.payload),
                    Some(Frame::Close(_)) => {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    Some(Frame::Header(_)) | None => {}
                },
            }
        }
    }
}

impl AsyncWrite for RelayByteStream {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let frame = RelayFrame {
            frame: Some(Frame::Data(RelayData {
                payload: buf.to_vec(),
            })),
        };
        match self.tx.send(frame) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(_) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "relay stream closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.tx.send(RelayFrame {
            frame: Some(Frame::Close(RelayClose {
                reason: "eof".into(),
            })),
        });
        Poll::Ready(Ok(()))
    }
}

/// Unified target-addressed connect: direct when a direct route exists, else a
/// hop-by-hop relayed byte stream via the injected route table and transport.
///
/// The caller only names the final `target` and the `alpn`; no intermediate node
/// list is ever constructed here.
/// Explicitly dial through the `aisle/net/1` `NetTunnel.Relay` tunnel (even when
/// a direct route exists). Useful for member edge gateways whose local business
/// listeners are not exposed as raw iroh ALPN handlers: the target's `RelayService`
/// hands the requested business ALPN to its local `LocalDialer` instead.
pub async fn connect_tunneled(
    local: EndpointId,
    target: EndpointId,
    requested_alpn: &[u8],
    resolver: &dyn RouteResolver,
    transport: &dyn NetTransport,
    max_hops: u32,
) -> io::Result<BoxByteStream> {
    if target == local {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "cannot tunnel to self"));
    }
    if requested_alpn.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "ALPN must not be empty"));
    }
    let neighbor = match resolve_target(resolver, local, target) {
        DirectOrRouted::Unreachable => {
            return Err(io::Error::new(io::ErrorKind::HostUnreachable, "no route to target"));
        }
        DirectOrRouted::Direct => target,
        DirectOrRouted::Routed(hop) => hop.neighbor,
    };
    let frames = transport.open_frames(neighbor, alpn::NET.to_vec()).await?;
    let header = RelayHeader {
        target_endpoint_id: target.as_bytes().to_vec(),
        remaining_hops: max_hops.max(1),
        alpn: requested_alpn.to_vec(),
        origin_endpoint_id: Vec::new(),
        parameters: Vec::new(),
    };
    frames
        .tx
        .send(RelayFrame { frame: Some(Frame::Header(header)) })
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "relay tunnel closed"))?;
    Ok(Box::new(RelayByteStream::new(frames.tx, frames.rx)))
}

/// `connect_tunneled` with opaque application parameters forwarded to the final
/// target's `LocalDialer` (e.g. the target TCP port for `aisle/net/stream/1`).
pub async fn connect_tunneled_with_parameters(
    local: EndpointId,
    target: EndpointId,
    requested_alpn: &[u8],
    parameters: Vec<u8>,
    resolver: &dyn RouteResolver,
    transport: &dyn NetTransport,
    max_hops: u32,
) -> io::Result<BoxByteStream> {
    if target == local {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "cannot tunnel to self"));
    }
    if requested_alpn.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "ALPN must not be empty"));
    }
    let neighbor = match resolve_target(resolver, local, target) {
        DirectOrRouted::Unreachable => {
            return Err(io::Error::new(io::ErrorKind::HostUnreachable, "no route to target"));
        }
        DirectOrRouted::Direct => target,
        DirectOrRouted::Routed(hop) => hop.neighbor,
    };
    let frames = transport.open_frames(neighbor, alpn::NET.to_vec()).await?;
    let header = RelayHeader {
        target_endpoint_id: target.as_bytes().to_vec(),
        remaining_hops: max_hops.max(1),
        alpn: requested_alpn.to_vec(),
        origin_endpoint_id: Vec::new(),
        parameters,
    };
    frames
        .tx
        .send(RelayFrame { frame: Some(Frame::Header(header)) })
        .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "relay tunnel closed"))?;
    Ok(Box::new(RelayByteStream::new(frames.tx, frames.rx)))
}

pub async fn connect(
    local: EndpointId,
    target: EndpointId,
    requested_alpn: &[u8],
    resolver: &dyn RouteResolver,
    transport: &dyn NetTransport,
    max_hops: u32,
) -> io::Result<BoxByteStream> {
    if target == local {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "cannot connect to self through the relay path",
        ));
    }
    if requested_alpn.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ALPN must not be empty",
        ));
    }
    match resolve_target(resolver, local, target) {
        DirectOrRouted::Unreachable => Err(io::Error::new(
            io::ErrorKind::HostUnreachable,
            "no route to target",
        )),
        DirectOrRouted::Direct => transport.open_bytes(target, requested_alpn.to_vec()).await,
        DirectOrRouted::Routed(hop) => {
            let max_hops = max_hops.max(1);
            let frames = transport
                .open_frames(hop.neighbor, alpn::NET.to_vec())
                .await?;
            let header = RelayHeader {
                target_endpoint_id: target.as_bytes().to_vec(),
                remaining_hops: max_hops,
                alpn: requested_alpn.to_vec(),
                // Empty: the first receiving hop stamps the authenticated origin.
                origin_endpoint_id: Vec::new(),
                parameters: Vec::new(),
            };
            frames
                .tx
                .send(RelayFrame {
                    frame: Some(Frame::Header(header)),
                })
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "relay stream closed"))?;
            Ok(Box::new(RelayByteStream::new(frames.tx, frames.rx)))
        }
    }
}

/// Production transport over real iroh endpoints.
///
/// The endpoint's peer directory comes from `EndpointAddr` values handed in by
/// the caller (out-of-band `EndpointTicket` / address lookup), never from a
/// relay header. A peer not present in the directory is still attempted with an
/// id-only address so iroh address lookup can resolve it if configured.
pub struct IrohNetTransport {
    endpoint: Endpoint,
    peers: RwLock<HashMap<EndpointId, EndpointAddr>>,
}

impl std::fmt::Debug for IrohNetTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IrohNetTransport")
            .field("local", &self.endpoint.id())
            .finish()
    }
}

impl IrohNetTransport {
    pub fn new(endpoint: Endpoint) -> Self {
        Self {
            endpoint,
            peers: RwLock::new(HashMap::new()),
        }
    }

    /// Remember a peer's addressing information for outgoing connections.
    pub fn add_peer(&self, addr: EndpointAddr) {
        self.peers
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(addr.id, addr);
    }
}

impl NetTransport for IrohNetTransport {
    fn open_frames(
        &self,
        peer: EndpointId,
        requested_alpn: Vec<u8>,
    ) -> BoxFuture<'static, io::Result<FrameDuplex>> {
        let endpoint = self.endpoint.clone();
        let peers = self
            .peers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&peer)
            .cloned();
        Box::pin(async move {
            let addr = peers.unwrap_or_else(|| EndpointAddr::new(peer));
            let conn = endpoint
                .connect(addr, &requested_alpn)
                .await
                .map_err(|e| io::Error::other(format!("connect to {peer} failed: {e}")))?;
            let channel = grpc_channel(conn.clone());
            let (req_tx, req_rx) = unbounded_channel::<RelayFrame>();
            let (resp_tx, resp_rx) = unbounded_channel::<Result<RelayFrame, Status>>();
            // Spawn the streaming call so the caller can send the header frame
            // before the server answers; awaiting the response first would
            // deadlock (server awaits the first request frame).
            tokio::spawn(async move {
                let mut client = NetTunnelClient::new(channel);
                match client.relay(UnboundedReceiverStream::new(req_rx)).await {
                    Ok(response) => {
                        let mut inbound = response.into_inner();
                        loop {
                            match inbound.message().await {
                                Ok(Some(frame)) => {
                                    if resp_tx.send(Ok(frame)).is_err() {
                                        break;
                                    }
                                }
                                Ok(None) => break,
                                Err(status) => {
                                    let _ = resp_tx.send(Err(status));
                                    break;
                                }
                            }
                        }
                    }
                    Err(status) => {
                        let _ = resp_tx.send(Err(status));
                    }
                }
                let _ = conn;
            });
            Ok(FrameDuplex {
                tx: req_tx,
                rx: resp_rx,
            })
        })
    }

    fn open_babel(
        &self,
        peer: EndpointId,
        requested_alpn: Vec<u8>,
    ) -> BoxFuture<'static, io::Result<BabelFramesDuplex>> {
        let endpoint = self.endpoint.clone();
        let peers = self
            .peers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&peer)
            .cloned();
        Box::pin(async move {
            let addr = peers.unwrap_or_else(|| EndpointAddr::new(peer));
            let conn = endpoint
                .connect(addr, &requested_alpn)
                .await
                .map_err(|e| io::Error::other(format!("connect to {peer} failed: {e}")))?;
            // iroh's TLS authenticates remote_id; make it explicit for the driver.
            if conn.remote_id() != peer {
                return Err(io::Error::other(
                    "TLS remote_id does not match dialled peer",
                ));
            }
            let channel = grpc_channel(conn);
            let (req_tx, req_rx) = unbounded_channel::<BabelEnvelope>();
            let (resp_tx, resp_rx) = unbounded_channel::<Result<BabelEnvelope, Status>>();
            tokio::spawn(async move {
                let mut client = NetTunnelClient::new(channel);
                match client.babel(UnboundedReceiverStream::new(req_rx)).await {
                    Ok(response) => {
                        let mut inbound = response.into_inner();
                        loop {
                            match inbound.message().await {
                                Ok(Some(frame)) => {
                                    if resp_tx.send(Ok(frame)).is_err() {
                                        break;
                                    }
                                }
                                Ok(None) => break,
                                Err(status) => {
                                    let _ = resp_tx.send(Err(status));
                                    break;
                                }
                            }
                        }
                    }
                    Err(status) => {
                        let _ = resp_tx.send(Err(status));
                    }
                }
            });
            Ok(BabelFramesDuplex {
                tx: req_tx,
                rx: resp_rx,
            })
        })
    }

    fn open_packet(
        &self,
        peer: EndpointId,
        requested_alpn: Vec<u8>,
    ) -> BoxFuture<'static, io::Result<PacketDuplex>> {
        let endpoint = self.endpoint.clone();
        let peers = self
            .peers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&peer)
            .cloned();
        Box::pin(async move {
            let addr = peers.unwrap_or_else(|| EndpointAddr::new(peer));
            let conn = endpoint
                .connect(addr, &requested_alpn)
                .await
                .map_err(|e| io::Error::other(format!("connect to {peer} failed: {e}")))?;
            if conn.remote_id() != peer {
                return Err(io::Error::other(
                    "TLS remote_id does not match dialled peer",
                ));
            }
            let channel = grpc_channel(conn);
            let (req_tx, req_rx) = unbounded_channel::<IpPacket>();
            let (resp_tx, resp_rx) = unbounded_channel::<Result<IpPacket, Status>>();
            tokio::spawn(async move {
                let mut client = NetTunnelClient::new(channel);
                match client.packet(UnboundedReceiverStream::new(req_rx)).await {
                    Ok(response) => {
                        let mut inbound = response.into_inner();
                        loop {
                            match inbound.message().await {
                                Ok(Some(pkt)) => {
                                    if resp_tx.send(Ok(pkt)).is_err() {
                                        break;
                                    }
                                }
                                Ok(None) => break,
                                Err(status) => {
                                    let _ = resp_tx.send(Err(status));
                                    break;
                                }
                            }
                        }
                    }
                    Err(status) => {
                        let _ = resp_tx.send(Err(status));
                    }
                }
            });
            Ok(PacketDuplex {
                tx: req_tx,
                rx: resp_rx,
            })
        })
    }

    fn open_bytes(
        &self,
        peer: EndpointId,
        requested_alpn: Vec<u8>,
    ) -> BoxFuture<'static, io::Result<BoxByteStream>> {
        let endpoint = self.endpoint.clone();
        let peers = self
            .peers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&peer)
            .cloned();
        Box::pin(async move {
            let addr = peers.unwrap_or_else(|| EndpointAddr::new(peer));
            let conn = endpoint
                .connect(addr, &requested_alpn)
                .await
                .map_err(|e| io::Error::other(format!("connect to {peer} failed: {e}")))?;
            let (send, recv) = conn
                .open_bi()
                .await
                .map_err(|e| io::Error::other(format!("open_bi to {peer} failed: {e}")))?;
            let stream = ClientDuplex::new(conn, send, recv);
            Ok(Box::new(stream) as BoxByteStream)
        })
    }
}

/// Client-side direct iroh stream that keeps its `Connection` alive until both
/// halves close.
#[derive(Debug)]
struct ClientDuplex {
    _conn: Connection,
    send: SendStream,
    recv: RecvStream,
}

impl ClientDuplex {
    fn new(conn: Connection, send: SendStream, recv: RecvStream) -> Self {
        Self {
            _conn: conn,
            send,
            recv,
        }
    }
}

impl AsyncRead for ClientDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl AsyncWrite for ClientDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let _ = self.get_mut().send.finish();
        Poll::Ready(Ok(()))
    }
}

/// Helper: register a `RelayService` on a `Router` under the NET ALPN and serve
/// it through `tonic` over `duplex_incoming`.
pub fn relay_protocol(service: RelayService) -> RelayProtocol {
    RelayProtocol { service }
}

/// `ProtocolHandler` adapter: for each accepted iroh connection, serve the
/// generated `NetTunnel` gRPC service with `serve_with_incoming`.
#[derive(Debug, Clone)]
pub struct RelayProtocol {
    service: RelayService,
}

impl iroh::protocol::ProtocolHandler for RelayProtocol {
    async fn accept(&self, conn: Connection) -> Result<(), iroh::protocol::AcceptError> {
        let incoming = crate::duplex::duplex_incoming(conn);
        let _ = tonic::transport::Server::builder()
            .add_service(self.service.clone().into_server())
            .serve_with_incoming(incoming)
            .await;
        Ok(())
    }
}

/// Build a tonic channel over an already-connected byte stream (e.g. a stream
/// returned by [`connect`]). Uses the `http://` endpoint: iroh provides the
/// transport encryption, so no second TLS layer is added.
pub fn grpc_channel_over_stream(stream: BoxByteStream) -> tonic::transport::Channel {
    struct OnceConnector {
        stream: Option<BoxByteStream>,
    }
    impl tower::Service<http::Uri> for OnceConnector {
        type Response = hyper_util::rt::TokioIo<BoxByteStream>;
        type Error = io::Error;
        type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _req: http::Uri) -> Self::Future {
            let stream = self.stream.take();
            Box::pin(async move {
                let stream = stream.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::Other, "once connector used more than once")
                })?;
                Ok(hyper_util::rt::TokioIo::new(stream))
            })
        }
    }
    let endpoint = tonic::transport::Endpoint::from_static("http://aisle.local");
    endpoint.connect_with_connector_lazy(OnceConnector {
        stream: Some(stream),
    })
}

/// Convenience: a `NetTransport` backed by real iroh endpoints that also exposes
/// relay mode helper for tests (relay disabled, loopback only).
pub fn relay_disabled_endpoint_builder() -> iroh::endpoint::Builder {
    iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .portmapper_config(iroh::endpoint::PortmapperConfig::Disabled)
        .clear_ip_transports()
}
