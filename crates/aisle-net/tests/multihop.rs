//! Multi-hop tests: IPv6 TTL / source checks (pure), relay header semantics,
//! and a real iroh A—B—C gRPC call that traverses B without A or C knowing.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use aisle_net::duplex::ConnectInfo;
use aisle_net::membership::{MemberRecord, Membership, MembershipHooks};
use aisle_net::net_proto::net_tunnel_client::NetTunnelClient;
use aisle_net::net_proto::{RelayHeader, relay_frame::Frame};
use aisle_net::relay::{
    BoxByteStream, FrameDuplex, IrohNetTransport, LocalDialer, NetTransport, RelayService, connect, connect_tunneled,
    grpc_channel_over_stream, relay_protocol,
};
use aisle_net::routing::{
    DirectOrRouted, Ipv6Header, NextHop, PacketAction, RouteResolver, SourcePolicy,
    StaticRouteTable, VirtualAddrConfig, build_ipv6_packet, forward_ipv6_to, resolve_target,
};
use iroh::endpoint::{Connection, PortmapperConfig, presets};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_stream::wrappers::UnboundedReceiverStream;
use tonic::transport::server::Connected;

fn fresh_id() -> EndpointId {
    SecretKey::generate().public()
}

fn seed(membership: &Membership, node: EndpointId) {
    membership
        .insert_preverified(MemberRecord {
            node,
            token: vec![0u8; 4],
            groups: vec!["default".into()],
            expires_at: None,
            revocation_ids: vec![],
        })
        .expect("seed member");
}

// ---------------------------------------------------------------------------
// IPv6 forwarding plane (pure functions).
// ---------------------------------------------------------------------------

const PREFIX: u64 = 0xfd00_0000_0000_0001;

fn vaddr() -> VirtualAddrConfig {
    VirtualAddrConfig::new(PREFIX)
}

#[test]
fn virtual_ipv6_is_deterministic_and_carries_prefix() {
    let node = fresh_id();
    let cfg = vaddr();
    let addr = cfg.virtual_ipv6(node);
    assert!(cfg.in_network(addr));
    assert_eq!(addr, cfg.virtual_ipv6(node));
    assert_ne!(addr, cfg.virtual_ipv6(fresh_id()));
    assert_eq!((u128::from(addr) >> 64) as u64, PREFIX);
}

#[test]
fn ttl_decrements_per_hop_and_destination_never_changes() {
    let a = fresh_id();
    let b = fresh_id();
    let c = fresh_id();
    let cfg = vaddr();
    let table = StaticRouteTable::new();
    table.add_direct(c, 1);
    let policy = SourcePolicy::new();
    let dst = cfg.virtual_ipv6(c);

    let packet = build_ipv6_packet(cfg.virtual_ipv6(a), dst, 4, b"payload-xyz");
    let action = forward_ipv6_to(&packet, a, b, Some(c), cfg, &policy, &table);
    let PacketAction::Forward {
        next_hop,
        header,
        packet: forwarded,
    } = action
    else {
        panic!("expected forward, got {action:?}");
    };
    assert_eq!(next_hop, c);
    assert_eq!(header.hop_limit, 3, "TTL must decrease by one per hop");
    assert_eq!(
        header.dst, dst,
        "destination address must stay the final target"
    );
    let reparsed = Ipv6Header::parse(&forwarded).unwrap();
    assert_eq!(reparsed.hop_limit, 3);
    assert_eq!(reparsed.dst, dst);
    assert_eq!(&forwarded[40..], b"payload-xyz");
}

#[test]
fn loop_terminates_when_ttl_runs_out() {
    // A <-> B loop, both believe the other is the next hop toward C.
    let a = fresh_id();
    let b = fresh_id();
    let c = fresh_id();
    let cfg = vaddr();
    // A packet looping A->B->A claims source A on both links; both nodes must
    // have an explicit proxy authorisation for that address to forward it, which
    // isolates the TTL exhaustion behaviour under test.
    let mut policy = SourcePolicy::new();
    policy.allow_proxy(a, cfg.virtual_ipv6(a));
    policy.allow_proxy(b, cfg.virtual_ipv6(a));
    let dst = cfg.virtual_ipv6(c);

    let table_a = StaticRouteTable::new();
    table_a.set_local(a);
    table_a.add_via_route(c, b, 2, 3);
    let table_b = StaticRouteTable::new();
    table_b.set_local(b);
    table_b.add_via_route(c, a, 2, 3);

    let packet = build_ipv6_packet(cfg.virtual_ipv6(a), dst, 3, b"loop");
    // Hop 1: B receives from A and forwards to A (via-route toward C).
    let PacketAction::Forward {
        packet: p1,
        next_hop: n1,
        ..
    } = forward_ipv6_to(&packet, a, b, Some(c), cfg, &policy, &table_b)
    else {
        panic!("expected forward at B");
    };
    assert_eq!(n1, a);
    assert_eq!(Ipv6Header::parse(&p1).unwrap().hop_limit, 2);
    // Hop 2: A receives from B and forwards to B again.
    let PacketAction::Forward {
        packet: p2,
        next_hop: n2,
        ..
    } = forward_ipv6_to(&p1, b, a, Some(c), cfg, &policy, &table_a)
    else {
        panic!("expected forward at A");
    };
    assert_eq!(n2, b);
    assert_eq!(Ipv6Header::parse(&p2).unwrap().hop_limit, 1);
    // Hop 3: B receives hop_limit 1 -> TTL expired; nothing is forwarded.
    let action = forward_ipv6_to(&p2, a, b, Some(c), cfg, &policy, &table_b);
    assert_eq!(action, PacketAction::TtlExpired { dst });
}

#[test]
fn spoofed_source_is_dropped_and_proxy_needs_explicit_grant() {
    let a = fresh_id();
    let b = fresh_id();
    let c = fresh_id();
    let cfg = vaddr();
    let policy = SourcePolicy::new();
    let table = StaticRouteTable::new();
    table.add_direct(c, 1);
    let dst = cfg.virtual_ipv6(c);

    // B claims to originate from A's virtual address.
    let spoofed = build_ipv6_packet(cfg.virtual_ipv6(a), dst, 8, b"x");
    assert_eq!(
        forward_ipv6_to(&spoofed, b, b, Some(c), cfg, &policy, &table),
        PacketAction::DropSpoofedSource {
            claimed_src: cfg.virtual_ipv6(a),
            upstream: b,
        }
    );

    // Packet addressed to this node is delivered locally, never forwarded.
    let to_self = build_ipv6_packet(cfg.virtual_ipv6(a), cfg.virtual_ipv6(b), 8, b"y");
    assert!(matches!(
        forward_ipv6_to(&to_self, a, b, Some(b), cfg, &policy, &table),
        PacketAction::DeliverLocal(_)
    ));

    // Explicit proxy grant for A's address allows the same packet through.
    let mut policy = SourcePolicy::new();
    policy.allow_proxy(b, cfg.virtual_ipv6(a));
    let action = forward_ipv6_to(&spoofed, b, b, Some(c), cfg, &policy, &table);
    assert!(matches!(action, PacketAction::Forward { next_hop, .. } if next_hop == c));

    // Malformed packets are dropped.
    assert_eq!(
        forward_ipv6_to(&[0u8; 10], a, b, Some(c), cfg, &policy, &table),
        PacketAction::DropMalformed
    );
}

#[test]
fn route_resolver_distinguishes_local_direct_and_routed() {
    let local = fresh_id();
    let neighbor = fresh_id();
    let target = fresh_id();
    let table = StaticRouteTable::new();
    table.set_local(local);
    table.add_direct(neighbor, 1);
    table.add_via_route(target, neighbor, 4, 3);

    assert_eq!(
        resolve_target(&table, local, local),
        DirectOrRouted::Unreachable
    );
    assert_eq!(
        resolve_target(&table, local, neighbor),
        DirectOrRouted::Direct
    );
    assert_eq!(
        resolve_target(&table, local, target),
        DirectOrRouted::Routed(NextHop::via(neighbor, 4, 3))
    );
    assert_eq!(
        resolve_target(&table, local, fresh_id()),
        DirectOrRouted::Unreachable
    );
}

// ---------------------------------------------------------------------------
// Helpers for in-memory gRPC with a fixed authenticated ConnectInfo.
// ---------------------------------------------------------------------------

struct StreamWithInfo {
    inner: tokio::io::DuplexStream,
    info: ConnectInfo,
}

impl AsyncRead for StreamWithInfo {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        AsyncRead::poll_read(std::pin::Pin::new(&mut self.inner), cx, buf)
    }
}

impl AsyncWrite for StreamWithInfo {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        AsyncWrite::poll_write(std::pin::Pin::new(&mut self.inner), cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        AsyncWrite::poll_flush(std::pin::Pin::new(&mut self.inner), cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        AsyncWrite::poll_shutdown(std::pin::Pin::new(&mut self.inner), cx)
    }
}

impl Connected for StreamWithInfo {
    type ConnectInfo = ConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.info.clone()
    }
}

async fn serve_with_info(service: RelayService, info: ConnectInfo) -> BoxByteStream {
    let (client, server_io) = tokio::io::duplex(256 * 1024);
    let service = aisle_net::net_proto::net_tunnel_server::NetTunnelServer::new(service);
    tokio::spawn(async move {
        let incoming: tokio_stream::Once<Result<StreamWithInfo, std::io::Error>> =
            tokio_stream::once(Ok(StreamWithInfo {
                inner: server_io,
                info,
            }));
        let _ = tonic::transport::Server::builder()
            .add_service(service)
            .serve_with_incoming(incoming)
            .await;
    });
    Box::new(client) as BoxByteStream
}

#[derive(Debug)]
struct DeadTransport;

impl NetTransport for DeadTransport {
    fn open_frames(
        &self,
        _peer: EndpointId,
        _alpn: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<FrameDuplex>> + Send>>
    {
        Box::pin(async move { Err(std::io::Error::other("dead transport")) })
    }

    fn open_bytes(
        &self,
        _peer: EndpointId,
        _alpn: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<BoxByteStream>> + Send>>
    {
        Box::pin(async move { Err(std::io::Error::other("dead transport")) })
    }
}

#[derive(Debug)]
struct DeadDialer;

impl LocalDialer for DeadDialer {
    fn dial_local(
        &self,
        _alpn: Vec<u8>,
        _info: ConnectInfo,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<BoxByteStream>> + Send>>
    {
        Box::pin(async move { Err(std::io::Error::other("no local service")) })
    }
}

#[tokio::test]
async fn relay_rejects_non_member_upstream() {
    let upstream = fresh_id();
    let local = fresh_id();
    let target = fresh_id();
    let members = Arc::new(Membership::new()); // upstream is NOT a member
    seed(&members, target);
    let resolver = Arc::new(StaticRouteTable::new());
    let resolver_ref: Arc<dyn RouteResolver> = resolver;
    let service = RelayService::new(
        local,
        members,
        resolver_ref,
        Arc::new(DeadTransport),
        Arc::new(DeadDialer),
    );
    let stream = serve_with_info(service, ConnectInfo::direct(upstream)).await;
    let channel = grpc_channel_over_stream(stream);
    let mut client = NetTunnelClient::new(channel);
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<aisle_net::net_proto::RelayFrame>();
    tx.send(aisle_net::net_proto::RelayFrame {
        frame: Some(Frame::Header(RelayHeader {
            target_endpoint_id: target.as_bytes().to_vec(),
            remaining_hops: 4,
            alpn: b"aisle/grpc/1".to_vec(),
            origin_endpoint_id: vec![],
            parameters: vec![],
        })),
    })
    .unwrap();
    let status = match client.relay(UnboundedReceiverStream::new(rx)).await {
        Err(status) => status,
        Ok(response) => response
            .into_inner()
            .message()
            .await
            .err()
            .unwrap_or_else(|| tonic::Status::internal("expected refusal")),
    };
    assert_eq!(status.code(), tonic::Code::PermissionDenied, "{status}");
    drop(tx);
}

#[tokio::test]
async fn relay_rejects_zero_remaining_hops() {
    let upstream = fresh_id();
    let local = fresh_id();
    let target = fresh_id();
    let members = Arc::new(Membership::new());
    seed(&members, upstream);
    let resolver: Arc<dyn RouteResolver> = Arc::new(StaticRouteTable::new());
    let service = RelayService::new(
        local,
        members,
        resolver,
        Arc::new(DeadTransport),
        Arc::new(DeadDialer),
    );
    let stream = serve_with_info(service, ConnectInfo::direct(upstream)).await;
    let channel = grpc_channel_over_stream(stream);
    let mut client = NetTunnelClient::new(channel);
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<aisle_net::net_proto::RelayFrame>();
    tx.send(aisle_net::net_proto::RelayFrame {
        frame: Some(Frame::Header(RelayHeader {
            target_endpoint_id: target.as_bytes().to_vec(),
            remaining_hops: 0,
            alpn: b"aisle/grpc/1".to_vec(),
            origin_endpoint_id: vec![],
            parameters: vec![],
        })),
    })
    .unwrap();
    let status = match client.relay(UnboundedReceiverStream::new(rx)).await {
        Err(status) => status,
        Ok(response) => response
            .into_inner()
            .message()
            .await
            .err()
            .unwrap_or_else(|| tonic::Status::internal("expected refusal")),
    };
    assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{status}");
    drop(tx);
}

/// Transport that records the first header B forwards downstream and returns a
/// duplex whose peer never sends anything back.
#[derive(Debug)]
struct CapturingTransport {
    captured: Arc<Mutex<Vec<RelayHeader>>>,
}

impl NetTransport for CapturingTransport {
    fn open_frames(
        &self,
        _peer: EndpointId,
        _alpn: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<FrameDuplex>> + Send>>
    {
        let captured = self.captured.clone();
        Box::pin(async move {
            let (tx, mut rx) =
                tokio::sync::mpsc::unbounded_channel::<aisle_net::net_proto::RelayFrame>();
            let (resp_tx, resp_rx) = tokio::sync::mpsc::unbounded_channel();
            tokio::spawn(async move {
                while let Some(frame) = rx.recv().await {
                    if let Some(Frame::Header(header)) = &frame.frame {
                        captured.lock().unwrap().push(header.clone());
                    }
                }
                drop(resp_tx);
            });
            Ok(FrameDuplex { tx, rx: resp_rx })
        })
    }

    fn open_bytes(
        &self,
        _peer: EndpointId,
        _alpn: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<BoxByteStream>> + Send>>
    {
        Box::pin(async move { Err(std::io::Error::other("no direct path")) })
    }
}

#[tokio::test]
async fn relay_forwards_decremented_budget_and_wire_header_has_no_path_list() {
    let upstream_a = fresh_id();
    let local_b = fresh_id();
    let target_c = fresh_id();
    let members = Arc::new(Membership::new());
    seed(&members, upstream_a);
    let table = Arc::new(StaticRouteTable::new());
    table.set_local(local_b);
    table.add_direct(target_c, 1);
    let resolver: Arc<dyn RouteResolver> = table;

    let captured = Arc::new(Mutex::new(Vec::new()));
    let transport = Arc::new(CapturingTransport {
        captured: captured.clone(),
    });
    let relay = RelayService::new(local_b, members, resolver, transport, Arc::new(DeadDialer))
        .with_max_hops(16);
    let stream = serve_with_info(relay, ConnectInfo::direct(upstream_a)).await;
    let channel = grpc_channel_over_stream(stream);
    let mut client = NetTunnelClient::new(channel);
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<aisle_net::net_proto::RelayFrame>();
    tx.send(aisle_net::net_proto::RelayFrame {
        frame: Some(Frame::Header(RelayHeader {
            target_endpoint_id: target_c.as_bytes().to_vec(),
            remaining_hops: 5,
            alpn: b"aisle/grpc/1".to_vec(),
            // First hop: origin is empty and must be stamped from TLS peer A.
            origin_endpoint_id: Vec::new(),
            parameters: Vec::new(),
        })),
    })
    .unwrap();
    let _response = client
        .relay(UnboundedReceiverStream::new(rx))
        .await
        .unwrap();
    // Wait briefly for the spawned forwarding task to observe the header.
    for _ in 0..50 {
        if !captured.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let headers = captured.lock().unwrap().clone();
    assert_eq!(
        headers.len(),
        1,
        "B must send exactly one header downstream"
    );
    let forwarded = &headers[0];
    assert_eq!(forwarded.remaining_hops, 4, "budget decrements per hop");
    assert_eq!(
        iroh::PublicKey::from_bytes(forwarded.target_endpoint_id.as_slice().try_into().unwrap())
            .unwrap(),
        target_c
    );
    assert_eq!(
        iroh::PublicKey::from_bytes(forwarded.origin_endpoint_id.as_slice().try_into().unwrap())
            .unwrap(),
        upstream_a,
        "origin is stamped from the first hop's TLS peer"
    );
    assert_eq!(forwarded.alpn, b"aisle/grpc/1");
    // The proto carries no intermediate-node list: the only fields are target,
    // budget, alpn, origin.
    drop(tx);
}

// ---------------------------------------------------------------------------
// Real three-node A—B—C: A dials only B; B relays to C's gRPC service.
// ---------------------------------------------------------------------------

#[derive(Clone, PartialEq, prost::Message)]
struct HelloRequest {
    #[prost(string, tag = "1")]
    msg: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct HelloReply {
    #[prost(string, tag = "1")]
    msg: String,
}

#[derive(Debug, Clone)]
struct EchoTonic {
    seen: Arc<Mutex<Option<ConnectInfo>>>,
}

// Hand-written mirror of what tonic-build generates for one unary method.
trait EchoApi: Send + Sync + 'static {
    fn say_hello(
        &self,
        request: tonic::Request<HelloRequest>,
    ) -> impl std::future::Future<Output = Result<tonic::Response<HelloReply>, tonic::Status>> + Send;
}

impl EchoApi for EchoTonic {
    async fn say_hello(
        &self,
        request: tonic::Request<HelloRequest>,
    ) -> Result<tonic::Response<HelloReply>, tonic::Status> {
        // The final target sees origin = A and previous_hop = B from the stream's
        // ConnectInfo, while the request payload itself carries no routing data.
        let info = request
            .extensions()
            .get::<ConnectInfo>()
            .cloned()
            .ok_or_else(|| tonic::Status::internal("missing ConnectInfo"))?;
        *self.seen.lock().unwrap() = Some(info);
        Ok(tonic::Response::new(HelloReply {
            msg: format!("echo: {}", request.into_inner().msg),
        }))
    }
}

#[derive(Debug, Clone)]
struct EchoServer<T> {
    inner: Arc<T>,
}

impl<T> EchoServer<T> {
    fn new(inner: T) -> Self {
        Self {
            inner: Arc::new(inner),
        }
    }
}

#[derive(Debug, Clone)]
struct SayHelloSvc<T: EchoApi>(Arc<T>);

impl<T: EchoApi> tonic::server::UnaryService<HelloRequest> for SayHelloSvc<T> {
    type Response = HelloReply;
    type Future = std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<tonic::Response<HelloReply>, tonic::Status>>
                + Send,
        >,
    >;

    fn call(&mut self, request: tonic::Request<HelloRequest>) -> Self::Future {
        let inner = Arc::clone(&self.0);
        Box::pin(async move { inner.say_hello(request).await })
    }
}

impl<T: EchoApi> tonic::codegen::Service<http::Request<tonic::body::Body>> for EchoServer<T> {
    type Response = http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send + 'static>,
    >;

    fn poll_ready(
        &mut self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
        match req.uri().path() {
            "/aisle.test.Echo/SayHello" => {
                let inner = self.inner.clone();
                let fut = async move {
                    let method = SayHelloSvc(inner);
                    let codec = tonic_prost::ProstCodec::<HelloReply, HelloRequest>::default();
                    let mut grpc = tonic::server::Grpc::new(codec);
                    Ok(grpc.unary(method, req).await)
                };
                Box::pin(fut)
            }
            _ => {
                let mut response = http::Response::new(tonic::body::Body::default());
                let headers = response.headers_mut();
                headers.insert(
                    tonic::Status::GRPC_STATUS,
                    (tonic::Code::Unimplemented as i32).into(),
                );
                headers.insert(
                    http::header::CONTENT_TYPE,
                    tonic::metadata::GRPC_CONTENT_TYPE,
                );
                Box::pin(async move { Ok(response) })
            }
        }
    }
}

impl<T: EchoApi> tonic::server::NamedService for EchoServer<T> {
    const NAME: &'static str = "aisle.test.Echo";
}

#[derive(Debug, Clone)]
struct EchoGrpcHandler {
    service: EchoServer<EchoTonic>,
}

impl ProtocolHandler for EchoGrpcHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let incoming = aisle_net::duplex::duplex_incoming(conn);
        let _ = tonic::transport::Server::builder()
            .add_service(self.service.clone())
            .serve_with_incoming(incoming)
            .await;
        Ok(())
    }
}

/// Local delivery at the final target C: run the tonic Echo service on an
/// in-memory duplex whose `ConnectInfo` is the relayed path metadata.
#[derive(Debug, Clone)]
struct LocalEchoDialer {
    service: EchoServer<EchoTonic>,
}

impl LocalDialer for LocalEchoDialer {
    fn dial_local(
        &self,
        alpn: Vec<u8>,
        info: ConnectInfo,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::io::Result<BoxByteStream>> + Send>>
    {
        let service = self.service.clone();
        Box::pin(async move {
            if alpn != aisle_net::alpn::GRPC {
                return Err(std::io::Error::other("unexpected local ALPN"));
            }
            let (client, server_io) = tokio::io::duplex(256 * 1024);
            tokio::spawn(async move {
                let incoming: tokio_stream::Once<Result<StreamWithInfo, std::io::Error>> =
                    tokio_stream::once(Ok(StreamWithInfo {
                        inner: server_io,
                        info,
                    }));
                let _ = tonic::transport::Server::builder()
                    .add_service(service)
                    .serve_with_incoming(incoming)
                    .await;
            });
            Ok(Box::new(client) as BoxByteStream)
        })
    }
}

fn transport_for(ep: &Endpoint, peers: &[EndpointAddr]) -> IrohNetTransport {
    let transport = IrohNetTransport::new(ep.clone());
    for peer in peers {
        transport.add_peer(peer.clone());
    }
    transport
}

#[tokio::test]
async fn three_node_relay_grpc_delivers_origin_and_previous_hop() {
    // Build three real endpoints on loopback. Every node trusts every other as a
    // member, but only B is configured to route towards C; A has no route to C
    // and cannot open a direct connection to C because C's address is only ever
    // given to B.
    let a_members = Arc::new(Membership::new());
    let b_members = Arc::new(Membership::new());
    let c_members = Arc::new(Membership::new());

    let endpoint = |membership: Arc<Membership>| async move {
        Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .portmapper_config(PortmapperConfig::Disabled)
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0")
            .unwrap()
            .hooks(MembershipHooks::new(membership))
            .bind()
            .await
            .expect("bind loopback endpoint")
    };
    let ep_a = endpoint(a_members.clone()).await;
    let ep_b = endpoint(b_members.clone()).await;
    let ep_c = endpoint(c_members.clone()).await;
    for node in [ep_a.id(), ep_b.id(), ep_c.id()] {
        seed(&a_members, node);
        seed(&b_members, node);
        seed(&c_members, node);
    }

    let addr_a = loopback_addr(&ep_a);
    let addr_b = loopback_addr(&ep_b);
    let addr_c = loopback_addr(&ep_c);

    // C: plain tonic Echo service on the GRPC ALPN (direct dial path for its
    // own local tests) plus the relay service that can deliver to its local app.
    let seen = Arc::new(Mutex::new(None));
    let echo_service = EchoServer::new(EchoTonic { seen: seen.clone() });
    let table_c = Arc::new(StaticRouteTable::new());
    table_c.set_local(ep_c.id());
    let transport_c = Arc::new(transport_for(&ep_c, &[addr_a.clone(), addr_b.clone()]));
    let relay_c = RelayService::new(
        ep_c.id(),
        c_members.clone(),
        table_c,
        transport_c,
        Arc::new(LocalEchoDialer {
            service: echo_service.clone(),
        }),
    );
    let _router_c = Router::builder(ep_c.clone())
        .accept(aisle_net::alpn::NET, relay_protocol(relay_c))
        .accept(
            aisle_net::alpn::GRPC,
            EchoGrpcHandler {
                service: echo_service.clone(),
            },
        )
        .spawn();

    // B: routing table sends traffic for C to C directly; all else via A for loop
    // tests is not configured here. Its relay serves the NET ALPN.
    let table_b = Arc::new(StaticRouteTable::new());
    table_b.set_local(ep_b.id());
    table_b.add_direct(ep_c.id(), 1);
    table_b.add_direct(ep_a.id(), 1);
    let transport_b = Arc::new(transport_for(&ep_b, &[addr_a.clone(), addr_c.clone()]));
    let transport_b_dyn: Arc<dyn NetTransport> = transport_b.clone();
    let relay_b = RelayService::new(
        ep_b.id(),
        b_members.clone(),
        table_b,
        transport_b_dyn,
        Arc::new(LocalEchoDialer {
            service: echo_service.clone(),
        }),
    );
    let _router_b = Router::builder(ep_b.clone())
        .accept(aisle_net::alpn::NET, relay_protocol(relay_b))
        .spawn();

    // A: no route to C at all, only a direct neighbour entry for B (so it can
    // reach B's relay endpoint). A's transport knows only B's address.
    let table_a = Arc::new(StaticRouteTable::new());
    table_a.set_local(ep_a.id());
    table_a.add_via_route(ep_c.id(), ep_b.id(), 3, 2);
    table_a.add_direct(ep_b.id(), 1);
    let transport_a = Arc::new(transport_for(&ep_a, &[addr_b.clone()]));
    let resolver_a: Arc<dyn RouteResolver> = table_a.clone();
    let transport_a_dyn: Arc<dyn NetTransport> = transport_a.clone();

    // A invokes connect(target = C, alpn = grpc). It names only C and the ALPN.
    let stream = tokio::time::timeout(
        Duration::from_secs(15),
        connect(
            ep_a.id(),
            ep_c.id(),
            aisle_net::alpn::GRPC,
            resolver_a.as_ref(),
            transport_a_dyn.as_ref(),
            8,
        ),
    )
    .await
    .expect("connect timed out")
    .expect("relay connect succeeded");

    // Wrap the relayed byte stream in a tonic channel and call C's Echo service.
    let channel = grpc_channel_over_stream(stream);
    let mut client = tonic::client::Grpc::new(channel);
    let reply = tokio::time::timeout(Duration::from_secs(15), async {
        client
            .ready()
            .await
            .map_err(|e| tonic::Status::unknown(e.to_string()))?;
        let codec = tonic_prost::ProstCodec::<HelloRequest, HelloReply>::default();
        let path = http::uri::PathAndQuery::from_static("/aisle.test.Echo/SayHello");
        client
            .unary(
                tonic::Request::new(HelloRequest {
                    msg: "across B".into(),
                }),
                path,
                codec,
            )
            .await
    })
    .await
    .expect("gRPC over relay timed out")
    .expect("gRPC over relay failed");
    assert_eq!(reply.into_inner().msg, "echo: across B");

    // At the target C, ConnectInfo must name A as origin and the immediate
    // upstream B as previous_hop, derived from TLS on B's link, not from a wire
    // field the caller could have supplied for the previous hop.
    let info = seen
        .lock()
        .unwrap()
        .clone()
        .expect("target observed ConnectInfo");
    assert_eq!(info.origin, Some(ep_a.id()));
    assert_eq!(info.previous_hop, Some(ep_b.id()));
    assert_eq!(info.peer_endpoint_id, ep_b.id());

    ep_a.close().await;
    ep_b.close().await;
    ep_c.close().await;
}

fn loopback_addr(ep: &Endpoint) -> EndpointAddr {
    let mut addr = ep.bound_sockets().into_iter().next().expect("bound socket");
    addr.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    EndpointAddr::new(ep.id()).with_ip_addr(addr)
}

#[tokio::test]
async fn tunneled_direct_connect_reaches_local_dialer_without_raw_app_alpn_listener() {
    let a_members = Arc::new(Membership::new());
    let c_members = Arc::new(Membership::new());
    let endpoint = |membership: Arc<Membership>| async move {
        Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .portmapper_config(PortmapperConfig::Disabled)
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0").unwrap()
            .hooks(MembershipHooks::new(membership))
            .bind().await.unwrap()
    };
    let ep_a = endpoint(a_members.clone()).await;
    let ep_c = endpoint(c_members.clone()).await;
    for node in [ep_a.id(), ep_c.id()] { seed(&a_members, node); seed(&c_members, node); }
    let addr_c = loopback_addr(&ep_c);

    let seen = Arc::new(Mutex::new(None));
    let table_c = Arc::new(StaticRouteTable::new());
    table_c.set_local(ep_c.id());
    let transport_c = Arc::new(transport_for(&ep_c, &[addr_c.clone()]));
    let relay_c = RelayService::new(
        ep_c.id(), c_members.clone(), table_c, transport_c,
        Arc::new(LocalEchoDialer { service: EchoServer::new(EchoTonic { seen: seen.clone() }) }),
    );
    // C 故意只挂 NET RelayService，不挂裸 GRPC handler。
    let router_c = Router::builder(ep_c.clone()).accept(aisle_net::alpn::NET, relay_protocol(relay_c)).spawn();

    let table_a = Arc::new(StaticRouteTable::new());
    table_a.set_local(ep_a.id());
    table_a.add_direct(ep_c.id(), 1);
    let transport_a = Arc::new(transport_for(&ep_a, &[addr_c]));

    let stream = tokio::time::timeout(
        Duration::from_secs(15),
        connect_tunneled(ep_a.id(), ep_c.id(), aisle_net::alpn::GRPC, table_a.as_ref(), transport_a.as_ref(), 8),
    ).await.unwrap().unwrap();
    let channel = grpc_channel_over_stream(stream);
    let mut client = tonic::client::Grpc::new(channel);
    let reply = tokio::time::timeout(Duration::from_secs(15), async {
        client.ready().await.map_err(|e| tonic::Status::unknown(e.to_string()))?;
        let codec = tonic_prost::ProstCodec::<HelloRequest, HelloReply>::default();
        let path = http::uri::PathAndQuery::from_static("/aisle.test.Echo/SayHello");
        client.unary(tonic::Request::new(HelloRequest { msg: "tunneled-direct".into() }), path, codec).await
    }).await.unwrap().unwrap();
    assert_eq!(reply.into_inner().msg, "echo: tunneled-direct");
    let info = seen.lock().unwrap().clone().unwrap();
    assert_eq!(info.peer_endpoint_id, ep_a.id(), "endpoint receives authenticated source A");

    drop(router_c);
    ep_a.close().await;
    ep_c.close().await;
}
