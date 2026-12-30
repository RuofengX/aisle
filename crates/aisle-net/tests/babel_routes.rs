//! Babel 0.8.1 engine integration tests (real sans-IO Engine, no mocked routes).
//!
//! Convergence is driven with an explicit monotonic virtual clock (`tick_at`)
//! and in-memory authenticated link queues, so tests run in milliseconds without
//! wall-clock sleeps. A separate test verifies the real `NetTunnel.Babel` gRPC
//! stream over the `aisle/net/1` ALPN between two real iroh endpoints.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use aisle_net::babel::{BabelConfig, BabelError, BabelNetNode, NeighborSubscription};
use aisle_net::duplex::{ConnectInfo, grpc_channel};
use aisle_net::membership::{MemberRecord, Membership, MembershipHooks};
use aisle_net::net_proto::BabelEnvelope;
use aisle_net::net_proto::net_tunnel_client::NetTunnelClient;
use aisle_net::relay::{RelayService, grpc_channel_over_stream, relay_protocol};
use aisle_net::routing::{
    DirectOrRouted, RouteOutcome, RouteResolver, VirtualAddrConfig, resolve_target,
};
use babel_protocol::{OutboundPacket, OutboundTlv, encode_packet};
use iroh::endpoint::{PortmapperConfig, presets};
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey};
use tokio_stream::wrappers::UnboundedReceiverStream;

const PREFIX: u64 = 0xfdab_b1e0_0000_0000;

fn fresh_id() -> EndpointId {
    SecretKey::generate().public()
}

fn vaddr() -> VirtualAddrConfig {
    VirtualAddrConfig::new(PREFIX)
}

fn seed(membership: &Membership, node: EndpointId) {
    membership
        .insert_preverified(MemberRecord {
            node,
            token: vec![1, 2, 3, 4],
            groups: vec!["member".into()],
            expires_at: None,
            revocation_ids: vec![],
        })
        .expect("seed member");
}

fn fast_config() -> BabelConfig {
    BabelConfig {
        nominal_cost: 96,
        // 100 ms hellos, 400 ms updates in virtual time: quick convergence.
        hello_interval_cs: 10,
        update_interval_cs: 40,
        sequence_number: Some(7),
    }
}

struct SimNode {
    id: EndpointId,
    membership: Arc<Membership>,
    node: BabelNetNode,
}

impl SimNode {
    fn id(&self) -> EndpointId {
        self.id
    }

    fn table(&self) -> Arc<aisle_net::babel::BabelRouteTable> {
        self.node.table()
    }

    fn next_hop(&self, target: EndpointId) -> Option<aisle_net::routing::NextHop> {
        self.table().cached_route(target)
    }
}

struct SimTopology {
    nodes: Vec<SimNode>,
    /// Outbound subscriptions keyed by `(src_node, dst_neighbor)`.
    outbox: HashMap<(EndpointId, EndpointId), NeighborSubscription>,
    now_ms: u64,
}

impl SimTopology {
    fn new(n: usize) -> Self {
        let ids: Vec<EndpointId> = (0..n).map(|_| fresh_id()).collect();
        let memberships: Vec<Arc<Membership>> =
            (0..n).map(|_| Arc::new(Membership::new())).collect();
        for m in &memberships {
            for id in &ids {
                seed(m, *id);
            }
        }
        let nodes = ids
            .into_iter()
            .zip(memberships)
            .map(|(id, membership)| SimNode {
                id,
                node: BabelNetNode::new(id, vaddr(), fast_config(), Some(membership.clone()))
                    .expect("babel node"),
                membership,
            })
            .collect();
        Self {
            nodes,
            outbox: HashMap::new(),
            now_ms: 0,
        }
    }

    fn node(&self, id: EndpointId) -> &SimNode {
        self.nodes.iter().find(|n| n.id == id).expect("node exists")
    }

    async fn link_up(&mut self, a: EndpointId, b: EndpointId) {
        self.link_up_with_cost(a, b, None, None).await;
    }

    async fn link_up_with_cost(
        &mut self,
        a: EndpointId,
        b: EndpointId,
        cost_ab: Option<u16>,
        cost_ba: Option<u16>,
    ) {
        self.node(a).table().add_neighbor(b, cost_ab).await.unwrap();
        self.node(b).table().add_neighbor(a, cost_ba).await.unwrap();
        if !self.outbox.contains_key(&(a, b)) {
            let sub = self
                .node(a)
                .table()
                .open_neighbor_stream(b)
                .await
                .expect("open A->B stream");
            self.outbox.insert((a, b), sub);
        }
        if !self.outbox.contains_key(&(b, a)) {
            let sub = self
                .node(b)
                .table()
                .open_neighbor_stream(a)
                .await
                .expect("open B->A stream");
            self.outbox.insert((b, a), sub);
        }
    }

    async fn link_down(&mut self, a: EndpointId, b: EndpointId) {
        if let Some(sub) = self.outbox.remove(&(a, b)) {
            sub.close();
        }
        if let Some(sub) = self.outbox.remove(&(b, a)) {
            sub.close();
        }
        // Neighbour removal immediately takes the interface down and updates cache.
        self.node(a).table().remove_neighbor(b).await.unwrap();
        self.node(b).table().remove_neighbor(a).await.unwrap();
    }

    /// Advance virtual time by 50 ms and pump all in-flight Babel datagrams.
    /// Sender identity delivered to `receive_bytes` is always the link's known
    /// endpoint (`src`), never read from payload bytes.
    async fn step(&mut self) {
        self.now_ms += 50;
        let ids: Vec<EndpointId> = self.nodes.iter().map(|n| n.id).collect();
        for id in &ids {
            self.node(*id).table().tick_at(self.now_ms).await.unwrap();
        }
        for _round in 0..64 {
            let mut delivered = 0usize;
            let pairs: Vec<(EndpointId, EndpointId)> = self.outbox.keys().copied().collect();
            for (src, dst) in pairs {
                let mut packets = Vec::new();
                if let Some(sub) = self.outbox.get_mut(&(src, dst)) {
                    while let Some(env) = sub.try_recv() {
                        packets.push(env.packet);
                    }
                }
                for bytes in packets {
                    // Every envelope in the stream also has only (packet, sequence).
                    self.node(dst)
                        .table()
                        .receive_bytes(src, &bytes, self.now_ms)
                        .await
                        .unwrap();
                    delivered += 1;
                }
            }
            if delivered == 0 {
                break;
            }
        }
    }

    async fn run_until<F: Fn(&Self) -> bool>(&mut self, max_steps: usize, pred: F) -> bool {
        for _ in 0..max_steps {
            if pred(self) {
                return true;
            }
            self.step().await;
        }
        pred(self)
    }
}

fn forward_next_hop(node: &SimNode, target: EndpointId) -> Option<aisle_net::routing::NextHop> {
    let table = node.table();
    match table.resolve(target) {
        RouteOutcome::Forward(hop) => Some(hop),
        _ => None,
    }
}

#[tokio::test]
async fn chain_a_b_c_converges_via_babel_engine() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let mut topo = SimTopology::new(3);
        let a = topo.nodes[0].id();
        let b = topo.nodes[1].id();
        let c = topo.nodes[2].id();

        // Only adjacent links A—B and B—C exist; A and C never share a link.
        topo.link_up(a, b).await;
        topo.link_up(b, c).await;

        let converged = topo
            .run_until(300, |topo| {
                let via_b = forward_next_hop(topo.node(a), c);
                let direct_c = forward_next_hop(topo.node(b), c);
                via_b.is_some_and(|hop| hop.neighbor == b && hop.hop_count > 1 && !hop.direct)
                    && direct_c.is_some_and(|hop| hop.neighbor == c && hop.direct)
            })
            .await;
        assert!(converged, "chain A—B—C did not converge via Babel");

        // RouteResolver trait returns B as next hop toward C, direct toward B.
        let a_table = topo.node(a).table();
        assert_eq!(
            resolve_target(a_table.as_ref(), a, b),
            DirectOrRouted::Direct
        );
        match resolve_target(a_table.as_ref(), a, c) {
            DirectOrRouted::Routed(hop) => {
                assert_eq!(hop.neighbor, b);
                assert!(hop.metric_cost > 0);
                assert!(hop.hop_count > 1);
            }
            other => panic!("expected routed via B for target C, got {other:?}"),
        }
        assert_eq!(a_table.resolve(a), RouteOutcome::Local);

        // A and C's business code only names target C (no neighbour/path info).
        let target_only: EndpointId = c;
        let hop_for_target = forward_next_hop(topo.node(a), target_only).unwrap();
        assert_eq!(hop_for_target.neighbor, b);
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn cheaper_direct_link_beats_two_hop_and_withdrawal_reroutes() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut topo = SimTopology::new(3);
        let a = topo.nodes[0].id();
        let b = topo.nodes[1].id();
        let c = topo.nodes[2].id();
        topo.link_up(a, b).await;
        topo.link_up(b, c).await;
        assert!(
            topo.run_until(300, |topo| forward_next_hop(topo.node(a), c)
                .is_some_and(|hop| hop.neighbor == b))
                .await
        );
        let two_hop_metric = forward_next_hop(topo.node(a), c).unwrap().metric_cost;

        // Add direct link A—C with administrator cost 32 (cheaper than two 96 links).
        topo.link_up_with_cost(a, c, Some(32), Some(32)).await;
        assert!(
            topo.run_until(400, |topo| {
                forward_next_hop(topo.node(a), c).is_some_and(|hop| {
                    hop.direct && hop.neighbor == c && hop.metric_cost < two_hop_metric
                })
            })
            .await,
            "A should switch to the cheaper direct route A—C; current {:?}",
            forward_next_hop(topo.node(a), c)
        );

        // Withdraw the cheap A—C link: A must fall back to the two-hop route via B.
        topo.link_down(a, c).await;
        assert!(
            topo.run_until(300, |topo| forward_next_hop(topo.node(a), c)
                .is_some_and(|hop| !hop.direct && hop.neighbor == b))
                .await,
            "A did not reroute via B after A—C withdrawal; got {:?}",
            forward_next_hop(topo.node(a), c)
        );

        // Partition the chain at B—C: A must lose the route to C (Unreachable),
        // not keep a blackhole next hop.
        topo.link_down(b, c).await;
        assert!(
            topo.run_until(400, |topo| topo.node(a).next_hop(c).is_none())
                .await,
            "A must have no route to C once B—C is down"
        );
        assert_eq!(
            resolve_target(topo.node(a).table().as_ref(), a, c),
            DirectOrRouted::Unreachable
        );
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn ring_topology_converges_without_persistent_loop_and_no_path_list_on_wire() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut topo = SimTopology::new(3);
        let a = topo.nodes[0].id();
        let b = topo.nodes[1].id();
        let c = topo.nodes[2].id();

        // Full triangle ring A—B—C—A.
        topo.link_up(a, b).await;
        topo.link_up(b, c).await;
        topo.link_up(c, a).await;
        assert!(
            topo.run_until(400, |topo| {
                forward_next_hop(topo.node(a), c).is_some()
                    && forward_next_hop(topo.node(b), a).is_some()
                    && forward_next_hop(topo.node(c), b).is_some()
            })
            .await
        );

        // Break B—C, turning the ring into path B—A—C.
        topo.link_down(b, c).await;
        assert!(
            topo.run_until(400, |topo| {
                forward_next_hop(topo.node(b), c).is_some_and(|hop| hop.neighbor == a)
                    && forward_next_hop(topo.node(c), b).is_some_and(|hop| hop.neighbor == a)
                    && forward_next_hop(topo.node(a), c).is_some_and(|hop| hop.neighbor == c)
            })
            .await
        );

        // Trace every node pair along routing decisions for 16 steps; a ring of
        // consistent routing choices would repeat a node before reaching target.
        for (src, dst) in [(b, c), (c, b), (a, c), (c, a)] {
            let mut cur = src;
            let mut visited = vec![cur];
            while cur != dst {
                let next = forward_next_hop(topo.node(cur), dst)
                    .expect("route exists")
                    .neighbor;
                assert!(
                    !visited.contains(&next),
                    "loop detected: {visited:?} -> {next:?}"
                );
                visited.push(next);
                cur = next;
            }
            assert_eq!(cur, dst);
        }

        // BabelEnvelope has only `packet` and `sequence` (struct literal without
        // `..` fails to compile if any path-list field is ever added).
        let envelope = BabelEnvelope {
            packet: vec![0x42, 2, 0, 0],
            sequence: 1,
        };
        assert_eq!(envelope.sequence, 1);
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn non_member_babel_frames_rejected_and_revocation_removes_routes() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let mut topo = SimTopology::new(3);
        let a = topo.nodes[0].id();
        let b = topo.nodes[1].id();
        let c = topo.nodes[2].id();
        topo.link_up(a, b).await;
        topo.link_up(b, c).await;
        assert!(
            topo.run_until(300, |topo| forward_next_hop(topo.node(a), c)
                .is_some_and(|hop| hop.neighbor == b))
                .await
        );

        // Non-member stranger submits a syntactically valid Babel Hello packet.
        let stranger = fresh_id();
        let hello = OutboundPacket {
            tlvs: vec![OutboundTlv::Hello {
                unicast: false,
                seqno: 1,
                interval_cs: 10,
                sub_tlvs: vec![],
            }],
        };
        let wire = encode_packet(&hello).expect("encode hello");
        let err = topo
            .node(b)
            .table()
            .receive_bytes(stranger, &wire, topo.now_ms)
            .await
            .unwrap_err();
        assert!(matches!(err, BabelError::NotMember(id) if id == stranger));
        assert_eq!(topo.node(b).next_hop(stranger), None);

        // Neighbour removal immediately clears B's routes through A and C.
        topo.link_down(a, b).await;
        // A itself is unreachable for B once A—B is down; routes to C (direct
        // neighbour B—C) may switch to direct C, never via removed neighbour A.
        assert_eq!(topo.node(b).next_hop(a), None);
        if let Some(hop_c) = topo.node(b).next_hop(c) {
            assert_eq!(hop_c.neighbor, c, "route to C must not go via removed A");
            assert!(hop_c.direct);
        }

        // Re-establish A—B and converge again, then revoke C in B's member table.
        topo.link_up(a, b).await;
        assert!(
            topo.run_until(300, |topo| forward_next_hop(topo.node(a), c)
                .is_some_and(|hop| hop.neighbor == b))
                .await
        );
        topo.node(b).membership.revoke_endpoint(c);
        // Actor prunes non-member neighbours on every tick before updating cache.
        topo.now_ms += 50;
        topo.node(b).table().tick_at(topo.now_ms).await.unwrap();
        assert_eq!(
            topo.node(b).next_hop(c),
            None,
            "revoked member C's route must disappear from RouteResolver"
        );
        // Explicit remove_neighbor also immediately clears cached next hops.
        topo.node(a).table().remove_neighbor(b).await.unwrap();
        assert_eq!(topo.node(a).next_hop(c), None);
        assert_eq!(topo.node(a).next_hop(b), None);

        // authorization_peer: direct uses TLS peer, relayed uses origin member.
        let direct = ConnectInfo::direct(a);
        assert_eq!(direct.authorization_peer(), a);
        let relayed = ConnectInfo::relayed(b, a, b);
        assert_eq!(relayed.authorization_peer(), a);
        assert_eq!(relayed.previous_hop, Some(b));
    })
    .await
    .expect("test timed out");
}

// ---------------------------------------------------------------------------
// Real gRPC `NetTunnel.Babel` over `b"aisle/net/1"` on two iroh endpoints.
// ---------------------------------------------------------------------------

fn loopback_addr(ep: &Endpoint) -> EndpointAddr {
    let mut addr = ep.bound_sockets().into_iter().next().expect("bound socket");
    addr.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    EndpointAddr::new(ep.id()).with_ip_addr(addr)
}

#[derive(Debug)]
struct NoopDialer;

impl aisle_net::relay::LocalDialer for NoopDialer {
    fn dial_local(
        &self,
        _alpn: Vec<u8>,
        _info: ConnectInfo,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = std::io::Result<aisle_net::relay::BoxByteStream>>
                + Send,
        >,
    > {
        Box::pin(async { Err(std::io::Error::other("not used")) })
    }
}

async fn bind_net_ep(membership: Arc<Membership>) -> Endpoint {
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
}

struct EmptyFramesTransport;

impl aisle_net::relay::NetTransport for EmptyFramesTransport {
    fn open_frames(
        &self,
        _peer: EndpointId,
        _alpn: Vec<u8>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = std::io::Result<aisle_net::relay::FrameDuplex>> + Send,
        >,
    > {
        Box::pin(async { Err(std::io::Error::other("not used")) })
    }

    fn open_bytes(
        &self,
        _peer: EndpointId,
        _alpn: Vec<u8>,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = std::io::Result<aisle_net::relay::BoxByteStream>>
                + Send,
        >,
    > {
        Box::pin(async { Err(std::io::Error::other("not used")) })
    }
}

#[tokio::test]
async fn grpc_babel_rpc_enforces_membership_and_converges_two_nodes() {
    tokio::time::timeout(Duration::from_secs(25), async {
        let members = Arc::new(Membership::new());
        let ep_server = bind_net_ep(members.clone()).await;
        let ep_client = bind_net_ep(members.clone()).await;
        seed(&members, ep_server.id());
        seed(&members, ep_client.id());

        let server_babel = BabelNetNode::new(
            ep_server.id(),
            vaddr(),
            fast_config(),
            Some(members.clone()),
        )
        .unwrap();
        let table_srv: std::sync::Arc<dyn RouteResolver> = server_babel.table();
        let relay_srv = RelayService::new(
            ep_server.id(),
            members.clone(),
            table_srv,
            Arc::new(EmptyFramesTransport),
            Arc::new(NoopDialer),
        )
        .with_babel(server_babel.table());
        let _router = Router::builder(ep_server.clone())
            .accept(aisle_net::alpn::NET, relay_protocol(relay_srv))
            .spawn();

        // 1. Non-member ConnectInfo on NetTunnel.Babel is refused before any
        // engine interface is opened.
        let stranger = fresh_id();
        let (cs, ss) = tokio::io::duplex(64 * 1024);
        struct InfoStream {
            inner: tokio::io::DuplexStream,
            info: ConnectInfo,
        }
        impl tokio::io::AsyncRead for InfoStream {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                tokio::io::AsyncRead::poll_read(std::pin::Pin::new(&mut self.inner), cx, buf)
            }
        }
        impl tokio::io::AsyncWrite for InfoStream {
            fn poll_write(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                b: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                tokio::io::AsyncWrite::poll_write(std::pin::Pin::new(&mut self.inner), cx, b)
            }
            fn poll_flush(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                tokio::io::AsyncWrite::poll_flush(std::pin::Pin::new(&mut self.inner), cx)
            }
            fn poll_shutdown(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                tokio::io::AsyncWrite::poll_shutdown(std::pin::Pin::new(&mut self.inner), cx)
            }
        }
        impl tonic::transport::server::Connected for InfoStream {
            type ConnectInfo = ConnectInfo;
            fn connect_info(&self) -> Self::ConnectInfo {
                self.info.clone()
            }
        }
        let svc_for_stranger = RelayService::new(
            ep_server.id(),
            members.clone(),
            table_for(ep_server.id(), &members, vaddr()),
            Arc::new(EmptyFramesTransport),
            Arc::new(NoopDialer),
        )
        .with_babel(server_babel.table());
        tokio::spawn(async move {
            let incoming: tokio_stream::Once<Result<InfoStream, std::io::Error>> =
                tokio_stream::once(Ok(InfoStream {
                    inner: ss,
                    info: ConnectInfo::direct(stranger),
                }));
            let _ = tonic::transport::Server::builder()
                .add_service(svc_for_stranger.into_server())
                .serve_with_incoming(incoming)
                .await;
        });
        let mut bad_client = NetTunnelClient::new(grpc_channel_over_stream(Box::new(cs)));
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tx.send(BabelEnvelope {
            packet: vec![],
            sequence: 1,
        })
        .unwrap();
        let result = bad_client.babel(UnboundedReceiverStream::new(rx)).await;
        let status = match result {
            Err(status) => status,
            Ok(resp) => resp
                .into_inner()
                .message()
                .await
                .err()
                .expect("expected status error"),
        };
        assert_eq!(status.code(), tonic::Code::PermissionDenied);
        drop(tx);

        // 2. Real iroh link on NET ALPN + real NetTunnel.Babel bidi gRPC stream
        // between two Babel engines; each learns the other's /128 route.
        let client_babel = BabelNetNode::new(
            ep_client.id(),
            vaddr(),
            fast_config(),
            Some(members.clone()),
        )
        .unwrap();
        let conn = ep_client
            .connect(loopback_addr(&ep_server), aisle_net::alpn::NET)
            .await
            .expect("member connects to NET ALPN");
        let mut client = NetTunnelClient::new(grpc_channel(conn));
        let (req_tx, req_rx) = tokio::sync::mpsc::unbounded_channel::<BabelEnvelope>();
        let resp = client
            .babel(UnboundedReceiverStream::new(req_rx))
            .await
            .expect("Babel RPC accepted for member");
        let mut resp_stream = resp.into_inner();
        let (srv_env_tx, mut srv_env_rx) = tokio::sync::mpsc::unbounded_channel::<BabelEnvelope>();
        tokio::spawn(async move {
            while let Ok(Some(env)) = resp_stream.message().await {
                if srv_env_tx.send(env).is_err() {
                    break;
                }
            }
        });
        let mut sub_c = client_babel
            .table()
            .open_neighbor_stream(ep_server.id())
            .await
            .expect("open client neighbour stream");

        let mut now_ms = 0u64;
        let mut learned = false;
        for _ in 0..300 {
            now_ms += 50;
            client_babel.table().tick_at(now_ms).await.unwrap();
            server_babel.table().tick_at(now_ms).await.unwrap();
            while let Some(env) = sub_c.try_recv() {
                req_tx.send(env).expect("request stream open");
            }
            while let Ok(env) = srv_env_rx.try_recv() {
                client_babel
                    .table()
                    .receive_bytes(ep_server.id(), &env.packet, now_ms)
                    .await
                    .unwrap();
            }
            tokio::task::yield_now().await;
            let a_ok = client_babel
                .table()
                .cached_route(ep_server.id())
                .is_some_and(|h| h.direct && h.neighbor == ep_server.id());
            let b_ok = server_babel
                .table()
                .cached_route(ep_client.id())
                .is_some_and(|h| h.direct && h.neighbor == ep_client.id());
            if a_ok && b_ok {
                learned = true;
                break;
            }
        }
        assert!(
            learned,
            "two nodes failed to learn each other's routes over NetTunnel.Babel"
        );

        drop(sub_c);
        ep_client.close().await;
        ep_server.close().await;
    })
    .await
    .expect("test timed out");
}

fn table_for(
    _local: EndpointId,
    _members: &Arc<Membership>,
    _vaddr: VirtualAddrConfig,
) -> std::sync::Arc<dyn RouteResolver> {
    std::sync::Arc::new(aisle_net::routing::StaticRouteTable::new())
}
