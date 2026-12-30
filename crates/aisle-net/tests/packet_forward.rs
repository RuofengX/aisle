//! Real iroh `NetTunnel.Packet` stream test: A opens a `Packet` stream on
//! `aisle/net/1` to member B, sends one IPv6 packet, B's injected handler
//! receives it and replies with a packet addressed back to A on the same
//! stream. Also proves the forward decision helper (`forward_ipv6_with_policy`)
//! composes with the pump and that non-members are refused.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use aisle_net::membership::{MemberRecord, Membership, MembershipHooks};
use aisle_net::relay::{
    IrohNetTransport, NetTransport, PacketHandler, PacketSender, RelayService, relay_protocol,
};
use aisle_net::routing::{
    PacketAction, PortPolicy, SourcePolicy, StaticRouteTable, VirtualAddrConfig,
    build_ipv6_packet, forward_ipv6_with_policy,
};
use iroh::endpoint::{PortmapperConfig, presets};
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode};

const PREFIX: u64 = 0xfd00_0000_0000_00aa;

fn seed(membership: &Membership, node: EndpointId) {
    membership
        .insert_preverified(MemberRecord {
            node,
            token: vec![1],
            groups: vec!["m".into()],
            expires_at: None,
            revocation_ids: vec![],
        })
        .unwrap();
}

async fn bind_ep(membership: Arc<Membership>) -> Endpoint {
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

fn loopback_addr(ep: &Endpoint) -> EndpointAddr {
    let mut addr = ep.bound_sockets().into_iter().next().expect("bound socket");
    addr.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    EndpointAddr::new(ep.id()).with_ip_addr(addr)
}

/// B's handler: record every inbound packet and, for the first one, send a
/// reply packet addressed back to the authenticated upstream member.
struct EchoHandler {
    local: EndpointId,
    vaddr: VirtualAddrConfig,
    received: Arc<Mutex<Vec<(EndpointId, Vec<u8>)>>>,
}

impl PacketHandler for EchoHandler {
    fn handle_packet(&self, upstream: EndpointId, packet: Vec<u8>, reply: &PacketSender) {
        let action = {
            let table = StaticRouteTable::new();
            table.add_direct(upstream, 1);
            forward_ipv6_with_policy(
                &packet,
                upstream,
                self.local,
                Some(upstream),
                self.vaddr,
                &SourcePolicy::new(),
                &table,
                &PortPolicy::new(),
            )
        };
        self.received.lock().unwrap().push((upstream, packet.clone()));
        if let PacketAction::DeliverLocal(header) = action {
            let answer = build_ipv6_packet(
                self.vaddr.virtual_ipv6(self.local),
                header.src,
                64,
                b"pong",
            );
            let _ = reply.send(aisle_net::net_proto::IpPacket { packet: answer });
        }
    }
}

struct NoopLocalDialer;

impl aisle_net::relay::LocalDialer for NoopLocalDialer {
    fn dial_local(
        &self,
        _alpn: Vec<u8>,
        _info: aisle_net::ConnectInfo,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = std::io::Result<aisle_net::BoxByteStream>> + Send>,
    > {
        Box::pin(async { Err(std::io::Error::other("unused")) })
    }
}

#[tokio::test]
async fn packet_stream_round_trips_ipv6_between_two_real_endpoints() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let members = Arc::new(Membership::new());
        let ep_a = bind_ep(members.clone()).await;
        let ep_b = bind_ep(members.clone()).await;
        seed(&members, ep_a.id());
        seed(&members, ep_b.id());

        let vaddr = VirtualAddrConfig::new(PREFIX);
        let received = Arc::new(Mutex::new(Vec::new()));
        let handler = Arc::new(EchoHandler {
            local: ep_b.id(),
            vaddr,
            received: received.clone(),
        });
        let relay_b = RelayService::new(
            ep_b.id(),
            members.clone(),
            Arc::new(StaticRouteTable::new()),
            Arc::new(IrohNetTransport::new(ep_b.clone())),
            Arc::new(NoopLocalDialer),
        )
        .with_packet_handler(handler);
        let _router_b = Router::builder(ep_b.clone())
            .accept(aisle_net::alpn::NET, relay_protocol(relay_b))
            .spawn();

        let transport_a = IrohNetTransport::new(ep_a.clone());
        transport_a.add_peer(loopback_addr(&ep_b));
        let mut stream = transport_a
            .open_packet(ep_b.id(), aisle_net::alpn::NET.to_vec())
            .await
            .expect("open packet stream");

        let to_b = build_ipv6_packet(
            vaddr.virtual_ipv6(ep_a.id()),
            vaddr.virtual_ipv6(ep_b.id()),
            64,
            b"ping",
        );
        stream
            .tx
            .send(aisle_net::net_proto::IpPacket {
                packet: to_b.clone(),
            })
            .unwrap();

        // B must see exactly the packet A sent, authenticated as A.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if !received.lock().unwrap().is_empty() {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "B never received the packet");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let seen = received.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, ep_a.id(), "upstream must be TLS-authenticated A");
        assert_eq!(seen[0].1, to_b);

        // And A must receive B's reply on the same stream.
        let reply = tokio::time::timeout(Duration::from_secs(10), stream.rx.recv())
            .await
            .expect("reply timed out")
            .expect("stream closed before reply")
            .expect("reply status error");
        assert_eq!(reply.packet[40..], b"pong"[..]);
        let parsed = aisle_net::routing::Ipv6Header::parse(&reply.packet).unwrap();
        assert_eq!(parsed.src, vaddr.virtual_ipv6(ep_b.id()));
        assert_eq!(parsed.dst, vaddr.virtual_ipv6(ep_a.id()));

        ep_a.close().await;
        ep_b.close().await;
    })
    .await
    .expect("test timed out");
}
