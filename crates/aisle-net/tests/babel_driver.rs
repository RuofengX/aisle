//! Runtime Babel outbound driver test: node A actively opens `NetTunnel.Babel`
//! over `aisle/net/1` to member neighbour B without B dialling A, and learns
//! routes automatically through the real Babel engine.

use std::sync::Arc;
use std::time::{Duration, Instant};

use aisle_net::babel::{BabelConfig, BabelNetNode, start_babel_link};
use aisle_net::membership::{MemberRecord, Membership, MembershipHooks};
use aisle_net::relay::{IrohNetTransport, NetTransport, RelayService};
use aisle_net::routing::VirtualAddrConfig;
use iroh::endpoint::{PortmapperConfig, presets};
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode};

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

#[derive(Debug)]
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
async fn outbound_driver_learns_routes_automatically_and_cleans_up_on_stop() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let members = Arc::new(Membership::new());
        let ep_a = bind_ep(members.clone()).await;
        let ep_b = bind_ep(members.clone()).await;
        seed(&members, ep_a.id());
        seed(&members, ep_b.id());

        let vaddr = VirtualAddrConfig::new(0xfdab_babe_0000_0000);
        let fast = BabelConfig {
            nominal_cost: 96,
            hello_interval_cs: 10,
            update_interval_cs: 40,
            sequence_number: Some(1),
        };
        let babel_a =
            BabelNetNode::new(ep_a.id(), vaddr, fast.clone(), Some(members.clone())).unwrap();
        let babel_b = BabelNetNode::new(ep_b.id(), vaddr, fast, Some(members.clone())).unwrap();

        // B hosts the NET ALPN relay protocol with its Babel table attached.
        // B never initiates a Babel connection to A.
        let resolver_b: Arc<dyn aisle_net::RouteResolver> = babel_b.table();
        let relay_b = RelayService::new(
            ep_b.id(),
            members.clone(),
            resolver_b,
            Arc::new(aisle_net::relay::IrohNetTransport::new(ep_b.clone())),
            Arc::new(NoopLocalDialer),
        )
        .with_babel(babel_b.table());
        let _router_b = Router::builder(ep_b.clone())
            .accept(
                aisle_net::alpn::NET,
                aisle_net::relay::relay_protocol(relay_b),
            )
            .spawn();

        // Wall-clock tickers for both engines so Hellos/Updates fire in real time.
        let tick_a = babel_a
            .table()
            .start_wall_clock_driver(Duration::from_millis(40));
        let tick_b = babel_b
            .table()
            .start_wall_clock_driver(Duration::from_millis(40));

        // A actively dials B through `start_babel_link` (runtime helper).
        let transport_a_direct = IrohNetTransport::new(ep_a.clone());
        transport_a_direct.add_peer(loopback_addr(&ep_b));
        let transport_a: Arc<dyn NetTransport> = Arc::new(transport_a_direct);

        let link = start_babel_link(babel_a.table(), transport_a, ep_b.id())
            .await
            .expect("start outbound Babel link");

        let deadline = Instant::now() + Duration::from_secs(15);
        let mut learned = false;
        while Instant::now() < deadline {
            let a_route = babel_a.table().cached_route(ep_b.id());
            let b_route = babel_b.table().cached_route(ep_a.id());
            if a_route.is_some_and(|h| h.direct && h.neighbor == ep_b.id())
                && b_route.is_some_and(|h| h.direct && h.neighbor == ep_a.id())
            {
                learned = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            learned,
            "A and B must learn each other's routes via active driver"
        );

        // Also prove A can route traffic to B via its learned Babel next hop:
        let hop = babel_a.table().cached_route(ep_b.id()).unwrap();
        assert_eq!(hop.neighbor, ep_b.id());

        // Stopping the link closes A's last stream subscription to B, which
        // brings the Babel interface down on the actor. Subsequent tick observes
        // the CloseStream already queued on the actor's mpsc.
        link.stop().await;
        // Barrier tick (u64::MAX = keep current clock) queued after CloseStream.
        babel_a.table().tick_at(u64::MAX).await.unwrap();
        let route_after_stop = babel_a.table().cached_route(ep_b.id());
        assert_eq!(
            route_after_stop, None,
            "after link.stop() A's route via that neighbour must be removed"
        );

        tick_a.abort();
        tick_b.abort();
        ep_a.close().await;
        ep_b.close().await;
    })
    .await
    .expect("test timed out");
}
