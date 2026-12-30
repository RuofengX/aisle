//! Discovery, relay policy, EndpointTicket and MemoryLookup tests.
//!
//! No test contacts external n0 services (default config never connects to
//! them; `allow_n0_public_services` status is checked via pure `status()`).

use std::net::IpAddr;
use std::time::Duration;

use aisle_net::discovery::{
    DiscoveryError, EndpointConfig, decode_endpoint_ticket, encode_endpoint_ticket,
    parse_relay_url, relay_mode_for,
};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{EndpointAddr, RelayMode};

#[derive(Debug, Clone, Copy)]
struct Echo;

impl ProtocolHandler for Echo {
    async fn accept(&self, conn: iroh::endpoint::Connection) -> Result<(), AcceptError> {
        let (mut send, mut recv) = conn.accept_bi().await?;
        let data = recv
            .read_to_end(1024)
            .await
            .map_err(AcceptError::from_err)?;
        send.write_all(&data).await.map_err(AcceptError::from_err)?;
        send.finish().map_err(AcceptError::from_err)?;
        conn.closed().await;
        Ok(())
    }
}

#[tokio::test]
async fn default_config_is_minimal_no_n0_and_relays_custom_only() {
    // Pure status / config checks (no n0 traffic possible).
    let cfg = EndpointConfig::default();
    assert!(!cfg.allow_n0_public_services);
    let status = cfg.status();
    assert!(!status.uses_public_n0);
    assert_eq!(status.relay_mode_kind, "disabled");
    assert!(status.public_services_notice.is_none());

    // Opt-in flag marks public services in status.
    let n0_cfg = EndpointConfig {
        allow_n0_public_services: true,
        ..Default::default()
    };
    let n0_status = n0_cfg.status();
    assert!(n0_status.uses_public_n0);
    assert!(n0_status.public_services_notice.is_some());

    // Custom relay map contains only configured self-hosted URLs.
    let urls = vec![
        "https://relay-a.mynet.example.com".to_string(),
        "https://relay-b.mynet.example.com:8443".to_string(),
    ];
    let mode = relay_mode_for(&urls).unwrap();
    match mode {
        RelayMode::Custom(map) => {
            let got = map.urls::<Vec<_>>();
            assert_eq!(got.len(), 2);
            for u in got {
                let s = u.to_string();
                assert!(!s.contains("iroh.link"), "n0 relay leaked: {s}");
            }
        }
        other => panic!("expected RelayMode::Custom, got {other:?}"),
    }
    assert!(matches!(relay_mode_for(&[]).unwrap(), RelayMode::Disabled));

    // Default minimal bind on loopback does not connect to any relay.
    let mut bound_cfg = EndpointConfig {
        loopback_only: true,
        ..Default::default()
    };
    bound_cfg.bind_socket = Some("127.0.0.1:0".into());
    let ep = bound_cfg.bind(None, None).await.expect("bind minimal");
    assert!(!ep.status.uses_public_n0);
    for sock in ep.endpoint.bound_sockets() {
        assert_eq!(sock.ip(), IpAddr::from([127, 0, 0, 1]));
    }
    ep.endpoint.close().await;
}

#[tokio::test]
async fn endpoint_ticket_roundtrip_and_memory_lookup_out_of_band_connect() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let cfg_a = EndpointConfig {
            loopback_only: true,
            bind_socket: Some("127.0.0.1:0".into()),
            ..Default::default()
        };
        let server = cfg_a.bind(None, None).await.unwrap();
        let _router = Router::builder(server.endpoint.clone())
            .accept(b"aisle/echo-test/1", Echo)
            .spawn();

        // Ticket roundtrip via official iroh-tickets string encoding.
        let addr = server.local_addr();
        let ticket = encode_endpoint_ticket(&addr);
        assert!(
            ticket.starts_with("endpoint"),
            "official ticket prefix: {ticket}"
        );
        let decoded = decode_endpoint_ticket(&ticket).unwrap();
        assert_eq!(decoded.id, addr.id);
        assert_eq!(
            decoded.ip_addrs().copied().collect::<Vec<_>>(),
            addr.ip_addrs().copied().collect::<Vec<_>>()
        );

        // Bad ticket string rejected cleanly.
        assert!(matches!(
            decode_endpoint_ticket("not-a-ticket"),
            Err(DiscoveryError::Ticket(_))
        ));

        // Client receives ONLY the ticket string out-of-band, feeds MemoryLookup,
        // and dials id-only EndpointAddr via iroh lookup.
        let client = cfg_a.bind(None, None).await.unwrap();
        client.add_peer_ticket_str(&ticket).unwrap();
        let conn = client
            .endpoint
            .connect(EndpointAddr::new(decoded.id), b"aisle/echo-test/1")
            .await
            .expect("connect via MemoryLookup from ticket");
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(b"via-ticket").await.unwrap();
        send.finish().unwrap();
        let mut out = Vec::new();
        while let Some(chunk) = recv.read_chunk(64).await.unwrap() {
            out.extend_from_slice(chunk.as_ref());
        }
        assert_eq!(out, b"via-ticket");
        conn.close(iroh::endpoint::VarInt::from_u32(0), b"done");

        // Also verify custom relay URLs reflected in bound status.
        let cfg_rel = EndpointConfig {
            loopback_only: true,
            bind_socket: Some("127.0.0.1:0".into()),
            relay_urls: vec!["https://relay-self.mynet.example".into()],
            ..Default::default()
        };
        let ep_rel = cfg_rel.bind(None, None).await.unwrap();
        assert_eq!(ep_rel.status.relay_mode_kind, "custom");
        assert_eq!(ep_rel.status.relay_urls, cfg_rel.relay_urls);
        ep_rel.endpoint.close().await;

        client.endpoint.close().await;
        server.endpoint.close().await;
    })
    .await
    .expect("test timed out");
}

#[tokio::test]
async fn mdns_dns_and_self_hosted_pkarr_lookups_build_and_register() {
    // DNS self-hosted lookup + mDNS build/registration (no cross-host multicast
    // claim; only verifies build + registration path on this host).
    let cfg = EndpointConfig {
        loopback_only: true,
        bind_socket: Some("127.0.0.1:0".into()),
        enable_mdns: true,
        dns_origin_domain: Some("endpoints.mynet.example".into()),
        mdns_service_name: None,
        ..Default::default()
    };
    let ep = cfg
        .bind(None, None)
        .await
        .expect("bind with mdns + self-hosted DNS lookup");
    assert!(ep.status.discovery_sources.iter().any(|s| s == "mdns"));
    assert!(
        ep.status
            .discovery_sources
            .iter()
            .any(|s| s == "dns:endpoints.mynet.example")
    );

    // mDNS direct builder API check (official 0.6.x crate) — build separately
    // on another loopback endpoint and assert it constructs.
    let ep_raw = cfg
        .builder(None, &ep.memory_lookup, None)
        .unwrap()
        .bind()
        .await
        .unwrap();
    let mdns = iroh_mdns_address_lookup::MdnsAddressLookup::builder()
        .build(ep_raw.id())
        .expect("official MdnsAddressLookup::builder().build()");
    ep_raw.address_lookup().unwrap().add(mdns.clone());
    drop(mdns);

    // Self-hosted pkarr URL config: use a local URL string that parses cleanly.
    // Construct without relying on external reachability (publisher/resolver
    // build offline and register in address_lookup services).
    let pkarr_cfg = EndpointConfig {
        loopback_only: true,
        bind_socket: Some("127.0.0.1:0".into()),
        pkarr_relay_url: Some("https://pkarr.mynet.example".into()),
        ..Default::default()
    };
    let pk_ep = pkarr_cfg
        .bind(None, None)
        .await
        .expect("bind pkarr lookup config");
    assert!(
        pk_ep
            .status
            .discovery_sources
            .iter()
            .any(|s| s.starts_with("pkarr:"))
    );

    // n0 domain strings rejected unless explicit n0 opt-in.
    let bad_dns = EndpointConfig {
        dns_origin_domain: Some("endpoints.iroh.link".into()),
        loopback_only: true,
        ..Default::default()
    };
    assert!(matches!(
        bad_dns.bind(None, None).await,
        Err(DiscoveryError::N0DomainRequiresOptIn)
    ));

    assert!(parse_relay_url("https://relay-self.mynet.example").is_ok());

    ep_raw.close().await;
    pk_ep.endpoint.close().await;
    ep.endpoint.close().await;
}
