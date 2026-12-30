//! Real iroh-gossip tests for signed envelopes, nonce/replay handling, size
//! limit, BlobTicket references and custom ALPN propagation.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aisle_net::gossip::{
    GOSSIP_ALPN, GossipError, GossipHub, GossipVerifier, MAX_GOSSIP_ENVELOPE_BYTES,
    blob_ticket_from_payload, encode_signed, topic_id,
};
use aisle_net::membership::{MemberRecord, Membership, MembershipHooks};
use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::{PortmapperConfig, presets};
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

struct NodeCtx {
    ep: Endpoint,
    secret: SecretKey,
    members: Arc<Membership>,
    lookup: MemoryLookup,
    _router: Router,
    hub: GossipHub,
}

async fn setup_node(seed_byte: u8) -> NodeCtx {
    let secret = iroh::SecretKey::from_bytes(&key_bytes(seed_byte));
    let lookup = MemoryLookup::new();
    let members = Arc::new(Membership::new());
    let ep = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .portmapper_config(PortmapperConfig::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")
        .unwrap()
        .address_lookup(lookup.clone())
        .secret_key(secret.clone())
        .hooks(MembershipHooks::new(members.clone()))
        .bind()
        .await
        .expect("bind loopback endpoint");
    let hub = GossipHub::spawn(&ep, secret.clone(), Some(members.clone()));
    let router = Router::builder(ep.clone())
        .accept(GossipHub::alpn(), hub.protocol_handler())
        .spawn();
    NodeCtx {
        ep,
        secret,
        members,
        lookup,
        _router: router,
        hub,
    }
}

fn key_bytes(seed: u8) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0] = seed;
    b[31] = seed.wrapping_add(1);
    b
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
            token: vec![9, 9, 9],
            groups: vec!["gossip".into()],
            expires_at: None,
            revocation_ids: vec![],
        })
        .unwrap();
}

/// Pure verifier unit checks (nonce replay, expiry window, member gate, size).
#[tokio::test]
async fn gossip_verifier_rejects_forged_replayed_expired_nonmember_oversize() {
    let key_a = SecretKey::from_bytes(&key_bytes(11));
    let key_attacker = SecretKey::from_bytes(&key_bytes(12));
    let a = key_a.public();
    let outsider = SecretKey::generate().public();
    let members = Arc::new(Membership::new());
    seed(&members, a);

    let verifier = GossipVerifier::with_window(a, key_a.clone(), Some(members.clone()), 10_000);
    let topic = topic_id(b"aisle.test.lease");
    let now = now_ms();

    // Attacker knows A's EndpointId but signs with its own key -> BadSignature.
    // Build body bytes with A's public key manually via prost encoding.
    let body_bytes = prost::Message::encode_to_vec(&TestBody {
        topic_id: topic.as_bytes().to_vec(),
        sender: a.as_bytes().to_vec(),
        nonce: vec![7u8; 16],
        seq: 1,
        timestamp_ms: now,
        payload: b"forged".to_vec(),
    });
    let mut domain_bytes = b"aisle-gossip-envelope-v1\0".to_vec();
    domain_bytes.extend_from_slice(&body_bytes);
    let attacker_sig = key_attacker.sign(&domain_bytes).to_bytes().to_vec();
    let forged_wire = TestEnvelope {
        body: Some(TestBody {
            topic_id: topic.as_bytes().to_vec(),
            sender: a.as_bytes().to_vec(),
            nonce: vec![7u8; 16],
            seq: 1,
            timestamp_ms: now,
            payload: b"forged".to_vec(),
        }),
        signature: attacker_sig,
    };
    let forged = prost::Message::encode_to_vec(&forged_wire);
    assert_eq!(
        verifier.verify_at(&forged, now),
        Err(GossipError::BadSignature)
    );

    // Valid envelope verifies once, second replay with identical nonce fails.
    let nonce = [3u8; 16];
    let valid = encode_signed(&key_a, topic, nonce, 1, now, b"hello").unwrap();
    let first = verifier.verify_at(&valid, now).unwrap();
    assert_eq!(first.payload, b"hello");
    assert_eq!(first.sender, a);
    assert_eq!(
        verifier.verify_at(&valid, now),
        Err(GossipError::DuplicateNonce)
    );

    // Expired / outside-window timestamp is rejected.
    let stale = encode_signed(&key_a, topic, [4u8; 16], 2, now - 60_000, b"old").unwrap();
    assert_eq!(
        verifier.verify_at(&stale, now),
        Err(GossipError::OutsideWindow)
    );

    // Non-member sender with valid signature is rejected.
    let stranger_key = SecretKey::generate();
    let outsider_envelope = encode_signed(&stranger_key, topic, [5u8; 16], 1, now, b"hi").unwrap();
    assert_eq!(
        verifier.verify_at(&outsider_envelope, now),
        Err(GossipError::NotMember)
    );
    assert_ne!(outsider, key_attacker.public());

    // Oversize envelope rejected before gossip broadcast.
    let big = encode_signed(
        &key_a,
        topic,
        [6u8; 16],
        3,
        now,
        &vec![0u8; MAX_GOSSIP_ENVELOPE_BYTES + 10],
    );
    assert!(matches!(big, Err(GossipError::TooLarge(_))));
}

#[derive(Clone, PartialEq, prost::Message)]
struct TestBody {
    #[prost(bytes = "vec", tag = "1")]
    topic_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    sender: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    nonce: Vec<u8>,
    #[prost(uint64, tag = "4")]
    seq: u64,
    #[prost(uint64, tag = "5")]
    timestamp_ms: u64,
    #[prost(bytes = "vec", tag = "6")]
    payload: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
struct TestEnvelope {
    #[prost(message, optional, tag = "1")]
    body: Option<TestBody>,
    #[prost(bytes = "vec", tag = "2")]
    signature: Vec<u8>,
}

#[tokio::test]
async fn real_gossip_propagates_signed_messages_and_distinct_nonce_heartbeats() {
    tokio::time::timeout(Duration::from_secs(35), async {
        let n1 = setup_node(21).await;
        let n2 = setup_node(22).await;
        for m in [&n1.members, &n2.members] {
            seed(m, n1.ep.id());
            seed(m, n2.ep.id());
        }
        n1.lookup.add_endpoint_info(loopback_addr(&n2.ep));
        n2.lookup.add_endpoint_info(loopback_addr(&n1.ep));

        assert_eq!(GossipHub::alpn(), GOSSIP_ALPN);
        let t = topic_id(b"aisle.test.directory");

        let mut sub2 = n2.hub.subscribe(t, vec![]).await.expect("n2 subscribe");
        let sub1 = n1
            .hub
            .subscribe(t, vec![n2.ep.id()])
            .await
            .expect("n1 subscribe");

        // Wait until a direct gossip neighbour is connected on n1 by retrying
        // broadcasts until n2 receives one within the timeout.
        let mut first_msg = None;
        for _ in 0..30 {
            sub1.broadcast_payload(b"initial-join-probe")
                .await
                .expect("broadcast");
            if let Ok(Ok(Some(Ok(verified)))) =
                tokio::time::timeout(Duration::from_millis(400), sub2.recv_verified()).await
            {
                first_msg = Some(verified);
                break;
            }
        }
        let first = first_msg.expect("gossip peers formed a swarm and exchanged a signed message");
        assert_eq!(first.sender, n1.ep.id());
        assert_eq!(first.topic_id, t);

        // 1. Forged signature injected by A (signature bit flipped) is rejected
        // by B and never surfaces as Ok.
        let good =
            encode_signed(&n1.secret, t, [77u8; 16], 99, now_ms(), b"forged-payload").unwrap();
        let mut tampered = good.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        sub1.broadcast_raw(tampered).await.unwrap();
        sub1.broadcast_payload(b"after-forgery").await.unwrap();

        let mut saw_bad_sig = false;
        let mut saw_after = false;
        for _ in 0..4 {
            if let Ok(Ok(Some(item))) =
                tokio::time::timeout(Duration::from_secs(5), sub2.recv_verified()).await
            {
                match item {
                    Ok(v) if v.payload == b"after-forgery" => {
                        saw_after = true;
                        break;
                    }
                    Ok(v) if v.payload == b"forged-payload" => {
                        panic!("forged payload surfaced as verified: {v:?}");
                    }
                    Err(GossipError::BadSignature) => saw_bad_sig = true,
                    _ => {}
                }
            } else {
                break;
            }
        }
        assert!(saw_bad_sig, "receiver must reject forged Ed25519 signature");
        assert!(saw_after, "subsequent valid message still delivered");

        // 2. Identical heartbeat payload with distinct nonces is NOT deduped:
        // both arrive well inside gossip's 90-second identical-byte window.
        let n_a = sub1.broadcast_payload(b"periodic-heartbeat").await.unwrap();
        let n_b = sub1.broadcast_payload(b"periodic-heartbeat").await.unwrap();
        assert_ne!(n_a, n_b, "each heartbeat envelope gets a fresh nonce");

        let mut got_nonces = Vec::new();
        for _ in 0..10 {
            if got_nonces.len() == 2 {
                break;
            }
            if let Ok(Ok(Some(Ok(v)))) =
                tokio::time::timeout(Duration::from_secs(5), sub2.recv_verified()).await
            {
                if v.payload == b"periodic-heartbeat" {
                    got_nonces.push(v.nonce);
                }
            }
        }
        got_nonces.sort();
        got_nonces.dedup();
        assert_eq!(
            got_nonces.len(),
            2,
            "two identical-payload heartbeats with distinct nonces must both arrive"
        );
        assert!(got_nonces.contains(&n_a) && got_nonces.contains(&n_b));

        // 3. Large blob referenced by BlobTicket (never inline bytes).
        let secret_blob_hash = iroh_blobs::Hash::new(b"large-content-hash");
        let ticket = iroh_blobs::ticket::BlobTicket::new(
            loopback_addr(&n1.ep),
            secret_blob_hash,
            iroh_blobs::BlobFormat::Raw,
        );
        let ticket_text_len = ticket.to_string().len();
        assert!(ticket_text_len < MAX_GOSSIP_ENVELOPE_BYTES);
        sub1.broadcast_blob_ticket(&ticket).await.unwrap();
        let mut got_ticket = false;
        for _ in 0..8 {
            if let Ok(Ok(Some(Ok(v)))) =
                tokio::time::timeout(Duration::from_secs(5), sub2.recv_verified()).await
            {
                if let Ok(parsed) = blob_ticket_from_payload(&v.payload) {
                    assert_eq!(parsed.hash(), ticket.hash());
                    assert_eq!(parsed.addr().id, ticket.addr().id);
                    got_ticket = true;
                    break;
                }
            }
        }
        assert!(
            got_ticket,
            "BlobTicket reference must propagate over gossip"
        );

        // 4. Oversize payload rejected locally by SignedTopic before sending.
        assert!(matches!(
            sub1.broadcast_payload(&vec![0u8; MAX_GOSSIP_ENVELOPE_BYTES + 200])
                .await,
            Err(GossipError::TooLarge(_))
        ));

        n1.hub.shutdown().await.ok();
        n2.hub.shutdown().await.ok();
        n1.ep.close().await;
        n2.ep.close().await;
    })
    .await
    .expect("test timed out");
}
