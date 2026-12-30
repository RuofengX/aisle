//! End-to-end tests for `AuthzMemberVerifier` (real `biscuit-auth` tokens with
//! the exact `aisle-authz` member schema) and the production `JoinService` on
//! `b"aisle/join/1"` across real iroh endpoints.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aisle_net::alpn;
use aisle_net::duplex::grpc_channel;
use aisle_net::join::{JoinBootstrapService, JoinProtocol, call_join, encode_token_base64url};
use aisle_net::join_proto::join_service_client::JoinServiceClient;
use aisle_net::membership::{JoinError, Membership, MembershipHooks, VerifiedMember};
use aisle_net::verifier::{AuthzMemberVerifier, VerifierErrorKind};
use biscuit_auth::builder::{fact, string};
use biscuit_auth::builder_ext::BuilderExt;
use biscuit_auth::{Algorithm, Biscuit, PrivateKey};
use iroh::endpoint::{Connection, PortmapperConfig, presets};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey};

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn hex32(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn mint_member_token(
    root: &PrivateKey,
    node: EndpointId,
    groups: &[&str],
    now: i64,
    ttl_secs: i64,
) -> Vec<u8> {
    let mut builder = Biscuit::builder()
        .fact(fact("node", &[string(&hex32(node.as_bytes()))]))
        .expect("node fact");
    for g in groups {
        builder = builder
            .fact(fact("group", &[string(g)]))
            .expect("group fact");
    }
    let exp = if ttl_secs >= 0 {
        now + ttl_secs
    } else {
        now - ttl_secs.abs()
    };
    let exp = exp.max(0) as u64;
    builder = builder.check_expiration_date(UNIX_EPOCH + Duration::from_secs(exp));
    let token = builder.build(root).expect("build biscuit");
    token.to_vec().expect("serialize biscuit")
}

#[tokio::test]
async fn authz_biscuit_verifier_enforces_sig_node_ttl_revocation_and_groups() {
    let root_seed = [11u8; 32];
    let root = PrivateKey::from_bytes(&root_seed, Algorithm::Ed25519).unwrap();
    let root_pub: [u8; 32] = root.public().to_bytes().to_vec().try_into().unwrap();

    let wrong_root = PrivateKey::from_bytes(&[99u8; 32], Algorithm::Ed25519).unwrap();

    let revoked = Arc::new(std::sync::RwLock::new(HashSet::<Vec<u8>>::new()));
    let now = now_unix();
    let now_arc = Arc::new(move || now);
    let verifier =
        AuthzMemberVerifier::with_root_public_key_clock(root_pub, revoked.clone(), now_arc);

    let owner = SecretKey::generate().public();
    let thief = SecretKey::generate().public();

    // Valid token with groups verifies and binds.
    let token = mint_member_token(&root, owner, &["dev", "ops"], now, 3600);
    let rec = Membership::new();
    let rec = rec
        .join_with_token(&verifier, &token, owner)
        .expect("owner join");
    assert_eq!(rec.node, owner);
    assert_eq!(
        rec.groups,
        vec!["dev".to_string(), "ops".to_string()],
        "groups sorted"
    );
    assert!(rec.expires_at.is_some());
    assert_eq!(rec.revocation_ids.len(), 1);

    // Stolen token presented by another TLS peer -> NodeMismatch.
    let mismatch_membership = Membership::new();
    match mismatch_membership.join_with_token(&verifier, &token, thief) {
        Err(JoinError::Verify(e)) => assert_eq!(e.kind, VerifierErrorKind::NodeMismatch),
        other => panic!("expected node mismatch, got {other:?}"),
    }

    // Token signed by wrong root key -> Unauthenticated.
    let forged = mint_member_token(&wrong_root, owner, &["ops"], now, 3600);
    match Membership::new().join_with_token(&verifier, &forged, owner) {
        Err(JoinError::Verify(e)) => assert_eq!(e.kind, VerifierErrorKind::Unauthenticated),
        other => panic!("expected signature error, got {other:?}"),
    }

    // Expired token -> Expired.
    let expired = mint_member_token(&root, owner, &["ops"], now - 100, 10);
    match Membership::new().join_with_token(&verifier, &expired, owner) {
        Err(JoinError::Verify(e)) => assert_eq!(e.kind, VerifierErrorKind::Expired),
        other => panic!("expected expiry error, got {other:?}"),
    }

    // Revocation identifier of authority block revokes token.
    let token2 = mint_member_token(&root, owner, &["ops"], now, 3600);
    {
        let biscuit = Biscuit::from(&token2, &root.public()).unwrap();
        revoked
            .write()
            .unwrap()
            .insert(biscuit.revocation_identifiers()[0].clone());
    }
    match Membership::new().join_with_token(&verifier, &token2, owner) {
        Err(JoinError::Verify(e)) => assert_eq!(e.kind, VerifierErrorKind::Revoked),
        other => panic!("expected revoked error, got {other:?}"),
    }

    // Generic closure wrapper (`AuthzMemberVerifier::new`) with custom error.
    let custom = AuthzMemberVerifier::new(move |bytes: &[u8], _peer: EndpointId| {
        if bytes == b"ok" {
            Ok(VerifiedMember {
                node: owner,
                groups: vec![],
                expires_at: None,
                revocation_ids: vec![],
            })
        } else {
            Err("bad".to_string())
        }
    });
    use aisle_net::membership::MemberTokenVerifier;
    assert_eq!(custom.verify_for_peer(b"ok", owner).unwrap().node, owner);
    assert!(custom.verify_for_peer(b"no", owner).is_err());
}

#[derive(Debug, Clone, Copy)]
struct Echo;

impl ProtocolHandler for Echo {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let (mut send, mut recv) = conn.accept_bi().await?;
        let data = recv
            .read_to_end(4096)
            .await
            .map_err(AcceptError::from_err)?;
        send.write_all(&data).await.map_err(AcceptError::from_err)?;
        send.finish().map_err(AcceptError::from_err)?;
        conn.closed().await;
        Ok(())
    }
}

async fn bind_member_ep(membership: Arc<Membership>) -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .portmapper_config(PortmapperConfig::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")
        .unwrap()
        .hooks(MembershipHooks::new(membership))
        .bind()
        .await
        .expect("bind member endpoint")
}

fn loopback_addr(ep: &Endpoint) -> EndpointAddr {
    let mut addr = ep.bound_sockets().into_iter().next().unwrap();
    addr.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    EndpointAddr::new(ep.id()).with_ip_addr(addr)
}

async fn try_business_roundtrip(from: &Endpoint, to: &Endpoint) -> bool {
    let Ok(conn) = tokio::time::timeout(
        Duration::from_secs(4),
        from.connect(loopback_addr(to), alpn::GRPC),
    )
    .await
    .expect("business connect timed out") else {
        return false;
    };
    let res = tokio::time::timeout(Duration::from_secs(3), async {
        let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
        send.write_all(b"svc").await.map_err(|e| e.to_string())?;
        send.finish().map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        while let Some(chunk) = recv.read_chunk(64).await.map_err(|e| e.to_string())? {
            out.extend_from_slice(chunk.as_ref());
        }
        Ok::<Vec<u8>, String>(out)
    })
    .await;
    let ok = res
        .map(|r| r.as_ref().map(|v| v.as_slice() == b"svc").unwrap_or(false))
        .unwrap_or(false);
    conn.close(iroh::endpoint::VarInt::from_u32(0), b"done");
    ok
}

#[tokio::test]
async fn real_three_node_join_flow_and_synced_business_connectivity() {
    tokio::time::timeout(Duration::from_secs(45), async {
        // Three nodes: S (bootstrap), C (existing online member), B (applicant
        // who is initially a stranger to S's membership table).
        let s_members = Arc::new(Membership::new());
        let c_members = Arc::new(Membership::new());
        let b_members = Arc::new(Membership::new());

        let ep_s = bind_member_ep(s_members.clone()).await;
        let ep_c = bind_member_ep(c_members.clone()).await;
        let ep_b = bind_member_ep(b_members.clone()).await;

        // S and C already trust each other; B's table trusts S so it can dial
        // business ALPN on S after joining. C not in B's table yet (only learns
        // C through directory sync).
        let s_id = ep_s.id();
        let c_id = ep_c.id();
        let b_id = ep_b.id();
        s_members
            .join_with_token(&StaticVerifier, &[], s_id)
            .unwrap();
        s_members
            .join_with_token(&StaticVerifier, &[], c_id)
            .unwrap();
        c_members
            .join_with_token(&StaticVerifier, &[], s_id)
            .unwrap();
        c_members
            .join_with_token(&StaticVerifier, &[], c_id)
            .unwrap();
        b_members
            .join_with_token(&StaticVerifier, &[], s_id)
            .unwrap();

        // Root key signs member tokens.
        let root = PrivateKey::from_bytes(&[42u8; 32], Algorithm::Ed25519).unwrap();
        let root_pub: [u8; 32] = root.public().to_bytes().to_vec().try_into().unwrap();
        let verifier = Arc::new(AuthzMemberVerifier::with_root_public_key(
            root_pub,
            Arc::new(std::sync::RwLock::new(HashSet::new())),
        ));

        let service = JoinBootstrapService::with_authz_verifier(
            s_id,
            "aisle-test-network",
            s_members.clone(),
            verifier.clone(),
        );
        let mut change_rx = service.subscribe_member_changes();
        let protocol = JoinProtocol::new(service);

        let s_members_for_echo = s_members.clone();
        let _router_s = Router::builder(ep_s.clone())
            .accept(alpn::JOIN, protocol)
            .accept(alpn::GRPC, Echo)
            .spawn();
        let _router_c = Router::builder(ep_c.clone())
            .accept(alpn::GRPC, Echo)
            .spawn();
        let _router_b = Router::builder(ep_b.clone())
            .accept(alpn::GRPC, Echo)
            .spawn();
        let _ = s_members_for_echo;

        let s_addr = loopback_addr(&ep_s);

        // 1. Stranger B can ONLY reach join ALPN on S, not business ALPN.
        assert!(!s_members.is_member(b_id));
        // after_handshake closes non-members: either connect() fails directly
        // or the close frame races with connect(), so no application byte can
        // round-trip on a business ALPN before join.
        assert!(
            !try_business_roundtrip(&ep_b, &ep_s).await,
            "stranger must not complete any business ALPN exchange"
        );

        // Helper to make a join gRPC channel on the join ALPN.
        let dial_join = || async {
            let conn = ep_b
                .connect(s_addr.clone(), alpn::JOIN)
                .await
                .expect("join ALPN open to non-member");
            (conn.clone(), grpc_channel(conn))
        };

        // Handshake works pre-join and does not leak member list.
        {
            let (_keep, ch) = dial_join().await;
            let mut client = JoinServiceClient::new(ch);
            let hs = client
                .handshake(aisle_net::join_proto::JoinHandshakeRequest {})
                .await
                .unwrap()
                .into_inner();
            assert_eq!(hs.network_name, "aisle-test-network");
            assert_eq!(hs.endpoint_id_hex, hex32(s_id.as_bytes()));
        }

        // 2a. Thief token: B presents C's validly-signed token (node = C,
        // TLS remote = B). Must fail PERMISSION_DENIED and not register C/B.
        let c_token = mint_member_token(&root, c_id, &["member"], now_unix(), 3600);
        {
            let (keep, ch) = dial_join().await;
            let status = call_join(ch, &c_token, "imposter")
                .await
                .expect_err("stolen token must be rejected");
            assert_eq!(status.code(), tonic::Code::PermissionDenied, "{status}");
            drop(keep);
        }
        assert!(!s_members.is_member(b_id));

        // 2b. Forged signature: B presents a token signed by wrong root key
        // whose node IS B -> UNAUTHENTICATED.
        let wrong_root = PrivateKey::from_bytes(&[88u8; 32], Algorithm::Ed25519).unwrap();
        let forged_token = mint_member_token(&wrong_root, b_id, &["member"], now_unix(), 3600);
        {
            let (keep, ch) = dial_join().await;
            let status = call_join(ch, &forged_token, "forger")
                .await
                .expect_err("forged signature must be rejected");
            assert_eq!(status.code(), tonic::Code::Unauthenticated, "{status}");
            drop(keep);
        }
        assert!(!s_members.is_member(b_id));

        // 3. Correct root-signed token for B succeeds over real gRPC and S
        // now admits B on business ALPN.
        let b_token = mint_member_token(&root, b_id, &["member"], now_unix(), 3600);
        let resp = {
            let (keep, ch) = dial_join().await;
            let r = call_join(ch, &b_token, "applicant-b").await.unwrap();
            keep.close(iroh::endpoint::VarInt::from_u32(0), b"done");
            r
        };
        assert_eq!(resp.endpoint_id_hex, hex32(b_id.as_bytes()));
        assert!(resp.known_members >= 3);
        assert!(s_members.is_member(b_id));

        // Drain the MemberChangeEvent emitted by Join and assert it carries B.
        let event = tokio::time::timeout(Duration::from_secs(2), change_rx.recv())
            .await
            .expect("change event timeout")
            .expect("change event received");
        let aisle_net::join::MemberChangeEvent::Added(record_for_b) = event;
        assert_eq!(record_for_b.node, b_id);

        // B immediately accesses business ALPN on bootstrap S.
        assert!(
            try_business_roundtrip(&ep_b, &ep_s).await,
            "B->S business ALPN"
        );

        // 4. Sync distribution: internal sync bridge delivers validated member
        // records to C (via Membership::insert_preverified / join_with_token)
        // and gives B the directory entry for C. Then B and C interoperate on
        // business ALPN without touching each other before sync.
        assert!(!c_members.is_member(b_id), "C learns B only via sync");
        assert!(!b_members.is_member(c_id), "B learns C only via sync");

        // Simulate sync payload: raw Biscuit token bytes of B delivered through
        // internal channel -> C re-verifies with root verifier against B's id.
        assert!(record_for_b.token == b_token);
        c_members
            .join_with_token(&*verifier, &record_for_b.token, b_id)
            .unwrap();
        // C's existing member record delivered to B from S's directory.
        let c_record = s_members.get(c_id).unwrap();
        b_members
            .insert_preverified(c_record)
            .expect("insert C into B directory");

        assert!(c_members.is_member(b_id));
        assert!(b_members.is_member(c_id));
        assert!(
            try_business_roundtrip(&ep_c, &ep_b).await,
            "C->B business ALPN after sync"
        );
        assert!(
            try_business_roundtrip(&ep_b, &ep_c).await,
            "B->C business ALPN after sync"
        );

        // Also prove a non-join stranger (fresh node D with NO valid token)
        // still cannot pass business hook.
        let d_members = Arc::new(Membership::new());
        let ep_d = bind_member_ep(d_members).await;
        assert!(!try_business_roundtrip(&ep_d, &ep_s).await);

        // Base64 url codec sanity.
        assert_eq!(
            aisle_net::join::decode_token_base64url(&encode_token_base64url(&b_token)).unwrap(),
            b_token
        );

        ep_s.close().await;
        ep_c.close().await;
        ep_b.close().await;
        ep_d.close().await;
    })
    .await
    .expect("test timed out");
}

// Minimal deterministic verifier for seeding bootstrap tables in the test.
struct StaticVerifier;
impl aisle_net::membership::MemberTokenVerifier for StaticVerifier {
    type Error = String;
    fn verify(&self, _: &[u8]) -> Result<VerifiedMember, String> {
        Err("unused".into())
    }
    fn verify_for_peer(&self, _: &[u8], peer: EndpointId) -> Result<VerifiedMember, String> {
        Ok(VerifiedMember {
            node: peer,
            groups: vec!["member".into()],
            expires_at: None,
            revocation_ids: vec![],
        })
    }
}
