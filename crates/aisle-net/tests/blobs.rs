//! Real two-endpoint tests for `iroh-blobs` (0.105.x) FsStore distribution,
//! BLAKE3 integrity on tampered bytes, tag pinning, and interception ACL.

use std::sync::Arc;
use std::time::Duration;

use aisle_net::blobs::{BlobAccessPolicy, BlobNode, MemberBlobPolicy};
use aisle_net::membership::{MemberRecord, Membership, MembershipHooks};
use futures_util::StreamExt;
use iroh::endpoint::{PortmapperConfig, presets};
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointId, RelayMode};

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

fn seed(membership: &Membership, node: EndpointId) {
    membership
        .insert_preverified(MemberRecord {
            node,
            token: b"member-token".to_vec(),
            groups: vec!["default".into()],
            expires_at: None,
            revocation_ids: vec![],
        })
        .unwrap();
}

fn test_bytes(len: usize, seed: u8) -> Vec<u8> {
    let mut v = Vec::with_capacity(len);
    let mut x = u64::from(seed) + 1;
    for _ in 0..len {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        v.push((x >> 56) as u8);
    }
    v
}

#[tokio::test]
async fn two_node_256kb_blob_pull_pin_and_blake3_tamper() {
    tokio::time::timeout(Duration::from_secs(40), async {
        let a_members = Arc::new(Membership::new());
        let b_members = Arc::new(Membership::new());
        let ep_a = bind_ep(a_members.clone()).await; // provider A
        let ep_b = bind_ep(b_members.clone()).await; // consumer B
        seed(&a_members, ep_b.id());
        seed(&b_members, ep_a.id());

        let tmp_a = tempfile::tempdir().unwrap();
        let tmp_b = tempfile::tempdir().unwrap();

        let blobs_a = BlobNode::open(
            tmp_a.path(),
            ep_a.clone(),
            Some(a_members.clone()),
            Arc::new(MemberBlobPolicy),
        )
        .await
        .expect("open provider blobs");
        let blobs_b = BlobNode::open(
            tmp_b.path(),
            ep_b.clone(),
            Some(b_members.clone()),
            Arc::new(MemberBlobPolicy),
        )
        .await
        .expect("open consumer blobs");

        let _router_a = Router::builder(ep_a.clone())
            .accept(BlobNode::alpn(), blobs_a.protocol())
            .spawn();

        // 256 KiB blob (> 4096 bytes by far, above inline threshold so `.data` file).
        let data = test_bytes(256 * 1024, 42);
        let ticket = blobs_a.put_bytes(&data, b"release-v1").await.unwrap();
        assert_eq!(data.len(), 262_144);
        assert_eq!(blake3::hash(&data).as_bytes(), ticket.hash().as_bytes());

        // B pulls over iroh-blobs and pins under its own tag.
        let got = blobs_b
            .get_and_pin(&ticket, b"pinned-release-v1")
            .await
            .expect("256KB pull succeeds");
        assert_eq!(got, data);
        assert!(blobs_b.has_blob(ticket.hash()).await);
        // Local BLAKE3 check on the pulled bytes too.
        assert_eq!(blake3::hash(&got).as_bytes(), ticket.hash().as_bytes());

        // Tag is persisted in the FsStore tag table (protects from GC).
        let mut tag_stream = blobs_b
            .store()
            .tags()
            .list_range(b"pinned-release-v1"[..].to_vec()..=b"pinned-release-v1"[..].to_vec())
            .await
            .expect("list tags");
        let mut found = false;
        while let Some(item) = tag_stream.next().await {
            let info = item.expect("tag entry");
            if info.name.as_ref() == b"pinned-release-v1" {
                assert_eq!(info.hash, ticket.hash());
                found = true;
            }
        }
        assert!(found, "named pin tag must exist after download");

        // Tamper a byte inside provider's stored `.data` file for a second blob.
        let data2 = test_bytes(256 * 1024, 99);
        let ticket2 = blobs_a.put_bytes(&data2, b"tamper-me").await.unwrap();
        let data_file = tmp_a
            .path()
            .join("data")
            .join(format!("{}.data", ticket2.hash().to_hex()));
        assert!(
            data_file.exists(),
            "expected stored data file {data_file:?}"
        );
        let mut raw = std::fs::read(&data_file).unwrap();
        assert_eq!(raw.len(), data2.len());
        raw[64 * 1024] ^= 0xff; // single byte flip
        std::fs::write(&data_file, &raw).unwrap();
        assert_ne!(blake3::hash(&raw).as_bytes(), ticket2.hash().as_bytes());

        // Client BLAKE3/bao verification must reject the tampered transfer.
        let pull_result = blobs_b.get_and_pin(&ticket2, b"tampered").await;
        assert!(
            pull_result.is_err(),
            "tampered bytes must fail hash verification"
        );
        assert!(
            !blobs_b.has_blob(ticket2.hash()).await,
            "unverified bytes must not be pinned in consumer store"
        );

        ep_a.close().await;
        ep_b.close().await;
    })
    .await
    .expect("test timed out");
}

/// Policy allowing everything except a chosen set of hashes.
struct DenyHashes {
    denied: Vec<iroh_blobs::Hash>,
}

impl BlobAccessPolicy for DenyHashes {
    fn allow_get(&self, _peer: EndpointId, hash: iroh_blobs::Hash) -> bool {
        !self.denied.contains(&hash)
    }
}

#[tokio::test]
async fn unauthorized_stranger_and_intercept_policy_are_rejected() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let prov_members = Arc::new(Membership::new());
        let member_client_members = Arc::new(Membership::new());
        let stranger_members = Arc::new(Membership::new());

        let ep_prov = bind_ep(prov_members.clone()).await;
        let ep_member = bind_ep(member_client_members.clone()).await;
        let ep_stranger = bind_ep(stranger_members.clone()).await;

        seed(&prov_members, ep_member.id()); // stranger NOT in provider's table
        seed(&member_client_members, ep_prov.id());
        seed(&stranger_members, ep_prov.id()); // stranger trusts provider, one-way

        let tmp_p = tempfile::tempdir().unwrap();
        let tmp_m = tempfile::tempdir().unwrap();
        let tmp_s = tempfile::tempdir().unwrap();

        let pub_data = test_bytes(32 * 1024, 1);
        let secret_data = test_bytes(32 * 1024, 2);

        let pub_hash_probe = iroh_blobs::Hash::new(&pub_data);
        let secret_hash = iroh_blobs::Hash::new(&secret_data);
        let provider_blobs = BlobNode::open(
            tmp_p.path(),
            ep_prov.clone(),
            Some(prov_members.clone()),
            Arc::new(DenyHashes {
                denied: vec![secret_hash],
            }),
        )
        .await
        .unwrap();
        let member_blobs = BlobNode::open(
            tmp_m.path(),
            ep_member.clone(),
            Some(member_client_members.clone()),
            Arc::new(MemberBlobPolicy),
        )
        .await
        .unwrap();
        let stranger_blobs = BlobNode::open(
            tmp_s.path(),
            ep_stranger.clone(),
            Some(stranger_members.clone()),
            Arc::new(MemberBlobPolicy),
        )
        .await
        .unwrap();

        let ticket_pub = provider_blobs.put_bytes(&pub_data, b"pub").await.unwrap();
        let ticket_secret = provider_blobs
            .put_bytes(&secret_data, b"secret")
            .await
            .unwrap();
        assert_eq!(ticket_pub.hash(), pub_hash_probe);

        let _router_prov = Router::builder(ep_prov.clone())
            .accept(BlobNode::alpn(), provider_blobs.protocol())
            .spawn();

        // 1. Stranger: provider EndpointHooks reject non-member on blobs ALPN.
        let stranger_pull = stranger_blobs.get_and_pin(&ticket_pub, b"x").await;
        assert!(stranger_pull.is_err(), "stranger must not read blobs");

        // 2. Member reading policy-allowed hash: succeeds.
        let ok_pull = member_blobs.get_and_pin(&ticket_pub, b"pub").await.unwrap();
        assert_eq!(ok_pull, pub_data);

        // 3. Member (connection admitted) but denied by RequestMode::Intercept policy:
        // must fail with permission/transfer error and nothing stored locally.
        let denied_pull = member_blobs.get_and_pin(&ticket_secret, b"secret").await;
        assert!(denied_pull.is_err(), "Intercept policy must deny hash");
        assert!(!member_blobs.has_blob(ticket_secret.hash()).await);

        // 4. Revoke member in provider membership: subsequent pull is refused
        // by Intercept (and its existing connection is closed by revoke_endpoint).
        prov_members.revoke_endpoint(ep_member.id());
        let after_revoke = member_blobs.get_and_pin(&ticket_pub, b"pub2").await;
        assert!(
            after_revoke.is_err(),
            "revoked member must not download again"
        );

        ep_prov.close().await;
        ep_member.close().await;
        ep_stranger.close().await;
    })
    .await
    .expect("test timed out");
}
