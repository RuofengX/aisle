//! End-to-end tests for Raft + DbNode running entirely over encrypted iroh bi-streams on ALPN
//! `b"aisle/raft/1"` (`start_iroh`, `IrohDuplexConnector`, `IrohRaftProtocol`), with no TCP listener.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::sync::Arc;
use std::time::Duration;

use aisle_net::alpn;
use aisle_net::{MemberRecord, Membership};
use aisle_raft::api::{Consistency, ExecuteRequest, QueryRequest};
use aisle_raft::config::TypeConfig;
use aisle_raft::db::{default_openraft_config, AisleNode, AisleNodeConfig, DbNodeConfig};
use aisle_raft::iroh_net::{
    endpoint_id_hex, IrohDuplexConnector, IrohNodeOptions, IrohRaftNodeHandle, RAFT_IROH_ALPN,
};
use aisle_raft::network::{proto, DuplexStreamConnector, RAFT_ALPN};
use aisle_raft::shard::{GroupPlacement, ShardMap};
use aisle_raft::types::{DbResponse, RaftNode, SqlValue};
use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::presets;
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode};
use openraft::raft::VoteRequest;
use openraft::Vote;
use tonic::Code;

fn uvid() -> String {
    uuid::Uuid::now_v7().to_string()
}

fn one_group_shard_map(voters: &[u64]) -> ShardMap {
    let g = GroupPlacement::new(1, voters.iter().copied().collect(), BTreeSet::new());
    ShardMap::from_contiguous_groups(vec![g]).unwrap()
}

fn db_config() -> DbNodeConfig {
    DbNodeConfig {
        write_timeout: Duration::from_millis(2000),
        read_timeout: Duration::from_millis(1500),
        session_timeout: Duration::from_secs(10),
        catchup_timeout: Duration::from_secs(10),
        reaper_interval: Duration::from_millis(50),
    }
}

async fn bind_loopback_endpoint(lookup: MemoryLookup) -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .clear_address_lookup()
        .address_lookup(lookup)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")
        .unwrap()
        .bind()
        .await
        .expect("bind loopback iroh endpoint")
}

fn free_tcp_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn iroh_connector_rejects_non_endpoint_id_addr_and_alpn_constant_matches() {
    assert_eq!(RAFT_IROH_ALPN, b"aisle/raft/1");
    assert_eq!(RAFT_IROH_ALPN, alpn::RAFT);
    assert_eq!(RAFT_IROH_ALPN, RAFT_ALPN);

    let ep = bind_loopback_endpoint(MemoryLookup::new()).await;
    let connector = IrohDuplexConnector::new(ep.clone());
    let bad_node = RaftNode::new([1u8; 32], "127.0.0.1:7001");
    let res = connector
        .open(&bad_node, aisle_raft::network::ChannelKind::Heartbeat)
        .await;
    match res {
        Ok(_) => panic!("non-EndpointId node.addr must be rejected"),
        Err(e) => assert_eq!(e.kind(), io::ErrorKind::InvalidInput),
    }
    ep.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_voters_over_iroh_alpn_election_failover_and_anti_spoofing() {
    let outcome = tokio::time::timeout(Duration::from_secs(120), async {
        let tmp = tempfile::tempdir().unwrap();
        let lookup = MemoryLookup::new();

        // 1) Three real iroh endpoints on 127.0.0.1 with Minimal + RelayMode::Disabled.
        let mut endpoints: Vec<Option<Endpoint>> = Vec::new();
        for _ in 0..3 {
            let ep = bind_loopback_endpoint(lookup.clone()).await;
            endpoints.push(Some(ep));
        }

        // Populate MemoryLookup with all 3 endpoint addresses for out-of-band resolution.
        let mut addrs: HashMap<EndpointId, EndpointAddr> = HashMap::new();
        for ep in endpoints.iter().flatten() {
            let addr = ep.addr();
            lookup.add_endpoint_info(addr.clone());
            addrs.insert(ep.id(), addr);
        }
        let shared_addrs = Arc::new(addrs.clone());

        // 2) Start AisleNode::start_iroh for 3 voters; register IrohRaftProtocol on Router.
        let mut handles: Vec<Option<IrohRaftNodeHandle>> = Vec::new();
        let mut routers: Vec<Option<Router>> = Vec::new();
        let mut tcp_ports = Vec::new();
        for i in 0..3 {
            let ep = endpoints[i].as_ref().unwrap().clone();
            let p = free_tcp_port();
            tcp_ports.push(p);
            let cfg = AisleNodeConfig {
                group_id: 1,
                node_id: (i as u64) + 1,
                endpoint_pubkey: [0u8; 32], // ignored by start_iroh; real EndpointId bytes used
                bind_addr: format!("127.0.0.1:{p}"), // ignored by start_iroh; never bound
                data_dir: tmp.path().join(format!("iroh-node-{}", i + 1)),
                openraft_config: default_openraft_config(),
                db_config: db_config(),
                shard_map: Some(one_group_shard_map(&[1, 2, 3])),
            };
            // Mix default start_iroh (fallback EndpointAddr::new + MemoryLookup) and custom
            // resolver closure via IrohNodeOptions to exercise both resolution paths.
            let h = if i == 0 {
                AisleNode::start_iroh(cfg, ep.clone()).await.expect("start_iroh node 0")
            } else {
                let addrs_map = shared_addrs.clone();
                let connector = IrohDuplexConnector::with_resolver(
                    ep.clone(),
                    Arc::new(move |peer_id: EndpointId| addrs_map.get(&peer_id).cloned()),
                );
                AisleNode::start_iroh_with_options(
                    cfg,
                    ep.clone(),
                    IrohNodeOptions {
                        connector: Some(Arc::new(connector)),
                        channel_factory: None,
                        membership: None,
                    },
                )
                .await
                .expect("start_iroh_with_options")
            };
            assert_eq!(h.raft_node().addr, endpoint_id_hex(&ep.id()));
            assert_eq!(h.raft_node().addr.len(), 64);
            assert!(h.raft_node().addr.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
            assert!(h.raft_node().addr.parse::<std::net::SocketAddr>().is_err(), "node.addr must not be a socket addr");
            assert_eq!(h.raft_node().endpoint_pubkey, *ep.id().as_bytes());

            let router = Router::builder(ep.clone())
                .accept(RAFT_IROH_ALPN, h.protocol.clone())
                .spawn();
            handles.push(Some(h));
            routers.push(Some(router));
        }

        // Prove start_iroh bound NO TCP listener on config.bind_addr.
        for p in &tcp_ports {
            let connect_res = tokio::time::timeout(
                Duration::from_millis(500),
                tokio::net::TcpStream::connect(format!("127.0.0.1:{p}")),
            )
            .await;
            match connect_res {
                Ok(Err(_)) => {}
                Ok(Ok(_)) => panic!("unexpected TCP listener on bind_addr port {p} in iroh mode"),
                Err(_) => {} // filtered port also proves no local listener responded
            }
            if let Ok(out) = std::process::Command::new("ss").args(["-ltn"]).output() {
                if out.status.success() {
                    let s = String::from_utf8_lossy(&out.stdout);
                    assert!(!s.contains(&format!(":{p} ")), "ss shows listener on unused TCP port {p}: {s}");
                }
            }
        }

        // Initialize 3 voters with node.addr = EndpointId hex and real endpoint_pubkeys.
        let voters: BTreeMap<u64, RaftNode> = handles
            .iter()
            .map(|h| {
                let h = h.as_ref().unwrap();
                (h.node_id, h.raft_node().clone())
            })
            .collect();
        handles[0].as_ref().unwrap().db.initialize_voters(&voters).await.unwrap();

        let mut leader_idx = None;
        for _ in 0..200 {
            for (i, h) in handles.iter().enumerate() {
                let h = h.as_ref().unwrap();
                if h.db.is_leader() && h.db.current_leader_hint() == Some(h.node_id) {
                    leader_idx = Some(i);
                    break;
                }
            }
            if leader_idx.is_some()
                && handles.iter().all(|h| h.as_ref().unwrap().db.voter_ids() == [1, 2, 3].into_iter().collect())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let leader_idx = leader_idx.expect("initial leader elected over iroh");
        let follower_idx = (0..3).find(|i| *i != leader_idx).unwrap();

        // 3) Create table and insert rows on leader; write via follower (forwarded to leader over
        // iroh gRPC `ForwardExecute`) and LINEARIZABLE read from follower.
        let leader_db = handles[leader_idx].as_ref().unwrap().db.clone();
        let follower_db = handles[follower_idx].as_ref().unwrap().db.clone();
        assert!(!follower_db.is_leader());

        let r = leader_db
            .execute(ExecuteRequest::new("CREATE TABLE kv (k TEXT PRIMARY KEY, v INTEGER NOT NULL)", vec![], uvid()))
            .await
            .unwrap();
        assert_eq!(r, DbResponse::Executed { affected: 0 });

        for i in 0..5u64 {
            let res = leader_db
                .execute(ExecuteRequest::new(
                    "INSERT INTO kv (k, v) VALUES (?1, ?2)",
                    vec![SqlValue::text(format!("k{i}")), SqlValue::Integer((i * 10) as i64)],
                    uvid(),
                ))
                .await
                .unwrap();
            assert_eq!(res, DbResponse::Executed { affected: 1 });
        }
        let fwd_res = follower_db
            .execute(ExecuteRequest::new(
                "INSERT INTO kv (k, v) VALUES (?1, ?2)",
                vec![SqlValue::text("via_follower"), SqlValue::Integer(500)],
                uvid(),
            ))
            .await
            .expect("follower forwarded write over iroh");
        assert_eq!(fwd_res, DbResponse::Executed { affected: 1 });

        let lin_rows = follower_db
            .query(QueryRequest {
                sql: "SELECT count(*) FROM kv".into(),
                params: vec![],
                consistency: Consistency::Linearizable,
            })
            .await
            .expect("linearizable query via follower over iroh");
        assert_eq!(lin_rows.rows[0][0], SqlValue::Integer(6));

        // 4) Anti-spoofing: a 4th valid TLS iroh endpoint (NOT in Raft voter membership) dials
        // `aisle/raft/1` and sends forged Vote/AppendEntries envelopes.
        let attacker_ep = bind_loopback_endpoint(MemoryLookup::new()).await;
        let attacker_addr = addrs[&endpoints[leader_idx].as_ref().unwrap().id()].clone();
        let spoof_conn = attacker_ep
            .connect(attacker_addr.clone(), RAFT_IROH_ALPN)
            .await
            .expect("attacker can establish QUIC TLS transport to ALPN");
        assert_eq!(spoof_conn.alpn(), b"aisle/raft/1", "formal raft ALPN negotiated on wire");
        assert_eq!(spoof_conn.alpn(), aisle_net::alpn::RAFT);
        let mut spoof_client = proto::aisle_raft_transport_client::AisleRaftTransportClient::new(
            aisle_net::grpc_channel(spoof_conn.clone()),
        );

        let real_voter_1_id = endpoints[0].as_ref().unwrap().id();
        let voter_1_node_id = handles.iter().flatten().find(|h| h.raft_node().endpoint_pubkey == *real_voter_1_id.as_bytes()).map(|h| h.node_id).unwrap();
        let voter_1_pubkey = real_voter_1_id.as_bytes().to_vec();
        let target_pubkey = endpoints[leader_idx].as_ref().unwrap().id().as_bytes().to_vec();

        // 4a) Attacker claims sender_node_id = voter 1 and sender_pubkey = voter 1's real key.
        // Only transport_peer_pubkey (from TLS remote_id via RaftIrohStream ConnectInfo ->
        // AuthenticatedPeerId -> ExtensionPeerIdentity) differs from claimed sender_pubkey.
        let forged_append: openraft::raft::AppendEntriesRequest<TypeConfig> =
            openraft::raft::AppendEntriesRequest::<TypeConfig> {
            vote: Vote::new(999, voter_1_node_id),
            prev_log_id: None,
            entries: vec![],
            leader_commit: None,
        };
        let env_a = proto::Envelope {
            group_id: 1,
            sender_node_id: voter_1_node_id,
            sender_pubkey: voter_1_pubkey.clone(),
            target_pubkey: target_pubkey.clone(),
            rpc_kind: 0,
            body: bincode_next::serde::encode_to_vec(&forged_append, bincode_next::config::legacy()).unwrap(),
        };
        let st = spoof_client.append_entries(env_a).await.unwrap_err();
        assert_eq!(st.code(), Code::PermissionDenied, "spoofed sender_pubkey vs TLS remote_id must be PermissionDenied: {st:?}");

        // 4b) Attacker claims a Vote from its OWN real EndpointId pubkey and sender_node_id = 999,
        // so transport_peer_pubkey == sender_pubkey (isolates membership check from TLS check).
        let attacker_pk = attacker_ep.id().as_bytes().to_vec();
        let honest_env = proto::Envelope {
            group_id: 1,
            sender_node_id: 999,
            sender_pubkey: attacker_pk,
            target_pubkey: target_pubkey.clone(),
            rpc_kind: 0,
            body: bincode_next::serde::encode_to_vec(
                &VoteRequest::<TypeConfig>::new(Vote::new(999, 999), None),
                bincode_next::config::legacy(),
            )
            .unwrap(),
        };
        let st2 = spoof_client.vote(honest_env).await.unwrap_err();
        assert_eq!(st2.code(), Code::PermissionDenied, "non-member sender with matching TLS key must be PermissionDenied: {st2:?}");

        // 4c) Envelope sender_node_id and Vote body candidate node_id mismatch -> PermissionDenied
        // (pre-Vote RPC path with rpc_kind=1 also authenticated via TLS peer identity first).
        let mismatch_env = proto::Envelope {
            group_id: 1,
            sender_node_id: voter_1_node_id,
            sender_pubkey: voter_1_pubkey,
            target_pubkey,
            rpc_kind: 1,
            body: bincode_next::serde::encode_to_vec(
                &VoteRequest::<TypeConfig>::new(Vote::new(999, 424242), None),
                bincode_next::config::legacy(),
            )
            .unwrap(),
        };
        let st3 = spoof_client.vote(mismatch_env).await.unwrap_err();
        assert_eq!(st3.code(), Code::PermissionDenied);

        spoof_conn.close(0u32.into(), b"done");
        drop(spoof_client);

        // Also verify optional `aisle_net::Membership` filter on `IrohRaftProtocol` closes
        // non-member connections before they can use the gRPC service, on a DEDICATED endpoint
        // (never steal bi-streams/accepts from a voter's main Router).
        let filter_ep = bind_loopback_endpoint(MemoryLookup::new()).await;
        let filter_membership = Arc::new(Membership::new());
        for ep in endpoints.iter().flatten() {
            filter_membership
                .insert_preverified(MemberRecord {
                    node: ep.id(),
                    token: Vec::new(),
                    groups: Vec::new(),
                    expires_at: None,
                    revocation_ids: Vec::new(),
                })
                .unwrap();
        }
        {
            let proto_handler = aisle_raft::iroh_net::IrohRaftProtocol::with_membership(
                handles[leader_idx].as_ref().unwrap().protocol.service().clone(),
                filter_membership,
            );
            let filter_router = Router::builder(filter_ep.clone()).accept(RAFT_IROH_ALPN, proto_handler).spawn();
            let attacker_conn = attacker_ep
                .connect(filter_ep.addr(), RAFT_IROH_ALPN)
                .await
                .expect("transport handshake to filter endpoint");
            // Handler closes non-member connection immediately in `accept`.
            tokio::time::timeout(Duration::from_secs(3), attacker_conn.closed())
                .await
                .expect("non-member connection closed promptly by membership filter");
            attacker_conn.close(0u32.into(), b"done");
            filter_router.shutdown().await.unwrap();
        }
        filter_ep.close().await;
        attacker_ep.close().await;

        // 5) Kill the leader completely: stop AisleNode (waits hiqlite-wal writer), shutdown its
        // Router and close its iroh Endpoint. Remaining 2/3 voters must re-elect and keep serving.
        let killed_router = routers[leader_idx].take().unwrap();
        let killed_node = handles[leader_idx].take().unwrap().node;
        tokio::time::timeout(Duration::from_secs(20), killed_node.stop())
            .await
            .expect("killed leader stop timed out");
        assert!(
            !tmp.path().join(format!("iroh-node-{}/wal/lock.hql", leader_idx + 1)).exists(),
            "killed leader released WAL lock.hql after stop"
        );
        killed_router.shutdown().await.unwrap();
        if let Some(ep) = endpoints[leader_idx].take() {
            ep.close().await;
        }

        let survivors: Vec<usize> = (0..3).filter(|i| *i != leader_idx).collect();
        let mut new_leader_idx = None;
        for _ in 0..300 {
            for &i in &survivors {
                let h = handles[i].as_ref().unwrap();
                if h.db.is_leader() && h.db.current_leader_hint() == Some(h.node_id) {
                    new_leader_idx = Some(i);
                    break;
                }
            }
            if new_leader_idx.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let new_leader_idx = new_leader_idx.expect("2/3 survivors re-elected a new leader within timeout");
        // Wait for leadership to stabilize briefly (2 surviving candidates can transiently split
        // first pre-vote/election rounds before converging on one term).
        let mut stable_term = handles[new_leader_idx].as_ref().unwrap().db.current_term();
        let mut stable_rounds = 0;
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let t = handles[new_leader_idx].as_ref().unwrap().db.current_term();
            let still_leader = handles[new_leader_idx].as_ref().unwrap().db.is_leader();
            if still_leader && t == stable_term {
                stable_rounds += 1;
                if stable_rounds >= 8 {
                    break;
                }
            } else {
                stable_rounds = 0;
                stable_term = t;
            }
        }
        assert!(stable_rounds >= 8, "leadership did not stabilize among 2 survivors");

        let new_follower_idx = survivors.into_iter().find(|i| *i != new_leader_idx).unwrap();
        let new_follower = handles[new_follower_idx].as_ref().unwrap().db.clone();

        // Bounded client retry over the two surviving voter handles for transient NotLeader.
        let mut write_ok = false;
        let mut last_err = None;
        let failover_rid = uvid();
        for _ in 0..60 {
            for &i in &[new_leader_idx, new_follower_idx] {
                let db = handles[i].as_ref().unwrap().db.clone();
                match db
                    .execute(ExecuteRequest::new("INSERT INTO kv (k, v) VALUES ('after_failover', 777)", vec![], failover_rid.clone()))
                    .await
                {
                    Ok(DbResponse::Executed { .. }) => {
                        write_ok = true;
                        break;
                    }
                    Ok(other) => panic!("unexpected write response after failover: {other:?}"),
                    Err(e) => last_err = Some(e),
                }
            }
            if write_ok {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(write_ok, "write after failover on 2/3 quorum succeeds: {last_err:?}");
        let rows_after = new_follower
            .query(QueryRequest {
                sql: "SELECT count(*) FROM kv".into(),
                params: vec![],
                consistency: Consistency::Linearizable,
            })
            .await
            .expect("linearizable read after failover via surviving follower");
        assert_eq!(rows_after.rows[0][0], SqlValue::Integer(7));

        // 6) Explicit cleanup of all remaining nodes, routers and endpoints.
        for i in 0..3 {
            if let Some(r) = routers[i].take() {
                r.shutdown().await.unwrap();
            }
            if let Some(h) = handles[i].take() {
                tokio::time::timeout(Duration::from_secs(20), h.node.stop())
                    .await
                    .expect("node stop timed out");
            }
            if let Some(ep) = endpoints[i].take() {
                ep.close().await;
            }
        }
        for i in 0..3 {
            assert!(
                !tmp.path().join(format!("iroh-node-{}/wal/lock.hql", i + 1)).exists(),
                "node {} must release WAL lock.hql on clean stop",
                i + 1
            );
        }
    })
    .await;
    assert!(outcome.is_ok(), "raft_over_iroh test timed out: {outcome:?}");
}
