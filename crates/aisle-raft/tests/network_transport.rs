//! Real gRPC transport tests: chunked `full_snapshot` + `install_full_snapshot` on target,
//! `cancel` semantics and client reuse, `RPCOption::soft_ttl()` timeout enforcement, separate
//! replication/heartbeat/snapshot clients, and peer EndpointId authentication.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aisle_raft::api::{ExecuteRequest, QueryRequest};
use aisle_raft::config::{TypeConfig};
use aisle_raft::db::{default_openraft_config, AisleNode, AisleNodeConfig, DbNodeConfig};
use aisle_raft::network::{
    proto, AisleNetworkClient, AisleNetworkFactory, ChannelKind, ForwardReplyWire, HeaderPeerIdentity,
    StrictPeerAuthenticator, TcpChannelFactory,
};
use aisle_raft::shard::{GroupPlacement, ShardMap};
use aisle_raft::types::{RaftNode, SqlValue};
use futures_util::future;
use openraft::errors::{ReplicationClosed, RPCError, StreamingError};
use openraft::network::RaftNetworkFactory;
use openraft::raft::{AppendEntriesRequest, VoteRequest};
use openraft::{RaftNetworkV2, Vote};
use tonic::Request;

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn pubkey(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn shard_map() -> ShardMap {
    ShardMap::from_contiguous_groups(vec![GroupPlacement::new(
        1,
        [1, 2, 3].into_iter().collect(),
        BTreeSet::new(),
    )])
    .unwrap()
}

fn hex32(b: &[u8; 32]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

async fn setup_cluster() -> (tempfile::TempDir, Vec<AisleNode>, BTreeMap<u64, RaftNode>, usize) {
    let tmp = tempfile::tempdir().unwrap();
    let mut nodes = Vec::new();
    for (id, key) in [(1u64, 0x11u8), (2, 0x22), (3, 0x33)] {
        let cfg = AisleNodeConfig {
            group_id: 1,
            node_id: id,
            endpoint_pubkey: pubkey(key),
            bind_addr: format!("127.0.0.1:{}", free_port()),
            data_dir: tmp.path().join(format!("n{id}")),
            openraft_config: default_openraft_config(),
            db_config: DbNodeConfig::default(),
            shard_map: Some(shard_map()),
        };
        nodes.push(AisleNode::start_local(cfg).await.unwrap());
    }
    let voters: BTreeMap<u64, RaftNode> =
        nodes.iter().map(|n| (n.node_id, n.node.clone())).collect();
    nodes[0].db.initialize_voters(&voters).await.unwrap();

    let mut leader_idx = None;
    for _ in 0..200 {
        for (i, n) in nodes.iter().enumerate() {
            if n.db.is_leader() && n.db.current_leader_hint() == Some(n.node_id) {
                leader_idx = Some(i);
            }
        }
        if leader_idx.is_some() && nodes.iter().all(|n| n.db.voter_ids().len() == 3) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let leader_idx = leader_idx.expect("leader must be elected");
    (tmp, nodes, voters, leader_idx)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_snapshot_chunked_install_cancel_and_soft_ttl_and_channels() {
    tokio::time::timeout(Duration::from_secs(90), async {
        let (tmp, nodes, _voters, leader_idx) = setup_cluster().await;
        let leader_db = nodes[leader_idx].db.clone();

        exec_create_items(&leader_db).await;
        insert_many(&leader_db, 0, 150).await; // ~450KB table for multi-chunk snapshot

        // Start a pristine 4th node (not a voter) that will receive the full snapshot over gRPC.
        let node4_cfg = AisleNodeConfig {
            group_id: 1,
            node_id: 4,
            endpoint_pubkey: pubkey(0x44),
            bind_addr: format!("127.0.0.1:{}", free_port()),
            data_dir: tmp.path().join("n4"),
            openraft_config: default_openraft_config(),
            db_config: DbNodeConfig::default(),
            shard_map: Some(shard_map()),
        };
        let node4 = AisleNode::start_local(node4_cfg).await.unwrap();
        assert_eq!(node4.db.last_applied_index(), None);

        let mut factory = AisleNetworkFactory::new(
            1,
            nodes[leader_idx].node_id,
            nodes[leader_idx].node.endpoint_pubkey,
            Arc::new(TcpChannelFactory::default()),
        );
        let c_rep = factory.new_client(4, &node4.node).await;
        let c_hb = factory.new_heartbeat_client(4, &node4.node).await;
        let c_snap = factory.new_snapshot_client(4, &node4.node).await;
        assert_eq!(c_rep.channel_kind(), ChannelKind::Replication);
        assert_eq!(c_hb.channel_kind(), ChannelKind::Heartbeat);
        assert_eq!(c_snap.channel_kind(), ChannelKind::Snapshot);

        // Build snapshot on leader.
        leader_db.raft().trigger().snapshot().await.unwrap();
        let snap = wait_snapshot(leader_db.raft(), None).await;
        let leader_vote = leader_snapshot_vote(leader_db.raft());

        let mut snap_client = c_snap;
        // 1) Full transfer -> target installs via install_full_snapshot.
        let resp = RaftNetworkV2::full_snapshot(
            &mut snap_client,
            leader_vote.clone(),
            snap.clone(),
            future::pending(),
            openraft::network::RPCOption::new(Duration::from_secs(15)),
        )
        .await
        .expect("full snapshot transfer should succeed");
        assert_eq!(resp.vote, leader_vote, "target must return its install_full_snapshot vote");
        assert_eq!(node4.db.last_applied_index(), snap.meta.last_log_id.as_ref().map(|l| l.index));

        let expected_rows = leader_db
            .query(QueryRequest::local_snapshot("SELECT k, v FROM items ORDER BY k", vec![]))
            .await
            .unwrap()
            .rows;
        let got_rows = node4
            .db
            .query(QueryRequest::local_snapshot("SELECT k, v FROM items ORDER BY k", vec![]))
            .await
            .unwrap()
            .rows;
        assert_eq!(got_rows, expected_rows);

        // 2) Write more rows, build newer snapshot, cancel transfer -> target must NOT install
        //    partial/new state, and client must remain safe for the next call.
        insert_many(&leader_db, 150, 300).await;
        let prev_snap_idx = snap.meta.last_log_id.as_ref().unwrap().index;
        leader_db.raft().trigger().snapshot().await.unwrap();
        let snap2 = wait_snapshot(leader_db.raft(), Some(prev_snap_idx)).await;
        let leader_vote2 = leader_snapshot_vote(leader_db.raft());

        let cancelled = RaftNetworkV2::full_snapshot(
            &mut snap_client,
            leader_vote2.clone(),
            snap2.clone(),
            future::ready(ReplicationClosed::new("test cancel signal")),
            openraft::network::RPCOption::new(Duration::from_secs(15)),
        )
        .await;
        assert!(matches!(cancelled, Err(StreamingError::Closed(_))), "expected Closed on cancel, got {cancelled:?}");
        assert_eq!(node4.db.last_applied_index(), snap.meta.last_log_id.as_ref().map(|l| l.index), "cancelled snapshot must not advance target applied index");

        // Reuse SAME client after cancel.
        RaftNetworkV2::full_snapshot(
            &mut snap_client,
            leader_vote2,
            snap2,
            future::pending(),
            openraft::network::RPCOption::new(Duration::from_secs(15)),
        )
        .await
        .expect("snapshot retry after cancel on same client must succeed");
        let count4 = node4
            .db
            .query(QueryRequest::local_snapshot("SELECT count(*) FROM items", vec![]))
            .await
            .unwrap();
        assert_eq!(count4.rows[0][0], SqlValue::Integer(300));

        // 3) soft_ttl() enforcement against a blackhole TCP peer that accepts TCP but never
        //    speaks HTTP/2: error must be Timeout with `timeout == option.soft_ttl()`.
        let blackhole = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bh_addr = blackhole.local_addr().unwrap();
        let _bh_task = tokio::spawn(async move {
            let mut keep = Vec::new();
            loop {
                match blackhole.accept().await {
                    Ok((sock, _)) => keep.push(sock), // hold sockets open, never respond
                    Err(_) => break,
                }
            }
        });
        let bh_node = RaftNode::new(pubkey(0x77), bh_addr.to_string());
        let mut bh_client = AisleNetworkClient::new(
            nodes[leader_idx].node_id,
            nodes[leader_idx].node.endpoint_pubkey,
            77,
            bh_node,
            1,
            ChannelKind::Heartbeat,
            Arc::new(TcpChannelFactory::default()),
        );
        let hard_ttl = Duration::from_millis(800);
        let opt = openraft::network::RPCOption::new(hard_ttl);
        let expected_soft = opt.soft_ttl();
        assert!(expected_soft < hard_ttl && expected_soft == Duration::from_millis(600));

        let start = Instant::now();
        let err = RaftNetworkV2::append_entries(
            &mut bh_client,
            AppendEntriesRequest::<TypeConfig> {
                vote: leader_vote2_for_bh(),
                prev_log_id: None,
                entries: vec![],
                leader_commit: None,
            },
            opt,
        )
        .await
        .unwrap_err();
        match err {
            RPCError::Timeout(t) => {
                assert_eq!(t.timeout, expected_soft, "timeout duration must equal option.soft_ttl()");
            }
            other => panic!("expected RPCError::Timeout on blackhole peer, got {other:?}"),
        }
        assert!(start.elapsed() < hard_ttl, "soft_ttl should abort before hard_ttl");

        // 4) Separate heartbeat client can send pre_vote/vote RPCs end-to-end.
        let target_voter = (0..3).find(|i| *i != leader_idx).unwrap();
        let mut hb_client = AisleNetworkClient::new(
            nodes[leader_idx].node_id,
            nodes[leader_idx].node.endpoint_pubkey,
            nodes[target_voter].node_id,
            nodes[target_voter].node.clone(),
            1,
            ChannelKind::Heartbeat,
            Arc::new(TcpChannelFactory::default()),
        );
        let vr = RaftNetworkV2::pre_vote(
            &mut hb_client,
            VoteRequest::<TypeConfig>::new(leader_vote_for_test(nodes[leader_idx].node_id), None),
            openraft::network::RPCOption::new(Duration::from_secs(2)),
        )
        .await
        .expect("pre_vote RPC over dedicated heartbeat client should succeed");
        // PreVote response carries the voter's own current vote (pre_vote does not change term).
        assert_eq!(vr.vote.leader_id.term, nodes[target_voter].db.current_term());

        // Drop raw snapshot handles / cursors before shutdown for clean tempdir removal.
        drop(c_rep);
        drop(c_hb);
        node4.stop().await;
        for n in nodes {
            n.stop().await;
        }
    })
    .await
    .expect("transport test timed out");
}

fn vote_for(node_id: u64, term: u64) -> aisle_raft::config::AisleVote {
    Vote::new(term, node_id)
}

fn leader_vote_for_test(node_id: u64) -> aisle_raft::config::AisleVote {
    vote_for(node_id, 99)
}

fn leader_vote2_for_bh() -> aisle_raft::config::AisleVote {
    vote_for(1, 1)
}

fn leader_snapshot_vote(raft: &aisle_raft::config::AisleRaft) -> aisle_raft::config::AisleVote {
    let rx = raft.metrics();
    let m = openraft::async_runtime::watch::WatchReceiver::borrow_watched(&rx);
    m.vote
}

async fn wait_snapshot(
    raft: &aisle_raft::config::AisleRaft,
    strictly_after_index: Option<u64>,
) -> aisle_raft::config::AisleSnapshot {
    for _ in 0..200 {
        if let Some(snap) = raft.get_snapshot().await.expect("get_snapshot ok") {
            if let Some(lid) = &snap.meta.last_log_id {
                match strictly_after_index {
                    Some(prev) if lid.index <= prev => {}
                    _ => return snap,
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("snapshot was not built in time");
}

async fn exec_create_items(db: &aisle_raft::db::DbNode) {
    db.execute(ExecuteRequest::new(
        "CREATE TABLE items (k INTEGER PRIMARY KEY, v TEXT NOT NULL)",
        vec![],
        uuid::Uuid::now_v7().to_string(),
    ))
    .await
    .unwrap();
}

async fn insert_many(db: &aisle_raft::db::DbNode, from: i64, to: i64) {
    // Submit as one atomic transaction per 50 rows to keep test fast.
    let mut ops = Vec::new();
    for i in from..to {
        ops.push(aisle_raft::types::SqlOp {
            sql: "INSERT INTO items (k, v) VALUES (?1, ?2)".to_string(),
            params: vec![SqlValue::integer(i), SqlValue::text("x".repeat(2048))],
        });
    }
    // Chunk into transactions of 50 via DbCommand through raft client_write.
    for chunk in ops.chunks(50) {
        let cmd = aisle_raft::types::DbCommand::Transaction {
            request_id: uuid::Uuid::now_v7().to_string(),
            ops: chunk.to_vec(),
        };
        db.raft().client_write(cmd).await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_authentication_rejects_spoofed_sender_and_transport_mismatch() {
    tokio::time::timeout(Duration::from_secs(60), async {
        // Start 3 nodes whose servers use HeaderPeerIdentity so tests can pass a transport
        // authenticated EndpointId header over real gRPC metadata.
        let tmp = tempfile::tempdir().unwrap();
        let mut nodes = Vec::new();
        for (id, key) in [(1u64, 0x11u8), (2, 0x22), (3, 0x33)] {
            let cfg = AisleNodeConfig {
                group_id: 1,
                node_id: id,
                endpoint_pubkey: pubkey(key),
                bind_addr: format!("127.0.0.1:{}", free_port()),
                data_dir: tmp.path().join(format!("n{id}")),
                openraft_config: default_openraft_config(),
                db_config: DbNodeConfig::default(),
                shard_map: Some(shard_map()),
            };
            nodes.push(
                AisleNode::start(
                    cfg,
                    std::sync::Arc::new(TcpChannelFactory::default()),
                    std::sync::Arc::new(StrictPeerAuthenticator),
                    std::sync::Arc::new(HeaderPeerIdentity),
                )
                .await
                .unwrap(),
            );
        }
        let voters: BTreeMap<u64, RaftNode> =
            nodes.iter().map(|n| (n.node_id, n.node.clone())).collect();
        nodes[0].db.initialize_voters(&voters).await.unwrap();
        for _ in 0..200 {
            if nodes.iter().any(|n| n.db.is_leader()) && nodes.iter().all(|n| n.db.voter_ids().len() == 3) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let target = &nodes[1]; // query a follower with LocalSnapshot (no leader forwarding needed)
        let mut grpc = proto::aisle_raft_transport_client::AisleRaftTransportClient::connect(
            format!("http://{}", target.node.addr),
        )
        .await
        .unwrap();

        let sender_pub = pubkey(0x11);
        let make_req = |meta_override: Option<proto::Envelope>| proto::ForwardEnvelope {
            meta: Some(meta_override.unwrap_or_else(|| proto::Envelope {
                group_id: 1,
                sender_node_id: 1,
                sender_pubkey: sender_pub.to_vec(),
                target_pubkey: target.node.endpoint_pubkey.to_vec(),
                rpc_kind: 0,
                body: vec![],
            })),
            sql: "SELECT 1".into(),
            params: {
                // encode Vec<SqlValue>
                bincode_next::serde::encode_to_vec(&Vec::<SqlValue>::new(), bincode_next::config::legacy()).unwrap()
            },
            request_id: String::new(),
            hop: 0,
            linearizable: false,
            timeout_ms: 1000,
        };

        // 1) Valid sender_pubkey matching voter 1 and matching transport peer header -> accepted.
        let mut req = Request::new(make_req(None));
        req.metadata_mut().insert(
            "x-aisle-transport-peer",
            hex32(&sender_pub).parse().unwrap(),
        );
        let resp = grpc.forward_query(req).await.expect("valid peer request must be accepted");
        let _: ForwardReplyWire = bincode_next::serde::decode_from_slice(
            &resp.into_inner().body,
            bincode_next::config::legacy(),
        )
        .unwrap()
        .0;

        // 2) Transport peer EndpointId differs from claimed sender_pubkey -> PermissionDenied.
        let mut bad_transport = Request::new(make_req(None));
        bad_transport.metadata_mut().insert(
            "x-aisle-transport-peer",
            hex32(&pubkey(0x99)).parse().unwrap(),
        );
        let st = grpc.forward_query(bad_transport).await.unwrap_err();
        assert_eq!(st.code(), tonic::Code::PermissionDenied);

        // 3) Claim voter 1's node_id but a different sender_pubkey (no transport header).
        let mut spoof_pub = make_req(None);
        spoof_pub.meta.as_mut().unwrap().sender_pubkey = pubkey(0xEE).to_vec();
        let st = grpc.forward_query(spoof_pub).await.unwrap_err();
        assert_eq!(st.code(), tonic::Code::PermissionDenied);

        // 4) Target pubkey does not match the node being called -> PermissionDenied.
        let mut wrong_target = make_req(None);
        wrong_target.meta.as_mut().unwrap().target_pubkey = pubkey(0xFF).to_vec();
        let st = grpc.forward_query(wrong_target).await.unwrap_err();
        assert_eq!(st.code(), tonic::Code::PermissionDenied);

        // 5) Sender node id not in current membership when membership is non-empty.
        let mut unknown_sender = make_req(None);
        unknown_sender.meta.as_mut().unwrap().sender_node_id = 99;
        unknown_sender.meta.as_mut().unwrap().sender_pubkey = pubkey(0x99).to_vec();
        let st = grpc.forward_query(unknown_sender).await.unwrap_err();
        assert_eq!(st.code(), tonic::Code::PermissionDenied);

        // 6) Also verify Raft `vote` RPC path rejects AppendEntries/vote spoofing at sender check.
        let spoof_vote_env = proto::Envelope {
            group_id: 1,
            sender_node_id: 2,
            sender_pubkey: pubkey(0x22).to_vec(),
            target_pubkey: target.node.endpoint_pubkey.to_vec(),
            rpc_kind: 0,
            // Vote claims leader_id.node_id = 1 while envelope says sender_node_id = 2.
            body: bincode_next::serde::encode_to_vec(
                &VoteRequest::<TypeConfig>::new(vote_for(1, 99), None),
                bincode_next::config::legacy(),
            )
            .unwrap(),
        };
        let st = grpc.vote(spoof_vote_env).await.unwrap_err();
        assert_eq!(st.code(), tonic::Code::PermissionDenied);

        for n in nodes {
            n.stop().await;
        }
    })
    .await
    .expect("peer auth test timed out");
}
