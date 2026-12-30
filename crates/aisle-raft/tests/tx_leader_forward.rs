//! Cross-node transaction sessions: `Begin` on a non-leader forwards to the group leader over
//! iroh `aisle/raft/1` RPCs, and all session operations (including read-your-writes, commit,
//! rollback and Drop cleanup) execute on the leader's session.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Duration;

use aisle_raft::api::{Consistency, ExecuteRequest, QueryRequest};
use aisle_raft::db::{default_openraft_config, AisleNode, AisleNodeConfig, DbNodeConfig};
use aisle_raft::grpc::DbGrpcService;
use aisle_raft::iroh_net::{IrohRaftNodeHandle, RAFT_IROH_ALPN};
use aisle_raft::shard::{GroupPlacement, ShardMap};
use aisle_raft::types::{DbResponse, SqlValue};
use aisle_proto::db::v1 as db_pb;
use aisle_proto::db::v1::db_service_server::DbService;
use iroh::address_lookup::memory::MemoryLookup;
use iroh::endpoint::presets;
use iroh::protocol::Router;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode};
use tonic::{Code, Request};

fn uvid() -> String {
    uuid::Uuid::now_v7().to_string()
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

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn follower_begin_forwards_over_iroh_with_ryw_commit_rollback_and_drop_cleanup() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let tmp = tempfile::tempdir().unwrap();
        let lookup = MemoryLookup::new();

        let mut endpoints: Vec<Option<Endpoint>> = Vec::new();
        for _ in 0..3 {
            endpoints.push(Some(bind_loopback_endpoint(lookup.clone()).await));
        }
        let mut addrs: HashMap<EndpointId, EndpointAddr> = HashMap::new();
        for ep in endpoints.iter().flatten() {
            let addr = ep.addr();
            lookup.add_endpoint_info(addr.clone());
            addrs.insert(ep.id(), addr);
        }

        let voters_set: BTreeSet<u64> = [1, 2, 3].into_iter().collect();
        let smap = ShardMap::from_contiguous_groups(vec![GroupPlacement::new(
            1,
            voters_set.clone(),
            BTreeSet::new(),
        )])
        .unwrap();

        let mut handles: Vec<Option<IrohRaftNodeHandle>> = Vec::new();
        let mut routers: Vec<Option<Router>> = Vec::new();
        for i in 0..3 {
            let ep = endpoints[i].as_ref().unwrap().clone();
            let cfg = AisleNodeConfig {
                group_id: 1,
                node_id: (i + 1) as u64,
                endpoint_pubkey: *ep.id().as_bytes(),
                bind_addr: "127.0.0.1:0".into(),
                data_dir: tmp.path().join(format!("node-{i}")),
                openraft_config: default_openraft_config(),
                db_config: DbNodeConfig {
                    write_timeout: Duration::from_millis(3000),
                    read_timeout: Duration::from_millis(2500),
                    session_timeout: Duration::from_secs(10),
                    catchup_timeout: Duration::from_secs(10),
                    reaper_interval: Duration::from_millis(50),
                },
                shard_map: Some(smap.clone()),
            };
            let h = AisleNode::start_iroh(cfg, ep.clone()).await.unwrap();
            let router = Router::builder(ep)
                .accept(RAFT_IROH_ALPN, h.protocol_handler())
                .spawn();
            routers.push(Some(router));
            handles.push(Some(h));
        }

        let voters: BTreeMap<u64, aisle_raft::types::RaftNode> = handles
            .iter()
            .map(|h| {
                let h = h.as_ref().unwrap();
                (h.node_id, h.raft_node().clone())
            })
            .collect();
        handles[0].as_ref().unwrap().db.initialize_voters(&voters).await.unwrap();

        for _ in 0..200 {
            let leaders = handles.iter().flatten().filter(|h| h.db.is_leader()).count();
            let voter_ready = handles.iter().flatten().all(|h| h.db.voter_ids() == voters_set);
            if leaders == 1 && voter_ready {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let leader_idx = handles.iter().position(|h| h.as_ref().unwrap().db.is_leader()).unwrap();
        let followers: Vec<usize> = (0..3).filter(|i| *i != leader_idx).collect();
        let f1 = &followers[0];
        let f2 = &followers[1];
        let leader_db = handles[leader_idx].as_ref().unwrap().db.clone();
        let f1_db = handles[*f1].as_ref().unwrap().db.clone();
        let f2_db = handles[*f2].as_ref().unwrap().db.clone();
        assert!(!f1_db.is_leader() && !f2_db.is_leader());

        leader_db
            .execute(ExecuteRequest::new(
                "CREATE TABLE items (id TEXT PRIMARY KEY, val INTEGER NOT NULL)",
                vec![],
                uvid(),
            ))
            .await
            .unwrap();

        let svc_f1 = DbGrpcService::new(f1_db.clone());
        let svc_f2 = DbGrpcService::new(f2_db.clone());

        // 1) Begin on follower 1 forwards session to leader; RYW + commit from follower.
        let b1 = svc_f1
            .begin(Request::new(db_pb::BeginRequest {
                database: "items".into(),
                consistency: db_pb::QueryConsistency::Linearizable as i32,
            }))
            .await
            .unwrap()
            .into_inner();
        assert!(!b1.tx_id.is_empty());
        assert_eq!(leader_db.active_session_count(), 1, "session materialized on leader");



        let p1 = vec![
            db_pb::DbValue { value: Some(db_pb::db_value::Value::TextValue("a".into())) },
            db_pb::DbValue { value: Some(db_pb::db_value::Value::IntValue(10)) },
        ];
        svc_f1
            .execute(Request::new(db_pb::ExecuteRequest {
                database: "items".into(),
                sql: "INSERT INTO items (id, val) VALUES (?1, ?2)".into(),
                params: p1,
                request_id: uvid(),
                tx_id: b1.tx_id.clone(),
            }))
            .await
            .unwrap();

        let in_tx = svc_f1
            .query(Request::new(db_pb::QueryRequest {
                database: "items".into(),
                sql: "SELECT val FROM items WHERE id = ?1".into(),
                params: vec![db_pb::DbValue { value: Some(db_pb::db_value::Value::TextValue("a".into())) }],
                consistency: db_pb::QueryConsistency::Linearizable as i32,
                tx_id: b1.tx_id.clone(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(in_tx.rows.len(), 1, "forwarded session must see its own uncommitted write");

        // Outside the transaction on leader, row is not committed yet.
        let outside = leader_db
            .query(QueryRequest {
                sql: "SELECT val FROM items WHERE id = 'a'".into(),
                params: vec![],
                consistency: Consistency::Linearizable,
            })
            .await
            .unwrap();
        assert!(outside.rows.is_empty(), "uncommitted row must not be visible outside session");

        svc_f1
            .commit(Request::new(db_pb::CommitRequest {
                database: "items".into(),
                tx_id: b1.tx_id.clone(),
            }))
            .await
            .unwrap();
        assert_eq!(leader_db.active_session_count(), 0, "commit released leader session");

        let committed = f2_db
            .query(QueryRequest {
                sql: "SELECT val FROM items WHERE id = 'a'".into(),
                params: vec![],
                consistency: Consistency::Linearizable,
            })
            .await
            .unwrap();
        assert_eq!(committed.rows[0][0], SqlValue::Integer(10));

        // 2) Begin on follower 2, Rollback discards changes and releases session.
        let b2 = svc_f2
            .begin(Request::new(db_pb::BeginRequest {
                database: "items".into(),
                consistency: db_pb::QueryConsistency::Linearizable as i32,
            }))
            .await
            .unwrap()
            .into_inner();
        svc_f2
            .execute(Request::new(db_pb::ExecuteRequest {
                database: "items".into(),
                sql: "INSERT INTO items (id, val) VALUES ('b', 99)".into(),
                params: vec![],
                request_id: uvid(),
                tx_id: b2.tx_id.clone(),
            }))
            .await
            .unwrap();
        svc_f2
            .rollback(Request::new(db_pb::RollbackRequest {
                database: "items".into(),
                tx_id: b2.tx_id.clone(),
            }))
            .await
            .unwrap();
        assert_eq!(leader_db.active_session_count(), 0);
        let after_rb = f2_db
            .query(QueryRequest {
                sql: "SELECT val FROM items WHERE id = 'b'".into(),
                params: vec![],
                consistency: Consistency::Linearizable,
            })
            .await
            .unwrap();
        assert!(after_rb.rows.is_empty(), "rollback must discard forwarded tx writes");

        // 3) Direct DbNode::begin_transaction on follower also forwards and commits on leader.
        let direct_tx = f1_db.begin_transaction().await.unwrap();
        direct_tx
            .execute("INSERT INTO items (id, val) VALUES ('c', 33)", vec![])
            .await
            .unwrap();
        direct_tx.commit().await.unwrap();
        assert_eq!(leader_db.active_session_count(), 0);

        // 4) Dropped forwarded TxHandle triggers async rollback on leader (no write-gate leak).
        let leak_tx = f2_db.begin_transaction().await.unwrap();
        leak_tx
            .execute("INSERT INTO items (id, val) VALUES ('leak', 1)", vec![])
            .await
            .unwrap();
        assert_eq!(leader_db.active_session_count(), 1);
        drop(leak_tx);
        for _ in 0..100 {
            if leader_db.active_session_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(leader_db.active_session_count(), 0, "dropped remote handle must rollback leader session");

        // 5) Minor error check: committing unknown session returns NotFound, does not panic.
        let st = svc_f1
            .commit(Request::new(db_pb::CommitRequest {
                database: "items".into(),
                tx_id: "missing-session".into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(st.code(), Code::NotFound);

        let _ = DbResponse::Empty;
        for h in handles.drain(..).flatten() {
            let _ = tokio::time::timeout(Duration::from_secs(10), h.stop()).await;
        }
        for r in routers.drain(..).flatten() {
            let _ = tokio::time::timeout(Duration::from_secs(5), r.shutdown()).await;
        }
        for ep in endpoints.drain(..).flatten() {
            ep.close().await;
        }
    })
    .await
    .expect("tx forward test timed out");
}
