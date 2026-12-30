//! End-to-end tests for `DbGrpcService` over real tonic TCP + 3-voter `aisle-raft`
//! clusters (hiqlite-wal + ExternalSqlite + openraft), driven by the real `aisle-sdk`
//! `DbClient` as well as the raw `aisle-proto` tonic client.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, RwLock as StdRwLock};
use std::time::Duration;

use aisle_proto::db::v1::db_service_client::DbServiceClient as RawDbClient;
use aisle_proto::db::v1::db_service_server::DbServiceServer;
use aisle_proto::db::v1::{
    CommitRequest, DbValue as ProtoDbValue, ExecuteRequest as ProtoExecuteRequest,
    QueryRequest as ProtoQueryRequest, RollbackRequest, db_value,
};
use aisle_raft::api::Consistency;
use aisle_raft::db::{default_openraft_config, AisleNode, AisleNodeConfig, DbNodeConfig};
use aisle_raft::grpc::DbGrpcService;
use aisle_raft::shard::{GroupPlacement, ShardMap};
use aisle_raft::types::{RaftNode, SqlValue};
use aisle_sdk::db::QueryConsistency;
use aisle_sdk::error::SdkError;
use aisle_sdk::svc::AuthInterceptor;
use aisle_sdk::{DbClient, DbValue};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tonic::Code;
use tonic::transport::{Channel, Endpoint, Server};

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn pubkey(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn one_group_shard_map(voters: &[u64]) -> ShardMap {
    let g = GroupPlacement::new(1, voters.iter().copied().collect(), BTreeSet::new());
    ShardMap::from_contiguous_groups(vec![g]).unwrap()
}

fn db_config() -> DbNodeConfig {
    DbNodeConfig {
        write_timeout: Duration::from_millis(1200),
        read_timeout: Duration::from_millis(800),
        session_timeout: Duration::from_secs(5),
        catchup_timeout: Duration::from_secs(10),
        reaper_interval: Duration::from_millis(50),
    }
}

fn node_configs(root: &Path, specs: &[(u64, u8, u16)], voters: &[u64]) -> Vec<AisleNodeConfig> {
    specs
        .iter()
        .map(|(id, key_byte, port)| AisleNodeConfig {
            group_id: 1,
            node_id: *id,
            endpoint_pubkey: pubkey(*key_byte),
            bind_addr: format!("127.0.0.1:{port}"),
            data_dir: root.join(format!("node-{id}")),
            openraft_config: default_openraft_config(),
            db_config: db_config(),
            shard_map: Some(one_group_shard_map(voters)),
        })
        .collect()
}

struct Slot {
    node: Option<AisleNode>,
    grpc_addr: std::net::SocketAddr,
    grpc_shutdown: Option<oneshot::Sender<()>>,
    grpc_task: Option<JoinHandle<()>>,
}

struct Cluster {
    slots: Vec<Slot>,
    tmp: tempfile::TempDir,
}

async fn spawn_db_grpc(
    db: aisle_raft::db::DbNode,
    timeout: Option<Duration>,
) -> (
    std::net::SocketAddr,
    oneshot::Sender<()>,
    JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
    let mut svc = DbGrpcService::new(db);
    if let Some(t) = timeout {
        svc = svc.with_session_timeout(t);
    }
    let tonic_svc: DbServiceServer<DbGrpcService> = svc.into_server();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(tonic_svc)
            .serve_with_incoming_shutdown(incoming, async move {
                let _ = stop_rx.await;
            })
            .await;
    });
    (addr, stop_tx, task)
}

impl Cluster {
    async fn start() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let specs = [
            (1u64, 0x11u8, free_port()),
            (2, 0x22, free_port()),
            (3, 0x33, free_port()),
        ];
        let configs = node_configs(tmp.path(), &specs, &[1, 2, 3]);
        let mut nodes = Vec::new();
        for cfg in configs {
            let n = tokio::time::timeout(Duration::from_secs(20), AisleNode::start_local(cfg))
                .await
                .expect("node start timed out")
                .expect("node start failed");
            nodes.push(n);
        }
        let voters: BTreeMap<u64, RaftNode> =
            nodes.iter().map(|n| (n.node_id, n.node.clone())).collect();
        tokio::time::timeout(Duration::from_secs(10), nodes[0].db.initialize_voters(&voters))
            .await
            .expect("initialize timed out")
            .expect("initialize failed");

        let mut leader_idx = None;
        for _ in 0..200 {
            for (i, n) in nodes.iter().enumerate() {
                if n.db.is_leader() && n.db.current_leader_hint() == Some(n.node_id) {
                    leader_idx = Some(i);
                    break;
                }
            }
            if leader_idx.is_some()
                && nodes.iter().all(|n| {
                    n.db.voter_ids() == voters.keys().copied().collect::<BTreeSet<_>>()
                })
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let leader_idx = leader_idx.expect("no leader elected within timeout");

        let mut slots = Vec::new();
        for n in nodes {
            let (grpc_addr, grpc_shutdown, grpc_task) =
                spawn_db_grpc(n.db.clone(), None).await;
            slots.push(Slot {
                node: Some(n),
                grpc_addr,
                grpc_shutdown: Some(grpc_shutdown),
                grpc_task: Some(grpc_task),
            });
        }
        let _ = leader_idx;
        Self { slots, tmp }
    }

    fn leader_index(&self) -> usize {
        self.slots
            .iter()
            .position(|s| s.node.as_ref().map(|n| n.db.is_leader()).unwrap_or(false))
            .expect("a live leader must exist")
    }


    fn addr(&self, idx: usize) -> std::net::SocketAddr {
        self.slots[idx].grpc_addr
    }

    async fn stop_slot(&mut self, idx: usize) {
        if let Some(tx) = self.slots[idx].grpc_shutdown.take() {
            let _ = tx.send(());
        }
        if let Some(mut task) = self.slots[idx].grpc_task.take() {
            if tokio::time::timeout(Duration::from_secs(3), &mut task)
                .await
                .is_err()
            {
                task.abort();
                let _ = task.await;
            }
        }
        if let Some(node) = self.slots[idx].node.take() {
            tokio::time::timeout(Duration::from_secs(20), node.stop())
                .await
                .expect("node stop timed out");
        }
    }

    async fn shutdown_all(&mut self) {
        for idx in 0..self.slots.len() {
            self.stop_slot(idx).await;
        }
        let _ = &self.tmp;
    }
}

async fn sdk_client(addr: std::net::SocketAddr, auth: &str) -> DbClient {
    let endpoint = Endpoint::from_shared(format!("http://{addr}")).unwrap();
    let channel = tokio::time::timeout(Duration::from_secs(5), endpoint.connect())
        .await
        .expect("channel connect timed out")
        .expect("channel connect failed");
    let interceptor = AuthInterceptor::new(Arc::new(StdRwLock::new(auth.to_string())));
    DbClient::from_channel(channel, "default", interceptor)
}

async fn raw_client(addr: std::net::SocketAddr) -> RawDbClient<Channel> {
    let endpoint = Endpoint::from_shared(format!("http://{addr}")).unwrap();
    let channel = tokio::time::timeout(Duration::from_secs(5), endpoint.connect())
        .await
        .expect("raw channel connect timed out")
        .expect("raw channel connect failed");
    RawDbClient::new(channel)
}

fn sdk_code(err: &SdkError) -> Option<Code> {
    match err {
        SdkError::Db(s) | SdkError::Runtime(s) => Some(s.code()),
        SdkError::PermissionDenied(_) => Some(Code::PermissionDenied),
        SdkError::Unauthenticated(_) => Some(Code::Unauthenticated),
        SdkError::InvalidArgument(_) => Some(Code::InvalidArgument),
        _ => None,
    }
}

fn with_auth<T>(msg: T, auth: &str) -> tonic::Request<T> {
    let mut req = tonic::Request::new(msg);
    if !auth.is_empty() {
        req.metadata_mut()
            .insert("authorization", auth.parse().unwrap());
    }
    req
}

fn scalar_i64(rows: &aisle_sdk::QueryResult) -> i64 {
    match rows.rows[0][0] {
        DbValue::Int(v) => v,
        ref other => panic!("expected Int, got {other:?}"),
    }
}

// -----------------------------------------------------------------------------
// Case A: types roundtrip, follower forwarding, idempotency, request validation.
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grpc_basic_types_follower_forwarding_idempotency_and_validation() {
    tokio::time::timeout(Duration::from_secs(90), async {
        let mut cluster = Cluster::start().await;
        let leader_idx = cluster.leader_index();
        let follower_idx = (0..3).find(|i| *i != leader_idx).unwrap();

        let follower_client = sdk_client(cluster.addr(follower_idx), "").await;
        let leader_client = sdk_client(cluster.addr(leader_idx), "").await;

        // DDL via follower entrypoint forwards internally to leader.
        follower_client
            .execute(
                "CREATE TABLE t_vals (id TEXT PRIMARY KEY, v_null TEXT, v_int INTEGER, v_real REAL, v_text TEXT, v_blob BLOB)",
                vec![],
            )
            .await
            .expect("create table via follower");

        let values = vec![
            DbValue::Text("row1".into()),
            DbValue::Null,
            DbValue::Int(-987_654_321),
            DbValue::Real(2.75),
            DbValue::Text("héllo 世界 🦀".into()),
            DbValue::Blob(vec![0, 1, 159, 146, 150, 255]),
        ];
        let ins = follower_client
            .execute(
                "INSERT INTO t_vals (id, v_null, v_int, v_real, v_text, v_blob) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                values.clone(),
            )
            .await
            .expect("insert typed row via follower");
        assert_eq!(ins.rows_affected, 1);

        let sel = "SELECT v_null, v_int, v_real, v_text, v_blob FROM t_vals WHERE id = ?1";
        let got = follower_client
            .query(sel, vec![DbValue::Text("row1".into())])
            .await
            .expect("linearizable query via follower");
        assert_eq!(
            got.columns,
            vec!["v_null", "v_int", "v_real", "v_text", "v_blob"]
        );
        assert_eq!(got.rows.len(), 1);
        assert_eq!(got.rows[0], values[1..].to_vec());

        // Explicit LINEARIZABLE and LOCAL_SNAPSHOT.
        let explicit_lin = follower_client
            .query_with_consistency(
                "SELECT count(*) FROM t_vals",
                vec![],
                QueryConsistency::Linearizable,
            )
            .await
            .unwrap();
        assert_eq!(scalar_i64(&explicit_lin), 1);
        let snap = leader_client
            .query_with_consistency(
                "SELECT count(*) FROM t_vals",
                vec![],
                QueryConsistency::LocalSnapshot,
            )
            .await
            .unwrap();
        assert_eq!(scalar_i64(&snap), 1);

        // Idempotency: same explicit UUIDv7 across concurrent calls on follower + leader gRPC
        // endpoints and sequential retries only inserts one row and returns first response.
        let req_id = uuid::Uuid::now_v7().to_string();
        let mut handles = Vec::new();
        for (i, addr) in [
            cluster.addr(follower_idx),
            cluster.addr(leader_idx),
            cluster.addr(follower_idx),
            cluster.addr(leader_idx),
        ]
        .into_iter()
        .enumerate()
        {
            let rid = req_id.clone();
            handles.push(tokio::spawn(async move {
                let mut raw = raw_client(addr).await;
                raw.execute(ProtoExecuteRequest {
                    database: "default".into(),
                    sql: "INSERT INTO t_vals (id, v_int) VALUES ('idem', ?1)".into(),
                    params: vec![ProtoDbValue {
                        value: Some(db_value::Value::IntValue(100 + i as i64)),
                    }],
                    request_id: rid,
                    tx_id: String::new(),
                })
                .await
                .map(|r| r.into_inner())
            }));
        }
        let mut first_ok = None;
        for h in handles {
            let r = h.await.unwrap();
            if let Ok(resp) = r {
                if first_ok.is_none() {
                    first_ok = Some(resp.rows_affected);
                }
            }
        }
        assert_eq!(first_ok, Some(1), "at least one concurrent insert succeeds");
        let mut raw_f = raw_client(cluster.addr(follower_idx)).await;
        let retry = raw_f
            .execute(ProtoExecuteRequest {
                database: "default".into(),
                sql: "INSERT INTO t_vals (id, v_int) VALUES ('idem', 9999)".into(),
                params: vec![ProtoDbValue {
                    value: Some(db_value::Value::IntValue(9999)),
                }],
                request_id: req_id.clone(),
                tx_id: String::new(),
            })
            .await
            .expect("sequential retry with same request_id succeeds")
            .into_inner();
        assert_eq!(retry.rows_affected, 1, "dedup returns original affected count");
        let idem_rows = leader_client
            .query("SELECT v_int FROM t_vals WHERE id = 'idem'", vec![])
            .await
            .unwrap();
        assert_eq!(idem_rows.rows.len(), 1, "only one row inserted for same request_id");

        // Non-deterministic SQL rejected with non-internal status.
        for bad_sql in [
            "INSERT INTO t_vals (id, v_int) VALUES ('nd1', random())",
            "INSERT INTO t_vals (id, v_text) VALUES ('nd2', datetime('now'))",
            "INSERT INTO t_vals (id, v_text) VALUES ('nd3', CURRENT_TIMESTAMP)",
        ] {
            let err = follower_client.execute(bad_sql, vec![]).await.unwrap_err();
            assert_eq!(
                sdk_code(&err),
                Some(Code::InvalidArgument),
                "non-deterministic SQL must map to InvalidArgument, got {err:?}"
            );
        }

        // Invalid request_id rejected with InvalidArgument; empty request_id gets server UUIDv7.
        for bad_id in ["not-a-uuid", &uuid::Uuid::new_v4().to_string()] {
            let err = raw_f
                .execute(ProtoExecuteRequest {
                    database: "default".into(),
                    sql: "INSERT INTO t_vals (id) VALUES ('badid')".into(),
                    params: vec![],
                    request_id: bad_id.to_string(),
                    tx_id: String::new(),
                })
                .await
                .unwrap_err();
            assert_eq!(err.code(), Code::InvalidArgument, "bad request_id {bad_id}");
        }
        for id in ["empty-rid-1", "empty-rid-2"] {
            raw_f
                .execute(ProtoExecuteRequest {
                    database: "default".into(),
                    sql: "INSERT INTO t_vals (id) VALUES (?1)".into(),
                    params: vec![ProtoDbValue {
                        value: Some(db_value::Value::TextValue(id.to_string())),
                    }],
                    request_id: String::new(),
                    tx_id: String::new(),
                })
                .await
                .expect("empty request_id assigned by server");
        }
        let empty_rid_rows = leader_client
            .query("SELECT count(*) FROM t_vals WHERE id LIKE 'empty-rid-%'", vec![])
            .await
            .unwrap();
        assert_eq!(
            scalar_i64(&empty_rid_rows),
            2,
            "each empty request_id gets a fresh UUIDv7 (no dedup across independent calls)"
        );

        // Unsupported DbValue (unset oneof) -> InvalidArgument.
        let err = raw_f
            .execute(ProtoExecuteRequest {
                database: "default".into(),
                sql: "INSERT INTO t_vals (id, v_int) VALUES ('unset', ?1)".into(),
                params: vec![ProtoDbValue { value: None }],
                request_id: uuid::Uuid::now_v7().to_string(),
                tx_id: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);

        cluster.shutdown_all().await;
    })
    .await
    .expect("case A timed out");
}

// -----------------------------------------------------------------------------
// Case B: transaction commit / rollback / Drop auto-rollback / atomic failure.
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grpc_transactions_commit_rollback_drop_and_atomicity() {
    tokio::time::timeout(Duration::from_secs(90), async {
        let mut cluster = Cluster::start().await;
        let leader_idx = cluster.leader_index();
        let leader_addr = cluster.addr(leader_idx);
        let client = sdk_client(leader_addr, "Bearer tx-owner").await;

        client
            .execute(
                "CREATE TABLE accounts (id TEXT PRIMARY KEY, balance INTEGER NOT NULL)",
                vec![],
            )
            .await
            .unwrap();

        // 1) begin -> execute -> commit: visible after commit, invisible before.
        let tx = client.begin().await.unwrap();
        tx.execute(
            "INSERT INTO accounts VALUES (?1, ?2)",
            vec![DbValue::Text("a".into()), DbValue::Int(100)],
        )
        .await
        .unwrap();
        client
            .execute_in_tx(
                &tx,
                "INSERT INTO accounts VALUES (?1, ?2)",
                vec![DbValue::Text("b".into()), DbValue::Int(50)],
            )
            .await
            .unwrap();
        let before_commit = client
            .query("SELECT count(*) FROM accounts", vec![])
            .await
            .unwrap();
        assert_eq!(scalar_i64(&before_commit), 0, "buffered writes invisible before commit");
        tx.commit().await.unwrap();
        assert_eq!(scalar_i64(&client.query("SELECT count(*) FROM accounts", vec![]).await.unwrap()), 2);

        // 2) begin -> execute -> rollback: not visible; session gone afterwards.
        let tx = client.begin().await.unwrap();
        let rb_id = tx.id().to_string();
        tx.execute(
            "INSERT INTO accounts VALUES ('rb', 1)",
            vec![],
        )
        .await
        .unwrap();
        tx.rollback().await.unwrap();
        assert_eq!(scalar_i64(&client.query("SELECT count(*) FROM accounts", vec![]).await.unwrap()), 2);
        let err = client.commit_tx(&rb_id).await.unwrap_err();
        assert_eq!(sdk_code(&err), Some(Code::NotFound), "double-finish returns NotFound: {err:?}");

        // 3) Unfinished Drop triggers SDK background rollback: poll until session removed.
        let ghost_id;
        {
            let tx = client.begin().await.unwrap();
            ghost_id = tx.id().to_string();
            tx.execute("INSERT INTO accounts VALUES ('ghost', 7)", vec![])
                .await
                .unwrap();
        }
        let mut gone = false;
        for _ in 0..150 {
            match client.rollback_tx(&ghost_id).await {
                Err(e) if sdk_code(&e) == Some(Code::NotFound) => {
                    gone = true;
                    break;
                }
                _ => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
        assert!(gone, "dropped transaction session must be rolled back and removed");
        let ghost_rows = client
            .query("SELECT count(*) FROM accounts WHERE id = 'ghost'", vec![])
            .await
            .unwrap();
        assert_eq!(scalar_i64(&ghost_rows), 0, "dropped tx must leave no rows");

        // 4) Statement-level constraint failure rolls back to savepoint immediately, leaving
        // previously buffered statements intact; rollback discards the whole session.
        let tx = client.begin().await.unwrap();
        tx.execute("INSERT INTO accounts VALUES ('partial', 10)", vec![])
            .await
            .unwrap();
        let dup_err = tx.execute("INSERT INTO accounts VALUES ('a', 999)", vec![])
            .await
            .unwrap_err(); // duplicate PK 'a' fails immediately on local session sqlite
        assert_eq!(
            sdk_code(&dup_err),
            Some(Code::FailedPrecondition),
            "constraint failure inside session execute must be FailedPrecondition, got {dup_err:?}"
        );
        let in_tx_rows = tx.query("SELECT id, balance FROM accounts WHERE id IN ('partial', 'a') ORDER BY id", vec![]).await.unwrap();
        assert_eq!(in_tx_rows.rows.len(), 2);
        assert_eq!(in_tx_rows.rows[0], vec![DbValue::Text("a".into()), DbValue::Int(100)], "'a' unchanged after failed savepoint");
        assert_eq!(in_tx_rows.rows[1], vec![DbValue::Text("partial".into()), DbValue::Int(10)], "'partial' preserved after failed statement");
        tx.rollback().await.unwrap();
        let rows = client
            .query("SELECT id, balance FROM accounts ORDER BY id", vec![])
            .await
            .unwrap();
        assert_eq!(rows.rows.len(), 2, "only 'a' and 'b' remain, no 'partial'");
        assert_eq!(rows.rows[0], vec![DbValue::Text("a".into()), DbValue::Int(100)]);

        // Single-statement constraint failure also maps to FailedPrecondition.
        let single_err = client
            .execute("INSERT INTO accounts VALUES ('b', 1)", vec![])
            .await
            .unwrap_err();
        assert_eq!(sdk_code(&single_err), Some(Code::FailedPrecondition));

        // 5) Read-your-writes: Query inside tx after queued writes returns the uncommitted rows
        // directly (old FailedPrecondition limitation removed), while external clients still
        // see only committed state until commit.
        let tx = client.begin().await.unwrap();
        let in_tx_q = tx.query("SELECT count(*) FROM accounts", vec![]).await.unwrap();
        assert_eq!(scalar_i64(&in_tx_q), 2);
        tx.execute("INSERT INTO accounts VALUES ('q1', 1)", vec![]).await.unwrap();
        let q_after_w = tx.query("SELECT count(*) FROM accounts", vec![]).await.unwrap();
        assert_eq!(scalar_i64(&q_after_w), 3, "read-your-writes must see uncommitted 'q1'");
        assert_eq!(
            scalar_i64(&client.query("SELECT count(*) FROM accounts", vec![]).await.unwrap()),
            2,
            "external query must not see uncommitted 'q1'"
        );
        tx.commit().await.unwrap();
        assert_eq!(
            scalar_i64(&client.query("SELECT count(*) FROM accounts", vec![]).await.unwrap()),
            3,
            "after commit external query sees 'q1'"
        );

        // 6) Session expiry lazily cleaned and returns NotFound without committing.
        let (short_addr, short_stop, short_task) =
            spawn_db_grpc(cluster.slots[leader_idx].node.as_ref().unwrap().db.clone(), Some(Duration::from_millis(150))).await;
        let short_client = sdk_client(short_addr, "Bearer tx-owner").await;
        let tx = short_client.begin().await.unwrap();
        let exp_id = tx.id().to_string();
        tx.execute("INSERT INTO accounts VALUES ('expired-row', 1)", vec![]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(300)).await;
        let exp_err = short_client.commit_tx(&exp_id).await.unwrap_err();
        assert_eq!(sdk_code(&exp_err), Some(Code::NotFound));
        assert_eq!(
            scalar_i64(&client.query("SELECT count(*) FROM accounts WHERE id = 'expired-row'", vec![]).await.unwrap()),
            0
        );
        drop(short_client);
        let _ = short_stop.send(());
        tokio::time::timeout(Duration::from_secs(3), short_task).await.unwrap().unwrap();

        cluster.shutdown_all().await;
    })
    .await
    .expect("case B timed out");
}

// -----------------------------------------------------------------------------
// Case C: 1 voter down still quorum; 2 voters down -> Unavailable + LOCAL_SNAPSHOT.
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grpc_fault_quorum_loss_and_local_snapshot() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let mut cluster = Cluster::start().await;
        let leader_idx = cluster.leader_index();
        let first_follower = (0..3).find(|i| *i != leader_idx).unwrap();

        let leader_db = cluster.slots[leader_idx].node.as_ref().unwrap().db.clone();
        leader_db
            .execute(aisle_raft::api::ExecuteRequest::new(
                "CREATE TABLE kv (k TEXT PRIMARY KEY, v INTEGER)",
                vec![],
                uuid::Uuid::now_v7().to_string(),
            ))
            .await
            .unwrap();
        for (k, v) in [("k1", 10), ("k2", 20)] {
            leader_db
                .execute(aisle_raft::api::ExecuteRequest::new(
                    "INSERT INTO kv VALUES (?1, ?2)",
                    vec![SqlValue::text(k), SqlValue::integer(v)],
                    uuid::Uuid::now_v7().to_string(),
                ))
                .await
                .unwrap();
        }

        // Ensure all 3 voters have locally applied the committed rows before failures.
        for slot in &cluster.slots {
            let db = slot.node.as_ref().unwrap().db.clone();
            let mut ok = false;
            for _ in 0..100 {
                if let Ok(r) = db
                    .query(aisle_raft::api::QueryRequest {
                        sql: "SELECT count(*) FROM kv".into(),
                        params: vec![],
                        consistency: Consistency::LocalSnapshot,
                    })
                    .await
                {
                    if r.rows.first().and_then(|row| row.first()) == Some(&SqlValue::Integer(2)) {
                        ok = true;
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            assert!(ok, "node {} must replicate seeded rows", db.node_id());
        }
        drop(leader_db);

        // Stop 1 non-leader voter. Remaining 2 voters still serve via surviving follower.
        cluster.stop_slot(first_follower).await;
        let survivor_follower_idx = (0..3)
            .find(|i| *i != leader_idx && cluster.slots[*i].node.is_some())
            .unwrap();
        let survivor_client = sdk_client(cluster.addr(survivor_follower_idx), "").await;
        survivor_client
            .execute("INSERT INTO kv VALUES ('after1', 30)", vec![])
            .await
            .expect("write via surviving follower works with 2/3 voters");
        let lin = survivor_client.query("SELECT count(*) FROM kv", vec![]).await.unwrap();
        assert_eq!(scalar_i64(&lin), 3, "linearizable read via surviving follower sees 3 rows");

        // Stop leader voter too: only 1 voter remains. Strong writes and default/LINEARIZABLE
        // reads must fail with Unavailable (never split-brain), while LOCAL_SNAPSHOT reads
        // committed local data.
        cluster.stop_slot(leader_idx).await;
        assert!(cluster.slots[leader_idx].node.is_none());
        assert!(cluster.slots[first_follower].node.is_none());

        // Use raw tonic client for single-attempt code assertions and SDK for retry behavior.
        let lone_addr = cluster.addr(survivor_follower_idx);
        let lone_sdk = sdk_client(lone_addr, "").await;
        let mut lone_raw = raw_client(lone_addr).await;

        let write_res = tokio::time::timeout(
            Duration::from_secs(15),
            lone_sdk.execute("INSERT INTO kv VALUES ('should_not_commit', 99)", vec![]),
        )
        .await
        .expect("lone voter SDK write must fail promptly, not hang");
        let write_err = write_res.expect_err("1/3 voter write must fail");
        assert_eq!(sdk_code(&write_err), Some(Code::Unavailable), "got {write_err:?}");

        // Raw single-attempt query checks (avoids SDK retries masking per-attempt code).
        let raw_lin = tokio::time::timeout(
            Duration::from_secs(6),
            lone_raw.query(ProtoQueryRequest {
                database: "default".into(),
                sql: "SELECT count(*) FROM kv".into(),
                params: vec![],
                consistency: aisle_proto::db::v1::QueryConsistency::Linearizable as i32,
                tx_id: String::new(),
            }),
        )
        .await
        .expect("raw linearizable read timed out beyond bound");
        assert_eq!(raw_lin.unwrap_err().code(), Code::Unavailable);

        let raw_unspec = lone_raw
            .query(ProtoQueryRequest {
                database: "default".into(),
                sql: "SELECT count(*) FROM kv".into(),
                params: vec![],
                consistency: 0, // UNSPECIFIED defaults to LINEARIZABLE
                tx_id: String::new(),
            })
            .await;
        assert_eq!(raw_unspec.unwrap_err().code(), Code::Unavailable);

        let snap = tokio::time::timeout(
            Duration::from_secs(5),
            lone_sdk.query_with_consistency(
                "SELECT count(*) FROM kv",
                vec![],
                QueryConsistency::LocalSnapshot,
            ),
        )
        .await
        .expect("local snapshot query timed out")
        .expect("LOCAL_SNAPSHOT must succeed on lone voter");
        assert_eq!(scalar_i64(&snap), 3, "LOCAL_SNAPSHOT returns committed data including after1");

        let ghost = lone_sdk
            .query_with_consistency(
                "SELECT v FROM kv WHERE k = 'should_not_commit'",
                vec![],
                QueryConsistency::LocalSnapshot,
            )
            .await
            .unwrap();
        assert!(ghost.rows.is_empty(), "uncommitted write never reached local snapshot");

        drop(lone_sdk);
        drop(lone_raw);
        cluster.shutdown_all().await;
    })
    .await
    .expect("case C timed out");
}

// -----------------------------------------------------------------------------
// Session owner binding: authorization metadata isolates sessions across clients.
// -----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grpc_session_owner_binding_blocks_other_callers() {
    tokio::time::timeout(Duration::from_secs(60), async {
        let mut cluster = Cluster::start().await;
        let leader_idx = cluster.leader_index();
        let leader_addr = cluster.addr(leader_idx);

        let alice = sdk_client(leader_addr, "Bearer alice-token").await;
        let mallory = sdk_client(leader_addr, "Bearer mallory-token").await;
        let anon = sdk_client(leader_addr, "").await;

        alice
            .execute("CREATE TABLE secrets (k TEXT PRIMARY KEY, v INTEGER)", vec![])
            .await
            .unwrap();

        let tx = alice.begin().await.unwrap();
        let tx_id = tx.id().to_string();
        tx.execute("INSERT INTO secrets VALUES ('from-alice', 1)", vec![])
            .await
            .unwrap();

        // Mallory cannot commit, rollback, or execute inside Alice's tx.
        let c_err = mallory.commit_tx(&tx_id).await.unwrap_err();
        assert_eq!(sdk_code(&c_err), Some(Code::PermissionDenied), "got {c_err:?}");
        let r_err = mallory.rollback_tx(&tx_id).await.unwrap_err();
        assert_eq!(sdk_code(&r_err), Some(Code::PermissionDenied), "got {r_err:?}");

        let mut raw_mallory = raw_client(leader_addr).await;
        let exec_err = raw_mallory
            .execute(with_auth(
                ProtoExecuteRequest {
                    database: "default".into(),
                    sql: "INSERT INTO secrets VALUES ('from-mallory', 2)".into(),
                    params: vec![],
                    request_id: uuid::Uuid::now_v7().to_string(),
                    tx_id: tx_id.clone(),
                },
                "Bearer mallory-token",
            ))
            .await
            .unwrap_err();
        assert_eq!(exec_err.code(), Code::PermissionDenied);

        // Anonymous caller also rejected against an authenticated session.
        let anon_err = anon.rollback_tx(&tx_id).await.unwrap_err();
        assert_eq!(sdk_code(&anon_err), Some(Code::PermissionDenied));

        // Owner's session survived non-owner attempts and commits cleanly.
        tx.execute("INSERT INTO secrets VALUES ('alice-second', 3)", vec![])
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let count = alice
            .query("SELECT count(*) FROM secrets", vec![])
            .await
            .unwrap();
        assert_eq!(scalar_i64(&count), 2);

        // Unknown tx_id returns NotFound for commit and rollback; raw RPC with owner metadata.
        let mut raw_alice = raw_client(leader_addr).await;
        let unknown = raw_alice
            .rollback(with_auth(
                RollbackRequest {
                    database: "default".into(),
                    tx_id: "019b0000-0000-7000-8000-000000000000".into(),
                },
                "Bearer alice-token",
            ))
            .await
            .unwrap_err();
        assert_eq!(unknown.code(), Code::NotFound);
        let empty_commit = raw_alice
            .commit(with_auth(
                CommitRequest { database: "default".into(), tx_id: String::new() },
                "Bearer alice-token",
            ))
            .await
            .unwrap_err();
        assert_eq!(empty_commit.code(), Code::InvalidArgument);

        drop(mallory);
        drop(anon);
        drop(alice);
        cluster.shutdown_all().await;
    })
    .await
    .expect("session isolation test timed out");
}
