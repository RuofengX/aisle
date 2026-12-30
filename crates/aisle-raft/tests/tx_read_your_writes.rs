//! Read-your-writes and session isolation tests for leader transaction sessions on a real
//! 3-voter `aisle-raft` cluster (SQLite Online Backup private session copy + leader write gate).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use aisle_proto::db::v1::db_service_client::DbServiceClient as RawDbClient;
use aisle_proto::db::v1::{
    BeginRequest, CommitRequest, DbValue as ProtoDbValue, ExecuteRequest as ProtoExecuteRequest,
    QueryRequest as ProtoQueryRequest, RollbackRequest, db_value,
};
use aisle_raft::api::{Consistency, ExecuteRequest, QueryRequest, TxExecResult};
use aisle_raft::db::{AisleNode, AisleNodeConfig, DbNode, DbNodeConfig, default_openraft_config};
use aisle_raft::error::RaftHostError;
use aisle_raft::grpc::DbGrpcService;
use aisle_raft::shard::{GroupPlacement, ShardMap};
use aisle_raft::types::{DbResponse, SqlValue};
use tokio::net::TcpListener;
use tonic::transport::{Channel, Endpoint, Server};

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn uvid() -> String {
    uuid::Uuid::now_v7().to_string()
}

fn db_config() -> DbNodeConfig {
    DbNodeConfig {
        write_timeout: Duration::from_millis(1500),
        read_timeout: Duration::from_millis(800),
        session_timeout: Duration::from_secs(5),
        catchup_timeout: Duration::from_secs(10),
        reaper_interval: Duration::from_millis(40),
    }
}

fn one_group_shard_map(voters: &[u64]) -> ShardMap {
    let g = GroupPlacement::new(1, voters.iter().copied().collect(), BTreeSet::new());
    ShardMap::from_contiguous_groups(vec![g]).unwrap()
}

struct TestCluster {
    tmp: tempfile::TempDir,
    nodes: Vec<AisleNode>,
    leader_idx: usize,
    follower_idx: usize,
}

impl TestCluster {
    async fn start() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let voters = [1u64, 2, 3];
        let mut nodes = Vec::new();
        for id in voters {
            let cfg = AisleNodeConfig {
                group_id: 1,
                node_id: id,
                endpoint_pubkey: [id as u8; 32],
                bind_addr: format!("127.0.0.1:{}", free_port()),
                data_dir: tmp.path().join(format!("node-{id}")),
                openraft_config: default_openraft_config(),
                db_config: db_config(),
                shard_map: Some(one_group_shard_map(&voters)),
            };
            let n = tokio::time::timeout(Duration::from_secs(20), AisleNode::start_local(cfg))
                .await
                .expect("node start timed out")
                .expect("node start failed");
            nodes.push(n);
        }
        let voters_map: BTreeMap<u64, aisle_raft::types::RaftNode> =
            nodes.iter().map(|n| (n.node_id, n.node.clone())).collect();
        tokio::time::timeout(Duration::from_secs(10), nodes[0].db.initialize_voters(&voters_map))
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
                && nodes.iter().all(|n| n.db.voter_ids() == [1, 2, 3].into_iter().collect())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let leader_idx = leader_idx.expect("no leader elected");
        let follower_idx = (0..3).find(|i| *i != leader_idx).unwrap();
        Self { tmp, nodes, leader_idx, follower_idx }
    }

    fn leader_db(&self) -> DbNode {
        self.nodes[self.leader_idx].db.clone()
    }

    fn follower_db(&self) -> DbNode {
        self.nodes[self.follower_idx].db.clone()
    }

    fn leader_dir(&self) -> PathBuf {
        self.nodes[self.leader_idx].data_dir.clone()
    }

    async fn exec(&self, sql: &str, params: Vec<SqlValue>) -> Result<DbResponse, RaftHostError> {
        tokio::time::timeout(
            Duration::from_secs(5),
            self.leader_db().execute(ExecuteRequest::new(sql, params, uvid())),
        )
        .await
        .expect("execute timed out")
    }

    async fn query(&self, db: &DbNode, sql: &str, params: Vec<SqlValue>, cons: Consistency) -> Result<Vec<Vec<SqlValue>>, RaftHostError> {
        let rows = tokio::time::timeout(
            Duration::from_secs(5),
            db.query(QueryRequest { sql: sql.to_string(), params, consistency: cons }),
        )
        .await
        .expect("query timed out")?;
        Ok(rows.rows)
    }

    async fn shutdown(self) {
        let TestCluster { nodes, tmp, .. } = self;
        for n in nodes {
            tokio::time::timeout(Duration::from_secs(20), n.stop())
                .await
                .expect("node stop timed out");
        }
        drop(tmp);
    }
}

fn session_sqlite_files(data_dir: &Path) -> Vec<PathBuf> {
    let dir = data_dir.join("tx_sessions");
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return Vec::new();
    };
    rd.filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("sqlite"))
        .collect()
}

fn count_rows(rows: &[Vec<SqlValue>]) -> i64 {
    match rows[0][0] {
        SqlValue::Integer(n) => n,
        ref other => panic!("expected integer count, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tx_read_your_writes_savepoint_types_and_commit_consistency() {
    let outcome = tokio::time::timeout(Duration::from_secs(90), async {
        let cluster = TestCluster::start().await;
        let leader = cluster.leader_db();
        let follower = cluster.follower_db();
        let data_dir = cluster.leader_dir();

        cluster
            .exec(
                "CREATE TABLE items (id TEXT PRIMARY KEY, val INTEGER NOT NULL CHECK (val > 0), note TEXT, b BLOB, r REAL)",
                vec![],
            )
            .await
            .unwrap();
        cluster
            .exec(
                "CREATE TABLE child (pid TEXT PRIMARY KEY, item_id TEXT REFERENCES items(id))",
                vec![],
            )
            .await
            .unwrap();
        cluster
            .exec("INSERT INTO items (id, val, note) VALUES ('base', 5, 'committed')", vec![])
            .await
            .unwrap();

        let tx = leader.begin_transaction().await.unwrap();
        assert_eq!(
            tx.execute(
                "INSERT INTO items (id, val, note, b, r) VALUES (?1, ?2, ?3, ?4, ?5)",
                vec![
                    SqlValue::text("r1"),
                    SqlValue::Integer(10),
                    SqlValue::text("héllo"),
                    SqlValue::Blob(vec![0, 255, 42]),
                    SqlValue::Real(2.25),
                ],
            )
            .await
            .unwrap(),
            TxExecResult::Queued { index: 0 }
        );
        tx.execute(
            "INSERT INTO items (id, val, note) VALUES (?1, ?2, NULL)",
            vec![SqlValue::text("r2"), SqlValue::Integer(20)],
        )
        .await
        .unwrap();

        // Read-your-writes with column names and exact strong types (Null/Int/Real/Text/Blob).
        let rows = tx.query("SELECT id, val, note, b, r FROM items ORDER BY id", vec![]).await.unwrap();
        assert_eq!(rows.columns, vec!["id", "val", "note", "b", "r"]);
        assert_eq!(rows.rows.len(), 3, "base + 2 uncommitted rows visible in session");
        assert_eq!(
            rows.rows[1],
            vec![
                SqlValue::text("r1"),
                SqlValue::Integer(10),
                SqlValue::text("héllo"),
                SqlValue::Blob(vec![0, 255, 42]),
                SqlValue::Real(2.25),
            ]
        );
        assert_eq!(rows.rows[2][3], SqlValue::Null);

        // Parameter-bound query inside session.
        let one = tx
            .query("SELECT val FROM items WHERE id = ?1", vec![SqlValue::text("r2")])
            .await
            .unwrap();
        assert_eq!(one.rows, vec![vec![SqlValue::Integer(20)]]);

        // Primary-key conflict fails immediately with SqlExecution, savepoint leaves prior ops intact.
        let pk_err = tx
            .execute("INSERT INTO items (id, val) VALUES ('r1', 999)", vec![])
            .await
            .unwrap_err();
        assert!(matches!(pk_err, RaftHostError::SqlExecution(_)), "expected SqlExecution, got {pk_err:?}");

        // Foreign-key and CHECK constraint failures also respect statement savepoint atomicity.
        let fk_err = tx
            .execute("INSERT INTO child (pid, item_id) VALUES ('c1', 'does-not-exist')", vec![])
            .await
            .unwrap_err();
        assert!(matches!(fk_err, RaftHostError::SqlExecution(_)), "expected FK SqlExecution, got {fk_err:?}");
        let check_err = tx
            .execute("INSERT INTO items (id, val) VALUES ('bad', -1)", vec![])
            .await
            .unwrap_err();
        assert!(matches!(check_err, RaftHostError::SqlExecution(_)), "expected CHECK SqlExecution, got {check_err:?}");

        let after_errors = tx.query("SELECT count(*) FROM items", vec![]).await.unwrap();
        assert_eq!(count_rows(&after_errors.rows), 3, "failed statements left no partial effects");
        let r1_val = tx.query("SELECT val FROM items WHERE id = 'r1'", vec![]).await.unwrap();
        assert_eq!(r1_val.rows[0][0], SqlValue::Integer(10), "r1 value unchanged by failed duplicate insert");

        // Non-deterministic SQL is still rejected by precheck before touching local sqlite.
        assert!(matches!(
            tx.execute("INSERT INTO items (id, val) VALUES ('nd', random())", vec![]).await,
            Err(RaftHostError::SqlRejected(_))
        ));

        // External clients (follower linearizable + leader linearizable) see only committed `base`.
        assert_eq!(
            count_rows(&cluster.query(&follower, "SELECT count(*) FROM items", vec![], Consistency::Linearizable).await.unwrap()),
            1,
            "uncommitted rows invisible to external follower read"
        );

        // Session private snapshot file exists with mode 0600.
        let files = session_sqlite_files(&data_dir);
        assert_eq!(files.len(), 1, "one private session sqlite file expected");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&files[0]).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "session snapshot file must have 0600 permissions");
        }

        // Commit atomically via one Raft Transaction entry; external clients immediately see both rows.
        let resp = tokio::time::timeout(Duration::from_secs(5), tx.commit()).await.unwrap().unwrap();
        assert_eq!(resp, DbResponse::Executed { affected: 2 });
        assert_eq!(cluster.leader_db().active_session_count(), 0);
        assert!(session_sqlite_files(&data_dir).is_empty(), "session temp files cleaned after commit");

        let external_after = cluster
            .query(&follower, "SELECT id, val FROM items WHERE id IN ('r1', 'r2') ORDER BY id", vec![], Consistency::Linearizable)
            .await
            .unwrap();
        assert_eq!(
            external_after,
            vec![
                vec![SqlValue::text("r1"), SqlValue::Integer(10)],
                vec![SqlValue::text("r2"), SqlValue::Integer(20)],
            ]
        );

        // UPDATE and DELETE reflected in same-session SELECT before commit; Drop rolls back cleanly.
        let tx2 = leader.begin_transaction().await.unwrap();
        tx2.execute("UPDATE items SET val = val + 100 WHERE id = 'r1'", vec![]).await.unwrap();
        tx2.execute("DELETE FROM items WHERE id = 'r2'", vec![]).await.unwrap();
        let after_ud = tx2.query("SELECT id, val FROM items ORDER BY id", vec![]).await.unwrap();
        assert_eq!(
            after_ud.rows,
            vec![
                vec![SqlValue::text("base"), SqlValue::Integer(5)],
                vec![SqlValue::text("r1"), SqlValue::Integer(110)],
            ]
        );
        assert_eq!(session_sqlite_files(&data_dir).len(), 1);
        drop(tx2); // Drop without commit/rollback must roll back and clean private files.
        assert_eq!(leader.active_session_count(), 0);
        assert!(session_sqlite_files(&data_dir).is_empty(), "temp files removed after Drop");
        let external_ud = cluster
            .query(&follower, "SELECT id, val FROM items ORDER BY id", vec![], Consistency::Linearizable)
            .await
            .unwrap();
        assert_eq!(external_ud.len(), 3);
        assert!(external_ud.contains(&vec![SqlValue::text("r1"), SqlValue::Integer(10)]));
        assert!(external_ud.contains(&vec![SqlValue::text("r2"), SqlValue::Integer(20)]));

        // Non-transactional leader write is not blocked once session released the gate.
        cluster
            .exec("INSERT INTO items (id, val) VALUES ('post', 77)", vec![])
            .await
            .unwrap();

        // Raw gRPC `DbService` with `tx_id` also reads uncommitted writes via Query.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let grpc_addr = listener.local_addr().unwrap();
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let db_svc = DbGrpcService::from_aisle_node(&cluster.nodes[cluster.leader_idx]).into_server();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let grpc_task = tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(db_svc)
                .serve_with_incoming_shutdown(incoming, async move { let _ = stop_rx.await; })
                .await;
        });
        let ch = tokio::time::timeout(
            Duration::from_secs(5),
            Endpoint::from_shared(format!("http://{grpc_addr}")).unwrap().connect(),
        )
        .await
        .unwrap()
        .unwrap();
        let mut raw: RawDbClient<Channel> = RawDbClient::new(ch);
        let tx_id = raw.begin(BeginRequest { database: "default".into(), consistency: 0 }).await.unwrap().into_inner().tx_id;
        raw.execute(ProtoExecuteRequest {
            database: "default".into(),
            sql: "INSERT INTO items (id, val) VALUES (?1, ?2)".into(),
            params: vec![
                ProtoDbValue { value: Some(db_value::Value::TextValue("grpc1".into())) },
                ProtoDbValue { value: Some(db_value::Value::IntValue(31)) },
            ],
            request_id: String::new(),
            tx_id: tx_id.clone(),
        })
        .await
        .unwrap();
        let q = raw.query(ProtoQueryRequest {
            database: "default".into(),
            sql: "SELECT id, val FROM items WHERE id = ?1".into(),
            params: vec![ProtoDbValue { value: Some(db_value::Value::TextValue("grpc1".into())) }],
            consistency: 0,
            tx_id: tx_id.clone(),
        })
        .await
        .expect("gRPC Query with tx_id after buffered write must succeed (no FailedPrecondition)")
        .into_inner();
        assert_eq!(q.columns, vec!["id", "val"]);
        assert_eq!(q.rows.len(), 1);
        assert_eq!(q.rows[0].values[1].value, Some(db_value::Value::IntValue(31)));
        // External non-tx gRPC query still sees 0 'grpc1' rows before commit.
        let ext_q = raw.query(ProtoQueryRequest {
            database: "default".into(),
            sql: "SELECT count(*) FROM items WHERE id = 'grpc1'".into(),
            params: vec![],
            consistency: 0,
            tx_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
        assert_eq!(ext_q.rows[0].values[0].value, Some(db_value::Value::IntValue(0)));
        raw.commit(CommitRequest { database: "default".into(), tx_id: tx_id.clone() }).await.unwrap();
        assert!(session_sqlite_files(&data_dir).is_empty());
        raw.rollback(RollbackRequest { database: "default".into(), tx_id: "nonexistent".into() }).await.unwrap_err();
        drop(raw);
        let _ = stop_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(3), grpc_task).await;

        cluster.shutdown().await;
    })
    .await;
    assert!(outcome.is_ok(), "tx_read_your_writes_savepoint_types_and_commit_consistency timed out: {outcome:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tx_session_serialization_drop_and_timeout_release_lock() {
    let outcome = tokio::time::timeout(Duration::from_secs(90), async {
        let cluster = TestCluster::start().await;
        let leader = cluster.leader_db();
        let data_dir = cluster.leader_dir();

        cluster
            .exec("CREATE TABLE kv (k TEXT PRIMARY KEY, v INTEGER NOT NULL)", vec![])
            .await
            .unwrap();

        // 1) Two concurrent sessions serialize at Begin via the leader write gate:
        // B blocks while A is open, then snapshots after A commits (no dirty read, no lost write).
        let a = leader.begin_transaction().await.unwrap();
        a.execute("INSERT INTO kv VALUES ('from_a', 1)", vec![]).await.unwrap();
        let b_db = leader.clone();
        let mut b_begin = tokio::spawn(async move { b_db.begin_transaction().await });
        assert!(
            tokio::time::timeout(Duration::from_millis(150), &mut b_begin).await.is_err(),
            "second concurrent Begin must wait while session A holds the write gate"
        );
        a.commit().await.unwrap();
        let b = tokio::time::timeout(Duration::from_secs(3), &mut b_begin)
            .await
            .expect("B begin unblocked after A commit")
            .unwrap()
            .unwrap();
        let b_view = b.query("SELECT k FROM kv ORDER BY k", vec![]).await.unwrap();
        assert_eq!(b_view.rows, vec![vec![SqlValue::text("from_a")]], "B's post-gate Begin snapshot includes A's committed write");
        b.execute("INSERT INTO kv VALUES ('from_b', 2)", vec![]).await.unwrap();
        let b_view2 = b.query("SELECT k FROM kv ORDER BY k", vec![]).await.unwrap();
        assert_eq!(b_view2.rows.len(), 2);
        b.commit().await.unwrap();
        let external = cluster.query(&leader, "SELECT k FROM kv ORDER BY k", vec![], Consistency::Linearizable).await.unwrap();
        assert_eq!(external, vec![vec![SqlValue::text("from_a")], vec![SqlValue::text("from_b")]]);

        // 2) Non-transactional leader writes also wait behind an open session's write gate.
        let s = leader.begin_transaction().await.unwrap();
        s.execute("INSERT INTO kv VALUES ('in_s', 10)", vec![]).await.unwrap();
        let ext_db = leader.clone();
        let mut ext_write = tokio::spawn(async move {
            ext_db.execute(ExecuteRequest::new("INSERT INTO kv VALUES ('outside', 99)", vec![], uvid())).await
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(150), &mut ext_write).await.is_err(),
            "non-transactional write must wait behind open session write gate"
        );
        s.rollback().await.unwrap();
        let ext_res = tokio::time::timeout(Duration::from_secs(3), &mut ext_write)
            .await
            .expect("external write unblocked after session rollback")
            .unwrap();
        ext_res.unwrap();
        assert!(session_sqlite_files(&data_dir).is_empty());

        // 3) Idle timeout reaper removes private temp files and releases the write gate.
        let exp = leader
            .begin_transaction_with_timeout(Duration::from_millis(200))
            .await
            .unwrap();
        exp.execute("INSERT INTO kv VALUES ('expired', 1)", vec![]).await.unwrap();
        let exp_files = session_sqlite_files(&data_dir);
        assert_eq!(exp_files.len(), 1);
        let exp_path = exp_files[0].clone();
        assert!(exp_path.exists());
        let mut reaped = false;
        for _ in 0..60 {
            if !exp_path.exists() && leader.active_session_count() == 0 {
                reaped = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(reaped, "reaper must delete session temp file and drop session");
        assert!(exp.commit().await.is_err(), "expired session cannot commit");

        // Next transaction and normal writes proceed without permanent blocking.
        let next_tx = tokio::time::timeout(Duration::from_secs(3), leader.begin_transaction())
            .await
            .expect("next Begin not blocked by reaped session")
            .unwrap();
        next_tx.execute("INSERT INTO kv VALUES ('after_exp', 1)", vec![]).await.unwrap();
        next_tx.commit().await.unwrap();
        assert_eq!(
            count_rows(&cluster.query(&leader, "SELECT count(*) FROM kv WHERE k = 'expired'", vec![], Consistency::Linearizable).await.unwrap()),
            0
        );
        assert!(session_sqlite_files(&data_dir).is_empty());

        cluster.shutdown().await;
    })
    .await;
    assert!(outcome.is_ok(), "tx_session_serialization_drop_and_timeout_release_lock timed out: {outcome:?}");
}
