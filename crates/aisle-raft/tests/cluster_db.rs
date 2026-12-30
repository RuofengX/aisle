//! Real 3-voter openraft cluster integration tests over tonic gRPC + hiqlite-wal + ExternalSqlite.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use aisle_raft::api::{Consistency, ExecuteRequest, QueryRequest, TxExecResult};
use aisle_raft::db::{default_openraft_config, AisleNode, AisleNodeConfig, DbNode, DbNodeConfig};
use aisle_raft::place::initial_placement;
use aisle_raft::shard::{GroupPlacement, ShardMap};
use aisle_raft::types::{DbResponse, RaftNode, SqlValue};
use aisle_raft::RaftHostError;

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn pubkey(byte: u8) -> [u8; 32] {
    [byte; 32]
}

fn one_group_shard_map(voters: &[u64]) -> ShardMap {
    let g = GroupPlacement::new(
        1,
        voters.iter().copied().collect(),
        BTreeSet::new(),
    );
    ShardMap::from_contiguous_groups(vec![g]).unwrap()
}

fn db_config() -> DbNodeConfig {
    DbNodeConfig {
        write_timeout: Duration::from_millis(1500),
        read_timeout: Duration::from_millis(800),
        session_timeout: Duration::from_secs(5),
        catchup_timeout: Duration::from_secs(10),
        reaper_interval: Duration::from_millis(50),
    }
}

fn node_configs(
    root: &Path,
    specs: &[(u64, u8, u16)],
    voters: &[u64],
) -> Vec<AisleNodeConfig> {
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

async fn start_all(configs: Vec<AisleNodeConfig>) -> Vec<AisleNode> {
    let mut out = Vec::new();
    for cfg in configs {
        out.push(
            tokio::time::timeout(Duration::from_secs(20), AisleNode::start_local(cfg))
                .await
                .expect("node start timed out")
                .expect("node start failed"),
        );
    }
    out
}

fn voters_map(nodes: &[AisleNode]) -> BTreeMap<u64, RaftNode> {
    nodes.iter().map(|n| (n.node_id, n.node.clone())).collect()
}

async fn init_and_find_leader(nodes: &[AisleNode], voters: &BTreeMap<u64, RaftNode>) -> usize {
    tokio::time::timeout(
        Duration::from_secs(10),
        nodes[0].db.initialize_voters(voters),
    )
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
        if let Some(idx) = leader_idx {
            // Also ensure all 3 voters have applied the initial membership.
            if nodes.iter().filter(|n| voters.contains_key(&n.node_id)).all(|n| n.db.voter_ids() == voters.keys().copied().collect()) {
                return idx;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let diag: Vec<_> = nodes.iter().map(|n| {
        let rx = n.raft.metrics();
        let m = openraft::async_runtime::watch::WatchReceiver::borrow_watched(&rx);
        (n.node_id, format!("{:?}", m.state), m.current_term, m.current_leader, m.vote.leader_id.term, m.vote.committed, m.running_state.as_ref().err().map(|e| e.to_string()), n.db.voter_ids())
    }).collect();
    panic!("no leader elected within timeout; diag={diag:?}");
}

fn uvid() -> String {
    uuid::Uuid::now_v7().to_string()
}

async fn exec(db: &DbNode, sql: &str, params: Vec<SqlValue>) -> Result<DbResponse, RaftHostError> {
    tokio::time::timeout(
        Duration::from_secs(6),
        db.execute(ExecuteRequest::new(sql, params, uvid())),
    )
    .await
    .expect("execute timed out beyond bound")
}

async fn query_count(db: &DbNode, cons: Consistency) -> Result<i64, RaftHostError> {
    let rows = tokio::time::timeout(
        Duration::from_secs(6),
        db.query(QueryRequest {
            sql: "SELECT count(*) FROM accounts".to_string(),
            params: vec![],
            consistency: cons,
        }),
    )
    .await
    .expect("query timed out beyond bound")?;
    assert_eq!(rows.rows.len(), 1);
    match rows.rows[0][0] {
        SqlValue::Integer(n) => Ok(n),
        ref other => panic!("expected integer count, got {other:?}"),
    }
}

async fn balance_of(db: &DbNode, id: &str, cons: Consistency) -> Result<Option<i64>, RaftHostError> {
    let rows = db
        .query(QueryRequest {
            sql: "SELECT balance FROM accounts WHERE id = ?1".into(),
            params: vec![SqlValue::text(id)],
            consistency: cons,
        })
        .await?;
    if rows.rows.is_empty() {
        return Ok(None);
    }
    match rows.rows[0][0] {
        SqlValue::Integer(v) => Ok(Some(v)),
        ref other => panic!("expected integer balance, got {other:?}"),
    }
}

async fn stop_index(nodes: &mut Vec<Option<AisleNode>>, idx: usize) {
    let node = nodes[idx].take().expect("node already stopped");
    tokio::time::timeout(Duration::from_secs(20), node.stop())
        .await
        .expect("node stop timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_voter_lifecycle_failover_idempotency_tx_and_two_voter_rejection() {
    let outcome = tokio::time::timeout(Duration::from_secs(120), async {
        let tmp = tempfile::tempdir().unwrap();
        let specs = [(1u64, 0x11u8, free_port()), (2, 0x22, free_port()), (3, 0x33, free_port())];
        let configs = node_configs(tmp.path(), &specs, &[1, 2, 3]);
        let started = start_all(configs).await;
        let voters = voters_map(&started);
        let leader_idx = init_and_find_leader(&started, &voters).await;
        let mut nodes: Vec<Option<AisleNode>> = started.into_iter().map(Some).collect();
        println!("elected leader node index={leader_idx} id={}", nodes[leader_idx].as_ref().unwrap().node_id);

        let leader_db = nodes[leader_idx].as_ref().unwrap().db.clone();

        // ShardMap metadata available locally and reflects the group voters.
        let shard_map = leader_db.shard_map().await.unwrap();
        assert_eq!(shard_map.groups[&1].voter_node_ids.len(), 3);
        let g0 = leader_db.group_for_key(b"account:a").await.unwrap();
        assert_eq!(g0, 1);

        // Create table on leader.
        let res = exec(&leader_db, "CREATE TABLE accounts (id TEXT PRIMARY KEY, balance INTEGER NOT NULL)", vec![])
            .await
            .expect("create table ok");
        assert_eq!(res, DbResponse::Executed { affected: 0 });

        // Write from a FOLLOWER: internally forwarded to leader over gRPC.
        let follower_idx = (0..3).find(|i| *i != leader_idx).unwrap();
        let follower_db = nodes[follower_idx].as_ref().unwrap().db.clone();
        assert!(!follower_db.is_leader());
        let req_insert_id = uvid();
        let r1 = follower_db
            .execute(ExecuteRequest::new(
                "INSERT INTO accounts (id, balance) VALUES (?1, ?2)",
                vec![SqlValue::text("a"), SqlValue::integer(100)],
                req_insert_id.clone(),
            ))
            .await
            .expect("follower forwarded write must succeed");
        assert_eq!(r1, DbResponse::Executed { affected: 1 });

        // Linearizable read from follower (also forwarded to leader) sees it; local snapshot sees it on leader.
        assert_eq!(query_count(&follower_db, Consistency::Linearizable).await.unwrap(), 1);
        assert_eq!(balance_of(&leader_db, "a", Consistency::LocalSnapshot).await.unwrap(), Some(100));

        // Idempotent retry with SAME request_id and DIFFERENT value: first response and only one effect.
        let retry = follower_db
            .execute(ExecuteRequest::new(
                "INSERT INTO accounts (id, balance) VALUES (?1, ?2)",
                vec![SqlValue::text("a"), SqlValue::integer(999)],
                req_insert_id.clone(),
            ))
            .await
            .unwrap();
        assert_eq!(retry, r1);
        assert_eq!(balance_of(&follower_db, "a", Consistency::Linearizable).await.unwrap(), Some(100));

        // Concurrent idempotent retries on the same request_id: row 'b' inserted at most once.
        let req_b = uvid();
        let mut handles = Vec::new();
        for amt in [200, 201, 202, 203] {
            let d1 = follower_db.clone();
            let d2 = leader_db.clone();
            let rid = req_b.clone();
            handles.push(tokio::spawn(async move {
                let a = d1
                    .execute(ExecuteRequest::new(
                        "INSERT INTO accounts (id, balance) VALUES ('b', ?1)",
                        vec![SqlValue::integer(amt)],
                        rid.clone(),
                    ))
                    .await;
                let b = d2
                    .execute(ExecuteRequest::new(
                        "INSERT INTO accounts (id, balance) VALUES ('b', ?1)",
                        vec![SqlValue::integer(amt + 1000)],
                        rid,
                    ))
                    .await;
                (a, b)
            }));
        }
        let mut outcomes_seen = 0usize;
        for h in handles {
            let (a, b) = h.await.unwrap();
            assert!(a.is_ok() || b.is_ok(), "at least one concurrent idempotent write must succeed: {a:?} / {b:?}");
            outcomes_seen += 1;
        }
        assert_eq!(outcomes_seen, 4);
        assert_eq!(
            leader_db
                .query(QueryRequest::linearizable("SELECT count(*) FROM accounts WHERE id='b'", vec![]))
                .await
                .unwrap()
                .rows[0][0],
            SqlValue::Integer(1)
        );

        // Non-deterministic and escape SQL rejected with clear error; data unchanged.
        for bad in [
            "INSERT INTO accounts VALUES (random(), 1)",
            "INSERT INTO accounts VALUES (randomblob(8), 2)",
            "INSERT INTO accounts VALUES (datetime('now'), 3)",
            "INSERT INTO accounts VALUES (CURRENT_TIMESTAMP, 4)",
            "ATTACH DATABASE '/tmp/evil.db' AS evil",
            "PRAGMA foreign_keys=OFF",
        ] {
            let err = exec(&follower_db, bad, vec![]).await.unwrap_err();
            assert!(matches!(err, RaftHostError::SqlRejected(_)), "expected SqlRejected for {bad}, got {err:?}");
        }
        assert_eq!(query_count(&leader_db, Consistency::Linearizable).await.unwrap(), 2);

        // Transaction sessions: commit, drop(disconnect), timeout, and SQL error rollback.
        let tx = leader_db.begin_transaction().await.unwrap();
        assert_eq!(tx.execute("INSERT INTO accounts VALUES ('c', 300)", vec![]).await.unwrap(), TxExecResult::Queued { index: 0 });
        assert_eq!(balance_of(&leader_db, "c", Consistency::Linearizable).await.unwrap(), None, "uncommitted tx must not be visible");
        assert!(matches!(tx.commit().await.unwrap(), DbResponse::Executed { affected: 1 }));
        assert_eq!(balance_of(&leader_db, "c", Consistency::Linearizable).await.unwrap(), Some(300));

        // Disconnect (drop handle) auto rollback.
        {
            let tx = leader_db.begin_transaction().await.unwrap();
            tx.execute("INSERT INTO accounts VALUES ('ghost', 1)", vec![]).await.unwrap();
        }
        assert_eq!(leader_db.active_session_count(), 0);
        assert_eq!(balance_of(&leader_db, "ghost", Consistency::Linearizable).await.unwrap(), None);

        // Idle timeout auto rollback.
        let tx = leader_db
            .begin_transaction_with_timeout(Duration::from_millis(150))
            .await
            .unwrap();
        tx.execute("INSERT INTO accounts VALUES ('expired', 1)", vec![]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(350)).await;
        let commit_res = tx.commit().await;
        assert!(commit_res.is_err(), "timed-out transaction must not commit");
        assert_eq!(balance_of(&leader_db, "expired", Consistency::Linearizable).await.unwrap(), None);

        // Statement-level SQL failure inside transaction rolls back to savepoint immediately
        // (prior queued statements stay intact; failed statement is not queued); rollback discards session.
        let tx = leader_db.begin_transaction().await.unwrap();
        tx.execute("INSERT INTO accounts VALUES ('d', 400)", vec![]).await.unwrap();
        let dup_err = tx.execute("INSERT INTO accounts VALUES ('a', 1)", vec![]).await.unwrap_err(); // duplicate PK 'a'
        assert!(matches!(dup_err, RaftHostError::SqlExecution(_)), "expected SqlExecution for duplicate PK, got {dup_err:?}");
        let in_tx = tx.query("SELECT balance FROM accounts WHERE id = 'd'", vec![]).await.unwrap();
        assert_eq!(in_tx.rows[0][0], SqlValue::Integer(400), "'d' still queued and visible after failed statement savepoint");
        tx.rollback().await.unwrap();
        assert_eq!(balance_of(&leader_db, "d", Consistency::Linearizable).await.unwrap(), None);
        assert_eq!(query_count(&leader_db, Consistency::Linearizable).await.unwrap(), 3);

        // Follower automatically forwards session Begin to the group leader; session executes & commits on leader.
        let ftx = follower_db.begin_transaction().await.expect("follower Begin forwards to leader");
        ftx.execute("INSERT INTO accounts VALUES ('f1', 700)", vec![]).await.unwrap();
        let seen = ftx.query("SELECT balance FROM accounts WHERE id = 'f1'", vec![]).await.unwrap();
        assert_eq!(seen.rows[0][0], SqlValue::Integer(700), "forwarded session sees its own uncommitted write");
        ftx.commit().await.unwrap();
        assert_eq!(balance_of(&leader_db, "f1", Consistency::Linearizable).await.unwrap(), Some(700));

        // change_membership to 2 voters rejected (with or without learners).
        let two: BTreeSet<u64> = [1, 2].into_iter().collect();
        assert!(matches!(
            leader_db.change_voters(&two, &BTreeSet::new(), true).await,
            Err(RaftHostError::TooFewVoters(t)) if t.got == 2
        ));
        let one_learner: BTreeSet<u64> = [9].into_iter().collect();
        assert!(matches!(
            leader_db.change_voters(&two, &one_learner, true).await,
            Err(RaftHostError::TooFewVoters(t)) if t.got == 2
        ));
        assert_eq!(leader_db.voter_ids().len(), 3);

        // ---- Stop 1 voter (a follower): remaining 2 voters serve reads and writes ----
        let first_dead = (0..3).find(|i| *i != leader_idx && *i != follower_idx).unwrap();
        stop_index(&mut nodes, first_dead).await;
        // Recompute a live follower index among remaining nodes.
        let remaining_indices: Vec<usize> = (0..3).filter(|i| nodes[*i].is_some()).collect();
        assert_eq!(remaining_indices.len(), 2);

        // Writes via leader and via survivor follower (forwarded) both succeed.
        assert!(matches!(
            exec(&leader_db, "INSERT INTO accounts VALUES ('after1', 10)", vec![]).await.unwrap(),
            DbResponse::Executed { affected: 1 }
        ));
        assert_eq!(query_count(&leader_db, Consistency::Linearizable).await.unwrap(), 5);
        let other_survivor_idx = *remaining_indices.iter().find(|i| **i != leader_idx).unwrap();
        let other_survivor_db = nodes[other_survivor_idx].as_ref().unwrap().db.clone();
        assert_eq!(query_count(&other_survivor_db, Consistency::Linearizable).await.unwrap(), 5);
        assert_eq!(leader_db.voter_ids().len(), 3, "voter set unchanged after node loss");

        // ---- Stop leader too: only 1 voter left; strong write and linearizable read fail ----
        let leader_node_id = nodes[leader_idx].as_ref().unwrap().node_id;
        stop_index(&mut nodes, leader_idx).await;
        let lone_idx = other_survivor_idx;
        let lone_db = nodes[lone_idx].as_ref().unwrap().db.clone();
        let _ = leader_node_id;

        let write_after_loss = tokio::time::timeout(
            Duration::from_secs(8),
            lone_db.execute(ExecuteRequest::new(
                "INSERT INTO accounts VALUES ('should_not_commit', 999)",
                vec![],
                uvid(),
            )),
        )
        .await
        .expect("single remaining voter write must fail promptly, not hang");
        assert!(write_after_loss.is_err(), "write with 1/3 voters must fail, got {write_after_loss:?}");

        let read_after_loss = tokio::time::timeout(
            Duration::from_secs(8),
            lone_db.query(QueryRequest::linearizable("SELECT count(*) FROM accounts", vec![])),
        )
        .await
        .expect("single remaining voter linearizable read must fail promptly");
        assert!(read_after_loss.is_err(), "linearizable read with 1/3 voters must fail, got {read_after_loss:?}");

        // LOCAL_SNAPSHOT still works and proves nothing uncommitted was applied locally.
        assert_eq!(query_count(&lone_db, Consistency::LocalSnapshot).await.unwrap(), 5);
        assert_eq!(balance_of(&lone_db, "should_not_commit", Consistency::LocalSnapshot).await.unwrap(), None);
        assert_eq!(lone_db.voter_ids().len(), 3, "voter set never auto-recomputed on node loss");

        drop(lone_db);
        drop(other_survivor_db);
        drop(leader_db);
        stop_index(&mut nodes, lone_idx).await;
        assert!(nodes.iter().all(|n| n.is_none()));
    })
    .await;
    if let Err(elapsed) = outcome {
        panic!("3-voter lifecycle test timed out: {elapsed}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn initialize_and_change_membership_reject_two_voters_and_learner_migration() {
    tokio::time::timeout(Duration::from_secs(90), async {
        let tmp = tempfile::tempdir().unwrap();
        // 4 nodes started, but only 1..=3 initialized as voters.
        let specs = [
            (1u64, 0x11u8, free_port()),
            (2, 0x22, free_port()),
            (3, 0x33, free_port()),
            (4, 0x44, free_port()),
        ];
        let configs = node_configs(tmp.path(), &specs, &[1, 2, 3]);
        let nodes = start_all(configs).await;
        let all_voters_map = voters_map(&nodes);

        // 1) initialize with 2 voters is hard-rejected before Raft touches state.
        let init_two: BTreeMap<u64, RaftNode> = [
            (1u64, nodes[0].node.clone()),
            (2u64, nodes[1].node.clone()),
        ]
        .into_iter()
        .collect();
        assert!(matches!(
            nodes[0].db.initialize_voters(&init_two).await,
            Err(RaftHostError::TooFewVoters(t)) if t.got == 2
        ));
        assert_eq!(nodes[0].db.voter_ids().len(), 0, "rejected initialize must not write membership");

        // Initialize valid 3 voters.
        let voters3: BTreeMap<u64, RaftNode> = [
            (1u64, all_voters_map[&1].clone()),
            (2u64, all_voters_map[&2].clone()),
            (3u64, all_voters_map[&3].clone()),
        ]
        .into_iter()
        .collect();
        let leader_idx = init_and_find_leader(&nodes, &voters3).await;
        exec(
            &nodes[leader_idx].db,
            "CREATE TABLE items (k TEXT PRIMARY KEY, v INTEGER)",
            vec![],
        )
        .await
        .unwrap();
        exec(&nodes[leader_idx].db, "INSERT INTO items VALUES ('x', 1)", vec![])
            .await
            .unwrap();

        // 2) Learner migration: add 4 as learner, catch up, promote to {1,2,3,4}, remove 1 -> {2,3,4}.
        let add: BTreeSet<u64> = [4].into_iter().collect();
        let promote: BTreeSet<u64> = [4].into_iter().collect();
        let remove: BTreeSet<u64> = [1].into_iter().collect();
        let extra: BTreeMap<u64, RaftNode> = [(4u64, nodes[3].node.clone())].into_iter().collect();

        // Migration shrinking below 3 is rejected before any step runs.
        let remove_two: BTreeSet<u64> = [1, 2].into_iter().collect();
        let err = nodes[leader_idx]
            .db
            .execute_migration(&add, &promote, &remove_two, &extra)
            .await
            .unwrap_err();
        assert!(matches!(err, RaftHostError::TooFewVoters(t) if t.got == 2));

        nodes[leader_idx]
            .db
            .execute_migration(&add, &promote, &remove, &extra)
            .await
            .expect("learner migration should succeed");

        // All surviving members converge to voter set {2,3,4} (node 1 demoted to learner by retain=true).
        let expected: BTreeSet<u64> = [2, 3, 4].into_iter().collect();
        for _ in 0..100 {
            if nodes.iter().all(|n| n.db.voter_ids() == expected) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        for n in &nodes {
            assert_eq!(n.db.voter_ids(), expected, "node {} voter set mismatch", n.node_id);
        }

        // Find new/current leader among voters and read committed data linearizably.
        let new_leader = nodes.iter().find(|n| n.db.is_leader()).unwrap();
        let rows = new_leader.db.query(QueryRequest::linearizable("SELECT v FROM items WHERE k='x'", vec![])).await.unwrap();
        assert_eq!(rows.rows[0][0], SqlValue::Integer(1));

        // HRW initial placement is deterministic for initial creation (and not auto-recomputed here).
        let cands: Vec<aisle_raft::place::CandidateNode> = nodes
            .iter()
            .map(|n| aisle_raft::place::CandidateNode::new(n.node_id, n.node.endpoint_pubkey))
            .collect();
        let p1 = initial_placement(1, &cands, 3, &BTreeMap::new()).unwrap();
        let mut reversed = cands.clone();
        reversed.reverse();
        let p2 = initial_placement(1, &reversed, 3, &BTreeMap::new()).unwrap();
        assert_eq!(
            p1.iter().map(|c| c.node_id).collect::<Vec<_>>(),
            p2.iter().map(|c| c.node_id).collect::<Vec<_>>()
        );

        for node in nodes {
            node.stop().await;
        }
    })
    .await
    .expect("migration test timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_all_voters_recovers_data_and_last_applied() {
    tokio::time::timeout(Duration::from_secs(120), async {
        let tmp = tempfile::tempdir().unwrap();
        let specs = [(1u64, 0x11u8, free_port()), (2, 0x22, free_port()), (3, 0x33, free_port())];
        let configs = node_configs(tmp.path(), &specs, &[1, 2, 3]);
        let nodes = start_all(configs.clone()).await;
        let voters = voters_map(&nodes);
        let leader_idx = init_and_find_leader(&nodes, &voters).await;

        exec(&nodes[leader_idx].db, "CREATE TABLE accounts (id TEXT PRIMARY KEY, balance INTEGER NOT NULL)", vec![])
            .await
            .unwrap();
        for i in 0..10 {
            exec(
                &nodes[leader_idx].db,
                "INSERT INTO accounts (id, balance) VALUES (?1, ?2)",
                vec![SqlValue::text(format!("user-{i}")), SqlValue::integer(i * 10)],
            )
            .await
            .unwrap();
        }
        assert_eq!(query_count(&nodes[leader_idx].db, Consistency::Linearizable).await.unwrap(), 10);
        let applied_before = nodes[leader_idx].db.last_applied_index().unwrap();

        for node in nodes {
            node.stop().await;
        }

        // Restart all voters from their durable directories and fixed ports.
        let restarted = start_all(configs).await;
        // Find new leader among restarted nodes.
        let mut new_leader_idx = None;
        for _ in 0..200 {
            for (i, n) in restarted.iter().enumerate() {
                if n.db.is_leader() && n.db.current_leader_hint() == Some(n.node_id) {
                    new_leader_idx = Some(i);
                    break;
                }
            }
            if let Some(idx) = new_leader_idx {
                if restarted[idx].db.voter_ids() == voters.keys().copied().collect() {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let new_leader_idx = new_leader_idx.expect("restarted cluster must elect a leader");
        assert_eq!(
            query_count(&restarted[new_leader_idx].db, Consistency::Linearizable).await.unwrap(),
            10
        );
        for _ in 0..100 {
            let applied = restarted[new_leader_idx].db.last_applied_index().unwrap_or(0);
            if applied >= applied_before {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let applied_after = restarted[new_leader_idx].db.last_applied_index().unwrap();
        assert!(applied_after >= applied_before, "last_applied must not regress: {applied_after} < {applied_before}");
        assert_eq!(balance_of(&restarted[new_leader_idx].db, "user-9", Consistency::Linearizable).await.unwrap(), Some(90));

        for node in restarted {
            node.stop().await;
        }
    })
    .await
    .expect("restart test timed out");
}
