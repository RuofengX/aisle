//! Direct trait-level tests for `AisleLogStore` (`hiqlite-wal`) and `AisleStateMachine`
//! (`hiqlite` `ExternalSqlite`). No mocks, real WAL files and real SQLite databases.

use std::collections::BTreeMap;
use std::io::Cursor;

use aisle_raft::config::{AisleEntry, AisleLogId, TypeConfig};
use aisle_raft::raft_log::{AisleLogStore, DEFAULT_WAL_SIZE};
use aisle_raft::state_machine::AisleStateMachine;
use aisle_raft::types::{DbCommand, DbRows, RaftNode, SqlOp, SqlValue};
use futures_util::stream;
use hiqlite_wal::LogSync;
use openraft::entry::{EntryPayload, RaftEntry};
use openraft::storage::{ApplyResponder, RaftLogReader, RaftLogStorage, RaftStateMachine};
use openraft::type_config::TypeConfigExt;
use openraft::vote::RaftLeaderId;
use openraft::{LogId, Vote};
use tempfile::TempDir;

fn log_id(term: u64, node: u64, index: u64) -> AisleLogId {
    let leader = openraft::impls::leader_id_adv::LeaderId::new(term, node);
    LogId::new(leader, index)
}

fn entry(index: u64, cmd: DbCommand) -> AisleEntry {
    AisleEntry::new(log_id(1, 1, index), EntryPayload::Normal(cmd))
}

fn normal_payload(sql: &str, params: Vec<SqlValue>) -> DbCommand {
    DbCommand::Execute {
        request_id: uuid::Uuid::now_v7().to_string(),
        sql: sql.to_string(),
        params,
    }
}

fn membership_entry(index: u64, voters: &[u64], learners: &[u64]) -> AisleEntry {
    let mut nodes = BTreeMap::new();
    for (i, id) in voters.iter().enumerate() {
        nodes.insert(*id, RaftNode::new([(i + 1) as u8; 32], format!("local:{id}")));
    }
    for id in learners {
        nodes.entry(*id).or_insert_with(|| RaftNode::new([9u8; 32], format!("local:{id}")));
    }
    let m = openraft::Membership::new(
        vec![voters.iter().copied().collect()],
        nodes,
    )
    .unwrap();
    AisleEntry::new(log_id(1, 1, index), EntryPayload::Membership(m))
}

async fn apply_entries(sm: &mut AisleStateMachine, entries: Vec<AisleEntry>) {
    let items: Vec<Result<(AisleEntry, Option<ApplyResponder<TypeConfig>>), std::io::Error>> =
        entries.into_iter().map(|e| Ok((e, None))).collect();
    sm.apply(stream::iter(items)).await.expect("apply must succeed");
}

fn req(id: &str, sql: &str, params: Vec<SqlValue>) -> DbCommand {
    DbCommand::Execute {
        request_id: id.to_string(),
        sql: sql.to_string(),
        params,
    }
}

fn uuid_v7() -> String {
    uuid::Uuid::now_v7().to_string()
}

async fn query_int(sm: &AisleStateMachine, sql: &str) -> i64 {
    let rows: DbRows = sm.read_rows(sql, vec![]).await.expect("query failed");
    assert_eq!(rows.rows.len(), 1, "expected single row from {sql}: {rows:?}");
    match rows.rows[0][0] {
        SqlValue::Integer(v) => v,
        ref other => panic!("expected integer, got {other:?}"),
    }
}

// ----------------------------------------------------------------------------
// RaftLogStorage (hiqlite-wal)
// ----------------------------------------------------------------------------

#[tokio::test]
async fn wal_append_vote_commit_truncate_purge_and_reopen() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal").to_string_lossy().to_string();

    {
        let mut store = AisleLogStore::open(path.clone(), LogSync::Immediate, DEFAULT_WAL_SIZE)
            .await
            .unwrap();
        let st = store.get_log_state().await.unwrap();
        assert_eq!(st.last_log_id, None);
        assert_eq!(st.last_purged_log_id, None);

        // Batch append 1..=6, durable callback fires after flush.
        let entries: Vec<AisleEntry> = (1..=6u64)
            .map(|i| entry(i, normal_payload("INSERT INTO t VALUES (?1)", vec![SqlValue::Integer(i as i64)])))
            .collect();
        let (tx, rx) = TypeConfig::oneshot();
        RaftLogStorage::<TypeConfig>::append(&mut store, entries, openraft::storage::IOFlushed::signal(tx))
            .await
            .unwrap();
        rx.await.expect("flush callback channel").expect("fsync succeeded");

        let st = store.get_log_state().await.unwrap();
        assert_eq!(st.last_log_id.as_ref().map(|l| l.index), Some(6));

        // Readable immediately via a dedicated reader handle.
        let mut reader = store.get_log_reader().await;
        let got = RaftLogReader::<TypeConfig>::try_get_log_entries(&mut reader, 2..=4)
            .await
            .unwrap();
        assert_eq!(got.iter().map(|e| e.log_id.index).collect::<Vec<_>>(), vec![2, 3, 4]);

        // Vote and committed pointer.
        let vote = Vote::<openraft::impls::leader_id_adv::LeaderId<u64, u64>>::new_committed(3, 2);
        store.save_vote(&vote).await.unwrap();
        assert_eq!(store.read_vote().await.unwrap(), Some(vote));
        store.save_committed(Some(log_id(1, 1, 5))).await.unwrap();
        assert_eq!(store.read_committed().await.unwrap().map(|l| l.index), Some(5));

        // truncate_after(Some(3)) keeps 1..=3 inclusive, drops 4..=6.
        store.truncate_after(Some(log_id(1, 1, 3))).await.unwrap();
        let st = store.get_log_state().await.unwrap();
        assert_eq!(st.last_log_id.as_ref().map(|l| l.index), Some(3));
        let remaining = store.try_get_log_entries(1..=20).await.unwrap();
        assert_eq!(remaining.iter().map(|e| e.log_id.index).collect::<Vec<_>>(), vec![1, 2, 3]);

        // Append again up to 6, then purge up to and including index 2.
        let more: Vec<AisleEntry> = (4..=6u64)
            .map(|i| entry(i, normal_payload("INSERT INTO t VALUES (?1)", vec![SqlValue::Integer(i as i64)])))
            .collect();
        RaftLogStorage::<TypeConfig>::append(&mut store, more, openraft::storage::IOFlushed::noop())
            .await
            .unwrap();
        store.purge(log_id(1, 1, 2)).await.unwrap();
        let st = store.get_log_state().await.unwrap();
        assert_eq!(st.last_purged_log_id.as_ref().map(|l| l.index), Some(2));
        assert_eq!(st.last_log_id.as_ref().map(|l| l.index), Some(6));
        let after_purge = store.try_get_log_entries(0..=20).await.unwrap();
        assert_eq!(after_purge.iter().map(|e| e.log_id.index).collect::<Vec<_>>(), vec![3, 4, 5, 6]);

        store.stop().await.unwrap();
    }

    // Reopen on the same directory: vote, committed (clamped to tail) and remaining logs persist.
    let mut reopened = AisleLogStore::open(path, LogSync::Immediate, DEFAULT_WAL_SIZE)
        .await
        .unwrap();
    assert_eq!(reopened.read_vote().await.unwrap().map(|v| (v.leader_id.term, v.leader_id.node_id)), Some((3, 2)));
    let st = reopened.get_log_state().await.unwrap();
    assert_eq!(st.last_purged_log_id.as_ref().map(|l| l.index), Some(2));
    assert_eq!(st.last_log_id.as_ref().map(|l| l.index), Some(6));
    let entries = reopened.try_get_log_entries(0..=20).await.unwrap();
    assert_eq!(entries.iter().map(|e| e.log_id.index).collect::<Vec<_>>(), vec![3, 4, 5, 6]);
    reopened.stop().await.unwrap();
}

// ----------------------------------------------------------------------------
// RaftStateMachine (ExternalSqlite)
// ----------------------------------------------------------------------------

#[tokio::test]
async fn sm_apply_dedup_sql_rejection_tx_rollback_and_restart() {
    let dir = TempDir::new().unwrap();
    let sm_path = dir.path().join("sm");

    let req_insert = uuid_v7();
    {
        let mut sm = AisleStateMachine::open(&sm_path).await.unwrap();
        apply_entries(&mut sm, vec![membership_entry(0, &[1, 2, 3], &[4])]).await;
        apply_entries(
            &mut sm,
            vec![entry(
                1,
                normal_payload(
                    "CREATE TABLE items (id TEXT PRIMARY KEY, value INTEGER NOT NULL)",
                    vec![],
                ),
            )],
        )
        .await;
        apply_entries(
            &mut sm,
            vec![
                entry(2, req(&req_insert, "INSERT INTO items VALUES (?1, ?2)", vec![SqlValue::text("a"), SqlValue::integer(10)])),
                // Same request_id, different value: only the first takes effect.
                entry(3, req(&req_insert, "INSERT INTO items VALUES (?1, ?2)", vec![SqlValue::text("a"), SqlValue::integer(999)])),
            ],
        )
        .await;

        assert_eq!(query_int(&sm, "SELECT value FROM items WHERE id='a'").await, 10);
        assert_eq!(query_int(&sm, "SELECT count(*) FROM items").await, 1);

        // Non-deterministic and escape SQL are rejected uniformly and advance last_applied.
        apply_entries(
            &mut sm,
            vec![
                entry(4, normal_payload("INSERT INTO items VALUES (random(), 1)", vec![])),
                entry(5, normal_payload("INSERT INTO items VALUES (datetime('now'), 2)", vec![])),
                entry(6, normal_payload("ATTACH DATABASE 'evil.db' AS evil", vec![])),
                entry(7, normal_payload("PRAGMA foreign_keys=OFF", vec![])),
            ],
        )
        .await;
        assert_eq!(sm.last_applied_log_id().unwrap().index, 7);
        assert_eq!(query_int(&sm, "SELECT count(*) FROM items").await, 1);

        // A failed multi-statement transaction rolls back ALL statements in it.
        let tx_fail = DbCommand::Transaction {
            request_id: uuid_v7(),
            ops: vec![
                SqlOp { sql: "INSERT INTO items VALUES (?1, ?2)".into(), params: vec![SqlValue::text("c"), SqlValue::integer(30)] },
                // Duplicate primary key 'a' causes a deterministic constraint failure.
                SqlOp { sql: "INSERT INTO items VALUES (?1, ?2)".into(), params: vec![SqlValue::text("a"), SqlValue::integer(31)] },
                SqlOp { sql: "INSERT INTO items VALUES (?1, ?2)".into(), params: vec![SqlValue::text("d"), SqlValue::integer(40)] },
            ],
        };
        apply_entries(&mut sm, vec![entry(8, tx_fail)]).await;
        assert_eq!(query_int(&sm, "SELECT count(*) FROM items").await, 1, "rolled back tx must not leave partial rows");
        assert_eq!(sm.last_applied_log_id().unwrap().index, 8);

        // A good transaction commits all statements and also increments dense sequence cleanly.
        let tx_ok = DbCommand::Transaction {
            request_id: uuid_v7(),
            ops: vec![
                SqlOp { sql: "INSERT INTO items VALUES (?1, ?2)".into(), params: vec![SqlValue::text("c"), SqlValue::integer(30)] },
                SqlOp { sql: "INSERT INTO items VALUES (?1, ?2)".into(), params: vec![SqlValue::text("d"), SqlValue::integer(40)] },
            ],
        };
        apply_entries(&mut sm, vec![entry(9, tx_ok)]).await;
        assert_eq!(query_int(&sm, "SELECT count(*) FROM items").await, 3);
        assert_eq!(sm.last_applied_log_id().unwrap().index, 9);

        // Membership and dedup table are durable inside SQLite.
        let (_, mem) = sm.applied_state().await.unwrap();
        assert_eq!(mem.voter_ids().count(), 3);
        sm.shutdown().await.unwrap();
    }

    // Reopen: last_applied, membership and request_id dedup all recovered from disk.
    let mut sm = AisleStateMachine::open(&sm_path).await.unwrap();
    let (applied, mem) = sm.applied_state().await.unwrap();
    assert_eq!(applied.unwrap().index, 9, "last_applied must not roll back after restart");
    assert_eq!(mem.voter_ids().count(), 3);
    assert_eq!(query_int(&sm, "SELECT value FROM items WHERE id='a'").await, 10);
    assert_eq!(query_int(&sm, "SELECT count(*) FROM items").await, 3);

    // Re-submit the original request_id after restart with yet another value: still deduplicated.
    apply_entries(
        &mut sm,
        vec![entry(10, req(&req_insert, "INSERT INTO items VALUES (?1, ?2)", vec![SqlValue::text("a"), SqlValue::integer(7777)]))],
    )
    .await;
    assert_eq!(query_int(&sm, "SELECT value FROM items WHERE id='a'").await, 10);
    assert_eq!(query_int(&sm, "SELECT count(*) FROM items").await, 3);
    assert_eq!(sm.last_applied_log_id().unwrap().index, 10);

    sm.shutdown().await.unwrap();
}

#[tokio::test]
async fn sm_online_backup_snapshot_install_cross_dir_and_corruption_safety() {
    let dir = TempDir::new().unwrap();
    let sm1_path = dir.path().join("sm1");
    let sm2_path = dir.path().join("sm2");

    let mut sm1 = AisleStateMachine::open(&sm1_path).await.unwrap();
    apply_entries(&mut sm1, vec![membership_entry(0, &[1, 2, 3], &[])]).await;
    apply_entries(
        &mut sm1,
        vec![
            entry(1, normal_payload("CREATE TABLE kv (k TEXT PRIMARY KEY, v TEXT NOT NULL)", vec![])),
            entry(2, normal_payload("INSERT INTO kv VALUES ('a', '1'), ('b', '2'), ('c', '3')", vec![])),
        ],
    )
    .await;

    // Build an Online Backup snapshot via openraft's snapshot builder trait.
    let mut builder = sm1
        .try_create_snapshot_builder(true)
        .await
        .expect("builder should be available after entries applied");
    let snap = openraft::RaftSnapshotBuilder::<TypeConfig>::build_snapshot(&mut builder)
        .await
        .expect("build snapshot");

    // `get_current_snapshot` exposes the same persisted snapshot after restart.
    let current = sm1.get_current_snapshot().await.unwrap().expect("current snapshot");
    assert_eq!(current.meta.last_log_id.as_ref().unwrap().index, 2);

    // Install into a completely separate directory.
    let mut sm2 = AisleStateMachine::open(&sm2_path).await.unwrap();
    // Put pre-existing state into sm2 that the snapshot must replace atomically.
    apply_entries(
        &mut sm2,
        vec![
            entry(1, normal_payload("CREATE TABLE other (x INTEGER)", vec![])),
        ],
    )
    .await;

    // 1) Corrupted outer bytes must be rejected and leave sm2's original DB intact.
    let mut corrupted = snap.snapshot.get_ref().clone();
    corrupted.truncate(corrupted.len() / 2);
    let err = sm2
        .install_snapshot(&snap.meta, Cursor::new(corrupted))
        .await
        .unwrap_err();
    assert!(err.kind() == std::io::ErrorKind::InvalidData, "unexpected error: {err}");
    let sm2_other = sm2.read_rows("SELECT count(*) FROM other", vec![]).await.unwrap();
    assert_eq!(sm2_other.rows.len(), 1, "failed snapshot install must not touch live DB");
    assert_eq!(sm2.applied_state().await.unwrap().0.unwrap().index, 1);

    // 2) Install the valid snapshot.
    sm2.install_snapshot(&snap.meta, Cursor::new(snap.snapshot.get_ref().clone()))
        .await
        .expect("valid snapshot install");
    let rows1 = sm1.read_rows("SELECT k, v FROM kv ORDER BY k", vec![]).await.unwrap();
    let rows2 = sm2.read_rows("SELECT k, v FROM kv ORDER BY k", vec![]).await.unwrap();
    assert_eq!(rows1, rows2, "snapshot rows must match row by row");
    assert_eq!(rows2.rows.len(), 3);
    assert_eq!(sm2.applied_state().await.unwrap().0.as_ref().unwrap().index, 2);
    assert_eq!(sm2.applied_state().await.unwrap().1.voter_ids().count(), 3);

    // 3) Advance sm1 further, build a newer snapshot and install it on sm2; then try installing
    //    the older snapshot (index 2) over sm2's newer state (index 4) -> must be rejected.
    apply_entries(
        &mut sm1,
        vec![
            entry(3, normal_payload("INSERT INTO kv VALUES ('d', '4')", vec![])),
            entry(4, normal_payload("INSERT INTO kv VALUES ('e', '5')", vec![])),
        ],
    )
    .await;
    let mut builder2 = sm1.try_create_snapshot_builder(true).await.unwrap();
    let snap_new = openraft::RaftSnapshotBuilder::<TypeConfig>::build_snapshot(&mut builder2)
        .await
        .unwrap();
    sm2.install_snapshot(&snap_new.meta, Cursor::new(snap_new.snapshot.get_ref().clone()))
        .await
        .expect("newer snapshot install");
    assert_eq!(query_int(&sm2, "SELECT count(*) FROM kv").await, 5);

    let err = sm2
        .install_snapshot(&snap.meta, Cursor::new(snap.snapshot.get_ref().clone()))
        .await
        .unwrap_err();
    assert!(err.kind() == std::io::ErrorKind::InvalidData, "stale snapshot must be rejected: {err}");
    assert_eq!(query_int(&sm2, "SELECT count(*) FROM kv").await, 5);
    assert_eq!(sm2.applied_state().await.unwrap().0.unwrap().index, 4);

    // 4) Restart sm2 after installing a snapshot: data and last_applied recover.
    sm2.shutdown().await.unwrap();
    let mut sm2_re = AisleStateMachine::open(&sm2_path).await.unwrap();
    assert_eq!(sm2_re.applied_state().await.unwrap().0.unwrap().index, 4);
    assert_eq!(query_int(&sm2_re, "SELECT count(*) FROM kv").await, 5);
    // get_current_snapshot on the restored instance returns the installed snapshot.
    let got = sm2_re.get_current_snapshot().await.unwrap().expect("installed snapshot persisted");
    assert_eq!(got.meta.last_log_id.unwrap().index, 4);

    sm1.shutdown().await.unwrap();
    sm2_re.shutdown().await.unwrap();
}

#[tokio::test]
async fn sm_pragma_foreign_keys_is_on_for_write_connection() {
    // ExternalSqlite sets `PRAGMA foreign_keys=ON` on its writer; verify enforcement via a
    // foreign-key violation in a real apply.
    let dir = TempDir::new().unwrap();
    let mut sm = AisleStateMachine::open(dir.path()).await.unwrap();
    apply_entries(
        &mut sm,
        vec![
            entry(1, normal_payload("CREATE TABLE parent (id INTEGER PRIMARY KEY)", vec![])),
            entry(2, normal_payload("CREATE TABLE child (pid INTEGER REFERENCES parent(id))", vec![])),
            entry(3, normal_payload("INSERT INTO child (pid) VALUES (999)", vec![])),
        ],
    )
    .await;
    assert_eq!(query_int(&sm, "SELECT count(*) FROM child").await, 0, "FK must be enforced on writer");
    assert_eq!(sm.last_applied_log_id().unwrap().index, 3, "FK violation is deterministic Rejected + advance");
    sm.shutdown().await.unwrap();
}
