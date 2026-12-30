//! Domain database API (`Execute`, `Query`, session transactions, voter management) and the
//! `AisleNode` host that runs real openraft + hiqlite-wal + ExternalSqlite nodes with a tonic
//! gRPC transport.
//!
//! ## Session transaction isolation and read-your-writes
//!
//! Session transactions (`begin_transaction`, `TxHandle`, and gRPC `DbService` with `tx_id`)
//! run with leader-serialized snapshot isolation:
//!
//! - `DbCore` owns one `tokio::sync::Mutex<()>` write gate (`write_gate`). Every leader-side
//!   non-transactional write (`execute` / forwarded execute) acquires this gate around its
//!   Raft `client_write`. An interactive session acquires an owned permit of the same mutex
//!   at `Begin` and holds it inside its `SessionState` until Commit, Rollback, handle Drop, or
//!   idle-timeout reaping.
//! - Consequently, **at most one interactive write session is open on the leader at a time**,
//!   and **no concurrent non-transactional write can commit between the session's snapshot and
//!   its commit**. Two concurrent sessions are serialized at `Begin` (the second blocks until
//!   the first finishes or times out), never seeing each other's uncommitted data and never
//!   diverging from their eventual Raft commit. Leader change aborts validation and releases
//!   the permit on removal.
//! - At `Begin` (while holding the permit) we materialize a private SQLite copy of the exact
//!   committed database image via hiqlite's native SQLite Online Backup (`build_snapshot_into`)
//!   into `<data_dir>/tx_sessions/tx-<id>-<uuid>.sqlite` (mode `0600`, dir `0700`) and open a
//!   local `rusqlite::Connection` with `PRAGMA foreign_keys = ON` and an open `BEGIN` transaction.
//! - `TxHandle::execute` prechecks determinism/single-statement rules, then executes the SQL on
//!   that private connection inside a SQLite `SAVEPOINT`. Constraint failures roll back to the
//!   savepoint, leave previously buffered statements untouched, and return
//!   `RaftHostError::SqlExecution` without appending the failed statement to the commit log.
//! - `TxHandle::query` runs read-only (`sqlite3_stmt_readonly`) prepared queries directly on the
//!   session's private connection/transaction, so it reads Begin-snapshot + all prior successful
//!   uncommitted writes of this session and returns strongly typed `DbRows`.
//! - `TxHandle::commit` proposes all buffered statements as one atomic `DbCommand::Transaction`
//!   Raft entry (without re-acquiring the already-held gate). On confirmed response the local
//!   session state, permit, connection, and temporary `.sqlite` (`-wal`/`-shm`/`-journal`) files
//!   are dropped. On Raft transport/timeout error `commit_tx` keeps the session for retry or
//!   explicit rollback; the consuming `TxHandle::commit` wrapper then reactivates Drop on `Err`
//!   so dropping the handle rolls back and cleans up immediately rather than leaking the lock.
//! - `rollback`, `TxHandle` Drop, session expiry reaper, and leader-change validation all drop
//!   the `SessionState`, whose `Drop` rolls back/closes SQLite, unlinks all private temp files,
//!   and releases the leader write permit. The formal state-machine SQLite file is never opened
//!   for write by sessions.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::{Duration, Instant};

use hiqlite::rusqlite;
use openraft::async_runtime::watch::WatchReceiver;
use openraft::errors::{LinearizableReadError, RaftError};
use openraft::raft::ReadPolicy;
use openraft::raft::linearizable_read::LinearizerOption;
use openraft::{ChangeMembers, Config, SnapshotPolicy};
use tokio::net::TcpListener;
use tonic::Request;
use tonic::transport::Server;

use crate::api::{Consistency, ExecuteRequest, QueryRequest, ShardMapRegistry, TxExecResult};
use crate::config::{AisleRaft, TypeConfig};
use crate::error::RaftHostError;
use crate::network::{
    proto, AisleNetworkFactory, AisleRaftService, ChannelKind, ExtensionPeerIdentity,
    ForwardErrorWire, ForwardHandler, ForwardReplyWire, PeerAuthenticator, PeerIdentityExtractor,
    RaftChannelFactory, StrictPeerAuthenticator, TcpChannelFactory,
};
use crate::place::{plan_migration, validate_change_membership, validate_initialize, MigrationStep};
use crate::raft_log::AisleLogStore;
use crate::shard::ShardMap;
use crate::state_machine::{precheck_command, AisleStateMachine};
use crate::types::{DbCommand, DbResponse, DbRows, RaftNode, SqlOp, SqlValue};

/// Configuration of domain-level behavior on one `DbNode`.
#[derive(Debug, Clone)]
pub struct DbNodeConfig {
    /// Max time to wait for a write to be quorum-committed and applied.
    pub write_timeout: Duration,
    /// Max time to wait for a linearizable read to obtain a fresh quorum acknowledgement.
    pub read_timeout: Duration,
    /// Default idle timeout of an open transaction session.
    pub session_timeout: Duration,
    /// Max time to wait for a learner to catch up during a membership migration.
    pub catchup_timeout: Duration,
    /// Interval at which the session reaper sweeps timed-out transactions.
    pub reaper_interval: Duration,
}

impl Default for DbNodeConfig {
    fn default() -> Self {
        Self {
            write_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(3),
            session_timeout: Duration::from_secs(30),
            catchup_timeout: Duration::from_secs(15),
            reaper_interval: Duration::from_millis(100),
        }
    }
}

struct SessionState {
    request_id: String,
    ops: Vec<SqlOp>,
    leader_term: u64,
    last_active: Instant,
    timeout: Duration,
    conn: Option<rusqlite::Connection>,
    path: PathBuf,
    _write_permit: Option<tokio::sync::OwnedMutexGuard<()>>,
}

fn remove_session_files(path: &Path) {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut os = path.as_os_str().to_os_string();
        os.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(os));
    }
}

impl Drop for SessionState {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.take() {
            let _ = conn.execute_batch("ROLLBACK");
            drop(conn);
        }
        remove_session_files(&self.path);
        // `write_permit` drops here and releases the leader write gate.
    }
}

/// Cleans up a freshly backed-up temp image if session construction fails before
/// `SessionState` takes ownership of cleanup.
struct SessionPathGuard {
    path: PathBuf,
    armed: bool,
}

impl Drop for SessionPathGuard {
    fn drop(&mut self) {
        if self.armed {
            remove_session_files(&self.path);
        }
    }
}

fn open_session_conn(path: &Path) -> Result<rusqlite::Connection, RaftHostError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| RaftHostError::Io(format!("chmod session snapshot 0600 failed: {e}")))?;
    }
    let conn = rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(|e| RaftHostError::StateMachine(format!("open session sqlite failed: {e}")))?;
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(|e| RaftHostError::StateMachine(format!("session sqlite busy_timeout failed: {e}")))?;
    // `foreign_keys` must be set outside the transaction.
    conn.execute_batch("PRAGMA foreign_keys = ON; BEGIN;")
        .map_err(|e| RaftHostError::StateMachine(format!("begin local session transaction failed: {e}")))?;
    Ok(conn)
}

fn bind_sql_values(params: &[SqlValue]) -> Vec<rusqlite::types::Value> {
    params
        .iter()
        .map(|v| match v {
            SqlValue::Null => rusqlite::types::Value::Null,
            SqlValue::Integer(i) => rusqlite::types::Value::Integer(*i),
            SqlValue::Real(f) => rusqlite::types::Value::Real(*f),
            SqlValue::Text(s) => rusqlite::types::Value::Text(s.clone()),
            SqlValue::Blob(b) => rusqlite::types::Value::Blob(b.clone()),
        })
        .collect()
}

fn value_ref_to_sql(v: rusqlite::types::ValueRef<'_>) -> SqlValue {
    match v {
        rusqlite::types::ValueRef::Null => SqlValue::Null,
        rusqlite::types::ValueRef::Integer(i) => SqlValue::Integer(i),
        rusqlite::types::ValueRef::Real(f) => SqlValue::Real(f),
        rusqlite::types::ValueRef::Text(t) => SqlValue::Text(String::from_utf8_lossy(t).into_owned()),
        rusqlite::types::ValueRef::Blob(b) => SqlValue::Blob(b.to_vec()),
    }
}

fn is_query_sql(sql: &str) -> bool {
    let h = sql.trim_start().to_ascii_lowercase();
    h.starts_with("select") || h.starts_with("with")
}

struct DbCore {
    group_id: u32,
    node_id: u64,
    node: RaftNode,
    raft: AisleRaft,
    shard_map: ShardMapRegistry,
    config: DbNodeConfig,
    channel_factory: Arc<dyn RaftChannelFactory>,
    sessions: StdMutex<HashMap<u64, SessionState>>,
    next_tx_id: AtomicU64,
    reaper_stop: tokio::sync::watch::Sender<bool>,
    reaper_task: StdMutex<Option<tokio::task::JoinHandle<()>>>,
    write_gate: Arc<tokio::sync::Mutex<()>>,
    data_dir: tokio::sync::OnceCell<PathBuf>,
}

/// Domain handle to one Raft group's database API on this node.
///
/// - `execute`: prechecks deterministic SQL and UUIDv7 request_id, runs on leader or forwards
///   internally to the current leader over gRPC when on a follower.
/// - `query`: `Linearizable` runs `ensure_linearizable(ReadIndex)` (forwarding to leader when
///   needed); `LocalSnapshot` reads local SQLite directly.
/// - Transaction sessions are bound to the current leader term. Each session materializes a
///   private Begin-time SQLite snapshot under `<data_dir>/tx_sessions/`, holds the leader
///   `write_gate` permit for its lifetime (serializing sessions and non-transactional writes),
///   executes buffered writes in a local SQLite transaction with per-statement savepoints,
///   serves `query` from that private transaction (read-your-writes), and only touches Raft at
///   `commit` as one atomic `DbCommand::Transaction`. Dropping `TxHandle`, `rollback`, idle
///   timeout, or leader change discards the local transaction and deletes its private temp
///   files without ever touching Raft or the formal SQLite database — exact rollback.
#[derive(Clone)]
pub struct DbNode {
    core: Arc<DbCore>,
}

impl std::fmt::Debug for DbNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbNode")
            .field("group_id", &self.core.group_id)
            .field("node_id", &self.core.node_id)
            .finish()
    }
}

impl DbNode {
    pub fn new(
        raft: AisleRaft,
        group_id: u32,
        node_id: u64,
        node: RaftNode,
        config: DbNodeConfig,
        channel_factory: Arc<dyn RaftChannelFactory>,
        shard_map: Option<ShardMap>,
    ) -> Result<Self, RaftHostError> {
        let shard_map = match shard_map {
            Some(m) => ShardMapRegistry::with_initial(m)
                .map_err(|e| RaftHostError::Invalid(format!("invalid initial ShardMap: {e}")))?,
            None => ShardMapRegistry::empty(),
        };
        let (stop_tx, _) = tokio::sync::watch::channel(false);
        let core = Arc::new(DbCore {
            group_id,
            node_id,
            node,
            raft,
            shard_map,
            config: config.clone(),
            channel_factory,
            sessions: StdMutex::new(HashMap::new()),
            next_tx_id: AtomicU64::new(1),
            reaper_stop: stop_tx.clone(),
            reaper_task: StdMutex::new(None),
            write_gate: Arc::new(tokio::sync::Mutex::new(())),
            data_dir: tokio::sync::OnceCell::new(),
        });

        let weak = Arc::downgrade(&core);
        let mut stop_rx = stop_tx.subscribe();
        let interval = config.reaper_interval.max(Duration::from_millis(20));
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(interval) => {
                        match weak.upgrade() {
                            Some(core) => core.reap_expired_sessions(),
                            None => break,
                        }
                    }
                }
            }
        });
        if let Ok(mut slot) = core.reaper_task.lock() {
            *slot = Some(handle);
        }

        Ok(Self { core })
    }

    /// Forward handler object passed to the gRPC `AisleRaftService` so remote followers can
    /// forward domain requests to this node.
    /// Bind the node's persistent root directory so private session snapshot files live under
    /// `<data_dir>/tx_sessions/`. Safe to call on a freshly built `DbNode` (idempotent).
    pub fn with_data_dir(self, data_dir: PathBuf) -> Self {
        let _ = self.core.data_dir.set(data_dir);
        self
    }

    pub fn forward_handler(&self) -> Arc<dyn ForwardHandler> {
        self.core.clone() as Arc<dyn ForwardHandler>
    }

    pub async fn stop_background(&self) {
        let _ = self.core.reaper_stop.send(true);
        let task = self
            .core
            .reaper_task
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());
        if let Some(task) = task {
            let _ = task.await;
        }
    }

    pub fn node_id(&self) -> u64 {
        self.core.node_id
    }

    pub fn group_id(&self) -> u32 {
        self.core.group_id
    }

    pub fn raft(&self) -> &AisleRaft {
        &self.core.raft
    }

    pub fn is_leader(&self) -> bool {
        self.core.raft.is_leader()
    }

    pub fn current_leader_hint(&self) -> Option<u64> {
        self.core.current_leader_id()
    }

    pub fn current_term(&self) -> u64 {
        self.core.current_term()
    }

    pub fn last_applied_index(&self) -> Option<u64> {
        let rx = self.core.raft.metrics();
        let m = WatchReceiver::borrow_watched(&rx);
        m.last_applied.as_ref().map(|l| l.index)
    }

    pub fn voter_ids(&self) -> BTreeSet<u64> {
        let rx = self.core.raft.metrics();
        let m = WatchReceiver::borrow_watched(&rx);
        m.membership_config.membership().voter_ids().collect()
    }

    pub fn learner_ids(&self) -> BTreeSet<u64> {
        let rx = self.core.raft.metrics();
        let m = WatchReceiver::borrow_watched(&rx);
        m.membership_config.membership().non_write_voter_ids().collect()
    }

    pub async fn install_shard_map(&self, map: ShardMap) -> Result<(), RaftHostError> {
        self.core
            .shard_map
            .install(map)
            .await
            .map_err(|e| RaftHostError::Invalid(format!("invalid ShardMap: {e}")))
    }

    pub async fn shard_map(&self) -> Option<ShardMap> {
        self.core.shard_map.snapshot().await
    }

    pub async fn group_for_key(&self, key: &[u8]) -> Result<u32, RaftHostError> {
        self.core
            .shard_map
            .group_for_key(key)
            .await
            .map(|g| g.group_id)
            .map_err(|e| RaftHostError::Invalid(e.to_string()))
    }

    // ------------------------------------------------------------------------
    // Membership management with voters>=3 hard checks
    // ------------------------------------------------------------------------

    /// Initialize this group with voters>=3. Rejects <3 before calling `Raft::initialize`.
    pub async fn initialize_voters(&self, voters: &BTreeMap<u64, RaftNode>) -> Result<(), RaftHostError> {
        let ids: BTreeSet<u64> = voters.keys().copied().collect();
        validate_initialize(&ids)?;
        self.core
            .raft
            .initialize(voters.clone())
            .await
            .map_err(RaftHostError::from_raft_error)
    }

    /// Change voter membership on the current leader. Target voters must have >=3 nodes;
    /// learners in `added_learners` never count toward the threshold. Target voters must
    /// already exist in membership (as voters or learners) so node metadata is known.
    pub async fn change_voters(
        &self,
        new_voter_ids: &BTreeSet<u64>,
        added_learners: &BTreeSet<u64>,
        retain: bool,
    ) -> Result<(), RaftHostError> {
        validate_change_membership(new_voter_ids, added_learners)?;
        if !self.core.raft.is_leader() {
            return Err(RaftHostError::NotLeader { leader: self.current_leader_hint() });
        }
        let known_nodes: BTreeMap<u64, RaftNode> = {
            let rx = self.core.raft.metrics();
            let m = WatchReceiver::borrow_watched(&rx);
            m.membership_config
                .membership()
                .nodes()
                .map(|(id, n)| (*id, n.clone()))
                .collect()
        };
        for id in new_voter_ids {
            if !known_nodes.contains_key(id) {
                return Err(RaftHostError::Invalid(format!(
                    "target voter {id} is not known in membership; add as learner and wait for catch-up first"
                )));
            }
        }
        let resp = self
            .core
            .raft
            .change_membership(ChangeMembers::ReplaceAllVoters(new_voter_ids.clone()), retain)
            .await
            .map_err(RaftHostError::from_client_write)?;
        if let Some(m) = resp.membership {
            crate::api::check_membership_voters(&m)?;
        }
        Ok(())
    }

    /// Add a node as a learner (never counted toward voter quorum).
    pub async fn add_learner(
        &self,
        node_id: u64,
        node: RaftNode,
        blocking: bool,
    ) -> Result<(), RaftHostError> {
        if !self.core.raft.is_leader() {
            return Err(RaftHostError::NotLeader { leader: self.current_leader_hint() });
        }
        self.core
            .raft
            .add_learner(node_id, node, blocking)
            .await
            .map_err(RaftHostError::from_client_write)?;
        Ok(())
    }

    /// Run the full learner-first migration plan generated by `place::plan_migration`:
    /// AddLearner -> WaitLearnerCatchUp -> PromoteLearners (>=3 voters) -> RemoveOldVoters (>=3).
    pub async fn execute_migration(
        &self,
        add_learners: &BTreeSet<u64>,
        promote: &BTreeSet<u64>,
        remove: &BTreeSet<u64>,
        extra_nodes: &BTreeMap<u64, RaftNode>,
    ) -> Result<(), RaftHostError> {
        let current_placement = crate::shard::GroupPlacement::new(
            self.core.group_id,
            self.voter_ids(),
            self.learner_ids(),
        );
        let steps = plan_migration(&current_placement, add_learners, promote, remove)
            .map_err(|e| match e {
                crate::place::PlacementError::TooFewVoters(t) => RaftHostError::TooFewVoters(t),
                other => RaftHostError::Invalid(other.to_string()),
            })?;

        for step in steps {
            if !self.core.raft.is_leader() {
                return Err(RaftHostError::NotLeader { leader: self.current_leader_hint() });
            }
            match step {
                MigrationStep::AddLearner { node_id } => {
                    let node = extra_nodes.get(&node_id).cloned().ok_or_else(|| {
                        RaftHostError::Invalid(format!("missing RaftNode metadata for learner {node_id}"))
                    })?;
                    self.add_learner(node_id, node, true).await?;
                }
                MigrationStep::WaitLearnerCatchUp { node_id } => {
                    self.wait_learner_catch_up(node_id, self.core.config.catchup_timeout)
                        .await?;
                }
                MigrationStep::PromoteLearners { new_voters } => {
                    self.change_voters(&new_voters, &BTreeSet::new(), true).await?;
                }
                MigrationStep::RemoveOldVoters { new_voters } => {
                    self.change_voters(&new_voters, &BTreeSet::new(), true).await?;
                }
            }
        }
        Ok(())
    }

    /// Poll leader replication metrics until `learner` has matched the committed log id.
    pub async fn wait_learner_catch_up(
        &self,
        learner: u64,
        timeout: Duration,
    ) -> Result<(), RaftHostError> {
        let fut = async {
            loop {
                if !self.core.raft.is_leader() {
                    return Err(RaftHostError::NotLeader { leader: self.current_leader_hint() });
                }
                let (committed_idx, matched_idx) = {
                    let rx = self.core.raft.metrics();
                    let m = WatchReceiver::borrow_watched(&rx);
                    let committed = m.local_committed.as_ref().map(|l| l.index).unwrap_or(0);
                    let matched = m
                        .replication
                        .as_ref()
                        .and_then(|map| map.get(&learner))
                        .and_then(|opt| opt.as_ref())
                        .map(|l| l.index)
                        .unwrap_or(0);
                    (committed, matched)
                };
                if matched_idx >= committed_idx {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        };
        match tokio::time::timeout(timeout, fut).await {
            Ok(r) => r,
            Err(_) => Err(RaftHostError::Unavailable(format!(
                "learner {learner} did not catch up within {timeout:?}"
            ))),
        }
    }

    // ------------------------------------------------------------------------
    // Execute and Query
    // ------------------------------------------------------------------------

    /// Parameterized write or DDL. When called on a follower it forwards internally to the
    /// current Raft leader.
    pub async fn execute(&self, req: ExecuteRequest) -> Result<DbResponse, RaftHostError> {
        self.core
            .execute_internal(req.sql, req.params, req.request_id, 0)
            .await
            .map_err(RaftHostError::from)
    }

    /// Parameterized read. `Linearizable` (default) performs `ensure_linearizable` with
    /// `ReadPolicy::ReadIndex` on the leader; `LocalSnapshot` reads local SQLite directly.
    pub async fn query(&self, req: QueryRequest) -> Result<DbRows, RaftHostError> {
        let linearizable = req.consistency == Consistency::Linearizable;
        match self
            .core
            .query_internal(req.sql, req.params, linearizable, 0)
            .await
            .map_err(RaftHostError::from)?
        {
            DbResponse::Rows(rows) => Ok(rows),
            DbResponse::Rejected { message } => Err(RaftHostError::SqlRejected(message)),
            DbResponse::Executed { .. } | DbResponse::Empty => {
                Err(RaftHostError::StateMachine("unexpected non-row query response".into()))
            }
        }
    }

    // ------------------------------------------------------------------------
    // Session transactions
    // ------------------------------------------------------------------------

    /// Begin a transaction session bound to this leader and its current term.
    pub async fn begin_transaction(&self) -> Result<TxHandle, RaftHostError> {
        self.begin_transaction_with_timeout(self.core.config.session_timeout).await
    }

    pub async fn begin_transaction_with_timeout(&self, timeout: Duration) -> Result<TxHandle, RaftHostError> {
        if !self.core.raft.is_leader() {
            return self.begin_forwarded_transaction().await;
        }
        let term = self.current_term();
        // Release permits of already-expired sessions before queueing on the write gate.
        self.core.reap_expired_sessions();
        // Serialize with other sessions and non-transactional leader writes from Begin to Commit/Rollback/Drop.
        let permit = self.core.write_gate.clone().lock_owned().await;

        if !self.core.raft.is_leader() || self.current_term() != term {
            return Err(RaftHostError::NotLeader { leader: self.core.current_leader_id() });
        }

        let session_dir = self.core.session_dir().await?;
        let tx_id = self.core.next_tx_id.fetch_add(1, Ordering::Relaxed);
        let path = session_dir.join(format!("tx-{tx_id}-{}.sqlite", uuid::Uuid::now_v7()));
        let mut path_guard = SessionPathGuard { path: path.clone(), armed: true };

        let backup_path = path.clone();
        let backup = self
            .core
            .raft
            .with_state_machine(move |sm| -> openraft::base::BoxFuture<_> {
                Box::pin(async move { sm.backup_session_snapshot(&backup_path).await })
            })
            .await;
        match backup {
            Ok(Ok(())) => {}
            Ok(Err(msg)) => return Err(RaftHostError::StateMachine(msg)),
            Err(f) => {
                return Err(RaftHostError::StateMachine(format!(
                    "state machine worker stopped during session snapshot: {f}"
                )))
            }
        }

        let conn = open_session_conn(&path)?;
        {
            let mut sessions = self.core.lock_sessions();
            sessions.insert(
                tx_id,
                SessionState {
                    request_id: uuid::Uuid::now_v7().to_string(),
                    ops: Vec::new(),
                    leader_term: term,
                    last_active: Instant::now(),
                    timeout,
                    conn: Some(conn),
                    path,
                    _write_permit: Some(permit),
                },
            );
        }
        path_guard.armed = false;
        Ok(TxHandle { core: Arc::downgrade(&self.core), tx_id, active: true, remote: None })
    }

    async fn begin_forwarded_transaction(&self) -> Result<TxHandle, RaftHostError> {
        let (leader_id, leader_node) = self
            .core
            .known_leader_node()
            .ok_or_else(|| RaftHostError::Unavailable("no known leader to forward transaction Begin to".into()))?;
        let res = forward_tx_to_core(
            &self.core,
            &leader_node,
            TX_OP_BEGIN,
            0,
            String::new(),
            Vec::new(),
        )
        .await?;
        match res {
            crate::network::TxForwardResult::Session(session_id) => Ok(TxHandle {
                core: Arc::downgrade(&self.core),
                tx_id: session_id,
                active: true,
                remote: Some(RemoteTxSession {
                    core: Arc::downgrade(&self.core),
                    leader_node,
                    session_id,
                    leader_id,
                }),
            }),
            _ => Err(RaftHostError::StateMachine("unexpected forward Begin reply".into())),
        }
    }

    pub fn active_session_count(&self) -> usize {
        self.core.sessions.lock().unwrap_or_else(|p| p.into_inner()).len()
    }

    pub async fn rollback_transaction(&self, tx_id: u64) -> bool {
        self.core
            .sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&tx_id)
            .is_some()
    }
}

impl DbCore {
    fn lock_sessions(&self) -> std::sync::MutexGuard<'_, HashMap<u64, SessionState>> {
        self.sessions.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn reap_expired_sessions(&self) {
        self.lock_sessions().retain(|_, s| s.last_active.elapsed() <= s.timeout);
    }

    async fn session_dir(&self) -> Result<PathBuf, RaftHostError> {
        let base = match self.data_dir.get() {
            Some(d) => d.join("tx_sessions"),
            None => std::env::temp_dir()
                .join(format!("aisle-raft-tx-sessions-{}", std::process::id()))
                .join(format!("group-{}", self.group_id)),
        };
        tokio::fs::create_dir_all(&base)
            .await
            .map_err(|e| RaftHostError::Io(format!("create session dir {} failed: {e}", base.display())))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700));
        }
        Ok(base)
    }

    fn check_session_valid_locked(&self, sessions: &mut HashMap<u64, SessionState>, tx_id: u64) -> Result<(), RaftHostError> {
        let (expired, term_mismatch, not_leader) = {
            let s = match sessions.get(&tx_id) {
                Some(s) => s,
                None => return Err(RaftHostError::TxNotFound(tx_id)),
            };
            let expired = s.last_active.elapsed() > s.timeout;
            let term_mismatch = s.leader_term != self.current_term();
            let not_leader = !self.raft.is_leader();
            (expired, term_mismatch, not_leader)
        };
        if expired {
            sessions.remove(&tx_id);
            return Err(RaftHostError::TxNotFound(tx_id));
        }
        if term_mismatch || not_leader {
            sessions.remove(&tx_id);
            return Err(RaftHostError::NotLeader { leader: self.current_leader_id() });
        }
        Ok(())
    }

    fn execute_in_tx(&self, tx_id: u64, sql: String, params: Vec<SqlValue>) -> Result<usize, RaftHostError> {
        precheck_command(&DbCommand::Execute {
            request_id: uuid::Uuid::now_v7().to_string(),
            sql: sql.clone(),
            params: params.clone(),
        })
        .map_err(|e| RaftHostError::SqlRejected(e.to_string()))?;

        if is_query_sql(&sql) {
            return Err(RaftHostError::Invalid(
                "use TxHandle::query for SELECT statements inside a transaction".into(),
            ));
        }

        let mut sessions = self.lock_sessions();
        self.check_session_valid_locked(&mut sessions, tx_id)?;
        let s = sessions.get_mut(&tx_id).ok_or(RaftHostError::TxNotFound(tx_id))?;
        s.last_active = Instant::now();
        let conn = s
            .conn
            .as_ref()
            .ok_or_else(|| RaftHostError::StateMachine("session sqlite connection closed".into()))?;

        conn.execute_batch("SAVEPOINT aisle_tx_stmt")
            .map_err(|e| RaftHostError::StateMachine(format!("session savepoint failed: {e}")))?;
        let values = bind_sql_values(&params);
        match conn.execute(&sql, rusqlite::params_from_iter(values.iter())) {
            Ok(_) => {
                if let Err(e) = conn.execute_batch("RELEASE aisle_tx_stmt") {
                    let _ = conn.execute_batch("ROLLBACK TO aisle_tx_stmt; RELEASE aisle_tx_stmt");
                    return Err(RaftHostError::StateMachine(format!("release session savepoint failed: {e}")));
                }
                let idx = s.ops.len();
                s.ops.push(SqlOp { sql, params });
                Ok(idx)
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK TO aisle_tx_stmt; RELEASE aisle_tx_stmt");
                Err(RaftHostError::SqlExecution(e.to_string()))
            }
        }
    }

    fn query_in_tx(&self, tx_id: u64, sql: String, params: Vec<SqlValue>) -> Result<DbRows, RaftHostError> {
        precheck_command(&DbCommand::Execute {
            request_id: uuid::Uuid::now_v7().to_string(),
            sql: sql.clone(),
            params: params.clone(),
        })
        .map_err(|e| RaftHostError::SqlRejected(e.to_string()))?;

        let mut sessions = self.lock_sessions();
        self.check_session_valid_locked(&mut sessions, tx_id)?;
        let s = sessions.get_mut(&tx_id).ok_or(RaftHostError::TxNotFound(tx_id))?;
        s.last_active = Instant::now();
        let conn = s
            .conn
            .as_ref()
            .ok_or_else(|| RaftHostError::StateMachine("session sqlite connection closed".into()))?;

        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| RaftHostError::SqlExecution(e.to_string()))?;
        if !stmt.readonly() {
            return Err(RaftHostError::Invalid(
                "TxHandle::query only accepts read-only SQL statements".into(),
            ));
        }
        let columns: Vec<String> = stmt.column_names().into_iter().map(|s| s.to_string()).collect();
        let values = bind_sql_values(&params);
        let mut rows_out = Vec::new();
        let mut rows = stmt
            .query(rusqlite::params_from_iter(values.iter()))
            .map_err(|e| RaftHostError::SqlExecution(e.to_string()))?;
        while let Some(row) = rows.next().map_err(|e| RaftHostError::SqlExecution(e.to_string()))? {
            let mut row_out = Vec::with_capacity(columns.len());
            for i in 0..columns.len() {
                row_out.push(value_ref_to_sql(
                    row.get_ref(i).map_err(|e| RaftHostError::SqlExecution(e.to_string()))?,
                ));
            }
            rows_out.push(row_out);
        }
        Ok(DbRows { columns, rows: rows_out })
    }

    async fn commit_tx(&self, tx_id: u64) -> Result<DbResponse, RaftHostError> {
        let session = self
            .lock_sessions()
            .remove(&tx_id)
            .ok_or(RaftHostError::TxNotFound(tx_id))?;

        if session.last_active.elapsed() > session.timeout {
            // `session` dropped here: closes local tx, deletes temp files, releases permit.
            return Err(RaftHostError::TxNotFound(tx_id));
        }
        if !self.raft.is_leader() || self.current_term() != session.leader_term {
            // Never commit a session after leadership changed; nothing was written.
            return Err(RaftHostError::NotLeader { leader: self.current_leader_id() });
        }
        if session.ops.is_empty() {
            return Ok(DbResponse::Executed { affected: 0 });
        }
        // The session's `write_permit` is still held across this Raft write, so the committed
        // database state at apply time is exactly the session's Begin snapshot.
        let cmd = DbCommand::Transaction {
            request_id: session.request_id.clone(),
            ops: session.ops.clone(),
        };
        match self.client_write_gated(cmd).await {
            Ok(resp) => Ok(resp), // `session` dropped here on confirmed response
            Err(e) => {
                // Keep session state for retry / explicit rollback by tx_id. The consuming
                // `TxHandle::commit` wrapper reactivates Drop on Err so the session is rolled
                // back and cleaned when the caller's consumed handle goes out of scope.
                self.lock_sessions().insert(tx_id, session);
                Err(e.into())
            }
        }
    }

    async fn execute_internal(
        &self,
        sql: String,
        params: Vec<SqlValue>,
        request_id: String,
        hop: u32,
    ) -> Result<DbResponse, ForwardErrorWire> {
        let request_id = if request_id.is_empty() {
            uuid::Uuid::now_v7().to_string()
        } else {
            request_id
        };
        let cmd = DbCommand::Execute { request_id: request_id.clone(), sql: sql.clone(), params: params.clone() };
        precheck_command(&cmd).map_err(|e| ForwardErrorWire::SqlRejected(e.to_string()))?;

        if self.raft.is_leader() {
            return self.client_write_local(cmd).await;
        }
        if hop >= 1 {
            return Err(ForwardErrorWire::NotLeader { leader: self.current_leader_id() });
        }
        let Some((leader_id, leader_node)) = self.known_leader_node() else {
            return Err(ForwardErrorWire::Unavailable("no known leader to forward write to".into()));
        };
        let _ = leader_id;
        self.forward_to_leader(&leader_node, ForwardCall::Execute {
            sql,
            params,
            request_id,
            timeout_ms: self.config.write_timeout.as_millis() as u64,
        })
        .await
    }

    async fn client_write_local(&self, cmd: DbCommand) -> Result<DbResponse, ForwardErrorWire> {
        // Non-transactional leader writes serialize behind any open interactive session's permit.
        let _gate = self.write_gate.lock().await;
        self.client_write_gated(cmd).await
    }

    /// Caller must already hold either `write_gate` or a session's `write_permit` on this gate.
    async fn client_write_gated(&self, cmd: DbCommand) -> Result<DbResponse, ForwardErrorWire> {
        if !self.raft.is_leader() {
            return Err(ForwardErrorWire::NotLeader { leader: self.current_leader_id() });
        }
        let write_timeout = self.config.write_timeout;
        match tokio::time::timeout(write_timeout, self.raft.client_write(cmd)).await {
            Ok(Ok(resp)) => Ok(resp.data),
            Ok(Err(e)) => Err(RaftHostError::from_client_write(e).into()),
            Err(_) => Err(ForwardErrorWire::Unavailable(format!(
                "write did not obtain quorum commit within {write_timeout:?}; retry with same request_id"
            ))),
        }
    }

    fn current_leader_id(&self) -> Option<u64> {
        let rx = self.raft.metrics();
        let m = WatchReceiver::borrow_watched(&rx);
        m.current_leader
    }

    fn current_term(&self) -> u64 {
        let rx = self.raft.metrics();
        let m = WatchReceiver::borrow_watched(&rx);
        m.current_term
    }

    fn known_leader_node(&self) -> Option<(u64, RaftNode)> {
        let leader_id = self.current_leader_id()?;
        let rx = self.raft.metrics();
        let m = WatchReceiver::borrow_watched(&rx);
        m.membership_config
            .membership()
            .get_node(&leader_id)
            .cloned()
            .map(|n| (leader_id, n))
    }

    async fn query_internal(
        &self,
        sql: String,
        params: Vec<SqlValue>,
        linearizable: bool,
        hop: u32,
    ) -> Result<DbResponse, ForwardErrorWire> {
        let precheck = DbCommand::Execute {
            request_id: uuid::Uuid::now_v7().to_string(),
            sql: sql.clone(),
            params: params.clone(),
        };
        precheck_command(&precheck).map_err(|e| ForwardErrorWire::SqlRejected(e.to_string()))?;

        if linearizable {
            if !self.raft.is_leader() {
                if hop >= 1 {
                    return Err(ForwardErrorWire::NotLeader { leader: self.current_leader_id() });
                }
                let Some((_, leader_node)) = self.known_leader_node() else {
                    return Err(ForwardErrorWire::Unavailable(
                        "no known leader to forward linearizable read to".into(),
                    ));
                };
                return self.forward_to_leader(&leader_node, ForwardCall::Query {
                    sql,
                    params,
                    linearizable: true,
                    timeout_ms: self.config.read_timeout.as_millis() as u64,
                })
                .await;
            }

            let read_timeout = self.config.read_timeout;
            let opt = LinearizerOption::from(ReadPolicy::ReadIndex).with_wait_timeout(read_timeout);
            match tokio::time::timeout(
                read_timeout + Duration::from_secs(1),
                self.raft.ensure_linearizable(opt),
            )
            .await
            {
                Ok(Ok(_read_log_id)) => {}
                Ok(Err(RaftError::APIError(LinearizableReadError::ForwardToLeader(f)))) => {
                    return Err(ForwardErrorWire::NotLeader { leader: f.leader_id });
                }
                Ok(Err(RaftError::APIError(LinearizableReadError::QuorumNotEnough(_)))) => {
                    return Err(ForwardErrorWire::Unavailable(
                        "quorum not enough for linearizable read".into(),
                    ));
                }
                Ok(Err(RaftError::Fatal(f))) => {
                    return Err(ForwardErrorWire::Unavailable(format!("raft stopped: {f}")));
                }
                Err(_) => {
                    return Err(ForwardErrorWire::Unavailable(
                        "linearizable read timed out waiting for quorum".into(),
                    ));
                }
            }
        }

        self.read_local_rows(sql, params).await.map(DbResponse::Rows)
    }

    async fn read_local_rows(&self, sql: String, params: Vec<SqlValue>) -> Result<DbRows, ForwardErrorWire> {
        let result = self
            .raft
            .with_state_machine(|sm| -> openraft::base::BoxFuture<_> {
                Box::pin(async move { sm.read_rows(&sql, params).await })
            })
            .await;
        match result {
            Ok(Ok(rows)) => Ok(rows),
            Ok(Err(e)) => Err(ForwardErrorWire::Internal(format!("read failed: {e}"))),
            Err(f) => Err(ForwardErrorWire::Unavailable(format!("state machine worker stopped: {f}"))),
        }
    }

    async fn forward_to_leader(
        &self,
        leader_node: &RaftNode,
        call: ForwardCall,
    ) -> Result<DbResponse, ForwardErrorWire> {
        let ttl = match &call {
            ForwardCall::Execute { timeout_ms, .. } | ForwardCall::Query { timeout_ms, .. } => {
                Duration::from_millis(*timeout_ms).max(Duration::from_millis(50))
            }
        };
        let conn = tokio::time::timeout(ttl, self.channel_factory.connect(leader_node, ChannelKind::Replication))
            .await
            .map_err(|_| ForwardErrorWire::Unavailable("timeout connecting to leader".into()))?
            .map_err(|e| ForwardErrorWire::Unavailable(format!("connect to leader failed: {e}")))?;

        let meta = proto::Envelope {
            group_id: self.group_id as u64,
            sender_node_id: self.node_id,
            sender_pubkey: self.node.endpoint_pubkey.to_vec(),
            target_pubkey: leader_node.endpoint_pubkey.to_vec(),
            rpc_kind: 0,
            body: Vec::new(),
        };

        let (req, is_query) = match call {
            ForwardCall::Execute { sql, params, request_id, timeout_ms } => {
                let params_bytes = bin_encode_local(&params).map_err(ForwardErrorWire::Internal)?;
                (
                    proto::ForwardEnvelope {
                        meta: Some(meta),
                        sql,
                        params: params_bytes,
                        request_id,
                        hop: 1,
                        linearizable: false,
                        timeout_ms,
                    },
                    false,
                )
            }
            ForwardCall::Query { sql, params, linearizable, timeout_ms } => {
                let params_bytes = bin_encode_local(&params).map_err(ForwardErrorWire::Internal)?;
                (
                    proto::ForwardEnvelope {
                        meta: Some(meta),
                        sql,
                        params: params_bytes,
                        request_id: String::new(),
                        hop: 1,
                        linearizable,
                        timeout_ms,
                    },
                    true,
                )
            }
        };

        let mut client = proto::aisle_raft_transport_client::AisleRaftTransportClient::new(conn)
            .max_decoding_message_size(64 * 1024 * 1024)
            .max_encoding_message_size(64 * 1024 * 1024);

        let call_fut = async move {
            if is_query {
                client.forward_query(Request::new(req)).await
            } else {
                client.forward_execute(Request::new(req)).await
            }
        };

        let resp = match tokio::time::timeout(ttl, call_fut).await {
            Err(_) => {
                return Err(ForwardErrorWire::Unavailable(
                    "forward RPC to leader timed out; outcome unknown, retry with same request_id".into(),
                ));
            }
            Ok(Err(st)) => {
                return Err(match st.code() {
                    tonic::Code::PermissionDenied => ForwardErrorWire::Internal(format!(
                        "forward rejected by peer authentication: {}",
                        st.message()
                    )),
                    _ => ForwardErrorWire::Unavailable(format!("forward RPC error: {}", st.message())),
                });
            }
            Ok(Ok(r)) => r,
        };

        let wire: ForwardReplyWire = bin_decode_local(&resp.into_inner().body)
            .map_err(ForwardErrorWire::Internal)?;
        match wire {
            ForwardReplyWire::Ok(r) => Ok(r),
            ForwardReplyWire::Err(e) => Err(e),
        }
    }
}

fn bin_encode_local<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, String> {
    bincode_next::serde::encode_to_vec(value, bincode_next::config::legacy())
        .map_err(|e| format!("bincode encode failed: {e}"))
}

fn bin_decode_local<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    bincode_next::serde::decode_from_slice(bytes, bincode_next::config::legacy())
        .map(|(v, _)| v)
        .map_err(|e| format!("bincode decode failed: {e}"))
}

const TX_OP_BEGIN: u32 = 1;
const TX_OP_EXEC: u32 = 2;
const TX_OP_QUERY: u32 = 3;
const TX_OP_COMMIT: u32 = 4;
const TX_OP_ROLLBACK: u32 = 5;

async fn forward_tx_to_core(
    core: &DbCore,
    leader_node: &RaftNode,
    op: u32,
    session_id: u64,
    sql: String,
    params: Vec<SqlValue>,
) -> Result<crate::network::TxForwardResult, RaftHostError> {
    let rpc_timeout = Duration::from_secs(10);
    let conn = tokio::time::timeout(rpc_timeout, core.channel_factory.connect(leader_node, ChannelKind::Replication))
        .await
        .map_err(|_| RaftHostError::Unavailable("timeout connecting to leader for tx forward".into()))?
        .map_err(|e| RaftHostError::Unavailable(format!("connect to leader for tx failed: {e}")))?;

    let meta = proto::Envelope {
        group_id: core.group_id as u64,
        sender_node_id: core.node_id,
        sender_pubkey: core.node.endpoint_pubkey.to_vec(),
        target_pubkey: leader_node.endpoint_pubkey.to_vec(),
        rpc_kind: 0,
        body: Vec::new(),
    };
    let params_bytes = bin_encode_local(&params).map_err(RaftHostError::StateMachine)?;
    let req = proto::ForwardTxEnvelope {
        meta: Some(meta),
        op,
        session_id,
        sql,
        params: params_bytes,
        timeout_ms: core.config.write_timeout.as_millis() as u64,
    };
    let mut client = proto::aisle_raft_transport_client::AisleRaftTransportClient::new(conn)
        .max_decoding_message_size(64 * 1024 * 1024)
        .max_encoding_message_size(64 * 1024 * 1024);
    let resp = match tokio::time::timeout(rpc_timeout, client.forward_tx(Request::new(req))).await {
        Err(_) => return Err(RaftHostError::Unavailable("forward tx RPC to leader timed out".into())),
        Ok(Err(st)) => {
            return Err(if st.code() == tonic::Code::PermissionDenied {
                RaftHostError::StateMachine(format!("forward tx rejected by peer authentication: {}", st.message()))
            } else {
                RaftHostError::Unavailable(format!("forward tx RPC error: {}", st.message()))
            });
        }
        Ok(Ok(r)) => r,
    };
    let wire: crate::network::ForwardTxReplyWire =
        bin_decode_local(&resp.into_inner().body).map_err(RaftHostError::StateMachine)?;
    match wire {
        crate::network::ForwardTxReplyWire::Ok(r) => Ok(r),
        crate::network::ForwardTxReplyWire::Err(e) => Err(e.into()),
    }
}

enum ForwardCall {
    Execute { sql: String, params: Vec<SqlValue>, request_id: String, timeout_ms: u64 },
    Query { sql: String, params: Vec<SqlValue>, linearizable: bool, timeout_ms: u64 },
}

impl ForwardHandler for DbCore {
    fn forward_execute(
        &self,
        sql: String,
        params: Vec<SqlValue>,
        request_id: String,
        hop: u32,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<DbResponse, ForwardErrorWire>> + Send + '_,
        >,
    > {
        Box::pin(async move { self.execute_internal(sql, params, request_id, hop).await })
    }

    fn forward_query(
        &self,
        sql: String,
        params: Vec<SqlValue>,
        linearizable: bool,
        _timeout_ms: u64,
        hop: u32,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<DbResponse, ForwardErrorWire>> + Send + '_,
        >,
    > {
        Box::pin(async move { self.query_internal(sql, params, linearizable, hop).await })
    }

    fn forward_tx(
        self: Arc<Self>,
        op: u32,
        session_id: u64,
        sql: String,
        params: Vec<SqlValue>,
        _timeout_ms: u64,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<crate::network::TxForwardResult, ForwardErrorWire>> + Send,
        >,
    > {
        Box::pin(async move {
            if !self.raft.is_leader() {
                return Err(ForwardErrorWire::NotLeader { leader: self.current_leader_id() });
            }
            match op {
                TX_OP_BEGIN => {
                    let node = DbNode { core: self.clone() };
                    let handle = node
                        .begin_transaction_with_timeout(self.config.session_timeout)
                        .await
                        .map_err(ForwardErrorWire::from)?;
                    let id = handle.tx_id();
                    handle.detach();
                    Ok(crate::network::TxForwardResult::Session(id))
                }
                TX_OP_EXEC => {
                    let idx = self.execute_in_tx(session_id, sql, params).map_err(ForwardErrorWire::from)?;
                    Ok(crate::network::TxForwardResult::Index(idx))
                }
                TX_OP_QUERY => {
                    let rows = self.query_in_tx(session_id, sql, params).map_err(ForwardErrorWire::from)?;
                    Ok(crate::network::TxForwardResult::Rows(rows))
                }
                TX_OP_COMMIT => {
                    let r = self.commit_tx(session_id).await.map_err(ForwardErrorWire::from)?;
                    Ok(crate::network::TxForwardResult::Db(r))
                }
                TX_OP_ROLLBACK => {
                    self.lock_sessions().remove(&session_id);
                    Ok(crate::network::TxForwardResult::Ack)
                }
                _ => Err(ForwardErrorWire::Invalid(format!("unknown forward tx op {op}"))),
            }
        })
    }
}


impl From<ForwardErrorWire> for RaftHostError {
    fn from(e: ForwardErrorWire) -> Self {
        match e {
            ForwardErrorWire::NotLeader { leader } => RaftHostError::NotLeader { leader },
            ForwardErrorWire::TxNotFound(id) => RaftHostError::TxNotFound(id),
            ForwardErrorWire::LogEntryDiscarded { leader } => RaftHostError::LogEntryDiscarded { leader },
            ForwardErrorWire::Unavailable(m) => RaftHostError::Unavailable(m),
            ForwardErrorWire::SqlRejected(m) => RaftHostError::SqlRejected(m),
            ForwardErrorWire::Invalid(m) => RaftHostError::Invalid(m),
            ForwardErrorWire::Internal(m) => RaftHostError::StateMachine(m),
        }
    }
}

impl From<RaftHostError> for ForwardErrorWire {
    fn from(e: RaftHostError) -> Self {
        match e {
            RaftHostError::NotLeader { leader } => ForwardErrorWire::NotLeader { leader },
            RaftHostError::TxNotFound(id) => ForwardErrorWire::TxNotFound(id),
            RaftHostError::LogEntryDiscarded { leader } => ForwardErrorWire::LogEntryDiscarded { leader },
            RaftHostError::Unavailable(m) => ForwardErrorWire::Unavailable(m),
            RaftHostError::NoLeader => ForwardErrorWire::Unavailable("no leader available".into()),
            RaftHostError::SqlRejected(m) => ForwardErrorWire::SqlRejected(m),
            RaftHostError::SqlExecution(m) => ForwardErrorWire::SqlRejected(m),
            RaftHostError::Invalid(m) => ForwardErrorWire::Invalid(m),
            RaftHostError::TooFewVoters(t) => ForwardErrorWire::Invalid(t.to_string()),
            other => ForwardErrorWire::Internal(other.to_string()),
        }
    }
}

/// RAII handle for a session transaction on a specific `DbNode` leader.
///
/// Dropping the handle (for example when a client connection is closed and the server drops
/// its handles) **rolls back** the session immediately by removing its queued statements
/// before they were ever proposed to Raft.
struct RemoteTxSession {
    core: Weak<DbCore>,
    leader_node: RaftNode,
    session_id: u64,
    #[allow(dead_code)]
    leader_id: u64,
}

pub struct TxHandle {
    core: Weak<DbCore>,
    tx_id: u64,
    active: bool,
    remote: Option<RemoteTxSession>,
}

impl std::fmt::Debug for TxHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TxHandle")
            .field("tx_id", &self.tx_id)
            .field("active", &self.active)
            .finish()
    }
}

impl TxHandle {
    pub fn tx_id(&self) -> u64 {
        self.tx_id
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    fn detach(mut self) -> u64 {
        self.active = false;
        self.tx_id
    }

    pub async fn execute(&self, sql: &str, params: Vec<SqlValue>) -> Result<TxExecResult, RaftHostError> {
        if let Some(r) = &self.remote {
            let core = r.core.upgrade().ok_or(RaftHostError::TxNotFound(r.session_id))?;
            let res = forward_tx_to_core(&core, &r.leader_node, TX_OP_EXEC, r.session_id, sql.to_string(), params).await?;
            return match res {
                crate::network::TxForwardResult::Index(index) => Ok(TxExecResult::Queued { index }),
                _ => Err(RaftHostError::StateMachine("unexpected forward Execute reply".into())),
            };
        }
        let core = self.core.upgrade().ok_or(RaftHostError::TxNotFound(self.tx_id))?;
        let index = core.execute_in_tx(self.tx_id, sql.to_string(), params)?;
        Ok(TxExecResult::Queued { index })
    }

    pub async fn query(&self, sql: &str, params: Vec<SqlValue>) -> Result<DbRows, RaftHostError> {
        if let Some(r) = &self.remote {
            let core = r.core.upgrade().ok_or(RaftHostError::TxNotFound(r.session_id))?;
            let res = forward_tx_to_core(&core, &r.leader_node, TX_OP_QUERY, r.session_id, sql.to_string(), params).await?;
            return match res {
                crate::network::TxForwardResult::Rows(rows) => Ok(rows),
                _ => Err(RaftHostError::StateMachine("unexpected forward Query reply".into())),
            };
        }
        let core = self.core.upgrade().ok_or(RaftHostError::TxNotFound(self.tx_id))?;
        core.query_in_tx(self.tx_id, sql.to_string(), params)
    }

    pub async fn commit(mut self) -> Result<DbResponse, RaftHostError> {
        if let Some(r) = &self.remote {
            let core = r.core.upgrade().ok_or(RaftHostError::TxNotFound(r.session_id))?;
            let res = forward_tx_to_core(&core, &r.leader_node, TX_OP_COMMIT, r.session_id, String::new(), Vec::new()).await;
            self.active = false;
            return match res? {
                crate::network::TxForwardResult::Db(d) => Ok(d),
                _ => Err(RaftHostError::StateMachine("unexpected forward Commit reply".into())),
            };
        }
        let res = if let Some(core) = self.core.upgrade() {
            core.commit_tx(self.tx_id).await
        } else {
            Err(RaftHostError::TxNotFound(self.tx_id))
        };
        if res.is_err() {
            // `commit` consumes self: on failure keep no dangling session holding the write gate.
            // Drop will roll back local state, remove private temp files and release the permit.
            self.active = true;
        } else {
            self.active = false;
        }
        res
    }

    pub async fn rollback(mut self) -> Result<(), RaftHostError> {
        self.active = false;
        if let Some(r) = &self.remote {
            if let Some(core) = r.core.upgrade() {
                let _ = forward_tx_to_core(&core, &r.leader_node, TX_OP_ROLLBACK, r.session_id, String::new(), Vec::new()).await;
            }
            return Ok(());
        }
        if let Some(core) = self.core.upgrade() {
            core.lock_sessions().remove(&self.tx_id);
        }
        Ok(())
    }
}

impl Drop for TxHandle {
    fn drop(&mut self) {
        if self.active {
            if let Some(r) = &self.remote {
                if let (Some(core), Ok(rt)) = (r.core.upgrade(), tokio::runtime::Handle::try_current()) {
                    let leader = r.leader_node.clone();
                    let sid = r.session_id;
                    rt.spawn(async move {
                        let _ = forward_tx_to_core(&core, &leader, TX_OP_ROLLBACK, sid, String::new(), Vec::new()).await;
                    });
                }
            } else if let Some(core) = self.core.upgrade() {
                core.lock_sessions().remove(&self.tx_id);
            }
        }
    }
}

// ----------------------------------------------------------------------------
// Full node host: openraft + AisleLogStore + AisleStateMachine + tonic gRPC server
// ----------------------------------------------------------------------------

/// Parameters for starting one `AisleNode`.
#[derive(Clone)]
pub struct AisleNodeConfig {
    pub group_id: u32,
    pub node_id: u64,
    pub endpoint_pubkey: [u8; 32],
    /// Bind address for local gRPC (e.g. `127.0.0.1:0` to pick a free port).
    pub bind_addr: String,
    /// Persistent directory for WAL (`wal/`), state machine (`sm/`) and snapshot inbox.
    pub data_dir: PathBuf,
    pub openraft_config: Config,
    pub db_config: DbNodeConfig,
    pub shard_map: Option<ShardMap>,
}

/// A running `aisle` Raft database node with real persistent storage and tonic gRPC transport.
///
/// - TCP transport: `AisleNode::start` / `start_local` bind `bind_addr` and serve gRPC over TCP.
/// - iroh transport (no TCP listener at all): `AisleNode::start_iroh` stores the node's lowercase
///   hex iroh `EndpointId` in `RaftNode.addr`, serves Raft gRPC over `b"aisle/raft/1"` bi-streams
///   via `IrohRaftProtocol` (registered in the host's `iroh::protocol::Router`), and shuts down
///   connections and storage cleanly through the same `stop(self)`.
pub struct AisleNode {
    pub node_id: u64,
    pub group_id: u32,
    pub node: RaftNode,
    pub raft: AisleRaft,
    pub db: DbNode,
    pub data_dir: PathBuf,
    pub(crate) service: AisleRaftService,
    pub(crate) server_shutdown: tokio::sync::watch::Sender<bool>,
    pub(crate) server_task: Option<tokio::task::JoinHandle<Result<(), tonic::transport::Error>>>,
    pub(crate) wal_shutdown: hiqlite_wal::ShutdownHandle,
    pub(crate) iroh_protocol: Option<crate::iroh_net::IrohRaftProtocol>,
}

impl std::fmt::Debug for AisleNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AisleNode")
            .field("group_id", &self.group_id)
            .field("node_id", &self.node_id)
            .field("addr", &self.node.addr)
            .finish()
    }
}

impl AisleNode {
    /// Start a node with default TCP channel factory and strict peer authentication.
    pub async fn start_local(config: AisleNodeConfig) -> Result<Self, RaftHostError> {
        Self::start(
            config,
            Arc::new(TcpChannelFactory::default()),
            Arc::new(StrictPeerAuthenticator),
            Arc::new(ExtensionPeerIdentity),
        )
        .await
    }

    pub async fn start(
        config: AisleNodeConfig,
        channel_factory: Arc<dyn RaftChannelFactory>,
        auth: Arc<dyn PeerAuthenticator>,
        identity: Arc<dyn PeerIdentityExtractor>,
    ) -> Result<Self, RaftHostError> {
        // Bind listener first so membership records the exact bound port when using :0.
        let std_listener = std::net::TcpListener::bind(&config.bind_addr)
            .map_err(|e| RaftHostError::Network(format!("bind {} failed: {e}", config.bind_addr)))?;
        std_listener
            .set_nonblocking(true)
            .map_err(|e| RaftHostError::Network(e.to_string()))?;
        let local_addr = std_listener
            .local_addr()
            .map_err(|e| RaftHostError::Network(e.to_string()))?;
        let listener = TcpListener::from_std(std_listener)
            .map_err(|e| RaftHostError::Network(e.to_string()))?;

        let node = RaftNode::new(config.endpoint_pubkey, local_addr.to_string());
        let core = open_raft_core(&config, node.clone(), channel_factory, auth, identity).await?;

        let tonic_svc = proto::aisle_raft_transport_server::AisleRaftTransportServer::new(core.service.clone())
            .max_decoding_message_size(128 * 1024 * 1024)
            .max_encoding_message_size(128 * 1024 * 1024);

        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
        let shutdown_future = async move {
            while !*stop_rx.borrow() {
                if stop_rx.changed().await.is_err() {
                    break;
                }
            }
        };
        let server_task = tokio::spawn(async move {
            Server::builder()
                .add_service(tonic_svc)
                .serve_with_incoming_shutdown(incoming, shutdown_future)
                .await
        });

        Ok(Self {
            node_id: config.node_id,
            group_id: config.group_id,
            node,
            raft: core.raft,
            db: core.db,
            data_dir: config.data_dir,
            service: core.service,
            server_shutdown: stop_tx,
            server_task: Some(server_task),
            wal_shutdown: core.wal_shutdown,
            iroh_protocol: None,
        })
    }

    /// Gracefully stop gRPC serving and Raft core, and drop all handles so storage locks are
    /// released and this node can be restarted on the same directory. Consumes the node.
    pub async fn stop(mut self) {
        let _ = self.server_shutdown.send(true);
        if let Some(proto) = &self.iroh_protocol {
            proto.close_connections();
        }
        if let Some(mut task) = self.server_task.take() {
            tokio::select! {
                _ = &mut task => {}
                _ = tokio::time::sleep(Duration::from_secs(3)) => {
                    task.abort();
                    let _ = task.await;
                }
            }
        }
        self.service.unregister_group(self.group_id).await;
        self.db.stop_background().await;
        let _ = self.raft.shutdown().await;
        // Await hiqlite-wal writer thread completion: it removes lock.hql and sends the
        // shutdown ack (or closes writer_closed on exit) before we can safely reopen this dir.
        let _ = self.wal_shutdown.shutdown().await;
        // Explicitly drop our remaining Arc clones (raft/db/service) by consuming self.
        drop(self);
    }
}

/// Shared storage + Raft + DbNode + AisleRaftService initialization for both TCP and iroh modes.
pub(crate) struct OpenedRaftCore {
    pub raft: AisleRaft,
    pub db: DbNode,
    pub service: AisleRaftService,
    pub wal_shutdown: hiqlite_wal::ShutdownHandle,
}

pub(crate) async fn open_raft_core(
    config: &AisleNodeConfig,
    node: RaftNode,
    channel_factory: Arc<dyn RaftChannelFactory>,
    auth: Arc<dyn PeerAuthenticator>,
    identity: Arc<dyn PeerIdentityExtractor>,
) -> Result<OpenedRaftCore, RaftHostError> {
    let endpoint_pubkey = node.endpoint_pubkey;
    let wal_dir = config.data_dir.join("wal");
    let sm_dir = config.data_dir.join("sm");

    // Storage open may briefly race with background thread teardown of a just-stopped node
    // on the same directory; retry with a bounded deadline and clean up partial opens.
    let deadline = Instant::now() + Duration::from_secs(15);
    let (wal_store, state_machine) = loop {
        let wal = match AisleLogStore::open_durable(wal_dir.to_string_lossy().to_string()).await {
            Ok(w) => w,
            Err(e) => {
                if Instant::now() > deadline {
                    return Err(RaftHostError::Storage(format!("open WAL failed: {e}")));
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        match AisleStateMachine::open(&sm_dir).await {
            Ok(sm) => break (wal, sm),
            Err(e) => {
                let wal_sh = wal.shutdown_handle();
                drop(wal);
                let _ = wal_sh.shutdown().await;
                if Instant::now() > deadline {
                    return Err(RaftHostError::StateMachine(format!(
                        "open state machine failed: {e}"
                    )));
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    };

    let network = AisleNetworkFactory::new(
        config.group_id,
        config.node_id,
        endpoint_pubkey,
        channel_factory.clone(),
    );

    let mut raft_cfg = config.openraft_config.clone();
    raft_cfg.cluster_name = format!("aisle-group-{}", config.group_id);
    let raft_cfg = raft_cfg
        .validate()
        .map_err(|e| RaftHostError::Invalid(format!("invalid openraft Config: {e}")))?;

    let wal_shutdown = wal_store.shutdown_handle();
    let raft = AisleRaft::new(
        config.node_id,
        Arc::new(raft_cfg),
        network,
        wal_store,
        state_machine,
    )
    .await
    .map_err(RaftHostError::from_raft_error)?;

    let db = DbNode::new(
        raft.clone(),
        config.group_id,
        config.node_id,
        node,
        config.db_config.clone(),
        channel_factory,
        config.shard_map.clone(),
    )?
    .with_data_dir(config.data_dir.clone());

    let service = AisleRaftService::new(auth, identity);
    service
        .register_group(
            config.group_id,
            raft.clone(),
            config.node_id,
            endpoint_pubkey,
            config.data_dir.join("snapshot_inbox"),
            Some(db.forward_handler()),
        )
        .await;

    Ok(OpenedRaftCore { raft, db, service, wal_shutdown })
}

/// Default openraft config suitable for fast local groups (election 300-500ms, heartbeat 100ms).
pub fn default_openraft_config() -> Config {
    let c = Config {
        cluster_name: "aisle-raft".to_string(),
        election_timeout_min: 300,
        election_timeout_max: 500,
        heartbeat_interval: 100,
        snapshot_policy: SnapshotPolicy::Never,
        ..Config::default()
    };
    c.validate().unwrap_or_default()
}

/// Re-export for tests/callers constructing leader votes with TypeConfig.
pub type VoteOfTypeConfig = openraft::type_config::alias::VoteOf<TypeConfig>;
