//! `RaftStateMachine` for aisle backed by hiqlite 0.17's real `ExternalSqlite`.
//!
//! ## Atomicity contract
//!
//! `ExternalSqlite` executes our [`SqlOperation`] inside an IMMEDIATE SQLite transaction, and
//! commits the business SQL, the checkpoint (`ExternalCommit<DbCoordinate>`) and the encoded
//! response receipt in **one SQLite commit** behind its single writer thread.
//!
//! ## `LogId` <-> `CommitSequence` mapping
//!
//! `ExternalSqlite` requires a dense `CommitSequence` (starting at 1, `+1` per entry), whereas
//! Raft log indexes are not dense for SQLite mutations (membership/blank entries interleave).
//! We keep `next_seq` starting at 1 and advance it by exactly 1 for every Raft log entry:
//! - `EntryPayload::Normal(cmd)` -> `ExternalSqlite::apply_committed` (Operation)
//! - `EntryPayload::Blank` / `EntryPayload::Membership(_)` -> `ExternalSqlite::advance_committed`
//!   (Advance — checkpoint moves forward, no business SQL runs)
//!
//! The native `DbCoordinate` `(term, node_id, index)` stores the exact Raft `LogId`, so on
//! restart `applied_state()` reconstructs `last_log_id` directly from
//! `ExternalSqlite::last_applied()` (never rolls back). The latest membership is serialized
//! into `DbCoordinate.membership` on every commit, which persists it atomically in the same
//! checkpoint row (and inside snapshots) without needing a separate sidecar file.
//!
//! ## Deterministic rejection semantics
//!
//! `external_state_machine` forbids `Savepoint`/`Transaction` SQL statements inside `O::apply`
//! via its SQLite authorizer. To roll back a failed statement or a mid-transaction SQL error we
//! return `Err(OperationFailure::Deterministic(msg))` from `O::apply`: `ExternalSqlite`'s
//! `reconcile_after_apply` rolls back the open SQLite transaction, reloads stored state and
//! **does not poison the writer or consume the sequence** (verified in hiqlite 0.17 source,
//! `external_state_machine.rs` `apply_operation`/`reconcile_after_apply`). We then call
//! `advance_committed` at the same `sequence` with a canonical rejection digest to move the
//! checkpoint past the rejected log entry. Every replica executes the same branch and returns
//! the same `DbResponse::Rejected` to its client.
//!
//! Infrastructure errors (`SQLITE_BUSY`, `SQLITE_IOERR`, `SQLITE_FULL`, etc.) are returned as
//! `OperationFailure::Infrastructure` and fail `RaftStateMachine::apply` with `io::Error`
//! without advancing `next_seq`.
//!
//! ## UUIDv7 idempotency
//!
//! We maintain a tiny table `_aisle_dedup(request_id TEXT PRIMARY KEY, response BLOB NOT NULL)`
//! **inside the same SQLite transaction** as each command. On every execution we look up the
//! `request_id` first; a repeat request returns the stored first response without running SQL
//! again. Because this table lives in the database file itself, dedup survives restart and is
//! included in Online Backup snapshots. In addition `ExternalSqlite` compares the SHA-256
//! `command_digest` and native `DbCoordinate` for exact retained retries.
//!
//! ## Connection pragmas and threads
//!
//! All SQL writes run on hiqlite's single writer connection, which hiqlite opens with
//! `apply_external_write_pragmas` (`PRAGMA foreign_keys = ON`, WAL, `synchronous=FULL` — source
//! `external_state_machine.rs` line ~140). Client `PRAGMA` statements are rejected by
//! `sqlcheck`. All reads go through `ExternalSqlite::read`, which runs closures on hiqlite's
//! dedicated blocking read-actor threads over `SQLITE_OPEN_READ_ONLY` + `query_only=ON`
//! connections, never on async IO workers.

use std::fmt;
use std::io;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use futures_util::StreamExt;
use hiqlite::external_state_machine::{
    ApplyOutcome, CommitSequence, DeterministicSqliteOperation, ExternalCodec, ExternalCommit,
    ExternalError, ExternalSnapshot, ExternalSnapshotEvidence, ExternalSqlite,
    ExternalSqliteOptions, Sha256Digest,
};
use hiqlite::rusqlite::{self, Transaction};
use openraft::entry::RaftEntry;
use openraft::storage::{EntryResponder, RaftSnapshotBuilder, RaftStateMachine};
use openraft::type_config::alias::{LogIdOf, SnapshotMetaOf, SnapshotOf, StoredMembershipOf};
use openraft::vote::RaftLeaderId;
use openraft::{EntryPayload, OptionalSend};

use crate::config::{AisleSnapshotMeta, SnapshotData, TypeConfig};
use crate::sqlcheck::{check_deterministic_sql, check_single_statement};
use crate::types::{DbCommand, DbResponse, DbRows, SqlOp, SqlValue};

/// Application id stored in ExternalSqlite metadata; snapshots from another app are rejected.
const APPLICATION_ID: &str = "aisle-db-v1";

/// Durable receipt codec name and version.
const RECEIPT_CODEC: &str = "aisle-response-v1";

/// Version tag of the canonical command encoding whose SHA-256 is `command_digest`.
const COMMAND_ENCODING_TAG: &[u8] = b"aisle-command-v1\0";

/// Initial dense sequence (matches `ExternalSqliteOptions::initial_sequence` default).
const INITIAL_SEQUENCE: u64 = 1;

/// File name of our last persisted self-contained snapshot image set (atomic write).
const CURRENT_SNAPSHOT_FILE: &str = "aisle_current_snapshot.bin";

/// Native coordinate stored in `ExternalCommit<DbCoordinate>`.
///
/// Carries the Raft `LogId` parts plus the latest applied `StoredMembership` (encoded with
/// bincode) so checkpoint, membership and last_applied commit atomically.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DbCoordinate {
    pub term: u64,
    pub node_id: u64,
    pub index: u64,
    pub membership_bytes: Vec<u8>,
}

impl DbCoordinate {
    fn encode_membership(m: &StoredMembershipOf<TypeConfig>) -> Vec<u8> {
        bincode_next::serde::encode_to_vec(m, bincode_next::config::legacy())
            .expect("StoredMembership serialization cannot fail")
    }

    fn decode_membership(&self) -> Result<StoredMembershipOf<TypeConfig>, String> {
        if self.membership_bytes.is_empty() {
            return Ok(StoredMembershipOf::<TypeConfig>::default());
        }
        let (m, consumed) = bincode_next::serde::decode_from_slice(
            &self.membership_bytes,
            bincode_next::config::legacy(),
        )
        .map_err(|e| format!("membership decode failed: {e}"))?;
        if consumed != self.membership_bytes.len() {
            return Err("trailing membership bytes in coordinate".to_string());
        }
        Ok(m)
    }

    fn to_log_id(&self) -> LogIdOf<TypeConfig> {
        let leader = openraft::impls::leader_id_adv::LeaderId::new(self.term, self.node_id);
        LogIdOf::<TypeConfig>::new(leader, self.index)
    }
}

impl ExternalCodec for DbCoordinate {
    fn encode_into(&self, out: &mut Vec<u8>) {
        self.term.encode_into(out);
        self.node_id.encode_into(out);
        self.index.encode_into(out);
        self.membership_bytes.encode_into(out);
    }

    fn decode_from(input: &mut &[u8]) -> Result<Self, String> {
        Ok(Self {
            term: u64::decode_from(input)?,
            node_id: u64::decode_from(input)?,
            index: u64::decode_from(input)?,
            membership_bytes: <Vec<u8>>::decode_from(input)?,
        })
    }
}

/// Canonical command bytes for SHA-256 `command_digest`. Versioned tag + bincode encoding;
/// identical for identical commands on every replica.
fn canonical_command_bytes(cmd: &DbCommand) -> Vec<u8> {
    let mut out = COMMAND_ENCODING_TAG.to_vec();
    let body = bincode_next::serde::encode_to_vec(cmd, bincode_next::config::legacy())
        .expect("DbCommand serialization cannot fail");
    out.extend_from_slice(&body);
    out
}

fn encode_response(resp: &DbResponse) -> Result<Vec<u8>, String> {
    let mut out = RECEIPT_CODEC.as_bytes().to_vec();
    out.push(0);
    let body = bincode_next::serde::encode_to_vec(resp, bincode_next::config::legacy())
        .map_err(|e| format!("response encode failed: {e}"))?;
    out.extend_from_slice(&body);
    Ok(out)
}

fn decode_response(bytes: &[u8]) -> Result<DbResponse, String> {
    let mut prefix = RECEIPT_CODEC.as_bytes().to_vec();
    prefix.push(0);
    let body = bytes
        .strip_prefix(prefix.as_slice())
        .ok_or_else(|| "invalid aisle response prefix".to_string())?;
    let (resp, consumed) = bincode_next::serde::decode_from_slice(body, bincode_next::config::legacy())
        .map_err(|e| format!("response decode failed: {e}"))?;
    if consumed != body.len() {
        return Err(format!("{} trailing response bytes", body.len() - consumed));
    }
    Ok(resp)
}

/// Failure inside `DeterministicSqliteOperation::apply`.
///
/// - `Deterministic` rolls back the whole SQLite transaction and is reported to the caller as
///   `DbResponse::Rejected` after advancing the checkpoint via `advance_committed`.
/// - `Infrastructure` propagates as a storage I/O error without advancing the sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationFailure {
    Deterministic(String),
    Infrastructure(String),
}

impl fmt::Display for OperationFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Deterministic(m) => write!(f, "deterministic rejection: {m}"),
            Self::Infrastructure(m) => write!(f, "infrastructure failure: {m}"),
        }
    }
}

impl std::error::Error for OperationFailure {}

/// Whether a rusqlite error indicates an environmental/infrastructure failure rather than a
/// deterministic property of the SQL command and database state.
fn is_infrastructure_sqlite_error(e: &rusqlite::Error) -> bool {
    use rusqlite::ffi::ErrorCode as EC;
    match e.sqlite_error_code() {
        Some(
            EC::DatabaseBusy
            | EC::DatabaseLocked
            | EC::SystemIoFailure
            | EC::DiskFull
            | EC::CannotOpen
            | EC::OutOfMemory
            | EC::DatabaseCorrupt
            | EC::ReadOnly
            | EC::InternalMalfunction
            | EC::NotADatabase
            | EC::FileLockingProtocolFailed
            | EC::SchemaChanged
            | EC::PermissionDenied
            | EC::OperationInterrupted,
        ) => true,
        _ => false,
    }
}

fn classify_sql_error(e: rusqlite::Error) -> OperationFailure {
    let msg = format!("SQL error: {e}");
    if is_infrastructure_sqlite_error(&e) {
        OperationFailure::Infrastructure(msg)
    } else {
        OperationFailure::Deterministic(msg)
    }
}

/// One deterministic SQLite operation interpreted inside `ExternalSqlite`'s transaction.
#[derive(Debug, Clone)]
pub struct SqlOperation {
    pub command: DbCommand,
}

impl SqlOperation {
    pub fn new(command: DbCommand) -> Self {
        Self { command }
    }
}

impl DeterministicSqliteOperation for SqlOperation {
    type Output = DbResponse;
    type Error = OperationFailure;

    const RECEIPT_CODEC: &'static str = RECEIPT_CODEC;

    fn apply(self, transaction: &Transaction<'_>) -> Result<Self::Output, Self::Error> {
        let cmd = self.command;
        // Validate request_id and deterministic SQL constraints identically on every replica.
        if let Err(rejection) = check_command(&cmd) {
            return Err(OperationFailure::Deterministic(rejection.to_string()));
        }

        transaction
            .execute(
                "CREATE TABLE IF NOT EXISTS _aisle_dedup (request_id TEXT PRIMARY KEY, response BLOB NOT NULL)",
                [],
            )
            .map_err(classify_sql_error)?;

        let request_id = match &cmd {
            DbCommand::Execute { request_id, .. } | DbCommand::Transaction { request_id, .. } => {
                request_id.clone()
            }
        };

        // Idempotency check before any business SQL runs: a repeat request_id returns the
        // stored first response from inside the same database (survives restarts/snapshots).
        let cached: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT response FROM _aisle_dedup WHERE request_id = ?1",
                rusqlite::params![request_id],
                |row| row.get(0),
            )
            .or_else(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            })
            .map_err(classify_sql_error)?;
        if let Some(bytes) = cached {
            return decode_response(&bytes).map_err(OperationFailure::Infrastructure);
        }

        let result = match &cmd {
            DbCommand::Execute { sql, params, .. } => execute_sql_statement(transaction, sql, params)?,
            DbCommand::Transaction { ops, .. } => execute_transaction_sql(transaction, ops)?,
        };

        let encoded = encode_response(&result).map_err(OperationFailure::Infrastructure)?;
        transaction
            .execute(
                "INSERT INTO _aisle_dedup (request_id, response) VALUES (?1, ?2)",
                rusqlite::params![request_id, encoded],
            )
            .map_err(classify_sql_error)?;

        Ok(result)
    }

    fn encode_receipt(output: &Self::Output) -> Result<Vec<u8>, String> {
        encode_response(output)
    }

    fn decode_receipt(bytes: &[u8]) -> Result<Self::Output, String> {
        decode_response(bytes)
    }
}

fn bind_values(params: &[SqlValue]) -> Vec<rusqlite::types::Value> {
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
    let head = sql.trim_start().to_ascii_lowercase();
    head.starts_with("select") || head.starts_with("with")
}

fn query_rows(
    transaction: &Transaction<'_>,
    sql: &str,
    values: &[rusqlite::types::Value],
) -> rusqlite::Result<DbRows> {
    let mut stmt = transaction.prepare(sql)?;
    let columns: Vec<String> = stmt.column_names().into_iter().map(|s| s.to_string()).collect();
    let mut rows_out = Vec::new();
    let mut rows = stmt.query(rusqlite::params_from_iter(values.iter()))?;
    while let Some(row) = rows.next()? {
        let mut row_out = Vec::with_capacity(columns.len());
        for i in 0..columns.len() {
            row_out.push(value_ref_to_sql(row.get_ref(i)?));
        }
        rows_out.push(row_out);
    }
    Ok(DbRows { columns, rows: rows_out })
}

fn execute_one(transaction: &Transaction<'_>, sql: &str, params: &[SqlValue]) -> Result<DbResponse, OperationFailure> {
    let values = bind_values(params);
    match transaction.execute(sql, rusqlite::params_from_iter(values.iter())) {
        Ok(affected) => Ok(DbResponse::Executed { affected: affected as u64 }),
        Err(rusqlite::Error::ExecuteReturnedResults) => {
            query_rows(transaction, sql, &values)
                .map(DbResponse::Rows)
                .map_err(classify_sql_error)
        }
        Err(e) => Err(classify_sql_error(e)),
    }
}

fn execute_sql_statement(
    transaction: &Transaction<'_>,
    sql: &str,
    params: &[SqlValue],
) -> Result<DbResponse, OperationFailure> {
    if is_query_sql(sql) {
        let values = bind_values(params);
        query_rows(transaction, sql, &values)
            .map(DbResponse::Rows)
            .map_err(classify_sql_error)
    } else {
        execute_one(transaction, sql, params)
    }
}

fn execute_transaction_sql(
    transaction: &Transaction<'_>,
    ops: &[SqlOp],
) -> Result<DbResponse, OperationFailure> {
    let mut total = 0u64;
    for op in ops {
        if is_query_sql(&op.sql) {
            return Err(OperationFailure::Deterministic(
                "SELECT queries are not allowed inside a write Transaction; use Query instead"
                    .to_string(),
            ));
        }
        let values = bind_values(&op.params);
        let n = transaction
            .execute(&op.sql, rusqlite::params_from_iter(values.iter()))
            .map_err(classify_sql_error)?;
        total += n as u64;
    }
    Ok(DbResponse::Executed { affected: total })
}

fn check_command(cmd: &DbCommand) -> Result<(), crate::sqlcheck::SqlRejection> {
    precheck_command(cmd)
}

/// Public precheck used by API/leader before proposing a `DbCommand` (identical rules are also
/// enforced inside `apply` so replicas never diverge even if a caller bypasses the API).
pub fn precheck_command(cmd: &DbCommand) -> Result<(), crate::sqlcheck::SqlRejection> {
    match cmd {
        DbCommand::Execute { request_id, sql, .. } => {
            check_request_id(request_id).map_err(crate::sqlcheck::SqlRejection::new)?;
            check_protected_sql(sql)?;
            check_deterministic_sql(sql)?;
            check_single_statement(sql)?;
        }
        DbCommand::Transaction { request_id, ops } => {
            check_request_id(request_id).map_err(crate::sqlcheck::SqlRejection::new)?;
            if ops.is_empty() {
                return Err(crate::sqlcheck::SqlRejection::new("empty transaction"));
            }
            for op in ops {
                check_protected_sql(&op.sql)?;
                check_deterministic_sql(&op.sql)?;
                check_single_statement(&op.sql)?;
            }
        }
    }
    Ok(())
}

fn check_protected_sql(sql: &str) -> Result<(), crate::sqlcheck::SqlRejection> {
    let lower = sql.to_ascii_lowercase();
    if lower.contains("_hiqlite_external_") || lower.contains("_aisle_dedup") {
        return Err(crate::sqlcheck::SqlRejection::new(
            "direct access to internal metadata or dedup tables is forbidden",
        ));
    }
    Ok(())
}

/// Validate a UUIDv7 idempotency request id.
pub fn check_request_id(request_id: &str) -> Result<(), String> {
    let uuid = uuid::Uuid::parse_str(request_id)
        .map_err(|e| format!("request_id must be a UUIDv7: {e}"))?;
    if uuid.get_version_num() != 7 {
        return Err(format!(
            "request_id must be UUIDv7, got version {}",
            uuid.get_version_num()
        ));
    }
    Ok(())
}

/// Self-contained snapshot payload carried inside `Cursor<Vec<u8>>`.
///
/// `sqlite_image` is the exact Online Backup artifact produced by
/// `ExternalSqlite::build_snapshot()` (never a raw copy of the live `.sqlite` file).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct SnapshotWire {
    meta: AisleSnapshotMeta,
    evidence: ExternalSnapshotEvidence<DbCoordinate>,
    sqlite_image: Vec<u8>,
}

fn encode_snapshot_wire(wire: &SnapshotWire) -> Result<Vec<u8>, String> {
    bincode_next::serde::encode_to_vec(wire, bincode_next::config::legacy())
        .map_err(|e| format!("snapshot encode failed: {e}"))
}

fn decode_snapshot_wire(bytes: &[u8]) -> Result<SnapshotWire, String> {
    let (wire, consumed) =
        bincode_next::serde::decode_from_slice(bytes, bincode_next::config::legacy())
            .map_err(|e| format!("snapshot decode failed: {e}"))?;
    if consumed != bytes.len() {
        return Err(format!("{} trailing snapshot bytes", bytes.len() - consumed));
    }
    Ok(wire)
}

type Engine = ExternalSqlite<DbCoordinate, SqlOperation>;

/// `RaftStateMachine` wrapping hiqlite's `ExternalSqlite`.
pub struct AisleStateMachine {
    engine: Engine,
    next_seq: CommitSequence,
    last_log_id: Option<LogIdOf<TypeConfig>>,
    last_membership: StoredMembershipOf<TypeConfig>,
    data_dir: PathBuf,
}

impl fmt::Debug for AisleStateMachine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AisleStateMachine")
            .field("next_seq", &self.next_seq)
            .field("last_log_id", &self.last_log_id)
            .field("data_dir", &self.data_dir)
            .finish_non_exhaustive()
    }
}

impl AisleStateMachine {
    /// Open (or create) the state machine under `data_dir` and recover `last_applied` and
    /// `last_membership` from the durable ExternalSqlite checkpoint.
    pub async fn open(data_dir: impl Into<PathBuf>) -> Result<Self, ExternalError> {
        let data_dir = data_dir.into();
        tokio::fs::create_dir_all(&data_dir).await?;
        let mut options = ExternalSqliteOptions::new(&data_dir, APPLICATION_ID);
        options.read_pool_size = 4;
        options.receipt_retention = 4096;
        let engine = Engine::open(options).await?;
        let mut sm = Self {
            engine,
            next_seq: CommitSequence(INITIAL_SEQUENCE),
            last_log_id: None,
            last_membership: StoredMembershipOf::<TypeConfig>::default(),
            data_dir,
        };
        sm.recover().await?;
        Ok(sm)
    }

    async fn recover(&mut self) -> Result<(), ExternalError> {
        if let Some(applied) = self.engine.last_applied().await? {
            self.next_seq = CommitSequence(applied.commit.sequence.0.saturating_add(1));
            self.last_log_id = Some(applied.commit.coordinate.to_log_id());
            self.last_membership = applied
                .commit
                .coordinate
                .decode_membership()
                .map_err(ExternalError::InvalidMetadata)?;
        }
        Ok(())
    }

    /// Latest applied Raft log id recorded atomically with the last SQLite commit.
    pub fn last_applied_log_id(&self) -> Option<LogIdOf<TypeConfig>> {
        self.last_log_id.clone()
    }

    pub fn last_membership(&self) -> StoredMembershipOf<TypeConfig> {
        self.last_membership.clone()
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Build a consistent SQLite Online Backup image of the currently applied committed
    /// database at caller-owned `dest` (must not exist; parent dir must exist). Used by
    /// leader transaction sessions to materialize their private Begin-time snapshot.
    pub(crate) async fn backup_session_snapshot(&self, dest: &Path) -> Result<(), String> {
        self.engine
            .build_snapshot_into(dest)
            .await
            .map(|_| ())
            .map_err(|e| format!("session snapshot backup failed: {e}"))
    }

    /// Run a local read on hiqlite's blocking read-only connection pool.
    ///
    /// For linearizable consistency callers must call `raft.ensure_linearizable(...)` first.
    pub async fn read_rows(
        &self,
        sql: &str,
        params: Vec<SqlValue>,
    ) -> Result<DbRows, ExternalError> {
        let sql = sql.to_string();
        self.engine
            .read(move |conn| {
                let mut stmt = conn.prepare(&sql)?;
                let columns: Vec<String> =
                    stmt.column_names().into_iter().map(|s| s.to_string()).collect();
                let values = bind_values(&params);
                let mut out = Vec::new();
                let mut rows = stmt.query(rusqlite::params_from_iter(values.iter()))?;
                while let Some(row) = rows.next()? {
                    let mut row_out = Vec::with_capacity(columns.len());
                    for i in 0..columns.len() {
                        row_out.push(value_ref_to_sql(row.get_ref(i)?));
                    }
                    out.push(row_out);
                }
                Ok(DbRows { columns, rows: out })
            })
            .await
    }

    fn snapshot_file_path(&self) -> PathBuf {
        self.data_dir.join(CURRENT_SNAPSHOT_FILE)
    }

    async fn persist_current_snapshot(&self, bytes: &[u8]) -> Result<(), io::Error> {
        let tmp = self
            .data_dir
            .join(format!("{CURRENT_SNAPSHOT_FILE}.tmp.{}.{}", std::process::id(), uuid::Uuid::now_v7()));
        tokio::fs::write(&tmp, bytes).await?;
        tokio::fs::rename(&tmp, self.snapshot_file_path()).await
    }

    async fn build_snapshot_now(&self) -> Result<(AisleSnapshotMeta, Vec<u8>), String> {
        let last_log_id = self
            .last_log_id
            .clone()
            .ok_or_else(|| "cannot build snapshot before any entry applied".to_string())?;
        let meta = SnapshotMetaOf::<TypeConfig> {
            last_log_id: Some(last_log_id),
            last_membership: self.last_membership.clone(),
        };
        let external_snapshot = self
            .engine
            .build_snapshot()
            .await
            .map_err(|e| format!("Online Backup snapshot failed: {e}"))?;
        let sqlite_image = tokio::fs::read(&external_snapshot.path)
            .await
            .map_err(|e| format!("read Online Backup image failed: {e}"))?;
        if sqlite_image.len() as u64 != external_snapshot.evidence.sqlite_bytes {
            return Err(format!(
                "Online Backup size mismatch: read {} bytes, evidence {}",
                sqlite_image.len(),
                external_snapshot.evidence.sqlite_bytes
            ));
        }
        let wire = SnapshotWire {
            meta: meta.clone(),
            evidence: external_snapshot.evidence,
            sqlite_image,
        };
        let bytes = encode_snapshot_wire(&wire)?;
        Ok((meta, bytes))
    }

    /// Gracefully close the SQLite writer and read pool.
    pub async fn shutdown(self) -> Result<(), ExternalError> {
        self.engine.shutdown().await
    }

    async fn apply_normal_command(
        &mut self,
        sequence: CommitSequence,
        coordinate_base: (u64, u64, u64),
        log_id: LogIdOf<TypeConfig>,
        cmd: DbCommand,
    ) -> Result<DbResponse, io::Error> {
        let digest = Sha256Digest::of(canonical_command_bytes(&cmd));
        let coordinate = DbCoordinate {
            term: coordinate_base.0,
            node_id: coordinate_base.1,
            index: coordinate_base.2,
            membership_bytes: DbCoordinate::encode_membership(&self.last_membership),
        };
        let commit = ExternalCommit::new(sequence, coordinate, digest, 1, 1);
        match self.engine.apply_committed(commit, SqlOperation::new(cmd)).await {
            Ok(outcome) => match outcome {
                ApplyOutcome::Applied(resp) | ApplyOutcome::Recovered(resp) => Ok(resp),
                _ => Err(io::Error::other("unknown ApplyOutcome variant")),
            },
            Err(hiqlite::external_state_machine::ExternalApplyError::Operation(
                OperationFailure::Deterministic(msg),
            )) => {
                // SQLite transaction already rolled back by ExternalSqlite; advance checkpoint
                // deterministically on every replica so `last_applied` reaches this log entry.
                let advance_digest = Sha256Digest::of(rejection_advance_digest(
                    sequence,
                    coordinate_base,
                    &msg,
                ));
                let advance_commit = ExternalCommit::new(
                    sequence,
                    coordinate_from_parts(&log_id, &self.last_membership),
                    advance_digest,
                    1,
                    1,
                );
                self.engine
                    .advance_committed(advance_commit)
                    .await
                    .map_err(|e| io::Error::other(format!("advance after rejection failed: {e}")))?;
                Ok(DbResponse::Rejected { message: msg })
            }
            Err(hiqlite::external_state_machine::ExternalApplyError::Operation(
                OperationFailure::Infrastructure(msg),
            )) => Err(io::Error::other(format!("infrastructure SQL failure: {msg}"))),
            Err(hiqlite::external_state_machine::ExternalApplyError::Engine(e)) => {
                Err(io::Error::other(format!("ExternalSqlite engine error: {e}")))
            }
        }
    }
}

fn coordinate_from_parts(
    log_id: &LogIdOf<TypeConfig>,
    membership: &StoredMembershipOf<TypeConfig>,
) -> DbCoordinate {
    DbCoordinate {
        term: log_id.leader_id.term,
        node_id: log_id.leader_id.node_id,
        index: log_id.index,
        membership_bytes: DbCoordinate::encode_membership(membership),
    }
}

fn rejection_advance_digest(
    sequence: CommitSequence,
    coordinate: (u64, u64, u64),
    message: &str,
) -> Vec<u8> {
    let mut v = b"aisle-rejected-advance-v1\0".to_vec();
    v.extend_from_slice(&sequence.0.to_le_bytes());
    v.extend_from_slice(&coordinate.0.to_le_bytes());
    v.extend_from_slice(&coordinate.1.to_le_bytes());
    v.extend_from_slice(&coordinate.2.to_le_bytes());
    v.extend_from_slice(message.as_bytes());
    v
}

impl RaftStateMachine<TypeConfig> for AisleStateMachine {
    type SnapshotData = SnapshotData;
    type SnapshotBuilder = AisleSnapshotBuilder;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogIdOf<TypeConfig>>, StoredMembershipOf<TypeConfig>), io::Error> {
        Ok((self.last_log_id.clone(), self.last_membership.clone()))
    }

    async fn apply<Strm>(&mut self, entries: Strm) -> Result<(), io::Error>
    where
        Strm: futures_util::Stream<Item = Result<EntryResponder<TypeConfig>, io::Error>>
            + Unpin
            + OptionalSend,
    {
        let mut entries = Box::pin(entries);
        while let Some(item) = entries.next().await {
            let (entry, responder) = item?;
            let log_id = entry.log_id();
            let sequence = self.next_seq;
            let coordinate_base = (log_id.leader_id.term, log_id.leader_id.node_id, log_id.index);

            let response = match entry.payload.clone() {
                EntryPayload::Normal(cmd) => {
                    self.apply_normal_command(sequence, coordinate_base, log_id.clone(), cmd)
                        .await?
                }
                EntryPayload::Blank => {
                    let digest = Sha256Digest::of(b"aisle-blank-v1");
                    let commit = ExternalCommit::new(
                        sequence,
                        coordinate_from_parts(&log_id, &self.last_membership),
                        digest,
                        1,
                        1,
                    );
                    self.engine
                        .advance_committed(commit)
                        .await
                        .map_err(|e| io::Error::other(format!("advance blank failed: {e}")))?;
                    DbResponse::Empty
                }
                EntryPayload::Membership(membership) => {
                    let stored = StoredMembershipOf::<TypeConfig>::new(
                        Some(log_id.clone()),
                        membership,
                    );
                    let digest = Sha256Digest::of(&stored.membership_bytes_check());
                    let commit = ExternalCommit::new(
                        sequence,
                        coordinate_from_parts(&log_id, &stored),
                        digest,
                        1,
                        1,
                    );
                    self.engine
                        .advance_committed(commit)
                        .await
                        .map_err(|e| io::Error::other(format!("advance membership failed: {e}")))?;
                    self.last_membership = stored;
                    DbResponse::Empty
                }
            };

            self.next_seq = CommitSequence(sequence.0 + 1);
            self.last_log_id = Some(log_id);
            if let Some(responder) = responder {
                responder.send(response);
            }
        }
        Ok(())
    }

    async fn try_create_snapshot_builder(&mut self, _force: bool) -> Option<AisleSnapshotBuilder> {
        if self.last_log_id.is_none() {
            return Some(AisleSnapshotBuilder::deferred());
        }
        match self.build_snapshot_now().await {
            Ok((meta, bytes)) => {
                let _ = self.persist_current_snapshot(&bytes).await;
                Some(AisleSnapshotBuilder::ready(meta, bytes))
            }
            Err(e) => Some(AisleSnapshotBuilder::failed(e)),
        }
    }

    #[allow(deprecated)]
    async fn get_snapshot_builder(&mut self) -> AisleSnapshotBuilder {
        match self.build_snapshot_now().await {
            Ok((meta, bytes)) => {
                let _ = self.persist_current_snapshot(&bytes).await;
                AisleSnapshotBuilder::ready(meta, bytes)
            }
            Err(e) => AisleSnapshotBuilder::failed(e),
        }
    }

    async fn install_snapshot(
        &mut self,
        meta: &SnapshotMetaOf<TypeConfig>,
        snapshot: Self::SnapshotData,
    ) -> Result<(), io::Error> {
        let bytes = snapshot.into_inner();
        let wire = decode_snapshot_wire(&bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        // Never install a snapshot older than our current durable checkpoint.
        if let (Some(existing), Some(incoming)) = (&self.last_log_id, &wire.meta.last_log_id) {
            if incoming < existing {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "stale snapshot: last_log_id index {} < applied {}",
                        incoming.index, existing.index
                    ),
                ));
            }
        }
        if let Some(m) = meta.last_log_id.as_ref() {
            if wire.meta.last_log_id.as_ref() != Some(m) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "snapshot meta last_log_id does not match manifest",
                ));
            }
        }

        // Write the Online Backup image to a private staging file for validation and install.
        let staging_dir = self.data_dir.join("snapshot_staging");
        tokio::fs::create_dir_all(&staging_dir).await?;
        let staging_path = staging_dir.join(format!("incoming-{}.sqlite", uuid::Uuid::now_v7()));
        {
            use tokio::io::AsyncWriteExt;
            let file = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&staging_path)
                .await?;
            let mut file = file;
            file.write_all(&wire.sqlite_image).await?;
            file.sync_all().await?;
            file.flush().await?;
            drop(file);
        }

        let external = ExternalSnapshot::new(wire.evidence.clone(), &staging_path);
        let validate_res = Engine::validate_snapshot(&external).await;
        if let Err(e) = validate_res {
            let _ = tokio::fs::remove_file(&staging_path).await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("snapshot validation failed: {e}"),
            ));
        }

        let install_res = self.engine.install_snapshot(external).await;
        let _ = tokio::fs::remove_file(&staging_path).await;
        if let Err(e) = install_res {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("snapshot install failed: {e}"),
            ));
        }

        self.persist_current_snapshot(&bytes).await?;
        self.last_log_id = meta.last_log_id.clone();
        self.last_membership = meta.last_membership.clone();
        let last_applied_seq = wire
            .evidence
            .checkpoint
            .as_ref()
            .map(|cp| cp.commit.sequence.0.saturating_add(1))
            .unwrap_or(INITIAL_SEQUENCE);
        self.next_seq = CommitSequence(last_applied_seq);
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<SnapshotOf<TypeConfig, Self::SnapshotData>>, io::Error> {
        let path = self.snapshot_file_path();
        if !tokio::fs::try_exists(&path).await? {
            return Ok(None);
        }
        let bytes = tokio::fs::read(&path).await?;
        let wire = decode_snapshot_wire(&bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(Some(SnapshotOf::<TypeConfig, Self::SnapshotData> {
            meta: wire.meta,
            snapshot: Cursor::new(bytes),
        }))
    }
}

/// Prebuilt snapshot builder. Building happens on the state machine worker inside
/// `try_create_snapshot_builder`, which captures an exact frontier through
/// `ExternalSqlite::build_snapshot()`; the builder handle is `'static` and movable into
/// openraft's spawned build task without borrowing the live engine.
pub struct AisleSnapshotBuilder {
    outcome: Result<(AisleSnapshotMeta, Vec<u8>), String>,
    deferred: bool,
}

impl fmt::Debug for AisleSnapshotBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AisleSnapshotBuilder")
            .field("deferred", &self.deferred)
            .finish_non_exhaustive()
    }
}

impl AisleSnapshotBuilder {
    fn ready(meta: AisleSnapshotMeta, bytes: Vec<u8>) -> Self {
        Self { outcome: Ok((meta, bytes)), deferred: false }
    }

    fn failed(msg: String) -> Self {
        Self { outcome: Err(msg), deferred: false }
    }

    fn deferred() -> Self {
        Self {
            outcome: Err("no entries applied yet".to_string()),
            deferred: true,
        }
    }
}

impl RaftSnapshotBuilder<TypeConfig> for AisleSnapshotBuilder {
    type SnapshotData = SnapshotData;

    async fn build_snapshot(
        &mut self,
    ) -> Result<SnapshotOf<TypeConfig, Self::SnapshotData>, io::Error> {
        match &self.outcome {
            Ok((meta, bytes)) => Ok(SnapshotOf::<TypeConfig, Self::SnapshotData> {
                meta: meta.clone(),
                snapshot: Cursor::new(bytes.clone()),
            }),
            Err(msg) if self.deferred => Err(io::Error::new(io::ErrorKind::WouldBlock, msg.clone())),
            Err(msg) => Err(io::Error::other(msg.clone())),
        }
    }
}

/// Internal helper to hash a membership value deterministically.
trait MembershipDigest {
    fn membership_bytes_check(&self) -> Vec<u8>;
}

impl MembershipDigest for StoredMembershipOf<TypeConfig> {
    fn membership_bytes_check(&self) -> Vec<u8> {
        DbCoordinate::encode_membership(self)
    }
}
