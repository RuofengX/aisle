//! Standard `aisle.db.v1.DbService` gRPC server adapter backed by [`DbNode`].
//!
//! - `Execute` / `Query` delegate to `DbNode`, which handles deterministic SQL precheck,
//!   leader forwarding (including linearizable ReadIndex reads) and idempotent dedup.
//! - Transactions (`Begin` / `Commit` / `Rollback` and `tx_id`-scoped `Execute` / `Query`)
//!   bind `DbNode::begin_transaction` `TxHandle`s into opaque UUIDv7 external `tx_id` keys.
//!   Session handles are only usable on the node that created them (matching `DbNode` semantics).
//! - Sessions are bound to the SHA-256 hash of the caller's `authorization` metadata (or to the
//!   anonymous owner when absent). A different caller cannot execute, commit, or roll back a
//!   transaction it does not own (`PermissionDenied`), and unknown or expired `tx_id` values
//!   return `NotFound`.
//! - Expired sessions are swept lazily on every RPC; dropping `DbGrpcService` drops all
//!   remaining `TxHandle`s, which roll back their buffered statements without touching Raft.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use aisle_proto::db::v1::db_service_server::{DbService, DbServiceServer};
use aisle_proto::db::v1::{
    BeginRequest, BeginResponse, CommitRequest, CommitResponse, DbValue, ExecuteRequest,
    ExecuteResponse, NullValue, QueryConsistency, QueryRequest, QueryResponse, QueryRow,
    RollbackRequest, RollbackResponse, db_value,
};
use openraft::async_runtime::watch::WatchReceiver;
use sha2::{Digest, Sha256};
use tonic::{Request, Response, Status};

use crate::api::{Consistency, ExecuteRequest as HostExecuteRequest, QueryRequest as HostQueryRequest};
use crate::db::{AisleNode, DbNode, TxHandle};
use crate::error::RaftHostError;
use crate::types::{DbResponse, DbRows, SqlValue};

#[derive(Debug)]
struct SessionEntry {
    handle: TxHandle,
    owner: Option<String>,
    last_active: Instant,
    timeout: Duration,
}

/// tonic `DbService` implementation wrapping a shared [`DbNode`].
#[derive(Debug)]
pub struct DbGrpcService {
    db: DbNode,
    sessions: tokio::sync::Mutex<HashMap<String, SessionEntry>>,
    session_timeout: Duration,
}

impl DbGrpcService {
    /// Create a service around `db` (cheap clone of the node's shared `DbNode` handle).
    pub fn new(db: DbNode) -> Self {
        let session_timeout = Duration::from_secs(30);
        Self {
            db,
            sessions: tokio::sync::Mutex::new(HashMap::new()),
            session_timeout,
        }
    }

    /// Convenience constructor borrowing the `DbNode` handle of a running [`AisleNode`].
    pub fn from_aisle_node(node: &AisleNode) -> Self {
        Self::new(node.db.clone())
    }

    /// Override the idle session timeout enforced by this gRPC adapter (underlying
    /// `DbNode` session timeout / leader-term binding still applies independently).
    pub fn with_session_timeout(mut self, timeout: Duration) -> Self {
        self.session_timeout = timeout;
        self
    }

    /// Wrap into a ready-to-serve tonic `DbServiceServer`.
    pub fn into_server(self) -> DbServiceServer<Self> {
        DbServiceServer::new(self)
    }

    /// Number of currently tracked (non-expired, lazily swept on RPCs) sessions.
    pub async fn open_session_count(&self) -> usize {
        self.lock_sessions().await.len()
    }

    async fn lock_sessions(
        &self,
    ) -> tokio::sync::MutexGuard<'_, HashMap<String, SessionEntry>> {
        let mut guard = self.sessions.lock().await;
        guard.retain(|_, entry| entry.last_active.elapsed() <= entry.timeout);
        guard
    }

    fn check_owner(entry: &SessionEntry, owner: &Option<String>) -> Result<(), Status> {
        if &entry.owner != owner {
            return Err(Status::permission_denied(
                "transaction session belongs to a different caller",
            ));
        }
        Ok(())
    }

    fn leader_hint_text(&self, leader_id: Option<u64>) -> String {
        let rx = self.db.raft().metrics();
        let m = WatchReceiver::borrow_watched(&rx);
        let effective_id = leader_id.or(m.current_leader);
        match effective_id {
            Some(id) => {
                let addr = m
                    .membership_config
                    .membership()
                    .get_node(&id)
                    .map(|n| n.addr.as_str())
                    .unwrap_or("unknown-addr");
                format!("leader node_id={id} addr={addr}")
            }
            None => "leader unknown (no leader elected or quorum lost)".to_string(),
        }
    }

    fn map_error(&self, err: RaftHostError) -> Status {
        match err {
            RaftHostError::NotLeader { leader } => Status::unavailable(format!(
                "not leader; {}",
                self.leader_hint_text(leader)
            )),
            RaftHostError::NoLeader => Status::unavailable(self.leader_hint_text(None)),
            RaftHostError::LogEntryDiscarded { leader } => Status::unavailable(format!(
                "write outcome unknown during leader change; safe to retry with same request_id; {}",
                self.leader_hint_text(leader)
            )),
            RaftHostError::Unavailable(m) => {
                Status::unavailable(format!("{m}; {}", self.leader_hint_text(None)))
            }
            RaftHostError::SqlRejected(m) => Status::invalid_argument(m),
            RaftHostError::SqlExecution(m) => Status::failed_precondition(m),
            RaftHostError::Invalid(m) => Status::invalid_argument(m),
            RaftHostError::TooFewVoters(t) => Status::invalid_argument(t.to_string()),
            RaftHostError::TxNotFound(id) => {
                Status::not_found(format!("transaction session not found or expired: {id}"))
            }
            RaftHostError::Network(m) => Status::unavailable(format!("network error: {m}")),
            other => Status::internal(other.to_string()),
        }
    }
}

impl Drop for DbGrpcService {
    fn drop(&mut self) {
        // Dropping each TxHandle removes its buffered session from DbNode without committing.
        self.sessions.get_mut().clear();
    }
}

/// Convert a wire `DbValue` into the Raft domain `SqlValue`.
/// `None` oneof (unset value) is rejected with `InvalidArgument`.
pub fn proto_value_to_sql(value: DbValue) -> Result<SqlValue, Status> {
    match value.value {
        Some(db_value::Value::NullValue(_)) => Ok(SqlValue::Null),
        Some(db_value::Value::IntValue(v)) => Ok(SqlValue::Integer(v)),
        Some(db_value::Value::RealValue(v)) => Ok(SqlValue::Real(v)),
        Some(db_value::Value::TextValue(v)) => Ok(SqlValue::Text(v)),
        Some(db_value::Value::BlobValue(v)) => Ok(SqlValue::Blob(v)),
        None => Err(Status::invalid_argument(
            "DbValue must have a non-empty value oneof (null/int/real/text/blob)",
        )),
    }
}

/// Convert a domain `SqlValue` into the wire `DbValue`.
pub fn sql_to_proto_value(value: &SqlValue) -> DbValue {
    let value = match value {
        SqlValue::Null => db_value::Value::NullValue(NullValue {}),
        SqlValue::Integer(v) => db_value::Value::IntValue(*v),
        SqlValue::Real(v) => db_value::Value::RealValue(*v),
        SqlValue::Text(v) => db_value::Value::TextValue(v.clone()),
        SqlValue::Blob(v) => db_value::Value::BlobValue(v.clone()),
    };
    DbValue { value: Some(value) }
}

fn params_from_proto(values: Vec<DbValue>) -> Result<Vec<SqlValue>, Status> {
    values.into_iter().map(proto_value_to_sql).collect()
}

fn query_response_from_rows(rows: DbRows) -> QueryResponse {
    QueryResponse {
        columns: rows.columns,
        rows: rows
            .rows
            .into_iter()
            .map(|r| QueryRow {
                values: r.iter().map(sql_to_proto_value).collect(),
            })
            .collect(),
    }
}

/// Validate and canonicalize `request_id` for `DbNode`.
///
/// - Empty `request_id` is assigned a fresh server-generated UUIDv7.
/// - Strict UUIDv7 is accepted and passed through unchanged.
/// - `aisle-sdk` `DbClient` currently emits `"{uuidv7}-{seq}"` (UUIDv7 plus a monotonic numeric
///   suffix); for that exact shape we validate the UUIDv7 prefix and pass the canonical UUIDv7
///   to `DbNode` (unique per logical request and identical across SDK retries).
/// - Anything else (UUIDv4, malformed text, etc.) is rejected with `InvalidArgument`.
fn canonical_request_id(raw: &str) -> Result<String, Status> {
    if raw.is_empty() {
        return Ok(uuid::Uuid::now_v7().to_string());
    }
    if let Ok(u) = uuid::Uuid::parse_str(raw) {
        if u.get_version_num() == 7 {
            return Ok(u.to_string());
        }
        return Err(Status::invalid_argument(format!(
            "request_id must be UUIDv7, got version {}",
            u.get_version_num()
        )));
    }
    if let Some((prefix, suffix)) = raw.rsplit_once('-') {
        if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(u) = uuid::Uuid::parse_str(prefix) {
                if u.get_version_num() == 7 {
                    return Ok(u.to_string());
                }
            }
        }
    }
    Err(Status::invalid_argument(
        "request_id must be a UUIDv7 string (or empty for server-assigned UUIDv7)",
    ))
}

fn session_owner(metadata: &tonic::metadata::MetadataMap) -> Option<String> {
    metadata.get("authorization").and_then(|v| v.to_str().ok()).map(|token| {
        let digest = Sha256::digest(token.as_bytes());
        let mut hex = String::with_capacity(digest.len() * 2);
        for b in digest {
            hex.push_str(&format!("{b:02x}"));
        }
        hex
    })
}

fn consistency_from_i32(raw: i32) -> Result<Consistency, Status> {
    match QueryConsistency::try_from(raw) {
        Ok(QueryConsistency::Unspecified | QueryConsistency::Linearizable) => {
            Ok(Consistency::Linearizable)
        }
        Ok(QueryConsistency::LocalSnapshot) => Ok(Consistency::LocalSnapshot),
        Err(_) => Err(Status::invalid_argument(format!(
            "invalid QueryConsistency value: {raw}"
        ))),
    }
}

fn map_db_response_for_execute(resp: DbResponse, tx_id: String) -> Result<ExecuteResponse, Status> {
    match resp {
        DbResponse::Executed { affected } => Ok(ExecuteResponse {
            rows_affected: affected,
            tx_id,
        }),
        DbResponse::Rejected { message } => Err(Status::failed_precondition(message)),
        DbResponse::Rows(_) => Err(Status::invalid_argument(
            "statement produced query rows; use Query for SELECT statements",
        )),
        DbResponse::Empty => Err(Status::internal("unexpected empty response to Execute")),
    }
}

#[tonic::async_trait]
impl DbService for DbGrpcService {
    async fn execute(
        &self,
        request: Request<ExecuteRequest>,
    ) -> Result<Response<ExecuteResponse>, Status> {
        let owner = session_owner(request.metadata());
        let req = request.into_inner();
        if req.sql.trim().is_empty() {
            return Err(Status::invalid_argument("sql must not be empty"));
        }
        let params = params_from_proto(req.params)?;

        if !req.tx_id.is_empty() {
            let tx_id = req.tx_id.clone();
            let exec_res = {
                let mut guard = self.lock_sessions().await;
                let entry = match guard.get_mut(&tx_id) {
                    Some(e) => e,
                    None => {
                        return Err(Status::not_found(
                            "transaction session not found or expired",
                        ));
                    }
                };
                Self::check_owner(entry, &owner)?;
                entry.last_active = Instant::now();
                entry.handle.execute(&req.sql, params).await
            };
            return match exec_res {
                Ok(_) => Ok(Response::new(ExecuteResponse {
                    rows_affected: 0,
                    tx_id,
                })),
                Err(RaftHostError::TxNotFound(id)) => {
                    self.sessions.lock().await.remove(&tx_id);
                    Err(Status::not_found(format!(
                        "transaction session not found or expired: {id}"
                    )))
                }
                Err(e) => Err(self.map_error(e)),
            };
        }

        let request_id = canonical_request_id(&req.request_id)?;
        match self
            .db
            .execute(HostExecuteRequest::new(req.sql, params, request_id))
            .await
        {
            Ok(resp) => map_db_response_for_execute(resp, String::new())
                .map(Response::new),
            Err(e) => Err(self.map_error(e)),
        }
    }

    async fn query(&self, request: Request<QueryRequest>) -> Result<Response<QueryResponse>, Status> {
        let owner = session_owner(request.metadata());
        let req = request.into_inner();
        if req.sql.trim().is_empty() {
            return Err(Status::invalid_argument("sql must not be empty"));
        }
        let params = params_from_proto(req.params)?;
        let consistency = consistency_from_i32(req.consistency)?;

        if !req.tx_id.is_empty() {
            let tx_id = req.tx_id;
            let q_res = {
                let mut guard = self.lock_sessions().await;
                let entry = match guard.get_mut(&tx_id) {
                    Some(e) => e,
                    None => {
                        return Err(Status::not_found(
                            "transaction session not found or expired",
                        ));
                    }
                };
                Self::check_owner(entry, &owner)?;
                entry.last_active = Instant::now();
                entry.handle.query(&req.sql, params).await
            };
            return match q_res {
                Ok(rows) => Ok(Response::new(query_response_from_rows(rows))),
                Err(RaftHostError::TxNotFound(id)) => {
                    self.sessions.lock().await.remove(&tx_id);
                    Err(Status::not_found(format!(
                        "transaction session not found or expired: {id}"
                    )))
                }
                Err(e) => Err(self.map_error(e)),
            };
        }

        match self
            .db
            .query(HostQueryRequest { sql: req.sql, params, consistency })
            .await
        {
            Ok(rows) => Ok(Response::new(query_response_from_rows(rows))),
            Err(e) => Err(self.map_error(e)),
        }
    }

    async fn begin(&self, request: Request<BeginRequest>) -> Result<Response<BeginResponse>, Status> {
        let owner = session_owner(request.metadata());
        let req = request.into_inner();
        // Validate optional consistency value (Begin uses strong semantics on leader).
        consistency_from_i32(req.consistency)?;

        let handle = self.db.begin_transaction().await.map_err(|e| self.map_error(e))?;
        let tx_id = uuid::Uuid::now_v7().to_string();
        {
            let mut guard = self.lock_sessions().await;
            guard.insert(
                tx_id.clone(),
                SessionEntry {
                    handle,
                    owner,
                    last_active: Instant::now(),
                    timeout: self.session_timeout,
                },
            );
        }
        Ok(Response::new(BeginResponse { tx_id }))
    }

    async fn commit(&self, request: Request<CommitRequest>) -> Result<Response<CommitResponse>, Status> {
        let owner = session_owner(request.metadata());
        let tx_id = request.into_inner().tx_id;
        if tx_id.is_empty() {
            return Err(Status::invalid_argument("tx_id must not be empty"));
        }
        // Atomically remove on commit so concurrent/double commit can never commit twice.
        // Owner check happens BEFORE removal so an attacker cannot destroy someone else's tx.
        let entry = {
            let mut guard = self.lock_sessions().await;
            match guard.get(&tx_id) {
                Some(e) => Self::check_owner(e, &owner)?,
                None => return Err(Status::not_found("transaction session not found or already completed")),
            }
            guard.remove(&tx_id).expect("entry checked above")
        };

        match entry.handle.commit().await {
            Ok(DbResponse::Executed { .. }) => Ok(Response::new(CommitResponse {})),
            Ok(DbResponse::Rejected { message }) => Err(Status::failed_precondition(message)),
            Ok(other) => Err(Status::internal(format!(
                "unexpected transaction commit response: {other}"
            ))),
            Err(e) => Err(self.map_error(e)),
        }
    }

    async fn rollback(
        &self,
        request: Request<RollbackRequest>,
    ) -> Result<Response<RollbackResponse>, Status> {
        let owner = session_owner(request.metadata());
        let tx_id = request.into_inner().tx_id;
        if tx_id.is_empty() {
            return Err(Status::invalid_argument("tx_id must not be empty"));
        }
        let entry = {
            let mut guard = self.lock_sessions().await;
            match guard.get(&tx_id) {
                Some(e) => Self::check_owner(e, &owner)?,
                None => return Err(Status::not_found("transaction session not found or already completed")),
            }
            guard.remove(&tx_id).expect("entry checked above")
        };
        entry.handle.rollback().await.map_err(|e| self.map_error(e))?;
        Ok(Response::new(RollbackResponse {}))
    }
}
