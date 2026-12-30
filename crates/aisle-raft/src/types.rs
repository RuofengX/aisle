//! Domain types carried in Raft log entries and returned to db clients.

use std::fmt;

use serde::{Deserialize, Serialize};

/// A SQL bind parameter that survives Raft WAL serialization.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SqlValue {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl SqlValue {
    pub fn text(s: impl Into<String>) -> Self {
        Self::Text(s.into())
    }
    pub fn integer(v: i64) -> Self {
        Self::Integer(v)
    }
}

impl fmt::Display for SqlValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SqlValue::Null => write!(f, "NULL"),
            SqlValue::Integer(v) => write!(f, "{v}"),
            SqlValue::Real(v) => write!(f, "{v}"),
            SqlValue::Text(s) => write!(f, "{s}"),
            SqlValue::Blob(b) => write!(f, "blob[{}]", b.len()),
        }
    }
}

/// One SQL statement with its bound parameters.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SqlOp {
    pub sql: String,
    pub params: Vec<SqlValue>,
}

impl fmt::Display for SqlOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} [{} params]", self.sql, self.params.len())
    }
}

/// Application command replicated through Raft.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DbCommand {
    /// A single parameterized write or DDL statement.
    Execute {
        /// UUIDv7 idempotency key. Re-submitting the same id returns the first response
        /// without executing again.
        request_id: String,
        sql: String,
        params: Vec<SqlValue>,
    },
    /// A transaction submitted as one atomic Raft entry. All statements execute in a single
    /// SQLite transaction; a deterministic failure rolls the whole transaction back.
    Transaction {
        request_id: String,
        ops: Vec<SqlOp>,
    },
}

impl fmt::Display for DbCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DbCommand::Execute { request_id, sql, params } => {
                write!(f, "Execute({request_id}) {sql} [{} params]", params.len())
            }
            DbCommand::Transaction { request_id, ops } => {
                write!(f, "Transaction({request_id}) {} ops", ops.len())
            }
        }
    }
}

/// A result row set.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DbRows {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<SqlValue>>,
}

impl fmt::Display for DbRows {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DbRows({} cols, {} rows)", self.columns.len(), self.rows.len())
    }
}

/// Response produced by applying a `DbCommand`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DbResponse {
    /// Blank / membership entries have no application response.
    Empty,
    /// Statement(s) committed; `affected` is the number of changed rows.
    Executed { affected: u64 },
    /// Query result rows (used by transactional query forwarding / local reads).
    Rows(DbRows),
    /// Deterministic business rejection (SQL error, constraint, rejected transaction).
    Rejected { message: String },
}

impl fmt::Display for DbResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DbResponse::Empty => write!(f, "Empty"),
            DbResponse::Executed { affected } => write!(f, "Executed(affected={affected})"),
            DbResponse::Rows(rows) => write!(f, "{rows}"),
            DbResponse::Rejected { message } => write!(f, "Rejected({message})"),
        }
    }
}

/// Node metadata stored in Raft membership. The EndpointId public key bytes are the stable
/// identity used for HRW placement and peer authentication; the address is transport-specific
/// and may change without touching placement.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RaftNode {
    /// Ed25519 public key bytes of the iroh EndpointId (32 bytes).
    pub endpoint_pubkey: [u8; 32],
    /// Transport address (e.g. `local:127.0.0.1:7001` in tests, an iroh EndpointTicket in prod).
    pub addr: String,
}

impl RaftNode {
    pub fn new(endpoint_pubkey: [u8; 32], addr: impl Into<String>) -> Self {
        Self { endpoint_pubkey, addr: addr.into() }
    }
}

impl fmt::Display for RaftNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex: String = self.endpoint_pubkey[..8].iter().map(|b| format!("{b:02x}")).collect();
        write!(f, "RaftNode({hex}..@{})", self.addr)
    }
}
