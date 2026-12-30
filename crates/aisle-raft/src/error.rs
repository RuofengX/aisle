//! Error types for the aisle-raft host layer.

use openraft::errors::{ClientWriteError, Fatal, RaftError};
use thiserror::Error;

use crate::config::TypeConfig;

/// Hard-rule violation: a strong-consistency Raft group must have at least three voters.
/// Learners never count toward this threshold, whether they are passed in the initial voter
/// list or in the target set of a membership change.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("strong-consistency Raft group requires at least {required} voters, got {got} (learners do not count); configure at least {required} voters, preferably an odd number (3 or 5)")]
pub struct TooFewVoters {
    pub got: usize,
    pub required: usize,
}

impl TooFewVoters {
    pub const REQUIRED: usize = 3;

    pub fn new(got: usize) -> Self {
        Self { got, required: Self::REQUIRED }
    }
}

/// Failures surfaced by the aisle-raft host API.
#[derive(Debug, Error)]
#[error(transparent)]
pub enum RaftHostError {
    #[error(transparent)]
    TooFewVoters(#[from] TooFewVoters),
    #[error("raft API error: {0}")]
    Api(String),
    #[error("raft fatal: {0}")]
    Fatal(String),
    #[error("not the leader, forward to: {leader:?}")]
    NotLeader { leader: Option<u64> },
    #[error("write outcome unknown; log entry discarded on leader change, retry is safe only with the same request_id (forward to {leader:?})")]
    LogEntryDiscarded { leader: Option<u64> },
    #[error("quorum unavailable: {0}")]
    Unavailable(String),
    #[error("SQL rejected by deterministic precheck: {0}")]
    SqlRejected(String),
    #[error("SQL execution rejected inside transaction (rolled back to statement savepoint): {0}")]
    SqlExecution(String),
    #[error("invalid request: {0}")]
    Invalid(String),
    #[error("transaction not found or expired: {0}")]
    TxNotFound(u64),
    #[error("state machine error: {0}")]
    StateMachine(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("storage I/O error: {0}")]
    Io(String),
    #[error("network error: {0}")]
    Network(String),
    #[error("leader unavailable")]
    NoLeader,
}

impl RaftHostError {
    /// Convert any API-level Raft error into a host error without parsing display strings.
    pub fn from_raft_error<E: std::fmt::Display>(e: RaftError<TypeConfig, E>) -> Self {
        match e {
            RaftError::APIError(inner) => Self::Api(inner.to_string()),
            RaftError::Fatal(f) => Self::Fatal(f.to_string()),
        }
    }

    /// Classify a client write failure using the structured openraft error variants.
    pub fn from_client_write(e: RaftError<TypeConfig, ClientWriteError<TypeConfig>>) -> Self {
        match e {
            RaftError::Fatal(f) => Self::Fatal(f.to_string()),
            RaftError::APIError(ClientWriteError::ForwardToLeader(f)) => Self::NotLeader {
                leader: f.leader_id,
            },
            RaftError::APIError(ClientWriteError::LogEntryDiscarded(f)) => {
                Self::LogEntryDiscarded { leader: f.leader_id }
            }
            RaftError::APIError(other) => Self::Api(other.to_string()),
        }
    }

    pub fn from_fatal(e: Fatal<TypeConfig>) -> Self {
        Self::Fatal(e.to_string())
    }

    pub fn from_storage<E: std::fmt::Display>(e: E) -> Self {
        Self::Storage(e.to_string())
    }
}
