//! Domain API data types, consistency levels and ShardMap metadata registry helpers.

use std::collections::BTreeSet;
use std::sync::Arc;

use tokio::sync::RwLock;

use crate::config::AisleMembership;
use crate::place::ensure_min_voters;
use crate::shard::{GroupPlacement, ShardMap, ShardMapError};
use crate::types::{DbResponse, DbRows, SqlValue};

/// Consistency level of a `Query` request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum Consistency {
    /// Default: must run `raft.ensure_linearizable(ReadPolicy::ReadIndex)` on the leader and
    /// then read from the applied state machine. Refused when a quorum is unavailable.
    #[default]
    Linearizable,
    /// Explicit weak read of this node's local SQLite snapshot without a quorum round trip.
    LocalSnapshot,
}

/// Parameterized `Execute` request.
#[derive(Debug, Clone)]
pub struct ExecuteRequest {
    pub sql: String,
    pub params: Vec<SqlValue>,
    /// UUIDv7 idempotency key. Empty string lets the leader assign a fresh UUIDv7; retries of
    /// the same logical write must reuse the original non-empty request_id.
    pub request_id: String,
}

impl ExecuteRequest {
    pub fn new(sql: impl Into<String>, params: Vec<SqlValue>, request_id: impl Into<String>) -> Self {
        Self { sql: sql.into(), params, request_id: request_id.into() }
    }
}

/// Parameterized `Query` request.
#[derive(Debug, Clone)]
pub struct QueryRequest {
    pub sql: String,
    pub params: Vec<SqlValue>,
    pub consistency: Consistency,
}

impl QueryRequest {
    pub fn linearizable(sql: impl Into<String>, params: Vec<SqlValue>) -> Self {
        Self { sql: sql.into(), params, consistency: Consistency::Linearizable }
    }

    pub fn local_snapshot(sql: impl Into<String>, params: Vec<SqlValue>) -> Self {
        Self { sql: sql.into(), params, consistency: Consistency::LocalSnapshot }
    }
}

/// Result of submitting one statement into an open transaction session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxExecResult {
    /// Statement passed precheck and was queued at `index` inside the session; it is applied
    /// atomically to SQLite on `commit`. Nothing has been written to the Raft log yet.
    Queued { index: usize },
}

/// Extract the voter id set of a Raft membership (learners never included).
pub fn voter_ids_of(membership: &AisleMembership) -> BTreeSet<u64> {
    membership.voter_ids().collect()
}

/// Check that a `Membership`'s voter count satisfies >= 3 (learners do not count).
pub fn check_membership_voters(membership: &AisleMembership) -> Result<(), crate::error::TooFewVoters> {
    ensure_min_voters(&voter_ids_of(membership))
}

/// Cached ShardMap metadata with invariant validation on every update.
///
/// Voter membership changes for a shard are NEVER derived by recomputing HRW here: callers
/// install a validated `ShardMap` whose voter sets came from the metadata control Raft group.
#[derive(Debug, Clone)]
pub struct ShardMapRegistry {
    inner: Arc<RwLock<Option<ShardMap>>>,
}

impl ShardMapRegistry {
    /// Create an empty registry (no ShardMap installed yet). Group lookups fail with
    /// `ShardMapError::EmptyShardMap` until `install` is called.
    pub fn empty() -> Self {
        Self { inner: Arc::new(RwLock::new(None)) }
    }

    pub fn with_initial(initial: ShardMap) -> Result<Self, ShardMapError> {
        initial.validate()?;
        Ok(Self { inner: Arc::new(RwLock::new(Some(initial))) })
    }

    /// Validate and install a new ShardMap snapshot (e.g. read from the metadata Raft group).
    /// Rejects any map with <3 voters, learner overlap, or incomplete slot coverage.
    pub async fn install(&self, map: ShardMap) -> Result<(), ShardMapError> {
        map.validate()?;
        *self.inner.write().await = Some(map);
        Ok(())
    }

    pub async fn snapshot(&self) -> Option<ShardMap> {
        self.inner.read().await.clone()
    }

    pub async fn group_for_key(&self, key: &[u8]) -> Result<GroupPlacement, ShardMapError> {
        let guard = self.inner.read().await;
        let map = guard.as_ref().ok_or(ShardMapError::EmptyShardMap)?;
        map.group_for_key(key).cloned()
    }

    pub async fn ensure_single_group(&self, keys: &[&[u8]]) -> Result<GroupPlacement, ShardMapError> {
        let guard = self.inner.read().await;
        let map = guard.as_ref().ok_or(ShardMapError::EmptyShardMap)?;
        map.ensure_single_group(keys).cloned()
    }
}

/// Helper to normalize a write response for transaction commit.
pub fn rows_of(resp: DbResponse) -> Result<DbRows, DbResponse> {
    match resp {
        DbResponse::Rows(r) => Ok(r),
        other => Err(other),
    }
}
