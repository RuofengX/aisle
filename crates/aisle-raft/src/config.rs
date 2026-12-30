//! Openraft `TypeConfig` for aisle's sharded Raft groups.
//!
//! `NodeId` is `u64` because `hiqlite-wal` requires it; the stable node identity
//! (`EndpointId` public key bytes) travels in [`crate::types::RaftNode`] inside the Raft
//! membership so HRW placement and peer authentication can check it.

use std::io::Cursor;

use openraft::type_config::alias::{
    EntryOf, LeaderIdOf, LogIdOf, MembershipOf, SnapshotMetaOf, SnapshotOf, StoredMembershipOf,
    VoteOf,
};

openraft::declare_raft_types!(
    /// aisle Raft type configuration.
    pub TypeConfig:
        D = crate::types::DbCommand,
        R = crate::types::DbResponse,
        NodeId = u64,
        Node = crate::types::RaftNode,
        Term = u64,
);

/// Snapshot payload carried by the network and state machine: the serialized snapshot manifest
/// plus the SQLite Online Backup image bytes.
pub type SnapshotData = Cursor<Vec<u8>>;

/// Aisle Raft handle for one physical shard group (backed by `AisleStateMachine`).
pub type AisleRaft = openraft::Raft<TypeConfig, crate::state_machine::AisleStateMachine>;

pub type AisleLogId = LogIdOf<TypeConfig>;
pub type AisleVote = VoteOf<TypeConfig>;
pub type AisleEntry = EntryOf<TypeConfig>;
pub type AisleMembership = MembershipOf<TypeConfig>;
pub type AisleLeaderId = LeaderIdOf<TypeConfig>;
pub type AisleStoredMembership = StoredMembershipOf<TypeConfig>;
pub type AisleSnapshotMeta = SnapshotMetaOf<TypeConfig>;
pub type AisleSnapshot = SnapshotOf<TypeConfig, SnapshotData>;
