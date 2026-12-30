//! aisle-raft: openraft 0.10.2 host, voters>=3 hard rule, hiqlite-wal log store,
//! hiqlite `ExternalSqlite` state machine glue, SQLite deterministic precheck,
//! ShardMap + jumphash logical slots, HRW initial placement and an abstract
//! Raft transport (factory/trait) with an in-process reliable local multi-node
//! implementation used by the integration tests.
//!
//! Modules cover shard mapping and HRW placement (`shard`, `place`, `hrw`), deterministic SQL
//! precheck (`sqlcheck`), openraft storage glue (`config`, `raft_log`, `state_machine`),
//! tonic gRPC `RaftNetworkV2` transport with peer authentication (`network`), and domain API
//! plus node host (`api`, `db`).

pub mod api;
pub mod config;
pub mod crc32;
pub mod db;
pub mod error;
pub mod grpc;
pub mod hrw;
pub mod iroh_net;
pub mod network;
pub mod place;
pub mod raft_log;
pub mod shard;
pub mod sqlcheck;
pub mod state_machine;
pub mod types;

pub use error::{RaftHostError, TooFewVoters};
pub use iroh_net::{
    IrohDuplexConnector, IrohNodeOptions, IrohRaftProtocol, IrohRaftNodeHandle, RaftIrohStream,
    RAFT_IROH_ALPN,
};
