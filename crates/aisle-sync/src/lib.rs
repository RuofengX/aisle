//! S3a `aisle-sync`：loro 文档持久化与 VersionVector 增量同步、`crdts::GSet` 吊销集收敛，
//! 以及跑在 `b"aisle/sync/1"` 上的标准 gRPC 双向流薄承载。
//!
//! 边界：不写自定义反熵编码（update/VersionVector 都是 loro 官方编码）、不做 Raft 共识。

pub mod proto {
    //! `sync.proto` 生成的标准 protobuf/gRPC 类型。
    include!(concat!(env!("OUT_DIR"), "/aisle.sync.v1.rs"));
}

pub mod bus;
pub mod driver;
pub mod protocol;
pub mod revocation;
pub mod store;

pub use bus::{StateBus, merge_authz_and_gset};
pub use driver::{PeerSyncHandle, sync_iroh_peer, start_periodic_sync};
pub use protocol::{GrpcSyncService, MembershipPeerPolicy, SyncEngine, SyncError, SyncProtocol, SyncStats, sync_with_server};
pub use revocation::RevocationGSet;
pub use store::LoroStore;

/// 固定同步 ALPN（与 `aisle-net` 保持一致）。
pub const SYNC_ALPN: &[u8] = b"aisle/sync/1";