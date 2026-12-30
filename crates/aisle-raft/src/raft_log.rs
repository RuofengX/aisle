//! `RaftLogStorage` for aisle backed by `hiqlite-wal` 0.17's real `LogStore`.
//!
//! No custom WAL format: `hiqlite-wal` owns the mmap WAL, CRC, flush/fsync and crash
//! recovery. This module only delegates openraft's `RaftLogStorage`/`RaftLogReader` traits to
//! it and exposes a clean shutdown so a node can be reopened on the same directory.

use std::fmt::Debug;
use std::ops::RangeBounds;

use hiqlite_wal::{LogStore, LogSync, ShutdownHandle};
use openraft::storage::{IOFlushed, LogState, RaftLogReader, RaftLogStorage};
use openraft::type_config::alias::{EntryOf, LogIdOf, VoteOf};
use openraft::{OptionalSend};

use crate::config::TypeConfig;

/// Default WAL file size: 64 MiB, matching hiqlite's own default order of magnitude.
pub const DEFAULT_WAL_SIZE: u32 = 64 * 1024 * 1024;

/// The real `hiqlite-wal` log store for [`TypeConfig`].
pub type RawLogStore = LogStore<TypeConfig>;

/// The reader handle returned by [`AisleLogStore::get_log_reader`].
pub type AisleLogReader = hiqlite_wal::LogStoreReader<TypeConfig>;

/// Openraft `RaftLogStorage` wrapping `hiqlite-wal`'s mmap `LogStore`.
///
/// `NodeId` must be `u64` for `hiqlite-wal` (enforced by [`TypeConfig`]).
///
/// All mutating methods serialize through `&mut self` (openraft guarantees a single writer), and
/// the underlying `LogStore` owns its dedicated WAL writer thread, so we never write concurrently
/// to the same WAL.
pub struct AisleLogStore {
    inner: RawLogStore,
    shutdown: ShutdownHandle,
    base_path: String,
}

impl std::fmt::Debug for AisleLogStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AisleLogStore")
            .field("base_path", &self.base_path)
            .finish_non_exhaustive()
    }
}

impl AisleLogStore {
    /// Open (or reopen) the WAL under `base_path`.
    ///
    /// The directory is created if needed. `sync` selects flush policy (`LogSync::Immediate` for
    /// durable fsync on every append; interval/async are explicit opt-ins).
    pub async fn open(
        base_path: impl Into<String>,
        sync: LogSync,
        wal_size: u32,
    ) -> Result<Self, std::io::Error> {
        let base_path = base_path.into();
        let inner = LogStore::<TypeConfig>::start(base_path.clone(), sync, wal_size)
            .await
            .map_err(|e| std::io::Error::other(format!("hiqlite-wal start failed: {e}")))?;
        let shutdown = inner.shutdown_handle();
        Ok(Self { inner, shutdown, base_path })
    }

    /// Open with `LogSync::Immediate` and [`DEFAULT_WAL_SIZE`].
    pub async fn open_durable(base_path: impl Into<String>) -> Result<Self, std::io::Error> {
        Self::open(base_path, LogSync::Immediate, DEFAULT_WAL_SIZE).await
    }

    pub fn base_path(&self) -> &str {
        &self.base_path
    }

    /// Flush and close the WAL writer/readers so the directory can be reopened cleanly.
    ///
    /// Clones of the shutdown handle share the result, so calling this more than once is safe.
    pub async fn stop(&self) -> Result<(), std::io::Error> {
        self.shutdown
            .shutdown()
            .await
            .map_err(|e| std::io::Error::other(format!("WAL shutdown failed: {e}")))
    }

    /// Access the raw `hiqlite-wal` store (used by tests and diagnostics).
    pub fn raw_mut(&mut self) -> &mut RawLogStore {
        &mut self.inner
    }

    pub fn raw(&self) -> &RawLogStore {
        &self.inner
    }

    /// Get a clonable handle to await clean WAL writer shutdown.
    pub fn shutdown_handle(&self) -> hiqlite_wal::ShutdownHandle {
        self.shutdown.clone()
    }
}

impl RaftLogReader<TypeConfig> for AisleLogStore {
    async fn try_get_log_entries<RB>(
        &mut self,
        range: RB,
    ) -> Result<Vec<EntryOf<TypeConfig>>, std::io::Error>
    where
        RB: RangeBounds<u64> + Clone + Debug + OptionalSend,
    {
        RaftLogReader::<TypeConfig>::try_get_log_entries(&mut self.inner, range).await
    }

    async fn read_vote(&mut self) -> Result<Option<VoteOf<TypeConfig>>, std::io::Error> {
        RaftLogReader::<TypeConfig>::read_vote(&mut self.inner).await
    }
}

impl RaftLogStorage<TypeConfig> for AisleLogStore {
    type LogReader = AisleLogReader;

    async fn get_log_state(&mut self) -> Result<LogState<TypeConfig>, std::io::Error> {
        RaftLogStorage::<TypeConfig>::get_log_state(&mut self.inner).await
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        RaftLogStorage::<TypeConfig>::get_log_reader(&mut self.inner).await
    }

    async fn save_vote(&mut self, vote: &VoteOf<TypeConfig>) -> Result<(), std::io::Error> {
        RaftLogStorage::<TypeConfig>::save_vote(&mut self.inner, vote).await
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogIdOf<TypeConfig>>,
    ) -> Result<(), std::io::Error> {
        RaftLogStorage::<TypeConfig>::save_committed(&mut self.inner, committed).await
    }

    async fn read_committed(&mut self) -> Result<Option<LogIdOf<TypeConfig>>, std::io::Error> {
        RaftLogStorage::<TypeConfig>::read_committed(&mut self.inner).await
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: IOFlushed<TypeConfig>,
    ) -> Result<(), std::io::Error>
    where
        I: IntoIterator<Item = EntryOf<TypeConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        RaftLogStorage::<TypeConfig>::append(&mut self.inner, entries, callback).await
    }

    async fn truncate_after(
        &mut self,
        last_log_id: Option<LogIdOf<TypeConfig>>,
    ) -> Result<(), std::io::Error> {
        RaftLogStorage::<TypeConfig>::truncate_after(&mut self.inner, last_log_id).await
    }

    async fn purge(&mut self, log_id: LogIdOf<TypeConfig>) -> Result<(), std::io::Error> {
        RaftLogStorage::<TypeConfig>::purge(&mut self.inner, log_id).await
    }
}

/// Build a `hiqlite-wal` `LogStore` directly for tests.
///
/// Exists so trait-level tests can verify persistence without going through openraft.
#[doc(hidden)]
pub async fn open_raw_log_store(
    base_path: impl Into<String>,
) -> Result<RawLogStore, std::io::Error> {
    LogStore::<TypeConfig>::start(base_path.into(), LogSync::Immediate, DEFAULT_WAL_SIZE)
        .await
        .map_err(|e| std::io::Error::other(format!("hiqlite-wal start failed: {e}")))
}
