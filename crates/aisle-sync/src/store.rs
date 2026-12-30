use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use loro::{ExportMode, LoroDoc, LoroValue, VersionVector};
use tokio::sync::broadcast;

use crate::protocol::SyncError;

pub(crate) const MAX_STORE_BYTES: usize = 64 * 1024 * 1024;

/// 一个节点一个持久化 Loro 文档：PeerID 落盘（0600），快照用官方 Loro Snapshot 原子落盘。
pub struct LoroStore {
    doc: LoroDoc,
    map_name: String,
    dir: PathBuf,
    peer_id: u64,
    gate: Mutex<()>,
    importing_remote: Arc<AtomicBool>,
    local_tx: broadcast::Sender<Vec<u8>>,
    _subscription: Mutex<Option<loro::Subscription>>,
}

impl std::fmt::Debug for LoroStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoroStore")
            .field("dir", &self.dir)
            .field("peer_id", &self.peer_id)
            .finish()
    }
}

impl LoroStore {
    pub fn open(dir: impl AsRef<Path>, map_name: &str) -> Result<Self, SyncError> {
        let dir = dir.as_ref().to_path_buf();
        create_private_dir(&dir)?;
        let peer_id = load_or_create_peer_id(&dir)?;

        let doc = LoroDoc::new();
        let snapshot_path = dir.join("state.loro");
        if snapshot_path.exists() {
            let meta = fs::metadata(&snapshot_path)?;
            if meta.len() as usize > MAX_STORE_BYTES {
                return Err(SyncError::LimitExceeded("loro snapshot exceeds 64 MiB".into()));
            }
            let bytes = fs::read(&snapshot_path)?;
            doc.import(&bytes).map_err(|e| SyncError::Loro(e.to_string()))?;
        }
        doc.set_peer_id(peer_id).map_err(|e| SyncError::Loro(e.to_string()))?;

        let (local_tx, _) = broadcast::channel(256);
        let tx_for_cb = local_tx.clone();
        let importing = Arc::new(AtomicBool::new(false));
        let importing_cb = importing.clone();
        let subscription = doc.subscribe_local_update(Box::new(move |bytes: &Vec<u8>| {
            if !importing_cb.load(Ordering::Acquire) && !bytes.is_empty() {
                let _ = tx_for_cb.send(bytes.clone());
            }
            true
        }));

        Ok(Self {
            doc,
            map_name: map_name.to_owned(),
            dir,
            peer_id,
            gate: Mutex::new(()),
            importing_remote: importing,
            local_tx,
            _subscription: Mutex::new(Some(subscription)),
        })
    }

    pub fn peer_id(&self) -> u64 {
        self.peer_id
    }

    pub fn subscribe_local(&self) -> broadcast::Receiver<Vec<u8>> {
        self.local_tx.subscribe()
    }

    pub fn put(&self, key: &str, value: &[u8]) -> Result<(), SyncError> {
        if key.is_empty() || value.len() > MAX_STORE_BYTES {
            return Err(SyncError::LimitExceeded("empty key or oversized value".into()));
        }
        let _guard = self.lock_gate();
        let map = self.doc.get_map(self.map_name.as_str());
        let val = LoroValue::Binary(value.to_vec().into());
        map.insert(key, val).map_err(|e| SyncError::Loro(e.to_string()))?;
        self.doc.commit();
        self.persist_locked()
    }

    pub fn get(&self, key: &str) -> Result<Option<Vec<u8>>, SyncError> {
        let _guard = self.lock_gate();
        let map = self.doc.get_map(self.map_name.as_str());
        match map.get(key) {
            None => Ok(None),
            Some(loro::ValueOrContainer::Value(LoroValue::Binary(b))) => {
                let slice: &[u8] = b.as_ref();
                Ok(Some(slice.to_vec()))
            }
            Some(other) => Err(SyncError::Loro(format!("unexpected Loro value type for {key}: {other:?}"))),
        }
    }

    pub fn delete_key(&self, key: &str) -> Result<(), SyncError> {
        let _guard = self.lock_gate();
        let map = self.doc.get_map(self.map_name.as_str());
        map.delete(key).map_err(|e| SyncError::Loro(e.to_string()))?;
        self.doc.commit();
        self.persist_locked()
    }

    pub fn keys(&self) -> Result<Vec<String>, SyncError> {
        let _guard = self.lock_gate();
        let map = self.doc.get_map(self.map_name.as_str());
        let mut keys: Vec<String> = map.keys().map(|k| k.to_string()).collect();
        keys.sort();
        Ok(keys)
    }

    pub fn version_vector_bytes(&self) -> Result<Vec<u8>, SyncError> {
        let _guard = self.lock_gate();
        self.doc.commit();
        Ok(self.doc.oplog_vv().encode())
    }

    pub fn export_updates(&self, from_vv_bytes: &[u8]) -> Result<Vec<u8>, SyncError> {
        if from_vv_bytes.len() > 64 * 1024 {
            return Err(SyncError::LimitExceeded("VersionVector too large".into()));
        }
        let vv = if from_vv_bytes.is_empty() {
            VersionVector::default()
        } else {
            VersionVector::decode(from_vv_bytes).map_err(|e| SyncError::VersionVector(e.to_string()))?
        };
        let _guard = self.lock_gate();
        self.doc.commit();
        self.doc
            .export(ExportMode::updates(&vv))
            .map_err(|e| SyncError::Loro(e.to_string()))
    }

    pub fn import_updates(&self, update_bytes: &[u8]) -> Result<bool, SyncError> {
        if update_bytes.is_empty() {
            return Ok(false);
        }
        if update_bytes.len() > MAX_STORE_BYTES {
            return Err(SyncError::LimitExceeded("loro update exceeds 64 MiB".into()));
        }
        let _guard = self.lock_gate();
        self.importing_remote.store(true, Ordering::Release);
        let result = self.doc.import(update_bytes);
        self.importing_remote.store(false, Ordering::Release);
        result.map_err(|e| SyncError::Loro(e.to_string()))?;
        self.doc.commit();
        self.persist_locked()?;
        Ok(true)
    }

    pub fn export_snapshot(&self) -> Result<Vec<u8>, SyncError> {
        let _guard = self.lock_gate();
        self.doc
            .export(ExportMode::Snapshot)
            .map_err(|e| SyncError::Loro(e.to_string()))
    }

    pub fn persist(&self) -> Result<(), SyncError> {
        let _guard = self.lock_gate();
        self.persist_locked()
    }

    fn persist_locked(&self) -> Result<(), SyncError> {
        self.doc.commit();
        let snapshot = self
            .doc
            .export(ExportMode::Snapshot)
            .map_err(|e| SyncError::Loro(e.to_string()))?;
        atomic_write_private(&self.dir.join("state.loro"), &snapshot)?;
        Ok(())
    }

    fn lock_gate(&self) -> std::sync::MutexGuard<'_, ()> {
        self.gate.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl Drop for LoroStore {
    fn drop(&mut self) {
        self.doc.commit();
        if let Ok(snapshot) = self.doc.export(ExportMode::Snapshot) {
            let _ = atomic_write_private(&self.dir.join("state.loro"), &snapshot);
        }
    }
}

pub(crate) fn create_private_dir(dir: &Path) -> Result<(), SyncError> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub(crate) fn atomic_write_private(path: &Path, data: &[u8]) -> Result<(), SyncError> {
    let parent = path.parent().ok_or_else(|| SyncError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, "no parent dir")))?;
    create_private_dir(parent)?;
    let tmp = parent.join(format!(".sync-{}.tmp", std::process::id()));
    let write_result = (|| -> Result<(), std::io::Error> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        fs::rename(&tmp, path)?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_result?;
    Ok(())
}

fn load_or_create_peer_id(dir: &Path) -> Result<u64, SyncError> {
    let path = dir.join("peer.id");
    if path.exists() {
        let bytes = fs::read(&path)?;
        let arr: [u8; 8] = bytes
            .try_into()
            .map_err(|_| SyncError::Corrupt("peer.id must be exactly 8 bytes".into()))?;
        let id = u64::from_le_bytes(arr);
        if id == 0 {
            return Err(SyncError::Corrupt("peer.id must be non-zero".into()));
        }
        return Ok(id);
    }
    let mut raw = [0u8; 8];
    getrandom::getrandom(&mut raw).map_err(|e| SyncError::Corrupt(e.to_string()))?;
    raw[0] |= 0x80; // 非零
    let id = u64::from_le_bytes(raw);
    atomic_write_private(&path, &id.to_le_bytes())?;
    Ok(id)
}