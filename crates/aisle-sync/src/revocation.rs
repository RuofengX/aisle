use std::path::{Path, PathBuf};
use std::sync::RwLock;

use crdts::GSet;
use prost::Message;
use tokio::sync::watch;

use crate::proto::RevocationDelta;
use crate::protocol::SyncError;
use crate::store::{atomic_write_private, create_private_dir};

/// 基于 `crdts::GSet<Vec<u8>>` 的只增吊销集合，元素是 Biscuit 官方原始字节标识。
pub struct RevocationGSet {
    inner: RwLock<GSet<Vec<u8>>>,
    path: PathBuf,
    changed_tx: watch::Sender<u64>,
}

impl RevocationGSet {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, SyncError> {
        let dir = dir.as_ref();
        create_private_dir(dir)?;
        let path = dir.join("revocations.pb");
        let mut gset = GSet::new();
        if path.exists() {
            let bytes = std::fs::read(&path)?;
            let delta = RevocationDelta::decode(bytes.as_slice())
                .map_err(|e| SyncError::Codec(e.to_string()))?;
            for id in delta.revoked_ids {
                if !id.is_empty() {
                    gset.insert(id);
                }
            }
        }
        let (changed_tx, _) = watch::channel(0u64);
        Ok(Self { inner: RwLock::new(gset), path, changed_tx })
    }

    pub fn insert(&self, id: &[u8]) -> Result<bool, SyncError> {
        if id.is_empty() || id.len() > 4096 {
            return Err(SyncError::Codec("invalid revocation identifier length".into()));
        }
        let added = {
            let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
            if g.contains(&id.to_vec()) {
                false
            } else {
                g.insert(id.to_vec());
                true
            }
        };
        if added {
            self.persist()?;
            self.changed_tx.send_modify(|v| *v = v.wrapping_add(1));
        }
        Ok(added)
    }

    pub fn merge_ids<I>(&self, ids: I) -> Result<usize, SyncError>
    where
        I: IntoIterator<Item = Vec<u8>>,
    {
        let mut added = 0usize;
        {
            let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
            for id in ids {
                if id.is_empty() || id.len() > 4096 {
                    return Err(SyncError::Codec("invalid revocation identifier length".into()));
                }
                if !g.contains(&id) {
                    g.insert(id);
                    added += 1;
                }
            }
        }
        if added > 0 {
            self.persist()?;
            self.changed_tx.send_modify(|v| *v = v.wrapping_add(1));
        }
        Ok(added)
    }

    pub fn merge_gset(&self, other: &GSet<Vec<u8>>) -> Result<usize, SyncError> {
        let ids: Vec<Vec<u8>> = other.read().into_iter().collect();
        self.merge_ids(ids)
    }

    pub fn as_gset(&self) -> GSet<Vec<u8>> {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    #[must_use]
    pub fn contains(&self, id: &[u8]) -> bool {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).contains(&id.to_vec())
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).read().len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[must_use]
    pub fn ids_vec(&self) -> Vec<Vec<u8>> {
        self.inner.read().unwrap_or_else(|e| e.into_inner()).read().into_iter().collect()
    }

    #[must_use]
    pub fn to_authz_set(&self) -> aisle_authz::RevocationSet {
        aisle_authz::RevocationSet::from_identifiers(self.ids_vec())
    }

    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.changed_tx.subscribe()
    }

    fn persist(&self) -> Result<(), SyncError> {
        let msg = RevocationDelta { revoked_ids: self.ids_vec() };
        atomic_write_private(&self.path, &msg.encode_to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gset_converges_and_persists() {
        let da = tempfile::tempdir().unwrap();
        let db = tempfile::tempdir().unwrap();
        let a = RevocationGSet::open(da.path()).unwrap();
        let b = RevocationGSet::open(db.path()).unwrap();
        a.insert(b"auth-block-1").unwrap();
        b.insert(b"child-block-2").unwrap();
        assert_eq!(a.merge_ids(b.ids_vec()).unwrap(), 1);
        assert_eq!(b.merge_ids(a.ids_vec()).unwrap(), 1);
        assert_eq!(a.len(), 2);
        assert!(a.to_authz_set().contains(b"auth-block-1"));
        assert!(!a.insert(b"auth-block-1").unwrap(), "重复插入不触发变更");
        drop(a);
        let reopened = RevocationGSet::open(da.path()).unwrap();
        assert!(reopened.contains(b"child-block-2"));
    }
}