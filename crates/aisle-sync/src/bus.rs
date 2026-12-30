//! 类型化的命名空间 JSON 状态总线（基于 `LoroStore` 单 Map）与吊销集双向合并工具。

use serde::{Serialize, de::DeserializeOwned};

use crate::protocol::SyncError;
use crate::revocation::RevocationGSet;
use crate::store::LoroStore;

/// 把 `LoroStore` 的 Map 当作按 `namespace:key` 组织的 JSON 状态总线。
pub struct StateBus {
    pub store: std::sync::Arc<LoroStore>,
}

impl StateBus {
    pub fn new(store: std::sync::Arc<LoroStore>) -> Self {
        Self { store }
    }

    pub fn put_json<T: Serialize>(&self, namespace: &str, key: &str, value: &T) -> Result<(), SyncError> {
        validate_segment(namespace)?;
        validate_segment(key)?;
        let full = format!("{namespace}:{key}");
        let bytes = serde_json::to_vec(value).map_err(|e| SyncError::Codec(e.to_string()))?;
        self.store.put(&full, &bytes)
    }

    pub fn get_json<T: DeserializeOwned>(&self, namespace: &str, key: &str) -> Result<Option<T>, SyncError> {
        validate_segment(namespace)?;
        validate_segment(key)?;
        let full = format!("{namespace}:{key}");
        match self.store.get(&full)? {
            None => Ok(None),
            Some(bytes) => {
                let v = serde_json::from_slice(&bytes).map_err(|e| SyncError::Codec(e.to_string()))?;
                Ok(Some(v))
            }
        }
    }

    pub fn list_namespace<T: DeserializeOwned>(&self, namespace: &str) -> Result<Vec<(String, T)>, SyncError> {
        validate_segment(namespace)?;
        let prefix = format!("{namespace}:");
        let mut out = Vec::new();
        for full_key in self.store.keys()? {
            if let Some(rest) = full_key.strip_prefix(&prefix) {
                if let Some(bytes) = self.store.get(&full_key)? {
                    let v: T = serde_json::from_slice(&bytes).map_err(|e| SyncError::Codec(e.to_string()))?;
                    out.push((rest.to_string(), v));
                }
            }
        }
        Ok(out)
    }

    pub fn remove_key(&self, namespace: &str, key: &str) -> Result<(), SyncError> {
        // LoroMap delete：通过 doc 提交删除（store 提供 delete 时调用；这里走 store.delete_key）。
        let full = format!("{namespace}:{key}");
        self.store.delete_key(&full)
    }
}

fn validate_segment(s: &str) -> Result<(), SyncError> {
    if s.trim().is_empty() || s.contains('\0') {
        Err(SyncError::Protocol("state bus namespace/key must be non-empty and contain no NUL".into()))
    } else {
        Ok(())
    }
}

/// 让本地 `aisle-authz` 的 `RevocationSet` 与 CRDT `RevocationGSet` 双向取并集（只增收敛）。
/// 返回合并后集合中的吊销标识总数。
pub fn merge_authz_and_gset(
    local: &mut aisle_authz::RevocationSet,
    gset: &RevocationGSet,
) -> Result<usize, SyncError> {
    // 1. CRDT 中已知的全部吊销先合并进本地集合。
    local.extend(&gset.to_authz_set());
    // 2. 本地已有的全部吊销合并回 CRDT（内部去重并持久化，增量为 0 时不写盘）。
    gset.merge_ids(local.iter().cloned())?;
    Ok(local.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_bus_namespace_and_revocation_bridge_converge() {
        let d1 = tempfile::tempdir().unwrap();
        let d2 = tempfile::tempdir().unwrap();
        let bus = StateBus::new(std::sync::Arc::new(LoroStore::open(d1.path(), "bus").unwrap()));
        #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
        struct Item { v: u32 }
        bus.put_json("desired", "a1", &Item { v: 1 }).unwrap();
        bus.put_json("desired", "a2", &Item { v: 2 }).unwrap();
        bus.put_json("status", "n1", &Item { v: 9 }).unwrap();
        assert_eq!(bus.get_json::<Item>("desired", "a1").unwrap(), Some(Item { v: 1 }));
        assert_eq!(bus.list_namespace::<Item>("desired").unwrap().len(), 2);
        assert_eq!(bus.list_namespace::<Item>("status").unwrap().len(), 1);
        bus.remove_key("desired", "a2").unwrap();
        assert_eq!(bus.get_json::<Item>("desired", "a2").unwrap(), None);

        let g1 = RevocationGSet::open(d1.path()).unwrap();
        let g2 = RevocationGSet::open(d2.path()).unwrap();
        let mut local_a = aisle_authz::RevocationSet::new();
        local_a.insert(b"local-only");
        g2.insert(b"remote-only").unwrap();
        assert_eq!(merge_authz_and_gset(&mut local_a, &g1).unwrap(), 1);
        // g1 通过别的传输合并到 g2 后再与 local_b 合并。
        assert_eq!(merge_authz_and_gset(&mut local_a, &g1).unwrap(), 1);
        g1.merge_ids(g2.ids_vec()).unwrap();
        let mut local_b = aisle_authz::RevocationSet::new();
        assert_eq!(merge_authz_and_gset(&mut local_b, &g1).unwrap(), 2);
        assert!(local_b.contains(b"local-only") && local_b.contains(b"remote-only"));
        assert_eq!(merge_authz_and_gset(&mut local_a, &g1).unwrap(), 2);
    }
}