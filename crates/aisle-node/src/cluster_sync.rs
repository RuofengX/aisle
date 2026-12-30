//! 集群状态同步组装辅助：`LoroStore`/`RevocationGSet` 持久化与本地 `state.revoked` 双向吊销收敛桥。
//!
//! 说明：`LoroStore` 与 `RevocationGSet` 内部原子落盘临时文件名固定为 `.sync-<pid>.tmp`，
//! 因此分别放在 `<data_dir>/sync/loro` 与 `<data_dir>/sync/revocations` 两个子目录，避免临时文件互相覆盖。

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use aisle_sync::{LoroStore, RevocationGSet, merge_authz_and_gset};
use tokio::sync::watch;

use crate::state::SharedState;

/// 打开（或恢复）持久化 LoroStore（map 固定 `"aisle-state"`）与吊销 GSet。
pub fn open_store_and_gset(data_dir: &Path) -> Result<(Arc<LoroStore>, Arc<RevocationGSet>), String> {
    let sync_dir = data_dir.join("sync");
    let store = LoroStore::open(sync_dir.join("loro"), "aisle-state")
        .map_err(|e| format!("open LoroStore under {} failed: {e}", sync_dir.display()))?;
    let gset = RevocationGSet::open(sync_dir.join("revocations"))
        .map_err(|e| format!("open RevocationGSet failed: {e}"))?;
    Ok((Arc::new(store), Arc::new(gset)))
}

/// 单向执行一次 `state.revoked` <-> GSet 双向并集合并；对本轮从 GSet 新增的吊销标识
/// 复用 daemon 已有成员移除与既有连接主动断开路径（`Membership::apply_revocation_ids`）。
pub fn merge_revocations_once(state: &SharedState, gset: &RevocationGSet) {
    let added_from_gset: Vec<Vec<u8>> = {
        let mut set = state.revoked.write().unwrap_or_else(|e| e.into_inner());
        let from_gset: Vec<Vec<u8>> = gset.ids_vec().into_iter().filter(|id| !set.contains(id)).collect();
        if let Err(e) = merge_authz_and_gset(&mut set, gset) {
            tracing::warn!(error = %e, "merge revocations with GSet failed");
            return;
        }
        from_gset
    };
    if !added_from_gset.is_empty() {
        let removed = state.membership.apply_revocation_ids(added_from_gset.clone());
        if !removed.is_empty() {
            let mut rnodes = state.revoked_nodes.write().unwrap_or_else(|e| e.into_inner());
            for node in removed {
                rnodes.insert(hex::encode(node.as_bytes()));
            }
            state.emit_log_event("aisled", format!(
                "remote_revocations_applied ids={} members_removed",
                added_from_gset.len()
            ));
        }
    }
}

/// 后台吊销桥：每 500ms 以及 GSet 本地变更通知时双向合并一次（`SyncEngine` 已把 GSet 随 `aisle/sync/1` 交换）。
pub async fn run_revocation_bridge(
    state: Arc<SharedState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let gset = state.revocation_gset.read().unwrap_or_else(|e| e.into_inner()).clone();
    let Some(gset) = gset else { return Ok(()) };

    merge_revocations_once(&state, &gset);
    let mut gset_rx = gset.subscribe();
    let mut ticker = tokio::time::interval(Duration::from_millis(500));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return Ok(());
                }
            }
            changed = gset_rx.changed() => {
                if changed.is_err() {
                    return Ok(());
                }
                merge_revocations_once(&state, &gset);
            }
            _ = ticker.tick() => {
                merge_revocations_once(&state, &gset);
            }
        }
    }
}
