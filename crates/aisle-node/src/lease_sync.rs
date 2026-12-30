//! 跨节点 PresenceLease 租约签发与经 `LoroStore`（key `lease/<service>/<instance_id>`）的同步。
//!
//! - 本机只为 `state.instances` 中 `service_name` 非空且 `is_live(now)` 的实例续签租约（默认 TTL 30s），
//!   节点 Ed25519 私钥签名写入本地 `LeaseDirectory` 与持久化 `LoroStore`。
//! - 定期扫描 `LoroStore` 中的租约（含 `aisle/sync/1` 拉到的对端写入），先做 `verify_lease_signature`
//!   再校验 `endpoint_id` 是本节点或当前有效成员，才放进本机 `LeaseDirectory`；过期项按本地时钟清理。

use std::time::{Duration, Instant};

use aisle_svc::lease::{
    LeaseError, PresenceLease, SignedPresenceLease, sign_lease, verify_lease_signature,
};
use prost::Message;
use tokio::sync::watch;

use crate::state::{InstanceRecord, SharedState, now_unix};

pub const LEASE_KEY_PREFIX: &str = "lease/";

fn now_unix_ms_u64() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn lease_key(service_name: &str, instance_id: &str) -> String {
    format!("{LEASE_KEY_PREFIX}{service_name}/{instance_id}")
}

fn next_seq_and_nonce(state: &SharedState, slot_key: &str) -> (u64, u64) {
    let now_ms = now_unix_ms_u64();
    let seq = {
        let mut counters = state.lease_seq_counters.lock().unwrap_or_else(|e| e.into_inner());
        let entry = counters.entry(slot_key.to_string()).or_insert(0);
        *entry = now_ms.max(entry.saturating_add(1));
        *entry
    };
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&uuid::Uuid::new_v4().as_bytes()[..8]);
    (seq, u64::from_le_bytes(raw))
}

/// 为本机单个实例签发 PresenceLease 并同时写入本地目录与 LoroStore（同步层就绪时）。
pub fn publish_single_instance_lease(state: &SharedState, rec: &InstanceRecord) -> bool {
    if rec.service_name.trim().is_empty() {
        return false;
    }
    let now_ms = now_unix_ms_u64();
    let slot_key = format!("{}/{}", rec.service_name, rec.instance_id);
    let (seq, nonce) = next_seq_and_nonce(state, &slot_key);
    let labels: std::collections::HashMap<String, String> =
        rec.label_map.clone().into_iter().collect();
    let lease = PresenceLease {
        service_name: rec.service_name.clone(),
        instance_id: rec.instance_id.clone(),
        endpoint_id: state.endpoint_id.as_bytes().to_vec(),
        version: rec.version.clone(),
        labels,
        capacity: rec.capacity,
        seq,
        nonce,
        expires_at_unix_ms: now_ms.saturating_add(state.svc_lease_ttl_ms),
        serving: rec.serving && rec.ready,
    };
    let signed = sign_lease(&state.node_signing_key, lease);
    if let Err(e) = state.lease_directory.register(&signed, true) {
        if !matches!(e, LeaseError::ReplayDetected) {
            tracing::debug!(error = %e, "local lease register skipped");
        }
    }
    let Some(store) = state.sync_store.read().unwrap_or_else(|e| e.into_inner()).clone() else {
        return true;
    };
    match store.put(&lease_key(&rec.service_name, &rec.instance_id), &signed.encode_to_vec()) {
        Ok(()) => true,
        Err(e) => {
            tracing::warn!(error = %e, "persist local lease to LoroStore failed");
            false
        }
    }
}

/// 为本机全部当前 live 的服务实例续签一轮 PresenceLease。
pub fn renew_local_instance_leases(state: &SharedState) -> usize {
    let now = now_unix();
    let live: Vec<InstanceRecord> = state
        .instances
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .filter(|r| !r.service_name.trim().is_empty() && r.is_live(now))
        .cloned()
        .collect();
    let mut count = 0;
    for rec in &live {
        if publish_single_instance_lease(state, rec) {
            count += 1;
        }
    }
    count
}

/// 从 `LoroStore` 读取所有 `lease/` 记录，验签 + 成员校验 + 本地过期检查后并入 `LeaseDirectory`。
/// 返回本轮新注册（或推进 seq）的租约条数。
pub fn sync_store_leases_into_directory(state: &SharedState) -> usize {
    let store = state.sync_store.read().unwrap_or_else(|e| e.into_inner()).clone();
    let Some(store) = store else { return 0 };
    let Ok(keys) = store.keys() else { return 0 };
    let now_ms = now_unix_ms_u64();
    let mut applied = 0usize;
    for key in keys {
        if !key.starts_with(LEASE_KEY_PREFIX) {
            continue;
        }
        let Ok(Some(bytes)) = store.get(&key) else { continue };
        let Ok(signed) = SignedPresenceLease::decode(bytes.as_slice()) else { continue };
        let Ok(lease) = verify_lease_signature(&signed) else { continue };
        if lease.expires_at_unix_ms <= now_ms {
            continue;
        }
        let Ok(ep_arr) = lease.endpoint_id.as_slice().try_into() else { continue };
        let Ok(peer_id) = iroh::PublicKey::from_bytes(ep_arr) else { continue };
        if peer_id != state.endpoint_id && !state.membership.is_member(peer_id) {
            continue;
        }
        match state.lease_directory.register(&signed, true) {
            Ok(_) => applied += 1,
            Err(LeaseError::ReplayDetected | LeaseError::Expired) => {}
            Err(e) => tracing::debug!(error = %e, "remote lease rejected"),
        }
    }
    state.lease_directory.purge_expired();
    applied
}

/// 后台租约循环：启动立即签发本机租约；每 500ms 从 LoroStore 导入对端租约并清理过期项；
/// 按 `renew_interval`（TTL/5，夹在 0.5s..5s 之间，默认 5s）为本机健康实例续签。
pub async fn run_lease_loop(
    state: std::sync::Arc<SharedState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let renew_interval = Duration::from_millis((state.svc_lease_ttl_ms / 5).clamp(500, 5_000));
    renew_local_instance_leases(&state);
    sync_store_leases_into_directory(&state);
    let mut last_renew = Instant::now();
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
            _ = ticker.tick() => {
                sync_store_leases_into_directory(&state);
                if last_renew.elapsed() >= renew_interval {
                    renew_local_instance_leases(&state);
                    last_renew = Instant::now();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_key_format_and_bytes_roundtrip() {
        let rk = ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng);
        let lease = PresenceLease {
            service_name: "svc-a".into(),
            instance_id: "inst-1".into(),
            endpoint_id: rk.verifying_key().to_bytes().to_vec(),
            version: "v1".into(),
            labels: std::collections::HashMap::new(),
            capacity: 5,
            seq: 10,
            nonce: 99,
            expires_at_unix_ms: now_unix_ms_u64() + 30_000,
            serving: true,
        };
        let signed = sign_lease(&rk, lease);
        let encoded = signed.encode_to_vec();
        let decoded = SignedPresenceLease::decode(encoded.as_slice()).unwrap();
        verify_lease_signature(&decoded).unwrap();
        assert_eq!(lease_key("svc-a", "inst-1"), "lease/svc-a/inst-1");
    }
}
