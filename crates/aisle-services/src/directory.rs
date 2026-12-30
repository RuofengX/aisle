//! 服务目录查询：实例租约登记、续租、过期剔除与按逻辑服务名解析。
//!
//! 租约字段与 `svc.md` §5 一致：
//! `{service_name, instance_id, endpoint_id, version, labels, capacity, seq, expires_at}`。
//! `seq` 必须单调递增，防止旧续租覆盖新租约；过期判断在读取方本地进行。

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::backend::{BackendError, KeyValueBackend};

/// 默认续租间隔（10 秒）。
pub const DEFAULT_RENEW_INTERVAL_SECS: u64 = 10;
/// 默认租约有效期（30 秒未续租即过期）。
pub const DEFAULT_LEASE_TTL_SECS: u64 = 30;
/// 目录键前缀。
pub const DIRECTORY_PREFIX: &str = "aisle:dir:";

/// 单个服务实例的租约。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub service_name: String,
    pub instance_id: String,
    pub endpoint_id: String,
    pub version: String,
    #[serde(default)]
    pub labels: Vec<(String, String)>,
    pub capacity: u32,
    pub seq: u64,
    pub expires_at_unix_secs: i64,
}

impl Lease {
    /// 租约是否在 `now` 已过期。
    pub fn is_expired(&self, now_unix_secs: i64) -> bool {
        now_unix_secs >= self.expires_at_unix_secs
    }

    /// 当前 Unix 秒。
    pub fn now() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    }
}

/// 续租通知（通过 `iroh-gossip` 服务目录话题广播的最小心跳内容）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatNotice {
    pub lease: Lease,
    /// 随机 nonce：避免 90 秒内容去重吞掉重复心跳。
    pub nonce: u64,
}

/// 服务目录：以逻辑服务名为索引的实例租约集合。
pub struct ServiceDirectory<B: KeyValueBackend> {
    backend: B,
}

impl<B: KeyValueBackend> ServiceDirectory<B> {
    /// 绑定后端。
    pub fn new(backend: B) -> Self {
        Self { backend }
    }

    fn lease_key(service_name: &str, instance_id: &str) -> String {
        format!("{DIRECTORY_PREFIX}{service_name}:{instance_id}")
    }

    fn service_prefix(service_name: &str) -> String {
        format!("{DIRECTORY_PREFIX}{service_name}:")
    }

    /// 登记/续租一个实例租约。
    ///
    /// `seq` 必须严格大于已存在租约的 `seq`（旧续租不能覆盖新租约），否则返回错误。
    pub async fn announce(&self, lease: Lease, now_unix_secs: i64) -> Result<(), BackendError> {
        if lease.service_name.is_empty() || lease.instance_id.is_empty() {
            return Err(BackendError::Corrupted(
                "lease must carry service_name and instance_id".to_string(),
            ));
        }
        let key = Self::lease_key(&lease.service_name, &lease.instance_id);
        if let Some(existing) = self.backend.get(&key).await? {
            let existing: Lease = serde_json::from_slice(&existing)
                .map_err(|e| BackendError::Corrupted(format!("existing lease: {e}")))?;
            let still_valid = !existing.is_expired(now_unix_secs);
            if still_valid && lease.seq <= existing.seq {
                return Err(BackendError::Corrupted(format!(
                    "stale lease seq {} <= {} for {}/{}",
                    lease.seq, existing.seq, lease.service_name, lease.instance_id
                )));
            }
        }
        self.backend
            .set(&key, &serde_json::to_vec(&lease).map_err(corrupted)?)
            .await
    }

    /// 应用一条广播心跳（同 [`announce`]，`nonce` 仅防止内容去重）。
    pub async fn apply_heartbeat(
        &self,
        heartbeat: HeartbeatNotice,
        now_unix_secs: i64,
    ) -> Result<(), BackendError> {
        let _ = heartbeat.nonce;
        self.announce(heartbeat.lease, now_unix_secs).await
    }

    /// 按逻辑服务名解析当前健康实例（本地过滤过期项）。
    pub async fn resolve(
        &self,
        service_name: &str,
        now_unix_secs: i64,
    ) -> Result<Vec<Lease>, BackendError> {
        let prefix = Self::service_prefix(service_name);
        let raw = self.backend.scan_prefix(&prefix).await?;
        let mut leases = Vec::with_capacity(raw.len());
        for (key, value) in raw {
            let lease: Lease = match serde_json::from_slice(&value) {
                Ok(lease) => lease,
                Err(_) => {
                    // 坏记录跳过，避免一条损坏租约拖垮整个服务解析。
                    let _ = key;
                    continue;
                }
            };
            if !lease.is_expired(now_unix_secs) {
                leases.push(lease);
            }
        }
        leases.sort_by(|a, b| {
            b.capacity
                .cmp(&a.capacity)
                .then_with(|| a.instance_id.cmp(&b.instance_id))
        });
        Ok(leases)
    }

    /// 主动下线：立即从目录移除实例租约。
    pub async fn withdraw(
        &self,
        service_name: &str,
        instance_id: &str,
    ) -> Result<(), BackendError> {
        self.backend
            .del(&Self::lease_key(service_name, instance_id))
            .await
    }

    /// 清理指定服务的过期租约，返回清理数量。
    pub async fn purge_expired(
        &self,
        service_name: &str,
        now_unix_secs: i64,
    ) -> Result<usize, BackendError> {
        let prefix = Self::service_prefix(service_name);
        let raw = self.backend.scan_prefix(&prefix).await?;
        let mut removed = 0;
        for (key, value) in raw {
            let lease: Lease = match serde_json::from_slice(&value) {
                Ok(lease) => lease,
                Err(_) => {
                    self.backend.del(&key).await?;
                    removed += 1;
                    continue;
                }
            };
            if lease.is_expired(now_unix_secs) {
                self.backend.del(&key).await?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// 按标签过滤健康实例（放置策略筛选）。
    pub async fn resolve_with_labels(
        &self,
        service_name: &str,
        required_labels: &[(String, String)],
        now_unix_secs: i64,
    ) -> Result<Vec<Lease>, BackendError> {
        let leases = self.resolve(service_name, now_unix_secs).await?;
        Ok(leases
            .into_iter()
            .filter(|lease| {
                required_labels
                    .iter()
                    .all(|(k, v)| lease.labels.iter().any(|(lk, lv)| lk == k && lv == v))
            })
            .collect())
    }
}

fn corrupted<E: std::fmt::Display>(e: E) -> BackendError {
    BackendError::Corrupted(e.to_string())
}
