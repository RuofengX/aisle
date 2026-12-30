//! 元数据配置与 ShardMap 查询。
//!
//! 分片映射表（`db.md` §3）：固定 **256** 个逻辑槽位，通过 Jump Hash 把键映射到逻辑
//! 槽位，再查表得到物理 Raft 组与该组 voter 列表。任何 Raft 组 voter 数 `< 3` 一律
//! 拒绝登记（`db.md` §4 硬约束，learner 不计入票数）。

use serde::{Deserialize, Serialize};

use crate::backend::{BackendError, KeyValueBackend};

/// 固定逻辑槽位总数（不随节点增减变化）。
pub const LOGICAL_SLOT_COUNT: u32 = 256;
/// 强一致 Raft 组最少投票成员数。
pub const MIN_VOTERS: usize = 3;
/// 元数据键前缀。
pub const METADATA_PREFIX: &str = "aisle:meta:";
/// 分片映射存储键。
pub const SHARD_MAP_KEY: &str = "aisle:meta:shard-map";

/// 逻辑槽位（0..256）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ShardSlot(pub u32);

impl ShardSlot {
    /// 从完整键字节计算逻辑槽位（标准 Jump Hash，槽位数固定）。
    ///
    /// 使用固定种子保证跨进程/重启后同一键映射到同一槽位；`JumpHasher::new()`
    /// 会随机取种子，破坏固定槽位与节点无关的语义。
    pub fn from_key(key: &[u8]) -> Self {
        const K1: u64 = 0x6a09_e667_f3bc_c908;
        const K2: u64 = 0xbb67_ae85_84ca_a73b;
        let hasher = jumphash::JumpHasher::new_with_keys(K1, K2);
        Self(hasher.slot(&key, LOGICAL_SLOT_COUNT))
    }

    /// 槽位号。
    pub fn number(self) -> u32 {
        self.0
    }
}

/// 一个物理分片 Raft 组。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardGroup {
    pub group_id: u64,
    /// 本组负责的逻辑槽位闭开区间 `[start, end)`。
    pub slot_start: u32,
    pub slot_end: u32,
    /// 投票成员节点 EndpointId 列表，必须 `>= MIN_VOTERS`。
    pub voters: Vec<String>,
}

impl ShardGroup {
    /// 校验 voter 数硬约束。
    pub fn validate(&self) -> Result<(), BackendError> {
        if self.slot_start >= self.slot_end || self.slot_end > LOGICAL_SLOT_COUNT {
            return Err(BackendError::Corrupted(format!(
                "invalid slot range [{}, {}) for group {}",
                self.slot_start, self.slot_end, self.group_id
            )));
        }
        if self.voters.len() < MIN_VOTERS {
            return Err(BackendError::Corrupted(format!(
                "TooFewVoters: group {} has {} voters, require >= {MIN_VOTERS}",
                self.group_id,
                self.voters.len()
            )));
        }
        if self.voters.iter().any(|v| v.trim().is_empty())
            || self
                .voters
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != self.voters.len()
        {
            return Err(BackendError::Corrupted(format!(
                "group {} has empty or duplicate voters",
                self.group_id
            )));
        }
        Ok(())
    }
}

/// 逻辑槽位 → 物理 Raft 组映射表。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShardMap {
    pub slot_count: u32,
    pub groups: Vec<ShardGroup>,
}

impl ShardMap {
    /// 新建空映射（槽位总数固定为 256）。
    pub fn new() -> Self {
        Self {
            slot_count: LOGICAL_SLOT_COUNT,
            groups: Vec::new(),
        }
    }

    /// 登记一个物理分片组（校验 voter 数与槽位不重叠）。
    pub fn add_group(&mut self, group: ShardGroup) -> Result<(), BackendError> {
        group.validate()?;
        if self.slot_count != LOGICAL_SLOT_COUNT {
            return Err(BackendError::Corrupted(format!(
                "shard map slot_count {} != {LOGICAL_SLOT_COUNT}",
                self.slot_count
            )));
        }
        for existing in &self.groups {
            if group.slot_start < existing.slot_end && existing.slot_start < group.slot_end {
                return Err(BackendError::Corrupted(format!(
                    "slot range [{},{}) overlaps group {}",
                    group.slot_start, group.slot_end, existing.group_id
                )));
            }
        }
        self.groups.push(group);
        self.groups.sort_by_key(|g| g.slot_start);
        Ok(())
    }

    /// 查询逻辑槽位所属物理组。
    pub fn group_for_slot(&self, slot: ShardSlot) -> Option<&ShardGroup> {
        self.groups
            .iter()
            .find(|g| g.slot_start <= slot.0 && slot.0 < g.slot_end)
    }

    /// 按键计算逻辑槽位并查物理组。
    pub fn group_for_key(&self, key: &[u8]) -> Option<&ShardGroup> {
        self.group_for_slot(ShardSlot::from_key(key))
    }
}

/// 元数据配置 KV + ShardMap 查询服务。
pub struct MetadataStore<B: KeyValueBackend> {
    backend: B,
}

impl<B: KeyValueBackend> MetadataStore<B> {
    /// 绑定后端。
    pub fn new(backend: B) -> Self {
        Self { backend }
    }

    fn key(name: &str) -> String {
        format!("{METADATA_PREFIX}{name}")
    }

    /// 写入配置项（JSON 文本）。
    pub async fn put_config(&self, name: &str, value: &str) -> Result<(), BackendError> {
        self.backend.set(&Self::key(name), value.as_bytes()).await
    }

    /// 读取配置项。
    pub async fn get_config(&self, name: &str) -> Result<Option<String>, BackendError> {
        Ok(self
            .backend
            .get(&Self::key(name))
            .await?
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned()))
    }

    /// 删除配置项。
    pub async fn delete_config(&self, name: &str) -> Result<(), BackendError> {
        self.backend.del(&Self::key(name)).await
    }

    /// 列出全部配置项。
    pub async fn list_config(&self) -> Result<Vec<(String, String)>, BackendError> {
        let raw = self.backend.scan_prefix(METADATA_PREFIX).await?;
        Ok(raw
            .into_iter()
            .filter(|(k, _)| k != SHARD_MAP_KEY)
            .map(|(k, v)| {
                (
                    k.trim_start_matches(METADATA_PREFIX).to_string(),
                    String::from_utf8_lossy(&v).into_owned(),
                )
            })
            .collect())
    }

    /// 保存 ShardMap（每个分组都必须满足 voter >= 3）。
    pub async fn save_shard_map(&self, map: &ShardMap) -> Result<(), BackendError> {
        if map.slot_count != LOGICAL_SLOT_COUNT {
            return Err(BackendError::Corrupted(format!(
                "shard map slot_count must be {LOGICAL_SLOT_COUNT}"
            )));
        }
        for group in &map.groups {
            group.validate()?;
        }
        let bytes = serde_json::to_vec(map).map_err(|e| BackendError::Corrupted(e.to_string()))?;
        self.backend.set(SHARD_MAP_KEY, &bytes).await
    }

    /// 读取当前 ShardMap；未初始化返回空表。
    pub async fn load_shard_map(&self) -> Result<ShardMap, BackendError> {
        match self.backend.get(SHARD_MAP_KEY).await? {
            Some(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| BackendError::Corrupted(format!("shard map: {e}"))),
            None => Ok(ShardMap::new()),
        }
    }

    /// 查询一个键应路由到的物理 Raft 组。
    pub async fn shard_for_key(&self, key: &[u8]) -> Result<Option<ShardGroup>, BackendError> {
        let map = self.load_shard_map().await?;
        Ok(map.group_for_key(key).cloned())
    }
}
