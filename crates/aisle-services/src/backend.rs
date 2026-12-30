//! 后端存储抽象：生产用 `aisle-sdk::Kv`，测试用内存替身。
//!
//! 服务核心不直接依赖网络，只要实现 [`KeyValueBackend`] 即可；[`MemoryBackend`] 与
//! 生产 `SdkKvBackend` 走同一套接口。

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;

/// 键值存储后端（对应 `kv` 缓存能力；不要求强一致，事实数据由 `db` 承载）。
#[async_trait]
pub trait KeyValueBackend: Send + Sync {
    /// 读取字节值。
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, BackendError>;
    /// 写入字节值。
    async fn set(&self, key: &str, value: &[u8]) -> Result<(), BackendError>;
    /// 写入并设置秒级 TTL。
    async fn set_ex(&self, key: &str, value: &[u8], seconds: u64) -> Result<(), BackendError>;
    /// 删除键。
    async fn del(&self, key: &str) -> Result<(), BackendError>;
    /// 按前缀列出键（用于目录/索引枚举）。
    async fn scan_prefix(&self, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, BackendError>;
}

/// 后端错误（不暴露底层库类型，便于替换）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendError {
    /// 存储不可用。
    Unavailable(String),
    /// 权限被拒绝。
    PermissionDenied(String),
    /// 数据损坏或编码失败。
    Corrupted(String),
}

impl std::fmt::Display for BackendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BackendError::Unavailable(m) => write!(f, "backend unavailable: {m}"),
            BackendError::PermissionDenied(m) => write!(f, "permission denied: {m}"),
            BackendError::Corrupted(m) => write!(f, "backend data corrupted: {m}"),
        }
    }
}

impl std::error::Error for BackendError {}

/// 内存后端：供单元测试与本地调试证明服务逻辑。
///
/// 语义与生产 KV 后端一致：键前缀枚举、TTL 过期（按写入时间记录，不依赖网络）。
#[derive(Clone, Default)]
pub struct MemoryBackend {
    entries: Arc<Mutex<BTreeMap<String, (Vec<u8>, Option<std::time::Instant>)>>>,
}

impl MemoryBackend {
    /// 新建空后端。
    pub fn new() -> Self {
        Self::default()
    }

    /// 克隆后端句柄：多个句柄共享同一底层内存表。
    pub fn shared_clone(&self) -> Self {
        self.clone()
    }

    /// 当前条目数（含已过期待清理项）。
    pub fn len(&self) -> usize {
        self.entries.lock().expect("memory lock").len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn purge_expired(map: &mut BTreeMap<String, (Vec<u8>, Option<std::time::Instant>)>) {
        let now = std::time::Instant::now();
        map.retain(|_, (_, expires)| expires.map(|e| e > now).unwrap_or(true));
    }
}

#[async_trait]
impl KeyValueBackend for MemoryBackend {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, BackendError> {
        let mut map = self.entries.lock().expect("memory lock");
        Self::purge_expired(&mut map);
        Ok(map.get(key).map(|(v, _)| v.clone()))
    }

    async fn set(&self, key: &str, value: &[u8]) -> Result<(), BackendError> {
        let mut map = self.entries.lock().expect("memory lock");
        Self::purge_expired(&mut map);
        map.insert(key.to_string(), (value.to_vec(), None));
        Ok(())
    }

    async fn set_ex(&self, key: &str, value: &[u8], seconds: u64) -> Result<(), BackendError> {
        let mut map = self.entries.lock().expect("memory lock");
        Self::purge_expired(&mut map);
        let expires = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
        map.insert(key.to_string(), (value.to_vec(), Some(expires)));
        Ok(())
    }

    async fn del(&self, key: &str) -> Result<(), BackendError> {
        let mut map = self.entries.lock().expect("memory lock");
        Self::purge_expired(&mut map);
        map.remove(key);
        Ok(())
    }

    async fn scan_prefix(&self, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, BackendError> {
        let mut map = self.entries.lock().expect("memory lock");
        Self::purge_expired(&mut map);
        Ok(map
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(k, (v, _))| (k.clone(), v.clone()))
            .collect())
    }
}
