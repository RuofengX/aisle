//! 生产后端适配：把公开 `aisle-sdk` 的 `Kv` 接到 [`KeyValueBackend`]。
//!
//! 只使用 `aisle-sdk` 的公开接口（`Kv::get`/`set`/`set_ex`/`del` 与底层
//! `redis::AsyncCommands`）；不触碰 `aisled` 内部类型。

use aisle_sdk::Kv;
use async_trait::async_trait;
use redis::AsyncCommands;

use crate::backend::{BackendError, KeyValueBackend};

/// 以 `aisle-sdk::Kv` 为后端的键值存储。
pub struct SdkKvBackend {
    kv: Kv,
}

impl SdkKvBackend {
    /// 绑定一个已打开的 SDK KV 客户端。
    pub fn new(kv: Kv) -> Self {
        Self { kv }
    }

    /// 打开所属命名空间的 KV 客户端（使用 `AppContext::kv`）。
    pub async fn open(ctx: &aisle_sdk::AppContext, namespace: &str) -> Result<Self, BackendError> {
        let kv = ctx
            .kv(namespace)
            .await
            .map_err(|e| BackendError::Unavailable(e.to_string()))?;
        Ok(Self::new(kv))
    }

    /// 底层 `aisle-sdk::Kv`（供健康检查或关闭）。
    pub fn kv(&self) -> &Kv {
        &self.kv
    }

    fn map_err(err: aisle_sdk::SdkError) -> BackendError {
        match err {
            aisle_sdk::SdkError::PermissionDenied(msg) => BackendError::PermissionDenied(msg),
            aisle_sdk::SdkError::Unauthenticated(msg) => BackendError::PermissionDenied(msg),
            other => BackendError::Unavailable(other.to_string()),
        }
    }
}

#[async_trait]
impl KeyValueBackend for SdkKvBackend {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, BackendError> {
        // 走原生连接以保留字节值（KV 里存的是 JSON/字节，不强制 UTF-8）。
        let mut conn = self.kv.connection();
        let full = aisle_sdk::kv::namespaced_key(self.kv.namespace(), key);
        let value: Option<Vec<u8>> = conn
            .get(&full)
            .await
            .map_err(|e| BackendError::Unavailable(e.to_string()))?;
        Ok(value)
    }

    async fn set(&self, key: &str, value: &[u8]) -> Result<(), BackendError> {
        self.kv.set(key, value).await.map_err(Self::map_err)
    }

    async fn set_ex(&self, key: &str, value: &[u8], seconds: u64) -> Result<(), BackendError> {
        self.kv
            .set_ex(key, value, seconds)
            .await
            .map_err(Self::map_err)
    }

    async fn del(&self, key: &str) -> Result<(), BackendError> {
        self.kv.del(key).await.map_err(Self::map_err)?;
        Ok(())
    }

    async fn scan_prefix(&self, prefix: &str) -> Result<Vec<(String, Vec<u8>)>, BackendError> {
        // 使用标准 SCAN + MATCH 遍历命名空间；结果键去掉本客户端命名空间前缀后返回。
        let mut conn = self.kv.connection();
        let namespace = self.kv.namespace().to_string();
        let full_prefix = aisle_sdk::kv::namespaced_key(&namespace, prefix);
        let pattern = format!("{full_prefix}*");
        let mut cursor: u64 = 0;
        let mut results = Vec::new();
        loop {
            let (next_cursor, keys): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(&pattern)
                .arg("COUNT")
                .arg(200)
                .query_async(&mut conn)
                .await
                .map_err(|e| BackendError::Unavailable(e.to_string()))?;
            for key in keys {
                let value: Option<Vec<u8>> = conn
                    .get(&key)
                    .await
                    .map_err(|e| BackendError::Unavailable(e.to_string()))?;
                if let Some(value) = value {
                    let logical = key
                        .strip_prefix(&namespace)
                        .and_then(|s| s.strip_prefix(':'))
                        .unwrap_or(&key)
                        .to_string();
                    results.push((logical, value));
                }
            }
            cursor = next_cursor;
            if cursor == 0 {
                break;
            }
        }
        Ok(results)
    }
}
