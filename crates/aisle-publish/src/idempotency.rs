//! 基于 `ce-id` 的幂等检查辅助（注入的 KV/db 存储接口）。
//!
//! 队列语义是「至少一次」：同一条消息重投时会带相同 `ce-id`；函数侧用本模块的
//! `IdempotencyGuard` 保证恰好成功处理一次。生产存储用 `db` 事务表（绝对不能丢）
//! 或 `kv` 短 TTL 集合（可重建去重窗口）。

use std::sync::Mutex;
use std::time::{Duration, Instant};

use async_trait::async_trait;

use crate::{Error, Result};

/// 幂等键存储（注入）：`claim` 必须是原子的，只有一个调用方得到 `true`。
#[async_trait]
pub trait IdempotencyStore: Send + Sync {
    /// 尝试占用 `key`；首次返回 `true`，已存在返回 `false`。
    ///
    /// 语义：若上一次处理失败并释放了 `key`，本次可以再次占用。
    async fn claim(&self, key: &str, ttl: Duration) -> Result<bool>;
    /// 释放 `key`（处理失败时调用，使重投可以重新尝试）。
    async fn release(&self, key: &str) -> Result<()>;
    /// 标记 `key` 已完成（重投直接跳过）。
    async fn complete(&self, key: &str, ttl: Duration) -> Result<()>;
}

/// 一次处理的结论。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotentOutcome<T> {
    /// 本次真正执行了处理器。
    Executed(T),
    /// 已完成过，跳过（重复投递）。
    DuplicateSkipped,
}

/// 幂等保护器：把「先占键 → 处理 → 成功标记 / 失败释放」封装成不可误用的调用形式。
pub struct IdempotencyGuard<'a> {
    store: &'a dyn IdempotencyStore,
    ttl: Duration,
}

impl<'a> IdempotencyGuard<'a> {
    pub fn new(store: &'a dyn IdempotencyStore, ttl: Duration) -> Self {
        Self { store, ttl }
    }

    /// 以 `key`（通常是 CloudEvent `ce-id`）去重执行 `handler`。
    ///
    /// - 若已成功完成过：返回 `DuplicateSkipped`；
    /// - 若首次/前次未完成：执行 `handler`；成功则 `complete`，失败则 `release` 使重投可重试。
    pub async fn run<T, F, Fut>(
        &self,
        key: &str,
        handler: F,
    ) -> Result<IdempotentOutcome<T>>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<T>>,
    {
        if key.trim().is_empty() {
            return Err(Error::Event("幂等键（ce-id）不能为空".into()));
        }
        if !self.store.claim(key, self.ttl).await? {
            return Ok(IdempotentOutcome::DuplicateSkipped);
        }
        match handler().await {
            Ok(v) => {
                self.store.complete(key, self.ttl).await?;
                Ok(IdempotentOutcome::Executed(v))
            }
            Err(e) => {
                // 失败：释放认领，使下一次重投能重试。
                let _ = self.store.release(key).await;
                Err(e)
            }
        }
    }
}

/// 内存实现（测试/单机开发用；生产用 db/kv）。
///
/// 状态：`InProgress` / `Done`；过期后自动清理。
#[derive(Debug, Default)]
pub struct MemoryIdempotencyStore {
    entries: Mutex<std::collections::HashMap<String, Entry>>,
}

#[derive(Debug)]
enum Entry {
    InProgress(Instant),
    Done(Instant),
}

impl MemoryIdempotencyStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// 清理过期项（惰性），返回清理数量。
    pub fn purge_expired(&self) -> usize {
        let now = Instant::now();
        let mut map = self.entries.lock().unwrap();
        let before = map.len();
        map.retain(|_, e| match e {
            Entry::InProgress(t) | Entry::Done(t) => *t > now,
        });
        before - map.len()
    }
}

#[async_trait]
impl IdempotencyStore for MemoryIdempotencyStore {
    async fn claim(&self, key: &str, ttl: Duration) -> Result<bool> {
        let now = Instant::now();
        let mut map = self.entries.lock().unwrap();
        match map.get(key) {
            Some(Entry::Done(t)) if *t > now => Ok(false),
            Some(Entry::InProgress(_)) => Ok(false),
            _ => {
                map.insert(key.to_string(), Entry::InProgress(now + ttl));
                Ok(true)
            }
        }
    }

    async fn release(&self, key: &str) -> Result<()> {
        self.entries.lock().unwrap().remove(key);
        Ok(())
    }

    async fn complete(&self, key: &str, ttl: Duration) -> Result<()> {
        let now = Instant::now();
        self.entries
            .lock()
            .unwrap()
            .insert(key.to_string(), Entry::Done(now + ttl));
        Ok(())
    }
}
