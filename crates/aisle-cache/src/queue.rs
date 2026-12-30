//! 队列可靠消费：BLMOVE + 每 worker 独立 processing 列表 + 超时回收。
//!
//! 消息被 `claim` 移入 processing 列表时写入 8 字节大端时间戳（毫秒）；
//! `ack` 成功后从 processing 删除；若 worker 崩溃（未 ack）超过租约，
//! `reclaim_expired` 把残留项移回主队列尾部重新投递（至少一次语义）。

use crate::engine::CacheEngine;
use bytes::Bytes;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Clone)]
pub struct QueueWorker {
    engine: CacheEngine,
    pub source: Bytes,
    pub processing: Bytes,
    pub lease: Duration,
}

impl QueueWorker {
    pub fn new(engine: CacheEngine, source: impl Into<Bytes>, processing: impl Into<Bytes>, lease: Duration) -> Self {
        Self {
            engine,
            source: source.into(),
            processing: processing.into(),
            lease,
        }
    }

    /// 取一条消息（等价于 BLMOVE source → 本 worker 的 processing 列表）。
    /// 返回 None 表示源队列为空。
    pub async fn claim(&self) -> Result<Option<Bytes>, String> {
        self.engine.queue_claim(&self.source, &self.processing, now_ms()).await
    }

    /// 确认处理成功，从 processing 列表删除。
    pub async fn ack(&self, payload: &Bytes) -> bool {
        self.engine.queue_ack(&self.processing, payload).await
    }

    /// 回收本 worker processing 列表中超过租约的条目，移回源队列。
    pub async fn reclaim_expired(&self) -> usize {
        let cutoff = now_ms().saturating_sub(self.lease.as_millis() as u64);
        self.engine.queue_reclaim(&self.source, &self.processing, cutoff).await
    }
}

/// 后台回收任务：周期性对一组 worker 做超时回收。
#[derive(Clone)]
pub struct Reclaimer {
    workers: Arc<Vec<QueueWorker>>,
    interval: Duration,
}

impl Reclaimer {
    pub fn new(workers: Vec<QueueWorker>, interval: Duration) -> Self {
        Self { workers: Arc::new(workers), interval }
    }

    pub async fn reclaim_once(&self) -> usize {
        let mut total = 0;
        for w in self.workers.iter() {
            total += w.reclaim_expired().await;
        }
        total
    }

    /// 啟動后台循环（返回 JoinHandle，可 abort 停止）。
    pub fn spawn(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(self.interval);
            loop {
                tick.tick().await;
                self.reclaim_once().await;
            }
        })
    }
}
