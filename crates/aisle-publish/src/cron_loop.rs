//! Cron 后台调度循环（Knative PingSource 子集 + `CronDedupStore` 全网防重）。
//!
//! 语义：
//! - 用 `croner` 按 `schedule` + `timezone` 计算命中时刻；支持 `SystemCronClock`（真实时间）
//!   与 `ManualClock`（测试可推进时钟）或任何实现 `CronClock` 的自定义时钟；
//! - 每次唤醒枚举 `(上次检查时刻, 当前时刻]` 内的全部命中槽，避免睡眠晚醒漏触发；
//! - 每个命中槽先向 `CronDedupStore` 发起 `(job_id, slot)` 唯一认领，**只有认领成功的那台
//!   节点**生成 `dev.knative.sources.ping` CloudEvent 并 POST 到目标函数；认领失败跳过；
//! - CloudEvent `id` 固定为 `<job_id>@<slot>`（即使极端重发函数侧也能按 `ce-id` 幂等）；
//! - 取消令牌触发后立即退出循环，不再产生新投递。

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::events::{post_event, CronDedupStore, CronSlot, PingSource};
use crate::sandbox::{CancelHandle, CancelToken};
use crate::{Error, Result};

/// 时钟抽象（供 Cron 调度 loop 注入）。
#[async_trait]
pub trait CronClock: Send + Sync {
    /// 当前 UTC 时间。
    fn now(&self) -> DateTime<Utc>;
    /// 等待到 `target`（或至多 `max_wait` 时长），可被时钟推进唤醒。
    async fn sleep_until(&self, target: DateTime<Utc>, max_wait: Duration);
}

/// 系统真实时钟。
#[derive(Debug, Default, Clone)]
pub struct SystemCronClock;

#[async_trait]
impl CronClock for SystemCronClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }

    async fn sleep_until(&self, target: DateTime<Utc>, max_wait: Duration) {
        let delta = (target - Utc::now()).to_std().unwrap_or(Duration::ZERO);
        let wait = delta.min(max_wait);
        tokio::time::sleep(wait).await;
    }
}

/// 可手动推进的测试时钟：基于 `tokio::sync::watch` 广播拨动事件，无丢失唤醒。
#[derive(Debug)]
pub struct ManualClock {
    inner: Arc<ManualClockInner>,
}

#[derive(Debug)]
struct ManualClockInner {
    time: Mutex<DateTime<Utc>>,
    tx: tokio::sync::watch::Sender<u64>,
}

impl ManualClock {
    pub fn new(start: DateTime<Utc>) -> Self {
        let (tx, _) = tokio::sync::watch::channel(0u64);
        Self {
            inner: Arc::new(ManualClockInner {
                time: Mutex::new(start),
                tx,
            }),
        }
    }

    /// 把时间向前（或向后）拨动 `delta`，并唤醒所有等待中的调度器。
    pub fn advance(&self, delta: chrono::TimeDelta) {
        {
            let mut t = self.inner.time.lock().unwrap();
            *t = (*t + delta).max(DateTime::UNIX_EPOCH);
        }
        self.bump();
    }

    /// 直接设置当前时间并唤醒。
    pub fn set(&self, t: DateTime<Utc>) {
        {
            let mut cur = self.inner.time.lock().unwrap();
            *cur = t;
        }
        self.bump();
    }

    fn bump(&self) {
        self.inner.tx.send_modify(|v| *v = v.wrapping_add(1));
    }
}

#[async_trait]
impl CronClock for ManualClock {
    fn now(&self) -> DateTime<Utc> {
        *self.inner.time.lock().unwrap()
    }

    async fn sleep_until(&self, target: DateTime<Utc>, max_wait: Duration) {
        let now = self.now();
        let delta = (target - now).to_std().unwrap_or(Duration::ZERO);
        let wait = delta.min(max_wait);
        // 先订阅再 select，确保 advance 发生在 select 之前也能被 changed() 捕获。
        let mut rx = self.inner.tx.subscribe();
        tokio::select! {
            _ = tokio::time::sleep(wait) => {}
            _ = rx.changed() => {}
        }
    }
}

/// Cron 调度器运行统计。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CronSchedulerStats {
    /// 枚举到的命中槽数。
    pub due_slots: u64,
    /// 通过 `(job_id, slot)` 唯一认领成功的次数（即本实例发起的触发次数）。
    pub claimed: u64,
    /// 认领失败（被其他实例认领）而跳过的次数。
    pub skipped_by_dedup: u64,
    /// HTTP 投递 2xx 次数。
    pub delivered_ok: u64,
    /// HTTP 投递非 2xx 或传输错误次数。
    pub delivery_failed: u64,
}

/// 单个 PingSource 的后台调度器。
pub struct CronScheduler {
    ping: PingSource,
    dedup: Arc<dyn CronDedupStore>,
    clock: Arc<dyn CronClock>,
    http_client: reqwest::Client,
    target_port: u16,
    target_path: String,
    delivery_timeout: Duration,
    /// 单次最长等待（真实时钟下作为兜底轮询间隔；手动时钟下靠 watch 唤醒所以可设大）。
    max_sleep: Duration,
    /// 目标事件 subject（默认取 `ping.id`）。
    subject: Option<String>,
}

impl CronScheduler {
    pub fn new(
        ping: PingSource,
        dedup: Arc<dyn CronDedupStore>,
        clock: Arc<dyn CronClock>,
        target_port: u16,
    ) -> Self {
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("构建 cron 投递 HTTP client");
        Self {
            subject: Some(ping.id.clone()),
            ping,
            dedup,
            clock,
            http_client: client,
            target_port,
            target_path: "/".into(),
            delivery_timeout: Duration::from_secs(30),
            max_sleep: Duration::from_millis(500),
        }
    }

    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.target_path = path.into();
        self
    }

    pub fn with_delivery_timeout(mut self, timeout: Duration) -> Self {
        self.delivery_timeout = timeout;
        self
    }

    pub fn with_max_sleep(mut self, max_sleep: Duration) -> Self {
        self.max_sleep = max_sleep.max(Duration::from_millis(1));
        self
    }

    /// 启动后台调度循环。
    pub fn start(self) -> CronSchedulerHandle {
        let (cancel, cancel_handle) = crate::sandbox::cancel_pair();
        let task = tokio::spawn(self.run_loop(cancel));
        CronSchedulerHandle {
            cancel: cancel_handle,
            join: Some(task),
        }
    }

    async fn run_loop(self, cancel: CancelToken) -> CronSchedulerStats {
        let mut stats = CronSchedulerStats::default();
        // 从启动时刻往后算：重启不补发历史槽（如需补发可让时钟回拨到窗口前再 set）。
        let mut last_check = self.clock.now();
        loop {
            if cancel.is_cancelled() {
                break;
            }
            let now = self.clock.now();
            if now > last_check {
                // 枚举 (last_check, now] 区间所有命中点，防止晚醒漏槽。
                match self.ping.schedule.occurrences_between(last_check, now) {
                    Ok(hits) => {
                        last_check = now;
                        for hit in hits {
                            if cancel.is_cancelled() {
                                return stats;
                            }
                            stats.due_slots += 1;
                            let slot = CronSlot(hit);
                            // 唯一认领：只有认领成功才生成并 POST 事件。
                            let claimed = match self.dedup.try_claim_slot(&self.ping.id, &slot).await {
                                Ok(c) => c,
                                Err(_) => false,
                            };
                            if !claimed {
                                stats.skipped_by_dedup += 1;
                                continue;
                            }
                            if cancel.is_cancelled() {
                                return stats;
                            }
                            stats.claimed += 1;
                            let event = match self.ping.build_event(&slot, self.subject.as_deref()) {
                                Ok(e) => e,
                                Err(_) => {
                                    stats.delivery_failed += 1;
                                    continue;
                                }
                            };
                            let res = tokio::select! {
                                biased;
                                _ = cancel.cancelled() => return stats,
                                r = post_event(
                                    &self.http_client,
                                    self.target_port,
                                    &self.target_path,
                                    &event,
                                    self.delivery_timeout,
                                ) => r,
                            };
                            match res {
                                Ok(r) if r.is_ack() => stats.delivered_ok += 1,
                                _ => stats.delivery_failed += 1,
                            }
                        }
                    }
                    Err(_) => {
                        last_check = now;
                    }
                }
            } else if now < last_check {
                // 时钟回拨：把基准时间同步到新当前时刻，从新时刻继续往后调度。
                last_check = now;
            }

            // 睡到下一个命中点（或 max_sleep 兜底上限），期间可被 cancel 立即打断。
            let next_target = match self.ping.schedule.next_after(now) {
                Ok(t) => t,
                Err(_) => {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                    }
                    continue;
                }
            };
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = self.clock.sleep_until(next_target, self.max_sleep) => {}
            }
        }
        stats
    }
}

/// Cron 调度器后台句柄。
pub struct CronSchedulerHandle {
    cancel: CancelHandle,
    join: Option<tokio::task::JoinHandle<CronSchedulerStats>>,
}

impl CronSchedulerHandle {
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    /// 取消并等待循环退出。
    pub async fn shutdown(mut self) -> Result<CronSchedulerStats> {
        self.cancel.cancel();
        let join = self.join.take().expect("shutdown 只能调用一次");
        join.await
            .map_err(|e| Error::Event(format!("cron 调度任务异常退出: {e}")))
    }
}
