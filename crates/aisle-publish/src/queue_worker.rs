//! 队列常驻消费驱动（对应 `cache.md` 的 `BLMOVE` + 每 worker processing 列表 + 超时回收）。
//!
//! 模型：
//! - worker 通过 [`QueueConsumerSource::blmove`] 把消息从主队列原子挪进自己的
//!   `worker_id` processing 列表；
//! - 消息封装为 CloudEvent（binary content mode）POST 给函数实例 `http://127.0.0.1:<PORT><path>`；
//! - **只有收到 HTTP 2xx 才调用 `ack`（LREM）**；非 2xx、超时或网络错误按策略重新入队
//!   （带延迟），未处理掉的 processing 残留由周期回收（`reclaim_expired`）挪回主队列；
//! - 取消语义：`cancel` 后 worker 立即退出循环，**绝不确认在途消息**；函数侧用 `ce-id`
//!   （见 `idempotency` 模块）做幂等去重，保证至少一次投递下业务恰好成功一次。

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;

use crate::events::{post_event, DeliveryResult, QUEUE_EVENT_TYPE};
use crate::sandbox::{CancelHandle, CancelToken};
use crate::{Error, Result};

/// 抽象队列接口（生产由 `kv`/`queue` 的 `BLMOVE`/`LREM` 适配器实现）。
///
/// 所有 ID 语义都对应队列消息/CloudEvent 的 `ce-id`：重投时 `ce-id` 必须不变。
#[async_trait]
pub trait QueueConsumerSource: Send + Sync {
    /// `BLMOVE` 语义：从主队列弹出一条消息并原子移入 `worker_id` 的 processing 列表。
    ///
    /// 最多阻塞 `timeout`；期间无消息返回 `Ok(None)`。
    async fn blmove(&self, worker_id: &str, timeout: Duration) -> Result<Option<QueueMessage>>;

    /// `LREM` 语义：从 `worker_id` 的 processing 列表移除已确认消息（仅在 HTTP 2xx 后调用）。
    async fn ack(&self, worker_id: &str, ce_id: &str) -> Result<()>;

    /// 将 `worker_id` processing 列表中的指定消息按延迟重新投回主队列。
    ///
    /// 延迟期间消息不可见（不立即触发忙循环重投），到期后重新可被 `blmove` 拉取。
    async fn requeue(&self, worker_id: &str, ce_id: &str, delay: Duration) -> Result<()>;

    /// 回收超时未确认的 processing 项：所有 worker 取出超过 `visibility_timeout`
    /// 仍未 ack 的消息挪回主队列（处理 worker 崩溃/被杀/取消残留）。
    ///
    /// 返回回收条数。
    async fn reclaim_expired(&self, visibility_timeout: Duration) -> Result<usize>;
}

/// 队列消息（与 `events` 模块的字段一致，独立定义避免字段公开性耦合）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueMessage {
    /// 队列侧消息标识（用于日志/subject）。
    pub message_id: String,
    /// CloudEvent `ce-id`；若未显式给出则取 `message_id`（重投间保持不变）。
    pub ce_id: String,
    /// 原始载荷字节。
    pub payload: Vec<u8>,
    /// `datacontenttype`。
    pub content_type: Option<String>,
}

impl QueueMessage {
    pub fn new(message_id: impl Into<String>, payload: Vec<u8>) -> Self {
        let id = message_id.into();
        Self {
            message_id: id.clone(),
            ce_id: id,
            payload,
            content_type: None,
        }
    }
}

#[derive(Debug)]
struct ProcessingEntry {
    msg: QueueMessage,
    claimed_at: Instant,
}

#[derive(Debug, Default)]
struct QueueInner {
    /// 主队列（就绪列表）。
    ready: VecDeque<QueueMessage>,
    /// 延迟重投队列：(可见时刻, 消息)。
    delayed: Vec<(Instant, QueueMessage)>,
    /// 每 worker 独立 processing 列表。
    processing: BTreeMap<String, Vec<ProcessingEntry>>,
    /// 累计确认的消息（用于测试观察）。
    acked_log: Vec<String>,
}

/// 内存可靠队列（测试与单机内嵌模式使用）。
///
/// 行为对齐 `cache.md`：BLMOVE 原子挪入 processing、LREM 确认、processing 超时回收、
/// 失败延迟重投（基于真实单调时钟 `Instant`）。
#[derive(Debug, Default)]
pub struct InMemoryReliableQueue {
    inner: Mutex<QueueInner>,
    notify: tokio::sync::Notify,
}

impl InMemoryReliableQueue {
    pub fn new() -> Self {
        Self::default()
    }

    /// 生产者向主队列推入消息（类似 `LPUSH`/`RPUSH`）。
    pub fn push(&self, msg: QueueMessage) {
        self.inner.lock().unwrap().ready.push_back(msg);
        self.notify.notify_waiters();
    }

    pub fn push_raw(&self, payload: impl Into<Vec<u8>>) -> String {
        let payload = payload.into();
        let msg = QueueMessage {
            message_id: format!("msg-{}", uuid::Uuid::new_v4().simple()),
            ce_id: format!("ce-{}", uuid::Uuid::new_v4().simple()),
            payload,
            content_type: Some("application/octet-stream".into()),
        };
        let out = msg.message_id.clone();
        self.inner.lock().unwrap().ready.push_back(msg);
        self.notify.notify_waiters();
        out
    }

    /// 主队列当前就绪消息数。
    pub fn ready_len(&self) -> usize {
        self.inner.lock().unwrap().ready.len()
    }

    /// 指定 worker processing 列表中的消息数。
    pub fn processing_len(&self, worker_id: &str) -> usize {
        self.inner
            .lock()
            .unwrap()
            .processing
            .get(worker_id)
            .map(|v| v.len())
            .unwrap_or(0)
    }

    /// 全部 worker processing 列表消息总数。
    pub fn processing_total(&self) -> usize {
        self.inner
            .lock()
            .unwrap()
            .processing
            .values()
            .map(|v| v.len())
            .sum()
    }

    /// 已确认（ack）的消息 `ce-id` 列表（按确认顺序）。
    pub fn acked_ids(&self) -> Vec<String> {
        self.inner.lock().unwrap().acked_log.clone()
    }


    fn promote_delayed_locked(&self, q: &mut QueueInner, now: Instant) {
        let mut remaining = Vec::new();
        let mut promoted = false;
        for (at, msg) in q.delayed.drain(..) {
            if at <= now {
                q.ready.push_back(msg);
                promoted = true;
            } else {
                remaining.push((at, msg));
            }
        }
        q.delayed = remaining;
        if promoted {
            self.notify.notify_waiters();
        }
    }
}

#[async_trait]
impl QueueConsumerSource for InMemoryReliableQueue {
    async fn blmove(&self, worker_id: &str, timeout: Duration) -> Result<Option<QueueMessage>> {
        let deadline = Instant::now() + timeout;
        loop {
            {
                let mut q = self.inner.lock().unwrap();
                let now = Instant::now();
                self.promote_delayed_locked(&mut q, now);
                if let Some(msg) = q.ready.pop_front() {
                    q.processing
                        .entry(worker_id.to_string())
                        .or_default()
                        .push(ProcessingEntry {
                            msg: msg.clone(),
                            claimed_at: now,
                        });
                    return Ok(Some(msg));
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(None);
            }
            // 同时等待新消息到达或 deadline 超时。
            let _ = tokio::time::timeout(remaining, self.notify.notified()).await;
        }
    }

    async fn ack(&self, worker_id: &str, ce_id: &str) -> Result<()> {
        let mut q = self.inner.lock().unwrap();
        if let Some(list) = q.processing.get_mut(worker_id) {
            list.retain(|e| e.msg.ce_id != ce_id);
        }
        // 只记录一次（防重复 ack 日志）。
        if !q.acked_log.iter().any(|id| id == ce_id) {
            q.acked_log.push(ce_id.to_string());
        }
        Ok(())
    }

    async fn requeue(&self, worker_id: &str, ce_id: &str, delay: Duration) -> Result<()> {
        let mut q = self.inner.lock().unwrap();
        let mut removed = None;
        if let Some(list) = q.processing.get_mut(worker_id) {
            if let Some(pos) = list.iter().position(|e| e.msg.ce_id == ce_id) {
                removed = Some(list.remove(pos).msg);
            }
        }
        if let Some(msg) = removed {
            if delay.is_zero() {
                q.ready.push_back(msg);
                drop(q);
                self.notify.notify_waiters();
            } else {
                q.delayed.push((Instant::now() + delay, msg));
            }
        }
        Ok(())
    }

    async fn reclaim_expired(&self, visibility_timeout: Duration) -> Result<usize> {
        let mut q = self.inner.lock().unwrap();
        let now = Instant::now();
        let mut rescued = Vec::new();
        for list in q.processing.values_mut() {
            let mut kept = Vec::new();
            for e in list.drain(..) {
                if now.saturating_duration_since(e.claimed_at) >= visibility_timeout {
                    rescued.push(e.msg);
                } else {
                    kept.push(e);
                }
            }
            *list = kept;
        }
        let n = rescued.len();
        for msg in rescued {
            q.ready.push_back(msg);
        }
        drop(q);
        if n > 0 {
            self.notify.notify_waiters();
        }
        Ok(n)
    }
}

/// 队列消费 worker 配置。
#[derive(Debug, Clone)]
pub struct QueueWorkerConfig {
    /// worker 唯一标识：同时作为 processing 列表的后缀（每 worker 独立 processing 列表）。
    pub worker_id: String,
    /// CloudEvent `source`（如 `/queue/jobs`）。
    pub event_source: String,
    /// POST 到函数实例的路径（如 `/` 或 `/events`）。
    pub target_path: String,
    /// `BLMOVE` 单次阻塞拉取超时。
    pub poll_timeout: Duration,
    /// 单次 HTTP POST 超时。
    pub delivery_timeout: Duration,
    /// processing 可见性租约：消息被拉走超过此时长未确认则被回收重投。
    pub visibility_timeout: Duration,
    /// 非 2xx / 投递失败后的重投延迟。
    pub requeue_delay: Duration,
    /// 周期回收过期 processing 项的检查间隔。
    pub reclaim_interval: Duration,
}

impl Default for QueueWorkerConfig {
    fn default() -> Self {
        Self {
            worker_id: format!("worker-{}", uuid::Uuid::new_v4().simple()),
            event_source: "/queue/aisle-publish".into(),
            target_path: "/".into(),
            poll_timeout: Duration::from_millis(300),
            delivery_timeout: Duration::from_secs(30),
            visibility_timeout: Duration::from_secs(60),
            requeue_delay: Duration::from_millis(200),
            reclaim_interval: Duration::from_secs(2),
        }
    }
}

/// 队列 worker 运行统计（join 返回）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueueWorkerStats {
    /// 从队列 BLMOVE 拉到的消息次数。
    pub received: u64,
    /// 收到 HTTP 2xx 并 ack 的次数。
    pub acked: u64,
    /// 非 2xx / 超时 / 网络错误触发重投的次数。
    pub requeued: u64,
    /// 通过 reclaim_expired 回收的过期 processing 条数。
    pub reclaimed_expired: u64,
    /// 因收到取消信号而中断的在途投递次数（未 ack）。
    pub cancelled_inflight: u64,
}

/// 后台队列消费 worker：拉消息 → POST → 2xx 才 ack → 失败重投 → 周期回收过期项。
pub struct QueueWorker {
    config: QueueWorkerConfig,
    source: Arc<dyn QueueConsumerSource>,
    client: reqwest::Client,
    target_port: u16,
}

impl QueueWorker {
    pub fn new(
        config: QueueWorkerConfig,
        source: Arc<dyn QueueConsumerSource>,
        target_port: u16,
    ) -> Self {
        let client = reqwest::Client::builder()
            .no_proxy()
            .build()
            .expect("构建队列投递 HTTP client");
        Self {
            config,
            source,
            client,
            target_port,
        }
    }

    /// 启动后台循环，返回句柄（可取消、可 join 获取统计）。
    pub fn start(self) -> QueueWorkerHandle {
        let (cancel, cancel_handle) = crate::sandbox::cancel_pair();
        let task = tokio::spawn(self.run_loop(cancel));
        QueueWorkerHandle {
            cancel: cancel_handle,
            join: Some(task),
        }
    }

    async fn run_loop(self, cancel: CancelToken) -> QueueWorkerStats {
        let mut stats = QueueWorkerStats::default();
        let mut last_reclaim = Instant::now();
        loop {
            if cancel.is_cancelled() {
                break;
            }
            // 周期性回收超时未确认的 processing 残留（如其他崩溃 worker 留下的）。
            if last_reclaim.elapsed() >= self.config.reclaim_interval {
                if let Ok(n) = self.source.reclaim_expired(self.config.visibility_timeout).await {
                    stats.reclaimed_expired += n as u64;
                }
                last_reclaim = Instant::now();
            }

            // BLMOVE 拉消息（可被 cancel 立即中断）。
            let msg = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                r = self.source.blmove(&self.config.worker_id, self.config.poll_timeout) => {
                    match r {
                        Ok(Some(m)) => m,
                        Ok(None) => continue,
                        Err(_) => {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    }
                }
            };
            stats.received += 1;

            // 构造 CloudEvent：ce-id 使用消息的稳定 ce_id（重投不变）。
            let event = match crate::events::build_event(
                &msg.ce_id,
                &self.config.event_source,
                QUEUE_EVENT_TYPE,
                Some(&msg.message_id),
                chrono::Utc::now(),
                msg.content_type.as_deref(),
                &msg.payload,
            ) {
                Ok(e) => e,
                Err(_) => {
                    // 无法构造信封：重投（不确认）。
                    let _ = self.source.requeue(&self.config.worker_id, &msg.ce_id, self.config.requeue_delay).await;
                    continue;
                }
            };

            // 投递：biased select 保证 cancel 已就绪时优先走取消分支，绝不 ack。
            let delivery = tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    stats.cancelled_inflight += 1;
                    break;
                }
                r = post_event(
                    &self.client,
                    self.target_port,
                    &self.config.target_path,
                    &event,
                    self.config.delivery_timeout,
                ) => r,
            };

            // 二次防线：即使 delivery 与 cancel 同时完成，取消后也不再发任何 ack。
            if cancel.is_cancelled() {
                stats.cancelled_inflight += 1;
                break;
            }

            match delivery {
                Ok(DeliveryResult::Acked { .. }) => {
                    if !cancel.is_cancelled() {
                        if self.source.ack(&self.config.worker_id, &msg.ce_id).await.is_ok() {
                            stats.acked += 1;
                        }
                    }
                }
                _ => {
                    // 非 2xx / 超时 / 传输错误：不确认，按回收策略延迟重入主队列。
                    let _ = self
                        .source
                        .requeue(&self.config.worker_id, &msg.ce_id, self.config.requeue_delay)
                        .await;
                    stats.requeued += 1;
                }
            }
        }
        stats
    }
}

/// 后台队列 worker 句柄。
pub struct QueueWorkerHandle {
    cancel: CancelHandle,
    join: Option<tokio::task::JoinHandle<QueueWorkerStats>>,
}

impl QueueWorkerHandle {
    /// 发送取消信号（非阻塞；后台循环立即退出，不确认在途消息）。
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    /// 取消并等待后台循环退出，返回运行统计。
    pub async fn shutdown(mut self) -> Result<QueueWorkerStats> {
        self.cancel.cancel();
        let join = self.join.take().expect("shutdown 只能调用一次");
        join.await
            .map_err(|e| Error::Runtime(format!("队列 worker 任务异常退出: {e}")))
    }

    /// 不发送取消、仅等待 worker 自行退出（例如外部已持有 token 取消）。
    pub async fn join(mut self) -> Result<QueueWorkerStats> {
        let join = self.join.take().expect("join 只能调用一次");
        join.await
            .map_err(|e| Error::Runtime(format!("队列 worker 任务异常退出: {e}")))
    }
}
