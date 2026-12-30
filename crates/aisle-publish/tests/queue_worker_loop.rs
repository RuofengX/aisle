//! 队列常驻消费驱动测试：
//! - BLMOVE + 每 worker processing 列表 + 2xx 确认 / 失败重投；
//! - 第 3 条先 500 后 200 重投后函数侧按 `ce-id` 恰好成功一次；
//! - worker 取消后立即停止、绝不在取消后确认在途消息；超时回收残留后由新 worker 重投成功。

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use aisle_publish::idempotency::{IdempotencyGuard, IdempotentOutcome, MemoryIdempotencyStore};
use aisle_publish::queue_worker::{
    InMemoryReliableQueue, QueueConsumerSource, QueueMessage, QueueWorker, QueueWorkerConfig,
};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};

#[derive(Clone)]
struct FnState {
    idem: Arc<MemoryIdempotencyStore>,
    seen_ids: Arc<Mutex<Vec<String>>>,
    failed_once: Arc<Mutex<HashSet<String>>>,
    succeeded_effects: Arc<AtomicUsize>,
    /// 特殊处理：若消息含 `BLOCK_ME`，第一次先计数通知测试再 sleep 5s，第二次直接放行。
    block_notify: Option<Arc<tokio::sync::Notify>>,
    block_count: Arc<AtomicUsize>,
}

async fn fn_handler(
    State(st): State<FnState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> StatusCode {
    assert_eq!(headers["ce-specversion"], "1.0");
    assert_eq!(headers["ce-type"], "dev.aisle.queue.message");
    let ce_id = headers["ce-id"].to_str().unwrap().to_string();
    st.seen_ids.lock().unwrap().push(ce_id.clone());

    let text = String::from_utf8_lossy(&body).to_string();
    if text.starts_with("BLOCK_ME") && st.block_count.fetch_add(1, Ordering::SeqCst) == 0 {
        if let Some(n) = &st.block_notify {
            n.notify_waiters();
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }

    let guard = IdempotencyGuard::new(st.idem.as_ref(), Duration::from_secs(120));
    let effects = st.succeeded_effects.clone();
    let fail_once = st.failed_once.clone();
    let id = ce_id.clone();
    let should_fail_first = text.starts_with("FAIL_ONCE");
    let res = guard
        .run(&ce_id, move || async move {
            if should_fail_first && fail_once.lock().unwrap().insert(id) {
                return Err(aisle_publish::Error::Event("第 3 条首次故意失败 500".into()));
            }
            effects.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .await;
    match res {
        Ok(IdempotentOutcome::Executed(_)) | Ok(IdempotentOutcome::DuplicateSkipped) => StatusCode::OK,
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

async fn spawn_fn_server(st: FnState) -> (u16, tokio::task::JoinHandle<()>) {
    let app = axum::Router::new().fallback(fn_handler).with_state(st);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (port, handle)
}

async fn wait_for(pred: impl Fn() -> bool, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    pred()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queue_worker_third_message_500_then_200_exactly_once_effect() {
    let idem = Arc::new(MemoryIdempotencyStore::new());
    let st = FnState {
        idem,
        seen_ids: Arc::new(Mutex::new(Vec::new())),
        failed_once: Arc::new(Mutex::new(HashSet::new())),
        succeeded_effects: Arc::new(AtomicUsize::new(0)),
        block_notify: None,
        block_count: Arc::new(AtomicUsize::new(0)),
    };
    let effects = st.succeeded_effects.clone();
    let seen = st.seen_ids.clone();
    let (port, server) = spawn_fn_server(st).await;

    let queue = Arc::new(InMemoryReliableQueue::new());
    // 第 3 条（索引 2）标记为首次失败。
    for i in 0..10 {
        let payload = if i == 2 {
            b"FAIL_ONCE third message".to_vec()
        } else {
            format!("job-{i}").into_bytes()
        };
        let mut msg = QueueMessage::new(format!("job-{i}"), payload);
        // 固定第 3 条的 ce-id 便于精确断言。
        if i == 2 {
            msg.ce_id = "ce-msg-3".into();
        }
        queue.push(msg);
    }

    // 启动 2 个常驻 worker 共享队列，各自独立 processing 列表。
    let mut handles = Vec::new();
    for name in ["w-alpha", "w-beta"] {
        let cfg = QueueWorkerConfig {
            worker_id: name.into(),
            event_source: "/queue/jobs".into(),
            target_path: "/".into(),
            poll_timeout: Duration::from_millis(150),
            delivery_timeout: Duration::from_secs(5),
            visibility_timeout: Duration::from_secs(15),
            requeue_delay: Duration::from_millis(50),
            reclaim_interval: Duration::from_millis(300),
        };
        let worker = QueueWorker::new(cfg, queue.clone(), port);
        handles.push(worker.start());
    }

    // 等待 10 条全部被确认（队列清空、processing 清空）。
    let drained = wait_for(
        || queue.ready_len() == 0 && queue.processing_total() == 0 && queue.acked_ids().len() == 10,
        Duration::from_secs(10),
    )
    .await;
    assert!(drained, "队列应在超时前消费完毕: acked={:?}, proc={}", queue.acked_ids(), queue.processing_total());

    let mut total_acked = 0;
    let mut total_requeued = 0;
    for h in handles {
        let stats = h.shutdown().await.unwrap();
        total_acked += stats.acked;
        total_requeued += stats.requeued;
    }
    assert_eq!(total_acked, 10, "10 条消息都应被 2xx 确认一次");
    assert_eq!(total_requeued, 1, "只有第 3 条被重投一次");
    assert_eq!(effects.load(Ordering::SeqCst), 10, "业务副作用必须恰好执行 10 次（不多不少）");

    // 函数侧收到的第 3 条 ce-id 恰好两次且值相同。
    let ids = seen.lock().unwrap().clone();
    assert_eq!(ids.iter().filter(|id| *id == "ce-msg-3").count(), 2);
    assert_eq!(ids.len(), 11);
    server.abort();
}

/// 统计 ack 调用的包装队列（直接观察底层 ack 有没有在取消后被调用）。
struct CountingAckQueue {
    inner: Arc<InMemoryReliableQueue>,
    ack_calls: AtomicUsize,
}

#[async_trait]
impl QueueConsumerSource for CountingAckQueue {
    async fn blmove(&self, worker_id: &str, timeout: Duration) -> aisle_publish::Result<Option<QueueMessage>> {
        self.inner.blmove(worker_id, timeout).await
    }
    async fn ack(&self, worker_id: &str, ce_id: &str) -> aisle_publish::Result<()> {
        self.ack_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.ack(worker_id, ce_id).await
    }
    async fn requeue(&self, worker_id: &str, ce_id: &str, delay: Duration) -> aisle_publish::Result<()> {
        self.inner.requeue(worker_id, ce_id, delay).await
    }
    async fn reclaim_expired(&self, visibility_timeout: Duration) -> aisle_publish::Result<usize> {
        self.inner.reclaim_expired(visibility_timeout).await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_worker_stops_without_acking_and_expired_message_is_recovered() {
    let st = FnState {
        idem: Arc::new(MemoryIdempotencyStore::new()),
        seen_ids: Arc::new(Mutex::new(Vec::new())),
        failed_once: Arc::new(Mutex::new(HashSet::new())),
        succeeded_effects: Arc::new(AtomicUsize::new(0)),
        block_notify: None,
        block_count: Arc::new(AtomicUsize::new(0)),
    };
    let block_count = st.block_count.clone();
    let effects = st.succeeded_effects.clone();
    let (port, server) = spawn_fn_server(st).await;

    let inner = Arc::new(InMemoryReliableQueue::new());
    let counting = Arc::new(CountingAckQueue {
        inner: inner.clone(),
        ack_calls: AtomicUsize::new(0),
    });
    let slow = QueueMessage::new("slow-msg", b"BLOCK_ME slow payload".to_vec());
    let slow_ce = slow.ce_id.clone();
    inner.push(slow);

    let cfg = QueueWorkerConfig {
        worker_id: "w-cancel".into(),
        event_source: "/queue/test".into(),
        target_path: "/".into(),
        poll_timeout: Duration::from_millis(200),
        delivery_timeout: Duration::from_secs(15), // 比服务端 5s sleep 长得多
        visibility_timeout: Duration::from_millis(300),
        requeue_delay: Duration::from_millis(50),
        reclaim_interval: Duration::from_secs(60), // 本测试手动触发回收，验证隔离性
    };
    let worker = QueueWorker::new(cfg.clone(), counting.clone(), port);
    let handle = worker.start();

    // 等函数确实开始处理 slow-msg。
    assert!(
        wait_for(|| block_count.load(Ordering::SeqCst) == 1, Duration::from_secs(3)).await,
        "函数应已收到并阻塞在 slow-msg"
    );

    // 取消 worker：必须立即退出（不傻等 5s 或 15s HTTP 超时）。
    let start = Instant::now();
    let stats = tokio::time::timeout(Duration::from_secs(2), handle.shutdown())
        .await
        .expect("取消后 worker 必须在 2 秒内退出，不等待在途 HTTP 结束")
        .unwrap();
    assert!(start.elapsed() < Duration::from_millis(1500));
    assert_eq!(stats.acked, 0, "取消前未完成的 slow 消息绝不能被确认");
    assert_eq!(counting.ack_calls.load(Ordering::SeqCst), 0, "底层 ack 调用次数必须为 0");

    // 取消后继续观察 200ms，不得再出现任何新的确认。
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(counting.ack_calls.load(Ordering::SeqCst), 0, "取消后不再产生任何确认");

    // slow 消息仍在 w-cancel 的 processing 列表里（未丢失）；租约过期后回收重入主队列。
    assert_eq!(inner.processing_total(), 1);
    tokio::time::sleep(Duration::from_millis(120)).await; // 确保超过 300ms visibility_timeout
    let reclaimed = counting.reclaim_expired(Duration::from_millis(300)).await.unwrap();
    assert_eq!(reclaimed, 1, "超时的 processing 消息应被回收重入主队列");
    assert_eq!(inner.ready_len(), 1);
    assert_eq!(inner.processing_total(), 0);

    // 启动新 worker 接管回收回来的消息：第二次 BLOCK_ME 不阻塞，返回 200 并确认。
    let mut recovery_cfg = cfg.clone();
    recovery_cfg.worker_id = "w-recovery".into();
    recovery_cfg.reclaim_interval = Duration::from_millis(200);
    let recovery = QueueWorker::new(recovery_cfg, counting.clone(), port).start();
    let ok = wait_for(|| inner.acked_ids().contains(&slow_ce), Duration::from_secs(3)).await;
    assert!(ok, "回收后的消息应由新 worker 成功处理并确认");
    assert_eq!(effects.load(Ordering::SeqCst), 1, "slow 消息业务副作用恰好成功一次");
    let rstats = recovery.shutdown().await.unwrap();
    assert_eq!(rstats.acked, 1);
    server.abort();
}
