//! Cron 后台调度 loop 测试：
//! - 多实例共享 `CronDedupStore` 时同一 `(job_id, 时间槽)` 只触发一次；
//! - 注入 `ManualClock` 短周期测试（推进时钟唤醒、同一分钟不重复、取消即停不触发）；
//! - 真实系统时钟下秒级 cron 触发且不重复，取消后不再收到事件。

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{TimeDelta, TimeZone, Utc};
use aisle_publish::cron_loop::{CronClock, CronScheduler, ManualClock, SystemCronClock};
use aisle_publish::events::{
    event_from_http, parse_schedule, CronDedupStore, CronSlot, PingSource,
};
use axum::http::StatusCode;

/// 内存 `(job_id, slot)` 唯一认领存储（模拟 db 唯一键插入）。
#[derive(Default)]
struct SharedDedup {
    keys: Mutex<HashSet<(String, String)>>,
    granted: AtomicUsize,
    attempts: AtomicUsize,
}

#[async_trait]
impl CronDedupStore for SharedDedup {
    async fn try_claim_slot(&self, job_id: &str, slot: &CronSlot) -> aisle_publish::Result<bool> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        let ok = self
            .keys
            .lock()
            .unwrap()
            .insert((job_id.to_string(), slot.slot_id()));
        if ok {
            self.granted.fetch_add(1, Ordering::SeqCst);
        }
        Ok(ok)
    }
}

struct Receiver {
    events: Arc<Mutex<Vec<(String, String, String, Vec<u8>)>>>,
}

async fn receive_ce(
    axum::extract::State(st): axum::extract::State<Arc<Receiver>>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> StatusCode {
    assert_eq!(headers["ce-specversion"], "1.0");
    assert_eq!(headers["ce-type"], "dev.knative.sources.ping");
    let ev = event_from_http(&headers, body.to_vec()).expect("合法 CloudEvent binary 请求");
    let env = aisle_publish::events::EventEnvelope::from_event(ev);
    st.events.lock().unwrap().push((
        env.id,
        env.source,
        env.ty,
        body.to_vec(),
    ));
    StatusCode::OK
}

async fn spawn_receiver() -> (u16, Arc<Receiver>, tokio::task::JoinHandle<()>) {
    let state = Arc::new(Receiver {
        events: Arc::new(Mutex::new(Vec::new())),
    });
    let app = axum::Router::new()
        .fallback(receive_ce)
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (port, state, handle)
}

async fn wait_until(pred: impl Fn() -> bool, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    pred()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn manual_clock_three_instances_dedup_once_per_slot_and_stop_on_cancel() {
    let (port, rx, server) = spawn_receiver().await;
    let start = Utc.with_ymd_and_hms(2026, 6, 1, 11, 59, 50).unwrap();
    let clock = Arc::new(ManualClock::new(start));
    let dedup = Arc::new(SharedDedup::default());

    let mut handles = Vec::new();
    for _ in 0..3 {
        let ping = PingSource {
            id: "nightly-cleanup".into(),
            schedule: parse_schedule("* * * * *", Some("UTC")).unwrap(),
            data: Some(serde_json::json!({"kind": "cleanup"})),
            source: "/cron/team.api/nightly-cleanup".into(),
        };
        let clock_dyn: Arc<dyn CronClock> = clock.clone();
        let scheduler = CronScheduler::new(ping, dedup.clone(), clock_dyn, port)
            .with_path("/events")
            .with_max_sleep(Duration::from_secs(5));
        handles.push(scheduler.start());
    }

    // 从 11:59:50 推进到 12:00:10（跨过 12:00:00 槽）。
    clock.advance(TimeDelta::seconds(20));
    assert!(
        wait_until(|| rx.events.lock().unwrap().len() == 1, Duration::from_secs(3)).await,
        "12:00:00 槽应触发一次"
    );
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(rx.events.lock().unwrap().len(), 1, "三台实例同一槽只能收到一次 POST");
    assert_eq!(dedup.granted.load(Ordering::SeqCst), 1, "(job, slot) 只被一个实例认领");
    {
        let events = rx.events.lock().unwrap();
        assert_eq!(events[0].0, "nightly-cleanup@2026-06-01T12:00:00Z");
        assert_eq!(events[0].1, "/cron/team.api/nightly-cleanup");
        assert_eq!(events[0].2, "dev.knative.sources.ping");
        let body: serde_json::Value = serde_json::from_slice(&events[0].3).unwrap();
        assert_eq!(body["kind"], "cleanup");
    }

    // 推进到下一分钟 12:01:10（跨 12:01:00 槽）。
    clock.advance(TimeDelta::seconds(60));
    assert!(wait_until(|| rx.events.lock().unwrap().len() == 2, Duration::from_secs(3)).await);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(rx.events.lock().unwrap().len(), 2, "下一槽全网也只多一条");
    assert_eq!(dedup.granted.load(Ordering::SeqCst), 2);
    assert_eq!(
        rx.events.lock().unwrap()[1].0,
        "nightly-cleanup@2026-06-01T12:01:00Z"
    );

    // 同一分钟内继续推进时间：不重复触发。
    clock.advance(TimeDelta::seconds(30));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(rx.events.lock().unwrap().len(), 2);

    // 取消全部实例。
    let mut total_claimed = 0u64;
    let mut total_skipped = 0u64;
    for h in handles {
        let stats = h.shutdown().await.unwrap();
        total_claimed += stats.claimed;
        total_skipped += stats.skipped_by_dedup;
    }
    assert_eq!(total_claimed, 2, "3 个实例合计认领成功数恰好等于发出的槽数");
    assert!(total_skipped >= 2, "其余实例必须通过 dedup 跳过: {total_skipped}");

    // 取消后推进时钟跨过下一个触发点：不再产生任何触发与投递。
    clock.advance(TimeDelta::seconds(60));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(rx.events.lock().unwrap().len(), 2, "取消后即使跨过新 cron 槽也不再触发");
    assert_eq!(dedup.granted.load(Ordering::SeqCst), 2);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn system_clock_real_time_cron_triggers_unique_slots_and_stops() {
    let (port, rx, server) = spawn_receiver().await;
    let dedup = Arc::new(SharedDedup::default());
    // 每秒触发一次（6 字段 cron），真实时钟跑约 2.4 秒应命中至少 2 个秒槽。
    let ping = PingSource {
        id: "heartbeat".into(),
        schedule: parse_schedule("* * * * * *", Some("UTC")).unwrap(),
        data: Some(serde_json::json!({"beat": true})),
        source: "/cron/team.api/heartbeat".into(),
    };
    let clock: Arc<dyn CronClock> = Arc::new(SystemCronClock);
    let scheduler = CronScheduler::new(ping, dedup.clone(), clock, port)
        .with_max_sleep(Duration::from_millis(100));
    let handle = scheduler.start();

    tokio::time::sleep(Duration::from_millis(2400)).await;
    let count_before_cancel = rx.events.lock().unwrap().len();
    assert!(count_before_cancel >= 2, "2.4 秒内秒级 cron 至少触发 2 次，实际 {count_before_cancel}");

    // 所有事件 ID 必须互不相同（每个秒槽一次）。
    let ids: Vec<String> = rx.events.lock().unwrap().iter().map(|e| e.0.clone()).collect();
    let unique: HashSet<_> = ids.iter().collect();
    assert_eq!(unique.len(), ids.len(), "ce-id 不得重复: {ids:?}");

    let stats = handle.shutdown().await.unwrap();
    assert_eq!(stats.claimed as usize, count_before_cancel);

    // 取消后再等超过一个周期：计数不再变化。
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert_eq!(rx.events.lock().unwrap().len(), count_before_cancel, "取消后不应再有新投递");
    server.abort();
}
