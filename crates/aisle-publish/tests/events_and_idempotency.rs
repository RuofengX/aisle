//! CloudEvents v1.0.2 binary HTTP POST、PingSource cron + `(job, slot)` 防重、
//! 队列 2xx 确认/失败重投与 `ce-id` 幂等辅助。
//!
//! 用真实本地 HTTP 服务接收请求验证头部与重投行为。

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use aisle_publish::events::{
    build_event, ce_id_from_headers, deliver_queue_message, event_from_http, parse_schedule,
    DeliveryResult, EventEnvelope, PingSource, QueueAck, QueueMessage,
};
use aisle_publish::idempotency::{IdempotencyGuard, IdempotentOutcome, MemoryIdempotencyStore};
use axum::extract::State;
use axum::http::StatusCode;
use chrono::{TimeZone, Utc};

/// 内存防重存储：(job, slot) 唯一。
#[derive(Default)]
struct MemoryCronDedup {
    claimed: Mutex<std::collections::HashSet<(String, String)>>,
}

#[async_trait]
impl aisle_publish::events::CronDedupStore for MemoryCronDedup {
    async fn try_claim_slot(
        &self,
        job_id: &str,
        slot: &aisle_publish::events::CronSlot,
    ) -> aisle_publish::Result<bool> {
        Ok(self
            .claimed
            .lock()
            .unwrap()
            .insert((job_id.to_string(), slot.slot_id())))
    }
}

/// 内存队列确认。
#[derive(Default)]
struct MemoryQueueAck {
    acked: Mutex<Vec<String>>,
    requeued: Mutex<Vec<(String, Duration)>>,
}

#[async_trait]
impl QueueAck for MemoryQueueAck {
    async fn ack(&self, message_id: &str) -> aisle_publish::Result<()> {
        self.acked.lock().unwrap().push(message_id.to_string());
        Ok(())
    }
    async fn requeue(&self, message_id: &str, delay: Duration) -> aisle_publish::Result<()> {
        self.requeued.lock().unwrap().push((message_id.to_string(), delay));
        Ok(())
    }
}

#[test]
fn ping_source_cron_fields_and_slot_dedup() {
    let sched = parse_schedule("0 3 * * *", Some("Asia/Shanghai")).unwrap();
    assert_eq!(sched.timezone_name, "Asia/Shanghai");
    // 2026-01-02 03:00 Asia/Shanghai == 2026-01-01 19:00 UTC。
    let hit = Utc.with_ymd_and_hms(2026, 1, 1, 19, 0, 0).unwrap();
    assert!(sched.matches(hit));
    let not_hit = Utc.with_ymd_and_hms(2026, 1, 1, 19, 1, 0).unwrap();
    assert!(!sched.matches(not_hit));
    let slot = sched.current_slot(hit).unwrap();
    assert_eq!(slot.slot_id(), "2026-01-01T19:00:00Z");
    // 同一槽同一时刻：多台机器算出完全相同的槽位标识。
    assert_eq!(slot, sched.current_slot(hit).unwrap());
    // 相邻分钟仍归同一个 cron 槽（同一个实际触发点，防重键必须一致）。
    let next_min = Utc.with_ymd_and_hms(2026, 1, 1, 19, 1, 0).unwrap();
    assert_eq!(slot, sched.current_slot(next_min).unwrap());
    // 第二天同一时刻是另一个槽。
    let next_day_slot = sched.current_slot(Utc.with_ymd_and_hms(2026, 1, 2, 19, 0, 0).unwrap()).unwrap();
    assert_ne!(slot, next_day_slot);
    // 下次触发时刻是 1 天后同一时刻。
    let next = sched.next_after(hit).unwrap();
    assert_eq!(next, Utc.with_ymd_and_hms(2026, 1, 2, 19, 0, 0).unwrap());

    // 默认 UTC。
    let sched_utc = parse_schedule("*/5 * * * *", None).unwrap();
    let hit5 = Utc.with_ymd_and_hms(2026, 1, 1, 0, 10, 0).unwrap();
    assert!(sched_utc.matches(hit5));
    assert_eq!(sched_utc.current_slot(hit5).unwrap().slot_id(), "2026-01-01T00:10:00Z");

    // 支持 5 字段标准 cron 与 6 字段带秒。
    assert!(parse_schedule("* * * * *", None).is_ok());
    assert!(parse_schedule("0 0 * * * *", None).is_ok());
    // 非法拒绝。
    assert!(parse_schedule("nope", None).is_err());
    assert!(parse_schedule("0 3 * * *", Some("Mars/Olympus")).is_err());
}

#[tokio::test]
async fn ping_source_event_is_cloudevents_102_binary_and_deduped() {
    let ping = PingSource {
        id: "nightly".into(),
        schedule: parse_schedule("0 3 * * *", Some("UTC")).unwrap(),
        data: Some(serde_json::json!({"job": "nightly"})),
        source: "/cron/team.api/nightly".into(),
    };
    let hit = Utc.with_ymd_and_hms(2026, 1, 1, 3, 0, 0).unwrap();
    let slot = ping.schedule.current_slot(hit).unwrap();
    let event = ping.build_event(&slot, Some("nightly")).unwrap();
    let env = EventEnvelope::from_event(event.clone());
    env.assert_v102().unwrap();
    assert_eq!(env.id, "nightly@2026-01-01T03:00:00Z");
    assert_eq!(env.ty, "dev.knative.sources.ping");
    assert_eq!(env.source, "/cron/team.api/nightly");
    assert_eq!(env.subject.as_deref(), Some("nightly"));
    assert_eq!(env.time, Some(hit));
    assert_eq!(env.data, br#"{"job":"nightly"}"#);

    // HTTP binary content mode 请求头。
    let req = aisle_publish::events::event_to_http_request(&event, "http://127.0.0.1:9000/ping").unwrap();
    assert_eq!(req.method(), http::Method::POST);
    assert_eq!(req.headers()["ce-specversion"], "1.0");
    assert_eq!(req.headers()["ce-type"], "dev.knative.sources.ping");
    assert_eq!(req.headers()["ce-id"], "nightly@2026-01-01T03:00:00Z");
    assert_eq!(req.headers()["ce-source"], "/cron/team.api/nightly");
    assert_eq!(req.headers()["ce-subject"], "nightly");
    assert!(req.headers().contains_key("ce-time"));
    assert!(req.headers()["content-type"].to_str().unwrap().starts_with("application/json"));
    assert_eq!(req.body(), br#"{"job":"nightly"}"#);
    // 不是 structured content type。
    assert!(aisle_publish::events::is_binary_mode(req.headers()));
    // 能被官方 SDK 反解回相同事件。
    let parsed = event_from_http(req.headers(), req.body().clone()).unwrap();
    let back = EventEnvelope::from_event(parsed);
    assert_eq!(back.id, env.id);
    assert_eq!(back.ty, env.ty);

    // (job, slot) 防重：首次触发，第二次跳过。
    let dedup = Arc::new(MemoryCronDedup::default());
    let job = aisle_publish::events::CronJob {
        ping: PingSource {
            id: "nightly".into(),
            schedule: parse_schedule("0 3 * * *", Some("UTC")).unwrap(),
            data: None,
            source: "/cron/team.api/nightly".into(),
        },
        dedup: dedup.clone(),
    };
    let first = job.tick(hit).await.unwrap();
    assert!(first.is_some(), "首次到期应触发");
    let second = job.tick(hit).await.unwrap();
    assert!(second.is_none(), "同一 (job, slot) 不能重复触发");
    let not_due = job.tick(Utc.with_ymd_and_hms(2026, 1, 1, 3, 1, 0).unwrap()).await.unwrap();
    assert!(not_due.is_none());
    // 第二天同一槽可以再触发。
    let next_day = job
        .tick(Utc.with_ymd_and_hms(2026, 1, 2, 3, 0, 0).unwrap())
        .await
        .unwrap();
    assert!(next_day.is_some());
}

#[tokio::test]
async fn queue_delivery_ack_on_2xx_requeue_on_5xx_and_function_idempotency() {
    // 启动一个函数侧 HTTP 服务：记录收到的 ce-* 头，用 MemoryIdempotencyStore 按 ce-id 去重。
    // 约定：ce-subject（消息 id）为 "msg-3" 第一次返 500，第二次返 200；其余返 200。
    #[derive(Clone)]
    struct FnState {
        seen_ids: Arc<Mutex<Vec<String>>>,
        idem: Arc<MemoryIdempotencyStore>,
        fail_once: Arc<Mutex<std::collections::HashSet<String>>>,
        executed: Arc<AtomicUsize>,
    }
    async fn handler(
        State(st): State<FnState>,
        headers: axum::http::HeaderMap,
        body: axum::body::Bytes,
    ) -> StatusCode {
        let ce_id = ce_id_from_headers(&headers).expect("应有 ce-id");
        st.seen_ids.lock().unwrap().push(ce_id.clone());
        // 确认是 binary mode + v1.0 头。
        assert!(aisle_publish::events::is_binary_mode(&headers));
        assert_eq!(headers["ce-specversion"], "1.0");
        assert_eq!(headers["ce-type"], "dev.aisle.queue.message");
        // 函数侧幂等去重：先占键，执行，成功 complete；失败 release 后重投可重试。
        let guard = IdempotencyGuard::new(st.idem.as_ref(), Duration::from_secs(60));
        let fail_first = {
            let mut set = st.fail_once.lock().unwrap();
            if ce_id == "msg-3" {
                set.insert(ce_id.clone())
            } else {
                false
            }
        };
        let outcome = guard
            .run(&ce_id, || async {
                if fail_first {
                    return Err(aisle_publish::Error::Event("模拟处理失败".into()));
                }
                st.executed.fetch_add(1, Ordering::SeqCst);
                Ok(body.len())
            })
            .await;
        match outcome {
            Ok(IdempotentOutcome::Executed(_)) => StatusCode::OK,
            Ok(IdempotentOutcome::DuplicateSkipped) => StatusCode::OK,
            Err(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
    let state = FnState {
        seen_ids: Arc::new(Mutex::new(Vec::new())),
        idem: Arc::new(MemoryIdempotencyStore::new()),
        fail_once: Arc::new(Mutex::new(std::collections::HashSet::new())),
        executed: Arc::new(AtomicUsize::new(0)),
    };
    let app = axum::Router::new()
        .fallback(handler)
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let ack = MemoryQueueAck::default();

    // 投 10 条消息：第 3 条首次 500 → 重投 → 200；其余一次过。
    let mut deliveries = 0usize;
    for i in 0..10 {
        let msg = QueueMessage {
            id: format!("msg-{i}"),
            payload: format!("payload-{i}").into_bytes(),
            event_id: None,
            content_type: Some("text/plain".into()),
        };
        if i == 3 {
            // 第一次：函数返 500 → 不确认，重投。
            let r = deliver_queue_message(
                &client,
                port,
                "/fn",
                "/queue/jobs",
                &msg,
                &ack,
                Duration::from_secs(5),
                Duration::from_millis(10),
            )
            .await
            .unwrap();
            assert_eq!(r, DeliveryResult::Retryable { status: 500 });
            deliveries += 1;
            // 重投：同一个 message 带同一个 ce-id，这次返回 200 并确认。
            let r2 = deliver_queue_message(
                &client,
                port,
                "/fn",
                "/queue/jobs",
                &msg,
                &ack,
                Duration::from_secs(5),
                Duration::from_millis(10),
            )
            .await
            .unwrap();
            assert!(r2.is_ack(), "重投后应 2xx 确认: {r2:?}");
            deliveries += 1;
        } else {
            let r = deliver_queue_message(
                &client,
                port,
                "/fn",
                "/queue/jobs",
                &msg,
                &ack,
                Duration::from_secs(5),
                Duration::from_millis(10),
            )
            .await
            .unwrap();
            assert!(r.is_ack(), "第 {i} 条应一次确认: {r:?}");
            deliveries += 1;
        }
    }

    assert_eq!(deliveries, 11, "10 条 + 第 3 条重投一次");
    // 确认了 10 条（第 3 条在重投成功后确认一次）；重投记录只有第 3 条。
    let acked = ack.acked.lock().unwrap().clone();
    assert_eq!(acked.len(), 10, "acked: {acked:?}");
    let requeued = ack.requeued.lock().unwrap().clone();
    assert_eq!(requeued.len(), 1);
    assert_eq!(requeued[0].0, "msg-3", "重投的 ce-id 必须稳定");
    // 函数实际“恰好成功完成一次”共 10 次（第 3 条首次失败不计）。
    assert_eq!(state.executed.load(Ordering::SeqCst), 10);
    // 函数看到了第 3 条两次（同 ce-id），其余一次。
    let seen = state.seen_ids.lock().unwrap().clone();
    assert_eq!(seen.len(), 11);
    assert_eq!(seen.iter().filter(|id| *id == "msg-3").count(), 2);
    // 且两次的 ce-id 完全相同（重投保持幂等键）。
    let mut uniq: Vec<&String> = seen.iter().collect();
    uniq.sort();
    uniq.dedup();
    assert_eq!(uniq.len(), 10);

    // 幂等辅助直接测：同一 key 连续二次只执行一次；失败后释放可重试。
    let store = MemoryIdempotencyStore::new();
    let guard = IdempotencyGuard::new(&store, Duration::from_secs(60));
    let runs = AtomicUsize::new(0);
    let first = guard
        .run("k1", || async {
            runs.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(first, IdempotentOutcome::Executed(()));
    let second = guard
        .run("k1", || async {
            runs.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(second, IdempotentOutcome::DuplicateSkipped);
    assert_eq!(runs.load(Ordering::SeqCst), 1);
    // 失败释放后重试成功。
    let failed = guard
        .run("k2", || async { Err::<(), _>(aisle_publish::Error::Event("boom".into())) })
        .await;
    assert!(failed.is_err());
    let retried = guard
        .run("k2", || async {
            runs.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .await
        .unwrap();
    assert_eq!(retried, IdempotentOutcome::Executed(()));
    assert_eq!(runs.load(Ordering::SeqCst), 2);
    // 空 key 被拒。
    assert!(guard.run("", || async { Ok(()) }).await.is_err());
}

#[tokio::test]
async fn delivery_network_error_is_requeued() {
    // 指向一个关闭的端口：投递应返回 TransportError 并触发重投（不静默丢消息）。
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let ack = MemoryQueueAck::default();
    let msg = QueueMessage {
        id: "m-1".into(),
        payload: b"x".to_vec(),
        event_id: None,
        content_type: None,
    };
    let port = aisle_publish::runtime::LocalProcessSupervisor::allocate_loopback_port().unwrap();
    let r = deliver_queue_message(
        &client,
        port,
        "/fn",
        "/queue/jobs",
        &msg,
        &ack,
        Duration::from_millis(300),
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert!(matches!(r, DeliveryResult::TransportError(_)), "{r:?}");
    assert_eq!(ack.requeued.lock().unwrap().len(), 1);
    assert!(ack.acked.lock().unwrap().is_empty());
    // 也可直接验证 build_event 的 1.0.2 常量。
    assert_eq!(aisle_publish::events::CLOUDEVENTS_VERSION, "1.0.2");
    assert!(aisle_publish::events::spec_version_is_v10());
    let e = build_event("id1", "/s", "t", None, Utc::now(), None, &[]).unwrap();
    let env = EventEnvelope::from_event(e);
    env.assert_v102().unwrap();
    assert_eq!(env.specversion, "1.0");
}
