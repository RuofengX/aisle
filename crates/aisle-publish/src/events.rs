//! CloudEvents v1.0.2 事件封装与投递：
//! - 官方 `cloudevents-sdk` 0.9 构建信封（本模块隔离其 pre-1.0 API）；
//! - binary content mode 的 HTTP POST（标准 `ce-*` 头）；
//! - Cron（Knative PingSource 字段子集，`dev.knative.sources.ping`）与 `(job, slot)` 防重接口；
//! - 队列触发：2xx 确认、非 2xx/超时重投、`ce-id` 幂等辅助。

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use cloudevents::binding::http::to_event;
use cloudevents::event::SpecVersion;
use cloudevents::{AttributesReader, Event, EventBuilder, EventBuilderV10};
use http::HeaderMap;

use crate::{Error, Result};

/// CloudEvents 目标规范版本（本 crate 实现 v1.0.2 语义）。
///
/// 注意：CloudEvents 线格式里的 `specversion` 只写 `1.0`（补丁版本不上线），
/// 见规范 "1.0.x patch releases MUST NOT change the specversion attribute"。
pub const CLOUDEVENTS_VERSION: &str = "1.0.2";
/// Knative PingSource 事件类型。
pub const PING_EVENT_TYPE: &str = "dev.knative.sources.ping";
/// 队列触发事件类型。
pub const QUEUE_EVENT_TYPE: &str = "dev.aisle.queue.message";

/// 已解析的 Cron 调度（PingSource 字段子集）。
#[derive(Debug, Clone)]
pub struct CronSchedule {
    cron: croner::Cron,
    timezone: Tz,
    /// 解析后的时区名（供展示）。
    pub timezone_name: String,
}

/// 解析 cron 表达式与时区名（`None` 时用 UTC）。
///
/// 支持 Knative PingSource 的 5 字段标准 cron（`分 时 日 月 周`）。
///
/// 注意：`croner` 默认接受可选的秒字段（6 字段）。Knative/PingSource 用标准 5 字段，
/// 这里统一在解析前补 `0 ` 秒前缀，使 5 字段语义严格为「分钟级触发」。
pub fn parse_schedule(schedule: &str, timezone: Option<&str>) -> Result<CronSchedule> {
    let schedule = schedule.trim();
    if schedule.is_empty() {
        return Err(Error::Event("schedule 不能为空".into()));
    }
    let fields = schedule.split_whitespace().count();
    let extended = match fields {
        5 => format!("0 {schedule}"),
        6 => schedule.to_string(),
        other => {
            return Err(Error::Event(format!(
                "cron `{schedule}` 应为 5 字段（分 时 日 月 周），实际 {other} 字段"
            )))
        }
    };
    let cron = croner::Cron::from_str(&extended)
        .map_err(|e| Error::Event(format!("cron `{schedule}` 解析失败: {e}")))?;
    let (tz, tz_name) = match timezone {
        None => (Tz::UTC, "UTC".to_string()),
        Some("UTC") | Some("utc") => (Tz::UTC, "UTC".to_string()),
        Some(name) => {
            let tz: Tz = name
                .parse()
                .map_err(|_| Error::Event(format!("未知时区 `{name}`")))?;
            (tz, name.to_string())
        }
    };
    Ok(CronSchedule {
        cron,
        timezone: tz,
        timezone_name: tz_name,
    })
}

impl CronSchedule {
    /// 下一个触发时刻（严格晚于 `after`）。
    pub fn next_after(&self, after: DateTime<Utc>) -> Result<DateTime<Utc>> {
        let local = after.with_timezone(&self.timezone);
        let next = self
            .cron
            .find_next_occurrence(&local, false)
            .map_err(|e| Error::Event(format!("计算下次触发失败: {e}")))?;
        Ok(next.with_timezone(&Utc))
    }

    /// 计算 `now` 所属的调度时间槽标识（`job_id@<已对齐到分钟的时间戳>`）。
    ///
    /// 同一槽内多台机器得到完全相同字符串，交给 `db` 的唯一键做全网只触发一次。
    pub fn current_slot(&self, now: DateTime<Utc>) -> Result<CronSlot> {
        // 上一个命中时刻（含当前时刻）：把时间轴向下对齐到 cron 命中点。
        let local = now.with_timezone(&self.timezone);
        let prev = self
            .cron
            .find_previous_occurrence(&local, true)
            .map_err(|e| Error::Event(format!("计算当前槽位失败: {e}")))?;
        Ok(CronSlot(prev.with_timezone(&Utc)))
    }

    /// 判断 `now` 是否正好落在某个调度命中点（用于调度循环轮询）。
    pub fn matches(&self, now: DateTime<Utc>) -> bool {
        let local = now.with_timezone(&self.timezone);
        self.cron.is_time_matching(&local).unwrap_or(false)
    }

    /// 枚举区间 `(from_exclusive, to_inclusive]` 内所有 cron 命中时刻（UTC，严格递增）。
    ///
    /// 后台调度 loop 用这个区间枚举而不是「当前秒是否等于第 0 秒」：即使进程睡眠晚醒
    /// 几秒或系统休眠唤醒，也不会漏掉已经跨过的分钟/秒槽；配合 `CronSlot(hit)` 的
    /// `(job_id, slot)` 唯一认领保证不漏也不重。
    pub fn occurrences_between(
        &self,
        from_exclusive: DateTime<Utc>,
        to_inclusive: DateTime<Utc>,
    ) -> Result<Vec<DateTime<Utc>>> {
        let mut out = Vec::new();
        if from_exclusive >= to_inclusive {
            return Ok(out);
        }
        let mut cursor = from_exclusive;
        loop {
            let next = self.next_after(cursor)?;
            if next > to_inclusive {
                break;
            }
            if next <= cursor {
                return Err(Error::Event(
                    "cron 下次触发时间未向前推进（异常表达式）".into(),
                ));
            }
            out.push(next);
            cursor = next;
        }
        Ok(out)
    }

    /// 下一次触发时刻距离 `now` 的等待时长（若已到期则为 0）。
    pub fn duration_until_next(&self, now: DateTime<Utc>) -> Result<Duration> {
        let next = self.next_after(now)?;
        Ok((next - now).to_std().unwrap_or(Duration::ZERO))
    }
}

/// Cron 槽位（同一时刻全网一致）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CronSlot(pub DateTime<Utc>);

impl CronSlot {
    /// 规范的槽位字符串（RFC3339 UTC），用作 `(job_id, slot)` 唯一键的槽位部分。
    pub fn slot_id(&self) -> String {
        self.0.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    }
}

/// `db` 里 `(job_id, slot)` 唯一键的强一致插入接口（注入）。
///
/// 生产实现用 `aisle-db` 的事务 `INSERT ... ON CONFLICT DO NOTHING` /
/// `CREATE TABLE cron_slots(job_id TEXT, slot TEXT, PRIMARY KEY(job_id, slot))`；
/// 返回 `true` 表示本次是全网首次认领，应触发；`false` 表示已触发过，跳过。
#[async_trait]
pub trait CronDedupStore: Send + Sync {
    async fn try_claim_slot(&self, job_id: &str, slot: &CronSlot) -> Result<bool>;
}

/// 一个 PingSource 触发配置。
#[derive(Debug, Clone)]
pub struct PingSource {
    pub id: String,
    pub schedule: CronSchedule,
    pub data: Option<serde_json::Value>,
    /// 事件 `source`（如 `/cron/<app>/<id>`）。
    pub source: String,
}

impl PingSource {
    /// 构造一次 `dev.knative.sources.ping` CloudEvent。
    pub fn build_event(&self, slot: &CronSlot, subject: Option<&str>) -> Result<Event> {
        let id = format!("{}@{}", self.id, slot.slot_id());
        let data = self
            .data
            .clone()
            .unwrap_or_else(|| serde_json::json!({ "id": self.id }));
        build_event(
            &id,
            &self.source,
            PING_EVENT_TYPE,
            subject,
            slot.0,
            Some("application/json"),
            &serde_json::to_vec(&data).map_err(Error::serde)?,
        )
    }
}

/// 构造标准 CloudEvents v1.0.2 事件。
pub fn build_event(
    id: &str,
    source: &str,
    ty: &str,
    subject: Option<&str>,
    time: DateTime<Utc>,
    content_type: Option<&str>,
    data: &[u8],
) -> Result<Event> {
    let mut builder = EventBuilderV10::new()
        .id(id)
        .source(source)
        .ty(ty)
        .time(time);
    if let Some(subject) = subject {
        builder = builder.subject(subject);
    }
    if data.is_empty() {
        // 无 body：不设 datacontenttype。
        return builder.build().map_err(|e| Error::Event(format!("构造 CloudEvent 失败: {e}")));
    }
    let ct = content_type.unwrap_or("application/octet-stream");
    builder = builder.data(ct, data.to_vec());
    builder
        .build()
        .map_err(|e| Error::Event(format!("构造 CloudEvent 失败: {e}")))
}

/// 把 CloudEvent 转为 binary content mode 的 HTTP 请求（`ce-*` 头 + 原始 body）。
///
/// 直接使用官方 `cloudevents::binding::http::Serializer`，不自写头映射。
pub fn event_to_http_request(
    event: &Event,
    uri: &str,
) -> Result<http::Request<Vec<u8>>> {
    // 官方 impl 为 http::Request 生成带 ce-* 头的请求（T = Vec<u8>）。
    let req: http::Request<Option<Vec<u8>>> = event
        .clone()
        .try_into()
        .map_err(|e: cloudevents::message::Error| Error::Event(format!("序列化 CloudEvent 为 HTTP 请求失败: {e}")))?;
    let (parts, body) = req.into_parts();
    let mut builder = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri);
    for (name, value) in parts.headers.iter() {
        builder = builder.header(name, value);
    }
    builder
        .body(body.unwrap_or_default())
        .map_err(|e| Error::Event(format!("构造 HTTP 请求失败: {e}")))
}

/// 从收到的 HTTP 请求（`ce-*` 头 + body）解析 CloudEvent（binary mode，兼容 structured）。
pub fn event_from_http(headers: &HeaderMap, body: Vec<u8>) -> Result<Event> {
    // http::HeaderMap 已实现 cloudevents 的 Headers trait。
    to_event(headers, body).map_err(|e| Error::Event(format!("解析 CloudEvent 失败: {e}")))
}

/// 投递结果分类。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryResult {
    /// 2xx，已确认。
    Acked { status: u16 },
    /// 非 2xx，需要重投。
    Retryable { status: u16 },
    /// 网络错误/超时，需要重投。
    TransportError(String),
}

impl DeliveryResult {
    pub fn is_ack(&self) -> bool {
        matches!(self, DeliveryResult::Acked { .. })
    }
}

/// 向目标 `http://127.0.0.1:<PORT><path>` 以 binary mode POST 一个 CloudEvent。
pub async fn post_event(
    client: &reqwest::Client,
    port: u16,
    path: &str,
    event: &Event,
    timeout: Duration,
) -> Result<DeliveryResult> {
    let uri = format!("http://127.0.0.1:{port}{path}");
    let req = event_to_http_request(event, &uri)?;
    let (parts, body) = req.into_parts();
    let mut builder = client
        .request(parts.method, parts.uri.to_string())
        .timeout(timeout);
    for (name, value) in parts.headers.iter() {
        builder = builder.header(name, value);
    }
    let resp = match builder.body(body).send().await {
        Ok(r) => r,
        Err(e) => return Ok(DeliveryResult::TransportError(e.to_string())),
    };
    let status = resp.status().as_u16();
    if resp.status().is_success() {
        Ok(DeliveryResult::Acked { status })
    } else {
        Ok(DeliveryResult::Retryable { status })
    }
}

/// 确认/重投驱动（注入）：队列 worker 的确认接口。
///
/// 生产实现用 `cache.md` 的 `BLMOVE` + 每 worker processing 列表：
/// - `ack` 从 processing 列表删除；
/// - `requeue` 把消息按超时回收策略移回主队列（至少一次语义）；
/// - `extend_lease` 延长 processing 租约。
#[async_trait]
pub trait QueueAck: Send + Sync {
    async fn ack(&self, message_id: &str) -> Result<()>;
    async fn requeue(&self, message_id: &str, delay: Duration) -> Result<()>;
}

/// 一条待处理队列消息（由消费端从队列移入 processing 列表后交给我们）。
#[derive(Debug, Clone)]
pub struct QueueMessage {
    /// 队列内部消息 ID（用于 ack/requeue）。
    pub id: String,
    /// 载荷。
    pub payload: Vec<u8>,
    /// 若为空则用 `id` 生成稳定的 `ce-id`（保证重投时幂等键不变）。
    pub event_id: Option<String>,
    pub content_type: Option<String>,
}

/// 把队列消息封装为 CloudEvent 并 POST 给函数实例；2xx 才确认，否则重投。
///
/// 返回最终投递结果（`Acked` 表示已确认并从 processing 移除）。
/// `ce-id` 在重投间保持稳定（取 `message.event_id` 或 `message.id`），函数侧用它做幂等去重。
pub async fn deliver_queue_message(
    client: &reqwest::Client,
    port: u16,
    path: &str,
    source: &str,
    message: &QueueMessage,
    ack: &dyn QueueAck,
    timeout: Duration,
    requeue_delay: Duration,
) -> Result<DeliveryResult> {
    let ce_id = message
        .event_id
        .clone()
        .unwrap_or_else(|| message.id.clone());
    let event = build_event(
        &ce_id,
        source,
        QUEUE_EVENT_TYPE,
        Some(&message.id),
        Utc::now(),
        message.content_type.as_deref(),
        &message.payload,
    )?;
    let result = post_event(client, port, path, &event, timeout).await?;
    match &result {
        DeliveryResult::Acked { .. } => ack.ack(&ce_id).await?,
        _ => ack.requeue(&ce_id, requeue_delay).await?,
    }
    Ok(result)
}

/// 调度循环：到点触发（已通过 `(job, slot)` 防重）。
pub struct CronJob {
    pub ping: PingSource,
    pub dedup: Arc<dyn CronDedupStore>,
}

impl CronJob {
    /// 若 `now` 命中调度点且 `(job_id, slot)` 首次插入成功，返回要发的 CloudEvent。
    ///
    /// 返回 `None` 表示未到点或已被其他节点认领。
    pub async fn tick(&self, now: DateTime<Utc>) -> Result<Option<Event>> {
        if !self.ping.schedule.matches(now) {
            return Ok(None);
        }
        let slot = self.ping.schedule.current_slot(now)?;
        if !self.dedup.try_claim_slot(&self.ping.id, &slot).await? {
            return Ok(None);
        }
        Ok(Some(self.ping.build_event(&slot, Some(&self.ping.id))?))
    }
}

/// 把 CloudEvents 解析回标准属性（供函数侧验头）。
#[derive(Debug, Clone)]
pub struct EventEnvelope {
    pub specversion: String,
    pub id: String,
    pub source: String,
    pub ty: String,
    pub subject: Option<String>,
    pub time: Option<DateTime<Utc>>,
    pub data: Vec<u8>,
}

impl EventEnvelope {
    pub fn from_event(event: Event) -> Self {
        let data = match event.data() {
            Some(cloudevents::Data::Binary(v)) => v.clone(),
            Some(cloudevents::Data::String(s)) => s.as_bytes().to_vec(),
            Some(cloudevents::Data::Json(j)) => serde_json::to_vec(j).unwrap_or_default(),
            None => Vec::new(),
        };
        Self {
            specversion: event.specversion().to_string(),
            id: event.id().to_string(),
            source: event.source().to_string(),
            ty: event.ty().to_string(),
            subject: event.subject().map(|s| s.to_string()),
            time: event.time().copied(),
            data,
        }
    }

    /// 断言是 CloudEvents v1.0.x（线格式 `specversion` 为 `1.0`）。
    pub fn assert_v102(&self) -> Result<()> {
        if self.specversion == "1.0" {
            Ok(())
        } else {
            Err(Error::Event(format!(
                "CloudEvent specversion 应为 1.0（v1.0.2 标准），实际 {}",
                self.specversion
            )))
        }
    }
}

/// 用于测试/验收的 `SpecVersion::V10` 常量确认（CLOUDEVENTS_VERSION 为 1.0.2 版本号）。
pub fn spec_version_is_v10() -> bool {
    SpecVersion::V10.to_string() == "1.0"
}

/// 从 binary headers 提取 `ce-id`（幂等去重键）。
pub fn ce_id_from_headers(headers: &HeaderMap) -> Option<String> {
    headers
        .get("ce-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

/// 断言收到的是 binary content mode（有 `ce-specversion` 且不是 structured content type）。
pub fn is_binary_mode(headers: &HeaderMap) -> bool {
    let has_spec = headers.contains_key("ce-specversion");
    let structured = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.starts_with("application/cloudevents+json"))
        .unwrap_or(false);
    has_spec && !structured
}
