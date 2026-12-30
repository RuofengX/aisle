//! events 模块：CloudEvents v1.0.2 辅助构造与 HTTP POST 投递（binary content mode）。
//!
//! 事件信封完全由官方 `cloudevents-sdk` 生成；SDK 只做三件事：
//! 1. 提供标准字段构造器（自动生成本次事件 `ce-id`）；
//! 2. 以标准 HTTP `ce-*` 请求头 + 原始载荷 body 发送到目标地址；
//! 3. 提供基于 `ce-id` 的幂等去重辅助接口（配合 `db`/`kv` 实现「只生效一次」）。

use std::collections::HashSet;
use std::sync::Mutex;

use cloudevents::{Event, EventBuilder, EventBuilderV10};
use http::Request;

use crate::error::{Result, SdkError};

/// CloudEvents 类型：定时触发（Knative PingSource 字段子集）。
pub const PING_TYPE: &str = "dev.knative.sources.ping";
/// 队列触发器默认来源标识。
pub const DEFAULT_SOURCE: &str = "urn:aisle:queue";

/// 一个待发送的 CloudEvent 的描述。
#[derive(Debug, Clone)]
pub struct CloudEventSpec {
    pub id: String,
    pub source: String,
    pub ty: String,
    pub subject: Option<String>,
    pub data_content_type: Option<String>,
    pub data: Vec<u8>,
}

impl CloudEventSpec {
    /// 构造新事件；`id` 为空时生成 UUIDv4（幂等去重键就是该 `ce-id`）。
    pub fn new(source: impl Into<String>, ty: impl Into<String>, id: Option<String>) -> Self {
        Self {
            id: id.unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
            source: source.into(),
            ty: ty.into(),
            subject: None,
            data_content_type: None,
            data: Vec::new(),
        }
    }

    /// 设置 subject。
    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = Some(subject.into());
        self
    }

    /// 设置载荷与内容类型。
    pub fn with_data(mut self, content_type: impl Into<String>, data: impl Into<Vec<u8>>) -> Self {
        self.data_content_type = Some(content_type.into());
        self.data = data.into();
        self
    }

    /// 转为官方 `cloudevents::Event`。
    pub fn to_event(&self) -> Result<Event> {
        let mut builder = EventBuilderV10::new()
            .id(self.id.clone())
            .source(self.source.clone())
            .ty(self.ty.clone())
            .time(chrono::Utc::now());
        if let Some(subject) = &self.subject {
            builder = builder.subject(subject.clone());
        }
        if let Some(ct) = &self.data_content_type {
            builder = builder.data(ct.clone(), self.data.clone());
        }
        builder
            .build()
            .map_err(|e| SdkError::Events(format!("build cloud event: {e}")))
    }

    /// 转成标准 HTTP GET/POST 基座可发送的 binary content mode 请求（不含目标地址）。
    ///
    /// 返回 `(headers, body)`：headers 含 `ce-specversion` / `ce-id` / `ce-source` /
    /// `ce-type` 等标准头，body 为原始载荷字节。
    pub fn to_http_parts(&self) -> Result<(http::HeaderMap, Vec<u8>)> {
        let event = self.to_event()?;
        let request: Request<Option<Vec<u8>>> = Request::try_from(event)
            .map_err(|e| SdkError::Events(format!("encode cloud event http binding: {e}")))?;
        Ok((
            request.headers().clone(),
            request.into_body().unwrap_or_default(),
        ))
    }
}

impl TryFrom<&CloudEventSpec> for Request<Option<Vec<u8>>> {
    type Error = SdkError;

    fn try_from(spec: &CloudEventSpec) -> std::result::Result<Self, Self::Error> {
        let event = spec.to_event()?;
        Request::try_from(event)
            .map_err(|e| SdkError::Events(format!("encode cloud event http binding: {e}")))
    }
}

/// 从标准 HTTP 请求部件还原 CloudEvent（函数侧解析 `ce-*` 头）。
pub fn event_from_http(headers: &http::HeaderMap, body: Vec<u8>) -> Result<Event> {
    cloudevents::binding::http::to_event(headers, body)
        .map_err(|e| SdkError::Events(format!("decode cloud event: {e}")))
}

/// 基于 `ce-id` 的幂等去重器：同一事件 id 只返回一次 `true`。
#[derive(Debug, Default)]
pub struct CeIdDedup {
    seen: Mutex<HashSet<String>>,
}

impl CeIdDedup {
    /// 新建去重器。
    pub fn new() -> Self {
        Self::default()
    }

    /// 记录一个事件 id；首次见到返回 `true`，重复返回 `false`。
    pub fn check_and_record(&self, ce_id: &str) -> bool {
        let mut guard = self.seen.lock().expect("dedup lock");
        guard.insert(ce_id.to_string())
    }

    /// 是否已见过该事件 id。
    pub fn contains(&self, ce_id: &str) -> bool {
        self.seen.lock().expect("dedup lock").contains(ce_id)
    }

    /// 已记录数量。
    pub fn len(&self) -> usize {
        self.seen.lock().expect("dedup lock").len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// 把 CloudEvent 编码成可在任意 `AsyncRead + AsyncWrite` 流上发送的 HTTP/1.1 请求字节。
///
/// 用于 `aisled` 的事件入口或测试替身；正常发往本机回环端口时使用 [`post_event`]。
pub fn encode_http_post_request(target_path: &str, spec: &CloudEventSpec) -> Result<Vec<u8>> {
    let (headers, body) = spec.to_http_parts()?;
    let mut out = Vec::new();
    let path = if target_path.is_empty() {
        "/"
    } else {
        target_path
    };
    out.extend_from_slice(format!("POST {path} HTTP/1.1\r\n").as_bytes());
    out.extend_from_slice(b"host: 127.0.0.1\r\n");
    out.extend_from_slice(b"content-type: application/octet-stream\r\n");
    out.extend_from_slice(format!("content-length: {}\r\n", body.len()).as_bytes());
    for (name, value) in headers.iter() {
        out.extend_from_slice(name.as_str().as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"connection: close\r\n\r\n");
    out.extend_from_slice(&body);
    Ok(out)
}

/// 解析 HTTP/1.1 响应状态码（测试与轻量投递用）。
pub fn parse_http_status(response: &[u8]) -> Option<u16> {
    let text = std::str::from_utf8(response.get(..response.len().min(64))?).ok()?;
    let mut parts = text.split_whitespace();
    let _version = parts.next()?;
    parts.next()?.parse().ok()
}

/// 向 `http://127.0.0.1:<port>/...` 投递一次 CloudEvent（binary content mode）。
///
/// 目标地址必须是本机回环 HTTP 服务（或由 `aisled` 平台入口转发的地址）。
pub async fn post_event(target_url: &str, spec: &CloudEventSpec) -> Result<u16> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let rest = target_url
        .strip_prefix("http://")
        .ok_or_else(|| SdkError::Events(format!("only http:// targets supported: {target_url}")))?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let request_bytes = encode_http_post_request(&path, spec)?;
    let mut stream = tokio::net::TcpStream::connect(authority)
        .await
        .map_err(|e| SdkError::Events(format!("connect {authority}: {e}")))?;
    stream
        .write_all(&request_bytes)
        .await
        .map_err(|e| SdkError::Events(format!("write event request: {e}")))?;
    let mut buf = Vec::with_capacity(128);
    stream
        .read_to_end(&mut buf)
        .await
        .map_err(|e| SdkError::Events(format!("read event response: {e}")))?;
    let status = parse_http_status(&buf)
        .ok_or_else(|| SdkError::Events("malformed HTTP response from target".to_string()))?;
    Ok(status)
}

/// 校验事件投递的响应是否成功（2xx 才确认队列消息）。
pub fn is_success_status(status: u16) -> bool {
    (200..300).contains(&status)
}

/// 把 `ce-id` 等标准字段写进 HTTP 请求头的小工具（避免直接依赖 cloudevents 内部细节）。
pub fn ce_headers(spec: &CloudEventSpec) -> Result<http::HeaderMap> {
    let (headers, _) = spec.to_http_parts()?;
    Ok(headers)
}
