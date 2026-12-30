//! OpenFaaS HTTP 入口反向代理与 Revision 生命周期编排。
//!
//! - `IngressProxy`：按 `(app_id, service)` 维护 Ready 实例地址与 `TrafficPlan` 权重，
//!   基于 `axum` + `reqwest` 转发 HTTP 请求；502/503/504/超时在有限次数内切换健康后端；
//!   支持 `min-scale=0` 的有界排队唤醒闭包（队列满或超时返回 503 + `Retry-After`）。
//! - `RevisionController`：复用 `crate::revision` 的 `Revision`/`RevisionState`/`TrafficPlan`
//!   状态机与 `InstanceLauncher`，封装「拉起副本 → `/_/health` + `/_/ready` 探测 → 全部就绪
//!   才 Ready 并切流；失败清理新副本、保留旧版本流量并标 `Failed`」，支持手动回滚。
//!
//! HTTP 入口路由约定（宿主挂在 loopback 监听上）：
//! - 路径模式：`/{app_id}/{service}/<原路径>`（前两级剥离后转发，query 保留）；
//! - 请求头模式：携带 `x-aisle-app-id` 与 `x-aisle-service` 时按头路由并原样转发 path/query。

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex, Weak};
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Router;

use crate::launcher::{
    allocate_loopback_port, InstanceLaunchSpec, InstanceLauncher, LaunchedInstance,
};
use crate::revision::{
    pick_by_weight, transition, Revision, RevisionName, RevisionState, TrafficPlan, TrafficWeight,
};
use crate::runtime::{probe, OpenFaasContract, ReadyProbe};
use crate::{Error, Result};

const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// `IngressProxy` 运行参数。
#[derive(Debug, Clone)]
pub struct IngressConfig {
    /// 单次上游请求超时。
    pub request_timeout: Duration,
    pub connect_timeout: Duration,
    /// 单次客户端请求最多尝试的后端次数（硬上限防重试风暴）。
    pub max_attempts: usize,
    /// scale-to-zero 唤醒期间允许排队的最大请求数；超出立即 503 + Retry-After。
    pub max_buffered_wake_requests: usize,
    pub wake_timeout: Duration,
    pub retry_after_secs: u64,
}

impl Default for IngressConfig {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(5),
            connect_timeout: Duration::from_secs(1),
            max_attempts: 3,
            max_buffered_wake_requests: 64,
            wake_timeout: Duration::from_secs(15),
            retry_after_secs: 1,
        }
    }
}

/// scale-to-zero 唤醒闭包抽象：拉起实例并就绪后返回可用的 base URL 列表。
#[async_trait]
pub trait InstanceWaker: Send + Sync {
    async fn wake(&self) -> Result<Vec<String>>;
}

#[async_trait]
impl<F, Fut> InstanceWaker for F
where
    F: Fn() -> Fut + Send + Sync,
    Fut: Future<Output = Result<Vec<String>>> + Send,
{
    async fn wake(&self) -> Result<Vec<String>> {
        (self)().await
    }
}

type ServiceKey = (String, String);

struct ServiceRoute {
    state: StdMutex<ServiceRouteState>,
    wake_lock: tokio::sync::Mutex<()>,
}

#[derive(Default)]
struct ServiceRouteState {
    weights: Vec<(RevisionName, u8)>,
    backends: BTreeMap<RevisionName, Vec<String>>,
    min_scale: BTreeMap<RevisionName, u32>,
    wakers: BTreeMap<RevisionName, Arc<dyn InstanceWaker>>,
    waiting: usize,
}

struct WakeWaiterGuard {
    route: Arc<ServiceRoute>,
}

impl Drop for WakeWaiterGuard {
    fn drop(&mut self) {
        let mut st = self.route.state.lock().unwrap();
        st.waiting = st.waiting.saturating_sub(1);
    }
}

struct IngressInner {
    routes: StdMutex<HashMap<ServiceKey, Arc<ServiceRoute>>>,
    client: reqwest::Client,
    config: IngressConfig,
    counter: AtomicU64,
}

/// 纯内存路由表 + 可直接挂载的 OpenFaaS HTTP 反向代理。
#[derive(Clone)]
pub struct IngressProxy {
    inner: Arc<IngressInner>,
}

impl Default for IngressProxy {
    fn default() -> Self {
        Self::new()
    }
}

fn normalize_base_urls(urls: Vec<String>) -> Vec<String> {
    urls.into_iter()
        .map(|u| u.trim().trim_end_matches('/').to_string())
        .filter(|u| !u.is_empty())
        .collect()
}

impl IngressProxy {
    pub fn new() -> Self {
        Self::with_config(IngressConfig::default())
    }

    pub fn with_config(mut config: IngressConfig) -> Self {
        config.max_attempts = config.max_attempts.clamp(1, 8);
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(config.connect_timeout)
            .build()
            .expect("构建 IngressProxy reqwest client");
        Self {
            inner: Arc::new(IngressInner {
                routes: StdMutex::new(HashMap::new()),
                client,
                config,
                counter: AtomicU64::new(0),
            }),
        }
    }

    fn get_or_create_route(&self, app_id: &str, service: &str) -> Arc<ServiceRoute> {
        let mut routes = self.inner.routes.lock().unwrap();
        routes
            .entry((app_id.to_string(), service.to_string()))
            .or_insert_with(|| {
                Arc::new(ServiceRoute {
                    state: StdMutex::new(ServiceRouteState::default()),
                    wake_lock: tokio::sync::Mutex::new(()),
                })
            })
            .clone()
    }

    fn get_route(&self, app_id: &str, service: &str) -> Option<Arc<ServiceRoute>> {
        self.inner
            .routes
            .lock()
            .unwrap()
            .get(&(app_id.to_string(), service.to_string()))
            .cloned()
    }

    /// 更新一个服务分组的 `TrafficPlan`（权重总和必须为 100）。
    pub fn set_traffic_plan(&self, app_id: &str, service: &str, plan: &TrafficPlan) -> Result<()> {
        plan.validate()?;
        let route = self.get_or_create_route(app_id, service);
        let mut st = route.state.lock().unwrap();
        st.weights = plan
            .weights
            .iter()
            .map(|w| (w.revision.clone(), w.percent))
            .collect();
        Ok(())
    }

    /// 便捷设置 `(revision_name, percent)` 权重列表（内部校验总和 = 100）。
    pub fn set_weights(
        &self,
        app_id: &str,
        service: &str,
        weights: Vec<(String, u8)>,
    ) -> Result<()> {
        let plan = TrafficPlan {
            weights: weights
                .into_iter()
                .map(|(revision, percent)| TrafficWeight {
                    revision: RevisionName(revision),
                    percent,
                    tag: None,
                })
                .collect(),
        };
        self.set_traffic_plan(app_id, service, &plan)
    }

    /// 设置某个 Revision 当前 Ready 的实例 base URL 列表（如 `http://127.0.0.1:18080`）。
    pub fn set_revision_endpoints(
        &self,
        app_id: &str,
        service: &str,
        revision: &str,
        endpoints: Vec<String>,
    ) {
        let route = self.get_or_create_route(app_id, service);
        let mut st = route.state.lock().unwrap();
        st.backends.insert(
            RevisionName(revision.to_string()),
            normalize_base_urls(endpoints),
        );
    }

    /// 查询某 Revision 当前在路由表中的实例地址。
    pub fn revision_endpoints(&self, app_id: &str, service: &str, revision: &str) -> Vec<String> {
        self.get_route(app_id, service)
            .and_then(|r| {
                r.state
                    .lock()
                    .unwrap()
                    .backends
                    .get(&RevisionName(revision.to_string()))
                    .cloned()
            })
            .unwrap_or_default()
    }

    /// 注册 scale-to-zero 唤醒闭包；仅当 `min_scale == 0` 且当前无实例时触发。
    pub fn set_scale_to_zero_waker(
        &self,
        app_id: &str,
        service: &str,
        revision: &str,
        min_scale: u32,
        waker: Arc<dyn InstanceWaker>,
    ) {
        let route = self.get_or_create_route(app_id, service);
        let mut st = route.state.lock().unwrap();
        st.min_scale
            .insert(RevisionName(revision.to_string()), min_scale);
        st.wakers.insert(RevisionName(revision.to_string()), waker);
    }

    /// 生成可直接挂载到 axum HTTP server 的 router。
    pub fn router(&self) -> Router {
        Router::new()
            .fallback(handle_ingress)
            .with_state(self.clone())
    }

    /// 在指定地址启动真实 HTTP 监听（测试与本地宿主方便使用）。
    pub async fn serve(
        &self,
        bind: SocketAddr,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
        let listener = tokio::net::TcpListener::bind(bind).await?;
        let addr = listener.local_addr()?;
        let app = self.router();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Ok((addr, handle))
    }

    async fn wake_if_needed(
        &self,
        route: &Arc<ServiceRoute>,
        revision: &RevisionName,
    ) -> Result<Option<Vec<String>>> {
        let waker = {
            let mut st = route.state.lock().unwrap();
            if let Some(urls) = st.backends.get(revision) {
                if !urls.is_empty() {
                    return Ok(Some(urls.clone()));
                }
            }
            if st.min_scale.get(revision).copied().unwrap_or(1) != 0 {
                return Ok(None);
            }
            let Some(waker) = st.wakers.get(revision).cloned() else {
                return Ok(None);
            };
            if st.waiting >= self.inner.config.max_buffered_wake_requests {
                return Err(Error::Runtime(format!(
                    "实例唤醒队列已满（上限 {}）",
                    self.inner.config.max_buffered_wake_requests
                )));
            }
            st.waiting += 1;
            waker
        };

        let _waiter = WakeWaiterGuard {
            route: route.clone(),
        };
        let _serial = route.wake_lock.lock().await;

        {
            let st = route.state.lock().unwrap();
            if let Some(urls) = st.backends.get(revision) {
                if !urls.is_empty() {
                    return Ok(Some(urls.clone()));
                }
            }
        }

        let timeout = self.inner.config.wake_timeout;
        match tokio::time::timeout(timeout, waker.wake()).await {
            Ok(Ok(urls)) => {
                let urls = normalize_base_urls(urls);
                if urls.is_empty() {
                    return Err(Error::Runtime(
                        "scale-to-zero 唤醒闭包未返回任何就绪实例地址".into(),
                    ));
                }
                let mut st = route.state.lock().unwrap();
                st.backends.insert(revision.clone(), urls.clone());
                Ok(Some(urls))
            }
            Ok(Err(e)) => Err(Error::Runtime(format!("scale-to-zero 唤醒失败: {e}"))),
            Err(_) => Err(Error::Runtime(format!(
                "scale-to-zero 唤醒超时（{}ms）",
                timeout.as_millis()
            ))),
        }
    }

    async fn forward_http(
        &self,
        app_id: &str,
        service: &str,
        path_and_query: &str,
        method: axum::http::Method,
        headers: HeaderMap,
        body: axum::body::Bytes,
    ) -> Response {
        let Some(route) = self.get_route(app_id, service) else {
            return json_error(
                StatusCode::NOT_FOUND,
                "app_not_found",
                format!("未找到应用 `{app_id}` 或服务 `{service}` 的路由；请确认已注册 Revision"),
                None,
            );
        };

        let plan = {
            let st = route.state.lock().unwrap();
            TrafficPlan {
                weights: st
                    .weights
                    .iter()
                    .map(|(r, percent)| TrafficWeight {
                        revision: r.clone(),
                        percent: *percent,
                        tag: None,
                    })
                    .collect(),
            }
        };

        if plan.weights.is_empty() {
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "no_traffic_plan",
                format!("应用 `{app_id}` 服务 `{service}` 尚未配置 Ready 流量计划"),
                Some(self.inner.config.retry_after_secs),
            );
        }

        // 用 blake3 哈希对权重区间分桶，避免顺序计数器落在单一桶内。
        let mut ordered_revisions = Vec::new();
        for offset in 0..plan.weights.len() {
            let seq = self.inner.counter.fetch_add(1, Ordering::Relaxed) + offset as u64;
            let mut key = Vec::with_capacity(16);
            key.extend_from_slice(&seq.to_le_bytes());
            key.extend_from_slice(app_id.as_bytes());
            if let Some(w) = pick_by_weight(&plan, &key) {
                if w.percent > 0 && !ordered_revisions.contains(&w.revision) {
                    ordered_revisions.push(w.revision.clone());
                }
            }
        }
        // 去重后可能不足全部正权重项，把剩余正权重补在尾部作为故障切换候选。
        let mut rest_weights: Vec<_> = plan.weights.iter().filter(|w| w.percent > 0).collect();
        rest_weights.sort_by_key(|w| std::cmp::Reverse(w.percent));
        for w in rest_weights {
            if !ordered_revisions.contains(&w.revision) {
                ordered_revisions.push(w.revision.clone());
            }
        }

        if ordered_revisions.is_empty() {
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "no_ready_revision",
                format!("应用 `{app_id}` 服务 `{service}` 当前没有权重 > 0 的 Revision"),
                Some(self.inner.config.retry_after_secs),
            );
        }

        let mut remaining_attempts = self.inner.config.max_attempts;
        let mut last_error: Option<(String, bool)> = None;

        'candidates: for (rev_idx, rev) in ordered_revisions.iter().enumerate() {
            if remaining_attempts == 0 {
                break;
            }
            let mut urls = self.revision_endpoints(app_id, service, rev.as_str());
            if urls.is_empty() {
                match self.wake_if_needed(&route, rev).await {
                    Ok(Some(woken)) => urls = woken,
                    Ok(None) => continue,
                    Err(e) => {
                        last_error = Some((e.to_string(), true));
                        continue;
                    }
                }
            }
            if urls.is_empty() {
                continue;
            }
            let rotate = (self.inner.counter.fetch_add(1, Ordering::Relaxed) as usize + rev_idx)
                % urls.len();
            urls.rotate_left(rotate);

            for base in urls {
                if remaining_attempts == 0 {
                    break 'candidates;
                }
                remaining_attempts -= 1;
                let url = format!("{base}{path_and_query}");
                let mut req = self
                    .inner
                    .client
                    .request(method.clone(), &url)
                    .timeout(self.inner.config.request_timeout);
                for (name, value) in &headers {
                    if is_hop_by_hop_or_internal(name.as_str()) {
                        continue;
                    }
                    req = req.header(name, value);
                }
                if !headers.contains_key("ce-id") {
                    req = req.header("ce-id", uuid::Uuid::new_v4().to_string());
                }
                req = req.body(body.clone());

                match req.send().await {
                    Ok(resp) => {
                        let status = resp.status();
                        if matches!(status.as_u16(), 502 | 503 | 504) {
                            last_error = Some((
                                format!("后端 {base} 返回 {status}，已尝试切换健康后端"),
                                false,
                            ));
                            continue;
                        }
                        let resp_headers = resp.headers().clone();
                        match tokio::time::timeout(self.inner.config.request_timeout, resp.bytes())
                            .await
                        {
                            Ok(Ok(bytes)) => {
                                let mut builder = Response::builder().status(status);
                                for (name, value) in resp_headers.iter() {
                                    if is_hop_by_hop(name.as_str())
                                        || name.as_str() == "content-length"
                                    {
                                        continue;
                                    }
                                    builder = builder.header(name, value);
                                }
                                match builder.body(Body::from(bytes)) {
                                    Ok(r) => return r,
                                    Err(e) => {
                                        last_error = Some((format!("构造响应失败: {e}"), false));
                                    }
                                }
                            }
                            Ok(Err(e)) => {
                                last_error =
                                    Some((format!("读取后端 {base} 响应失败: {e}"), false));
                            }
                            Err(_) => {
                                last_error = Some((format!("读取后端 {base} 响应体超时"), false));
                            }
                        }
                    }
                    Err(e) => {
                        let kind = if e.is_timeout() {
                            "请求超时"
                        } else {
                            "连接/转发失败"
                        };
                        last_error = Some((format!("后端 {base} {kind}: {e}"), false));
                    }
                }
            }
        }

        let (msg, overloaded) = last_error.unwrap_or_else(|| {
            (
                format!("应用 `{app_id}` 服务 `{service}` 当前没有可用 Ready 实例"),
                true,
            )
        });
        if overloaded {
            json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "no_available_backend",
                msg,
                Some(self.inner.config.retry_after_secs),
            )
        } else {
            json_error(StatusCode::BAD_GATEWAY, "upstream_unavailable", msg, None)
        }
    }
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "host"
            | "connection"
            | "content-length"
            | "transfer-encoding"
            | "keep-alive"
            | "proxy-connection"
            | "upgrade"
            | "te"
            | "trailer"
    )
}

fn is_hop_by_hop_or_internal(name: &str) -> bool {
    is_hop_by_hop(name)
        || matches!(
            name.to_ascii_lowercase().as_str(),
            "x-aisle-app-id" | "x-aisle-service"
        )
}

fn json_error(
    status: StatusCode,
    code: &str,
    message: String,
    retry_after: Option<u64>,
) -> Response {
    let body = serde_json::json!({
        "code": code,
        "error": message,
    })
    .to_string();
    let mut builder = Response::builder()
        .status(status)
        .header("content-type", "application/json; charset=utf-8");
    if let Some(secs) = retry_after {
        builder = builder.header("retry-after", secs.to_string());
    }
    builder
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::from("{\"error\":\"internal\"}")))
}

async fn handle_ingress(
    State(proxy): State<IngressProxy>,
    req: axum::extract::Request,
) -> Response {
    let (parts, body) = req.into_parts();
    let bytes = match axum::body::to_bytes(body, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            return json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_read_error",
                format!("读取请求体失败或超出上限: {e}"),
                None,
            );
        }
    };

    if let Some(app_header) = parts
        .headers
        .get("x-aisle-app-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
    {
        let service = parts
            .headers
            .get("x-aisle-service")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("default")
            .to_string();
        let pq = parts
            .uri
            .path_and_query()
            .map(|p| p.as_str())
            .unwrap_or("/")
            .to_string();
        return proxy
            .forward_http(
                &app_header,
                &service,
                &pq,
                parts.method,
                parts.headers,
                bytes,
            )
            .await;
    }

    let raw_path = parts.uri.path();
    let trimmed = raw_path.strip_prefix('/').unwrap_or(raw_path);
    let Some((app_id, rest)) = trimmed.split_once('/') else {
        return json_error(
            StatusCode::NOT_FOUND,
            "route_required",
            "入口路径格式应为 `/{app_id}/{service}/<path>`，或携带 `x-aisle-app-id`/`x-aisle-service` 请求头"
                .to_string(),
            None,
        );
    };
    let (service, tail) = match rest.split_once('/') {
        Some((svc, tail)) => (svc, format!("/{tail}")),
        None => (rest, "/".to_string()),
    };
    if app_id.is_empty() || service.is_empty() {
        return json_error(
            StatusCode::NOT_FOUND,
            "invalid_route",
            "app_id 与 service 均不能为空".to_string(),
            None,
        );
    }
    let path_and_query = match parts.uri.query() {
        Some(q) => format!("{tail}?{q}"),
        None => tail,
    };
    proxy
        .forward_http(
            app_id,
            service,
            &path_and_query,
            parts.method,
            parts.headers,
            bytes,
        )
        .await
}

/// `RevisionController` 部署一个候选 Revision 的参数。
#[derive(Debug, Clone)]
pub struct RevisionDeploySpec {
    pub revision: Revision,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub workdir: PathBuf,
    pub env: BTreeMap<String, String>,
    /// 期望常驻的最小副本数；为 0 时先拉起 1 个探针实例验证可启动并标 Ready，随后缩到 0 并注册唤醒。
    pub min_scale: u32,
    pub max_scale: u32,
    /// 期望流量计划（权重总和须为 100，且只能指向 Ready 或本候选 Revision）；`None` 默认全量切到新版本。
    pub traffic: Option<TrafficPlan>,
    pub max_memory_bytes: Option<u64>,
    pub sandbox_allow_tcp_ports: Vec<u16>,
}

impl RevisionDeploySpec {
    pub fn new(revision: Revision, program: impl Into<PathBuf>) -> Self {
        let program = program.into();
        let workdir = program
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        Self {
            revision,
            program,
            args: Vec::new(),
            workdir,
            env: BTreeMap::new(),
            min_scale: 1,
            max_scale: 1,
            traffic: None,
            max_memory_bytes: None,
            sandbox_allow_tcp_ports: Vec::new(),
        }
    }
}

/// `RevisionController` 配置。
#[derive(Debug, Clone)]
pub struct RevisionControllerConfig {
    pub ready_timeout: Duration,
    pub stop_grace: Duration,
    /// 手动 rollback 时是否优雅停止非目标 Revision 的实例（`false` 表示保留热实例）。
    pub stop_on_rollback: bool,
}

impl Default for RevisionControllerConfig {
    fn default() -> Self {
        Self {
            ready_timeout: Duration::from_secs(15),
            stop_grace: Duration::from_secs(2),
            stop_on_rollback: true,
        }
    }
}

#[derive(Clone)]
struct LaunchTemplate {
    program: PathBuf,
    args: Vec<String>,
    workdir: PathBuf,
    env: BTreeMap<String, String>,
    min_scale: u32,
    #[allow(dead_code)]
    max_scale: u32,
    max_memory_bytes: Option<u64>,
    sandbox_allow_tcp_ports: Vec<u16>,
}

struct ManagedRevision {
    revision: Revision,
    template: LaunchTemplate,
    instances: Vec<LaunchedInstance>,
}

struct ControllerState {
    revisions: BTreeMap<RevisionName, ManagedRevision>,
    plan: Option<TrafficPlan>,
    stable: Option<RevisionName>,
    history: Vec<RevisionName>,
}

struct ControllerInner {
    app_id: String,
    service: String,
    launcher: Arc<dyn InstanceLauncher>,
    proxy: IngressProxy,
    client: reqwest::Client,
    config: RevisionControllerConfig,
    port_allocator: Arc<dyn Fn() -> Result<u16> + Send + Sync>,
    op_lock: tokio::sync::Mutex<()>,
    state: StdMutex<ControllerState>,
}

/// 候选 Revision 部署、就绪切流与回滚编排器。
#[derive(Clone)]
pub struct RevisionController {
    inner: Arc<ControllerInner>,
}

impl RevisionController {
    pub fn new(
        app_id: impl Into<String>,
        service: impl Into<String>,
        launcher: Arc<dyn InstanceLauncher>,
        proxy: IngressProxy,
    ) -> Self {
        Self::with_config(
            app_id,
            service,
            launcher,
            proxy,
            RevisionControllerConfig::default(),
        )
    }

    pub fn with_config(
        app_id: impl Into<String>,
        service: impl Into<String>,
        launcher: Arc<dyn InstanceLauncher>,
        proxy: IngressProxy,
        config: RevisionControllerConfig,
    ) -> Self {
        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_millis(500))
            .build()
            .expect("构建 RevisionController 探测 client");
        Self {
            inner: Arc::new(ControllerInner {
                app_id: app_id.into(),
                service: service.into(),
                launcher,
                proxy,
                client,
                config,
                port_allocator: Arc::new(allocate_loopback_port),
                op_lock: tokio::sync::Mutex::new(()),
                state: StdMutex::new(ControllerState {
                    revisions: BTreeMap::new(),
                    plan: None,
                    stable: None,
                    history: Vec::new(),
                }),
            }),
        }
    }

    /// 注入自定义端口分配器（如宿主端口池）。需在克隆 `RevisionController` 之前调用。
    pub fn with_port_allocator<F>(mut self, allocator: F) -> Self
    where
        F: Fn() -> Result<u16> + Send + Sync + 'static,
    {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.port_allocator = Arc::new(allocator);
        }
        self
    }

    pub fn proxy(&self) -> IngressProxy {
        self.inner.proxy.clone()
    }

    pub fn revision(&self, name: &RevisionName) -> Option<Revision> {
        self.inner
            .state
            .lock()
            .unwrap()
            .revisions
            .get(name)
            .map(|m| m.revision.clone())
    }

    pub fn revisions(&self) -> Vec<Revision> {
        self.inner
            .state
            .lock()
            .unwrap()
            .revisions
            .values()
            .map(|m| m.revision.clone())
            .collect()
    }

    pub fn instances(&self, name: &RevisionName) -> Vec<LaunchedInstance> {
        self.inner
            .state
            .lock()
            .unwrap()
            .revisions
            .get(name)
            .map(|m| m.instances.clone())
            .unwrap_or_default()
    }

    pub fn current_plan(&self) -> Option<TrafficPlan> {
        self.inner.state.lock().unwrap().plan.clone()
    }

    pub fn stable(&self) -> Option<RevisionName> {
        self.inner.state.lock().unwrap().stable.clone()
    }

    /// 部署候选 Revision。
    ///
    /// - 所有所需副本（`min_scale=0` 时先用 1 个探针副本）启动并通过 `/_/health` 与 `/_/ready`
    ///   后才转为 `Ready` 并更新 `TrafficPlan`；
    /// - 任一启动/探测失败：清理已启动的新副本，旧 Revision 与其流量计划完全不变，
    ///   本候选转为 `RevisionState::Failed { reason }` 并以 `Ok(rev)` 返回；
    /// - 参数本身非法（如权重总和不等于 100、重复 Revision 名）在拉起进程前返回 `Err`。
    pub async fn deploy(&self, spec: RevisionDeploySpec) -> Result<Revision> {
        let _op = self.inner.op_lock.lock().await;
        let name = spec.revision.name.clone();
        {
            let st = self.inner.state.lock().unwrap();
            if st.revisions.contains_key(&name) {
                return Err(Error::Revision(format!(
                    "Revision `{name}` 已存在，Revision 不可变"
                )));
            }
            if let Some(plan) = &spec.traffic {
                plan.validate()?;
                if plan.weights.is_empty() {
                    return Err(Error::Revision("部署流量计划不能为空".into()));
                }
                for w in &plan.weights {
                    if &w.revision != &name {
                        let ready = st
                            .revisions
                            .get(&w.revision)
                            .map(|m| m.revision.state.is_ready())
                            .unwrap_or(false);
                        if !ready {
                            return Err(Error::Revision(format!(
                                "流量计划指向未就绪或不存在的 Revision `{}`",
                                w.revision
                            )));
                        }
                    }
                }
            }
        }

        let mut rev = spec.revision.clone();
        rev.state =
            transition(&rev.state, RevisionState::Pending).map_err(|e| Error::Revision(e.0))?;
        rev.replicas = 0;

        let template = LaunchTemplate {
            program: spec.program.clone(),
            args: spec.args.clone(),
            workdir: spec.workdir.clone(),
            env: spec.env.clone(),
            min_scale: spec.min_scale,
            max_scale: spec.max_scale,
            max_memory_bytes: spec.max_memory_bytes,
            sandbox_allow_tcp_ports: spec.sandbox_allow_tcp_ports.clone(),
        };

        {
            let mut st = self.inner.state.lock().unwrap();
            st.revisions.insert(
                name.clone(),
                ManagedRevision {
                    revision: rev.clone(),
                    template: template.clone(),
                    instances: Vec::new(),
                },
            );
        }

        let initial_count = if spec.min_scale == 0 {
            1
        } else {
            spec.min_scale as usize
        };
        let started = match start_instances(&self.inner, &name, &template, initial_count).await {
            Ok(instances) => instances,
            Err(reason) => {
                return Ok(self.mark_candidate_failed(&name, rev, reason));
            }
        };

        if spec.min_scale == 0 {
            for inst in &started {
                let _ = self
                    .inner
                    .launcher
                    .stop(&inst.instance_id, self.inner.config.stop_grace)
                    .await;
            }
        }
        let ready_instances = if spec.min_scale == 0 {
            Vec::new()
        } else {
            started
        };

        rev.state = transition(&RevisionState::Pending, RevisionState::Ready)
            .map_err(|e| Error::Revision(e.0))?;
        rev.replicas = ready_instances.len() as u32;

        {
            let mut st = self.inner.state.lock().unwrap();
            if let Some(m) = st.revisions.get_mut(&name) {
                m.instances = ready_instances.clone();
                m.revision = rev.clone();
            }
        }

        self.inner.proxy.set_revision_endpoints(
            &self.inner.app_id,
            &self.inner.service,
            name.as_str(),
            ready_instances
                .iter()
                .map(LaunchedInstance::base_url)
                .collect(),
        );

        if spec.min_scale == 0 {
            let weak: Weak<ControllerInner> = Arc::downgrade(&self.inner);
            let rev_name = name.clone();
            let waker = move || {
                let weak = weak.clone();
                let rev_name = rev_name.clone();
                async move {
                    let inner = weak.upgrade().ok_or_else(|| {
                        Error::Runtime("RevisionController 已被释放，无法唤醒实例".into())
                    })?;
                    let _op = inner.op_lock.lock().await;
                    ensure_instances_inner(&inner, &rev_name).await
                }
            };
            self.inner.proxy.set_scale_to_zero_waker(
                &self.inner.app_id,
                &self.inner.service,
                name.as_str(),
                0,
                Arc::new(waker),
            );
        }

        let plan = spec.traffic.clone().unwrap_or_else(|| TrafficPlan {
            weights: vec![TrafficWeight {
                revision: name.clone(),
                percent: 100,
                tag: None,
            }],
        });
        self.apply_plan_locked(&plan)?;
        Ok(rev)
    }

    fn mark_candidate_failed(
        &self,
        name: &RevisionName,
        mut rev: Revision,
        reason: String,
    ) -> Revision {
        rev.state = RevisionState::Failed {
            reason: reason.clone(),
        };
        rev.replicas = 0;
        {
            let mut st = self.inner.state.lock().unwrap();
            if let Some(m) = st.revisions.get_mut(name) {
                m.instances.clear();
                m.revision = rev.clone();
            }
        }
        self.inner.proxy.set_revision_endpoints(
            &self.inner.app_id,
            &self.inner.service,
            name.as_str(),
            Vec::new(),
        );
        rev
    }

    fn apply_plan_locked(&self, plan: &TrafficPlan) -> Result<()> {
        plan.validate()?;
        self.inner
            .proxy
            .set_traffic_plan(&self.inner.app_id, &self.inner.service, plan)?;
        let mut st = self.inner.state.lock().unwrap();
        let prev_stable = st.stable.clone();
        if plan.weights.len() == 1 && plan.weights[0].percent == 100 {
            let target = plan.weights[0].revision.clone();
            if prev_stable.as_ref() != Some(&target) {
                if let Some(prev) = prev_stable {
                    st.history.push(prev);
                }
            }
            st.stable = Some(target);
        }
        st.plan = Some(plan.clone());
        Ok(())
    }

    /// 在已 Ready 的 Revision 之间切换流量权重（总和必须为 100）。
    /// 若目标 Ready Revision 当前实例为 0（如回滚时停过实例），先拉起副本再切流。
    pub async fn set_traffic(&self, plan: TrafficPlan) -> Result<TrafficPlan> {
        let _op = self.inner.op_lock.lock().await;
        plan.validate()?;
        if plan.weights.is_empty() {
            return Err(Error::Revision("流量计划不能为空".into()));
        }
        for w in &plan.weights {
            let is_ready = self
                .inner
                .state
                .lock()
                .unwrap()
                .revisions
                .get(&w.revision)
                .map(|m| m.revision.state.is_ready())
                .unwrap_or(false);
            if !is_ready {
                return Err(Error::Revision(format!(
                    "Revision `{}` 不是 Ready，不能接流量",
                    w.revision
                )));
            }
        }
        for w in plan.weights.iter().filter(|w| w.percent > 0) {
            let has_instances = !self.instances(&w.revision).is_empty();
            if !has_instances {
                ensure_instances_inner(&self.inner, &w.revision)
                    .await
                    .map_err(|e| {
                        Error::Runtime(format!("切换前拉起 `{}` 实例失败: {e}", w.revision))
                    })?;
            }
        }
        self.apply_plan_locked(&plan)?;
        Ok(plan)
    }

    /// 手动回滚到指定旧 Ready Revision（100% 流量），并按配置优雅停掉其它 Revision 实例。
    pub async fn rollback(&self, target: &RevisionName) -> Result<TrafficPlan> {
        let _op = self.inner.op_lock.lock().await;
        {
            let st = self.inner.state.lock().unwrap();
            let rev = st
                .revisions
                .get(target)
                .ok_or_else(|| Error::Revision(format!("回滚目标 Revision `{target}` 不存在")))?;
            if !rev.revision.state.is_ready() {
                return Err(Error::Revision(format!(
                    "回滚目标 Revision `{target}` 不是 Ready 状态"
                )));
            }
        }
        if self.instances(target).is_empty() {
            ensure_instances_inner(&self.inner, target)
                .await
                .map_err(|e| Error::Runtime(format!("回滚前恢复目标实例失败: {e}")))?;
        }

        let plan = TrafficPlan {
            weights: vec![TrafficWeight {
                revision: target.clone(),
                percent: 100,
                tag: None,
            }],
        };
        self.apply_plan_locked(&plan)?;

        if self.inner.config.stop_on_rollback {
            let others: Vec<(RevisionName, Vec<LaunchedInstance>)> = {
                let mut st = self.inner.state.lock().unwrap();
                let mut out = Vec::new();
                for (name, m) in st.revisions.iter_mut() {
                    if name != target && !m.instances.is_empty() {
                        out.push((name.clone(), std::mem::take(&mut m.instances)));
                        m.revision.replicas = 0;
                    }
                }
                out
            };
            for (name, instances) in others {
                for inst in &instances {
                    let _ = self
                        .inner
                        .launcher
                        .stop(&inst.instance_id, self.inner.config.stop_grace)
                        .await;
                }
                self.inner.proxy.set_revision_endpoints(
                    &self.inner.app_id,
                    &self.inner.service,
                    name.as_str(),
                    Vec::new(),
                );
            }
        }
        Ok(plan)
    }

    /// 回滚到最近一次承接过稳定全量流量的旧 Ready Revision。
    pub async fn rollback_to_previous(&self) -> Result<TrafficPlan> {
        let candidate = {
            let st = self.inner.state.lock().unwrap();
            st.history
                .iter()
                .rev()
                .find(|name| {
                    st.stable.as_ref() != Some(*name)
                        && st
                            .revisions
                            .get(name)
                            .map(|m| m.revision.state.is_ready())
                            .unwrap_or(false)
                })
                .cloned()
        };
        match candidate {
            Some(name) => self.rollback(&name).await,
            None => Err(Error::Revision("没有可回滚的历史 Ready Revision".into())),
        }
    }

    /// 停止本控制器管理的全部实例并清空入口实例地址（宿主优雅退出时调用）。
    pub async fn shutdown(&self) -> Result<()> {
        let _op = self.inner.op_lock.lock().await;
        let drained: Vec<(RevisionName, Vec<LaunchedInstance>)> = {
            let mut st = self.inner.state.lock().unwrap();
            st.revisions
                .iter_mut()
                .map(|(name, m)| {
                    m.revision.replicas = 0;
                    (name.clone(), std::mem::take(&mut m.instances))
                })
                .collect()
        };
        for (name, instances) in drained {
            for inst in &instances {
                self.inner
                    .launcher
                    .stop(&inst.instance_id, self.inner.config.stop_grace)
                    .await?;
            }
            self.inner.proxy.set_revision_endpoints(
                &self.inner.app_id,
                &self.inner.service,
                name.as_str(),
                Vec::new(),
            );
        }
        Ok(())
    }

    /// 主动把一个 `min_scale=0` 的 Ready Revision 缩容到 0，返回停止的实例数。
    pub async fn scale_to_zero(&self, name: &RevisionName) -> Result<usize> {
        let _op = self.inner.op_lock.lock().await;
        let instances = {
            let mut st = self.inner.state.lock().unwrap();
            let m = st
                .revisions
                .get_mut(name)
                .ok_or_else(|| Error::Revision(format!("未知 Revision `{name}`")))?;
            if m.template.min_scale != 0 {
                return Err(Error::Runtime(format!(
                    "Revision `{name}` 的 min_scale={}，不允许缩容到 0",
                    m.template.min_scale
                )));
            }
            m.revision.replicas = 0;
            std::mem::take(&mut m.instances)
        };
        let count = instances.len();
        for inst in &instances {
            self.inner
                .launcher
                .stop(&inst.instance_id, self.inner.config.stop_grace)
                .await?;
        }
        self.inner.proxy.set_revision_endpoints(
            &self.inner.app_id,
            &self.inner.service,
            name.as_str(),
            Vec::new(),
        );
        Ok(count)
    }
}

async fn ensure_instances_inner(
    inner: &Arc<ControllerInner>,
    name: &RevisionName,
) -> Result<Vec<String>> {
    let template = {
        let st = inner.state.lock().unwrap();
        let m = st
            .revisions
            .get(name)
            .ok_or_else(|| Error::Revision(format!("未知 Revision `{name}`")))?;
        if !m.instances.is_empty() {
            return Ok(m.instances.iter().map(LaunchedInstance::base_url).collect());
        }
        if !m.revision.state.is_ready() {
            return Err(Error::Revision(format!(
                "Revision `{name}` 不是 Ready，不能拉起"
            )));
        }
        m.template.clone()
    };

    let count = template.min_scale.max(1) as usize;
    let instances = start_instances(inner, name, &template, count)
        .await
        .map_err(Error::Runtime)?;
    let urls: Vec<String> = instances.iter().map(LaunchedInstance::base_url).collect();
    {
        let mut st = inner.state.lock().unwrap();
        if let Some(m) = st.revisions.get_mut(name) {
            m.revision.replicas = instances.len() as u32;
            m.instances = instances;
        }
    }
    inner
        .proxy
        .set_revision_endpoints(&inner.app_id, &inner.service, name.as_str(), urls.clone());
    Ok(urls)
}

async fn start_instances(
    inner: &Arc<ControllerInner>,
    name: &RevisionName,
    template: &LaunchTemplate,
    count: usize,
) -> std::result::Result<Vec<LaunchedInstance>, String> {
    let mut out: Vec<LaunchedInstance> = Vec::new();
    for idx in 0..count {
        let port = match (inner.port_allocator)() {
            Ok(p) if p != 0 => p,
            Ok(_) => {
                cleanup_started(inner, &mut out).await;
                return Err("端口分配器返回了非法端口 0".into());
            }
            Err(e) => {
                let msg = format!("为 Revision `{name}` 分配端口失败: {e}");
                cleanup_started(inner, &mut out).await;
                return Err(msg);
            }
        };
        let short = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let instance_id = format!("{}-{}-{idx}-{short}", inner.app_id, name.0);
        let mut env = template.env.clone();
        env.insert(OpenFaasContract::PORT_ENV.to_string(), port.to_string());
        env.insert("AISLE_INSTANCE_ID".to_string(), instance_id.clone());
        let launch_spec = InstanceLaunchSpec {
            instance_id: instance_id.clone(),
            app_id: inner.app_id.clone(),
            service: inner.service.clone(),
            revision_name: name.0.clone(),
            program: template.program.clone(),
            args: template.args.clone(),
            workdir: template.workdir.clone(),
            env,
            port,
            max_memory_bytes: template.max_memory_bytes,
            sandbox_allow_tcp_ports: template.sandbox_allow_tcp_ports.clone(),
        };
        match inner.launcher.launch(&launch_spec).await {
            Ok(inst) => {
                out.push(inst.clone());
                if let Err(reason) = probe_instance_ready(inner, &inst).await {
                    cleanup_started(inner, &mut out).await;
                    return Err(reason);
                }
            }
            Err(e) => {
                let reason = format!(
                    "Revision `{name}` 第 {}/{} 个实例启动失败: {e}",
                    idx + 1,
                    count
                );
                cleanup_started(inner, &mut out).await;
                return Err(reason);
            }
        }
    }
    Ok(out)
}

async fn cleanup_started(inner: &Arc<ControllerInner>, instances: &mut Vec<LaunchedInstance>) {
    for inst in instances.drain(..) {
        let _ = inner
            .launcher
            .stop(&inst.instance_id, inner.config.stop_grace)
            .await;
    }
}

async fn probe_instance_ready(
    inner: &Arc<ControllerInner>,
    inst: &LaunchedInstance,
) -> std::result::Result<(), String> {
    let timeout = inner.config.ready_timeout;
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if !inner.launcher.is_alive(&inst.instance_id).await {
            return Err(format!(
                "实例 {} 在 `/_/ready` 探测通过前已退出",
                inst.instance_id
            ));
        }
        let health = probe(
            &inner.client,
            inst.port,
            OpenFaasContract::HEALTH_PATH,
            Duration::from_millis(500),
        )
        .await;
        if health == ReadyProbe::Ready {
            let ready = probe(
                &inner.client,
                inst.port,
                OpenFaasContract::READY_PATH,
                Duration::from_millis(500),
            )
            .await;
            if ready == ReadyProbe::Ready {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!(
                    "实例 {} 就绪探测超时（{}ms，health=Ready, ready={ready:?}）",
                    inst.instance_id,
                    timeout.as_millis()
                ));
            }
        } else if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "实例 {} 存活探测超时（{}ms，最后 health={health:?}）",
                inst.instance_id,
                timeout.as_millis()
            ));
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}
