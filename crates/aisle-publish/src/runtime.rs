//! 函数托管契约与生命周期：OpenFaaS `PORT` / `/_/health` / `/_/ready`、
//! Knative 风格 `min-scale`/`max-scale`/scale-to-zero 有界请求排队唤醒、
//! `traffic` 百分比灰度与 5xx 自动回切。
//!
//! HTTP 入口代理基于标准成熟栈（`axum` + `reqwest`），不自写 HTTP 协议解析器。
//! 进程拉起/停止/资源限制通过 `InstanceSupervisor` trait 注入（生产由 `aisled` 的
//! supervisor + 内核沙箱实现）；本模块另提供 `LocalProcessSupervisor` 供单机模式与测试。

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::Response;
use axum::Router;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify};

use crate::compose::Scale;
use crate::revision::{
    pick_by_weight, AppRevisionSet, CanaryMonitor, CanaryPolicy, CanaryVerdict, RevisionName,
    TrafficPlan,
};
use crate::{Error, Result};

/// OpenFaaS Workloads 托管契约常量。
pub struct OpenFaasContract;

impl OpenFaasContract {
    /// 托管进程监听的本机回环端口环境变量。
    pub const PORT_ENV: &str = "PORT";
    /// 存活检查路径。
    pub const HEALTH_PATH: &str = "/_/health";
    /// 就绪检查路径。
    pub const READY_PATH: &str = "/_/ready";
    /// 未设置 `PORT` 时的默认端口。
    pub const DEFAULT_PORT: u16 = 8080;

    /// 从环境变量读取端口（未设置时用默认 8080；非法值报错而不是静默回退）。
    pub fn port_from_env() -> Result<u16> {
        match std::env::var(Self::PORT_ENV) {
            Ok(v) if !v.trim().is_empty() => v
                .trim()
                .parse::<u16>()
                .map_err(|e| Error::Runtime(format!("PORT `{v}` 非法: {e}"))),
            _ => Ok(Self::DEFAULT_PORT),
        }
    }
}

/// `/_/ready` 探测结果（429 表示过载背压，不算就绪）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadyProbe {
    /// 返回 200。
    Ready,
    /// 返回 429（过载背压）。
    Overloaded,
    /// 其他非 200 状态。
    NotReady(u16),
    /// 连不上。
    Unreachable,
    /// 请求超时。
    Timeout,
}

/// 向本机回环端口发 HTTP 探测。
pub async fn probe(
    client: &reqwest::Client,
    port: u16,
    path: &str,
    timeout: Duration,
) -> ReadyProbe {
    let url = format!("http://127.0.0.1:{port}{path}");
    let fut = client.get(&url).timeout(timeout).send();
    match fut.await {
        Ok(resp) => match resp.status().as_u16() {
            200 => ReadyProbe::Ready,
            429 => ReadyProbe::Overloaded,
            other => ReadyProbe::NotReady(other),
        },
        Err(e) if e.is_timeout() => ReadyProbe::Timeout,
        Err(_) => ReadyProbe::Unreachable,
    }
}

/// 一个运行中的实例句柄（由 supervisor 解释）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InstanceHandle {
    pub id: u64,
    pub port: u16,
}

/// 实例拉起/停止/就绪等待（注入）。
#[async_trait]
pub trait InstanceSupervisor: Send + Sync {
    /// 拉起实例：监听 `port`（本机回环），注入 `PORT` 环境变量与配置的 env/command。
    async fn start_instance(
        &self,
        revision: &RevisionName,
        binary: &Path,
        command: &[String],
        env: &BTreeMap<String, String>,
        port: u16,
    ) -> Result<InstanceHandle>;

    /// 停止实例（发 TERM，超时后 KILL）。
    async fn stop_instance(&self, handle: InstanceHandle) -> Result<()>;

    /// 等待实例 `/_/ready` 与 `/_/health` 通过；超时或进程退出返回错误。
    async fn wait_ready(&self, handle: InstanceHandle, timeout: Duration) -> Result<()>;
}

/// 本机子进程 supervisor（单机模式与测试用；无内核沙箱）。
pub struct LocalProcessSupervisor {
    children: StdMutex<HashMap<u64, (tokio::process::Child, u16)>>,
    next_id: AtomicU64,
    client: reqwest::Client,
}

impl Default for LocalProcessSupervisor {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalProcessSupervisor {
    pub fn new() -> Self {
        Self {
            children: StdMutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            client: reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("构建 reqwest client"),
        }
    }

    /// 拿一个空闲的本机回环端口。
    pub fn allocate_loopback_port() -> Result<u16> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        Ok(listener.local_addr()?.port())
    }
}

impl Drop for LocalProcessSupervisor {
    fn drop(&mut self) {
        if let Ok(mut map) = self.children.lock() {
            for (_, (child, _)) in map.iter_mut() {
                let _ = child.start_kill();
            }
        }
    }
}

#[async_trait]
impl InstanceSupervisor for LocalProcessSupervisor {
    async fn start_instance(
        &self,
        _revision: &RevisionName,
        binary: &Path,
        command: &[String],
        env: &BTreeMap<String, String>,
        port: u16,
    ) -> Result<InstanceHandle> {
        // 启动命令：compose 的 command 覆盖二进制参数；首项为相对二进制名时替换为绝对路径。
        let mut cmd = tokio::process::Command::new(binary);
        if !command.is_empty() {
            let mut args = command.iter();
            let first = args.next().unwrap();
            // 标准字段 command 首项指向产物；其余作为参数。
            let _ = first;
            for a in args {
                cmd.arg(a);
            }
        }
        cmd.env_clear();
        for key in ["PATH", "HOME", "TMPDIR", "LANG", "LC_ALL"] {
            if let Ok(v) = std::env::var(key) {
                cmd.env(key, v);
            }
        }
        for (k, v) in env {
            cmd.env(k, v);
        }
        cmd.current_dir(binary.parent().unwrap_or(Path::new("/")));
        cmd.env(OpenFaasContract::PORT_ENV, port.to_string());
        cmd.env("AISLE_LISTEN_HOST", "127.0.0.1");
        cmd.stdin(std::process::Stdio::null());
        cmd.stdout(std::process::Stdio::null());
        cmd.stderr(std::process::Stdio::null());
        cmd.kill_on_drop(true);
        let child = cmd.spawn().map_err(|e| {
            Error::Runtime(format!(
                "启动实例 {} 失败: {e}",
                binary.display()
            ))
        })?;
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        self.children.lock().unwrap().insert(id, (child, port));
        Ok(InstanceHandle { id, port })
    }

    async fn stop_instance(&self, handle: InstanceHandle) -> Result<()> {
        let entry = self.children.lock().unwrap().remove(&handle.id);
        if let Some((mut child, _)) = entry {
            let _ = child.start_kill();
            let _ = child.wait().await;
        }
        Ok(())
    }

    async fn wait_ready(&self, handle: InstanceHandle, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        loop {
            // 进程提前退出则失败，而不是空等。
            {
                let mut map = self.children.lock().unwrap();
                if let Some((child, _)) = map.get_mut(&handle.id) {
                    if let Ok(Some(status)) = child.try_wait() {
                        return Err(Error::Runtime(format!(
                            "实例在就绪前退出，退出码 {:?}",
                            status.code()
                        )));
                    }
                } else {
                    return Err(Error::Runtime("实例不存在".into()));
                }
            }
            let health = probe(
                &self.client,
                handle.port,
                OpenFaasContract::HEALTH_PATH,
                Duration::from_secs(1),
            )
            .await;
            if health == ReadyProbe::Ready {
                let ready = probe(
                    &self.client,
                    handle.port,
                    OpenFaasContract::READY_PATH,
                    Duration::from_secs(1),
                )
                .await;
                if ready == ReadyProbe::Ready {
                    return Ok(());
                }
            }
            if Instant::now() >= deadline {
                return Err(Error::Runtime(format!(
                    "等待实例就绪超时（{}ms），最后探测: health={health:?}",
                    timeout.as_millis()
                )));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// 服务运行参数（部署时由编排与 Revision 产物决定）。
#[derive(Debug, Clone)]
pub struct ServiceConfig {
    pub revision: RevisionName,
    pub binary: std::path::PathBuf,
    pub command: Vec<String>,
    pub env: BTreeMap<String, String>,
    pub scale: Scale,
    /// 单请求转发超时。
    pub request_timeout: Duration,
    /// 等待实例就绪的超时（冷启动）。
    pub ready_timeout: Duration,
    /// scale-to-zero 空闲多久后停实例。
    pub idle_timeout: Duration,
    /// 排队请求最大缓冲数。
    pub max_buffered_requests: usize,
    /// 排队超时。
    pub queue_timeout: Duration,
}

impl ServiceConfig {
    pub fn new(revision: RevisionName, binary: impl Into<std::path::PathBuf>) -> Self {
        Self {
            revision,
            binary: binary.into(),
            command: Vec::new(),
            env: BTreeMap::new(),
            scale: Scale::default(),
            request_timeout: Duration::from_secs(30),
            ready_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(60),
            max_buffered_requests: 128,
            queue_timeout: Duration::from_secs(30),
        }
    }
}

#[derive(Debug)]
struct Instance {
    handle: InstanceHandle,
    inflight: u32,
    ready: bool,
    last_used: Instant,
}

#[derive(Debug, Default)]
struct ScaleState {
    instances: Vec<Instance>,
    next_idx: usize,
    waiters: usize,
    starting: bool,
}

/// 一个 revision 的实例池：伸缩 + scale-to-zero 有界排队唤醒。
pub struct ServiceRuntime {
    config: ServiceConfig,
    supervisor: Arc<dyn InstanceSupervisor>,
    state: Mutex<ScaleState>,
    notify: Notify,
}

/// 一次请求的租约：释放时归还并发计数。
pub struct Lease {
    runtime: Arc<ServiceRuntime>,
    handle: InstanceHandle,
    released: bool,
}

impl std::fmt::Debug for Lease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lease").field("port", &self.handle.port).finish()
    }
}

impl Lease {
    pub fn port(&self) -> u16 {
        self.handle.port
    }
    pub async fn release(mut self) {
        self.released = true;
        self.runtime.release(self.handle).await;
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if !self.released {
            // Drop 里不能 await：起个任务释放（计数必须回，否则泄漏并发槽）。
            let rt = self.runtime.clone();
            let handle = self.handle;
            tokio::spawn(async move {
                rt.release(handle).await;
            });
        }
    }
}

impl ServiceRuntime {
    pub fn new(config: ServiceConfig, supervisor: Arc<dyn InstanceSupervisor>) -> Arc<Self> {
        Arc::new(Self {
            config,
            supervisor,
            state: Mutex::new(ScaleState::default()),
            notify: Notify::new(),
        })
    }

    pub fn config(&self) -> &ServiceConfig {
        &self.config
    }

    /// 启动服务：确保 `min-scale` 个实例就绪（>0 时）。
    pub async fn start(self: &Arc<Self>) -> Result<()> {
        let min = self.config.scale.min_scale;
        if min == 0 {
            return Ok(());
        }
        for _ in 0..min {
            self.spawn_instance().await?;
        }
        Ok(())
    }

    /// 当前运行实例数。
    pub async fn instance_count(&self) -> usize {
        self.state.lock().await.instances.len()
    }

    /// 当前等待中的请求数。
    pub async fn waiter_count(&self) -> usize {
        self.state.lock().await.waiters
    }

    /// 拉起一个实例并等待就绪。
    async fn start_and_wait(&self) -> Result<InstanceHandle> {
        let port = LocalProcessSupervisor::allocate_loopback_port()?;
        let handle = self
            .supervisor
            .start_instance(
                &self.config.revision,
                &self.config.binary,
                &self.config.command,
                &self.config.env,
                port,
            )
            .await?;
        if let Err(e) = self
            .supervisor
            .wait_ready(handle, self.config.ready_timeout)
            .await
        {
            let _ = self.supervisor.stop_instance(handle).await;
            return Err(e);
        }
        Ok(handle)
    }

    /// 加一个实例（并发互斥：同时只启动一个，避免惊群）。
    async fn spawn_instance(&self) -> Result<InstanceHandle> {
        {
            let mut st = self.state.lock().await;
            if st.starting {
                return Err(Error::Runtime("已有实例正在启动".into()));
            }
            st.starting = true;
        }
        let result = self.start_and_wait().await;
        let mut st = self.state.lock().await;
        st.starting = false;
        match result {
            Ok(handle) => {
                st.instances.push(Instance {
                    handle,
                    inflight: 0,
                    ready: true,
                    last_used: Instant::now(),
                });
                self.notify.notify_waiters();
                Ok(handle)
            }
            Err(e) => {
                self.notify.notify_waiters();
                Err(e)
            }
        }
    }

    /// 获取一个可接客实例的租约；必要时拉起实例；忙时在有界队列里等（不丢请求）。
    ///
    /// 超时返回 `Error::Runtime("请求排队超时")`；队列满返回 `Error::Runtime("请求队列已满")`。
    pub async fn acquire(self: &Arc<Self>) -> Result<Lease> {
        let deadline = Instant::now() + self.config.queue_timeout;
        let mut queued = false;
        loop {
            // 1. 尝试从现有就绪且未超并发的实例里选一个。
            {
                let mut st = self.state.lock().await;
                let n = st.instances.len();
                if n > 0 {
                    let start = st.next_idx % n;
                    let mut picked: Option<u16> = None;
                    for offset in 0..n {
                        let idx = (start + offset) % n;
                        let inst = &mut st.instances[idx];
                        if inst.ready && inst.inflight < self.config.scale.container_concurrency {
                            inst.inflight += 1;
                            inst.last_used = Instant::now();
                            picked = Some(inst.handle.port);
                            st.next_idx = (idx + 1) % n;
                            break;
                        }
                    }
                    if let Some(port) = picked {
                        let handle = st
                            .instances
                            .iter()
                            .find(|i| i.handle.port == port)
                            .map(|i| i.handle)
                            .expect("刚选中的实例必然存在");
                        drop(st);
                        if queued {
                            self.dec_waiter().await;
                        }
                        return Ok(Lease {
                            runtime: self.clone(),
                            handle,
                            released: false,
                        });
                    }
                }
                // 2. 还有扩容空间且没有正在启动的实例：拉起一个。
                let running = st.instances.len() as u32;
                if running < self.config.scale.max_scale && !st.starting {
                    // 如果已有实例但没有一个 ready，说明刚启动还没就绪？我们的实例只在
                    // ready 后才 push，所以这里有空间就扩容。
                    st.starting = true;
                    drop(st);
                    let result = self.start_and_wait().await;
                    let mut st = self.state.lock().await;
                    st.starting = false;
                    match result {
                        Ok(handle) => {
                            st.instances.push(Instance {
                                handle,
                                inflight: 1,
                                ready: true,
                                last_used: Instant::now(),
                            });
                            self.notify.notify_waiters();
                            if queued {
                                drop(st);
                                self.dec_waiter().await;
                            }
                            return Ok(Lease {
                                runtime: self.clone(),
                                handle,
                                released: false,
                            });
                        }
                        Err(e) => {
                            self.notify.notify_waiters();
                            if queued {
                                drop(st);
                                self.dec_waiter().await;
                            }
                            return Err(e);
                        }
                    }
                }
                // 3. 需要等待：计入有界队列。
                if !queued {
                    if st.waiters >= self.config.max_buffered_requests {
                        return Err(Error::Runtime(format!(
                            "请求队列已满（上限 {}）",
                            self.config.max_buffered_requests
                        )));
                    }
                    st.waiters += 1;
                    queued = true;
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    drop(st);
                    self.dec_waiter().await;
                    return Err(Error::Runtime("请求排队超时".into()));
                }
                let notified = self.notify.notified();
                drop(st);
                tokio::select! {
                    _ = notified => {}
                    _ = tokio::time::sleep(remaining) => {
                        self.dec_waiter().await;
                        return Err(Error::Runtime("请求排队超时".into()));
                    }
                }
            }
        }
    }

    async fn dec_waiter(&self) {
        let mut st = self.state.lock().await;
        st.waiters = st.waiters.saturating_sub(1);
    }

    async fn release(&self, handle: InstanceHandle) {
        let mut st = self.state.lock().await;
        if let Some(inst) = st.instances.iter_mut().find(|i| i.handle == handle) {
            inst.inflight = inst.inflight.saturating_sub(1);
            inst.last_used = Instant::now();
        }
        self.notify.notify_waiters();
    }

    /// 缩容：停掉空闲超出 `min-scale` 的实例。返回停掉的实例数。
    ///
    /// `min-scale = 0` 时全部空闲实例在 `idle_timeout` 之后被停（scale-to-zero）。
    pub async fn scale_down_idle(&self, now: Instant) -> usize {
        let to_stop: Vec<InstanceHandle> = {
            let mut st = self.state.lock().await;
            let min = self.config.scale.min_scale.max(0) as usize;
            if st.instances.len() <= min {
                return 0;
            }
            let mut removable: Vec<usize> = st
                .instances
                .iter()
                .enumerate()
                .filter(|(_, i)| {
                    i.inflight == 0
                        && now.saturating_duration_since(i.last_used) >= self.config.idle_timeout
                })
                .map(|(i, _)| i)
                .collect();
            // 至少保留 min 个。
            let can_remove = st.instances.len() - min;
            removable.truncate(can_remove);
            let mut handles = Vec::new();
            // 从后往前删，保证下标稳定。
            removable.sort_unstable_by(|a, b| b.cmp(a));
            for idx in removable {
                let inst = st.instances.remove(idx);
                handles.push(inst.handle);
            }
            handles
        };
        for h in &to_stop {
            let _ = self.supervisor.stop_instance(*h).await;
        }
        to_stop.len()
    }

    /// 后台缩容任务：定期检查空闲实例。
    pub fn spawn_scaler(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let rt = self.clone();
        tokio::spawn(async move {
            let period = (rt.config.idle_timeout / 4).max(Duration::from_millis(50));
            loop {
                tokio::time::sleep(period).await;
                rt.scale_down_idle(Instant::now()).await;
            }
        })
    }
}

/// 网关错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayError {
    /// 无可用 Revision（无流量计划或全部 Failed）。
    NoRevision,
    /// 排队超时 / 队列满 / 实例启动失败过载。
    Overloaded(String),
    /// 上游转发失败。
    Upstream(String),
}

/// 一个应用的网关：按 `traffic` 权重路由到各 `Revision` 的实例池。
pub struct Gateway {
    app_id: String,
    runtimes: StdMutex<BTreeMap<RevisionName, Arc<ServiceRuntime>>>,
    revision_set: StdMutex<AppRevisionSet>,
    canary: StdMutex<CanaryMonitor>,
    client: reqwest::Client,
    counter: AtomicU64,
}

impl Gateway {
    pub fn new(app_id: impl Into<String>, canary_policy: CanaryPolicy) -> Arc<Self> {
        Arc::new(Self {
            app_id: app_id.into(),
            runtimes: StdMutex::new(BTreeMap::new()),
            revision_set: StdMutex::new(AppRevisionSet::new()),
            canary: StdMutex::new(CanaryMonitor::new(canary_policy)),
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("构建网关 reqwest client"),
            counter: AtomicU64::new(0),
        })
    }

    pub fn app_id(&self) -> &str {
        &self.app_id
    }

    /// 注册一个 revision（状态从 Building 开始由调用方推进）。
    pub fn register_revision(&self, rev: crate::revision::Revision, runtime: Arc<ServiceRuntime>) {
        self.runtimes
            .lock()
            .unwrap()
            .insert(rev.name.clone(), runtime);
        self.revision_set.lock().unwrap().insert(rev);
    }

    /// 标记 revision 就绪（Pending → Ready），并按 traffic 声明重建计划。
    pub fn mark_ready(
        &self,
        name: &RevisionName,
        targets: &[crate::compose::TrafficTarget],
    ) -> Result<()> {
        let mut set = self.revision_set.lock().unwrap();
        set.apply_transition(name, crate::revision::RevisionState::Ready)?;
        set.rebuild_plan(targets)?;
        Ok(())
    }

    /// 标记 revision 失败；旧版本流量不变。
    pub fn mark_failed(&self, name: &RevisionName, reason: &str) -> Result<()> {
        let mut set = self.revision_set.lock().unwrap();
        set.apply_transition(
            name,
            crate::revision::RevisionState::Failed {
                reason: reason.to_string(),
            },
        )
    }

    /// 当前流量计划快照。
    pub fn current_plan(&self) -> Option<TrafficPlan> {
        self.revision_set.lock().unwrap().plan().cloned()
    }

    /// 当前稳定 revision。
    pub fn stable(&self) -> Option<RevisionName> {
        self.revision_set.lock().unwrap().stable().cloned()
    }

    /// 手动把 100% 流量切到指定 revision（`aisle app rollback` 也走这里）。
    ///
    /// 目标必须处于 `Ready` 状态；否则拒绝，不扰动当前流量。
    pub fn rollback_to(&self, target: &RevisionName) -> Result<()> {
        self.switch_traffic(target)
    }

    /// 手动把 100% 流量切到 `target`。
    pub fn switch_traffic(&self, target: &RevisionName) -> Result<()> {
        let mut set = self.revision_set.lock().unwrap();
        let rev = set
            .get(target)
            .ok_or_else(|| Error::Revision(format!("未知 Revision `{target}`")))?;
        if !rev.state.is_ready() {
            return Err(Error::Revision(format!(
                "Revision `{target}` 不是 Ready 状态，无法切流"
            )));
        }
        set.set_plan_all(target.clone());
        Ok(())
    }

    /// 选择一个能接客的 revision 并获取租约。
    pub async fn acquire_for_request(
        self: &Arc<Self>,
        tag: Option<&str>,
    ) -> std::result::Result<(RevisionName, Lease), GatewayError> {
        let plan = {
            let set = self.revision_set.lock().unwrap();
            set.plan().cloned()
        };
        let plan = plan.unwrap_or(TrafficPlan { weights: Vec::new() });
        let chosen = if let Some(tag) = tag {
            plan.weights
                .iter()
                .find(|w| w.tag.as_deref() == Some(tag))
                .map(|w| w.revision.clone())
                .ok_or(GatewayError::NoRevision)?
        } else if plan.weights.is_empty() {
            // 无显式计划时全量走最新 Ready。
            let set = self.revision_set.lock().unwrap();
            set.latest_ready()
                .map(|r| r.name.clone())
                .ok_or(GatewayError::NoRevision)?
        } else {
            let seq = self.counter.fetch_add(1, Ordering::Relaxed);
            let mut key = Vec::new();
            key.extend_from_slice(&seq.to_le_bytes());
            key.extend_from_slice(self.app_id.as_bytes());
            pick_by_weight(&plan, &key)
                .map(|w| w.revision.clone())
                .ok_or(GatewayError::NoRevision)?
        };
        let runtime = self
            .runtimes
            .lock()
            .unwrap()
            .get(&chosen)
            .cloned()
            .ok_or(GatewayError::NoRevision)?;
        match runtime.acquire().await {
            Ok(lease) => Ok((chosen, lease)),
            Err(e) => Err(GatewayError::Overloaded(e.to_string())),
        }
    }

    /// 记录一次转发结果；若金丝雀判定异常则自动回切到旧稳定 revision。
    ///
    /// 返回是否发生了自动回切。
    pub fn observe(
        &self,
        revision: &RevisionName,
        is_5xx: bool,
        is_timeout: bool,
    ) -> Result<bool> {
        let now = Instant::now();
        {
            let mut mon = self.canary.lock().unwrap();
            mon.record(revision, now, is_5xx, is_timeout);
            if let CanaryVerdict::Unhealthy { reason } = mon.evaluate(revision) {
                let mut set = self.revision_set.lock().unwrap();
                // 只对灰度中的新版本自动回切；全量版本异常也回切到旧稳定。
                if let Some(stable) = set.stable().cloned() {
                    if &stable != revision {
                        set.rollback_traffic(revision, Some(&stable), &reason)?;
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    }

    /// 实际转发请求到选定 revision 的实例。
    pub async fn forward(
        self: &Arc<Self>,
        method: Method,
        path_and_query: &str,
        headers: HeaderMap,
        body: axum::body::Bytes,
        tag: Option<&str>,
    ) -> std::result::Result<axum::http::Response<Body>, GatewayError> {
        let (revision, lease) = self.acquire_for_request(tag).await?;
        let port = lease.port();
        let url = format!("http://127.0.0.1:{port}{path_and_query}");
        let runtime_cfg = self
            .runtimes
            .lock()
            .unwrap()
            .get(&revision)
            .map(|r| r.config().request_timeout)
            .unwrap_or(Duration::from_secs(30));
        let mut req = self.client.request(method.clone(), &url).timeout(runtime_cfg);
        for (name, value) in headers.iter() {
            let lower = name.as_str();
            if lower == "host"
                || lower == "connection"
                || lower == "content-length"
                || lower == "transfer-encoding"
                || lower == "keep-alive"
                || lower == "proxy-connection"
                || lower == "upgrade"
            {
                continue;
            }
            req = req.header(name, value);
        }
        if !body.is_empty() {
            req = req.body(body.to_vec());
        }
        let result = req.send().await;
        lease.release().await;
        match result {
            Ok(resp) => {
                let status = resp.status();
                let resp_headers = resp.headers().clone();
                let bytes = resp.bytes().await.unwrap_or_default();
                let _ = self.observe(&revision, status.is_server_error(), false);
                let mut builder = axum::http::Response::builder().status(status);
                for (name, value) in resp_headers.iter() {
                    if name.as_str() == "transfer-encoding" || name.as_str() == "connection" {
                        continue;
                    }
                    builder = builder.header(name, value);
                }
                builder
                    .body(Body::from(bytes))
                    .map_err(|e| GatewayError::Upstream(e.to_string()))
            }
            Err(e) => {
                let is_timeout = e.is_timeout();
                let _ = self.observe(&revision, false, is_timeout);
                if is_timeout {
                    Err(GatewayError::Upstream("上游请求超时".into()))
                } else {
                    Err(GatewayError::Upstream(format!("转发失败: {e}")))
                }
            }
        }
    }
}

/// 把网关挂到 axum Router（入口 HTTP 反向代理）。
pub fn gateway_router(gateway: Arc<Gateway>) -> Router {
    Router::new().fallback(handle_gateway).with_state(gateway)
}

async fn handle_gateway(
    State(gateway): State<Arc<Gateway>>,
    req: axum::extract::Request,
) -> Response {
    let (parts, body) = req.into_parts();
    let bytes = match axum::body::to_bytes(body, 16 * 1024 * 1024).await {
        Ok(b) => b,
        Err(e) => {
            return Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Body::from(format!("读取请求体失败: {e}")))
                .unwrap();
        }
    };
    // 固定测试入口：`/__tag/<tag>/...` 路由到带该 tag 的 revision，并剥离前缀。
    let (tag, path_and_query) = split_tag_route(&parts.uri);
    match gateway
        .forward(
            parts.method,
            &path_and_query,
            parts.headers,
            bytes,
            tag.as_deref(),
        )
        .await
    {
        Ok(resp) => resp,
        Err(GatewayError::Overloaded(msg)) => Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header("retry-after", "1")
            .body(Body::from(format!("服务繁忙: {msg}")))
            .unwrap(),
        Err(GatewayError::NoRevision) => Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .body(Body::from("没有可接客的 Revision"))
            .unwrap(),
        Err(GatewayError::Upstream(msg)) => Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .body(Body::from(format!("上游错误: {msg}")))
            .unwrap(),
    }
}

fn split_tag_route(uri: &Uri) -> (Option<String>, String) {
    let path = uri.path();
    if let Some(rest) = path.strip_prefix("/__tag/") {
        if let Some((tag, tail)) = rest.split_once('/') {
            let mut pq = format!("/{tail}");
            if let Some(q) = uri.query() {
                pq.push('?');
                pq.push_str(q);
            }
            return (Some(tag.to_string()), pq);
        }
    }
    let mut pq = path.to_string();
    if let Some(q) = uri.query() {
        pq.push('?');
        pq.push_str(q);
    }
    (None, pq)
}

/// 启动一个监听地址上的 HTTP 网关，返回本地地址。
pub async fn serve_gateway(
    gateway: Arc<Gateway>,
    bind: SocketAddr,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(bind).await?;
    let addr = listener.local_addr()?;
    let app = gateway_router(gateway);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((addr, handle))
}
