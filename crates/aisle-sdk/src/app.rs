//! 应用上下文：与 `aisled` 建立本机 gRPC 通道、注册实例身份、维护能力令牌缓存。
//!
//! 连接优先级（`sdk.md` §2.1）：
//! 1. `AISLE_RUNTIME_FD`：由 `aisled` 预创建并已 `connect()` 的私有 Unix socket fd。
//!    SDK 通过 `OwnedFd::from_raw_fd` **接管 fd 所有权**（`AppContext` 存活期间持有，
//!    析构时关闭），不复制、不泄漏，也不再以同身份新建第二条连接。
//! 2. 开发者手工运行时的回退：连接本机登录用户授权的管理 socket（默认
//!    `/run/aisle/aisled.sock`，可用 `AISLE_RUNTIME_SOCKET` 或 `XDG_RUNTIME_DIR` 覆盖）。

use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::oneshot;
use tonic::transport::Channel;

use crate::error::{Result, SdkError};
use crate::proto::aisle::runtime::v1::runtime_service_client::RuntimeServiceClient;
use crate::proto::aisle::runtime::v1::{
    ChannelEndpoint, OpenChannelRequest, RegisterInstanceRequest, RenewTokenRequest,
};
use crate::transport::{
    DuplexStream, StreamDialer, UnixSocketDialer, channel_from_stream, connect_stream_channel,
};

/// 环境变量：`aisled` supervisor 传给被拉起实例的已连接私有 socket fd。
pub const RUNTIME_FD_ENV: &str = "AISLE_RUNTIME_FD";
/// 环境变量：由 `aisled` 拉起时注入的实例标识。
pub const INSTANCE_ID_ENV: &str = "AISLE_INSTANCE_ID";
/// 环境变量：手工调试时覆盖本机管理 socket 路径。
pub const RUNTIME_SOCKET_ENV: &str = "AISLE_RUNTIME_SOCKET";
/// 环境变量：宿主（aisled）注入的 app_id；`AppContext::connect` 读入注册声明。
pub const APP_ID_ENV: &str = "AISLE_APP_ID";
/// 环境变量：宿主（aisled）注入的 service 名；`AppContext::connect` 读入注册声明。
pub const SERVICE_NAME_ENV: &str = "AISLE_SERVICE_NAME";
/// 环境变量：app 声明的能力串列表（`,` 分隔，如 `net:l3,kv:demo`）；`AppContext::connect`
/// 读入注册声明的 `requested_capabilities`（仍由本机主人审批）。
pub const REQUESTED_CAPS_ENV: &str = "AISLE_REQUESTED_CAPABILITIES";
/// 默认本机管理 socket（Linux）。
pub const DEFAULT_MANAGEMENT_SOCKET: &str = "/run/aisle/aisled.sock";

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 本机运行时通道的来源。
#[derive(Debug, Clone)]
pub enum RuntimeTransport {
    /// 预连接 Unix socket fd，由 SDK 独占所有权（`AISLE_RUNTIME_FD`）。
    ConnectedFd(RawFd),
    /// 本机管理/代理 socket 路径。
    Socket(PathBuf),
}

/// 纯函数版本的运行时通道判定（便于测试注入，不依赖进程级环境变量）。
///
/// `runtime_fd` 对应 `AISLE_RUNTIME_FD`，`socket_path` 对应 `AISLE_RUNTIME_SOCKET`。
/// 优先级：非空合法 fd > 非空 socket 路径 > 管理 socket 默认路径。
pub fn resolve_runtime_transport(
    runtime_fd: Option<&str>,
    socket_path: Option<&str>,
    xdg_runtime_dir: Option<&str>,
) -> Result<RuntimeTransport> {
    if let Some(raw) = runtime_fd {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let fd: RawFd = trimmed.parse().map_err(|_| {
                SdkError::NotConnected(format!(
                    "{RUNTIME_FD_ENV} is not a file descriptor: {trimmed}"
                ))
            })?;
            if fd < 0 {
                return Err(SdkError::NotConnected(format!(
                    "{RUNTIME_FD_ENV} must be non-negative, got {fd}"
                )));
            }
            return Ok(RuntimeTransport::ConnectedFd(fd));
        }
    }
    if let Some(p) = socket_path {
        if !p.is_empty() {
            return Ok(RuntimeTransport::Socket(PathBuf::from(p)));
        }
    }
    if let Some(dir) = xdg_runtime_dir {
        let candidate = PathBuf::from(dir).join("aisle/aisled.sock");
        if candidate.exists() {
            return Ok(RuntimeTransport::Socket(candidate));
        }
    }
    Ok(RuntimeTransport::Socket(PathBuf::from(
        DEFAULT_MANAGEMENT_SOCKET,
    )))
}

/// 按 PRD 规则发现本机运行时通道：优先 `AISLE_RUNTIME_FD`，否则回退用户管理 socket。
pub fn discover_runtime_transport() -> Result<RuntimeTransport> {
    let fd = std::env::var(RUNTIME_FD_ENV).ok();
    let sock = std::env::var(RUNTIME_SOCKET_ENV).ok();
    let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
    resolve_runtime_transport(fd.as_deref(), sock.as_deref(), xdg.as_deref())
}

/// 应用实例当前的短时能力令牌缓存。
#[derive(Debug, Clone)]
pub struct CachedToken {
    pub token: String,
    pub expires_at_unix_secs: i64,
    pub renew_after_unix_secs: i64,
}

impl CachedToken {
    /// 是否已经过期。
    pub fn is_expired(&self) -> bool {
        now_unix_secs() >= self.expires_at_unix_secs
    }

    /// 是否到了应续签的时刻。
    pub fn needs_renewal(&self) -> bool {
        now_unix_secs() >= self.renew_after_unix_secs
    }

    fn authorization(&self) -> String {
        if self.token.is_empty() {
            String::new()
        } else {
            format!("Bearer {}", self.token)
        }
    }
}

/// 注册实例时的申请信息。
#[derive(Debug, Clone, Default)]
pub struct InstanceDeclaration {
    pub app_id: String,
    pub service_name: String,
    pub requested_capabilities: Vec<String>,
    pub placements: Vec<String>,
}

/// 从环境变量构造注册声明（供 `AppContext::connect` 使用）。
///
/// 只读三个 `AISLE_*` 变量；未设置/空/全是空白时字段保持空值。
pub fn declaration_from_env() -> InstanceDeclaration {
    let env_trim = |key: &str| -> String {
        std::env::var(key)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_default()
    };
    let requested_capabilities: Vec<String> = std::env::var(REQUESTED_CAPS_ENV)
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();
    InstanceDeclaration {
        app_id: env_trim(APP_ID_ENV),
        service_name: env_trim(SERVICE_NAME_ENV),
        requested_capabilities,
        placements: Vec::new(),
    }
}

/// 应用上下文：身份、令牌与各类后端客户端入口。
///
/// 持有标准 tonic 本机运行时通道与令牌缓存；`db`/`kv`/`queue`/`svc`/`events`/`sys`
/// 客户端在对应模块按需构造。`Drop` 时自动取消后台续签并关闭运行时通道（含接管的
/// `AISLE_RUNTIME_FD`）。
pub struct AppContext {
    instance_id: String,
    endpoint_id: String,
    instance_public_key: Vec<u8>,
    service_address: String,
    token: Arc<RwLock<CachedToken>>,
    authorization: Arc<RwLock<String>>,
    renew_cancel: Mutex<Option<oneshot::Sender<()>>>,
    renew_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    runtime: RuntimeServiceClient<Channel>,
    dialer: Arc<dyn StreamDialer>,
}

impl std::fmt::Debug for AppContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppContext")
            .field("instance_id", &self.instance_id)
            .field("endpoint_id", &self.endpoint_id)
            .field("service_address", &self.service_address)
            .finish_non_exhaustive()
    }
}

impl AppContext {
    /// 通过 `AISLE_RUNTIME_FD` 或本机用户管理 socket 连接 `aisled` 并注册实例。
    ///
    /// 注册声明从环境变量读取（宿主 `aisled` 拉起实例时注入）：
    /// - `AISLE_APP_ID` → `app_id`（让 `approved_tun_apps` / `preapproved_capabilities`
    ///   能按 app 匹配）；
    /// - `AISLE_SERVICE_NAME` → `service_name`；
    /// - `AISLE_REQUESTED_CAPABILITIES`（`,` 分隔）→ `requested_capabilities`。
    /// 未设置的字段留空（核心回退为现有行为：`app_id` 回退 `service_name` / `instance_id`，
    /// `requested_capabilities` 为空 → 只有实例自身基础权限）。
    pub async fn connect() -> Result<Self> {
        let transport = discover_runtime_transport()?;
        let instance_id_hint = std::env::var(INSTANCE_ID_ENV).unwrap_or_default();
        Self::connect_with(transport, &instance_id_hint, declaration_from_env()).await
    }

    /// 以显式通道 + 申请信息完成注册（供 `aisled` 启动流程与测试使用）。
    pub async fn connect_with(
        transport: RuntimeTransport,
        instance_id: &str,
        declaration: InstanceDeclaration,
    ) -> Result<Self> {
        let (stream, dialer_default): (Box<dyn DuplexStream>, Option<PathBuf>) = match &transport {
            RuntimeTransport::ConnectedFd(fd) => {
                #[cfg(unix)]
                {
                    (adopt_connected_fd(*fd)?, None)
                }
                #[cfg(not(unix))]
                {
                    let _ = fd;
                    return Err(SdkError::NotConnected(
                        "AISLE_RUNTIME_FD is only supported on unix platforms".to_string(),
                    ));
                }
            }
            RuntimeTransport::Socket(path) => {
                #[cfg(unix)]
                {
                    let stream = tokio::net::UnixStream::connect(path)
                        .await
                        .map_err(|e| SdkError::NotConnected(format!("{}: {e}", path.display())))?;
                    (
                        Box::new(stream) as Box<dyn DuplexStream>,
                        Some(path.clone()),
                    )
                }
                #[cfg(not(unix))]
                {
                    return Err(SdkError::NotConnected(format!(
                        "local socket {} unsupported on this platform",
                        path.display()
                    )));
                }
            }
        };
        let channel = channel_from_stream(stream, Some(Duration::from_secs(10))).await?;
        let mut client = RuntimeServiceClient::new(channel);
        let register = RegisterInstanceRequest {
            instance_id: instance_id.to_string(),
            service_name: declaration.service_name.clone(),
            app_id: declaration.app_id.clone(),
            requested_capabilities: declaration.requested_capabilities.clone(),
            placements: declaration.placements.clone(),
        };
        let resp = client
            .register_instance(register)
            .await
            .map_err(SdkError::from)?
            .into_inner();
        let resolved_instance_id = if resp.instance_id.is_empty() {
            instance_id.to_string()
        } else {
            resp.instance_id.clone()
        };
        if resolved_instance_id.is_empty() {
            return Err(SdkError::NotConnected(
                "aisled returned no instance_id and AISLE_INSTANCE_ID is empty".to_string(),
            ));
        }
        let cached = CachedToken {
            token: resp.capability_token,
            expires_at_unix_secs: resp.expires_at_unix_secs,
            renew_after_unix_secs: resp.renew_after_unix_secs,
        };
        let authorization = Arc::new(RwLock::new(cached.authorization()));
        let ctx = AppContext {
            instance_id: resolved_instance_id,
            endpoint_id: resp.endpoint_id,
            instance_public_key: resp.instance_public_key,
            service_address: resp.service_address,
            token: Arc::new(RwLock::new(cached)),
            authorization,
            renew_cancel: Mutex::new(None),
            renew_task: Mutex::new(None),
            runtime: client,
            dialer: Arc::new(UnixSocketDialer::new(
                dialer_default.map(|p| p.to_string_lossy().to_string()),
            )),
        };
        ctx.start_auto_renew();
        Ok(ctx)
    }

    /// 实例标识。
    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// 节点 `EndpointId`。
    pub fn endpoint_id(&self) -> &str {
        &self.endpoint_id
    }

    /// 应用实例公钥（Ed25519，由 `aisled` 注入实例上下文）。
    pub fn instance_public_key(&self) -> &[u8] {
        &self.instance_public_key
    }

    /// 本机 `aisled` 返回的服务地址（若可用）。
    pub fn service_address(&self) -> &str {
        &self.service_address
    }

    /// 当前有效的 `authorization` metadata 值：`Bearer <token>`。
    pub fn authorization_header(&self) -> Result<String> {
        let header = self
            .authorization
            .read()
            .map_err(|_| SdkError::Unauthenticated("authorization cache poisoned".into()))?
            .clone();
        if header.is_empty() {
            return Err(SdkError::Unauthenticated(
                "aisled issued no capability token".to_string(),
            ));
        }
        Ok(header)
    }

    /// 当前 `authorization` metadata 值（供 [`crate::svc::SvcChannel`] 同步注入）。
    pub fn token_cell(&self) -> Arc<RwLock<String>> {
        self.authorization.clone()
    }

    /// 当前能力令牌快照。
    pub fn capability_token(&self) -> CachedToken {
        self.token.read().expect("token lock").clone()
    }

    /// 手动触发一次续签（沿用旧令牌向 `aisled` 请求新令牌）。
    pub async fn renew_token(&self) -> Result<()> {
        let current = self.capability_token();
        let resp = self
            .runtime
            .clone()
            .renew_token(RenewTokenRequest {
                instance_id: self.instance_id.clone(),
                capability_token: current.token,
            })
            .await
            .map_err(SdkError::from)?
            .into_inner();
        self.store_token(CachedToken {
            token: resp.capability_token,
            expires_at_unix_secs: resp.expires_at_unix_secs,
            renew_after_unix_secs: resp.renew_after_unix_secs,
        });
        Ok(())
    }

    fn store_token(&self, cached: CachedToken) {
        if let Ok(mut guard) = self.authorization.write() {
            *guard = cached.authorization();
        }
        if let Ok(mut guard) = self.token.write() {
            *guard = cached;
        }
    }

    fn start_auto_renew(&self) {
        let (tx, mut rx) = oneshot::channel::<()>();
        let token = self.token.clone();
        let authorization = self.authorization.clone();
        let runtime = self.runtime.clone();
        let instance_id = self.instance_id.clone();
        let task = tokio::spawn(async move {
            loop {
                let (delay, current_token) = {
                    let guard = token.read().expect("token lock");
                    let now = now_unix_secs();
                    let renew_at = guard.renew_after_unix_secs.max(1);
                    let seconds = (renew_at - now).max(1) as u64;
                    // 提前 1 秒续签，不在过期边界上继续使用旧令牌。
                    (
                        Duration::from_secs(seconds.saturating_sub(1).max(1)),
                        guard.token.clone(),
                    )
                };
                tokio::select! {
                    _ = &mut rx => break,
                    _ = tokio::time::sleep(delay) => {}
                }
                let mut client = runtime.clone();
                let req = RenewTokenRequest {
                    instance_id: instance_id.clone(),
                    capability_token: current_token,
                };
                match client.renew_token(req).await {
                    Ok(resp) => {
                        let inner = resp.into_inner();
                        let cached = CachedToken {
                            token: inner.capability_token,
                            expires_at_unix_secs: inner.expires_at_unix_secs,
                            renew_after_unix_secs: inner.renew_after_unix_secs,
                        };
                        if let Ok(mut guard) = authorization.write() {
                            *guard = cached.authorization();
                        }
                        if let Ok(mut guard) = token.write() {
                            *guard = cached;
                        }
                    }
                    Err(_) => {
                        // 续签失败：保留旧令牌，短暂退避后重试。
                        tokio::select! {
                            _ = &mut rx => break,
                            _ = tokio::time::sleep(Duration::from_secs(2)) => {}
                        }
                    }
                }
            }
        });
        *self.renew_cancel.lock().expect("cancel lock") = Some(tx);
        *self.renew_task.lock().expect("task lock") = Some(task);
    }

    /// 取消自动续签并等待后台任务结束（幂等，可在任意时刻调用）。
    ///
    /// 返回 `true` 表示确实取消了一个正在运行或待结束的续签任务。
    pub async fn cancel_auto_renew(&self) -> bool {
        let sender = self.renew_cancel.lock().expect("cancel lock").take();
        let task = self.renew_task.lock().expect("task lock").take();
        let had = sender.is_some() || task.is_some();
        if let Some(tx) = sender {
            let _ = tx.send(());
        }
        if let Some(handle) = task {
            let _ = handle.await;
        }
        had
    }

    /// 自动续签任务是否仍在运行。
    pub fn auto_renew_running(&self) -> bool {
        self.renew_task
            .lock()
            .expect("task lock")
            .as_ref()
            .map(|h| !h.is_finished())
            .unwrap_or(false)
    }

    /// 替换拨号器（由 `aisled` 运行时替换为 iroh 流拨号实现）。
    pub fn set_dialer(&mut self, dialer: Arc<dyn StreamDialer>) {
        self.dialer = dialer;
    }

    /// 当前拨号器。
    pub fn dialer(&self) -> Arc<dyn StreamDialer> {
        self.dialer.clone()
    }

    /// 查询逻辑服务的健康副本列表（`svc.md` 租约目录）。
    pub async fn service_endpoints(&self, service_name: &str) -> Result<Vec<ChannelEndpoint>> {
        let mut client = self.runtime.clone();
        let resp = client
            .open_channel(OpenChannelRequest {
                service_name: service_name.to_string(),
                protocol: "grpc".to_string(),
            })
            .await
            .map_err(SdkError::from)?
            .into_inner();
        Ok(resp.endpoints)
    }

    /// 构造本逻辑服务的 tonic 服务端构建器（对应 sdk.md 的 `ctx.svc()` 入口）。
    pub fn svc(&self) -> crate::server::SvcServerBuilder {
        self.svc_server()
    }

    /// 构造本逻辑服务的 tonic 服务端构建器（挂载 tonic-health、ACL 与字节流桥）。
    pub fn svc_server(&self) -> crate::server::SvcServerBuilder {
        crate::server::SvcServerBuilder::new()
    }

    /// 为一个逻辑服务构造已接入流桥、p2c 负载均衡与令牌注入的标准 tonic 通道。
    pub async fn svc_channel(&self, service_name: &str) -> Result<crate::svc::SvcChannel> {
        crate::svc::SvcChannel::connect(self, service_name).await
    }

    /// 连接指定数据库的一致性客户端（默认强一致读）。
    pub async fn db(&self, database: &str) -> Result<crate::db::DbClient> {
        crate::db::DbClient::connect(self, database).await
    }

    /// 打开带命名空间前缀的 KV 客户端（底层标准 redis 1.8 复用连接）。
    pub async fn kv(&self, namespace: &str) -> Result<crate::kv::Kv> {
        crate::kv::Kv::connect(self, namespace).await
    }

    /// 打开队列句柄；阻塞消费会另建独立连接。
    pub async fn queue(&self, name: &str) -> Result<crate::queue::Queue> {
        crate::queue::Queue::connect(self, name).await
    }

    /// 连接基础节点能力客户端（受限能力，需要对应 Biscuit 权限）。
    pub async fn sys(&self) -> Result<crate::sys::SysClient> {
        crate::sys::SysClient::connect(self).await
    }

    /// 连接通用 L3 虚拟网络客户端（需要本机主人显式批准的 `net:l3` 权限）。
    pub async fn net(&self) -> Result<crate::net::NetClient> {
        crate::net::NetClient::connect(self).await
    }

    /// 为一个已解析副本地址构造单点流通道（内部用）。
    pub(crate) fn single_endpoint_channel(&self, address: &str) -> Channel {
        connect_stream_channel(self.dialer.clone(), address)
    }
}

impl Drop for AppContext {
    fn drop(&mut self) {
        if let Some(tx) = self.renew_cancel.lock().expect("cancel lock").take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.renew_task.lock().expect("task lock").take() {
            handle.abort();
        }
        // 运行时 tonic Channel 随 self 一起释放；接管的 fd 已由 UnixStream 持有并关闭。
    }
}

#[cfg(unix)]
fn adopt_connected_fd(fd: RawFd) -> Result<Box<dyn DuplexStream>> {
    use std::os::fd::AsRawFd;

    // 安全检查：必须是流式 socket，避免把普通文件误当运行时通道。
    let mut sock_type: libc::c_int = 0;
    let mut optlen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut sock_type as *mut libc::c_int).cast(),
            &mut optlen,
        )
    };
    if rc != 0 || sock_type != libc::SOCK_STREAM {
        return Err(SdkError::NotConnected(
            "AISLE_RUNTIME_FD does not refer to a stream socket".to_string(),
        ));
    }
    // 接管所有权：从此由 OwnedFd 负责 close，调用方不得再关闭或复用该 fd。
    // SAFETY: fd 来自环境变量，PRD 约定由 supervisor 已连接并专供本进程。
    let stream = unsafe {
        let mut flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 {
            return Err(SdkError::Transport(format!(
                "fcntl(F_GETFL) on runtime fd failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        flags |= libc::O_NONBLOCK;
        if libc::fcntl(fd, libc::F_SETFL, flags) < 0 {
            return Err(SdkError::Transport(format!(
                "fcntl(F_SETFL) on runtime fd failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        // 用 from_raw_fd 构造标准库流，立即转交 tokio，确保所有权唯一。
        let owned = OwnedFd::from_raw_fd(fd);
        let std_stream = std::os::unix::net::UnixStream::from(owned);
        let fd_check = std_stream.as_raw_fd();
        debug_assert_eq!(fd_check, fd);
        tokio::net::UnixStream::from_std(std_stream)
            .map_err(|e| SdkError::Transport(format!("adopt runtime fd {fd}: {e}")))?
    };
    Ok(Box::new(stream) as Box<dyn DuplexStream>)
}

/// 测试辅助：把已存在的 Unix socket fd 复制成一份独立所有权（不关闭原 fd）。
///
/// 生产代码不应使用；`AppContext::connect` 直接独占环境变量给出的 fd。
#[cfg(unix)]
pub fn dup_fd(fd: RawFd) -> RawFd {
    unsafe { libc::dup(fd) }
}
