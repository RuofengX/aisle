//! 带 `SpawnSession`（`AISLE_RUNTIME_FD`）与 Linux Landlock 沙箱的 `InstanceLauncher`。
//!
//! - 子进程环境 `env_clear` 后只放最小安全变量与显式 `spec.env`（剔除平台宿主内部敏感前缀，
//!   且绝不允许覆盖真实的 `AISLE_RUNTIME_FD` / `AISLE_INSTANCE_ID` / `PORT`）；
//! - 在 `pre_exec` 中执行 `apply_fs_sandbox`（`allow_degraded=false` fail-closed）：
//!   只读系统库与程序所在目录，读写仅限 workdir、实例私有 data 目录与私有 tmp 目录；
//!   `allow_tcp_bind_ports` 只放行本实例的 `spec.port`（其余端口仍禁止 bind），
//!   `allow_tcp_ports` 放行显式出网 connect 端口；父 `aisled` 进程不受任何影响；
//! - 宿主持有的 socketpair 父端用于承载该实例专属的 `RuntimeService` tonic server；
//! - 启动前探测 `/_/health` 与 `/_/ready` 均返回 200 才算成功，提前退出或超时返回带 stderr 尾部的错误；
//! - 停止时按进程组 SIGTERM → grace 超时 SIGKILL → `wait` 回收，并关闭 RuntimeService 任务。

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::Path;use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use aisle_proto::runtime::v1::runtime_service_server::RuntimeServiceServer;
use aisle_publish::launcher::{InstanceLauncher, InstanceLaunchSpec, LaunchedInstance};
use aisle_publish::sandbox::is_platform_host_secret_env;
use aisle_publish::{Error, Result};
use tokio::io::AsyncBufReadExt;
use tokio::process::{Child, Command};
use tokio::sync::{Mutex, watch};
use tokio_stream::StreamExt;

use crate::ipc::SpawnSession;
use crate::runtime_service::{INSTANCE_LEASE_SECS, RuntimeServiceImpl};
use crate::sandbox::{SandboxConfig, SandboxProfile, apply_fs_sandbox};
use crate::state::{InstanceRecord, SharedState, ensure_private_dir, now_unix};

struct ChildEntry {
    child: Mutex<Child>,
    pid: u32,
    stderr_tail: Arc<StdMutex<VecDeque<String>>>,
    stderr_task: StdMutex<Option<tokio::task::JoinHandle<()>>>,
    runtime_stop: watch::Sender<bool>,
    runtime_task: StdMutex<Option<tokio::task::JoinHandle<()>>>,
}

async fn shutdown_signal(mut rx: watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

fn kill_group(pid: u32, sig: i32) {
    if pid > 0 {
        // SAFETY: 负 pid 只发给子进程独占进程组（process_group(0)）。
        unsafe {
            libc::kill(-(pid as i32), sig);
        }
    }
}

fn stderr_tail_text(entry: &ChildEntry) -> String {
    let buf = entry.stderr_tail.lock().unwrap_or_else(|e| e.into_inner());
    if buf.is_empty() {
        return "<无 stderr 输出>".to_string();
    }
    buf.iter().cloned().collect::<Vec<_>>().join("\n")
}

async fn stop_entry(entry: &ChildEntry, grace: Duration) {
    {
        let mut child = entry.child.lock().await;
        if !matches!(child.try_wait(), Ok(Some(_))) {
            kill_group(entry.pid, libc::SIGTERM);
            let exited = if grace.is_zero() {
                false
            } else {
                matches!(tokio::time::timeout(grace, child.wait()).await, Ok(Ok(_)))
            };
            if !exited {
                kill_group(entry.pid, libc::SIGKILL);
                let _ = child.start_kill();
                let _ = child.wait().await;
            }
        } else {
            let _ = child.wait().await;
        }
    }
    let _ = entry.runtime_stop.send(true);
    let rt_handle = entry.runtime_task.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(mut h) = rt_handle {
        if tokio::time::timeout(Duration::from_millis(300), &mut h).await.is_err() {
            h.abort();
            let _ = h.await;
        }
    }
    let err_handle = entry.stderr_task.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(mut h) = err_handle {
        if tokio::time::timeout(Duration::from_millis(200), &mut h).await.is_err() {
            h.abort();
            let _ = h.await;
        }
    }
}

struct PendingKillGuard {
    pid: u32,
    armed: bool,
}

impl Drop for PendingKillGuard {
    fn drop(&mut self) {
        if self.armed {
            kill_group(self.pid, libc::SIGKILL);
        }
    }
}

async fn http_ok(client: &reqwest::Client, port: u16, path: &str) -> bool {
    let url = format!("http://127.0.0.1:{port}{path}");
    match client.get(&url).timeout(Duration::from_millis(500)).send().await {
        Ok(resp) => resp.status() == reqwest::StatusCode::OK,
        Err(_) => false,
    }
}

/// 环境变量名：额外允许绑定（listen）的回环 TCP 端口列表（`,` 分隔）。
///
/// 代理模式（如 `aisle-vpn` 的 SOCKS5 端口 1080）需要在 `PORT` 之外再绑一个
/// 端口；`aisle-publish` 的 `InstanceLaunchSpec` 只有 `port` 字段，因此在
/// `aisle-node` 侧通过环境变量声明、由启动器解析进 Landlock
/// `allow_tcp_bind_ports`（不改动 `aisle-publish`）。
pub const EXTRA_BIND_PORTS_ENV: &str = "AISLE_EXTRA_BIND_PORTS";

/// 解析 `AISLE_EXTRA_BIND_PORTS`（`1080,5353`）。非法项忽略，上限 16 个。
pub fn parse_extra_bind_ports(raw: Option<&str>) -> Vec<u16> {
    let Some(raw) = raw else { return Vec::new() };
    let mut out = Vec::new();
    for part in raw.split(',') {
        let Ok(port) = part.trim().parse::<u16>() else {
            continue;
        };
        if port == 0 {
            continue;
        }
        if !out.contains(&port) {
            out.push(port);
        }
        if out.len() >= 16 {
            break;
        }
    }
    out
}

/// 生产用本机实例启动器：`SpawnSession` fd 传递 + Landlock 文件/端口沙箱 + RuntimeService over fd。
pub struct SupervisedSandboxLauncher {
    state: Arc<SharedState>,
    children: StdMutex<HashMap<String, Arc<ChildEntry>>>,
    client: reqwest::Client,
    startup_timeout: Duration,
}

impl SupervisedSandboxLauncher {
    pub fn new(state: Arc<SharedState>) -> Self {
        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_millis(300))
            .build()
            .expect("构建实例健康探测 reqwest client");
        Self {
            state,
            children: StdMutex::new(HashMap::new()),
            client,
            startup_timeout: Duration::from_secs(20),
        }
    }

    pub fn with_startup_timeout(mut self, timeout: Duration) -> Self {
        self.startup_timeout = timeout;
        self
    }

    /// 当前启动器仍在跟踪（未移除）的实例条目数。
    pub fn managed_count(&self) -> usize {
        self.children.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

impl Drop for SupervisedSandboxLauncher {
    fn drop(&mut self) {
        if let Ok(map) = self.children.get_mut() {
            for entry in map.values() {
                kill_group(entry.pid, libc::SIGKILL);
                if let Ok(mut c) = entry.child.try_lock() {
                    let _ = c.start_kill();
                }
                let _ = entry.runtime_stop.send(true);
            }
        }
    }
}

#[tonic::async_trait]
impl InstanceLauncher for SupervisedSandboxLauncher {
    async fn launch(&self, spec: &InstanceLaunchSpec) -> Result<LaunchedInstance> {
        if spec.port == 0 {
            return Err(Error::Runtime("实例启动端口 PORT 不能为 0".into()));
        }
        if self.is_alive(&spec.instance_id).await {
            return Err(Error::Runtime(format!("实例 `{}` 已在运行", spec.instance_id)));
        }
        // 清理可能残留的已退出记录。
        let stale = {
            self.children
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&spec.instance_id)
        };
        if let Some(stale) = stale {
            stop_entry(&stale, Duration::from_millis(100)).await;
        }

        let program = spec.program.canonicalize().map_err(|e| {
            Error::Runtime(format!("程序路径 {} 不可访问: {e}", spec.program.display()))
        })?;
        if !program.is_file() {
            return Err(Error::Runtime(format!("程序路径 {} 不是普通文件", program.display())));
        }

        let workdir = if spec.workdir.as_os_str().is_empty() {
            program.parent().unwrap_or_else(|| Path::new(".")).to_path_buf()
        } else {
            spec.workdir.clone()
        };
        std::fs::create_dir_all(&workdir).map_err(Error::Io)?;
        ensure_private_dir(&workdir).map_err(Error::Runtime)?;
        let workdir = workdir.canonicalize().map_err(Error::Io)?;

        let base_inst_dir = self.state.state_dir.join("instances").join(crate::ipc::instance_dir_name(&spec.instance_id));
        let data_dir = base_inst_dir.join("data");
        let tmp_dir = base_inst_dir.join("tmp");
        ensure_private_dir(&base_inst_dir).map_err(Error::Runtime)?;
        ensure_private_dir(&data_dir).map_err(Error::Runtime)?;
        ensure_private_dir(&tmp_dir).map_err(Error::Runtime)?;
        let data_dir = data_dir.canonicalize().map_err(Error::Io)?;
        let tmp_dir = tmp_dir.canonicalize().map_err(Error::Io)?;

        let mut session = SpawnSession::prepare(&spec.instance_id)
            .map_err(|e| Error::Runtime(format!("创建 SpawnSession 失败: {e}")))?;

        let mut cmd = Command::new(&program);
        cmd.args(&spec.args);
        cmd.current_dir(&workdir);
        // 环境最小集：不继承宿主 ambient 秘密；HOME/TMPDIR 指向实例私有目录。
        cmd.env_clear();
        if let Ok(path_env) = std::env::var("PATH") {
            cmd.env("PATH", path_env);
        } else {
            cmd.env("PATH", "/usr/bin:/bin");
        }
        if let Ok(lang) = std::env::var("LANG") {
            cmd.env("LANG", lang);
        }
        cmd.env("HOME", &data_dir);
        cmd.env("TMPDIR", &tmp_dir);
        cmd.env("TMP", &tmp_dir);
        cmd.env("TEMP", &tmp_dir);
        // 额外回环绑定端口：由 app 环境声明 `AISLE_EXTRA_BIND_PORTS`（`,` 分隔端口
        // 号），在宿主解析进 Landlock `allow_tcp_bind_ports`；变量本身继续透传给
        // 子进程（供 app 自检/日志使用，不构成安全边界）。
        let extra_bind_ports: Vec<u16> = parse_extra_bind_ports(
            spec.env.get(EXTRA_BIND_PORTS_ENV).map(String::as_str),
        );
        // 向子进程声明本实例的 app_id / service_name（供 `aisle-sdk` 的 `AppContext::connect()`
        // 直接读作 `InstanceDeclaration`，让核心的 `approved_tun_apps` / `preapproved_capabilities`
        // 能按 app / 服务名匹配）。先设默认值，再应用 compose 显式环境变量：显式声明优先。
        cmd.env("AISLE_APP_ID", &spec.app_id);
        cmd.env("AISLE_SERVICE_NAME", &spec.service);
        for (k, v) in &spec.env {
            if k == "PORT" || k == "AISLE_RUNTIME_FD" || k == "AISLE_INSTANCE_ID" || is_platform_host_secret_env(k) {
                continue;
            }
            cmd.env(k, v);
        }
        cmd.env("PORT", spec.port.to_string());
        cmd.env("AISLE_LISTEN_HOST", "127.0.0.1");

        // 由 SpawnSession 写入真实的 AISLE_RUNTIME_FD / AISLE_INSTANCE_ID 与 fd CLOEXEC pre_exec。
        session
            .configure_command(&mut cmd)
            .map_err(|e| Error::Runtime(format!("配置 SpawnSession 失败: {e}")))?;

        let mut sb_cfg = SandboxConfig::new()
            .allow_degraded(false)
            .read_only(
                program
                    .parent()
                    .ok_or_else(|| Error::Runtime("程序缺少父目录".into()))?
                    .to_path_buf(),
            )
            // 实例目录：`data/` 与 `tmp/` 在此之下，且本实例的 `service.sock` 也在
            // 此目录（core 的 `NetService` / `DbService` 等每实例数据面入口），app
            // 必须能打开它。不授予时 `ctx.net()` 会报 Permission denied (EACCES)，
            // `/_/ready` 永远 503。
            .read_write(base_inst_dir.clone())
            .read_write(workdir.clone())
            .read_write(data_dir.clone())
            .read_write(tmp_dir.clone());
        sb_cfg.allow_tcp_ports = spec.sandbox_allow_tcp_ports.clone();
        sb_cfg.allow_tcp_bind_ports = vec![spec.port];
        for port in &extra_bind_ports {
            if !sb_cfg.allow_tcp_bind_ports.contains(port) {
                sb_cfg.allow_tcp_bind_ports.push(*port);
            }
        }
        // `tun` 命名 profile：仅在本机主人显式批准（`approve_tun_profile = true` 且
        // 该 app 在 `approved_tun_apps` 允许列表）时启用；否则保持 Standard
        // fail-closed（未批准时 /dev/net/tun 不可访问）。
        // 批准按 app_id 判定；本机主人若只批准了该 app，则所有该 app 实例
        // （含升级前后）适用同一 profile。
        let tun_approved = self.state.approve_tun_profile
            && self
                .state
                .approved_tun_apps
                .iter()
                .any(|a| a == &spec.app_id || a == &spec.service);
        if tun_approved {
            sb_cfg.profile = SandboxProfile::TunApproved;
        }
        if let Some(mem) = spec.max_memory_bytes {
            sb_cfg.memory_bytes = mem;
        }
        // SAFETY: pre_exec 在 fork 后的子进程执行，仅做内核沙箱设置；失败返回 Err 阻止 exec。
        unsafe {
            cmd.pre_exec(move || {
                apply_fs_sandbox(&sb_cfg).map(|_| ()).map_err(|e| {
                    std::io::Error::other(format!("apply_fs_sandbox failed: {e}"))
                })
            });
        }

        cmd.stdin(Stdio::null());
        // app 的日志主要写 stdout；同时捕获 stdout/stderr 到同一个环形缓冲区，
        // 这样就绪超时的错误能带上真实原因，而不是“<无 stderr 输出>”。
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        cmd.kill_on_drop(true);
        #[cfg(unix)]
        cmd.process_group(0);

        let spawn_result = cmd.spawn();
        session.close_child_end();
        let mut child = spawn_result.map_err(|e| {
            Error::Runtime(format!(
                "启动沙箱实例 {} 的程序 `{}` 失败（含子进程内 Landlock pre_exec）: {e}",
                spec.instance_id,
                program.display()
            ))
        })?;
        let pid = child.id().unwrap_or(0);
        let mut guard = PendingKillGuard { pid, armed: true };

        let stderr = child.stderr.take();
        let stdout = child.stdout.take();
        let stderr_tail: Arc<StdMutex<VecDeque<String>>> = Arc::new(StdMutex::new(VecDeque::new()));
        let stderr_writer = stderr_tail.clone();
        let stderr_task = tokio::spawn(async move {
            // 两个流分别读到环形缓冲区（stdout 与 stderr 各一个任务，避免串行阻塞）。
            async fn drain(
                stream: impl tokio::io::AsyncRead + Unpin + Send + 'static,
                sink: Arc<StdMutex<VecDeque<String>>>,
            ) {
                let mut lines = tokio::io::BufReader::new(stream).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let mut buf = sink.lock().unwrap_or_else(|e| e.into_inner());
                    buf.push_back(line);
                    while buf.len() > 64 {
                        buf.pop_front();
                    }
                }
            }
            let w1 = stderr_writer.clone();
            let w2 = stderr_writer.clone();
            match (stderr, stdout) {
                (Some(e), Some(o)) => {
                    tokio::join!(drain(e, w1), drain(o, w2));
                }
                (Some(e), None) => drain(e, w1).await,
                (None, Some(o)) => drain(o, w1).await,
                (None, None) => {}
            }
        });

        // 在探测健康之前，先在父端 stream 上启动该实例专属的 RuntimeService gRPC server。
        let parent_stream = session
            .into_parent_tokio()
            .map_err(|e| Error::Runtime(format!("转换宿主 runtime stream 失败: {e}")))?;
        let (rt_stop_tx, rt_stop_rx) = watch::channel(false);
        let rt_service = RuntimeServiceImpl::new(self.state.clone(), spec.instance_id.clone());
        let incoming = tokio_stream::once(Ok::<_, std::io::Error>(parent_stream))
            .chain(tokio_stream::pending());
        let rt_task = tokio::spawn(async move {
            if let Err(e) = tonic::transport::Server::builder()
                .add_service(RuntimeServiceServer::new(rt_service))
                .serve_with_incoming_shutdown(incoming, shutdown_signal(rt_stop_rx))
                .await
            {
                tracing::warn!(error = %e, "instance runtime fd gRPC server exited with error");
            }
        });

        let entry = Arc::new(ChildEntry {
            child: Mutex::new(child),
            pid,
            stderr_tail,
            stderr_task: StdMutex::new(Some(stderr_task)),
            runtime_stop: rt_stop_tx,
            runtime_task: StdMutex::new(Some(rt_task)),
        });
        self.children
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(spec.instance_id.clone(), entry.clone());

        let deadline = tokio::time::Instant::now() + self.startup_timeout;
        loop {
            {
                let mut c = entry.child.lock().await;
                match c.try_wait() {
                    Ok(Some(status)) => {
                        let _ = c.wait().await;
                        drop(c);
                        self.children.lock().unwrap_or_else(|e| e.into_inner()).remove(&spec.instance_id);
                        stop_entry(&entry, Duration::from_millis(100)).await;
                        guard.armed = false;
                        return Err(Error::Runtime(format!(
                            "实例 {} 在就绪前提前退出（退出状态 {:?}），stderr 尾部:\n{}",
                            spec.instance_id,
                            status.code(),
                            stderr_tail_text(&entry)
                        )));
                    }
                    Ok(None) => {}
                    Err(e) => {
                        drop(c);
                        self.children.lock().unwrap_or_else(|e| e.into_inner()).remove(&spec.instance_id);
                        stop_entry(&entry, Duration::from_millis(200)).await;
                        guard.armed = false;
                        return Err(Error::Runtime(format!("检查实例 {} 进程状态失败: {e}", spec.instance_id)));
                    }
                }
            }

            if http_ok(&self.client, spec.port, "/_/health").await
                && http_ok(&self.client, spec.port, "/_/ready").await
            {
                guard.armed = false;
                let now = now_unix();
                let mut labels = BTreeMap::new();
                labels.insert("revision".to_string(), spec.revision_name.clone());
                self.state
                    .instances
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(
                        spec.instance_id.clone(),
                        InstanceRecord {
                            instance_id: spec.instance_id.clone(),
                            app_id: spec.app_id.clone(),
                            service_name: spec.service.clone(),
                            revision_name: spec.revision_name.clone(),
                            version: String::new(),
                            labels: Vec::new(),
                            capacity: 1,
                            ready: true,
                            serving: true,
                            health_detail: "healthy".into(),
                            lease_expires_at_unix: now + INSTANCE_LEASE_SECS.max(3600),
                            address: format!("127.0.0.1:{}", spec.port),
                            public_key: [0u8; 32],
                            label_map: labels,
                        },
                    );
                return Ok(LaunchedInstance {
                    instance_id: spec.instance_id.clone(),
                    program: spec.program.clone(),
                    port: spec.port,
                    pid: Some(pid),
                });
            }

            if tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }

        self.children.lock().unwrap_or_else(|e| e.into_inner()).remove(&spec.instance_id);
        stop_entry(&entry, Duration::from_millis(300)).await;
        guard.armed = false;
        Err(Error::Runtime(format!(
            "实例 {} 等待 `/_/health` 与 `/_/ready` 200 超时（{}ms），stderr 尾部:\n{}",
            spec.instance_id,
            self.startup_timeout.as_millis(),
            stderr_tail_text(&entry)
        )))
    }

    async fn stop(&self, instance_id: &str, grace: Duration) -> Result<()> {
        let entry = self
            .children
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(instance_id);
        if let Some(entry) = entry {
            stop_entry(&entry, grace).await;
        }
        self.state
            .instances
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(instance_id);
        if let Some(sock) = self
            .state
            .service_sockets
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(instance_id)
        {
            let _ = std::fs::remove_file(sock);
        }
        Ok(())
    }

    async fn is_alive(&self, instance_id: &str) -> bool {
        let entry = self
            .children
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(instance_id)
            .cloned();
        let Some(entry) = entry else { return false };
        let mut child = entry.child.lock().await;
        matches!(child.try_wait(), Ok(None))
    }
}

#[cfg(test)]
mod extra_bind_port_tests {
    use super::parse_extra_bind_ports;

    #[test]
    fn extra_bind_ports_parses_comma_list_and_rejects_junk() {
        assert_eq!(parse_extra_bind_ports(None), Vec::<u16>::new());
        assert_eq!(parse_extra_bind_ports(Some("")), Vec::<u16>::new());
        assert_eq!(
            parse_extra_bind_ports(Some("1080, 5353,1080")),
            vec![1080, 5353]
        );
        // 非法项与 0 端口被忽略，不影响其余合法项。
        assert_eq!(
            parse_extra_bind_ports(Some("abc,0,1080,-1,70000")),
            vec![1080]
        );
    }
}
