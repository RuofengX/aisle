//! 宿主可注入的实例启动器抽象，以及可直接使用的本地子进程实现。
//!
//! - `aisled` 可实现 `InstanceLauncher` 注入自己的 `SpawnSession`/`ProcessSpec`/Linux 内核沙箱；
//! - `LocalChildLauncher` 使用 `tokio::process::Command` + 独立进程组 + OpenFaaS 就绪探测，
//!   供单机宿主与集成测试直接运行构建出的二进制。

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::AsyncBufReadExt;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;

use crate::runtime::{probe, OpenFaasContract, ReadyProbe};
use crate::sandbox::LocalProcessSandbox;
use crate::{Error, Result};

/// 一次实例启动请求（由 `RevisionController` 或宿主 `aisled` 构造）。
#[derive(Debug, Clone)]
pub struct InstanceLaunchSpec {
    pub instance_id: String,
    pub app_id: String,
    pub service: String,
    pub revision_name: String,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub workdir: PathBuf,
    /// 显式环境变量；`LocalChildLauncher` 会强制以 `port` 写入 `PORT`。
    pub env: BTreeMap<String, String>,
    /// 本机 loopback 监听端口。
    pub port: u16,
    pub max_memory_bytes: Option<u64>,
    /// 允许应用出网访问的 loopback TCP 端口（由内核沙箱实现方强制执行；本地进程模式如实不伪造该能力）。
    pub sandbox_allow_tcp_ports: Vec<u16>,
}

impl InstanceLaunchSpec {
    /// 便捷构造最小启动参数（`min_scale`/资源限额用默认值，按需再改字段）。
    pub fn new(instance_id: impl Into<String>, program: impl Into<PathBuf>, port: u16) -> Self {
        let program = program.into();
        let workdir = program
            .parent()
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        Self {
            instance_id: instance_id.into(),
            app_id: String::new(),
            service: String::new(),
            revision_name: String::new(),
            program,
            args: Vec::new(),
            workdir,
            env: BTreeMap::new(),
            port,
            max_memory_bytes: None,
            sandbox_allow_tcp_ports: Vec::new(),
        }
    }

    /// OpenFaaS `/_/health` 完整 URL。
    pub fn health_url(&self) -> String {
        format!(
            "http://127.0.0.1:{}{}",
            self.port,
            OpenFaasContract::HEALTH_PATH
        )
    }

    /// OpenFaaS `/_/ready` 完整 URL。
    pub fn ready_url(&self) -> String {
        format!(
            "http://127.0.0.1:{}{}",
            self.port,
            OpenFaasContract::READY_PATH
        )
    }
}

/// 已成功通过就绪检查的实例句柄。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchedInstance {
    pub instance_id: String,
    pub program: PathBuf,
    pub port: u16,
    pub pid: Option<u32>,
}

impl LaunchedInstance {
    /// 实例根地址：`http://127.0.0.1:<port>`。
    pub fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// OpenFaaS 存活检查端点 URL。
    pub fn health_url(&self) -> String {
        format!("{}{}", self.base_url(), OpenFaasContract::HEALTH_PATH)
    }

    /// OpenFaaS 就绪检查端点 URL。
    pub fn ready_url(&self) -> String {
        format!("{}{}", self.base_url(), OpenFaasContract::READY_PATH)
    }
}

/// 实例启动器（对象安全，`aisled` 可注入生产沙箱实现）。
#[async_trait]
pub trait InstanceLauncher: Send + Sync {
    /// 启动实例并等待其可接客（本地实现会等待 `/_/health` 与 `/_/ready` 200）。
    async fn launch(&self, spec: &InstanceLaunchSpec) -> Result<LaunchedInstance>;

    /// 优雅停止实例：先 SIGTERM，等待 `grace` 后 SIGKILL，并回收子进程防止僵尸。
    async fn stop(&self, instance_id: &str, grace: Duration) -> Result<()>;

    /// 实例进程当前是否存活。
    async fn is_alive(&self, instance_id: &str) -> bool;
}

/// 分配一个当前空闲的本机回环端口。
pub fn allocate_loopback_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

struct ChildEntry {
    child: Mutex<Child>,
    pid: Option<u32>,
    stderr_tail: Arc<StdMutex<VecDeque<String>>>,
    stderr_task: StdMutex<Option<tokio::task::JoinHandle<()>>>,
}

/// 基于 `tokio::process::Command` 的本地子进程启动器（进程组隔离，无内核 syscall 沙箱）。
pub struct LocalChildLauncher {
    children: StdMutex<HashMap<String, Arc<ChildEntry>>>,
    client: reqwest::Client,
    startup_timeout: Duration,
}

impl Default for LocalChildLauncher {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalChildLauncher {
    pub fn new() -> Self {
        Self {
            children: StdMutex::new(HashMap::new()),
            client: reqwest::Client::builder()
                .no_proxy()
                .connect_timeout(Duration::from_millis(500))
                .build()
                .expect("构建实例探测 reqwest client"),
            startup_timeout: Duration::from_secs(15),
        }
    }

    pub fn with_startup_timeout(mut self, timeout: Duration) -> Self {
        self.startup_timeout = timeout;
        self
    }

    /// 当前启动器管理的子进程数量（含尚未就绪的）。
    pub fn managed_count(&self) -> usize {
        self.children.lock().unwrap().len()
    }
}

impl Drop for LocalChildLauncher {
    fn drop(&mut self) {
        if let Ok(map) = self.children.get_mut() {
            for entry in map.values() {
                kill_pid_group_best_effort(entry.pid, libc::SIGKILL);
                if let Ok(mut child) = entry.child.try_lock() {
                    let _ = child.start_kill();
                }
            }
        }
    }
}

fn kill_pid_group_best_effort(pid: Option<u32>, sig: i32) {
    #[cfg(unix)]
    if let Some(pid) = pid {
        // SAFETY: 负 pid 只作用于子进程自己的进程组。
        unsafe {
            libc::kill(-(pid as i32), sig);
        }
    }
    let _ = (pid, sig);
}

/// Drop 时若启动 future 被取消，杀掉进程组防孤儿进程。
struct PendingLaunchGuard {
    pid: Option<u32>,
    armed: bool,
}

impl Drop for PendingLaunchGuard {
    fn drop(&mut self) {
        if self.armed {
            #[cfg(unix)]
            if let Some(pid) = self.pid {
                // SAFETY: 负 pid 只发给该子进程独占的进程组（process_group(0) 创建）。
                unsafe {
                    libc::kill(-(pid as i32), libc::SIGKILL);
                }
            }
        }
    }
}

fn kill_group_best_effort(child: &mut Child, sig: i32) {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        // SAFETY: 负 pid 只作用于子进程自己的进程组。
        unsafe {
            libc::kill(-(pid as i32), sig);
        }
    }
    if sig == libc::SIGKILL || cfg!(not(unix)) {
        let _ = child.start_kill();
    }
}

async fn reap_stderr(entry: &ChildEntry) {
    let handle = entry.stderr_task.lock().unwrap().take();
    if let Some(mut h) = handle {
        if tokio::time::timeout(Duration::from_millis(200), &mut h)
            .await
            .is_err()
        {
            h.abort();
        }
    }
}

async fn stop_entry_process(entry: &ChildEntry, grace: Duration) {
    let mut child = entry.child.lock().await;
    if matches!(child.try_wait(), Ok(Some(_))) {
        let _ = child.wait().await;
    } else {
        kill_group_best_effort(&mut child, libc::SIGTERM);
        let terminated = if grace.is_zero() {
            false
        } else {
            matches!(tokio::time::timeout(grace, child.wait()).await, Ok(_))
        };
        if !terminated {
            kill_group_best_effort(&mut child, libc::SIGKILL);
            let _ = child.wait().await;
        }
    }
    drop(child);
    reap_stderr(entry).await;
}

fn stderr_tail_string(entry: &ChildEntry) -> String {
    let buf = entry.stderr_tail.lock().unwrap();
    if buf.is_empty() {
        return "<无 stderr 输出>".to_string();
    }
    buf.iter().cloned().collect::<Vec<_>>().join("\n")
}

#[async_trait]
impl InstanceLauncher for LocalChildLauncher {
    async fn launch(&self, spec: &InstanceLaunchSpec) -> Result<LaunchedInstance> {
        if spec.port == 0 {
            return Err(Error::Runtime(
                "实例启动端口 PORT 不能为 0（本地子进程无法回报临时端口）".into(),
            ));
        }
        if self.is_alive(&spec.instance_id).await {
            return Err(Error::Runtime(format!(
                "实例 ID `{}` 已在运行",
                spec.instance_id
            )));
        }
        self.children.lock().unwrap().remove(&spec.instance_id);

        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args);
        let workdir = if spec.workdir.as_os_str().is_empty() {
            spec.program
                .parent()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."))
        } else {
            spec.workdir.clone()
        };
        cmd.current_dir(&workdir);

        let mut env = spec.env.clone();
        env.entry("AISLE_INSTANCE_ID".to_string())
            .or_insert_with(|| spec.instance_id.clone());
        // `sandbox_allow_tcp_ports` 由宿主内核沙箱实现消费；本地进程模式不伪造网络隔离。
        let _ = &spec.sandbox_allow_tcp_ports;
        LocalProcessSandbox::apply_clean_env(&mut cmd, &env, None);
        cmd.env(OpenFaasContract::PORT_ENV, spec.port.to_string());
        cmd.env("AISLE_LISTEN_HOST", "127.0.0.1");

        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::null());
        cmd.stderr(Stdio::piped());
        cmd.kill_on_drop(true);
        #[cfg(unix)]
        cmd.process_group(0);

        if let Some(max_mem) = spec.max_memory_bytes {
            #[cfg(unix)]
            unsafe {
                cmd.pre_exec(move || {
                    let lim = libc::rlimit {
                        rlim_cur: max_mem as libc::rlim_t,
                        rlim_max: max_mem as libc::rlim_t,
                    };
                    if libc::setrlimit(libc::RLIMIT_AS, &lim) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }

        let mut child = cmd.spawn().map_err(|e| {
            Error::Runtime(format!(
                "启动实例 {} 的程序 `{}` 失败: {e}",
                spec.instance_id,
                spec.program.display()
            ))
        })?;
        let pid = child.id();
        let stderr = child.stderr.take();
        let stderr_tail: Arc<StdMutex<VecDeque<String>>> = Arc::new(StdMutex::new(VecDeque::new()));
        let stderr_tail_writer = stderr_tail.clone();
        let stderr_task = tokio::spawn(async move {
            let Some(stream) = stderr else { return };
            let mut lines = tokio::io::BufReader::new(stream).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let mut buf = stderr_tail_writer.lock().unwrap();
                buf.push_back(line);
                while buf.len() > 64 {
                    buf.pop_front();
                }
            }
        });

        let entry = Arc::new(ChildEntry {
            child: Mutex::new(child),
            pid,
            stderr_tail,
            stderr_task: StdMutex::new(Some(stderr_task)),
        });
        self.children
            .lock()
            .unwrap()
            .insert(spec.instance_id.clone(), entry.clone());

        let mut guard = PendingLaunchGuard { pid, armed: true };
        let deadline = tokio::time::Instant::now() + self.startup_timeout;

        let last_probe = loop {
            {
                let mut c = entry.child.lock().await;
                match c.try_wait() {
                    Ok(Some(status)) => {
                        let _ = c.wait().await;
                        drop(c);
                        self.children.lock().unwrap().remove(&spec.instance_id);
                        guard.armed = false;
                        reap_stderr(&entry).await;
                        return Err(Error::Runtime(format!(
                            "实例 {} 在就绪前提前退出（退出码 {:?}），stderr 尾部:\n{}",
                            spec.instance_id,
                            status.code(),
                            stderr_tail_string(&entry)
                        )));
                    }
                    Ok(None) => {}
                    Err(e) => {
                        drop(c);
                        self.children.lock().unwrap().remove(&spec.instance_id);
                        stop_entry_process(&entry, Duration::from_millis(200)).await;
                        guard.armed = false;
                        return Err(Error::Runtime(format!(
                            "检查实例 {} 进程状态失败: {e}",
                            spec.instance_id
                        )));
                    }
                }
            }

            let health = probe(
                &self.client,
                spec.port,
                OpenFaasContract::HEALTH_PATH,
                Duration::from_millis(400),
            )
            .await;
            let last_health = if health == ReadyProbe::Ready {
                let ready = probe(
                    &self.client,
                    spec.port,
                    OpenFaasContract::READY_PATH,
                    Duration::from_millis(400),
                )
                .await;
                if ready == ReadyProbe::Ready {
                    guard.armed = false;
                    return Ok(LaunchedInstance {
                        instance_id: spec.instance_id.clone(),
                        program: spec.program.clone(),
                        port: spec.port,
                        pid,
                    });
                }
                format!("health=Ready, ready={ready:?}")
            } else {
                format!("health={health:?}")
            };

            if tokio::time::Instant::now() >= deadline {
                break last_health;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        };

        self.children.lock().unwrap().remove(&spec.instance_id);
        stop_entry_process(&entry, Duration::from_millis(300)).await;
        guard.armed = false;
        Err(Error::Runtime(format!(
            "实例 {} 等待 `/_/health` 与 `/_/ready` 就绪超时（{}ms，最后探测 {last_probe}），stderr 尾部:\n{}",
            spec.instance_id,
            self.startup_timeout.as_millis(),
            stderr_tail_string(&entry)
        )))
    }

    async fn stop(&self, instance_id: &str, grace: Duration) -> Result<()> {
        let entry = self.children.lock().unwrap().remove(instance_id);
        if let Some(entry) = entry {
            stop_entry_process(&entry, grace).await;
        }
        Ok(())
    }

    async fn is_alive(&self, instance_id: &str) -> bool {
        let entry = self.children.lock().unwrap().get(instance_id).cloned();
        let Some(entry) = entry else { return false };
        let mut child = entry.child.lock().await;
        matches!(child.try_wait(), Ok(None))
    }
}
