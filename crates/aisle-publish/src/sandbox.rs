//! 构建沙箱抽象与本地子进程实现。
//!
//! 真实部署里 `BuildSandbox` 由 `aisle-authz` 的 Linux 沙箱实现（低权限用户、
//! `no_new_privs`、Landlock、seccomp、rlimit/cgroup）注入；本 crate 不自写
//! 内核沙箱，只提供：
//! - 不可绕过的沙箱配置值对象（默认禁出网、CPU/内存/进程数/超时）；
//! - 一个本地子进程实现（独立工作目录 + 环境清理 + 进程组 + 超时/取消杀进程组），
//!   用于无内核沙箱环境与集成测试；能力边界如实标为 `Isolation::ProcessOnly`。

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};
use tokio::sync::watch;

use crate::{Error, Result};

/// 沙箱隔离强度：如实告诉调用者当前进程能做什么、不能做什么。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Isolation {
    /// 仅独立低权限用户/子进程目录隔离与进程限额，无内核 syscall 沙箱（macOS/Windows 首期）。
    UserAndLimitsOnly,
    /// 仅独立临时工作目录与进程组，无内核沙箱（本地开发/测试）。
    ProcessOnly,
    /// 内核沙箱（Landlock + seccomp + rlimit），无网络权限。
    KernelSandbox,
}

/// 沙箱配置（构建与运行共用；默认禁出网、有限资源）。
#[derive(Debug, Clone)]
pub struct SandboxSpec {
    /// 允许使用的 CPU 核数（用于 cgroup/cpu affinity）。
    pub cpu_cores: u32,
    /// 内存上限。
    pub memory_bytes: u64,
    /// 最大进程/线程数。
    pub max_processes: u32,
    /// 最大文件大小。
    pub max_file_bytes: u64,
    /// 默认禁出网（vendor 离线模式已保证可离线编译）。
    pub deny_network: bool,
    /// 超时。
    pub timeout: Duration,
    /// 额外注入的环境变量（不含秘密；秘密用引用名）。
    pub env: Vec<(String, String)>,
    /// 工作目录（独立干净目录）。
    pub workdir: PathBuf,
}

impl SandboxSpec {
    /// 构建默认配置：15 分钟超时、禁出网、宽松防炸限额。
    ///
    /// 注意 `RLIMIT_NPROC` 是 **per-UID 全局进程+线程数限制**（不能区分本沙箱与宿主其他进程），
    /// 因此本地实现默认设 32768 防极端 fork 炸弹而不误杀多线程 rustc；严格按沙箱子树限制
    /// PID/CPU/内存应由生产 `BuildSandbox` 通过 cgroup（pids.max / memory.max）实现。
    pub fn build_default(workdir: impl Into<PathBuf>) -> Self {
        Self {
            cpu_cores: 2,
            memory_bytes: 8 * 1024 * 1024 * 1024,
            max_processes: 32768,
            max_file_bytes: 4 * 1024 * 1024 * 1024,
            deny_network: true,
            timeout: Duration::from_secs(15 * 60),
            env: Vec::new(),
            workdir: workdir.into(),
        }
    }
}

/// 一次日志行（stdout/stderr 分开标流）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    pub stream: LogStream,
    pub line: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogStream {
    Stdout,
    Stderr,
    /// 发布编排器自身的进度日志（非子进程输出）。
    Publisher,
}

/// 日志收集回调（同步、必须快；TUI/广播在实现方做异步转发）。
pub type LogSink = Arc<dyn Fn(LogLine) + Send + Sync>;

/// 子进程执行结果。
#[derive(Debug, Clone)]
pub struct ProcessOutcome {
    pub status_code: Option<i32>,
    pub success: bool,
    /// stdout+stderr 合并日志（按行）。
    pub logs: Vec<LogLine>,
    /// 是否因超时被杀。
    pub timed_out: bool,
    /// 是否因取消被杀。
    pub cancelled: bool,
}

/// 可取消令牌（用于取消构建，杀整个进程组）。
#[derive(Debug, Clone)]
pub struct CancelToken {
    rx: watch::Receiver<bool>,
}

/// 取消句柄。
#[derive(Debug, Clone)]
pub struct CancelHandle {
    tx: Arc<watch::Sender<bool>>,
}

impl CancelToken {
    /// 是否已收到取消信号。
    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }

    /// 等待取消信号；若已取消立即返回。
    pub async fn cancelled(&self) {
        let mut rx = self.rx.clone();
        if *rx.borrow() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                return;
            }
        }
    }
}

impl CancelHandle {
    pub fn cancel(&self) {
        let _ = self.tx.send(true);
    }
}

/// 创建一对取消令牌。
pub fn cancel_pair() -> (CancelToken, CancelHandle) {
    let (tx, rx) = watch::channel(false);
    (CancelToken { rx }, CancelHandle { tx: Arc::new(tx) })
}

/// 沙箱抽象（注入）：在隔离环境里执行构建命令。
#[async_trait]
pub trait BuildSandbox: Send + Sync {
    /// 当前实现的隔离强度（如实上报）。
    fn isolation(&self) -> Isolation;

    /// 在 `spec.workdir` 里运行 `program args...`，实时把输出行交给 `sink`。
    ///
    /// 超时或取消时必须杀掉整个进程组（包括并发的编译器子进程）。
    async fn run(
        &self,
        program: &str,
        args: &[String],
        spec: &SandboxSpec,
        sink: Option<LogSink>,
        cancel: &CancelToken,
    ) -> Result<ProcessOutcome>;
}

/// 判断一个环境变量名是否明显属于秘密变量（用于防止宿主 ambient 秘密外泄）。
///
/// 仅用于宿主环境继承过滤；调用方在 `SandboxSpec.env` 中显式给出的应用变量
/// 默认透传（平台宿主内部敏感前缀除外），不会被同名宿主秘密覆盖。
pub fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.contains("TOKEN")
        || upper.contains("PASSWORD")
        || upper.contains("SECRET")
        || upper.contains("PRIVATE_KEY")
        || upper.ends_with("_KEY")
        || upper.starts_with("KEY_")
        || upper == "KEY"
}

/// 明显属于平台宿主进程内部的敏感环境前缀；即使显式写入 `spec.env` 也默认拒绝透传。
/// 注意 `AISLE_RUNTIME_FD`、`AISLE_INSTANCE_ID` 不属于这些前缀，可正常传给托管应用。
pub fn is_platform_host_secret_env(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    upper.starts_with("AISLE_HOST_")
        || upper.starts_with("AISLE_INTERNAL_")
        || upper.starts_with("AISLE_DAEMON_")
}

/// 本地子进程沙箱实现（无内核沙箱，仅供测试/本地开发）。
///
/// 环境规则：
/// - 先 `env_clear`，绝不继承宿主 ambient 的秘密变量；ambient 只复制最小安全白名单
///   （`PATH`/`HOME`/`TMPDIR`/`LANG`/`RUSTUP_HOME`/`CARGO_HOME` 等构建必需项）。
/// - `spec.env` 中显式指定的键默认透传（如 `PORT`、`AISLE_RUNTIME_FD`、`AISLE_INSTANCE_ID`、
///   显式 `PATH`/`HOME`），仅剔除平台宿主内部敏感前缀。
/// - 若配置了 `allow_env_keys`，则 `spec.env` 仅透传落在该白名单内的键。
#[derive(Debug)]
pub struct LocalProcessSandbox {
    allow_env_keys: Option<std::collections::BTreeSet<String>>,
}

impl Default for LocalProcessSandbox {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalProcessSandbox {
    pub fn new() -> Self {
        Self {
            allow_env_keys: None,
        }
    }

    /// 限制 `SandboxSpec.env` 中允许透传的显式环境变量键集合。
    pub fn with_allow_env_keys<I, S>(keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            allow_env_keys: Some(keys.into_iter().map(Into::into).collect()),
        }
    }

    /// 修改显式环境变量白名单（`None` 恢复默认透传非平台敏感键）。
    pub fn set_allow_env_keys<I, S>(&mut self, keys: Option<I>)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allow_env_keys = keys.map(|it| it.into_iter().map(Into::into).collect());
    }

    /// 计算最终要传给子进程的环境变量（纯函数，便于测试）：最小 ambient 白名单
    /// + 显式 `explicit` 覆盖，不偷带宿主秘密 / 平台敏感变量。
    ///
    /// `ambient` 是需要继承的宿主变量（生产传 `std::env::var` 的结果，测试可直接
    /// 注入而无需修改进程级环境变量——并行测试彼此隔离）。
    pub fn compute_child_env(
        ambient: &std::collections::BTreeMap<String, String>,
        explicit: &std::collections::BTreeMap<String, String>,
        allow_env_keys: Option<&std::collections::BTreeSet<String>>,
    ) -> std::collections::BTreeMap<String, String> {
        const AMBIENT_ALLOW: [&str; 11] = [
            "PATH",
            "HOME",
            "TMPDIR",
            "TEMP",
            "TMP",
            "USER",
            "LANG",
            "LC_ALL",
            "RUSTUP_HOME",
            "CARGO_HOME",
            "RUSTUP_TOOLCHAIN",
        ];
        let mut out = std::collections::BTreeMap::new();
        for key in AMBIENT_ALLOW {
            if is_sensitive_env_key(key) || is_platform_host_secret_env(key) {
                continue;
            }
            if let Some(v) = ambient.get(key) {
                out.insert(key.to_string(), v.clone());
            }
        }
        for (k, v) in explicit {
            if is_platform_host_secret_env(k) {
                continue;
            }
            if let Some(allow) = allow_env_keys {
                if !allow.contains(k.as_str()) {
                    continue;
                }
            }
            out.insert(k.clone(), v.clone());
        }
        out
    }

    /// 供本地运行子进程复用的环境构造：最小 ambient 白名单 + 显式 env（不偷带宿主秘密）。
    pub(crate) fn apply_clean_env(
        cmd: &mut Command,
        explicit: &std::collections::BTreeMap<String, String>,
        allow_env_keys: Option<&std::collections::BTreeSet<String>>,
    ) {
        let ambient: std::collections::BTreeMap<String, String> = std::env::vars().collect();
        cmd.env_clear();
        for (k, v) in Self::compute_child_env(&ambient, explicit, allow_env_keys) {
            cmd.env(k, v);
        }
    }
}

#[async_trait]
impl BuildSandbox for LocalProcessSandbox {
    fn isolation(&self) -> Isolation {
        Isolation::ProcessOnly
    }

    async fn run(
        &self,
        program: &str,
        args: &[String],
        spec: &SandboxSpec,
        sink: Option<LogSink>,
        cancel: &CancelToken,
    ) -> Result<ProcessOutcome> {
        let mut cmd = Command::new(program);
        cmd.args(args);
        cmd.current_dir(&spec.workdir);
        // 清理环境，只保留安全白名单与显式注入，防泄露宿主秘密给子进程。
        let explicit: std::collections::BTreeMap<String, String> =
            spec.env.iter().cloned().collect();
        Self::apply_clean_env(&mut cmd, &explicit, self.allow_env_keys.as_ref());
        cmd.env("CARGO_TERM_COLOR", "never");
        cmd.env(
            "CARGO_NET_OFFLINE",
            if spec.deny_network { "true" } else { "false" },
        );
        // 单构建默认并行编译数上限（限制并发 rustc 进程数，防多构建并发时打满机器）。
        if std::env::var_os("CARGO_BUILD_JOBS").is_none() {
            cmd.env("CARGO_BUILD_JOBS", "2");
        }
        // 独立进程组，取消/超时时可整体杀死。
        #[cfg(unix)]
        cmd.process_group(0);
        #[cfg(unix)]
        {
            let cpu_seconds =
                spec.cpu_cores.max(1) as libc::c_ulong * spec.timeout.as_secs().max(1);
            let memory = spec.memory_bytes.max(64 * 1024 * 1024);
            let nproc = spec.max_processes.max(16) as libc::rlim_t;
            let fsize = spec.max_file_bytes.max(1024 * 1024) as libc::rlim_t;
            // SAFETY: pre_exec 中只调用 async-signal-safe 的系统调用（setrlimit/umask）。
            unsafe {
                cmd.pre_exec(move || {
                    let cpu = libc::rlimit {
                        rlim_cur: cpu_seconds,
                        rlim_max: cpu_seconds,
                    };
                    let _ = libc::setrlimit(libc::RLIMIT_CPU, &cpu);
                    let as_limit = libc::rlimit {
                        rlim_cur: memory,
                        rlim_max: memory,
                    };
                    let _ = libc::setrlimit(libc::RLIMIT_AS, &as_limit);
                    let proc_limit = libc::rlimit {
                        rlim_cur: nproc,
                        rlim_max: nproc,
                    };
                    let _ = libc::setrlimit(libc::RLIMIT_NPROC, &proc_limit);
                    let fsize_limit = libc::rlimit {
                        rlim_cur: fsize,
                        rlim_max: fsize,
                    };
                    let _ = libc::setrlimit(libc::RLIMIT_FSIZE, &fsize_limit);
                    libc::umask(0o077);
                    Ok(())
                });
            }
        }
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        cmd.kill_on_drop(true);

        let mut child = cmd
            .spawn()
            .map_err(|e| Error::Sandbox(format!("无法启动 `{program}`: {e}")))?;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        // 后台读日志。
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<LogLine>();
        let tx_out = tx.clone();
        let out_task = tokio::spawn(async move {
            read_lines(stdout, LogStream::Stdout, tx_out).await;
        });
        let tx_err = tx.clone();
        let err_task = tokio::spawn(async move {
            read_lines(stderr, LogStream::Stderr, tx_err).await;
        });
        drop(tx);

        // 日志汇聚任务：同时调 sink 并保存。
        let logs: Arc<std::sync::Mutex<Vec<LogLine>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
        let logs_task_handle = logs.clone();
        let log_task = tokio::spawn(async move {
            while let Some(line) = rx.recv().await {
                if let Some(sink) = &sink {
                    sink(line.clone());
                }
                logs_task_handle.lock().unwrap().push(line);
            }
        });

        let mut timed_out = false;
        let mut cancelled = false;
        let deadline = tokio::time::Instant::now() + spec.timeout;
        let mut cancel_rx = cancel.rx.clone();

        let status = loop {
            if *cancel_rx.borrow() {
                cancelled = true;
                kill_process_group(&mut child);
                let _ = child.wait().await;
                break None;
            }
            tokio::select! {
                res = child.wait() => break Some(res),
                _ = tokio::time::sleep_until(deadline) => {
                    timed_out = true;
                    kill_process_group(&mut child);
                    let _ = child.wait().await;
                    break None;
                }
                changed = cancel_rx.changed() => {
                    if changed.is_err() || *cancel_rx.borrow() {
                        cancelled = true;
                        kill_process_group(&mut child);
                        let _ = child.wait().await;
                        break None;
                    }
                }
            }
        };

        let _ = out_task.await;
        let _ = err_task.await;
        // 等日志任务把所有行写完（发送端已全部丢弃）。
        let _ = log_task.await;

        if timed_out {
            return Err(Error::BuildTimeout {
                seconds: spec.timeout.as_secs(),
            });
        }
        if cancelled {
            return Err(Error::BuildCancelled);
        }
        let status = status
            .transpose()
            .map_err(|e| Error::Sandbox(format!("等待子进程失败: {e}")))?;
        let code = status.and_then(|s| s.code());
        let collected = std::mem::take(&mut *logs.lock().unwrap());
        Ok(ProcessOutcome {
            status_code: code,
            success: code == Some(0),
            logs: collected,
            timed_out,
            cancelled,
        })
    }
}

async fn read_lines<R: AsyncReadExt + Unpin>(
    stream: Option<R>,
    kind: LogStream,
    tx: tokio::sync::mpsc::UnboundedSender<LogLine>,
) {
    let Some(stream) = stream else { return };
    let mut reader = tokio::io::BufReader::new(stream);
    let mut buf = Vec::new();
    loop {
        buf.clear();
        match tokio::io::AsyncBufReadExt::read_until(&mut reader, b'\n', &mut buf).await {
            Ok(0) => break,
            Ok(_) => {
                while buf.last() == Some(&b'\n') || buf.last() == Some(&b'\r') {
                    buf.pop();
                }
                let line = String::from_utf8_lossy(&buf).to_string();
                if tx.send(LogLine { stream: kind, line }).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

fn kill_process_group(child: &mut Child) {
    #[cfg(unix)]
    {
        if let Some(pid) = child.id() {
            // 子进程以 process_group(0) 启动，pid 即 pgid。
            let pgid = pid as i32;
            // SAFETY: kill(-pgid, SIGKILL) 只影响我们刚建的进程组。
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
    }
    let _ = child.start_kill();
}

/// 确认一个路径处于工作目录内（防软链/相对路径逃出）。
pub fn ensure_within(root: &Path, path: &Path) -> Result<PathBuf> {
    let root = root.canonicalize()?;
    let path = path.canonicalize()?;
    if !path.starts_with(&root) {
        return Err(Error::Sandbox(format!(
            "路径 {} 逃出工作目录 {}",
            path.display(),
            root.display()
        )));
    }
    Ok(path)
}
