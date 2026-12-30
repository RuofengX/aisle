//! 进程 supervisor：ProcessSpec、实例 Ed25519 密钥、启动/监控/退避重启/优雅停止与日志收集。
//!
//! 职责边界（见 `docs/prd/authz.md` 第 5、8 节）：
//! - 默认拒绝裸 shell：可执行程序只能是明确路径的程序，`sh`/`bash`/`zsh` 等默认被拒；
//!   仅在持有未过期、绑定实例的显式 shell 租约（≤ 15 分钟）时才允许。
//! - 应用实例密钥（Ed25519）由 `aisled` 在拉起实例时生成，仅保存在内存，不落盘；
//!   令牌签发/续期通过 [`TokenIssuer`] 注入，没有 issuer 时返回明确错误。
//! - 日志由 tokio 任务读取 piped stdout/stderr，环形保留最近 N 行。
//!
//! Linux 沙箱（caps / no_new_privs / Landlock / seccomp / rlimit）见后续模块；
//! 本模块只处理进程层面的监管语义。

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, watch};
use zeroize::Zeroizing;

use crate::ipc::SpawnSession;

/// 裸 shell 租约的时长上限：15 分钟。
pub const MAX_SHELL_LEASE: Duration = Duration::from_secs(15 * 60);
/// 默认日志环形缓冲保留行数。
pub const DEFAULT_LOG_LINES: usize = 200;
/// 默认重启退避基数。
pub const DEFAULT_BACKOFF_BASE: Duration = Duration::from_millis(100);
/// 默认重启退避上限。
pub const DEFAULT_BACKOFF_MAX: Duration = Duration::from_secs(30);

/// supervisor 错误类型。
#[derive(Debug, thiserror::Error)]
pub enum SupervisorError {
    #[error("invalid process spec: {0}")]
    InvalidSpec(String),
    #[error("bare shell execution denied by default: {0}")]
    ShellDenied(String),
    #[error("shell lease is invalid: {0}")]
    InvalidShellLease(String),
    #[error("missing token issuer for instance: {0}")]
    MissingTokenIssuer(String),
    #[error("token issuance failed for instance {instance_id}: {reason}")]
    TokenIssuance {
        instance_id: String,
        reason: String,
    },
    #[error("spawn failed: {0}")]
    Spawn(#[source] std::io::Error),
    #[error("process io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("instance is not running")]
    NotRunning,
    #[error("supervisor internal channel closed")]
    ControlClosed,
}

/// 重启策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestartPolicy {
    /// 退出后不重启。
    Never,
    /// 非零退出码或信号终止时重启。
    OnFailure,
    /// 任何退出都重启。
    Always,
}

impl Default for RestartPolicy {
    fn default() -> Self {
        RestartPolicy::OnFailure
    }
}

/// 受管进程描述。
///
/// `env` 是显式白名单：未列出的宿主环境变量不会传给子进程（除了 supervisor 注入的
/// `AISLE_RUNTIME_FD` / `AISLE_INSTANCE_ID`）。
#[derive(Debug, Clone)]
pub struct ProcessSpec {
    /// 程序路径。必须是绝对路径（或在 `cwd` 内显式解析后的路径），不能为目录或空。
    pub program: PathBuf,
    pub args: Vec<String>,
    /// 传给子进程的环境变量白名单（键值完全由调用方声明）。
    pub env: BTreeMap<String, String>,
    /// 工作目录。
    pub cwd: Option<PathBuf>,
    /// 重启策略。
    pub restart: RestartPolicy,
    /// `SIGTERM` 后等待的宽限期，超时后 `SIGKILL`。
    pub grace_period: Duration,
    /// 可选的一次性运行超时（超过即强杀）。
    pub timeout: Option<Duration>,
    /// 重启次数上限；超过后进入 [`ProcessState::Failed`]。
    pub max_restarts: u32,
    /// 重启退避基数。
    pub backoff_base: Duration,
    /// 重启退避上限。
    pub backoff_max: Duration,
}

impl ProcessSpec {
    /// 构造一个默认策略的 spec：不重启、5 秒宽限、最多 3 次重启。
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            env: BTreeMap::new(),
            cwd: None,
            restart: RestartPolicy::default(),
            grace_period: Duration::from_secs(5),
            timeout: None,
            max_restarts: 3,
            backoff_base: DEFAULT_BACKOFF_BASE,
            backoff_max: DEFAULT_BACKOFF_MAX,
        }
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args = args.into_iter().map(Into::into).collect();
        self
    }

    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    pub fn cwd(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cwd = Some(dir.into());
        self
    }

    pub fn restart(mut self, policy: RestartPolicy) -> Self {
        self.restart = policy;
        self
    }

    pub fn grace_period(mut self, grace: Duration) -> Self {
        self.grace_period = grace;
        self
    }

    pub fn timeout(mut self, timeout: Option<Duration>) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn max_restarts(mut self, max: u32) -> Self {
        self.max_restarts = max;
        self
    }

    pub fn backoff(mut self, base: Duration, max: Duration) -> Self {
        self.backoff_base = base;
        self.backoff_max = max;
        self
    }

    /// 校验 spec 的静态合法性。
    pub fn validate(&self) -> Result<(), SupervisorError> {
        self.validate_with_lease(None)
    }

    /// 带可选 shell 租约校验 spec；未持有效租约时裸 shell 被拒。
    pub fn validate_with_lease(&self, lease: Option<&ShellLease>) -> Result<(), SupervisorError> {
        if self.program.as_os_str().is_empty() {
            return Err(SupervisorError::InvalidSpec(
                "program path must not be empty".into(),
            ));
        }
        let program_name = self.program.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
            SupervisorError::InvalidSpec(format!(
                "program path {} has no valid file name",
                self.program.display()
            ))
        })?;
        if is_shell_program(program_name) {
            match lease {
                Some(lease) => lease.validate(Some(program_name))?,
                None => {
                    return Err(SupervisorError::ShellDenied(format!(
                        "program {program_name} is a bare shell; requires an active local shell lease"
                    )))
                }
            }
        }
        if !self.program.is_absolute() {
            return Err(SupervisorError::InvalidSpec(format!(
                "program path {} must be absolute",
                self.program.display()
            )));
        }
        if self.grace_period.is_zero() {
            return Err(SupervisorError::InvalidSpec(
                "grace_period must be greater than zero".into(),
            ));
        }
        if self.backoff_base.is_zero() || self.backoff_max < self.backoff_base {
            return Err(SupervisorError::InvalidSpec(
                "backoff_base must be > 0 and backoff_max >= backoff_base".into(),
            ));
        }
        if let Some(cwd) = &self.cwd {
            if !cwd.is_absolute() {
                return Err(SupervisorError::InvalidSpec(format!(
                    "cwd {} must be absolute",
                    cwd.display()
                )));
            }
        }
        Ok(())
    }
}

/// 判断程序名是否属于裸 shell 家族。
pub fn is_shell_program(name: &str) -> bool {
    matches!(
        name,
        "sh" | "bash" | "zsh" | "dash" | "ash" | "fish" | "ksh" | "csh" | "tcsh" | "busybox"
    )
}

/// 本机主人显式签发的短时裸 shell 租约。
///
/// 租约不保存任何密钥；它只记录被授权的程序名与过期时间，并由 supervisor 在启动时校验。
/// 最长有效期硬编码为 [`MAX_SHELL_LEASE`]（15 分钟）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellLease {
    /// 被授权的 shell 程序名（如 `bash`）；`None` 表示任意 shell 家族程序。
    pub program: Option<String>,
    /// 过期时间（UNIX 秒）。
    pub expires_at_unix: u64,
    /// 审批人标识（审计用途）。
    pub granted_by: String,
}

impl ShellLease {
    /// 签发一张本地 shell 租约；有效期超过 15 分钟直接报错。
    pub fn grant(
        program: Option<String>,
        duration: Duration,
        granted_by: impl Into<String>,
    ) -> Result<Self, SupervisorError> {
        if duration.is_zero() {
            return Err(SupervisorError::InvalidShellLease(
                "shell lease duration must be greater than zero".into(),
            ));
        }
        if duration > MAX_SHELL_LEASE {
            return Err(SupervisorError::InvalidShellLease(format!(
                "shell lease duration {duration:?} exceeds 15 minute maximum"
            )));
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| SupervisorError::InvalidShellLease(e.to_string()))?
            .as_secs();
        Ok(Self {
            program,
            expires_at_unix: now + duration.as_secs().max(1),
            granted_by: granted_by.into(),
        })
    }

    /// 校验租约未过期且（若绑定程序）匹配目标程序。
    pub fn validate(&self, program_name: Option<&str>) -> Result<(), SupervisorError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| SupervisorError::InvalidShellLease(e.to_string()))?
            .as_secs();
        if now >= self.expires_at_unix {
            return Err(SupervisorError::InvalidShellLease(format!(
                "shell lease expired at {} (now {})",
                self.expires_at_unix, now
            )));
        }
        if let (Some(bound), Some(actual)) = (&self.program, program_name) {
            if bound != actual {
                return Err(SupervisorError::InvalidShellLease(format!(
                    "shell lease is bound to {bound}, not {actual}"
                )));
            }
        }
        Ok(())
    }

    /// 剩余有效期；已过期返回 `None`。
    pub fn remaining(&self) -> Option<Duration> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
        self.expires_at_unix
            .checked_sub(now)
            .map(Duration::from_secs)
    }
}

/// 应用实例的 Ed25519 密钥对（仅内存保存）。
///
/// `Debug` 实现只暴露公钥与 `instance_id`，绝不打印私钥字节。
pub struct InstanceIdentity {
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
    instance_id: String,
}

impl fmt::Debug for InstanceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstanceIdentity")
            .field("instance_id", &self.instance_id)
            .field("public_key", &self.public_key_hex())
            .field("signing_key", &"<redacted>")
            .finish()
    }
}

impl InstanceIdentity {
    /// 生成一个新的实例 Ed25519 密钥对与不可预测的实例 ID。
    pub fn generate() -> Result<Self, SupervisorError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut seed[..]);
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();
        let mut id_bytes = [0u8; 16];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut id_bytes);
        let mut instance_id = String::with_capacity(32);
        for b in id_bytes {
            use std::fmt::Write as _;
            let _ = write!(instance_id, "{b:02x}");
        }
        Ok(Self {
            signing_key,
            verifying_key,
            instance_id,
        })
    }

    /// 从一份 32 字节种子恢复实例身份（用于确定性测试或重启后恢复）。
    pub fn from_seed(instance_id: impl Into<String>, seed: &[u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(seed);
        let verifying_key = signing_key.verifying_key();
        Self {
            signing_key,
            verifying_key,
            instance_id: instance_id.into(),
        }
    }

    /// 实例 ID。
    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// 公钥字节。
    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.verifying_key.to_bytes()
    }

    /// 公钥小写 hex。
    pub fn public_key_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        for b in self.verifying_key.to_bytes() {
            use std::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    /// 验证公钥 `verifying_key` 对 `message` 的签名是否为该实例所签。
    pub fn verify_public(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
        let Ok(vk) = VerifyingKey::from_bytes(public_key) else {
            return false;
        };
        let sig = Signature::from_bytes(signature);
        vk.verify_strict(message, &sig).is_ok()
    }

    /// 用自己的实例私钥对任意消息签名（如心跳租约）。
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }

    /// 导出私钥原始字节（仅用于安全注入到实例上下文；调用方负责清零）。
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing_key.to_bytes())
    }
}

/// 由 `aisled` 实现的令牌签发/续期接口。
///
/// 真实实现会向根钥或本地授权器请求 Biscuit 能力令牌；supervisor 只定义最小契约。
pub trait TokenIssuer: Send + Sync {
    /// 为指定实例签发初始短时能力令牌与过期时间。
    fn issue(
        &self,
        identity: &InstanceIdentity,
        ttl: Duration,
    ) -> Result<IssuedToken, SupervisorError>;

    /// 在令牌过期前续期。
    fn renew(
        &self,
        identity: &InstanceIdentity,
        previous: &IssuedToken,
        ttl: Duration,
    ) -> Result<IssuedToken, SupervisorError>;
}

/// 签发后的令牌及其元数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedToken {
    /// 令牌字节（例如 Biscuit 序列化结果）。
    pub token: Vec<u8>,
    /// 过期时间（UNIX 秒）。
    pub expires_at_unix: u64,
    /// 令牌类型（如 `biscuit`）。
    pub kind: String,
}

/// 为实例签发初始令牌；没有 issuer 时返回明确错误。
pub fn issue_initial_token(
    issuer: Option<&dyn TokenIssuer>,
    identity: &InstanceIdentity,
    ttl: Duration,
) -> Result<IssuedToken, SupervisorError> {
    let issuer = issuer.ok_or_else(|| SupervisorError::MissingTokenIssuer(identity.instance_id().to_string()))?;
    issuer.issue(identity, ttl)
}

/// 为实例续期令牌；没有 issuer 时返回明确错误。
pub fn renew_token(
    issuer: Option<&dyn TokenIssuer>,
    identity: &InstanceIdentity,
    previous: &IssuedToken,
    ttl: Duration,
) -> Result<IssuedToken, SupervisorError> {
    let issuer = issuer.ok_or_else(|| SupervisorError::MissingTokenIssuer(identity.instance_id().to_string()))?;
    issuer.renew(identity, previous, ttl)
}

/// 进程状态机。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessState {
    /// 尚未启动。
    NotStarted,
    /// 运行中。
    Running,
    /// 已收到停止请求，正在等待退出。
    Stopping,
    /// 已正常停止（本机请求停止或策略不重启）。
    Stopped,
    /// 退出后等待退避重启。
    Restarting { attempt: u32 },
    /// 退出码/信号。
    Exited { code: Option<i32>, signal: Option<i32> },
    /// 超过重启上限或无法恢复的运行失败。
    Failed(String),
}

/// 日志流类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogStream {
    Stdout,
    Stderr,
}

/// 一行采集到的日志。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    pub stream: LogStream,
    pub line: String,
}

/// 日志环形缓冲。
#[derive(Debug)]
pub struct LogBuffer {
    capacity: usize,
    lines: VecDeque<LogLine>,
}

impl LogBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            lines: VecDeque::new(),
        }
    }

    pub fn push(&mut self, line: LogLine) {
        if self.lines.len() == self.capacity {
            self.lines.pop_front();
        }
        self.lines.push_back(line);
    }

    pub fn lines(&self) -> impl Iterator<Item = &LogLine> {
        self.lines.iter()
    }

    pub fn len(&self) -> usize {
        self.lines.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    /// 取出当前所有日志行的文本快照。
    pub fn snapshot(&self) -> Vec<String> {
        self.lines
            .iter()
            .map(|l| {
                let prefix = match l.stream {
                    LogStream::Stdout => "stdout",
                    LogStream::Stderr => "stderr",
                };
                format!("{prefix}: {}", l.line)
            })
            .collect()
    }
}

/// 受管进程。
///
/// 生命周期：
/// 1. [`ManagedProcess::launch`] 准备私有 socket 对、注入身份环境变量并在子进程中只清除
///    子端 fd 的 `FD_CLOEXEC`；spawn 后立即关闭宿主持有的子端副本。
/// 2. 后台任务读取 piped stdout/stderr 到环形日志缓冲。
/// 3. [`ManagedProcess::wait`] 返回退出结果（不自动重启）；
///    [`ManagedProcess::run`] 运行完整监管循环，包含退避重启上限与优雅停止。
/// 4. [`ManagedProcess::request_stop`] 发送 `SIGTERM`，宽限期后升级 `SIGKILL`。
///
/// 实例身份（[`InstanceIdentity`]）在 launch 时生成并随进程对象持有；
/// 可通过 [`ManagedProcess::identity`] 读取公钥与实例 ID。
pub struct ManagedProcess {
    spec: ProcessSpec,
    lease: Option<ShellLease>,
    identity: InstanceIdentity,
    session: Option<SpawnSession>,
    child: Option<Child>,
    pid: Option<u32>,
    /// 日志环形缓冲。
    logs: Arc<Mutex<LogBuffer>>,
    state: watch::Receiver<ProcessState>,
    state_tx: watch::Sender<ProcessState>,
    stop_tx: mpsc::UnboundedSender<()>,
    stop_rx: mpsc::UnboundedReceiver<()>,
    stop_requested: bool,
    restart_count: u32,
}

/// 可在其他任务中持有的停止句柄；真正发送信号的逻辑在监管循环或 `request_stop` 中执行。
#[derive(Debug, Clone)]
pub struct StopHandle {
    tx: mpsc::UnboundedSender<()>,
}

impl StopHandle {
    /// 请求停止受管进程；若监管循环正在运行，它会收到信号并执行 SIGTERM → grace → SIGKILL。
    pub fn request_stop(&self) -> Result<(), SupervisorError> {
        self.tx.send(()).map_err(|_| SupervisorError::ControlClosed)
    }
}

impl fmt::Debug for ManagedProcess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedProcess")
            .field("spec", &self.spec)
            .field("identity", &self.identity)
            .field("pid", &self.pid)
            .field("state", &*self.state.borrow())
            .field("restart_count", &self.restart_count)
            .finish()
    }
}

impl ManagedProcess {
    /// 创建一个受管进程并在当前 Tokio 运行时内启动它。
    ///
    /// 会先生成实例 Ed25519 身份，再调用 [`ProcessSpec::validate_with_lease`]。
    pub async fn launch(
        spec: ProcessSpec,
        lease: Option<ShellLease>,
        log_capacity: usize,
    ) -> Result<Self, SupervisorError> {
        spec.validate_with_lease(lease.as_ref())?;
        let identity = InstanceIdentity::generate()?;
        Self::launch_with_identity(spec, lease, identity, log_capacity).await
    }

    /// 使用指定实例身份启动（测试/恢复场景）。
    pub async fn launch_with_identity(
        spec: ProcessSpec,
        lease: Option<ShellLease>,
        identity: InstanceIdentity,
        log_capacity: usize,
    ) -> Result<Self, SupervisorError> {
        spec.validate_with_lease(lease.as_ref())?;
        let logs = Arc::new(Mutex::new(LogBuffer::new(log_capacity)));
        let (state_tx, state_rx) = watch::channel(ProcessState::NotStarted);
        let (stop_tx, stop_rx) = mpsc::unbounded_channel::<()>();
        let mut process = Self {
            spec,
            lease,
            identity,
            session: None,
            child: None,
            pid: None,
            logs,
            state: state_rx,
            state_tx,
            stop_tx,
            stop_rx,
            stop_requested: false,
            restart_count: 0,
        };
        process.spawn_once().await?;
        Ok(process)
    }

    /// 实例身份。
    pub fn identity(&self) -> &InstanceIdentity {
        &self.identity
    }

    /// 当前子进程 pid。
    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// 当前状态快照。
    pub fn state(&self) -> ProcessState {
        self.state.borrow().clone()
    }

    /// 订阅状态变化。
    pub fn subscribe_state(&self) -> watch::Receiver<ProcessState> {
        self.state.clone()
    }

    /// 当前日志快照。
    pub fn logs(&self) -> Vec<String> {
        self.logs.lock().expect("log buffer poisoned").snapshot()
    }

    /// 日志原始行。
    pub fn log_lines(&self) -> Vec<LogLine> {
        self.logs
            .lock()
            .expect("log buffer poisoned")
            .lines()
            .cloned()
            .collect()
    }

    /// 已发生的重启次数。
    pub fn restart_count(&self) -> u32 {
        self.restart_count
    }

    /// 获取可在其他任务中使用的停止句柄。
    pub fn stop_handle(&self) -> StopHandle {
        StopHandle {
            tx: self.stop_tx.clone(),
        }
    }

    /// 取出宿主端的私有 socket；调用方负责用标准 tonic 在此承载 gRPC。
    pub fn take_host_stream(&mut self) -> Result<std::os::unix::net::UnixStream, SupervisorError> {
        let session = self.session.take().ok_or_else(|| {
            SupervisorError::InvalidSpec("host runtime stream has already been taken".into())
        })?;
        Ok(session.into_parent())
    }

    async fn spawn_once(&mut self) -> Result<(), SupervisorError> {
        if let Some(child) = self.child.as_mut() {
            let _ = child.start_kill();
        }
        self.close_host_session();

        let mut session = SpawnSession::prepare(self.identity.instance_id().to_string())?;
        let mut cmd = Command::new(&self.spec.program);
        cmd.args(&self.spec.args);
        cmd.env_clear();
        for (k, v) in &self.spec.env {
            cmd.env(k, v);
        }
        if let Some(cwd) = &self.spec.cwd {
            cmd.current_dir(cwd);
        }
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());
        cmd.kill_on_drop(true);
        cmd.process_group(0);
        session.configure_command(&mut cmd)?;

        let spawn_result = cmd.spawn();
        // 无论 spawn 成功与否，宿主进程都不再保留子端副本。
        session.close_child_end();
        let mut child = match spawn_result {
            Ok(child) => child,
            Err(err) => {
                let _ = self.state_tx.send(ProcessState::Failed(format!("spawn failed: {err}")));
                return Err(SupervisorError::Spawn(err));
            }
        };

        let pid = child.id();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        if let Some(stdout) = stdout {
            spawn_log_reader(stdout, LogStream::Stdout, Arc::clone(&self.logs));
        }
        if let Some(stderr) = stderr {
            spawn_log_reader(stderr, LogStream::Stderr, Arc::clone(&self.logs));
        }

        self.pid = pid;
        self.child = Some(child);
        self.session = Some(session);
        let _ = self.state_tx.send(ProcessState::Running);
        Ok(())
    }

    fn close_host_session(&mut self) {
        if let Some(mut session) = self.session.take() {
            session.close_child_end();
            // 丢弃宿主端会关闭 fd；若调用方已 take_host_stream，则此处 session 已为 None。
            drop(session);
        }
    }

    /// 等待当前子进程退出并返回退出状态。
    ///
    /// 如果设置了运行超时（[`ProcessSpec::timeout`]），超时后强制杀掉子进程。
    pub async fn wait(&mut self) -> Result<ExitStatus, SupervisorError> {
        let mut child = self.child.take().ok_or(SupervisorError::NotRunning)?;
        let status = match self.spec.timeout {
            Some(timeout) => match tokio::time::timeout(timeout, child.wait()).await {
                Ok(result) => result?,
                Err(_) => {
                    let _ = child.start_kill();
                    child.wait().await?
                }
            },
            None => child.wait().await?,
        };
        self.record_exit(&status);
        Ok(status)
    }

    fn record_exit(&mut self, status: &ExitStatus) {
        use std::os::unix::process::ExitStatusExt;
        let code = status.code();
        let signal = status.signal();
        if self.stop_requested {
            let _ = self.state_tx.send(ProcessState::Stopped);
        } else {
            let _ = self.state_tx.send(ProcessState::Exited { code, signal });
        }
        self.pid = None;
        self.close_host_session();
    }

    /// 请求优雅停止：向子进程发送 `SIGTERM`，等待 `grace_period`，超时后发送 `SIGKILL`。
    ///
    /// 注意：不要在同时运行 [`ManagedProcess::run`] 的任务里调用本方法；
    /// 此时应使用 [`ManagedProcess::stop_handle`] 发送停止请求。
    pub async fn request_stop(&mut self) -> Result<(), SupervisorError> {
        self.stop_requested = true;
        let Some(pid) = self.pid else {
            return Err(SupervisorError::NotRunning);
        };
        let _ = self.state_tx.send(ProcessState::Stopping);
        signal_process_group(pid, libc::SIGTERM);
        let grace = self.spec.grace_period;
        let mut child = self.child.take().ok_or(SupervisorError::NotRunning)?;
        match tokio::time::timeout(grace, child.wait()).await {
            Ok(result) => {
                let status = result?;
                self.record_exit(&status);
            }
            Err(_) => {
                signal_process_group(pid, libc::SIGKILL);
                let _ = child.start_kill();
                let status = child.wait().await?;
                self.record_exit(&status);
            }
        }
        Ok(())
    }

    /// 立即强杀当前子进程（不等待宽限期）。
    pub async fn kill_now(&mut self) -> Result<(), SupervisorError> {
        self.stop_requested = true;
        let Some(pid) = self.pid else {
            return Err(SupervisorError::NotRunning);
        };
        signal_process_group(pid, libc::SIGKILL);
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
            let status = child.wait().await?;
            self.record_exit(&status);
        }
        Ok(())
    }

    /// 判断退出状态是否应触发重启。
    pub fn should_restart(&self, status: &ExitStatus) -> bool {
        if self.stop_requested {
            return false;
        }
        match self.spec.restart {
            RestartPolicy::Never => false,
            RestartPolicy::Always => true,
            RestartPolicy::OnFailure => !status.success(),
        }
    }

    /// 计算第 `attempt` 次重启前的退避时长（指数增长并封顶）。
    pub fn backoff_delay(&self, attempt: u32) -> Duration {
        let shift = attempt.saturating_sub(1).min(20);
        let factor = 1u64 << shift;
        let base_ms = self.spec.backoff_base.as_millis() as u64;
        let delay_ms = base_ms.saturating_mul(factor);
        let max_ms = self.spec.backoff_max.as_millis() as u64;
        Duration::from_millis(delay_ms.min(max_ms))
    }

    /// 运行完整监管循环：启动后等待退出，按策略与上限进行指数退避重启，
    /// 同时响应 [`StopHandle::request_stop`] 执行优雅停止（SIGTERM → grace → SIGKILL）。
    ///
    /// - 正常退出、收到停止请求或策略为不重启：返回最后一次退出状态；
    /// - 超过 `max_restarts`：进入 [`ProcessState::Failed`] 并返回最后一次退出状态。
    pub async fn run(&mut self) -> Result<ExitStatus, SupervisorError> {
        loop {
            let status = self.wait_or_stop().await?;
            if !self.should_restart(&status) {
                return Ok(status);
            }
            if self.restart_count >= self.spec.max_restarts {
                let _ = self.state_tx.send(ProcessState::Failed(format!(
                    "restart limit {} exhausted",
                    self.spec.max_restarts
                )));
                return Ok(status);
            }
            self.restart_count += 1;
            let delay = self.backoff_delay(self.restart_count);
            let _ = self
                .state_tx
                .send(ProcessState::Restarting { attempt: self.restart_count });
            let deadline = tokio::time::sleep(delay);
            tokio::pin!(deadline);
            tokio::select! {
                _ = &mut deadline => {}
                _ = self.stop_rx.recv() => {
                    self.stop_requested = true;
                    let _ = self.state_tx.send(ProcessState::Stopped);
                    return Ok(status);
                }
            }
            if self.stop_requested {
                return Ok(status);
            }
            self.spawn_once().await?;
        }
    }

    /// 在 `run` 循环里等待当前子进程退出；同时监听 [`StopHandle`] 的停止请求与运行超时。
    async fn wait_or_stop(&mut self) -> Result<ExitStatus, SupervisorError> {
        let timeout = self.spec.timeout;
        let deadline = async move {
            match timeout {
                Some(t) => tokio::time::sleep(t).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(deadline);

        enum Wake {
            Exited(io::Result<ExitStatus>),
            StopRequested,
            TimedOut,
        }

        let wake = {
            let child = self.child.as_mut().ok_or(SupervisorError::NotRunning)?;
            tokio::select! {
                result = child.wait() => Wake::Exited(result),
                _ = &mut deadline => Wake::TimedOut,
                _ = self.stop_rx.recv() => Wake::StopRequested,
            }
        };

        let status = match wake {
            Wake::Exited(result) => result?,
            Wake::TimedOut => {
                let mut child = self.child.take().ok_or(SupervisorError::NotRunning)?;
                let _ = child.start_kill();
                child.wait().await?
            }
            Wake::StopRequested => {
                self.stop_requested = true;
                let _ = self.state_tx.send(ProcessState::Stopping);
                let mut child = self.child.take().ok_or(SupervisorError::NotRunning)?;
                if let Some(pid) = child.id() {
                    signal_process_group(pid, libc::SIGTERM);
                }
                let grace = self.spec.grace_period;
                match tokio::time::timeout(grace, child.wait()).await {
                    Ok(result) => result?,
                    Err(_) => {
                        if let Some(pid) = child.id() {
                            signal_process_group(pid, libc::SIGKILL);
                        }
                        let _ = child.start_kill();
                        child.wait().await?
                    }
                }
            }
        };
        self.child = None;
        self.record_exit(&status);
        Ok(status)
    }

    /// 返回当前持有的 shell 租约引用（若存在）。
    pub fn shell_lease(&self) -> Option<&ShellLease> {
        self.lease.as_ref()
    }

    /// 检查目标程序路径是否存在。
    pub fn program_exists(&self) -> bool {
        Path::new(&self.spec.program).exists()
    }
}

fn signal_process_group(pid: u32, signal: libc::c_int) {
    let pgid = pid as libc::pid_t;
    // SAFETY: signal is a plain kill(2) on the child's own process group (set by process_group(0)).
    unsafe {
        libc::kill(-pgid, signal);
    }
}

impl Drop for ManagedProcess {
    fn drop(&mut self) {
        self.stop_requested = true;
        if let Some(child) = self.child.as_mut() {
            let _ = child.start_kill();
        }
        self.close_host_session();
    }
}

fn spawn_log_reader<R>(reader: R, stream: LogStream, logs: Arc<Mutex<LogBuffer>>)
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut lines = BufReader::new(reader).lines();
        loop {
            match lines.next_line().await {
                Ok(Some(line)) => {
                    if let Ok(mut guard) = logs.lock() {
                        guard.push(LogLine { stream, line });
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    let line = format!("<log read error: {err}>");
                    if let Ok(mut guard) = logs.lock() {
                        guard.push(LogLine { stream, line });
                    }
                    break;
                }
            }
        }
    });
}
