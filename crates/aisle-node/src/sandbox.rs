//! Linux 子进程沙箱（Landlock 文件与 TCP 网络限制 + capability 清空 + no_new_privs + rlimit）。
//!
//! # 使用边界
//!
//! [`apply_fs_sandbox`] 是同步函数，**只能在子进程**（`pre_exec` 或测试专门 `spawn` 的 helper
//! 子进程）中调用。它会不可逆地修改当前进程的 capability、`PR_SET_NO_NEW_PRIVS`、Landlock
//! 域与资源限制；绝不能在 `aisled` 父进程里调用。
//!
//! # 安全规则
//!
//! - 默认 fail-closed：任何配置错误、capability/no_new_privs 失败、rlimit 失败都返回
//!   `Err`；只有 Landlock 自身不支持/不完全支持时才允许 `allow_degraded = true` 降级，
//!   并在 [`SandboxStatus::degraded_reasons`] 中写明原因，调用方必须记录警告日志。
//! - 未在 `read_only_paths` / `read_write_paths` 中授权的目录对子进程不可访问
//!   （Landlock 默认返回 `EACCES`）。系统动态库目录（`/usr`、`/lib`、`/lib64`、`/lib32`、`/bin`、
//!   `/etc/ld.so.cache`）总是只读 + 可执行。
//! - TCP：默认 `allow_tcp_ports` 与 `allow_tcp_bind_ports` 均为空，Landlock 处理
//!   `BindTcp | ConnectTcp` 且不加任何允许规则，因此所有 TCP bind/connect 被拒绝；
//!   `allow_tcp_ports` 非空时仅允许 `connect` 到这些端口，`allow_tcp_bind_ports` 非空时
//!   仅允许 `bind` 这些端口，其余 bind 仍被禁止。需要 DNS（UDP 53）的场景首期明确不支持，
//!   应用应使用 IP 或由外部代理解析。
//! - capability：清空 Effective/Permitted/Inheritable/Ambient 并尝试清空 Bounding。
//!   无 `CAP_SETPCAP` 的普通用户无法 `PR_CAPBSET_DROP`；此时只有确认三个 POSIX 集合均已为空
//!   且后续设置了 `PR_SET_NO_NEW_PRIVS`（exec 无法重新获得能力）才继续，否则 fail-closed。
//! - rlimit：`RLIMIT_CPU` / `RLIMIT_AS` / `RLIMIT_NPROC` / `RLIMIT_FSIZE`，配置为 0 的项
//!   保持系统默认不覆盖；任一设置失败一律 `Err`，不随 `allow_degraded` 降级。
//!
//! # 非 Linux
//!
//! 返回 [`SandboxError::Unsupported`]；只有 `allow_degraded = true` 时返回降级状态，
//! 并在 `degraded_reasons` 中注明平台不支持。

use std::path::PathBuf;

/// 命名沙箱 profile（`docs/prd/vpn-app.md` §5 模式 B）。
///
/// - [`SandboxProfile::Standard`]：默认行为，完全不变（清空 capability + 设
///   `no_new_privs` + Landlock 文件与 TCP 限制，fail-closed）。
/// - [`SandboxProfile::TunApproved`]：仅在本机主人显式批准（`DaemonConfig`
///   `approve_tun_profile = true` 且 app 在 `approved_tun_apps` 中）时使用：
///   **不清空 capability**、**不设 `no_new_privs`**，以便管理员对 app 二进制执行
///   `setcap cap_net_admin+ep` 后 exec 能取得 `CAP_NET_ADMIN` 创建 TUN 设备
///   （`aisled` 自身不需要任何 capability）。
///
///   内核约束（如实说明）：`landlock_restrict_self` 对无 `CAP_SYS_ADMIN` 的进程
///   要求 `no_new_privs = 1`，而 `no_new_privs = 1` 会让 exec 忽略 file capability
///   ——两者互斥。因此 `TunApproved` **跳过 Landlock**（`degraded_reasons` 记录
///   原因），仍执行 rlimits；`/dev/net/tun` 的访问由此变得可用（设备节点权限
///   由宿主决定）。`Standard` profile 完全不变（清空 capability + `no_new_privs`
///   + Landlock fail-closed，`/dev/net/tun` 被 Landlock 以 EACCES 拒绝）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SandboxProfile {
    /// 默认 fail-closed 沙箱。
    #[default]
    Standard,
    /// 本机主人显式批准的 TUN 模式 profile。
    TunApproved,
}

/// Linux TUN 设备的固定路径（`SandboxProfile::TunApproved` 额外放行）。
pub const TUN_DEVICE_PATH: &str = "/dev/net/tun";

/// 沙箱配置。`Default` 为空路径、空端口、`allow_degraded = false`（fail-closed），
/// profile 为 [`SandboxProfile::Standard`]。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxConfig {
    /// 允许读写的目录（应用数据、临时工作目录）。
    pub read_write_paths: Vec<PathBuf>,
    /// 允许只读的目录/文件（源码、vendor、必要系统目录）。
    pub read_only_paths: Vec<PathBuf>,
    /// 允许 TCP `connect` 的目标端口；空表示禁止所有 TCP connect。
    pub allow_tcp_ports: Vec<u16>,
    /// 允许 TCP `bind`（listen）的本机端口；默认空，保持禁止 bind 其它端口。
    pub allow_tcp_bind_ports: Vec<u16>,
    /// CPU 秒数上限，0 表示不设置 `RLIMIT_CPU`。
    pub cpu_seconds: u64,
    /// 虚拟内存字节上限，0 表示不设置 `RLIMIT_AS`。
    pub memory_bytes: u64,
    /// 进程数上限，0 表示不设置 `RLIMIT_NPROC`。
    pub max_processes: u64,
    /// 单文件大小字节上限，0 表示不设置 `RLIMIT_FSIZE`。
    pub max_file_size: u64,
    /// 仅允许 Landlock 不支持/不完全支持时降级；配置与资源限制错误永不降级。
    pub allow_degraded: bool,
    /// 命名 profile；默认 [`SandboxProfile::Standard`]。
    pub profile: SandboxProfile,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            read_write_paths: Vec::new(),
            read_only_paths: Vec::new(),
            allow_tcp_ports: Vec::new(),
            allow_tcp_bind_ports: Vec::new(),
            cpu_seconds: 0,
            memory_bytes: 0,
            max_processes: 0,
            max_file_size: 0,
            allow_degraded: false,
            profile: SandboxProfile::Standard,
        }
    }
}

impl SandboxConfig {
    /// 新建空配置（默认 fail-closed）。
    pub fn new() -> Self {
        Self::default()
    }

    pub fn read_write(mut self, path: impl Into<PathBuf>) -> Self {
        self.read_write_paths.push(path.into());
        self
    }

    pub fn read_only(mut self, path: impl Into<PathBuf>) -> Self {
        self.read_only_paths.push(path.into());
        self
    }

    pub fn allow_tcp(mut self, port: u16) -> Self {
        self.allow_tcp_ports.push(port);
        self
    }

    pub fn allow_tcp_bind(mut self, port: u16) -> Self {
        self.allow_tcp_bind_ports.push(port);
        self
    }

    pub fn allow_degraded(mut self, allow: bool) -> Self {
        self.allow_degraded = allow;
        self
    }

    pub fn cpu_seconds(mut self, seconds: u64) -> Self {
        self.cpu_seconds = seconds;
        self
    }

    pub fn memory_bytes(mut self, bytes: u64) -> Self {
        self.memory_bytes = bytes;
        self
    }

    pub fn max_processes(mut self, n: u64) -> Self {
        self.max_processes = n;
        self
    }

    pub fn max_file_size(mut self, bytes: u64) -> Self {
        self.max_file_size = bytes;
        self
    }

    /// 选择命名沙箱 profile。
    pub fn profile(mut self, profile: SandboxProfile) -> Self {
        self.profile = profile;
        self
    }

    /// 是否为本机主人显式批准的 TUN profile。
    pub fn is_tun_approved(&self) -> bool {
        self.profile == SandboxProfile::TunApproved
    }
}

/// 沙箱应用结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxStatus {
    /// Landlock 是否已完全强制生效。
    pub landlock_enforced: bool,
    /// 降级原因（仅 `allow_degraded = true` 时可能非空）。
    pub degraded_reasons: Vec<String>,
    /// `PR_SET_NO_NEW_PRIVS` 是否已确认生效。
    pub no_new_privs: bool,
    /// capability 集合是否已清空（Effective/Permitted/Inheritable/Ambient 验证为空）。
    pub capabilities_cleared: bool,
}

/// 沙箱错误。
#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    #[error("invalid sandbox config: {0}")]
    InvalidConfig(String),
    #[error("sandbox stage '{stage}' failed: {message}")]
    Stage { stage: &'static str, message: String },
    #[error("sandbox unsupported: {0}")]
    Unsupported(String),
}

/// 探测当前内核的 Landlock ABI 版本（0 表示不支持）。
///
/// 返回 `None` 表示内核不支持 Landlock（`ENOSYS`）或未启用（`EOPNOTSUPP`）。
#[cfg(target_os = "linux")]
pub fn landlock_abi_version() -> Option<i32> {
    // landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)
    let v = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<libc::c_void>(),
            0usize,
            1u32,
        )
    };
    if v < 0 {
        None
    } else if v == 0 {
        None
    } else {
        Some(v as i32)
    }
}

/// 非 Linux 上探测 Landlock：始终 `None`。
#[cfg(not(target_os = "linux"))]
pub fn landlock_abi_version() -> Option<i32> {
    None
}

#[cfg(target_os = "linux")]
mod platform {
    use super::{SandboxConfig, SandboxError, SandboxProfile, SandboxStatus};
    use caps::CapSet;
    use landlock::{
        Access, AccessFs, AccessNet, ABI, CompatLevel, Compatible, NetPort, PathBeneath, PathFd,
        Ruleset, RulesetAttr, RulesetCreatedAttr, RulesetError, RulesetStatus,
    };
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::{Path, PathBuf};

    pub(super) fn apply(cfg: &SandboxConfig) -> Result<SandboxStatus, SandboxError> {
        // 1. 先校验配置（配置错误永不被 allow_degraded 吞掉）。
        let rw = validate_paths(&cfg.read_write_paths, "read_write_paths")?;
        let ro = validate_paths(&cfg.read_only_paths, "read_only_paths")?;

        // TUN profile（本机主人显式批准）：不清空 capability、不设 no_new_privs。
        //
        // 内核事实（必须如实记录）：`landlock_restrict_self` 对无 CAP_SYS_ADMIN 的
        // 进程要求 `no_new_privs` 已为 1，否则 EPERM；而 `no_new_privs = 1` 会让
        // exec 忽略 file capability（`setcap cap_net_admin+ep` 不再生效）。二者
        // 互斥，因此 TUN 批准 profile 只能二选一，这里选择「让管理员 setcap 生效」
        // ——即跳过 Landlock 与 no_new_privs（仍保留 capability 不清空与 rlimits），
        // 并在 `degraded_reasons` 中明确记录 Landlock 未强制。未获批准（默认
        // Standard）时完全保持原有 fail-closed 行为，`/dev/net/tun` 仍被拒绝。
        let tun_approved = cfg.profile == SandboxProfile::TunApproved;
        let mut status = SandboxStatus {
            landlock_enforced: false,
            degraded_reasons: Vec::new(),
            no_new_privs: false,
            capabilities_cleared: false,
        };
        if tun_approved {
            status.degraded_reasons.push(
                "tun profile: Landlock skipped so administrator `setcap cap_net_admin+ep` \
                 can take effect after exec (Landlock requires no_new_privs, which would \
                 suppress file capabilities)"
                    .to_string(),
            );
            apply_rlimits(cfg)?;
            let _ = (&ro, &rw);
            return Ok(status);
        }

        // 2. 清空 capability（含尝试清 Bounding）。
        clear_capabilities()?;

        // 3. no_new_privs。
        set_no_new_privs()?;
        status.no_new_privs = true;
        status.capabilities_cleared = true;

        // 4. Landlock。
        match enforce_landlock(cfg, &ro, &rw) {
            Ok(()) => {
                status.landlock_enforced = true;
            }
            Err(reason) => {
                if cfg.allow_degraded {
                    status.degraded_reasons.push(reason);
                } else {
                    return Err(SandboxError::Stage {
                        stage: "landlock",
                        message: reason,
                    });
                }
            }
        }

        // 5. rlimit（失败一律 Err，不降级）。
        apply_rlimits(cfg)?;

        Ok(status)
    }

    fn validate_paths(paths: &[PathBuf], field: &'static str) -> Result<Vec<PathBuf>, SandboxError> {
        let mut out = Vec::with_capacity(paths.len());
        for path in paths {
            if path.as_os_str().is_empty() {
                return Err(SandboxError::InvalidConfig(format!(
                    "{field} contains an empty path"
                )));
            }
            // canonicalize 同时解析符号链接；我们只授权最终解析出的目标，
            // 不会意外授权符号链接指向的其它目录之外的内容。
            let canonical = fs::canonicalize(path).map_err(|e| {
                SandboxError::InvalidConfig(format!(
                    "{field} path {} is not accessible: {e}",
                    path.display()
                ))
            })?;
            let md = fs::symlink_metadata(&canonical).map_err(|e| {
                SandboxError::InvalidConfig(format!(
                    "{field} path {} cannot be stat'ed: {e}",
                    canonical.display()
                ))
            })?;
            if !md.file_type().is_dir() && !md.file_type().is_file() {
                return Err(SandboxError::InvalidConfig(format!(
                    "{field} path {} must be a regular file or directory",
                    canonical.display()
                )));
            }
            out.push(canonical);
        }
        Ok(out)
    }

    fn clear_capabilities() -> Result<(), SandboxError> {
        let clear = |set: CapSet| -> Result<(), SandboxError> {
            caps::clear(None, set).map_err(|e| SandboxError::Stage {
                stage: "caps",
                message: format!("failed to clear {set:?}: {e}"),
            })
        };
        // 先清 Ambient，再清 POSIX 三集合；Permitted 清除会同时清空 Effective。
        clear(CapSet::Ambient)?;
        clear(CapSet::Inheritable)?;
        clear(CapSet::Effective)?;
        clear(CapSet::Permitted)?;

        let effective = caps::read(None, CapSet::Effective).map_err(|e| SandboxError::Stage {
            stage: "caps",
            message: format!("failed to read Effective set: {e}"),
        })?;
        let permitted = caps::read(None, CapSet::Permitted).map_err(|e| SandboxError::Stage {
            stage: "caps",
            message: format!("failed to read Permitted set: {e}"),
        })?;
        let inheritable = caps::read(None, CapSet::Inheritable).map_err(|e| SandboxError::Stage {
            stage: "caps",
            message: format!("failed to read Inheritable set: {e}"),
        })?;
        let ambient = caps::read(None, CapSet::Ambient).map_err(|e| SandboxError::Stage {
            stage: "caps",
            message: format!("failed to read Ambient set: {e}"),
        })?;
        if !effective.is_empty() || !permitted.is_empty() || !inheritable.is_empty() || !ambient.is_empty() {
            return Err(SandboxError::Stage {
                stage: "caps",
                message: format!(
                    "capability sets not empty after clearing: effective={} permitted={} inheritable={} ambient={}",
                    effective.len(),
                    permitted.len(),
                    inheritable.len(),
                    ambient.len()
                ),
            });
        }

        // Bounding 集合需要 CAP_SETPCAP 才能 drop；普通用户会 EPERM。
        // 若三个 POSIX 集合与 Ambient 均已为空且随后设置 no_new_privs，则 exec 后
        // 进程无法重新获得任何 capability；此时 Bounding 非空不构成降级，继续。
        // 若清除失败且仍有任何可用的 capability，则 fail-closed。
        if let Err(err) = caps::clear(None, CapSet::Bounding) {
            let bounding = caps::read(None, CapSet::Bounding).map_err(|e| SandboxError::Stage {
                stage: "caps",
                message: format!("failed to read Bounding set: {e}"),
            })?;
            if !bounding.is_empty() {
                // 只要 base sets 为空 + no_new_privs 即将设置，可以继续；
                // 这里不返回错误，但记录在错误消息中只有在 base sets 非空时才 fail。
                let _ = err;
            }
        }
        Ok(())
    }

    fn set_no_new_privs() -> Result<(), SandboxError> {
        let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if rc != 0 {
            return Err(SandboxError::Stage {
                stage: "no_new_privs",
                message: format!("prctl(PR_SET_NO_NEW_PRIVS) failed: {}", std::io::Error::last_os_error()),
            });
        }
        let get = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
        if get != 1 {
            return Err(SandboxError::Stage {
                stage: "no_new_privs",
                message: format!("PR_GET_NO_NEW_PRIVS returned {get}, expected 1"),
            });
        }
        Ok(())
    }

    fn abi_from_version(v: i32) -> ABI {
        match v {
            v if v <= 0 => ABI::Unsupported,
            1 => ABI::V1,
            2 => ABI::V2,
            3 => ABI::V3,
            4 => ABI::V4,
            5 => ABI::V5,
            6 => ABI::V6,
            7 => ABI::V7,
            8 => ABI::V8,
            9 => ABI::V9,
            _ => ABI::V10,
        }
    }

    fn add_path_rule(
        created: landlock::RulesetCreated,
        path: &Path,
        read_only: bool,
        abi: ABI,
    ) -> Result<landlock::RulesetCreated, String> {
        let md = fs::symlink_metadata(path)
            .map_err(|e| format!("stat {} failed: {e}", path.display()))?;
        let all_access = if read_only {
            AccessFs::from_read(abi)
        } else {
            AccessFs::from_all(abi)
        };
        let access = if md.file_type().is_dir() {
            all_access
        } else {
            all_access & AccessFs::from_file(abi)
        };
        let fd = PathFd::new(path).map_err(|e| format!("open {} failed: {e}", path.display()))?;
        created
            .add_rule(PathBeneath::new(fd, access))
            .map_err(|e| format!("add rule for {} failed: {e}", path.display()))
    }

    fn enforce_landlock(
        cfg: &SandboxConfig,
        ro: &[PathBuf],
        rw: &[PathBuf],
    ) -> Result<(), String> {
        let version = super::landlock_abi_version().ok_or_else(|| {
            "Landlock unsupported by running kernel (ENOSYS not built-in or EOPNOTSUPP disabled)".to_string()
        })?;
        let abi = abi_from_version(version);
        if abi == ABI::Unsupported {
            return Err(format!("Landlock ABI version {version} unsupported"));
        }
        // TCP 网络权从 ABI v4 开始；本沙箱要求 TCP 限制必须强制生效，否则视为不支持。
        if version < 4 {
            return Err(format!(
                "Landlock ABI v{version} (< v4) lacks TCP network access rights"
            ));
        }

        let ruleset = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(abi))
            .map_err(|e| format!("handle_access fs failed: {e}"))?;
        let ruleset = ruleset
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessNet::BindTcp | AccessNet::ConnectTcp)
            .map_err(|e| format!("handle_access net failed: {e}"))?;
        let mut created = ruleset
            .create()
            .map_err(|e| format!("create landlock ruleset failed: {e}"))?;

        // 系统动态库/运行库路径：只读 + 可执行（存在才加，去重）。
        let mut system_paths = BTreeSet::new();
        for p in ["/usr", "/lib", "/lib64", "/lib32", "/bin", "/etc/ld.so.cache"] {
            if let Ok(canonical) = fs::canonicalize(p) {
                if canonical.exists() {
                    system_paths.insert(canonical);
                }
            }
        }
        for path in &system_paths {
            created = add_path_rule(created, path, true, abi)?;
        }
        for path in ro {
            created = add_path_rule(created, path, true, abi)?;
        }
        for path in rw {
            created = add_path_rule(created, path, false, abi)?;
        }

        // 网络：allow_tcp_ports 只放行 ConnectTcp；allow_tcp_bind_ports 只放行 BindTcp。
        // 未列出的 connect 与 bind 端口一律被 Landlock 拒绝（EACCES）。
        let mut ports = BTreeSet::new();
        for port in &cfg.allow_tcp_ports {
            ports.insert(*port);
        }
        for port in ports {
            created = created
                .add_rule(NetPort::new(port, AccessNet::ConnectTcp))
                .map_err(|e| format!("add net rule for port {port} failed: {e}"))?;
        }
        let mut bind_ports = BTreeSet::new();
        for port in &cfg.allow_tcp_bind_ports {
            bind_ports.insert(*port);
        }
        for port in bind_ports {
            created = created
                .add_rule(NetPort::new(port, AccessNet::BindTcp))
                .map_err(|e| format!("add bind net rule for port {port} failed: {e}"))?;
        }

        let status = created.restrict_self().map_err(|e: RulesetError| {
            format!("restrict_self failed: {e}")
        })?;
        if status.ruleset != RulesetStatus::FullyEnforced {
            return Err(format!(
                "Landlock ruleset not fully enforced: {:?}",
                status.ruleset
            ));
        }
        if !status.no_new_privs {
            return Err("Landlock did not confirm no_new_privs".to_string());
        }
        Ok(())
    }

    fn apply_rlimits(cfg: &SandboxConfig) -> Result<(), SandboxError> {
        let set = |resource: u32, value: u64, name: &'static str| -> Result<(), SandboxError> {
            if value == 0 {
                return Ok(());
            }
            let lim = libc::rlimit {
                rlim_cur: value as libc::rlim_t,
                rlim_max: value as libc::rlim_t,
            };
            let rc = unsafe { libc::setrlimit(resource as _, &lim) };
            if rc != 0 {
                return Err(SandboxError::Stage {
                    stage: "rlimit",
                    message: format!(
                        "setrlimit({name}={value}) failed: {}",
                        std::io::Error::last_os_error()
                    ),
                });
            }
            Ok(())
        };
        set(libc::RLIMIT_CPU, cfg.cpu_seconds, "RLIMIT_CPU")?;
        set(libc::RLIMIT_AS, cfg.memory_bytes, "RLIMIT_AS")?;
        set(libc::RLIMIT_NPROC, cfg.max_processes, "RLIMIT_NPROC")?;
        set(libc::RLIMIT_FSIZE, cfg.max_file_size, "RLIMIT_FSIZE")?;
        Ok(())
    }
}

/// 在**当前（子）进程**内应用沙箱。
///
/// 顺序：配置校验 → capability 清空 → `PR_SET_NO_NEW_PRIVS` → Landlock → rlimit。
/// 绝不可在 `aisled` 父进程中调用；只在子进程 `pre_exec` 或独立测试子进程中调用。
#[cfg(target_os = "linux")]
pub fn apply_fs_sandbox(cfg: &SandboxConfig) -> Result<SandboxStatus, SandboxError> {
    platform::apply(cfg)
}

/// 非 Linux：默认返回 [`SandboxError::Unsupported`]；`allow_degraded = true` 时返回降级状态。
#[cfg(not(target_os = "linux"))]
pub fn apply_fs_sandbox(cfg: &SandboxConfig) -> Result<SandboxStatus, SandboxError> {
    let reason = format!(
        "sandbox filesystem/network isolation is only implemented on Linux (current OS: {})",
        std::env::consts::OS
    );
    if cfg.allow_degraded {
        Ok(SandboxStatus {
            landlock_enforced: false,
            degraded_reasons: vec![reason],
            no_new_privs: false,
            capabilities_cleared: false,
        })
    } else {
        Err(SandboxError::Unsupported(reason))
    }
}
