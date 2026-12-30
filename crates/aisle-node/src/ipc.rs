//! 本机 IPC：私有管理 socket 与每实例预绑定的私有 socket 对。
//!
//! 约定（见 `docs/prd/authz.md` 第 8 节）：
//! - 管理 socket 目录权限 `0700`、socket 文件权限 `0660`，仅允许本机授权用户访问；
//! - 绝不开管理 TCP 监听；
//! - 每个应用实例由 supervisor 预创建一条已连接的私有 socket 对，宿主保留父端，
//!   子端通过 `AISLE_RUNTIME_FD`（十进制 fd）与 `AISLE_INSTANCE_ID` 交给子进程。
//!   子进程天然绑定到该实例；`SO_PEERCRED` 仅作辅助审计，不作为唯一认证依据。

use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

/// 宿主注入给子进程的私有 socket fd 环境变量名。
pub const ENV_RUNTIME_FD: &str = "AISLE_RUNTIME_FD";
/// 宿主注入给子进程的实例 ID 环境变量名。
pub const ENV_INSTANCE_ID: &str = "AISLE_INSTANCE_ID";

/// 把实例 ID 映射为 `instances/` 下的目录名（唯一的单点定义）。
///
/// `instance_id` 可能是 `app-revision-hash-...` 这种超长名字（长度远超
/// `SUN_LEN` 的 108 字节限制，直接拿它拼 `instances/<id>/service.sock` 会在
/// `bind()` 时 `EINVAL`）。规则：
/// - 短（≤48 字节）、不含路径分隔符、仅 `[A-Za-z0-9._-]`、非 `.`/`..` → 原样使用；
/// - 否则（超长、或可能不安全的字符） → `i-` + BLAKE3(instance_id) 的 32 位 hex。
///
/// 所有拼 `instances/<dir>/...` 的地方（`daemon.rs`、`data_plane.rs`、
/// `publish_launcher.rs`、`sys_service.rs`）必须统一用这个 helper，避免两边
/// 路径不一致。
pub fn instance_dir_name(instance_id: &str) -> String {
    let safe = !instance_id.is_empty()
        && instance_id.len() <= 48
        && instance_id != "."
        && instance_id != ".."
        && instance_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.');
    if safe {
        instance_id.to_string()
    } else {
        format!("i-{}", &blake3::hash(instance_id.as_bytes()).to_hex()[..32])
    }
}

/// 实例私有目录 `instances/<dir>`（统一使用 [`instance_dir_name`] 截短/哈希）。
pub fn instance_dir(state_dir: &Path, instance_id: &str) -> PathBuf {
    state_dir.join("instances").join(instance_dir_name(instance_id))
}

/// 管理 socket 所在目录权限。
pub const MANAGEMENT_DIR_MODE: u32 = 0o700;
/// 管理 socket 文件权限。
pub const MANAGEMENT_SOCKET_MODE: u32 = 0o660;

/// `SO_PEERCRED` 读到的对端进程凭据（仅作审计辅助）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

/// 创建或校验一个仅属主可访问（`0700`）的私有运行目录。
///
/// - 目录不存在则以 `0700` 创建（不递归创建父目录）；
/// - 已存在时必须是属主为当前 euid 的真实目录（非符号链接），并强制设为 `0700`；
/// - 属主不匹配或其他文件类型均拒绝。
pub fn prepare_socket_dir(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(md) => {
            if md.file_type().is_symlink() || !md.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("management socket dir {} is not a real directory", dir.display()),
                ));
            }
            let euid = unsafe { libc::geteuid() };
            if md.uid() != euid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "management socket dir {} is owned by uid {}, expected {euid}",
                        dir.display(),
                        md.uid()
                    ),
                ));
            }
            fs::set_permissions(dir, Permissions::from_mode(MANAGEMENT_DIR_MODE))?;
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            DirBuilder::new()
                .mode(MANAGEMENT_DIR_MODE)
                .create(dir)
                .map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("failed to create private socket dir {}: {e}", dir.display()),
                    )
                })?;
            fs::set_permissions(dir, Permissions::from_mode(MANAGEMENT_DIR_MODE))?;
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// 在已准备好的私有目录（`0700`）内绑定管理用 Unix socket（权限 `0660`）。
///
/// 安全约束：
/// - 父目录必须已存在、属主为当前 euid 且权限恰好为 `0700`；
/// - 目标路径若已存在，只允许是属主为当前 euid 的旧 socket（视为上次残留并安全清理）；
/// - 任何普通文件、目录、符号链接或他人 socket 都拒绝覆盖；
/// - 绑定后强制设置 `0660`。
/// - 此处只创建文件系统 socket，绝不创建任何 TCP 监听。
pub fn bind_management_listener(path: &Path) -> io::Result<UnixListener> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("management socket path {} has no parent directory", path.display()),
        )
    })?;

    let parent_md = fs::symlink_metadata(parent).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("management socket dir {} is not accessible: {e}", parent.display()),
        )
    })?;
    if parent_md.file_type().is_symlink() || !parent_md.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("management socket dir {} is not a real directory", parent.display()),
        ));
    }
    let euid = unsafe { libc::geteuid() };
    if parent_md.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "management socket dir {} is owned by uid {}, expected {euid}",
                parent.display(),
                parent_md.uid()
            ),
        ));
    }
    let mode = parent_md.permissions().mode() & 0o777;
    if mode != MANAGEMENT_DIR_MODE {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "management socket dir {} must have mode 0700, found {:04o}",
                parent.display(),
                mode
            ),
        ));
    }

    match fs::symlink_metadata(path) {
        Ok(md) => {
            if md.file_type().is_socket() && md.uid() == euid {
                fs::remove_file(path)?;
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "refusing to replace non-socket path {} (mode {:04o}, uid {})",
                        path.display(),
                        md.permissions().mode() & 0o777,
                        md.uid()
                    ),
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }

    let listener = UnixListener::bind(path).map_err(|e| {
        io::Error::new(e.kind(), format!("failed to bind management socket {}: {e}", path.display()))
    })?;
    fs::set_permissions(path, Permissions::from_mode(MANAGEMENT_SOCKET_MODE))?;
    Ok(listener)
}

/// 把已绑定的标准 Unix 监听器转为 tokio 监听器（需在 Tokio 运行时内调用）。
pub fn into_tokio_listener(listener: UnixListener) -> io::Result<tokio::net::UnixListener> {
    if tokio::runtime::Handle::try_current().is_err() {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            "into_tokio_listener must be called inside a Tokio runtime",
        ));
    }
    listener.set_nonblocking(true)?;
    tokio::net::UnixListener::from_std(listener)
}

/// 读取已连接 Unix socket 的对端凭据（Linux `SO_PEERCRED`）。
///
/// 仅作审计辅助；实例身份认证依靠预绑定私有 socket fd 的独占传递。
pub fn peer_credentials_fd(fd: RawFd) -> io::Result<PeerCredentials> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(PeerCredentials {
        pid: cred.pid,
        uid: cred.uid,
        gid: cred.gid,
    })
}

/// 读取标准 Unix stream 的对端凭据。
pub fn peer_credentials(stream: &UnixStream) -> io::Result<PeerCredentials> {
    peer_credentials_fd(stream.as_raw_fd())
}

/// 读取 tokio Unix stream 的对端凭据。
pub fn peer_credentials_tokio(stream: &tokio::net::UnixStream) -> io::Result<PeerCredentials> {
    peer_credentials_fd(stream.as_raw_fd())
}

/// 一个实例的预创建私有 socket 对。
///
/// 所有权约定：
/// - `parent` 归宿主（`aisled`）所有，用于承载与实例之间的 gRPC 连接；
/// - `child` 是待传给子进程的一端；spawn 成功后宿主必须调用 [`RuntimePair::close_child_end`]
///   或消费方法（[`RuntimePair::into_parent`] / [`RuntimePair::into_parent_tokio`]）关闭自己持有的副本；
/// - spawn 失败时直接 drop 该结构会关闭两端。
#[derive(Debug)]
pub struct RuntimePair {
    instance_id: String,
    parent: UnixStream,
    child: Option<UnixStream>,
}

impl RuntimePair {
    /// 创建已连接的私有 socket 对，并记录绑定的实例 ID。
    pub fn new(instance_id: impl Into<String>) -> io::Result<Self> {
        let instance_id = instance_id.into();
        if instance_id.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "instance_id must not be empty",
            ));
        }
        let (parent, child) = UnixStream::pair()?;
        let parent_fd = parent.as_raw_fd();
        let child_fd = child.as_raw_fd();
        if parent_fd <= 2 || child_fd <= 2 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "socketpair returned a standard-descriptor fd; cannot pass it to a child",
            ));
        }
        // 明确保证两端默认带 FD_CLOEXEC；只有显式传给子进程的那一端会在 pre_exec 清除。
        set_cloexec(parent_fd, true)?;
        set_cloexec(child_fd, true)?;
        Ok(Self {
            instance_id,
            parent,
            child: Some(child),
        })
    }

    /// 该 socket 对绑定的实例 ID。
    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// 子端原始 fd；子端已关闭时返回错误。
    pub fn child_raw_fd(&self) -> io::Result<RawFd> {
        self.child
            .as_ref()
            .map(|s| s.as_raw_fd())
            .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "child socket end already closed"))
    }

    /// 取得子端的所有权（移出包装结构），用于在测试或外部场景中直接使用。
    pub fn take_child(&mut self) -> Option<UnixStream> {
        self.child.take()
    }

    /// 宿主端引用。
    pub fn parent(&self) -> &UnixStream {
        &self.parent
    }

    /// 宿主端可变引用。
    pub fn parent_mut(&mut self) -> &mut UnixStream {
        &mut self.parent
    }

    /// 关闭宿主进程内的子端副本（spawn 之后必须调用，无论成功失败）。
    pub fn close_child_end(&mut self) {
        self.child.take();
    }

    /// 消费该结构，关闭子端副本并返回宿主端（阻塞标准流）。
    pub fn into_parent(mut self) -> UnixStream {
        self.child.take();
        self.parent
    }

    /// 消费该结构，关闭子端副本并包装为 tokio 流（需在 Tokio 运行时内调用）。
    pub fn into_parent_tokio(mut self) -> io::Result<tokio::net::UnixStream> {
        self.child.take();
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                "into_parent_tokio must be called inside a Tokio runtime",
            ));
        }
        let parent = self.parent;
        parent.set_nonblocking(true)?;
        tokio::net::UnixStream::from_std(parent)
    }
}

/// 一次 spawn 的私有 socket 传递会话。
///
/// 使用顺序：
/// 1. [`SpawnSession::prepare`] 创建 socket 对；
/// 2. [`SpawnSession::configure_command`] 向 `tokio::process::Command` 注入
///    `AISLE_RUNTIME_FD` / `AISLE_INSTANCE_ID`，并在子进程 `pre_exec` 中只对子端 fd
///    清除 `FD_CLOEXEC`（其他 fd 的 CLOEXEC 保持不变）；
/// 3. `spawn()` 之后立刻 [`SpawnSession::close_child_end`] 关闭宿主持有的子端副本；
/// 4. 用 [`SpawnSession::into_parent`] / [`SpawnSession::into_parent_tokio`] 取出宿主端。
pub struct SpawnSession {
    pair: RuntimePair,
    configured_fd: Option<RawFd>,
}

impl SpawnSession {
    /// 为指定实例准备一对新的私有 socket。
    pub fn prepare(instance_id: impl Into<String>) -> io::Result<Self> {
        Ok(Self {
            pair: RuntimePair::new(instance_id)?,
            configured_fd: None,
        })
    }

    /// 实例 ID。
    pub fn instance_id(&self) -> &str {
        self.pair.instance_id()
    }

    /// 取得子端所有权（一般只在测试/宿主端直接托管时用）。
    pub fn take_child(&mut self) -> Option<UnixStream> {
        self.pair.take_child()
    }

    /// 子端原始 fd（用于诊断/测试）。
    pub fn child_raw_fd(&self) -> io::Result<RawFd> {
        self.pair.child_raw_fd()
    }

    /// 向子进程命令注入身份环境变量与 fd 传递逻辑。
    pub fn configure_command(&mut self, cmd: &mut tokio::process::Command) -> io::Result<()> {
        if self.configured_fd.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SpawnSession::configure_command called more than once",
            ));
        }
        let fd = self.pair.child_raw_fd()?;
        cmd.env(ENV_RUNTIME_FD, fd.to_string());
        cmd.env(ENV_INSTANCE_ID, self.pair.instance_id());
        // SAFETY: closure runs after fork in the child process; it only performs async-signal-safe
        // fcntl(2) calls on a dedicated fd owned by this session.
        unsafe {
            cmd.pre_exec(move || {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags < 0 {
                    return Err(io::Error::last_os_error());
                }
                if flags & libc::FD_CLOEXEC == 0 {
                    return Ok(());
                }
                if libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        self.configured_fd = Some(fd);
        Ok(())
    }

    /// spawn 结束后关闭宿主持有的子端副本（spawn 成功失败都要调用）。
    pub fn close_child_end(&mut self) {
        self.pair.close_child_end();
    }

    /// 取出宿主端（阻塞标准流）；子端若尚未关闭会一并关闭。
    pub fn into_parent(self) -> UnixStream {
        self.pair.into_parent()
    }

    /// 取出宿主端并包装为 tokio 流；子端若尚未关闭会一并关闭。
    pub fn into_parent_tokio(self) -> io::Result<tokio::net::UnixStream> {
        self.pair.into_parent_tokio()
    }
}

/// 设置/清除 fd 的 `FD_CLOEXEC` 标志。
pub fn set_cloexec(fd: RawFd, cloexec: bool) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    let new_flags = if cloexec {
        flags | libc::FD_CLOEXEC
    } else {
        flags & !libc::FD_CLOEXEC
    };
    if new_flags != flags && unsafe { libc::fcntl(fd, libc::F_SETFD, new_flags) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// 查询 fd 是否带 `FD_CLOEXEC`。
pub fn has_cloexec(fd: RawFd) -> io::Result<bool> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(flags & libc::FD_CLOEXEC != 0)
}

#[cfg(test)]
mod instance_dir_name_tests {
    use super::{instance_dir, instance_dir_name};
    use std::path::Path;

    #[test]
    fn short_safe_ids_are_kept_verbatim() {
        assert_eq!(instance_dir_name("default"), "default");
        assert_eq!(instance_dir_name("vpn-rev.1_a"), "vpn-rev.1_a");
        assert_eq!(instance_dir_name("main"), "main");
    }

    #[test]
    fn long_or_unsafe_ids_hash_to_short_dir_names() {
        // publish 生成的超长 instance_id（app-rev-hash-...）必须被哈希截短到 34 字符，
        // 否则 `instances/<id>/service.sock` 超过 SUN_LEN。
        let long = format!(
            "vpn-{}-{}-0-d6f31258",
            "a".repeat(40),
            "b".repeat(64)
        );
        let dir = instance_dir_name(&long);
        assert!(dir.starts_with("i-"), "{dir}");
        assert_eq!(dir.len(), 2 + 32);
        assert!(dir.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
        // 确定性：同一 instance_id 总是得到同一目录名。
        assert_eq!(dir, instance_dir_name(&long));
        // 不同 instance_id 得到不同目录名（哈希碰撞可忽）。
        assert_ne!(dir, instance_dir_name(&format!("{long}x")));

        // `.`/`..`/路径分隔符/控制字符 → 哈希。
        for bad in [".", "..", "a/b", "a\\b", "has space", ""] {
            let d = instance_dir_name(bad);
            assert!(d.starts_with("i-"), "{bad:?} -> {d}");
            assert_eq!(d.len(), 34);
        }
        // 超长纯合法字符也要哈希。
        let too_long = "a".repeat(49);
        assert!(instance_dir_name(&too_long).starts_with("i-"));
        assert_eq!(instance_dir_name(&"a".repeat(48)), "a".repeat(48));
    }

    #[test]
    fn instance_dir_is_state_dir_instances_plus_helper() {
        let p = instance_dir(Path::new("/tmp/state"), "main");
        assert_eq!(p, Path::new("/tmp/state/instances/main"));
        let long = "x".repeat(80);
        let p2 = instance_dir(Path::new("/tmp/state"), &long);
        assert_eq!(p2.parent().unwrap(), Path::new("/tmp/state/instances"));
        assert_eq!(p2.file_name().unwrap().to_str().unwrap(), instance_dir_name(&long));
    }
}
