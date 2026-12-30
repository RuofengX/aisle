#![cfg(target_os = "linux")]
//! Linux 子进程沙箱集成测试。
//!
//! 所有 `apply_fs_sandbox` 调用都在独立 `spawn` 的 helper 子进程（本测试二进制自身，
//! `#[ignore]` 专用测试 + `--exact`）中运行，父测试进程永不调用它，并验证父进程在
//! 子进程施加沙箱后仍可读取秘密文件、其 `NoNewPrivs` 与 capability 状态保持不变。

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aisle_node::sandbox::{
    apply_fs_sandbox, landlock_abi_version, SandboxConfig, SandboxError, SandboxProfile,
};

fn unique_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = env::temp_dir().join(format!(
        "aisle-sandbox-test-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_helper(test_name: &str, envs: &[(&str, String)]) -> Output {
    let exe = env::current_exe().unwrap();
    let mut cmd = Command::new(exe);
    cmd.args(["--exact", test_name, "--ignored", "--nocapture"]);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.stdin(Stdio::null());
    cmd.output().expect("spawn helper")
}

fn stdout_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn proc_status_field(field: &str) -> String {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    status
        .lines()
        .find(|l| l.starts_with(field))
        .map(|l| l.trim().to_string())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Helper 子进程（只能由下面的测试通过 --ignored --exact 启动）
// ---------------------------------------------------------------------------

/// 在子进程中应用沙箱：读授权文件应成功，读秘密文件应失败（EACCES），
/// 且 `PR_GET_NO_NEW_PRIVS` 必须为 1。
#[test]
#[ignore]
fn helper_read_checks() {
    let allowed_dir = PathBuf::from(env::var("AISLE_SB_ALLOWED_DIR").unwrap());
    let allowed_file = PathBuf::from(env::var("AISLE_SB_ALLOWED_FILE").unwrap());
    let secret_file = PathBuf::from(env::var("AISLE_SB_SECRET_FILE").unwrap());

    let cfg = SandboxConfig::new().read_write(allowed_dir.clone());
    match apply_fs_sandbox(&cfg) {
        Ok(status) => {
            println!(
                "SB_STATUS landlock={} nnp={} caps={} degraded={:?}",
                status.landlock_enforced, status.no_new_privs, status.capabilities_cleared, status.degraded_reasons
            );
        }
        Err(err) => {
            println!("SB_APPLY_ERR {err}");
            return;
        }
    }
    let nnp = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
    println!("NNP_PRCTL={nnp}");

    match fs::read_to_string(&allowed_file) {
        Ok(content) => println!("ALLOWED_OK {}", content.trim()),
        Err(e) => println!("ALLOWED_ERR errno={:?}", e.raw_os_error()),
    }
    match fs::read_to_string(&secret_file) {
        Ok(content) => println!("SECRET_OK {}", content.trim()),
        Err(e) => println!("SECRET_ERR errno={:?}", e.raw_os_error()),
    }
}

/// 在子进程中应用沙箱后尝试连接两个端口：AISLE_SB_PORT_ALLOWED 应成功，
/// AISLE_SB_PORT_DENIED 应被 Landlock 拒绝（EACCES）。若 AISLE_SB_PORT_ALLOWED 为空则
/// 只尝试 denied（用于 allow_tcp_ports 为空的场景，期望 EACCES）。
#[test]
#[ignore]
fn helper_net_checks() {
    let allowed_port: Option<u16> = env::var("AISLE_SB_PORT_ALLOWED")
        .ok()
        .and_then(|s| s.parse().ok());
    let denied_port: u16 = env::var("AISLE_SB_PORT_DENIED").unwrap().parse().unwrap();

    let mut cfg = SandboxConfig::new();
    if let Some(port) = allowed_port {
        cfg = cfg.allow_tcp(port);
    }
    match apply_fs_sandbox(&cfg) {
        Ok(status) => println!("SB_STATUS landlock={} nnp={}", status.landlock_enforced, status.no_new_privs),
        Err(err) => {
            println!("SB_APPLY_ERR {err}");
            return;
        }
    }
    let nnp = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
    println!("NNP_PRCTL={nnp}");

    if let Some(port) = allowed_port {
        match TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            Duration::from_millis(500),
        ) {
            Ok(_stream) => println!("CONNECT_OK {port}"),
            Err(e) => println!("CONNECT_ERR {port} errno={:?}", e.raw_os_error()),
        }
    }
    match TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], denied_port)),
        Duration::from_millis(500),
    ) {
        Ok(_stream) => println!("CONNECT_OK {denied_port}"),
        Err(e) => println!("CONNECT_ERR {denied_port} errno={:?}", e.raw_os_error()),
    }
}

/// 子进程尝试向授权目录写入超过 max_file_size 的数据，应被 RLIMIT_FSIZE 阻止
/// （SIGXFSZ 杀死进程或写入返回 EFBIG）。
#[test]
#[ignore]
fn helper_rlimit_fsize() {
    let allowed_dir = PathBuf::from(env::var("AISLE_SB_ALLOWED_DIR").unwrap());
    let out_file = PathBuf::from(env::var("AISLE_SB_OUT_FILE").unwrap());
    let max = env::var("AISLE_SB_MAX_FSIZE").unwrap().parse::<u64>().unwrap();

    let cfg = SandboxConfig::new()
        .read_write(allowed_dir)
        .max_file_size(max);
    match apply_fs_sandbox(&cfg) {
        Ok(_) => println!("APPLIED"),
        Err(err) => {
            println!("SB_APPLY_ERR {err}");
            return;
        }
    }
    let mut f = fs::File::create(&out_file).unwrap();
    let data = vec![b'x'; 4096];
    match f.write_all(&data) {
        Ok(()) => {
            let _ = f.flush();
            println!("WROTE_FULL");
        }
        Err(e) => println!("WRITE_ERR errno={:?}", e.raw_os_error()),
    }
}

/// 验证配置路径错误在 fail-closed 与 allow_degraded 下都被拒绝（配置错误永不降级）。
#[test]
#[ignore]
fn helper_config_errors() {
    let missing = PathBuf::from("/aisle-definitely-does-not-exist-sandbox-path");
    for allow_degraded in [false, true] {
        let cfg = SandboxConfig::new()
            .read_only(missing.clone())
            .allow_degraded(allow_degraded);
        match apply_fs_sandbox(&cfg) {
            Ok(status) => println!(
                "CFG_UNEXPECTED_OK allow_degraded={allow_degraded} landlock={} degraded={:?}",
                status.landlock_enforced, status.degraded_reasons
            ),
            Err(SandboxError::InvalidConfig(msg)) => {
                println!("CFG_INVALID allow_degraded={allow_degraded} msg={msg}")
            }
            Err(err) => println!("CFG_OTHER_ERR allow_degraded={allow_degraded} err={err}"),
        }
    }
}

/// 在无任何路径授权、默认配置（allow_degraded=false）下应用沙箱：
/// 若内核支持则必须强制生效；若不支持则必须返回 Err（fail-closed）。
/// 另以 allow_degraded=true 再跑一次，不支持时返回降级状态并给出原因。
#[test]
#[ignore]
fn helper_default_policy() {
    match apply_fs_sandbox(&SandboxConfig::new()) {
        Ok(status) => println!(
            "DEFAULT_OK landlock={} nnp={} caps={} degraded={:?}",
            status.landlock_enforced, status.no_new_privs, status.capabilities_cleared, status.degraded_reasons
        ),
        Err(err) => println!("DEFAULT_ERR {err}"),
    }
}

#[test]
#[ignore]
fn helper_default_policy_degraded() {
    match apply_fs_sandbox(&SandboxConfig::new().allow_degraded(true)) {
        Ok(status) => println!(
            "DEGRADED_OK landlock={} degraded={:?}",
            status.landlock_enforced, status.degraded_reasons
        ),
        Err(err) => println!("DEGRADED_ERR {err}"),
    }
}

/// tun profile helper：在子进程内应用 `SandboxProfile::TunApproved`，报告
/// Landlock / no_new_privs 状态、能否打开 `/dev/net/tun`，以及默认 Standard
/// profile 下 `/dev/net/tun` 是否被拒绝。
#[test]
#[ignore]
fn helper_tun_profile_checks() {
    let mode = env::var("AISLE_SB_PROFILE").unwrap_or_else(|_| "tun".to_string());
    let cfg = if mode == "tun" {
        SandboxConfig::new().profile(SandboxProfile::TunApproved)
    } else {
        SandboxConfig::new()
    };
    match apply_fs_sandbox(&cfg) {
        Ok(status) => println!(
            "TUN_SB_STATUS mode={mode} landlock={} nnp={} caps={}",
            status.landlock_enforced, status.no_new_privs, status.capabilities_cleared
        ),
        Err(err) => {
            println!("TUN_SB_APPLY_ERR mode={mode} {err}");
            return;
        }
    }
    let nnp = unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) };
    println!("TUN_NNP={nnp}");
    match fs::OpenOptions::new().read(true).write(true).open("/dev/net/tun") {
        Ok(f) => {
            drop(f);
            println!("TUN_OPEN_OK");
        }
        Err(e) => println!("TUN_OPEN_ERR errno={:?}", e.raw_os_error()),
    }
}

// ---------------------------------------------------------------------------
// 真正的测试（父进程，绝不调用 apply_fs_sandbox）
// ---------------------------------------------------------------------------

fn assert_kernel_supports_sandbox() -> Option<i32> {
    let version = landlock_abi_version();
    match version {
        Some(v) if v >= 4 => Some(v),
        Some(v) => {
            eprintln!(
                "SKIP: kernel Landlock ABI v{v} (< v4) does not support TCP network access rights"
            );
            None
        }
        None => {
            eprintln!(
                "SKIP: kernel does not support Landlock (not built-in ENOSYS or disabled EOPNOTSUPP at boot via CONFIG_LSM/lsm=)"
            );
            None
        }
    }
}

#[test]
fn kernel_capability_report_and_fail_closed_default() {
    let version = landlock_abi_version();
    println!("kernel Landlock ABI version: {version:?}");
    let out = run_helper("helper_default_policy", &[]);
    let text = stdout_of(&out);
    println!("helper default policy output:\n{text}");

    if let Some(v) = version.filter(|v| *v >= 4) {
        // 支持的内核：必须真正强制。
        assert!(
            text.contains("DEFAULT_OK landlock=true nnp=true caps=true"),
            "expected fully enforced sandbox on Landlock ABI v{v}, got:\n{text}"
        );
        assert!(out.status.success());
    } else {
        // 不支持的内核：默认 fail-closed，必须返回错误而不是伪装成功。
        assert!(
            text.contains("DEFAULT_ERR"),
            "expected fail-closed error on unsupported kernel, got:\n{text}"
        );
        let out = run_helper("helper_default_policy_degraded", &[]);
        let text = stdout_of(&out);
        println!("helper degraded policy output:\n{text}");
        assert!(
            text.contains("DEGRADED_OK landlock=false degraded=[\""),
            "expected explicit degraded status on unsupported kernel, got:\n{text}"
        );
    }
}

#[test]
fn config_errors_are_rejected_even_with_allow_degraded() {
    let out = run_helper("helper_config_errors", &[]);
    let text = stdout_of(&out);
    println!("helper config errors output:\n{text}");
    assert!(
        text.contains("CFG_INVALID allow_degraded=false"),
        "missing fail-closed config error:\n{text}"
    );
    assert!(
        text.contains("CFG_INVALID allow_degraded=true"),
        "config error must not be downgraded by allow_degraded:\n{text}"
    );
    assert!(!text.contains("CFG_UNEXPECTED_OK"), "unexpected success:\n{text}");
}

#[test]
fn sandbox_enforces_file_reads_without_affecting_parent() {
    if assert_kernel_supports_sandbox().is_none() {
        return;
    }

    let allowed_dir = unique_dir("allowed");
    let secret_dir = unique_dir("secret");
    let allowed_file = allowed_dir.join("a.txt");
    let secret_file = secret_dir.join("b.txt");
    fs::write(&allowed_file, "allowed-data\n").unwrap();
    fs::write(&secret_file, "top-secret\n").unwrap();

    let nnp_before = proc_status_field("NoNewPrivs:");
    let cap_before: Vec<String> = fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .filter(|l| l.starts_with("Cap"))
        .map(|s| s.to_string())
        .collect();

    let out = run_helper(
        "helper_read_checks",
        &[
            ("AISLE_SB_ALLOWED_DIR", allowed_dir.display().to_string()),
            ("AISLE_SB_ALLOWED_FILE", allowed_file.display().to_string()),
            ("AISLE_SB_SECRET_FILE", secret_file.display().to_string()),
        ],
    );
    let text = stdout_of(&out);
    println!("helper read checks output:\n{text}");
    assert!(out.status.success(), "helper failed: {:?}", out.status);
    assert!(
        text.contains("SB_STATUS landlock=true nnp=true caps=true"),
        "sandbox not fully enforced:\n{text}"
    );
    assert!(text.contains("NNP_PRCTL=1"), "no_new_privs not active in child:\n{text}");
    assert!(text.contains("ALLOWED_OK allowed-data"), "child could not read allowed file:\n{text}");
    assert!(
        text.contains("SECRET_ERR errno=Some(13)"),
        "child should get EACCES reading secret file:\n{text}"
    );
    assert!(!text.contains("SECRET_OK"), "secret leaked to sandboxed child:\n{text}");

    // 父进程完全不受影响。
    assert_eq!(fs::read_to_string(&secret_file).unwrap(), "top-secret\n");
    assert_eq!(proc_status_field("NoNewPrivs:"), nnp_before);
    let cap_after: Vec<String> = fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .filter(|l| l.starts_with("Cap"))
        .map(|s| s.to_string())
        .collect();
    assert_eq!(cap_before, cap_after);
    assert_eq!(proc_status_field("NoNewPrivs:"), "NoNewPrivs:\t0");
    assert_eq!(unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) }, 0);

    let _ = fs::remove_dir_all(&allowed_dir);
    let _ = fs::remove_dir_all(&secret_dir);
}

fn start_listener() -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.write_all(b"ok");
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(10)),
                Err(_) => break,
            }
        }
    });
    (port, handle)
}

#[test]
fn sandbox_blocks_tcp_by_default_and_allows_only_listed_port() {
    if assert_kernel_supports_sandbox().is_none() {
        return;
    }

    // 两个监听端口：一个将被允许，一个始终不允许。
    let (port_allowed, handle_allowed) = start_listener();
    let (port_denied, handle_denied) = start_listener();

    // 1) allow_tcp_ports 为空：两个端口都应被拒绝（EACCES）。
    let out = run_helper(
        "helper_net_checks",
        &[("AISLE_SB_PORT_DENIED", port_denied.to_string())],
    );
    let text = stdout_of(&out);
    println!("helper net empty output:\n{text}");
    assert!(out.status.success());
    assert!(text.contains("SB_STATUS landlock=true"), "sandbox not enforced:\n{text}");
    assert!(
        text.contains(&format!("CONNECT_ERR {port_denied} errno=Some(13)")),
        "TCP connect should be denied with EACCES when allow_tcp_ports is empty:\n{text}"
    );

    // 2) 允许 port_allowed：port_allowed 成功，port_denied 仍 EACCES。
    let out = run_helper(
        "helper_net_checks",
        &[
            ("AISLE_SB_PORT_ALLOWED", port_allowed.to_string()),
            ("AISLE_SB_PORT_DENIED", port_denied.to_string()),
        ],
    );
    let text = stdout_of(&out);
    println!("helper net allowed output:\n{text}");
    assert!(out.status.success());
    assert!(text.contains("SB_STATUS landlock=true"), "sandbox not enforced:\n{text}");
    assert!(
        text.contains(&format!("CONNECT_OK {port_allowed}")),
        "allowed port should be connectable:\n{text}"
    );
    assert!(
        text.contains(&format!("CONNECT_ERR {port_denied} errno=Some(13)")),
        "unlisted port should be denied:\n{text}"
    );

    let _ = handle_allowed.join();
    let _ = handle_denied.join();
    // 第二个监听线程可能仍在阻塞 accept：设置 nonblocking? 为避免挂住测试，detach（不 join）。
    let _ = handle_denied;
}

#[test]
fn sandbox_rlimit_fsize_prevents_oversized_file() {
    if assert_kernel_supports_sandbox().is_none() {
        return;
    }
    let allowed_dir = unique_dir("fsize");
    let out_file = allowed_dir.join("out.bin");
    let max = 1024u64;
    let out = run_helper(
        "helper_rlimit_fsize",
        &[
            ("AISLE_SB_ALLOWED_DIR", allowed_dir.display().to_string()),
            ("AISLE_SB_OUT_FILE", out_file.display().to_string()),
            ("AISLE_SB_MAX_FSIZE", max.to_string()),
        ],
    );
    let text = stdout_of(&out);
    println!("helper rlimit fsize output:\n{text}");
    assert!(text.contains("APPLIED"), "sandbox did not apply:\n{text}");
    assert!(!text.contains("WROTE_FULL"), "write beyond RLIMIT_FSIZE succeeded:\n{text}");
    let size = fs::metadata(&out_file).map(|m| m.len()).unwrap_or(0);
    assert!(size <= max, "file size {size} exceeds max_file_size {max}");
    // RLIMIT_FSIZE 超限时内核发送 SIGXFSZ，默认终止进程；若被捕获则 write 返回 EFBIG/非成功退出。
    if out.status.success() {
        assert!(text.contains("WRITE_ERR"), "helper exited 0 without write error:\n{text}");
    }
    let _ = fs::remove_dir_all(&allowed_dir);
}

#[test]
fn non_sandbox_control_process_can_read_secret() {
    // 对照组：未施加沙箱的普通子进程可读取秘密文件。
    if assert_kernel_supports_sandbox().is_none() {
        return;
    }
    let secret_dir = unique_dir("control");
    let secret_file = secret_dir.join("b.txt");
    fs::write(&secret_file, "control-visible\n").unwrap();
    let mut f = fs::File::open(&secret_file).unwrap();
    let mut buf = String::new();
    f.read_to_string(&mut buf).unwrap();
    assert_eq!(buf, "control-visible\n");
    let _ = fs::remove_dir_all(&secret_dir);
}

/// 子进程内应用沙箱后尝试 bind 授权端口与未授权端口。
#[test]
#[ignore]
fn helper_bind_port_checks() {
    let allowed_port: u16 = env::var("AISLE_SB_BIND_ALLOWED").unwrap().parse().unwrap();
    let denied_port: u16 = env::var("AISLE_SB_BIND_DENIED").unwrap().parse().unwrap();

    let cfg = SandboxConfig::new().allow_tcp_bind(allowed_port);
    match apply_fs_sandbox(&cfg) {
        Ok(status) => println!("SB_STATUS landlock={} nnp={}", status.landlock_enforced, status.no_new_privs),
        Err(err) => {
            println!("SB_APPLY_ERR {err}");
            return;
        }
    }
    match TcpListener::bind(("127.0.0.1", allowed_port)) {
        Ok(l) => {
            drop(l);
            println!("BIND_ALLOWED_OK {allowed_port}");
        }
        Err(e) => println!("BIND_ALLOWED_ERR errno={:?}", e.raw_os_error()),
    }
    match TcpListener::bind(("127.0.0.1", denied_port)) {
        Ok(l) => {
            drop(l);
            println!("BIND_DENIED_OK {denied_port}");
        }
        Err(e) => println!("BIND_DENIED_ERR errno={:?}", e.raw_os_error()),
    }
}

#[test]
fn sandbox_tcp_bind_allowlist_allows_only_specified_port_and_keeps_parent_unrestricted() {
    if assert_kernel_supports_sandbox().is_none() {
        return;
    }
    let reserve = |p: u16| -> u16 {
        TcpListener::bind(("127.0.0.1", p)).unwrap().local_addr().unwrap().port()
    };
    let allowed = reserve(0);
    let mut denied = reserve(0);
    while denied == allowed {
        denied = reserve(0);
    }

    let nnp_before = proc_status_field("NoNewPrivs:");
    let out = run_helper(
        "helper_bind_port_checks",
        &[
            ("AISLE_SB_BIND_ALLOWED", allowed.to_string()),
            ("AISLE_SB_BIND_DENIED", denied.to_string()),
        ],
    );
    let text = stdout_of(&out);
    println!("helper bind port checks output:\n{text}");
    assert!(out.status.success(), "helper failed: {text}");
    assert!(text.contains("SB_STATUS landlock=true nnp=true"), "landlock not enforced:\n{text}");
    assert!(text.contains(&format!("BIND_ALLOWED_OK {allowed}")), "allowed bind failed:\n{text}");
    assert!(text.contains("BIND_DENIED_ERR errno=Some(13)"), "denied bind was not rejected with EACCES:\n{text}");
    assert!(!text.contains("BIND_DENIED_OK"), "unauthorized bind unexpectedly succeeded:\n{text}");

    // 父进程本身未被限制：同一未授权端口现在可以由父进程正常 bind。
    assert_eq!(proc_status_field("NoNewPrivs:"), nnp_before);
    let parent_listener = TcpListener::bind(("127.0.0.1", denied)).expect("parent bind must stay unrestricted");
    drop(parent_listener);
}

#[test]
fn tun_profile_allows_tun_device_without_clearing_caps_and_standard_stays_fail_closed() {
    if assert_kernel_supports_sandbox().is_none() {
        return;
    }
    if !PathBuf::from("/dev/net/tun").exists() {
        eprintln!("SKIP: /dev/net/tun not present on this machine");
        return;
    }

    // 默认 Standard profile：清空 capability、设 no_new_privs，且 /dev/net/tun
    // 不在只读系统路径里（Landlock 默认 EACCES）。
    let out = run_helper("helper_tun_profile_checks", &[("AISLE_SB_PROFILE", "standard".into())]);
    let text = stdout_of(&out);
    println!("standard profile helper output:\n{text}");
    assert!(out.status.success(), "standard helper failed: {text}");
    assert!(
        text.contains("TUN_SB_STATUS mode=standard landlock=true nnp=true caps=true"),
        "standard profile must stay fail-closed:\n{text}"
    );
    assert!(text.contains("TUN_NNP=1"), "standard profile must set no_new_privs:\n{text}");
    assert!(
        text.contains("TUN_OPEN_ERR errno=Some(13)"),
        "standard profile must deny /dev/net/tun with EACCES:\n{text}"
    );
    assert!(!text.contains("TUN_OPEN_OK"), "standard profile opened /dev/net/tun:\n{text}");

    // TunApproved profile：不清 capability、不设 no_new_privs（以便管理员对 app
    // 二进制 setcap 后 exec 能取得 CAP_NET_ADMIN）。内核要求 Landlock 必须先有
    // no_new_privs，故该 profile 跳过 Landlock（landlock=false），但仍执行 rlimits。
    let out = run_helper("helper_tun_profile_checks", &[("AISLE_SB_PROFILE", "tun".into())]);
    let text = stdout_of(&out);
    println!("tun profile helper output:\n{text}");
    assert!(out.status.success(), "tun helper failed: {text}");
    assert!(
        text.contains("TUN_SB_STATUS mode=tun landlock=false nnp=false caps=false"),
        "tun profile must skip Landlock and keep caps/nnp:\n{text}"
    );
    assert!(text.contains("TUN_NNP=0"), "tun profile must not set no_new_privs:\n{text}");
}
