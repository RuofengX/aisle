//! 真实黑盒端到端：3 个真实 `aisled` + 本进程 `aisle-vpn`（proxy 模式）+
//! 手写 SOCKS5 客户端 `CONNECT <C 的虚拟 IPv6>:<echo 端口>` → 断言回显正确。
//!
//! 需要外部提供已编译的二进制（不属于本 crate 的测试依赖）：
//! - `AISLE_E2E_CLI`：`aisle` CLI 二进制路径（用 `aisle dev up` 创建 3 节点集群）；
//! - `AISLE_E2E_AISLED`：`aisled` 二进制路径。
//! 二者未设置时打印提示并返回（不假成功）；设好时跑完整 3 节点 + 代理回显。
//! 节点配置由测试直接写 `config.json`（含 `preapproved_capabilities` 预批准 `net:l3`）。

use std::fs;
use std::net::{Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn env_path(key: &str) -> Option<PathBuf> {
    std::env::var_os(key).map(PathBuf::from).filter(|p| p.is_file())
}

fn reserve_tcp_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

/// 手写 SOCKS5 CONNECT（IPv6 目标）。返回 (已建立连接, 回复码)。
fn socks5_connect(proxy: SocketAddr, target: Ipv6Addr, port: u16) -> Result<TcpStream, String> {
    let mut s = TcpStream::connect(proxy).map_err(|e| format!("connect proxy: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    use std::io::{Read, Write};
    s.write_all(&[0x05, 0x01, 0x00]).map_err(|e| e.to_string())?;
    let mut greet = [0u8; 2];
    s.read_exact(&mut greet).map_err(|e| e.to_string())?;
    if greet != [0x05, 0x00] {
        return Err(format!("unexpected greeting reply {greet:?}"));
    }
    let mut req = vec![0x05, 0x01, 0x00, 0x04];
    req.extend_from_slice(&target.octets());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).map_err(|e| e.to_string())?;
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).map_err(|e| e.to_string())?;
    if reply[1] != 0x00 {
        return Err(format!("socks5 reply code 0x{:02x}", reply[1]));
    }
    Ok(s)
}

fn wait_http(url: &str, want_ok: bool, timeout: Duration) -> Option<String> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(out) = Command::new("curl")
            .args(["-s", "-w", "\n%{http_code}", "-m", "2", url])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout).to_string();
                let ok = text.trim_end().ends_with("200");
                if ok == want_ok {
                    return Some(text);
                }
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    None
}

#[test]
fn proxy_socks5_connect_to_member_virtual_ipv6_echoes() {
    let Some(cli) = env_path("AISLE_E2E_CLI") else {
        eprintln!("skipping: set AISLE_E2E_CLI + AISLE_E2E_AISLED to run the real 3-node SOCKS5 e2e");
        return;
    };
    let Some(aisled) = env_path("AISLE_E2E_AISLED") else {
        eprintln!("skipping: set AISLE_E2E_CLI + AISLE_E2E_AISLED to run the real 3-node SOCKS5 e2e");
        return;
    };
    let app_bin = PathBuf::from(env!("CARGO_BIN_EXE_aisle-vpn"));

    // 1. 目标 echo 服务（本测试进程内监听 127.0.0.1:<echo_port>；
    //    节点的 `LoopbackTcpDialer` 会拨它）。
    let echo_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    let _echo = std::thread::spawn(move || {
        for _ in 0..16 {
            if let Ok((mut s, _)) = echo_listener.accept() {
                std::thread::spawn(move || {
                    use std::io::{Read, Write};
                    let mut buf = [0u8; 2048];
                    loop {
                        match s.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) => {
                                if s.write_all(&buf[..n]).is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                });
            }
        }
    });

    // 2. 用真实 `aisle dev up` 创建 3 节点集群。
    //    显式用 `/tmp`（不用 `std::env::temp_dir()`：终端/沙箱的 TMPDIR 可能是
    //    短命目录）；节点配置里的 socket 路径也需在 SUN_LEN 内。
    //    为了在**首次启动前**就把节点配置写好（避免重启 dev Raft 集群，那是临时
    //    Raft 状态，重启会丢 quorum），用一个小 wrapper 脚本：`aisle dev up` 先把
    //    配置写盘再执行 `--aisled-bin`，wrapper 在 exec 前补上：
    //    - node-0：`preapproved_capabilities: {"aisle-vpn": ["net:l3"]}`（本机主人预批准）；
    //    - node-1/node-2：`vpn_allowed_tcp_ports: [echo_port]`（目标节点白名单）。
    let state_dir = PathBuf::from(format!(
        "/tmp/av-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    ));
    fs::create_dir_all(&state_dir).unwrap();
    let wrapper = state_dir.join("aisled-wrapper.sh");
    // 用 python 脚本文件（而不是命令行内嵌）避免多层引号转义。
    let patch_script = state_dir.join("patch-config.py");
    fs::write(
        &patch_script,
        format!(
            "import json, sys\np = sys.argv[1]\ncfg = json.load(open(p))\nidx = cfg.get('node_index', 0)\nif idx == 0:\n    cfg['preapproved_capabilities'] = {{'aisle-vpn': ['net:l3']}}\nelse:\n    cfg['vpn_allowed_tcp_ports'] = [{echo_port}]\njson.dump(cfg, open(p, 'w'))\n"
        ),
    )
    .unwrap();
    fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\n# $1=--config $2=<path>；首次 exec 前将节点主人配置写入 config.json。\npython3 '{script}' \"$2\" || exit 1\nexec '{aisled}' \"$@\"\n",
            script = patch_script.display(),
            aisled = aisled.display(),
        ),
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let status = Command::new(&cli)
        .args([
            "dev",
            "up",
            "--nodes",
            "3",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--aisled-bin",
            wrapper.to_str().unwrap(),
            "--timeout",
            "40s",
            "--plain",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("spawn aisle dev up");
    assert!(status.success(), "aisle dev up failed");
    // 等三节点管理 socket 就绪（配置已由 wrapper 在首次 exec 前写入）。
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if (0..3).all(|i| state_dir.join(format!("node-{i}/aisled.sock")).exists()) {
            break;
        }
        assert!(Instant::now() < deadline, "dev nodes not ready");
        std::thread::sleep(Duration::from_millis(200));
    }

    // 4. 在 node-0 上直接拉起本 app（proxy 模式）——不经发布，用 node-0 的 runtime socket。
    //    目标 C 的虚拟 IPv6 通过 /status 向 node-0 app 查询（app 自己从 NetInfo 拿到）。
    let socks_port = reserve_tcp_port();
    let port_http = reserve_tcp_port();
    let runtime_sock = state_dir
        .join("node-0/instances/default/runtime.sock");
    let mut app = Command::new(&app_bin)
        .env("AISLE_RUNTIME_SOCKET", &runtime_sock)
        .env("AISLE_INSTANCE_ID", "default")
        .env("AISLE_APP_ID", "aisle-vpn")
        .env("AISLE_SERVICE_NAME", "vpn")
        .env("PORT", port_http.to_string())
        .env("VPN_MODE", "proxy")
        .env("VPN_PROXY_PORT", socks_port.to_string())
        .env("VPN_DNS_LISTEN", format!("127.0.0.1:{}", reserve_tcp_port()))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn aisle-vpn");

    // 5. 等 `/_/ready` 200（隧道 + OpenStream 接口已就绪），再拉 /status。
    let ready_url = format!("http://127.0.0.1:{port_http}/_/ready");
    if wait_http(&ready_url, true, Duration::from_secs(30)).is_none() {
        let _ = app.kill();
        panic!("app /_/ready did not become 200 in proxy mode");
    }
    let status_url = format!("http://127.0.0.1:{port_http}/status");
    let status_text = match wait_http(&status_url, true, Duration::from_secs(10)) {
        Some(s) => s,
        None => {
            let _ = app.kill();
            panic!("/status not available");
        }
    };
    // 从 /status 中找 peers 的虚拟 IPv6 与自身名称（app 不暴露 peers 时用 `prefix` + 推算）。
    // 简化：/status 含 `virtual_ipv6`（本节点）与 `dns.records`（成员列表：name→ipv6）。
    let prefix_hex = status_text
        .split("\"prefix_hex\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("prefix_hex in /status")
        .to_string();
    let prefix = u64::from_str_radix(&prefix_hex, 16).expect("prefix hex");
    let member_ips: Vec<Ipv6Addr> = status_text
        .split("\"ipv6\":\"")
        .skip(1)
        .filter_map(|s| s.split('"').next().and_then(|v| v.parse().ok()))
        .collect();
    let self_ip: Ipv6Addr = status_text
        .split("\"virtual_ipv6\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .and_then(|v| v.parse().ok())
        .expect("virtual_ipv6 in /status");
    // 目标：不是本节点的那个成员（任意选一个其它成员）。
    let target_ip = member_ips
        .iter()
        .copied()
        .find(|ip| *ip != self_ip && ((u128::from(*ip) >> 64) as u64) == prefix)
        .expect("a member ipv6 distinct from self in /status dns.records");

    // 6. 手写 SOCKS5 客户端：`CONNECT target_ip:echo_port`，发数据断言回显。
    eprintln!(
        "[e2e] SOCKS5 CONNECT {target_ip}:{echo_port} via 127.0.0.1:{socks_port} (self={self_ip})"
    );
    let mut socks = socks5_connect(
        SocketAddr::from(([127, 0, 0, 1], socks_port)),
        target_ip,
        echo_port,
    );
    use std::io::{Read, Write};
    match socks.as_mut() {
        Ok(stream) => {
            let payload = b"hello-over-socks5-open-stream";
            stream.write_all(payload).expect("socks write");
            stream.flush().ok();
            let mut got = vec![0u8; payload.len()];
            stream.read_exact(&mut got).expect("socks read echo");
            assert_eq!(&got, payload, "socks echo mismatch");
            eprintln!("[e2e] SOCKS5 echo OK: {:?}", payload);
            // 半关闭：关写方向后服务端应读到 EOF 并关连接。
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let mut tail = Vec::new();
            let _ = stream.read_to_end(&mut tail);
        }
        Err(e) => {
            let _ = app.kill();
            panic!("SOCKS5 CONNECT to {target_ip}:{echo_port} failed: {e}");
        }
    }

    // 7. 清理：dev down --purge、杀 app、删临时目录。
    let _ = app.kill();
    let _ = app.wait();
    let _ = Command::new(&cli)
        .args(["dev", "down", "--purge", "--state-dir", state_dir.to_str().unwrap(), "--plain"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = fs::remove_dir_all(&state_dir);
    // echo 监听线程不 join（它阻塞在 accept 上）——测试结束随进程退出。
}

/// 真实 DNS bind 失败 → `/_/ready` 503 `dns_bind_failed` → 释放端口后退避重绑
/// 成功、`/_/ready` 恢复 200。不需要真 aisled（用一个本机 mock 太麻烦）：
/// 这里用真实 3 节点集群的最小版，验证 DNS 状态机。
#[test]
fn dns_bind_failure_backs_off_and_recovers_when_port_frees() {
    let Some(cli) = env_path("AISLE_E2E_CLI") else {
        eprintln!("skipping: set AISLE_E2E_CLI + AISLE_E2E_AISLED");
        return;
    };
    let Some(aisled) = env_path("AISLE_E2E_AISLED") else {
        eprintln!("skipping: set AISLE_E2E_CLI + AISLE_E2E_AISLED");
        return;
    };
    let app_bin = PathBuf::from(env!("CARGO_BIN_EXE_aisle-vpn"));

    let state_dir = PathBuf::from(format!(
        "/tmp/av-dns-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    ));
    // 用与 proxy 测试相同的 wrapper：node-0 预批准 net:l3。
    fs::create_dir_all(&state_dir).unwrap();
    let patch_script = state_dir.join("patch-config.py");
    fs::write(
        &patch_script,
        "import json, sys\np = sys.argv[1]\ncfg = json.load(open(p))\nif cfg.get('node_index', 0) == 0:\n    cfg['preapproved_capabilities'] = {'aisle-vpn': ['net:l3']}\njson.dump(cfg, open(p, 'w'))\n",
    )
    .unwrap();
    let wrapper = state_dir.join("aisled-wrapper.sh");
    fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\npython3 '{script}' \"$2\" || exit 1\nexec '{aisled}' \"$@\"\n",
            script = patch_script.display(),
            aisled = aisled.display(),
        ),
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let status = Command::new(&cli)
        .args([
            "dev",
            "up",
            "--nodes",
            "3",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--aisled-bin",
            wrapper.to_str().unwrap(),
            "--timeout",
            "40s",
            "--plain",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("spawn aisle dev up");
    assert!(status.success(), "aisle dev up failed");
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if (0..3).all(|i| state_dir.join(format!("node-{i}/aisled.sock")).exists()) {
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(200));
    }

    // 先占住 DNS 端口（UDP+TCP 都要占）。
    let dns_port = reserve_tcp_port();
    let held_tcp = TcpListener::bind(("127.0.0.1", dns_port)).unwrap();
    let held_udp = std::net::UdpSocket::bind(("127.0.0.1", dns_port)).unwrap();

    let port_http = reserve_tcp_port();
    let socks_port = reserve_tcp_port();
    let mut app = Command::new(&app_bin)
        .env(
            "AISLE_RUNTIME_SOCKET",
            state_dir.join("node-0/instances/default/runtime.sock"),
        )
        .env("AISLE_INSTANCE_ID", "default")
        .env("AISLE_APP_ID", "aisle-vpn")
        .env("AISLE_SERVICE_NAME", "vpn")
        .env("PORT", port_http.to_string())
        .env("VPN_MODE", "proxy")
        .env("VPN_PROXY_PORT", socks_port.to_string())
        .env("VPN_DNS_ENABLED", "true")
        .env("VPN_DNS_LISTEN", format!("127.0.0.1:{dns_port}"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn aisle-vpn");

    // 预期：DNS 绑不上 → `/_/ready` 503 且 body 含 dns_bind_failed。
    let ready_url = format!("http://127.0.0.1:{port_http}/_/ready");
    let mut saw_bind_failed = false;
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Ok(out) = Command::new("curl")
            .args(["-s", "-m", "2", &ready_url])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout).to_string();
            if text.contains("dns_bind_failed") {
                saw_bind_failed = true;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(
        saw_bind_failed,
        "expected /_/ready 503 with dns_bind_failed while DNS port is occupied"
    );

    // 释放端口：app 的退避重绑（1s→2s→4s→封顶 10s）应最终绑上并使 /_/ready 200。
    drop(held_tcp);
    drop(held_udp);
    let ready = wait_http(&ready_url, true, Duration::from_secs(30));
    if ready.is_none() {
        let _ = app.kill();
        panic!("/_/ready did not recover to 200 after DNS port was freed");
    }

    let _ = app.kill();
    let _ = app.wait();
    let _ = Command::new(&cli)
        .args(["dev", "down", "--purge", "--state-dir", state_dir.to_str().unwrap(), "--plain"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = fs::remove_dir_all(&state_dir);
}
