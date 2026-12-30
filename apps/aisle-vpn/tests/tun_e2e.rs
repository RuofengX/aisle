//! 真实 TUN 模式端到端（需要 Linux `unshare -Urn` 获得的 `CAP_NET_ADMIN`）：
//! 3 个真实 `aisled` + 本 app（`VPN_MODE=tun`）在 `unshare -Urn` 里启动：
//! `tun_mode_approved=true` 前提：节点配置了 `approve_tun_profile: true` 且
//! `approved_tun_apps: ["aisle-vpn"]`。断言 `/_/ready` 200 且 body 含 `tun_ready`，
//! TUN 设备确实存在且带了本节点的虚拟 IPv6 `/128`。
//!
//! 与 `proxy_socks5_e2e.rs` 一样由 `AISLE_E2E_CLI` / `AISLE_E2E_AISLED` 门控；
//! 未设置时直接打印 skip。若 `unshare -Urn` 不可用也跳过（并打印原因）。

use std::fs;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn env_path(key: &str) -> Option<std::path::PathBuf> {
    std::env::var_os(key)
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_file())
}

#[test]
fn tun_mode_reaches_ready_inside_user_netns() {
    // 1. 检查 unshare -Urn 是否可用。
    let unshare_ok = Command::new("unshare")
        .args(["-Urn", "true"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !unshare_ok {
        eprintln!("skipping: unshare -Urn not available on this host (needs userns + CAP_NET_ADMIN in the new netns)");
        return;
    }
    let Some(cli) = env_path("AISLE_E2E_CLI") else {
        eprintln!("skipping: set AISLE_E2E_CLI + AISLE_E2E_AISLED");
        return;
    };
    let Some(aisled) = env_path("AISLE_E2E_AISLED") else {
        eprintln!("skipping: set AISLE_E2E_CLI + AISLE_E2E_AISLED");
        return;
    };
    let app_bin = std::path::PathBuf::from(env!("CARGO_BIN_EXE_aisle-vpn"));

    // 2. 3 节点 dev 集群（wrapper 在首次启动前写好 approve_tun_profile 与 approved_tun_apps）。
    let state_dir = std::path::PathBuf::from(format!(
        "/tmp/av-tun-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    ));
    fs::create_dir_all(&state_dir).unwrap();
    let patch_script = state_dir.join("patch-config.py");
    fs::write(
        &patch_script,
        "import json, sys\np = sys.argv[1]\ncfg = json.load(open(p))\nif cfg.get('node_index', 0) == 0:\n    cfg['approve_tun_profile'] = True\n    cfg['approved_tun_apps'] = ['aisle-vpn', 'vpn']\n    cfg['preapproved_capabilities'] = {'aisle-vpn': ['net:l3']}\njson.dump(cfg, open(p, 'w'))\n",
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
        assert!(Instant::now() < deadline, "dev nodes not ready");
        std::thread::sleep(Duration::from_millis(200));
    }

    // 3. 在 unshare -Urn 里跑 app（tun 模式）：netns 里的 127.0.0.1 与宿主隔离，
    //    因此在同一脚本里 curl app 的 `/_/ready` 与 `ip -6 addr show aisle0`。
    let port_http = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let socks_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let dns_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let inner = state_dir.join("inner.sh");
    let out_file = state_dir.join("inner.out");
    fs::write(
        &inner,
        format!(
            r#"#!/bin/sh
ip link set lo up
AISLE_RUNTIME_SOCKET='{sock}' AISLE_INSTANCE_ID=default AISLE_APP_ID=aisle-vpn AISLE_SERVICE_NAME=vpn PORT={port_http} VPN_MODE=tun VPN_PROXY_PORT={socks_port} \
VPN_DNS_ENABLED=true VPN_DNS_LISTEN=127.0.0.1:{dns_port} '{app}' > {out} 2>&1 &
APP_PID=$!
i=0
while [ $i -lt 120 ]; do
  body=$(curl -s -m 1 http://127.0.0.1:{port_http}/_/ready 2>/dev/null)
  case "$body" in
    *tun_ready*) echo "READY:$body"; break ;;
    *)
      if [ $i -ge 40 ]; then echo "LAST:$body"; fi ;;
  esac
  sleep 0.5; i=$((i+1))
done
ip -6 addr show dev aisle0 2>&1 | head -5
kill $APP_PID 2>/dev/null
wait $APP_PID 2>/dev/null
"#,
            sock = state_dir
                .join("node-0/instances/default/runtime.sock")
                .display(),
            app = app_bin.display(),
            out = out_file.display(),
        ),
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&inner, fs::Permissions::from_mode(0o755)).unwrap();
    }

    let out = Command::new("unshare")
        .args(["-Urn", inner.to_str().unwrap()])
        .output()
        .expect("run unshare -Urn");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let app_log = fs::read_to_string(&out_file).unwrap_or_default();
    eprintln!("[tun-e2e] netns stdout:\n{stdout}\n--- app log tail:\n{}", app_log);

    // 4. 断言：`/_/ready` 200 (`tun_ready device=...`)，且 `aisle0` 带了虚拟 IPv6。
    assert!(
        stdout.contains("READY:ready: tun_ready"),
        "expected tun mode /_/ready 200 tun_ready inside unshare -Urn; got: {stdout}; app log: {app_log}"
    );
    assert!(
        stdout.contains("aisle0") && stdout.contains("inet6"),
        "expected aisle0 with an IPv6 address inside netns; got: {stdout}"
    );

    // 5. 清理。
    let _ = Command::new(&cli)
        .args(["dev", "down", "--purge", "--state-dir", state_dir.to_str().unwrap(), "--plain"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = fs::remove_dir_all(&state_dir);
}
