//! 发布编排真实端到端测试：
//! - 零第三方依赖的 std HTTP fixture Git 仓库（Cargo.lock 提交、离线 release 构建）；
//! - 真实 `aisled` 子进程 + UDS gRPC `AdminServiceClient`；
//! - Minisign Ed25519 未信任公钥 / 篡改 bundle / 篡改描述拒绝（且无任何 Ready Revision）；
//! - 两版发布、回滚切流、HTTP 入口真实转发、`AISLE_RUNTIME_FD` 继承验证（`fd-ok`）、Landlock bind 生效；
//! - `DownApp` 停掉子进程与清理私有数据、SIGTERM `aisled` 并 `wait` 回收，最终 `/proc` 断言无残留进程。

use std::collections::BTreeSet;
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use aisle_proto::admin::v1 as admin_pb;
use aisle_proto::admin::v1::admin_service_client::AdminServiceClient;
use aisle_publish::descriptor::{ReleaseDescriptor, FORMAT_VERSION};
use minisign::{KeyAlgorithm, KeyPair, PublicKey};
use tonic::transport::Channel;
use tonic::{Code, Request};

const TEST_TIMEOUT_SECS: u64 = 145;

fn git(repo: &Path, args: &[&str]) {
    let out = std::process::Command::new("git")
        .args(args)
        .current_dir(repo)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn write_fixture_source(repo: &Path, marker: &str) {
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("Cargo.toml"),
        r#"[package]
name = "demo-service"
version = "0.1.0"
edition = "2021"

[[bin]]
name = "demo-service"
path = "src/main.rs"
"#,
    )
    .unwrap();
    fs::write(repo.join(".gitignore"), "/target\n").unwrap();
    fs::write(
        repo.join("compose.yaml"),
        format!(
            "name: demo\nservices:\n  api:\n    command: [\"./demo-service\"]\n    environment:\n      MARKER: \"{marker}\"\n    x-aisle:\n      source: \"./\"\n      scale:\n        min-scale: 1\n        max-scale: 1\n"
        ),
    )
    .unwrap();
    fs::write(
        repo.join("src/main.rs"),
        r#"use std::io::{Read, Write};
use std::net::TcpListener;

extern "C" {
    fn fcntl(fd: i32, cmd: i32) -> i32;
    fn getpeername(fd: i32, addr: *mut std::ffi::c_void, len: *mut u32) -> i32;
}

fn main() {
    let port: u16 = std::env::var("PORT").expect("PORT").parse().expect("u16 port");
    let marker = std::env::var("MARKER").unwrap_or_default();
    let fd_status = match std::env::var("AISLE_RUNTIME_FD").ok().and_then(|s| s.parse::<i32>().ok()) {
        Some(fd) => {
            // SAFETY: F_GETFD (1) 只读取 fd 标志；getpeername 只读 socket 对端地址。
            let rc = unsafe { fcntl(fd, 1) };
            let mut ss = [0u8; 128];
            let mut len = ss.len() as u32;
            let prc = unsafe { getpeername(fd, ss.as_mut_ptr() as *mut std::ffi::c_void, &mut len) };
            if rc >= 0 && prc == 0 {
                "fd-ok fd-sock-ok"
            } else {
                "fd-bad"
            }
        }
        None => "fd-missing",
    };
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind loopback PORT");
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        let mut buf = [0u8; 4096];
        let mut used = 0usize;
        loop {
            match s.read(&mut buf[used..]) {
                Ok(0) => break,
                Ok(n) => {
                    used += n;
                    if used >= buf.len() || buf[..used].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let req = String::from_utf8_lossy(&buf[..used]).to_string();
        let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
        let body = if path == "/_/health" || path == "/_/ready" {
            "ok".to_string()
        } else {
            format!("MARKER={marker} {fd_status} path={path}\n")
        };
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = s.write_all(resp.as_bytes());
        let _ = s.flush();
    }
}
"#,
    )
    .unwrap();
}

fn setup_repo(repo: &Path) -> String {
    fs::create_dir_all(repo).unwrap();
    git(repo, &["init", "-q"]);
    git(repo, &["config", "user.email", "dev@aisle.local"]);
    git(repo, &["config", "user.name", "dev"]);
    git(repo, &["config", "commit.gpgsign", "false"]);
    write_fixture_source(repo, "rev1");
    let lock = std::process::Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(repo)
        .output()
        .expect("cargo generate-lockfile");
    assert!(lock.status.success(), "generate-lockfile failed: {}", String::from_utf8_lossy(&lock.stderr));
    assert!(repo.join("Cargo.lock").is_file());
    git(repo, &["add", "."]);
    git(repo, &["commit", "-qm", "rev1"]);
    head_oid(repo)
}

fn head_oid(repo: &Path) -> String {
    let out = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(repo)
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

struct SignedCase {
    descriptor: ReleaseDescriptor,
    descriptor_bytes: Vec<u8>,
    minisig: String,
    compose_json: Vec<u8>,
    bundle_path: PathBuf,
}

fn make_signed_case(
    repo: &Path,
    bundle_dir: &Path,
    tag: &str,
    version: &str,
    revision_seq: u64,
    kp: &KeyPair,
) -> SignedCase {
    fs::create_dir_all(bundle_dir).unwrap();
    let bundle_path = bundle_dir.join(format!("{tag}.bundle"));
    git(repo, &["bundle", "create", bundle_path.to_str().unwrap(), "HEAD"]);
    let bundle_bytes = fs::read(&bundle_path).unwrap();
    let source_blob_hash = blake3::hash(&bundle_bytes).to_hex().to_string();
    let commit_oid = head_oid(repo);
    let build_digest = blake3::hash(format!("{commit_oid}:{source_blob_hash}:{tag}").as_bytes())
        .to_hex()
        .to_string();

    let descriptor = ReleaseDescriptor {
        format_version: FORMAT_VERSION,
        app_id: "demo".to_string(),
        version: version.to_string(),
        revision_seq,
        commit_oid,
        source_blob_hash,
        vendor_blob_hash: None,
        build_digest,
        requested_capabilities: Vec::new(),
    };
    descriptor.validate().unwrap();
    let descriptor_bytes = descriptor.canonical_bytes().unwrap();
    let minisig = minisign::sign(
        Some(&kp.pk),
        &kp.sk,
        &mut Cursor::new(&descriptor_bytes),
        None,
        None,
    )
    .unwrap()
    .into_string();

    let yaml_text = fs::read_to_string(repo.join("compose.yaml")).unwrap();
    let yaml_val: serde_yaml_ng::Value = serde_yaml_ng::from_str(&yaml_text).unwrap();
    let compose_json = serde_json::to_vec(&serde_json::to_value(yaml_val).unwrap()).unwrap();

    SignedCase { descriptor, descriptor_bytes, minisig, compose_json, bundle_path }
}

impl SignedCase {
    fn publish_req(&self, repo: &Path) -> admin_pb::AppPublishRequest {
        admin_pb::AppPublishRequest {
            compose_path: repo.join("compose.yaml").to_string_lossy().to_string(),
            app_filter: String::new(),
            no_wait: false,
            expected_descriptor: self.descriptor_bytes.clone(),
            minisig_signature: self.minisig.clone(),
            compose_json: self.compose_json.clone(),
            source_bundle_path: self.bundle_path.to_string_lossy().to_string(),
            bundle_ticket: String::new(),
        }
    }
}

fn reserve_udp_port() -> u16 {
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap().port()
}

/// 找出 `/proc/<pid>/exe` 位于指定目录树下的所有进程 pid（排除当前测试进程）。
fn pids_with_exe_under(root: &Path) -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    let self_pid = std::process::id();
    let Ok(entries) = fs::read_dir("/proc") else { return out };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else { continue };
        let Ok(pid) = name.parse::<u32>() else { continue };
        if pid == self_pid {
            continue;
        }
        if let Ok(exe) = fs::read_link(format!("/proc/{pid}/exe")) {
            let exe_str = exe.to_string_lossy();
            if exe_str.starts_with(&root.to_string_lossy().to_string()) {
                out.insert(pid);
            }
        }
    }
    out
}

fn kill_pids_sync(pids: &BTreeSet<u32>) {
    for pid in pids {
        unsafe {
            libc::kill(*pid as i32, libc::SIGKILL);
        }
    }
}

struct DaemonGuard {
    child: Option<tokio::process::Child>,
    pid: u32,
    root_dir: PathBuf,
    log_path: PathBuf,
    reaped: bool,
}

impl DaemonGuard {
    async fn terminate_and_wait(mut self) {
        if let Some(mut child) = self.child.take() {
            unsafe {
                libc::kill(self.pid as i32, libc::SIGTERM);
            }
            let res = tokio::time::timeout(Duration::from_secs(25), child.wait()).await;
            match res {
                Ok(Ok(status)) => {
                    assert!(status.success(), "aisled exited non-zero: {status}; log:\n{}", fs::read_to_string(&self.log_path).unwrap_or_default());
                }
                _ => {
                    unsafe {
                        libc::kill(self.pid as i32, libc::SIGKILL);
                    }
                    let _ = child.wait().await;
                    panic!("aisled did not exit within 25s of SIGTERM; log:\n{}", fs::read_to_string(&self.log_path).unwrap_or_default());
                }
            }
        }
        assert!(
            !PathBuf::from(format!("/proc/{}", self.pid)).exists(),
            "aisled process {} still present in /proc",
            self.pid
        );
        self.reaped = true;
        // 确认守护进程退出后没有任何残留 fixture 子进程。
        let leftover = pids_with_exe_under(&self.root_dir);
        if !leftover.is_empty() {
            kill_pids_sync(&leftover);
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(leftover.is_empty(), "orphan fixture processes left after aisled exit: {leftover:?}");
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if self.reaped {
            return;
        }
        // 测试 panic 提前退出时的同步兜底清理：先杀 fixture 子进程，再杀 aisled。
        kill_pids_sync(&pids_with_exe_under(&self.root_dir));
        unsafe {
            libc::kill(-(self.pid as i32), libc::SIGKILL);
            libc::kill(self.pid as i32, libc::SIGKILL);
        }
    }
}

async fn http_get_body(client: &reqwest::Client, url: &str, headers: &[(&str, &str)]) -> (u16, String) {
    let mut req = client.get(url);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let resp = req.send().await.expect("send ingress http request");
    let status = resp.status().as_u16();
    let body = resp.text().await.unwrap_or_default();
    (status, body)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn publish_full_lifecycle_e2e() {
    let result = tokio::time::timeout(Duration::from_secs(TEST_TIMEOUT_SECS), run_e2e()).await;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(msg)) => panic!("E2E assertion failed: {msg}"),
        Err(_) => panic!("E2E exceeded {TEST_TIMEOUT_SECS}s hard budget"),
    }
}

async fn run_e2e() -> Result<(), String> {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let root = fs::canonicalize(tmp.path()).map_err(|e| e.to_string())?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;

    let node_dir = root.join("node");
    let data_dir = node_dir.join("data");
    fs::create_dir_all(&data_dir).unwrap();
    fs::set_permissions(&node_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // 1. 受信任与不受信任两把 Minisign Ed25519 密钥。
    let trusted_kp = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
    let untrusted_kp = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
    let trusted_hex = hex::encode(aisle_pubkey_raw(&trusted_kp.pk));

    // 只通过 `<state_dir>/trusted_publishers.json`（0600）配置信任公钥，验证动态文件信任加载。
    let trust_file = node_dir.join("trusted_publishers.json");
    fs::write(&trust_file, serde_json::to_vec(&vec![trusted_hex]).unwrap()).unwrap();
    fs::set_permissions(&trust_file, fs::Permissions::from_mode(0o600)).unwrap();

    // 2. 准备 fixture Git 仓库（含 Cargo.lock、干净 HEAD）。
    let repo = root.join("fixture-src");
    let _oid1 = setup_repo(&repo);

    let bundle_dir = root.join("bundles");
    let case1 = make_signed_case(&repo, &bundle_dir, "rev1", "0.1.0", 1001, &trusted_kp);

    // 3. 拉起真实 aisled 子进程。
    let admin_socket = node_dir.join("aisled.sock");
    let node_key_file = node_dir.join("node.key");
    let cfg_json = serde_json::json!({
        "node_index": 0,
        "node_id": "publish-e2e-node",
        "listen_addr": format!("127.0.0.1:{}", reserve_udp_port()),
        "admin_socket": admin_socket,
        "data_dir": data_dir,
        "node_key_file": node_key_file,
        "network_name": "publish-e2e",
        "token_ttl_seconds": 600
    });
    let config_path = node_dir.join("config.json");
    fs::write(&config_path, serde_json::to_vec_pretty(&cfg_json).unwrap()).unwrap();

    let log_path = node_dir.join("aisled.log");
    let out_log = fs::File::create(&log_path).unwrap();
    let err_log = out_log.try_clone().unwrap();
    let child = tokio::process::Command::new(env!("CARGO_BIN_EXE_aisled"))
        .arg("--config")
        .arg(&config_path)
        .arg("--state-dir")
        .arg(&node_dir)
        .arg("--data-dir")
        .arg(&data_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_log))
        .stderr(Stdio::from(err_log))
        .process_group(0)
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("spawn aisled failed: {e}"))?;
    let daemon_pid = child.id().ok_or("aisled pid missing")?;
    let guard = DaemonGuard {
        child: Some(child),
        pid: daemon_pid,
        root_dir: root.clone(),
        log_path: log_path.clone(),
        reaped: false,
    };

    // 等待管理 UDS 可连接。
    let mut client_opt = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while tokio::time::Instant::now() < deadline {
        if admin_socket.exists() {
            if let Ok(ch) = connect_uds_channel_once(&admin_socket).await {
                client_opt = Some(AdminServiceClient::new(ch));
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let mut client = match client_opt {
        Some(c) => c,
        None => {
            return Err(format!(
                "aisled admin socket not ready in 20s; log:\n{}",
                fs::read_to_string(&log_path).unwrap_or_default()
            ))
        }
    };
    // 预热一次 GetStatus 确保 gRPC 服务已响应。
    let mut status_ready = false;
    for _ in 0..50 {
        if client.get_status(admin_pb::GetStatusRequest {}).await.is_ok() {
            status_ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !status_ready {
        return Err(format!("GetStatus never ready; log:\n{}", fs::read_to_string(&log_path).unwrap_or_default()));
    }

    // ---------------- 4. 拒绝用例：必须在构建/启动进程前全部拦截 ----------------
    // (a) 未受信任公钥签名。
    let untrusted_case = make_signed_case(&repo, &bundle_dir, "untrusted", "0.1.0", 1001, &untrusted_kp);
    let err_untrusted = client
        .publish_app(Request::new(untrusted_case.publish_req(&repo)))
        .await
        .expect_err("untrusted publisher must be rejected");
    if !matches!(err_untrusted.code(), Code::PermissionDenied | Code::Unauthenticated) {
        return Err(format!("unexpected untrusted status: {err_untrusted:?}"));
    }

    // (b) 篡改 bundle 一个字节（BLAKE3 与描述不符）。
    let tampered_bundle = bundle_dir.join("tampered.bundle");
    let mut tbytes = fs::read(&case1.bundle_path).unwrap();
    let mid = tbytes.len() / 2;
    tbytes[mid] ^= 0x5a;
    fs::write(&tampered_bundle, &tbytes).unwrap();
    let mut tampered_req = case1.publish_req(&repo);
    tampered_req.source_bundle_path = tampered_bundle.to_string_lossy().to_string();
    let err_bundle = client
        .publish_app(Request::new(tampered_req))
        .await
        .expect_err("tampered bundle hash must be rejected");
    if !matches!(err_bundle.code(), Code::InvalidArgument | Code::PermissionDenied) {
        return Err(format!("unexpected tampered bundle status: {err_bundle:?}"));
    }

    // (c) 篡改已签名描述字节（签名不匹配）。
    let mut tampered_desc_req = case1.publish_req(&repo);
    let needle = format!("\"version\":\"{}\"", case1.descriptor.version);
    let replaced = format!("\"version\":\"{}\"", if case1.descriptor.version == "0.1.0" { "0.1.1" } else { "0.1.0" });
    let desc_str = String::from_utf8(case1.descriptor_bytes.clone()).unwrap();
    if !desc_str.contains(&needle) {
        return Err(format!("canonical descriptor missing version field: {desc_str}"));
    }
    tampered_desc_req.expected_descriptor = desc_str.replace(&needle, &replaced).into_bytes();
    let err_desc = client
        .publish_app(Request::new(tampered_desc_req))
        .await
        .expect_err("tampered descriptor signature must be rejected");
    if !matches!(err_desc.code(), Code::PermissionDenied | Code::Unauthenticated) {
        return Err(format!("unexpected tampered descriptor status: {err_desc:?}"));
    }

    // SubmitRelease 对未信任签名也必须明确拒绝（accepted=false + rejection_reason）。
    let sr_reject = client
        .submit_release(Request::new(admin_pb::SubmitReleaseRequest {
            release_descriptor_json: untrusted_case.descriptor_bytes.clone(),
            minisig: untrusted_case.minisig.clone(),
            compose_desired_state_json: untrusted_case.compose_json.clone(),
            app_id: "demo".to_string(),
            version: "0.1.0".to_string(),
            revision_seq: 1001,
            commit_oid: untrusted_case.descriptor.commit_oid.clone(),
            source_blob_hash_hex: untrusted_case.descriptor.source_blob_hash.clone(),
            vendor_blob_hash_hex: String::new(),
            build_digest_hex: untrusted_case.descriptor.build_digest.clone(),
                    source_bundle_path: String::new(),
            bundle_ticket: String::new(),
        }))
        .await
        .map_err(|e| format!("SubmitRelease RPC transport error: {e}"))?
        .into_inner();
    if sr_reject.accepted || sr_reject.rejection_reason.is_empty() {
        return Err(format!("SubmitRelease should reject untrusted key, got {sr_reject:?}"));
    }

    let after_reject_status = client
        .get_apps_status(admin_pb::AppsStatusRequest { app: String::new() })
        .await
        .map_err(|e| e.to_string())?
        .into_inner();
    let any_ready = after_reject_status.apps.iter().any(|a| a.revisions.iter().any(|r| r.status == "Ready"));
    if any_ready || !after_reject_status.apps.is_empty() {
        return Err(format!("rejected publishes leaked revisions into status: {after_reject_status:?}"));
    }
    if !pids_with_exe_under(&data_dir.join("revisions")).is_empty() {
        return Err("rejected publishes started app processes before verification".into());
    }
    // 非法 bundle_ticket 字符串在解析阶段返回 InvalidArgument，绝不伪造成功。
    let mut ticket_req = case1.publish_req(&repo);
    ticket_req.source_bundle_path = String::new();
    ticket_req.bundle_ticket = "blob-iroh-ticket-placeholder".to_string();
    let err_ticket = client
        .publish_app(Request::new(ticket_req))
        .await
        .expect_err("invalid bundle_ticket string must be rejected");
    if err_ticket.code() != Code::InvalidArgument {
        return Err(format!("expected InvalidArgument for malformed bundle_ticket, got {err_ticket:?}"));
    }

    // ---------------- 5. 正向发布 rev1 ----------------
    let reply1 = client
        .publish_app(Request::new(case1.publish_req(&repo)))
        .await
        .map_err(|e| {
            format!(
                "PublishApp rev1 failed: {e}\naisled log:\n{}",
                fs::read_to_string(&log_path).unwrap_or_default()
            )
        })?
        .into_inner();
    if reply1.app_id != "demo" || reply1.revision_names.len() != 1 || reply1.wait_required {
        return Err(format!("unexpected rev1 publish reply: {reply1:?}"));
    }
    let rev1_name = reply1.revision_names[0].clone();

    let st = client
        .get_status(admin_pb::GetStatusRequest {})
        .await
        .map_err(|e| e.to_string())?
        .into_inner();
    if st.http_ingress_addr.is_empty() || st.http_ingress_addr.starts_with("http://") {
        return Err(format!("expected bare ip:port http_ingress_addr, got {:?}", st.http_ingress_addr));
    }
    let ingress_base = format!("http://{}", st.http_ingress_addr);

    let apps1 = client
        .get_apps_status(admin_pb::AppsStatusRequest { app: "demo".into() })
        .await
        .map_err(|e| e.to_string())?
        .into_inner();
    let entry1 = apps1.apps.iter().find(|a| a.app_id == "demo").ok_or("missing demo app status")?;
    let r1_status = entry1.revisions.iter().find(|r| r.revision_name == rev1_name).ok_or("missing rev1 status")?;
    if r1_status.status != "Ready" || r1_status.replicas_assigned < 1 {
        return Err(format!("rev1 not Ready: {r1_status:?}"));
    }
    if entry1.traffic_percent.get(&rev1_name).copied() != Some(100) {
        return Err(format!("rev1 traffic != 100: {:?}", entry1.traffic_percent));
    }

    let http_client = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(10)).build().unwrap();
    let url1 = format!("{ingress_base}/demo/api/");
    let (code1, body1) = http_get_body(&http_client, &url1, &[]).await;
    if code1 != 200 || !body1.contains("MARKER=rev1") || !body1.contains("fd-ok") {
        return Err(format!("rev1 ingress check failed: status={code1} body={body1:?} url={url1}"));
    }
    // 也验证 `x-aisle-app-id` / `x-aisle-service` 请求头路由方式。
    let (hcode, hbody) = http_get_body(
        &http_client,
        &format!("{ingress_base}/probe"),
        &[("x-aisle-app-id", "demo"), ("x-aisle-service", "api")],
    )
    .await;
    if hcode != 200 || !hbody.contains("MARKER=rev1") || !hbody.contains("fd-ok") {
        return Err(format!("header-routed ingress check failed: {hcode} {hbody:?}"));
    }
    let rev1_pids = pids_with_exe_under(&data_dir.join("revisions"));
    if rev1_pids.is_empty() {
        return Err("expected rev1 fixture child process running".into());
    }

    // ---------------- 6. 第二版 rev2 + 版本回退拒绝 ----------------
    write_fixture_source(&repo, "rev2");
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "rev2"]);
    let oid2 = head_oid(&repo);
    if oid2 == case1.descriptor.commit_oid {
        return Err("rev2 commit oid did not change".into());
    }
    let case2 = make_signed_case(&repo, &bundle_dir, "rev2", "0.2.0", 1002, &trusted_kp);

    // 版本回退：先发 seq=999 < 已发布 1001 必须先被拒（可在 rev1 后立刻测，这里同时测 <1002）。
    let older_case = make_signed_case(&repo, &bundle_dir, "older-seq", "0.3.0", 999, &trusted_kp);
    let err_regress = client
        .publish_app(Request::new(older_case.publish_req(&repo)))
        .await
        .expect_err("revision_seq regression must be rejected");
    if err_regress.code() != Code::FailedPrecondition {
        return Err(format!("expected FailedPrecondition for seq regression, got {err_regress:?}"));
    }

    let reply2 = client
        .publish_app(Request::new(case2.publish_req(&repo)))
        .await
        .map_err(|e| format!("PublishApp rev2 failed: {e}"))?
        .into_inner();
    let rev2_name = reply2.revision_names.first().cloned().ok_or("rev2 names empty")?;
    if rev2_name == rev1_name {
        return Err("rev2 revision name must differ from rev1".into());
    }

    let apps2 = client
        .get_apps_status(admin_pb::AppsStatusRequest { app: "demo".into() })
        .await
        .map_err(|e| e.to_string())?
        .into_inner();
    let entry2 = apps2.apps.iter().find(|a| a.app_id == "demo").ok_or("missing demo after rev2")?;
    if entry2.revisions.len() < 2 {
        return Err(format!("expected at least 2 revisions in status, got {:?}", entry2.revisions));
    }
    if entry2.traffic_percent.get(&rev2_name).copied() != Some(100) {
        return Err(format!("rev2 traffic != 100: {:?}", entry2.traffic_percent));
    }
    let (code2, body2) = http_get_body(&http_client, &url1, &[]).await;
    if code2 != 200 || !body2.contains("MARKER=rev2") || !body2.contains("fd-ok") {
        return Err(format!("rev2 ingress check failed: status={code2} body={body2:?}"));
    }

    // ---------------- 7. 回滚到 rev1 ----------------
    let rb = client
        .rollback_app(admin_pb::AppRollbackRequest {
            app: "demo".to_string(),
            revision_name: rev1_name.clone(),
        })
        .await
        .map_err(|e| format!("RollbackApp failed: {e}"))?
        .into_inner();
    if rb.active_revision != rev1_name || rb.traffic_percent.get(&rev1_name).copied() != Some(100) {
        return Err(format!("unexpected rollback reply: {rb:?}"));
    }
    // 轮询 HTTP 入口直到稳定返回 rev1（回滚已同步切流，直接检查）。
    let (code_rb, body_rb) = http_get_body(&http_client, &url1, &[]).await;
    if code_rb != 200 || !body_rb.contains("MARKER=rev1") || body_rb.contains("MARKER=rev2") || !body_rb.contains("fd-ok") {
        return Err(format!("post-rollback ingress check failed: {code_rb} {body_rb:?}"));
    }

    // ---------------- 7b. 坏版本启动失败：返回 FailedPrecondition 且旧版 rev1 继续服务 ----------------
    // 修改源码让进程一启动即退出（退出码 7），提交为 rev_bad，触发真实 deploy 失败。
    let good_main = fs::read_to_string(repo.join("src/main.rs")).unwrap();
    fs::write(
        repo.join("src/main.rs"),
        good_main.replacen("fn main() {", "fn main() { std::process::exit(7);", 1),
    )
    .unwrap();
    git(&repo, &["add", "src/main.rs"]);
    git(&repo, &["commit", "-qm", "bad-crash"]);
    let bad_case = make_signed_case(&repo, &bundle_dir, "bad-crash", "0.3.0", 1005, &trusted_kp);
    let err_bad = client
        .publish_app(Request::new(bad_case.publish_req(&repo)))
        .await
        .expect_err("crashing candidate must fail PublishApp");
    if err_bad.code() != Code::FailedPrecondition {
        return Err(format!("expected FailedPrecondition for crashing candidate, got {err_bad:?}"));
    }
    let apps_after_bad = client
        .get_apps_status(admin_pb::AppsStatusRequest { app: "demo".into() })
        .await
        .map_err(|e| e.to_string())?
        .into_inner();
    let entry_bad = apps_after_bad.apps.iter().find(|a| a.app_id == "demo").ok_or("missing demo after bad deploy")?;
    let failed_rev = entry_bad
        .revisions
        .iter()
        .find(|r| r.revision_name != rev1_name && r.status == "Failed")
        .ok_or("expected failed candidate revision recorded as Failed")?;
    if failed_rev.failure_reason.is_empty() {
        return Err("failed revision must carry non-empty failure_reason".into());
    }
    let (code_keep, body_keep) = http_get_body(&http_client, &url1, &[]).await;
    if code_keep != 200 || !body_keep.contains("MARKER=rev1") || !body_keep.contains("fd-sock-ok") {
        return Err(format!("old rev1 must keep serving after failed candidate: {code_keep} {body_keep:?}"));
    }

    // ---------------- 8. DownApp 停止子进程与清理私有数据 ----------------
    let down = client
        .down_app(admin_pb::AppDownRequest {
            compose_path: repo.join("compose.yaml").to_string_lossy().to_string(),
            app: "demo".to_string(),
            purge_data: true,
        })
        .await
        .map_err(|e| format!("DownApp failed: {e}"))?
        .into_inner();
    if !down.stopped_apps.contains(&"demo".to_string()) || down.stopped_instances < 1 {
        return Err(format!("unexpected DownApp reply: {down:?}"));
    }
    let apps_down = client
        .get_apps_status(admin_pb::AppsStatusRequest { app: "demo".into() })
        .await
        .map_err(|e| e.to_string())?
        .into_inner();
    let demo_after_down = apps_down.apps.iter().find(|a| a.app_id == "demo");
    if demo_after_down.map(|a| a.revisions.iter().any(|r| r.status == "Ready")).unwrap_or(false) {
        return Err(format!("after DownApp app still has Ready revisions: {apps_down:?}"));
    }

    // 等待所有 fixture 子进程退出（launcher stop 已 wait 回收）。
    let stop_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut remaining_pids;
    loop {
        remaining_pids = pids_with_exe_under(&data_dir.join("revisions"));
        if remaining_pids.is_empty() || tokio::time::Instant::now() >= stop_deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !remaining_pids.is_empty() {
        kill_pids_sync(&remaining_pids);
        return Err(format!("fixture processes still alive after DownApp: {remaining_pids:?}"));
    }
    if data_dir.join("apps/demo").exists() {
        return Err("purge_data=true did not remove app private data dir".into());
    }

    // ---------------- 9. SIGTERM aisled 并回收，确认无残留 ----------------
    guard.terminate_and_wait().await;
    Ok(())
}

async fn connect_uds_channel_once(path: &Path) -> Result<Channel, tonic::transport::Error> {
    let path = path.to_path_buf();
    tonic::transport::Endpoint::try_from("http://localhost")
        .unwrap()
        .connect_timeout(Duration::from_millis(500))
        .connect_with_connector(tower::service_fn(move |_: tonic::codegen::http::Uri| {
            let p = path.clone();
            async move {
                let s = tokio::net::UnixStream::connect(p).await?;
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(s))
            }
        }))
        .await
}

fn aisle_pubkey_raw(pk: &PublicKey) -> [u8; 32] {
    let bytes = pk.to_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes[bytes.len() - 32..]);
    out
}
