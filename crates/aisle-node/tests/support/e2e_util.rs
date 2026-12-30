#![allow(dead_code)]

//! 新增 e2e 测试共享辅助：真实 `aisled` 子进程守护、UDS 连接与最小离线 Rust HTTP fixture 仓库。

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
use aisle_publish::signing::ReleaseKey;
use minisign::KeyPair;
use tonic::transport::Channel;

pub fn git(repo: &Path, args: &[&str]) {
    let out = std::process::Command::new("git")
        .args(args)
        .current_dir(repo)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

pub fn head_oid(repo: &Path) -> String {
    let out = std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(repo)
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

pub fn reserve_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

pub fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn write_fixture_source(repo: &Path, marker: &str, app_id: &str, extra_x_aisle_yaml: &str) {
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("Cargo.toml"),
        format!(
            "[package]\nname = \"{app_id}-svc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[[bin]]\nname = \"{app_id}-svc\"\npath = \"src/main.rs\"\n"
        ),
    )
    .unwrap();
    fs::write(repo.join(".gitignore"), "/target\n").unwrap();
    let extra_block = if extra_x_aisle_yaml.trim().is_empty() {
        String::new()
    } else {
        let indented: Vec<String> = extra_x_aisle_yaml
            .lines()
            .map(|line| format!("      {line}"))
            .collect();
        format!("\n{}", indented.join("\n"))
    };
    fs::write(
        repo.join("compose.yaml"),
        format!(
            "name: {app_id}\nservices:\n  api:\n    command: [\"./{app_id}-svc\"]\n    environment:\n      MARKER: \"{marker}\"\n    x-aisle:\n      source: \"./\"\n      scale:\n        min-scale: 1\n        max-scale: 1{extra_block}\n"
    ),
    )
    .unwrap();
    fs::write(
        repo.join("src/main.rs"),
        r#"use std::io::{Read, Write};
use std::net::TcpListener;

fn main() {
    let port: u16 = std::env::var("PORT").expect("PORT").parse().expect("u16 port");
    let marker = std::env::var("MARKER").unwrap_or_default();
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
            format!("MARKER={marker} path={path}\n")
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

pub fn init_repo(repo: &Path, marker: &str, app_id: &str) -> String {
    fs::create_dir_all(repo).unwrap();
    git(repo, &["init", "-q"]);
    git(repo, &["config", "user.email", "dev@aisle.local"]);
    git(repo, &["config", "user.name", "dev"]);
    git(repo, &["config", "commit.gpgsign", "false"]);
    write_fixture_source(repo, marker, app_id, "");
    generate_lockfile(repo);
    git(repo, &["add", "."]);
    git(repo, &["commit", "-qm", "init"]);
    head_oid(repo)
}

pub fn generate_lockfile(repo: &Path) {
    let out = std::process::Command::new("cargo")
        .args(["generate-lockfile", "--offline"])
        .current_dir(repo)
        .output()
        .expect("cargo generate-lockfile");
    assert!(
        out.status.success(),
        "generate-lockfile failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

pub fn commit_source(repo: &Path, marker: &str, app_id: &str, extra_x_aisle_yaml: &str) -> String {
    write_fixture_source(repo, marker, app_id, extra_x_aisle_yaml);
    generate_lockfile(repo);
    git(repo, &["add", "."]);
    git(repo, &["commit", "-qm", marker]);
    head_oid(repo)
}

pub fn raw_minisign_pubkey_hex(kp: &KeyPair) -> String {
    hex::encode(ReleaseKey::from_minisign(&kp.pk).0)
}

pub struct SignedCase {
    pub descriptor: ReleaseDescriptor,
    pub descriptor_bytes: Vec<u8>,
    pub minisig: String,
    pub compose_json: Vec<u8>,
    pub bundle_path: PathBuf,
    pub bundle_bytes: Vec<u8>,
}

pub fn make_signed_case(
    repo: &Path,
    bundle_dir: &Path,
    tag: &str,
    app_id: &str,
    version: &str,
    revision_seq: u64,
    kp: &KeyPair,
) -> SignedCase {
    fs::create_dir_all(bundle_dir).unwrap();
    let bundle_path = bundle_dir.join(format!("{tag}.bundle"));
    git(
        repo,
        &["bundle", "create", bundle_path.to_str().unwrap(), "HEAD"],
    );
    let bundle_bytes = fs::read(&bundle_path).unwrap();
    let source_blob_hash = blake3::hash(&bundle_bytes).to_hex().to_string();
    let commit_oid = head_oid(repo);
    let build_digest = blake3::hash(format!("{commit_oid}:{source_blob_hash}:{tag}").as_bytes())
        .to_hex()
        .to_string();

    let descriptor = ReleaseDescriptor {
        format_version: FORMAT_VERSION,
        app_id: app_id.to_string(),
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

    SignedCase {
        descriptor,
        descriptor_bytes,
        minisig,
        compose_json,
        bundle_path,
        bundle_bytes,
    }
}

impl SignedCase {
    pub fn publish_req(
        &self,
        source_bundle_path: &str,
        bundle_ticket: &str,
    ) -> admin_pb::AppPublishRequest {
        admin_pb::AppPublishRequest {
            compose_path: String::new(),
            app_filter: String::new(),
            no_wait: false,
            expected_descriptor: self.descriptor_bytes.clone(),
            minisig_signature: self.minisig.clone(),
            compose_json: self.compose_json.clone(),
            source_bundle_path: source_bundle_path.to_string(),
            bundle_ticket: bundle_ticket.to_string(),
        }
    }
}

pub async fn connect_uds_channel(path: &Path) -> Result<Channel, tonic::transport::Error> {
    let path = path.to_path_buf();
    tonic::transport::Endpoint::try_from("http://localhost")
        .unwrap()
        .connect_timeout(Duration::from_millis(800))
        .connect_with_connector(tower::service_fn(move |_: tonic::codegen::http::Uri| {
            let p = path.clone();
            async move {
                let s = tokio::net::UnixStream::connect(p).await?;
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(s))
            }
        }))
        .await
}

pub fn pids_with_exe_under(root: &Path) -> BTreeSet<u32> {
    let mut out = BTreeSet::new();
    let self_pid = std::process::id();
    let Ok(entries) = fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if pid == self_pid {
            continue;
        }
        if let Ok(exe) = fs::read_link(format!("/proc/{pid}/exe")) {
            if exe.to_string_lossy().starts_with(&*root.to_string_lossy()) {
                out.insert(pid);
            }
        }
    }
    out
}

pub fn kill_pids_sync(pids: &BTreeSet<u32>) {
    for pid in pids {
        unsafe {
            libc::kill(*pid as i32, libc::SIGKILL);
        }
    }
}

pub struct DaemonGuard {
    pub child: Option<tokio::process::Child>,
    pub pid: u32,
    pub state_dir: PathBuf,
    pub data_dir: PathBuf,
    pub admin_socket: PathBuf,
    pub log_path: PathBuf,
    reaped: bool,
}

impl DaemonGuard {
    pub async fn spawn(
        state_dir: &Path,
        extra_cfg: serde_json::Value,
        instance_ids: &[&str],
    ) -> Result<(Self, AdminServiceClient<Channel>), String> {
        let state_dir = state_dir.to_path_buf();
        fs::create_dir_all(&state_dir).map_err(|e| e.to_string())?;
        let root_dir = state_dir.parent().unwrap_or(&state_dir).to_path_buf();
        fs::set_permissions(&root_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
        let data_dir = state_dir.join("data");
        fs::create_dir_all(&data_dir).map_err(|e| e.to_string())?;
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;

        let admin_socket = state_dir.join("aisled.sock");
        let mut cfg = serde_json::json!({
            "listen_addr": format!("127.0.0.1:{}", reserve_udp_port()),
            "admin_socket": admin_socket,
            "data_dir": data_dir,
            "node_key_file": state_dir.join("node.key"),
            "network_name": format!("e2e-{}", uuid::Uuid::new_v4()),
            "token_ttl_seconds": 900,
            "instance_ids": instance_ids,
        });
        if let Some(extra_obj) = extra_cfg.as_object() {
            let map = cfg.as_object_mut().unwrap();
            for (k, v) in extra_obj {
                map.insert(k.clone(), v.clone());
            }
        }
        let config_path = state_dir.join("config.json");
        fs::write(&config_path, serde_json::to_vec_pretty(&cfg).unwrap())
            .map_err(|e| e.to_string())?;

        let log_path = state_dir.join("aisled.log");
        let out_log = fs::File::create(&log_path).map_err(|e| e.to_string())?;
        let err_log = out_log.try_clone().map_err(|e| e.to_string())?;
        let child = tokio::process::Command::new(env!("CARGO_BIN_EXE_aisled"))
            .arg("--config")
            .arg(&config_path)
            .arg("--state-dir")
            .arg(&state_dir)
            .arg("--data-dir")
            .arg(&data_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::from(out_log))
            .stderr(Stdio::from(err_log))
            .process_group(0)
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("spawn aisled failed: {e}"))?;
        let pid = child.id().ok_or("aisled pid missing")?;
        let mut guard = Self {
            child: Some(child),
            pid,
            state_dir,
            data_dir,
            admin_socket: admin_socket.clone(),
            log_path,
            reaped: false,
        };

        let mut client_opt = None;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        while tokio::time::Instant::now() < deadline {
            if let Some(c) = guard
                .child
                .as_mut()
                .and_then(|ch| ch.try_wait().ok().flatten())
            {
                return Err(format!(
                    "aisled exited early with {c}; log:\n{}",
                    fs::read_to_string(&guard.log_path).unwrap_or_default()
                ));
            }
            if admin_socket.exists() {
                if let Ok(ch) = connect_uds_channel(&admin_socket).await {
                    let mut client = AdminServiceClient::new(ch);
                    if tokio::time::timeout(
                        Duration::from_secs(2),
                        client.get_status(admin_pb::GetStatusRequest {}),
                    )
                    .await
                    .is_ok_and(|r| r.is_ok())
                    {
                        client_opt = Some(client);
                        break;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        match client_opt {
            Some(client) => Ok((guard, client)),
            None => {
                let log = fs::read_to_string(&guard.log_path).unwrap_or_default();
                guard.force_cleanup_sync();
                Err(format!("aisled admin not ready in 30s; log:\n{log}"))
            }
        }
    }

    pub fn runtime_sock(&self, instance_id: &str) -> PathBuf {
        self.state_dir
            .join("instances")
            .join(instance_id)
            .join("runtime.sock")
    }

    fn force_cleanup_sync(&mut self) {
        if self.reaped {
            return;
        }
        kill_pids_sync(&pids_with_exe_under(&self.data_dir));
        unsafe {
            libc::kill(-(self.pid as i32), libc::SIGKILL);
            libc::kill(self.pid as i32, libc::SIGKILL);
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
        }
    }

    pub async fn terminate_and_wait(mut self) -> Result<(), String> {
        if let Some(mut child) = self.child.take() {
            unsafe {
                libc::kill(self.pid as i32, libc::SIGTERM);
            }
            match tokio::time::timeout(Duration::from_secs(30), child.wait()).await {
                Ok(Ok(status)) => {
                    if !status.success() {
                        let log = fs::read_to_string(&self.log_path).unwrap_or_default();
                        return Err(format!("aisled exited non-zero: {status}; log:\n{log}"));
                    }
                }
                _ => {
                    unsafe {
                        libc::kill(-(self.pid as i32), libc::SIGKILL);
                        libc::kill(self.pid as i32, libc::SIGKILL);
                    }
                    let _ = child.wait().await;
                    return Err("aisled did not exit within 30s of SIGTERM".to_string());
                }
            }
        }
        if PathBuf::from(format!("/proc/{}", self.pid)).exists() {
            return Err(format!("aisled process {} still in /proc", self.pid));
        }
        self.reaped = true;
        let leftover = pids_with_exe_under(&self.data_dir);
        if !leftover.is_empty() {
            kill_pids_sync(&leftover);
            return Err(format!(
                "orphan app processes after aisled exit: {leftover:?}"
            ));
        }
        Ok(())
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        self.force_cleanup_sync();
    }
}
