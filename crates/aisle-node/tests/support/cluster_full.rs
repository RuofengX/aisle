#![allow(dead_code)]

//! 完整多进程 `aisled` 集群测试辅助：支持自定义 `extra_cfg`（可信发布者、租约 TTL、Raft 组数等），
//! 真实 iroh + 成员互信 + dev Raft（默认 `raft_groups=1` 加速），停机统一 SIGTERM 优雅退出并检查无残留进程。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aisle_authz::{RootKey, encode_token_base64, issue_member_token};
use aisle_proto::admin::v1 as admin_pb;
use aisle_proto::admin::v1::admin_service_client::AdminServiceClient;
use aisle_proto::runtime::v1::runtime_service_client::RuntimeServiceClient;
use iroh::SecretKey;
use tokio::task::JoinSet;
use tonic::transport::Channel;

pub struct FullNode {
    pub child: Option<tokio::process::Child>,
    pub pid: u32,
    pub node_index: usize,
    pub state_dir: PathBuf,
    pub data_dir: PathBuf,
    pub admin_socket: PathBuf,
    pub log_path: PathBuf,
    pub endpoint_id_hex: String,
    pub reaped: bool,
}

impl FullNode {
    pub fn instance_dir(&self) -> PathBuf {
        self.state_dir.join("instances")
    }

    pub fn runtime_sock(&self, instance_id: &str) -> PathBuf {
        self.state_dir.join("instances").join(instance_id).join("runtime.sock")
    }

    pub fn bridge_dir(&self) -> PathBuf {
        self.data_dir.join("sb")
    }

    pub async fn admin(&self) -> AdminServiceClient<Channel> {
        let ch = connect_uds(&self.admin_socket).await.expect("connect admin uds");
        AdminServiceClient::new(ch)
    }

    pub async fn runtime(&self, instance_id: &str) -> RuntimeServiceClient<Channel> {
        let ch = connect_uds(&self.runtime_sock(instance_id)).await.expect("connect runtime uds");
        RuntimeServiceClient::new(ch)
    }

    pub fn log_text(&self) -> String {
        fs::read_to_string(&self.log_path).unwrap_or_default()
    }

    pub fn leftover_app_pids(&self) -> BTreeSet<u32> {
        pids_with_exe_under(&self.data_dir)
    }

    fn force_kill_sync(&mut self) {
        if self.reaped {
            return;
        }
        kill_pids_sync(&self.leftover_app_pids());
        unsafe {
            libc::kill(-(self.pid as i32), libc::SIGKILL);
            libc::kill(self.pid as i32, libc::SIGKILL);
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
        }
        self.reaped = true;
    }
}

pub struct FullCluster {
    pub _tmp: tempfile::TempDir,
    pub root: PathBuf,
    pub members_dir: PathBuf,
    pub member_root_pub_hex: String,
    pub nodes: Vec<FullNode>,
}

impl FullCluster {
    /// 优雅停掉全部 aisled（先全部发 SIGTERM，再并行回收，整体有界），并断言无孤儿应用子进程。
    pub async fn shutdown_all(&mut self) -> Result<(), String> {
        for n in &self.nodes {
            if !n.reaped {
                unsafe {
                    libc::kill(n.pid as i32, libc::SIGTERM);
                }
            }
        }
        let mut wait_set: JoinSet<(usize, Result<(), String>)> = JoinSet::new();
        for (idx, n) in self.nodes.iter_mut().enumerate() {
            if n.reaped {
                continue;
            }
            let pid = n.pid;
            let log_path = n.log_path.clone();
            if let Some(mut child) = n.child.take() {
                wait_set.spawn(async move {
                    let res = tokio::time::timeout(Duration::from_secs(25), child.wait()).await;
                    let out = match res {
                        Ok(Ok(st)) if st.success() => Ok(()),
                        Ok(Ok(st)) => Err(format!("aisled pid {pid} exited non-zero {st}; log:\n{}", fs::read_to_string(&log_path).unwrap_or_default())),
                        Ok(Err(e)) => Err(format!("aisled pid {pid} wait err: {e}")),
                        Err(_) => {
                            unsafe {
                                libc::kill(-(pid as i32), libc::SIGKILL);
                                libc::kill(pid as i32, libc::SIGKILL);
                            }
                            let _ = child.wait().await;
                            Err(format!("aisled pid {pid} did not exit in 25s after SIGTERM"))
                        }
                    };
                    (idx, out)
                });
            }
        }
        while let Some(joined) = wait_set.join_next().await {
            if let Ok((_, r)) = joined {
                if let Err(e) = r {
                    // 出错也继续回收其余节点后再统一返回。
                    for n in &mut self.nodes {
                        if !n.reaped {
                            n.force_kill_sync();
                        }
                    }
                    return Err(e);
                }
            }
        }
        for n in &mut self.nodes {
            n.reaped = true;
            if PathBuf::from(format!("/proc/{}", n.pid)).exists() {
                return Err(format!("aisled process {} still in /proc after wait", n.pid));
            }
            let leftover = n.leftover_app_pids();
            if !leftover.is_empty() {
                kill_pids_sync(&leftover);
                return Err(format!("node {} left orphan app processes {leftover:?}", n.node_index));
            }
        }
        Ok(())
    }

    pub fn node_logs(&self) -> String {
        self.nodes.iter().map(|n| format!("=== node {} ({}) ===\n{}", n.node_index, n.endpoint_id_hex, n.log_text())).collect::<Vec<_>>().join("\n")
    }
}

impl Drop for FullCluster {
    fn drop(&mut self) {
        for n in &mut self.nodes {
            n.force_kill_sync();
        }
    }
}

pub fn reserve_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

pub fn now_unix_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

pub async fn connect_uds(path: &Path) -> Result<Channel, tonic::transport::Error> {
    let path = path.to_path_buf();
    tonic::transport::Endpoint::try_from("http://localhost")
        .unwrap()
        .connect_timeout(Duration::from_secs(3))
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
    let Ok(entries) = fs::read_dir("/proc") else { return out };
    for entry in entries.flatten() {
        let Some(name) = entry.file_name().to_str().map(str::to_string) else { continue };
        let Ok(pid) = name.parse::<u32>() else { continue };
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

pub async fn poll_until<F, Fut>(timeout: Duration, mut cond: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if cond().await {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

pub async fn start_full_cluster(
    prefix: &str,
    instance_ids: &[&str],
    extra_cfg: serde_json::Value,
) -> FullCluster {
    let tmp = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in("/tmp")
        .expect("create tempdir in /tmp");
    let root = tmp.path().canonicalize().unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let members_dir = root.join("members");
    fs::create_dir_all(&members_dir).unwrap();

    let member_root = RootKey::generate();
    let member_root_pub_hex = member_root.public().to_hex().unwrap();

    let mut public_nodes = Vec::new();
    for i in 0..3usize {
        let sk = SecretKey::generate();
        let ep_hex = hex::encode(sk.public().as_bytes());
        let node_dir = root.join(format!("node-{i}"));
        let data_dir = node_dir.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let admin_socket = node_dir.join("aisled.sock");
        let member_token_file = node_dir.join("member.biscuit");
        let member_table_file = node_dir.join("members.json");
        let listen_addr = format!("127.0.0.1:{}", reserve_udp_port());
        let member_b64 = encode_token_base64(
            &issue_member_token(&member_root, &sk.public(), Some(&format!("node-{i}")), &["dev", "voter"], now_unix_secs(), 3600).unwrap(),
        ).unwrap();
        aisle_authz::keywrap::write_secret_file_atomic(&node_dir.join("node.key"), &sk.to_bytes()).unwrap();
        aisle_authz::keywrap::write_secret_file_atomic(&member_token_file, member_b64.as_bytes()).unwrap();
        aisle_authz::keywrap::write_secret_file_atomic(
            &members_dir.join(format!("node-{i}.biscuit")),
            member_b64.as_bytes(),
        ).unwrap();

        public_nodes.push(serde_json::json!({
            "index": i,
            "node_id": format!("node-{i}"),
            "endpoint_id": ep_hex,
            "listen_addr": listen_addr,
            "admin_socket": admin_socket,
            "state_dir": node_dir,
            "data_dir": data_dir,
            "node_key_file": node_dir.join("node.key"),
            "member_token_file": member_token_file,
            "member_table_file": member_table_file,
        }));
    }

    let mut nodes = Vec::new();
    let mut bound_ids: BTreeMap<usize, String> = BTreeMap::new();
    for i in 0..3usize {
        let pn = &public_nodes[i];
        let node_dir = PathBuf::from(pn["state_dir"].as_str().unwrap());
        let member_table_file = PathBuf::from(pn["member_table_file"].as_str().unwrap());
        fs::write(&member_table_file, serde_json::to_vec_pretty(&public_nodes).unwrap()).unwrap();

        let mut cfg = serde_json::json!({
            "node_index": i,
            "node_id": pn["node_id"].clone(),
            "endpoint_id": pn["endpoint_id"].clone(),
            "listen_addr": pn["listen_addr"].clone(),
            "admin_socket": pn["admin_socket"].clone(),
            "data_dir": pn["data_dir"].clone(),
            "node_key_file": pn["node_key_file"].clone(),
            "member_token_file": pn["member_token_file"].clone(),
            "member_table_file": member_table_file,
            "members_dir": members_dir,
            "root_public_key_hex": member_root_pub_hex,
            "network_name": "aisle-full-e2e",
            "instance_ids": instance_ids,
            "raft_groups": 1,
            "token_ttl_seconds": 900,
        });
        if let Some(extra) = extra_cfg.as_object() {
            for (k, v) in extra {
                cfg.as_object_mut().unwrap().insert(k.clone(), v.clone());
            }
        }
        let config_path = node_dir.join("config.json");
        fs::write(&config_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();

        let log_path = node_dir.join("aisled.log");
        let log_file = fs::File::create(&log_path).unwrap();
        let log_err = log_file.try_clone().unwrap();
        let child = tokio::process::Command::new(env!("CARGO_BIN_EXE_aisled"))
            .arg("--config").arg(&config_path)
            .arg("--state-dir").arg(&node_dir)
            .arg("--data-dir").arg(pn["data_dir"].as_str().unwrap())
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err))
            .process_group(0)
            .kill_on_drop(true)
            .spawn()
            .expect("spawn aisled");
        let pid = child.id().unwrap();
        nodes.push(FullNode {
            child: Some(child),
            pid,
            node_index: i,
            state_dir: node_dir.clone(),
            data_dir: pn["data_dir"].as_str().unwrap().into(),
            admin_socket: PathBuf::from(pn["admin_socket"].as_str().unwrap()),
            log_path,
            endpoint_id_hex: String::new(),
            reaped: false,
        });
    }

    let mut cluster = FullCluster {
        _tmp: tmp,
        root: root.clone(),
        members_dir,
        member_root_pub_hex,
        nodes,
    };

    let mut expected_runtime_ids: Vec<String> = instance_ids.iter().map(|s| s.to_string()).collect();
    if !expected_runtime_ids.iter().any(|s| s == "default") {
        expected_runtime_ids.push("default".to_string());
    }

    let mut ready = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while tokio::time::Instant::now() < deadline {
        let mut all_ok = true;
        for n in &mut cluster.nodes {
            if let Some(st) = n.child.as_mut().and_then(|c| c.try_wait().ok().flatten()) {
                let idx = n.node_index;
                let logs: Vec<String> = cluster.nodes.iter().map(|x| format!("node {}:\n{}", x.node_index, x.log_text())).collect();
                panic!("aisled node {idx} exited early {st}; logs:\n{}", logs.join("\n---\n"));
            }
            if !n.admin_socket.exists() || !expected_runtime_ids.iter().all(|id| n.runtime_sock(id).exists()) {
                all_ok = false;
                break;
            }
            let Ok(ch) = connect_uds(&n.admin_socket).await else { all_ok = false; break };
            let mut admin = AdminServiceClient::new(ch);
            let Ok(Ok(resp)) = tokio::time::timeout(
                Duration::from_secs(2),
                admin.get_status(admin_pb::GetStatusRequest {}),
            ).await else {
                all_ok = false;
                break;
            };
            bound_ids.insert(n.node_index, resp.into_inner().endpoint_id_hex);
        }
        if all_ok && bound_ids.len() == 3 {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    if !ready {
        panic!("full 3-node cluster not ready in 60s; logs:\n{}", cluster.node_logs());
    }
    for n in &mut cluster.nodes {
        n.endpoint_id_hex = bound_ids.remove(&n.node_index).unwrap();
    }
    cluster
}
