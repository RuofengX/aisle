//! 测试共享辅助：拉起 3 个共享 `members_dir` 的真实 `aisled` 子进程并兜底清理。

use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aisle_authz::{RootKey, encode_token_base64, issue_member_token};
use aisle_proto::admin::v1::admin_service_client::AdminServiceClient;
use aisle_proto::admin::v1::GetStatusRequest;
use iroh::SecretKey;
use tonic::transport::Channel;

pub struct ClusterNode {
    pub child: Option<tokio::process::Child>,
    pub node_dir: PathBuf,
    pub admin_socket: PathBuf,
    pub log_path: PathBuf,
}

impl ClusterNode {
    pub fn runtime_sock(&self, instance_id: &str) -> PathBuf {
        self.node_dir.join("instances").join(instance_id).join("runtime.sock")
    }

    pub fn service_sock(&self, instance_id: &str) -> PathBuf {
        self.node_dir.join("instances").join(instance_id).join("service.sock")
    }

    pub fn pid(&self) -> Option<u32> {
        self.child.as_ref().and_then(|c| c.id())
    }

    pub async fn kill_and_wait(&mut self) {
        let Some(mut child) = self.child.take() else { return };
        if let Some(pid) = child.id() {
            let _ = tokio::process::Command::new("/usr/bin/kill")
                .args(["-KILL", &pid.to_string()])
                .status()
                .await;
        }
        let _ = child.wait().await;
    }

    pub fn log_text(&self) -> String {
        fs::read_to_string(&self.log_path).unwrap_or_default()
    }
}

pub struct TestCluster {
    pub _tmp: tempfile::TempDir,
    pub members_dir: PathBuf,
    pub nodes: Vec<ClusterNode>,
}

impl TestCluster {
    pub async fn kill_all(&mut self) {
        for n in &mut self.nodes {
            n.kill_and_wait().await;
        }
    }
}

impl Drop for TestCluster {
    fn drop(&mut self) {
        for n in &mut self.nodes {
            if let Some(child) = n.child.as_mut() {
                let _ = child.start_kill();
            }
        }
    }
}

pub fn now_unix() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

pub fn reserve_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

#[allow(dead_code)]
pub async fn connect_uds_channel(path: &Path) -> Channel {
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
        .expect("connect UDS tonic channel")
}

pub async fn poll_until<F, Fut>(timeout: Duration, mut cond: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if cond().await {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub async fn start_3node_cluster(prefix: &str, instance_ids: &[&str]) -> TestCluster {
    let tmp = tempfile::Builder::new().prefix(prefix).tempdir().unwrap();
    let root_dir = tmp.path().canonicalize().unwrap();
    let members_dir = root_dir.join("members");
    fs::create_dir_all(&members_dir).unwrap();

    let member_root = RootKey::generate();
    let member_root_pub_hex = member_root.public().to_hex().unwrap();

    let mut secrets = Vec::new();
    let mut public_nodes = Vec::new();
    for i in 0..3usize {
        let sk = SecretKey::generate();
        let ep_hex = hex::encode(sk.public().as_bytes());
        let node_dir = root_dir.join(format!("node-{i}"));
        let data_dir = node_dir.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let admin_socket = node_dir.join("aisled.sock");
        let member_token_file = node_dir.join("member.biscuit");
        let member_table_file = node_dir.join("members.json");
        let listen_addr = format!("127.0.0.1:{}", reserve_udp_port());
        let member_b64 = encode_token_base64(
            &issue_member_token(&member_root, &sk.public(), Some(&format!("node-{i}")), &["dev", "voter"], now_unix(), 3600)
                .unwrap(),
        )
        .unwrap();
        aisle_authz::keywrap::write_secret_file_atomic(&node_dir.join("node.key"), &sk.to_bytes()).unwrap();
        aisle_authz::keywrap::write_secret_file_atomic(&member_token_file, member_b64.as_bytes()).unwrap();
        aisle_authz::keywrap::write_secret_file_atomic(
            &members_dir.join(format!("node-{i}.biscuit")),
            member_b64.as_bytes(),
        )
        .unwrap();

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
        secrets.push(sk);
    }

    let mut nodes = Vec::new();
    for i in 0..3usize {
        let pn = &public_nodes[i];
        let node_dir = PathBuf::from(pn["state_dir"].as_str().unwrap());
        let member_table_file = PathBuf::from(pn["member_table_file"].as_str().unwrap());
        fs::write(&member_table_file, serde_json::to_vec_pretty(&public_nodes).unwrap()).unwrap();

        let cfg = serde_json::json!({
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
            "network_name": "aisle-dev-raft-e2e",
            "instance_ids": instance_ids,
        });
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
            .kill_on_drop(true)
            .spawn()
            .expect("spawn aisled binary");

        nodes.push(ClusterNode {
            child: Some(child),
            node_dir: node_dir.clone(),
            admin_socket: PathBuf::from(pn["admin_socket"].as_str().unwrap()),
            log_path,
        });
    }

    let mut cluster = TestCluster { _tmp: tmp, members_dir, nodes };

    // 轮询直到 3 个节点 admin gRPC 可用、目标实例 runtime.sock/service.sock 均已绑定。
    let mut ready = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
    while tokio::time::Instant::now() < deadline {
        let mut all_ok = true;
        for n in &mut cluster.nodes {
            if let Ok(Some(status)) = n.child.as_mut().unwrap().try_wait() {
                panic!(
                    "aisled exited early with {status}; log:\n{}",
                    n.log_text()
                );
            }
            if !n.admin_socket.exists() || !instance_ids.iter().all(|id| n.service_sock(id).exists() && n.runtime_sock(id).exists()) {
                all_ok = false;
                break;
            }
            let ch = match tonic::transport::Endpoint::from_static("http://localhost")
                .connect_timeout(Duration::from_millis(500))
                .connect_with_connector(tower::service_fn({
                    let p = n.admin_socket.clone();
                    move |_: tonic::codegen::http::Uri| {
                        let p = p.clone();
                        async move { tokio::net::UnixStream::connect(p).await.map(hyper_util::rt::TokioIo::new) }
                    }
                }))
                .await
            {
                Ok(ch) => ch,
                Err(_) => { all_ok = false; break; }
            };
            let mut admin = AdminServiceClient::new(ch);
            if tokio::time::timeout(Duration::from_secs(1), admin.get_status(GetStatusRequest {})).await.ok().and_then(|r| r.ok()).is_none() {
                all_ok = false;
                break;
            }
        }
        if all_ok {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    if !ready {
        let logs: Vec<String> = cluster.nodes.iter().map(|n| format!("{}:\n{}", n.node_dir.display(), n.log_text())).collect();
        panic!("3-node aisled cluster did not become ready; logs:\n{}", logs.join("\n---\n"));
    }

    // 等共享地址文件全部落盘（服务面已挂载说明 Raft 已就绪）。
    let members_for_poll = cluster.members_dir.clone();
    assert!(poll_until(Duration::from_secs(5), || {
        let dir = members_for_poll.clone();
        async move { (1..=3u32).all(|id| dir.join(format!("raft-group0-node-{id}.json")).exists()) }
    }).await, "raft group0 address files missing");

    cluster
}
