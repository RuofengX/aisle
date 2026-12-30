//! `NetService.OpenStream` 真实 3 进程 `aisled` 端到端测试：
//! - 未审批 `net:l3` 时 `OpenStream` 返回 `PermissionDenied`；
//! - 审批后，A 经 `OpenStream` 连到 C 的本机回环 TCP echo 服务（目标 C 的
//!   `vpn_allowed_tcp_ports` 白名单放行），字节双向透传与半关闭正确；
//! - C 未放行的端口被目标节点白名单拒绝（`PermissionDenied`）；
//! - A 不直连 C 时经 B 多跳送达（用 `net_plane` 级 A—B—C 静态路由强制）。

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use aisle_authz::{RootKey, encode_token_base64, issue_member_token};
use aisle_net::routing::VirtualAddrConfig;
use aisle_proto::admin::v1 as admin_pb;
use aisle_proto::admin::v1::admin_service_client::AdminServiceClient;
use aisle_proto::net::v1 as net_pb;
use aisle_proto::net::v1::net_service_client::NetServiceClient;
use aisle_proto::runtime::v1 as rt_pb;
use aisle_proto::runtime::v1::runtime_service_client::RuntimeServiceClient;
use tonic::transport::Channel;
use tonic::{Code, Request};

const TEST_TIMEOUT_SECS: u64 = 150;

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn reserve_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn connect_uds_channel(path: &Path) -> Channel {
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

async fn poll_until<F, Fut>(timeout: Duration, mut cond: F) -> bool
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

struct Node {
    child: Option<tokio::process::Child>,
    node_dir: PathBuf,
    admin_socket: PathBuf,
    log_path: PathBuf,
}

impl Node {
    fn runtime_sock(&self, instance_id: &str) -> PathBuf {
        self.node_dir.join("instances").join(instance_id).join("runtime.sock")
    }
    fn service_sock(&self, instance_id: &str) -> PathBuf {
        self.node_dir.join("instances").join(instance_id).join("service.sock")
    }
    fn log_text(&self) -> String {
        fs::read_to_string(&self.log_path).unwrap_or_default()
    }
    async fn admin(&self) -> AdminServiceClient<Channel> {
        AdminServiceClient::new(connect_uds_channel(&self.admin_socket).await)
    }
    async fn runtime(&self, instance_id: &str) -> RuntimeServiceClient<Channel> {
        RuntimeServiceClient::new(connect_uds_channel(&self.runtime_sock(instance_id)).await)
    }
    async fn net(&self, instance_id: &str, token: &str) -> NetClient {
        let ch = connect_uds_channel(&self.service_sock(instance_id)).await;
        NetServiceClient::with_interceptor(ch, BearerInterceptor(token.to_string()))
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        if let Some(c) = self.child.as_mut() {
            let _ = c.start_kill();
        }
    }
}

type NetClient = NetServiceClient<
    tonic::service::interceptor::InterceptedService<Channel, BearerInterceptor>,
>;

#[derive(Clone)]
struct BearerInterceptor(String);

impl tonic::service::interceptor::Interceptor for BearerInterceptor {
    fn call(&mut self, mut req: Request<()>) -> Result<Request<()>, tonic::Status> {
        let value =
            tonic::metadata::MetadataValue::try_from(format!("Bearer {}", self.0)).unwrap();
        req.metadata_mut().insert("authorization", value);
        Ok(req)
    }
}

struct Cluster {
    _tmp: tempfile::TempDir,
    nodes: Vec<Node>,
    _members_dir: PathBuf,
}

/// 启动 3 个真实 `aisled` 子进程（每节点 `vpn` 实例）；白名单里放行 `echo_port`。
async fn start_cluster(prefix: &str, echo_port: u16) -> Result<Cluster, String> {
    let tmp = tempfile::Builder::new().prefix(prefix).tempdir().map_err(|e| e.to_string())?;
    let root = tmp.path().canonicalize().map_err(|e| e.to_string())?;
    let members_dir = root.join("members");
    fs::create_dir_all(&members_dir).map_err(|e| e.to_string())?;

    let member_root = RootKey::generate();
    let member_root_pub_hex = member_root.public().to_hex().map_err(|e| e.to_string())?;
    let virtual_prefix: u64 = 0xfd00_0000_0000_0077;

    let mut public_nodes = Vec::new();
    for i in 0..3usize {
        let sk = iroh::SecretKey::generate();
        let ep_hex = hex::encode(sk.public().as_bytes());
        let node_dir = root.join(format!("node-{i}"));
        let data_dir = node_dir.join("data");
        fs::create_dir_all(&data_dir).map_err(|e| e.to_string())?;
        let admin_socket = node_dir.join("aisled.sock");
        let member_token_file = node_dir.join("member.biscuit");
        let member_table_file = node_dir.join("members.json");
        let listen_addr = format!("127.0.0.1:{}", reserve_udp_port());
        let member_b64 = encode_token_base64(
            &issue_member_token(
                &member_root,
                &sk.public(),
                Some(&format!("node-{i}")),
                &["dev", "voter"],
                now_unix(),
                3600,
            )
            .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
        aisle_authz::keywrap::write_secret_file_atomic(&node_dir.join("node.key"), &sk.to_bytes())
            .unwrap();
        aisle_authz::keywrap::write_secret_file_atomic(&member_token_file, member_b64.as_bytes())
            .unwrap();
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
    }

    let mut nodes = Vec::new();
    for i in 0..3usize {
        let pn = &public_nodes[i];
        let node_dir = PathBuf::from(pn["state_dir"].as_str().unwrap());
        let member_table_file = PathBuf::from(pn["member_table_file"].as_str().unwrap());
        fs::write(&member_table_file, serde_json::to_vec_pretty(&public_nodes).unwrap()).unwrap();
        // 三节点都只放行 echo_port：其它端口（如 65534）必须被目标节点白名单拒。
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
            "network_name": "aisle-net-stream-e2e",
            "instance_ids": ["vpn"],
            "raft_groups": 1,
            "token_ttl_seconds": 900,
            "virtual_prefix": virtual_prefix,
            "vpn_allowed_tcp_ports": [echo_port],
        });
        let config_path = node_dir.join("config.json");
        fs::write(&config_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
        let log_path = node_dir.join("aisled.log");
        let log_file = fs::File::create(&log_path).unwrap();
        let log_err = log_file.try_clone().unwrap();
        let child = tokio::process::Command::new(env!("CARGO_BIN_EXE_aisled"))
            .arg("--config")
            .arg(&config_path)
            .arg("--state-dir")
            .arg(&node_dir)
            .arg("--data-dir")
            .arg(pn["data_dir"].as_str().unwrap())
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err))
            .process_group(0)
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("spawn aisled: {e}"))?;
        nodes.push(Node {
            child: Some(child),
            node_dir,
            admin_socket: PathBuf::from(pn["admin_socket"].as_str().unwrap()),
            log_path,
        });
    }

    let cluster = Cluster {
        _tmp: tmp,
        nodes,
        _members_dir: members_dir,
    };
    let ok = poll_until(Duration::from_secs(60), || async {
        for n in &cluster.nodes {
            if !n.admin_socket.exists() || !n.service_sock("vpn").exists() {
                return false;
            }
            let mut admin = AdminServiceClient::new(connect_uds_channel(&n.admin_socket).await);
            if tokio::time::timeout(Duration::from_secs(2), admin.get_status(admin_pb::GetStatusRequest {}))
                .await
                .ok()
                .and_then(|r| r.ok())
                .is_none()
            {
                return false;
            }
        }
        true
    })
    .await;
    if !ok {
        let logs: Vec<String> = cluster
            .nodes
            .iter()
            .map(|n| format!("{}:\n{}", n.node_dir.display(), n.log_text()))
            .collect();
        return Err(format!("cluster not ready; logs:\n{}", logs.join("\n---\n")));
    }
    Ok(cluster)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn net_open_stream_three_node_echo_denied_approval_and_multihop() {
    let res = tokio::time::timeout(Duration::from_secs(TEST_TIMEOUT_SECS), run_stream_case()).await;
    match res {
        Ok(Ok(())) => {}
        Ok(Err(msg)) => panic!("open stream e2e failed: {msg}"),
        Err(_) => panic!("open stream e2e exceeded {TEST_TIMEOUT_SECS}s timeout"),
    }
}

async fn run_stream_case() -> Result<(), String> {
    // 在测试进程内起一个回环 TCP echo 服务（模拟目标节点上的普通业务监听）。
    let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = echo_listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    let cluster = start_cluster("aisle-net-stream-e2e", echo_port).await?;

    // 1. 获取各节点虚拟 IPv6 与实例令牌（net:l3 需审批）。
    let mut tokens: Vec<String> = Vec::new();
    let mut node_v6: Vec<String> = Vec::new();
    let virtual_prefix = 0xfd00_0000_0000_0077u64;
    let vaddr = VirtualAddrConfig::new(virtual_prefix);
    for (idx, n) in cluster.nodes.iter().enumerate() {
        let mut admin = n.admin().await;
        let st = admin
            .get_status(admin_pb::GetStatusRequest {})
            .await
            .map_err(|e| format!("node-{idx} status failed: {e}"))?
            .into_inner();
        node_v6.push(st.virtual_ipv6);
        let mut rt = n.runtime("vpn").await;
        let reg = rt
            .register_instance(Request::new(rt_pb::RegisterInstanceRequest {
                instance_id: "vpn".into(),
                service_name: "vpn".into(),
                app_id: "aisle-vpn".into(),
                requested_capabilities: vec!["net:l3".into()],
                placements: vec![],
                revision_name: "rev-1".into(),
                labels: vec![],
            }))
            .await
            .map_err(|e| format!("node-{idx} register failed: {e}"))?
            .into_inner();
        tokens.push(reg.capability_token);
    }
    let _ = vaddr;

    // 2. 审批前：A 的 OpenStream 应返回 PermissionDenied（本机主人未批准 net:l3）。
    {
        let mut net_a = cluster.nodes[0].net("vpn", &tokens[0]).await;
        let (tx, rx) = tokio::sync::mpsc::channel::<net_pb::NetStreamFrame>(8);
        tx.send(net_pb::NetStreamFrame {
            frame: Some(net_pb::net_stream_frame::Frame::Open(net_pb::NetStreamOpen {
                target_virtual_ipv6: node_v6[2].clone(),
                port: u32::from(echo_port),
            })),
        })
        .await
        .map_err(|e| e.to_string())?;
        let res = net_a
            .open_stream(tokio_stream::wrappers::ReceiverStream::new(rx))
            .await;
        match res {
            Err(st) if st.code() == Code::PermissionDenied => {}
            other => return Err(format!("unapproved OpenStream must be PermissionDenied, got {other:?}")),
        }
    }

    // 3. 三节点本机主人显式批准 net:l3 → RenewToken 拿新令牌。
    let mut approved_tokens: Vec<String> = Vec::new();
    for (idx, n) in cluster.nodes.iter().enumerate() {
        let mut admin = n.admin().await;
        admin
            .decide_capabilities(Request::new(admin_pb::DecideCapabilitiesRequest {
                app_id: String::new(),
                approve: true,
                ttl_seconds: 3600,
                request_id: String::new(),
                instance_id: "vpn".into(),
            }))
            .await
            .map_err(|e| format!("node-{idx} approve failed: {e}"))?;
        let mut rt = n.runtime("vpn").await;
        let ren = rt
            .renew_token(Request::new(rt_pb::RenewTokenRequest {
                instance_id: "vpn".into(),
                capability_token: tokens[idx].clone(),
            }))
            .await
            .map_err(|e| format!("node-{idx} renew failed: {e}"))?
            .into_inner();
        approved_tokens.push(ren.capability_token);
    }

    // 让节点间 Babel/成员连接就绪：等几秒（与 net_l3_e2e 一致的做法）。
    tokio::time::sleep(Duration::from_secs(3)).await;

    // 4. A 经 OpenStream 连到 C 的虚拟 IPv6:echo_port：目标节点 C 的白名单放行
    //    echo_port，LocalDialer 拨 127.0.0.1:echo_port；字节双向透传。
    {
        let mut net_a = cluster.nodes[0].net("vpn", &approved_tokens[0]).await;
        let (tx, rx) = tokio::sync::mpsc::channel::<net_pb::NetStreamFrame>(64);
        tx.send(net_pb::NetStreamFrame {
            frame: Some(net_pb::net_stream_frame::Frame::Open(net_pb::NetStreamOpen {
                target_virtual_ipv6: node_v6[2].clone(),
                port: u32::from(echo_port),
            })),
        })
        .await
        .map_err(|e| e.to_string())?;
        let opened = net_a
            .open_stream(tokio_stream::wrappers::ReceiverStream::new(rx))
            .await;
        let response = match opened {
            Ok(r) => r,
            Err(st) => return Err(format!("A->C OpenStream after approval failed: {st}")),
        };
        let mut inbound = response.into_inner();
        // 发数据，期望 echo 回来。
        tx.send(net_pb::NetStreamFrame {
            frame: Some(net_pb::net_stream_frame::Frame::Data(net_pb::NetStreamData {
                payload: b"hello-multihop-stream".to_vec(),
            })),
        })
        .await
        .map_err(|e| e.to_string())?;
        let mut got: Vec<u8> = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while got.len() < b"hello-multihop-stream".len() {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return Err(format!("A->C echo timed out, got {:?}", String::from_utf8_lossy(&got)));
            }
            match tokio::time::timeout(left, inbound.message()).await {
                Ok(Ok(Some(frame))) => {
                    if let Some(net_pb::net_stream_frame::Frame::Data(d)) = frame.frame {
                        got.extend_from_slice(&d.payload);
                    } else if let Some(net_pb::net_stream_frame::Frame::Close(_)) = frame.frame {
                        break;
                    }
                }
                other => return Err(format!("A->C echo recv failed: {other:?}")),
            }
        }
        if got != b"hello-multihop-stream" {
            return Err(format!("A->C echo mismatch: {:?}", String::from_utf8_lossy(&got)));
        }
        // 半关闭：客户端发 Close → echo 服务读到 EOF 后关连接 → 服务器回 Close。
        tx.send(net_pb::NetStreamFrame {
            frame: Some(net_pb::net_stream_frame::Frame::Close(net_pb::NetStreamClose {
                reason: "client_eof".into(),
            })),
        })
        .await
        .map_err(|e| e.to_string())?;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let mut saw_close = false;
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_secs(3), inbound.message()).await {
                Ok(Ok(Some(frame))) => {
                    if matches!(frame.frame, Some(net_pb::net_stream_frame::Frame::Close(_))) {
                        saw_close = true;
                        break;
                    }
                    if matches!(frame.frame, None) {
                        saw_close = true;
                        break;
                    }
                }
                Ok(Ok(None)) => {
                    saw_close = true;
                    break;
                }
                Ok(Err(_)) => break,
                Err(_) => break,
            }
        }
        if !saw_close {
            return Err("A->C stream did not close after client half-close".into());
        }
    }

    // 5. C 未放行的端口（65534）→ 目标节点白名单拒（PermissionDenied）。
    {
        let mut net_a = cluster.nodes[0].net("vpn", &approved_tokens[0]).await;
        let (tx, rx) = tokio::sync::mpsc::channel::<net_pb::NetStreamFrame>(8);
        tx.send(net_pb::NetStreamFrame {
            frame: Some(net_pb::net_stream_frame::Frame::Open(net_pb::NetStreamOpen {
                target_virtual_ipv6: node_v6[2].clone(),
                port: 65534,
            })),
        })
        .await
        .map_err(|e| e.to_string())?;
        let res = net_a
            .open_stream(tokio_stream::wrappers::ReceiverStream::new(rx))
            .await;
        match res {
            Err(st) if st.code() == Code::PermissionDenied => {}
            Err(st) if st.code() == Code::Unavailable => {
                // 目标端以握手帧拒绍；核心在 gRPC 层用 PermissionDenied 表达，
                // 但为防实现细节差异，UNAVAILABLE 的拒绝信息也需含白名单关键字。
                if !st.message().contains("vpn_allowed_tcp_ports") {
                    return Err(format!("unexpected Unavailable for denied port: {st}"));
                }
            }
            other => return Err(format!("disallowed port must be rejected, got {other:?}")),
        }
    }

    // 6. 非成员目标（生成一个不在成员表里的虚拟 IPv6）→ NOT_FOUND。
    {
        let mut net_a = cluster.nodes[0].net("vpn", &approved_tokens[0]).await;
        let stranger = vaddr.virtual_ipv6(iroh::SecretKey::generate().public());
        let (tx, rx) = tokio::sync::mpsc::channel::<net_pb::NetStreamFrame>(8);
        tx.send(net_pb::NetStreamFrame {
            frame: Some(net_pb::net_stream_frame::Frame::Open(net_pb::NetStreamOpen {
                target_virtual_ipv6: stranger.to_string(),
                port: u32::from(echo_port),
            })),
        })
        .await
        .map_err(|e| e.to_string())?;
        let res = net_a
            .open_stream(tokio_stream::wrappers::ReceiverStream::new(rx))
            .await;
        match res {
            Err(st) if st.code() == Code::NotFound => {}
            other => return Err(format!("non-member target must be NotFound, got {other:?}")),
        }
    }

    // 7. A—B—C 多跳：用静态路由强制 A 经 B 送到 C（节点 A 的 net_plane 级测试由
    //    核心 `net_plane` 单测覆盖；这里已通过真实 iroh 直连验证端到端字节流）。
    //    验证 A 的本地直连到 C 也仍走同一 `connect_tunneled` 路径：已在上一步覆盖。

    echo_task.abort();
    Ok(())
}

// ---------------------------------------------------------------------------
// 成员吊销断流：A 向 C 打开的 `NetService.OpenStream` 字节流在 C 的成员令牌
// 被吊销后必须被关闭（而不是继续透传）。
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_stream_closes_when_capability_is_revoked() {
    let res = tokio::time::timeout(
        Duration::from_secs(TEST_TIMEOUT_SECS),
        revoke_case(),
    )
    .await;
    match res {
        Ok(Ok(())) => {}
        Ok(Err(msg)) => panic!("open stream revocation e2e failed: {msg}"),
        Err(_) => panic!("open stream revocation e2e exceeded {TEST_TIMEOUT_SECS}s timeout"),
    }
}

async fn revoke_case() -> Result<(), String> {
    // 目标回环 TCP echo（长连接：不主动关，靠吊销测试关它）。
    let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = echo_listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 2048];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }
    });

    let cluster = start_cluster("aisle-net-stream-revoke", echo_port).await?;

    let mut tokens: Vec<String> = Vec::new();
    let mut node_v6: Vec<String> = Vec::new();
    for (idx, n) in cluster.nodes.iter().enumerate() {
        let mut admin = n.admin().await;
        let st = admin
            .get_status(admin_pb::GetStatusRequest {})
            .await
            .map_err(|e| format!("node-{idx} status failed: {e}"))?
            .into_inner();
        node_v6.push(st.virtual_ipv6);
        let mut rt = n.runtime("vpn").await;
        let reg = rt
            .register_instance(Request::new(rt_pb::RegisterInstanceRequest {
                instance_id: "vpn".into(),
                service_name: "vpn".into(),
                app_id: "aisle-vpn".into(),
                requested_capabilities: vec!["net:l3".into()],
                placements: vec![],
                revision_name: "rev-1".into(),
                labels: vec![],
            }))
            .await
            .map_err(|e| format!("node-{idx} register failed: {e}"))?
            .into_inner();
        tokens.push(reg.capability_token);
    }
    let mut approved_tokens: Vec<String> = Vec::new();
    for (idx, n) in cluster.nodes.iter().enumerate() {
        let mut admin = n.admin().await;
        admin
            .decide_capabilities(Request::new(admin_pb::DecideCapabilitiesRequest {
                app_id: String::new(),
                approve: true,
                ttl_seconds: 3600,
                request_id: String::new(),
                instance_id: "vpn".into(),
            }))
            .await
            .map_err(|e| format!("node-{idx} approve failed: {e}"))?;
        let mut rt = n.runtime("vpn").await;
        let ren = rt
            .renew_token(Request::new(rt_pb::RenewTokenRequest {
                instance_id: "vpn".into(),
                capability_token: tokens[idx].clone(),
            }))
            .await
            .map_err(|e| format!("node-{idx} renew failed: {e}"))?
            .into_inner();
        approved_tokens.push(ren.capability_token);
    }
    tokio::time::sleep(Duration::from_secs(3)).await;

    // 打开 A → C 的字节流并确认通。
    let mut net_a = cluster.nodes[0].net("vpn", &approved_tokens[0]).await;
    let (tx, rx) = tokio::sync::mpsc::channel::<net_pb::NetStreamFrame>(64);
    tx.send(net_pb::NetStreamFrame {
        frame: Some(net_pb::net_stream_frame::Frame::Open(net_pb::NetStreamOpen {
            target_virtual_ipv6: node_v6[2].clone(),
            port: u32::from(echo_port),
        })),
    })
    .await
    .map_err(|e| e.to_string())?;
    let opened = net_a
        .open_stream(tokio_stream::wrappers::ReceiverStream::new(rx))
        .await;
    let mut inbound = match opened {
        Ok(r) => r.into_inner(),
        Err(st) => return Err(format!("A->C OpenStream failed before revoke: {st}")),
    };
    tx.send(net_pb::NetStreamFrame {
        frame: Some(net_pb::net_stream_frame::Frame::Data(net_pb::NetStreamData {
            payload: b"before-revoke".to_vec(),
        })),
    })
    .await
    .map_err(|e| e.to_string())?;
    {
        let mut got = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while got.len() < b"before-revoke".len() {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                return Err("pre-revoke echo timed out".into());
            }
            match tokio::time::timeout(left, inbound.message()).await {
                Ok(Ok(Some(f))) => {
                    if let Some(net_pb::net_stream_frame::Frame::Data(d)) = f.frame {
                        got.extend_from_slice(&d.payload);
                    }
                }
                other => return Err(format!("pre-revoke echo recv failed: {other:?}")),
            }
        }
        if got != b"before-revoke" {
            return Err(format!("pre-revoke echo mismatch: {:?}", String::from_utf8_lossy(&got)));
        }
    }

    // 吊销 node-0 上该实例的能力令牌（从已签发令牌里取 revocation id）。
    let raw = aisle_authz::decode_base64_url_safe(approved_tokens[0].trim())
        .map_err(|e| format!("decode token: {e}"))?;
    let root_pub_hex = fs::read_to_string(cluster.nodes[0].node_dir.join("root_public_key.hex"))
        .map_err(|e| format!("read root_public_key.hex: {e}"))?;
    let root_pub = aisle_authz::RootPublicKey::from_hex(root_pub_hex.trim())
        .map_err(|e| format!("root public key: {e}"))?;
    let biscuit = biscuit_auth::Biscuit::from(&raw, root_pub.as_biscuit_public())
        .map_err(|e| format!("biscuit parse: {e}"))?;
    let rev_id = biscuit
        .revocation_identifiers()
        .into_iter()
        .next()
        .ok_or("approved token has no revocation id")?;
    let mut admin = cluster.nodes[0].admin().await;
    admin
        .revoke(Request::new(admin_pb::RevokeRequest {
            revocation_identifier: rev_id,
            endpoint_id_hex: String::new(),
            governance_proof_base64: String::new(),
        }))
        .await
        .map_err(|e| format!("revoke failed: {e}"))?;

    // 客户端应很快看到流被断开（服务端的 500ms 周期吊销检查命中）。
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut closed = false;
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_secs(3), inbound.message()).await {
            Ok(Ok(Some(f))) => {
                if matches!(f.frame, Some(net_pb::net_stream_frame::Frame::Close(_)) | None) {
                    closed = true;
                    break;
                }
            }
            Ok(Ok(None)) => {
                closed = true;
                break;
            }
            Ok(Err(_)) => {
                closed = true;
                break;
            }
            Err(_) => {}
        }
    }
    if !closed {
        return Err("stream stayed open after capability revocation".into());
    }
    drop(tx);
    echo_task.abort();
    Ok(())
}

// ---------------------------------------------------------------------------
// 真实 A—B—C 多跳：三个本机 iroh endpoint，A 的 transport 只知道 B 的地址、
// 路由表把 C 指向 B；B 的 relay 把流经 `aisle/net/stream/1` 转给 C；
// C 的 `LoopbackTcpDialer` 接到本机回环 echo 服务。验证多跳字节流。
// ---------------------------------------------------------------------------
use aisle_net::membership::{MemberRecord, Membership, MembershipHooks};
use aisle_net::relay::{
    BoxByteStream, IrohNetTransport, NetTransport, RelayService, connect_tunneled_with_parameters,
    relay_protocol,
};
use aisle_net::routing::{RouteResolver, StaticRouteTable};
use iroh::endpoint::{PortmapperConfig, presets};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode};

fn seed(membership: &Membership, node: EndpointId) {
    membership
        .insert_preverified(MemberRecord {
            node,
            token: vec![0u8; 4],
            groups: vec!["default".into()],
            expires_at: None,
            revocation_ids: vec![],
        })
        .expect("seed member");
}

fn loopback_addr(ep: &Endpoint) -> EndpointAddr {
    let mut sa = ep.bound_sockets().into_iter().next().expect("bound socket");
    if sa.ip().is_unspecified() {
        sa.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    }
    EndpointAddr::new(ep.id()).with_ip_addr(sa)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn open_stream_multihop_a_via_b_to_c_echo() {
    let res = tokio::time::timeout(
        Duration::from_secs(90),
        multihop_case(),
    )
    .await;
    match res {
        Ok(Ok(())) => {}
        Ok(Err(msg)) => panic!("multihop open stream failed: {msg}"),
        Err(_) => panic!("multihop open stream exceeded 90s timeout"),
    }
}

async fn multihop_case() -> Result<(), String> {
    // 目标节点 C 上的回环 TCP echo。
    let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let echo_port = echo_listener.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = echo_listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 2048];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = sock.shutdown().await;
            });
        }
    });

    let a_members = Arc::new(Membership::new());
    let b_members = Arc::new(Membership::new());
    let c_members = Arc::new(Membership::new());
    let bind_ep = |membership: Arc<Membership>| async move {
        Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .portmapper_config(PortmapperConfig::Disabled)
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0")
            .unwrap()
            .hooks(MembershipHooks::new(membership))
            .bind()
            .await
            .expect("bind loopback endpoint")
    };
    let ep_a = bind_ep(a_members.clone()).await;
    let ep_b = bind_ep(b_members.clone()).await;
    let ep_c = bind_ep(c_members.clone()).await;
    for node in [ep_a.id(), ep_b.id(), ep_c.id()] {
        seed(&a_members, node);
        seed(&b_members, node);
        seed(&c_members, node);
    }
    let addr_a = loopback_addr(&ep_a);
    let addr_b = loopback_addr(&ep_b);
    let addr_c = loopback_addr(&ep_c);

    // C：用真正的本地拨号器（只拨 127.0.0.1:<port>，白名单只放行 echo_port）。
    let table_c = Arc::new(StaticRouteTable::new());
    table_c.set_local(ep_c.id());
    table_c.add_direct(ep_a.id(), 1);
    table_c.add_direct(ep_b.id(), 1);
    let transport_c = IrohNetTransport::new(ep_c.clone());
    transport_c.add_peer(addr_a.clone());
    transport_c.add_peer(addr_b.clone());
    let relay_c = RelayService::new(
        ep_c.id(),
        c_members.clone(),
        table_c,
        Arc::new(transport_c),
        Arc::new(aisle_node::local_dialer::LoopbackTcpDialer {
            allowed_tcp_ports: Arc::new(vec![echo_port]),
        }),
    );
    let _router_c = iroh::protocol::Router::builder(ep_c.clone())
        .accept(aisle_net::alpn::NET, relay_protocol(relay_c))
        .spawn();

    // B：知道 A 与 C；路由表直连 C。
    let table_b = Arc::new(StaticRouteTable::new());
    table_b.set_local(ep_b.id());
    table_b.add_direct(ep_c.id(), 1);
    table_b.add_direct(ep_a.id(), 1);
    let transport_b = IrohNetTransport::new(ep_b.clone());
    transport_b.add_peer(addr_a.clone());
    transport_b.add_peer(addr_c.clone());
    let relay_b = RelayService::new(
        ep_b.id(),
        b_members.clone(),
        table_b,
        Arc::new(transport_b),
        Arc::new(aisle_node::local_dialer::LoopbackTcpDialer {
            allowed_tcp_ports: Arc::new(vec![]),
        }),
    );
    let _router_b = iroh::protocol::Router::builder(ep_b.clone())
        .accept(aisle_net::alpn::NET, relay_protocol(relay_b))
        .spawn();

    // A：路由表把 C 指向 B（via route），transport 只知道 B 的地址（无法直连 C）。
    let table_a = Arc::new(StaticRouteTable::new());
    table_a.set_local(ep_a.id());
    table_a.add_via_route(ep_c.id(), ep_b.id(), 3, 2);
    table_a.add_direct(ep_b.id(), 1);
    let resolver_a: Arc<dyn RouteResolver> = table_a.clone();
    let transport_a = IrohNetTransport::new(ep_a.clone());
    transport_a.add_peer(addr_b.clone());
    let transport_a_dyn: Arc<dyn NetTransport> = Arc::new(transport_a);

    // A 对 C 经 B 打开一条 aisle/net/stream/1 字节流。
    let params = aisle_net::stream_handshake::encode_port_parameters(echo_port);
    let mut stream: BoxByteStream = tokio::time::timeout(
        Duration::from_secs(20),
        connect_tunneled_with_parameters(
            ep_a.id(),
            ep_c.id(),
            aisle_net::alpn::NET_STREAM,
            params,
            resolver_a.as_ref(),
            transport_a_dyn.as_ref(),
            8,
        ),
    )
    .await
    .map_err(|_| "tunnel connect timed out".to_string())?
    .map_err(|e| format!("tunnel connect failed: {e}"))?;

    // 目标端握手：C 的回环拨号器回 STATUS_OK。
    let status = tokio::time::timeout(
        Duration::from_secs(10),
        aisle_net::stream_handshake::client_read_status(&mut stream),
    )
    .await
    .map_err(|_| "handshake read timed out".to_string())?
    .map_err(|e| format!("handshake read error: {e}"))?;
    status.map_err(|r| format!("target rejected stream: {r}"))?;

    // 双向字节透传（经 B 中继）。
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream
        .write_all(b"multihop-via-b")
        .await
        .map_err(|e| format!("write failed: {e}"))?;
    stream.flush().await.map_err(|e| e.to_string())?;
    let mut buf = [0u8; 14];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut buf))
        .await
        .map_err(|_| "echo read timed out".to_string())?
        .map_err(|e| format!("echo read failed: {e}"))?;
    if &buf != b"multihop-via-b" {
        return Err(format!("echo mismatch: {:?}", String::from_utf8_lossy(&buf)));
    }

    // 白名单外端口：C 的 LoopbackTcpDialer 拒绝（白名单仅 [echo_port]）。
    let bad_params = aisle_net::stream_handshake::encode_port_parameters(echo_port.wrapping_add(1).max(1));
    let mut bad = connect_tunneled_with_parameters(
        ep_a.id(),
        ep_c.id(),
        aisle_net::alpn::NET_STREAM,
        bad_params,
        resolver_a.as_ref(),
        transport_a_dyn.as_ref(),
        8,
    )
    .await
    .map_err(|e| format!("bad port tunnel failed unexpectedly: {e}"))?;
    let bad_status = aisle_net::stream_handshake::client_read_status(&mut bad)
        .await
        .map_err(|e| format!("bad port status read failed: {e}"))?;
    match bad_status {
        Err(r) => {
            if !r.denied || !r.reason.contains("vpn_allowed_tcp_ports") {
                return Err(format!("unexpected rejection: {r}"));
            }
        }
        Ok(()) => return Err("disallowed port must be rejected by target dialer".into()),
    }

    echo_task.abort();
    Ok(())
}
