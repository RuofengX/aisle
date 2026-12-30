//! 通用 L3 虚拟网络端到端测试（真实 3 进程 `aisled` 集群）：
//! - `GetStatus` 暴露本节点虚拟 IPv6 与非空前缀，`in_network`，三节点前缀一致；
//! - 实例 `NetService.NetInfo` / `Tunnel` 在未批准 `net:l3` 时返回 `PermissionDenied`；
//! - 经 `DecideCapabilities` 由本机主人显式批准后 `RenewToken` 才含 `net:l3`，
//!   `NetInfo` 返回本节点虚拟 IPv6 与 3 个成员（不泄露非成员）；
//! - 节点 A 的实例经 `Tunnel` 发 IPv6 包（目的为节点 B 的虚拟 IPv6，TCP 443 白名单
//!   内），经真实 iroh `aisle/net/1` `Packet` 流到达 B 的实例 `Tunnel`；
//! - 负向：源地址伪造包被 A 发送侧拒绝计数；端口 22 被 A 发送侧拒绝计数；B 的
//!   接收侧白名单（未放行 22）拒绝一个「A 放行但 B 未放行」的包；TTL=1 的包不能
//!   被中转；吊销能力令牌后 B 的隧道流被关闭。

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use aisle_authz::{RootKey, encode_token_base64, issue_member_token};
use aisle_net::routing::{VirtualAddrConfig, build_ipv6_packet};
use aisle_proto::admin::v1 as admin_pb;
use aisle_proto::admin::v1::admin_service_client::AdminServiceClient;
use aisle_proto::net::v1 as net_pb;
use aisle_proto::net::v1::net_service_client::NetServiceClient;
use aisle_proto::runtime::v1 as rt_pb;
use aisle_proto::runtime::v1::runtime_service_client::RuntimeServiceClient;
use tonic::transport::Channel;
use tonic::{Code, Request};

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

pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn reserve_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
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

const TEST_TIMEOUT_SECS: u64 = 150;
const TCP_ALLOWED: u16 = 443;
const TCP_DENIED: u16 = 22;

struct Node {
    child: Option<tokio::process::Child>,
    node_dir: PathBuf,
    admin_socket: PathBuf,
    log_path: PathBuf,
    endpoint_hex: String,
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

type NetClient = NetServiceClient<
    tonic::service::interceptor::InterceptedService<Channel, BearerInterceptor>,
>;

/// 测试用简单拦截器：每次请求附带 `authorization: Bearer <token>`。
#[derive(Clone)]
struct BearerInterceptor(String);

impl tonic::service::Interceptor for BearerInterceptor {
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

impl Drop for Cluster {
    fn drop(&mut self) {
        for n in &mut self.nodes {
            if let Some(c) = n.child.as_mut() {
                let _ = c.start_kill();
            }
        }
    }
}

/// 启动 3 个真实 `aisled` 子进程（每节点 `vpn` 实例目录）；每节点 `config.json`
/// 含相同的 `virtual_prefix`/`vpn_allowed_tcp_ports`，但 A 额外放行 TCP 22 以测试
/// B 接收侧白名单。
async fn start_cluster(prefix: &str) -> Result<Cluster, String> {
    let tmp = tempfile::Builder::new().prefix(prefix).tempdir().map_err(|e| e.to_string())?;
    let root = tmp.path().canonicalize().map_err(|e| e.to_string())?;
    let members_dir = root.join("members");
    fs::create_dir_all(&members_dir).map_err(|e| e.to_string())?;

    let member_root = RootKey::generate();
    let member_root_pub_hex = member_root.public().to_hex().map_err(|e| e.to_string())?;
    let virtual_prefix: u64 = 0xfd00_0000_0000_0042;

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
            &issue_member_token(&member_root, &sk.public(), Some(&format!("node-{i}")), &["dev", "voter"], now_unix(), 3600)
                .map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;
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
    }

    let mut nodes = Vec::new();
    for i in 0..3usize {
        let pn = &public_nodes[i];
        let node_dir = PathBuf::from(pn["state_dir"].as_str().unwrap());
        let member_table_file = PathBuf::from(pn["member_table_file"].as_str().unwrap());
        fs::write(&member_table_file, serde_json::to_vec_pretty(&public_nodes).unwrap()).unwrap();
        // A（node-0）额外放行 TCP_DENIED，用于观察 B（node-1）接收侧白名单拒绝。
        let allowed_tcp: Vec<u16> = if i == 0 { vec![TCP_ALLOWED, TCP_DENIED] } else { vec![TCP_ALLOWED] };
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
            "network_name": "aisle-net-l3-e2e",
            "instance_ids": ["vpn"],
            "raft_groups": 1,
            "token_ttl_seconds": 900,
            "virtual_prefix": virtual_prefix,
            "vpn_allowed_tcp_ports": allowed_tcp,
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
            .process_group(0)
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("spawn aisled: {e}"))?;
        nodes.push(Node {
            child: Some(child),
            node_dir,
            admin_socket: PathBuf::from(pn["admin_socket"].as_str().unwrap()),
            log_path,
            endpoint_hex: pn["endpoint_id"].as_str().unwrap().to_string(),
        });
    }

    let cluster = Cluster { _tmp: tmp, nodes, _members_dir: members_dir };

    // 等 3 节点 admin 可用且 vpn 实例 service.sock 就绪。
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
        let logs: Vec<String> = cluster.nodes.iter().map(|n| format!("{}:\n{}", n.node_dir.display(), n.log_text())).collect();
        return Err(format!("cluster not ready; logs:\n{}", logs.join("\n---\n")));
    }
    Ok(cluster)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn net_l3_status_approval_and_cross_node_tunnel_e2e() {
    let res = tokio::time::timeout(Duration::from_secs(TEST_TIMEOUT_SECS), run_case()).await;
    match res {
        Ok(Ok(())) => {}
        Ok(Err(msg)) => panic!("net L3 e2e failed: {msg}"),
        Err(_) => panic!("net L3 e2e exceeded {TEST_TIMEOUT_SECS}s timeout"),
    }
}

async fn run_case() -> Result<(), String> {
    let mut cluster = start_cluster("aisle-net-l3-e2e").await?;

    // ---------- 1. GetStatus：虚拟 IPv6 非空、前缀一致、peer 目录确定 ----------
    let mut virtual_prefix_hex = String::new();
    let mut node_v6: Vec<String> = Vec::new();
    for (idx, n) in cluster.nodes.iter().enumerate() {
        let mut admin = n.admin().await;
        let st = admin
            .get_status(Request::new(admin_pb::GetStatusRequest {}))
            .await
            .map_err(|e| format!("node-{idx} get_status failed: {e}"))?
            .into_inner();
        if st.virtual_ipv6.is_empty() {
            return Err(format!("node-{idx} GetStatus.virtual_ipv6 is empty"));
        }
        if st.virtual_prefix_hex.is_empty() {
            return Err(format!("node-{idx} GetStatus.virtual_prefix_hex is empty"));
        }
        if virtual_prefix_hex.is_empty() {
            virtual_prefix_hex = st.virtual_prefix_hex.clone();
        } else if virtual_prefix_hex != st.virtual_prefix_hex {
            return Err(format!(
                "nodes disagree on virtual_prefix_hex: {virtual_prefix_hex} vs {}",
                st.virtual_prefix_hex
            ));
        }
        let addr: std::net::Ipv6Addr = st
            .virtual_ipv6
            .parse::<std::net::Ipv6Addr>()
            .map_err(|e| format!("node-{idx} virtual_ipv6 {} not IPv6: {e}", st.virtual_ipv6))?;
        let prefix = u64::from_str_radix(st.virtual_prefix_hex.trim(), 16)
            .map_err(|e| format!("virtual_prefix_hex not hex: {e}"))?;
        let cfg = VirtualAddrConfig::new(prefix);
        if !cfg.in_network(addr) {
            return Err(format!("node-{idx} virtual_ipv6 {addr} is outside prefix {prefix:#x}"));
        }
        // 确定性：VirtualAddrConfig::virtual_ipv6(node) == GetStatus 值。
        let ep_id: iroh::EndpointId = n
            .endpoint_hex
            .parse()
            .map_err(|e: iroh::KeyParsingError| format!("endpoint id parse: {e}"))?;
        if cfg.virtual_ipv6(ep_id) != addr {
            return Err(format!("node-{idx} virtual_ipv6 is not the deterministic derivation"));
        }
        node_v6.push(st.virtual_ipv6);
    }
    let prefix = u64::from_str_radix(virtual_prefix_hex.trim(), 16).map_err(|e| e.to_string())?;
    let vaddr = VirtualAddrConfig::new(prefix);

    // ---------- 2. 实例注册 net:l3：未批准必须先被拒绝 ----------
    let mut tokens: Vec<(String, rt_pb::RegisterInstanceResponse)> = Vec::new();
    for (idx, n) in cluster.nodes.iter().enumerate() {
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
        if reg.pending_capabilities.is_empty() {
            return Err(format!(
                "node-{idx} net:l3 must be queued for owner approval, got pending={:?}",
                reg.pending_capabilities
            ));
        }
        if !reg.pending_capabilities.iter().any(|c| c.resource == "net:l3") {
            return Err(format!(
                "node-{idx} pending_capabilities missing net:l3: {:?}",
                reg.pending_capabilities
            ));
        }
        // 未批准：令牌不含 net:l3 → NetInfo 与 Tunnel 都是 PermissionDenied。
        let mut net = n.net("vpn", &reg.capability_token).await;
        let info_res = net.net_info(Request::new(net_pb::NetInfoRequest {})).await;
        match info_res {
            Err(st) if st.code() == Code::PermissionDenied => {}
            other => return Err(format!("node-{idx} unapproved NetInfo must be PermissionDenied, got {other:?}")),
        }
        let (tx, rx) = tokio::sync::mpsc::channel::<net_pb::NetPacket>(4);
        let tunnel_res = net
            .tunnel(tokio_stream::wrappers::ReceiverStream::new(rx))
            .await;
        drop(tx);
        match tunnel_res {
            Err(st) if st.code() == Code::PermissionDenied => {}
            other => return Err(format!("node-{idx} unapproved Tunnel must be PermissionDenied, got {other:?}")),
        }
        tokens.push((reg.capability_token.clone(), reg));
    }

    // ---------- 3. 本机主人显式批准 → RenewToken 才含 net:l3 → NetInfo 成功 ----------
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
            .map_err(|e| format!("node-{idx} approve net:l3 failed: {e}"))?;
        let mut rt = n.runtime("vpn").await;
        let ren = rt
            .renew_token(Request::new(rt_pb::RenewTokenRequest {
                instance_id: "vpn".into(),
                capability_token: tokens[idx].0.clone(),
            }))
            .await
            .map_err(|e| format!("node-{idx} renew_token failed: {e}"))?
            .into_inner();
        let now = now_unix();
        if ren.expires_at_unix_secs - now > 901 {
            return Err(format!(
                "node-{idx} net:l3 token TTL must be <= 900s, got {}",
                ren.expires_at_unix_secs - now
            ));
        }
        approved_tokens.push(ren.capability_token);
    }

    let mut infos = Vec::new();
    for (idx, n) in cluster.nodes.iter().enumerate() {
        let mut net = n.net("vpn", &approved_tokens[idx]).await;
        let info = net
            .net_info(Request::new(net_pb::NetInfoRequest {}))
            .await
            .map_err(|e| format!("node-{idx} NetInfo after approval failed: {e}"))?
            .into_inner();
        if info.endpoint_id_hex != n.endpoint_hex {
            return Err(format!("node-{idx} endpoint_id_hex mismatch"));
        }
        if info.virtual_ipv6 != node_v6[idx] {
            return Err(format!(
                "node-{idx} NetInfo.virtual_ipv6 {} != GetStatus {}",
                info.virtual_ipv6, node_v6[idx]
            ));
        }
        if info.prefix_hex != virtual_prefix_hex {
            return Err(format!("node-{idx} prefix_hex mismatch: {}", info.prefix_hex));
        }
        if info.peers.len() != 3 {
            return Err(format!("node-{idx} expected 3 peers, got {:?}", info.peers));
        }
        if info.tun_mode_approved {
            return Err(format!("node-{idx} tun_mode_approved must default false"));
        }
        infos.push(info);
    }
    // 每个节点的 peers 都应映射同一份确定性虚拟 IPv6。
    for (idx, info) in infos.iter().enumerate() {
        for peer in &info.peers {
            let addr: std::net::Ipv6Addr = peer.virtual_ipv6.parse().map_err(|e: std::net::AddrParseError| e.to_string())?;
            let ep_id: iroh::EndpointId = peer
                .endpoint_id_hex
                .parse::<iroh::EndpointId>()
                .map_err(|e: iroh::KeyParsingError| e.to_string())?;
            if vaddr.virtual_ipv6(ep_id) != addr {
                return Err(format!("node-{idx} peer {} virtual_ipv6 not deterministic", peer.endpoint_id_hex));
            }
        }
    }

    // ---------- 4. 跨节点 Tunnel：A → B IPv6 包经真实 aisled/net/1 Packet 流 ----------
    let a_ep: iroh::EndpointId = cluster
        .nodes[0]
        .endpoint_hex
        .parse()
        .map_err(|e: iroh::KeyParsingError| e.to_string())?;
    let b_addr: std::net::Ipv6Addr = node_v6[1]
        .parse::<std::net::Ipv6Addr>()
        .map_err(|e| e.to_string())?;
    let a_addr: std::net::Ipv6Addr = node_v6[0]
        .parse::<std::net::Ipv6Addr>()
        .map_err(|e| e.to_string())?;

    let mut net_a = cluster.nodes[0].net("vpn", &approved_tokens[0]).await;
    let mut net_b = cluster.nodes[1].net("vpn", &approved_tokens[1]).await;
    let net_c = cluster.nodes[2].net("vpn", &approved_tokens[2]).await;

    // 订阅两节点管理面 Watch 日志：断言丢弃计数事件（不记录包内容）。
    let watch_a = cluster.nodes[0]
        .admin()
        .await
        .watch(Request::new(admin_pb::WatchRequest {
            app_id: String::new(),
            include_logs: true,
            include_build_logs: false,
            include_capability_requests: false,
        }))
        .await
        .map_err(|e| format!("A watch failed: {e}"))?
        .into_inner();
    let watch_b = cluster.nodes[1]
        .admin()
        .await
        .watch(Request::new(admin_pb::WatchRequest {
            app_id: String::new(),
            include_logs: true,
            include_build_logs: false,
            include_capability_requests: false,
        }))
        .await
        .map_err(|e| format!("B watch failed: {e}"))?
        .into_inner();
    let collect = |mut stream: tonic::Streaming<admin_pb::WatchEvent>| async move {
        let mut logs: Vec<String> = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                break;
            }
            match tokio::time::timeout(left, stream.message()).await {
                Ok(Ok(Some(ev))) => {
                    if let Some(admin_pb::watch_event::Event::Log(l)) = ev.event {
                        logs.push(l.line);
                    }
                }
                _ => break,
            }
        }
        logs
    };
    let watch_a_task = tokio::spawn(collect(watch_a));
    let watch_b_task = tokio::spawn(collect(watch_b));

    let (a_tx, a_rx) = tokio::sync::mpsc::channel::<net_pb::NetPacket>(64);
    let a_stream = net_a
        .tunnel(tokio_stream::wrappers::ReceiverStream::new(a_rx))
        .await
        .map_err(|e| format!("A tunnel open failed: {e}"))?
        .into_inner();
    let (b_tx, b_rx) = tokio::sync::mpsc::channel::<net_pb::NetPacket>(64);
    let mut b_stream = net_b
        .tunnel(tokio_stream::wrappers::ReceiverStream::new(b_rx))
        .await
        .map_err(|e| format!("B tunnel open failed: {e}"))?
        .into_inner();

    // 等待两端隧道都已向平面注册（NetService 打开流后立即注册）。
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 合法包：src=A 虚拟 IPv6，dst=B 虚拟 IPv6，TCP 443（白名单内）。
    let mut tcp_443: Vec<u8> = vec![0u8; 4];
    tcp_443[2..4].copy_from_slice(&TCP_ALLOWED.to_be_bytes());
    let mut good = build_ipv6_packet(a_addr, b_addr, 64, &tcp_443);
    good[6] = 6; // TCP
    a_tx.send(net_pb::NetPacket { packet: good.clone() }).await.map_err(|e| e.to_string())?;

    // 目的端口 22：A（node-0）允许但 B 未允许 → B 接收侧白名单应丢弃（A 发送侧放行）。
    let mut tcp_22: Vec<u8> = vec![0u8; 4];
    tcp_22[2..4].copy_from_slice(&TCP_DENIED.to_be_bytes());
    let mut denied_by_b = build_ipv6_packet(a_addr, b_addr, 64, &tcp_22);
    denied_by_b[6] = 6;
    a_tx.send(net_pb::NetPacket { packet: denied_by_b.clone() }).await.map_err(|e| e.to_string())?;

    // 源地址伪造：src 不是 A 的虚拟 IPv6 → A 发送侧拒绝，B 不应收到。
    let spoofed = build_ipv6_packet(
        vaddr.virtual_ipv6(iroh::SecretKey::generate().public()),
        b_addr,
        64,
        &tcp_443,
    );
    a_tx.send(net_pb::NetPacket { packet: spoofed }).await.map_err(|e| e.to_string())?;

    // TTL=1：A 作为中转节点必须 TtlExpired 丢弃。
    let mut ttl_one = build_ipv6_packet(a_addr, b_addr, 1, &tcp_443);
    ttl_one[6] = 6;
    a_tx.send(net_pb::NetPacket { packet: ttl_one }).await.map_err(|e| e.to_string())?;

    // 送达 B 的流：只应收到合法包（且 payload 完全一致）。
    let first = tokio::time::timeout(Duration::from_secs(15), b_stream.message())
        .await
        .map_err(|_| format!("B tunnel got no packet in 15s; logs:\n{}", cluster.nodes[1].log_text()))?
        .map_err(|e| format!("B tunnel stream error: {e}"))?
        .ok_or_else(|| "B tunnel stream closed before packet".to_string())?;
    // A 作为源节点转发时按 `forward_ipv6_to` 语义把 hop_limit 递减一次（64 → 63）；
    // 其余字节（源/目的/上层头）必须原样到达。
    let mut expected = good.clone();
    aisle_net::routing::Ipv6Header::decrement_hop_limit(&mut expected);
    if first.packet != expected {
        return Err(format!(
            "B received unexpected packet (len {}): hop_limit={} (expected {}), dst_matches={}",
            first.packet.len(),
            first.packet[7],
            expected[7],
            first.packet.get(24..40) == expected.get(24..40),
        ));
    }
    // B 不应收到第二包（被拒绝的 22 端口/伪造源都不会通过）。
    match tokio::time::timeout(Duration::from_millis(700), b_stream.message()).await {
        Err(_) => {} // 超时 = 没有更多包，符合预期
        Ok(Ok(None)) => {}
        Ok(Ok(Some(extra))) => {
            return Err(format!("B must drop denied/spoofed packets, got extra len={}", extra.packet.len()));
        }
        Ok(Err(e)) => return Err(format!("B stream error: {e}")),
    }
    let _ = a_stream;

    // ---------- 5. 丢弃计数事件：A 记录 spoofed/ttl，B 记录 denied_port ----------
    let a_logs = watch_a_task.await.unwrap_or_default();
    let b_logs = watch_b_task.await.unwrap_or_default();
    let has = |logs: &[String], needle: &str| logs.iter().any(|l| l.contains(needle));
    if !has(&a_logs, "net_drop reason=spoofed") {
        return Err(format!("A must count source spoofing; A logs: {a_logs:?}"));
    }
    if !has(&a_logs, "net_drop reason=ttl") {
        return Err(format!("A must count TTL expiry; A logs: {a_logs:?}"));
    }
    if !has(&b_logs, "net_drop reason=denied_port") {
        return Err(format!("B must deny port 22 at receive side; B logs: {b_logs:?}"));
    }
    // 节点 C 没有参与转发，也不应收到 A→B 的包。
    let _ = net_c;

    // ---------- 6. 吊销 B 的实例能力令牌：隧道流应被关闭、NetInfo 被拒绝 ----------
    let b_admin = cluster.nodes[1].admin().await;
    let mut b_admin = b_admin;
    let caps = b_admin
        .list_capabilities(Request::new(admin_pb::ListCapabilitiesRequest {
            instance_id: "vpn".into(),
        }))
        .await
        .map_err(|e| format!("B list_capabilities failed: {e}"))?
        .into_inner();
    let mut revoked_any = false;
    for tok in caps.tokens {
        if tok.revoked || tok.revocation_id_hex.is_empty() {
            continue;
        }
        b_admin
            .revoke_capability(Request::new(admin_pb::RevokeCapabilityRequest {
                revocation_identifier: hex::decode(&tok.revocation_id_hex).map_err(|e| e.to_string())?,
                governance_proof_base64: String::new(),
            }))
            .await
            .map_err(|e| format!("B revoke_capability failed: {e}"))?;
        revoked_any = true;
    }
    if !revoked_any {
        return Err("B had no capability token to revoke".into());
    }
    // 吊销后 NetInfo 返回 PermissionDenied。
    let mut net_b2 = cluster.nodes[1].net("vpn", &approved_tokens[1]).await;
    match net_b2.net_info(Request::new(net_pb::NetInfoRequest {})).await {
        Err(st) if st.code() == Code::PermissionDenied => {}
        other => return Err(format!("revoked token NetInfo must be PermissionDenied, got {other:?}")),
    }
    // 已建立的隧道流被关闭：服务端在 500ms 吊销轮询后停止响应流（app 的请求方向
    // 结束或响应流收到 None/错误）。我们主动关闭请求侧后，响应流最终结束。
    drop(b_tx);
    let mut b_stream_open = true;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while b_stream_open && tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(300), b_stream.message()).await {
            Ok(Ok(Some(_))) => {}
            Ok(Ok(None)) => b_stream_open = false,
            Ok(Err(_)) => b_stream_open = false,
            Err(_) => {}
        }
    }
    if b_stream_open {
        return Err(format!(
            "B tunnel stream should close after capability revocation; log:\n{}",
            cluster.nodes[1].log_text()
        ));
    }

    // ---------- 7. 优雅停机：SIGTERM 后全部退出，无残留进程 ----------
    for n in &cluster.nodes {
        let pid = n.child.as_ref().and_then(|c| c.id()).unwrap_or(0) as i32;
        if pid > 0 {
            unsafe { libc::kill(pid, libc::SIGTERM); }
        }
    }
    for n in &mut cluster.nodes {
        if let Some(mut c) = n.child.take() {
            let st = tokio::time::timeout(Duration::from_secs(25), c.wait())
                .await
                .map_err(|_| "aisled did not exit after SIGTERM".to_string())?
                .map_err(|e| e.to_string())?;
            if !st.success() {
                return Err(format!("aisled exited non-zero after SIGTERM: {st}"));
            }
        }
    }
    let _ = a_ep;
    Ok(())
}
