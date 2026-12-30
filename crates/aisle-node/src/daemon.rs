//! `aisled` 守护进程组装：节点身份持久化、iroh Endpoint + Join/Redis Router、
//! 管理面 UDS gRPC、每实例私有 RuntimeService UDS gRPC 与 SIGTERM 优雅停机。

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use aisle_authz::AuthzError;
use aisle_cache::{serve_connection, ServerState};
use aisle_net::alpn;
use aisle_net::blobs::{BlobNode, MemberBlobPolicy};
use aisle_net::discovery::EndpointConfig as NetEndpointConfig;
use aisle_net::duplex::{ConnectInfo, Duplex};
use aisle_net::join::{JoinBootstrapService, JoinProtocol};
use aisle_net::membership::{Membership, MembershipHooks, VerifiedMember};
use aisle_net::verifier::{AuthzMemberVerifier, AuthzMemberVerifierError};
use aisle_proto::admin::v1::admin_service_server::AdminServiceServer;
use aisle_proto::runtime::v1::runtime_service_server::RuntimeServiceServer;
use iroh::endpoint::VarInt;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_stream::wrappers::UnixListenerStream;

use crate::admin_service::AdminServiceImpl;
use crate::config::{CliArgs, ResolvedConfig};
use crate::data_plane::ensure_service_socket;
use crate::dev_raft::{finish_dev_raft, start_dev_raft_groups};
use crate::ipc::{bind_management_listener, into_tokio_listener, prepare_socket_dir};
use crate::runtime_service::RuntimeServiceImpl;
use crate::state::{
    SharedState, decode_seed_32, derive_root_key_from_node_seed, ensure_private_dir, now_unix,
};

#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("network endpoint error: {0}")]
    Net(String),
    #[error("gRPC server error: {0}")]
    Grpc(String),
}

fn load_or_create_node_secret(path: &Path) -> Result<iroh::SecretKey, DaemonError> {
    if path.exists() {
        let raw = fs::read(path)?;
        let seed = decode_seed_32(&raw).map_err(DaemonError::Config)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(iroh::SecretKey::from_bytes(&seed))
    } else {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            ensure_private_dir(parent).map_err(DaemonError::Config)?;
        }
        let sk = iroh::SecretKey::generate();
        aisle_authz::keywrap::write_secret_file_atomic(path, &sk.to_bytes())
            .map_err(|e| DaemonError::Config(format!("cannot persist node key {}: {e}", path.display())))?;
        Ok(sk)
    }
}

fn is_safe_component(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id != "."
        && id != ".."
        && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

fn ensure_safe_socket_parent(parent: &Path) -> Result<(), DaemonError> {
    // 禁止把系统共享临时根目录 chmod 0700。
    for sys in ["/tmp", "/var/tmp", "/", "/dev/shm", "/run"] {
        if parent == Path::new(sys) {
            return Err(DaemonError::Config(format!(
                "admin_socket parent {} is a system shared directory; put the socket in a dedicated node dir",
                parent.display()
            )));
        }
    }
    ensure_private_dir(parent).map_err(DaemonError::Config)?;
    prepare_socket_dir(parent).map_err(|e| DaemonError::Config(format!("prepare socket dir: {e}")))?;
    Ok(())
}

async fn shutdown_future(mut rx: watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn wait_for_os_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        let mut int = signal(SignalKind::interrupt()).expect("install SIGINT handler");
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// 内嵌 Redis RESP 缓存协议 handler：调用方前缀绑定到 TLS 已认证 peer。
struct RedisCacheProtocol {
    cache: Arc<ServerState>,
    membership: Arc<Membership>,
}

impl std::fmt::Debug for RedisCacheProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedisCacheProtocol").finish()
    }
}

impl ProtocolHandler for RedisCacheProtocol {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let remote = conn.remote_id();
        if !self.membership.is_member(remote) {
            conn.close(VarInt::from_u32(1), b"cache requires member identity");
            return Ok(());
        }
        let peer_hex = hex::encode(remote.as_bytes());
        let prefix_pattern = format!("{peer_hex}:*");
        let caller = aisle_cache::Caller::with_prefixes(&peer_hex, &[&prefix_pattern]);

        while let Ok((send, recv)) = conn.accept_bi().await {
            let io = Duplex::new(send, recv, ConnectInfo::direct(remote));
            let ctx = self.cache.new_external_context(caller.clone());
            let cache = self.cache.clone();
            tokio::spawn(async move {
                let _ = serve_connection(io, cache, ctx).await;
            });
        }
        Ok(())
    }
}

/// 节点可公开的非秘密运行描述（写到 state_dir/endpoint.json，供运维与测试发现）。
fn write_public_runtime_info(
    state: &SharedState,
    state_dir: &Path,
    admin_socket: &Path,
    listen_addr: &str,
    instance_ids: &[String],
) -> Result<(), DaemonError> {
    let root_pub_hex = state.root_public.to_hex().map_err(|e| DaemonError::Config(e.to_string()))?;
    aisle_authz::keywrap::write_secret_file_atomic(
        &state_dir.join("root_public_key.hex"),
        format!("{root_pub_hex}\n").as_bytes(),
    )
    .map_err(|e| DaemonError::Config(format!("cannot write root_public_key.hex: {e}")))?;
    let member_root_hex = state.member_root_public.to_hex().map_err(|e| DaemonError::Config(e.to_string()))?;
    let doc = serde_json::json!({
        "endpoint_id_hex": state.endpoint_id_hex,
        "node_id": state.node_id,
        "network_name": state.network_name,
        "listen_addr": listen_addr,
        "admin_socket": admin_socket,
        "root_public_key_hex": root_pub_hex,
        "member_root_public_key_hex": member_root_hex,
        "instance_ids": instance_ids,
        "instance_runtime_sockets": instance_ids.iter().map(|id| format!("instances/{}/runtime.sock", crate::ipc::instance_dir_name(id))).collect::<Vec<_>>(),
        "instance_service_sockets": instance_ids.iter().map(|id| format!("instances/{}/service.sock", crate::ipc::instance_dir_name(id))).collect::<Vec<_>>(),
    });
    aisle_authz::keywrap::write_secret_file_atomic(
        &state_dir.join("endpoint.json"),
        serde_json::to_string_pretty(&doc).unwrap_or_default().as_bytes(),
    )
    .map_err(|e| DaemonError::Config(format!("cannot write endpoint.json: {e}")))?;
    Ok(())
}

pub async fn run_daemon(cli: CliArgs) -> Result<(), DaemonError> {
    let cfg = ResolvedConfig::load(&cli).map_err(DaemonError::Config)?;
    ensure_private_dir(&cfg.state_dir).map_err(DaemonError::Config)?;
    ensure_private_dir(&cfg.data_dir).map_err(DaemonError::Config)?;

    let node_secret = load_or_create_node_secret(&cfg.node_key_file())?;
    let expected_ep_hex = cfg.inner.endpoint_id.trim();
    let derived_hex = hex::encode(node_secret.public().as_bytes());
    if expected_ep_hex.len() == 64 && expected_ep_hex.chars().all(|c| c.is_ascii_hexdigit())
        && !expected_ep_hex.eq_ignore_ascii_case(&derived_hex)
    {
        return Err(DaemonError::Config(format!(
            "config endpoint_id {expected_ep_hex} does not match node key public key {derived_hex}"
        )));
    }

    let root_key = derive_root_key_from_node_seed(&node_secret.to_bytes()).map_err(DaemonError::Config)?;
    let membership = Arc::new(Membership::new());
    let state = SharedState::from_config(&cfg, root_key, node_secret.clone(), membership.clone())
        .map_err(DaemonError::Config)?;
    state.import_members(&cfg);

    // 写 pid 文件（便于运维查看，进程退出不依赖它）。
    let _ = fs::write(cfg.state_dir.join("aisled.pid"), format!("{}\n", std::process::id()));

    // iroh Endpoint：Minimal 预设、关闭 n0 公网服务、绑定 listen_addr（回环时只绑回环）。
    let listen_parsed = cfg.inner.listen_addr.parse::<std::net::SocketAddr>()
        .map_err(|e| DaemonError::Config(format!("invalid listen_addr {}: {e}", cfg.inner.listen_addr)))?;
    let loopback_only = listen_parsed.ip().is_loopback();
    let ep_cfg = NetEndpointConfig {
        relay_urls: cfg.inner.relay_urls.clone(),
        allow_n0_public_services: false,
        enable_mdns: false,
        disable_portmapper: true,
        bind_socket: Some(cfg.inner.listen_addr.clone()),
        loopback_only,
        ..NetEndpointConfig::default()
    };
    let hooks = MembershipHooks::new(membership.clone());
    let aisle_ep = ep_cfg
        .bind(Some(node_secret.clone()), Some(hooks))
        .await
        .map_err(|e| DaemonError::Net(e.to_string()))?;
    let bound_endpoint_id = aisle_ep.endpoint.id();
    if bound_endpoint_id != state.endpoint_id {
        return Err(DaemonError::Net("bound iroh EndpointId differs from node key public key".to_string()));
    }

    // 从 member_table_file 导入成员的静态回环地址到 MemoryLookup 与共享直连地址表。
    *state.member_table_path.write().unwrap_or_else(|e| e.into_inner()) = cfg.inner.member_table_file.clone();
    *state.iroh_endpoint.write().unwrap_or_else(|e| e.into_inner()) = Some(aisle_ep.endpoint.clone());
    if let Some(table_file) = &cfg.inner.member_table_file {
        if let Ok(text) = fs::read_to_string(table_file) {
            if let Ok(nodes) = serde_json::from_str::<Vec<serde_json::Value>>(&text) {
                for n in nodes {
                    let (Some(ep_hex), Some(addr_str)) = (
                        n.get("endpoint_id").and_then(|v| v.as_str()),
                        n.get("listen_addr").and_then(|v| v.as_str()),
                    ) else { continue };
                    if let (Ok(pk), Ok(sa)) = (aisle_crypto::endpoint_id_from_hex(ep_hex), addr_str.parse::<std::net::SocketAddr>()) {
                        aisle_ep.memory_lookup.add_endpoint_info(iroh::EndpointAddr::new(pk).with_ip_addr(sa));
                    }
                }
            }
        }
    }
    crate::grpc_bridge::refresh_peer_socket_addrs(&state);

    // 成员令牌验证器：AuthzMemberVerifier 闭包内直接调用 aisle_authz::verify_member_token，
    // 与本进程共享同一 member_root_public 与 RevocationSet。
    let state_for_verify = state.clone();
    let verifier = Arc::new(AuthzMemberVerifier::with_error_mapper(
        move |bytes: &[u8], peer: iroh::EndpointId| -> Result<VerifiedMember, AuthzError> {
            let revoked = state_for_verify.revoked.read().unwrap_or_else(|e| e.into_inner());
            let claims = aisle_authz::verify_member_token(
                bytes,
                &state_for_verify.member_root_public,
                &peer,
                &revoked,
                now_unix(),
            )?;
            Ok(crate::state::to_net_verified_member(&claims))
        },
        |err: AuthzError| -> AuthzMemberVerifierError {
            let msg = err.to_string();
            match err {
                AuthzError::Revoked => AuthzMemberVerifierError::revoked(msg),
                AuthzError::PeerMismatch { .. } => AuthzMemberVerifierError::node_mismatch(msg),
                AuthzError::Expired { .. } => AuthzMemberVerifierError::expired(msg),
                _ => AuthzMemberVerifierError::unauthenticated(msg),
            }
        },
    ));

    let join_service = JoinBootstrapService::with_authz_verifier(
        state.endpoint_id,
        state.network_name.clone(),
        membership.clone(),
        verifier,
    );
    let mut join_changes_rx = join_service.subscribe_member_changes();
    let join_protocol = JoinProtocol::new(join_service);

    let cache_state = state.cache_state.clone();
    let cache_protocol = RedisCacheProtocol { cache: cache_state, membership: membership.clone() };

    let blob_dir = cfg.data_dir.join("blobs");
    ensure_private_dir(&blob_dir).map_err(DaemonError::Config)?;
    let blob_node = Arc::new(
        BlobNode::open(
            &blob_dir,
            aisle_ep.endpoint.clone(),
            Some(membership.clone()),
            Arc::new(MemberBlobPolicy),
        )
        .await
        .map_err(|e| DaemonError::Net(format!("open iroh-blobs store failed: {e}")))?,
    );

    // 内嵌开发 Raft：第一阶段启动控制组 0 与数据组 1..=K（全部 iroh、无 TCP 监听）并注册进共享 service。
    let dev_bootstrap = start_dev_raft_groups(&cfg, &aisle_ep.endpoint, &state)
        .await
        .map_err(DaemonError::Config)?;

    // 集群状态同步：持久化 LoroStore（`<data_dir>/sync`）+ 吊销 GSet + `aisle/sync/1` gRPC 协议。
    let (sync_store, rev_gset) = crate::cluster_sync::open_store_and_gset(&cfg.data_dir)
        .map_err(DaemonError::Config)?;
    *state.sync_store.write().unwrap_or_else(|e| e.into_inner()) = Some(sync_store.clone());
    *state.revocation_gset.write().unwrap_or_else(|e| e.into_inner()) = Some(rev_gset.clone());
    {
        let mut set = state.revoked.write().unwrap_or_else(|e| e.into_inner());
        let _ = aisle_sync::merge_authz_and_gset(&mut set, &rev_gset);
    }
    let sync_engine = Arc::new(aisle_sync::SyncEngine::new(sync_store.clone(), rev_gset.clone()));
    let sync_policy = Arc::new(aisle_sync::MembershipPeerPolicy::new(membership.clone()));
    let sync_grpc_service = aisle_sync::GrpcSyncService::new(sync_engine.clone(), sync_policy);
    let sync_protocol = aisle_sync::SyncProtocol::new(sync_grpc_service);
    let grpc_bridge_protocol = crate::grpc_bridge::GrpcBridgeProtocol::new(state.clone());

    // 通用 L3 转发平面：本节点虚拟地址前缀 + Babel 路由 + 成员目录 + 端口白名单。
    // 与 Relay/Babel/Packet 一起挂在主 Router 的 `alpn::NET` 上（不新建 Router）。
    let vaddr = aisle_net::routing::VirtualAddrConfig::new(state.virtual_prefix);
    let babel_node = aisle_net::babel::BabelNetNode::new(
        state.endpoint_id,
        vaddr,
        aisle_net::babel::BabelConfig::default(),
        Some(membership.clone()),
    )
    .map_err(|e| DaemonError::Net(format!("init Babel node failed: {e}")))?;
    let babel_table = babel_node.table();
    let iroh_transport = Arc::new(aisle_net::relay::IrohNetTransport::new(
        aisle_ep.endpoint.clone(),
    ));
    // 成员回环地址注入 transport，供 `open_packet` / `open_babel` 直连。
    for rec in membership.live_members() {
        if rec.node == state.endpoint_id {
            continue;
        }
        let addr = crate::grpc_bridge::resolve_peer_addr(&state, &aisle_ep.endpoint, rec.node);
        iroh_transport.add_peer(addr);
    }
    let port_policy = aisle_net::routing::PortPolicy {
        allowed_tcp_ports: cfg.inner.vpn_allowed_tcp_ports.clone(),
        allowed_udp_ports: cfg.inner.vpn_allowed_udp_ports.clone(),
        allow_icmpv6: cfg.inner.vpn_allow_icmpv6.unwrap_or(true),
    };
    let net_plane = crate::net_plane::NetPlane::new(
        state.endpoint_id,
        vaddr,
        membership.clone(),
        babel_table.clone(),
        port_policy,
        iroh_transport.clone() as Arc<dyn aisle_net::relay::NetTransport>,
    );
    {
        let st = state.clone();
        net_plane.set_log_sink(Arc::new(move |line: String| {
            st.emit_log_event("aisled", line);
        }));
    }
    *state.net_plane.write().unwrap_or_else(|e| e.into_inner()) = Some(net_plane.clone());

    // 本地 `LocalDialer`：`aisle/net/stream/1`（`NetService.OpenStream`）到达本节点后，
    // 按本节点 `vpn_allowed_tcp_ports` 白名单只向**回环** `127.0.0.1:<port>` 拨号并
    // 回写握手结果（见 `crate::local_dialer`）；其它 ALPN 拒绝。
    let net_relay_service = crate::net_plane::build_net_relay_service(
        &net_plane,
        Arc::new(crate::local_dialer::LoopbackTcpDialer {
            allowed_tcp_ports: Arc::new(cfg.inner.vpn_allowed_tcp_ports.clone()),
        }),
    );
    // Babel 引擎墙钟 ticker（驱动 Hello/Update）。
    let babel_ticker = babel_node.start_wall_clock();

    // 唯一主 Router：把 Raft 协议与 Join/Redis/Blob/Sync/GrpcBridge 挂在同一个 iroh Endpoint 的同一个 Router 上。
    // 必须在 initialize_voters 之前 spawn，确保其它 voter 的 Vote/AppendEntries 能到达本机各组。
    let mut router_builder = Router::builder(aisle_ep.endpoint.clone())
        .accept(alpn::JOIN, join_protocol)
        .accept(alpn::REDIS, cache_protocol)
        .accept(alpn::SYNC, sync_protocol)
        .accept(alpn::GRPC, grpc_bridge_protocol)
        .accept(alpn::NET, aisle_net::relay::relay_protocol(net_relay_service))
        .accept(BlobNode::alpn(), blob_node.protocol());
    if let Some(b) = &dev_bootstrap {
        router_builder = router_builder.accept(alpn::RAFT, b.protocol.clone());
    }
    let router = router_builder.spawn();
    state.set_blob_node(blob_node);

    // 第二阶段：初始化 voter、等全部组 leader 就绪、从控制组 SQL 加载/初始化持久化 ShardMap。
    let mut dev_raft = None;
    if let Some(bootstrap) = dev_bootstrap {
        match finish_dev_raft(bootstrap).await {
            Ok(cluster) => {
                *state.raft_db.write().unwrap_or_else(|e| e.into_inner()) = Some(cluster.control_db.clone());
                *state.shard_router.write().unwrap_or_else(|e| e.into_inner()) = Some(cluster.shard_router.clone());
                dev_raft = Some(cluster);
            }
            Err(e) => {
                babel_ticker.abort();
                let _ = babel_ticker.await;
                let _ = router.shutdown().await;
                aisle_ep.endpoint.close().await;
                return Err(DaemonError::Config(e));
            }
        }
    }

    // 后台周期对账（500ms-1s 间隔，本地写入亦触发；排除本机成员），停机时先停。
    let state_for_peers = state.clone();
    let ep_for_peers = aisle_ep.endpoint.clone();
    let peers_fn: Arc<dyn Fn() -> Vec<(iroh::EndpointId, Option<iroh::EndpointAddr>)> + Send + Sync> =
        Arc::new(move || {
            crate::grpc_bridge::refresh_peer_socket_addrs(&state_for_peers);
            let mut out = std::collections::BTreeMap::new();
            for rec in state_for_peers.membership.live_members() {
                if rec.node == state_for_peers.endpoint_id || !state_for_peers.membership.is_member(rec.node) {
                    continue;
                }
                let addr = crate::grpc_bridge::resolve_peer_addr(&state_for_peers, &ep_for_peers, rec.node);
                out.insert(rec.node, Some(addr));
            }
            out.into_iter().collect()
        });
    let peer_sync_handle = aisle_sync::start_periodic_sync(
        sync_engine.clone(),
        aisle_ep.endpoint.clone(),
        peers_fn,
        Duration::from_millis(750),
    );

    // 本机服务租约目录桥接 UDS 管理器。
    let bridge_mgr = crate::grpc_bridge::BridgeManager::new(&state, &cfg.data_dir)
        .map_err(|e| DaemonError::Grpc(format!("init bridge manager failed: {e}")))?;
    *state.bridge_manager.write().unwrap_or_else(|e| e.into_inner()) = Some(bridge_mgr.clone());

    // 管理 UDS 与实例 runtime.sock 监听器在 Raft 全部就绪后才绑定并对外服务。
    let admin_socket = cfg.admin_socket();
    let admin_parent = admin_socket.parent().filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| DaemonError::Config(format!("admin_socket {} has no parent dir", admin_socket.display())))?;
    ensure_safe_socket_parent(admin_parent)?;
    let admin_std_listener = bind_management_listener(&admin_socket)?;
    let admin_tokio_listener = into_tokio_listener(admin_std_listener)?;

    let instance_ids = cfg.instance_ids();
    for id in &instance_ids {
        if !is_safe_component(id) {
            return Err(DaemonError::Config(format!("unsafe instance_id '{id}' in instance_ids")));
        }
    }
    let mut instance_listeners = Vec::new();
    let mut runtime_socket_paths = Vec::new();
    for id in &instance_ids {
        let dir = crate::ipc::instance_dir(&cfg.state_dir, id);
        prepare_socket_dir(&dir)?;
        let sock_path = dir.join("runtime.sock");
        let std_l = bind_management_listener(&sock_path)?;
        let tok_l = into_tokio_listener(std_l)?;
        runtime_socket_paths.push(sock_path);
        instance_listeners.push((id.clone(), tok_l));
    }

    let local_quic_addrs: Vec<String> = aisle_ep
        .endpoint
        .bound_sockets()
        .into_iter()
        .map(|mut sa| {
            if sa.ip().is_unspecified() {
                sa.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
            }
            sa.to_string()
        })
        .collect();

    // 为每个实例预绑定数据面 service.sock（gRPC Db/Sys 与 RESP 按协议首字节分流；DB 走多组路由）。
    let mut service_socket_paths = Vec::new();
    for id in &instance_ids {
        let sock = ensure_service_socket(&state, id).map_err(DaemonError::Config)?;
        service_socket_paths.push(sock);
    }

    write_public_runtime_info(
        &state,
        &cfg.state_dir,
        &admin_socket,
        &local_quic_addrs.first().cloned().unwrap_or_else(|| cfg.inner.listen_addr.clone()),
        &instance_ids,
    )?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut tasks: JoinSet<Result<(), String>> = JoinSet::new();

    // 本机回环 HTTP IngressProxy：挂在 daemon 的 JoinSet 中，复用同一 shutdown watch 信号。
    let ingress_proxy = aisle_publish::orchestrator::IngressProxy::new();
    let ingress_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| DaemonError::Grpc(format!("bind loopback HTTP ingress failed: {e}")))?;
    let ingress_addr = ingress_listener
        .local_addr()
        .map_err(|e| DaemonError::Grpc(format!("read HTTP ingress local_addr failed: {e}")))?;
    // 格式：`127.0.0.1:<port>`（不带 `http://` 前缀；proto 注释约定回环 ip:port）。
    *state.http_ingress_addr.write().unwrap_or_else(|e| e.into_inner()) = ingress_addr.to_string();
    {
        let proxy = ingress_proxy.clone();
        let rx = shutdown_rx.clone();
        tasks.spawn(async move {
            axum::serve(ingress_listener, proxy.router())
                .with_graceful_shutdown(shutdown_future(rx))
                .await
                .map_err(|e| format!("HTTP ingress server failed: {e}"))
        });
    }

    // 发布编排管理器（RevisionController + SupervisedSandboxLauncher + IngressProxy）。
    let publish_manager = crate::publish_manager::PublishManager::new(
        state.clone(),
        cfg.inner.trusted_publisher_keys.clone(),
        ingress_proxy.clone(),
    );
    *state.publish_manager.write().unwrap_or_else(|e| e.into_inner()) = Some(publish_manager);

    // 期望状态放置收敛、PresenceLease 租约续签/同步与吊销双向桥后台循环（统一纳入 daemon 停机 drain）。
    {
        let s = state.clone();
        let rx = shutdown_rx.clone();
        tasks.spawn(async move { crate::desired_sync::run_desired_loop(s, rx).await });
    }
    {
        let s = state.clone();
        let rx = shutdown_rx.clone();
        tasks.spawn(async move { crate::lease_sync::run_lease_loop(s, rx).await });
    }
    {
        let s = state.clone();
        let rx = shutdown_rx.clone();
        tasks.spawn(async move { crate::cluster_sync::run_revocation_bridge(s, rx).await });
    }
    // 成员地址表刷新 + Babel 出站链接维护（在线成员逐条建立 `NetTunnel.Babel` 流）。
    {
        let plane = net_plane.clone();
        let state_for_net = state.clone();
        let ep = aisle_ep.endpoint.clone();
        let iroh_transport_for_net = iroh_transport.clone();
        let rx = shutdown_rx.clone();
        tasks.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(400));
            loop {
                tokio::select! {
                    _ = shutdown_future(rx.clone()) => break,
                    _ = ticker.tick() => {
                        crate::grpc_bridge::refresh_peer_socket_addrs(&state_for_net);
                        for rec in state_for_net.membership.live_members() {
                            if rec.node == state_for_net.endpoint_id {
                                continue;
                            }
                            let addr = crate::grpc_bridge::resolve_peer_addr(
                                &state_for_net, &ep, rec.node);
                            iroh_transport_for_net.add_peer(addr);
                        }
                        plane.reconcile_babel_links().await;
                    }
                }
            }
            plane.shutdown_links().await;
            Ok(())
        });
    }

    let admin_service = AdminServiceImpl::new(state.clone());
    {
        let rx = shutdown_rx.clone();
        tasks.spawn(async move {
            tonic::transport::Server::builder()
                .add_service(AdminServiceServer::new(admin_service))
                .serve_with_incoming_shutdown(UnixListenerStream::new(admin_tokio_listener), shutdown_future(rx))
                .await
                .map_err(|e| format!("admin UDS gRPC server failed: {e}"))
        });
    }
    for (id, listener) in instance_listeners {
        let rx = shutdown_rx.clone();
        let rt_service = RuntimeServiceImpl::new(state.clone(), id.clone());
        tasks.spawn(async move {
            tonic::transport::Server::builder()
                .add_service(RuntimeServiceServer::new(rt_service))
                .serve_with_incoming_shutdown(UnixListenerStream::new(listener), shutdown_future(rx))
                .await
                .map_err(|e| format!("runtime UDS gRPC server for {id} failed: {e}"))
        });
    }

    // 成员入网事件转发到管理面 Watch。
    let state_for_join_events = state.clone();
    let join_event_task = tokio::spawn(async move {
        loop {
            match join_changes_rx.recv().await {
                Ok(aisle_net::join::MemberChangeEvent::Added(rec)) => {
                    let hex_id = hex::encode(rec.node.as_bytes());
                    state_for_join_events.emit_log_event("aisled", format!("member_joined endpoint={hex_id}"));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    let server_result: Result<(), DaemonError> = tokio::select! {
        _ = wait_for_os_signal() => Ok(()),
        res = tasks.join_next() => {
            match res {
                Some(Ok(Ok(()))) => Err(DaemonError::Grpc("a gRPC server task exited unexpectedly before shutdown".into())),
                Some(Ok(Err(e))) => Err(DaemonError::Grpc(e)),
                Some(Err(join_err)) => Err(DaemonError::Grpc(format!("gRPC server task join failed: {join_err}"))),
                None => Err(DaemonError::Grpc("no gRPC server tasks were running".into())),
            }
        }
    };

    // 停机顺序：先停周期对账（避免停机中发起新同步），再发 shutdown watch 停后台收敛/租约/吊销循环与
    // gRPC/HTTP 服务并 drain（确保收敛循环子任务在 pm.shutdown_all 之前退出），随后停应用子进程（DB/Raft 仍在线），
    // 最后停桥接 UDS、Raft、主 Router、blob 与 iroh endpoint。
    peer_sync_handle.stop().await;
    let _ = shutdown_tx.send(true);
    let drain = async {
        while let Some(_) = tasks.join_next().await {}
    };
    if tokio::time::timeout(Duration::from_secs(8), drain).await.is_err() {
        tasks.abort_all();
        while let Some(_) = tasks.join_next().await {}
    }

    if let Some(pm) = state
        .publish_manager
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
    {
        let _ = tokio::time::timeout(Duration::from_secs(15), pm.shutdown_all()).await;
    }
    *state.publish_manager.write().unwrap_or_else(|e| e.into_inner()) = None;

    bridge_mgr.shutdown().await;
    *state.bridge_manager.write().unwrap_or_else(|e| e.into_inner()) = None;

    join_event_task.abort();
    let _ = join_event_task.await;

    // 显式停止 Raft 节点：先清路由句柄阻止新请求进入，再并发停止所有控制/数据组并等待 WAL 释放锁。
    *state.shard_router.write().unwrap_or_else(|e| e.into_inner()) = None;
    *state.raft_db.write().unwrap_or_else(|e| e.into_inner()) = None;
    if let Some(cluster) = dev_raft.take() {
        crate::dev_raft::stop_all_dev_raft_nodes(cluster.nodes).await;
    }

    babel_ticker.abort();
    let _ = babel_ticker.await;
    if let Some(plane) = state
        .net_plane
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .take()
    {
        plane.shutdown_links().await;
    }
    let _ = router.shutdown().await;
    let stored_blob_node = state
        .blob_node
        .write()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    if let Some(blob_node) = stored_blob_node {
        if let Ok(blob_node) = Arc::try_unwrap(blob_node) {
            let _ = tokio::time::timeout(Duration::from_secs(5), blob_node.shutdown()).await;
        }
    }
    aisle_ep.endpoint.close().await;

    for sock in runtime_socket_paths.iter().chain(service_socket_paths.iter()) {
        let _ = fs::remove_file(sock);
    }
    let _ = fs::remove_file(&admin_socket);

    server_result?;
    tracing::info!("aisled graceful shutdown complete");
    Ok(())
}
