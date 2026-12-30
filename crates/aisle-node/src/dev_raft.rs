//! 开发集群多组 iroh Raft 启动（`AisleNode::start_iroh_with_shared_service` + `DbNode`）。
//!
//! - 控制组固定 `group_id = 0`，数据分片组 `group_id = 1..=K`（默认 K=8），每组 voter >=3。
//! - 所有组共享同一个 `AisleRaftService` 和宿主唯一的 iroh Router（ALPN `aisle/raft/1`），
//!   不绑定任何 Raft TCP listener；`RaftNode.addr` 为 64 位小写 hex EndpointId。
//! - 触发条件：config 含 `members_dir` 且成员表（`member_table_file` 或已验签的
//!   `members_dir/*.biscuit`）解析出 `>=3` 个成员 EndpointId，且本机在其中；否则不启用 Raft。

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aisle_net::membership::MemberRecord;
use aisle_raft::db::{default_openraft_config, AisleNode, AisleNodeConfig, DbNode, DbNodeConfig};
use aisle_raft::iroh_net::IrohAddrResolver;
use aisle_raft::network::{AisleRaftService, ExtensionPeerIdentity, StrictPeerAuthenticator};
use aisle_raft::shard::ShardMap;
use aisle_raft::types::RaftNode;
use aisle_raft::{IrohDuplexConnector, IrohNodeOptions, IrohRaftProtocol};
use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;

use crate::config::ResolvedConfig;
use crate::shard_router::{ShardDbRouter, ShardRouterError, CONTROL_GROUP_ID, default_shard_map, resolve_data_group_count};
use crate::state::SharedState;

/// 控制组 group_id（兼容旧内部命名；固定为 0）。
pub const DEV_RAFT_GROUP_ID: u32 = CONTROL_GROUP_ID;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RaftAddrRecord {
    node_id: u64,
    addr: String,
    endpoint_id_hex: String,
    pid: u32,
}

fn addr_file_path(members_dir: &Path, node_id: u64) -> PathBuf {
    members_dir.join(format!("raft-group0-node-{node_id}.json"))
}

fn collect_member_hexes(
    cfg: &ResolvedConfig,
    state: &SharedState,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let valid_hex = |s: &str| -> Option<String> {
        let lower = s.trim().to_ascii_lowercase();
        if lower.len() == 64 && lower.chars().all(|c| c.is_ascii_hexdigit()) {
            Some(lower)
        } else {
            None
        }
    };

    if let Some(table_file) = cfg.inner.member_table_file.as_ref().filter(|p| !p.as_os_str().is_empty()) {
        if let Ok(text) = fs::read_to_string(table_file) {
            if let Ok(nodes) = serde_json::from_str::<Vec<serde_json::Value>>(&text) {
                for n in nodes {
                    if let Some(hex_str) = n.get("endpoint_id").and_then(|v| v.as_str()).and_then(valid_hex) {
                        out.insert(hex_str);
                    }
                }
            }
        }
    }

    // 共享 members_dir 内经验签的成员令牌也是确定性的成员来源。
    if let Some(dir) = cfg.inner.members_dir.as_ref() {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().is_none_or(|ext| ext != "biscuit") {
                    continue;
                }
                let Ok(raw) = fs::read(&path) else { continue };
                let trimmed: String = String::from_utf8_lossy(&raw)
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                let Ok(bytes) = aisle_authz::decode_base64_url_safe(&trimmed) else { continue };
                let revoked = state.revoked.read().unwrap_or_else(|e| e.into_inner());
                if let Ok(claims) = crate::state::verify_standalone_member(&bytes, &state.member_root_public, &revoked) {
                    out.insert(hex::encode(claims.node.as_bytes()));
                }
            }
        }
    }
    out
}

fn dev_db_config() -> DbNodeConfig {
    DbNodeConfig {
        write_timeout: Duration::from_millis(1800),
        read_timeout: Duration::from_millis(1500),
        session_timeout: Duration::from_secs(15),
        catchup_timeout: Duration::from_secs(10),
        reaper_interval: Duration::from_millis(100),
    }
}

/// 第一阶段产物：本地所有组 `AisleNode` 已启动并注册进 `shared_service`，
/// 但尚未初始化 voter。调用方必须先把 `protocol` 挂到主 Router 并 `.spawn()`，再调 [`finish_dev_raft`]。
pub struct DevRaftBootstrap {
    pub local_nodes: Vec<AisleNode>,
    pub protocol: IrohRaftProtocol,
    pub voters: BTreeMap<u64, RaftNode>,
    pub my_node_id: u64,
    pub data_group_count: u32,
}

/// 完成 voter 初始化、leader 就绪与 `ShardMap` 加载后的本机开发 Raft 集群句柄。
pub struct DevRaftCluster {
    pub nodes: Vec<AisleNode>,
    pub shard_router: ShardDbRouter,
    pub control_db: DbNode,
    pub data_dbs: BTreeMap<u32, DbNode>,
    pub my_node_id: u64,
    pub data_group_count: u32,
}

/// 第一阶段：解析 voter、为本机启动控制组 0 与数据组 `1..=K`（全部走 iroh，零 Raft TCP 监听）。
/// 不在内部绑 Router，以便调用方把 `protocol` 合并进唯一的业务主 Router。
pub async fn start_dev_raft_groups(
    cfg: &ResolvedConfig,
    endpoint: &iroh::Endpoint,
    state: &SharedState,
) -> Result<Option<DevRaftBootstrap>, String> {
    let Some(members_dir) = cfg.inner.members_dir.as_ref().filter(|p| !p.as_os_str().is_empty()) else {
        return Ok(None);
    };

    let members = collect_member_hexes(cfg, state);
    if members.len() < 3 {
        tracing::info!(members = members.len(), "dev Raft disabled: fewer than 3 members in table");
        return Ok(None);
    }

    let self_hex = state.endpoint_id_hex.to_ascii_lowercase();
    let sorted: Vec<String> = members.iter().cloned().collect();
    let Some(my_idx) = sorted.iter().position(|h| h == &self_hex) else {
        tracing::warn!("self endpoint is not in the members table; dev Raft disabled on this node");
        return Ok(None);
    };
    let my_node_id = (my_idx + 1) as u64;
    let voter_ids: BTreeSet<u64> = (1..=sorted.len() as u64).collect();

    let mut voters = BTreeMap::new();
    let mut peer_sockets: HashMap<iroh::EndpointId, std::net::SocketAddr> = HashMap::new();
    for (idx, hex_ep) in sorted.iter().enumerate() {
        let raw = hex::decode(hex_ep).map_err(|e| format!("member endpoint hex invalid: {e}"))?;
        let arr: [u8; 32] = raw.try_into().map_err(|_| "member pubkey must be 32 bytes".to_string())?;
        let peer_id: iroh::EndpointId = hex_ep
            .parse()
            .map_err(|e| format!("member endpoint id parse failed: {e}"))?;
        voters.insert((idx + 1) as u64, RaftNode::new(arr, hex_ep.clone()));

        // 确保每个 voter 都在本地 Membership 表内（IrohRaftProtocol 的 membership 过滤依赖它）。
        if !state.membership.is_member(peer_id) {
            let _ = state.membership.insert_preverified(MemberRecord {
                node: peer_id,
                token: Vec::new(),
                groups: vec!["dev-raft".to_string()],
                expires_at: None,
                revocation_ids: Vec::new(),
            });
        }
    }

    // 解析成员带外回环 listen_addr -> SocketAddr（本地直连寻址，无需 TCP Raft 地址文件交换）。
    if let Some(table_file) = cfg.inner.member_table_file.as_ref() {
        if let Ok(text) = fs::read_to_string(table_file) {
            if let Ok(nodes) = serde_json::from_str::<Vec<serde_json::Value>>(&text) {
                for n in nodes {
                    let (Some(ep_hex), Some(addr_str)) = (
                        n.get("endpoint_id").and_then(|v| v.as_str()),
                        n.get("listen_addr").and_then(|v| v.as_str()),
                    ) else { continue };
                    if let (Ok(pk), Ok(mut ip)) = (
                        ep_hex.trim().to_ascii_lowercase().parse::<iroh::EndpointId>(),
                        addr_str.trim().parse::<std::net::SocketAddr>(),
                    ) {
                        if ip.ip().is_unspecified() {
                            ip.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
                        }
                        peer_sockets.insert(pk, ip);
                    }
                }
            }
        }
    }
    for sa in endpoint.bound_sockets() {
        let mut sa = sa;
        if sa.ip().is_unspecified() {
            sa.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        }
        peer_sockets.entry(endpoint.id()).or_insert(sa);
    }
    let peer_sockets = Arc::new(peer_sockets);
    let resolver: IrohAddrResolver = Arc::new(move |peer_id: iroh::EndpointId| {
        peer_sockets
            .get(&peer_id)
            .map(|sa| iroh::EndpointAddr::new(peer_id).with_ip_addr(*sa))
    });

    let data_group_count = resolve_data_group_count(cfg.inner.raft_groups);
    if data_group_count > 256 {
        return Err(format!("raft_groups {data_group_count} exceeds 256 logical slots"));
    }
    let initial_map: ShardMap = default_shard_map(data_group_count, &voter_ids)
        .map_err(|e| format!("default shard map failed: {e}"))?;

    let shared_service = AisleRaftService::new(
        Arc::new(StrictPeerAuthenticator),
        Arc::new(ExtensionPeerIdentity),
    );
    let connector = Arc::new(IrohDuplexConnector::with_resolver(endpoint.clone(), resolver));
    let options = IrohNodeOptions {
        connector: Some(connector),
        channel_factory: None,
        membership: Some(state.membership.clone()),
    };

    let mut group_ids: Vec<u32> = Vec::with_capacity(data_group_count as usize + 1);
    group_ids.push(CONTROL_GROUP_ID);
    group_ids.extend(1..=data_group_count);

    let mut join_set = JoinSet::new();
    for gid in group_ids {
        let group_dir = cfg.data_dir.join("raft").join(format!("group-{gid}"));
        crate::state::ensure_private_dir(&group_dir)?;
        let node_cfg = AisleNodeConfig {
            group_id: gid,
            node_id: my_node_id,
            endpoint_pubkey: *endpoint.id().as_bytes(),
            // iroh 模式下忽略 bind_addr，不会绑定任何 TCP listener。
            bind_addr: "127.0.0.1:0".to_string(),
            data_dir: group_dir,
            openraft_config: default_openraft_config(),
            db_config: dev_db_config(),
            shard_map: Some(initial_map.clone()),
        };
        let ep = endpoint.clone();
        let svc = shared_service.clone();
        let opts = options.clone();
        join_set.spawn(async move {
            let res = AisleNode::start_iroh_with_shared_service(node_cfg, ep, svc, opts)
                .await
                .map_err(|e| format!("group {gid} start_iroh_with_shared_service failed: {e}"));
            (gid, res)
        });
    }

    let mut by_gid: BTreeMap<u32, AisleNode> = BTreeMap::new();
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok((gid, Ok(node))) => {
                by_gid.insert(gid, node);
            }
            Ok((_gid, Err(e))) => {
                stop_nodes_map(by_gid).await;
                return Err(e);
            }
            Err(je) => {
                stop_nodes_map(by_gid).await;
                return Err(format!("raft group start task join failed: {je}"));
            }
        }
    }

    let local_nodes: Vec<AisleNode> = by_gid.into_values().collect();
    let self_node = local_nodes
        .iter()
        .find(|n| n.group_id == CONTROL_GROUP_ID)
        .ok_or_else(|| "control group node missing".to_string())?;

    let my_record = RaftAddrRecord {
        node_id: my_node_id,
        addr: self_node.node.addr.clone(),
        endpoint_id_hex: self_hex.clone(),
        pid: std::process::id(),
    };
    fs::create_dir_all(members_dir).map_err(|e| format!("create members_dir: {e}"))?;
    let record_json = serde_json::to_vec_pretty(&my_record).map_err(|e| e.to_string())?;
    if let Err(e) = aisle_authz::keywrap::write_secret_file_atomic(
        &addr_file_path(members_dir, my_node_id),
        &record_json,
    ) {
        let mut cleanup = local_nodes;
        stop_nodes_vec(&mut cleanup).await;
        return Err(format!("write raft record file: {e}"));
    }

    let protocol = IrohRaftProtocol::with_membership(shared_service, state.membership.clone());
    tracing::info!(
        node_id = my_node_id,
        addr = %self_node.node.addr,
        data_groups = data_group_count,
        "dev Raft iroh groups started (no TCP listener)"
    );

    Ok(Some(DevRaftBootstrap {
        local_nodes,
        protocol,
        voters,
        my_node_id,
        data_group_count,
    }))
}

/// 第二阶段：主 Router 已 `.spawn()` 之后，由 `node_id == 1` 并发初始化各组 voter（仅当本地 voter
/// 集合为空），所有节点短轮询等待各组 `voter_ids()` 非空且 `current_leader_hint().is_some()`，
/// 最后从控制组 SQL 表加载或初始化持久化 `ShardMap`。
pub async fn finish_dev_raft(bootstrap: DevRaftBootstrap) -> Result<DevRaftCluster, String> {
    let DevRaftBootstrap {
        mut local_nodes,
        protocol,
        voters,
        my_node_id,
        data_group_count,
    } = bootstrap;

    let voter_ids: BTreeSet<u64> = voters.keys().copied().collect();

    let init_res: Result<ShardRouterBundle, String> = async {
        if my_node_id == 1 {
            let mut init_set = JoinSet::new();
            for node in &local_nodes {
                let db = node.db.clone();
                let voters = voters.clone();
                let expected_voter_ids = voter_ids.clone();
                init_set.spawn(async move {
                    let deadline = Instant::now() + Duration::from_secs(25);
                    loop {
                        if db.voter_ids() == expected_voter_ids {
                            return Ok(());
                        }
                        if db.voter_ids().is_empty() {
                            match tokio::time::timeout(Duration::from_secs(8), db.initialize_voters(&voters)).await {
                                Ok(Ok(())) => return Ok(()),
                                Ok(Err(e)) => {
                                    if !db.voter_ids().is_empty() {
                                        return Ok(());
                                    }
                                    if Instant::now() >= deadline {
                                        return Err(format!("group {} initialize_voters failed: {e}", db.group_id()));
                                    }
                                }
                                Err(_) => {
                                    if !db.voter_ids().is_empty() {
                                        return Ok(());
                                    }
                                    if Instant::now() >= deadline {
                                        return Err(format!("group {} initialize_voters timed out", db.group_id()));
                                    }
                                }
                            }
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                });
            }
            while let Some(res) = init_set.join_next().await {
                match res {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => return Err(e),
                    Err(e) => return Err(format!("initialize_voters task join error: {e}")),
                }
            }
        }

        // 等待全部本地组 voter 已配置且已知 leader。
        let ready_deadline = Instant::now() + Duration::from_secs(40);
        loop {
            let all_ready = local_nodes.iter().all(|n| {
                !n.db.voter_ids().is_empty() && n.db.current_leader_hint().is_some()
            });
            if all_ready {
                break;
            }
            if Instant::now() >= ready_deadline {
                let pending: Vec<String> = local_nodes
                    .iter()
                    .filter(|n| n.db.voter_ids().is_empty() || n.db.current_leader_hint().is_none())
                    .map(|n| format!("group {} voters={:?} leader={:?}", n.group_id, n.db.voter_ids(), n.db.current_leader_hint()))
                    .collect();
                return Err(format!("dev Raft groups did not become ready within 40s: {pending:?}"));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let control_db = local_nodes
            .iter()
            .find(|n| n.group_id == CONTROL_GROUP_ID)
            .map(|n| n.db.clone())
            .ok_or_else(|| "control group 0 missing".to_string())?;
        let mut data_dbs = BTreeMap::new();
        for n in &local_nodes {
            if n.group_id != CONTROL_GROUP_ID {
                data_dbs.insert(n.group_id, n.db.clone());
            }
        }

        let router = ShardDbRouter::load_or_init(
            control_db.clone(),
            data_dbs.clone(),
            data_group_count,
            voter_ids,
        )
        .await
        .map_err(|e: ShardRouterError| format!("ShardDbRouter load_or_init failed: {e}"))?;

        Ok(ShardRouterBundle { router, control_db, data_dbs })
    }
    .await;

    match init_res {
        Ok(bundle) => Ok(DevRaftCluster {
            nodes: std::mem::take(&mut local_nodes),
            shard_router: bundle.router,
            control_db: bundle.control_db,
            data_dbs: bundle.data_dbs,
            my_node_id,
            data_group_count,
        }),
        Err(e) => {
            protocol.close_connections();
            stop_nodes_vec(&mut local_nodes).await;
            Err(e)
        }
    }
}

struct ShardRouterBundle {
    router: ShardDbRouter,
    control_db: DbNode,
    data_dbs: BTreeMap<u32, DbNode>,
}

async fn stop_nodes_map(map: BTreeMap<u32, AisleNode>) {
    let nodes: Vec<AisleNode> = map.into_values().collect();
    let mut v = nodes;
    stop_nodes_vec(&mut v).await;
}

async fn stop_nodes_vec(nodes: &mut Vec<AisleNode>) {
    let drained: Vec<AisleNode> = nodes.drain(..).collect();
    let mut set = JoinSet::new();
    for node in drained {
        set.spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(15), node.stop()).await;
        });
    }
    let _ = tokio::time::timeout(Duration::from_secs(20), async move {
        while set.join_next().await.is_some() {}
    })
    .await;
}

/// 按超时保护并发优雅停止所有组（供测试与外部调用方使用）。
pub async fn stop_all_dev_raft_nodes(nodes: Vec<AisleNode>) {
    let mut v = nodes;
    stop_nodes_vec(&mut v).await;
}
