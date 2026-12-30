//! `aisled` 共享运行时状态：根钥、成员表、标签、吊销集、能力摘要与实例注册表。

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aisle_authz::{
    AuthzError, CapabilityRequest, MemberClaims, RevocationSet, RootKey, RootPublicKey,
    parse_member_claims, verify_member_token,
};
use aisle_net::membership::{Membership, VerifiedMember};
use aisle_proto::admin::v1 as admin_pb;
use aisle_svc::lease::{LeaseDirectory, LoroLeaseSync, SystemClock as LeaseSystemClock};
use biscuit_auth::Biscuit;
use ed25519_dalek::SigningKey;
use tokio::sync::broadcast;

use crate::config::ResolvedConfig;
use crate::ipc::prepare_socket_dir;

pub const MAX_CAPABILITY_TTL_SECS: u64 = 15 * 60;
pub const DEFAULT_CAPABILITY_TTL_SECS: u64 = 600;

pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// 纯安全 Rust 读取当前进程 euid（`/proc/self/status` 第二列，回退 `/proc/self` 属主）。
pub fn effective_uid() -> Option<u32> {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                if let Some(euid_str) = rest.split_whitespace().nth(1) {
                    if let Ok(v) = euid_str.parse::<u32>() {
                        return Some(v);
                    }
                }
            }
        }
    }
    fs::metadata("/proc/self").ok().map(|m| m.uid())
}

/// 创建（或校验并收紧）私有目录为 `0700`。
pub fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    if dir.as_os_str().is_empty() {
        return Err("private dir path must not be empty".to_string());
    }
    match fs::symlink_metadata(dir) {
        Ok(md) => {
            if md.file_type().is_symlink() || !md.is_dir() {
                return Err(format!("{} is not a real directory", dir.display()));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)
                .map_err(|e| format!("cannot create directory {}: {e}", dir.display()))?;
        }
        Err(e) => return Err(format!("cannot stat {}: {e}", dir.display())),
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("cannot chmod 0700 {}: {e}", dir.display()))?;
    Ok(())
}

/// 解析 32 字节种子：接受 64 字符 hex 文本或原始 32 字节。
pub fn decode_seed_32(raw: &[u8]) -> Result<[u8; 32], String> {
    let trimmed: Vec<u8> = raw
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if trimmed.len() == 64 {
        if let Ok(hex_str) = std::str::from_utf8(&trimmed) {
            if let Ok(bytes) = hex::decode(hex_str) {
                return <[u8; 32]>::try_from(bytes.as_slice())
                    .map_err(|_| "seed hex must decode to 32 bytes".to_string());
            }
        }
    }
    <[u8; 32]>::try_from(raw)
        .map_err(|_| format!("expected 32 raw bytes or 64 hex chars, got {} bytes", raw.len()))
}

/// 域分隔字符串：开发模式能力根种子仅从 `node.key` 种子派生，不落盘明文根私钥。
const ROOT_SEED_KEY_DERIVATION_DOMAIN: &[u8] = b"aisle-dev-root-seed-v1";

/// 用 BLAKE3 keyed hash（域分隔哈希作为 32 字节 key）从持久化 `node.key` 种子派生根种子。
pub fn derive_root_seed_from_node_seed(node_seed: &[u8; 32]) -> [u8; 32] {
    let domain_key = blake3::hash(ROOT_SEED_KEY_DERIVATION_DOMAIN);
    let derived = blake3::keyed_hash(domain_key.as_bytes(), node_seed);
    *derived.as_bytes()
}

/// 从持久化 `node.key` 种子确定性构造开发根 `RootKey`（重启公钥稳定，无 `root.key` 文件）。
pub fn derive_root_key_from_node_seed(node_seed: &[u8; 32]) -> Result<RootKey, String> {
    RootKey::from_seed(&derive_root_seed_from_node_seed(node_seed)).map_err(|e| e.to_string())
}



/// 成员令牌离线验签（用于本地预装成员/管理面登记，peer 取令牌自身 node 并走完整 Datalog 与 TTL 校验）。
pub fn verify_standalone_member(
    token_bytes: &[u8],
    root_pub: &RootPublicKey,
    revoked: &RevocationSet,
) -> Result<MemberClaims, AuthzError> {
    let limits = aisle_authz::AuthzLimits::strict();
    let token = Biscuit::from_with_limits(token_bytes, root_pub.as_biscuit_public(), &limits.deserialization)
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?;
    let claims = parse_member_claims(&token)?;
    verify_member_token(token_bytes, root_pub, &claims.node, revoked, now_unix())
}

pub fn to_net_verified_member(claims: &MemberClaims) -> VerifiedMember {
    VerifiedMember {
        node: claims.node,
        groups: claims.groups.clone(),
        expires_at: u64::try_from(claims.expires_at_unix)
            .ok()
            .map(|s| UNIX_EPOCH + Duration::from_secs(s)),
        revocation_ids: claims.revocation_ids.clone(),
    }
}

/// 对能力令牌做完整验签（签名/限额/吊销/peer 绑定/TTL/Datalog），
/// 并从 authority 中取第一条 `right` 作为请求权利做策略检查。
pub fn verify_capability_for_peer(
    token_bytes: &[u8],
    root_pub: &RootPublicKey,
    expected_node: &iroh::EndpointId,
    revoked: &RevocationSet,
) -> Result<aisle_authz::CapabilityClaims, AuthzError> {
    let limits = aisle_authz::AuthzLimits::strict();
    let token = Biscuit::from_with_limits(token_bytes, root_pub.as_biscuit_public(), &limits.deserialization)
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?;
    let mut auth = biscuit_auth::builder::AuthorizerBuilder::new()
        .scope(biscuit_auth::builder::Scope::Authority)
        .set_limits(limits.run.clone())
        .build(&token)
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?;
    let rights: Vec<(String, String)> = auth
        .query_all("right($r, $o) <- right($r, $o) trusting authority")
        .map_err(|e| AuthzError::InvalidToken(e.to_string()))?;
    let (res, op) = rights
        .into_iter()
        .next()
        .ok_or_else(|| AuthzError::InvalidToken("capability token has no right fact".to_string()))?;
    aisle_authz::verify_capability_token(
        token_bytes,
        root_pub,
        expected_node,
        revoked,
        now_unix(),
        &CapabilityRequest { resource: res, operation: op },
    )
}

#[derive(Debug, Clone)]
pub struct KnownMember {
    pub endpoint_id_hex: String,
    pub display_name: String,
    pub groups: Vec<String>,
    pub expires_at_unix: i64,
    pub revocation_ids: Vec<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct CapRecord {
    pub revocation_id_hex: String,
    pub instance_id: String,
    pub rights: Vec<String>,
    pub expires_at_unix_ms: i64,
    pub revocation_ids: Vec<Vec<u8>>,
    pub sealed: bool,
}

#[derive(Debug, Clone)]
pub struct PendingCapApproval {
    pub request_id: String,
    pub app_id: String,
    pub instance_id: String,
    pub rights: Vec<CapabilityRequest>,
    pub reason: String,
    pub created_at_unix_ms: i64,
}

#[derive(Debug, Clone)]
pub struct InstanceRecord {
    pub instance_id: String,
    pub app_id: String,
    pub service_name: String,
    pub revision_name: String,
    pub version: String,
    pub labels: Vec<String>,
    pub capacity: u32,
    pub ready: bool,
    pub serving: bool,
    pub health_detail: String,
    pub lease_expires_at_unix: i64,
    pub address: String,
    pub public_key: [u8; 32],
    pub label_map: BTreeMap<String, String>,
}

impl InstanceRecord {
    pub fn is_alive(&self, now: i64) -> bool {
        self.lease_expires_at_unix >= now
    }

    pub fn is_live(&self, now: i64) -> bool {
        self.is_alive(now) && self.serving && self.ready
    }
}

pub struct SharedState {
    pub root_key: RootKey,
    pub root_public: RootPublicKey,
    pub member_root_public: RootPublicKey,
    pub endpoint_id: iroh::EndpointId,
    pub endpoint_id_hex: String,
    pub node_id: String,
    pub network_name: String,
    pub relay_urls: Vec<String>,
    pub default_ttl_seconds: u64,
    pub state_dir: PathBuf,
    pub data_dir: PathBuf,
    pub labels: RwLock<BTreeMap<String, String>>,
    pub labels_path: PathBuf,
    pub revoked: RwLock<RevocationSet>,
    pub revoked_nodes: RwLock<HashSet<String>>,
    pub membership: Arc<Membership>,
    pub known_members: RwLock<BTreeMap<String, KnownMember>>,
    pub caps: Mutex<BTreeMap<String, CapRecord>>,
    pub instances: RwLock<BTreeMap<String, InstanceRecord>>,
    pub events: broadcast::Sender<admin_pb::WatchEvent>,
    /// 本机缓存引擎共享状态（iroh Redis ALPN 与各实例 `service.sock` RESP 共用）。
    pub cache_state: Arc<aisle_cache::ServerState>,
    /// 本机开发 Raft `DbNode` 句柄（>=3 voter 组就绪后注入；未启用时为 None）。
    pub raft_db: RwLock<Option<aisle_raft::db::DbNode>>,
    /// 多物理分片组路由器（含控制组 ShardMap 视图与各数据组共享 `DbGrpcService`；未启用 Raft 时为 None）。
    pub shard_router: RwLock<Option<crate::shard_router::ShardDbRouter>>,
    /// 已绑定数据面 `service.sock` 的实例目录映射（防止重复绑定）。
    pub service_sockets: Mutex<BTreeMap<String, PathBuf>>,
    /// 本机回环 HTTP IngressProxy 监听地址（`ip:port`，无 `http://` 前缀；未启动为空）。
    pub http_ingress_addr: RwLock<String>,
    /// 本节点发布编排管理器（daemon 启动后注入）。
    pub publish_manager: RwLock<Option<Arc<crate::publish_manager::PublishManager>>>,
    /// 本节点 iroh-blobs 存储与拉取服务（daemon 启动后注入）。
    pub blob_node: RwLock<Option<Arc<aisle_net::BlobNode>>>,
    /// 待主人审批的高危能力申请，key 为 `request_id`。
    pub pending_caps: Mutex<BTreeMap<String, PendingCapApproval>>,
    /// 已批准给某实例的附加权限及各自到期 Unix 秒。
    pub approved_extra_rights:
        Mutex<BTreeMap<String, BTreeMap<(String, String), (CapabilityRequest, i64)>>>,
    /// 每个实例注册时自动获批的非审批类基础权限（续签时重建用）。
    pub instance_auto_rights: Mutex<BTreeMap<String, Vec<CapabilityRequest>>>,
    /// 已被拒绝过的 `request_id`，用于重复拒绝幂等返回 OK。
    pub rejected_cap_request_ids: Mutex<HashSet<String>>,
    /// 节点 Ed25519 签名密钥（签发本机 PresenceLease 用，公钥等于本机 EndpointId）。
    pub node_signing_key: SigningKey,
    /// 本机服务租约目录（本地 Loro 缓存 + 签名验证 + 时钟过期判定）。
    pub lease_directory: Arc<LeaseDirectory>,
    /// PresenceLease 租约 TTL（毫秒），默认 30000。
    pub svc_lease_ttl_ms: u64,
    /// 本机实例心跳租约有效期（毫秒），默认 90000；超时未续心跳不再签发新租约。
    pub instance_lease_ttl_ms: u64,
    /// 每个 `(service, instance)` 的单调租约 seq 计数器。
    pub lease_seq_counters: Mutex<BTreeMap<String, u64>>,
    /// 集群状态 LoroStore（daemon 启动时注入，map 名 `aisle-state`）。
    pub sync_store: RwLock<Option<Arc<aisle_sync::LoroStore>>>,
    /// 吊销 GSet（与 `revoked` 双向合并，随 `aisle/sync/1` 同步）。
    pub revocation_gset: RwLock<Option<Arc<aisle_sync::RevocationGSet>>>,
    /// 主 iroh Endpoint 句柄（用于跨节点 gRPC 桥拨号与同步寻址）。
    pub iroh_endpoint: RwLock<Option<iroh::Endpoint>>,
    /// 成员 `endpoint_id_hex` 到直连 `listen_addr` 的缓存（来自 `member_table_file`）。
    pub peer_socket_addrs: RwLock<BTreeMap<String, std::net::SocketAddr>>,
    /// 成员地址表文件路径（供地址缓存未命中时重新读取）。
    pub member_table_path: RwLock<Option<PathBuf>>,
    /// 本机 `svc` 桥接 UDS 管理器（daemon 启动时注入）。
    pub bridge_manager: RwLock<Option<Arc<crate::grpc_bridge::BridgeManager>>>,
    /// 本节点期望状态写入后立即触发收敛的信号。
    pub desired_notify: Arc<tokio::sync::Notify>,
    /// 虚拟 IPv6 网络前缀（高 64 位）；同集群所有节点相同。
    pub virtual_prefix: u64,
    /// 通用 L3 转发平面（daemon 启动时注入，`NetService` 与 `NetTunnel.Packet` 共用）。
    pub net_plane: RwLock<Option<Arc<crate::net_plane::NetPlane>>>,
    /// 本机主人批准的 `tun` 沙箱 profile app 允许列表（配置 `approved_tun_apps`）。
    pub approved_tun_apps: Vec<String>,
    /// 是否启用了 `tun` 沙箱 profile 的本机批准开关（配置 `approve_tun_profile`）。
    pub approve_tun_profile: bool,
    /// 本机主人预先批准的高危能力（配置 `preapproved_capabilities`；`app_id`/`instance_id` →
    /// 能力串列表如 `"net:l3"`）。命中时 `register_instance` 直接签入令牌。
    pub preapproved_capabilities: BTreeMap<String, Vec<String>>,
}

impl SharedState {
    pub fn load_labels_from_disk(&self) {
        if let Ok(text) = fs::read_to_string(&self.labels_path) {
            if let Ok(map) = serde_json::from_str::<BTreeMap<String, String>>(&text) {
                *self.labels.write().unwrap_or_else(|e| e.into_inner()) = map;
            }
        }
    }

    pub fn persist_labels(&self) -> Result<(), String> {
        let map = self.labels.read().unwrap_or_else(|e| e.into_inner());
        let json = serde_json::to_vec_pretty(&*map).map_err(|e| e.to_string())?;
        drop(map);
        aisle_authz::keywrap::write_secret_file_atomic(&self.labels_path, &json)
            .map_err(|e| format!("cannot persist labels {}: {e}", self.labels_path.display()))?;
        // write_secret_file_atomic 已设 0600，再显式校验一次权限。
        let _ = fs::set_permissions(&self.labels_path, fs::Permissions::from_mode(0o600));
        Ok(())
    }

    pub fn emit_log_event(&self, app_id: &str, line: impl Into<String>) {
        let ev = admin_pb::WatchEvent {
            event: Some(admin_pb::watch_event::Event::Log(admin_pb::LogLine {
                app_id: app_id.to_string(),
                service: "aisled-admin".to_string(),
                revision_name: String::new(),
                endpoint_id_hex: self.endpoint_id_hex.clone(),
                build_log: false,
                line: line.into(),
            })),
            timestamp_unix_ms: now_unix_ms(),
        };
        let _ = self.events.send(ev);
    }

    pub fn record_member(&self, claims: &MemberClaims) {
        let node_hex = hex::encode(claims.node.as_bytes());
        let display_name = claims.name.clone().unwrap_or_else(|| node_hex[..16.min(node_hex.len())].to_string());
        self.known_members
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(node_hex.clone(), KnownMember {
                endpoint_id_hex: node_hex,
                display_name,
                groups: claims.groups.clone(),
                expires_at_unix: claims.expires_at_unix,
                revocation_ids: claims.revocation_ids.clone(),
            });
    }

    /// 把本地成员令牌写入 Membership 表并登记元数据。
    pub fn admit_local_member_token(&self, token_bytes: &[u8]) -> Result<String, AuthzError> {
        let claims = {
            let revoked = self.revoked.read().unwrap_or_else(|e| e.into_inner());
            verify_standalone_member(token_bytes, &self.member_root_public, &revoked)?
        };
        let verified = to_net_verified_member(&claims);
        let node = claims.node;
        self.membership
            .accept_verified_record(verified, token_bytes, node)
            .map_err(|e| AuthzError::Denied(format!("membership insert rejected: {e:?}")))?;
        self.record_member(&claims);
        Ok(hex::encode(node.as_bytes()))
    }

    pub fn member_info_snapshot(&self) -> Vec<admin_pb::MemberInfo> {
        let revoked = self.revoked.read().unwrap_or_else(|e| e.into_inner());
        let revoked_nodes = self.revoked_nodes.read().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        let known = self.known_members.read().unwrap_or_else(|e| e.into_inner());
        for km in known.values() {
            let is_revoked = revoked.first_match(&km.revocation_ids).is_some()
                || revoked_nodes.contains(&km.endpoint_id_hex);
            out.push(admin_pb::MemberInfo {
                endpoint_id_hex: km.endpoint_id_hex.clone(),
                display_name: km.display_name.clone(),
                groups: km.groups.clone(),
                expires_at_unix: km.expires_at_unix,
                revoked: is_revoked,
            });
        }
        drop(known);

        // 补上网络 Join 进来、尚未写入 known_members 的活跃成员。
        let known_hex: std::collections::HashSet<String> =
            self.known_members.read().unwrap_or_else(|e| e.into_inner()).keys().cloned().collect();
        for rec in self.membership.live_members() {
            let hex_id = hex::encode(rec.node.as_bytes());
            if known_hex.contains(&hex_id) {
                continue;
            }
            let expires_at_unix = rec
                .expires_at
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            out.push(admin_pb::MemberInfo {
                endpoint_id_hex: hex_id,
                display_name: "joined-member".to_string(),
                groups: rec.groups,
                expires_at_unix,
                revoked: false,
            });
        }
        out.sort_by(|a, b| a.endpoint_id_hex.cmp(&b.endpoint_id_hex));
        out
    }

    pub fn list_cap_summaries(&self, instance_filter: &str) -> Vec<admin_pb::CapabilityTokenSummary> {
        let revoked = self.revoked.read().unwrap_or_else(|e| e.into_inner());
        let caps = self.caps.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for rec in caps.values() {
            if !instance_filter.is_empty() && rec.instance_id != instance_filter {
                continue;
            }
            let is_revoked = revoked.first_match(&rec.revocation_ids).is_some();
            out.push(admin_pb::CapabilityTokenSummary {
                revocation_id_hex: rec.revocation_id_hex.clone(),
                instance_id: rec.instance_id.clone(),
                rights: rec.rights.clone(),
                expires_at_unix_ms: rec.expires_at_unix_ms,
                revoked: is_revoked,
                sealed: rec.sealed,
            });
        }
        out
    }

    pub fn from_config(
        cfg: &ResolvedConfig,
        root_key: RootKey,
        node_secret: iroh::SecretKey,
        membership: Arc<Membership>,
    ) -> Result<Arc<Self>, String> {
        let root_public = root_key.public();
        // 成员根公钥优先级：显式 root_public_key_hex > dev cluster.json > 本机根公钥。
        let member_root_public = if let Some(hex_str) = cfg.inner.root_public_key_hex.as_deref().filter(|s| !s.trim().is_empty()) {
            RootPublicKey::from_hex(hex_str.trim()).map_err(|e| format!("invalid root_public_key_hex: {e}"))?
        } else {
            let mut found = None;
            for candidate in [
                cfg.state_dir.join("cluster.json"),
                cfg.state_dir.parent().map(|p| p.join("cluster.json")).unwrap_or_default(),
                cfg.inner.members_dir.as_ref().and_then(|d| d.parent().map(|p| p.join("cluster.json"))).unwrap_or_default(),
            ] {
                if candidate.as_os_str().is_empty() || !candidate.exists() {
                    continue;
                }
                if let Ok(text) = fs::read_to_string(&candidate) {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text) {
                        if let Some(h) = v.get("root_public_key_hex").and_then(|x| x.as_str()) {
                            if let Ok(pk) = RootPublicKey::from_hex(h) {
                                found = Some(pk);
                                break;
                            }
                        }
                    }
                }
            }
            found.unwrap_or(root_public)
        };

        ensure_private_dir(&cfg.state_dir)?;
        ensure_private_dir(&cfg.data_dir)?;
        let instances_dir = cfg.state_dir.join("instances");
        ensure_private_dir(&instances_dir)?;
        // 同时复用 ipc 的校验，确保与 bind_management_listener 的前置条件一致。
        prepare_socket_dir(&instances_dir).map_err(|e| format!("prepare instances dir: {e}"))?;

        let (events, _) = broadcast::channel(512);
        let endpoint_id = node_secret.public();
        let node_signing_key = SigningKey::from_bytes(&node_secret.to_bytes());
        let endpoint_id_hex = hex::encode(endpoint_id.as_bytes());
        let node_id = cfg.node_id(&endpoint_id_hex);
        let labels_path = cfg.state_dir.join("labels.json");
        let cache_state = Arc::new(aisle_cache::ServerState::new(
            aisle_cache::CacheEngine::new(50_000),
            Arc::new(aisle_cache::LocalRouter::new(endpoint_id_hex.clone())),
        ));

        let state = Arc::new(Self {
            root_key,
            root_public,
            member_root_public,
            virtual_prefix: cfg.inner.virtual_prefix.unwrap_or_else(|| {
                // 未显式配置时，由网络名 + 集群成员根公钥确定性派生（同集群一致）。
                let root_bytes = member_root_public.to_bytes().unwrap_or_default();
                aisle_crypto::virtual_prefix_from_network(&cfg.inner.network_name, &root_bytes)
            }),
            net_plane: RwLock::new(None),
            approved_tun_apps: cfg.inner.approved_tun_apps.clone(),
            approve_tun_profile: cfg.inner.approve_tun_profile,
            preapproved_capabilities: cfg.inner.preapproved_capabilities.clone(),
            endpoint_id,
            endpoint_id_hex,
            node_id,
            network_name: cfg.inner.network_name.clone(),
            relay_urls: cfg.inner.relay_urls.clone(),
            default_ttl_seconds: cfg.inner.token_ttl_seconds.clamp(10, MAX_CAPABILITY_TTL_SECS),
            state_dir: cfg.state_dir.clone(),
            data_dir: cfg.data_dir.clone(),
            labels: RwLock::new(BTreeMap::new()),
            labels_path,
            revoked: RwLock::new(RevocationSet::new()),
            revoked_nodes: RwLock::new(HashSet::new()),
            membership,
            known_members: RwLock::new(BTreeMap::new()),
            caps: Mutex::new(BTreeMap::new()),
            instances: RwLock::new(BTreeMap::new()),
            events,
            cache_state,
            raft_db: RwLock::new(None),
            shard_router: RwLock::new(None),
            service_sockets: Mutex::new(BTreeMap::new()),
            http_ingress_addr: RwLock::new(String::new()),
            publish_manager: RwLock::new(None),
            blob_node: RwLock::new(None),
            pending_caps: Mutex::new(BTreeMap::new()),
            approved_extra_rights: Mutex::new(BTreeMap::new()),
            instance_auto_rights: Mutex::new(BTreeMap::new()),
            rejected_cap_request_ids: Mutex::new(HashSet::new()),
            node_signing_key,
            lease_directory: Arc::new(LeaseDirectory::new(
                Arc::new(LeaseSystemClock),
                Some(LoroLeaseSync::new()),
            )),
            svc_lease_ttl_ms: cfg.inner.svc_lease_ttl_ms.unwrap_or(30_000).clamp(1_500, 120_000),
            instance_lease_ttl_ms: cfg
                .inner
                .instance_lease_ttl_ms
                .unwrap_or(90_000)
                .clamp(1_000, 3_600_000),
            lease_seq_counters: Mutex::new(BTreeMap::new()),
            sync_store: RwLock::new(None),
            revocation_gset: RwLock::new(None),
            iroh_endpoint: RwLock::new(None),
            peer_socket_addrs: RwLock::new(BTreeMap::new()),
            member_table_path: RwLock::new(None),
            bridge_manager: RwLock::new(None),
            desired_notify: Arc::new(tokio::sync::Notify::new()),
        });
        state.load_labels_from_disk();
        Ok(state)
    }

    /// 注入 daemon 已绑定 Router 的 `BlobNode`。
    pub fn set_blob_node(&self, node: Arc<aisle_net::BlobNode>) {
        *self.blob_node.write().unwrap_or_else(|e| e.into_inner()) = Some(node);
    }

    /// 获取当前节点的 `BlobNode`（未启动 blob 服务时返回 None）。
    pub fn blob_node(&self) -> Option<Arc<aisle_net::BlobNode>> {
        self.blob_node
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 把源码 bundle 字节放入本节点 blob store 并 pin，返回官方 `BlobTicket` 字符串。
    pub async fn put_bundle_blob(&self, bytes: &[u8], tag: &str) -> Result<String, String> {
        let node = self
            .blob_node()
            .ok_or_else(|| "本节点 iroh-blobs 服务尚未初始化".to_string())?;
        let ticket = node
            .put_bytes(bytes, tag.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        Ok(ticket.to_string())
    }

    pub fn import_members(&self, cfg: &ResolvedConfig) {
        // 1) 成员表 JSON（aisle dev 的 PublicNode 列表）：登记其 socket 地址并尝试导入令牌。
        let mut imported_paths = Vec::new();
        if let Some(table_file) = &cfg.inner.member_table_file {
            if let Ok(text) = fs::read_to_string(table_file) {
                if let Ok(nodes) = serde_json::from_str::<Vec<serde_json::Value>>(&text) {
                    for n in nodes {
                        if let Some(tok_path) = n.get("member_token_file").and_then(|v| v.as_str()) {
                            imported_paths.push(PathBuf::from(tok_path));
                        }
                    }
                }
            }
        }
        // 2) 本节点自己的 member_token_file 与共享 members_dir。
        if let Some(tok) = &cfg.inner.member_token_file {
            imported_paths.push(tok.clone());
        }
        if let Some(dir) = &cfg.inner.members_dir {
            if let Ok(entries) = fs::read_dir(dir) {
                let mut files: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.extension().is_some_and(|ext| ext == "biscuit"))
                    .collect();
                files.sort();
                imported_paths.extend(files);
            }
        }
        for path in imported_paths {
            let Ok(raw) = fs::read(&path) else { continue };
            let trimmed: String = String::from_utf8_lossy(&raw).chars().filter(|c| !c.is_whitespace()).collect();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(bytes) = aisle_authz::decode_base64_url_safe(&trimmed) else { continue };
            if let Ok(node_hex) = self.admit_local_member_token(&bytes) {
                tracing::info!(member = %node_hex, path = %path.display(), "preloaded verified member token");
            } else if let Ok(claims_bytes) = self.verify_self_fallback(&bytes) {
                tracing::info!(member = %claims_bytes, path = %path.display(), "loaded member via local root");
            }
        }

        // 确保本机自己也在 Membership 中（自签发成员令牌或预验证本机记录）。
        if !self.membership.is_member(self.endpoint_id) {
            let now = now_unix();
            let self_token = aisle_authz::issue_member_token(
                &self.root_key,
                &self.endpoint_id,
                Some(&self.node_id),
                &["local"],
                now,
                24 * 3600,
            );
            if let Ok(tok) = self_token {
                if let Ok(b64) = aisle_authz::encode_token_base64(&tok) {
                    if let Ok(raw) = aisle_authz::decode_base64_url_safe(&b64) {
                        let claims = aisle_authz::verify_member_token(
                            &raw,
                            &self.root_public,
                            &self.endpoint_id,
                            &RevocationSet::new(),
                            now,
                        );
                        if let Ok(claims) = claims {
                            let verified = to_net_verified_member(&claims);
                            let _ = self.membership.accept_verified_record(verified, &raw, self.endpoint_id);
                            self.record_member(&claims);
                        }
                    }
                }
            }
        }
    }

    /// 若成员令牌由本机根钥签发（如独立测试模式），也允许导入。
    fn verify_self_fallback(&self, token_bytes: &[u8]) -> Result<String, ()> {
        let claims = {
            let revoked = self.revoked.read().unwrap_or_else(|e| e.into_inner());
            verify_standalone_member(token_bytes, &self.root_public, &revoked).map_err(|_| ())?
        };
        let verified = to_net_verified_member(&claims);
        self.membership
            .accept_verified_record(verified, token_bytes, claims.node)
            .map_err(|_| ())?;
        let hex_id = hex::encode(claims.node.as_bytes());
        self.record_member(&claims);
        Ok(hex_id)
    }

    pub fn insert_capability_record(
        &self,
        instance_id: &str,
        rights: &[CapabilityRequest],
        token: &biscuit_auth::Biscuit,
        expires_at_unix: i64,
        sealed: bool,
    ) {
        let ids = token.revocation_identifiers();
        let Some(first) = ids.first() else { return };
        let key = hex::encode(first);
        let mut rec_rights: Vec<String> = rights.iter().map(|r| format!("{} {}", r.resource, r.operation)).collect();
        rec_rights.sort();
        rec_rights.dedup();
        self.caps.lock().unwrap_or_else(|e| e.into_inner()).insert(key.clone(), CapRecord {
            revocation_id_hex: key,
            instance_id: instance_id.to_string(),
            rights: rec_rights,
            expires_at_unix_ms: expires_at_unix.saturating_mul(1000),
            revocation_ids: ids,
            sealed,
        });
    }

}
