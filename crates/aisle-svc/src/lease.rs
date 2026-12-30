//! 实例租约（Presence Lease）：Ed25519 签名验证、seq + nonce 防重放、
//! 可配置续租/过期节奏（默认 10s 续租 / 30s 过期）、本地过期清理与 loro 同步接缝。

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use loro::{ExportMode, LoroDoc, LoroMap, VersionVector};
use sha2::{Digest, Sha256};
use tokio::sync::broadcast;

pub use crate::pb::{PresenceLease, SignedPresenceLease};
use crate::transport::PeerId;

/// 租约时钟。默认 `SystemTime::now()`；测试可注入可控时钟。
pub trait Clock: Send + Sync {
    fn now_unix_ms(&self) -> u64;
}

impl<F> Clock for F
where
    F: Fn() -> u64 + Send + Sync,
{
    fn now_unix_ms(&self) -> u64 {
        self()
    }
}

/// 基于系统时钟的默认实现。
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_unix_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

/// 续租节奏配置。默认 10s 续租、30s 过期。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseTiming {
    pub renew_interval: Duration,
    pub lease_ttl: Duration,
}

impl Default for LeaseTiming {
    fn default() -> Self {
        Self {
            renew_interval: Duration::from_secs(10),
            lease_ttl: Duration::from_secs(30),
        }
    }
}

impl LeaseTiming {
    pub fn new(renew_interval: Duration, lease_ttl: Duration) -> Self {
        Self {
            renew_interval,
            lease_ttl,
        }
    }

    pub fn with_renew_interval(mut self, d: Duration) -> Self {
        self.renew_interval = d;
        self
    }

    pub fn with_lease_ttl(mut self, d: Duration) -> Self {
        self.lease_ttl = d;
        self
    }
}

/// 租约错误：调用方决定映射到标准 gRPC `Status`。
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LeaseError {
    #[error("租约签名长度/格式非法")]
    MalformedSignature,
    #[error("租约公钥格式非法")]
    MalformedPublicKey,
    #[error("签名者公钥与租约 endpoint_id 不一致")]
    SignerMismatch,
    #[error("租约签名验证失败")]
    InvalidSignature,
    #[error("租约已过期")]
    Expired,
    #[error("租约 seq 回退或 (seq, nonce) 重放")]
    ReplayDetected,
    #[error("loro 文档错误: {0}")]
    Loro(String),
}

/// 生成可确定性验签的租约字节。
///
/// 不使用 protobuf map 的默认序列化（其顺序不确定），改为字段长度前缀 +
/// 排序后的 labels，双方都能字节级复现。
pub fn canonical_signing_bytes(lease: &PresenceLease) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(b"aisle-svc-lease-v1");
    put_bytes(&mut out, lease.service_name.as_bytes());
    put_bytes(&mut out, lease.instance_id.as_bytes());
    put_bytes(&mut out, &lease.endpoint_id);
    put_bytes(&mut out, lease.version.as_bytes());
    let mut labels: Vec<(&String, &String)> = lease.labels.iter().collect();
    labels.sort_by(|a, b| a.0.cmp(b.0));
    out.extend_from_slice(&(labels.len() as u32).to_be_bytes());
    for (k, v) in labels {
        put_bytes(&mut out, k.as_bytes());
        put_bytes(&mut out, v.as_bytes());
    }
    out.extend_from_slice(&lease.capacity.to_be_bytes());
    out.extend_from_slice(&lease.seq.to_be_bytes());
    out.extend_from_slice(&lease.nonce.to_be_bytes());
    out.extend_from_slice(&lease.expires_at_unix_ms.to_be_bytes());
    out.push(u8::from(lease.serving));
    out
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// 用实例 Ed25519 私钥签名租约。
pub fn sign_lease(signer: &SigningKey, lease: PresenceLease) -> SignedPresenceLease {
    let bytes = canonical_signing_bytes(&lease);
    let sig = signer.sign(&bytes);
    SignedPresenceLease {
        lease: Some(lease),
        signer_endpoint_id: signer.verifying_key().to_bytes().to_vec(),
        signature: sig.to_bytes().to_vec(),
    }
}

/// 不验证签名，只验结构并取出内部租约。
pub fn unsigned_lease(signed: &SignedPresenceLease) -> Result<&PresenceLease, LeaseError> {
    signed.lease.as_ref().ok_or(LeaseError::InvalidSignature)
}

/// 验证签名者与 `endpoint_id` 绑定以及 Ed25519 签名本身。
pub fn verify_lease_signature(signed: &SignedPresenceLease) -> Result<&PresenceLease, LeaseError> {
    let lease = unsigned_lease(signed)?;
    let signer_bytes: [u8; 32] = signed
        .signer_endpoint_id
        .as_slice()
        .try_into()
        .map_err(|_| LeaseError::MalformedPublicKey)?;
    let verifying_key =
        VerifyingKey::from_bytes(&signer_bytes).map_err(|_| LeaseError::MalformedPublicKey)?;
    if signer_bytes.as_slice() != lease.endpoint_id.as_slice() {
        return Err(LeaseError::SignerMismatch);
    }
    let sig_bytes: [u8; 64] = signed
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| LeaseError::MalformedSignature)?;
    let signature = Signature::from_bytes(&sig_bytes);
    verifying_key
        .verify_strict(&canonical_signing_bytes(lease), &signature)
        .map_err(|_| LeaseError::InvalidSignature)?;
    Ok(lease)
}

/// 一个已验证且未过期的实例信息。
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedLease {
    pub lease: PresenceLease,
    pub endpoint: PeerId,
    pub expires_at_unix_ms: u64,
}

impl VerifiedLease {
    pub fn is_expired(&self, now_ms: u64) -> bool {
        now_ms >= self.expires_at_unix_ms
    }
}

/// 目录中一条已验证租约；负责 seq/nonce 防重放与过期判定。
#[derive(Debug)]
pub struct LeaseSlot {
    lease: PresenceLease,
    last_seq: u64,
    seen_nonces: HashSet<u64>,
    expires_at_unix_ms: u64,
}

impl LeaseSlot {
    fn new(lease: PresenceLease, expires_at_unix_ms: u64) -> Self {
        let seq = lease.seq;
        let nonce = lease.nonce;
        let mut seen = HashSet::new();
        seen.insert(nonce);
        Self {
            lease,
            last_seq: seq,
            seen_nonces: seen,
            expires_at_unix_ms,
        }
    }

    pub fn lease(&self) -> &PresenceLease {
        &self.lease
    }

    pub fn expires_at_unix_ms(&self) -> u64 {
        self.expires_at_unix_ms
    }

    /// 应用一条新租约：seq 必须严格递增；nonce 不得重复（防 gossip 去重失效后重放）。
    fn apply(&mut self, lease: PresenceLease, expires_at_unix_ms: u64) -> Result<(), LeaseError> {
        if lease.seq <= self.last_seq {
            return Err(LeaseError::ReplayDetected);
        }
        if !self.seen_nonces.insert(lease.nonce) {
            return Err(LeaseError::ReplayDetected);
        }
        if self.seen_nonces.len() > 1024 {
            self.seen_nonces.clear();
            self.seen_nonces.insert(lease.nonce);
        }
        self.last_seq = lease.seq;
        self.lease = lease;
        self.expires_at_unix_ms = expires_at_unix_ms;
        Ok(())
    }
}

/// 服务目录事件，供客户端通道池订阅同步。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DirectoryEvent {
    Upsert {
        service: String,
        instance_id: String,
        endpoint: PeerId,
    },
    Remove {
        service: String,
        instance_id: String,
    },
}

/// 本地服务目录快照（服务名 → 健康实例）。
#[derive(Debug, Clone)]
pub struct DirectorySnapshot {
    pub service: String,
    pub instances: Vec<VerifiedLease>,
}

/// 租约同步接缝：供 `aisle-sync` 实现 loro 增量同步；本 crate 提供内置 `LoroLeaseSync`。
pub trait LeaseSync: Send + Sync {
    /// 导出给定远端版本向量之后的增量 update 字节。
    fn export_updates(&self, remote_vv: &[u8]) -> Result<Vec<u8>, LeaseError>;

    /// 本端当前版本向量字节（传给对端用于导出）。
    fn local_vv(&self) -> Vec<u8>;

    /// 合入对端 update；`import` 幂等。
    fn import_updates(&self, update: &[u8]) -> Result<(), LeaseError>;
}

/// loro 文档中租约的稳定 JSON 表示。
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct LeaseJson {
    service_name: String,
    instance_id: String,
    endpoint_id: String,
    version: String,
    labels: HashMap<String, String>,
    capacity: u32,
    seq: u64,
    nonce: u64,
    expires_at_unix_ms: u64,
    serving: bool,
    signer_endpoint_id: String,
    signature: String,
}

impl LeaseJson {
    fn from_signed(signed: &SignedPresenceLease) -> Self {
        let lease = signed.lease.as_ref().cloned().unwrap_or_default();
        Self {
            service_name: lease.service_name,
            instance_id: lease.instance_id,
            endpoint_id: hex::encode(&lease.endpoint_id),
            version: lease.version,
            labels: lease.labels,
            capacity: lease.capacity,
            seq: lease.seq,
            nonce: lease.nonce,
            expires_at_unix_ms: lease.expires_at_unix_ms,
            serving: lease.serving,
            signer_endpoint_id: hex::encode(&signed.signer_endpoint_id),
            signature: hex::encode(&signed.signature),
        }
    }

    fn into_signed(self) -> SignedPresenceLease {
        SignedPresenceLease {
            lease: Some(PresenceLease {
                service_name: self.service_name,
                instance_id: self.instance_id,
                endpoint_id: hex::decode(self.endpoint_id).unwrap_or_default(),
                version: self.version,
                labels: self.labels,
                capacity: self.capacity,
                seq: self.seq,
                nonce: self.nonce,
                expires_at_unix_ms: self.expires_at_unix_ms,
                serving: self.serving,
            }),
            signer_endpoint_id: hex::decode(self.signer_endpoint_id).unwrap_or_default(),
            signature: hex::decode(self.signature).unwrap_or_default(),
        }
    }
}

/// 基于 loro 的租约目录文档，作为离线补齐与最终收敛的接缝。
///
/// `leases` map 的 key 为 `service\0instance`，value 为 JSON 编码的
/// `SignedPresenceLease`，保证验签字节可原样重建。
#[derive(Clone)]
pub struct LoroLeaseSync {
    doc: Arc<LoroDoc>,
}

impl std::fmt::Debug for LoroLeaseSync {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoroLeaseSync").finish()
    }
}

impl Default for LoroLeaseSync {
    fn default() -> Self {
        Self::new()
    }
}

impl LoroLeaseSync {
    pub fn new() -> Self {
        Self {
            doc: Arc::new(LoroDoc::new()),
        }
    }

    pub fn doc(&self) -> &LoroDoc {
        &self.doc
    }

    fn map(&self) -> LoroMap {
        self.doc.get_map("leases")
    }

    fn key(service: &str, instance_id: &str) -> String {
        format!("{service}\u{1f}{instance_id}")
    }

    /// 写入一条已签名租约并提交。
    pub fn put(&self, signed: &SignedPresenceLease) -> Result<(), LeaseError> {
        let lease = unsigned_lease(signed)?;
        let json = serde_json::to_string(&LeaseJson::from_signed(signed))
            .map_err(|e| LeaseError::Loro(e.to_string()))?;
        let map = self.map();
        map.insert(&Self::key(&lease.service_name, &lease.instance_id), json)
            .map_err(|e| LeaseError::Loro(e.to_string()))?;
        self.doc.commit();
        Ok(())
    }

    /// 移除实例租约（优雅下线或本地清理时）。
    pub fn remove(&self, service: &str, instance_id: &str) -> Result<(), LeaseError> {
        let map = self.map();
        map.delete(&Self::key(service, instance_id))
            .map_err(|e| LeaseError::Loro(e.to_string()))?;
        self.doc.commit();
        Ok(())
    }

    /// 读取当前文档中的全部租约。
    pub fn entries(&self) -> Result<Vec<SignedPresenceLease>, LeaseError> {
        let value = self.map().get_deep_value();
        let mut out = Vec::new();
        if let loro::LoroValue::Map(map) = value {
            for (_k, v) in map.iter() {
                if let loro::LoroValue::String(s) = v {
                    if let Ok(json) = serde_json::from_str::<LeaseJson>(s.as_ref()) {
                        out.push(json.into_signed());
                    }
                }
            }
        }
        Ok(out)
    }
}

impl LeaseSync for LoroLeaseSync {
    fn export_updates(&self, remote_vv: &[u8]) -> Result<Vec<u8>, LeaseError> {
        let remote = VersionVector::decode(remote_vv).map_err(|e| LeaseError::Loro(e.to_string()))?;
        self.doc
            .export(ExportMode::updates(&remote))
            .map_err(|e| LeaseError::Loro(e.to_string()))
    }

    fn local_vv(&self) -> Vec<u8> {
        // 版本向量通过 state_vv() 获取后编码；LoroDoc 内部导出全量 vv 的字节。
        // 这里使用 loro 的 ImVersionVector 编码接口。
        let vv = self.doc.oplog_vv();
        let im = loro::ImVersionVector::from_vv(&vv);
        im.encode()
    }

    fn import_updates(&self, update: &[u8]) -> Result<(), LeaseError> {
        self.doc
            .import(update)
            .map_err(|e| LeaseError::Loro(e.to_string()))?;
        self.doc.commit();
        Ok(())
    }
}

/// 本地租约目录：验证签名、推进 seq/nonce、按本地时钟清理过期项，
/// 并通过广播通知订阅方（如 p2c 通道池）同步增删 Channel。
#[derive(Clone)]
pub struct LeaseDirectory {
    services: Arc<DashMap<String, HashMap<String, LeaseSlot>>>,
    events: broadcast::Sender<DirectoryEvent>,
    clock: Arc<dyn Clock>,
    sync: Option<LoroLeaseSync>,
}

impl std::fmt::Debug for LeaseDirectory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaseDirectory")
            .field("services", &self.services.len())
            .finish()
    }
}

impl LeaseDirectory {
    /// 创建目录并绑定租约时钟与可选的 loro 同步文档。
    pub fn new(clock: Arc<dyn Clock>, sync: Option<LoroLeaseSync>) -> Self {
        let (events, _) = broadcast::channel(256);
        Self {
            services: Arc::new(DashMap::new()),
            events,
            clock,
            sync,
        }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<DirectoryEvent> {
        self.events.subscribe()
    }

    /// 提交一条已签名租约：验签、绑定公钥、检查过期、推进 seq。
    pub fn register(&self, signed: &SignedPresenceLease, require_serving: bool) -> Result<VerifiedLease, LeaseError> {
        let lease = verify_lease_signature(signed)?;
        let now = self.clock.now_unix_ms();
        if lease.expires_at_unix_ms <= now {
            return Err(LeaseError::Expired);
        }
        let endpoint = peer_from_bytes(&lease.endpoint_id)?;
        let entry = VerifiedLease {
            lease: lease.clone(),
            endpoint,
            expires_at_unix_ms: lease.expires_at_unix_ms,
        };
        let mut service_map = self.services.entry(lease.service_name.clone()).or_default();
        match service_map.get_mut(&lease.instance_id) {
            Some(slot) => {
                slot.apply(lease.clone(), lease.expires_at_unix_ms)?;
            }
            None => {
                service_map.insert(
                    lease.instance_id.clone(),
                    LeaseSlot::new(lease.clone(), lease.expires_at_unix_ms),
                );
            }
        }
        drop(service_map);
        if let Some(sync) = &self.sync {
            sync.put(signed)?;
        }
        if !require_serving || entry.lease.serving {
            let _ = self.events.send(DirectoryEvent::Upsert {
                service: entry.lease.service_name.clone(),
                instance_id: entry.lease.instance_id.clone(),
                endpoint,
            });
        }
        Ok(entry)
    }

    /// 本地清理所有已过期租约；返回被移除的 `(service, instance)`。
    pub fn purge_expired(&self) -> Vec<(String, String)> {
        let now = self.clock.now_unix_ms();
        let mut removed = Vec::new();
        let service_names: Vec<String> = self.services.iter().map(|e| e.key().clone()).collect();
        for service in service_names {
            let mut empty = false;
            if let Some(mut map) = self.services.get_mut(&service) {
                let expired: Vec<String> = map
                    .iter()
                    .filter(|(_, slot)| now >= slot.expires_at_unix_ms())
                    .map(|(k, _)| k.clone())
                    .collect();
                for instance_id in expired {
                    map.remove(&instance_id);
                    removed.push((service.clone(), instance_id.clone()));
                    let _ = self.events.send(DirectoryEvent::Remove {
                        service: service.clone(),
                        instance_id,
                    });
                }
                empty = map.is_empty();
            }
            if empty {
                self.services.remove_if(&service, |_, m| m.is_empty());
            }
        }
        removed
    }

    /// 查询某逻辑服务名下的所有健康可路由实例（本地时钟判断过期）。
    pub fn healthy_instances(&self, service: &str) -> Vec<VerifiedLease> {
        let now = self.clock.now_unix_ms();
        let Some(map) = self.services.get(service) else {
            return Vec::new();
        };
        let mut out: Vec<VerifiedLease> = map
            .values()
            .filter(|slot| {
                now < slot.expires_at_unix_ms() && slot.lease().serving
            })
            .map(|slot| {
                let lease = slot.lease().clone();
                VerifiedLease {
                    endpoint: PeerId::from_slice(&lease.endpoint_id).unwrap_or(PeerId([0u8; 32])),
                    expires_at_unix_ms: slot.expires_at_unix_ms(),
                    lease,
                }
            })
            .collect();
        out.sort_by(|a, b| a.lease.instance_id.cmp(&b.lease.instance_id));
        out
    }

    pub fn snapshot(&self, service: &str) -> DirectorySnapshot {
        DirectorySnapshot {
            service: service.to_string(),
            instances: self.healthy_instances(service),
        }
    }

    /// 显式移除某实例（本机进程异常退出时立即摘除）。
    pub fn remove(&self, service: &str, instance_id: &str) {
        let key = service.to_string();
        let mut empty = false;
        if let Some(mut map) = self.services.get_mut(&key) {
            if map.remove(instance_id).is_some() {
                let _ = self.events.send(DirectoryEvent::Remove {
                    service: service.to_string(),
                    instance_id: instance_id.to_string(),
                });
            }
            empty = map.is_empty();
        }
        if empty {
            self.services.remove_if(&key, |_, m| m.is_empty());
        }
        if let Some(sync) = &self.sync {
            let _ = sync.remove(service, instance_id);
        }
    }

    /// 汇总本地目录的租约快照，供 loro 同步或管理面查看。
    pub fn all_signed(&self) -> Vec<VerifiedLease> {
        let now = self.clock.now_unix_ms();
        let mut out = Vec::new();
        for map in self.services.iter() {
            for slot in map.value().values() {
                if now < slot.expires_at_unix_ms() {
                    out.push(VerifiedLease {
                        lease: slot.lease().clone(),
                        endpoint: PeerId::from_slice(&slot.lease().endpoint_id)
                            .unwrap_or(PeerId([0u8; 32])),
                        expires_at_unix_ms: slot.expires_at_unix_ms(),
                    });
                }
            }
        }
        out
    }
}

fn peer_from_bytes(bytes: &[u8]) -> Result<PeerId, LeaseError> {
    PeerId::from_slice(bytes).ok_or(LeaseError::MalformedPublicKey)
}

/// 在后台按 `renew_interval` 为单个实例续租的发布器。
///
/// 每次续租递增 `seq` 并换随机 `nonce`，避免 gossip 90s 去重。
#[derive(Clone)]
pub struct LeaseRenewer {
    signer: Arc<SigningKey>,
    directory: LeaseDirectory,
    timing: LeaseTiming,
    clock: Arc<dyn Clock>,
    service_name: String,
    instance_id: String,
    version: String,
    labels: HashMap<String, String>,
    capacity: u32,
    serving: Arc<std::sync::atomic::AtomicBool>,
    seq: Arc<std::sync::atomic::AtomicU64>,
}

impl std::fmt::Debug for LeaseRenewer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaseRenewer")
            .field("service_name", &self.service_name)
            .field("instance_id", &self.instance_id)
            .finish()
    }
}

impl LeaseRenewer {
    pub fn new(
        signer: SigningKey,
        directory: LeaseDirectory,
        timing: LeaseTiming,
        clock: Arc<dyn Clock>,
        service_name: impl Into<String>,
        instance_id: impl Into<String>,
    ) -> Self {
        Self {
            signer: Arc::new(signer),
            directory,
            timing,
            clock,
            service_name: service_name.into(),
            instance_id: instance_id.into(),
            version: String::new(),
            labels: HashMap::new(),
            capacity: 0,
            serving: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            seq: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        }
    }

    pub fn with_version(mut self, version: impl Into<String>) -> Self {
        self.version = version.into();
        self
    }

    pub fn with_labels(mut self, labels: HashMap<String, String>) -> Self {
        self.labels = labels;
        self
    }

    pub fn with_capacity(mut self, capacity: u32) -> Self {
        self.capacity = capacity;
        self
    }

    pub fn set_serving(&self, serving: bool) {
        self.serving
            .store(serving, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn timing(&self) -> LeaseTiming {
        self.timing
    }

    pub fn service_name(&self) -> &str {
        &self.service_name
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// 生成下一条已签名租约（递增 seq、随机 nonce、按当前时钟定过期）。
    pub fn next_signed(&self) -> SignedPresenceLease {
        let seq = self.seq.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        let nonce = rand::random::<u64>();
        let now = self.clock.now_unix_ms();
        let expires_at_unix_ms = now + self.timing.lease_ttl.as_millis() as u64;
        let lease = PresenceLease {
            service_name: self.service_name.clone(),
            instance_id: self.instance_id.clone(),
            endpoint_id: self.signer.verifying_key().to_bytes().to_vec(),
            version: self.version.clone(),
            labels: self.labels.clone(),
            capacity: self.capacity,
            seq,
            nonce,
            expires_at_unix_ms,
            serving: self.serving.load(std::sync::atomic::Ordering::SeqCst),
        };
        sign_lease(&self.signer, lease)
    }

    /// 立即发布一次续租并注册到本地目录。
    pub fn renew_once(&self) -> Result<VerifiedLease, LeaseError> {
        let signed = self.next_signed();
        self.directory.register(&signed, false)
    }

    /// 停止续租并从本地目录摘除。
    pub fn stop(&self) {
        self.set_serving(false);
        self.directory.remove(&self.service_name, &self.instance_id);
    }

    /// 启动后台续租任务，返回取消句柄。
    ///
    /// 同时启动本地过期清理任务（按 `renew_interval` 节奏）。
    pub fn spawn(self) -> tokio::task::JoinHandle<()> {
        let renew = self.timing.renew_interval;
        let cleaner = self.directory.clone();
        tokio::spawn(async move {
            let mut renew_tick = tokio::time::interval(renew);
            let mut cleanup_tick = tokio::time::interval(renew);
            renew_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            cleanup_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = renew_tick.tick() => {
                        if let Err(err) = self.renew_once() {
                            tracing::warn!(error = %err, "续租失败");
                        }
                    }
                    _ = cleanup_tick.tick() => {
                        cleaner.purge_expired();
                    }
                }
            }
        })
    }
}

/// 本地过期清理循环的独立启动入口（与续租解耦）。
pub fn spawn_expiry_cleanup(
    directory: LeaseDirectory,
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            directory.purge_expired();
        }
    })
}

/// 令牌/租约哈希工具：SHA-256 十六进制。
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_clock() -> Arc<dyn Clock> {
        let now = Arc::new(std::sync::atomic::AtomicU64::new(1_000_000));
        Arc::new(move || now.load(std::sync::atomic::Ordering::SeqCst))
    }

    #[test]
    fn signed_lease_roundtrip_and_mismatch() {
        let signer = SigningKey::from_bytes(&[7u8; 32]);
        let timing = LeaseTiming::default();
        let clock = test_clock();
        let dir = LeaseDirectory::new(clock.clone(), None);
        let renewer = LeaseRenewer::new(signer.clone(), dir.clone(), timing, clock.clone(), "demo", "i1");
        renewer.set_serving(true);
        let signed = renewer.next_signed();
        // 篡改 service_name 应验签失败
        let mut tampered = signed.clone();
        tampered.lease.as_mut().unwrap().service_name = "evil".into();
        assert_eq!(verify_lease_signature(&tampered), Err(LeaseError::InvalidSignature));
        // 签名者与 endpoint_id 不一致
        let mut mismatch = signed.clone();
        mismatch.signer_endpoint_id = SigningKey::from_bytes(&[8u8; 32]).verifying_key().to_bytes().to_vec();
        assert_eq!(verify_lease_signature(&mismatch), Err(LeaseError::SignerMismatch));
        // 正常注册
        let verified = dir.register(&signed, true).unwrap();
        assert_eq!(verified.lease.service_name, "demo");
        assert_eq!(dir.healthy_instances("demo").len(), 1);
    }

    #[test]
    fn seq_and_nonce_replay_rejected() {
        let signer = SigningKey::from_bytes(&[9u8; 32]);
        let clock = test_clock();
        let dir = LeaseDirectory::new(clock.clone(), None);
        let renewer = LeaseRenewer::new(signer.clone(), dir.clone(), LeaseTiming::default(), clock.clone(), "demo", "i1");
        renewer.set_serving(true);
        let first = renewer.next_signed();
        dir.register(&first, true).unwrap();
        // 重复投递同一 (seq, nonce) 应被拒绝
        assert_eq!(dir.register(&first, true), Err(LeaseError::ReplayDetected));
        // seq 回退同样拒绝
        let mut lower = renewer.next_signed();
        lower.lease.as_mut().unwrap().seq = 0;
        let signed_lower = sign_lease(&signer, lower.lease.unwrap());
        assert_eq!(dir.register(&signed_lower, true), Err(LeaseError::ReplayDetected));
    }

    #[test]
    fn local_expiry_cleanup_removes_instance() {
        let signer = SigningKey::from_bytes(&[10u8; 32]);
        let now = Arc::new(std::sync::atomic::AtomicU64::new(5_000));
        let clock: Arc<dyn Clock> = {
            let now = now.clone();
            Arc::new(move || now.load(std::sync::atomic::Ordering::SeqCst))
        };
        let timing = LeaseTiming::new(Duration::from_millis(50), Duration::from_millis(150));
        let dir = LeaseDirectory::new(clock.clone(), None);
        let renewer = LeaseRenewer::new(signer, dir.clone(), timing, clock.clone(), "demo", "i1");
        renewer.set_serving(true);
        let mut events = dir.subscribe();
        renewer.renew_once().unwrap();
        assert_eq!(dir.healthy_instances("demo").len(), 1);
        // 时钟推进超过 TTL
        now.fetch_add(200, std::sync::atomic::Ordering::SeqCst);
        assert!(dir.healthy_instances("demo").is_empty());
        let removed = dir.purge_expired();
        assert_eq!(removed, vec![("demo".to_string(), "i1".to_string())]);
        let event = events.try_recv().unwrap();
        assert!(matches!(event, DirectoryEvent::Upsert { .. }));
        let event = events.try_recv().unwrap();
        assert!(matches!(event, DirectoryEvent::Remove { .. }));
    }

    #[test]
    fn non_serving_is_not_routable() {
        let signer = SigningKey::from_bytes(&[11u8; 32]);
        let clock = test_clock();
        let dir = LeaseDirectory::new(clock.clone(), None);
        let renewer = LeaseRenewer::new(signer, dir.clone(), LeaseTiming::default(), clock.clone(), "demo", "i1");
        renewer.set_serving(false);
        renewer.renew_once().unwrap();
        assert!(dir.healthy_instances("demo").is_empty());
        renewer.set_serving(true);
        renewer.renew_once().unwrap();
        assert_eq!(dir.healthy_instances("demo").len(), 1);
    }

    #[test]
    fn loro_sync_offline_catchup() {
        let signer = SigningKey::from_bytes(&[12u8; 32]);
        let clock = test_clock();
        let renewer = LeaseRenewer::new(signer, LeaseDirectory::new(clock.clone(), None), LeaseTiming::default(), clock.clone(), "demo", "i1");
        renewer.set_serving(true);
        let signed = renewer.next_signed();
        let a = LoroLeaseSync::new();
        a.put(&signed).unwrap();
        // 新节点 B 从空文档拉齐 A 的增量
        let b = LoroLeaseSync::new();
        let vv_b = b.local_vv();
        let update = a.export_updates(&vv_b).unwrap();
        b.import_updates(&update).unwrap();
        let entries = b.entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].lease.as_ref().unwrap().instance_id, "i1");
        // 幂等再导入
        b.import_updates(&update).unwrap();
        assert_eq!(b.entries().unwrap().len(), 1);
    }
}
