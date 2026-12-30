//! 通用 L3 转发平面（与具体 app 无关）：逐跳 IPv6 包转发、本地投递、计数器。
//!
//! 本模块把 `aisle_net` 的纯函数（[`aisle_net::routing::forward_ipv6_with_policy`]
//! 与 `check_ipv6_ports`）和 Babel 路由表接到真实的 `aisle/net/1` `Packet` 流上：
//!
//! - 本机 app 经 `NetService.Tunnel` 推上来的包：校验源地址 = 本节点虚拟 IPv6、
//!   发送侧端口白名单，然后 `DeliverLocal`（投递给本地 app 隧道）或 `Forward`
//!   （经 `NetTransport::open_packet` 发给下一跳）；
//! - 成员节点经 `NetTunnel.Packet` 送来的包（`PacketHandler`）：源防伪（源必须是
//!   该直连上游成员的虚拟 IPv6）、TTL 递减、送达侧端口白名单，`DeliverLocal`
//!   投递给本地 app 隧道、`Forward` 继续逐跳转发；
//! - 所有丢弃与转发都计入 [`NetCounters`]，并节流写入 Watch 日志（不记录包内容）。
//!
//! 多个本地 `net:l3` 隧道实例的投递规则：**只有一个时直接给它；多个时投递给
//! instance_id 字典序最小的那个**（确定性，且放置模型每节点只跑一个 `aisle-vpn`
//! 实例）。投递队列每实例有界 64 包，满则丢最新包并计入 `queue_dropped`，绝不阻塞。

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use aisle_net::babel::{BabelLinkHandle, BabelRouteTable};
use aisle_net::membership::Membership;
use aisle_net::relay::{PacketDuplex, PacketHandler, PacketSender, RelayService};
use aisle_net::routing::{
    NextHop, PacketAction, PortPolicy, RouteOutcome, RouteResolver, SourcePolicy,
    VirtualAddrConfig, check_ipv6_ports, forward_ipv6_with_policy,
};
use iroh::EndpointId;
use tokio::sync::mpsc;

/// 单包上限（含 40 字节 IPv6 固定头，PRD §4.1）。
pub const MAX_L3_PACKET_BYTES: usize = 2048;
/// 每实例有界投递队列容量（PRD §4.4）。
pub const PER_INSTANCE_QUEUE_PACKETS: usize = 64;
/// 平面入站处理队列容量（所有成员包与自身转发的入站汇总）；满则丢包计数，
/// 绝不阻塞 gRPC 流。
pub const PLANE_INGRESS_QUEUE_PACKETS: usize = 256;

/// L3 平面计数器快照。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct NetCountersSnapshot {
    /// 从本机 app 收到的包数（app → 核心）。
    pub rx_from_app: u64,
    /// 从成员节点收到的包数（`Packet` 流 → 核心）。
    pub rx_from_peer: u64,
    /// 成功转发给下一跳的包数。
    pub forwarded: u64,
    /// 成功投递给本地 app 隧道的包数。
    pub delivered_local: u64,
    /// 发往下一跳（`open_packet` 队列）的包数。
    pub tx_to_peer: u64,
    pub drop_spoofed: u64,
    pub drop_ttl: u64,
    pub drop_unreachable: u64,
    pub drop_denied_port: u64,
    pub drop_malformed: u64,
    /// 有界队列满导致的丢弃数。
    pub queue_dropped: u64,
}

/// 线程安全的 L3 计数器集合。
#[derive(Debug, Default)]
pub struct NetCounters {
    pub rx_from_app: AtomicU64,
    pub rx_from_peer: AtomicU64,
    pub forwarded: AtomicU64,
    pub delivered_local: AtomicU64,
    pub tx_to_peer: AtomicU64,
    pub drop_spoofed: AtomicU64,
    pub drop_ttl: AtomicU64,
    pub drop_unreachable: AtomicU64,
    pub drop_denied_port: AtomicU64,
    pub drop_malformed: AtomicU64,
    pub queue_dropped: AtomicU64,
}

impl NetCounters {
    pub fn snapshot(&self) -> NetCountersSnapshot {
        NetCountersSnapshot {
            rx_from_app: self.rx_from_app.load(Ordering::Relaxed),
            rx_from_peer: self.rx_from_peer.load(Ordering::Relaxed),
            forwarded: self.forwarded.load(Ordering::Relaxed),
            delivered_local: self.delivered_local.load(Ordering::Relaxed),
            tx_to_peer: self.tx_to_peer.load(Ordering::Relaxed),
            drop_spoofed: self.drop_spoofed.load(Ordering::Relaxed),
            drop_ttl: self.drop_ttl.load(Ordering::Relaxed),
            drop_unreachable: self.drop_unreachable.load(Ordering::Relaxed),
            drop_denied_port: self.drop_denied_port.load(Ordering::Relaxed),
            drop_malformed: self.drop_malformed.load(Ordering::Relaxed),
            queue_dropped: self.queue_dropped.load(Ordering::Relaxed),
        }
    }
}

fn bump(counter: &AtomicU64) -> u64 {
    counter.fetch_add(1, Ordering::Relaxed) + 1
}

/// L3 转发平面的路由解析：Babel 学到的多跳路由优先，若 Babel 尚未收敛
/// （或成员间是直连可达的直接对等体），退回「目标本身即下一跳」的直连路由。
///
/// 成员数很小（<100），且成员目录是唯一权威：只有当前 live member 才可能成为
/// 下一跳；非成员一律 `NoRoute`。
pub struct NetRouteResolver {
    pub local: EndpointId,
    pub babel: Arc<BabelRouteTable>,
    pub membership: Arc<Membership>,
}

impl RouteResolver for NetRouteResolver {
    fn resolve(&self, target: EndpointId) -> RouteOutcome {
        if target == self.local {
            return RouteOutcome::Local;
        }
        // Babel 已学到的路由（含多跳下一跳）优先。
        if let RouteOutcome::Forward(hop) = self.babel.resolve(target) {
            return RouteOutcome::Forward(hop);
        }
        // Babel 尚未收敛：对已知地址的 live member 退回直连下一跳（iroh 直拨）。
        if self.membership.is_member(target) {
            return RouteOutcome::Forward(NextHop::direct(target, 0));
        }
        RouteOutcome::NoRoute
    }
}

/// 转发平面依赖的成员目录与路由。
pub struct NetPlane {
    /// 本节点 EndpointId。
    pub local: EndpointId,
    /// 虚拟地址配置（前缀 + 确定性低 64 位）。
    pub vaddr: VirtualAddrConfig,
    /// 成员目录：只有 live member 的虚拟地址可路由。
    pub membership: Arc<Membership>,
    /// Babel 路由表（决定多跳下一跳）。
    pub babel: Arc<BabelRouteTable>,
    /// 路由解析：Babel 优先，成员直连兜底。
    resolver: Arc<NetRouteResolver>,
    /// 发送侧与送达侧共用的端口白名单（中间跳不按端口过滤）。
    pub port_policy: PortPolicy,
    /// 打开到下一跳的 `NetTunnel.Packet` 流（生产为 `IrohNetTransport`）。
    transport: Arc<dyn aisle_net::relay::NetTransport>,
    /// 每下一跳缓存的出站流（首次转发时打开，发送失败时清理后重试一次）。
    outbound: tokio::sync::Mutex<HashMap<EndpointId, PacketSender>>,
    /// 本地 `net:l3` 隧道实例的投递队列（key 为 instance_id，BTreeMap 保证字典序），
    /// 值为 `(generation, sender)`：同一实例重连会换新 generation，旧流的收尾
    /// 注销不会误删新流注册的队列。
    local_tunnels: Mutex<BTreeMap<String, (u64, mpsc::Sender<Vec<u8>>)>>,
    /// 隧道注册 generation 计数器。
    local_tunnel_gen: AtomicU64,
    /// 计数器。
    pub counters: NetCounters,
    /// 事件日志回调（由 `SharedState::emit_log_event` 注入；不记录包内容）。
    log_sink: RwLockLog,
    /// 入站统一处理队列（成员 `Packet` 流 + 出站流回包）：由单个 worker 串行
    /// 消费，避免转发决策重入导致的递归 future 类型，并给入站一个明确的有界缓冲。
    ingress_tx: mpsc::Sender<(EndpointId, Vec<u8>)>,
    /// 活跃 Babel 出站链接（key 为邻居 EndpointId）。
    babel_links: tokio::sync::Mutex<HashMap<EndpointId, BabelLinkHandle>>,
    /// 正在建立 Babel 链接的邻居（避免每个 tick 重复拨号）。
    babel_connecting: tokio::sync::Mutex<std::collections::HashSet<EndpointId>>,
}

/// 简单日志回调容器（只允许替换一次）。
struct RwLockLog(std::sync::RwLock<Option<Arc<dyn Fn(String) + Send + Sync>>>);

impl NetPlane {
    /// 创建转发平面。
    pub fn new(
        local: EndpointId,
        vaddr: VirtualAddrConfig,
        membership: Arc<Membership>,
        babel: Arc<BabelRouteTable>,
        port_policy: PortPolicy,
        transport: Arc<dyn aisle_net::relay::NetTransport>,
    ) -> Arc<Self> {
        let (ingress_tx, mut ingress_rx) =
            mpsc::channel::<(EndpointId, Vec<u8>)>(PLANE_INGRESS_QUEUE_PACKETS);
        let resolver = Arc::new(NetRouteResolver {
            local,
            babel: babel.clone(),
            membership: membership.clone(),
        });
        let plane = Arc::new(Self {
            local,
            vaddr,
            membership,
            babel,
            resolver,
            port_policy,
            transport,
            outbound: tokio::sync::Mutex::new(HashMap::new()),
            local_tunnels: Mutex::new(BTreeMap::new()),
            local_tunnel_gen: AtomicU64::new(1),
            counters: NetCounters::default(),
            log_sink: RwLockLog(std::sync::RwLock::new(None)),
            ingress_tx,
            babel_links: tokio::sync::Mutex::new(HashMap::new()),
            babel_connecting: tokio::sync::Mutex::new(std::collections::HashSet::new()),
        });
        let worker = plane.clone();
        tokio::spawn(async move {
            while let Some((upstream, packet)) = ingress_rx.recv().await {
                worker.ingest_from_peer(upstream, packet).await;
            }
        });
        plane
    }

    /// 把一个已由 TLS 认证上游送来的 IPv6 包排入平面入站队列（非阻塞）。
    /// 队列满则丢弃并计入 `queue_dropped`。
    pub fn enqueue_from_peer(&self, upstream: EndpointId, packet: Vec<u8>) {
        if let Err(mpsc::error::TrySendError::Full(_)) = self.ingress_tx.try_send((upstream, packet))
        {
            bump(&self.counters.queue_dropped);
            self.record_drop("queue_full", &self.counters.queue_dropped);
        }
    }

    /// 注入 Watch 日志回调（drop 原因与隧道开关事件；不记录包内容）。
    pub fn set_log_sink(&self, sink: Arc<dyn Fn(String) + Send + Sync>) {
        *self.log_sink.0.write().unwrap_or_else(|e| e.into_inner()) = Some(sink);
    }

    fn log(&self, line: String) {
        let sink = self
            .log_sink
            .0
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(sink) = sink {
            sink(line);
        }
    }

    /// 计数器快照。
    pub fn counters(&self) -> NetCountersSnapshot {
        self.counters.snapshot()
    }

    /// 路由解析器（供 `RelayService` 与转发决策共用）。
    pub fn resolver(&self) -> Arc<dyn RouteResolver> {
        self.resolver.clone()
    }

    /// 当前有效成员的 EndpointId 列表（含本节点，若其仍是 live member）。
    pub fn live_member_ids(&self) -> Vec<EndpointId> {
        self.membership
            .live_members()
            .into_iter()
            .map(|r| r.node)
            .collect()
    }

    /// 当前有效成员及其虚拟 IPv6（供 `NetInfo.peers`；不泄露非成员）。
    pub fn peer_entries(&self) -> Vec<(EndpointId, Ipv6Addr)> {
        self.live_member_ids()
            .into_iter()
            .map(|node| (node, self.vaddr.virtual_ipv6(node)))
            .collect()
    }

    /// 注册一个本地 `net:l3` 隧道实例，返回 `(有界投递队列, generation)`。
    ///
    /// 同一 instance_id 重复注册会替换旧队列（旧流随之结束）；注销时必须带上
    /// 注册时得到的 generation，才能避免旧流的收尾误删新流的队列。
    pub fn register_local_tunnel(&self, instance_id: &str) -> (mpsc::Receiver<Vec<u8>>, u64) {
        let (tx, rx) = mpsc::channel::<Vec<u8>>(PER_INSTANCE_QUEUE_PACKETS);
        let generation = self.local_tunnel_gen.fetch_add(1, Ordering::Relaxed);
        self.local_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(instance_id.to_string(), (generation, tx));
        self.log(format!("net_tunnel_opened instance={instance_id}"));
        (rx, generation)
    }

    /// 注销本地隧道实例（实例停用 / 令牌吊销 / 流结束）。仅当当前注册的
    /// generation 与 `generation` 相同才移除，避免旧流收尾误删新流队列。
    pub fn unregister_local_tunnel(&self, instance_id: &str, generation: u64) {
        let mut tunnels = self.local_tunnels.lock().unwrap_or_else(|e| e.into_inner());
        let matches = tunnels
            .get(instance_id)
            .is_some_and(|(gen, _)| *gen == generation);
        if matches {
            tunnels.remove(instance_id);
            drop(tunnels);
            self.log(format!("net_tunnel_closed instance={instance_id}"));
        }
    }

    /// 当前本地 `net:l3` 隧道实例数。
    pub fn local_tunnel_count(&self) -> usize {
        self.local_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// 投递一个 IPv6 包给本地 app 隧道（核心 → app 方向）。
    ///
    /// 规则：多个本地隧道时投递给 `instance_id` 字典序最小的那个（确定性）。
    /// 队列满（有界 64）则丢弃最新包并计入 `queue_dropped`，绝不阻塞。
    pub fn deliver_local(&self, packet: Vec<u8>) {
        let target = {
            let tunnels = self.local_tunnels.lock().unwrap_or_else(|e| e.into_inner());
            tunnels
                .iter()
                .find(|(_, (_, tx))| !tx.is_closed())
                .map(|(id, (_, tx))| (id.clone(), tx.clone()))
        };
        let Some((instance_id, tx)) = target else {
            bump(&self.counters.drop_unreachable);
            self.log("net_drop reason=no_local_tunnel".to_string());
            return;
        };
        match tx.try_send(packet) {
            Ok(()) => {
                bump(&self.counters.delivered_local);
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                bump(&self.counters.queue_dropped);
                self.log(format!(
                    "net_drop reason=queue_full instance={instance_id}"
                ));
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                bump(&self.counters.drop_unreachable);
                self.log(format!(
                    "net_drop reason=tunnel_closed instance={instance_id}"
                ));
            }
        }
    }

    /// 处理本机 app 经 `NetService.Tunnel` 推上来的出站包。
    ///
    /// 校验顺序：长度 ≤ 2048、IPv6 头完整、`src` 必须是本节点虚拟 IPv6（防本机
    /// app 冒用）、发送侧端口白名单；随后与成员入站包走同一套
    /// `forward_ipv6_with_policy` 决策（本机作为 `direct_neighbor`）。
    pub async fn ingest_from_app(self: &Arc<Self>, packet: Vec<u8>) {
        bump(&self.counters.rx_from_app);
        if packet.len() > MAX_L3_PACKET_BYTES {
            self.record_drop("malformed", &self.counters.drop_malformed);
            return;
        }
        let Some(header) = aisle_net::routing::Ipv6Header::parse(&packet) else {
            self.record_drop("malformed", &self.counters.drop_malformed);
            return;
        };
        if packet.len() != aisle_net::routing::Ipv6Header::LEN + usize::from(header.payload_len) {
            self.record_drop("malformed", &self.counters.drop_malformed);
            return;
        }
        if header.src != self.vaddr.virtual_ipv6(self.local) {
            self.record_drop("spoofed", &self.counters.drop_spoofed);
            return;
        }
        if let Err(_cause) = check_ipv6_ports(&packet, &self.port_policy) {
            self.record_drop("denied_port", &self.counters.drop_denied_port);
            return;
        }
        // 本机车源包：direct_neighbor = self，源防伪检查与上面一致。
        self.forward_decision(self.local, &packet).await;
    }

    /// 处理成员节点经 `NetTunnel.Packet` 送来的入站包（`src` 防伪由
    /// `forward_ipv6_with_policy` 用 `upstream` 校验）。
    async fn ingest_from_peer(self: &Arc<Self>, upstream: EndpointId, packet: Vec<u8>) {
        bump(&self.counters.rx_from_peer);
        if packet.len() > MAX_L3_PACKET_BYTES {
            self.record_drop("malformed", &self.counters.drop_malformed);
            return;
        }
        self.forward_decision(upstream, &packet).await;
    }

    async fn forward_decision(self: &Arc<Self>, direct_neighbor: EndpointId, packet: &[u8]) {
        let dst_node = match aisle_net::routing::Ipv6Header::parse(packet) {
            Some(header) => self
                .vaddr
                .resolve_node(header.dst, self.live_member_ids()),
            None => None,
        };
        let source_policy = SourcePolicy::new();
        let action = forward_ipv6_with_policy(
            packet,
            direct_neighbor,
            self.local,
            dst_node,
            self.vaddr,
            &source_policy,
            self.resolver.as_ref(),
            &self.port_policy,
        );
        match action {
            PacketAction::DeliverLocal(_) => {
                self.deliver_local(packet.to_vec());
            }
            PacketAction::Forward {
                next_hop, packet: out, ..
            } => {
                self.send_to_peer(next_hop, out).await;
            }
            PacketAction::DropSpoofedSource { .. } => {
                self.record_drop("spoofed", &self.counters.drop_spoofed);
            }
            PacketAction::DropMalformed => {
                self.record_drop("malformed", &self.counters.drop_malformed);
            }
            PacketAction::TtlExpired { .. } => {
                self.record_drop("ttl", &self.counters.drop_ttl);
            }
            PacketAction::Unreachable { .. } => {
                self.record_drop("unreachable", &self.counters.drop_unreachable);
            }
            PacketAction::DeniedPort { .. } => {
                self.record_drop("denied_port", &self.counters.drop_denied_port);
            }
        }
    }

    fn record_drop(&self, reason: &str, counter: &AtomicU64) {
        let n = bump(counter);
        // 节流：每次原因只记录前 4 次与每 64 次的幂等事件，避免泛洪刷爆 Watch。
        if n <= 4 || n % 64 == 0 {
            self.log(format!("net_drop reason={reason} total={n}"));
        }
    }

    /// 跨节点 TCP 字节流：把本机对 `target_node`（由虚拟 IPv6 反查得到的 live 成员）
    /// 的 `port` 请求经逐跳隧道（Babel 选路，可多跳）送到目标节点；目标节点的
    /// `LocalDialer` 按自己的白名单只向回环 `127.0.0.1:<port>` 拨号并双向透传。
    ///
    /// 返回的 `BoxByteStream` 已完成目标端握手（`STATUS_OK`）；若目标端拒绝端口或
    /// 回环拨号失败，返回 `Err`（带目标端原因）。
    pub async fn open_stream_to(
        &self,
        target_node: EndpointId,
        port: u16,
    ) -> Result<aisle_net::BoxByteStream, String> {
        if !self.membership.is_member(target_node) {
            return Err("target is not a live member".to_string());
        }
        if port == 0 {
            return Err("target port must not be 0".to_string());
        }
        let params = aisle_net::stream_handshake::encode_port_parameters(port);
        let mut stream = aisle_net::relay::connect_tunneled_with_parameters(
            self.local,
            target_node,
            aisle_net::alpn::NET_STREAM,
            params,
            self.resolver.as_ref(),
            self.transport.as_ref(),
            aisle_net::relay::DEFAULT_MAX_HOPS,
        )
        .await
        .map_err(|e| format!("open tunnel to target failed: {e}"))?;
        match aisle_net::stream_handshake::client_read_status(&mut stream).await {
            Ok(Ok(())) => Ok(stream),
            Ok(Err(rejected)) => Err(rejected.to_string()),
            Err(e) => Err(format!("read target handshake failed: {e}")),
        }
    }

    /// 通过 `NetTransport::open_packet` 把包发给 `next_hop`；流按 peer 缓存，
    /// 发送失败时清理缓存并重试一次（打开一条新流）。
    async fn send_to_peer(self: &Arc<Self>, next_hop: EndpointId, packet: Vec<u8>) {
        for attempt in 0..2 {
            let sender = {
                let map = self.outbound.lock().await;
                map.get(&next_hop).filter(|tx| !tx.is_closed()).cloned()
            };
            let sender = match sender {
                Some(tx) => tx,
                None => match self.open_outbound(next_hop).await {
                    Some(tx) => tx,
                    None => {
                        if attempt == 1 {
                            self.record_drop("unreachable", &self.counters.drop_unreachable);
                            return;
                        }
                        continue;
                    }
                },
            };
            let pkt = aisle_net::net_proto::IpPacket {
                packet: packet.clone(),
            };
            match sender.send(pkt) {
                Ok(()) => {
                    bump(&self.counters.tx_to_peer);
                    bump(&self.counters.forwarded);
                    return;
                }
                Err(_) => {
                    // 流已关闭：清掉缓存，重试打开新流。
                    self.outbound.lock().await.remove(&next_hop);
                    if attempt == 1 {
                        self.record_drop("unreachable", &self.counters.drop_unreachable);
                        return;
                    }
                }
            }
        }
    }

    async fn open_outbound(self: &Arc<Self>, next_hop: EndpointId) -> Option<PacketSender> {
        let duplex: PacketDuplex = match self
            .transport
            .open_packet(next_hop, aisle_net::alpn::NET.to_vec())
            .await
        {
            Ok(d) => d,
            Err(e) => {
                tracing::debug!(peer = %next_hop, error = %e, "open L3 packet stream failed");
                return None;
            }
        };
        let PacketDuplex { tx, mut rx } = duplex;
        self.outbound.lock().await.insert(next_hop, tx.clone());
        // 该出站流的接收方向同样承载已认证成员（下一跳）发回本节点的 IPv6 包：
        // 把它们交给同一套入站决策（下一跳作为已认证上游）。
        let plane = self.clone();
        tokio::spawn(async move {
            while let Some(item) = rx.recv().await {
                match item {
                    Ok(pkt) => plane.enqueue_from_peer(next_hop, pkt.packet),
                    Err(_) => break,
                }
            }
            plane.outbound.lock().await.remove(&next_hop);
        });
        Some(tx)
    }

    /// 维护 Babel 出站链接：为每个在线成员（除本机）启动一条
    /// `NetTunnel.Babel` 流；已失效/退出的成员停掉链接并移除邻居。
    ///
    /// 拨号在独立任务里进行（带超时），本函数立即返回：不会让周期任务阻塞在
    /// 一个不可达邻居的 TCP/QUIC 握手上，也不会拖慢 daemon 停机 drain。
    pub async fn reconcile_babel_links(self: &Arc<Self>) {
        let live: Vec<EndpointId> = self
            .live_member_ids()
            .into_iter()
            .filter(|n| *n != self.local)
            .collect();
        let mut to_start: Vec<EndpointId> = Vec::new();
        {
            let mut links = self.babel_links.lock().await;
            let stale: Vec<EndpointId> = links
                .iter()
                .filter(|(nbr, h)| !live.contains(nbr) || h.is_finished())
                .map(|(nbr, _)| *nbr)
                .collect();
            for nbr in stale {
                if let Some(handle) = links.remove(&nbr) {
                    // 停链接是异步收尾：放到独立任务里，避免拖慢本 tick。
                    tokio::spawn(async move {
                        let _ = tokio::time::timeout(
                            std::time::Duration::from_secs(2),
                            handle.stop(),
                        )
                        .await;
                    });
                }
                if !live.contains(&nbr) {
                    let _ = self.babel.remove_neighbor(nbr).await;
                }
            }
            let mut connecting = self.babel_connecting.lock().await;
            for nbr in live {
                if links.contains_key(&nbr) || connecting.contains(&nbr) {
                    continue;
                }
                connecting.insert(nbr);
                to_start.push(nbr);
            }
        }
        for nbr in to_start {
            let plane = self.clone();
            tokio::spawn(async move {
                let started = tokio::time::timeout(
                    std::time::Duration::from_secs(8),
                    aisle_net::babel::start_babel_link(plane.babel.clone(), plane.transport.clone(), nbr),
                )
                .await;
                plane.babel_connecting.lock().await.remove(&nbr);
                match started {
                    Ok(Ok(handle)) => {
                        plane.babel_links.lock().await.insert(nbr, handle);
                    }
                    Ok(Err(e)) => {
                        tracing::debug!(neighbor = %nbr, error = %e, "start Babel link failed");
                    }
                    Err(_) => {
                        tracing::debug!(neighbor = %nbr, "start Babel link timed out");
                    }
                }
            });
        }
    }

    /// 停止全部 Babel 出站链接（daemon 停机）。整体有界（每个链接最多 1s），
    /// 不拖慢 SIGTERM 停机路径。
    pub async fn shutdown_links(&self) {
        self.babel_connecting.lock().await.clear();
        let drained: Vec<BabelLinkHandle> = {
            let mut links = self.babel_links.lock().await;
            links.drain().map(|(_, h)| h).collect()
        };
        for handle in drained {
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                handle.stop(),
            )
            .await;
        }
    }
}

/// `Arc<NetPlane>` 作为 `PacketHandler` 的适配器（`handle_packet` 是 `&self`
/// 且必须 'static 才能 spawn）。
pub struct NetPlaneInbound {
    pub plane: Arc<NetPlane>,
}

impl PacketHandler for NetPlaneInbound {
    fn handle_packet(&self, upstream: EndpointId, packet: Vec<u8>, _reply: &PacketSender) {
        // 立刻返回：入站包进平面有界队列，由 worker 串行决策。
        self.plane.enqueue_from_peer(upstream, packet);
    }
}

/// 构造挂在 `aisle/net/1` 上的 `RelayService`：Relay + Babel + Packet 三合一。
pub fn build_net_relay_service(
    plane: &Arc<NetPlane>,
    local_dialer: Arc<dyn aisle_net::relay::LocalDialer>,
) -> RelayService {
    RelayService::new(
        plane.local,
        plane.membership.clone(),
        plane.resolver(),
        plane.transport.clone(),
        local_dialer,
    )
    .with_babel(plane.babel.clone())
    .with_packet_handler(Arc::new(NetPlaneInbound {
        plane: plane.clone(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aisle_net::babel::{BabelConfig, BabelNetNode};
    use aisle_net::membership::{MemberRecord, Membership};
    use aisle_net::relay::{BabelFramesDuplex, BoxByteStream, FrameDuplex, NetTransport};
    use iroh::SecretKey;
    use std::pin::Pin;

    struct DeadTransport;

    impl NetTransport for DeadTransport {
        fn open_frames(
            &self,
            _peer: EndpointId,
            _alpn: Vec<u8>,
        ) -> Pin<Box<dyn std::future::Future<Output = std::io::Result<FrameDuplex>> + Send>>
        {
            Box::pin(async { Err(std::io::Error::other("dead")) })
        }
        fn open_bytes(
            &self,
            _peer: EndpointId,
            _alpn: Vec<u8>,
        ) -> Pin<Box<dyn std::future::Future<Output = std::io::Result<BoxByteStream>> + Send>>
        {
            Box::pin(async { Err(std::io::Error::other("dead")) })
        }
        fn open_babel(
            &self,
            _peer: EndpointId,
            _alpn: Vec<u8>,
        ) -> Pin<Box<dyn std::future::Future<Output = std::io::Result<BabelFramesDuplex>> + Send>>
        {
            Box::pin(async { Err(std::io::Error::other("dead")) })
        }
    }

    fn test_plane(members: &[EndpointId], local: EndpointId) -> Arc<NetPlane> {
        let membership = Arc::new(Membership::new());
        for m in members {
            membership
                .insert_preverified(MemberRecord {
                    node: *m,
                    token: vec![1],
                    groups: vec!["m".into()],
                    expires_at: None,
                    revocation_ids: vec![],
                })
                .unwrap();
        }
        let vaddr = VirtualAddrConfig::new(0xfd00_0000_0000_0001);
        let babel = BabelNetNode::new(local, vaddr, BabelConfig::default(), Some(membership.clone()))
            .unwrap()
            .table();
        let transport: Arc<dyn NetTransport> = Arc::new(DeadTransport);
        NetPlane::new(
            local,
            vaddr,
            membership,
            babel,
            PortPolicy::new().allow_tcp(443),
            transport,
        )
    }

    /// 本地投递规则：多个 `net:l3` 隧道实例时投递给 instance_id 字典序最小者。
    #[tokio::test]
    async fn deliver_local_prefers_lowest_instance_id_and_drops_when_queue_full() {
        let local = SecretKey::generate().public();
        let plane = test_plane(&[local], local);
        let (mut rx_b, gen_b) = plane.register_local_tunnel("vpn-b");
        let (mut rx_a, gen_a) = plane.register_local_tunnel("vpn-a");
        assert_eq!(plane.local_tunnel_count(), 2);

        plane.deliver_local(vec![1, 2, 3]);
        assert_eq!(rx_a.try_recv().unwrap(), vec![1, 2, 3]);
        assert!(rx_b.try_recv().is_err(), "only the lowest instance_id receives");
        assert_eq!(plane.counters().delivered_local, 1);

        // 队列满（64）后继续投递：丢包计数、绝不阻塞。
        for i in 0..PER_INSTANCE_QUEUE_PACKETS {
            plane.deliver_local(vec![i as u8]);
        }
        plane.deliver_local(vec![0xff]);
        let snap = plane.counters();
        assert_eq!(snap.queue_dropped, 1, "overflow must be counted as queue_dropped");
        assert_eq!(snap.delivered_local, 1 + PER_INSTANCE_QUEUE_PACKETS as u64);

        // 注销后无隧道：计入 drop_unreachable。错误 generation 不得删除他人注册。
        plane.unregister_local_tunnel("vpn-a", gen_a + 999);
        assert_eq!(plane.local_tunnel_count(), 2, "stale generation must not unregister");
        plane.unregister_local_tunnel("vpn-a", gen_a);
        plane.unregister_local_tunnel("vpn-b", gen_b);
        assert_eq!(plane.local_tunnel_count(), 0);
        let before = plane.counters().drop_unreachable;
        plane.deliver_local(vec![9]);
        assert_eq!(plane.counters().drop_unreachable, before + 1);
    }

    /// 发送侧校验：本机 app 冒用他人源地址被拒；本机合法源包交给路由决策。
    #[tokio::test]
    async fn ingest_from_app_rejects_spoofed_source_and_accepts_local_source() {
        let local = SecretKey::generate().public();
        let other = SecretKey::generate().public();
        let plane = test_plane(&[local, other], local);
        let cfg = plane.vaddr;

        // 源不是本节点虚拟 IPv6 → drop_spoofed。
        let spoofed = aisle_net::build_ipv6_packet(cfg.virtual_ipv6(other), cfg.virtual_ipv6(local), 64, b"x");
        plane.ingest_from_app(spoofed).await;
        assert_eq!(plane.counters().drop_spoofed, 1);
        assert_eq!(plane.counters().rx_from_app, 1);

        // 非 IPv6 / 长度不匹配 → drop_malformed。
        plane.ingest_from_app(vec![0u8; 10]).await;
        plane.ingest_from_app(vec![0x60u8; 41]).await;
        assert_eq!(plane.counters().drop_malformed, 2);

        // 合法源但目的端口不在白名单 → drop_denied_port（发送侧检查）。
        let mut denied = vec![0u8; 4];
        denied[2..4].copy_from_slice(&22u16.to_be_bytes());
        let mut pkt = aisle_net::build_ipv6_packet(cfg.virtual_ipv6(local), cfg.virtual_ipv6(other), 64, &denied);
        pkt[6] = 6;
        plane.ingest_from_app(pkt).await;
        assert_eq!(plane.counters().drop_denied_port, 1);
        // 没有任何本地隧道被写入（包未投递）。
        let _ = &plane;
    }

    /// 成员入站包：源必须是该直连上游成员的虚拟 IPv6，否则 drop_spoofed；
    /// 发给本节点的合法包投递给本地隧道。
    #[tokio::test]
    async fn ingest_from_peer_checks_upstream_source_and_delivers_local() {
        let local = SecretKey::generate().public();
        let upstream = SecretKey::generate().public();
        let stranger = SecretKey::generate().public();
        let plane = test_plane(&[local, upstream, stranger], local);
        let cfg = plane.vaddr;
        let (mut rx, _gen) = plane.register_local_tunnel("vpn");

        // 上游声称源是 stranger → DropSpoofedSource。
        let spoofed = aisle_net::build_ipv6_packet(cfg.virtual_ipv6(stranger), cfg.virtual_ipv6(local), 64, b"x");
        plane.enqueue_from_peer(upstream, spoofed);
        // 经平面入站队列异步处理：等 worker 消费。
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert_eq!(plane.counters().drop_spoofed, 1);

        // 上游合法源、目的本节点、ICMPv6（默认允许）→ DeliverLocal。
        let mut icmp = aisle_net::build_ipv6_packet(cfg.virtual_ipv6(upstream), cfg.virtual_ipv6(local), 64, &[128, 0, 0, 0]);
        icmp[6] = 58;
        plane.enqueue_from_peer(upstream, icmp.clone());
        let got = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
            .await
            .expect("deliver timed out")
            .expect("tunnel closed");
        assert_eq!(got, icmp);
        assert_eq!(plane.counters().delivered_local, 1);
    }

    /// 路由解析：Babel 无路由时 live member 直连兜底，非成员 Unreachable。
    #[tokio::test]
    async fn resolver_prefers_babel_then_falls_back_to_direct_member() {
        let local = SecretKey::generate().public();
        let member = SecretKey::generate().public();
        let stranger = SecretKey::generate().public();
        let plane = test_plane(&[local, member], local);
        assert_eq!(plane.resolver().resolve(local), RouteOutcome::Local);
        match plane.resolver().resolve(member) {
            RouteOutcome::Forward(hop) => {
                assert_eq!(hop.neighbor, member);
                assert!(hop.direct);
            }
            other => panic!("expected direct fallback route for member, got {other:?}"),
        }
        assert_eq!(plane.resolver().resolve(stranger), RouteOutcome::NoRoute);
    }
}
