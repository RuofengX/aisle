//! Babel (RFC 8966) automatic routing over authenticated iroh neighbour links.
//!
//! The routing computation is performed by `babel-protocol` 0.8.1's sans-IO
//! `Engine` — aisle does not reimplement a distance-vector algorithm here. Each
//! admitted direct neighbour is one point-to-point Babel interface; Babel's own
//! feasibility condition prevents loops, and each hop budget on the relay plane
//! is an independent safety bound.
//!
//! Threading model: an actor task owns `Engine` and all mutable protocol state.
//! Callers interact through mpsc commands and await a reply; [`RouteResolver`]
//! reads a cached snapshot updated by the actor after every engine transition,
//! so route lookups never block a Tokio worker or touch the engine lock.
//!
//! Metric and hop-count notes:
//! - Link metric uses Babel's standard `WiredMetric` k-out-of-j sensing with an
//!   administrator-supplied nominal link cost (default 96, Babel's default). No
//!   custom scoring formula or custom hysteresis margins are set.
//! - `babel-protocol` 0.8.1's `SelectedRoute` exposes `metric` (cost), not a hop
//!   count (Babel Update TLVs do not carry hop count; only SeqnoRequest does).
//!   `NextHop::metric_cost` therefore stores `metric` verbatim, and `hop_count`
//!   is `1` for a direct neighbour and `2` for "multi-hop via neighbour".

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use babel_protocol::{
    Action, AdditiveMetric, ControlTransport, DEFAULT_UDP_PAYLOAD_SIZE, DecodeContext, Engine,
    EngineConfig, Event, InterfacePolicy, Ipv4NextHop, MetricProfile, RouteKey,
    RouteSelectionConfig, RouterId, WiredMetric, decode_packet, encode_packets,
    stamp_hello_timestamps,
};
use ipnet::IpNet;
use tokio::sync::{mpsc, oneshot};

use crate::membership::Membership;
use crate::net_proto::BabelEnvelope;
use crate::routing::{NextHop, RouteOutcome, RouteResolver, VirtualAddrConfig};
use iroh::EndpointId;

/// Runtime configuration for a node's Babel engine.
#[derive(Debug, Clone)]
pub struct BabelConfig {
    /// Nominal per-link cost fed into Babel's `WiredMetric` (default 96).
    pub nominal_cost: u16,
    /// Hello interval in centiseconds (default 400 cs = 4 s, Babel recommended).
    pub hello_interval_cs: u16,
    /// Update interval in centiseconds (default 1600 cs = 16 s).
    pub update_interval_cs: u16,
    /// Optional initial sequence number; derived from endpoint id if `None`.
    pub sequence_number: Option<u16>,
}

impl Default for BabelConfig {
    fn default() -> Self {
        Self {
            nominal_cost: WiredMetric::DEFAULT_NOMINAL_COST,
            hello_interval_cs: 400,
            update_interval_cs: 1600,
            sequence_number: None,
        }
    }
}

/// Errors from the Babel routing table or its gRPC stream.
#[derive(Debug, thiserror::Error)]
pub enum BabelError {
    #[error("neighbour {0} is not an admitted member")]
    NotMember(EndpointId),
    #[error("Babel wire decode error: {0}")]
    Codec(String),
    #[error("Babel engine configuration error: {0}")]
    Config(String),
    #[error("Babel routing actor has stopped")]
    ActorStopped,
    #[error("Babel transport error: {0}")]
    Transport(String),
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn router_id_for(node: EndpointId) -> RouterId {
    let hash = blake3::hash(node.as_bytes());
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&hash.as_bytes()[..8]);
    if bytes == [0; 8] || bytes == [0xff; 8] {
        bytes[0] = 1;
    }
    RouterId::new(bytes).expect("adjusted non-reserved router id")
}

fn iface_name(neighbor: EndpointId) -> String {
    format!("nbr-{}", hex_lower(neighbor.as_bytes()))
}

fn host_route_key(addr: Ipv6Addr) -> Option<RouteKey> {
    let net = IpNet::new(IpAddr::V6(addr), 128).ok()?;
    RouteKey::new(net, None)
}

/// Subscription to outbound Babel datagrams addressed to one neighbour.
///
/// Dropping the subscription (or calling `close`) removes its stream
/// registration; when the last stream for a neighbour closes, the Babel
/// interface is taken down so routes through it disappear.
#[derive(Debug)]
pub struct NeighborSubscription {
    neighbor: EndpointId,
    sub_id: u64,
    rx: mpsc::UnboundedReceiver<BabelEnvelope>,
    cmd_tx: mpsc::UnboundedSender<Command>,
    closed: bool,
}

impl NeighborSubscription {
    /// Next outbound Babel datagram to send to this neighbour.
    pub async fn recv(&mut self) -> Option<BabelEnvelope> {
        self.rx.recv().await
    }

    /// Non-blocking receive for deterministic simulation loops.
    pub fn try_recv(&mut self) -> Option<BabelEnvelope> {
        self.rx.try_recv().ok()
    }

    /// Neighbour these datagrams are addressed to.
    pub fn neighbor(&self) -> EndpointId {
        self.neighbor
    }

    pub fn close(mut self) {
        self.closed = true;
        let _ = self.cmd_tx.send(Command::CloseStream {
            neighbor: self.neighbor,
            sub_id: self.sub_id,
        });
    }
}

impl Drop for NeighborSubscription {
    fn drop(&mut self) {
        if !self.closed {
            let _ = self.cmd_tx.send(Command::CloseStream {
                neighbor: self.neighbor,
                sub_id: self.sub_id,
            });
        }
    }
}

enum Command {
    AddNeighbor {
        neighbor: EndpointId,
        cost: Option<u16>,
        reply: oneshot::Sender<Result<(), BabelError>>,
    },
    SetNeighborCost {
        neighbor: EndpointId,
        cost: u16,
        reply: oneshot::Sender<Result<(), BabelError>>,
    },
    RemoveNeighbor {
        neighbor: EndpointId,
        reply: oneshot::Sender<Result<(), BabelError>>,
    },
    OpenStream {
        neighbor: EndpointId,
        sub_id: u64,
        tx: mpsc::UnboundedSender<BabelEnvelope>,
        reply: oneshot::Sender<Result<(), BabelError>>,
    },
    CloseStream {
        neighbor: EndpointId,
        sub_id: u64,
    },
    Receive {
        from: EndpointId,
        bytes: Vec<u8>,
        now_ms: u64,
        reply: oneshot::Sender<Result<usize, BabelError>>,
    },
    Tick {
        now_ms: u64,
        reply: oneshot::Sender<Result<usize, BabelError>>,
    },
}

struct Core {
    engine: Engine,
    local: EndpointId,
    vaddr: VirtualAddrConfig,
    membership: Option<Arc<Membership>>,
    default_cost: u16,
    hello_interval_cs: u16,
    update_interval_cs: u16,
    now_ms: u64,
    iface_to_neighbor: HashMap<String, EndpointId>,
    neighbor_to_iface: HashMap<EndpointId, String>,
    neighbor_costs: HashMap<EndpointId, u16>,
    outbox: HashMap<EndpointId, HashMap<u64, mpsc::UnboundedSender<BabelEnvelope>>>,
    out_seq: u64,
    cache: Arc<RwLock<HashMap<EndpointId, NextHop>>>,
}

impl Core {
    fn policy(&self, cost: u16) -> Result<InterfacePolicy, BabelError> {
        let metric = WiredMetric::new(cost, 2, 3)
            .or_else(|| WiredMetric::new(cost, 1, 1))
            .ok_or_else(|| BabelError::Config(format!("invalid link cost {cost}")))?;
        Ok(InterfacePolicy {
            control_transport: ControlTransport::Ipv6,
            ipv4_next_hop: Ipv4NextHop::Auto,
            metric: Arc::new(metric) as Arc<dyn MetricProfile>,
            hello_interval_cs: self.hello_interval_cs.max(1),
            update_interval_cs: self.update_interval_cs.max(1),
            split_horizon: true,
        })
    }

    fn advance_clock(&mut self, requested: u64) {
        if requested != u64::MAX {
            self.now_ms = self.now_ms.max(requested);
        }
    }

    fn execute(&mut self, actions: Vec<Action>) -> Result<usize, BabelError> {
        let now_ms = self.now_ms;
        let ts = (now_ms as u32).wrapping_mul(1_000);
        let mut emitted = 0usize;
        for action in actions {
            if let Action::Send {
                interface, packet, ..
            } = action
            {
                let Some(neighbor) = self.iface_to_neighbor.get(&interface).copied() else {
                    continue;
                };
                // Every interface is point-to-point with a single authenticated
                // neighbour; multicast and unicast Babel output on that interface
                // are all delivered to that neighbour's authenticated stream.
                let datagrams = encode_packets(&packet, DEFAULT_UDP_PAYLOAD_SIZE)
                    .map_err(|e| BabelError::Codec(e.to_string()))?;
                for mut bytes in datagrams {
                    let _ = stamp_hello_timestamps(&mut bytes, ts);
                    self.emit(neighbor, bytes);
                    emitted += 1;
                }
            }
        }
        self.refresh_cache();
        Ok(emitted)
    }

    fn emit(&mut self, neighbor: EndpointId, bytes: Vec<u8>) {
        self.out_seq = self.out_seq.wrapping_add(1);
        let envelope = BabelEnvelope {
            packet: bytes,
            sequence: self.out_seq,
        };
        if let Some(streams) = self.outbox.get_mut(&neighbor) {
            let mut dead = Vec::new();
            for (id, tx) in streams.iter() {
                if tx.send(envelope.clone()).is_err() {
                    dead.push(*id);
                }
            }
            for id in dead {
                streams.remove(&id);
            }
        }
    }

    fn is_live_member(&self, node: EndpointId) -> bool {
        self.membership.as_ref().is_none_or(|m| m.is_member(node))
    }

    fn down_interface(&mut self, neighbor: EndpointId) -> Vec<Action> {
        self.neighbor_costs.remove(&neighbor);
        if let Some(iface) = self.neighbor_to_iface.remove(&neighbor) {
            self.iface_to_neighbor.remove(&iface);
            self.engine
                .try_handle(Event::InterfaceDown {
                    interface: iface,
                    now_ms: self.now_ms,
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        }
    }

    /// Remove interfaces belonging to neighbours that are no longer members.
    fn prune_non_members(&mut self) -> Result<(), BabelError> {
        let non_members: Vec<EndpointId> = self
            .neighbor_to_iface
            .keys()
            .copied()
            .filter(|node| !self.is_live_member(*node))
            .collect();
        for node in non_members {
            self.outbox.remove(&node);
            let actions = self.down_interface(node);
            self.execute(actions)?;
        }
        Ok(())
    }

    fn refresh_cache(&self) {
        // Map learned /128 virtual IPv6 prefixes back to EndpointIds. The
        // reverse mapping is deterministic per VirtualAddrConfig; candidate
        // EndpointIds come from the member directory plus direct neighbours.
        let mut ip_to_node: HashMap<Ipv6Addr, EndpointId> = HashMap::new();
        ip_to_node.insert(self.vaddr.virtual_ipv6(self.local), self.local);
        for neighbor in self.neighbor_to_iface.keys().copied() {
            ip_to_node.insert(self.vaddr.virtual_ipv6(neighbor), neighbor);
        }
        if let Some(m) = &self.membership {
            for record in m.live_members() {
                ip_to_node.insert(self.vaddr.virtual_ipv6(record.node), record.node);
            }
        }

        let mut routes = HashMap::new();
        for route in self.engine.selected_routes() {
            let IpAddr::V6(dest_ip) = route.key.destination.addr() else {
                continue;
            };
            let Some(target) = ip_to_node.get(&dest_ip).copied() else {
                continue;
            };
            let Some(&neighbor) = self.iface_to_neighbor.get(&route.interface) else {
                continue;
            };
            if neighbor == self.local || !self.is_live_member(neighbor) {
                continue;
            }
            let direct = neighbor == target;
            let hop = NextHop {
                neighbor,
                metric_cost: u64::from(route.metric),
                hop_count: if direct { 1 } else { 2 },
                direct,
            };
            // Engine already picks one selected route per prefix; keep its choice.
            routes.insert(target, hop);
        }
        if let Ok(mut guard) = self.cache.write() {
            *guard = routes;
        }
    }

    fn bring_up_neighbor(
        &mut self,
        neighbor: EndpointId,
        cost: Option<u16>,
    ) -> Result<usize, BabelError> {
        if !self.is_live_member(neighbor) {
            return Err(BabelError::NotMember(neighbor));
        }
        let iface = iface_name(neighbor);
        self.neighbor_to_iface.insert(neighbor, iface.clone());
        self.iface_to_neighbor.insert(iface.clone(), neighbor);
        let effective_cost = cost
            .or_else(|| self.neighbor_costs.get(&neighbor).copied())
            .unwrap_or(self.default_cost);
        self.neighbor_costs.insert(neighbor, effective_cost);
        let policy = self.policy(effective_cost)?;
        let local_addr = IpAddr::V6(self.vaddr.virtual_ipv6(neighbor));
        let actions = self
            .engine
            .try_handle(Event::InterfaceUpWithPolicy {
                interface: iface,
                local_addresses: vec![local_addr],
                policy,
                now_ms: self.now_ms,
            })
            .map_err(|e| BabelError::Config(e.to_string()))?;
        self.execute(actions)
    }
}

/// Concurrent `RouteResolver` handle backed by a real `babel-protocol` engine.
#[derive(Debug)]
pub struct BabelRouteTable {
    local: EndpointId,
    cmd_tx: mpsc::UnboundedSender<Command>,
    cache: Arc<RwLock<HashMap<EndpointId, NextHop>>>,
    next_sub_id: std::sync::atomic::AtomicU64,
}

impl BabelRouteTable {
    /// Spawn the engine-owning actor and originate this node's `/128` route.
    pub fn spawn(
        local: EndpointId,
        vaddr: VirtualAddrConfig,
        config: BabelConfig,
        membership: Option<Arc<Membership>>,
    ) -> Result<Self, BabelError> {
        if config.hello_interval_cs == 0 || config.update_interval_cs == 0 {
            return Err(BabelError::Config("intervals must be non-zero".into()));
        }
        let router_id = router_id_for(local);
        let seqno = config.sequence_number.unwrap_or_else(|| {
            let bytes = router_id.octets();
            u16::from_be_bytes([bytes[0], bytes[1]])
        });
        let engine_config = EngineConfig {
            ipv4_via_ipv6: false,
            route_policy: Arc::new(babel_protocol::AllowAllRoutes),
            limits: Default::default(),
            router_id,
            metric: Arc::new(WiredMetric::new(config.nominal_cost, 2, 3).unwrap_or_default()),
            metric_algebra: Arc::new(AdditiveMetric),
            sequence_number: seqno,
            hello_interval_cs: config.hello_interval_cs,
            update_interval_cs: config.update_interval_cs,
            // Protocol default hysteresis untouched (no custom margins).
            route_selection: RouteSelectionConfig::default(),
        };
        let mut engine =
            Engine::try_new(engine_config).map_err(|e| BabelError::Config(e.to_string()))?;

        // Originate our own virtual IPv6 /128 so neighbours can reach us.
        let local_v6 = vaddr.virtual_ipv6(local);
        if let Some(key) = host_route_key(local_v6) {
            engine
                .try_handle(Event::Originate {
                    key,
                    metric: 0,
                    now_ms: 0,
                })
                .map_err(|e| BabelError::Config(e.to_string()))?;
        }

        let cache = Arc::new(RwLock::new(HashMap::new()));
        let mut core = Core {
            engine,
            local,
            vaddr,
            membership,
            default_cost: config.nominal_cost,
            hello_interval_cs: config.hello_interval_cs,
            update_interval_cs: config.update_interval_cs,
            now_ms: 0,
            iface_to_neighbor: HashMap::new(),
            neighbor_to_iface: HashMap::new(),
            neighbor_costs: HashMap::new(),
            outbox: HashMap::new(),
            out_seq: 0,
            cache: cache.clone(),
        };

        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<Command>();
        tokio::spawn(async move {
            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    Command::AddNeighbor {
                        neighbor,
                        cost,
                        reply,
                    } => {
                        let res = core.bring_up_neighbor(neighbor, cost).map(|_| ());
                        let _ = reply.send(res);
                    }
                    Command::SetNeighborCost {
                        neighbor,
                        cost,
                        reply,
                    } => {
                        let res = async {
                            if !core.is_live_member(neighbor) {
                                return Err(BabelError::NotMember(neighbor));
                            }
                            core.neighbor_costs.insert(neighbor, cost);
                            if let Some(iface) = core.neighbor_to_iface.get(&neighbor).cloned() {
                                let policy = core.policy(cost)?;
                                let actions = core
                                    .engine
                                    .try_handle(Event::InterfacePolicyChanged {
                                        interface: iface,
                                        policy,
                                        reset_metric: true,
                                        now_ms: core.now_ms,
                                    })
                                    .map_err(|e| BabelError::Config(e.to_string()))?;
                                core.execute(actions)?;
                            }
                            Ok(())
                        }
                        .await;
                        let _ = reply.send(res);
                    }
                    Command::RemoveNeighbor { neighbor, reply } => {
                        core.outbox.remove(&neighbor);
                        let actions = core.down_interface(neighbor);
                        let res = core.execute(actions).map(|_| ());
                        let _ = reply.send(res);
                    }
                    Command::OpenStream {
                        neighbor,
                        sub_id,
                        tx,
                        reply,
                    } => {
                        let res = async {
                            if !core.is_live_member(neighbor) {
                                return Err(BabelError::NotMember(neighbor));
                            }
                            core.bring_up_neighbor(neighbor, None)?;
                            core.outbox.entry(neighbor).or_default().insert(sub_id, tx);
                            Ok(())
                        }
                        .await;
                        let _ = reply.send(res);
                    }
                    Command::CloseStream { neighbor, sub_id } => {
                        let became_empty = if let Some(streams) = core.outbox.get_mut(&neighbor) {
                            streams.remove(&sub_id);
                            streams.is_empty()
                        } else {
                            false
                        };
                        if became_empty {
                            core.outbox.remove(&neighbor);
                            let actions = core.down_interface(neighbor);
                            let _ = core.execute(actions);
                        }
                    }
                    Command::Receive {
                        from,
                        bytes,
                        now_ms,
                        reply,
                    } => {
                        let res = (|| {
                            if !core.is_live_member(from) {
                                return Err(BabelError::NotMember(from));
                            }
                            core.prune_non_members()?;
                            if !core.neighbor_to_iface.contains_key(&from) {
                                core.bring_up_neighbor(from, None)?;
                            }
                            core.advance_clock(now_ms);
                            let source_ip = IpAddr::V6(core.vaddr.virtual_ipv6(from));
                            let packet = decode_packet(&bytes, DecodeContext { source: source_ip })
                                .map_err(|e| BabelError::Codec(e.to_string()))?;
                            let iface = core.neighbor_to_iface[&from].clone();
                            let actions = core
                                .engine
                                .try_handle(Event::PacketReceived {
                                    interface: iface,
                                    source: source_ip,
                                    packet,
                                    now_ms: core.now_ms,
                                })
                                .map_err(|e| BabelError::Config(e.to_string()))?;
                            core.execute(actions)
                        })();
                        let _ = reply.send(res);
                    }
                    Command::Tick { now_ms, reply } => {
                        let res = (|| {
                            core.prune_non_members()?;
                            core.advance_clock(now_ms);
                            let actions = core
                                .engine
                                .try_handle(Event::Tick {
                                    now_ms: core.now_ms,
                                })
                                .map_err(|e| BabelError::Config(e.to_string()))?;
                            core.execute(actions)
                        })();
                        let _ = reply.send(res);
                    }
                }
            }
        });

        Ok(Self {
            local,
            cmd_tx,
            cache,
            next_sub_id: std::sync::atomic::AtomicU64::new(1),
        })
    }

    pub fn local(&self) -> EndpointId {
        self.local
    }

    /// Add (or bring back up) a direct neighbour's Babel interface with an
    /// optional administrative nominal link cost.
    pub async fn add_neighbor(
        &self,
        neighbor: EndpointId,
        cost: Option<u16>,
    ) -> Result<(), BabelError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::AddNeighbor {
                neighbor,
                cost,
                reply: reply_tx,
            })
            .map_err(|_| BabelError::ActorStopped)?;
        reply_rx.await.map_err(|_| BabelError::ActorStopped)?
    }

    /// Change a neighbour's administrator-configured link cost.
    pub async fn set_neighbor_cost(
        &self,
        neighbor: EndpointId,
        cost: u16,
    ) -> Result<(), BabelError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::SetNeighborCost {
                neighbor,
                cost,
                reply: reply_tx,
            })
            .map_err(|_| BabelError::ActorStopped)?;
        reply_rx.await.map_err(|_| BabelError::ActorStopped)?
    }

    /// Immediately remove a neighbour: Babel interface down, related learned
    /// routes withdrawn/recomputed, and cached next-hop entries refreshed.
    pub async fn remove_neighbor(&self, neighbor: EndpointId) -> Result<(), BabelError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::RemoveNeighbor {
                neighbor,
                reply: reply_tx,
            })
            .map_err(|_| BabelError::ActorStopped)?;
        reply_rx.await.map_err(|_| BabelError::ActorStopped)?
    }

    /// Open an outbound stream subscription for a neighbour. Brings up the
    /// neighbour's interface if needed.
    pub async fn open_neighbor_stream(
        &self,
        neighbor: EndpointId,
    ) -> Result<NeighborSubscription, BabelError> {
        let sub_id = self
            .next_sub_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (tx, rx) = mpsc::unbounded_channel();
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::OpenStream {
                neighbor,
                sub_id,
                tx,
                reply: reply_tx,
            })
            .map_err(|_| BabelError::ActorStopped)?;
        reply_rx.await.map_err(|_| BabelError::ActorStopped)??;
        Ok(NeighborSubscription {
            neighbor,
            sub_id,
            rx,
            cmd_tx: self.cmd_tx.clone(),
            closed: false,
        })
    }

    /// Feed raw Babel datagram bytes received from an authenticated TLS peer.
    ///
    /// `from` must be the peer's TLS `remote_id` — never an identity read from
    /// the Babel packet. Non-members are rejected before any decoding or state
    /// mutation. Pass `u64::MAX` as `now_ms` to process at the engine's current
    /// clock (used by network pumps; `tick_at` owns monotonic time).
    pub async fn receive_bytes(
        &self,
        from: EndpointId,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<usize, BabelError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::Receive {
                from,
                bytes: bytes.to_vec(),
                now_ms,
                reply: reply_tx,
            })
            .map_err(|_| BabelError::ActorStopped)?;
        reply_rx.await.map_err(|_| BabelError::ActorStopped)?
    }

    /// Advance the deterministic engine clock and run Babel's periodic tick.
    pub async fn tick_at(&self, now_ms: u64) -> Result<usize, BabelError> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::Tick {
                now_ms,
                reply: reply_tx,
            })
            .map_err(|_| BabelError::ActorStopped)?;
        reply_rx.await.map_err(|_| BabelError::ActorStopped)?
    }

    /// Spawn a wall-clock ticker advancing `tick_at` from a single `Instant` epoch.
    pub fn start_wall_clock_driver(
        self: &Arc<Self>,
        tick_interval: Duration,
    ) -> tokio::task::JoinHandle<()> {
        let table = self.clone();
        tokio::spawn(async move {
            let started = Instant::now();
            let mut interval = tokio::time::interval(tick_interval.max(Duration::from_millis(20)));
            loop {
                interval.tick().await;
                let now_ms = started.elapsed().as_millis() as u64;
                if table.tick_at(now_ms).await.is_err() {
                    break;
                }
            }
        })
    }

    /// Read cached route for `target` directly from the snapshot.
    pub fn cached_route(&self, target: EndpointId) -> Option<NextHop> {
        self.cache
            .read()
            .ok()
            .and_then(|map| map.get(&target).copied())
    }
}

impl RouteResolver for BabelRouteTable {
    fn resolve(&self, target: EndpointId) -> RouteOutcome {
        if target == self.local {
            return RouteOutcome::Local;
        }
        match self.cached_route(target) {
            Some(hop) => RouteOutcome::Forward(hop),
            None => RouteOutcome::NoRoute,
        }
    }
}

impl RouteResolver for Arc<BabelRouteTable> {
    fn resolve(&self, target: EndpointId) -> RouteOutcome {
        (**self).resolve(target)
    }
}

/// High-level helper that binds a `BabelRouteTable` to a node's virtual address
/// configuration and member directory, and optionally drives real-time ticks.
pub struct BabelNetNode {
    pub local: EndpointId,
    pub vaddr: VirtualAddrConfig,
    pub config: BabelConfig,
    pub membership: Option<Arc<Membership>>,
    table: Arc<BabelRouteTable>,
}

impl std::fmt::Debug for BabelNetNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BabelNetNode")
            .field("local", &self.local)
            .field("vaddr", &self.vaddr)
            .finish()
    }
}

impl BabelNetNode {
    pub fn new(
        local: EndpointId,
        vaddr: VirtualAddrConfig,
        config: BabelConfig,
        membership: Option<Arc<Membership>>,
    ) -> Result<Self, BabelError> {
        let table = BabelRouteTable::spawn(local, vaddr, config.clone(), membership.clone())?;
        Ok(Self {
            local,
            vaddr,
            config,
            membership,
            table: Arc::new(table),
        })
    }

    pub fn table(&self) -> Arc<BabelRouteTable> {
        self.table.clone()
    }

    /// Feed one `BabelEnvelope` from an authenticated neighbour. The sender's
    /// identity comes from `from` (TLS remote id); `sequence` is diagnostics only.
    pub async fn receive_envelope(
        &self,
        from: EndpointId,
        envelope: &BabelEnvelope,
    ) -> Result<usize, BabelError> {
        self.table.receive_bytes(from, &envelope.packet, 0).await
    }

    pub async fn remove_neighbor(&self, neighbor: EndpointId) -> Result<(), BabelError> {
        self.table.remove_neighbor(neighbor).await
    }

    /// Start a wall-clock ticker for real deployments. Tests normally call
    /// `table().tick_at(now_ms)` instead for deterministic virtual time.
    pub fn start_wall_clock(&self) -> tokio::task::JoinHandle<()> {
        let step = Duration::from_millis(u64::from(self.config.hello_interval_cs.max(1)) * 10 / 2)
            .max(Duration::from_millis(20));
        self.table.start_wall_clock_driver(step)
    }
}

/// Handle for a runtime outbound Babel link started by [`start_babel_link`].
pub struct BabelLinkHandle {
    stop_tx: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl std::fmt::Debug for BabelLinkHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BabelLinkHandle").finish()
    }
}

impl BabelLinkHandle {
    /// Whether the pump task has already exited (peer closed the stream, local
    /// table actor stopped, or the link was stopped). Callers maintaining a
    /// neighbour set use this to reopen a dead link.
    pub fn is_finished(&self) -> bool {
        match &self.task {
            Some(task) => task.is_finished(),
            None => true,
        }
    }

    /// Gracefully stop the pump and release the neighbour's stream subscription.
    /// After this returns, a subsequent `table.tick_at(...)` (or `receive`) is
    /// queued after `CloseStream` on the actor's mpsc and therefore observes the
    /// removed interface.
    pub async fn stop(mut self) {
        if let Some(stop) = self.stop_tx.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for BabelLinkHandle {
    fn drop(&mut self) {
        if let Some(stop) = self.stop_tx.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Open an outbound `NetTunnel.Babel` stream to an admitted direct `neighbor`
/// over `transport` (NET ALPN) and pump it both ways with `table`'s engine.
///
/// This lets a node actively dial its members rather than relying on a remote
/// peer opening the gRPC stream. The authenticated peer identity passed to
/// `receive_bytes` is the `neighbor` EndpointId that `transport` connected to
/// (iroh TLS verifies `remote_id == peer`).
pub async fn start_babel_link(
    table: Arc<BabelRouteTable>,
    transport: Arc<dyn crate::relay::NetTransport>,
    neighbor: EndpointId,
) -> Result<BabelLinkHandle, BabelError> {
    let mut bframes = transport
        .open_babel(neighbor, crate::alpn::NET.to_vec())
        .await
        .map_err(|e| BabelError::Transport(e.to_string()))?;
    let mut sub = table.open_neighbor_stream(neighbor).await?;
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                outgoing = sub.recv() => {
                    match outgoing {
                        Some(env) => {
                            if bframes.tx.send(env).is_err() {
                                break;
                            }
                        }
                        None => break,
                    }
                }
                incoming = bframes.rx.recv() => {
                    match incoming {
                        Some(Ok(env)) => {
                            // u64::MAX keeps the engine clock controlled solely by tick_at.
                            if let Err(e) = table.receive_bytes(neighbor, &env.packet, u64::MAX).await {
                                tracing::debug!(%neighbor, error = %e, "dropping invalid Babel datagram");
                            }
                        }
                        Some(Err(status)) => {
                            tracing::debug!(%neighbor, %status, "Babel stream closed by peer");
                            break;
                        }
                        None => break,
                    }
                }
            }
        }
        sub.close();
        drop(bframes.tx);
    });
    Ok(BabelLinkHandle {
        stop_tx: Some(stop_tx),
        task: Some(task),
    })
}
