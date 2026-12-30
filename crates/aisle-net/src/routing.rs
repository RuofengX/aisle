//! Next-hop table abstraction, virtual IPv6 helpers and pure IPv6 forwarding.
//!
//! Route costs are supplied by the routing protocol (Babel, RFC 8966, next
//! slice) or by an administrator's fixed cost. This module contains no scoring
//! formula and no hysteresis parameters of its own.
//!
//! The route table answers one question: for a final target `EndpointId`, which
//! adjacent member should receive the next hop? Direct neighbours are ordinary
//! routes with an injected cost.

use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::sync::RwLock;

use iroh::EndpointId;

/// One forwarding decision for a final target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NextHop {
    /// Adjacent member to forward to. Equal to the target only for a direct route.
    pub neighbor: EndpointId,
    /// Metric cost supplied by Babel or by fixed administrative configuration.
    pub metric_cost: u64,
    /// Hop count reported by the routing protocol (1 for a direct neighbour).
    pub hop_count: u32,
    /// True when `neighbor` is the target itself, so a direct iroh connection
    /// carries the stream without a relay hop.
    pub direct: bool,
}

impl NextHop {
    /// A direct route to `target` with the given cost.
    pub fn direct(target: EndpointId, metric_cost: u64) -> Self {
        Self {
            neighbor: target,
            metric_cost,
            hop_count: 1,
            direct: true,
        }
    }

    /// A multi-hop route through `neighbor`, which is not the target.
    pub fn via(neighbor: EndpointId, metric_cost: u64, hop_count: u32) -> Self {
        Self {
            neighbor,
            metric_cost,
            hop_count: hop_count.max(2),
            direct: false,
        }
    }
}

/// Resolution result for a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteOutcome {
    /// This node is the target; deliver locally.
    Local,
    /// Forward to the neighbour described by [`NextHop`].
    Forward(NextHop),
    /// No route is currently known for the target.
    NoRoute,
}

/// Injected routing table (production Babel RIB or a static administrative table).
///
/// Implementations must be cheap and non-blocking: they are called on the relay
/// hot path. Unmembered neighbours must never appear here.
pub trait RouteResolver: Send + Sync + 'static {
    /// Resolve the next hop for `target`.
    fn resolve(&self, target: EndpointId) -> RouteOutcome;
}

/// Administrator-configured static route table and direct-neighbour table.
///
/// Used for tests and for explicit operator routes before the Babel engine is
/// attached. Fixed costs are administrative inputs, not a formula.
#[derive(Debug, Default)]
pub struct StaticRouteTable {
    local: RwLock<Option<EndpointId>>,
    routes: RwLock<HashMap<EndpointId, NextHop>>,
}

impl StaticRouteTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Declare this node's own endpoint id (optional; callers also pass it
    /// explicitly to `resolve_target`).
    pub fn set_local(&self, local: EndpointId) {
        *self.local.write().unwrap_or_else(|e| e.into_inner()) = Some(local);
    }

    /// Record a direct neighbour reachable with one iroh connection.
    pub fn add_direct(&self, neighbor: EndpointId, fixed_cost: u64) {
        self.routes
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(neighbor, NextHop::direct(neighbor, fixed_cost));
    }

    /// Record a multi-hop route to `target` through `next_hop_neighbor`.
    pub fn add_via_route(
        &self,
        target: EndpointId,
        next_hop_neighbor: EndpointId,
        fixed_cost: u64,
        hop_count: u32,
    ) {
        self.routes
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                target,
                NextHop::via(next_hop_neighbor, fixed_cost, hop_count),
            );
    }

    /// Remove a route (e.g. after Babel withdraws it or a member is revoked).
    pub fn remove(&self, target: EndpointId) -> Option<NextHop> {
        self.routes
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&target)
    }

    /// Remove every route whose next hop is `neighbor` (use on member revocation).
    pub fn remove_routes_via(&self, neighbor: EndpointId) {
        self.routes
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, hop| hop.neighbor != neighbor);
    }

    /// Snapshot of all known routes.
    pub fn routes(&self) -> HashMap<EndpointId, NextHop> {
        self.routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl RouteResolver for StaticRouteTable {
    fn resolve(&self, target: EndpointId) -> RouteOutcome {
        if self
            .local
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|local| local == target)
        {
            return RouteOutcome::Local;
        }
        match self
            .routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&target)
        {
            Some(hop) => RouteOutcome::Forward(*hop),
            None => RouteOutcome::NoRoute,
        }
    }
}

/// Routing decision after excluding the local node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectOrRouted {
    /// No route exists for the target.
    Unreachable,
    /// `target` itself is the neighbor: one direct iroh connection suffices.
    Direct,
    /// Forward through a next-hop member that is not the target.
    Routed(NextHop),
}

/// Resolve a target with the node's own id: local target or no route yields
/// `Unreachable`, a direct route yields `Direct`, otherwise `Routed`.
pub fn resolve_target(
    resolver: &dyn RouteResolver,
    local: EndpointId,
    target: EndpointId,
) -> DirectOrRouted {
    if target == local {
        return DirectOrRouted::Unreachable;
    }
    match resolver.resolve(target) {
        RouteOutcome::Local | RouteOutcome::NoRoute => DirectOrRouted::Unreachable,
        RouteOutcome::Forward(hop) if hop.direct || hop.neighbor == target => {
            DirectOrRouted::Direct
        }
        RouteOutcome::Forward(hop) => DirectOrRouted::Routed(hop),
    }
}

/// Default network prefix when neither configuration nor derivation applies
/// (matches PRD `fd00:xxxx::/64`).
pub const DEFAULT_VIRTUAL_PREFIX: u64 = 0xfd00_0000_0000_0001;

/// Virtual IPv6 address configuration for member overlay addresses.
///
/// Address = network prefix in the high 64 bits + low 64 bits derived from the
/// member EndpointId key bytes. Deterministic and dependency-free.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtualAddrConfig {
    /// Network prefix placed in the high 64 bits of every member address.
    pub prefix: u64,
}

impl VirtualAddrConfig {
    pub const fn new(prefix: u64) -> Self {
        Self { prefix }
    }

    /// Deterministic member address: prefix (high 64) | key hash (low 64).
    ///
    /// The low 64 bits are the first 8 bytes (big-endian) of the BLAKE3 digest
    /// of the raw Ed25519 public key bytes, per PRD "后 64 位哈希".
    pub fn virtual_ipv6(&self, node: EndpointId) -> Ipv6Addr {
        let hash = blake3::hash(node.as_bytes());
        let low = u64::from_be_bytes(hash.as_bytes()[..8].try_into().expect("8 bytes"));
        Ipv6Addr::from((u128::from(self.prefix) << 64) | u128::from(low))
    }

    /// Whether `addr` belongs to this network prefix.
    pub fn in_network(&self, addr: Ipv6Addr) -> bool {
        ((u128::from(addr) >> 64) as u64) == self.prefix
    }

    /// Reverse lookup: which of `members` owns `addr` as its virtual address?
    ///
    /// Member counts are small (tens), so a linear scan over the live member
    /// set is the source of truth: no separate directory can drift out of sync
    /// with `Membership`. Returns `None` when `addr` is outside this prefix or
    /// belongs to no supplied member.
    pub fn resolve_node(
        &self,
        addr: Ipv6Addr,
        members: impl IntoIterator<Item = EndpointId>,
    ) -> Option<EndpointId> {
        if !self.in_network(addr) {
            return None;
        }
        members.into_iter().find(|node| self.virtual_ipv6(*node) == addr)
    }
}

/// Which members may send packets with which inner source addresses.
///
/// Default is closed: a direct neighbour may only originate packets whose
/// source equals its own virtual IPv6 address.
#[derive(Debug, Default, Clone)]
pub struct SourcePolicy {
    proxied: HashMap<EndpointId, Vec<Ipv6Addr>>,
}

impl SourcePolicy {
    pub fn new() -> Self {
        Self::default()
    }

    /// Authorise `neighbor` to send packets with `source` as their inner source
    /// address in addition to its own virtual address.
    pub fn allow_proxy(&mut self, neighbor: EndpointId, source: Ipv6Addr) {
        self.proxied.entry(neighbor).or_default().push(source);
    }

    pub fn allows(&self, neighbor: EndpointId, source: Ipv6Addr) -> bool {
        self.proxied
            .get(&neighbor)
            .is_some_and(|list| list.contains(&source))
    }
}

/// Parsed minimum IPv6 header (40 bytes). No extension-header traversal and no
/// userspace TCP/IP stack: forwarding only needs source, destination and the
/// hop limit at byte offset 7.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Header {
    pub payload_len: u16,
    pub next_header: u8,
    pub hop_limit: u8,
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
}

impl Ipv6Header {
    pub const LEN: usize = 40;

    /// Parse the fixed 40-byte IPv6 header. Returns `None` for short buffers or
    /// a non-IPv6 version nibble.
    pub fn parse(packet: &[u8]) -> Option<Self> {
        if packet.len() < Self::LEN || packet[0] >> 4 != 6 {
            return None;
        }
        let payload_len = u16::from_be_bytes([packet[4], packet[5]]);
        let mut src = [0u8; 16];
        src.copy_from_slice(&packet[8..24]);
        let mut dst = [0u8; 16];
        dst.copy_from_slice(&packet[24..40]);
        Some(Self {
            payload_len,
            next_header: packet[6],
            hop_limit: packet[7],
            src: Ipv6Addr::from(src),
            dst: Ipv6Addr::from(dst),
        })
    }

    /// Decrement the hop limit in place in a raw packet buffer. Returns the new
    /// value, or `None` if the packet is too short or not IPv6.
    pub fn decrement_hop_limit(packet: &mut [u8]) -> Option<u8> {
        if packet.len() < Self::LEN || packet[0] >> 4 != 6 {
            return None;
        }
        packet[7] = packet[7].saturating_sub(1);
        Some(packet[7])
    }
}

/// Build a minimal IPv6 packet for tests and local senders.
pub fn build_ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, hop_limit: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; Ipv6Header::LEN + payload.len()];
    out[0] = 0x60;
    out[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    out[6] = 59; // no next header
    out[7] = hop_limit;
    out[8..24].copy_from_slice(&src.octets());
    out[24..40].copy_from_slice(&dst.octets());
    out[40..].copy_from_slice(payload);
    out
}

/// What the forwarding plane decided for one received packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacketAction {
    /// Source address is not authorised for the direct upstream neighbour.
    DropSpoofedSource {
        claimed_src: Ipv6Addr,
        upstream: EndpointId,
    },
    /// Malformed or non-IPv6 packet.
    DropMalformed,
    /// Destination matches this node's virtual address; deliver locally.
    DeliverLocal(Ipv6Header),
    /// Hop limit reached zero; drop and report time exceeded.
    TtlExpired { dst: Ipv6Addr },
    /// No route known for the destination.
    Unreachable { dst: Ipv6Addr },
    /// Destination port or upper-layer protocol is outside [`PortPolicy`].
    DeniedPort { cause: PortDeny },
    /// Forward the packet (decremented hop limit, unchanged dst) to a next hop.
    Forward {
        next_hop: EndpointId,
        header: Ipv6Header,
        packet: Vec<u8>,
    },
}

/// Destination port / upper-layer protocol policy for the L3 plane (PRD §4.3).
///
/// Default is deny: empty TCP/UDP allow-lists plus ICMPv6 allowed for basic
/// diagnostics. Only the *first* upper-layer header after the fixed 40-byte
/// IPv6 header is inspected; extension headers are never traversed and are
/// denied by default.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortPolicy {
    /// TCP destination ports allowed to pass (IPv6 next header 6).
    pub allowed_tcp_ports: Vec<u16>,
    /// UDP destination ports allowed to pass (IPv6 next header 17).
    pub allowed_udp_ports: Vec<u16>,
    /// Whether ICMPv6 (next header 58) is allowed through.
    pub allow_icmpv6: bool,
}

impl Default for PortPolicy {
    fn default() -> Self {
        Self {
            allowed_tcp_ports: Vec::new(),
            allowed_udp_ports: Vec::new(),
            allow_icmpv6: true,
        }
    }
}

impl PortPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn allow_tcp(mut self, port: u16) -> Self {
        self.allowed_tcp_ports.push(port);
        self
    }

    pub fn allow_udp(mut self, port: u16) -> Self {
        self.allowed_udp_ports.push(port);
        self
    }

    pub fn allow_icmpv6(mut self, allow: bool) -> Self {
        self.allow_icmpv6 = allow;
        self
    }
}

/// Why [`check_ipv6_ports`] rejected a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortDeny {
    /// Not a well-formed IPv6 packet (short buffer, bad version or
    /// `len != 40 + payload_len`).
    Malformed,
    /// Upper-layer protocol outside the policy (extension header, unknown
    /// next header, or ICMPv6 when disabled).
    DeniedProtocol {
        next_header: u8,
    },
    /// TCP/UDP destination port not in the allow-list.
    DeniedPort {
        protocol: u8,
        port: u16,
    },
}

/// IPv6 next-header value for TCP.
pub const NEXT_HEADER_TCP: u8 = 6;
/// IPv6 next-header value for UDP.
pub const NEXT_HEADER_UDP: u8 = 17;
/// IPv6 next-header value for ICMPv6.
pub const NEXT_HEADER_ICMPV6: u8 = 58;
/// IPv6 next-header value meaning "no upper-layer payload".
const NEXT_HEADER_NONE: u8 = 59;

/// Apply [`PortPolicy`] to one raw IPv6 packet.
///
/// Parses only the fixed 40-byte header plus the first upper-layer header:
/// TCP/UDP need `len >= 44` so the destination port (big-endian u16 at offset
/// 42) is present. Extension headers are not traversed: any next header other
/// than 6/17/58/59 is denied as `DeniedProtocol`. `Ok(())` means the packet
/// may pass.
pub fn check_ipv6_ports(packet: &[u8], policy: &PortPolicy) -> Result<(), PortDeny> {
    let Some(header) = Ipv6Header::parse(packet) else {
        return Err(PortDeny::Malformed);
    };
    if packet.len() != Ipv6Header::LEN + usize::from(header.payload_len) {
        return Err(PortDeny::Malformed);
    }
    match header.next_header {
        NEXT_HEADER_TCP => check_port(packet, policy, NEXT_HEADER_TCP, &policy.allowed_tcp_ports),
        NEXT_HEADER_UDP => check_port(packet, policy, NEXT_HEADER_UDP, &policy.allowed_udp_ports),
        NEXT_HEADER_ICMPV6 => {
            if policy.allow_icmpv6 {
                Ok(())
            } else {
                Err(PortDeny::DeniedProtocol {
                    next_header: NEXT_HEADER_ICMPV6,
                })
            }
        }
        NEXT_HEADER_NONE => Ok(()),
        other => Err(PortDeny::DeniedProtocol { next_header: other }),
    }
}

fn check_port(
    packet: &[u8],
    _policy: &PortPolicy,
    protocol: u8,
    allowed: &[u16],
) -> Result<(), PortDeny> {
    // Need the 2-byte source port and the 2-byte destination port after the
    // fixed header; a truncated transport header is malformed, not "denied".
    let Some(port_bytes) = packet
        .get(Ipv6Header::LEN + 2..Ipv6Header::LEN + 4)
        .filter(|_| packet.len() >= Ipv6Header::LEN + 4)
    else {
        return Err(PortDeny::Malformed);
    };
    let port = u16::from_be_bytes([port_bytes[0], port_bytes[1]]);
    if allowed.contains(&port) {
        Ok(())
    } else {
        Err(PortDeny::DeniedPort { protocol, port })
    }
}

/// Pure hop-by-hop forwarding decision for an IPv6 packet received from
/// `direct_neighbor` (a member admitted on the iroh link).
///
/// Checks, in order: well-formed IPv6 header; source address is the neighbour's
/// own virtual address (or explicitly proxied); local delivery when dst matches
/// this node; hop limit expiry; route lookup. The destination address is never
/// rewritten. `destination_node` is the member mapped from `dst` by the caller.
pub fn forward_ipv6_to(
    packet: &[u8],
    direct_neighbor: EndpointId,
    local: EndpointId,
    destination_node: Option<EndpointId>,
    vaddr: VirtualAddrConfig,
    source_policy: &SourcePolicy,
    resolver: &dyn RouteResolver,
) -> PacketAction {
    forward_ipv6_inner(
        packet,
        direct_neighbor,
        local,
        destination_node,
        vaddr,
        source_policy,
        resolver,
        None,
    )
}

/// Same as [`forward_ipv6_to`] but also applies `port_policy` at the
/// delivery point (`DeliverLocal`), which is the destination-side half of PRD
/// §4.3's two checks. Transit hops deliberately do *not* filter by port: only
/// source authenticity and hop limit are enforced there, so a mid-path member
/// cannot silently drop traffic it merely forwards.
///
/// The origin node performs the sending-side check with [`check_ipv6_ports`]
/// directly before handing its own app's packet to the plane.
pub fn forward_ipv6_with_policy(
    packet: &[u8],
    direct_neighbor: EndpointId,
    local: EndpointId,
    destination_node: Option<EndpointId>,
    vaddr: VirtualAddrConfig,
    source_policy: &SourcePolicy,
    resolver: &dyn RouteResolver,
    port_policy: &PortPolicy,
) -> PacketAction {
    forward_ipv6_inner(
        packet,
        direct_neighbor,
        local,
        destination_node,
        vaddr,
        source_policy,
        resolver,
        Some(port_policy),
    )
}

#[allow(clippy::too_many_arguments)]
fn forward_ipv6_inner(
    packet: &[u8],
    direct_neighbor: EndpointId,
    local: EndpointId,
    destination_node: Option<EndpointId>,
    vaddr: VirtualAddrConfig,
    source_policy: &SourcePolicy,
    resolver: &dyn RouteResolver,
    port_policy: Option<&PortPolicy>,
) -> PacketAction {
    let Some(header) = Ipv6Header::parse(packet) else {
        return PacketAction::DropMalformed;
    };
    if header.src != vaddr.virtual_ipv6(direct_neighbor)
        && !source_policy.allows(direct_neighbor, header.src)
    {
        return PacketAction::DropSpoofedSource {
            claimed_src: header.src,
            upstream: direct_neighbor,
        };
    }
    if header.dst == vaddr.virtual_ipv6(local) {
        if let Some(policy) = port_policy {
            if let Err(cause) = check_ipv6_ports(packet, policy) {
                return PacketAction::DeniedPort { cause };
            }
        }
        return PacketAction::DeliverLocal(header);
    }
    if header.hop_limit <= 1 {
        return PacketAction::TtlExpired { dst: header.dst };
    }
    let Some(destination_node) = destination_node else {
        return PacketAction::Unreachable { dst: header.dst };
    };
    let next_hop = match resolve_target(resolver, local, destination_node) {
        DirectOrRouted::Unreachable => return PacketAction::Unreachable { dst: header.dst },
        DirectOrRouted::Direct => destination_node,
        DirectOrRouted::Routed(hop) => hop.neighbor,
    };
    let mut out = packet.to_vec();
    let Some(new_limit) = Ipv6Header::decrement_hop_limit(&mut out) else {
        return PacketAction::DropMalformed;
    };
    let mut forwarded = header;
    forwarded.hop_limit = new_limit;
    PacketAction::Forward {
        next_hop,
        header: forwarded,
        packet: out,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::SecretKey;

    const PREFIX: u64 = 0xfd00_0000_0000_0001;

    fn id() -> EndpointId {
        SecretKey::generate().public()
    }

    fn cfg() -> VirtualAddrConfig {
        VirtualAddrConfig::new(PREFIX)
    }

    /// Build an IPv6 packet with an explicit next-header value and payload.
    fn packet_with_next_header(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        hop_limit: u8,
        next_header: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut out = build_ipv6_packet(src, dst, hop_limit, payload);
        out[6] = next_header;
        out
    }

    /// TCP/UDP payload prefix: source port (ignored) then destination port.
    fn ports(src_port: u16, dst_port: u16) -> [u8; 4] {
        let mut out = [0u8; 4];
        out[..2].copy_from_slice(&src_port.to_be_bytes());
        out[2..].copy_from_slice(&dst_port.to_be_bytes());
        out
    }

    #[test]
    fn resolve_node_maps_virtual_ipv6_back_to_member() {
        let c = cfg();
        let a = id();
        let b = id();
        let members = [a, b];
        assert_eq!(c.resolve_node(c.virtual_ipv6(a), members), Some(a));
        assert_eq!(c.resolve_node(c.virtual_ipv6(b), members), Some(b));
        // Unknown member inside the prefix resolves to nobody.
        let stranger = id();
        assert_eq!(c.resolve_node(c.virtual_ipv6(stranger), members), None);
        // An address from another network prefix never resolves, even if it
        // collides in the low 64 bits.
        let foreign = Ipv6Addr::from(
            (u128::from(0xfdff_0000_0000_0000u64) << 64)
                | (u128::from(c.virtual_ipv6(a)) & u128::from(u64::MAX)),
        );
        assert_eq!(c.resolve_node(foreign, members), None);
    }

    #[test]
    fn check_ipv6_ports_allows_whitelisted_tcp_and_udp_ports() {
        let c = cfg();
        let src = c.virtual_ipv6(id());
        let dst = c.virtual_ipv6(id());
        let policy = PortPolicy::new().allow_tcp(443).allow_udp(53);

        let tcp_ok = packet_with_next_header(
            src,
            dst,
            8,
            NEXT_HEADER_TCP,
            &ports(40000, 443),
        );
        assert_eq!(check_ipv6_ports(&tcp_ok, &policy), Ok(()));

        let udp_ok = packet_with_next_header(
            src,
            dst,
            8,
            NEXT_HEADER_UDP,
            &ports(40000, 53),
        );
        assert_eq!(check_ipv6_ports(&udp_ok, &policy), Ok(()));
    }

    #[test]
    fn check_ipv6_ports_denies_non_whitelisted_ports_and_protocols() {
        let c = cfg();
        let src = c.virtual_ipv6(id());
        let dst = c.virtual_ipv6(id());
        let policy = PortPolicy::new().allow_tcp(443).allow_udp(53);

        let tcp_denied = packet_with_next_header(
            src,
            dst,
            8,
            NEXT_HEADER_TCP,
            &ports(40000, 22),
        );
        assert_eq!(
            check_ipv6_ports(&tcp_denied, &policy),
            Err(PortDeny::DeniedPort {
                protocol: NEXT_HEADER_TCP,
                port: 22,
            })
        );

        let udp_denied = packet_with_next_header(
            src,
            dst,
            8,
            NEXT_HEADER_UDP,
            &ports(40000, 123),
        );
        assert_eq!(
            check_ipv6_ports(&udp_denied, &policy),
            Err(PortDeny::DeniedPort {
                protocol: NEXT_HEADER_UDP,
                port: 123,
            })
        );

        // Extension header (Hop-by-Hop = 0) is denied, never traversed.
        let ext = packet_with_next_header(src, dst, 8, 0, &[6, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(
            check_ipv6_ports(&ext, &policy),
            Err(PortDeny::DeniedProtocol { next_header: 0 })
        );

        // Default policy denies every TCP/UDP port but allows ICMPv6.
        let default_policy = PortPolicy::new();
        let icmp = packet_with_next_header(src, dst, 8, NEXT_HEADER_ICMPV6, &[128, 0, 0, 0]);
        assert_eq!(check_ipv6_ports(&icmp, &default_policy), Ok(()));
        let tcp = packet_with_next_header(src, dst, 8, NEXT_HEADER_TCP, &ports(1, 443));
        assert_eq!(
            check_ipv6_ports(&tcp, &default_policy),
            Err(PortDeny::DeniedPort {
                protocol: NEXT_HEADER_TCP,
                port: 443,
            })
        );

        // ICMPv6 can be switched off explicitly.
        let no_icmp = PortPolicy::new().allow_icmpv6(false);
        assert_eq!(
            check_ipv6_ports(&icmp, &no_icmp),
            Err(PortDeny::DeniedProtocol {
                next_header: NEXT_HEADER_ICMPV6,
            })
        );
    }

    #[test]
    fn check_ipv6_ports_rejects_malformed_and_truncated_packets() {
        let c = cfg();
        let src = c.virtual_ipv6(id());
        let dst = c.virtual_ipv6(id());
        let policy = PortPolicy::new().allow_tcp(443);

        // Not IPv6 / too short.
        assert_eq!(check_ipv6_ports(&[0u8; 10], &policy), Err(PortDeny::Malformed));
        // Header claims more payload than the buffer holds.
        let mut short = build_ipv6_packet(src, dst, 8, &ports(1, 443));
        short.truncate(43);
        assert_eq!(check_ipv6_ports(&short, &policy), Err(PortDeny::Malformed));
        // TCP with no room for the destination port.
        let no_ports = build_ipv6_packet(src, dst, 8, b"abc");
        let mut no_ports = no_ports;
        no_ports[6] = NEXT_HEADER_TCP;
        assert_eq!(
            check_ipv6_ports(&no_ports, &policy),
            Err(PortDeny::Malformed)
        );
        // Version nibble is not 6.
        let mut not_v6 = build_ipv6_packet(src, dst, 8, &ports(1, 443));
        not_v6[0] = 0x40;
        assert_eq!(
            check_ipv6_ports(&not_v6, &policy),
            Err(PortDeny::Malformed)
        );
    }

    #[test]
    fn forward_with_policy_filters_at_delivery_only_and_can_return_denied_port() {
        let a = id();
        let b = id();
        let c = cfg();
        let table = StaticRouteTable::new();
        table.add_direct(a, 1);
        let policy = SourcePolicy::new();
        let port_policy = PortPolicy::new().allow_tcp(443);
        let dst_b = c.virtual_ipv6(b);

        let allowed = packet_with_next_header(
            c.virtual_ipv6(a),
            dst_b,
            8,
            NEXT_HEADER_TCP,
            &ports(40000, 443),
        );
        assert!(matches!(
            forward_ipv6_with_policy(&allowed, a, b, Some(b), c, &policy, &table, &port_policy),
            PacketAction::DeliverLocal(_)
        ));

        let denied = packet_with_next_header(
            c.virtual_ipv6(a),
            dst_b,
            8,
            NEXT_HEADER_TCP,
            &ports(40000, 22),
        );
        assert_eq!(
            forward_ipv6_with_policy(&denied, a, b, Some(b), c, &policy, &table, &port_policy),
            PacketAction::DeniedPort {
                cause: PortDeny::DeniedPort {
                    protocol: NEXT_HEADER_TCP,
                    port: 22,
                }
            }
        );

        // At a transit hop the same port policy never rejects: only TTL and
        // source checks apply.
        let dst_c = c.virtual_ipv6(id());
        let transit = packet_with_next_header(
            c.virtual_ipv6(a),
            dst_c,
            4,
            NEXT_HEADER_TCP,
            &ports(40000, 22),
        );
        let table_transit = StaticRouteTable::new();
        table_transit.add_direct(a, 1);
        assert!(matches!(
            forward_ipv6_with_policy(
                &transit,
                a,
                b,
                Some(a),
                c,
                &policy,
                &table_transit,
                &port_policy
            ),
            PacketAction::Forward { .. }
        ));

        // TTL and spoofing still apply before the port check on delivery.
        let expired = packet_with_next_header(
            c.virtual_ipv6(a),
            dst_c,
            1,
            NEXT_HEADER_TCP,
            &ports(40000, 443),
        );
        assert!(matches!(
            forward_ipv6_with_policy(
                &expired,
                a,
                b,
                Some(a),
                c,
                &policy,
                &table_transit,
                &port_policy
            ),
            PacketAction::TtlExpired { .. }
        ));
        let spoofed = packet_with_next_header(
            c.virtual_ipv6(b),
            dst_b,
            8,
            NEXT_HEADER_TCP,
            &ports(40000, 22),
        );
        assert!(matches!(
            forward_ipv6_with_policy(&spoofed, a, b, Some(b), c, &policy, &table, &port_policy),
            PacketAction::DropSpoofedSource { .. }
        ));
    }
}
