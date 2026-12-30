//! 最小 IPv6 头解析与包校验（只读 40 字节固定头，不做扩展头/上层解析）。

use std::net::Ipv6Addr;

/// IPv6 固定头长度。
pub const IPV6_HEADER_LEN: usize = 40;
/// 单包上限（含头），与核心侧 `MAX_L3_PACKET_BYTES` 一致（PRD §4.1）。
pub const MAX_L3_PACKET_BYTES: usize = 2048;
pub const NEXT_HEADER_TCP: u8 = 6;
pub const NEXT_HEADER_UDP: u8 = 17;
pub const NEXT_HEADER_ICMPV6: u8 = 58;

/// IPv6 固定头里本 app 关心的字段。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6Header {
    pub payload_len: u16,
    pub next_header: u8,
    pub hop_limit: u8,
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
}

/// 包被丢弃的原因（app 侧计数，不反馈包内容）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropCause {
    TooShort,
    TooLarge,
    VersionNot6,
    LengthMismatch,
    ZeroHopLimit,
    SrcNotLocal,
    SrcOutsidePrefix,
    DstOutsidePrefix,
    DstNotLocal,
    DeniedPort,
    UnsupportedTransport,
    TruncatedTransport,
}

impl DropCause {
    pub fn as_str(&self) -> &'static str {
        match self {
            DropCause::TooShort => "malformed_too_short",
            DropCause::TooLarge => "too_large",
            DropCause::VersionNot6 => "malformed_version_not_6",
            DropCause::LengthMismatch => "malformed_length_mismatch",
            DropCause::ZeroHopLimit => "zero_hop_limit",
            DropCause::SrcNotLocal => "src_not_local",
            DropCause::SrcOutsidePrefix => "src_outside_prefix",
            DropCause::DstOutsidePrefix => "dst_outside_prefix",
            DropCause::DstNotLocal => "dst_not_local",
            DropCause::DeniedPort => "denied_port",
            DropCause::UnsupportedTransport => "unsupported_transport",
            DropCause::TruncatedTransport => "truncated_transport",
        }
    }
}

/// 全部丢弃原因（索引 = 对应计数器槽位）。
pub const ALL_DROP_CAUSES: [DropCause; 12] = [
    DropCause::TooShort,
    DropCause::TooLarge,
    DropCause::VersionNot6,
    DropCause::LengthMismatch,
    DropCause::ZeroHopLimit,
    DropCause::SrcNotLocal,
    DropCause::SrcOutsidePrefix,
    DropCause::DstOutsidePrefix,
    DropCause::DstNotLocal,
    DropCause::DeniedPort,
    DropCause::UnsupportedTransport,
    DropCause::TruncatedTransport,
];

/// 只解析固定头（校长度上下限与 version==6，不校 payload_len 与总长的关系）。
pub fn parse_ipv6_header(pkt: &[u8]) -> Result<Ipv6Header, DropCause> {
    if pkt.len() < IPV6_HEADER_LEN {
        return Err(DropCause::TooShort);
    }
    if pkt.len() > MAX_L3_PACKET_BYTES {
        return Err(DropCause::TooLarge);
    }
    if pkt[0] >> 4 != 6 {
        return Err(DropCause::VersionNot6);
    }
    let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]);
    let next_header = pkt[6];
    let hop_limit = pkt[7];
    let mut src = [0u8; 16];
    src.copy_from_slice(&pkt[8..24]);
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&pkt[24..40]);
    Ok(Ipv6Header {
        payload_len,
        next_header,
        hop_limit,
        src: Ipv6Addr::from(src),
        dst: Ipv6Addr::from(dst),
    })
}

/// 解析固定头并要求 `len == 40 + payload_len`（PRD §4.1）。
pub fn validate_full_packet(pkt: &[u8]) -> Result<Ipv6Header, DropCause> {
    let header = parse_ipv6_header(pkt)?;
    if pkt.len() != IPV6_HEADER_LEN + header.payload_len as usize {
        return Err(DropCause::LengthMismatch);
    }
    Ok(header)
}

/// 虚拟前缀（高 64 位）对应的 `::/64` 起始地址。
pub fn prefix_ipv6(prefix: u64) -> Ipv6Addr {
    Ipv6Addr::from((prefix as u128) << 64)
}

/// 虚拟前缀的 `x:x:x:x::/64` 文本形式（用于 `ip -6 route` 参数）。
pub fn prefix_cidr(prefix: u64) -> String {
    format!("{}/64", prefix_ipv6(prefix))
}

/// 解析 `NetInfo.prefix_hex`（16 个 hex 字符，高 64 位）。
pub fn parse_prefix_hex(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.len() != 16 {
        return Err(format!("prefix_hex must be 16 hex chars, got {s:?}"));
    }
    u64::from_str_radix(s, 16).map_err(|e| format!("prefix_hex is not hex: {e}"))
}

/// 地址是否属于该虚拟前缀（高 64 位相等）。
pub fn in_prefix(addr: Ipv6Addr, prefix: u64) -> bool {
    ((u128::from(addr) >> 64) as u64) == prefix
}

/// 本机出站包（TUN 读到的）校验：源必须等于本节点虚拟 IPv6，目的必须在虚拟前缀内。
pub fn verify_outbound(pkt: &[u8], my_ipv6: Ipv6Addr, prefix: u64) -> Result<Ipv6Header, DropCause> {
    let header = validate_full_packet(pkt)?;
    if header.src != my_ipv6 {
        return Err(DropCause::SrcNotLocal);
    }
    if !in_prefix(header.dst, prefix) {
        return Err(DropCause::DstOutsidePrefix);
    }
    if header.hop_limit == 0 {
        return Err(DropCause::ZeroHopLimit);
    }
    Ok(header)
}

/// 送达本机的入站包校验：目的必须是本节点虚拟 IPv6，源必须在虚拟前缀内。
pub fn verify_inbound(pkt: &[u8], my_ipv6: Ipv6Addr, prefix: u64) -> Result<Ipv6Header, DropCause> {
    let header = validate_full_packet(pkt)?;
    if header.dst != my_ipv6 {
        return Err(DropCause::DstNotLocal);
    }
    if !in_prefix(header.src, prefix) {
        return Err(DropCause::SrcOutsidePrefix);
    }
    Ok(header)
}
