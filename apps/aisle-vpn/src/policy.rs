//! app 侧端口白名单（纵深防御；权威策略在核心 `x-aisle.net` + 节点 `config.json`）。
//!
//! 环境变量未设置时不在 app 侧过滤（`enforced = false`），避免与核心策略重复或冲突；
//! `VPN_ALLOWED_TCP_PORTS` / `VPN_ALLOWED_UDP_PORTS` 一旦出现（哪怕为空）则启用本侧过滤：
//! 空白名单即全拒（默认拒绝）。

use crate::ipv6::{
    DropCause, Ipv6Header, IPV6_HEADER_LEN, NEXT_HEADER_ICMPV6, NEXT_HEADER_TCP, NEXT_HEADER_UDP,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppPortPolicy {
    pub enforced: bool,
    pub allowed_tcp: Vec<u16>,
    pub allowed_udp: Vec<u16>,
    pub allow_icmpv6: bool,
}

impl Default for AppPortPolicy {
    fn default() -> Self {
        Self {
            enforced: false,
            allowed_tcp: Vec::new(),
            allowed_udp: Vec::new(),
            allow_icmpv6: true,
        }
    }
}

impl AppPortPolicy {
    /// 从环境变量构造：`tcp`/`udp` 为 `None` 表示未声明（不启用本侧过滤）。
    pub fn from_env(tcp: Option<&str>, udp: Option<&str>, icmpv6: Option<&str>) -> Self {
        let enforced = tcp.is_some() || udp.is_some();
        let allowed_tcp = parse_port_list(tcp);
        let allowed_udp = parse_port_list(udp);
        let allow_icmpv6 = !matches!(
            icmpv6.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
            Some("false") | Some("0") | Some("no") | Some("off")
        );
        Self {
            enforced,
            allowed_tcp,
            allowed_udp,
            allow_icmpv6,
        }
    }

    /// 对已解析头的包做上层协议/目的端口判定（不遍历扩展头，扩展头包一律丢弃）。
    pub fn check(&self, pkt: &[u8], header: &Ipv6Header) -> Result<(), DropCause> {
        if !self.enforced {
            return Ok(());
        }
        match header.next_header {
            NEXT_HEADER_TCP => {
                let port = transport_dst_port(pkt, header)?;
                if self.allowed_tcp.contains(&port) {
                    Ok(())
                } else {
                    Err(DropCause::DeniedPort)
                }
            }
            NEXT_HEADER_UDP => {
                let port = transport_dst_port(pkt, header)?;
                if self.allowed_udp.contains(&port) {
                    Ok(())
                } else {
                    Err(DropCause::DeniedPort)
                }
            }
            NEXT_HEADER_ICMPV6 => {
                if self.allow_icmpv6 {
                    Ok(())
                } else {
                    Err(DropCause::DeniedPort)
                }
            }
            _ => Err(DropCause::UnsupportedTransport),
        }
    }
}

/// 解析逗号分隔的端口列表（非法项与端口 0 忽略，去重）。
pub fn parse_port_list(raw: Option<&str>) -> Vec<u16> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for part in raw.split(',') {
        let Ok(port) = part.trim().parse::<u16>() else {
            continue;
        };
        if port == 0 {
            continue;
        }
        if !out.contains(&port) {
            out.push(port);
        }
    }
    out
}

/// 读取上层头里的目的端口（仅 TCP/UDP 的固定 4 字节：源端口 2 字节 + 目的端口 2 字节）。
pub fn transport_dst_port(pkt: &[u8], header: &Ipv6Header) -> Result<u16, DropCause> {
    if pkt.len() != IPV6_HEADER_LEN + header.payload_len as usize {
        return Err(DropCause::LengthMismatch);
    }
    if pkt.len() < IPV6_HEADER_LEN + 4 {
        return Err(DropCause::TruncatedTransport);
    }
    Ok(u16::from_be_bytes([
        pkt[IPV6_HEADER_LEN + 2],
        pkt[IPV6_HEADER_LEN + 3],
    ]))
}
