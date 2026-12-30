//! 最小 SOCKS5（RFC 1928）握手解析：仅 `CONNECT`，支持 IPv6（ATYP=4）目标。
//!
//! 目标在虚拟前缀内的 IPv6 请求由 [`decide_connect`] 返回 `Accepted(addr)`，
//! 调用方（`main.rs`）再经核心的 `NetService.OpenStream` 打开字节流并双向透传。
//! 前缀外 IPv6 / IPv4 / 域名 与协议错误按 RFC 1928 §6 回明确错误码。

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::ipv6::in_prefix;

pub const SOCKS5_VERSION: u8 = 0x05;
pub const METHOD_NO_AUTH: u8 = 0x00;
pub const METHOD_NO_ACCEPTABLE: u8 = 0xff;
pub const CMD_CONNECT: u8 = 0x01;
pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

pub const REP_SUCCEEDED: u8 = 0x00;
pub const REP_GENERAL_FAILURE: u8 = 0x01;
pub const REP_NOT_ALLOWED: u8 = 0x02;
pub const REP_COMMAND_NOT_SUPPORTED: u8 = 0x07;
pub const REP_ADDRESS_TYPE_NOT_SUPPORTED: u8 = 0x08;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocksError {
    NotSocks5,
    NoAcceptableMethod,
    UnsupportedCommand(u8),
    UnsupportedAddressType(u8),
    BadReserved,
    Truncated,
    InvalidPort,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocksTarget {
    Ipv6(Ipv6Addr),
    Ipv4(Ipv4Addr),
    Domain(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHead {
    pub command: u8,
    pub atyp: u8,
}

/// 解析方法协商（`VER NMETHODS METHODS...`），返回方法列表。
pub fn parse_greeting(buf: &[u8]) -> Result<Vec<u8>, SocksError> {
    if buf.len() < 2 || buf[0] != SOCKS5_VERSION {
        return Err(SocksError::NotSocks5);
    }
    let n = buf[1] as usize;
    if n == 0 {
        return Err(SocksError::NoAcceptableMethod);
    }
    if buf.len() < 2 + n {
        return Err(SocksError::Truncated);
    }
    Ok(buf[2..2 + n].to_vec())
}

/// 只接受无需认证（0x00），其余返回 0xFF。
pub fn select_method(methods: &[u8]) -> u8 {
    if methods.contains(&METHOD_NO_AUTH) {
        METHOD_NO_AUTH
    } else {
        METHOD_NO_ACCEPTABLE
    }
}

pub fn greeting_reply(method: u8) -> [u8; 2] {
    [SOCKS5_VERSION, method]
}

/// 解析请求头 4 字节（`VER CMD RSV ATYP`）。
pub fn parse_request_head(buf: &[u8]) -> Result<RequestHead, SocksError> {
    if buf.len() < 4 {
        return Err(SocksError::Truncated);
    }
    if buf[0] != SOCKS5_VERSION {
        return Err(SocksError::NotSocks5);
    }
    if buf[2] != 0x00 {
        return Err(SocksError::BadReserved);
    }
    let command = buf[1];
    let atyp = buf[3];
    if command != CMD_CONNECT {
        return Err(SocksError::UnsupportedCommand(command));
    }
    match atyp {
        ATYP_IPV4 | ATYP_DOMAIN | ATYP_IPV6 => Ok(RequestHead { command, atyp }),
        other => Err(SocksError::UnsupportedAddressType(other)),
    }
}

/// 按 ATYP 解析地址部分（不含端口）。
pub fn parse_target(atyp: u8, addr: &[u8]) -> Result<SocksTarget, SocksError> {
    match atyp {
        ATYP_IPV4 => {
            if addr.len() != 4 {
                return Err(SocksError::Truncated);
            }
            Ok(SocksTarget::Ipv4(Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3])))
        }
        ATYP_IPV6 => {
            if addr.len() != 16 {
                return Err(SocksError::Truncated);
            }
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(addr);
            Ok(SocksTarget::Ipv6(Ipv6Addr::from(bytes)))
        }
        ATYP_DOMAIN => {
            if addr.is_empty() {
                return Err(SocksError::Truncated);
            }
            Ok(SocksTarget::Domain(String::from_utf8_lossy(addr).to_string()))
        }
        other => Err(SocksError::UnsupportedAddressType(other)),
    }
}

/// 解析完整的 `CONNECT` 请求（`buf` 从 VER 开始），返回目标、端口与已消耗字节数。
pub fn parse_connect_request(buf: &[u8]) -> Result<(SocksTarget, u16, usize), SocksError> {
    let head = parse_request_head(buf)?;
    let (addr_len, addr_off) = match head.atyp {
        ATYP_IPV4 => (4usize, 4usize),
        ATYP_IPV6 => (16usize, 4usize),
        ATYP_DOMAIN => {
            if buf.len() < 5 {
                return Err(SocksError::Truncated);
            }
            (buf[4] as usize, 5usize)
        }
        other => return Err(SocksError::UnsupportedAddressType(other)),
    };
    let used = addr_off + addr_len + 2;
    if buf.len() < used {
        return Err(SocksError::Truncated);
    }
    let target = parse_target(head.atyp, &buf[addr_off..addr_off + addr_len])?;
    let port = u16::from_be_bytes([buf[addr_off + addr_len], buf[addr_off + addr_len + 1]]);
    if port == 0 {
        return Err(SocksError::InvalidPort);
    }
    Ok((target, port, used))
}

/// 把协议解析错误映射为标准 SOCKS5 回复码（RFC 1928 §6）。
pub fn error_reply_code(err: &SocksError) -> Option<u8> {
    match err {
        SocksError::UnsupportedCommand(_) => Some(REP_COMMAND_NOT_SUPPORTED),
        SocksError::UnsupportedAddressType(_) => Some(REP_ADDRESS_TYPE_NOT_SUPPORTED),
        SocksError::InvalidPort | SocksError::BadReserved => Some(REP_GENERAL_FAILURE),
        // 版本不对/截断：协议层已坏，直接断连不回包。
        SocksError::NotSocks5 | SocksError::NoAcceptableMethod | SocksError::Truncated => None,
    }
}

/// 标准 SOCKS5 回复（绑定地址填全 0 的 IPv4，长度固定 10 字节）。
pub fn reply(code: u8) -> [u8; 10] {
    [SOCKS5_VERSION, code, 0x00, ATYP_IPV4, 0, 0, 0, 0, 0, 0]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectDecision {
    Accepted(Ipv6Addr),
    Rejected { code: u8, reason: &'static str },
}

/// `CONNECT` 判定：
/// - 前缀内的 IPv6 目标且核心提供字节流接口 → `Accepted`（由调用方真正建立连接后才回 0x00）；
/// - 前缀内的 IPv6 目标但核心无流接口 → `0x01`（绝不伪装成功）；
/// - 前缀外 IPv6 → `0x02`；IPv4/域名 → `0x08`。
///
/// 现阶段核心已有 `NetService.OpenStream`，调用方传 `stream_available = true`。
pub fn decide_connect(target: &SocksTarget, prefix: u64, stream_available: bool) -> ConnectDecision {
    match target {
        SocksTarget::Ipv6(addr) if in_prefix(*addr, prefix) => {
            if stream_available {
                ConnectDecision::Accepted(*addr)
            } else {
                ConnectDecision::Rejected {
                    code: REP_GENERAL_FAILURE,
                    reason: "proxy_mode_requires_stream_api: core NetService exposes no OpenStream",
                }
            }
        }
        SocksTarget::Ipv6(_) => ConnectDecision::Rejected {
            code: REP_NOT_ALLOWED,
            reason: "target_outside_virtual_prefix",
        },
        SocksTarget::Ipv4(_) | SocksTarget::Domain(_) => ConnectDecision::Rejected {
            code: REP_ADDRESS_TYPE_NOT_SUPPORTED,
            reason: "only_ipv6_virtual_prefix_targets_supported",
        },
    }
}
