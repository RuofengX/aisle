//! 纯逻辑单测：不依赖真实 `aisled`/TUN，可在任何环境 `cargo test`。

use std::net::{Ipv4Addr, Ipv6Addr};

use aisle_vpn::ipv6::{
    in_prefix, parse_ipv6_header, parse_prefix_hex, prefix_cidr, prefix_ipv6, validate_full_packet,
    verify_inbound, verify_outbound, DropCause, IPV6_HEADER_LEN, MAX_L3_PACKET_BYTES,
    NEXT_HEADER_ICMPV6, NEXT_HEADER_TCP, NEXT_HEADER_UDP,
};
use aisle_vpn::policy::{parse_port_list, AppPortPolicy};
use aisle_vpn::ready::{evaluate_ready, parse_mode, DnsStatus, Mode, TunStatus};
use aisle_vpn::socks5::{
    decide_connect, error_reply_code, greeting_reply, parse_connect_request, parse_greeting,
    parse_request_head, reply, select_method, ConnectDecision, SocksError, SocksTarget,
    ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6, METHOD_NO_ACCEPTABLE, METHOD_NO_AUTH,
    REP_ADDRESS_TYPE_NOT_SUPPORTED, REP_COMMAND_NOT_SUPPORTED, REP_GENERAL_FAILURE,
    REP_NOT_ALLOWED, REP_SUCCEEDED,
};

const PREFIX: u64 = 0xfd00_0000_0000_0042;

fn addr(prefix: u64, low: u64) -> Ipv6Addr {
    Ipv6Addr::from((u128::from(prefix) << 64) | u128::from(low))
}

/// 构造一个完整 IPv6 + TCP/UDP 最小包（固定头 40 字节 + 4 字节端口 + 额外 payload）。
fn build_packet(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    next_header: u8,
    dst_port: u16,
    extra: usize,
) -> Vec<u8> {
    let payload_len = 4 + extra;
    let mut pkt = vec![0u8; IPV6_HEADER_LEN + payload_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(payload_len as u16).to_be_bytes());
    pkt[6] = next_header;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[IPV6_HEADER_LEN..IPV6_HEADER_LEN + 2].copy_from_slice(&40000u16.to_be_bytes());
    pkt[IPV6_HEADER_LEN + 2..IPV6_HEADER_LEN + 4].copy_from_slice(&dst_port.to_be_bytes());
    pkt
}

// ---------------- IPv6 头校验 ----------------

#[test]
fn parses_valid_ipv6_header_and_rejects_bad_inputs() {
    let my = addr(PREFIX, 0x1);
    let peer = addr(PREFIX, 0x2);
    let pkt = build_packet(my, peer, NEXT_HEADER_TCP, 443, 0);
    let h = parse_ipv6_header(&pkt).expect("valid header");
    assert_eq!(h.src, my);
    assert_eq!(h.dst, peer);
    assert_eq!(h.next_header, NEXT_HEADER_TCP);
    assert_eq!(h.hop_limit, 64);
    assert_eq!(h.payload_len, 4);
    assert!(validate_full_packet(&pkt).is_ok());

    // 长度低于 40 字节。
    assert_eq!(parse_ipv6_header(&pkt[..39]), Err(DropCause::TooShort));
    // 超过单包上限。
    let mut huge = pkt.clone();
    huge.resize(MAX_L3_PACKET_BYTES + 1, 0);
    assert_eq!(parse_ipv6_header(&huge), Err(DropCause::TooLarge));
    // 版本不是 6。
    let mut v4 = pkt.clone();
    v4[0] = 0x45;
    assert_eq!(parse_ipv6_header(&v4), Err(DropCause::VersionNot6));
    // 长度与 payload_len 不符。
    let mut short = pkt.clone();
    short.pop();
    assert_eq!(validate_full_packet(&short), Err(DropCause::LengthMismatch));
}

#[test]
fn outbound_requires_local_source_and_prefix_destination() {
    let my = addr(PREFIX, 0x1);
    let peer = addr(PREFIX, 0x2);
    let foreign = addr(0xfd00_0000_0000_0099, 0x2);

    // 合法出站包。
    let ok = build_packet(my, peer, NEXT_HEADER_TCP, 443, 0);
    assert!(verify_outbound(&ok, my, PREFIX).is_ok());

    // 源不是本节点虚拟 IPv6 → 丢弃（本机应用不得冒用）。
    let spoofed = build_packet(peer, my, NEXT_HEADER_TCP, 443, 0);
    assert_eq!(verify_outbound(&spoofed, my, PREFIX), Err(DropCause::SrcNotLocal));

    // 目的不在虚拟前缀内 → 丢弃（默认拒绝，不发往公网）。
    let outside = build_packet(my, foreign, NEXT_HEADER_TCP, 443, 0);
    assert_eq!(
        verify_outbound(&outside, my, PREFIX),
        Err(DropCause::DstOutsidePrefix)
    );

    // hop_limit=0 → 丢弃。
    let mut zero_hop = build_packet(my, peer, NEXT_HEADER_TCP, 443, 0);
    zero_hop[7] = 0;
    assert_eq!(verify_outbound(&zero_hop, my, PREFIX), Err(DropCause::ZeroHopLimit));
}

#[test]
fn inbound_requires_local_destination_and_prefix_source() {
    let my = addr(PREFIX, 0x1);
    let peer = addr(PREFIX, 0x2);
    let foreign = addr(0xfd00_0000_0000_0099, 0x2);

    let ok = build_packet(peer, my, NEXT_HEADER_UDP, 5353, 0);
    assert!(verify_inbound(&ok, my, PREFIX).is_ok());

    // 目的不是本节点 → 不投递给本机 app。
    let other_dst = build_packet(peer, addr(PREFIX, 0x3), NEXT_HEADER_UDP, 5353, 0);
    assert_eq!(verify_inbound(&other_dst, my, PREFIX), Err(DropCause::DstNotLocal));

    // 源在虚拟前缀外 → 丢弃。
    let spoofed = build_packet(foreign, my, NEXT_HEADER_UDP, 5353, 0);
    assert_eq!(
        verify_inbound(&spoofed, my, PREFIX),
        Err(DropCause::SrcOutsidePrefix)
    );
}

#[test]
fn prefix_parsing_and_cidr_formatting() {
    assert_eq!(parse_prefix_hex("fd00000000000042").unwrap(), PREFIX);
    assert!(parse_prefix_hex("fd00").is_err());
    assert!(parse_prefix_hex("zzzzzzzzzzzzzzzz").is_err());
    assert_eq!(prefix_ipv6(PREFIX), Ipv6Addr::from(0xfd00_0000_0000_0042_0000_0000_0000_0000u128));
    assert_eq!(prefix_cidr(PREFIX), "fd00:0:0:42::/64");
    assert!(in_prefix(addr(PREFIX, 0xdead), PREFIX));
    assert!(!in_prefix(addr(0xfd00_0000_0000_0043, 0xdead), PREFIX));
}

// ---------------- 端口白名单 ----------------

#[test]
fn port_policy_is_disabled_until_env_declares_lists() {
    let disabled = AppPortPolicy::from_env(None, None, None);
    let pkt = build_packet(addr(PREFIX, 1), addr(PREFIX, 2), NEXT_HEADER_TCP, 9999, 0);
    let h = validate_full_packet(&pkt).unwrap();
    assert!(!disabled.enforced);
    assert!(disabled.check(&pkt, &h).is_ok(), "未声明时 app 侧不过滤");

    // 一旦声明（哪怕为空）= 默认拒绝。
    let deny_all = AppPortPolicy::from_env(Some(""), None, None);
    assert!(deny_all.enforced);
    assert_eq!(deny_all.check(&pkt, &h), Err(DropCause::DeniedPort));
}

#[test]
fn port_policy_enforces_tcp_udp_and_icmpv6() {
    let policy = AppPortPolicy::from_env(Some("22, 443, 443, 0, abc"), Some("53"), Some("true"));
    assert_eq!(policy.allowed_tcp, vec![22, 443]);
    assert_eq!(policy.allowed_udp, vec![53]);
    let src = addr(PREFIX, 1);
    let dst = addr(PREFIX, 2);

    let allowed = build_packet(src, dst, NEXT_HEADER_TCP, 443, 0);
    let h = validate_full_packet(&allowed).unwrap();
    assert!(policy.check(&allowed, &h).is_ok());

    let denied = build_packet(src, dst, NEXT_HEADER_TCP, 8080, 0);
    let h = validate_full_packet(&denied).unwrap();
    assert_eq!(policy.check(&denied, &h), Err(DropCause::DeniedPort));

    let udp_ok = build_packet(src, dst, NEXT_HEADER_UDP, 53, 0);
    let h = validate_full_packet(&udp_ok).unwrap();
    assert!(policy.check(&udp_ok, &h).is_ok());
    let udp_deny = build_packet(src, dst, NEXT_HEADER_UDP, 54, 0);
    let h = validate_full_packet(&udp_deny).unwrap();
    assert_eq!(policy.check(&udp_deny, &h), Err(DropCause::DeniedPort));

    let icmp = build_packet(src, dst, NEXT_HEADER_ICMPV6, 0, 4);
    let h = validate_full_packet(&icmp).unwrap();
    assert!(policy.check(&icmp, &h).is_ok());

    // 扩展头/未知上层协议一律丢弃。
    let ext = build_packet(src, dst, 0, 0, 4);
    let h = validate_full_packet(&ext).unwrap();
    assert_eq!(policy.check(&ext, &h), Err(DropCause::UnsupportedTransport));
    let frag = build_packet(src, dst, 44, 0, 4);
    let h = validate_full_packet(&frag).unwrap();
    assert_eq!(policy.check(&frag, &h), Err(DropCause::UnsupportedTransport));

    // ICMPv6 可关。
    let no_icmp = AppPortPolicy::from_env(Some("443"), None, Some("false"));
    let icmp_h = validate_full_packet(&icmp).unwrap();
    assert_eq!(no_icmp.check(&icmp, &icmp_h), Err(DropCause::DeniedPort));

    // 上层头被截断（payload_len=2 < 4 字节端口）→ 丢弃而不是越界。
    let mut truncated = build_packet(src, dst, NEXT_HEADER_TCP, 443, 0);
    truncated.truncate(IPV6_HEADER_LEN + 2);
    truncated[4..6].copy_from_slice(&2u16.to_be_bytes());
    let h = validate_full_packet(&truncated).unwrap();
    assert_eq!(policy.check(&truncated, &h), Err(DropCause::TruncatedTransport));

    assert_eq!(parse_port_list(Some("65535,1")), vec![65535, 1]);
    assert!(parse_port_list(None).is_empty());
}

// ---------------- SOCKS5 握手 ----------------

#[test]
fn socks5_greeting_selects_no_auth_or_rejects() {
    assert_eq!(parse_greeting(&[0x05, 0x01, 0x00]).unwrap(), vec![0x00]);
    assert_eq!(select_method(&[0x02, 0x00]), METHOD_NO_AUTH);
    assert_eq!(select_method(&[0x02]), METHOD_NO_ACCEPTABLE);
    assert_eq!(greeting_reply(METHOD_NO_AUTH), [0x05, 0x00]);
    assert_eq!(greeting_reply(METHOD_NO_ACCEPTABLE), [0x05, 0xff]);

    assert_eq!(parse_greeting(&[0x04, 0x01, 0x00]), Err(SocksError::NotSocks5));
    assert_eq!(parse_greeting(&[0x05, 0x00]), Err(SocksError::NoAcceptableMethod));
    assert_eq!(parse_greeting(&[0x05, 0x02, 0x00]), Err(SocksError::Truncated));
}

#[test]
fn socks5_connect_request_parses_ipv6_and_rejects_others() {
    let target = addr(PREFIX, 0x2);
    let mut req = vec![0x05, 0x01, 0x00, ATYP_IPV6];
    req.extend_from_slice(&target.octets());
    req.extend_from_slice(&443u16.to_be_bytes());
    let (parsed, port, used) = parse_connect_request(&req).unwrap();
    assert_eq!(parsed, SocksTarget::Ipv6(target));
    assert_eq!(port, 443);
    assert_eq!(used, req.len());

    // 端口 0 拒绝。
    let mut zero = req.clone();
    let port_off = zero.len() - 2;
    zero[port_off] = 0;
    zero[port_off + 1] = 0;
    assert_eq!(parse_connect_request(&zero), Err(SocksError::InvalidPort));

    // 非 CONNECT 命令（BIND）拒绝。
    let mut bind = req.clone();
    bind[1] = 0x02;
    assert_eq!(parse_request_head(&bind), Err(SocksError::UnsupportedCommand(0x02)));

    // RSV 非 0 拒绝。
    let mut bad_rsv = req.clone();
    bad_rsv[2] = 0x01;
    assert_eq!(parse_request_head(&bad_rsv), Err(SocksError::BadReserved));

    // 未知 ATYP 拒绝。
    let unknown = vec![0x05, 0x01, 0x00, 0x09];
    assert_eq!(
        parse_request_head(&unknown),
        Err(SocksError::UnsupportedAddressType(0x09))
    );

    // IPv4 与域名也能解析（用于映射拒绝码）。
    let v4 = vec![0x05, 0x01, 0x00, ATYP_IPV4, 10, 0, 0, 1, 0, 80];
    let (t, port, _) = parse_connect_request(&v4).unwrap();
    assert_eq!(t, SocksTarget::Ipv4(Ipv4Addr::new(10, 0, 0, 1)));
    assert_eq!(port, 80);
    let mut dom = vec![0x05, 0x01, 0x00, ATYP_DOMAIN, 11];
    dom.extend_from_slice(b"example.com");
    dom.extend_from_slice(&8443u16.to_be_bytes());
    let (t, port, _) = parse_connect_request(&dom).unwrap();
    assert_eq!(t, SocksTarget::Domain("example.com".into()));
    assert_eq!(port, 8443);

    // 回复编码固定 10 字节。
    assert_eq!(reply(REP_SUCCEEDED), [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);

    // 协议错误的回复码映射：BIND 命令→0x07，未知 ATYP→0x08，端口 0→0x01，版本错/截断→不回包。
    assert_eq!(
        error_reply_code(&SocksError::UnsupportedCommand(0x02)),
        Some(REP_COMMAND_NOT_SUPPORTED)
    );
    assert_eq!(
        error_reply_code(&SocksError::UnsupportedAddressType(0x09)),
        Some(REP_ADDRESS_TYPE_NOT_SUPPORTED)
    );
    assert_eq!(error_reply_code(&SocksError::InvalidPort), Some(REP_GENERAL_FAILURE));
    assert_eq!(error_reply_code(&SocksError::BadReserved), Some(REP_GENERAL_FAILURE));
    assert_eq!(error_reply_code(&SocksError::NotSocks5), None);
    assert_eq!(error_reply_code(&SocksError::Truncated), None);
}

#[test]
fn socks5_connect_decision_is_honest_about_missing_stream_api() {
    let in_prefix = SocksTarget::Ipv6(addr(PREFIX, 0x2));
    let out_prefix = SocksTarget::Ipv6(addr(0xfd00_0000_0000_0099, 0x2));

    // 核心无字节流接口：即使目标在前缀内也必须明确失败，不伪装成功。
    match decide_connect(&in_prefix, PREFIX, false) {
        ConnectDecision::Rejected { code, reason } => {
            assert_eq!(code, REP_GENERAL_FAILURE);
            assert!(reason.contains("proxy_mode_requires_stream_api"), "{reason}");
        }
        other => panic!("expected rejection, got {other:?}"),
    }
    // 若未来有流接口：前缀内目标接受。
    assert_eq!(
        decide_connect(&in_prefix, PREFIX, true),
        ConnectDecision::Accepted(addr(PREFIX, 0x2))
    );
    // 前缀外 IPv6 永远拒绝（0x02 not allowed）。
    assert_eq!(
        decide_connect(&out_prefix, PREFIX, true),
        ConnectDecision::Rejected {
            code: REP_NOT_ALLOWED,
            reason: "target_outside_virtual_prefix"
        }
    );
    // IPv4/域名拒绝（0x08 address type not supported）。
    let v4 = SocksTarget::Ipv4(Ipv4Addr::new(10, 0, 0, 1));
    assert_eq!(
        decide_connect(&v4, PREFIX, true),
        ConnectDecision::Rejected {
            code: REP_ADDRESS_TYPE_NOT_SUPPORTED,
            reason: "only_ipv6_virtual_prefix_targets_supported"
        }
    );
}

// ---------------- /_/ready 判定 ----------------

#[test]
fn vpn_mode_env_parsing_defaults_to_proxy() {
    assert_eq!(parse_mode(None), Ok(Mode::Proxy));
    assert_eq!(parse_mode(Some("")), Ok(Mode::Proxy));
    assert_eq!(parse_mode(Some("proxy")), Ok(Mode::Proxy));
    assert_eq!(parse_mode(Some(" TUN ")), Ok(Mode::Tun));
    assert!(parse_mode(Some("warp")).is_err());
}

#[test]
fn ready_verdict_fails_closed_with_explicit_reasons() {
    let configured = TunStatus::Configured {
        device: "aisle0".into(),
        prefix_route: None,
    };
    let dns_off = DnsStatus::Disabled;

    // tun 模式未获本机批准：即使隧道就绪也 503，原因为批准而不是设备。
    let v = evaluate_ready(Mode::Tun, Ok(()), &TunStatus::NotApproved, false, &dns_off);
    assert!(!v.ready);
    assert_eq!(v.status, 503);
    assert!(v.reason.contains("tun_mode_not_approved"), "{}", v.reason);

    // 隧道未建立：503 tunnel_not_ready。
    let v = evaluate_ready(
        Mode::Tun,
        Err("net_info_failed: PermissionDenied"),
        &configured,
        false,
        &dns_off,
    );
    assert_eq!(v.status, 503);
    assert!(v.body().starts_with("not ready: tunnel_not_ready:"), "{}", v.body());
    let v = evaluate_ready(
        Mode::Proxy,
        Err("tunnel_open_failed"),
        &TunStatus::Disabled,
        false,
        &dns_off,
    );
    assert_eq!(v.status, 503);
    assert!(v.reason.contains("tunnel_open_failed"));

    // tun 设备打开失败：503 带 err。
    let v = evaluate_ready(
        Mode::Tun,
        Ok(()),
        &TunStatus::OpenFailed("EPERM".into()),
        false,
        &dns_off,
    );
    assert_eq!(v.status, 503);
    assert!(v.body().contains("tun_device_open_denied: EPERM"), "{}", v.body());

    // tun 设备就绪 + 隧道就绪（DNS 未启用）→ 200。
    let v = evaluate_ready(Mode::Tun, Ok(()), &configured, false, &dns_off);
    assert!(v.ready);
    assert_eq!(v.status, 200);
    assert!(v.body().contains("tun_ready device=aisle0"), "{}", v.body());

    // tun 已批准但尚未尝试打开 → 503 device_not_ready（不假装就绪）。
    let v = evaluate_ready(Mode::Tun, Ok(()), &TunStatus::Disabled, false, &dns_off);
    assert_eq!(v.status, 503);
    assert!(v.reason.contains("tun_device"), "{}", v.reason);

    // proxy 模式：核心缺字节流接口 → 永远 503 并写明原因。
    let v = evaluate_ready(Mode::Proxy, Ok(()), &TunStatus::Disabled, false, &dns_off);
    assert_eq!(v.status, 503);
    assert!(v.reason.contains("proxy_mode_requires_stream_api"), "{}", v.reason);

    // proxy 模式 + 流接口可用（DNS 未启用）→ 200。
    let v = evaluate_ready(Mode::Proxy, Ok(()), &TunStatus::Disabled, true, &dns_off);
    assert!(v.ready);
    assert_eq!(v.status, 200);
}

#[test]
fn ready_verdict_accounts_for_magic_dns_bind_status() {
    let configured = TunStatus::Configured {
        device: "aisle0".into(),
        prefix_route: None,
    };
    // DNS 已监听：不影响 ready。
    let listening = DnsStatus::Listening("127.0.0.1:5353".into());
    let v = evaluate_ready(Mode::Tun, Ok(()), &configured, false, &listening);
    assert!(v.ready);

    // 用户显式启用 DNS 但绑定失败：即使 tun 设备与隧道都就绪也要 503，并写明 dns_bind_failed。
    let failed = DnsStatus::BindFailed("bind udp 127.0.0.1:5353 failed: Address in use".into());
    let v = evaluate_ready(Mode::Tun, Ok(()), &configured, false, &failed);
    assert!(!v.ready);
    assert_eq!(v.status, 503);
    assert!(v.reason.contains("dns_bind_failed"), "{}", v.reason);
    assert!(
        v.reason.contains("Address in use"),
        "error detail must be surfaced: {}",
        v.reason
    );

    // 设备/隧道原因优先于 DNS 原因（先报更早的阶段）。
    let v = evaluate_ready(Mode::Tun, Ok(()), &TunStatus::NotApproved, false, &failed);
    assert!(v.reason.contains("tun_mode_not_approved"), "{}", v.reason);
    let v = evaluate_ready(Mode::Tun, Err("x"), &configured, false, &failed);
    assert!(v.reason.contains("tunnel_not_ready"), "{}", v.reason);

    // DNS 未启用（Disabled）不阻塞 ready。
    let v = evaluate_ready(Mode::Tun, Ok(()), &configured, false, &DnsStatus::Disabled);
    assert!(v.ready);
}
