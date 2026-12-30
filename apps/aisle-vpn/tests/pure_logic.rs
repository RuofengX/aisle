//! 纯逻辑单测：不依赖真实 `aisled`/TUN，可在任何环境 `cargo test`。

use std::net::{Ipv6Addr, SocketAddr};

use aisle_vpn::ipv6::{
    in_prefix, parse_ipv6_header, parse_prefix_hex, prefix_cidr, prefix_ipv6, validate_full_packet,
    verify_inbound, verify_outbound, DropCause, IPV6_HEADER_LEN, MAX_L3_PACKET_BYTES,
    NEXT_HEADER_ICMPV6, NEXT_HEADER_TCP, NEXT_HEADER_UDP,
};
use aisle_vpn::policy::{parse_port_list, AppPortPolicy};
use aisle_vpn::ready::{evaluate_ready, DnsStatus, TunStatus};
use aisle_vpn::system_dns::{
    classify_failure, parse_ip_link_ifindex, parse_mode, plan_apply, plan_revert,
    resolved_sees_same_link, server_argument, SystemDnsMode, SystemDnsStatus,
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

// ---------------- /_/ready 判定 ----------------

#[test]
fn ready_verdict_fails_closed_with_explicit_reasons() {
    let configured = TunStatus::Configured {
        device: "aisle0".into(),
        prefix_route: None,
    };
    let dns_off = DnsStatus::Disabled;
    let sys_off = SystemDnsStatus::Disabled;

    // 未获本机批准：即使隧道就绪也 503，原因为批准而不是设备。
    let v = evaluate_ready(Ok(()), &TunStatus::NotApproved, &dns_off, &sys_off);
    assert!(!v.ready);
    assert_eq!(v.status, 503);
    assert!(v.reason.contains("tun_mode_not_approved"), "{}", v.reason);

    // 隧道未建立：503 tunnel_not_ready。
    let v = evaluate_ready(Err("net_info_failed: PermissionDenied"), &configured, &dns_off, &sys_off);
    assert_eq!(v.status, 503);
    assert!(v.body().starts_with("not ready: tunnel_not_ready:"), "{}", v.body());
    assert!(v.reason.contains("net_info_failed"), "{}", v.reason);

    // 设备打开失败：503 带 err。
    let v = evaluate_ready(Ok(()), &TunStatus::OpenFailed("EPERM".into()), &dns_off, &sys_off);
    assert_eq!(v.status, 503);
    assert!(v.body().contains("tun_device_open_denied: EPERM"), "{}", v.body());

    // 设备就绪 + 隧道就绪（DNS 未启用）→ 200。
    let v = evaluate_ready(Ok(()), &configured, &dns_off, &sys_off);
    assert!(v.ready);
    assert_eq!(v.status, 200);
    assert!(v.body().contains("tun_ready device=aisle0"), "{}", v.body());

    // 已批准但尚未尝试打开设备 → 503 device_not_ready（不假装就绪）。
    let v = evaluate_ready(Ok(()), &TunStatus::Disabled, &dns_off, &sys_off);
    assert_eq!(v.status, 503);
    assert!(v.reason.contains("tun_device_not_ready"), "{}", v.reason);
}

#[test]
fn ready_verdict_accounts_for_magic_dns_bind_status() {
    let configured = TunStatus::Configured {
        device: "aisle0".into(),
        prefix_route: None,
    };
    let dns_off = SystemDnsStatus::Disabled;
    // DNS 已监听：不影响 ready。
    let listening = DnsStatus::Listening("127.0.0.1:5353".into());
    let v = evaluate_ready(Ok(()), &configured, &listening, &dns_off);
    assert!(v.ready);

    // 用户显式启用 DNS 但绑定失败：即使 tun 设备与隧道都就绪也要 503，并写明 dns_bind_failed。
    let failed = DnsStatus::BindFailed("bind udp 127.0.0.1:5353 failed: Address in use".into());
    let v = evaluate_ready(Ok(()), &configured, &failed, &dns_off);
    assert!(!v.ready);
    assert_eq!(v.status, 503);
    assert!(v.reason.contains("dns_bind_failed"), "{}", v.reason);
    assert!(
        v.reason.contains("Address in use"),
        "error detail must be surfaced: {}",
        v.reason
    );

    // 设备/隧道原因优先于 DNS 原因（先报更早的阶段）。
    let v = evaluate_ready(Ok(()), &TunStatus::NotApproved, &failed, &dns_off);
    assert!(v.reason.contains("tun_mode_not_approved"), "{}", v.reason);
    let v = evaluate_ready(Err("x"), &configured, &failed, &dns_off);
    assert!(v.reason.contains("tunnel_not_ready"), "{}", v.reason);

    // DNS 未启用（Disabled）不阻塞 ready。
    let v = evaluate_ready(Ok(()), &configured, &DnsStatus::Disabled, &dns_off);
    assert!(v.ready);
}

#[test]
fn ready_verdict_accounts_for_system_dns_mode() {
    let configured = TunStatus::Configured {
        device: "aisle0".into(),
        prefix_route: None,
    };
    let listening = DnsStatus::Listening("127.0.0.1:5354".into());

    // `auto`（默认）模式下注册失败不阻塞 ready：Magic DNS 仍可直接按地址查询。
    let failed_auto = SystemDnsStatus::Failed {
        message: "Access denied".into(),
        needs_admin: true,
        required: false,
    };
    let v = evaluate_ready(Ok(()), &configured, &listening, &failed_auto);
    assert!(v.ready);

    // `required` 模式下注册失败必须 503，并在 body 写出原因。
    let failed_required = SystemDnsStatus::Failed {
        message: "Access denied (needs polkit authorization)".into(),
        needs_admin: true,
        required: true,
    };
    let v = evaluate_ready(Ok(()), &configured, &listening, &failed_required);
    assert!(!v.ready);
    assert_eq!(v.status, 503);
    assert!(v.reason.starts_with("system_dns_failed:"), "{}", v.reason);
    assert!(v.reason.contains("needs polkit authorization"), "{}", v.reason);

    // 注册成功/跳过/待定都不影响 ready。
    for status in [
        SystemDnsStatus::Applied {
            backend: "systemd-resolved",
            link: "aisle0".into(),
            server: "127.0.0.1:5354".into(),
            domain: "aisle".into(),
        },
        SystemDnsStatus::Skipped("no backend".into()),
        SystemDnsStatus::Pending("waiting_for_tun_and_dns"),
    ] {
        let v = evaluate_ready(Ok(()), &configured, &listening, &status);
        assert!(v.ready, "{status:?} must not block ready");
    }

    // 设备/隧道/DNS 绑定原因优先于系统 DNS 原因。
    let v = evaluate_ready(Err("tunnel_closed"), &configured, &listening, &failed_required);
    assert!(v.reason.contains("tunnel_not_ready"), "{}", v.reason);
}

// ---------------- 系统级 DNS（Magic DNS 注册到宿主解析器）----------------

#[test]
fn system_dns_mode_parsing_and_server_formatting() {
    // 未设置/空/auto → auto（默认尽力注册，不阻塞 ready）。
    assert_eq!(parse_mode(None), Ok(SystemDnsMode::Auto));
    assert_eq!(parse_mode(Some("")), Ok(SystemDnsMode::Auto));
    assert_eq!(parse_mode(Some(" auto ")), Ok(SystemDnsMode::Auto));
    // off / required 及其显式同义词。
    for raw in ["off", "false", "0", "no", "disabled"] {
        assert_eq!(parse_mode(Some(raw)), Ok(SystemDnsMode::Off), "{raw}");
    }
    for raw in ["required", "on", "true", "1", "yes", "systemd-resolved"] {
        assert_eq!(parse_mode(Some(raw)), Ok(SystemDnsMode::Required), "{raw}");
    }
    // 非法取值报错（不静默回退）。
    assert!(parse_mode(Some("maybe")).is_err());

    // 53 端口省略端口号；其它端口带端口；IPv6 带方括号。
    assert_eq!(
        server_argument(SocketAddr::from(([127, 0, 0, 1], 53))),
        "127.0.0.1"
    );
    assert_eq!(
        server_argument(SocketAddr::from(([127, 0, 0, 1], 5354))),
        "127.0.0.1:5354"
    );
    assert_eq!(
        server_argument("[::1]:5354".parse().unwrap()),
        "[::1]:5354"
    );
    assert_eq!(server_argument("[::1]:53".parse().unwrap()), "::1");
}

#[test]
fn system_dns_apply_plan_is_split_dns_and_reverted_cleanly() {
    let listen: SocketAddr = "127.0.0.1:5354".parse().unwrap();
    let plan = plan_apply("aisle0", listen, "Aisle").expect("valid plan");
    assert_eq!(plan.link, "aisle0");
    assert_eq!(plan.server, "127.0.0.1:5354");
    assert_eq!(plan.domain, "aisle");
    // 顺序固定：先关默认路由（不接管默认 DNS），再设域，最后设服务器。
    assert_eq!(plan.steps.len(), 3);
    assert_eq!(
        plan.steps[0],
        vec!["--no-ask-password", "default-route", "aisle0", "no"]
    );
    assert_eq!(plan.steps[1], vec!["--no-ask-password", "domain", "aisle0", "aisle"]);
    assert_eq!(
        plan.steps[2],
        vec!["--no-ask-password", "dns", "aisle0", "127.0.0.1:5354"]
    );
    // 每一步都带 --no-ask-password：app 是无人值守进程，不能卡在 polkit 弹窗上。
    assert!(plan.steps.iter().all(|s| s[0] == "--no-ask-password"));

    // 撤销计划（清掉该链路的全部 per-link DNS 配置）。
    assert_eq!(
        plan_revert(" aisle0 "),
        vec!["--no-ask-password", "revert", "aisle0"]
    );

    // 校验失败场景：非回环监听、空域、非法域名、非法链路名都拒绝（绝不把系统 DNS
    // 指向非回环或写入非法域名）。
    assert!(plan_apply("aisle0", "0.0.0.0:5354".parse().unwrap(), "aisle").is_err());
    assert!(plan_apply("aisle0", listen, "").is_err());
    assert!(plan_apply("aisle0", listen, "ais le").is_err());
    assert!(plan_apply("aisle0", listen, "-bad").is_err());
    assert!(plan_apply("", listen, "aisle").is_err());
    assert!(plan_apply("bad/link", listen, "aisle").is_err());
}

#[test]
fn system_dns_failure_classification_and_host_link_guard() {
    // polkit 交互认证 / 拒绝 → needs_admin（提示需要管理员授权）。
    let f = classify_failure(
        "Access denied as the requested operation requires interactive authentication. \
         However, interactive authentication has not been enabled by the calling program.",
    );
    assert!(f.needs_admin);
    assert!(f.message.contains("interactive authentication"));
    assert!(classify_failure("Permission denied").needs_admin);
    assert!(!classify_failure("Failed to resolve interface \"aisle0\": No such device").needs_admin);
    // 空输出也给可读文本，不返回空字符串。
    let empty = classify_failure("  ");
    assert!(!empty.needs_admin);
    assert!(!empty.message.is_empty());

    // 宿主 resolved 的链路表（`resolvectl status` 输出）解析：
    // 同名 + 同 ifindex 才认为是同一条链路；否则拒绝下发（否则会改到宿主另一个接口）。
    let host_status = "Global\n         Protocols: LLMNR=resolve\n\n\
        Link 2 (aisle0)\n    Current Scopes: DNS\n\
        Link 3 (tailscale0)\n    Current Scopes: DNS\n";
    assert!(resolved_sees_same_link(host_status, "aisle0", 2));
    assert!(resolved_sees_same_link(host_status, "tailscale0", 3));
    // ifindex 不同（app 在另一个 netns 里拿到同名接口的不同编号）→ false。
    assert!(!resolved_sees_same_link(host_status, "aisle0", 5));
    // 同名但属于另一条链路 → false。
    assert!(!resolved_sees_same_link(host_status, "aisle0", 3));
    // 宿主列表里根本没有该链路（TUN 不在宿主 netns 或 resolved 看不到）→ false。
    assert!(!resolved_sees_same_link(host_status, "aisle9", 9));
    // 异常输入不 panic。
    assert!(!resolved_sees_same_link("", "aisle0", 2));
    assert!(!resolved_sees_same_link(host_status, "", 2));
    assert!(!resolved_sees_same_link(host_status, "aisle0", 0));

    // `ip -o link show <name>` 的 ifindex 解析（带 @ 或不带）。
    assert_eq!(parse_ip_link_ifindex("2: aisle0: <POINTOPOINT,UP> mtu 1280\n", "aisle0"), Some(2));
    assert_eq!(
        parse_ip_link_ifindex("7: aisle0@if3: <POINTOPOINT,UP> mtu 1280\n", "aisle0"),
        Some(7)
    );
    assert_eq!(parse_ip_link_ifindex("2: enp14s0: <UP>\n", "aisle0"), None);
    assert_eq!(parse_ip_link_ifindex("Device \"aisle0\" does not exist.\n", "aisle0"), None);
    assert_eq!(parse_ip_link_ifindex("", "aisle0"), None);
}
