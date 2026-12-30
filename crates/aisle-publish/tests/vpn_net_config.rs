//! `x-aisle.capabilities.net` 与 `x-aisle.net`（L3 数据面声明）解析与校验。

use aisle_publish::compose::{Capabilities, ComposeFile, NetConfig};

const VPN_COMPOSE: &str = r#"
services:
  vpn:
    command: ["./aisle-vpn"]
    deploy:
      replicas: 3
    x-aisle:
      source: "./apps/aisle-vpn"
      capabilities:
        net: ["l3"]
      net:
        allowed_tcp_ports: [22, 443]
        allowed_udp_ports: []
        allow_icmpv6: true
        add_prefix_route: true
      scale:
        min-scale: 1
        max-scale: 1
"#;

#[test]
fn parses_net_capability_and_net_config() {
    let file = ComposeFile::parse(VPN_COMPOSE).unwrap();
    let svc = file.services.get("vpn").unwrap();
    let ext = &svc.x_aisle;

    assert_eq!(ext.capabilities.net, vec!["l3".to_string()]);
    assert_eq!(ext.capabilities.flatten(), vec!["net:l3"]);

    let net = ext.net.as_ref().expect("x-aisle.net 应当解析出来");
    assert_eq!(net.allowed_tcp_ports, vec![22, 443]);
    assert!(net.allowed_udp_ports.is_empty());
    assert!(net.allow_icmpv6);
    assert!(net.add_prefix_route);
    assert!(net.validate().is_ok());
}

#[test]
fn missing_net_config_is_none_and_capabilities_default_empty() {
    let file = ComposeFile::parse(
        "services:\n  api:\n    x-aisle:\n      source: s\n",
    )
    .unwrap();
    let svc = file.services.get("api").unwrap();
    assert!(svc.x_aisle.net.is_none());
    assert!(svc.x_aisle.capabilities.net.is_empty());
    assert!(svc.x_aisle.capabilities.flatten().is_empty());
}

#[test]
fn net_config_defaults_and_roundtrip() {
    // 只写能力、不写 net：字段全缺省（默认拒绝全部端口，ICMPv6 允许，不加前缀路由）。
    let file = ComposeFile::parse(
        "services:\n  vpn:\n    x-aisle:\n      source: s\n      net: {}\n",
    )
    .unwrap();
    let net = file.services.get("vpn").unwrap().x_aisle.net.clone().unwrap();
    assert_eq!(net, NetConfig::default());
    assert!(net.allowed_tcp_ports.is_empty());
    assert!(net.allowed_udp_ports.is_empty());
    assert!(net.allow_icmpv6, "allow_icmpv6 缺省为 true");
    assert!(!net.add_prefix_route, "add_prefix_route 缺省为 false");

    // 显式写满也只需 TUN 数据面声明（已无 `mode` 字段）。
    let full = ComposeFile::parse(
        "services:\n  vpn:\n    x-aisle:\n      source: s\n      net:\n        allowed_tcp_ports: [22]\n        allowed_udp_ports: [53]\n        allow_icmpv6: false\n        add_prefix_route: true\n",
    )
    .unwrap();
    let full_net = full.services.get("vpn").unwrap().x_aisle.net.clone().unwrap();
    assert_eq!(full_net.allowed_tcp_ports, vec![22]);
    assert_eq!(full_net.allowed_udp_ports, vec![53]);
    assert!(!full_net.allow_icmpv6);
    assert!(full_net.add_prefix_route);
}

#[test]
fn net_config_rejects_unknown_fields_including_removed_mode() {
    let err = ComposeFile::parse(
        "services:\n  vpn:\n    x-aisle:\n      source: s\n      net:\n        bogus: 1\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("bogus"), "{err}");

    // 已移除的 `mode` 字段（原 SOCKS 代理开关）现在被严格拒绝。
    let err = ComposeFile::parse(
        "services:\n  vpn:\n    x-aisle:\n      source: s\n      net:\n        mode: proxy\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("mode"), "{err}");
}

#[test]
fn net_config_validate_rejects_port_zero() {
    let tcp_zero = NetConfig {
        allowed_tcp_ports: vec![22, 0],
        ..Default::default()
    };
    let err = tcp_zero.validate().unwrap_err();
    assert!(err.contains("allowed_tcp_ports"), "{err}");

    let udp_zero = NetConfig {
        allowed_udp_ports: vec![0],
        ..Default::default()
    };
    let err = udp_zero.validate().unwrap_err();
    assert!(err.contains("allowed_udp_ports"), "{err}");

    // Compose 解析路径同样拒绝端口 0，并带字段路径。
    let err = ComposeFile::parse(
        "services:\n  vpn:\n    x-aisle:\n      source: s\n      net:\n        allowed_tcp_ports: [0]\n",
    )
    .unwrap_err();
    assert!(err.to_string().contains("x-aisle.net"), "{err}");

    // 合法配置通过。
    let ok = NetConfig {
        allowed_tcp_ports: vec![22, 443, 65535],
        allowed_udp_ports: vec![53],
        allow_icmpv6: false,
        add_prefix_route: true,
    };
    assert!(ok.validate().is_ok());
}

#[test]
fn flatten_keeps_existing_prefix_order_then_appends_net() {
    let caps = Capabilities {
        db: vec!["orders".into()],
        kv: vec!["cache:*".into()],
        services: vec!["inventory".into()],
        files: vec!["/data".into()],
        net: vec!["l3".into()],
    };
    assert_eq!(
        caps.flatten(),
        vec![
            "db:orders",
            "kv:cache:*",
            "services:inventory",
            "files:/data",
            "net:l3",
        ]
    );

    // 直接构造的老写法补 net: Vec::new()（或 Default）后行为不变。
    let legacy = Capabilities {
        db: vec!["orders".into()],
        ..Default::default()
    };
    assert_eq!(legacy.flatten(), vec!["db:orders"]);
}
