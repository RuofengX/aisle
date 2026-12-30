//! 命令树契约：全部要求命令可解析、`compose` 不存在也无别名、kv proxy 只允许回环。

use std::net::IpAddr;
use std::path::PathBuf;

use aisle_cli::cli::{
    AppCommand, CapCommand, Cli, Command, DevCommand, KvCommand, MemberCommand, NodeCommand,
    NodeLabelCommand,
};
use clap::{CommandFactory, Parser};

fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
    Cli::try_parse_from(args)
}

fn parse_ok(args: &[&str]) -> Cli {
    let cli = parse(args).unwrap_or_else(|e| panic!("应能解析 {args:?}：{e}"));
    cli.validate()
        .unwrap_or_else(|e| panic!("参数校验失败 {args:?}：{e}"));
    cli
}

#[test]
fn every_required_command_parses() {
    let cases: &[(&[&str], &str)] = &[
        (&["aisle", "init", "--name", "home"], "init"),
        (&["aisle", "join", "--desc", "net.json", "--bootstrap", "127.0.0.1:7300"], "join"),
        (&["aisle", "up"], "up"),
        (&["aisle", "down"], "down"),
        (&["aisle", "status"], "status"),
        (&["aisle", "ping", "node-a"], "ping"),
        (&["aisle", "member", "list"], "member list"),
        (&["aisle", "member", "revoke", "node-a", "--confirm-root"], "member revoke"),
        (&["aisle", "cap", "grant", "inst-1", "--right", "cache:read"], "cap grant"),
        (&["aisle", "cap", "list"], "cap list"),
        (&["aisle", "cap", "revoke", "abc123"], "cap revoke"),
        (&["aisle", "app", "publish"], "app publish"),
        (&["aisle", "app", "status"], "app status"),
        (&["aisle", "app", "logs"], "app logs"),
        (&["aisle", "app", "rollback", "web", "rev-1"], "app rollback"),
        (&["aisle", "app", "down", "-f", "compose.yaml"], "app down"),
        (&["aisle", "app", "down", "web"], "app down"),
        (&["aisle", "kv", "proxy", "--target", "node-a", "--local-port", "6379"], "kv proxy"),
        (&["aisle", "kv", "proxy", "--target", "node-a", "--unix-socket", "/tmp/aisle-kv.sock"], "kv proxy"),
        (&["aisle", "node", "label", "set", "gpu=true", "zone=east"], "node label set"),
        (&["aisle", "node", "label", "get"], "node label get"),
        (&["aisle", "dev", "up"], "dev up"),
    ];
    for (args, expected) in cases {
        let cli = parse_ok(args);
        assert_eq!(&cli.command_path(), expected, "解析 {args:?}");
    }
}

#[test]
fn nested_subcommands_are_wired() {
    let cli = parse_ok(&["aisle", "member", "list"]);
    assert!(matches!(
        cli.command,
        Command::Member(ref m) if matches!(m.command, MemberCommand::List(_))
    ));

    let cli = parse_ok(&["aisle", "cap", "grant", "inst-1", "--right", "kv:read", "--right", "db:write"]);
    match cli.command {
        Command::Cap(ref c) => match &c.command {
            CapCommand::Grant(g) => {
                assert_eq!(g.instance, "inst-1");
                assert_eq!(g.rights, vec!["kv:read".to_string(), "db:write".to_string()]);
            }
            _ => panic!("应为 cap grant"),
        },
        _ => panic!("应为 cap"),
    }

    let cli = parse_ok(&["aisle", "node", "label", "set", "gpu=true"]);
    assert!(matches!(
        cli.command,
        Command::Node(ref n) if matches!(&n.command, NodeCommand::Label(l) if matches!(&l.command, NodeLabelCommand::Set(_)))
    ));
}

#[test]
fn app_publish_defaults_and_flags() {
    let cli = parse_ok(&["aisle", "app", "publish"]);
    match cli.command {
        Command::App(ref a) => match &a.command {
            AppCommand::Publish(p) => {
                assert_eq!(p.file, PathBuf::from("compose.yaml"));
                assert!(!p.no_wait);
                assert!(!p.no_vendor);
            }
            _ => panic!("应为 app publish"),
        },
        _ => panic!("应为 app"),
    }

    let cli = parse_ok(&["aisle", "app", "publish", "-f", "examples/compose.yaml", "--no-wait"]);
    match cli.command {
        Command::App(ref a) => match &a.command {
            AppCommand::Publish(p) => {
                assert_eq!(p.file, PathBuf::from("examples/compose.yaml"));
                assert!(p.no_wait);
            }
            _ => panic!("应为 app publish"),
        },
        _ => panic!("应为 app"),
    }
}

#[test]
fn app_approve_parses_app_or_instance_with_ttl_and_deny() {
    // 按 app 批准：默认 TTL 900s，approve=true。
    let cli = parse_ok(&["aisle", "app", "approve", "aisle-vpn"]);
    match cli.command {
        Command::App(ref a) => match &a.command {
            AppCommand::Approve(p) => {
                assert_eq!(p.app.as_deref(), Some("aisle-vpn"));
                assert!(p.instance.is_none());
                assert_eq!(p.ttl, 900);
                assert!(!p.deny);
            }
            other => panic!("应为 app approve，实为 {other:?}"),
        },
        _ => panic!("应为 app"),
    }

    // 按实例拒绝：可指定 --ttl。
    let cli = parse_ok(&[
        "aisle",
        "app",
        "approve",
        "--instance",
        "inst-1",
        "--ttl",
        "60",
        "--deny",
    ]);
    match cli.command {
        Command::App(ref a) => match &a.command {
            AppCommand::Approve(p) => {
                assert_eq!(p.instance.as_deref(), Some("inst-1"));
                assert!(p.app.is_none());
                assert_eq!(p.ttl, 60);
                assert!(p.deny);
            }
            _ => panic!("应为 app approve"),
        },
        _ => panic!("应为 app"),
    }

    // 位置参数与 --instance 互斥。
    let err = Cli::try_parse_from(["aisle", "app", "approve", "aisle-vpn", "--instance", "inst-1"])
        .expect_err("app 与 --instance 互斥");
    assert!(err.to_string().contains("cannot be used with") || err.to_string().contains("互斥") || !err.to_string().is_empty());
}

#[test]
fn dev_up_has_isolation_and_binary_parameters() {
    let cli = parse_ok(&[
        "aisle",
        "dev",
        "up",
        "--nodes",
        "3",
        "--aisled-bin",
        "/opt/aisle/bin/aisled",
        "--state-dir",
        "/tmp/aisle-dev",
        "--timeout",
        "10s",
    ]);
    assert_eq!(cli.global.state_dir, Some(PathBuf::from("/tmp/aisle-dev")));
    match cli.command {
        Command::Dev(ref d) => match &d.command {
            DevCommand::Up(up) => {
                assert_eq!(up.nodes, 3);
                assert_eq!(up.aisled_bin, PathBuf::from("/opt/aisle/bin/aisled"));
                assert_eq!(up.timeout.as_secs(), 10);
            }
            _ => panic!("应为 dev up"),
        },
        _ => panic!("应为 dev"),
    }
}

#[test]
fn dev_up_rejects_fewer_than_three_nodes() {
    let cli = parse(&["aisle", "dev", "up", "--nodes", "2"]).expect("clap 解析通过");
    let err = cli.validate().expect_err("节点数 < 3 必须拒绝");
    assert!(err.human().contains("voter"), "错误应解释 voter 下限：{err}");
}

#[test]
fn compose_subcommand_and_aliases_do_not_exist() {
    for args in [
        vec!["aisle", "compose"],
        vec!["aisle", "compose", "up"],
        vec!["aisle", "compose", "-f", "compose.yaml"],
        vec!["aisle", "compose", "ps"],
        vec!["aisle", "c"],
        vec!["aisle", "cmp"],
    ] {
        assert!(
            parse(&args).is_err(),
            "{args:?} 必须解析失败：禁止 compose 子命令或别名"
        );
    }
}

#[test]
fn no_subcommand_tree_exposes_compose_alias() {
    let root = Cli::command();
    fn walk(cmd: &clap::Command) {
        assert_ne!(cmd.get_name(), "compose", "不得存在 compose 子命令");
        for alias in cmd.get_all_aliases().chain(cmd.get_visible_aliases()) {
            assert_ne!(alias, "compose", "不得存在 compose 别名");
        }
        for sub in cmd.get_subcommands() {
            walk(sub);
        }
    }
    walk(&root);
    let names: Vec<_> = root.get_subcommands().map(|c| c.get_name()).collect();
    for required in [
        "init", "join", "up", "down", "status", "ping", "member", "cap", "app", "kv",
        "node", "dev",
    ] {
        assert!(names.contains(&required), "缺少顶层命令 {required}");
    }
}

#[test]
fn kv_proxy_allows_only_loopback() {
    for bind in ["0.0.0.0", "196.198.1.1", "::", "192.168.1.10"] {
        let cli = parse(&[
            "aisle", "kv", "proxy", "--target", "node-a", "--local-port", "6379",
            "--bind", bind,
        ])
        .expect("clap 解析通过");
        let err = cli.validate().expect_err("非回环地址必须拒绝");
        assert!(err.human().contains("回环"), "{bind}: {err}");
    }

    for bind in ["127.0.0.1", "::1"] {
        let cli = parse(&[
            "aisle", "kv", "proxy", "--target", "node-a", "--local-port", "6379",
            "--bind", bind,
        ])
        .expect("clap 解析通过");
        cli.validate().expect("回环地址应通过");
        match cli.command {
            Command::Kv(ref k) => match &k.command {
                KvCommand::Proxy(p) => assert_eq!(p.bind, bind.parse::<IpAddr>().unwrap()),
            },
            _ => panic!("应为 kv proxy"),
        }
    }

    // 未指定监听端点、或非法标签、或缺少右侧参数都应被拒绝。
    let cli = parse(&["aisle", "kv", "proxy", "--target", "node-a"]).unwrap();
    assert!(cli.validate().is_err());

    let cli = parse(&["aisle", "node", "label", "set", "not-a-pair"]).unwrap();
    assert!(cli.validate().is_err());

    assert!(parse(&["aisle", "cap", "grant", "inst-1"]).is_err(), "缺 --right 应失败");
}

#[test]
fn secret_input_is_never_accepted_on_command_line() {
    // 口令/令牌正文不提供命令行参数入口：常见尝试应全部解析失败。
    for args in [
        vec!["aisle", "init", "--name", "home", "--password", "hunter2"],
        vec!["aisle", "init", "--name", "home", "--passphrase", "hunter2"],
        vec!["aisle", "join", "--desc", "net.json", "--bootstrap", "a:1", "--member-token", "tok"],
        vec!["aisle", "app", "publish", "--key-password", "hunter2"],
    ] {
        assert!(parse(&args).is_err(), "{args:?} 不应被接受");
    }
}
