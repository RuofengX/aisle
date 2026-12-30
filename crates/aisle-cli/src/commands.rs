//! 子命令真实派发：把 `cli::Command` 映射到 `AdminClient`、本地密钥工具与开发环境。

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt;
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::admin::tonic::TonicAdminClient;
use crate::admin::{
    AdminClient, AppRevision, AppStatus, GrantCapabilityInput, PublishAppInput, PublishReceipt,
    RevokeMemberInput, WatchFilter,
};
use crate::cli::{
    AppCommand, CapCommand, Cli, Command, DevCommand, GlobalArgs, KvCommand, MemberCommand,
    NodeCommand, NodeLabelCommand,
};
use crate::dev::{DevCluster, DevClusterConfig, down_cluster};
use crate::error::{AdminError, CliError, CliResult};
use crate::network;
use crate::output::{render_kv, render_table, should_use_tui};
use crate::proto::v1::RevisionPhase;
use crate::proxy::{ByteStream, ByteStreamFactory, ProxyConfig, start_proxy};
use crate::publish;
use crate::secrets::{self, PasswordReader, TtyPasswordReader};
use crate::tui::{self, TuiEvent, TuiState};

/// 根据全局参数构造默认的本机 UDS 管理客户端。
pub fn default_client(global: &GlobalArgs) -> Arc<dyn AdminClient> {
    let socket = default_socket_for(global);
    Arc::new(TonicAdminClient::new(socket))
}

pub fn default_socket_for(global: &GlobalArgs) -> PathBuf {
    network::default_socket_path(global.socket.as_deref())
}

pub fn default_state_for(global: &GlobalArgs) -> PathBuf {
    global.state_dir.clone().unwrap_or_else(network::default_state_dir)
}

/// 生产入口：使用真实 Tonic UDS 客户端与 TTY 口令读取器。
pub async fn run(cli: Cli) -> CliResult<()> {
    cli.validate()?;
    // `app publish` 的管理请求会同步等待目标节点完成 bundle 校验 + 沙箱 cargo 构建
    // + 拉起实例（可能数十秒到几分钟），普通 10s 管理超时会误报失败；单独调大。
    let client: Arc<dyn AdminClient> = match &cli.command {
        Command::App(app) if matches!(app.command, AppCommand::Publish(_)) => {
            Arc::new(crate::admin::tonic::TonicAdminClient::new(default_socket_for(&cli.global)).with_timeout(Duration::from_secs(900)))
        }
        _ => default_client(&cli.global),
    };
    run_with(&cli, client.as_ref(), &TtyPasswordReader).await
}

/// 可注入依赖的派发入口（测试用 `FakeAdminClient` 与内存口令输入调用）。
pub async fn run_with(
    cli: &Cli,
    client: &dyn AdminClient,
    passwords: &dyn PasswordReader,
) -> CliResult<()> {
    cli.validate()?;
    dispatch_command(&cli.command, &cli.global, client, passwords).await
}

pub async fn dispatch_command(
    command: &Command,
    global: &GlobalArgs,
    client: &dyn AdminClient,
    passwords: &dyn PasswordReader,
) -> CliResult<()> {
    match command {
        Command::Init(args) => {
            let state_dir = default_state_for(global);
            let out = network::init_network(
                &args.name,
                args.prefix.as_deref(),
                &args.wrap,
                &state_dir,
                args.out.as_deref(),
                passwords,
            )?;
            println!(
                "{}",
                render_kv(&[
                    ("网络名", out.descriptor.name.clone()),
                    ("前缀", out.descriptor.prefix.clone()),
                    ("根公钥", out.descriptor.root_public_key_hex.clone()),
                    ("Group", out.descriptor.group.clone()),
                    ("网络描述文件", out.descriptor_path.display().to_string()),
                    ("根钥密文(0600)", out.root_key_path.display().to_string()),
                ])
            );
            Ok(())
        }
        Command::Join(args) => {
            let desc = network::read_network_descriptor(&args.desc)?;
            let token_file = args.member_token_file.as_ref().ok_or_else(|| {
                CliError::config("加入网络需要 `--member-token-file <令牌文件>`（0600 权限）")
            })?;
            let token_b64 = network::read_member_token_base64(token_file)?;
            let endpoint_id = client
                .register_member(token_b64.as_str(), None)
                .await?;
            println!(
                "{}",
                render_kv(&[
                    ("网络", desc.name),
                    ("本机 Endpoint", if endpoint_id.is_empty() { "已提交注册".into() } else { endpoint_id }),
                    ("节点名", args.name.clone().unwrap_or_else(|| "（由令牌/守护进程决定）".into())),
                    ("引导节点", args.bootstrap.join(", ")),
                ])
            );
            Ok(())
        }
        Command::Up(args) => up_daemon(global, args.foreground).await,
        Command::Down(args) => down_daemon(global, args.force).await,
        Command::Status(args) => {
            let status = client.status().await?;
            println!(
                "{}",
                render_kv(&[
                    ("EndpointId", status.endpoint_id_hex.clone()),
                    ("网络名", status.network_name.clone()),
                    ("成员数", status.member_count.to_string()),
                    ("运行实例数", status.running_instances.to_string()),
                    ("版本", status.node_version.clone()),
                    ("节点标签", status.node_labels.join(", ")),
                    ("Relay", if status.relay_urls.is_empty() { "无（局域网直连）".into() } else { status.relay_urls.join(", ") }),
                    ("虚拟 IPv6", status.virtual_ipv6.clone()),
                    ("虚拟前缀", status.virtual_prefix_hex.clone()),
                ]
                .into_iter()
                .filter(|(_, v): &(&str, String)| !v.is_empty())
                .collect::<Vec<_>>())
            );
            if status.relay_urls.iter().any(|u| u.contains("n0")) {
                println!("注意：当前配置了 n0 公共服务地址（公网 relay/发现，非纯局域网隔离）。");
            }
            if args.watch {
                let filter = WatchFilter { include_logs: false, ..WatchFilter::default() };
                let mut state = TuiState::default();
                let lines = collect_watch_plain(client, filter, &mut state, None, usize::MAX).await?;
                for line in lines {
                    println!("{line}");
                }
            }
            Ok(())
        }
        Command::Ping(args) => {
            let outcome = client.ping(&args.target, args.count, args.timeout).await?;
            println!("目标节点：{}（{}）", args.target, outcome.endpoint_id);
            if !outcome.rtt_ms.is_empty() {
                let min = outcome.rtt_ms.iter().cloned().fold(f64::INFINITY, f64::min);
                let max = outcome.rtt_ms.iter().cloned().fold(f64::NEG_INFINITY, f64::max);
                let avg: f64 = outcome.rtt_ms.iter().sum::<f64>() / outcome.rtt_ms.len() as f64;
                println!("成功探测 {} 次：min={min:.2}ms avg={avg:.2}ms max={max:.2}ms", outcome.rtt_ms.len());
            }
            if !outcome.errors.is_empty() {
                for err in &outcome.errors {
                    println!("探测错误：{}", crate::admin::redact_secrets(err, &[]));
                }
            }
            if outcome.rtt_ms.is_empty() {
                return Err(AdminError::Rejected {
                    code: "PingFailed".into(),
                    detail: format!("对 {} 的 {} 次探测全部失败。请用 `aisle member list` 确认目标节点在线", args.target, args.count),
                }
                .into());
            }
            Ok(())
        }
        Command::Member(member) => match &member.command {
            MemberCommand::List(args) => {
                let members = client.list_members().await?;
                let rows: Vec<Vec<String>> = members
                    .into_iter()
                    .filter(|m| args.group.as_ref().map(|g| m.groups.contains(g)).unwrap_or(true))
                    .map(|m| vec![
                        m.display_name,
                        m.endpoint_id_hex,
                        m.groups.join(","),
                        m.expires_at_unix.to_string(),
                        if m.revoked { "已吊销".into() } else { "有效".into() },
                    ])
                    .collect();
                print!("{}", render_table(&["NAME", "ENDPOINT_ID", "GROUPS", "EXPIRES_UNIX", "STATE"], &rows));
                Ok(())
            }
            MemberCommand::Revoke(args) => {
                let proof = match &args.root.root_key_file {
                    Some(path) => {
                        let root = secrets::unlock_root_key(path, passwords)?;
                        Some(secrets::mint_governance_proof(&root, 300)?)
                    }
                    None => None,
                };
                client
                    .revoke_member(RevokeMemberInput {
                        node: args.node.clone(),
                        reason: args.reason.clone(),
                        revocation_identifier: None,
                        governance_proof_base64: proof.as_ref().map(|p| p.as_str().to_string()),
                    })
                    .await?;
                let reason_note = if args.reason.is_some() {
                    "注意：当前 proto RevokeRequest 无 reason 字段，原因未发送给服务端"
                } else {
                    "未填原因"
                };
                println!("已提交吊销节点 {}（{}）。", args.node, reason_note);
                Ok(())
            }
        },
        Command::Cap(cap) => match &cap.command {
            CapCommand::Grant(args) => {
                let granted = client
                    .grant_capability(GrantCapabilityInput {
                        instance_id: args.instance.clone(),
                        rights: args.rights.clone(),
                        ttl_seconds: args.ttl.as_secs(),
                        governance_proof_base64: None,
                    })
                    .await?;
                println!(
                    "已为实例 {} 签发能力令牌（{}），到期 Unix 秒：{}。令牌正文不在终端回显。",
                    args.instance,
                    args.rights.join(", "),
                    granted.expires_at_unix
                );
                Ok(())
            }
            CapCommand::List(args) => {
                let tokens = client.list_capabilities(args.instance.as_deref()).await?;
                let rows: Vec<Vec<String>> = tokens
                    .into_iter()
                    .map(|t| vec![
                        t.revocation_id_hex,
                        t.instance_id,
                        t.rights.join(", "),
                        t.expires_at_unix_ms.to_string(),
                        if t.revoked { "已吊销".into() } else { "有效".into() },
                        if t.sealed { "已封口".into() } else { "可衰减".into() },
                    ])
                    .collect();
                print!("{}", render_table(&["REVOCATION_ID", "INSTANCE", "RIGHTS", "EXPIRES_MS", "STATE", "SEAL"], &rows));
                Ok(())
            }
            CapCommand::Revoke(args) => {
                let id = decode_hex_arg(&args.token_id)?;
                client.revoke_capability(&id, args.broadcast, None).await?;
                println!("已吊销能力标识 {}（broadcast={}）。", args.token_id, args.broadcast);
                Ok(())
            }
        },
        Command::App(app) => match &app.command {
            AppCommand::Publish(args) => {
                let key_path = args.key.as_deref().ok_or_else(|| {
                    CliError::config(
                        "发布需要用开发者 Minisign 私钥签名：请用 `--key <PATH>` 指定私钥文件（权限 0600，口令交互读取）；可先用 `aisle key generate --secret-key ... --public-key ...` 生成",
                    )
                })?;
                let signed = publish::sign_compose_publish(&args.file, key_path, passwords)?;
                let receipt = client
                    .publish_app(PublishAppInput {
                        compose_path: args.file.clone(),
                        app_filter: None,
                        no_wait: args.no_wait,
                        expected_descriptor: signed.descriptor_json,
                        minisig_signature: signed.minisig,
                        compose_json: signed.compose_json,
                        source_bundle_path: Some(signed.source_bundle_path),
                        bundle_ticket: None,
                    })
                    .await?;
                let app_id = if receipt.app_id.is_empty() { signed.descriptor.app_id.clone() } else { receipt.app_id.clone() };
                println!("已提交发布：应用 {} 版本 {}，Revision：{}", app_id, receipt.version, if receipt.revision_names.is_empty() { "（由服务端分配）".into() } else { receipt.revision_names.join(", ") });
                println!("签名公钥：{}", signed.public_key_hex);
                if args.no_wait {
                    return Ok(());
                }
                let lines = wait_for_publish(client, &receipt, app_id.clone(), Duration::from_secs(300)).await?;
                if !should_use_tui(global.plain, args.no_tui) || global.plain || args.no_tui {
                    for line in lines {
                        println!("{line}");
                    }
                }
                println!("发布完成：所有目标 Revision 已进入 Ready。");
                Ok(())
            }
            AppCommand::Status(args) => {
                let apps = client.get_apps_status(args.app.as_deref()).await?;
                print_apps_status(&apps);
                // 待审批能力申请：`Watch` 初始快照会带上当前 pending 项（含实例与申请权限）。
                // 读一个短超时（不等实时流），过滤出 CapabilityApproval 后以人话打印。
                if let Ok(mut stream) = client
                    .watch(WatchFilter {
                        app_id: args.app.clone().unwrap_or_default(),
                        include_logs: false,
                        include_build_logs: false,
                        include_capability_requests: true,
                    })
                    .await
                {
                    let mut pending: Vec<crate::admin::CapabilityApprovalEvent> = Vec::new();
                    let deadline = tokio::time::Instant::now() + Duration::from_millis(400);
                    loop {
                        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                        if remaining.is_zero() {
                            break;
                        }
                        match timeout(remaining, stream.next()).await {
                            Ok(Some(Ok(crate::admin::AdminEvent::CapabilityApproval(c)))) => {
                                pending.push(c);
                            }
                            Ok(Some(Ok(_))) => {}
                            _ => break,
                        }
                    }
                    if !pending.is_empty() {
                        println!("待审批权限申请（{}）：", pending.len());
                        for c in &pending {
                            let who = if c.app_id.is_empty() {
                                format!("instance={}", c.instance_id)
                            } else {
                                format!("app={} instance={}", c.app_id, c.instance_id)
                            };
                            println!(
                                "  {} rights=[{}] reason={}",
                                who,
                                c.rights.join(", "),
                                crate::admin::redact_secrets(&c.reason, &[])
                            );
                        }
                        println!(
                            "用 `aisle app approve <APP>` 或 `aisle app approve --instance <INSTANCE>` 批准；`--deny` 拒绝。"
                        );
                    }
                }
                if args.watch {
                    let filter = WatchFilter {
                        app_id: args.app.clone().unwrap_or_default(),
                        include_logs: false,
                        include_build_logs: false,
                        include_capability_requests: false,
                    };
                    let mut state = TuiState::default();
                    let lines = collect_watch_plain(client, filter, &mut state, None, usize::MAX).await?;
                    for line in lines {
                        println!("{line}");
                    }
                }
                Ok(())
            }
            AppCommand::Logs(args) => {
                let filter = WatchFilter {
                    app_id: String::new(),
                    include_logs: true,
                    include_build_logs: false,
                    include_capability_requests: false,
                };
                let mut stream = client.watch(filter).await?;
                let mut lines = Vec::new();
                let deadline = if args.follow { None } else { Some(tokio::time::Instant::now() + Duration::from_secs(2)) };
                loop {
                    let next = stream.next();
                    let item = if let Some(end) = deadline {
                        match timeout(end.saturating_duration_since(tokio::time::Instant::now()), next).await {
                            Ok(v) => v,
                            Err(_) => break,
                        }
                    } else {
                        tokio::select! {
                            v = next => v,
                            _ = tokio::signal::ctrl_c() => break,
                        }
                    };
                    match item {
                        Some(Ok(crate::admin::AdminEvent::Log(l))) => {
                            if args.service.as_deref().map(|s| s == l.service).unwrap_or(true) {
                                lines.push(format!("[{}] {}", l.service, l.line));
                            }
                        }
                        Some(Ok(_)) => {}
                        Some(Err(e)) => return Err(e.into()),
                        None => break,
                    }
                }
                let start = lines.len().saturating_sub(args.tail as usize);
                if lines.is_empty() {
                    println!("（未收到匹配的实时日志；服务端历史日志接口未在 proto 中提供）");
                } else {
                    for line in &lines[start..] {
                        println!("{}", crate::admin::redact_secrets(line, &[]));
                    }
                }
                Ok(())
            }
            AppCommand::Rollback(args) => {
                let outcome = client.rollback_app(&args.app, &args.revision).await?;
                println!("应用 {} 当前生效 Revision：{}", outcome.app, outcome.active_revision);
                if !outcome.traffic_percent.is_empty() {
                    println!("Traffic：{}", format_traffic(&outcome.traffic_percent));
                }
                Ok(())
            }
            AppCommand::Down(args) => {
                let outcome = client
                    .down_app(args.file.as_deref(), args.app.as_deref(), args.purge_data)
                    .await?;
                println!(
                    "已停止应用 [{}]，共 {} 个实例（purge_data={}）。",
                    outcome.stopped_apps.join(", "),
                    outcome.stopped_instances,
                    args.purge_data
                );
                Ok(())
            }
            AppCommand::Approve(args) => {
                // 非 TUI 审批入口：调 `AdminService.DecideCapabilities`（本机管理 socket）。
                let app_id = args.app.clone().unwrap_or_default();
                let instance_id = args.instance.clone().unwrap_or_default();
                if app_id.trim().is_empty() && instance_id.trim().is_empty() {
                    return Err(CliError::usage(
                        "`aisle app approve` 需指定 <APP> 或 `--instance <INSTANCE>` 之一",
                    ));
                }
                client
                    .decide_capability_item(&app_id, &instance_id, !args.deny, args.ttl)
                    .await?;
                let target = if !instance_id.is_empty() {
                    format!("实例 {instance_id}")
                } else {
                    format!("应用 {app_id}")
                };
                if args.deny {
                    println!("已拒绝 {target} 的待审批权限申请。");
                } else {
                    println!(
                        "已批准 {target} 的待审批权限申请（TTL 上限 {} 秒，高危能力按 900 秒封顶）。",
                        args.ttl
                    );
                }
                Ok(())
            }
        },
        Command::Kv(kv) => match &kv.command {
            KvCommand::Proxy(args) => {
                let config = match (args.local_port, &args.unix_socket) {
                    (Some(port), None) => ProxyConfig::tcp(args.bind, port, &args.target),
                    (None, Some(path)) => ProxyConfig::unix(path, &args.target),
                    _ => return Err(CliError::usage("`--local-port` 与 `--unix-socket` 必须二选一")),
                };
                config.validate()?;
                let running = start_proxy(config, Arc::new(TcpTargetFactory)).await?;
                if let Some(addr) = running.tcp_addr {
                    println!("kv 回环代理已监听 {addr} -> {}", args.target);
                }
                if let Some(sock) = &running.unix_socket {
                    println!("kv 回环代理已监听 Unix socket {} -> {}", sock.display(), args.target);
                }
                tokio::signal::ctrl_c()
                    .await
                    .map_err(|e| CliError::config(format!("等待退出信号失败：{e}")))?;
                running.shutdown().await;
                Ok(())
            }
        },
        Command::Node(node) => match &node.command {
            NodeCommand::Label(label) => match &label.command {
                NodeLabelCommand::Set(set) => {
                    let mut labels = BTreeMap::new();
                    for kv in &set.labels {
                        let (k, v) = kv.split_once('=').ok_or_else(|| CliError::usage(format!("标签 `{kv}` 必须写成 KEY=VALUE")))?;
                        labels.insert(k.to_string(), v.to_string());
                    }
                    let all = client.node_label_set(labels).await?;
                    println!("{}", render_labels(&all));
                    Ok(())
                }
                NodeLabelCommand::Get(get) => {
                    let labels = client.node_label_get(get.key.as_deref()).await?;
                    println!("{}", render_labels(&labels));
                    Ok(())
                }
            },
        },
        Command::Dev(dev) => match &dev.command {
            DevCommand::Up(args) => {
                let state_dir = default_state_for(global);
                let cfg = DevClusterConfig::new(&state_dir, &args.aisled_bin)
                    .nodes(args.nodes)
                    .startup_timeout(args.timeout);
                let cluster = DevCluster::up(&cfg).await?;
                let endpoints = cluster.endpoints();
                for ep in &endpoints {
                    println!("{}", ep.render());
                }
                let endpoints = cluster.detach();
                println!("开发集群已在后台运行（{} 个节点）。停止请运行 `aisle dev down`。", endpoints.len());
                Ok(())
            }
            DevCommand::Down(args) => {
                let state_dir = default_state_for(global);
                let count = down_cluster(&state_dir, args.purge)?;
                println!("已停止 {} 个开发环境节点进程（purge={}）。", count, args.purge);
                Ok(())
            }
        },
        Command::Key(key) => match &key.command {
            crate::cli::KeyCommand::Generate(args) => {
                if !args.force && (args.secret_key.exists() || args.public_key.exists()) {
                    return Err(CliError::usage(format!(
                        "密钥文件 {} 或 {} 已存在；如需覆盖请加 `--force`",
                        args.secret_key.display(),
                        args.public_key.display()
                    )));
                }
                let mut pass = passwords.read_password("请设置开发者私钥口令： ")?;
                let mut confirm = passwords.read_password("请再次输入口令确认： ")?;
                if pass.as_str() != confirm.as_str() {
                    return Err(CliError::config("两次输入的私钥口令不一致"));
                }
                if pass.is_empty() {
                    return Err(CliError::config("开发者私钥口令不能为空"));
                }
                let public_hex = publish::generate_minisign_key_files(
                    &args.secret_key,
                    &args.public_key,
                    pass.as_str(),
                )?;
                use zeroize::Zeroize;
                pass.zeroize();
                confirm.zeroize();
                println!("{}", render_kv(&[
                    ("公钥 Hex", public_hex),
                    ("公钥文件", args.public_key.display().to_string()),
                    ("私钥文件(0600)", args.secret_key.display().to_string()),
                ]));
                Ok(())
            }
            crate::cli::KeyCommand::Show(args) => {
                let (hex_key, canonical_box) = publish::read_minisign_public_key(&args.public_key)?;
                println!("公钥 Hex：{hex_key}\n{canonical_box}");
                Ok(())
            }
        },
    }
}

fn decode_hex_arg(s: &str) -> CliResult<Vec<u8>> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(CliError::usage("十六进制标识不能为空"));
    }
    let normalized = if trimmed.len() % 2 == 1 { format!("0{trimmed}") } else { trimmed.to_string() };
    hex::decode(normalized).map_err(|_| CliError::usage(format!("`{trimmed}` 不是合法的十六进制标识")))
}

fn format_traffic(map: &BTreeMap<String, u32>) -> String {
    map.iter().map(|(r, p)| format!("{r}={p}%")).collect::<Vec<_>>().join(", ")
}

fn render_labels(labels: &BTreeMap<String, String>) -> String {
    let pairs: Vec<(&str, String)> = labels.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
    render_kv(&pairs)
}

pub fn format_app_revisions(revisions: &[AppRevision]) -> Vec<Vec<String>> {
    revisions
        .iter()
        .map(|r| vec![
            r.revision_name.clone(),
            r.service.clone(),
            r.status.clone(),
            r.replicas_assigned.to_string(),
            r.health.clone(),
            r.restarts.to_string(),
            r.failure_reason.clone(),
        ])
        .collect()
}

fn print_apps_status(apps: &[AppStatus]) {
    if apps.is_empty() {
        println!("当前没有已发布的应用。");
        return;
    }
    for app in apps {
        println!("应用 {}（版本 {}）", app.app_id, app.version);
        print!("{}", render_table(&["REVISION", "SERVICE", "STATUS", "REPLICAS", "HEALTH", "RESTARTS", "FAILURE"], &format_app_revisions(&app.revisions)));
        if !app.traffic_percent.is_empty() {
            println!("Traffic：{}", format_traffic(&app.traffic_percent));
        }
    }
}

/// 非 TTY 的纯文本事件流收集（遇到流结束、Ctrl-C 或空闲超时结束）。
pub async fn collect_watch_plain(
    client: &dyn AdminClient,
    filter: WatchFilter,
    state: &mut TuiState,
    idle_timeout: Option<Duration>,
    max_events: usize,
) -> CliResult<Vec<String>> {
    let mut stream = client.watch(filter).await?;
    let mut out = Vec::new();
    while out.len() < max_events {
        let next = stream.next();
        let item = match idle_timeout {
            Some(d) => match timeout(d, next).await {
                Ok(v) => v,
                Err(_) => break,
            },
            None => tokio::select! {
                v = next => v,
                _ = tokio::signal::ctrl_c() => break,
            },
        };
        match item {
            Some(Ok(event)) => {
                let line = tui::render_plain_event(&TuiEvent::from(event.clone()));
                state.apply_event(TuiEvent::from(event));
                out.push(line);
            }
            Some(Err(err)) => return Err(err.into()),
            None => break,
        }
    }
    Ok(out)
}

fn check_apps_verdict(apps: &[AppStatus], target_revs: &[String], app_id: &str) -> Option<Result<(), String>> {
    let matching: Vec<&AppStatus> = apps.iter().filter(|a| app_id.is_empty() || a.app_id == app_id).collect();
    for app in &matching {
        for rev in &app.revisions {
            if rev.status.eq_ignore_ascii_case("failed") || !rev.failure_reason.is_empty() {
                let reason = if rev.failure_reason.is_empty() { rev.status.clone() } else { rev.failure_reason.clone() };
                return Some(Err(format!(
                    "Revision {} 失败：{reason}。旧 Revision 仍在服务，可运行 `aisle app rollback {app_id} <旧Revision>`（或 `aisle app rollback` 查看目标）切回稳定版本",
                    rev.revision_name
                )));
            }
        }
    }
    if !target_revs.is_empty() {
        for target in target_revs {
            let found = matching.iter().flat_map(|a| a.revisions.iter()).find(|r| &r.revision_name == target);
            match found {
                Some(r) if r.status.eq_ignore_ascii_case("ready") => continue,
                _ => return None,
            }
        }
        return Some(Ok(()));
    }
    let revs: Vec<&AppRevision> = matching.iter().flat_map(|a| a.revisions.iter()).collect();
    if !revs.is_empty() && revs.iter().all(|r| r.status.eq_ignore_ascii_case("ready")) {
        Some(Ok(()))
    } else {
        None
    }
}

/// 发布后轮询/订阅直到目标 Revision 全部 Ready 或任一失败。
pub async fn wait_for_publish(
    client: &dyn AdminClient,
    receipt: &PublishReceipt,
    fallback_app_id: String,
    timeout_dur: Duration,
) -> CliResult<Vec<String>> {
    let app_id = if receipt.app_id.is_empty() { fallback_app_id } else { receipt.app_id.clone() };
    let targets = receipt.revision_names.clone();
    let deadline = tokio::time::Instant::now() + timeout_dur;
    let mut logs = Vec::new();
    let mut ready_set: BTreeSet<String> = BTreeSet::new();

    let filter = WatchFilter {
        app_id: app_id.clone(),
        include_logs: true,
        include_build_logs: true,
        include_capability_requests: false,
    };

    match client.watch(filter).await {
        Ok(mut stream) => {
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match timeout(remaining, stream.next()).await {
                    Ok(Some(Ok(event))) => {
                        logs.push(tui::render_plain_event(&TuiEvent::from(event.clone())));
                        if let crate::admin::AdminEvent::Revision(r) = &event {
                            if r.phase == RevisionPhase::Failed {
                                return Err(AdminError::Rejected {
                                    code: "PublishFailed".into(),
                                    detail: format!(
                                        "应用 {app_id} 的 Revision {} 部署失败：{}。旧 Revision 仍在服务，可运行 `aisle app rollback {app_id} <旧Revision>` 切回",
                                        r.revision_name,
                                        if r.failure_reason.is_empty() { "未提供原因" } else { &r.failure_reason }
                                    ),
                                }
                                .into());
                            }
                            if r.phase == RevisionPhase::Ready {
                                ready_set.insert(r.revision_name.clone());
                            }
                        }
                        if !targets.is_empty() && targets.iter().all(|t| ready_set.contains(t)) {
                            return Ok(logs);
                        }
                    }
                    Ok(Some(Err(err))) => {
                        if matches!(err, AdminError::Unsupported { .. }) {
                            break;
                        }
                        return Err(err.into());
                    }
                    Ok(None) => break,
                    Err(_) => break,
                }
            }
        }
        Err(AdminError::Unsupported { .. }) => {}
        Err(err) => return Err(err.into()),
    }

    // 流结束或 Watch 不可用时用 GetAppsStatus 做最终确认/有限轮询。
    loop {
        let apps = client.get_apps_status(Some(&app_id)).await?;
        if let Some(verdict) = check_apps_verdict(&apps, &targets, &app_id) {
            return match verdict {
                Ok(()) => Ok(logs),
                Err(detail) => Err(AdminError::Rejected { code: "PublishFailed".into(), detail }.into()),
            };
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(300).min(deadline.saturating_duration_since(tokio::time::Instant::now()))).await;
    }

    Err(AdminError::Rejected {
        code: "Timeout".into(),
        detail: format!("等待应用 {app_id} 的目标 Revision Ready 超时。请用 `aisle app status {app_id}` 查看当前进度，必要时回滚"),
    }
    .into())
}

async fn up_daemon(global: &GlobalArgs, foreground: bool) -> CliResult<()> {
    let state_dir = default_state_for(global);
    network::ensure_private_dir(&state_dir)?;
    let data_dir = state_dir.join("data");
    tokio::fs::create_dir_all(&data_dir).await?;
    let bin = std::env::var_os("AISLED_BIN")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::current_exe().ok().and_then(|exe| {
                exe.parent().map(|dir| dir.join("aisled")).filter(|p| p.exists())
            })
        })
        .unwrap_or_else(|| PathBuf::from("aisled"));
    let config_path = state_dir.join("config.json");
    let mut cmd = tokio::process::Command::new(&bin);
    cmd.arg("--state-dir").arg(&state_dir).arg("--data-dir").arg(&data_dir);
    if config_path.exists() {
        cmd.arg("--config").arg(&config_path);
    }
    cmd.kill_on_drop(false);
    if foreground {
        cmd.stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit());
        let status = cmd.status().await.map_err(|e| CliError::config(format!("启动 aisled（{}）失败：{e}", bin.display())))?;
        return if status.success() { Ok(()) } else { Err(CliError::config(format!("aisled 前台运行退出，状态码 {status}"))) };
    }

    let log_file = std::fs::File::create(state_dir.join("aisled.log"))?;
    let log_err = log_file.try_clone()?;
    cmd.stdin(Stdio::null()).stdout(Stdio::from(log_file)).stderr(Stdio::from(log_err));
    let mut child = cmd.spawn().map_err(|e| CliError::config(format!("启动 aisled（{}）失败：{e}", bin.display())))?;
    if let Some(pid) = child.id() {
        std::fs::write(state_dir.join("aisled.pid"), format!("{pid}\n"))?;
    }
    let socket = default_socket_for(global);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait()? {
            return Err(CliError::config(format!("aisled 启动后提前退出（{status}），请查看 {}", state_dir.join("aisled.log").display())));
        }
        #[cfg(unix)]
        if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
            println!("aisled 已启动并就绪，管理 socket：{}", socket.display());
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            println!("aisled 进程仍在启动中（管理 socket 尚未就绪）：{}", socket.display());
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn down_daemon(global: &GlobalArgs, force: bool) -> CliResult<()> {
    let state_dir = default_state_for(global);
    let pid_file = state_dir.join("aisled.pid");
    let text = std::fs::read_to_string(&pid_file).map_err(|_| CliError::config(format!("找不到 {}，本机 aisled 可能未通过 `aisle up` 启动", pid_file.display())))?;
    let pid: i32 = text.trim().parse().map_err(|_| CliError::config("aisled.pid 内容无效"))?;
    if pid <= 0 {
        return Err(CliError::config("aisled.pid 必须是正整数"));
    }
    unsafe {
        libc::kill(pid, libc::SIGTERM);
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let alive = unsafe { libc::kill(pid, 0) } == 0;
        if !alive {
            let _ = std::fs::remove_file(&pid_file);
            println!("本机 aisled（pid {pid}）已停止。");
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            if force {
                unsafe { libc::kill(pid, libc::SIGKILL); }
                let _ = std::fs::remove_file(&pid_file);
                println!("已强制停止 aisled（pid {pid}）。");
                return Ok(());
            }
            return Err(CliError::config("aisled 未在 5 秒内优雅退出；可加 `--force` 强制停止"));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// 基于 `host:port` 的本机/可达 TCP 上游工厂，供 `kv proxy` 回环转发复用。
struct TcpTargetFactory;

#[async_trait]
impl ByteStreamFactory for TcpTargetFactory {
    async fn connect(&self, target: &str) -> io::Result<Box<dyn ByteStream>> {
        let addr = target.strip_prefix("tcp://").unwrap_or(target);
        if !addr.contains(':') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "当前构建的 kv proxy 上游工厂接受 host:port（远端 iroh EndpointId 直连需接入 aisle-net 流工厂）",
            ));
        }
        let stream = TcpStream::connect(addr).await?;
        Ok(Box::new(stream))
    }
}
