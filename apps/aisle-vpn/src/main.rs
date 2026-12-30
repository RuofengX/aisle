//! `aisle-vpn`：第一个一等公民 aisle app（设计稿 `docs/prd/vpn-app.md`）。
//!
//! 职责：
//! 1. 通过 `AISLE_RUNTIME_FD`（aisled 拉起）或 `AISLE_RUNTIME_SOCKET` 连接本机
//!    `aisled`，申请 `net:l3` 能力；
//! 2. 查询 `NetInfo`（本节点虚拟 IPv6、网络前缀、成员目录、tun 批准状态）并打开
//!    `NetService.Tunnel` 双向包流；
//! 3. `VPN_MODE=tun`：获本机主人批准后打开 `/dev/net/tun`（`tun-rs`），在 TUN 与
//!    包隧道之间转发 IPv6 包，可选只添加一条虚拟前缀路由（绝不改默认路由）；
//! 4. `VPN_MODE=proxy`（默认）：监听回环 `VPN_PROXY_PORT` 提供 SOCKS5 握手；
//!    核心当前只有 IPv6 包隧道、没有跨节点字节流接口，因此 `CONNECT` 明确失败
//!    （见 `aisle_vpn::socks5::decide_connect`），不做伪 TCP 状态机；
//! 5. HTTP 控制/健康服务（`PORT`，默认 8080，127.0.0.1）：`/_/health` 永远 200，
//!    `/_/ready` fail-closed（未批准/无权限/无设备/缺流接口/DNS 绑定失败一律 503 并写明原因），
//!    `/status` 返回 JSON 统计，`/dns/records` 返回 Magic DNS 记录。
//! 6. Magic DNS（默认开启，`VPN_DNS_LISTEN` 默认 `127.0.0.1:5353`）：UDP+TCP 权威应答器，
//!    把 `NetInfo.peers[].display_name`（核心已规范化+去重）解析到成员虚拟 IPv6；
//!    不接管系统 DNS、不递归、不转发。

use std::net::{Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aisle_sdk::app::{discover_runtime_transport, AppContext, InstanceDeclaration};
use aisle_sdk::net::{NetTunnelReceiver, NetTunnelSender};
use aisle_sdk::{NetInfo, SdkError};
use aisle_vpn::dns::{self, DnsCounters, DnsPeer, DnsRecords};
use aisle_vpn::ipv6::{
    parse_prefix_hex, prefix_cidr, verify_inbound, verify_outbound, DropCause,
    MAX_L3_PACKET_BYTES,
};
use aisle_vpn::policy::AppPortPolicy;
use aisle_vpn::ready::{parse_mode, DnsStatus, Mode, ReadyVerdict, TunStatus, evaluate_ready};
use aisle_vpn::socks5;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use tokio::sync::watch;
use tun_rs::{AsyncDevice, DeviceBuilder};

/// 核心是否提供跨节点字节流接口（`NetService.OpenStream` / `ctx.net().open_stream`）。
/// 已实现；proxy 模式的 SOCKS5 `CONNECT` 经此建立字节流。
const STREAM_API_AVAILABLE: bool = true;
/// 默认 TUN 设备名（设计稿 §5 模式 B）。
const DEFAULT_TUN_NAME: &str = "aisle0";
/// TUN MTU = IPv6 最小值 1280（设计稿 §4.1）。
const TUN_MTU: u16 = 1280;
/// TUN 地址前缀长度：虚拟 IPv6 是单节点单地址，用 /128 避免与同网段其它成员冲突；
/// 网络前缀路由由可选 `add_prefix_route` 单独添加 `<prefix>::/64 dev aisle0`。
const TUN_ADDR_PREFIX_LEN: u8 = 128;
/// 默认 SOCKS5 回环端口。
const DEFAULT_SOCKS_PORT: u16 = 1080;
/// 默认 Magic DNS 监听地址（避开无特权端口 53，避免干扰系统 DNS）。
const DEFAULT_DNS_LISTEN: &str = "127.0.0.1:5353";
/// Magic DNS 默认域后缀（`VPN_DNS_DOMAIN`）。
const DEFAULT_DNS_DOMAIN: &str = dns::DEFAULT_DNS_DOMAIN;

/// app 侧计数器（不记录包内容）。
struct Stats {
    tun_read: AtomicU64,
    tunnel_sent: AtomicU64,
    tunnel_recv: AtomicU64,
    tun_write: AtomicU64,
    tun_write_errors: AtomicU64,
    inbound_dropped_no_tun: AtomicU64,
    socks_connections: AtomicU64,
    socks_rejected: AtomicU64,
    socks_connected: AtomicU64,
    socks_closed: AtomicU64,
    socks_bytes_up: AtomicU64,
    socks_bytes_down: AtomicU64,
    socks_relay_errors: AtomicU64,
    dns: Arc<DnsCounters>,
    drops: Mutex<std::collections::BTreeMap<&'static str, u64>>,
}

impl Default for Stats {
    fn default() -> Self {
        Self {
            tun_read: AtomicU64::new(0),
            tunnel_sent: AtomicU64::new(0),
            tunnel_recv: AtomicU64::new(0),
            tun_write: AtomicU64::new(0),
            tun_write_errors: AtomicU64::new(0),
            inbound_dropped_no_tun: AtomicU64::new(0),
            socks_connections: AtomicU64::new(0),
            socks_rejected: AtomicU64::new(0),
            socks_connected: AtomicU64::new(0),
            socks_closed: AtomicU64::new(0),
            socks_bytes_up: AtomicU64::new(0),
            socks_bytes_down: AtomicU64::new(0),
            socks_relay_errors: AtomicU64::new(0),
            dns: Arc::new(DnsCounters::default()),
            drops: Mutex::new(std::collections::BTreeMap::new()),
        }
    }
}

impl Stats {
    fn record_drop(&self, cause: DropCause) {
        let mut map = self.drops.lock().unwrap_or_else(|e| e.into_inner());
        *map.entry(cause.as_str()).or_insert(0) += 1;
    }

    fn snapshot_json(&self) -> serde_json::Value {
        let drops = self.drops.lock().unwrap_or_else(|e| e.into_inner()).clone();
        serde_json::json!({
            "tun_read": self.tun_read.load(Ordering::Relaxed),
            "tunnel_sent": self.tunnel_sent.load(Ordering::Relaxed),
            "tunnel_recv": self.tunnel_recv.load(Ordering::Relaxed),
            "tun_write": self.tun_write.load(Ordering::Relaxed),
            "tun_write_errors": self.tun_write_errors.load(Ordering::Relaxed),
            "inbound_dropped_no_tun": self.inbound_dropped_no_tun.load(Ordering::Relaxed),
            "socks_connections": self.socks_connections.load(Ordering::Relaxed),
            "socks_rejected": self.socks_rejected.load(Ordering::Relaxed),
            "socks_connected": self.socks_connected.load(Ordering::Relaxed),
            "socks_closed": self.socks_closed.load(Ordering::Relaxed),
            "socks_bytes_up": self.socks_bytes_up.load(Ordering::Relaxed),
            "socks_bytes_down": self.socks_bytes_down.load(Ordering::Relaxed),
            "socks_relay_errors": self.socks_relay_errors.load(Ordering::Relaxed),
            "dns": self.dns.snapshot_json(),
            "drops": drops,
        })
    }

    fn summary_line(&self) -> String {
        let drops = self.drops.lock().unwrap_or_else(|e| e.into_inner()).clone();
        format!(
            "tun_read={} tunnel_sent={} tunnel_recv={} tun_write={} tun_write_err={} \
             inbound_dropped_no_tun={} socks_conn={} socks_rejected={} socks_connected={} \
             socks_bytes={}/{} dns=[{}] drops={:?}",
            self.tun_read.load(Ordering::Relaxed),
            self.tunnel_sent.load(Ordering::Relaxed),
            self.tunnel_recv.load(Ordering::Relaxed),
            self.tun_write.load(Ordering::Relaxed),
            self.tun_write_errors.load(Ordering::Relaxed),
            self.inbound_dropped_no_tun.load(Ordering::Relaxed),
            self.socks_connections.load(Ordering::Relaxed),
            self.socks_rejected.load(Ordering::Relaxed),
            self.socks_connected.load(Ordering::Relaxed),
            self.socks_bytes_up.load(Ordering::Relaxed),
            self.socks_bytes_down.load(Ordering::Relaxed),
            self.dns.summary(),
            drops
        )
    }
}

/// 进程内共享状态（HTTP 端点、supervisor 与转发任务读写）。
struct AppState {
    mode: Mode,
    policy: AppPortPolicy,
    info: Mutex<Option<NetInfo>>,
    /// `Ok(())` = 至少一条 `net:l3` 隧道活跃；`Err(reason)` = 未就绪原因。
    tunnel: Mutex<Result<(), String>>,
    tun: Mutex<TunStatus>,
    tun_device: Mutex<Option<Arc<AsyncDevice>>>,
    /// 已添加的前缀路由 cidr（退出时删除这一条，绝不改默认路由）。
    prefix_route: Mutex<Option<String>>,
    socks_bind: Mutex<Option<Result<u16, String>>>,
    /// Magic DNS 名字表（由 `NetInfo.peers[].display_name` 构建）。
    dns_records: Mutex<Arc<DnsRecords>>,
    /// Magic DNS 绑定/运行状态（附加能力）。
    dns_status: Mutex<DnsStatus>,
    /// 本机 `aisled` 运行时上下文（SOCKS5 `CONNECT` 用它调 `ctx.net().open_stream`）。
    ctx: Option<Arc<AppContext>>,
    stats: Stats,
}

impl AppState {
    fn new(mode: Mode, policy: AppPortPolicy, ctx: Option<Arc<AppContext>>) -> Self {
        Self {
            mode,
            policy,
            info: Mutex::new(None),
            tunnel: Mutex::new(Err("tunnel_not_established".into())),
            tun: Mutex::new(TunStatus::Disabled),
            tun_device: Mutex::new(None),
            prefix_route: Mutex::new(None),
            socks_bind: Mutex::new(None),
            dns_records: Mutex::new(Arc::new(DnsRecords::default())),
            dns_status: Mutex::new(DnsStatus::Disabled),
            ctx,
            stats: Stats::default(),
        }
    }

    fn set_tunnel(&self, state: Result<(), String>) {
        *self.tunnel.lock().unwrap_or_else(|e| e.into_inner()) = state;
    }

    fn dns_records_snapshot(&self) -> Arc<DnsRecords> {
        self.dns_records.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn set_dns_records(&self, records: DnsRecords) {
        *self.dns_records.lock().unwrap_or_else(|e| e.into_inner()) = Arc::new(records);
    }

    fn dns_status_snapshot(&self) -> DnsStatus {
        self.dns_status.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn ready_verdict(&self) -> ReadyVerdict {
        let tunnel = self.tunnel.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let tun = self.tun.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let dns = self.dns_status_snapshot();
        evaluate_ready(
            self.mode,
            tunnel.as_ref().map(|_| ()).map_err(|s| s.as_str()),
            &tun,
            STREAM_API_AVAILABLE,
            &dns,
        )
    }
}

/// 解析后的启动配置（全部来自环境变量）。
struct Config {
    mode: Mode,
    http_port: u16,
    socks_port: u16,
    tun_name: String,
    add_prefix_route: bool,
    policy: AppPortPolicy,
    app_id: String,
    service_name: String,
    instance_id: String,
    /// `VPN_DNS_ENABLED`（默认 true）：启用内置 Magic DNS 应答器。
    dns_enabled: bool,
    /// `VPN_DNS_LISTEN`（默认 `127.0.0.1:5353`）：UDP+TCP 共用的监听地址。
    dns_listen: SocketAddr,
    /// `VPN_DNS_DOMAIN`（默认 `aisle`，空串表示只答裸名）。
    dns_domain: String,
    /// `VPN_DNS_MAX_UDP_BYTES`（默认 512；压小可触发 TC=1，用于测试 TCP 回退）。
    dns_max_udp_bytes: usize,
}

impl Config {
    fn from_env() -> Result<Self, String> {
        let mode = parse_mode(std::env::var("VPN_MODE").ok().as_deref())?;
        let http_port = parse_port_env("PORT", 8080)?;
        let socks_port = parse_port_env("VPN_PROXY_PORT", DEFAULT_SOCKS_PORT)?;
        let tun_name = std::env::var("VPN_TUN_NAME")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_TUN_NAME.to_string());
        let add_prefix_route = std::env::var("VPN_ADD_PREFIX_ROUTE")
            .map(|s| matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on"))
            .unwrap_or(false);
        let policy = AppPortPolicy::from_env(
            std::env::var("VPN_ALLOWED_TCP_PORTS").ok().as_deref(),
            std::env::var("VPN_ALLOWED_UDP_PORTS").ok().as_deref(),
            std::env::var("VPN_ALLOW_ICMPV6").ok().as_deref(),
        );
        let env_or = |key: &str, default: &str| -> String {
            std::env::var(key)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| default.to_string())
        };
        // Magic DNS 配置：
        // - VPN_DNS_ENABLED：缺省 true；显式 false/0/no/off 关闭（关闭后不影响 /_/ready）。
        // - VPN_DNS_LISTEN：`ip:port` 或仅 `port`（默认 127.0.0.1:5353）。
        // - VPN_DNS_DOMAIN：缺省 `aisle`；显式空串表示不接受带域后缀的查询（只答裸名）。
        let dns_enabled = std::env::var("VPN_DNS_ENABLED")
            .map(|s| !matches!(s.trim().to_ascii_lowercase().as_str(), "false" | "0" | "no" | "off"))
            .unwrap_or(true);
        let dns_listen = match std::env::var("VPN_DNS_LISTEN") {
            Ok(raw) if !raw.trim().is_empty() => parse_listen_addr(raw.trim())?,
            _ => DEFAULT_DNS_LISTEN
                .parse::<SocketAddr>()
                .map_err(|e| format!("invalid DEFAULT_DNS_LISTEN: {e}"))?,
        };
        let dns_domain = match std::env::var("VPN_DNS_DOMAIN") {
            // 显式设置（含空串）都尊重；只有“未设置”才用默认域。
            Ok(raw) => raw.trim().to_string(),
            Err(_) => DEFAULT_DNS_DOMAIN.to_string(),
        };
        let dns_max_udp_bytes = std::env::var("VPN_DNS_MAX_UDP_BYTES")
            .ok()
            .and_then(|s| s.trim().parse::<usize>().ok())
            .filter(|n| *n > 0)
            .map(|n| n.clamp(16, 4096))
            .unwrap_or(dns::DNS_UDP_MAX_BYTES);
        Ok(Self {
            mode,
            http_port,
            socks_port,
            tun_name,
            add_prefix_route,
            policy,
            // 未显式声明时 app_id 留空，由核心回退为 service_name（不乱填自报身份）；
            // `AISLE_APP_ID` / `AISLE_SERVICE_NAME` 可在 compose `environment` 里声明，
            // 使 `approved_tun_apps` 能按 app_id / service_name 任一匹配。
            app_id: env_or("AISLE_APP_ID", ""),
            service_name: env_or("AISLE_SERVICE_NAME", "vpn"),
            instance_id: env_or("AISLE_INSTANCE_ID", "default"),
            dns_enabled,
            dns_listen,
            dns_domain,
            dns_max_udp_bytes,
        })
    }
}

/// 解析 `VPN_DNS_LISTEN`：`ip:port` / `[::1]:port` / 纯数字端口（默认绑 127.0.0.1）。
fn parse_listen_addr(raw: &str) -> Result<SocketAddr, String> {
    if let Ok(addr) = raw.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(port) = raw.parse::<u16>() {
        if port != 0 {
            return Ok(SocketAddr::from(([127, 0, 0, 1], port)));
        }
    }
    Err(format!("VPN_DNS_LISTEN must be `IP:PORT` or a port number, got {raw:?}"))
}

fn parse_port_env(key: &str, default: u16) -> Result<u16, String> {
    match std::env::var(key) {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| format!("{key} is not a valid TCP port: {raw:?}")),
        _ => Ok(default),
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    loop {
        if rx.changed().await.is_err() {
            return;
        }
        if *rx.borrow() {
            return;
        }
    }
}

async fn sleep_or_shutdown(rx: &mut watch::Receiver<bool>, dur: Duration) {
    tokio::select! {
        _ = wait_shutdown(rx) => {}
        _ = tokio::time::sleep(dur) => {}
    }
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

fn now_log(prefix: &str, msg: &str) {
    println!("aisle-vpn: {prefix} {msg}");
}

/// 打开并配置 TUN 设备：设备名 `aisle0`、MTU 1280、地址 `<本节点虚拟 IPv6>/128`。
fn open_tun(info: &NetInfo, tun_name: &str) -> Result<Arc<AsyncDevice>, String> {
    let my_ipv6: Ipv6Addr = info
        .virtual_ipv6
        .trim()
        .parse()
        .map_err(|e| format!("invalid virtual_ipv6 {:?}: {e}", info.virtual_ipv6))?;
    let dev = DeviceBuilder::new()
        .name(tun_name)
        .mtu(TUN_MTU)
        .ipv6(my_ipv6, TUN_ADDR_PREFIX_LEN)
        .build_async()
        .map_err(|e| format!("open/configure {tun_name} failed: {e}"))?;
    Ok(Arc::new(dev))
}

async fn run_ip(args: &[&str]) -> Result<(), String> {
    let out = tokio::process::Command::new("ip")
        .args(args)
        .output()
        .await
        .map_err(|e| format!("spawn ip failed: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

/// 只添加这一条虚拟前缀路由（`<prefix>::/64 dev aisle0`），绝不改默认路由。
async fn add_prefix_route(state: &AppState, prefix: u64, dev: &str) -> Result<String, String> {
    let cidr = prefix_cidr(prefix);
    run_ip(&["-6", "route", "add", &cidr, "dev", dev]).await?;
    *state.prefix_route.lock().unwrap_or_else(|e| e.into_inner()) = Some(cidr.clone());
    Ok(cidr)
}

async fn remove_prefix_route(state: &AppState, dev: &str) {
    let cidr = state
        .prefix_route
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    if let Some(cidr) = cidr {
        match run_ip(&["-6", "route", "del", &cidr, "dev", dev]).await {
            Ok(()) => now_log("cleanup", &format!("removed prefix route {cidr} dev {dev}")),
            Err(e) => now_log("cleanup", &format!("remove prefix route {cidr}: {e}")),
        }
    }
}

/// 网络 supervisor：反复尝试 `net_info` → 按模式准备 TUN → 打开 `Tunnel` 并运行
/// 直到隧道关闭或进程收到停机信号。任何失败都写入 `state.tunnel` 原因，供
/// `/_/ready` 503 如实上报。
async fn net_supervisor(ctx: Arc<AppContext>, state: Arc<AppState>, cfg: Arc<Config>, mut shutdown: watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow() {
            return;
        }
        let mut client = match ctx.net().await {
            Ok(c) => c,
            Err(e) => {
                let detail = format!("net_client_unavailable: {e}");
                now_log("net", &detail);
                state.set_tunnel(Err(detail));
                sleep_or_shutdown(&mut shutdown, Duration::from_secs(1)).await;
                continue;
            }
        };
        let info = match client.net_info().await {
            Ok(i) => i,
            Err(e) => {
                let detail = format!("net_info_failed: {e}");
                now_log("net", &detail);
                state.set_tunnel(Err(detail));
                // `net:l3` 需本机主人经 DecideCapabilities 批准；续签联动：每次被拒
                // 触发一次 RenewToken，批准后无需重启即可拿到新令牌。
                if matches!(e, SdkError::PermissionDenied(_)) {
                    match ctx.renew_token().await {
                        Ok(()) => now_log("net", "renewed capability token after PermissionDenied"),
                        Err(err) => now_log("net", &format!("renew_token failed: {err}")),
                    }
                }
                sleep_or_shutdown(&mut shutdown, Duration::from_secs(1)).await;
                continue;
            }
        };
        let my_ipv6: Ipv6Addr = match info.virtual_ipv6.parse() {
            Ok(a) => a,
            Err(e) => {
                state.set_tunnel(Err(format!("invalid_net_info_virtual_ipv6: {e}")));
                sleep_or_shutdown(&mut shutdown, Duration::from_secs(1)).await;
                continue;
            }
        };
        let prefix = match parse_prefix_hex(&info.prefix_hex) {
            Ok(p) => p,
            Err(e) => {
                state.set_tunnel(Err(format!("invalid_net_info_prefix: {e}")));
                sleep_or_shutdown(&mut shutdown, Duration::from_secs(1)).await;
                continue;
            }
        };
        let first_info = {
            let mut guard = state.info.lock().unwrap_or_else(|e| e.into_inner());
            let changed = guard.as_ref() != Some(&info);
            *guard = Some(info.clone());
            changed
        };
        if first_info {
            now_log(
                "net",
                &format!(
                    "net_info endpoint={} virtual_ipv6={} prefix_hex={} peers={} tun_mode_approved={}",
                    info.endpoint_id_hex,
                    info.virtual_ipv6,
                    info.prefix_hex,
                    info.peers.len(),
                    info.tun_mode_approved
                ),
            );
            // Magic DNS 名字表：从最新的 peers[].display_name 重建。
            let records = rebuild_dns_records(&cfg, &info);
            let prev_names: Vec<String> = state
                .dns_records_snapshot()
                .peers()
                .iter()
                .map(|p| p.name.clone())
                .collect();
            let new_names: Vec<String> = records.peers().iter().map(|p| p.name.clone()).collect();
            state.set_dns_records(records);
            if prev_names != new_names {
                now_log("dns", &format!("records updated: {new_names:?}"));
            }
        }

        // TUN 模式：必须先获本机主人批准（`tun_mode_approved`），再尝试打开设备；
        // 未批准时保持 fail-closed，不在 Standard 沙箱里尝试 /dev/net/tun。
        if state.mode == Mode::Tun {
            if !info.tun_mode_approved {
                *state.tun.lock().unwrap_or_else(|e| e.into_inner()) = TunStatus::NotApproved;
                state.set_tunnel(Err("tun_mode_not_approved".into()));
                sleep_or_shutdown(&mut shutdown, Duration::from_secs(1)).await;
                continue;
            }
            let need_open = !matches!(
                *state.tun.lock().unwrap_or_else(|e| e.into_inner()),
                TunStatus::Configured { .. }
            );
            if need_open {
                match open_tun(&info, &cfg.tun_name) {
                    Ok(dev) => {
                        let mut prefix_route = None;
                        if cfg.add_prefix_route {
                            match add_prefix_route(&state, prefix, &cfg.tun_name).await {
                                Ok(cidr) => {
                                    now_log("tun", &format!("added prefix route {cidr} dev {}", cfg.tun_name));
                                    prefix_route = Some(cidr);
                                }
                                Err(e) => {
                                    // 前缀路由失败不静默：记录并 fail-closed。
                                    now_log("tun", &format!("add_prefix_route failed: {e}"));
                                    *state.tun.lock().unwrap_or_else(|e| e.into_inner()) =
                                        TunStatus::OpenFailed(format!("prefix_route_failed: {e}"));
                                    state.set_tunnel(Err("prefix_route_failed".into()));
                                    drop(dev);
                                    sleep_or_shutdown(&mut shutdown, Duration::from_secs(1)).await;
                                    continue;
                                }
                            }
                        }
                        *state.tun_device.lock().unwrap_or_else(|e| e.into_inner()) = Some(dev);
                        *state.tun.lock().unwrap_or_else(|e| e.into_inner()) = TunStatus::Configured {
                            device: cfg.tun_name.clone(),
                            prefix_route: prefix_route.clone(),
                        };
                        now_log(
                            "tun",
                            &format!(
                                "opened {} mtu={} addr={}/{} prefix_route={:?}",
                                cfg.tun_name, TUN_MTU, info.virtual_ipv6, TUN_ADDR_PREFIX_LEN, prefix_route
                            ),
                        );
                    }
                    Err(e) => {
                        now_log("tun", &format!("open failed: {e}"));
                        *state.tun.lock().unwrap_or_else(|e| e.into_inner()) = TunStatus::OpenFailed(e);
                        // 原因由 `TunStatus::OpenFailed` 上报（/_/ready 优先报设备原因），
                        // 这里只标记隧道尚未就绪。
                        state.set_tunnel(Err("waiting_for_tun_device".into()));
                        sleep_or_shutdown(&mut shutdown, Duration::from_secs(1)).await;
                        continue;
                    }
                }
            }
        }

        // 隧道：需要 `net:l3 send` 与 `receive` 同时具备。
        match client.tunnel().await {
            Ok(tunnel) => {
                state.set_tunnel(Ok(()));
                now_log("net", "tunnel established");
                let (sender, receiver) = tunnel.into_split();
                run_tunnel(
                    state.clone(),
                    sender,
                    receiver,
                    my_ipv6,
                    prefix,
                    shutdown.clone(),
                )
                .await;
                state.set_tunnel(Err("tunnel_closed".into()));
                now_log("net", "tunnel closed; will retry");
            }
            Err(e) => {
                state.set_tunnel(Err(format!("tunnel_open_failed: {e}")));
            }
        }
        sleep_or_shutdown(&mut shutdown, Duration::from_secs(1)).await;
    }
}

/// 运行一条活跃隧道，直到任一方向结束或收到停机信号。
async fn run_tunnel(
    state: Arc<AppState>,
    sender: NetTunnelSender,
    receiver: NetTunnelReceiver,
    my_ipv6: Ipv6Addr,
    prefix: u64,
    mut shutdown: watch::Receiver<bool>,
) {
    match state.mode {
        Mode::Tun => {
            let dev = state
                .tun_device
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            let Some(dev) = dev else {
                state.set_tunnel(Err("tun_device_not_ready".into()));
                return;
            };
            let r_state = state.clone();
            let r_dev = dev.clone();
            let mut sender = sender;
            let mut reader = tokio::spawn(async move {
                tun_read_loop(r_state, r_dev, &mut sender, my_ipv6, prefix).await;
            });
            let w_state = state.clone();
            let w_dev = dev;
            let mut receiver = receiver;
            let mut writer = tokio::spawn(async move {
                tun_write_loop(w_state, w_dev, &mut receiver, my_ipv6, prefix).await;
            });
            tokio::select! {
                _ = wait_shutdown(&mut shutdown) => {}
                _ = &mut reader => {}
                _ = &mut writer => {}
            }
            reader.abort();
            writer.abort();
        }
        Mode::Proxy => {
            // 无流接口：入站包没有消费者，只计数后丢弃；发送半部保持存活直到停机
            // 或对端关流，避免提前关闭请求流。
            let _sender = sender;
            let mut receiver = receiver;
            let drain_state = state.clone();
            let drain = async move {
                loop {
                    match receiver.recv_packet().await {
                        Ok(Some(_pkt)) => {
                            drain_state
                                .stats
                                .inbound_dropped_no_tun
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        Ok(None) => break,
                        Err(e) => {
                            now_log("net", &format!("recv_packet failed: {e}"));
                            break;
                        }
                    }
                }
            };
            tokio::select! {
                _ = wait_shutdown(&mut shutdown) => {}
                _ = drain => {}
            }
        }
    }
}

/// TUN → 核心：读 IPv6 包，校验（版本/长度/源=本节点/目的在虚拟前缀内）+ 端口白名单，
/// 通过 `send_packet` 交给核心逐跳转发。
async fn tun_read_loop(
    state: Arc<AppState>,
    dev: Arc<AsyncDevice>,
    sender: &mut NetTunnelSender,
    my_ipv6: Ipv6Addr,
    prefix: u64,
) {
    let mut buf = vec![0u8; MAX_L3_PACKET_BYTES + 64];
    loop {
        let n = match dev.recv(&mut buf).await {
            Ok(n) => n,
            Err(e) => {
                now_log("tun", &format!("recv failed: {e}"));
                break;
            }
        };
        let pkt = &buf[..n];
        state.stats.tun_read.fetch_add(1, Ordering::Relaxed);
        let header = match verify_outbound(pkt, my_ipv6, prefix) {
            Ok(h) => h,
            Err(cause) => {
                state.stats.record_drop(cause);
                continue;
            }
        };
        if let Err(cause) = state.policy.check(pkt, &header) {
            state.stats.record_drop(cause);
            continue;
        }
        match sender.send_packet(pkt.to_vec()).await {
            Ok(()) => {
                state.stats.tunnel_sent.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                now_log("net", &format!("send_packet failed: {e}"));
                break;
            }
        }
    }
}

/// 核心 → TUN：从隧道收包，校验（目的=本节点/源在虚拟前缀内）+ 端口白名单后写入 TUN。
async fn tun_write_loop(
    state: Arc<AppState>,
    dev: Arc<AsyncDevice>,
    receiver: &mut NetTunnelReceiver,
    my_ipv6: Ipv6Addr,
    prefix: u64,
) {
    loop {
        match receiver.recv_packet().await {
            Ok(Some(pkt)) => {
                state.stats.tunnel_recv.fetch_add(1, Ordering::Relaxed);
                let header = match verify_inbound(&pkt, my_ipv6, prefix) {
                    Ok(h) => h,
                    Err(cause) => {
                        state.stats.record_drop(cause);
                        continue;
                    }
                };
                if let Err(cause) = state.policy.check(&pkt, &header) {
                    state.stats.record_drop(cause);
                    continue;
                }
                match dev.send(&pkt).await {
                    Ok(_) => {
                        state.stats.tun_write.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) => {
                        state.stats.tun_write_errors.fetch_add(1, Ordering::Relaxed);
                        now_log("tun", &format!("write failed: {e}"));
                    }
                }
            }
            Ok(None) => break,
            Err(e) => {
                now_log("net", &format!("recv_packet failed: {e}"));
                break;
            }
        }
    }
}

/// proxy 模式的 SOCKS5 监听（仅回环）。
///
/// 当前只做完整的 RFC 1928 握手解析与「明确的失败」：目标虚拟 IPv6:port 的
/// `CONNECT` 需要核心的跨节点字节流接口；核心只暴露 IPv6 包隧道，而用户态 TCP
/// 栈属设计稿 §2 非目标，因此不做伪 TCP 状态机，直接回 0x01（general failure）。
async fn socks5_listener(
    state: Arc<AppState>,
    cfg: Arc<Config>,
    mut shutdown: watch::Receiver<bool>,
) {
    let addr = SocketAddr::from(([127, 0, 0, 1], cfg.socks_port));
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            let msg = e.to_string();
            now_log("socks5", &format!("bind {addr} failed: {msg}"));
            *state.socks_bind.lock().unwrap_or_else(|x| x.into_inner()) = Some(Err(msg));
            return;
        }
    };
    now_log("socks5", &format!("listening on {addr}"));
    loop {
        tokio::select! {
            _ = wait_shutdown(&mut shutdown) => return,
            accepted = listener.accept() => {
                let Ok((stream, peer)) = accepted else {
                    continue;
                };
                let s = state.clone();
                tokio::spawn(async move {
                    s.stats.socks_connections.fetch_add(1, Ordering::Relaxed);
                    if let Err(e) = handle_socks5_conn(&s, stream).await {
                        s.stats.socks_rejected.fetch_add(1, Ordering::Relaxed);
                        now_log("socks5", &format!("peer {peer}: rejected: {e}"));
                    }
                });
            }
        }
    }
}

async fn handle_socks5_conn(state: &AppState, mut stream: tokio::net::TcpStream) -> Result<(), String> {
    // 1. 方法协商：`VER NMETHODS METHODS...`（最长 2+255 字节）。
    let mut hdr = [0u8; 2];
    read_exact_timeout(&mut stream, &mut hdr).await?;
    if hdr[0] != socks5::SOCKS5_VERSION {
        return Err("not_socks5".into());
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    if !methods.is_empty() {
        read_exact_timeout(&mut stream, &mut methods).await?;
    }
    let chosen = socks5::select_method(&methods);
    write_all_timeout(&mut stream, &socks5::greeting_reply(chosen)).await?;
    if chosen == socks5::METHOD_NO_ACCEPTABLE {
        return Err("no_acceptable_method".into());
    }

    // 2. 请求：`VER CMD RSV ATYP` + 地址 + 2 字节端口。
    let mut head = [0u8; 4];
    read_exact_timeout(&mut stream, &mut head).await?;
    let parsed_head = match socks5::parse_request_head(&head) {
        Ok(h) => h,
        Err(e) => {
            if let Some(code) = socks5::error_reply_code(&e) {
                let _ = write_all_timeout(&mut stream, &socks5::reply(code)).await;
            }
            return Err(format!("bad request head: {e:?}"));
        }
    };
    let mut rest = Vec::new();
    match parsed_head.atyp {
        socks5::ATYP_IPV4 => {
            rest.resize(4 + 2, 0u8);
            read_exact_timeout(&mut stream, &mut rest).await?;
        }
        socks5::ATYP_IPV6 => {
            rest.resize(16 + 2, 0u8);
            read_exact_timeout(&mut stream, &mut rest).await?;
        }
        socks5::ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            read_exact_timeout(&mut stream, &mut len_buf).await?;
            let mut body = vec![0u8; len_buf[0] as usize + 2];
            read_exact_timeout(&mut stream, &mut body).await?;
            rest.push(len_buf[0]);
            rest.extend_from_slice(&body);
        }
        other => {
            write_all_timeout(&mut stream, &socks5::reply(socks5::REP_ADDRESS_TYPE_NOT_SUPPORTED)).await?;
            return Err(format!("unsupported_atyp={other}"));
        }
    }
    let mut full = head.to_vec();
    full.extend_from_slice(&rest);
    let (target, port, _used) = match socks5::parse_connect_request(&full) {
        Ok(v) => v,
        Err(e) => {
            if let Some(code) = socks5::error_reply_code(&e) {
                let _ = write_all_timeout(&mut stream, &socks5::reply(code)).await;
            }
            return Err(format!("bad connect request: {e:?}"));
        }
    };
    let Some(prefix) = state_prefix(state) else {
        write_all_timeout(&mut stream, &socks5::reply(socks5::REP_GENERAL_FAILURE)).await?;
        return Err("net_info_not_available".into());
    };
    match socks5::decide_connect(&target, prefix, STREAM_API_AVAILABLE) {
        socks5::ConnectDecision::Accepted(addr) => {
            // 目标在虚拟前缀内：经核心 `NetService.OpenStream` 打开到该成员 `addr:port`
            // 的字节流（核心按虚拟 IPv6 反查成员，经逐跳隧道送达目标节点，目标节点
            // 只向回环拨号并按本节点白名单校验）。只有真正建流成功才回 `0x00`，
            // 失败回明确错误码（不伪装成功）。
            let Some(ctx) = state.ctx.clone() else {
                write_all_timeout(&mut stream, &socks5::reply(socks5::REP_GENERAL_FAILURE)).await?;
                return Err("runtime context unavailable".into());
            };
            let mut net = match ctx.net().await {
                Ok(c) => c,
                Err(e) => {
                    write_all_timeout(&mut stream, &socks5::reply(socks5::REP_GENERAL_FAILURE)).await?;
                    return Err(format!("net client unavailable: {e}"));
                }
            };
            let net_stream = match net.open_stream(&addr.to_string(), port).await {
                Ok(s) => s,
                Err(e) => {
                    state.stats.socks_rejected.fetch_add(1, Ordering::Relaxed);
                    let (code, reason) = match &e {
                        SdkError::PermissionDenied(m) => (socks5::REP_NOT_ALLOWED, format!("permission denied: {m}")),
                        SdkError::Unauthenticated(m) => (socks5::REP_NOT_ALLOWED, format!("unauthenticated: {m}")),
                        other => (socks5::REP_GENERAL_FAILURE, format!("open_stream failed: {other}")),
                    };
                    now_log("socks5", &format!("connect {addr}:{port} rejected: {reason}"));
                    write_all_timeout(&mut stream, &socks5::reply(code)).await?;
                    return Err(reason);
                }
            };
            // 成功：先回 SOCKS5 REPLY（成功，绑定地址全 0），再双向透传。
            write_all_timeout(&mut stream, &socks5::reply(socks5::REP_SUCCEEDED)).await?;
            state.stats.socks_connected.fetch_add(1, Ordering::Relaxed);
            let res = proxy_socks_bidirectional(&state, &mut stream, net_stream).await;
            state.stats.socks_closed.fetch_add(1, Ordering::Relaxed);
            res.map_err(|e| format!("relay ended: {e}"))
        }
        socks5::ConnectDecision::Rejected { code, reason } => {
            state.stats.socks_rejected.fetch_add(1, Ordering::Relaxed);
            now_log("socks5", &format!("connect {target:?}:{port} rejected: {reason}"));
            write_all_timeout(&mut stream, &socks5::reply(code)).await?;
            Err(reason.to_string())
        }
    }
}

/// SOCKS5 客户端 TCP ↔ 核心 `NetStream` 的双向字节透传（含半关闭传播）。
async fn proxy_socks_bidirectional(
    state: &AppState,
    tcp: &mut tokio::net::TcpStream,
    net_stream: aisle_sdk::NetStream,
) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut tcp_read, mut tcp_write) = tcp.split();
    let (mut ns_tx, mut ns_rx) = net_stream.into_split();
    let mut tcp_buf = vec![0u8; 16 * 1024];
    // 上行：SOCKS TCP → 核心流；EOF 时 shutdown_write 传半关闭。
    let up = async {
        loop {
            match tcp_read.read(&mut tcp_buf).await {
                Ok(0) => {
                    let _ = ns_tx.shutdown_write().await;
                    break;
                }
                Ok(n) => {
                    if let Err(e) = ns_tx.send(&tcp_buf[..n]).await {
                        state.stats.socks_relay_errors.fetch_add(1, Ordering::Relaxed);
                        now_log("socks5", &format!("upstream send failed: {e}"));
                        break;
                    }
                    state.stats.socks_bytes_up.fetch_add(n as u64, Ordering::Relaxed);
                }
                Err(e) => {
                    now_log("socks5", &format!("client read failed: {e}"));
                    let _ = ns_tx.shutdown_write().await;
                    break;
                }
            }
        }
    };
    // 下行：核心流 → SOCKS TCP；EOF 时 shutdown TCP 写方向。
    let down = async {
        loop {
            match ns_rx.recv().await {
                Ok(Some(data)) => {
                    if let Err(e) = tcp_write.write_all(&data).await {
                        now_log("socks5", &format!("client write failed: {e}"));
                        break;
                    }
                    state.stats.socks_bytes_down.fetch_add(data.len() as u64, Ordering::Relaxed);
                }
                Ok(None) => {
                    let _ = tcp_write.shutdown().await;
                    break;
                }
                Err(e) => {
                    state.stats.socks_relay_errors.fetch_add(1, Ordering::Relaxed);
                    now_log("socks5", &format!("downstream recv failed: {e}"));
                    let _ = tcp_write.shutdown().await;
                    break;
                }
            }
        }
    };
    tokio::join!(up, down);
    Ok(())
}

fn state_prefix(state: &AppState) -> Option<u64> {
    state
        .info
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .and_then(|i| parse_prefix_hex(&i.prefix_hex).ok())
}

async fn read_exact_timeout(stream: &mut tokio::net::TcpStream, buf: &mut [u8]) -> Result<(), String> {
    use tokio::io::AsyncReadExt;
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(buf))
        .await
        .map_err(|_| "timeout".to_string())?
        .map(|_| ())
        .map_err(|e| format!("read failed: {e}"))
}

async fn write_all_timeout(stream: &mut tokio::net::TcpStream, buf: &[u8]) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    tokio::time::timeout(Duration::from_secs(5), stream.write_all(buf))
        .await
        .map_err(|_| "timeout".to_string())?
        .map_err(|e| format!("write failed: {e}"))
}

async fn http_health() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

async fn http_ready(State(state): State<Arc<AppState>>) -> Response {
    let verdict = state.ready_verdict();
    let code = StatusCode::from_u16(verdict.status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
    (code, verdict.body()).into_response()
}

async fn http_status(State(state): State<Arc<AppState>>) -> Response {
    let info = state.info.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let tunnel = state.tunnel.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let tun = state.tun.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let prefix_route = state.prefix_route.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let socks_bind = state.socks_bind.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let verdict = state.ready_verdict();
    let tun_json = match &tun {
        TunStatus::Disabled => serde_json::json!({ "status": "disabled" }),
        TunStatus::NotApproved => serde_json::json!({ "status": "not_approved" }),
        TunStatus::OpenFailed(e) => serde_json::json!({ "status": "open_failed", "error": e }),
        TunStatus::Configured { device, prefix_route } => serde_json::json!({
            "status": "configured",
            "device": device,
            "prefix_route": prefix_route,
        }),
    };
    let body = serde_json::json!({
        "mode": state.mode.as_str(),
        "virtual_ipv6": info.as_ref().map(|i| i.virtual_ipv6.clone()),
        "prefix_hex": info.as_ref().map(|i| i.prefix_hex.clone()),
        "endpoint_id_hex": info.as_ref().map(|i| i.endpoint_id_hex.clone()),
        "peer_count": info.as_ref().map(|i| i.peers.len()),
        "tun_mode_approved": info.as_ref().map(|i| i.tun_mode_approved),
        "tunnel_ready": tunnel.is_ok(),
        "tunnel_error": tunnel.err(),
        "ready": verdict.ready,
        "ready_reason": verdict.reason,
        "tun": tun_json,
        "prefix_route_added": prefix_route,
        "socks_bind": socks_bind,
        "stream_api_available": STREAM_API_AVAILABLE,
        "dns": dns_status_json(&state),
        "stats": state.stats.snapshot_json(),
    });
    (StatusCode::OK, Json(body)).into_response()
}

fn dns_status_json(state: &AppState) -> serde_json::Value {
    let records = state.dns_records_snapshot();
    let status = state.dns_status_snapshot();
    let (state_str, listen, error): (&str, Option<String>, Option<String>) = match &status {
        DnsStatus::Disabled => ("disabled", None, None),
        DnsStatus::Listening(addr) => ("listening", Some(addr.clone()), None),
        DnsStatus::BindFailed(e) => ("bind_failed", None, Some(e.clone())),
    };
    let list: Vec<serde_json::Value> = records
        .peers()
        .iter()
        .map(|p| {
            serde_json::json!({
                "name": p.name,
                "fqdn": records.fqdn(&p.name),
                "ipv6": p.ipv6.to_string(),
                "endpoint_id_hex": p.endpoint_id_hex,
            })
        })
        .collect();
    serde_json::json!({
        "enabled": !matches!(status, DnsStatus::Disabled),
        "status": state_str,
        "listen": listen,
        "domain": records.domain,
        "records": list,
        "error": error,
    })
}

async fn http_dns_records(State(state): State<Arc<AppState>>) -> Response {
    let records = state.dns_records_snapshot();
    let list: Vec<serde_json::Value> = records
        .peers()
        .iter()
        .map(|p| {
            serde_json::json!({
                "name": p.name,
                "fqdn": records.fqdn(&p.name),
                "ipv6": p.ipv6.to_string(),
                "endpoint_id_hex": p.endpoint_id_hex,
            })
        })
        .collect();
    (StatusCode::OK, Json(list)).into_response()
}

fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/_/health", get(http_health))
        .route("/_/ready", get(http_ready))
        .route("/status", get(http_status))
        .route("/dns/records", get(http_dns_records))
        .with_state(state)
}

/// 从最新的 `NetInfo.peers` 重建 Magic DNS 名字表（核心已做规范化+去重）。
/// 无法解析为 IPv6 的 peer 跳过（异常输入防御）。
fn rebuild_dns_records(cfg: &Config, info: &NetInfo) -> DnsRecords {
    let mut peers = Vec::with_capacity(info.peers.len());
    for p in &info.peers {
        let Ok(ipv6) = p.virtual_ipv6.trim().parse::<Ipv6Addr>() else {
            continue;
        };
        let name = p.display_name.trim().trim_matches('.').to_ascii_lowercase();
        if name.is_empty() {
            continue;
        }
        peers.push(DnsPeer {
            name,
            ipv6,
            endpoint_id_hex: p.endpoint_id_hex.clone(),
        });
    }
    DnsRecords::new(&cfg.dns_domain, peers)
}

/// 内置 Magic DNS 应答器：UDP + TCP 同一端口，每次查询独立任务（并发、有界）。
/// 不递归、不转发、不改系统 DNS；绑定失败写入 `dns_status`（`/_ready` 503）。
async fn dns_server(
    state: Arc<AppState>,
    cfg: Arc<Config>,
    mut shutdown: watch::Receiver<bool>,
) {
    let addr = cfg.dns_listen;
    // 绑定失败/运行期退出不一次性死：按退避（1s → 2s → 4s → ... 封顶 10s）重试，
    // 同时把状态写入 `dns_status`（`/_/ready` 503 `dns_bind_failed`）。
    // 一旦端口释放并能重绑，状态切回 `Listening`，`/_/ready` 恢复 200。
    let mut backoff = Duration::from_secs(1);
    loop {
        if *shutdown.borrow() {
            return;
        }
        // 1. 先绑 UDP（权威 DNS 主走 UDP），再绑 TCP（大响应/重试）。
        let udp = match tokio::net::UdpSocket::bind(addr).await {
            Ok(s) => s,
            Err(e) => {
                let msg = format!("bind udp {addr} failed: {e}");
                now_log("dns", &msg);
                *state.dns_status.lock().unwrap_or_else(|x| x.into_inner()) =
                    DnsStatus::BindFailed(msg);
                sleep_or_shutdown(&mut shutdown, backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(10));
                continue;
            }
        };
        let tcp = match tokio::net::TcpListener::bind(addr).await {
            Ok(l) => l,
            Err(e) => {
                let msg = format!("bind tcp {addr} failed: {e}");
                now_log("dns", &msg);
                *state.dns_status.lock().unwrap_or_else(|x| x.into_inner()) =
                    DnsStatus::BindFailed(msg);
                drop(udp);
                sleep_or_shutdown(&mut shutdown, backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(10));
                continue;
            }
        };
        // 绑定成功：退避重置。
        backoff = Duration::from_secs(1);
        let local_addr = udp.local_addr().unwrap_or(addr);
        now_log(
            "dns",
            &format!(
                "listening on {local_addr} (udp+tcp) domain={:?} records={} max_udp_bytes={}",
                cfg.dns_domain,
                state.dns_records_snapshot().peers().len(),
                cfg.dns_max_udp_bytes
            ),
        );
        *state.dns_status.lock().unwrap_or_else(|x| x.into_inner()) =
            DnsStatus::Listening(local_addr.to_string());

        // 名字表来源：每次查询时读最新快照（`NetInfo` 更新后立即生效，无需重启）。
        let records_state = state.clone();
        let records: dns::RecordsSource = Arc::new(move || {
            // `DnsRecords` 是 `Clone`（peer 列表小），直接复制一份供本次查询使用。
            (*records_state.dns_records_snapshot()).clone()
        });
        let counters = state.stats.dns.clone();
        let max_udp = cfg.dns_max_udp_bytes;
        let udp_task = tokio::spawn(dns::serve_udp_with_max(
            Arc::new(udp),
            records.clone(),
            counters.clone(),
            max_udp,
        ));
        let tcp_task = tokio::spawn(dns::serve_tcp(tcp, records, counters));

        // 停机信号到达即退出；若任一服务任务异常结束（绑定的 socket 失效等），
        // 回到外层重新绑定（先标记失败状态以便观测）。
        tokio::select! {
            _ = wait_shutdown(&mut shutdown) => return,
            _ = async {
                tokio::select! {
                    _ = udp_task => {}
                    _ = tcp_task => {}
                }
            } => {}
        }
        *state.dns_status.lock().unwrap_or_else(|x| x.into_inner()) =
            DnsStatus::BindFailed("dns listener task exited unexpectedly".into());
        sleep_or_shutdown(&mut shutdown, backoff).await;
    }
}

async fn run() -> Result<(), String> {
    let cfg = Arc::new(Config::from_env()?);

    // 1. 连接本机 aisled：aisled 拉起时走 `AISLE_RUNTIME_FD`，手工调试回退
    //    `AISLE_RUNTIME_SOCKET` / `AISLE_STATE_DIR` 管理 socket。
    //    注册时声明 `net:l3`（需本机主人经 DecideCapabilities 显式批准），由本
    //    app 自己申请；app_id/service_name 从环境变量取，默认 aisle-vpn/vpn。
    let transport = discover_runtime_transport().map_err(|e| format!("runtime transport: {e}"))?;
    let declaration = InstanceDeclaration {
        app_id: cfg.app_id.clone(),
        service_name: cfg.service_name.clone(),
        requested_capabilities: vec![aisle_sdk::net::NET_L3_RESOURCE.to_string()],
        placements: Vec::new(),
    };
    let ctx = Arc::new(
        AppContext::connect_with(transport, &cfg.instance_id, declaration)
            .await
            .map_err(|e| format!("AppContext::connect_with failed: {e}"))?,
    );
    now_log(
        "start",
        &format!(
            "mode={} instance_id={} endpoint_id={} http_port={} socks_port={} tun_name={} add_prefix_route={} dns_enabled={} dns_listen={} dns_domain={:?}",
            cfg.mode.as_str(),
            ctx.instance_id(),
            ctx.endpoint_id(),
            cfg.http_port,
            cfg.socks_port,
            cfg.tun_name,
            cfg.add_prefix_route,
            cfg.dns_enabled,
            cfg.dns_listen,
            cfg.dns_domain
        ),
    );

    let state = Arc::new(AppState::new(
        cfg.mode,
        cfg.policy.clone(),
        Some(ctx.clone()),
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // 2. 信号监听：SIGTERM / ctrl-c 触发优雅清理。
    let sig_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = sig_tx.send(true);
    });

    // 3. Magic DNS（附加能力）：默认监听 127.0.0.1:5353，不接管系统 DNS。
    //    `VPN_DNS_ENABLED=false` 时不启动（状态保持 Disabled，不影响 /_/ready）。
    let dns_task = if cfg.dns_enabled {
        Some(tokio::spawn(dns_server(
            state.clone(),
            cfg.clone(),
            shutdown_rx.clone(),
        )))
    } else {
        now_log("dns", "disabled by VPN_DNS_ENABLED");
        None
    };

    // 4. 网络 supervisor。
    let supervisor = tokio::spawn(net_supervisor(
        ctx.clone(),
        state.clone(),
        cfg.clone(),
        shutdown_rx.clone(),
    ));

    // 5. proxy 模式：SOCKS5 监听（tun 模式不绑 1080）。
    let socks_task = if cfg.mode == Mode::Proxy {
        Some(tokio::spawn(socks5_listener(
            state.clone(),
            cfg.clone(),
            shutdown_rx.clone(),
        )))
    } else {
        None
    };

    // 6. 周期统计日志（5s；不打印包内容）。
    let stats_task = {
        let state = state.clone();
        let mut rx = shutdown_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = wait_shutdown(&mut rx) => break,
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
                now_log("stats", &state.stats.summary_line());
            }
        })
    };

    // 6. HTTP 控制/健康服务（127.0.0.1:PORT）。
    let addr = SocketAddr::from(([127, 0, 0, 1], cfg.http_port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("bind HTTP {addr} failed: {e}"))?;
    now_log("http", &format!("listening on {addr}"));
    let app = build_router(state.clone());
    let mut http_shutdown = shutdown_rx.clone();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move { wait_shutdown(&mut http_shutdown).await })
        .await
        .map_err(|e| format!("http server failed: {e}"))?;

    // 8. 优雅清理：停任务 → 停 DNS → 删前缀路由（若加了）→ 关闭 TUN 设备。
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), supervisor).await;
    if let Some(t) = socks_task {
        t.abort();
    }
    if let Some(t) = dns_task {
        t.abort();
    }
    stats_task.abort();
    remove_prefix_route(&state, &cfg.tun_name).await;
    state.tun_device.lock().unwrap_or_else(|e| e.into_inner()).take();
    now_log("exit", &format!("final stats: {}", state.stats.summary_line()));
    Ok(())
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("aisle-vpn: fatal: {e}");
        std::process::exit(1);
    }
}
