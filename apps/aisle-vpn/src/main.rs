//! `aisle-vpn`：第一个一等公民 aisle app（设计稿 `docs/prd/vpn-app.md`）。
//!
//! 单一的**三层 TUN VPN**形态：把本机 `/dev/net/tun` 与核心的通用 L3 包隧道接通，
//! 让未改代码的传统 IPv6 程序经虚拟 IPv6 与其它成员节点互通（不做 SOCKS 代理）。
//!
//! 职责：
//! 1. 通过 `AISLE_RUNTIME_FD`（aisled 拉起）或 `AISLE_RUNTIME_SOCKET` 连接本机
//!    `aisled`，申请 `net:l3` 能力；
//! 2. 查询 `NetInfo`（本节点虚拟 IPv6、网络前缀、成员目录、tun 批准状态）并打开
//!    `NetService.Tunnel` 双向包流；
//! 3. 获本机主人批准后打开 `/dev/net/tun`（`tun-rs`），在 TUN 与包隧道之间转发
//!    IPv6 包，可选只添加一条虚拟前缀路由（绝不改默认路由）；
//! 4. HTTP 控制/健康服务（`PORT`，默认 8080，127.0.0.1）：`/_/health` 永远 200，
//!    `/_/ready` fail-closed（未批准/无权限/无设备/DNS 绑定失败一律 503 并写明原因），
//!    `/status` 返回 JSON 统计，`/dns/records` 返回 Magic DNS 记录；
//! 5. Magic DNS（默认开启，`VPN_DNS_LISTEN` 默认 `127.0.0.1:5353`）：UDP+TCP 权威应答器，
//!    把 `NetInfo.peers[].display_name`（核心已规范化+去重）解析到成员虚拟 IPv6；
//!    不递归、不转发；
//! 6. 系统级 DNS（`VPN_SYSTEM_DNS`，默认 `auto`）：TUN 与 Magic DNS 就绪后，把该域
//!    按 split DNS 注册到宿主解析器（`systemd-resolved`），退出时撤销；不接管默认路由。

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
use aisle_vpn::ready::{evaluate_ready, DnsStatus, ReadyVerdict, TunStatus};
use aisle_vpn::system_dns::{
    classify_failure, parse_ip_link_ifindex, parse_mode, plan_apply, plan_revert,
    resolved_sees_same_link, ApplyPlan, ClassifiedFailure, SystemDnsMode, SystemDnsStatus,
};
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use tokio::sync::watch;
use tun_rs::{AsyncDevice, DeviceBuilder};

/// 默认 TUN 设备名（设计稿 §5）。
const DEFAULT_TUN_NAME: &str = "aisle0";
/// TUN MTU = IPv6 最小值 1280（设计稿 §4.1）。
const TUN_MTU: u16 = 1280;
/// TUN 地址前缀长度：虚拟 IPv6 是单节点单地址，用 /128 避免与同网段其它成员冲突；
/// 网络前缀路由由可选 `add_prefix_route` 单独添加 `<prefix>::/64 dev aisle0`。
const TUN_ADDR_PREFIX_LEN: u8 = 128;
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
            "dns": self.dns.snapshot_json(),
            "drops": drops,
        })
    }

    fn summary_line(&self) -> String {
        let drops = self.drops.lock().unwrap_or_else(|e| e.into_inner()).clone();
        format!(
            "tun_read={} tunnel_sent={} tunnel_recv={} tun_write={} tun_write_err={} \
             inbound_dropped_no_tun={} dns=[{}] drops={:?}",
            self.tun_read.load(Ordering::Relaxed),
            self.tunnel_sent.load(Ordering::Relaxed),
            self.tunnel_recv.load(Ordering::Relaxed),
            self.tun_write.load(Ordering::Relaxed),
            self.tun_write_errors.load(Ordering::Relaxed),
            self.inbound_dropped_no_tun.load(Ordering::Relaxed),
            self.dns.summary(),
            drops
        )
    }
}

/// 进程内共享状态（HTTP 端点、supervisor 与转发任务读写）。
struct AppState {
    policy: AppPortPolicy,
    info: Mutex<Option<NetInfo>>,
    /// `Ok(())` = 至少一条 `net:l3` 隧道活跃；`Err(reason)` = 未就绪原因。
    tunnel: Mutex<Result<(), String>>,
    tun: Mutex<TunStatus>,
    tun_device: Mutex<Option<Arc<AsyncDevice>>>,
    /// 已添加的前缀路由 cidr（退出时删除这一条，绝不改默认路由）。
    prefix_route: Mutex<Option<String>>,
    /// Magic DNS 名字表（由 `NetInfo.peers[].display_name` 构建）。
    dns_records: Mutex<Arc<DnsRecords>>,
    /// Magic DNS 绑定/运行状态（附加能力）。
    dns_status: Mutex<DnsStatus>,
    /// 系统级 DNS（Magic DNS 注册到宿主解析器）的状态。
    system_dns: Mutex<SystemDnsStatus>,
    stats: Stats,
}

impl AppState {
    fn new(policy: AppPortPolicy) -> Self {
        Self {
            policy,
            info: Mutex::new(None),
            tunnel: Mutex::new(Err("tunnel_not_established".into())),
            tun: Mutex::new(TunStatus::Disabled),
            tun_device: Mutex::new(None),
            prefix_route: Mutex::new(None),
            dns_records: Mutex::new(Arc::new(DnsRecords::default())),
            dns_status: Mutex::new(DnsStatus::Disabled),
            system_dns: Mutex::new(SystemDnsStatus::Disabled),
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

    fn system_dns_snapshot(&self) -> SystemDnsStatus {
        self.system_dns.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn set_system_dns(&self, status: SystemDnsStatus) {
        *self.system_dns.lock().unwrap_or_else(|e| e.into_inner()) = status;
    }

    fn ready_verdict(&self) -> ReadyVerdict {
        let tunnel = self.tunnel.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let tun = self.tun.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let dns = self.dns_status_snapshot();
        let system_dns = self.system_dns_snapshot();
        evaluate_ready(
            tunnel.as_ref().map(|_| ()).map_err(|s| s.as_str()),
            &tun,
            &dns,
            &system_dns,
        )
    }
}

/// 解析后的启动配置（全部来自环境变量）。
struct Config {
    http_port: u16,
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
    /// `VPN_SYSTEM_DNS`（默认 `auto`）：是否把 Magic DNS 按域注册到宿主解析器。
    system_dns: SystemDnsMode,
}

impl Config {
    fn from_env() -> Result<Self, String> {
        let http_port = parse_port_env("PORT", 8080)?;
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
        let system_dns = parse_mode(std::env::var("VPN_SYSTEM_DNS").ok().as_deref())?;
        Ok(Self {
            http_port,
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
            system_dns,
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

/// 本命名空间里 `<name>` 的 ifindex（`ip -o link show <name>`）；不存在/命令失败 → `None`。
async fn local_link_ifindex(link_name: &str) -> Option<u32> {
    let out = tokio::process::Command::new("ip")
        .args(["-o", "link", "show", link_name])
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_ip_link_ifindex(&text, link_name)
}

/// 宿主 `systemd-resolved` 自己枚举的链路表（`resolvectl status`），用于比对 ifindex。
async fn resolved_status_text() -> Option<String> {
    let out = tokio::process::Command::new("resolvectl")
        .args(["--no-ask-password", "status"])
        .output()
        .await
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).to_string())
}

/// 宿主解析器能不能被用来注册：`resolvectl` 可执行且 `systemd-resolved` 在回答。
async fn resolved_available() -> bool {
    resolved_status_text().await.is_some()
}

/// 执行一次 `resolvectl`（不经 shell）；失败时把输出归类，便于判定是否缺管理员授权。
async fn run_resolvectl(args: &[String]) -> Result<(), ClassifiedFailure> {
    let out = tokio::process::Command::new("resolvectl")
        .args(args)
        .output()
        .await
        .map_err(|e| ClassifiedFailure {
            needs_admin: false,
            message: format!("spawn resolvectl failed: {e}"),
        })?;
    if out.status.success() {
        return Ok(());
    }
    let mut text = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if text.is_empty() {
        text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    }
    Err(classify_failure(&text))
}

/// 按计划把 Magic DNS 按域注册到宿主解析器（`resolvectl` 三步：关默认路由 → 设域 → 设 DNS）。
async fn apply_resolvectl(plan: &ApplyPlan) -> Result<(), ClassifiedFailure> {
    for step in &plan.steps {
        run_resolvectl(step).await?;
    }
    Ok(())
}

/// 系统级 DNS 监督任务：等 TUN 与 Magic DNS 都就绪后，把 Magic DNS 按域注册到
/// 宿主解析器；退出或 TUN 消失时撤销。`off` 模式完全不碰系统 DNS。
async fn system_dns_supervisor(
    state: Arc<AppState>,
    cfg: Arc<Config>,
    mut shutdown: watch::Receiver<bool>,
) {
    if cfg.system_dns == SystemDnsMode::Off {
        state.set_system_dns(SystemDnsStatus::Disabled);
        return;
    }
    if !cfg.dns_enabled {
        state.set_system_dns(SystemDnsStatus::Skipped(
            "magic dns is disabled (VPN_DNS_ENABLED=false)".into(),
        ));
        return;
    }
    let required = cfg.system_dns == SystemDnsMode::Required;
    state.set_system_dns(SystemDnsStatus::Pending("waiting_for_tun_and_dns"));
    let mut backoff = Duration::from_secs(1);
    let mut applied_link: Option<String> = None;

    loop {
        if *shutdown.borrow() {
            break;
        }
        // 1. 只在 TUN 已配置、且 Magic DNS 已在监听时才能算注册地址。
        let tun_configured = matches!(
            *state.tun.lock().unwrap_or_else(|e| e.into_inner()),
            TunStatus::Configured { .. }
        );
        let dns_listen = match state.dns_status_snapshot() {
            DnsStatus::Listening(addr) => addr.parse::<SocketAddr>().ok(),
            _ => None,
        };
        let (Some(_), Some(listen_addr)) = (tun_configured.then_some(()), dns_listen) else {
            state.set_system_dns(SystemDnsStatus::Pending("waiting_for_tun_and_dns"));
            sleep_or_shutdown(&mut shutdown, Duration::from_millis(500)).await;
            continue;
        };
        // 2. 宿主是否有 systemd-resolved：没有则在 auto 下跳过（不阻塞 ready），
        //    required 下报失败。
        if !resolved_available().await {
            state.set_system_dns(match required {
                true => SystemDnsStatus::Failed {
                    message: "`resolvectl`/systemd-resolved is not available on the host".into(),
                    needs_admin: false,
                    required: true,
                },
                false => SystemDnsStatus::Skipped(
                    "`resolvectl`/systemd-resolved is not available on the host".into(),
                ),
            });
            return;
        }
        // 3. 只在宿主网络命名空间里注册：先拿本命名空间的 ifindex 与宿主 resolved
        //    自己枚举的链路表比对（同名同 ifindex 才允许）；拿不到任一信息则视为
        //    不能安全注册（不同 netns 会把 ifindex 指向宿主的另一个接口）。
        let local_ifindex = local_link_ifindex(&cfg.tun_name).await;
        let resolved_status = resolved_status_text().await;
        let sees_same_link = matches!(
            (local_ifindex, resolved_status.as_deref()),
            (Some(index), Some(status)) if resolved_sees_same_link(status, &cfg.tun_name, index)
        );
        if !sees_same_link {
            let reason = format!(
                "host systemd-resolved does not expose link {:?} with the same ifindex \
                 (app is not in the host network namespace, or the link is invisible to resolved)",
                cfg.tun_name
            );
            state.set_system_dns(match required {
                true => SystemDnsStatus::Failed {
                    message: reason,
                    needs_admin: false,
                    required: true,
                },
                false => SystemDnsStatus::Skipped(reason),
            });
            return;
        }
        // 4. 构造并执行注册计划。
        //    配置本身不成立（空域/非回环监听/非法域名）在 auto 下视为「无法注册」
        //    → Skipped；在 required 下是失败（用户显式要求系统级 DNS）。
        let plan = match plan_apply(&cfg.tun_name, listen_addr, &cfg.dns_domain) {
            Ok(p) => p,
            Err(e) => {
                now_log("system-dns", &format!("cannot register: {e}"));
                state.set_system_dns(match required {
                    true => SystemDnsStatus::Failed {
                        message: e,
                        needs_admin: false,
                        required: true,
                    },
                    false => SystemDnsStatus::Skipped(e),
                });
                return;
            }
        };
        match apply_resolvectl(&plan).await {
            Ok(()) => {
                state.set_system_dns(SystemDnsStatus::Applied {
                    backend: "systemd-resolved",
                    link: plan.link.clone(),
                    server: plan.server.clone(),
                    domain: plan.domain.clone(),
                });
                now_log(
                    "system-dns",
                    &format!(
                        "registered domain={} -> {} via link={} (default-route=no)",
                        plan.domain, plan.server, plan.link
                    ),
                );
                applied_link = Some(plan.link.clone());
                break;
            }
            Err(failure) => {
                let hint = if failure.needs_admin {
                    " (needs polkit/admin authorization for org.freedesktop.resolve1; \
                     run as root or grant a polkit rule)"
                } else {
                    ""
                };
                let message = format!("{}{}", failure.message, hint);
                now_log("system-dns", &format!("apply failed: {message}"));
                state.set_system_dns(SystemDnsStatus::Failed {
                    message,
                    needs_admin: failure.needs_admin,
                    required,
                });
                // auto 模式下缺管理员授权不会自己好转（每次都要重试无意义），
                // 只保留状态与日志，不阻塞、不空转。
                if !required && failure.needs_admin {
                    return;
                }
                sleep_or_shutdown(&mut shutdown, backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(10));
            }
        }
    }

    // 已注册后：保持到停机或 TUN 消失，然后撤销（不把系统解析器留在死地址上）。
    if let Some(link) = applied_link {
        loop {
            if *shutdown.borrow() {
                break;
            }
            let tun_configured = matches!(
                *state.tun.lock().unwrap_or_else(|e| e.into_inner()),
                TunStatus::Configured { .. }
            );
            if !tun_configured {
                break;
            }
            sleep_or_shutdown(&mut shutdown, Duration::from_secs(1)).await;
        }
        revert_system_dns(&state, &link).await;
    }
}

/// 撤销系统级 DNS 注册（`resolvectl revert <link>`），并更新状态。
async fn revert_system_dns(state: &AppState, link: &str) {
    let args = plan_revert(link);
    match run_resolvectl(&args).await {
        Ok(()) => {
            now_log("system-dns", &format!("reverted link={link}"));
            state.set_system_dns(SystemDnsStatus::Disabled);
        }
        Err(failure) => {
            now_log(
                "system-dns",
                &format!("revert link={link} failed: {}", failure.message),
            );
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

        // 必须先获本机主人批准（`tun_mode_approved`），再尝试打开设备；
        // 未批准时保持 fail-closed，不在 Standard 沙箱里尝试 /dev/net/tun。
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
        "mode": "tun",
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
        "dns": dns_status_json(&state),
        "system_dns": system_dns_json(&state),
        "stats": state.stats.snapshot_json(),
    });
    (StatusCode::OK, Json(body)).into_response()
}

fn system_dns_json(state: &AppState) -> serde_json::Value {
    let status = state.system_dns_snapshot();
    match &status {
        SystemDnsStatus::Disabled => serde_json::json!({ "status": "disabled" }),
        SystemDnsStatus::Pending(reason) => {
            serde_json::json!({ "status": "pending", "reason": reason })
        }
        SystemDnsStatus::Skipped(reason) => {
            serde_json::json!({ "status": "skipped", "reason": reason })
        }
        SystemDnsStatus::Applied {
            backend,
            link,
            server,
            domain,
        } => serde_json::json!({
            "status": "applied",
            "backend": backend,
            "link": link,
            "server": server,
            "domain": domain,
        }),
        SystemDnsStatus::Failed {
            message,
            needs_admin,
            required,
        } => serde_json::json!({
            "status": "failed",
            "error": message,
            "needs_admin": needs_admin,
            "required": required,
        }),
    }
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
/// 不递归、不转发；绑定失败写入 `dns_status`（`/_ready` 503）。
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
            "mode=tun instance_id={} endpoint_id={} http_port={} tun_name={} add_prefix_route={} dns_enabled={} dns_listen={} dns_domain={:?} system_dns={:?}",
            ctx.instance_id(),
            ctx.endpoint_id(),
            cfg.http_port,
            cfg.tun_name,
            cfg.add_prefix_route,
            cfg.dns_enabled,
            cfg.dns_listen,
            cfg.dns_domain,
            cfg.system_dns
        ),
    );

    let state = Arc::new(AppState::new(cfg.policy.clone()));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // 2. 信号监听：SIGTERM / ctrl-c 触发优雅清理。
    let sig_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        wait_for_shutdown_signal().await;
        let _ = sig_tx.send(true);
    });

    // 3. Magic DNS（附加能力）：默认监听 127.0.0.1:5353。
    //    `VPN_DNS_ENABLED=false` 时不启动（状态保持 Disabled，不影响 /_/ready）。
    //    系统级 DNS（`VPN_SYSTEM_DNS`，默认 `auto`）：TUN 与 Magic DNS 就绪后，把该域
    //    注册到宿主解析器（split DNS，不接管默认路由）。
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
    let system_dns_task = tokio::spawn(system_dns_supervisor(
        state.clone(),
        cfg.clone(),
        shutdown_rx.clone(),
    ));

    // 4. 网络 supervisor。
    let supervisor = tokio::spawn(net_supervisor(
        ctx.clone(),
        state.clone(),
        cfg.clone(),
        shutdown_rx.clone(),
    ));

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
    let _ = tokio::time::timeout(Duration::from_secs(2), system_dns_task).await;
    if let Some(t) = dns_task {
        t.abort();
    }
    stats_task.abort();
    remove_prefix_route(&state, &cfg.tun_name).await;
    state.tun_device.lock().unwrap_or_else(|e| e.into_inner()).take();
    // 进程退出前再确认一次撤销（supervisor 可能因超时没来得及完成）。
    if let SystemDnsStatus::Applied { link, .. } = state.system_dns_snapshot() {
        revert_system_dns(&state, &link).await;
    }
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
