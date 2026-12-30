//! 系统级 DNS 集成（Magic DNS → 系统解析器）：让系统能直接解析成员设备名。
//!
//! 目标：把本进程的 Magic DNS 应答器按**单一域**（默认 `aisle`）注册进系统解析器，
//! 使 `ping6 <name>`、`curl`、浏览器等无需任何 per-app 配置即可解析成员名；同时
//! **绝不**把本进程 DNS 设为默认路由——其它域名仍走本机原有 DNS（split DNS）。
//!
//! 平台后端（首期 Linux `systemd-resolved`）：
//! - 通过 `resolvectl --no-ask-password` 在 TUN 链路上设置 `default-route no`、
//!   `domain <domain>`（search domain，裸名也能解析）、`dns <loopback:port>`；
//! - 退出/链路消失时 `resolvectl --no-ask-password revert <link>` 恢复链路默认值；
//! - `org.freedesktop.resolve1` 的配置方法默认受 polkit `auth_admin_keep` 保护：
//!   无管理员授权的环境会返回交互认证/拒绝错误，本模块把它分类为 `needs_admin`
//!   以便日志与 `/status` 给出可操作提示，不静默假装生效；
//! - 只在宿主网络命名空间里执行（比较 `/proc/self/ns/net` 与 `/proc/1/ns/net`）：
//!   在其它 netns 里 ifindex 指向宿主另一个接口，误配置会改错链路。
//!
//! 本模块只放可单测的纯逻辑（模式解析、命令计划、失败分类、状态枚举）；真正的
//! 子进程调用在 `main.rs`。

use std::net::{IpAddr, SocketAddr};
/// 环境变量 `VPN_SYSTEM_DNS` 的三种取值语义。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemDnsMode {
    /// `off`：完全不碰系统 DNS（与旧行为一致）。
    Off,
    /// `auto`（默认）：检测到支持的宿主解析器时尽力注册；不可用/无权限只记录状态，
    /// 不阻塞 `/_/ready`（Magic DNS 仍可用 `dig @127.0.0.1 -p <port>` 直接查）。
    Auto,
    /// `required`：必须注册成功；失败时 `/_/ready` 返回 503 `system_dns_failed`。
    Required,
}

/// 解析 `VPN_SYSTEM_DNS`。未设置/空 → `auto`。
pub fn parse_mode(raw: Option<&str>) -> Result<SystemDnsMode, String> {
    match raw.map(|s| s.trim().to_ascii_lowercase()) {
        None => Ok(SystemDnsMode::Auto),
        Some(s) if s.is_empty() => Ok(SystemDnsMode::Auto),
        Some(s) if matches!(s.as_str(), "off" | "false" | "0" | "no" | "disabled") => {
            Ok(SystemDnsMode::Off)
        }
        Some(s) if matches!(s.as_str(), "auto" | "best-effort") => Ok(SystemDnsMode::Auto),
        Some(s)
            if matches!(
                s.as_str(),
                "required" | "on" | "true" | "1" | "yes" | "systemd-resolved"
            ) =>
        {
            Ok(SystemDnsMode::Required)
        }
        Some(other) => Err(format!(
            "VPN_SYSTEM_DNS must be `off`, `auto` or `required`, got {other:?}"
        )),
    }
}

/// 一次系统 DNS 注册计划（按顺序执行的 `resolvectl` 参数表）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyPlan {
    pub link: String,
    /// 传给 `resolvectl dns` 的服务器写法（带端口时 `IP:PORT`，IPv6 带方括号）。
    pub server: String,
    pub domain: String,
    /// 每一步的 argv（不含可执行文件名）。顺序固定：先关默认路由，再设域，最后设 DNS。
    pub steps: Vec<Vec<String>>,
}

/// 把监听地址格式化成 `resolvectl dns` 接受的字符串。
/// 53 端口省略端口号（`127.0.0.1`）；其它端口写 `IP:PORT`，IPv6 写 `[IP]:PORT`。
pub fn server_argument(addr: SocketAddr) -> String {
    let port = addr.port();
    match addr.ip() {
        IpAddr::V4(v4) => {
            if port == 53 {
                v4.to_string()
            } else {
                format!("{v4}:{port}")
            }
        }
        IpAddr::V6(v6) => {
            if port == 53 {
                v6.to_string()
            } else {
                format!("[{v6}]:{port}")
            }
        }
    }
}

/// 构造「把 TUN 链路注册为 `<domain>` 的专用解析器」的命令计划。
///
/// 校验：链路名不能为空/含 `/`；监听地址必须是回环（系统解析器只能连到本机回环）；
/// 域名为合法的 DNS 域名（大小写不敏感，尾点被去掉）。
pub fn plan_apply(link: &str, listen: SocketAddr, domain: &str) -> Result<ApplyPlan, String> {
    let link = link.trim();
    if link.is_empty() || link.contains('/') || link.contains('\0') {
        return Err(format!("invalid TUN link name {link:?}"));
    }
    if !listen.ip().is_loopback() {
        return Err(format!(
            "VPN_DNS_LISTEN {listen} is not a loopback address; the system resolver can only \
             reach a loopback Magic DNS listener"
        ));
    }
    let domain = domain.trim().trim_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return Err(
            "VPN_DNS_DOMAIN is empty; a non-empty domain is required for system DNS integration"
                .into(),
        );
    }
    if !is_valid_domain(&domain) {
        return Err(format!("VPN_DNS_DOMAIN {domain:?} is not a valid DNS domain"));
    }
    let server = server_argument(listen);
    let steps = vec![
        vec![
            "--no-ask-password".to_string(),
            "default-route".to_string(),
            link.to_string(),
            "no".to_string(),
        ],
        vec![
            "--no-ask-password".to_string(),
            "domain".to_string(),
            link.to_string(),
            domain.clone(),
        ],
        vec![
            "--no-ask-password".to_string(),
            "dns".to_string(),
            link.to_string(),
            server.clone(),
        ],
    ];
    Ok(ApplyPlan {
        link: link.to_string(),
        server,
        domain,
        steps,
    })
}

/// 恢复链路默认 DNS 配置（撤销 `plan_apply` 写入的三项）。
pub fn plan_revert(link: &str) -> Vec<String> {
    vec![
        "--no-ask-password".to_string(),
        "revert".to_string(),
        link.trim().to_string(),
    ]
}

fn is_valid_domain(domain: &str) -> bool {
    if domain.len() > 253 {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

/// `resolvectl` 失败的分类结果：`needs_admin` 表示失败原因是缺少授权。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClassifiedFailure {
    pub needs_admin: bool,
    pub message: String,
}

/// 把 `resolvectl` 的错误输出归类，并保留给状态/日志的干净文本。
pub fn classify_failure(output: &str) -> ClassifiedFailure {
    let raw = output.trim();
    let message = if raw.is_empty() {
        "resolvectl failed without an error message".to_string()
    } else {
        raw.to_string()
    };
    let lower = raw.to_ascii_lowercase();
    let needs_admin = lower.contains("interactive authentication")
        || lower.contains("access denied")
        || lower.contains("permission denied")
        || lower.contains("not authorized")
        || lower.contains("access denied as the requested operation requires interactive");
    ClassifiedFailure {
        needs_admin,
        message,
    }
}

/// 宿主 `systemd-resolved` 看到的链路标识（`resolvectl status` 里 `Link <ifindex> (<name>)`）。
///
/// `resolvectl` 是 D-Bus 客户端：它总是去改**宿主 `resolved`** 的链路表，而链路名→ifindex
/// 的解析在调用方自己的网络命名空间里完成。如果 app 跑在另一个 netns（容器 / `unshare -Urn`），
/// 同名接口在本命名空间的 ifindex 与宿主不同，直接下发就会改错链路。
///
/// 因此注册前先拿 `resolvectl status`（宿主 `resolved` 自己枚举的链路表）与本地
/// `ip -o link show <name>` 的 ifindex 比对：两者必须同名且同 ifindex 才允许下发。
pub fn resolved_sees_same_link(
    resolved_status: &str,
    link_name: &str,
    local_ifindex: u32,
) -> bool {
    let name = link_name.trim();
    if name.is_empty() || local_ifindex == 0 {
        return false;
    }
    resolved_status.lines().any(|line| {
        let rest = line.trim_start();
        let Some(rest) = rest.strip_prefix("Link ") else {
            return false;
        };
        let Some(open) = rest.find('(') else {
            return false;
        };
        let Some(close) = rest[open + 1..].find(')') else {
            return false;
        };
        let index = rest[..open].trim().parse::<u32>().ok();
        let listed_name = &rest[open + 1..open + 1 + close];
        index == Some(local_ifindex) && listed_name == name
    })
}

/// 从 `ip -o link show <name>` 的输出里取 ifindex（形如 `2: aisle0: <...>`）。
pub fn parse_ip_link_ifindex(output: &str, link_name: &str) -> Option<u32> {
    let name = link_name.trim();
    output.lines().find_map(|line| {
        let mut parts = line.splitn(3, [':', '@']);
        let index = parts.next()?.trim().parse::<u32>().ok()?;
        let listed = parts.next()?.trim();
        (listed == name).then_some(index)
    })
}

/// 系统级 DNS 的运行时状态（`/status` 与 `/_/ready` 都读它）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SystemDnsStatus {
    /// 未启用（`VPN_SYSTEM_DNS=off` 或 Magic DNS 关闭）。
    #[default]
    Disabled,
    /// 等待前置条件（`waiting_for_tun` / `waiting_for_dns` / `starting`）。
    Pending(&'static str),
    /// `auto` 模式下跳过（无宿主解析器/不在宿主 netns/域名为空等）。
    Skipped(String),
    /// 已注册到宿主解析器。
    Applied {
        backend: &'static str,
        link: String,
        server: String,
        domain: String,
    },
    /// 注册失败。`required == true`（`VPN_SYSTEM_DNS=required`）时阻塞 `/_/ready`。
    Failed {
        message: String,
        needs_admin: bool,
        required: bool,
    },
}

impl SystemDnsStatus {
    /// 状态字符串（供 `/status` JSON 与日志）。
    pub fn as_str(&self) -> &'static str {
        match self {
            SystemDnsStatus::Disabled => "disabled",
            SystemDnsStatus::Pending(_) => "pending",
            SystemDnsStatus::Skipped(_) => "skipped",
            SystemDnsStatus::Applied { .. } => "applied",
            SystemDnsStatus::Failed { .. } => "failed",
        }
    }

    /// 是否为 `required` 模式下的失败（需要把 `/_/ready` 置为 503）。
    pub fn is_required_failure(&self) -> bool {
        matches!(
            self,
            SystemDnsStatus::Failed {
                required: true,
                ..
            }
        )
    }
}
