//! `/_/ready` 状态判定（设计稿 §5 的 fail-closed 要求）：未批准、无权限、无设备时
//! 一律 503 并给出明确原因，绝不静默降级。

/// 运行模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Proxy,
    Tun,
}

impl Mode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::Proxy => "proxy",
            Mode::Tun => "tun",
        }
    }
}

/// `VPN_MODE`：`tun` 或 `proxy`，缺省/空为 `proxy`。
pub fn parse_mode(raw: Option<&str>) -> Result<Mode, String> {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("proxy") => Ok(Mode::Proxy),
        Some("tun") => Ok(Mode::Tun),
        Some(other) => Err(format!("VPN_MODE must be `tun` or `proxy`, got `{other}`")),
    }
}

/// TUN 设备状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunStatus {
    /// 非 tun 模式或尚未尝试。
    Disabled,
    /// 本机主人未批准 `tun` 沙箱 profile（`tun_mode_approved == false`）。
    NotApproved,
    /// 已批准但打开/配置失败（无 `CAP_NET_ADMIN`、Landlock 拒绝、内核不支持等）。
    OpenFailed(String),
    /// 设备已打开并配置完成。
    Configured {
        device: String,
        prefix_route: Option<String>,
    },
}

/// Magic DNS 绑定状态（附加能力；只在用户显式启用时才影响 `/_/ready`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsStatus {
    /// `VPN_DNS_ENABLED=false`：未启用 DNS，不影响 ready。
    Disabled,
    /// 已绑定 UDP+TCP 监听。
    Listening(String),
    /// 用户显式启用了 DNS 但绑定失败：`/_/ready` 应 503 并写明原因。
    BindFailed(String),
}

/// `/_/ready` 判定结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadyVerdict {
    pub ready: bool,
    pub status: u16,
    pub reason: String,
}

impl ReadyVerdict {
    fn ok(reason: impl Into<String>) -> Self {
        Self {
            ready: true,
            status: 200,
            reason: reason.into(),
        }
    }

    fn not_ready(reason: impl Into<String>) -> Self {
        Self {
            ready: false,
            status: 503,
            reason: reason.into(),
        }
    }

    /// 响应体：就绪写 `ready: <reason>`，未就绪写 `not ready: <reason>`。
    pub fn body(&self) -> String {
        if self.ready {
            format!("ready: {}", self.reason)
        } else {
            format!("not ready: {}", self.reason)
        }
    }
}

/// 判定 `/_/ready`（tun 模式下先报设备原因，再报隧道原因）：
/// - tun 且本机未批准 → `tun_mode_not_approved`；
/// - tun 且已批准但打开/配置失败 → `tun_device_open_denied: <err>`；
/// - 隧道未建立/被拒 → `tunnel_not_ready: <detail>`；
/// - 启用 Magic DNS 但绑定失败 → `dns_bind_failed: <err>`（用户显式要求的能力）；
/// - proxy：核心无流式接口时 503 `proxy_mode_requires_stream_api`；
/// - tun 设备就绪 + 隧道就绪（且 DNS 未启用或已就绪）→ 200。
pub fn evaluate_ready(
    mode: Mode,
    tunnel: Result<(), &str>,
    tun: &TunStatus,
    stream_api_available: bool,
    dns: &DnsStatus,
) -> ReadyVerdict {
    if mode == Mode::Tun {
        match tun {
            TunStatus::NotApproved => {
                return ReadyVerdict::not_ready(
                    "tun_mode_not_approved: tun_privileged_profile_not_approved (node owner must \
                     approve the tun sandbox profile for this app)",
                )
            }
            TunStatus::OpenFailed(err) => {
                return ReadyVerdict::not_ready(format!("tun_device_open_denied: {err}"))
            }
            TunStatus::Disabled | TunStatus::Configured { .. } => {}
        }
    }
    if let Err(err) = tunnel {
        return ReadyVerdict::not_ready(format!("tunnel_not_ready: {err}"));
    }
    if let DnsStatus::BindFailed(err) = dns {
        return ReadyVerdict::not_ready(format!("dns_bind_failed: {err}"));
    }
    match mode {
        Mode::Proxy => {
            if stream_api_available {
                ReadyVerdict::ok("proxy_ready")
            } else {
                ReadyVerdict::not_ready(
                    "proxy_mode_requires_stream_api: core NetService has no OpenStream; SOCKS5 \
                     CONNECT cannot carry a TCP byte stream without a userspace TCP stack",
                )
            }
        }
        Mode::Tun => match tun {
            TunStatus::Configured { device, .. } => {
                ReadyVerdict::ok(format!("tun_ready device={device}"))
            }
            TunStatus::NotApproved => ReadyVerdict::not_ready(
                "tun_mode_not_approved: tun_privileged_profile_not_approved",
            ),
            TunStatus::OpenFailed(err) => {
                ReadyVerdict::not_ready(format!("tun_device_open_denied: {err}"))
            }
            TunStatus::Disabled => ReadyVerdict::not_ready("tun_device_not_ready"),
        },
    }
}
