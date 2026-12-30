//! `/_/ready` 状态判定（设计稿 §5 的 fail-closed 要求）：未批准、无权限、无设备时
//! 一律 503 并给出明确原因，绝不静默降级。

use crate::system_dns::SystemDnsStatus;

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

/// 判定 `/_/ready`（纯 TUN 三层 VPN；先报设备原因，再报隧道原因）：
/// - 本机主人未批准 `tun` 沙箱 profile → `tun_mode_not_approved`；
/// - 已批准但打开/配置失败 → `tun_device_open_denied: <err>`；
/// - 尚未配置设备 → `tun_device_not_ready`；
/// - 隧道未建立/被拒 → `tunnel_not_ready: <detail>`；
/// - 启用 Magic DNS 但绑定失败 → `dns_bind_failed: <err>`（用户显式要求的能力）；
/// - 显式要求系统级 DNS（`VPN_SYSTEM_DNS=required`）但注册失败 → `system_dns_failed: <err>`；
///   `auto` 模式下注册失败/跳过不阻塞 ready（Magic DNS 仍可直接按地址查询）；
/// - 设备就绪 + 隧道就绪（且 DNS 未启用或已就绪）→ 200。
pub fn evaluate_ready(
    tunnel: Result<(), &str>,
    tun: &TunStatus,
    dns: &DnsStatus,
    system_dns: &SystemDnsStatus,
) -> ReadyVerdict {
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
        TunStatus::Disabled => return ReadyVerdict::not_ready("tun_device_not_ready"),
        TunStatus::Configured { .. } => {}
    }
    if let Err(err) = tunnel {
        return ReadyVerdict::not_ready(format!("tunnel_not_ready: {err}"));
    }
    if let DnsStatus::BindFailed(err) = dns {
        return ReadyVerdict::not_ready(format!("dns_bind_failed: {err}"));
    }
    if let SystemDnsStatus::Failed {
        message,
        required: true,
        ..
    } = system_dns
    {
        return ReadyVerdict::not_ready(format!("system_dns_failed: {message}"));
    }
    match tun {
        TunStatus::Configured { device, .. } => {
            ReadyVerdict::ok(format!("tun_ready device={device}"))
        }
        _ => ReadyVerdict::not_ready("tun_device_not_ready"),
    }
}
