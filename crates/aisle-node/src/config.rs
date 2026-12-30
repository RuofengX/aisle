//! `aisled` 命令行参数与 `config.json` 解析（兼容 `aisle dev` 的 `NodeConfigFile`）。
//!
//! 规则：
//! - CLI 只接受 `--config`（必填）、`--state-dir`、`--data-dir`（支持 `--k v` 与 `--k=v`），未知参数直接拒绝；
//! - `config.json` 用 serde 反序列化，忽略未知字段，缺失字段给合理默认值；
//! - `admin_socket` 未给出时默认 `<state_dir>/aisled.sock`。

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// 严格 CLI 参数解析结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliArgs {
    pub config: PathBuf,
    pub state_dir: Option<PathBuf>,
    pub data_dir: Option<PathBuf>,
}

pub const USAGE: &str = "Usage: aisled --config <config.json> [--state-dir <dir>] [--data-dir <dir>]\n";

/// 手写严格参数解析：拒绝任何未列出的旗标或多余位置参数。
/// 返回 `Ok(None)` 表示请求了 `--help`。
pub fn parse_cli_args<I, S>(args: I) -> Result<Option<CliArgs>, String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut iter = args.into_iter().map(Into::into).peekable();
    let mut config: Option<PathBuf> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;

    fn take_value(
        inline: Option<String>,
        iter: &mut std::iter::Peekable<impl Iterator<Item = String>>,
        flag: &str,
    ) -> Result<String, String> {
        if let Some(v) = inline {
            if v.is_empty() {
                return Err(format!("{flag} value must not be empty"));
            }
            return Ok(v);
        }
        match iter.next() {
            Some(v) if !v.starts_with("--") && !v.is_empty() => Ok(v),
            _ => Err(format!("{flag} requires a value")),
        }
    }

    while let Some(arg) = iter.next() {
        if arg == "--help" || arg == "-h" {
            return Ok(None);
        }
        let (flag, inline) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())),
            None => (arg.clone(), None),
            Some(_) => return Err(format!("unexpected argument: {arg}")),
        };
        match flag.as_str() {
            "--config" => {
                if config.is_some() {
                    return Err("--config specified more than once".to_string());
                }
                config = Some(PathBuf::from(take_value(inline, &mut iter, "--config")?));
            }
            "--state-dir" => {
                if state_dir.is_some() {
                    return Err("--state-dir specified more than once".to_string());
                }
                state_dir = Some(PathBuf::from(take_value(inline, &mut iter, "--state-dir")?));
            }
            "--data-dir" => {
                if data_dir.is_some() {
                    return Err("--data-dir specified more than once".to_string());
                }
                data_dir = Some(PathBuf::from(take_value(inline, &mut iter, "--data-dir")?));
            }
            _ => return Err(format!("unknown argument: {arg}")),
        }
    }

    let config = config.ok_or_else(|| format!("missing required --config\n{USAGE}"))?;
    Ok(Some(CliArgs { config, state_dir, data_dir }))
}

fn default_listen_addr() -> String {
    "127.0.0.1:0".to_string()
}
fn default_network_name() -> String {
    "aisle".to_string()
}
fn default_token_ttl() -> u64 {
    600
}

/// `config.json` 内容。字段与 `aisle-cli::dev::NodeConfigFile` 对齐，未知字段忽略。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonConfig {
    #[serde(default)]
    pub node_index: u32,
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub endpoint_id: String,
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    #[serde(default)]
    pub admin_socket: PathBuf,
    #[serde(default)]
    pub data_dir: PathBuf,
    #[serde(default)]
    pub node_key_file: PathBuf,
    #[serde(default)]
    pub member_token_file: Option<PathBuf>,
    #[serde(default)]
    pub member_table_file: Option<PathBuf>,
    #[serde(default)]
    pub members_dir: Option<PathBuf>,
    #[serde(default = "default_network_name")]
    pub network_name: String,
    #[serde(default)]
    pub root_key_file: Option<PathBuf>,
    #[serde(default)]
    pub root_public_key_hex: Option<String>,
    #[serde(default)]
    pub relay_urls: Vec<String>,
    #[serde(default)]
    pub instance_ids: Vec<String>,
    #[serde(default = "default_token_ttl")]
    pub token_ttl_seconds: u64,
    /// 开发 Raft 数据分片组数（group_id 1..=K，控制组固定 group_id=0）。
    /// `None` 或 0 使用默认 8 个数据分片组。
    #[serde(default)]
    pub raft_groups: Option<u32>,
    /// 受信任发布者公钥列表：每项为 32 字节 Ed25519 公钥 hex（64 字符）或标准 Minisign 公钥盒文本。
    #[serde(default)]
    pub trusted_publisher_keys: Vec<String>,
    /// `aisle-svc` PresenceLease 租约 TTL（毫秒），默认 30000ms；后台按 TTL/5（500ms..5s）续签。
    #[serde(default)]
    pub svc_lease_ttl_ms: Option<u64>,
    /// 本机实例心跳租约有效期（毫秒），默认 90000ms；停止心跳超过该窗口后不再续签服务租约。
    #[serde(default)]
    pub instance_lease_ttl_ms: Option<u64>,
    /// 虚拟 IPv6 网络前缀（高 64 位）。`None` 时用
    /// `aisle_net::derive_virtual_prefix(network_name, member_root_public)` 从网络名 + 成员根公钥
    /// 确定性派生（同集群所有节点算出同一值）；`aisle dev up` 会把同一值显式写入三节点配置。
    #[serde(default)]
    pub virtual_prefix: Option<u64>,
    /// L3 端口白名单（`docs/prd/vpn-app.md` §4.3）：允许通过的 TCP 目的端口。
    /// 默认空 = 拒绝全部 TCP；仅在发送侧与送达侧强制，中间转发跳不按端口过滤。
    #[serde(default)]
    pub vpn_allowed_tcp_ports: Vec<u16>,
    /// 允许通过的 UDP 目的端口（默认空 = 拒绝全部 UDP）。
    #[serde(default)]
    pub vpn_allowed_udp_ports: Vec<u16>,
    /// 是否允许 ICMPv6（默认允许，便于调试）。
    #[serde(default)]
    pub vpn_allow_icmpv6: Option<bool>,
    /// 是否启用了 `tun` 沙箱 profile 的本机批准开关；默认 false（保持标准沙箱）。
    #[serde(default)]
    pub approve_tun_profile: bool,
    /// 本机主人显式批准的 `tun` profile app_id 允许列表（与 `approve_tun_profile` 同为真才生效）。
    #[serde(default)]
    pub approved_tun_apps: Vec<String>,
    /// 本机主人预先批准的高危能力：`app_id`（或 `instance_id`）→ 能力串列表
    /// （如 `"net:l3"` / `"shell"`）。命中时 `register_instance` 直接把对应
    /// `pending_rights` 签入令牌（不再进待审批队列），仍受 `requires_capability_approval`
    /// 的 TTL 上限约束（`net:l3`/`shell` 上限 900s）；未命中仍需审批。
    ///
    /// 这是管理员对特定应用的**显式预批准**（写在节点本机配置，不是应用自报），
    /// 用于无人值守的发布流水线；默认空 = 一切高危能力都走人工审批。
    #[serde(default)]
    pub preapproved_capabilities: std::collections::BTreeMap<String, Vec<String>>,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            node_index: 0,
            node_id: String::new(),
            endpoint_id: String::new(),
            listen_addr: default_listen_addr(),
            admin_socket: PathBuf::new(),
            data_dir: PathBuf::new(),
            node_key_file: PathBuf::new(),
            member_token_file: None,
            member_table_file: None,
            members_dir: None,
            network_name: default_network_name(),
            root_key_file: None,
            root_public_key_hex: None,
            relay_urls: Vec::new(),
            instance_ids: Vec::new(),
            token_ttl_seconds: default_token_ttl(),
            raft_groups: None,
            trusted_publisher_keys: Vec::new(),
            svc_lease_ttl_ms: None,
            instance_lease_ttl_ms: None,
            virtual_prefix: None,
            vpn_allowed_tcp_ports: Vec::new(),
            vpn_allowed_udp_ports: Vec::new(),
            vpn_allow_icmpv6: None,
            approve_tun_profile: false,
            approved_tun_apps: Vec::new(),
            preapproved_capabilities: std::collections::BTreeMap::new(),
        }
    }
}

/// 应用 CLI 覆盖与默认值之后的最终运行配置。
#[derive(Debug, Clone)]
pub struct ResolvedConfig {
    pub config_path: PathBuf,
    pub state_dir: PathBuf,
    pub data_dir: PathBuf,
    pub inner: DaemonConfig,
}

impl ResolvedConfig {
    pub fn admin_socket(&self) -> PathBuf {
        if self.inner.admin_socket.as_os_str().is_empty() {
            self.state_dir.join("aisled.sock")
        } else {
            self.inner.admin_socket.clone()
        }
    }

    pub fn node_key_file(&self) -> PathBuf {
        if self.inner.node_key_file.as_os_str().is_empty() {
            self.state_dir.join("node.key")
        } else {
            self.inner.node_key_file.clone()
        }
    }

    pub fn instance_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = Vec::new();
        for raw in self.inner.instance_ids.iter().cloned().chain(std::iter::once("default".to_string())) {
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() {
                continue;
            }
            if !ids.contains(&trimmed) {
                ids.push(trimmed);
            }
        }
        ids
    }

    pub fn node_id(&self, endpoint_hex: &str) -> String {
        if self.inner.node_id.trim().is_empty() {
            format!("node-{}", &endpoint_hex[..16.min(endpoint_hex.len())])
        } else {
            self.inner.node_id.clone()
        }
    }

    /// 读取 `config.json` 并套用 CLI 的 `--state-dir` / `--data-dir` 覆盖。
    pub fn load(cli: &CliArgs) -> Result<Self, String> {
        let text = fs::read_to_string(&cli.config)
            .map_err(|e| format!("cannot read config {}: {e}", cli.config.display()))?;
        let mut inner: DaemonConfig = serde_json::from_str(&text)
            .map_err(|e| format!("invalid JSON in config {}: {e}", cli.config.display()))?;

        let state_dir = cli.state_dir.clone().or_else(|| {
            cli.config
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
        })
        .unwrap_or_else(|| PathBuf::from("."));

        let data_dir = cli.data_dir.clone().or_else(|| {
            if inner.data_dir.as_os_str().is_empty() { None } else { Some(inner.data_dir.clone()) }
        }).unwrap_or_else(|| state_dir.join("data"));
        inner.data_dir = data_dir.clone();

        Ok(Self {
            config_path: cli.config.clone(),
            state_dir,
            data_dir,
            inner,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_cli_rejects_unknown_and_duplicate_flags() {
        let ok = parse_cli_args(["--config", "a.json", "--state-dir=/s", "--data-dir", "/d"])
            .unwrap()
            .unwrap();
        assert_eq!(ok.config, PathBuf::from("a.json"));
        assert_eq!(ok.state_dir, Some(PathBuf::from("/s")));
        assert_eq!(ok.data_dir, Some(PathBuf::from("/d")));

        assert!(parse_cli_args(["--config", "a.json", "--bogus", "1"]).is_err());
        assert!(parse_cli_args(["--config", "a.json", "extra"]).is_err());
        assert!(parse_cli_args(["--config", "a.json", "--config", "b.json"]).is_err());
        assert!(parse_cli_args(["--state-dir", "/s"]).is_err());
        assert!(parse_cli_args(["--help"]).unwrap().is_none());
    }

    #[test]
    fn dev_config_json_ignores_extra_fields() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = tmp.path().join("config.json");
        fs::write(
            &cfg,
            serde_json::to_vec(&serde_json::json!({
                "node_index": 1,
                "node_id": "dev-node-1",
                "endpoint_id": "ab".repeat(32),
                "listen_addr": "127.0.0.1:12345",
                "admin_socket": tmp.path().join("aisled.sock"),
                "data_dir": tmp.path().join("data"),
                "node_key_file": tmp.path().join("node.key"),
                "member_token_file": tmp.path().join("member.biscuit"),
                "member_table_file": tmp.path().join("members.json"),
                "members_dir": tmp.path().join("members"),
                "future_field_from_cli": 42
            })).unwrap(),
        ).unwrap();
        let resolved = ResolvedConfig::load(&CliArgs {
            config: cfg.clone(),
            state_dir: Some(tmp.path().to_path_buf()),
            data_dir: Some(tmp.path().join("data")),
        }).unwrap();
        assert_eq!(resolved.inner.node_id, "dev-node-1");
        assert_eq!(resolved.admin_socket(), tmp.path().join("aisled.sock"));
        assert!(resolved.instance_ids().contains(&"default".to_string()));
    }
}
