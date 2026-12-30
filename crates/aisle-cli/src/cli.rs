//! `aisle` 命令行树定义与本地参数校验。
//!
//! 约定：
//! - 发布与运维统一走 `aisle app ...`；**不存在** `aisle compose` 子命令或任何别名。
//! - 口令（网络根钥、Minisign 私钥）只允许交互式读取，不提供命令行参数或环境变量入口。
//! - `aisle kv proxy` 只允许绑定 `127.0.0.1` 或本机 Unix socket。

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::error::{CliError, CliResult};

/// 全局选项（所有子命令可用）。
#[derive(Debug, Clone, Args, Default)]
pub struct GlobalArgs {
    /// 状态目录（默认 `$AISLE_STATE_DIR`，否则平台用户状态目录）
    #[arg(long, global = true, value_name = "DIR", env = "AISLE_STATE_DIR")]
    pub state_dir: Option<PathBuf>,

    /// 本机 aisled 管理 socket / 命名管道路径（默认 `<state-dir>/aisled.sock`）
    #[arg(long, global = true, value_name = "PATH", env = "AISLE_SOCKET")]
    pub socket: Option<PathBuf>,

    /// 强制纯文本输出（非 TTY 时自动启用，不打开 TUI）
    #[arg(long, global = true)]
    pub plain: bool,
}

/// 根治理操作的授权参数。
///
/// 根钥口令只能交互式输入；`--root-key-file` 只指定存放根钥的加密文件路径。
#[derive(Debug, Clone, Args, Default)]
pub struct RootAuthArgs {
    /// 根钥文件路径（口令会交互式提示输入，不写在命令行或环境变量里）
    #[arg(long, value_name = "PATH")]
    pub root_key_file: Option<PathBuf>,

    /// 明确确认：本次操作需要根钥授权
    #[arg(long)]
    pub confirm_root: bool,
}

#[derive(Debug, Parser)]
#[command(
    name = "aisle",
    version,
    about = "aisle：局域网共识 / 组网 / ACL 底座的命令行工具",
    propagate_version = true,
    disable_help_subcommand = true
)]
pub struct Cli {
    #[command(flatten)]
    pub global: GlobalArgs,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// 创建网络：生成网络根钥、地址前缀与初始配置
    Init(InitArgs),

    /// 用网络描述与成员令牌加入网络
    Join(JoinArgs),

    /// 启动本机 aisled 守护进程（systemd / launchd / Windows 服务）
    Up(UpArgs),

    /// 停止本机 aisled 守护进程
    Down(DownArgs),

    /// 查看本机节点身份、在线成员、relay / 发现方式与运行状态
    Status(StatusArgs),

    /// 通过底层加密通道探测到目标节点的往返时延
    Ping(PingArgs),

    /// 成员管理：查看成员与吊销
    Member(MemberArgs),

    /// 能力令牌管理：签发 / 查看 / 吊销 Biscuit 能力令牌
    Cap(CapArgs),

    /// 发布与运维：publish / status / logs / rollback / down
    App(AppArgs),

    /// kv 高速缓存：本机回环 Redis 兼容代理
    Kv(KvArgs),

    /// 本机节点标签：设置 / 查看
    Node(NodeArgs),

    /// 单机三节点开发环境（各自独立配置、密钥与成员令牌）
    Dev(DevArgs),

    /// 根钥与开发者发布钥管理（Minisign Ed25519）
    Key(KeyArgs),
}

// ---------------------------------------------------------------------------
// init / join
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, ValueEnum)]
pub enum WrapMode {
    /// 仅用口令加密包裹根钥（age scrypt，默认）
    Password,
    /// 仅用硬件钥匙包裹根钥
    Hardware,
    /// 口令与硬件钥匙分别包裹同一根钥
    Both,
}

#[derive(Debug, Clone, Args)]
pub struct InitArgs {
    /// 网络名（信任边界名称）
    #[arg(long, value_name = "NAME")]
    pub name: String,

    /// 虚拟 IPv6 网络前缀（高 64 位，例如 fd00:aisle::/64 的 64 位前缀）
    #[arg(long, value_name = "PREFIX")]
    pub prefix: Option<String>,

    /// 根钥包裹方式；口令始终交互式读取
    #[arg(long, value_enum, default_value_t = WrapMode::Password)]
    pub wrap: WrapMode,

    /// 输出公开网络描述与入网材料到指定文件
    #[arg(long, value_name = "PATH")]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Clone, Args)]
pub struct JoinArgs {
    /// 网络描述文件（由 `aisle init` 输出的公开材料）
    #[arg(long, value_name = "PATH")]
    pub desc: PathBuf,

    /// 引导节点地址（可重复）
    #[arg(long, value_name = "ADDR")]
    pub bootstrap: Vec<String>,

    /// 成员令牌 Biscuit 文件的路径（不从命令行直接传令牌文本）
    #[arg(long, value_name = "PATH")]
    pub member_token_file: Option<PathBuf>,

    /// 本节点可读名
    #[arg(long, value_name = "NAME")]
    pub name: Option<String>,
}

// ---------------------------------------------------------------------------
// up / down / status / ping
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Args, Default)]
pub struct UpArgs {
    /// 前台运行而不是交给系统服务管理器
    #[arg(long)]
    pub foreground: bool,
}

#[derive(Debug, Clone, Args, Default)]
pub struct DownArgs {
    /// 强制停止（忽略未能优雅退出的进程）
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Clone, Args, Default)]
pub struct StatusArgs {
    /// 持续订阅状态变化（TTY 下用 ratatui TUI，非 TTY 用纯文本）
    #[arg(long)]
    pub watch: bool,
}

#[derive(Debug, Clone, Args)]
pub struct PingArgs {
    /// 目标节点（EndpointId 或节点名）
    #[arg(value_name = "TARGET")]
    pub target: String,

    /// 探测次数
    #[arg(long, default_value_t = 4)]
    pub count: u32,

    /// 单次探测超时
    #[arg(long, value_name = "DURATION", default_value = "3s", value_parser = parse_duration)]
    pub timeout: Duration,
}

// ---------------------------------------------------------------------------
// member / cap
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Args)]
pub struct MemberArgs {
    #[command(subcommand)]
    pub command: MemberCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum MemberCommand {
    /// 列出成员（含组标签与有效期）
    List(MemberListArgs),

    /// 吊销指定节点（根钥签发吊销声明并加入吊销集）
    Revoke(MemberRevokeArgs),
}

#[derive(Debug, Clone, Args, Default)]
pub struct MemberListArgs {
    /// 只显示包含该组标签的成员
    #[arg(long, value_name = "GROUP")]
    pub group: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct MemberRevokeArgs {
    /// 要吊销的节点（EndpointId 或节点名）
    #[arg(value_name = "NODE")]
    pub node: String,

    /// 吊销原因（写入审计记录，不含任何密钥材料）
    #[arg(long, value_name = "TEXT")]
    pub reason: Option<String>,

    #[command(flatten)]
    pub root: RootAuthArgs,
}

#[derive(Debug, Clone, Args)]
pub struct CapArgs {
    #[command(subcommand)]
    pub command: CapCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum CapCommand {
    /// 给指定应用实例签发 Biscuit 能力令牌
    Grant(CapGrantArgs),

    /// 查看已签发的能力令牌摘要（不输出令牌正文）
    List(CapListArgs),

    /// 吊销已签发的能力令牌
    Revoke(CapRevokeArgs),
}

#[derive(Debug, Clone, Args)]
pub struct CapGrantArgs {
    /// 应用实例标识（`AISLE_INSTANCE_ID`）
    #[arg(value_name = "INSTANCE")]
    pub instance: String,

    /// 权限右项 `<资源命名空间>:<操作>`，可重复
    #[arg(long = "right", value_name = "NS:OP", required = true)]
    pub rights: Vec<String>,

    /// 能力令牌有效期
    #[arg(long, value_name = "DURATION", default_value = "900s", value_parser = parse_duration)]
    pub ttl: Duration,
}

#[derive(Debug, Clone, Args, Default)]
pub struct CapListArgs {
    /// 只看指定应用实例
    #[arg(value_name = "INSTANCE")]
    pub instance: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct CapRevokeArgs {
    /// 吊销标识（Biscuit `revocation_identifiers()` 的十六进制表示）
    #[arg(value_name = "ID")]
    pub token_id: String,

    /// 仅本机吊销还是同步广播给网络成员
    #[arg(long)]
    pub broadcast: bool,
}

// ---------------------------------------------------------------------------
// app
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Args)]
pub struct AppArgs {
    #[command(subcommand)]
    pub command: AppCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum AppCommand {
    /// 发布编排应用：默认读取 ./compose.yaml，打包签名源码并触发构建部署
    Publish(AppPublishArgs),

    /// 查看各服务 / Revision 在目标节点的状态与健康
    Status(AppStatusArgs),

    /// 聚合查看各节点运行日志
    Logs(AppLogsArgs),

    /// 把 traffic 权重切回指定旧 Revision
    Rollback(AppRollbackArgs),

    /// 按编排文件或应用名停止并下线服务实例
    Down(AppDownArgs),

    /// 非 TUI 能力审批：批准/拒绍指定应用或实例的待审批权限申请
    Approve(AppApproveArgs),
}

#[derive(Debug, Clone, Args)]
pub struct AppApproveArgs {
    /// 应用标识（与 --instance 二选一）
    #[arg(value_name = "APP", conflicts_with = "instance")]
    pub app: Option<String>,

    /// 实例标识（精确到单个实例；与 APP 二选一）
    #[arg(long, value_name = "INSTANCE", conflicts_with = "app")]
    pub instance: Option<String>,

    /// 批准的有效期（秒）；0 用核心默认 TTL，高危能力上限 900s
    #[arg(long, value_name = "SECS", default_value_t = 900)]
    pub ttl: u64,

    /// 拒绍而不是批准
    #[arg(long)]
    pub deny: bool,
}

#[derive(Debug, Clone, Args)]
pub struct AppPublishArgs {
    /// 编排文件（Compose Spec 子集 + `x-aisle`）
    #[arg(short = 'f', long = "file", value_name = "PATH", default_value = "compose.yaml")]
    pub file: PathBuf,

    /// 只发布并写入期望状态，不等所有目标 Revision Ready 就退出
    #[arg(long)]
    pub no_wait: bool,

    /// 不打包离线 vendor 依赖包（默认开启，确保局域网内可离线构建）
    #[arg(long)]
    pub no_vendor: bool,

    /// 开发者 Minisign 私钥文件（口令交互式读取）
    #[arg(long, value_name = "PATH")]
    pub key: Option<PathBuf>,

    /// 不打开 TUI（等价于非 TTY 时的纯文本模式）
    #[arg(long)]
    pub no_tui: bool,
}

#[derive(Debug, Clone, Args, Default)]
pub struct AppStatusArgs {
    /// 应用名（不填则显示全部已发布应用）
    #[arg(value_name = "APP")]
    pub app: Option<String>,

    /// 持续订阅状态变化
    #[arg(long)]
    pub watch: bool,
}

#[derive(Debug, Clone, Args, Default)]
pub struct AppLogsArgs {
    /// 服务名（不填则聚合全部服务）
    #[arg(value_name = "SERVICE")]
    pub service: Option<String>,

    /// 持续跟随日志流
    #[arg(short = 'f', long = "follow")]
    pub follow: bool,

    /// 每个服务只显示最近 N 行
    #[arg(long, value_name = "N", default_value_t = 200)]
    pub tail: u32,
}

#[derive(Debug, Clone, Args)]
pub struct AppRollbackArgs {
    /// 应用名
    #[arg(value_name = "APP")]
    pub app: String,

    /// 要切回流量的旧 Revision
    #[arg(value_name = "REVISION")]
    pub revision: String,
}

#[derive(Debug, Clone, Args, Default)]
pub struct AppDownArgs {
    /// 按编排文件停止并下线其中声明的全部服务
    #[arg(short = 'f', long = "file", value_name = "PATH", conflicts_with = "app")]
    pub file: Option<PathBuf>,

    /// 按应用名停止并下线
    #[arg(value_name = "APP")]
    pub app: Option<String>,

    /// 一并删除应用数据目录（默认保留数据）
    #[arg(long)]
    pub purge_data: bool,
}

// ---------------------------------------------------------------------------
// kv / node / dev / key
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Args)]
pub struct KvArgs {
    #[command(subcommand)]
    pub command: KvCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum KvCommand {
    /// 在本机回环开启标准 Redis 兼容代理，供 redis-cli 等外部工具使用
    Proxy(KvProxyArgs),
}

#[derive(Debug, Clone, Args)]
pub struct KvProxyArgs {
    /// 目标缓存节点（EndpointId 或节点名）
    #[arg(long, value_name = "NODE")]
    pub target: String,

    /// 本机回环 TCP 端口（与 `--unix-socket` 二选一）
    #[arg(long, value_name = "PORT", conflicts_with = "unix_socket")]
    pub local_port: Option<u16>,

    /// 本机 Unix socket 路径（与 `--local-port` 二选一）
    #[arg(long, value_name = "PATH")]
    pub unix_socket: Option<PathBuf>,

    /// 监听地址；只允许回环地址（默认 127.0.0.1，绝不监听非本机地址）
    #[arg(long, value_name = "ADDR", default_value = "127.0.0.1")]
    pub bind: IpAddr,
}

#[derive(Debug, Clone, Args)]
pub struct NodeArgs {
    #[command(subcommand)]
    pub command: NodeCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum NodeCommand {
    /// 本机节点标签：set / get
    Label(NodeLabelArgs),
}

#[derive(Debug, Clone, Args)]
pub struct NodeLabelArgs {
    #[command(subcommand)]
    pub command: NodeLabelCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum NodeLabelCommand {
    /// 设置本机标签（如 gpu=true），供放置策略筛选
    Set(NodeLabelSetArgs),

    /// 查看本机标签
    Get(NodeLabelGetArgs),
}

#[derive(Debug, Clone, Args)]
pub struct NodeLabelSetArgs {
    /// `KEY=VALUE`，可重复
    #[arg(value_name = "KEY=VALUE", required = true)]
    pub labels: Vec<String>,
}

#[derive(Debug, Clone, Args)]
pub struct NodeLabelGetArgs {
    /// 只查询单个标签键
    #[arg(value_name = "KEY")]
    pub key: Option<String>,
}

#[derive(Debug, Clone, Args)]
pub struct DevArgs {
    #[command(subcommand)]
    pub command: DevCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum DevCommand {
    /// 拉起 N 个隔离的 aisled 节点（默认 3，满足 Raft voters >= 3）
    Up(DevUpArgs),

    /// 停止并清理本机开发环境节点进程
    Down(DevDownArgs),
}

#[derive(Debug, Clone, Args)]
pub struct DevUpArgs {
    /// 节点数（必须 >= 3：强一致组 voter 数下限）
    #[arg(long, default_value_t = 3)]
    pub nodes: u32,

    /// aisled 二进制路径（默认在 PATH 中查找 `aisled`）
    #[arg(long, value_name = "PATH", default_value = "aisled")]
    pub aisled_bin: PathBuf,

    /// 健康等待总超时
    #[arg(long, value_name = "DURATION", default_value = "10s", value_parser = parse_duration)]
    pub timeout: Duration,

    /// 每个节点分配一个回环端口（从该基端口开始递增）
    #[arg(long, default_value_t = 7300)]
    pub base_port: u16,
}

#[derive(Debug, Clone, Args, Default)]
pub struct DevDownArgs {
    /// 一并删除各节点状态目录（默认保留）
    #[arg(long)]
    pub purge: bool,
}

#[derive(Debug, Clone, Args)]
pub struct KeyArgs {
    #[command(subcommand)]
    pub command: KeyCommand,
}

#[derive(Debug, Clone, Subcommand)]
pub enum KeyCommand {
    /// 生成开发者 Minisign Ed25519 发布钥（私钥文件口令交互式读取）
    Generate(KeyGenerateArgs),

    /// 查看开发者发布钥公钥
    Show(KeyShowArgs),
}

#[derive(Debug, Clone, Args)]
pub struct KeyGenerateArgs {
    /// 输出私钥文件路径（口令交互式读取，绝不写到命令行参数）
    #[arg(long, value_name = "PATH")]
    pub secret_key: PathBuf,

    /// 输出公钥文件路径
    #[arg(long, value_name = "PATH")]
    pub public_key: PathBuf,

    /// 覆盖已有的密钥文件
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Clone, Args)]
pub struct KeyShowArgs {
    /// 公钥文件路径
    #[arg(long, value_name = "PATH")]
    pub public_key: PathBuf,
}

// ---------------------------------------------------------------------------
// 解析与校验
// ---------------------------------------------------------------------------

/// 解析 `s` 形式的时长：支持 `ms` / `s` / `m` / `h` 后缀，纯数字视为秒。
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("时长不能为空".into());
    }
    let (num, unit) = match s.find(|c: char| !c.is_ascii_digit() && c != '.') {
        Some(idx) => s.split_at(idx),
        None => (s, "s"),
    };
    let value: f64 = num
        .parse()
        .map_err(|_| format!("无法解析时长 `{s}`，示例：`900s`、`15m`、`1h`"))?;
    if value <= 0.0 || !value.is_finite() {
        return Err(format!("时长 `{s}` 必须大于 0"));
    }
    let millis = match unit {
        "ms" => value,
        "s" => value * 1_000.0,
        "m" => value * 60_000.0,
        "h" => value * 3_600_000.0,
        other => return Err(format!("未知时长单位 `{other}`，可用 ms / s / m / h")),
    };
    Ok(Duration::from_millis(millis as u64))
}

impl Cli {
    /// 规范化子命令路径，例如 `app publish`、`dev up`、`member list`。
    pub fn command_path(&self) -> String {
        match &self.command {
            Command::Init(_) => "init".into(),
            Command::Join(_) => "join".into(),
            Command::Up(_) => "up".into(),
            Command::Down(_) => "down".into(),
            Command::Status(_) => "status".into(),
            Command::Ping(_) => "ping".into(),
            Command::Member(m) => match &m.command {
                MemberCommand::List(_) => "member list".into(),
                MemberCommand::Revoke(_) => "member revoke".into(),
            },
            Command::Cap(c) => match &c.command {
                CapCommand::Grant(_) => "cap grant".into(),
                CapCommand::List(_) => "cap list".into(),
                CapCommand::Revoke(_) => "cap revoke".into(),
            },
            Command::App(a) => match &a.command {
                AppCommand::Publish(_) => "app publish".into(),
                AppCommand::Status(_) => "app status".into(),
                AppCommand::Logs(_) => "app logs".into(),
                AppCommand::Rollback(_) => "app rollback".into(),
                AppCommand::Down(_) => "app down".into(),
                AppCommand::Approve(_) => "app approve".into(),
            },
            Command::Kv(k) => match &k.command {
                KvCommand::Proxy(_) => "kv proxy".into(),
            },
            Command::Node(n) => match &n.command {
                NodeCommand::Label(l) => match &l.command {
                    NodeLabelCommand::Set(_) => "node label set".into(),
                    NodeLabelCommand::Get(_) => "node label get".into(),
                },
            },
            Command::Dev(d) => match &d.command {
                DevCommand::Up(_) => "dev up".into(),
                DevCommand::Down(_) => "dev down".into(),
            },
            Command::Key(k) => match &k.command {
                KeyCommand::Generate(_) => "key generate".into(),
                KeyCommand::Show(_) => "key show".into(),
            },
        }
    }

    /// 解析后做本地参数校验（不访问网络）。
    pub fn validate(&self) -> CliResult<()> {
        match &self.command {
            Command::Init(args) => {
                if args.name.trim().is_empty() {
                    return Err(CliError::usage("网络名不能为空"));
                }
                if let Some(prefix) = &args.prefix {
                    if !prefix.contains(':') {
                        return Err(CliError::usage(format!(
                            "网络前缀 `{prefix}` 必须是 IPv6 前缀形式，例如 `fd00:aisle::/64`"
                        )));
                    }
                }
            }
            Command::Join(args) => {
                if args.bootstrap.is_empty() {
                    return Err(CliError::usage(
                        "加入网络至少需要一个 `--bootstrap <地址>` 引导节点",
                    ));
                }
            }
            Command::Kv(kv) => match &kv.command {
                KvCommand::Proxy(args) => args.validate()?,
            },
            Command::Node(node) => match &node.command {
                NodeCommand::Label(label) => match &label.command {
                    NodeLabelCommand::Set(set) => {
                        for item in &set.labels {
                            let Some((key, _)) = item.split_once('=') else {
                                return Err(CliError::usage(format!(
                                    "标签 `{item}` 必须写成 `KEY=VALUE`，例如 `gpu=true`"
                                )));
                            };
                            if key.trim().is_empty() {
                                return Err(CliError::usage("标签键不能为空"));
                            }
                        }
                    }
                    NodeLabelCommand::Get(_) => {}
                },
            },
            Command::Dev(dev) => match &dev.command {
                DevCommand::Up(args) => {
                    if args.nodes < 3 {
                        return Err(CliError::usage(format!(
                            "dev 节点数必须 >= 3（Raft voter 下限），当前为 {}",
                            args.nodes
                        )));
                    }
                    if args.aisled_bin.as_os_str().is_empty() {
                        return Err(CliError::usage("`--aisled-bin` 不能为空"));
                    }
                    if args.base_port == 0 {
                        return Err(CliError::usage("`--base-port` 不能为 0"));
                    }
                }
                DevCommand::Down(_) => {}
            },
            Command::App(app) => match &app.command {
                AppCommand::Publish(args) => {
                    if args.file.as_os_str().is_empty() {
                        return Err(CliError::usage("编排文件路径不能为空"));
                    }
                }
                AppCommand::Rollback(args) => {
                    if args.app.trim().is_empty() || args.revision.trim().is_empty() {
                        return Err(CliError::usage("回滚需要同时指定应用名与 Revision"));
                    }
                }
                AppCommand::Down(args) => {
                    if args.file.is_none() && args.app.is_none() {
                        return Err(CliError::usage(
                            "`aisle app down` 需要 `-f <compose.yaml>` 或 `<APP>` 二选一",
                        ));
                    }
                }
                _ => {}
            },
            Command::Member(member) => {
                if let MemberCommand::Revoke(args) = &member.command {
                    if args.node.trim().is_empty() {
                        return Err(CliError::usage("要吊销的节点不能为空"));
                    }
                }
            }
            Command::Cap(cap) => match &cap.command {
                CapCommand::Grant(args) => {
                    if args.instance.trim().is_empty() {
                        return Err(CliError::usage("应用实例标识不能为空"));
                    }
                    for right in &args.rights {
                        let Some((ns, op)) = right.split_once(':') else {
                            return Err(CliError::usage(format!(
                                "权限右项 `{right}` 必须写成 `<资源命名空间>:<操作>`，例如 `cache:read`"
                            )));
                        };
                        if ns.trim().is_empty() || op.trim().is_empty() {
                            return Err(CliError::usage(format!(
                                "权限右项 `{right}` 的命名空间与操作都不能为空"
                            )));
                        }
                    }
                }
                CapCommand::Revoke(args) => {
                    if args.token_id.trim().is_empty() {
                        return Err(CliError::usage("吊销标识不能为空"));
                    }
                }
                CapCommand::List(_) => {}
            },
            Command::Ping(args) => {
                if args.count == 0 {
                    return Err(CliError::usage("`--count` 必须大于 0"));
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// 解析后的可读摘要（测试与日志用，不含任何秘密材料）。
    pub fn summary(&self) -> String {
        self.command_path()
    }
}

impl KvProxyArgs {
    /// 回环地址约束：TCP 只允许 `127.0.0.1` / `::1`，或改用本机 Unix socket。
    pub fn validate(&self) -> CliResult<()> {
        if self.local_port.is_none() && self.unix_socket.is_none() {
            return Err(CliError::usage(
                "`aisle kv proxy` 需要 `--local-port <PORT>` 或 `--unix-socket <PATH>`",
            ));
        }
        if self.local_port.is_some() && !self.bind.is_loopback() {
            return Err(CliError::usage(format!(
                "`aisle kv proxy` 只允许监听本机回环地址（127.0.0.1 / ::1），拒绝 `{}`；本机工具请用 `--local-port` 或 `--unix-socket`",
                self.bind
            )));
        }
        if self.local_port == Some(0) {
            return Err(CliError::usage("`--local-port` 不能为 0"));
        }
        if let Some(socket) = &self.unix_socket {
            if socket.as_os_str().is_empty() {
                return Err(CliError::usage("`--unix-socket` 路径不能为空"));
            }
        }
        Ok(())
    }
}

/// 解析命令行（供 `main` 与测试共用）。
impl Cli {
    pub fn parse_or_exit() -> Self {
        Self::parse()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_duration_units() {
        assert_eq!(parse_duration("10s").unwrap(), Duration::from_secs(10));
        assert_eq!(parse_duration("15m").unwrap(), Duration::from_secs(900));
        assert_eq!(parse_duration("1h").unwrap(), Duration::from_secs(3600));
        assert_eq!(parse_duration("250ms").unwrap(), Duration::from_millis(250));
                assert_eq!(parse_duration("30").unwrap(), Duration::from_secs(30));
        assert!(parse_duration("abc").is_err());
        assert!(parse_duration("5w").is_err());
        assert!(parse_duration("0s").is_err());
    }
}
