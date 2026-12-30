//! 标准 Compose Spec `compose.yaml` 子集 + `x-aisle` 扩展字段的强类型解析与校验。
//!
//! 不自造私有编排语法：顶层 `services` 与 `command` / `environment` / `ports` /
//! `healthcheck` / `deploy` 均为 Compose Spec 标准字段，aisle 专属声明只放在官方
//! 允许的实现扩展点 `x-aisle` 里。解析后即做语义校验，错误一律带字段路径，方便
//! 在 TUI 里直接展示。

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_yaml_ng::Value;

use crate::{Error, Result};

/// 顶层编排文件。
#[derive(Debug, Clone)]
pub struct ComposeFile {
    /// 标准 Compose Spec 顶层 `name`（可选，用作应用/app 级名称；旧写法为 `None`）。
    pub name: Option<String>,
    pub services: BTreeMap<String, Service>,
}

/// 单个服务（标准字段 + `x-aisle`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    /// 启动参数；未指定时默认运行唯一产物。
    pub command: Vec<String>,
    /// 非秘密环境变量。
    pub environment: BTreeMap<String, String>,
    /// 端口映射。
    pub ports: Vec<PortMapping>,
    /// 健康检查；未指定时默认 OpenFaaS `/_/health`。
    pub healthcheck: Option<Healthcheck>,
    /// 部署相关标准字段（`replicas`、`placement.constraints`）。
    pub deploy: Deploy,
    /// aisle 扩展字段。
    pub x_aisle: AisleExtension,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortMapping {
    /// 宿主侧监听端口（平台入口）。
    pub published: u16,
    /// 进程实际监听的本机回环端口。
    pub target: u16,
    pub protocol: Protocol,
    pub host_ip: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Healthcheck {
    pub test: Vec<String>,
    pub interval: Duration,
    pub timeout: Duration,
    pub retries: u32,
}

impl Default for Healthcheck {
    fn default() -> Self {
        Self {
            test: vec!["HTTP".into(), "/_/health".into()],
            interval: Duration::from_secs(10),
            timeout: Duration::from_secs(3),
            retries: 3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deploy {
    pub replicas: Option<u32>,
    pub constraints: Vec<NodeConstraint>,
}

impl Default for Deploy {
    fn default() -> Self {
        Self {
            replicas: None,
            constraints: Vec::new(),
        }
    }
}

/// `node.labels.<k> <op> <v>` 形式的硬约束。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConstraint {
    pub label: String,
    pub op: ConstraintOp,
    pub value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConstraintOp {
    Eq,
    Ne,
}

/// `x-aisle` 扩展字段（全部强类型，未知字段直接拒绝）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AisleExtension {
    /// 源码位置：Git URL、本地路径或已发布 bundle 引用。
    pub source: String,
    /// 申请的能力，供本机审批预览。
    #[serde(default)]
    pub capabilities: Capabilities,
    /// 伸缩配置。
    #[serde(default)]
    pub scale: Scale,
    /// 灰度配置；为空表示全量切最新 Ready 的 `Revision`。
    #[serde(default)]
    pub traffic: Vec<TrafficTarget>,
    /// 事件触发器（PingSource cron / 队列）。
    #[serde(default)]
    pub triggers: Vec<Trigger>,
    /// L3 网络能力配置（`aisle-vpn` 等需要隧道数据面的 app）。
    #[serde(default)]
    pub net: Option<NetConfig>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    #[serde(default)]
    pub db: Vec<String>,
    #[serde(default)]
    pub kv: Vec<String>,
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default)]
    pub files: Vec<String>,
    /// L3 隧道能力（`net:l3`）。与 `shell`/`governance` 同级，需本机主人显式审批。
    #[serde(default)]
    pub net: Vec<String>,
}

impl Capabilities {
    /// 展平为供批准界面与 Biscuit 策略匹配的权限字符串列表。
    pub fn flatten(&self) -> Vec<String> {
        let mut out = Vec::new();
        out.extend(self.db.iter().map(|r| format!("db:{r}")));
        out.extend(self.kv.iter().map(|r| format!("kv:{r}")));
        out.extend(self.services.iter().map(|r| format!("services:{r}")));
        out.extend(self.files.iter().map(|r| format!("files:{r}")));
        out.extend(self.net.iter().map(|r| format!("net:{r}")));
        out
    }
}

/// `x-aisle.net`：L3 数据面模式与端口白名单。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetConfig {
    /// 数据面模式：`proxy`（SOCKS5 代理，默认）或 `tun`（`/dev/net/tun` L3）。
    #[serde(default)]
    pub mode: NetMode,
    /// 允许拨号的 TCP 目的端口白名单（空即全拒，默认拒绝）。
    #[serde(default)]
    pub allowed_tcp_ports: Vec<u16>,
    /// 允许拨号的 UDP 目的端口白名单。
    #[serde(default)]
    pub allowed_udp_ports: Vec<u16>,
    /// 是否放行 ICMPv6（NDP、`ping6`）。
    #[serde(default = "default_true")]
    pub allow_icmpv6: bool,
    /// app 启动时自行添加本节点虚拟前缀路由、退出时删除（需 `CAP_NET_ADMIN`）。
    #[serde(default)]
    pub add_prefix_route: bool,
}

/// L3 数据面模式。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetMode {
    /// 用户态 SOCKS5 代理，无需任何 capability。
    #[default]
    Proxy,
    /// TUN 设备 L3 转发，需要管理员授权 `CAP_NET_ADMIN`。
    Tun,
}

fn default_true() -> bool {
    true
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            mode: NetMode::default(),
            allowed_tcp_ports: Vec::new(),
            allowed_udp_ports: Vec::new(),
            allow_icmpv6: default_true(),
            add_prefix_route: false,
        }
    }
}

impl NetConfig {
    /// 语义校验。只拒绝明显无效的声明（端口 0），策略松紧由本机审批决定。
    pub fn validate(&self) -> std::result::Result<(), String> {
        for (field, ports) in [
            ("allowed_tcp_ports", &self.allowed_tcp_ports),
            ("allowed_udp_ports", &self.allowed_udp_ports),
        ] {
            if ports.contains(&0) {
                return Err(format!("{field} 不能包含端口 0"));
            }
        }
        Ok(())
    }
}

/// Knative 语义的伸缩配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scale {
    #[serde(default, rename = "min-scale")]
    pub min_scale: u32,
    #[serde(default = "default_max_scale", rename = "max-scale")]
    pub max_scale: u32,
    /// 单实例在途请求上限，超过后增副本。
    #[serde(default = "default_concurrency", rename = "containerConcurrency")]
    pub container_concurrency: u32,
}

fn default_max_scale() -> u32 {
    1
}
fn default_concurrency() -> u32 {
    100
}

impl Default for Scale {
    fn default() -> Self {
        Self {
            min_scale: 1,
            max_scale: 1,
            container_concurrency: default_concurrency(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrafficTarget {
    pub percent: u8,
    #[serde(default, rename = "latestRevision")]
    pub latest_revision: bool,
    #[serde(default, rename = "revisionName")]
    pub revision_name: Option<String>,
    #[serde(default)]
    pub tag: Option<String>,
}

/// 事件触发器声明。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trigger {
    /// 稳定 ID，用于 cron 防重与幂等键前缀。
    pub id: String,
    /// 触发器类型与参数（YAML 里与 `id` 同层展开）。
    #[serde(flatten)]
    pub kind: TriggerKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum TriggerKind {
    /// Knative PingSource 字段子集。
    PingSource {
        schedule: String,
        timezone: Option<String>,
        data: Option<serde_json::Value>,
    },
    /// 队列触发（连接 `kv`/`queue`）。
    Queue {
        queue: String,
        /// 单条消息处理超时。
        #[serde(default = "default_queue_timeout")]
        timeout_seconds: u64,
        /// 并发 worker 数。
        #[serde(default = "default_queue_workers")]
        workers: u32,
    },
}

fn default_queue_timeout() -> u64 {
    30
}
fn default_queue_workers() -> u32 {
    1
}

impl ComposeFile {
    /// 解析并校验 YAML 文本。
    pub fn parse(input: &str) -> Result<Self> {
        let root: Value = serde_yaml_ng::from_str(input).map_err(Error::serde)?;
        let root = root
            .as_mapping()
            .ok_or_else(|| Error::Compose("顶层必须是 mapping".into()))?;
        // 顶层只接受标准字段与扩展点：`name` 是 Compose Spec 标准顶层字段，
        // `x-*` 是官方实现扩展点；其余（如拼写错误的 `service`）直接报错。
        for key in root.keys() {
            let name = key.as_str().unwrap_or("<非字符串键>");
            if name != "services" && name != "name" && !name.starts_with("x-") {
                return Err(Error::Compose(format!(
                    "顶层字段 `{name}` 不属于受支持的 Compose Spec 子集（服务必须写在 `services` 下）"
                )));
            }
        }
        let name = match root.get(Value::from("name")) {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) if s.trim().is_empty() => {
                return Err(Error::Compose("顶层 `name` 不能为空字符串".into()));
            }
            Some(Value::String(s)) => Some(s.trim().to_string()),
            Some(other) => {
                return Err(Error::Compose(format!(
                    "顶层 `name` 必须是字符串（当前为 {other:?}）"
                )))
            }
        };
        let services_val = root
            .get(Value::from("services"))
            .ok_or_else(|| Error::Compose("缺少 `services`".into()))?;
        let services_map = services_val
            .as_mapping()
            .ok_or_else(|| Error::Compose("`services` 必须是 mapping".into()))?;
        if services_map.is_empty() {
            return Err(Error::Compose("`services` 不能为空".into()));
        }
        let mut services = BTreeMap::new();
        for (name, body) in services_map {
            let name = name
                .as_str()
                .ok_or_else(|| Error::Compose("服务名必须是字符串".into()))?
                .to_string();
            validate_service_name(&name)?;
            let service = parse_service(&name, body)?;
            services.insert(name, service);
        }
        Ok(ComposeFile { name, services })
    }
}

fn validate_service_name(name: &str) -> Result<()> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(Error::Compose(format!(
            "服务名 `{name}` 只允许字母数字、`-`、`_`"
        )));
    }
    Ok(())
}

fn parse_service(name: &str, body: &Value) -> Result<Service> {
    let map = body
        .as_mapping()
        .ok_or_else(|| Error::Compose(format!("services.{name} 必须是 mapping")))?;
    const ALLOWED: &[&str] = &[
        "command",
        "environment",
        "ports",
        "healthcheck",
        "deploy",
        "x-aisle",
    ];
    for key in map.keys() {
        let k = key.as_str().unwrap_or("<非字符串键>");
        if !ALLOWED.contains(&k) && !k.starts_with("x-") {
            return Err(Error::Compose(format!(
                "services.{name}.{k} 不在受支持的 Compose Spec 子集中"
            )));
        }
    }

    let command = parse_command(name, map.get(Value::from("command")))?;
    let environment = parse_environment(name, map.get(Value::from("environment")))?;
    let ports = parse_ports(name, map.get(Value::from("ports")))?;
    let healthcheck = parse_healthcheck(name, map.get(Value::from("healthcheck")))?;
    let deploy = parse_deploy(name, map.get(Value::from("deploy")))?;
    let x_aisle_raw = map
        .get(Value::from("x-aisle"))
        .ok_or_else(|| Error::Compose(format!("services.{name} 缺少必需的 `x-aisle` 字段")))?;
    let x_aisle: AisleExtension = serde_yaml_ng::from_value(x_aisle_raw.clone())
        .map_err(|e| Error::Compose(format!("services.{name}.x-aisle: {e}")))?;
    validate_service(name, &x_aisle, deploy.replicas)?;

    Ok(Service {
        command,
        environment,
        ports,
        healthcheck,
        deploy,
        x_aisle,
    })
}

fn validate_service(name: &str, ext: &AisleExtension, replicas: Option<u32>) -> Result<()> {
    let path = format!("services.{name}.x-aisle");
    if ext.source.trim().is_empty() {
        return Err(Error::Compose(format!("{path}.source 不能为空")));
    }
    if ext.scale.max_scale < ext.scale.min_scale {
        return Err(Error::Compose(format!(
            "{path}.scale: max-scale({}) 必须 >= min-scale({})",
            ext.scale.max_scale, ext.scale.min_scale
        )));
    }
    if ext.scale.container_concurrency == 0 {
        return Err(Error::Compose(format!(
            "{path}.scale.containerConcurrency 必须 >= 1"
        )));
    }
    if let Some(net) = &ext.net {
        net.validate()
            .map_err(|e| Error::Compose(format!("{path}.net: {e}")))?;
    }
    if let Some(r) = replicas {
        if r == 0 {
            return Err(Error::Compose(format!(
                "services.{name}.deploy.replicas 必须 >= 1（缩到 0 请用 x-aisle.scale.min-scale）"
            )));
        }
        if r > ext.scale.max_scale && ext.scale.max_scale != default_max_scale() {
            // 两者同时显式指定时取一致语义，不一致直接拒绝，避免歧义。
            return Err(Error::Compose(format!(
                "services.{name}.deploy.replicas({r}) 超过 x-aisle.scale.max-scale({})",
                ext.scale.max_scale
            )));
        }
    }

    // traffic 权重总和必须等于 100；`latestRevision: true` 只能出现一次。
    if !ext.traffic.is_empty() {
        let mut sum: u32 = 0;
        let mut latest_count = 0;
        for (i, t) in ext.traffic.iter().enumerate() {
            if t.percent > 100 {
                return Err(Error::Compose(format!(
                    "{path}.traffic[{i}].percent 不能超过 100"
                )));
            }
            sum += t.percent as u32;
            match (t.latest_revision, t.revision_name.is_some()) {
                (true, true) => {
                    return Err(Error::Compose(format!(
                        "{path}.traffic[{i}] 不能同时设置 latestRevision 与 revisionName"
                    )))
                }
                (false, false) => {
                    return Err(Error::Compose(format!(
                        "{path}.traffic[{i}] 必须设置 latestRevision: true 或 revisionName"
                    )))
                }
                (true, false) => latest_count += 1,
                (false, true) => {
                    if t.revision_name.as_deref().unwrap().trim().is_empty() {
                        return Err(Error::Compose(format!(
                            "{path}.traffic[{i}].revisionName 不能为空"
                        )));
                    }
                }
            }
        }
        if sum != 100 {
            return Err(Error::Compose(format!(
                "{path}.traffic 的 percent 总和必须等于 100，当前为 {sum}"
            )));
        }
        if latest_count > 1 {
            return Err(Error::Compose(format!(
                "{path}.traffic 中 latestRevision: true 只能出现一次"
            )));
        }
    }

    // 触发器 id 唯一，cron 表达式用 croner 校验。
    let mut ids = std::collections::BTreeSet::new();
    for (i, trigger) in ext.triggers.iter().enumerate() {
        if trigger.id.trim().is_empty() {
            return Err(Error::Compose(format!(
                "{path}.triggers[{i}].id 不能为空"
            )));
        }
        if !ids.insert(trigger.id.clone()) {
            return Err(Error::Compose(format!(
                "{path}.triggers[{i}].id `{}` 重复",
                trigger.id
            )));
        }
        match &trigger.kind {
            TriggerKind::PingSource {
                schedule, timezone, ..
            } => {
                crate::events::parse_schedule(schedule, timezone.as_deref())
                    .map_err(|e| Error::Compose(format!("{path}.triggers[{i}]: {e}")))?;
            }
            TriggerKind::Queue {
                queue,
                timeout_seconds,
                workers,
            } => {
                if queue.trim().is_empty() {
                    return Err(Error::Compose(format!(
                        "{path}.triggers[{i}].queue 不能为空"
                    )));
                }
                if *timeout_seconds == 0 {
                    return Err(Error::Compose(format!(
                        "{path}.triggers[{i}].timeout_seconds 必须 >= 1"
                    )));
                }
                if *workers == 0 {
                    return Err(Error::Compose(format!(
                        "{path}.triggers[{i}].workers 必须 >= 1"
                    )));
                }
            }
        }
    }
    Ok(())
}

fn parse_command(name: &str, value: Option<&Value>) -> Result<Vec<String>> {
    let Some(v) = value else {
        return Ok(Vec::new());
    };
    if v.is_null() {
        return Ok(Vec::new());
    }
    if let Some(s) = v.as_str() {
        // Compose 标准允许 string 表单，交由 shell 语义拆词时用 shell-words；此处按空白切分。
        return Ok(s.split_whitespace().map(|s| s.to_string()).collect());
    }
    let seq = v
        .as_sequence()
        .ok_or_else(|| Error::Compose(format!("services.{name}.command 必须是字符串或字符串数组")))?;
    seq.iter()
        .map(|item| {
            item.as_str()
                .map(|s| s.to_string())
                .ok_or_else(|| Error::Compose(format!("services.{name}.command 项必须是字符串")))
        })
        .collect()
}

fn parse_environment(name: &str, value: Option<&Value>) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    let Some(v) = value else {
        return Ok(out);
    };
    if v.is_null() {
        return Ok(out);
    }
    match v {
        Value::Mapping(map) => {
            for (k, val) in map {
                let key = k
                    .as_str()
                    .ok_or_else(|| Error::Compose(format!("services.{name}.environment 键必须是字符串")))?;
                let val = match val {
                    Value::Null => String::new(),
                    Value::String(s) => s.clone(),
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    _ => {
                        return Err(Error::Compose(format!(
                            "services.{name}.environment.{key} 必须是标量"
                        )))
                    }
                };
                out.insert(key.to_string(), val);
            }
            Ok(out)
        }
        Value::Sequence(seq) => {
            for item in seq {
                let s = item.as_str().ok_or_else(|| {
                    Error::Compose(format!("services.{name}.environment 项必须是字符串"))
                })?;
                match s.split_once('=') {
                    Some((k, v)) => {
                        out.insert(k.to_string(), v.to_string());
                    }
                    None => {
                        return Err(Error::Compose(format!(
                            "services.{name}.environment 项 `{s}` 必须写成 KEY=VALUE（不隐式透传宿主环境变量）"
                        )))
                    }
                }
            }
            Ok(out)
        }
        _ => Err(Error::Compose(format!(
            "services.{name}.environment 必须是 mapping 或数组"
        ))),
    }
}

fn parse_ports(name: &str, value: Option<&Value>) -> Result<Vec<PortMapping>> {
    let mut out = Vec::new();
    let Some(v) = value else {
        return Ok(out);
    };
    if v.is_null() {
        return Ok(out);
    }
    let seq = v
        .as_sequence()
        .ok_or_else(|| Error::Compose(format!("services.{name}.ports 必须是数组")))?;
    for item in seq {
        let spec = match item {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            _ => {
                return Err(Error::Compose(format!(
                    "services.{name}.ports 项必须是 `[HOST_IP:]PUBLISHED:TARGET[/proto]` 字符串"
                )))
            }
        };
        out.push(PortMapping::parse(&spec).map_err(|e| {
            Error::Compose(format!("services.{name}.ports `{spec}`: {e}"))
        })?);
    }
    Ok(out)
}

impl PortMapping {
    /// 解析 Compose 短语法：`target` / `published:target` / `host_ip:published:target[/udp]`。
    pub fn parse(spec: &str) -> Result<Self> {
        let (body, protocol) = match spec.rsplit_once('/') {
            Some((b, "udp")) => (b, Protocol::Udp),
            Some((b, "tcp")) => (b, Protocol::Tcp),
            Some((_, other)) => return Err(Error::Compose(format!("未知协议 `{other}`"))),
            None => (spec, Protocol::Tcp),
        };
        let parts: Vec<&str> = body.split(':').collect();
        let parse_port = |s: &str| -> Result<u16> {
            let p: u16 = s
                .parse()
                .map_err(|_| Error::Compose(format!("端口 `{s}` 不是合法端口号")))?;
            if p == 0 {
                return Err(Error::Compose("端口不能为 0".into()));
            }
            Ok(p)
        };
        match parts.as_slice() {
            [target] => Ok(PortMapping {
                published: parse_port(target)?,
                target: parse_port(target)?,
                protocol,
                host_ip: None,
            }),
            [published, target] => Ok(PortMapping {
                published: parse_port(published)?,
                target: parse_port(target)?,
                protocol,
                host_ip: None,
            }),
            [ip, published, target] => Ok(PortMapping {
                published: parse_port(published)?,
                target: parse_port(target)?,
                protocol,
                host_ip: Some((*ip).to_string()),
            }),
            _ => Err(Error::Compose(
                "端口映射格式应为 `[HOST_IP:]PUBLISHED:TARGET[/proto]`".into(),
            )),
        }
    }
}

fn parse_healthcheck(name: &str, value: Option<&Value>) -> Result<Option<Healthcheck>> {
    let Some(v) = value else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(None);
    }
    let map = v
        .as_mapping()
        .ok_or_else(|| Error::Compose(format!("services.{name}.healthcheck 必须是 mapping")))?;
    const ALLOWED: &[&str] = &["test", "interval", "timeout", "retries"];
    for key in map.keys() {
        let k = key.as_str().unwrap_or("<非字符串键>");
        if !ALLOWED.contains(&k) {
            return Err(Error::Compose(format!(
                "services.{name}.healthcheck.{k} 不在受支持子集中"
            )));
        }
    }
    let mut hc = Healthcheck::default();
    if let Some(test) = map.get(Value::from("test")) {
        let seq = test
            .as_sequence()
            .ok_or_else(|| Error::Compose(format!("services.{name}.healthcheck.test 必须是数组")))?;
        let mut items = Vec::new();
        for item in seq {
            items.push(
                item.as_str()
                    .ok_or_else(|| {
                        Error::Compose(format!(
                            "services.{name}.healthcheck.test 项必须是字符串"
                        ))
                    })?
                    .to_string(),
            );
        }
        match items.first().map(String::as_str) {
            Some("HTTP") => {
                if items.len() < 2 || !items[1].starts_with('/') {
                    return Err(Error::Compose(format!(
                        "services.{name}.healthcheck.test HTTP 形式需为 [\"HTTP\", \"/path\"]"
                    )));
                }
            }
            Some("CMD") => {
                if items.len() < 2 {
                    return Err(Error::Compose(format!(
                        "services.{name}.healthcheck.test CMD 形式需要命令"
                    )));
                }
            }
            _ => {
                return Err(Error::Compose(format!(
                    "services.{name}.healthcheck.test 只支持 [\"HTTP\", \"/path\"] 或 [\"CMD\", ..]"
                )))
            }
        }
        hc.test = items;
    }
    if let Some(v) = map.get(Value::from("interval")) {
        hc.interval = parse_duration(name, "healthcheck.interval", v)?;
    }
    if let Some(v) = map.get(Value::from("timeout")) {
        hc.timeout = parse_duration(name, "healthcheck.timeout", v)?;
    }
    if let Some(v) = map.get(Value::from("retries")) {
        hc.retries = v
            .as_u64()
            .ok_or_else(|| {
                Error::Compose(format!("services.{name}.healthcheck.retries 必须是整数"))
            })? as u32;
    }
    if hc.interval.is_zero() || hc.timeout.is_zero() {
        return Err(Error::Compose(format!(
            "services.{name}.healthcheck 的 interval/timeout 必须大于 0"
        )));
    }
    if hc.retries == 0 {
        return Err(Error::Compose(format!(
            "services.{name}.healthcheck.retries 必须 >= 1"
        )));
    }
    Ok(Some(hc))
}

/// 解析 Compose 时长（`500ms`、`10s`、`1m30s`、`1h`）。
pub fn parse_duration(service: &str, field: &str, value: &Value) -> Result<Duration> {
    let s = value.as_str().ok_or_else(|| {
        Error::Compose(format!("services.{service}.{field} 必须是时长字符串如 10s"))
    })?;
    parse_duration_str(s).map_err(|e| Error::Compose(format!("services.{service}.{field}: {e}")))
}

pub fn parse_duration_str(s: &str) -> std::result::Result<Duration, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("时长为空".into());
    }
    let mut total = Duration::ZERO;
    let mut num = String::new();
    let mut unit = String::new();
    let mut saw_any = false;
    let flush = |num: &mut String, unit: &mut String, total: &mut Duration| -> std::result::Result<(), String> {
        if num.is_empty() {
            return Err("缺少数字".into());
        }
        let n: u64 = num.parse().map_err(|_| format!("数字 `{num}` 非法"))?;
        let part = match unit.as_str() {
            "ms" => Duration::from_millis(n),
            "s" => Duration::from_secs(n),
            "m" => Duration::from_secs(n * 60),
            "h" => Duration::from_secs(n * 3600),
            other => return Err(format!("未知时长单位 `{other}`")),
        };
        *total += part;
        num.clear();
        unit.clear();
        Ok(())
    };
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            if !unit.is_empty() {
                return Err("数字与单位顺序错误".into());
            }
            num.push(ch);
        } else if ch.is_ascii_alphabetic() {
            unit.push(ch);
            if (unit == "ms") || unit == "s" || unit == "m" || unit == "h" {
                flush(&mut num, &mut unit, &mut total)?;
                saw_any = true;
            } else if !["ms", "s", "m", "h"]
                .iter()
                .any(|u| u.starts_with(unit.as_str()))
            {
                return Err(format!("未知时长单位 `{unit}`"));
            }
        } else {
            return Err(format!("非法字符 `{ch}`"));
        }
    }
    if !num.is_empty() || !unit.is_empty() {
        flush(&mut num, &mut unit, &mut total)?;
        saw_any = true;
    }
    if !saw_any {
        return Err("未解析出时长".into());
    }
    Ok(total)
}

fn parse_deploy(name: &str, value: Option<&Value>) -> Result<Deploy> {
    let mut deploy = Deploy::default();
    let Some(v) = value else {
        return Ok(deploy);
    };
    if v.is_null() {
        return Ok(deploy);
    }
    let map = v
        .as_mapping()
        .ok_or_else(|| Error::Compose(format!("services.{name}.deploy 必须是 mapping")))?;
    for key in map.keys() {
        let k = key.as_str().unwrap_or("<非字符串键>");
        if k != "replicas" && k != "placement" && !k.starts_with("x-") {
            return Err(Error::Compose(format!(
                "services.{name}.deploy.{k} 不在受支持子集中"
            )));
        }
    }
    if let Some(r) = map.get(Value::from("replicas")) {
        let r = r.as_u64().ok_or_else(|| {
            Error::Compose(format!("services.{name}.deploy.replicas 必须是整数"))
        })?;
        deploy.replicas = Some(
            u32::try_from(r)
                .map_err(|_| Error::Compose(format!("services.{name}.deploy.replicas 过大")))?,
        );
    }
    if let Some(placement) = map.get(Value::from("placement")) {
        let pm = placement.as_mapping().ok_or_else(|| {
            Error::Compose(format!("services.{name}.deploy.placement 必须是 mapping"))
        })?;
        for key in pm.keys() {
            let k = key.as_str().unwrap_or("<非字符串键>");
            if k != "constraints" && !k.starts_with("x-") {
                return Err(Error::Compose(format!(
                    "services.{name}.deploy.placement.{k} 不在受支持子集中"
                )));
            }
        }
        if let Some(c) = pm.get(Value::from("constraints")) {
            let seq = c.as_sequence().ok_or_else(|| {
                Error::Compose(format!(
                    "services.{name}.deploy.placement.constraints 必须是数组"
                ))
            })?;
            for item in seq {
                let s = item.as_str().ok_or_else(|| {
                    Error::Compose(format!(
                        "services.{name}.deploy.placement.constraints 项必须是字符串"
                    ))
                })?;
                deploy.constraints.push(parse_constraint(s).map_err(|e| {
                    Error::Compose(format!(
                        "services.{name}.deploy.placement.constraints `{s}`: {e}"
                    ))
                })?);
            }
        }
    }
    Ok(deploy)
}

fn parse_constraint(spec: &str) -> Result<NodeConstraint> {
    let (lhs, op, rhs) = if let Some((l, r)) = spec.split_once("==") {
        (l, ConstraintOp::Eq, r)
    } else if let Some((l, r)) = spec.split_once("!=") {
        (l, ConstraintOp::Ne, r)
    } else {
        return Err(Error::Compose(
            "约束需写成 `node.labels.<key> == <value>` 或 `!=`".into(),
        ));
    };
    let lhs = lhs.trim();
    let label = lhs
        .strip_prefix("node.labels.")
        .ok_or_else(|| Error::Compose("约束左边必须是 `node.labels.<key>`".into()))?;
    if label.is_empty() {
        return Err(Error::Compose("标签名为空".into()));
    }
    Ok(NodeConstraint {
        label: label.to_string(),
        op,
        value: rhs.trim().to_string(),
    })
}

impl ComposeFile {
    /// 生成用于 `build_digest` 的规范化字节：`name`、服务与 `x-aisle` 排序后稳定编码。
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(name) = &self.name {
            out.extend_from_slice(b"name\0");
            out.extend_from_slice(name.as_bytes());
            out.push(0);
        }
        for (name, svc) in &self.services {
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            out.extend_from_slice(
                serde_json::to_string(svc)
                    .expect("Service 只含可序列化字段")
                    .as_bytes(),
            );
            out.push(0);
        }
        out
    }
}
