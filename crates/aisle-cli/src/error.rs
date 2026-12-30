//! 管理错误模型与面向读者的人话解释。
//!
//! 任何 `aisled` 返回的 gRPC 错误先映射成 [`AdminError`]，再经
//! [`AdminError::explain`] 转成「原因 + 建议动作」的中文句子。

use std::fmt;

pub type CliResult<T> = Result<T, CliError>;

/// CLI 顶层错误：要么是本机管理错误，要么是本地参数/IO/配置错误。
#[derive(Debug)]
pub enum CliError {
    Admin(AdminError),
    Usage(String),
    Io(std::io::Error),
    Config(String),
}

impl CliError {
    pub fn usage(msg: impl Into<String>) -> Self {
        Self::Usage(msg.into())
    }

    pub fn config(msg: impl Into<String>) -> Self {
        Self::Config(msg.into())
    }

    /// 输出给终端用户的人话版本（含原因与建议动作）。
    pub fn human(&self) -> String {
        match self {
            Self::Admin(err) => err.explain(),
            Self::Usage(msg) => format!("参数有误：{msg}。请运行 `aisle --help` 查看用法。"),
            Self::Config(msg) => format!("配置有误：{msg}。请检查 compose.yaml 或状态目录后重试。"),
            Self::Io(err) => format!("本机 IO 失败：{err}。请检查路径权限与磁盘空间。"),
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.human())
    }
}

impl std::error::Error for CliError {}

impl From<AdminError> for CliError {
    fn from(value: AdminError) -> Self {
        Self::Admin(value)
    }
}

impl From<std::io::Error> for CliError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

/// `aisled` 本机管理接口的语义错误。
///
/// 与 gRPC 状态码解耦，方便 CLI 层测试与 TUI 复用。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminError {
    /// 管理 socket 连不上（尚未启动、权限不足或路径不对）。
    Unavailable { detail: String },
    /// 没有对应权限或 capability 不足。
    PermissionDenied { detail: String },
    /// 根治理操作需要先提供根钥授权证明。
    RootAuthorizationRequired { detail: String },
    /// 强一致 Raft 组的投票成员不足。
    VoterInsufficient { required: u32, online: u32, shard: Option<String> },
    /// 找不到目标节点 / 应用 / Revision。
    NotFound { what: String },
    /// 请求被拒但原因不在上面几类。
    Rejected { code: String, detail: String },
    /// 该能力在当前协议版本里还没有实现（待接 `aisle-proto`）。
    Unsupported { detail: String },
}

impl AdminError {
    /// 一句人话：原因 + 建议动作。
    pub fn explain(&self) -> String {
        match self {
            Self::Unavailable { detail } => format!(
                "连不上本机 aisled 管理通道：{detail}。请先运行 `aisle up` 启动本机守护进程，或用 `--socket` 指定正确的 socket 路径。"
            ),
            Self::PermissionDenied { detail } => format!(
                "权限不足：{detail}。请让管理员用 `aisle cap grant` 给该应用实例签发对应权限的 Biscuit 能力令牌，并在目标电脑本机策略里放行。"
            ),
            Self::RootAuthorizationRequired { detail } => format!(
                "这是根治理操作，需要根钥授权：{detail}。请先用根钥解锁授权（`aisle init` 时设置的口令或硬件钥匙），再重试。"
            ),
            Self::VoterInsufficient { required, online, shard } => {
                let where_shard = match shard {
                    Some(shard) => format!("分片 {shard} 的 Raft 组"),
                    None => "Raft 组".to_string(),
                };
                format!(
                    "{where_shard} voter 数为 {required}，当前仅 {online} 台在线；请启动另一台 voter 节点，或把新节点加入为 voter 后重试。"
                )
            }
            Self::NotFound { what } => format!(
                "找不到{what}。请用 `aisle status` / `aisle app status` 确认节点或应用名与 Revision 名。"
            ),
            Self::Rejected { code, detail } if code == "Timeout" => format!(
                "请求超时：{detail}。请确认本机 aisled 仍在运行、Raft voter 在线后重试。"
            ),
            Self::Rejected { code, detail } if code == "InvalidArgument" => format!(
                "参数无效：{detail}。请检查命令参数、十六进制标识或标签格式后重试。"
            ),
            Self::Rejected { code, detail } if code == "PublishFailed" => {
                format!("发布失败：{detail}")
            }
            Self::Rejected { code, detail } => format!(
                "aisled 拒绝了请求（{code}）：{detail}。请检查应用清单、签名密钥与目标节点本机策略。"
            ),
            Self::Unsupported { detail } => format!(
                "当前版本尚不支持该管理操作：{detail}。需等 aisle-proto 生成对应的 AdminService 方法后接入。"
            ),
        }
    }

    /// 把 gRPC 状态映射为语义错误。
    ///
    /// 约定：`aisled` 在 gRPC detail message 里用 `aisle-reason=<kind>;...` 携带结构化信息；
    /// 未携带时按 gRPC 标准状态码降级判断。
    pub fn from_grpc(code: tonic::Code, message: &str) -> Self {
        let detail = message.trim().to_string();
        if let Some(rest) = detail.strip_prefix("aisle-reason=") {
            let mut parts = rest.split(';');
            let kind = parts.next().unwrap_or("");
            let mut kv = std::collections::BTreeMap::new();
            for part in parts {
                if let Some((k, v)) = part.split_once('=') {
                    kv.insert(k.trim().to_string(), v.trim().to_string());
                }
            }
            match kind {
                "permission_denied" => {
                    return Self::PermissionDenied {
                        detail: kv.get("detail").cloned().unwrap_or_else(|| "令牌未授予所需权限".into()),
                    }
                }
                "root_required" => {
                    return Self::RootAuthorizationRequired {
                        detail: kv.get("detail").cloned().unwrap_or_else(|| "未提供根钥授权证明".into()),
                    }
                }
                "voter_insufficient" => {
                    return Self::VoterInsufficient {
                        required: kv.get("required").and_then(|v| v.parse().ok()).unwrap_or(3),
                        online: kv.get("online").and_then(|v| v.parse().ok()).unwrap_or(0),
                        shard: kv.get("shard").cloned(),
                    }
                }
                "not_found" => {
                    return Self::NotFound {
                        what: kv.get("what").cloned().unwrap_or_else(|| "目标对象".into()),
                    }
                }
                "unavailable" => {
                    return Self::Unavailable {
                        detail: kv.get("detail").cloned().unwrap_or(detail),
                    }
                }
                _ => {}
            }
        }
        match code {
            tonic::Code::Unavailable => Self::Unavailable { detail },
            tonic::Code::PermissionDenied => {
                if detail.contains("voter") || detail.contains("投票") {
                    Self::VoterInsufficient { required: 3, online: 1, shard: None }
                } else {
                    Self::PermissionDenied { detail }
                }
            }
            tonic::Code::Unauthenticated => Self::RootAuthorizationRequired { detail },
            tonic::Code::FailedPrecondition if detail.contains("voter") || detail.contains("投票") => {
                Self::VoterInsufficient { required: 3, online: 1, shard: None }
            }
            tonic::Code::NotFound => Self::NotFound { what: if detail.is_empty() { "目标对象".into() } else { detail } },
            tonic::Code::Unimplemented => Self::Unsupported { detail },
            tonic::Code::DeadlineExceeded => Self::Rejected {
                code: "Timeout".into(),
                detail: if detail.is_empty() { "服务端处理超过时限".into() } else { detail },
            },
            tonic::Code::InvalidArgument => Self::Rejected {
                code: "InvalidArgument".into(),
                detail: if detail.is_empty() { "请求参数格式不正确".into() } else { detail },
            },
            other => Self::Rejected { code: format!("{other:?}"), detail },
        }
    }
}

impl fmt::Display for AdminError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.explain())
    }
}

impl std::error::Error for AdminError {}
