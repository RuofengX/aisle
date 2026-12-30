//! aisled 的 publish 模块：类 Serverless 的 CI/CD 范式。
//!
//! 职责边界分三层，均通过 trait 注入与节点其余部分解耦：
//! - 内容寻址 blob 存储（生产由 `iroh-blobs` 适配器实现 `BlobStore`）；
//! - 构建/运行子进程沙箱（`BuildSandbox`、`InstanceSupervisor`、`ProcessIsolator` 注入）；
//! - 签名与信任策略（`ReleaseSigner`、`PublisherPolicy`、`DedupStore`、`IdempotencyStore` 注入）。
//!
//! 本 crate 只写标准格式与协议：Git bundle、Cargo vendor、Compose Spec + `x-aisle`、
//! Minisign Ed25519、OpenFaaS 托管契约、Knative Revision/`traffic`/`min-scale` 模型、
//! CloudEvents v1.0.2。

pub mod blob;
pub mod builder;
pub mod compose;
pub mod cron_loop;
pub mod descriptor;
pub mod events;
pub mod git;
pub mod idempotency;
pub mod launcher;
pub mod orchestrator;
pub mod publisher;
pub mod queue_worker;
pub mod revision;
pub mod runtime;
pub mod sandbox;
pub mod signing;
pub mod vendor;

use std::fmt;

/// `aisle-publish` 统一错误类型。
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("编排文件错误: {0}")]
    Compose(String),
    #[error("发布描述错误: {0}")]
    Descriptor(String),
    #[error("签名/信任策略错误: {0}")]
    Signing(String),
    #[error("Git 操作错误: {0}")]
    Git(String),
    #[error("Git bundle 能力矩阵不允许此操作: {0}")]
    GitCapability(String),
    #[error("blob 存储错误: {0}")]
    Blob(String),
    #[error("blob 哈希校验失败: 期望 {expected}, 实际 {actual}")]
    BlobHashMismatch { expected: String, actual: String },
    #[error("vendor 错误: {0}")]
    Vendor(String),
    #[error("构建失败: {0}")]
    Build(String),
    #[error("构建超时（{seconds} 秒）")]
    BuildTimeout { seconds: u64 },
    #[error("构建被取消")]
    BuildCancelled,
    #[error("构建沙箱错误: {0}")]
    Sandbox(String),
    #[error("Revision 状态错误: {0}")]
    Revision(String),
    #[error("版本策略拒绝: {0}")]
    VersionPolicy(String),
    #[error("运行时/伸缩错误: {0}")]
    Runtime(String),
    #[error("事件/触发错误: {0}")]
    Event(String),
    #[error("I/O 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("序列化错误: {0}")]
    Serde(String),
    #[error("命令 `{command}` 失败（退出码 {code:?}）: {stderr}")]
    Command {
        command: String,
        code: Option<i32>,
        stderr: String,
    },
}

impl Error {
    pub(crate) fn serde(e: impl fmt::Display) -> Self {
        Error::Serde(e.to_string())
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
