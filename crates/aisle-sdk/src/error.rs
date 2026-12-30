//! SDK 错误类型。

use std::fmt;

/// SDK 统一错误。所有错误都可直接映射到标准 gRPC 状态码或本地 IO 错误。
#[derive(Debug)]
pub enum SdkError {
    /// 运行环境不满足（如既没有 AISLE_RUNTIME_FD 也找不到本机管理 socket）。
    NotConnected(String),
    /// 本机运行时 gRPC 调用失败。
    Runtime(tonic::Status),
    /// 本地传输层失败（fd、Unix socket、流桥）。
    Transport(String),
    /// 服务目录里没有可用实例。
    NoEndpoint(String),
    /// 令牌已过期且无法续签。
    Unauthenticated(String),
    /// 权限被拒绝（服务端拦截器或客户端 ACL 预检）。
    PermissionDenied(String),
    /// db 一致性语义错误（如缺少 voter、只读拒绝）。
    Db(tonic::Status),
    /// 数据库返回了无法映射为 `DbValue` 的值。
    DbCodec(String),
    /// kv/queue 后端（标准 redis 协议连接）错误。
    Redis(redis::RedisError),
    /// 事件构造或投递失败。
    Events(String),
    /// sys 受控能力拒绝或失败。
    Sys(String),
    /// 参数非法（命名空间越界、白名单外命令等）。
    InvalidArgument(String),
}

impl fmt::Display for SdkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SdkError::NotConnected(m) => write!(f, "not connected to aisled runtime: {m}"),
            SdkError::Runtime(s) => write!(f, "runtime rpc failed: {s}"),
            SdkError::Transport(m) => write!(f, "transport failed: {m}"),
            SdkError::NoEndpoint(m) => write!(f, "no healthy endpoint for service {m}"),
            SdkError::Unauthenticated(m) => write!(f, "unauthenticated: {m}"),
            SdkError::PermissionDenied(m) => write!(f, "permission denied: {m}"),
            SdkError::Db(s) => write!(f, "db rpc failed: {s}"),
            SdkError::DbCodec(m) => write!(f, "db value codec failed: {m}"),
            SdkError::Redis(e) => write!(f, "redis backend failed: {e}"),
            SdkError::Events(m) => write!(f, "events failed: {m}"),
            SdkError::Sys(m) => write!(f, "sys failed: {m}"),
            SdkError::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
        }
    }
}

impl std::error::Error for SdkError {}

impl From<tonic::Status> for SdkError {
    fn from(value: tonic::Status) -> Self {
        match value.code() {
            tonic::Code::Unauthenticated => SdkError::Unauthenticated(value.message().to_string()),
            tonic::Code::PermissionDenied => {
                SdkError::PermissionDenied(value.message().to_string())
            }
            _ => SdkError::Runtime(value),
        }
    }
}

impl From<std::io::Error> for SdkError {
    fn from(value: std::io::Error) -> Self {
        SdkError::Transport(value.to_string())
    }
}

impl From<redis::RedisError> for SdkError {
    fn from(value: redis::RedisError) -> Self {
        SdkError::Redis(value)
    }
}

/// SDK 结果别名。
pub type Result<T> = std::result::Result<T, SdkError>;
