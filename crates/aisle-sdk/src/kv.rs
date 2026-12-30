//! kv 模块：高速缓存客户端（标准 `redis` 1.8 的 `MultiplexedConnection` + 命名空间前缀）。
//!
//! 线协议就是标准 Redis RESP2/RESP3：SDK 只做命名空间 key 前缀、ACL 预检与 typed
//! 便利方法，高级命令可直接用 [`Kv::commands`] 拿到原生 `AsyncCommands`。

use std::sync::Arc;

use redis::{AsyncCommands, RedisConnectionInfo, aio::MultiplexedConnection};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::app::AppContext;
use crate::error::{Result, SdkError};
use crate::transport::StreamDialer;

/// 命名空间分隔符：`group:k` / `group:{hash}tag`。
pub const NAMESPACE_SEPARATOR: char = ':';
/// 默认响应超时（普通命令）。
pub const DEFAULT_RESPONSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// 校验命名空间前缀（非空、无通配符、不含分隔符前缀污染）。
pub fn validate_namespace(namespace: &str) -> Result<()> {
    if namespace.is_empty() {
        return Err(SdkError::InvalidArgument(
            "kv namespace must not be empty".to_string(),
        ));
    }
    if namespace.contains('*') || namespace.contains('?') || namespace.contains(' ') {
        return Err(SdkError::InvalidArgument(format!(
            "kv namespace {namespace:?} contains illegal characters"
        )));
    }
    if namespace.starts_with(NAMESPACE_SEPARATOR) || namespace.ends_with(NAMESPACE_SEPARATOR) {
        return Err(SdkError::InvalidArgument(format!(
            "kv namespace {namespace:?} must not start or end with {NAMESPACE_SEPARATOR}"
        )));
    }
    Ok(())
}

/// 给 key 加上命名空间前缀；已带前缀的 key 不重复加。
pub fn namespaced_key(namespace: &str, key: &str) -> String {
    let prefix = format!("{namespace}{NAMESPACE_SEPARATOR}");
    if key.starts_with(&prefix) {
        key.to_string()
    } else {
        format!("{prefix}{key}")
    }
}

/// 校验 key 是否落在授权命名空间内（服务端拦截之外的第一道 ACL 预检）。
///
/// 要求 key 显式带有 `namespace:` 前缀，且剩余部分非空、不以下一级分隔符开头；
/// 未加前缀的裸 key 视为越界。
pub fn key_in_namespace(namespace: &str, key: &str) -> bool {
    let prefix = format!("{namespace}{NAMESPACE_SEPARATOR}");
    match key.strip_prefix(&prefix) {
        Some(rest) => !rest.is_empty() && !rest.starts_with(NAMESPACE_SEPARATOR),
        None => false,
    }
}

/// 从已加密流建立标准 redis `MultiplexedConnection`（复用连接，普通命令用）。
///
/// 使用 `redis` crate 的 `MultiplexedConnection::new_with_config` 传入流；连接建立
/// 时按标准 Redis 握手流程执行（HELLO/SELECT/CLIENT SETINFO 由 redis crate 负责）。
pub async fn multiplexed_from_stream<S>(
    stream: S,
    config: redis::AsyncConnectionConfig,
) -> Result<MultiplexedConnection>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let info = RedisConnectionInfo::default().set_skip_set_lib_name();
    let (connection, driver) = MultiplexedConnection::new_with_config(&info, stream, config)
        .await
        .map_err(SdkError::Redis)?;
    tokio::spawn(driver);
    Ok(connection)
}

/// kv 客户端：绑定授权命名空间，底层复用一条标准 redis 多路复用连接。
#[derive(Clone)]
pub struct Kv {
    namespace: String,
    connection: MultiplexedConnection,
}

impl std::fmt::Debug for Kv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Kv")
            .field("namespace", &self.namespace)
            .finish_non_exhaustive()
    }
}

impl Kv {
    /// 通过 `AppContext` 的拨号器连接本机 `aisled` 缓存入口（`aisle/redis/1`）。
    pub async fn connect(ctx: &AppContext, namespace: &str) -> Result<Self> {
        validate_namespace(namespace)?;
        let address = ctx.service_address().to_string();
        let dialer = ctx.dialer();
        let connection = open_multiplexed(dialer, &address).await?;
        Ok(Self {
            namespace: namespace.to_string(),
            connection,
        })
    }

    /// 用显式流构造（由 `aisled` 直连 iroh RESP 流或测试内存流）。
    pub async fn from_stream<S>(namespace: &str, stream: S) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        validate_namespace(namespace)?;
        let config = redis::AsyncConnectionConfig::new()
            .set_response_timeout(Some(DEFAULT_RESPONSE_TIMEOUT));
        let connection = multiplexed_from_stream(stream, config).await?;
        Ok(Self {
            namespace: namespace.to_string(),
            connection,
        })
    }

    /// 命名空间。
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// 原生多路复用连接（供高级 `AsyncCommands` 命令使用）。
    pub fn connection(&self) -> MultiplexedConnection {
        self.connection.clone()
    }

    /// 返回原生 `AsyncCommands` 执行器，用于 SDK 未封装的命令。
    pub fn commands(&self) -> std::sync::Arc<std::sync::Mutex<MultiplexedConnection>> {
        Arc::new(std::sync::Mutex::new(self.connection.clone()))
    }

    fn scoped(&self, key: &str) -> Result<String> {
        let full = namespaced_key(&self.namespace, key);
        if !key_in_namespace(&self.namespace, &full) {
            return Err(SdkError::PermissionDenied(format!(
                "key {key:?} escapes namespace {:?}",
                self.namespace
            )));
        }
        Ok(full)
    }

    /// 读取字符串键。
    pub async fn get(&self, key: &str) -> Result<Option<String>> {
        let mut conn = self.connection.clone();
        let full = self.scoped(key)?;
        conn.get(full).await.map_err(SdkError::from)
    }

    /// 写入字符串键。
    pub async fn set(&self, key: &str, value: &[u8]) -> Result<()> {
        let mut conn = self.connection.clone();
        let full = self.scoped(key)?;
        conn.set(full, value).await.map_err(SdkError::from)
    }

    /// 带秒级 TTL 写入（标准 `SETEX`，与 `redis` crate 的 `set_ex` 一致）。
    pub async fn set_ex(&self, key: &str, value: &[u8], seconds: u64) -> Result<()> {
        let mut conn = self.connection.clone();
        let full = self.scoped(key)?;
        conn.set_ex(full, value, seconds)
            .await
            .map_err(SdkError::from)
    }

    /// 删除键，返回删除数量。
    pub async fn del(&self, key: &str) -> Result<u64> {
        let mut conn = self.connection.clone();
        let full = self.scoped(key)?;
        conn.del(full).await.map_err(SdkError::from)
    }

    /// 读取哈希字段。
    pub async fn hget(&self, key: &str, field: &str) -> Result<Option<String>> {
        let mut conn = self.connection.clone();
        let full = self.scoped(key)?;
        conn.hget(full, field).await.map_err(SdkError::from)
    }

    /// 写入哈希字段。
    pub async fn hset(&self, key: &str, field: &str, value: &[u8]) -> Result<bool> {
        let mut conn = self.connection.clone();
        let full = self.scoped(key)?;
        let n: usize = conn
            .hset(full, field, value)
            .await
            .map_err(SdkError::from)?;
        Ok(n > 0)
    }

    /// 原子递增。
    pub async fn incr(&self, key: &str, delta: i64) -> Result<i64> {
        let mut conn = self.connection.clone();
        let full = self.scoped(key)?;
        conn.incr(full, delta).await.map_err(SdkError::from)
    }
}

async fn open_multiplexed(
    dialer: Arc<dyn StreamDialer>,
    address: &str,
) -> Result<MultiplexedConnection> {
    let stream = dialer.dial(address).await?;
    let config =
        redis::AsyncConnectionConfig::new().set_response_timeout(Some(DEFAULT_RESPONSE_TIMEOUT));
    multiplexed_from_stream(stream, config).await
}
