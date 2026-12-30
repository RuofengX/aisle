//! queue 模块：高速队列客户端（标准 Redis List 语义 + `BLMOVE` 确认消费）。
//!
//! 消费纪律（`cache.md` §3/§5）：
//! - 每个 worker 用 `BLMOVE` 把消息从主队列挪进自己的 processing 列表；
//! - handler 成功返回后才从 processing 列表删除（确认）；
//! - 阻塞命令使用**独立连接**，不与普通命令复用 `MultiplexedConnection`。

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use redis::aio::MultiplexedConnection;
use redis::{AsyncCommands, aio::ConnectionLike};

use crate::app::AppContext;
use crate::error::{Result, SdkError};
use crate::kv::{multiplexed_from_stream, validate_namespace};
use crate::transport::StreamDialer;

/// `BLMOVE` 的默认阻塞超时秒数。
pub const DEFAULT_BLOCKING_TIMEOUT_SECS: f64 = 5.0;
/// processing 列表名后缀。
pub const PROCESSING_SUFFIX: &str = ":processing";

/// 队列主列表名（固定前缀，与队列名一一对应）。
pub fn queue_key(queue: &str) -> String {
    format!("aisle:queue:{queue}")
}

/// 某个 worker 的 processing 列表名。
pub fn processing_key(queue: &str, worker_id: &str) -> String {
    format!("{}:{}{}", queue_key(queue), worker_id, PROCESSING_SUFFIX)
}

/// 普通队列命令客户端（非阻塞，复用连接）。
#[derive(Clone)]
pub struct Queue {
    name: String,
    connection: MultiplexedConnection,
    dialer: Arc<dyn StreamDialer>,
    address: String,
}

impl std::fmt::Debug for Queue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Queue")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl Queue {
    /// 通过 `AppContext` 连接队列后端。
    pub async fn connect(ctx: &AppContext, name: &str) -> Result<Self> {
        validate_namespace(name)?;
        let address = ctx.service_address().to_string();
        let dialer = ctx.dialer();
        let stream = dialer.dial(&address).await?;
        let config = redis::AsyncConnectionConfig::new()
            .set_response_timeout(Some(crate::kv::DEFAULT_RESPONSE_TIMEOUT));
        let connection = multiplexed_from_stream(stream, config).await?;
        Ok(Self {
            name: name.to_string(),
            connection,
            dialer,
            address,
        })
    }

    /// 用显式流 + 拨号器构造（测试或直连）。
    pub async fn from_stream(
        name: &str,
        stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
        dialer: Arc<dyn StreamDialer>,
        address: impl Into<String>,
    ) -> Result<Self> {
        validate_namespace(name)?;
        let config = redis::AsyncConnectionConfig::new()
            .set_response_timeout(Some(crate::kv::DEFAULT_RESPONSE_TIMEOUT));
        let connection = multiplexed_from_stream(stream, config).await?;
        Ok(Self {
            name: name.to_string(),
            connection,
            dialer,
            address: address.into(),
        })
    }

    /// 队列名。
    pub fn name(&self) -> &str {
        &self.name
    }

    /// 投递一条消息（`RPUSH`），返回入队后队列长度。
    pub async fn push(&self, item: &[u8]) -> Result<i64> {
        let mut conn = self.connection.clone();
        let key = queue_key(&self.name);
        conn.rpush(key, item).await.map_err(SdkError::from)
    }

    /// 队列长度（调试用）。
    pub async fn len(&self) -> Result<i64> {
        let mut conn = self.connection.clone();
        let key = queue_key(&self.name);
        conn.llen(key).await.map_err(SdkError::from)
    }

    /// 是否为空。
    pub async fn is_empty(&self) -> Result<bool> {
        Ok(self.len().await? == 0)
    }

    /// 为阻塞消费打开**独立**连接（不与普通命令共享复用连接）。
    pub async fn blocking_connection(&self) -> Result<MultiplexedConnection> {
        let stream = self.dialer.dial(&self.address).await?;
        let config = redis::AsyncConnectionConfig::new().set_response_timeout(None);
        multiplexed_from_stream(stream, config).await
    }

    /// 以 `BLMOVE` + processing 列表语义启动一个阻塞消费者。
    ///
    /// 每个 worker 独占一条阻塞连接；`handler` 处理成功后消息从 processing 列表删除，
    /// 失败则留在 processing 列表等待回收任务重投（至少一次投递）。
    pub async fn consumer<H, Fut>(&self, worker_id: &str, mut handler: H) -> Result<ConsumerHandle>
    where
        H: FnMut(Vec<u8>) -> Fut + Send + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        validate_namespace(worker_id)?;
        let mut connection = self.blocking_connection().await?;
        let queue = queue_key(&self.name);
        let processing = processing_key(&self.name, worker_id);
        let mut stop_rx = tokio::sync::oneshot::channel::<()>();
        let worker_id = worker_id.to_string();
        let name = self.name.clone();
        let task = tokio::spawn(async move {
            loop {
                let popped: Option<String> = tokio::select! {
                    _ = &mut stop_rx.1 => break,
                    res = blmove(&mut connection, &queue, &processing, DEFAULT_BLOCKING_TIMEOUT_SECS) => {
                        match res {
                            Ok(v) => v,
                            Err(err) => {
                                if is_connection_level_error(&err) {
                                    // 连接中断：退出循环，由上层决定是否重建 worker。
                                    break;
                                }
                                continue;
                            }
                        }
                    }
                };
                let Some(item) = popped else { continue };
                let payload = item.into_bytes();
                match handler(payload.clone()).await {
                    Ok(()) => {
                        // 处理成功才确认：从 processing 列表移除该条消息（计数减一）。
                        let _: redis::RedisResult<i64> =
                            connection.lrem(&processing, 1, &payload).await;
                    }
                    Err(_) => {
                        // 处理失败：保留在 processing 列表，等待超时回收重投。
                    }
                }
                let _ = &name;
                let _ = &worker_id;
            }
        });
        Ok(ConsumerHandle {
            stop: Some(stop_rx.0),
            task: Some(task),
        })
    }
}

async fn blmove(
    connection: &mut MultiplexedConnection,
    source: &str,
    destination: &str,
    timeout_secs: f64,
) -> redis::RedisResult<Option<String>> {
    let mut cmd = redis::cmd("BLMOVE");
    cmd.arg(source)
        .arg(destination)
        .arg("LEFT")
        .arg("RIGHT")
        .arg(timeout_secs);
    let value = ConnectionLike::req_packed_command(connection, &cmd).await?;
    let value = value.extract_error()?;
    redis::from_redis_value::<Option<String>>(value).map_err(|e| e.into())
}

fn is_connection_level_error(err: &redis::RedisError) -> bool {
    err.is_connection_dropped() || err.is_connection_refusal() || err.is_io_error()
}

/// 运行中消费者的控制句柄。
pub struct ConsumerHandle {
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl ConsumerHandle {
    /// 请求优雅停止并等待消费者退出。
    pub async fn stop(mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for ConsumerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// 把超时未确认的消息从 processing 列表挪回主队列（至少一次重投）。
pub async fn reclaim_processing(
    connection: &mut MultiplexedConnection,
    queue: &str,
    worker_id: &str,
) -> Result<u64> {
    let processing = processing_key(queue, worker_id);
    let mut moved = 0u64;
    loop {
        let item: Option<String> =
            ConnectionLike::req_packed_command(connection, redis::cmd("RPOP").arg(&processing))
                .await
                .map_err(SdkError::from)
                .and_then(|v| v.extract_error().map_err(SdkError::from))
                .and_then(|v| {
                    redis::from_redis_value::<Option<String>>(v)
                        .map_err(|e| SdkError::Redis(e.into()))
                })?;
        match item {
            Some(item) => {
                let _: i64 = connection
                    .lpush(queue_key(queue), item)
                    .await
                    .map_err(SdkError::from)?;
                moved += 1;
            }
            None => break,
        }
    }
    Ok(moved)
}

/// 等待一段时间（测试辅助）。
pub async fn wait_for_blocking_timeout(timeout: Duration) {
    tokio::time::sleep(timeout).await;
}
