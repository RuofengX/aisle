//! `aisle kv proxy`：本机回环 Redis 兼容代理。
//!
//! 监听只允许本机回环 TCP（`127.0.0.1` / `::1`）或权限受控的本机 Unix socket；
//! 每条客户端连接通过注入的 [`ByteStreamFactory`] 打开到目标缓存节点的字节流
//! （生产环境是 `aisle-net` 的 iroh RESP 流，测试环境可是本机上游 UDS/TCP），
//! 然后做双向字节转发与正确的半关闭。

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use crate::error::{CliError, CliResult};

/// 双向转发的字节流：实现 tokio 的 `AsyncRead + AsyncWrite`。
pub trait ByteStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T> ByteStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

/// 上游字节流工厂：由调用方注入（生产为 iroh 流，测试为本机上游）。
#[async_trait]
pub trait ByteStreamFactory: Send + Sync {
    async fn connect(&self, target: &str) -> io::Result<Box<dyn ByteStream>>;
}

/// 代理监听与资源限制配置。
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// 目标缓存节点（EndpointId 或节点名）
    pub target: String,
    /// 监听 IP；只允许回环地址
    pub bind: IpAddr,
    /// TCP 监听端口（与 `unix_socket` 二选一）
    pub port: Option<u16>,
    /// 本机 Unix socket 路径（与 `port` 二选一）
    pub unix_socket: Option<PathBuf>,
    /// 最大并发连接数（超过后排队，不无限开子任务）
    pub max_connections: usize,
    /// 空闲超时：任一方向长时间无数据则关闭连接
    pub idle_timeout: Option<Duration>,
}

impl ProxyConfig {
    pub fn tcp(bind: IpAddr, port: u16, target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            bind,
            port: Some(port),
            unix_socket: None,
            max_connections: 128,
            idle_timeout: Some(Duration::from_secs(300)),
        }
    }

    pub fn unix(path: impl Into<PathBuf>, target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            bind: std::net::Ipv4Addr::LOCALHOST.into(),
            port: None,
            unix_socket: Some(path.into()),
            max_connections: 128,
            idle_timeout: Some(Duration::from_secs(300)),
        }
    }

    /// 监听约束校验（与 CLI 层双保险）：
    /// 必须恰好选一个监听端点；监听 IP 只能是本机回环地址。
    pub fn validate(&self) -> CliResult<()> {
        if self.target.trim().is_empty() {
            return Err(CliError::usage("kv proxy 需要指定目标缓存节点 `--target`"));
        }
        match (self.port, &self.unix_socket) {
            (None, None) => {
                return Err(CliError::usage(
                    "`aisle kv proxy` 需要 `--local-port <PORT>` 或 `--unix-socket <PATH>`",
                ))
            }
            (Some(_), Some(_)) => {
                return Err(CliError::usage(
                    "`--local-port` 与 `--unix-socket` 只能二选一",
                ))
            }
            _ => {}
        }
        if self.port.is_some() {
            if !self.bind.is_loopback() {
                return Err(CliError::usage(format!(
                    "`aisle kv proxy` 只允许监听本机回环地址（127.0.0.1 / ::1），拒绝 `{}`；本机工具请用 `--local-port` 或 `--unix-socket`",
                    self.bind
                )));
            }
        }
        if let Some(path) = &self.unix_socket {
            if path.as_os_str().is_empty() {
                return Err(CliError::usage("`--unix-socket` 路径不能为空"));
            }
        }
        if self.max_connections == 0 {
            return Err(CliError::usage("最大并发连接数必须大于 0"));
        }
        Ok(())
    }
}

/// 运行中的本机代理句柄：拿得到实际监听地址，可优雅关闭，drop 时停止接受新连接。
pub struct RunningProxy {
    pub tcp_addr: Option<SocketAddr>,
    pub unix_socket: Option<PathBuf>,
    shutdown_tx: watch::Sender<bool>,
    accept_handle: Option<JoinHandle<()>>,
}

impl RunningProxy {
    /// 优雅关闭：停止接受新连接、通知所有连接任务退出、删除 Unix socket 文件。
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.accept_handle.take() {
            let _ = handle.await;
        }
        self.cleanup_socket();
    }

    fn cleanup_socket(&self) {
        if let Some(path) = &self.unix_socket {
            let _ = std::fs::remove_file(path);
        }
    }
}

impl Drop for RunningProxy {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.accept_handle.take() {
            handle.abort();
        }
        self.cleanup_socket();
    }
}

/// 启动本机回环代理。返回后监听已就绪。
pub async fn start_proxy(
    config: ProxyConfig,
    factory: Arc<dyn ByteStreamFactory>,
) -> CliResult<RunningProxy> {
    config.validate()?;

    let (listener, tcp_addr, unix_socket) = if let Some(port) = config.port {
        let addr = SocketAddr::new(config.bind, port);
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| CliError::config(format!("无法监听本机回环 {addr}：{e}")))?;
        let local = listener
            .local_addr()
            .map_err(|e| CliError::config(format!("无法读取监听地址：{e}")))?;
        (Listener::Tcp(listener), Some(local), None)
    } else {
        #[cfg(unix)]
        {
            let path = config
                .unix_socket
                .clone()
                .ok_or_else(|| CliError::usage("缺少监听端点"))?;
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = std::fs::create_dir_all(parent);
                }
            }
            // 清理上次异常退出遗留的 socket 文件（只删 socket 文件本身）。
            if let Ok(meta) = std::fs::symlink_metadata(&path) {
                use std::os::unix::fs::FileTypeExt;
                if meta.file_type().is_socket() {
                    let _ = std::fs::remove_file(&path);
                }
            }
            let listener = UnixListener::bind(&path)
                .map_err(|e| CliError::config(format!("无法监听 Unix socket {}：{e}", path.display())))?;
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
            (Listener::Unix(listener), None, Some(path))
        }
        #[cfg(not(unix))]
        {
            return Err(CliError::config(
                "当前平台不支持 `--unix-socket`，请使用 `--local-port` 监听 127.0.0.1",
            ));
        }
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let serve_config = config.clone();
    let handle = tokio::spawn(async move {
        serve(listener, factory, serve_config, shutdown_rx).await;
    });

    Ok(RunningProxy {
        tcp_addr,
        unix_socket,
        shutdown_tx,
        accept_handle: Some(handle),
    })
}

enum Listener {
    Tcp(TcpListener),
    #[cfg(unix)]
    Unix(UnixListener),
}

/// 监听器抽象：测试可直接构造任意实现（如内存流）驱动 `serve`。
#[async_trait]
pub trait Accept: Send {
    async fn accept(&self) -> io::Result<Box<dyn ByteStream>>;
}

#[async_trait]
impl Accept for Listener {
    async fn accept(&self) -> io::Result<Box<dyn ByteStream>> {
        match self {
            Listener::Tcp(listener) => {
                let (stream, _) = listener.accept().await?;
                let _ = stream.set_nodelay(true);
                Ok(Box::new(stream) as Box<dyn ByteStream>)
            }
            #[cfg(unix)]
            Listener::Unix(listener) => {
                let (stream, _) = listener.accept().await?;
                Ok(Box::new(stream) as Box<dyn ByteStream>)
            }
        }
    }
}

async fn serve<L>(
    listener: L,
    factory: Arc<dyn ByteStreamFactory>,
    config: ProxyConfig,
    mut shutdown: watch::Receiver<bool>,
) where
    L: Accept + Send + 'static,
{
    let semaphore = Arc::new(Semaphore::new(config.max_connections.max(1)));
    let idle = config.idle_timeout;
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => {
                let stream = match accepted {
                    Ok(stream) => stream,
                    Err(_err) => {
                        // 单次 accept 错误（如客户端提前断开）不影响监听循环。
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        continue;
                    }
                };
                // 超过并发上限时在这里排队等待，形成有界背压而不抛错、不崩溃。
                let permit = tokio::select! {
                    _ = shutdown.changed() => break,
                    permit = semaphore.clone().acquire_owned() => match permit {
                        Ok(permit) => permit,
                        Err(_) => break,
                    },
                };
                let factory = factory.clone();
                let target = config.target.clone();
                let mut conn_shutdown = shutdown.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let connected = tokio::select! {
                        _ = conn_shutdown.changed() => return,
                        res = factory.connect(&target) => res,
                    };
                    let upstream = match connected {
                        Ok(upstream) => upstream,
                        Err(_err) => {
                            // 上游连接失败：本连接关闭，不影响其他连接与监听循环。
                            drop(stream);
                            return;
                        }
                    };
                    let _ = forward(stream, upstream, idle, conn_shutdown).await;
                });
            }
        }
    }
}

/// 双向转发并正确处理半关闭：一端读完（EOF）只关闭对端写侧，另一方向继续到 EOF。
/// 任一方向出错或空闲超时则整条连接关闭，但不影响监听循环。
async fn forward(
    client: Box<dyn ByteStream>,
    upstream: Box<dyn ByteStream>,
    idle: Option<Duration>,
    mut shutdown: watch::Receiver<bool>,
) -> io::Result<(u64, u64)> {
    let (mut client_read, mut client_write) = tokio::io::split(client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(upstream);

    let (close_tx, mut close_rx) = watch::channel(false);
    let client_to_upstream = pump(
        &mut client_read,
        &mut upstream_write,
        idle,
        close_tx.clone(),
    );
    let upstream_to_client = pump(
        &mut upstream_read,
        &mut client_write,
        idle,
        close_tx,
    );
    tokio::pin!(client_to_upstream);
    tokio::pin!(upstream_to_client);

    enum Exit {
        Closed,
        Shutdown,
        Both(u64, u64),
    }

    let exit = tokio::select! {
        _ = shutdown.changed() => Exit::Shutdown,
        _ = close_rx.changed() => Exit::Closed,
        result = async {
            let (a, b) = tokio::join!(&mut client_to_upstream, &mut upstream_to_client);
            Exit::Both(a.unwrap_or(0), b.unwrap_or(0))
        } => result,
    };

    match exit {
        Exit::Both(a, b) => Ok((a, b)),
        Exit::Closed => Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "代理连接因空闲超时或错误关闭",
        )),
        Exit::Shutdown => Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "代理正在关闭",
        )),
    }
}

/// 单向泵：读到 EOF 时 `shutdown` 对端写侧（半关闭），另一方向不受影响。
async fn pump<R, W>(
    reader: &mut R,
    writer: &mut W,
    idle: Option<Duration>,
    close_tx: watch::Sender<bool>,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    let mut total = 0u64;
    loop {
        let read = match idle {
            Some(duration) => match timeout(duration, reader.read(&mut buf)).await {
                Ok(Ok(n)) => n,
                Ok(Err(err)) => {
                    let _ = close_tx.send(true);
                    return Err(err);
                }
                Err(_elapsed) => {
                    let _ = writer.shutdown().await;
                    let _ = close_tx.send(true);
                    return Ok(total);
                }
            },
            None => match reader.read(&mut buf).await {
                Ok(n) => n,
                Err(err) => {
                    let _ = close_tx.send(true);
                    return Err(err);
                }
            },
        };
        if read == 0 {
            // 半关闭：只把 FIN 传给对端写侧，继续等另一方向传完。
            if let Err(err) = writer.flush().await {
                let _ = close_tx.send(true);
                return Err(err);
            }
            let _ = writer.shutdown().await;
            return Ok(total);
        }
        if let Err(err) = writer.write_all(&buf[..read]).await {
            let _ = close_tx.send(true);
            return Err(err);
        }
        if let Err(err) = writer.flush().await {
            let _ = close_tx.send(true);
            return Err(err);
        }
        total += read as u64;
    }
}
