//! OpenFaaS Workloads HTTP 健康契约：监听 `PORT` 本机回环端口，提供 `/_/health` 与 `/_/ready`。
//!
//! 内置服务是 `svc` 微服务（gRPC 主体接口由 `.proto` 定义）；同时遵守 publish 托管的
//! OpenFaaS 健康端点契约，便于 supervisor 与本地调试做存活/就绪检查。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// 默认托管端口（未设置 `PORT` 时使用）。
pub const DEFAULT_PORT: u16 = 8080;

/// 健康状态共享标志。
#[derive(Clone, Default)]
pub struct HealthState {
    ready: Arc<AtomicBool>,
}

impl HealthState {
    /// 标记是否就绪可接客。
    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::SeqCst);
    }

    /// 当前是否就绪。
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }
}

/// 在 `127.0.0.1:<port>` 启动健康端点；返回实际监听端口与后台任务句柄。
pub async fn spawn_health_server(
    port: u16,
    state: HealthState,
) -> std::io::Result<(u16, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    let actual_port = listener.local_addr()?.port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let state = state.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = match socket.read(&mut buf).await {
                    Ok(n) if n > 0 => n,
                    _ => return,
                };
                let first_line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let path = first_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/")
                    .to_string();
                let (code, reason, body): (u16, &str, &str) = match path.as_str() {
                    "/_/health" => (200, "OK", "ok\n"),
                    "/_/ready" => {
                        if state.is_ready() {
                            (200, "OK", "ready\n")
                        } else {
                            (429, "Too Many Requests", "not ready\n")
                        }
                    }
                    _ => (404, "Not Found", "not found\n"),
                };
                let response = format!(
                    "HTTP/1.1 {code} {reason}\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    Ok((actual_port, handle))
}
