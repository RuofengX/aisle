//! kv proxy 测试：回环约束、字节双向转发、半关闭、并发、超限不崩、shutdown 停止接受新连接。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aisle_cli::proxy::{start_proxy, ByteStream, ByteStreamFactory, ProxyConfig};
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// 测试工厂：连接到给定的本机 TCP 上游（模拟 iroh 流）。
struct TcpUpstreamFactory {
    upstream: SocketAddr,
    connects: AtomicUsize,
}

#[async_trait]
impl ByteStreamFactory for TcpUpstreamFactory {
    async fn connect(&self, _target: &str) -> io::Result<Box<dyn ByteStream>> {
        self.connects.fetch_add(1, Ordering::SeqCst);
        let stream = TcpStream::connect(self.upstream).await?;
        Ok(Box::new(stream) as Box<dyn ByteStream>)
    }
}

/// 上游 echo 服务：读多少回多少。
async fn spawn_echo() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

/// 上游「读完 EOF 后再写响应」服务：用来验证客户端写侧半关闭后仍能收到响应。
async fn spawn_read_then_reply() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { break };
            tokio::spawn(async move {
                let mut data = Vec::new();
                let _ = stream.read_to_end(&mut data).await;
                let reply = format!("got-{}:{}", data.len(), String::from_utf8_lossy(&data));
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

fn cfg(bind: IpAddr, port: u16) -> ProxyConfig {
    let mut cfg = ProxyConfig::tcp(bind, port, "node-a");
    cfg.idle_timeout = Some(Duration::from_secs(5));
    cfg
}

#[tokio::test]
async fn rejects_non_loopback_bind_before_listening() {
    for bind in [
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        "192.168.1.5".parse::<IpAddr>().unwrap(),
        "8.8.8.8".parse::<IpAddr>().unwrap(),
    ] {
        let upstream = spawn_echo().await;
        let factory = Arc::new(TcpUpstreamFactory { upstream, connects: AtomicUsize::new(0) });
        let err = start_proxy(cfg(bind, 0), factory)
            .await
            .err()
            .expect("非回环监听必须被拒绝");
        assert!(err.human().contains("回环"), "{bind}: {err}");
    }
}

#[tokio::test]
async fn proxy_forward_bidirectional_and_half_close() {
    let upstream = spawn_read_then_reply().await;
    let factory = Arc::new(TcpUpstreamFactory { upstream, connects: AtomicUsize::new(0) });
    let proxy = start_proxy(cfg(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), factory)
        .await
        .expect("启动代理");
    let addr = proxy.tcp_addr.expect("应有监听地址");
    assert!(addr.ip().is_loopback());

    let mut client = TcpStream::connect(addr).await.unwrap();
    // 写一些字节，然后仅关闭写的半侧（FIN），不再写入。
    client.write_all(b"hello-aisle").await.unwrap();
    client.shutdown().await.unwrap();

    // 半关闭后应仍能读到上游对全部字节的响应。
    let mut response = Vec::new();
    let n = tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut response))
        .await
        .expect("不应超时")
        .expect("应能读到响应");
    assert!(n > 0);
    assert_eq!(
        String::from_utf8_lossy(&response),
        "got-11:hello-aisle",
        "半关闭后上游应能读完并返回响应"
    );

    proxy.shutdown().await;
}

#[tokio::test]
async fn proxy_handles_concurrent_connections() {
    let upstream = spawn_echo().await;
    let factory = Arc::new(TcpUpstreamFactory { upstream, connects: AtomicUsize::new(0) });
    let proxy = start_proxy(cfg(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), factory)
        .await
        .expect("启动代理");
    let addr = proxy.tcp_addr.unwrap();

    let mut tasks = Vec::new();
    for i in 0..16u32 {
        tasks.push(tokio::spawn(async move {
            let mut client = TcpStream::connect(addr).await.unwrap();
            let payload = format!("msg-{i}");
            client.write_all(payload.as_bytes()).await.unwrap();
            let mut buf = vec![0u8; payload.len()];
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(String::from_utf8_lossy(&buf), payload);
        }));
    }
    for task in tasks {
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("并发连接不应卡住")
            .expect("任务应正常完成");
    }
    proxy.shutdown().await;
}

#[tokio::test]
async fn proxy_respects_connection_limit_without_crashing() {
    let upstream = spawn_echo().await;
    let factory = Arc::new(TcpUpstreamFactory { upstream, connects: AtomicUsize::new(0) });
    let mut cfg = cfg(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    cfg.max_connections = 2;
    let proxy = start_proxy(cfg, factory).await.expect("启动代理");
    let addr = proxy.tcp_addr.unwrap();

    // 开超过上限的连接，前两个占着不放，后续应排队但不能崩溃；关闭前两个后应全部可用。
    let mut idle_clients = Vec::new();
    for _ in 0..2 {
        let client = TcpStream::connect(addr).await.unwrap();
        idle_clients.push(client);
    }
    let mut waiters = Vec::new();
    for i in 0..4u32 {
        waiters.push(tokio::spawn(async move {
            let mut client = TcpStream::connect(addr).await.unwrap();
            let payload = format!("q-{i}");
            client.write_all(payload.as_bytes()).await.unwrap();
            let mut buf = vec![0u8; payload.len()];
            client.read_exact(&mut buf).await.unwrap();
            assert_eq!(String::from_utf8_lossy(&buf), payload);
        }));
    }
    // 超过上限的请求在关闭空闲连接前不会全部完成，但代理不能崩。
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(idle_clients);
    for task in waiters {
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("超过并发限制的请求在上限释放后应能完成")
            .expect("任务不应 panic");
    }
    proxy.shutdown().await;
}

#[tokio::test]
async fn shutdown_stops_accepting_new_connections() {
    let upstream = spawn_echo().await;
    let factory = Arc::new(TcpUpstreamFactory { upstream, connects: AtomicUsize::new(0) });
    let proxy = start_proxy(cfg(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), factory)
        .await
        .expect("启动代理");
    let addr = proxy.tcp_addr.unwrap();

    // 关闭前可以连上。
    let _ok = TcpStream::connect(addr).await.unwrap();
    proxy.shutdown().await;
    // 关闭后不再接受新连接（连接被拒或超时）。
    let refused = tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(addr)).await;
    match refused {
        Err(_elapsed) => {}
        Ok(Err(_)) => {}
        Ok(Ok(_)) => panic!("shutdown 后不应再接受新连接"),
    }
}

#[tokio::test]
async fn unix_socket_proxy_round_trips() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("kv-proxy.sock");
    let upstream = spawn_echo().await;
    let factory = Arc::new(TcpUpstreamFactory { upstream, connects: AtomicUsize::new(0) });
    let proxy = start_proxy(ProxyConfig::unix(&socket, "node-a"), factory)
        .await
        .expect("启动 Unix socket 代理");
    assert!(socket.exists());

    let mut client = tokio::net::UnixStream::connect(&socket).await.unwrap();
    client.write_all(b"ping-uds").await.unwrap();
    let mut buf = vec![0u8; 8];
    client.read_exact(&mut buf).await.unwrap();
    assert_eq!(String::from_utf8_lossy(&buf), "ping-uds");

    proxy.shutdown().await;
    assert!(!socket.exists(), "shutdown 后应删除 Unix socket 文件");
}

#[tokio::test]
async fn single_connection_upstream_failure_does_not_stop_proxy() {
    // 上游工厂第一次失败，第二次成功：监听循环不应因为单连接错误退出。
    struct FlakyFactory {
        upstream: SocketAddr,
        calls: AtomicUsize,
    }
    #[async_trait]
    impl ByteStreamFactory for FlakyFactory {
        async fn connect(&self, _target: &str) -> io::Result<Box<dyn ByteStream>> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "模拟上游拒绝"));
            }
            Ok(Box::new(TcpStream::connect(self.upstream).await?) as Box<dyn ByteStream>)
        }
    }
    let upstream = spawn_echo().await;
    let factory = Arc::new(FlakyFactory { upstream, calls: AtomicUsize::new(0) });
    let proxy = start_proxy(cfg(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), factory)
        .await
        .expect("启动代理");
    let addr = proxy.tcp_addr.unwrap();

    let first = TcpStream::connect(addr).await.unwrap();
    drop(first);
    tokio::time::sleep(Duration::from_millis(80)).await;

    let mut client = TcpStream::connect(addr).await.unwrap();
    client.write_all(b"second").await.unwrap();
    let mut buf = vec![0u8; 6];
    client.read_exact(&mut buf).await.unwrap();
    assert_eq!(String::from_utf8_lossy(&buf), "second");
    proxy.shutdown().await;
}
