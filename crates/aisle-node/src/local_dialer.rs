//! 目标节点侧的本地流拨号器：`aisle/net/stream/1`（`NetService.OpenStream`）到达
//! 本节点后，按本节点 `vpn_allowed_tcp_ports` 白名单只向**回环** `127.0.0.1:<port>`
//! 拨号，并回写握手结果。
//!
//! 安全边界（防 SSRF）：
//! - 端口由 `RelayHeader.parameters`（2 字节大端）给出，逐跳原样传递；
//! - 端口必须非 0 且在节点 `vpn_allowed_tcp_ports` 内（默认空 = 全拒）；
//! - 拨号地址写死回环 `127.0.0.1`，绝不接受成员指定的任意 IPv4/IPv6/域名。
//!
//! 拒绝时仍返回一个字节流（只可读出预先写入的拒绍帧），因为 `LocalDialer` 的错误
//! 只能是一个 `io::Error` 无法带上结构化原因；这样调用方能拿到「被拒/端口未放行」
//! 这样的明确原因，而不是笼统的 gRPC 错误。

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use aisle_net::relay::{BoxByteStream, LocalDialer};
use aisle_net::duplex::ConnectInfo;
use aisle_net::stream_handshake as hs;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// 已连接的 TCP 字节流（前面先输出一段握手前缀），或一条预写了拒绍帧的只读流。
#[derive(Debug)]
pub enum DialStream {
    /// 接受：先吐出 `prefix`（`STATUS_OK` 字节），然后透明转发到回环 TCP。
    /// 注意：**不能**把状态字节写到 TCP 里（那会污染目标应用的数据）。
    Accepted {
        tcp: tokio::net::TcpStream,
        prefix: Vec<u8>,
        offset: usize,
    },
    /// 拒绍：读出 `buf` 后就 EOF，写方向丢弃。
    Rejected { buf: Vec<u8>, offset: usize },
}

impl DialStream {
    pub fn accepted(tcp: tokio::net::TcpStream) -> Self {
        DialStream::Accepted {
            tcp,
            prefix: vec![hs::STATUS_OK],
            offset: 0,
        }
    }

    pub fn rejected() -> Self {
        DialStream::Rejected {
            buf: Vec::new(),
            offset: 0,
        }
    }
}

impl AsyncRead for DialStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            DialStream::Accepted { tcp, prefix, offset } => {
                if *offset < prefix.len() {
                    let n = (prefix.len() - *offset).min(buf.remaining());
                    let start = *offset;
                    buf.put_slice(&prefix[start..start + n]);
                    *offset += n;
                    return Poll::Ready(Ok(()));
                }
                Pin::new(tcp).poll_read(cx, buf)
            }
            DialStream::Rejected { buf: data, offset } => {
                let remaining = &data[*offset..];
                let n = remaining.len().min(buf.remaining());
                buf.put_slice(&remaining[..n]);
                *offset += n;
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for DialStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            DialStream::Accepted { tcp, .. } => Pin::new(tcp).poll_write(cx, buf),
            DialStream::Rejected { buf: data, .. } => {
                // 拒绍帧尚未写完时（如构造后立即写），先收集起来让 read 能读到；
                // 写完后再写入则丢弃（上层不会读它）。
                if data.len() < 512 {
                    data.extend_from_slice(buf);
                }
                Poll::Ready(Ok(buf.len()))
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            DialStream::Accepted { tcp, .. } => Pin::new(tcp).poll_flush(cx),
            DialStream::Rejected { .. } => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            DialStream::Accepted { tcp, .. } => Pin::new(tcp).poll_shutdown(cx),
            DialStream::Rejected { .. } => Poll::Ready(Ok(())),
        }
    }
}

/// 生产用：只拨回环 `127.0.0.1:<port>` 的 `LocalDialer`。
pub struct LoopbackTcpDialer {
    /// 本节点放行的 TCP 目的端口白名单（`vpn_allowed_tcp_ports`，默认空 = 全拒）。
    pub allowed_tcp_ports: Arc<Vec<u16>>,
}

impl std::fmt::Debug for LoopbackTcpDialer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoopbackTcpDialer")
            .field("allowed_tcp_ports", &self.allowed_tcp_ports)
            .finish()
    }
}

impl LocalDialer for LoopbackTcpDialer {
    fn dial_local(
        &self,
        alpn: Vec<u8>,
        info: ConnectInfo,
    ) -> Pin<Box<dyn Future<Output = io::Result<BoxByteStream>> + Send>> {
        let allowed = self.allowed_tcp_ports.clone();
        Box::pin(async move {
            if alpn.as_slice() != aisle_net::alpn::NET_STREAM {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "no local relay dialer for this ALPN",
                ));
            }
            dial_loopback_tcp(&allowed, &info.parameters).await
        })
    }
}

/// 对一条已到达本节点的 `aisle/net/stream/1` 流做端口白名单校验 + 回环拨号 +
/// 回写握手结果；返回的字节流已可直接双向透传（或只读出拒绍帧）。
pub async fn dial_loopback_tcp(
    allowed_tcp_ports: &[u16],
    parameters: &[u8],
) -> io::Result<BoxByteStream> {
    let Some(port) = hs::decode_port_parameters(parameters) else {
        let mut s = DialStream::rejected();
        let _ = hs::server_write_status(&mut s, Err((true, "missing target port"))).await;
        return Ok(Box::new(s));
    };
    if !hs::port_allowed(allowed_tcp_ports, port) {
        let mut s = DialStream::rejected();
        let _ = hs::server_write_status(&mut s, Err((true, "port not in vpn_allowed_tcp_ports"))).await;
        return Ok(Box::new(s));
    }
    match tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).await {
        Ok(tcp) => Ok(Box::new(DialStream::accepted(tcp))),
        Err(e) => {
            let mut s = DialStream::rejected();
            let reason = format!("loopback connect failed: {e}");
            let _ = hs::server_write_status(&mut s, Err((false, &reason))).await;
            Ok(Box::new(s))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn read_status(stream: &mut BoxByteStream) -> Result<(), hs::HandshakeRejected> {
        hs::client_read_status(stream).await.expect("status read")
    }

    #[tokio::test]
    async fn port_outside_whitelist_is_denied_without_dialing() {
        let mut s = dial_loopback_tcp(&[22], &hs::encode_port_parameters(443)).await.unwrap();
        let err = read_status(&mut s).await.unwrap_err();
        assert!(err.denied);
        assert!(err.reason.contains("vpn_allowed_tcp_ports"), "{}", err.reason);

        // 空白名单：全拒（默认拒绝）。
        let mut s = dial_loopback_tcp(&[], &hs::encode_port_parameters(443)).await.unwrap();
        let err = read_status(&mut s).await.unwrap_err();
        assert!(err.denied);
    }

    #[tokio::test]
    async fn missing_parameters_is_denied() {
        let mut s = dial_loopback_tcp(&[443], &[]).await.unwrap();
        let err = read_status(&mut s).await.unwrap_err();
        assert!(err.denied);
        assert!(err.reason.contains("missing target port"), "{}", err.reason);
    }

    #[tokio::test]
    async fn allowed_port_echoes_through_the_dialer() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let echo = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
        });
        let mut s = dial_loopback_tcp(&[port], &hs::encode_port_parameters(port)).await.unwrap();
        assert_eq!(read_status(&mut s).await, Ok(()));
        s.write_all(b"hello").await.unwrap();
        s.flush().await.unwrap();
        let mut buf = [0u8; 5];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        echo.await.unwrap();
    }

    #[tokio::test]
    async fn allowed_port_without_listener_reports_connect_failed() {
        // 拿一个确定无监听的端口（先绑再关）。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut s = dial_loopback_tcp(&[port], &hs::encode_port_parameters(port)).await.unwrap();
        let err = read_status(&mut s).await.unwrap_err();
        assert!(!err.denied);
        assert!(err.reason.contains("loopback connect failed"), "{}", err.reason);
    }
}
