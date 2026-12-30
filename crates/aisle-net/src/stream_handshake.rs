//! 跨节点 TCP 字节流（`RelayHeader.alpn == aisle/net/stream/1`）的最小协议。
//!
//! 两端都是本仓的 `aisled`：客户端是 `NetPlane::open_stream_to` / `NetService.OpenStream`，
//! 目标端是 `daemon.rs` 注入 `RelayService` 的 `LocalDialer`。
//!
//! ```text
//! RelayHeader.parameters:  目标 TCP 端口（2 字节大端），逐跳原样传递
//! target -> client:          status (u8: 0=ok, 1=denied, 2=connect_failed)
//!                            若 status != 0：reason_len (u8) + reason (utf8)
//! 之后双向纯字节透传，直到任何一侧半关闭。
//! ```
//!
//! 目的端口白名单在**目标节点**按自己的 `vpn_allowed_tcp_ports` 检查（默认空 = 全拒），
//! 拨号地址永远是本机回环 `127.0.0.1:<port>`，绝不对任意地址拨号（防 SSRF）。

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 目标端握手状态：接受并开始透传。
pub const STATUS_OK: u8 = 0;
/// 目标端握手状态：端口不在白名单。
pub const STATUS_DENIED: u8 = 1;
/// 目标端握手状态：回环拨号失败（如连接被拒）。
pub const STATUS_CONNECT_FAILED: u8 = 2;

/// 握手失败原因（已回读目标端给的文本）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeRejected {
    pub denied: bool,
    pub reason: String,
}

impl std::fmt::Display for HandshakeRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.denied {
            write!(f, "stream denied by target: {}", self.reason)
        } else {
            write!(f, "target connect failed: {}", self.reason)
        }
    }
}

impl std::error::Error for HandshakeRejected {}

/// 把目标端口编码进 `RelayHeader.parameters`（2 字节大端）。
pub fn encode_port_parameters(port: u16) -> Vec<u8> {
    port.to_be_bytes().to_vec()
}

/// 从 `ConnectInfo.parameters` 解出目标端口；格式不符返回 `None`。
pub fn decode_port_parameters(parameters: &[u8]) -> Option<u16> {
    if parameters.len() != 2 {
        return None;
    }
    Some(u16::from_be_bytes([parameters[0], parameters[1]]))
}

/// 客户端：读目标节点的握手结果；`Ok(())` 表示可以开始双向透传。
pub async fn client_read_status<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<Result<(), HandshakeRejected>> {
    let mut status = [0u8; 1];
    stream.read_exact(&mut status).await?;
    match status[0] {
        STATUS_OK => Ok(Ok(())),
        code => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut msg = vec![0u8; len[0] as usize];
            if !msg.is_empty() {
                stream.read_exact(&mut msg).await?;
            }
            Ok(Err(HandshakeRejected {
                denied: code == STATUS_DENIED,
                reason: String::from_utf8_lossy(&msg).to_string(),
            }))
        }
    }
}

/// 目标端：回写握手结果。
pub async fn server_write_status<S: AsyncWrite + Unpin>(
    stream: &mut S,
    result: Result<(), (bool, &str)>,
) -> io::Result<()> {
    match result {
        Ok(()) => {
            stream.write_all(&[STATUS_OK]).await?;
        }
        Err((denied, reason)) => {
            let code = if denied { STATUS_DENIED } else { STATUS_CONNECT_FAILED };
            let bytes = reason.as_bytes();
            let n = bytes.len().min(255) as u8;
            let mut out = Vec::with_capacity(2 + n as usize);
            out.push(code);
            out.push(n);
            out.extend_from_slice(&bytes[..n as usize]);
            stream.write_all(&out).await?;
        }
    }
    stream.flush().await
}

/// 目标端是否允许拨号该端口（`vpn_allowed_tcp_ports` 白名单，默认空 = 全拒）。
pub fn port_allowed(allowed_tcp_ports: &[u16], port: u16) -> bool {
    port != 0 && allowed_tcp_ports.contains(&port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn handshake_ok_roundtrip() {
        let (mut a, mut b) = tokio::io::duplex(64);
        let server = tokio::spawn(async move {
            server_write_status(&mut b, Ok(())).await.unwrap();
            b.write_all(b"payload").await.unwrap();
        });
        assert_eq!(client_read_status(&mut a).await.unwrap(), Ok(()));
        let mut rest = vec![0u8; 7];
        a.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"payload");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn handshake_denied_and_connect_failed_carry_reason() {
        let (mut a, mut b) = tokio::io::duplex(64);
        let server = tokio::spawn(async move {
            server_write_status(&mut b, Err((true, "port 22 not in vpn_allowed_tcp_ports")))
                .await
                .unwrap();
        });
        let err = client_read_status(&mut a).await.unwrap().unwrap_err();
        assert!(err.denied);
        assert!(err.reason.contains("not in vpn_allowed_tcp_ports"));
        server.await.unwrap();

        let (mut a, mut b) = tokio::io::duplex(64);
        let server = tokio::spawn(async move {
            server_write_status(&mut b, Err((false, "connection refused"))).await.unwrap();
        });
        let err = client_read_status(&mut a).await.unwrap().unwrap_err();
        assert!(!err.denied);
        assert!(err.reason.contains("connection refused"));
        server.await.unwrap();
    }

    #[test]
    fn port_parameters_roundtrip_and_whitelist_default_deny() {
        assert_eq!(decode_port_parameters(&encode_port_parameters(443)), Some(443));
        assert_eq!(decode_port_parameters(&[1, 2, 3]), None);
        assert_eq!(decode_port_parameters(&[]), None);
        assert!(port_allowed(&[22, 443], 443));
        assert!(!port_allowed(&[22, 443], 8080));
        assert!(!port_allowed(&[], 443), "empty whitelist denies everything");
        assert!(!port_allowed(&[0], 0), "port 0 is never a valid target");
    }
}
