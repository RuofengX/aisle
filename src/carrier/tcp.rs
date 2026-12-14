//! TCP 载体。

use std::net::SocketAddr;

use tokio::net::{TcpListener, TcpStream};

use super::Stream;

/// 主动连接。
pub async fn dial(addr: SocketAddr) -> std::io::Result<Stream> {
    let stream = TcpStream::connect(addr).await?;
    stream.set_nodelay(true)?;
    Ok(Box::new(stream))
}

/// 开始监听。
pub async fn bind(addr: SocketAddr) -> std::io::Result<TcpListener> {
    TcpListener::bind(addr).await
}

/// 接受一条入站连接。
pub async fn accept(listener: &TcpListener) -> std::io::Result<(SocketAddr, Stream)> {
    let (stream, remote) = listener.accept().await?;
    stream.set_nodelay(true)?;
    Ok((remote, Box::new(stream)))
}
