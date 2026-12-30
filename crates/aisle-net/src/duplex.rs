//! Bridge an iroh bidirectional QUIC stream into tonic 0.14's HTTP/2 transport.
//!
//! No TLS is layered on top: iroh's QUIC/TLS 1.3 connection already authenticated
//! the peer and encrypts the stream. The client therefore dials an `http://`
//! endpoint through `connect_with_connector_lazy`, and the server feeds accepted
//! duplexes into `Server::serve_with_incoming`.
//!
//! `Duplex` implements tokio `AsyncRead`/`AsyncWrite` by delegating to the iroh
//! stream types with fully qualified trait calls, and implements tonic's
//! `Connected` to expose the authenticated remote id (and, for hop-by-hop relayed
//! streams, the source member and previous hop separately from the TLS peer).

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures_core::Stream;
use hyper_util::rt::TokioIo;
use iroh::EndpointId;
use iroh::endpoint::{Connection, RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tonic::transport::server::Connected;
use tonic::transport::{Channel, Endpoint as TonicEndpoint};

/// Connection metadata made available to gRPC handlers through request
/// extensions (`request.extensions().get::<ConnectInfo>()`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectInfo {
    /// The TLS-authenticated peer on this hop (`conn.remote_id()`).
    pub peer_endpoint_id: EndpointId,
    /// The member that originated a relayed stream, when the stream arrived
    /// through a hop-by-hop relay. `None` for direct iroh connections.
    pub origin: Option<EndpointId>,
    /// The immediate upstream member that handed us a relayed stream, when
    /// different from `peer_endpoint_id`. `None` for direct connections.
    pub previous_hop: Option<EndpointId>,
    /// Opaque application parameters from the relay header (empty for direct
    /// connections). Relays forward them unchanged; the final target's
    /// `LocalDialer` interprets them according to its ALPN.
    pub parameters: Vec<u8>,
}

impl ConnectInfo {
    /// Metadata for a direct (single-hop) iroh connection.
    pub fn direct(peer: EndpointId) -> Self {
        Self {
            peer_endpoint_id: peer,
            origin: None,
            previous_hop: None,
            parameters: Vec::new(),
        }
    }

    /// The authenticated member identity that a Biscuit capability token's
    /// `node(...)` binding must be checked against (`peer` fact).
    ///
    /// For a directly connected iroh connection this is the TLS `remote_id`
    /// (`peer_endpoint_id`). For a stream delivered over the hop-by-hop relay
    /// (`origin` is `Some`), the application caller is the originating member,
    /// NOT the forwarding neighbour. `previous_hop` and `peer_endpoint_id` are
    /// for forwarding and audit only; never pass them to Biscuit `peer(...)`
    /// binding for a relayed call.
    pub fn authorization_peer(&self) -> EndpointId {
        match self.origin {
            Some(origin) => origin,
            None => self.peer_endpoint_id,
        }
    }

    /// Metadata for a stream received from `previous_hop` on behalf of `origin`.
    /// `tls_peer` must come from `conn.remote_id()`, never from the relay header.
    pub fn relayed(tls_peer: EndpointId, origin: EndpointId, previous_hop: EndpointId) -> Self {
        Self {
            peer_endpoint_id: tls_peer,
            origin: Some(origin),
            previous_hop: Some(previous_hop),
            parameters: Vec::new(),
        }
    }

    /// Same as [`ConnectInfo::relayed`] but carries the opaque application
    /// parameters from the relay header (e.g. the target TCP port for
    /// `aisle/net/stream/1`).
    pub fn relayed_with_parameters(
        tls_peer: EndpointId,
        origin: EndpointId,
        previous_hop: EndpointId,
        parameters: Vec<u8>,
    ) -> Self {
        Self {
            peer_endpoint_id: tls_peer,
            origin: Some(origin),
            previous_hop: Some(previous_hop),
            parameters,
        }
    }
}

/// A tokio-compatible byte stream over one iroh bidirectional QUIC stream.
#[derive(Debug)]
pub struct Duplex {
    send: SendStream,
    recv: RecvStream,
    info: ConnectInfo,
}

impl Duplex {
    pub fn new(send: SendStream, recv: RecvStream, info: ConnectInfo) -> Self {
        Self { send, recv, info }
    }

    /// The connection metadata attached to this stream.
    pub fn connect_info(&self) -> &ConnectInfo {
        &self.info
    }
}

impl AsyncRead for Duplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl AsyncWrite for Duplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // `SendStream::finish` sends the QUIC FIN for this stream's sending half.
        // A stream that is already finished/closed is treated as clean shutdown.
        let _ = self.get_mut().send.finish();
        Poll::Ready(Ok(()))
    }
}

impl Connected for Duplex {
    type ConnectInfo = ConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.info.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorization_peer_is_tls_peer_for_direct_connections() {
        let peer = iroh::SecretKey::generate().public();
        let info = ConnectInfo::direct(peer);
        assert_eq!(info.authorization_peer(), peer);
        assert_eq!(info.origin, None);
        assert_eq!(info.previous_hop, None);
    }

    #[test]
    fn authorization_peer_is_origin_for_relayed_connections() {
        let origin = iroh::SecretKey::generate().public();
        let upstream = iroh::SecretKey::generate().public();
        let info = ConnectInfo::relayed(upstream, origin, upstream);
        assert_eq!(info.authorization_peer(), origin);
        assert_ne!(info.authorization_peer(), upstream);
        assert_eq!(info.previous_hop, Some(upstream));
    }
}

/// Accept the next bidirectional stream as a tonic-ready [`Duplex`].
///
/// The metadata is taken from the TLS-authenticated connection only.
pub async fn accept_duplex(conn: &Connection) -> io::Result<Duplex> {
    let info = ConnectInfo::direct(conn.remote_id());
    let (send, recv) = conn
        .accept_bi()
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
    Ok(Duplex::new(send, recv, info))
}

/// Turn every bidirectional stream accepted on `conn` into a [`Duplex`] item for
/// `tonic::transport::Server::serve_with_incoming`.
///
/// The stream ends when `conn.accept_bi()` fails, which includes the connection
/// being closed. Each item preserves the authenticated connection metadata.
pub fn duplex_incoming(conn: Connection) -> impl Stream<Item = Result<Duplex, io::Error>> {
    let info = ConnectInfo::direct(conn.remote_id());
    futures_util::stream::unfold(Some((conn, info)), |state| async move {
        let (conn, info) = state?;
        match conn.accept_bi().await {
            Ok((send, recv)) => {
                let item = Ok(Duplex::new(send, recv, info.clone()));
                Some((item, Some((conn, info))))
            }
            Err(_) => None,
        }
    })
}

/// `tower::Service` connector that opens a new iroh bidirectional stream per
/// HTTP/2 connection and adapts it to hyper 1.x `rt::Read + rt::Write`.
#[derive(Debug, Clone)]
pub struct IrohConnector {
    conn: Connection,
}

impl IrohConnector {
    pub fn new(conn: Connection) -> Self {
        Self { conn }
    }
}

impl tower::Service<http::Uri> for IrohConnector {
    type Response = TokioIo<Duplex>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _req: http::Uri) -> Self::Future {
        let conn = self.conn.clone();
        Box::pin(async move {
            let info = ConnectInfo::direct(conn.remote_id());
            let (send, recv) = conn
                .open_bi()
                .await
                .map_err(|e| io::Error::other(e.to_string()))?;
            Ok(TokioIo::new(Duplex::new(send, recv, info)))
        })
    }
}

/// A tonic `Endpoint` that carries no TLS: iroh already encrypts the transport.
///
/// Uses `http://` deliberately; a `https://` endpoint would try to add a second
/// TLS layer inside the QUIC stream.
pub fn grpc_endpoint() -> TonicEndpoint {
    TonicEndpoint::from_static("http://aisle.local")
}

/// Create a lazy tonic [`Channel`] over an established iroh connection.
///
/// The channel opens a fresh iroh bidirectional stream per underlying HTTP/2
/// connection through [`IrohConnector`].
pub fn grpc_channel(conn: Connection) -> Channel {
    grpc_endpoint().connect_with_connector_lazy(IrohConnector::new(conn))
}
