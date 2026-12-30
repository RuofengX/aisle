//! Integration tests for membership admission, revocation close, and the
//! iroh-stream <-> tonic HTTP/2 duplex bridge. Uses real iroh 1.7 endpoints on
//! loopback with relaying and external discovery disabled.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aisle_net::duplex::{accept_duplex, duplex_incoming, grpc_channel};
use aisle_net::membership::{
    JoinError, MemberTokenVerifier, Membership, MembershipHooks, VerifiedMember,
};
use aisle_net::{ConnectInfo, alpn};
use http::uri::PathAndQuery;
use iroh::endpoint::{Connection, PortmapperConfig, presets};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tonic::transport::Server;
use tonic::transport::server::Connected;

// ---------------------------------------------------------------------------
// Toy token verifier (stands in for aisle-authz).
//
// Token bytes: first 32 bytes are the node public key, then 8 bytes little-endian
// expiry seconds since UNIX_EPOCH (u64::MAX = never), then `count` u32 LE and
// `count` revocation id byte slices each prefixed by a u32 LE length.
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct TokenError(&'static str);
impl std::fmt::Display for TokenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

#[derive(Debug)]
struct ToyVerifier {
    /// Revocation ids the verifier itself knows to be revoked (authz set).
    revoked: std::sync::RwLock<Vec<Vec<u8>>>,
}

impl ToyVerifier {
    fn new() -> Self {
        Self {
            revoked: std::sync::RwLock::new(Vec::new()),
        }
    }

    fn revoke(&self, id: Vec<u8>) {
        self.revoked.write().unwrap().push(id);
    }
}

impl MemberTokenVerifier for ToyVerifier {
    type Error = TokenError;

    fn verify(&self, token: &[u8]) -> Result<VerifiedMember, Self::Error> {
        if token.len() < 44 {
            return Err(TokenError("token too short"));
        }
        let key: [u8; 32] = token[..32].try_into().unwrap();
        let node = iroh::PublicKey::from_bytes(&key).map_err(|_| TokenError("bad node key"))?;
        let expiry_secs = u64::from_le_bytes(token[32..40].try_into().unwrap());
        let expires_at =
            (expiry_secs != u64::MAX).then(|| UNIX_EPOCH + Duration::from_secs(expiry_secs));
        let count = u32::from_le_bytes(token[40..44].try_into().unwrap()) as usize;
        let mut offset = 44;
        let mut revocation_ids = Vec::with_capacity(count);
        for _ in 0..count {
            if token.len() < offset + 4 {
                return Err(TokenError("truncated revocation id length"));
            }
            let len = u32::from_le_bytes(token[offset..offset + 4].try_into().unwrap()) as usize;
            offset += 4;
            if token.len() < offset + len {
                return Err(TokenError("truncated revocation id"));
            }
            revocation_ids.push(token[offset..offset + len].to_vec());
            offset += len;
        }
        let revoked = self.revoked.read().unwrap();
        if revocation_ids.iter().any(|id| revoked.contains(id)) {
            return Err(TokenError("token revoked"));
        }
        Ok(VerifiedMember {
            node,
            groups: vec!["default".to_string()],
            expires_at,
            revocation_ids,
        })
    }
}

fn make_token(node: EndpointId, expiry: Option<SystemTime>, revocation_ids: &[&[u8]]) -> Vec<u8> {
    let mut token = node.as_bytes().to_vec();
    let expiry_secs = match expiry {
        Some(t) => t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
        None => u64::MAX,
    };
    token.extend_from_slice(&expiry_secs.to_le_bytes());
    token.extend_from_slice(&(revocation_ids.len() as u32).to_le_bytes());
    for id in revocation_ids {
        token.extend_from_slice(&(id.len() as u32).to_le_bytes());
        token.extend_from_slice(id);
    }
    token
}

fn fresh_id() -> EndpointId {
    SecretKey::generate().public()
}

fn verifier() -> Arc<ToyVerifier> {
    Arc::new(ToyVerifier::new())
}

// ---------------------------------------------------------------------------
// Pure membership table tests.
// ---------------------------------------------------------------------------

#[test]
fn stranger_only_allowed_on_join_alpn() {
    let m = Membership::new();
    let stranger = fresh_id();
    assert!(!m.admission_allowed(stranger, alpn::GRPC));
    assert!(!m.admission_allowed(stranger, alpn::SYNC));
    assert!(m.admission_allowed(stranger, alpn::JOIN));
    assert!(!m.is_member(stranger));
}

#[test]
fn join_enforces_token_node_equals_tls_remote_id() {
    let m = Membership::new();
    let v = verifier();
    let owner = fresh_id();
    let thief = fresh_id();
    let token = make_token(owner, None, &[]);
    // Thief presents owner's validly signed token: must fail binding check.
    match m.join_with_token(&*v, &token, thief) {
        Err(JoinError::NodeMismatch { token_node, peer }) => {
            assert_eq!(token_node, owner);
            assert_eq!(peer, thief);
        }
        other => panic!("expected node mismatch, got {other:?}"),
    }
    assert!(!m.is_member(thief));
    // Owner joining with own token succeeds.
    m.join_with_token(&*v, &token, owner).expect("owner join");
    assert!(m.is_member(owner));
    assert!(m.admission_allowed(owner, alpn::GRPC));
    assert!(m.admission_allowed(owner, alpn::REDIS));
}

#[test]
fn invalid_signature_is_rejected_by_verifier() {
    struct Reject;
    impl MemberTokenVerifier for Reject {
        type Error = TokenError;
        fn verify(&self, _: &[u8]) -> Result<VerifiedMember, Self::Error> {
            Err(TokenError("bad signature"))
        }
    }
    let m = Membership::new();
    let node = fresh_id();
    assert!(matches!(
        m.join_with_token(&Reject, b"garbage", node),
        Err(JoinError::Verify(_))
    ));
    assert!(!m.is_member(node));
}

#[test]
fn expired_and_revoked_tokens_are_refused() {
    let m = Membership::new();
    let v = verifier();
    let expired_node = fresh_id();
    let past = SystemTime::now() - Duration::from_secs(60);
    let expired_token = make_token(expired_node, Some(past), &[]);
    assert!(matches!(
        m.join_with_token(&*v, &expired_token, expired_node),
        Err(JoinError::Expired)
    ));

    let revoked_node = fresh_id();
    let token = make_token(revoked_node, None, &[b"block-sig-1"]);
    v.revoke(b"block-sig-1".to_vec());
    assert!(matches!(
        m.join_with_token(&*v, &token, revoked_node),
        Err(JoinError::Verify(_))
    ));
    assert!(!m.is_member(revoked_node));

    // A node that already joined and is later revoked is removed from the table.
    let member = fresh_id();
    let token = make_token(member, None, &[b"block-sig-2"]);
    m.join_with_token(&*v, &token, member).unwrap();
    assert!(m.revoke_endpoint(member));
    assert!(!m.is_member(member));
}

#[test]
fn revocation_ids_remove_members_and_record_grow_only_set() {
    let m = Membership::new();
    let v = verifier();
    let a = fresh_id();
    let b = fresh_id();
    let token_a = make_token(a, None, &[b"id-a"]);
    let token_b = make_token(b, None, &[b"id-b"]);
    m.join_with_token(&*v, &token_a, a).unwrap();
    m.join_with_token(&*v, &token_b, b).unwrap();
    assert_eq!(m.live_members().len(), 2);

    let removed = m.apply_revocation_ids(vec![b"id-a".to_vec()]);
    assert_eq!(removed, vec![a]);
    assert!(!m.is_member(a));
    assert!(m.is_member(b));
    assert_eq!(m.live_members().len(), 1);
}

#[test]
fn live_member_connection_tracking_uses_weak_handles() {
    // The table exposes the number of live tracked connections; with no real
    // connection it is zero and never panics.
    let m = Membership::new();
    assert_eq!(m.tracked_connection_count(fresh_id()), 0);
    assert_eq!(m.close_connections(fresh_id(), 1, b"none"), 0);
}

// ---------------------------------------------------------------------------
// Real iroh endpoints on loopback.
// ---------------------------------------------------------------------------

async fn bind_endpoint(hooks: MembershipHooks) -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .portmapper_config(PortmapperConfig::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")
        .unwrap()
        .hooks(hooks)
        .bind()
        .await
        .expect("bind iroh endpoint on loopback")
}

fn loopback_addr(ep: &Endpoint) -> EndpointAddr {
    let addr = ep.bound_sockets().into_iter().next().expect("bound socket");
    let mut addr = addr;
    addr.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    EndpointAddr::new(ep.id()).with_ip_addr(addr)
}

/// Echo handler used on a business ALPN.
#[derive(Debug, Clone, Copy)]
struct Echo;

impl ProtocolHandler for Echo {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let (mut send, mut recv) = conn.accept_bi().await?;
        let data = recv
            .read_to_end(64 * 1024)
            .await
            .map_err(AcceptError::from_err)?;
        send.write_all(&data).await.map_err(AcceptError::from_err)?;
        send.finish().map_err(AcceptError::from_err)?;
        conn.closed().await;
        Ok(())
    }
}

/// Join handler: reads one length-prefixed token and records acceptance.
#[derive(Debug, Clone)]
struct JoinHandler {
    membership: Arc<Membership>,
    verifier: Arc<ToyVerifier>,
}

impl ProtocolHandler for JoinHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let (mut send, mut recv) = conn.accept_bi().await?;
        let token = recv
            .read_to_end(4096)
            .await
            .map_err(AcceptError::from_err)?;
        let peer = conn.remote_id();
        let ok = self
            .membership
            .join_with_token(&*self.verifier, &token, peer)
            .is_ok();
        send.write_all(if ok { b"ok" } else { b"denied" })
            .await
            .map_err(AcceptError::from_err)?;
        send.finish().map_err(AcceptError::from_err)?;
        conn.closed().await;
        Ok(())
    }
}

#[tokio::test]
async fn real_endpoint_membership_join_and_revocation() {
    let server_members = Arc::new(Membership::new());
    let server_verifier = verifier();
    let server_ep = bind_endpoint(MembershipHooks::new(server_members.clone())).await;
    let server_router = Router::builder(server_ep.clone())
        .accept(alpn::GRPC, Echo)
        .accept(
            alpn::JOIN,
            JoinHandler {
                membership: server_members.clone(),
                verifier: server_verifier.clone(),
            },
        )
        .spawn();

    let client_members = Arc::new(Membership::new());
    let client_ep = bind_endpoint(MembershipHooks::new(client_members.clone())).await;
    let server_addr = loopback_addr(&server_ep);

    // 1. Stranger: business ALPN rejected by server after_handshake.
    let rejected = tokio::time::timeout(
        Duration::from_secs(5),
        client_ep.connect(server_addr.clone(), alpn::GRPC),
    )
    .await
    .expect("connect timeout");
    assert!(
        rejected.is_err(),
        "non-member must not connect to business ALPN"
    );

    // 2. Stranger with someone else's token: join must refuse (binding check).
    let victim = fresh_id();
    let stolen_token = make_token(victim, None, &[]);
    let conn = client_ep
        .connect(server_addr.clone(), alpn::JOIN)
        .await
        .expect("join ALPN is reachable for non-members");
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(&stolen_token).await.unwrap();
    send.finish().unwrap();
    let mut reply = Vec::new();
    while let Some(chunk) = recv.read_chunk(64).await.unwrap() {
        reply.extend_from_slice(chunk.as_ref());
    }
    assert_eq!(reply, b"denied");
    assert!(!server_members.is_member(victim));
    assert!(!server_members.is_member(client_ep.id()));
    conn.close(iroh::endpoint::VarInt::from_u32(0), b"done");

    // 3. Valid join with own token succeeds, then business ALPN works.
    let own_token = make_token(client_ep.id(), None, &[]);
    let conn = client_ep
        .connect(server_addr.clone(), alpn::JOIN)
        .await
        .unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(&own_token).await.unwrap();
    send.finish().unwrap();
    let mut status = Vec::new();
    while let Some(chunk) = recv.read_chunk(64).await.unwrap() {
        status.extend_from_slice(chunk.as_ref());
    }
    assert_eq!(status, b"ok");
    assert!(server_members.is_member(client_ep.id()));
    conn.close(iroh::endpoint::VarInt::from_u32(0), b"done");

    // Client-side hook table also needs the server as member to dial it.
    let server_token = make_token(server_ep.id(), None, &[]);
    client_members
        .join_with_token(&*server_verifier, &server_token, server_ep.id())
        .unwrap();

    let conn = tokio::time::timeout(
        Duration::from_secs(5),
        client_ep.connect(server_addr.clone(), alpn::GRPC),
    )
    .await
    .unwrap()
    .expect("member connects to business ALPN");
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    send.write_all(b"hello").await.unwrap();
    send.finish().unwrap();
    let mut echoed = Vec::new();
    while let Some(chunk) = recv.read_chunk(64).await.unwrap() {
        echoed.extend_from_slice(chunk.as_ref());
    }
    assert_eq!(echoed, b"hello");
    conn.close(iroh::endpoint::VarInt::from_u32(0), b"done");

    // 4. Revocation closes the established connection from the server side.
    let conn = client_ep
        .connect(server_addr.clone(), alpn::GRPC)
        .await
        .unwrap();
    // Give the server hook time to track the connection.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(server_members.tracked_connection_count(client_ep.id()) >= 1);
    server_members.revoke_endpoint(client_ep.id());
    let closed = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
    assert!(closed.is_ok(), "revocation must actively close connections");
    assert!(!server_members.is_member(client_ep.id()));

    // Subsequent connections are rejected: either connect fails outright or the
    // connection is closed by the server's after_handshake hook before any data
    // round-trips (the close frame races with connect()).
    let afterwards = tokio::time::timeout(
        Duration::from_secs(5),
        client_ep.connect(server_addr.clone(), alpn::GRPC),
    )
    .await
    .unwrap();
    match afterwards {
        Err(_) => {}
        Ok(conn) => {
            let roundtrip = tokio::time::timeout(Duration::from_secs(2), async {
                let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
                send.write_all(b"hi").await.map_err(|e| e.to_string())?;
                send.finish().map_err(|e| e.to_string())?;
                let mut buf = Vec::new();
                while let Some(chunk) = recv.read_chunk(64).await.map_err(|e| e.to_string())? {
                    buf.extend_from_slice(chunk.as_ref());
                }
                Ok::<Vec<u8>, String>(buf)
            })
            .await;
            assert!(
                roundtrip
                    .as_ref()
                    .map(|inner| inner.as_ref().map(|v| v.is_empty()).unwrap_or(true))
                    .unwrap_or(true),
                "revoked member must not get any echoed data, got {roundtrip:?}"
            );
        }
    }

    server_router.shutdown().await.unwrap();
    client_ep.close().await;
}

// ---------------------------------------------------------------------------
// Duplex bridge: iroh bidirectional stream <-> tokio AsyncRead/AsyncWrite and
// tonic Connected/ConnectInfo.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn real_endpoint_duplex_bridge_and_connect_info() {
    let listener_members = Arc::new(Membership::new());
    let dialer_members = Arc::new(Membership::new());
    let verifier = verifier();

    let listener = bind_endpoint(MembershipHooks::new(listener_members.clone())).await;
    let dialer = bind_endpoint(MembershipHooks::new(dialer_members.clone())).await;

    // Seed both tables so hooks accept the real connection.
    let listener_token = make_token(listener.id(), None, &[]);
    let dialer_token = make_token(dialer.id(), None, &[]);
    listener_members
        .join_with_token(&*verifier, &dialer_token, dialer.id())
        .unwrap();
    dialer_members
        .join_with_token(&*verifier, &listener_token, listener.id())
        .unwrap();

    // Server accepts the first bissextile stream, echoes it, and reports the
    // ConnectInfo populated by tonic from our Connected impl.
    let (info_tx, info_rx) = tokio::sync::oneshot::channel();
    let listener_router = Router::builder(listener.clone())
        .accept(
            alpn::GRPC,
            EchoOnce {
                info_tx: Arc::new(tokio::sync::Mutex::new(Some(info_tx))),
            },
        )
        .spawn();

    let addr = loopback_addr(&listener);
    let conn = dialer
        .connect(addr, alpn::GRPC)
        .await
        .expect("member connects");

    // Client side: open_bi -> Duplex -> AsyncWrite/AsyncRead roundtrip.
    let (send, recv) = conn.open_bi().await.unwrap();
    let info = ConnectInfo::direct(conn.remote_id());
    let mut duplex = aisle_net::duplex::Duplex::new(send, recv, info);
    assert_eq!(duplex.connect_info().peer_endpoint_id, listener.id());
    assert_eq!(duplex.connect_info().origin, None);
    assert_eq!(duplex.connect_info().previous_hop, None);
    assert_eq!(
        duplex.connect_info().clone(),
        <aisle_net::duplex::Duplex as Connected>::connect_info(&duplex)
    );
    duplex.write_all(b"ping-over-duplex").await.unwrap();
    duplex.shutdown().await.unwrap(); // sends FIN
    let mut back = Vec::new();
    duplex.read_to_end(&mut back).await.unwrap();
    assert_eq!(back, b"ping-over-duplex");

    let seen = info_rx.await.expect("server observed connect info");
    assert_eq!(seen.peer_endpoint_id, dialer.id());
    assert_eq!(seen.origin, None);

    conn.close(iroh::endpoint::VarInt::from_u32(0), b"done");
    listener_router.shutdown().await.unwrap();
    dialer.close().await;
}

/// Accept one stream, read it to EOF, echo, and send the authenticated
/// `ConnectInfo` back through `info_tx`.
#[derive(Debug, Clone)]
struct EchoOnce {
    info_tx: Arc<tokio::sync::Mutex<Option<tokio::sync::oneshot::Sender<ConnectInfo>>>>,
}

impl ProtocolHandler for EchoOnce {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let mut duplex = accept_duplex(&conn).await?;
        let info = duplex.connect_info().clone();
        if let Some(tx) = self.info_tx.lock().await.take() {
            let _ = tx.send(info);
        }
        let mut buf = Vec::new();
        duplex.read_to_end(&mut buf).await?;
        duplex.write_all(&buf).await?;
        duplex.shutdown().await?;
        conn.closed().await;
        Ok(())
    }
}

#[tokio::test]
async fn tonic_grpc_over_iroh_duplex_roundtrip() {
    // A real tonic 0.14 Server serving a tiny unary gRPC service through
    // `serve_with_incoming(duplex_incoming(conn))`, called by a tonic client
    // built with `grpc_channel(iroh_conn)` (http:// connector, no second TLS).
    let server_members = Arc::new(Membership::new());
    let client_members = Arc::new(Membership::new());
    let v = verifier();

    let server_ep = bind_endpoint(MembershipHooks::new(server_members.clone())).await;
    let client_ep = bind_endpoint(MembershipHooks::new(client_members.clone())).await;
    server_members
        .join_with_token(&*v, &make_token(client_ep.id(), None, &[]), client_ep.id())
        .unwrap();
    client_members
        .join_with_token(&*v, &make_token(server_ep.id(), None, &[]), server_ep.id())
        .unwrap();

    // Server protocol handler: for each accepted connection, serve our tiny
    // tonic service on the connection's duplex streams and capture ConnectInfo.
    let (info_tx, info_rx) = tokio::sync::oneshot::channel();
    let service = EchoServer::new(EchoService {
        info_tx: Arc::new(tokio::sync::Mutex::new(Some(info_tx))),
    });
    let handler = GrpcHandler { service };
    let router = Router::builder(server_ep.clone())
        .accept(alpn::GRPC, handler)
        .spawn();

    let addr = loopback_addr(&server_ep);
    let iroh_conn = client_ep
        .connect(addr, alpn::GRPC)
        .await
        .expect("member connects");

    // Client: tonic 0.14 channel over iroh (http://, no TLS), then unary call
    // using the prost codec directly, avoiding any generated code dependency.
    let channel = grpc_channel(iroh_conn.clone());
    let mut client = tonic::client::Grpc::new(channel);
    let reply = tokio::time::timeout(Duration::from_secs(10), async {
        client
            .ready()
            .await
            .map_err(|e| tonic::Status::unknown(e.to_string()))?;
        let codec = tonic_prost::ProstCodec::<HelloRequest, HelloReply>::default();
        let path = PathAndQuery::from_static("/aisle.test.Echo/SayHello");
        client
            .unary(
                tonic::Request::new(HelloRequest {
                    msg: "hi over iroh".to_string(),
                }),
                path,
                codec,
            )
            .await
    })
    .await
    .expect("gRPC call timed out")
    .expect("gRPC call failed");
    assert_eq!(reply.into_inner().msg, "echo: hi over iroh");

    let seen = info_rx.await.expect("server ConnectInfo");
    assert_eq!(seen.peer_endpoint_id, client_ep.id());
    assert_eq!(seen.origin, None);
    assert_eq!(seen.previous_hop, None);

    iroh_conn.close(iroh::endpoint::VarInt::from_u32(0), b"done");
    router.shutdown().await.unwrap();
    client_ep.close().await;
}

// --- Minimal hand-written gRPC service types (no generated code needed) ---

#[derive(Clone, PartialEq, prost::Message)]
struct HelloRequest {
    #[prost(string, tag = "1")]
    msg: String,
}

#[derive(Clone, PartialEq, prost::Message)]
struct HelloReply {
    #[prost(string, tag = "1")]
    msg: String,
}

#[derive(Debug, Clone)]
struct EchoService {
    info_tx: Arc<tokio::sync::Mutex<Option<tokio::sync::oneshot::Sender<ConnectInfo>>>>,
}

// Hand-written server trait mirroring tonic-build's output for one unary method.
trait EchoApi: Send + Sync + 'static {
    fn say_hello(
        &self,
        request: tonic::Request<HelloRequest>,
    ) -> impl std::future::Future<Output = Result<tonic::Response<HelloReply>, tonic::Status>> + Send;
}

impl EchoApi for EchoService {
    async fn say_hello(
        &self,
        request: tonic::Request<HelloRequest>,
    ) -> Result<tonic::Response<HelloReply>, tonic::Status> {
        let info = request
            .extensions()
            .get::<ConnectInfo>()
            .cloned()
            .ok_or_else(|| tonic::Status::internal("missing ConnectInfo"))?;
        if let Some(tx) = self.info_tx.lock().await.take() {
            let _ = tx.send(info);
        }
        Ok(tonic::Response::new(HelloReply {
            msg: format!("echo: {}", request.into_inner().msg),
        }))
    }
}

#[derive(Debug, Clone)]
struct EchoServer<T> {
    inner: Arc<T>,
}

impl<T> EchoServer<T> {
    fn new(inner: T) -> Self {
        Self {
            inner: Arc::new(inner),
        }
    }
}

#[derive(Debug, Clone)]
struct SayHelloSvc<T: EchoApi>(Arc<T>);

impl<T: EchoApi> tonic::server::UnaryService<HelloRequest> for SayHelloSvc<T> {
    type Response = HelloReply;
    type Future = std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<tonic::Response<HelloReply>, tonic::Status>>
                + Send,
        >,
    >;

    fn call(&mut self, request: tonic::Request<HelloRequest>) -> Self::Future {
        let inner = Arc::clone(&self.0);
        Box::pin(async move { inner.say_hello(request).await })
    }
}

impl<T: EchoApi> tonic::codegen::Service<http::Request<tonic::body::Body>> for EchoServer<T> {
    type Response = http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send + 'static>,
    >;

    fn poll_ready(
        &mut self,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
        match req.uri().path() {
            "/aisle.test.Echo/SayHello" => {
                let inner = self.inner.clone();
                let fut = async move {
                    let method = SayHelloSvc(inner);
                    let codec = tonic_prost::ProstCodec::<HelloReply, HelloRequest>::default();
                    let mut grpc = tonic::server::Grpc::new(codec);
                    Ok(grpc.unary(method, req).await)
                };
                Box::pin(fut)
            }
            _ => {
                let mut response = http::Response::new(tonic::body::Body::default());
                let headers = response.headers_mut();
                headers.insert(
                    tonic::Status::GRPC_STATUS,
                    (tonic::Code::Unimplemented as i32).into(),
                );
                headers.insert(
                    http::header::CONTENT_TYPE,
                    tonic::metadata::GRPC_CONTENT_TYPE,
                );
                Box::pin(async move { Ok(response) })
            }
        }
    }
}

impl<T: EchoApi> tonic::server::NamedService for EchoServer<T> {
    const NAME: &'static str = "aisle.test.Echo";
}

#[derive(Debug, Clone)]
struct GrpcHandler {
    service: EchoServer<EchoService>,
}

impl ProtocolHandler for GrpcHandler {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let incoming = duplex_incoming(conn);
        let _ = Server::builder()
            .add_service(self.service.clone())
            .serve_with_incoming(incoming)
            .await;
        Ok(())
    }
}
