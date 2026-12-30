use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use iroh::endpoint::Connection;
use tokio::sync::{broadcast, mpsc};
use tokio_stream::wrappers::{UnboundedReceiverStream};
use tokio_stream::{Stream, StreamExt};
use tonic::transport::{Channel, Server};
use tonic::{Request, Response, Status, Streaming};

use crate::proto::{
    SyncDelta, SyncFrame, SyncHello,
    sync_frame::Body,
    sync_service_client::SyncServiceClient,
    sync_service_server::{SyncService, SyncServiceServer},
};
use crate::revocation::RevocationGSet;
use crate::store::LoroStore;

/// 单个同步增量帧允许的最大 Loro update 字节数（16 MiB）。
pub const DEFAULT_MAX_UPDATE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error("Loro error: {0}")]
    Loro(String),
    #[error("invalid VersionVector: {0}")]
    VersionVector(String),
    #[error("codec error: {0}")]
    Codec(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("sync frame exceeds limit: {0}")]
    LimitExceeded(String),
    #[error("unauthorized sync peer: {0}")]
    Unauthorized(String),
    #[error("unexpected sync frame: {0}")]
    Protocol(String),
    #[error("peer version file or state is corrupt: {0}")]
    Corrupt(String),
    #[error("gRPC status: {0}")]
    Rpc(String),
    #[error("sync stream closed")]
    Closed,
}

impl From<SyncError> for Status {
    fn from(err: SyncError) -> Self {
        match err {
            SyncError::LimitExceeded(m) | SyncError::VersionVector(m) | SyncError::Codec(m) | SyncError::Protocol(m) => {
                Status::invalid_argument(m)
            }
            SyncError::Unauthorized(m) => Status::permission_denied(m),
            SyncError::Closed => Status::unavailable("sync stream closed"),
            other => Status::internal(other.to_string()),
        }
    }
}

impl From<Status> for SyncError {
    fn from(status: Status) -> Self {
        if status.code() == tonic::Code::PermissionDenied || status.code() == tonic::Code::Unauthenticated {
            Self::Unauthorized(status.to_string())
        } else {
            Self::Rpc(status.to_string())
        }
    }
}

/// 判断一个已通过 iroh TLS 认证的节点当前是否仍是合法成员。
pub trait SyncPeerPolicy: Send + Sync {
    fn is_member(&self, peer: iroh::EndpointId) -> bool;
}

impl<F> SyncPeerPolicy for F
where
    F: Fn(iroh::EndpointId) -> bool + Send + Sync,
{
    fn is_member(&self, peer: iroh::EndpointId) -> bool {
        self(peer)
    }
}

/// 生产策略适配：直接查询 `aisle-net` 的成员表。
pub struct MembershipPeerPolicy {
    membership: Arc<aisle_net::Membership>,
}

impl MembershipPeerPolicy {
    pub fn new(membership: Arc<aisle_net::Membership>) -> Self {
        Self { membership }
    }
}

impl SyncPeerPolicy for MembershipPeerPolicy {
    fn is_member(&self, peer: iroh::EndpointId) -> bool {
        self.membership.is_member(peer)
    }
}

pub struct SyncEngine {
    pub store: Arc<LoroStore>,
    pub revocations: Arc<RevocationGSet>,
    pub max_update_bytes: usize,
    next_delta_id: AtomicU64,
}

impl SyncEngine {
    pub fn new(store: Arc<LoroStore>, revocations: Arc<RevocationGSet>) -> Self {
        Self { store, revocations, max_update_bytes: DEFAULT_MAX_UPDATE_BYTES, next_delta_id: AtomicU64::new(1) }
    }

    fn next_id(&self) -> u64 {
        self.next_delta_id.fetch_add(1, Ordering::Relaxed)
    }

    pub fn hello_frame(&self) -> Result<SyncFrame, SyncError> {
        Ok(SyncFrame {
            body: Some(Body::Hello(SyncHello {
                version_vector: self.store.version_vector_bytes()?,
                revoked_ids: self.revocations.ids_vec(),
            })),
        })
    }

    pub fn hello_reply(&self, hello: &SyncHello) -> Result<SyncFrame, SyncError> {
        self.revocations.merge_ids(hello.revoked_ids.clone())?;
        let updates = self.store.export_updates(&hello.version_vector)?;
        let peer_vv = self.store.version_vector_bytes()?;
        Ok(SyncFrame {
            body: Some(Body::Delta(SyncDelta {
                loro_update: updates,
                revoked_ids: self.revocations.ids_vec(),
                peer_version_vector: peer_vv,
                delta_id: self.next_id(),
                ack_for: 0,
            })),
        })
    }

    pub fn apply_delta(&self, delta: &SyncDelta) -> Result<usize, SyncError> {
        if delta.loro_update.len() > self.max_update_bytes {
            return Err(SyncError::LimitExceeded(format!(
                "loro update {} exceeds limit {}",
                delta.loro_update.len(), self.max_update_bytes
            )));
        }
        self.store.import_updates(&delta.loro_update)?;
        self.revocations.merge_ids(delta.revoked_ids.clone())
    }

    pub fn catchup_frame(&self, server_vv: &[u8]) -> Result<SyncDelta, SyncError> {
        Ok(SyncDelta {
            loro_update: self.store.export_updates(server_vv)?,
            revoked_ids: self.revocations.ids_vec(),
            peer_version_vector: Vec::new(),
            delta_id: self.next_id(),
            ack_for: 0,
        })
    }

    fn live_update_frame(&self, update: Vec<u8>) -> SyncFrame {
        SyncFrame {
            body: Some(Body::Delta(SyncDelta {
                loro_update: update,
                revoked_ids: Vec::new(),
                peer_version_vector: Vec::new(),
                delta_id: self.next_id(),
                ack_for: 0,
            })),
        }
    }

    fn ack_frame(id: u64) -> SyncFrame {
        SyncFrame {
            body: Some(Body::Delta(SyncDelta {
                loro_update: Vec::new(),
                revoked_ids: Vec::new(),
                peer_version_vector: Vec::new(),
                delta_id: 0,
                ack_for: id,
            })),
        }
    }

    fn rev_frame(&self) -> SyncFrame {
        SyncFrame {
            body: Some(Body::Delta(SyncDelta {
                loro_update: Vec::new(),
                revoked_ids: self.revocations.ids_vec(),
                peer_version_vector: Vec::new(),
                delta_id: self.next_id(),
                ack_for: 0,
            })),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncStats {
    pub applied_remote_bytes: usize,
    pub sent_local_bytes: usize,
    pub merged_revocations: usize,
}

/// 服务端 gRPC 服务（每个请求流绑定已通过准入的 TLS `ConnectInfo`）。
#[derive(Clone)]
pub struct GrpcSyncService {
    engine: Arc<SyncEngine>,
    policy: Arc<dyn SyncPeerPolicy>,
}

impl std::fmt::Debug for GrpcSyncService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrpcSyncService").finish()
    }
}

impl GrpcSyncService {
    pub fn new(engine: Arc<SyncEngine>, policy: Arc<dyn SyncPeerPolicy>) -> Self {
        Self { engine, policy }
    }

    pub fn into_server(self) -> SyncServiceServer<Self> {
        SyncServiceServer::new(self)
    }
}

#[tonic::async_trait]
impl SyncService for GrpcSyncService {
    type ExchangeStream = Pin<Box<dyn Stream<Item = Result<SyncFrame, Status>> + Send>>;

    async fn exchange(
        &self,
        request: Request<Streaming<SyncFrame>>,
    ) -> Result<Response<Self::ExchangeStream>, Status> {
        let peer = request
            .extensions()
            .get::<aisle_net::ConnectInfo>()
            .map(|c| c.peer_endpoint_id)
            .ok_or_else(|| Status::unauthenticated("missing authenticated ConnectInfo"))?;
        if !self.policy.is_member(peer) {
            return Err(Status::permission_denied("peer is not a current member"));
        }

        let engine = self.engine.clone();
        let mut inbound = request.into_inner();
        let first = tokio::time::timeout(Duration::from_secs(10), inbound.message())
            .await
            .map_err(|_| Status::deadline_exceeded("timed out waiting for SyncHello"))?
            .map_err(|e| Status::invalid_argument(e.to_string()))?
            .ok_or_else(|| Status::invalid_argument("expected SyncHello as first frame"))?;
        let hello = match first.body {
            Some(Body::Hello(h)) => h,
            _ => return Err(Status::invalid_argument("expected SyncHello as first frame")),
        };
        let initial = engine.hello_reply(&hello).map_err(Status::from)?;

        let (out_tx, out_rx) = mpsc::unbounded_channel();
        out_tx.send(Ok(initial)).map_err(|_| Status::internal("response channel closed"))?;
        let mut local_rx = engine.store.subscribe_local();
        let mut rev_rx = engine.revocations.subscribe();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    msg = inbound.message() => {
                        match msg {
                            Ok(Some(frame)) => {
                                match frame.body {
                                    Some(Body::Delta(d)) => {
                                        let delta_id = d.delta_id;
                                        if let Err(e) = engine.apply_delta(&d) {
                                            let _ = out_tx.send(Err(Status::from(e)));
                                            break;
                                        }
                                        if delta_id != 0 && out_tx.send(Ok(SyncEngine::ack_frame(delta_id))).is_err() {
                                            break;
                                        }
                                    }
                                    _ => {
                                        let _ = out_tx.send(Err(Status::invalid_argument("only Delta is accepted after SyncHello")));
                                        break;
                                    }
                                }
                            }
                            Ok(None) | Err(_) => break,
                        }
                    }
                    local = local_rx.recv() => {
                        match local {
                            Ok(update) if !update.is_empty() => {
                                if out_tx.send(Ok(engine.live_update_frame(update))).is_err() {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => {
                                if let Ok(all) = engine.store.export_updates(&[]) {
                                    if out_tx.send(Ok(engine.live_update_frame(all))).is_err() {
                                        break;
                                    }
                                }
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                            _ => {}
                        }
                    }
                    changed = rev_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        if out_tx.send(Ok(engine.rev_frame())).is_err() {
                            break;
                        }
                    }
                }
            }
        });

        Ok(Response::new(Box::pin(UnboundedReceiverStream::new(out_rx))))
    }
}

/// iroh `Router` 的协议处理适配：直接复用已认证的 `aisle-net` `Duplex` 与 gRPC 桥。
#[derive(Debug, Clone)]
pub struct SyncProtocol {
    service: GrpcSyncService,
}

impl SyncProtocol {
    pub fn new(service: GrpcSyncService) -> Self {
        Self { service }
    }
}

impl iroh::protocol::ProtocolHandler for SyncProtocol {
    async fn accept(&self, conn: Connection) -> Result<(), iroh::protocol::AcceptError> {
        let incoming = aisle_net::duplex_incoming(conn);
        let _ = Server::builder()
            .add_service(self.service.clone().into_server())
            .serve_with_incoming(incoming)
            .await;
        Ok(())
    }
}

/// 客户端完成一轮双向对账：先拉服务端缺失增量、合并吊销集，再发送本地独有增量并等确认。
pub async fn sync_with_server(
    engine: &SyncEngine,
    channel: Channel,
) -> Result<SyncStats, SyncError> {
    let (tx, rx) = mpsc::unbounded_channel::<SyncFrame>();
    let mut client = SyncServiceClient::new(channel);
    tx.send(engine.hello_frame()?).map_err(|_| SyncError::Closed)?;
    let response = tokio::time::timeout(Duration::from_secs(15), client.exchange(UnboundedReceiverStream::new(rx)))
        .await
        .map_err(|_| SyncError::Closed)??;
    let mut stream = response.into_inner();
    let mut stats = SyncStats::default();

    let first = tokio::time::timeout(Duration::from_secs(15), stream.next())
        .await
        .map_err(|_| SyncError::Closed)?
        .ok_or(SyncError::Closed)??;
    let initial_delta = match first.body {
        Some(Body::Delta(d)) => d,
        _ => return Err(SyncError::Protocol("expected initial SyncDelta reply".into())),
    };
    stats.applied_remote_bytes += initial_delta.loro_update.len();
    stats.merged_revocations += engine.apply_delta(&initial_delta)?;

    let catchup = engine.catchup_frame(&initial_delta.peer_version_vector)?;
    let expected_ack = catchup.delta_id;
    stats.sent_local_bytes += catchup.loro_update.len();
    tx.send(SyncFrame { body: Some(Body::Delta(catchup)) }).map_err(|_| SyncError::Closed)?;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        let next = tokio::time::timeout_at(deadline, stream.next())
            .await
            .map_err(|_| SyncError::Closed)?
            .ok_or(SyncError::Closed)??;
        if let Some(Body::Delta(d)) = next.body {
            let ack_for = d.ack_for;
            stats.applied_remote_bytes += d.loro_update.len();
            stats.merged_revocations += engine.apply_delta(&d)?;
            if ack_for == expected_ack {
                return Ok(stats);
            }
        }
    }
}

#[cfg(test)]
mod unit_tests {
    #[test]
    fn constants_match_network_layer() {
        assert_eq!(crate::SYNC_ALPN, aisle_net::alpn::SYNC);
    }
}
