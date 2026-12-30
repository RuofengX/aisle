//! Production JoinService on `b"aisle/join/1"` (standard tonic gRPC).
//!
//! Wire contract matches `aisle-proto::join::v1` (`aisle.join.v1.JoinService`,
//! `Join`, `Handshake`, identical protobuf fields). Compiled locally via
//! `proto/join.proto` so this crate builds standalone without a path dependency
//! on `aisle-proto`; both share the same generated gRPC service paths.
//!
//! Security flow (network.md §5):
//! 1. Connection reached this handler because `EndpointHooks` allowed either a
//!    member or the join ALPN. Inside `join` we take `peer` strictly from
//!    `ConnectInfo.peer_endpoint_id` (TLS `remote_id`) — never from request
//!    fields or `display_name`.
//! 2. Base64 URL-safe decode of `member_token_base64`, size limit, offline token
//!    verification (injected `AuthzMemberVerifier` / closure).
//! 3. Verify `token.node == TLS remote_id`, TTL and local revocation state,
//!    write the local `Membership` table.
//! 4. Emit `MemberChangeEvent::Added` on a `tokio::sync::broadcast` channel so
//!    the node's sync layer (`aisle-sync` / gossip) distributes it to online
//!    members. Clients that joined can immediately use business ALPNs on the
//!    bootstrap node (and on other members once synced).

use std::sync::Arc;

use iroh::EndpointId;
use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler};
use tokio::sync::broadcast;
use tonic::transport::Channel;
use tonic::{Request, Response, Status};

use crate::duplex::{ConnectInfo, duplex_incoming};
use crate::join_proto::{
    JoinHandshakeRequest, JoinHandshakeResponse, JoinRequest, JoinResponse,
    join_service_client::JoinServiceClient,
    join_service_server::{JoinService, JoinServiceServer},
};
use crate::membership::{MemberRecord, Membership, RecordInsertError, VerifiedMember};
use crate::verifier::{AuthzMemberVerifier, VerifierErrorKind, hex_lower};

/// Default maximum serialized membership token size (64 KiB).
pub const DEFAULT_MAX_TOKEN_BYTES: usize = 64 * 1024;

/// Failure cause carrying the gRPC status class to return to the caller.
#[derive(Debug, Clone, thiserror::Error)]
pub enum JoinTokenError {
    #[error("unauthenticated: {0}")]
    Unauthenticated(String),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
}

impl JoinTokenError {
    pub fn unauthenticated(msg: impl Into<String>) -> Self {
        Self::Unauthenticated(msg.into())
    }

    pub fn permission_denied(msg: impl Into<String>) -> Self {
        Self::PermissionDenied(msg.into())
    }

    fn into_status(self) -> Status {
        match self {
            Self::Unauthenticated(m) => Status::unauthenticated(m),
            Self::PermissionDenied(m) => Status::permission_denied(m),
        }
    }
}

/// Membership change event emitted on successful join (and hookable for sync).
#[derive(Debug, Clone)]
pub enum MemberChangeEvent {
    Added(MemberRecord),
}

/// Real tonic `JoinService` implementation.
pub struct JoinBootstrapService {
    local: EndpointId,
    network_name: String,
    max_token_bytes: usize,
    membership: Arc<Membership>,
    verify_fn:
        Arc<dyn Fn(&[u8], EndpointId) -> Result<VerifiedMember, JoinTokenError> + Send + Sync>,
    events_tx: broadcast::Sender<MemberChangeEvent>,
}

impl Clone for JoinBootstrapService {
    fn clone(&self) -> Self {
        Self {
            local: self.local,
            network_name: self.network_name.clone(),
            max_token_bytes: self.max_token_bytes,
            membership: self.membership.clone(),
            verify_fn: self.verify_fn.clone(),
            events_tx: self.events_tx.clone(),
        }
    }
}

impl std::fmt::Debug for JoinBootstrapService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinBootstrapService")
            .field("local", &self.local)
            .field("network_name", &self.network_name)
            .field("max_token_bytes", &self.max_token_bytes)
            .finish()
    }
}

impl JoinBootstrapService {
    /// Construct with an `AuthzMemberVerifier` (e.g. wrapping
    /// `aisle_authz::verify_member_token`). Structured error kinds map to
    /// `UNAUTHENTICATED` (bad signature/format) vs `PERMISSION_DENIED`
    /// (node mismatch / revoked / expired).
    pub fn with_authz_verifier(
        local: EndpointId,
        network_name: impl Into<String>,
        membership: Arc<Membership>,
        verifier: Arc<AuthzMemberVerifier>,
    ) -> Self {
        Self::with_verifier_fn(local, network_name, membership, move |bytes, peer| {
            verifier.verify_for_peer_bytes(bytes, peer)
        })
    }

    /// Construct from any custom peer-bound closure returning `JoinTokenError`.
    pub fn with_verifier_fn<F>(
        local: EndpointId,
        network_name: impl Into<String>,
        membership: Arc<Membership>,
        verify_fn: F,
    ) -> Self
    where
        F: Fn(&[u8], EndpointId) -> Result<VerifiedMember, JoinTokenError> + Send + Sync + 'static,
    {
        let (events_tx, _) = broadcast::channel(256);
        Self {
            local,
            network_name: network_name.into(),
            max_token_bytes: DEFAULT_MAX_TOKEN_BYTES,
            membership,
            verify_fn: Arc::new(verify_fn),
            events_tx,
        }
    }

    pub fn with_max_token_bytes(mut self, max: usize) -> Self {
        self.max_token_bytes = max;
        self
    }

    /// Subscribe to member additions so sync/gossip distributes new members
    /// to other online members.
    pub fn subscribe_member_changes(&self) -> broadcast::Receiver<MemberChangeEvent> {
        self.events_tx.subscribe()
    }

    pub fn membership(&self) -> &Arc<Membership> {
        &self.membership
    }

    pub fn local_id(&self) -> EndpointId {
        self.local
    }

    /// Build a tonic gRPC server for this service.
    pub fn into_server(self) -> JoinServiceServer<Self> {
        JoinServiceServer::new(self)
    }
}

// Helper on AuthzMemberVerifier via MemberTokenVerifier trait method:
// map structured verifier kind to JoinTokenError.
trait AuthzPeerCall {
    fn verify_for_peer_bytes(
        &self,
        bytes: &[u8],
        peer: EndpointId,
    ) -> Result<VerifiedMember, JoinTokenError>;
}

impl AuthzPeerCall for AuthzMemberVerifier {
    fn verify_for_peer_bytes(
        &self,
        bytes: &[u8],
        peer: EndpointId,
    ) -> Result<VerifiedMember, JoinTokenError> {
        use crate::membership::MemberTokenVerifier;
        MemberTokenVerifier::verify_for_peer(self, bytes, peer).map_err(|e| match e.kind {
            VerifierErrorKind::Unauthenticated => JoinTokenError::unauthenticated(e.message),
            VerifierErrorKind::NodeMismatch => JoinTokenError::permission_denied(e.message),
            VerifierErrorKind::Revoked => JoinTokenError::permission_denied(e.message),
            VerifierErrorKind::Expired => JoinTokenError::permission_denied(e.message),
        })
    }
}

#[tonic::async_trait]
impl JoinService for JoinBootstrapService {
    async fn join(&self, request: Request<JoinRequest>) -> Result<Response<JoinResponse>, Status> {
        // Source identity ONLY from TLS-authenticated connection metadata.
        let info = request
            .extensions()
            .get::<ConnectInfo>()
            .ok_or_else(|| Status::internal("join request missing TLS ConnectInfo"))?;
        let peer = info.peer_endpoint_id;

        let req = request.into_inner();
        let token_bytes = decode_token_base64url(&req.member_token_base64)
            .map_err(|_| Status::unauthenticated("member_token_base64 is not valid base64url"))?;
        if token_bytes.is_empty() || token_bytes.len() > self.max_token_bytes {
            return Err(Status::unauthenticated("membership token size invalid"));
        }

        // Verify signature, TTL, revocation and node binding offline.
        let verified = (self.verify_fn)(&token_bytes, peer).map_err(JoinTokenError::into_status)?;
        // Insert with a second independent binding check in the table.
        let record = self
            .membership
            .accept_verified_record(verified, &token_bytes, peer)
            .map_err(|e| match e {
                RecordInsertError::NodeMismatch { .. } => {
                    Status::permission_denied("token node does not match TLS remote id")
                }
                RecordInsertError::Revoked => {
                    Status::permission_denied("membership token is revoked")
                }
                RecordInsertError::Expired => {
                    Status::permission_denied("membership token is expired")
                }
            })?;

        let known = self.membership.live_members().len() as u32;
        let _ = self
            .events_tx
            .send(MemberChangeEvent::Added(record.clone()));

        Ok(Response::new(JoinResponse {
            endpoint_id_hex: hex_lower(record.node.as_bytes()),
            known_members: known,
        }))
    }

    async fn handshake(
        &self,
        _request: Request<JoinHandshakeRequest>,
    ) -> Result<Response<JoinHandshakeResponse>, Status> {
        Ok(Response::new(JoinHandshakeResponse {
            network_name: self.network_name.clone(),
            endpoint_id_hex: hex_lower(self.local.as_bytes()),
            max_token_bytes: self.max_token_bytes as u32,
        }))
    }
}

/// `ProtocolHandler` for `b"aisle/join/1"` serving tonic `JoinService` over iroh
/// bidirectional streams (no extra TLS, no custom handshake bytes).
#[derive(Debug, Clone)]
pub struct JoinProtocol {
    service: JoinBootstrapService,
}

impl JoinProtocol {
    pub fn new(service: JoinBootstrapService) -> Self {
        Self { service }
    }

    pub fn service(&self) -> &JoinBootstrapService {
        &self.service
    }

    pub fn into_service(self) -> JoinBootstrapService {
        self.service
    }
}

impl ProtocolHandler for JoinProtocol {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let incoming = duplex_incoming(conn);
        let _ = tonic::transport::Server::builder()
            .add_service(self.service.clone().into_server())
            .serve_with_incoming(incoming)
            .await;
        Ok(())
    }
}

/// Client helper: submit a raw Biscuit token's bytes over a `JoinService` channel.
pub async fn call_join(
    channel: Channel,
    token_bytes: &[u8],
    display_name: impl Into<String>,
) -> Result<JoinResponse, Status> {
    let mut client = JoinServiceClient::new(channel);
    client
        .join(Request::new(JoinRequest {
            member_token_base64: encode_token_base64url(token_bytes),
            display_name: display_name.into(),
        }))
        .await
        .map(|r| r.into_inner())
}

/// Standard Base64 URL-safe (RFC 4648 alphabet, no required padding), matching
/// `aisle_authz::encode_token_base64` / `decode_base64_url_safe`.
pub fn encode_token_base64url(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let v = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8) | bytes[i + 2] as u32;
        out.push(TABLE[(v >> 18 & 63) as usize] as char);
        out.push(TABLE[(v >> 12 & 63) as usize] as char);
        out.push(TABLE[(v >> 6 & 63) as usize] as char);
        out.push(TABLE[(v & 63) as usize] as char);
        i += 3;
    }
    let rem = bytes.len() - i;
    if rem == 1 {
        let v = (bytes[i] as u32) << 16;
        out.push(TABLE[(v >> 18 & 63) as usize] as char);
        out.push(TABLE[(v >> 12 & 63) as usize] as char);
    } else if rem == 2 {
        let v = ((bytes[i] as u32) << 16) | ((bytes[i + 1] as u32) << 8);
        out.push(TABLE[(v >> 18 & 63) as usize] as char);
        out.push(TABLE[(v >> 12 & 63) as usize] as char);
        out.push(TABLE[(v >> 6 & 63) as usize] as char);
    }
    out
}

pub fn decode_token_base64url(s: &str) -> Result<Vec<u8>, ()> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    let trimmed = s.trim();
    for (idx, c) in trimmed.bytes().enumerate() {
        if c == b'=' {
            // Padding may only appear at the very end.
            if trimmed.bytes().skip(idx).any(|b| b != b'=') {
                return Err(());
            }
            break;
        }
        let v: u32 = match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a' + 26) as u32,
            b'0'..=b'9' => (c - b'0' + 52) as u32,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return Err(()),
        };
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}
