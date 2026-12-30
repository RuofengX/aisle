//! Connection-level membership admission for iroh endpoints.
//!
//! Members are stored as `EndpointId -> MemberRecord` where the record is the
//! byte-for-byte validated token produced by an injected [`MemberTokenVerifier`]
//! plus the derived fields the hooks need. There is no custom handshake frame:
//! iroh TLS already proves the peer owns the key behind `remote_id()`, and the
//! hooks only inspect the local table.
//!
//! The verifier is the seam for `aisle-authz`: it verifies the Biscuit root
//! signature, TTL, and revocation set, and returns the token's `node`, `group`s,
//! expiry and `revocation_ids()`. This module enforces the critical binding
//! `token.node == TLS remote_id` during join (and when loading the initial table).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

use iroh::endpoint::{
    AfterHandshakeOutcome, BeforeConnectOutcome, Connection, EndpointHooks, VarInt,
    WeakConnectionHandle,
};
use iroh::{EndpointAddr, EndpointId};

use crate::alpn;

/// Error code used when a post-handshake hook rejects a non-member.
pub const ERR_NOT_A_MEMBER: u32 = 0x1;
/// Error code used when a revocation actively closes an established connection.
pub const ERR_MEMBER_REVOKED: u32 = 0x2;

/// Result of verifying a membership token offline.
///
/// The verifier must not trust the peer-supplied identity; `node` comes from the
/// token authority block. The caller checks `node == remote_id` at the join / load
/// boundary so a stolen token cannot be used from another endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMember {
    /// Endpoint id embedded in the token's `node(...)` fact.
    pub node: EndpointId,
    /// Group labels from the authority block.
    pub groups: Vec<String>,
    /// Token expiry, if the token carries a time check.
    pub expires_at: Option<SystemTime>,
    /// Raw `revocation_identifiers()` bytes of every block.
    pub revocation_ids: Vec<Vec<u8>>,
}

/// Injected offline token verifier (provided later by `aisle-authz`).
///
/// Implementations run synchronously in the hook path and must not do network
/// I/O. The verifier validates the signature, limits, TTL and revocation state;
/// `Join` then checks the node binding against the TLS remote id.
pub trait MemberTokenVerifier: Send + Sync + 'static {
    type Error: fmt::Debug + fmt::Display + Send + Sync + 'static;

    /// Verify a serialized membership token without consulting the network.
    fn verify(&self, token: &[u8]) -> Result<VerifiedMember, Self::Error>;

    /// Verify a token presented by `peer` (the TLS-authenticated `remote_id`).
    ///
    /// Default implementation delegates to `verify(token)`; `Membership` then
    /// still enforces `verified.node == peer`. Verifiers like `AuthzMemberVerifier`
    /// that bind inside their Datalog authorizer override this so `peer` is
    /// injected into verification itself.
    fn verify_for_peer(
        &self,
        token: &[u8],
        peer: EndpointId,
    ) -> Result<VerifiedMember, Self::Error> {
        let _ = peer;
        self.verify(token)
    }
}

/// `Arc<T>` forwards to the inner verifier so shared verifiers plug directly
/// into `Membership` and `JoinBootstrapService`.
impl<T: MemberTokenVerifier + ?Sized> MemberTokenVerifier for Arc<T> {
    type Error = T::Error;

    fn verify(&self, token: &[u8]) -> Result<VerifiedMember, Self::Error> {
        (**self).verify(token)
    }

    fn verify_for_peer(
        &self,
        token: &[u8],
        peer: EndpointId,
    ) -> Result<VerifiedMember, Self::Error> {
        (**self).verify_for_peer(token, peer)
    }
}

/// Validated member entry held in the local table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRecord {
    pub node: EndpointId,
    /// Original token bytes, retained for re-verification and sync.
    pub token: Vec<u8>,
    pub groups: Vec<String>,
    pub expires_at: Option<SystemTime>,
    pub revocation_ids: Vec<Vec<u8>>,
}

impl MemberRecord {
    /// Whether this record has expired at `now`.
    pub fn is_expired_at(&self, now: SystemTime) -> bool {
        self.expires_at.is_some_and(|expiry| now > expiry)
    }

    /// Whether any revocation identifier of this token is in `revoked`.
    pub fn is_revoked(&self, revoked: &HashSet<Vec<u8>>) -> bool {
        self.revocation_ids.iter().any(|id| revoked.contains(id))
    }
}

/// Errors returned when accepting a member join.
#[derive(Debug, thiserror::Error)]
pub enum JoinError<E> {
    #[error("membership token verification failed: {0}")]
    Verify(E),
    #[error("token node {token_node} does not match TLS remote id {peer}")]
    NodeMismatch {
        token_node: EndpointId,
        peer: EndpointId,
    },
    #[error("membership token is revoked")]
    Revoked,
    #[error("membership token is expired")]
    Expired,
}

/// Binding/expiry/revocation rejection when inserting an already-verified record.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RecordInsertError {
    #[error("token node {token_node} does not match TLS remote id {peer}")]
    NodeMismatch {
        token_node: EndpointId,
        peer: EndpointId,
    },
    #[error("membership token is revoked")]
    Revoked,
    #[error("membership token is expired")]
    Expired,
}

#[derive(Default)]
struct Inner {
    members: HashMap<EndpointId, MemberRecord>,
    /// Revocation identifiers (raw block signature bytes) from the grow-only set.
    revoked_ids: HashSet<Vec<u8>>,
    /// Endpoints explicitly revoked; join with the same identity is refused.
    revoked_nodes: HashSet<EndpointId>,
    /// Live connections keyed by TLS remote id, held weakly so hooks never keep
    /// a connection alive and never hold a strong `Endpoint` reference.
    connections: HashMap<EndpointId, Vec<WeakConnectionHandle>>,
}

/// Concurrent local membership table and connection tracker.
#[derive(Default)]
pub struct Membership {
    inner: RwLock<Inner>,
}

impl fmt::Debug for Membership {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        f.debug_struct("Membership")
            .field("members", &inner.members.len())
            .field("revoked_ids", &inner.revoked_ids.len())
            .field("revoked_nodes", &inner.revoked_nodes.len())
            .finish()
    }
}

impl Membership {
    pub fn new() -> Self {
        Self::default()
    }

    /// Load an initial member from a token; enforces `token.node == record.node`.
    pub fn load_member<V: MemberTokenVerifier + ?Sized>(
        &self,
        verifier: &V,
        token: &[u8],
        node: EndpointId,
    ) -> Result<MemberRecord, JoinError<V::Error>> {
        self.accept_verified(verifier, token, node)
    }

    /// Accept a join from `peer` by verifying `token` with the injected verifier.
    ///
    /// This is the only place the `token.node == TLS remote_id` rule is checked;
    /// callers must pass `conn.remote_id()`, never a peer-supplied value.
    pub fn join_with_token<V: MemberTokenVerifier + ?Sized>(
        &self,
        verifier: &V,
        token: &[u8],
        peer: EndpointId,
    ) -> Result<MemberRecord, JoinError<V::Error>> {
        self.accept_verified(verifier, token, peer)
    }

    fn accept_verified<V: MemberTokenVerifier + ?Sized>(
        &self,
        verifier: &V,
        token: &[u8],
        peer: EndpointId,
    ) -> Result<MemberRecord, JoinError<V::Error>> {
        let verified = verifier
            .verify_for_peer(token, peer)
            .map_err(JoinError::Verify)?;
        if verified.node != peer {
            return Err(JoinError::NodeMismatch {
                token_node: verified.node,
                peer,
            });
        }
        self.accept_verified_record(verified, token, peer)
            .map_err(|e| match e {
                RecordInsertError::NodeMismatch { token_node, peer } => {
                    JoinError::NodeMismatch { token_node, peer }
                }
                RecordInsertError::Expired => JoinError::Expired,
                RecordInsertError::Revoked => JoinError::Revoked,
            })
    }

    /// Insert a token whose signature/limits/TTL/revocation already passed an
    /// injected verifier (e.g. `AuthzMemberVerifier`), still enforcing the
    /// critical bindings `verified.node == peer`, expiry and local revocation
    /// state before writing the table.
    pub fn accept_verified_record(
        &self,
        verified: VerifiedMember,
        token: &[u8],
        peer: EndpointId,
    ) -> Result<MemberRecord, RecordInsertError> {
        if verified.node != peer {
            return Err(RecordInsertError::NodeMismatch {
                token_node: verified.node,
                peer,
            });
        }
        let now = SystemTime::now();
        if verified.expires_at.is_some_and(|expiry| now > expiry) {
            return Err(RecordInsertError::Expired);
        }
        let record = MemberRecord {
            node: verified.node,
            token: token.to_vec(),
            groups: verified.groups,
            expires_at: verified.expires_at,
            revocation_ids: verified.revocation_ids,
        };
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if inner.revoked_nodes.contains(&peer) || record.is_revoked(&inner.revoked_ids) {
            return Err(RecordInsertError::Revoked);
        }
        inner.members.insert(peer, record.clone());
        Ok(record)
    }

    /// Insert a member record that was validated out-of-band (local config, import,
    /// or directory sync). Refused if the node is revoked or any of the record's
    /// revocation identifiers is in the grow-only set.
    pub fn insert_preverified(&self, record: MemberRecord) -> Result<(), ()> {
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if inner.revoked_nodes.contains(&record.node) || record.is_revoked(&inner.revoked_ids) {
            return Err(());
        }
        inner.members.insert(record.node, record);
        Ok(())
    }

    /// Whether `node` is a live member right now (present, unexpired, unrevoked).
    pub fn is_member(&self, node: EndpointId) -> bool {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let Some(record) = inner.members.get(&node) else {
            return false;
        };
        !inner.revoked_nodes.contains(&node)
            && !record.is_expired_at(SystemTime::now())
            && !record.is_revoked(&inner.revoked_ids)
    }

    /// Snapshot of a member record, if present (may still be expired/revoked).
    pub fn get(&self, node: EndpointId) -> Option<MemberRecord> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.members.get(&node).cloned()
    }

    /// All currently live member records.
    pub fn live_members(&self) -> Vec<MemberRecord> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        let now = SystemTime::now();
        inner
            .members
            .values()
            .filter(|record| {
                !inner.revoked_nodes.contains(&record.node)
                    && !record.is_expired_at(now)
                    && !record.is_revoked(&inner.revoked_ids)
            })
            .cloned()
            .collect()
    }

    /// Admission rule for both `before_connect` and `after_handshake`.
    ///
    /// Members are allowed on every ALPN; non-members are allowed only on the
    /// single join ALPN. No other exception exists.
    pub fn admission_allowed(&self, remote: EndpointId, alpn_bytes: &[u8]) -> bool {
        self.is_member(remote) || alpn_bytes == alpn::JOIN
    }

    /// Remove any member whose token contains one of `ids` and close its
    /// established connections. Returns the removed node ids.
    pub fn apply_revocation_ids(&self, ids: impl IntoIterator<Item = Vec<u8>>) -> Vec<EndpointId> {
        // Collect weak handles while holding the lock, then upgrade/close outside.
        let (removed, handles) = {
            let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
            for id in ids {
                inner.revoked_ids.insert(id);
            }
            let victims: Vec<EndpointId> = inner
                .members
                .values()
                .filter(|record| record.is_revoked(&inner.revoked_ids))
                .map(|record| record.node)
                .collect();
            let mut handles = Vec::new();
            for node in &victims {
                inner.members.remove(node);
                if let Some(conns) = inner.connections.remove(node) {
                    handles.extend(conns);
                }
            }
            (victims, handles)
        };
        close_weak_handles(handles, ERR_MEMBER_REVOKED, b"member revoked");
        removed
    }

    /// Revoke a node directly: remove it from the table, remember the revocation
    /// (grow-only semantics), and actively close every tracked connection.
    pub fn revoke_endpoint(&self, node: EndpointId) -> bool {
        let (removed, handles) = {
            let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
            inner.revoked_nodes.insert(node);
            let removed = inner.members.remove(&node).is_some();
            let handles = inner.connections.remove(&node).unwrap_or_default();
            (removed, handles)
        };
        close_weak_handles(handles, ERR_MEMBER_REVOKED, b"member revoked");
        removed
    }

    /// Track an established connection's weak handle under its authenticated
    /// remote id. Called from `after_handshake` after admission succeeds.
    pub fn track_connection(&self, conn: &Connection) {
        let node = conn.remote_id();
        let weak = conn.weak_handle();
        let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
        inner.connections.entry(node).or_default().push(weak);
    }

    /// Number of still-live tracked connections for a node (for diagnostics).
    pub fn tracked_connection_count(&self, node: EndpointId) -> usize {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        inner.connections.get(&node).map_or(0, |v| {
            v.iter().filter(|weak| weak.upgrade().is_some()).count()
        })
    }

    /// Close all tracked connections for `node` without changing membership.
    pub fn close_connections(&self, node: EndpointId, error_code: u32, reason: &[u8]) -> usize {
        let handles = {
            let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
            inner.connections.remove(&node).unwrap_or_default()
        };
        close_weak_handles(handles, error_code, reason)
    }
}

fn close_weak_handles(handles: Vec<WeakConnectionHandle>, error_code: u32, reason: &[u8]) -> usize {
    let code = VarInt::from_u32(error_code);
    let mut closed = 0;
    for weak in handles {
        if let Some(conn) = weak.upgrade() {
            conn.close(code, reason);
            closed += 1;
        }
    }
    closed
}

/// `EndpointHooks` implementation that consults a shared [`Membership`] table.
///
/// Hooks never read or write application bytes and hold no strong `Endpoint` or
/// `Connection` reference: only the membership table and weak handles.
#[derive(Debug, Clone)]
pub struct MembershipHooks {
    membership: Arc<Membership>,
}

impl MembershipHooks {
    pub fn new(membership: Arc<Membership>) -> Self {
        Self { membership }
    }

    pub fn membership(&self) -> &Arc<Membership> {
        &self.membership
    }
}

impl EndpointHooks for MembershipHooks {
    fn before_connect<'a>(
        &'a self,
        remote_addr: &'a EndpointAddr,
        alpn_bytes: &'a [u8],
    ) -> impl Future<Output = BeforeConnectOutcome> + Send + 'a {
        let allowed = self
            .membership
            .admission_allowed(remote_addr.id, alpn_bytes);
        async move {
            if allowed {
                BeforeConnectOutcome::Accept
            } else {
                BeforeConnectOutcome::Reject
            }
        }
    }

    fn after_handshake<'a>(
        &'a self,
        conn: &'a Connection,
    ) -> impl Future<Output = AfterHandshakeOutcome> + Send + 'a {
        let remote = conn.remote_id();
        let allowed = self.membership.admission_allowed(remote, conn.alpn());
        if allowed {
            self.membership.track_connection(conn);
        }
        async move {
            if allowed {
                AfterHandshakeOutcome::accept()
            } else {
                AfterHandshakeOutcome::Reject {
                    error_code: VarInt::from_u32(ERR_NOT_A_MEMBER),
                    reason: b"not a member".to_vec(),
                }
            }
        }
    }
}
