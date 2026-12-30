//! Bridge between `aisle-authz`'s `verify_member_token` and `aisle-net`'s
//! `MemberTokenVerifier`.
//!
//! `AuthzMemberVerifier` is a closure wrapper so `aisle-net` does not hard-link
//! `aisle-authz` (preserving offline isolated builds). After merging into the
//! workspace, wire it in three lines:
//!
//! ```ignore
//! // `peer` is already `iroh_base::PublicKey` == `aisle_crypto::EndpointId`.
//! // Annotate the closure's error type so Rust infers `E` through `?`.
//! let v = AuthzMemberVerifier::new(
//!     move |bytes, peer: iroh::EndpointId| -> Result<VerifiedMember, aisle_authz::AuthzError> {
//!         let c = verify_member_token(bytes, &root_pub, &peer, &revoked_snap, now_unix())?;
//!         Ok(VerifiedMember { node: c.node, groups: c.groups,
//!             expires_at: Some(UNIX_EPOCH + Duration::from_secs(c.expires_at_unix as u64)),
//!             revocation_ids: c.revocation_ids })
//!     },
//! );
//! ```
//!
//! Or call `AuthzMemberVerifier::with_root_public_key(root_pub_bytes, revoked)`
//! for standalone Biscuit root verification of the exact `aisle-authz` member
//! schema (`node("<hex>")`, `group(...)`, `check_expiration_date` TTL).

use std::collections::HashSet;
use std::fmt;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use biscuit_auth::builder::{AuthorizerBuilder, Scope, fact, string};
use biscuit_auth::datalog::{Binary as DlBinary, Op as DlOp, Term as DlTerm};
use biscuit_auth::{Algorithm, AuthorizerLimits, Biscuit, DeserializationLimits};
use iroh::{EndpointId, PublicKey};

use crate::membership::{MemberTokenVerifier, VerifiedMember};

/// Why token verification failed (used to choose gRPC status codes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifierErrorKind {
    /// Bad signature, malformed token, or schema/limit failure.
    Unauthenticated,
    /// Token `node` fact does not match the authenticated connection peer.
    NodeMismatch,
    /// Token matched a revocation identifier or revoked node.
    Revoked,
    /// Token TTL has expired.
    Expired,
}

/// Error type for `AuthzMemberVerifier`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{kind:?}: {message}")]
pub struct AuthzMemberVerifierError {
    pub kind: VerifierErrorKind,
    pub message: String,
}

impl AuthzMemberVerifierError {
    fn new(kind: VerifierErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn unauthenticated(message: impl Into<String>) -> Self {
        Self::new(VerifierErrorKind::Unauthenticated, message)
    }

    pub fn node_mismatch(message: impl Into<String>) -> Self {
        Self::new(VerifierErrorKind::NodeMismatch, message)
    }

    pub fn revoked(message: impl Into<String>) -> Self {
        Self::new(VerifierErrorKind::Revoked, message)
    }

    pub fn expired(message: impl Into<String>) -> Self {
        Self::new(VerifierErrorKind::Expired, message)
    }
}

/// Adapter implementing `MemberTokenVerifier` from a peer-bound verifier
/// closure (e.g. `aisle_authz::verify_member_token`).
pub struct AuthzMemberVerifier {
    inner: Arc<
        dyn Fn(&[u8], EndpointId) -> Result<VerifiedMember, AuthzMemberVerifierError> + Send + Sync,
    >,
}

impl fmt::Debug for AuthzMemberVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthzMemberVerifier").finish()
    }
}

impl AuthzMemberVerifier {
    /// Wrap a peer-bound verifier closure `Fn(&[u8], EndpointId)`.
    /// Closure errors map to `Unauthenticated` by default; use
    /// `with_error_mapper` or `with_root_public_key` for structured kinds.
    pub fn new<F, E>(verify_fn: F) -> Self
    where
        F: Fn(&[u8], EndpointId) -> Result<VerifiedMember, E> + Send + Sync + 'static,
        E: fmt::Display + 'static,
    {
        Self::with_error_mapper(verify_fn, |e: E| {
            AuthzMemberVerifierError::unauthenticated(e.to_string())
        })
    }

    /// Wrap a closure with a custom error mapper preserving error kinds.
    pub fn with_error_mapper<F, E, M>(verify_fn: F, map_err: M) -> Self
    where
        F: Fn(&[u8], EndpointId) -> Result<VerifiedMember, E> + Send + Sync + 'static,
        E: 'static,
        M: Fn(E) -> AuthzMemberVerifierError + Send + Sync + 'static,
    {
        Self {
            inner: Arc::new(move |bytes, peer| verify_fn(bytes, peer).map_err(&map_err)),
        }
    }

    /// Standalone standard Biscuit verification for the `aisle-authz` member
    /// schema using the 32-byte Ed25519 root public key (the same bytes
    /// `aisle_authz::RootPublicKey::to_bytes()` returns) and a shared revocation
    /// identifier set. Uses the current system clock for TTL.
    pub fn with_root_public_key(
        root_public_bytes: [u8; 32],
        revoked: Arc<RwLock<HashSet<Vec<u8>>>>,
    ) -> Self {
        Self::with_root_public_key_clock(root_public_bytes, revoked, Arc::new(system_unix_seconds))
    }

    /// Same as `with_root_public_key` with an injected `now_unix` clock fn.
    pub fn with_root_public_key_clock(
        root_public_bytes: [u8; 32],
        revoked: Arc<RwLock<HashSet<Vec<u8>>>>,
        clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    ) -> Self {
        Self {
            inner: Arc::new(move |bytes, peer| {
                verify_biscuit_root(bytes, &root_public_bytes, peer, &revoked, clock.as_ref())
            }),
        }
    }
}

fn system_unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl MemberTokenVerifier for AuthzMemberVerifier {
    type Error = AuthzMemberVerifierError;

    /// A peer-bound verifier needs the authenticated peer to inject `peer(...)`
    /// into the authorizer. `Membership` always calls `verify_for_peer`.
    fn verify(&self, _token: &[u8]) -> Result<VerifiedMember, Self::Error> {
        Err(AuthzMemberVerifierError::unauthenticated(
            "peer-bound verifier requires verify_for_peer(token, peer)",
        ))
    }

    fn verify_for_peer(
        &self,
        token: &[u8],
        peer: EndpointId,
    ) -> Result<VerifiedMember, Self::Error> {
        let verified = (self.inner)(token, peer)?;
        if verified.node != peer {
            return Err(AuthzMemberVerifierError::node_mismatch(format!(
                "token node {} does not equal TLS peer {}",
                hex_lower(verified.node.as_bytes()),
                hex_lower(peer.as_bytes())
            )));
        }
        Ok(verified)
    }
}

pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode_32(s: &str) -> Result<[u8; 32], String> {
    if s.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", s.len()));
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        let hi = hex_val(s.as_bytes()[i * 2])?;
        let lo = hex_val(s.as_bytes()[i * 2 + 1])?;
        *byte = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex char {:?}", b as char)),
    }
}

fn strict_deserialization_limits() -> DeserializationLimits {
    let mut limits = DeserializationLimits::allow_everything();
    limits.max_token_size = 64 * 1024;
    limits.max_blocks = 8;
    limits.allowed_internal_signing_algorithms = Some(HashSet::from([Algorithm::Ed25519]));
    limits.allow_attenuations_with_external_signatures = false;
    limits.allowed_external_signing_algorithms = Some(HashSet::new());
    limits.allow_sealed_tokens = true;
    limits.allow_unsealed_tokens = true;
    limits
}

fn strict_run_limits() -> AuthorizerLimits {
    AuthorizerLimits {
        max_facts: 1_000,
        max_iterations: 100,
        max_time: Duration::from_secs(5),
        max_steps: 10_000,
    }
}

/// Mirrors `aisle_authz::verify_member_token` over `biscuit-auth` directly using
/// the exact same member schema, policy scope and limits.
fn verify_biscuit_root(
    token_bytes: &[u8],
    root_bytes: &[u8; 32],
    peer: EndpointId,
    revoked: &Arc<RwLock<HashSet<Vec<u8>>>>,
    clock: &(dyn Fn() -> i64 + Send + Sync),
) -> Result<VerifiedMember, AuthzMemberVerifierError> {
    let pubkey = biscuit_auth::PublicKey::from_bytes(root_bytes, Algorithm::Ed25519)
        .map_err(|e| AuthzMemberVerifierError::unauthenticated(format!("bad root key: {e}")))?;
    let token = Biscuit::from_with_limits(token_bytes, &pubkey, &strict_deserialization_limits())
        .map_err(|e| {
        AuthzMemberVerifierError::unauthenticated(format!("biscuit parse: {e}"))
    })?;

    let revocation_ids = token.revocation_identifiers();
    {
        let set = revoked.read().unwrap_or_else(|e| e.into_inner());
        if revocation_ids.iter().any(|id| set.contains(id)) {
            return Err(AuthzMemberVerifierError::revoked(
                "token matched revocation identifier",
            ));
        }
    }

    let now_unix = clock();
    let mut scope_auth = AuthorizerBuilder::new()
        .scope(Scope::Authority)
        .set_limits(strict_run_limits())
        .build(&token)
        .map_err(|e| AuthzMemberVerifierError::unauthenticated(format!("authority build: {e}")))?;
    let nodes: Vec<(String,)> = scope_auth
        .query_all("node($n) <- node($n) trusting authority")
        .map_err(|e| AuthzMemberVerifierError::unauthenticated(format!("node query: {e}")))?;
    if nodes.len() != 1 {
        return Err(AuthzMemberVerifierError::unauthenticated(
            "member token must have exactly one node fact",
        ));
    }
    let node_bytes = hex_decode_32(&nodes[0].0)
        .map_err(|e| AuthzMemberVerifierError::unauthenticated(format!("bad node hex: {e}")))?;
    let node = PublicKey::from_bytes(&node_bytes)
        .map_err(|e| AuthzMemberVerifierError::unauthenticated(format!("bad node pubkey: {e}")))?;
    if node != peer {
        return Err(AuthzMemberVerifierError::node_mismatch(format!(
            "token node {} != TLS peer {}",
            hex_lower(node.as_bytes()),
            hex_lower(peer.as_bytes())
        )));
    }

    let groups: Vec<(String,)> = scope_auth
        .query_all("group($g) <- group($g) trusting authority")
        .map_err(|e| AuthzMemberVerifierError::unauthenticated(format!("group query: {e}")))?;
    let mut group_list: Vec<String> = groups.into_iter().map(|(g,)| g).collect();
    group_list.sort();
    group_list.dedup();

    let expires_at_unix = extract_expiration_unix(&token)?;
    if now_unix > expires_at_unix {
        return Err(AuthzMemberVerifierError::expired(format!(
            "token expired at {expires_at_unix} (now {now_unix})"
        )));
    }

    let now_u64 = u64::try_from(now_unix)
        .map_err(|_| AuthzMemberVerifierError::unauthenticated("negative clock"))?;
    let mut authorizer = AuthorizerBuilder::new()
        .fact(fact("peer", &[string(&hex_lower(peer.as_bytes()))]))
        .map_err(|e| AuthzMemberVerifierError::unauthenticated(e.to_string()))?
        .fact(fact("time", &[biscuit_auth::builder::Term::Date(now_u64)]))
        .map_err(|e| AuthzMemberVerifierError::unauthenticated(e.to_string()))?
        .policy("allow if peer($p), node($p) trusting authority")
        .map_err(|e| AuthzMemberVerifierError::unauthenticated(e.to_string()))?
        .set_limits(strict_run_limits())
        .build(&token)
        .map_err(|e| AuthzMemberVerifierError::unauthenticated(format!("authz build: {e}")))?;
    authorizer
        .authorize()
        .map_err(|e| AuthzMemberVerifierError::unauthenticated(format!("authorize: {e}")))?;

    let expires_at = if expires_at_unix >= 0 {
        Some(UNIX_EPOCH + Duration::from_secs(expires_at_unix as u64))
    } else {
        None
    };
    Ok(VerifiedMember {
        node,
        groups: group_list,
        expires_at,
        revocation_ids,
    })
}

fn extract_expiration_unix(token: &Biscuit) -> Result<i64, AuthzMemberVerifierError> {
    use biscuit_auth::builder::Convert as _;
    let authorizer = AuthorizerBuilder::new()
        .set_limits(strict_run_limits())
        .build(token)
        .map_err(|e| AuthzMemberVerifierError::unauthenticated(format!("dump build: {e}")))?;
    let (_, _, checks, _) = authorizer.dump();
    let mut symbols = biscuit_auth::datalog::SymbolTable::new();
    let mut min_exp: Option<i64> = None;
    for check in &checks {
        for query in &check.queries {
            if !query.body.iter().any(|p| p.name == "time") {
                continue;
            }
            for expr in &query.expressions {
                let dl_expr: biscuit_auth::datalog::Expression = expr.convert(&mut symbols);
                if let [
                    DlOp::Value(DlTerm::Variable(_)),
                    DlOp::Value(DlTerm::Date(d)),
                    DlOp::Binary(DlBinary::LessOrEqual),
                ] = dl_expr.ops.as_slice()
                {
                    let d = i64::try_from(*d).map_err(|_| {
                        AuthzMemberVerifierError::unauthenticated("expiry too large")
                    })?;
                    min_exp = Some(min_exp.map_or(d, |cur| cur.min(d)));
                }
            }
        }
    }
    min_exp.ok_or_else(|| AuthzMemberVerifierError::unauthenticated("missing TTL check"))
}
