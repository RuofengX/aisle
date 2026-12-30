//! Signed, nonce-bearing messages over official `iroh-gossip` (HyParView/Plumtree).
//!
//! `iroh-gossip` authenticates transport but not message authorship (`Message`
//! explicitly notes content is not signed). Every payload we put on a topic is a
//! canonical prost-encoded envelope carrying:
//! - `topic_id` (32 bytes), `sender` (32-byte Ed25519 key == `EndpointId`),
//! - a 16-byte random `nonce` and monotonic `seq` (prevents gossip's 90-second
//!   identical-byte dedup from eating periodic heartbeats),
//! - `timestamp_ms` (bounded skew window rejects stale/replayed messages),
//! - `payload` (application bytes — small control data, hashes or a `BlobTicket`
//!   string for large content, never large inline byte blobs),
//! - `signature` (Ed25519 signature by `SecretKey` over domain-separated body).
//!
//! Verification order: size <= limit -> decode -> timestamp window -> local
//! membership (if configured) -> Ed25519 signature -> `(sender, nonce)` replay
//! check. Inserting into the nonce cache only after signature verification
//! prevents attackers from pre-poisoning nonces.
//!
//! Topic ALPN: custom `aisle/gossip/1` via `Gossip::builder().alpn(...)`,
//! registered on `Router` with the same bytes (official gossip protocol framing
//! is not modified).

use std::collections::{HashMap, HashSet, VecDeque};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use futures_util::StreamExt;
use iroh::{Endpoint, EndpointId, PublicKey, SecretKey};
use iroh_gossip::{Event, Gossip, GossipReceiver, GossipSender, TopicId};
use prost::Message;

use crate::membership::Membership;

/// Custom gossip ALPN registered on `Router`.
pub const GOSSIP_ALPN: &[u8] = b"aisle/gossip/1";

/// Hard limit on signed envelope bytes. `iroh-gossip` default max message is
/// 4096 bytes; we keep our payload envelope below 4000 bytes so topic framing
/// never exceeds 4096.
pub const MAX_GOSSIP_ENVELOPE_BYTES: usize = 3_968;

/// Default timestamp skew window: 60 seconds.
pub const DEFAULT_WINDOW_MS: u64 = 60_000;

const SIGN_DOMAIN: &[u8] = b"aisle-gossip-envelope-v1\0";
const MAX_NONCES_PER_SENDER: usize = 2_048;

#[derive(Clone, PartialEq, Eq, Message)]
struct SignedBodyWire {
    #[prost(bytes = "vec", tag = "1")]
    topic_id: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    sender: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    nonce: Vec<u8>,
    #[prost(uint64, tag = "4")]
    seq: u64,
    #[prost(uint64, tag = "5")]
    timestamp_ms: u64,
    #[prost(bytes = "vec", tag = "6")]
    payload: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, Message)]
struct SignedEnvelopeWire {
    #[prost(message, optional, tag = "1")]
    body: Option<SignedBodyWire>,
    #[prost(bytes = "vec", tag = "2")]
    signature: Vec<u8>,
}

/// Verified gossip message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGossip {
    pub topic_id: TopicId,
    pub sender: EndpointId,
    pub nonce: [u8; 16],
    pub seq: u64,
    pub timestamp_ms: u64,
    pub payload: Vec<u8>,
}

/// Errors/rejection reasons for gossip signing and verification.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GossipError {
    #[error("gossip envelope too large ({0} bytes)")]
    TooLarge(usize),
    #[error("gossip envelope decode failed")]
    Decode,
    #[error("invalid field length in gossip envelope")]
    InvalidFieldLength,
    #[error("gossip envelope timestamp outside allowed window")]
    OutsideWindow,
    #[error("gossip sender is not a local member")]
    NotMember,
    #[error("gossip Ed25519 signature verification failed")]
    BadSignature,
    #[error("duplicate nonce for sender (replay)")]
    DuplicateNonce,
    #[error("topic is closed")]
    Closed,
    #[error("gossip transport error: {0}")]
    Transport(String),
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn signing_bytes(body: &SignedBodyWire) -> Vec<u8> {
    let mut buf = Vec::with_capacity(SIGN_DOMAIN.len() + body.encoded_len());
    buf.extend_from_slice(SIGN_DOMAIN);
    buf.extend_from_slice(&body.encode_to_vec());
    buf
}

fn build_envelope(
    secret: &SecretKey,
    topic: TopicId,
    nonce: [u8; 16],
    seq: u64,
    timestamp_ms: u64,
    payload: &[u8],
) -> Result<(Vec<u8>, SignedBodyWire), GossipError> {
    let body = SignedBodyWire {
        topic_id: topic.as_bytes().to_vec(),
        sender: secret.public().as_bytes().to_vec(),
        nonce: nonce.to_vec(),
        seq,
        timestamp_ms,
        payload: payload.to_vec(),
    };
    let signature = secret.sign(&signing_bytes(&body)).to_bytes().to_vec();
    let wire = SignedEnvelopeWire {
        body: Some(body.clone()),
        signature,
    };
    let bytes = wire.encode_to_vec();
    if bytes.len() > MAX_GOSSIP_ENVELOPE_BYTES || bytes.len() > 4096 {
        return Err(GossipError::TooLarge(bytes.len()));
    }
    Ok((bytes, body))
}

/// Stateless parameters plus replay/nonce state used to sign and verify gossip
/// envelopes for one node (can be shared across topics).
pub struct GossipVerifier {
    local: EndpointId,
    secret: SecretKey,
    membership: Option<Arc<Membership>>,
    window_ms: u64,
    next_seq: Mutex<u64>,
    seen: Mutex<HashMap<EndpointId, (HashSet<[u8; 16]>, VecDeque<[u8; 16]>)>>,
}

impl std::fmt::Debug for GossipVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GossipVerifier")
            .field("local", &self.local)
            .field("window_ms", &self.window_ms)
            .finish()
    }
}

impl GossipVerifier {
    pub fn new(local: EndpointId, secret: SecretKey, membership: Option<Arc<Membership>>) -> Self {
        Self::with_window(local, secret, membership, DEFAULT_WINDOW_MS)
    }

    pub fn with_window(
        local: EndpointId,
        secret: SecretKey,
        membership: Option<Arc<Membership>>,
        window_ms: u64,
    ) -> Self {
        Self {
            local,
            secret,
            membership,
            window_ms,
            next_seq: Mutex::new(0),
            seen: Mutex::new(HashMap::new()),
        }
    }

    pub fn local(&self) -> EndpointId {
        self.local
    }

    /// Sign a fresh envelope with a random nonce, next sequence number and
    /// current wall-clock timestamp. Returns `(bytes, nonce)`.
    pub fn sign(&self, topic: TopicId, payload: &[u8]) -> Result<(Vec<u8>, [u8; 16]), GossipError> {
        let nonce: [u8; 16] = rand::random();
        let seq = {
            let mut guard = self.next_seq.lock().unwrap_or_else(|e| e.into_inner());
            *guard = guard.wrapping_add(1);
            *guard
        };
        let (bytes, _) = build_envelope(&self.secret, topic, nonce, seq, unix_ms(), payload)?;
        Ok((bytes, nonce))
    }

    /// Sign an envelope with caller-chosen nonce/sequence/timestamp (useful for
    /// deterministic tests or offline producers).
    pub fn sign_with(
        &self,
        topic: TopicId,
        nonce: [u8; 16],
        seq: u64,
        timestamp_ms: u64,
        payload: &[u8],
    ) -> Result<Vec<u8>, GossipError> {
        Ok(build_envelope(&self.secret, topic, nonce, seq, timestamp_ms, payload)?.0)
    }

    /// Verify raw envelope bytes at current system time.
    pub fn verify(&self, bytes: &[u8]) -> Result<VerifiedGossip, GossipError> {
        self.verify_at(bytes, unix_ms())
    }

    /// Verify raw envelope bytes at a specific timestamp.
    pub fn verify_at(&self, bytes: &[u8], now_ms: u64) -> Result<VerifiedGossip, GossipError> {
        if bytes.len() > MAX_GOSSIP_ENVELOPE_BYTES || bytes.len() > 4096 {
            return Err(GossipError::TooLarge(bytes.len()));
        }
        let wire = SignedEnvelopeWire::decode(bytes).map_err(|_| GossipError::Decode)?;
        let body = wire.body.ok_or(GossipError::Decode)?;
        let sender_bytes: [u8; 32] = body
            .sender
            .as_slice()
            .try_into()
            .map_err(|_| GossipError::InvalidFieldLength)?;
        let topic_bytes: [u8; 32] = body
            .topic_id
            .as_slice()
            .try_into()
            .map_err(|_| GossipError::InvalidFieldLength)?;
        let nonce: [u8; 16] = body
            .nonce
            .as_slice()
            .try_into()
            .map_err(|_| GossipError::InvalidFieldLength)?;
        let sig_bytes: [u8; 64] = wire
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| GossipError::InvalidFieldLength)?;

        if now_ms.abs_diff(body.timestamp_ms) > self.window_ms {
            return Err(GossipError::OutsideWindow);
        }

        let sender_pk =
            PublicKey::from_bytes(&sender_bytes).map_err(|_| GossipError::InvalidFieldLength)?;
        let sender = EndpointId::from(sender_pk);
        if let Some(m) = &self.membership {
            if !m.is_member(sender) {
                return Err(GossipError::NotMember);
            }
        }

        // PublicKey is the Ed25519 key itself; signature over domain-separated body.
        let sig = iroh::Signature::from_bytes(&sig_bytes);
        sender_pk
            .verify(&signing_bytes(&body), &sig)
            .map_err(|_| GossipError::BadSignature)?;

        // Only cache nonces after signature succeeds.
        {
            let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
            let entry = seen
                .entry(sender)
                .or_insert_with(|| (HashSet::new(), VecDeque::new()));
            if entry.0.contains(&nonce) {
                return Err(GossipError::DuplicateNonce);
            }
            if entry.0.len() >= MAX_NONCES_PER_SENDER {
                if let Some(oldest) = entry.1.pop_front() {
                    entry.0.remove(&oldest);
                }
            }
            entry.0.insert(nonce);
            entry.1.push_back(nonce);
        }

        Ok(VerifiedGossip {
            topic_id: TopicId::from_bytes(topic_bytes),
            sender,
            nonce,
            seq: body.seq,
            timestamp_ms: body.timestamp_ms,
            payload: body.payload,
        })
    }
}

/// Deterministic 32-byte `TopicId` from an application namespace string.
pub fn topic_id(name: &[u8]) -> TopicId {
    let digest = blake3::hash(name);
    TopicId::from_bytes(*digest.as_bytes())
}

/// Build signed bytes for one message without joining a topic (standalone
/// helper for tests and offline signing).
pub fn encode_signed(
    secret: &SecretKey,
    topic: TopicId,
    nonce: [u8; 16],
    seq: u64,
    timestamp_ms: u64,
    payload: &[u8],
) -> Result<Vec<u8>, GossipError> {
    Ok(build_envelope(secret, topic, nonce, seq, timestamp_ms, payload)?.0)
}

/// Spawns official `iroh-gossip` on an iroh endpoint with custom ALPN.
/// Register `self.protocol_handler()` on `Router` at `GOSSIP_ALPN`.
pub struct GossipHub {
    gossip: Gossip,
    verifier: Arc<GossipVerifier>,
}

impl std::fmt::Debug for GossipHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GossipHub")
            .field("local", &self.verifier.local())
            .finish()
    }
}

impl GossipHub {
    pub fn spawn(
        endpoint: &Endpoint,
        secret_key: SecretKey,
        membership: Option<Arc<Membership>>,
    ) -> Self {
        Self::with_window(endpoint, secret_key, membership, DEFAULT_WINDOW_MS)
    }

    pub fn with_window(
        endpoint: &Endpoint,
        secret_key: SecretKey,
        membership: Option<Arc<Membership>>,
        window_ms: u64,
    ) -> Self {
        let local = endpoint.id();
        let gossip = Gossip::builder().alpn(GOSSIP_ALPN).spawn(endpoint.clone());
        let verifier = Arc::new(GossipVerifier::with_window(
            local, secret_key, membership, window_ms,
        ));
        Self { gossip, verifier }
    }

    pub fn alpn() -> &'static [u8] {
        GOSSIP_ALPN
    }

    pub fn protocol_handler(&self) -> Gossip {
        self.gossip.clone()
    }

    pub fn verifier(&self) -> Arc<GossipVerifier> {
        self.verifier.clone()
    }

    /// Subscribe to `topic`, optionally bootstrapping through known member
    /// `bootstrap` endpoints. Returns a topic handle with signer+verifier.
    pub async fn subscribe(
        &self,
        topic: TopicId,
        bootstrap: Vec<EndpointId>,
    ) -> Result<SignedTopic, GossipError> {
        let t = self
            .gossip
            .subscribe(topic, bootstrap)
            .await
            .map_err(|e| GossipError::Transport(e.to_string()))?;
        let (sender, receiver) = t.split();
        Ok(SignedTopic {
            topic,
            sender,
            receiver,
            verifier: self.verifier.clone(),
        })
    }

    pub async fn shutdown(&self) -> Result<(), GossipError> {
        self.gossip
            .shutdown()
            .await
            .map_err(|e| GossipError::Transport(e.to_string()))
    }
}

/// One subscribed signed topic.
pub struct SignedTopic {
    topic: TopicId,
    sender: GossipSender,
    receiver: GossipReceiver,
    verifier: Arc<GossipVerifier>,
}

impl std::fmt::Debug for SignedTopic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedTopic")
            .field("topic", &self.topic)
            .finish()
    }
}

impl SignedTopic {
    pub fn topic_id(&self) -> TopicId {
        self.topic
    }

    /// Maximum payload bytes that still fit in a single gossip message.
    pub fn max_payload_bytes(&self) -> usize {
        // Envelope framing overhead (topic 32, sender 32, nonce 16, signature 64,
        // varints, protobuf tags) stays well below 256 bytes.
        self.sender
            .max_content_size()
            .min(MAX_GOSSIP_ENVELOPE_BYTES)
            .saturating_sub(512)
    }

    /// Sign with fresh nonce/seq/timestamp and broadcast.
    pub async fn broadcast_payload(&self, payload: &[u8]) -> Result<[u8; 16], GossipError> {
        let (bytes, nonce) = self.verifier.sign(self.topic, payload)?;
        self.check_wire_limit(&bytes)?;
        self.sender
            .broadcast(Bytes::from(bytes))
            .await
            .map_err(|e| GossipError::Transport(e.to_string()))?;
        Ok(nonce)
    }

    /// Broadcast an already-encoded envelope (checked against size limit).
    pub async fn broadcast_raw(&self, bytes: Vec<u8>) -> Result<(), GossipError> {
        self.check_wire_limit(&bytes)?;
        self.sender
            .broadcast(Bytes::from(bytes))
            .await
            .map_err(|e| GossipError::Transport(e.to_string()))
    }

    fn check_wire_limit(&self, bytes: &[u8]) -> Result<(), GossipError> {
        let limit = self
            .sender
            .max_content_size()
            .min(MAX_GOSSIP_ENVELOPE_BYTES);
        if bytes.len() > limit || bytes.len() > 4096 {
            return Err(GossipError::TooLarge(bytes.len()));
        }
        Ok(())
    }

    /// Share a large blob by broadcasting its `BlobTicket` text (never inline
    /// bytes).
    pub async fn broadcast_blob_ticket(
        &self,
        ticket: &iroh_blobs::ticket::BlobTicket,
    ) -> Result<[u8; 16], GossipError> {
        self.broadcast_payload(ticket.to_string().as_bytes()).await
    }

    /// Receive the next verified message. Malformed/forged/replayed messages are
    /// returned as `Err(GossipError::...)` so callers/tests can observe the
    /// rejection; non-message gossip membership events are skipped internally.
    pub async fn recv_verified(
        &mut self,
    ) -> Result<Option<Result<VerifiedGossip, GossipError>>, GossipError> {
        loop {
            match self.receiver.next().await {
                Some(Ok(Event::Received(msg))) => {
                    return Ok(Some(self.verifier.verify(&msg.content)));
                }
                Some(Ok(_)) => continue,
                Some(Err(e)) => return Err(GossipError::Transport(e.to_string())),
                None => return Ok(None),
            }
        }
    }

    /// Receive only valid messages, silently dropping rejected envelopes.
    pub async fn recv_valid(&mut self) -> Result<VerifiedGossip, GossipError> {
        loop {
            match self.recv_verified().await? {
                Some(Ok(msg)) => return Ok(msg),
                Some(Err(_)) => continue,
                None => return Err(GossipError::Closed),
            }
        }
    }

    /// Directly run the verifier against raw bytes (same state as this topic).
    pub fn verify_bytes(&self, bytes: &[u8]) -> Result<VerifiedGossip, GossipError> {
        self.verifier.verify(bytes)
    }

    pub fn join_peers(
        &self,
        peers: Vec<EndpointId>,
    ) -> impl std::future::Future<Output = Result<(), GossipError>> {
        let sender = self.sender.clone();
        async move {
            sender
                .join_peers(peers)
                .await
                .map_err(|e| GossipError::Transport(e.to_string()))
        }
    }
}

/// Parse a `BlobTicket` string carried in gossip payload.
pub fn blob_ticket_from_payload(
    payload: &[u8],
) -> Result<iroh_blobs::ticket::BlobTicket, GossipError> {
    let text = std::str::from_utf8(payload).map_err(|_| GossipError::Decode)?;
    iroh_blobs::ticket::BlobTicket::from_str(text).map_err(|_| GossipError::Decode)
}
