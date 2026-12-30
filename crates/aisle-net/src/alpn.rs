//! Fixed ALPN routing names for aisle protocols.
//!
//! These are routing identifiers only; the payload on each wire is a standard
//! protocol (gRPC over HTTP/2, Redis RESP, loro update bytes).
//!
//! `iroh-blobs` and `iroh-gossip` use the default ALPNs exported by their own
//! crates (`iroh_blobs::ALPN = b"/iroh-blobs/1"`, `iroh_gossip::ALPN =
//! b"/iroh-gossip/1"`, or a custom ALPN passed to `Gossip::builder().alpn(..)`
//! and registered with the same byte string on the `Router`). We never rewrite
//! their wire format.

/// New member bootstrap: standard gRPC `JoinService` submitting a Biscuit
/// membership token.
pub const JOIN: &[u8] = b"aisle/join/1";

/// svc microservices and SDK calls: standard gRPC over HTTP/2 (tonic).
pub const GRPC: &[u8] = b"aisle/grpc/1";

/// kv/queue cache: standard Redis RESP2/RESP3 byte stream.
pub const REDIS: &[u8] = b"aisle/redis/1";

/// Raft consensus RPCs (routed per shard).
pub const RAFT: &[u8] = b"aisle/raft/1";

/// loro document incremental sync and revocation set reconciliation.
pub const SYNC: &[u8] = b"aisle/sync/1";

/// Networking layer: Babel route exchange and hop-by-hop stream relay.
pub const NET: &[u8] = b"aisle/net/1";

/// Application ALPN carried in `RelayHeader.alpn` for one cross-node TCP byte
/// stream (`NetService.OpenStream`). It is not an iroh accept ALPN: the relay
/// header tells the final target's `LocalDialer` to dial loopback
/// `127.0.0.1:<port>` (port in `RelayHeader.parameters`).
pub const NET_STREAM: &[u8] = b"aisle/net/stream/1";

/// All application ALPNs owned by aisle itself (excluding official blobs and
/// gossip ALPNs, which come from those crates).
pub const AISLE_ALPNS: [&[u8]; 6] = [JOIN, GRPC, REDIS, RAFT, SYNC, NET];

/// The only ALPN a non-member endpoint may reach (`network.md` §5).
pub const JOIN_ONLY_EXCEPTION: &[u8] = JOIN;
