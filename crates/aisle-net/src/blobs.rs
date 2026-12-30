//! Content-addressed blob distribution on iroh-blobs (`FsStore` + `BlobsProtocol`).
//!
//! Uses iroh-blobs' official ALPN (`iroh_blobs::ALPN`) and wire format untouched.
//! Two layers protect reads:
//! 1. Connection layer: endpoints built by this crate's membership hooks reject
//!    non-members on the blobs ALPN (non-member ALPN is not `aisle/join/1`).
//! 2. Provider layer: official `ConnectMode::Intercept`, `RequestMode::Intercept`
//!    on `get`/`get_many` with `AbortReason::Permission`, consulting the local
//!    membership table and an injected [`BlobAccessPolicy`]. Push/observe are
//!    disabled on the provider handler so remote peers cannot write our store.
//!
//! Downloads pin the resulting `HashAndFormat` with a named tag (`Tags::set`)
//! so garbage collection cannot reclaim pinned blobs.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use iroh::{Endpoint, EndpointAddr};
use iroh_blobs::provider::events::{
    AbortReason, ConnectMode, EventMask, EventSender, ObserveMode, ProviderMessage, RequestMode,
    ThrottleMode,
};
use iroh_blobs::store::fs::FsStore;
use iroh_blobs::ticket::BlobTicket;
use iroh_blobs::{BlobFormat, BlobsProtocol, Hash, HashAndFormat};

use crate::membership::Membership;

/// Injected per-hash read policy on top of connection-level membership.
pub trait BlobAccessPolicy: Send + Sync + 'static {
    /// Whether `peer` may read blob `hash` from this node's store.
    fn allow_get(&self, peer: iroh::EndpointId, hash: Hash) -> bool;
}

/// Policy that allows every blob to current network members.
#[derive(Debug)]
pub struct MemberBlobPolicy;

impl BlobAccessPolicy for MemberBlobPolicy {
    fn allow_get(&self, _peer: iroh::EndpointId, _hash: Hash) -> bool {
        true
    }
}

/// Errors from blob operations.
#[derive(Debug, thiserror::Error)]
pub enum BlobError {
    #[error("blob store error: {0}")]
    Store(String),
    #[error("download failed: {0}")]
    Download(String),
    #[error("ticket format must be raw for get_blob, got {0:?}")]
    NonRawFormat(iroh_blobs::BlobFormat),
}

/// A `FsStore` plus its permission-gated `BlobsProtocol` handler.
pub struct BlobNode {
    store: FsStore,
    endpoint: Endpoint,
    protocol: BlobsProtocol,
    policy_task: Option<tokio::task::JoinHandle<()>>,
}

impl std::fmt::Debug for BlobNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlobNode")
            .field("endpoint", &self.endpoint.id())
            .finish()
    }
}

impl BlobNode {
    /// Load (or create) an `FsStore` at `root` and start its intercept event
    /// handler. `membership` is consulted for `ClientConnected` and every
    /// request (pass the local member table used by the endpoint hooks).
    pub async fn open(
        root: impl AsRef<Path>,
        endpoint: Endpoint,
        membership: Option<Arc<Membership>>,
        policy: Arc<dyn BlobAccessPolicy>,
    ) -> Result<Self, BlobError> {
        let store = FsStore::load(root)
            .await
            .map_err(|e| BlobError::Store(e.to_string()))?;
        let mask = EventMask {
            connected: ConnectMode::Intercept,
            get: RequestMode::Intercept,
            get_many: RequestMode::Intercept,
            push: RequestMode::Disabled,
            observe: ObserveMode::Disabled,
            throttle: ThrottleMode::None,
        };
        let (events, mut rx) = EventSender::channel(128, mask);

        let policy_task = tokio::spawn(async move {
            let mut peers: HashMap<u64, iroh::EndpointId> = HashMap::new();
            let is_member = |node: iroh::EndpointId| match &membership {
                Some(m) => m.is_member(node),
                // When the node passes None, the endpoint's membership hooks are
                // still the source of connection admission; leave to policy.
                None => true,
            };
            while let Some(event) = rx.recv().await {
                match event {
                    ProviderMessage::ClientConnected(msg) => {
                        let res = match msg.endpoint_id {
                            Some(id) if is_member(id) => {
                                peers.insert(msg.connection_id, id);
                                Ok(())
                            }
                            Some(id) => {
                                peers.insert(msg.connection_id, id);
                                Err(AbortReason::Permission)
                            }
                            None => Err(AbortReason::Permission),
                        };
                        msg.tx.send(res).await.ok();
                    }
                    ProviderMessage::ConnectionClosed(msg) => {
                        peers.remove(&msg.connection_id);
                    }
                    ProviderMessage::GetRequestReceived(msg) => {
                        let allowed = match peers.get(&msg.connection_id).copied() {
                            Some(peer) if is_member(peer) => {
                                let format = if msg.request.ranges.is_blob() {
                                    BlobFormat::Raw
                                } else {
                                    BlobFormat::HashSeq
                                };
                                let _ = format;
                                policy.allow_get(peer, msg.request.hash)
                            }
                            _ => false,
                        };
                        let res = if allowed {
                            Ok(())
                        } else {
                            Err(AbortReason::Permission)
                        };
                        msg.tx.send(res).await.ok();
                    }
                    ProviderMessage::GetManyRequestReceived(msg) => {
                        let allowed = match peers.get(&msg.connection_id).copied() {
                            Some(peer) if is_member(peer) => {
                                !msg.request.hashes.is_empty()
                                    && msg
                                        .request
                                        .hashes
                                        .iter()
                                        .all(|h| policy.allow_get(peer, *h))
                            }
                            _ => false,
                        };
                        let res = if allowed {
                            Ok(())
                        } else {
                            Err(AbortReason::Permission)
                        };
                        msg.tx.send(res).await.ok();
                    }
                    _ => {}
                }
            }
        });

        let protocol = BlobsProtocol::new(&store, Some(events.clone()));
        Ok(Self {
            store,
            endpoint,
            protocol,
            policy_task: Some(policy_task),
        })
    }

    /// Official blobs ALPN (`iroh_blobs::ALPN`) registered on the `Router`.
    pub fn alpn() -> &'static [u8] {
        iroh_blobs::ALPN
    }

    /// Handler to register with `Router::builder(...).accept(Self::alpn(), ...)`,
    /// or call `self.protocol()`.
    pub fn protocol(&self) -> BlobsProtocol {
        self.protocol.clone()
    }

    pub fn store(&self) -> &FsStore {
        &self.store
    }

    pub fn local_addr(&self) -> EndpointAddr {
        self.endpoint.addr()
    }

    /// Import bytes into the `FsStore` and pin under `tag` (protects from GC).
    pub async fn put_bytes(
        &self,
        data: &[u8],
        tag: impl AsRef<[u8]>,
    ) -> Result<BlobTicket, BlobError> {
        let hf = self
            .store
            .blobs()
            .add_slice(data)
            .with_named_tag(tag)
            .await
            .map_err(|e| BlobError::Store(e.to_string()))?;
        Ok(BlobTicket::new(self.endpoint.addr(), hf.hash, hf.format))
    }

    /// Persist a ticket under a named pin tag on this node.
    pub async fn pin(
        &self,
        hash: Hash,
        format: BlobFormat,
        tag: impl AsRef<[u8]>,
    ) -> Result<(), BlobError> {
        self.store
            .tags()
            .set(tag, HashAndFormat { hash, format })
            .await
            .map_err(|e| BlobError::Store(e.to_string()))
    }

    pub fn ticket_for(&self, hash: Hash, format: BlobFormat) -> BlobTicket {
        BlobTicket::new(self.endpoint.addr(), hash, format)
    }

    /// Download a raw blob from its ticket's provider over iroh-blobs verified
    /// BLAKE3 streaming, store it locally and pin it under `tag`.
    pub async fn get_and_pin(
        &self,
        ticket: &BlobTicket,
        tag: impl AsRef<[u8]>,
    ) -> Result<Vec<u8>, BlobError> {
        if ticket.format() != BlobFormat::Raw {
            return Err(BlobError::NonRawFormat(ticket.format()));
        }
        let conn = self
            .endpoint
            .connect(ticket.addr().clone(), iroh_blobs::ALPN)
            .await
            .map_err(|e| BlobError::Download(format!("connect to provider: {e}")))?;
        let bytes = iroh_blobs::get::request::get_blob(conn.clone(), ticket.hash())
            .bytes()
            .await
            .map_err(|e| {
                conn.close(iroh::endpoint::VarInt::from_u32(1), b"blob download failed");
                BlobError::Download(e.to_string())
            })?;
        conn.close(iroh::endpoint::VarInt::from_u32(0), b"done");

        // Verify BLAKE3 root hash locally before trusting bytes.
        let local_hash = Hash::from(blake3::hash(&bytes));
        if local_hash != ticket.hash() {
            return Err(BlobError::Download(
                "BLAKE3 hash mismatch after download".into(),
            ));
        }

        let hf = self
            .store
            .blobs()
            .add_slice(&bytes)
            .with_named_tag(tag)
            .await
            .map_err(|e| BlobError::Store(e.to_string()))?;
        if hf.hash != ticket.hash() {
            return Err(BlobError::Download(
                "stored hash differs from ticket hash".into(),
            ));
        }
        Ok(bytes.to_vec())
    }

    /// Read pinned bytes from this node's local store (hash verified by BLAKE3).
    pub async fn read_local(&self, hash: Hash) -> Result<Vec<u8>, BlobError> {
        let bytes = self
            .store
            .blobs()
            .get_bytes(hash)
            .await
            .map_err(|e| BlobError::Store(e.to_string()))?;
        Ok(bytes.to_vec())
    }

    /// Whether this node has pinned (tagged) data for `hash`.
    pub async fn has_blob(&self, hash: Hash) -> bool {
        self.store.blobs().has(hash).await.unwrap_or(false)
    }

    pub async fn shutdown(self) -> Result<(), BlobError> {
        if let Some(task) = self.policy_task {
            task.abort();
        }
        self.store
            .shutdown()
            .await
            .map_err(|e| BlobError::Store(e.to_string()))
    }
}
