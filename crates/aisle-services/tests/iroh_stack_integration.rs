use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use aisle_cache::engine::CacheEngine;
use aisle_cache::server::{serve_connection, Caller, ConnContext, LocalRouter, ServerState};
use aisle_net::blobs::{BlobNode, MemberBlobPolicy};
use aisle_net::{
    ConnectInfo, Duplex, Membership, MembershipHooks, MemberRecord,
};
use aisle_publish::blob::{BlobStore, blake3_hex, verify_bytes};
use aisle_sdk::Kv;
use async_trait::async_trait;
use iroh::endpoint::{Connection, PortmapperConfig, presets};
use iroh::{Endpoint, EndpointAddr, RelayMode};
use iroh::protocol::Router;
use iroh_blobs::{BlobFormat, Hash};
use iroh_blobs::ticket::BlobTicket;

fn loopback_addr(ep: &Endpoint) -> EndpointAddr {
    let mut addr = ep.bound_sockets().into_iter().next().unwrap();
    addr.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    EndpointAddr::new(ep.id()).with_ip_addr(addr)
}

fn seed_membership(m: &Membership, node: iroh::EndpointId) {
    m.insert_preverified(MemberRecord {
        node,
        token: b"integration-test-member".to_vec(),
        groups: vec!["app".into()],
        expires_at: Some(std::time::SystemTime::now() + Duration::from_secs(3600)),
        revocation_ids: Vec::new(),
    }).unwrap();
}

async fn bind_member_ep(m: Arc<Membership>) -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .portmapper_config(PortmapperConfig::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0").unwrap()
        .hooks(MembershipHooks::new(m))
        .bind().await.unwrap()
}

/// 挂在内嵌缓存上的 iroh 协议处理器（ALPN `b"aisle/redis/1"`）。
/// 调用方 Caller 前缀权限由已认证连接 `conn.remote_id()` 决定，不能由客户端自报。
#[derive(Clone)]
struct RedisIrohProtocol {
    state: Arc<ServerState>,
    billing_client: iroh::EndpointId,
}

impl std::fmt::Debug for RedisIrohProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedisIrohProtocol").finish()
    }
}

impl iroh::protocol::ProtocolHandler for RedisIrohProtocol {
    async fn accept(&self, conn: Connection) -> Result<(), iroh::protocol::AcceptError> {
        let peer = conn.remote_id();
        let caller = if peer == self.billing_client {
            Caller::with_prefixes(hex_id(peer), &["billing:*"])
        } else {
            Caller::with_prefixes(hex_id(peer), &["other:*"])
        };
        while let Ok((send, recv)) = conn.accept_bi().await {
            let stream = Duplex::new(send, recv, ConnectInfo::direct(peer));
            let state = self.state.clone();
            let ctx = ConnContext::external(1, caller.clone());
            tokio::spawn(async move {
                let _ = serve_connection(stream, state, ctx).await;
            });
        }
        Ok(())
    }
}

fn hex_id(id: iroh::EndpointId) -> String {
    id.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

#[tokio::test]
async fn sdk_kv_over_real_iroh_resp_stream_enforces_acl() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let members_server = Arc::new(Membership::new());
        let members_client = Arc::new(Membership::new());
        let ep_server = bind_member_ep(members_server.clone()).await;
        let ep_client = bind_member_ep(members_client.clone()).await;
        seed_membership(&members_server, ep_server.id());
        seed_membership(&members_server, ep_client.id());
        seed_membership(&members_client, ep_server.id());
        seed_membership(&members_client, ep_client.id());

        let state = Arc::new(ServerState::new(
            CacheEngine::with_default_capacity(),
            Arc::new(LocalRouter::new("cache-1")),
        ));
        let handler = RedisIrohProtocol { state, billing_client: ep_client.id() };
        let router = Router::builder(ep_server.clone()).accept(b"aisle/redis/1", handler).spawn();

        let conn = ep_client.connect(loopback_addr(&ep_server), b"aisle/redis/1").await.unwrap();
        let (send, recv) = conn.open_bi().await.unwrap();
        let stream = Duplex::new(send, recv, ConnectInfo::direct(ep_server.id()));
        let kv = Kv::from_stream("billing", stream).await.expect("SDK Kv over iroh stream");

        kv.set_ex("session:1", b"hello-iroh", 60).await.unwrap();
        assert_eq!(kv.get("session:1").await.unwrap().as_deref(), Some("hello-iroh"));
        kv.hset("user:42", "name", b"alice").await.unwrap();
        assert_eq!(kv.hget("user:42", "name").await.unwrap().as_deref(), Some("alice"));

        // 同一物理流构造另一个 namespace，但服务端 caller 只有 billing:* 权限 → 拒绝。
        let (send2, recv2) = conn.open_bi().await.unwrap();
        let other_stream = Duplex::new(send2, recv2, ConnectInfo::direct(ep_server.id()));
        let kv_other = Kv::from_stream("secret", other_stream).await.unwrap();
        let err = kv_other.set("stolen", b"nope").await.unwrap_err();
        let msg = format!("{err} {err:?}");
        assert!(msg.to_lowercase().contains("noperm") || msg.to_lowercase().contains("permission"), "应返回权限拒绝: {err:?}");
        // 越界失败不影响合法命名空间继续使用。
        assert_eq!(kv.get("session:1").await.unwrap().as_deref(), Some("hello-iroh"));

        drop(kv_other);
        drop(kv);
        conn.close(0u32.into(), b"test-done");
        router.shutdown().await.unwrap();
        ep_client.close().await;
        ep_server.close().await;
    }).await.expect("test timed out");
}

/// 把 `aisle-publish` 的 `BlobStore` 接口桥到真实 `aisle-net` `BlobNode`（iroh-blobs）。
struct IrohPublishBlobStore {
    node: Arc<BlobNode>,
    /// 拉取缺失 blob 时使用的上游 provider 地址；存取同机时就是本节点。
    provider_addr: EndpointAddr,
    tickets: std::sync::Mutex<std::collections::HashMap<String, BlobTicket>>,
}

impl IrohPublishBlobStore {
    fn new(node: Arc<BlobNode>, provider_addr: EndpointAddr) -> Self {
        Self { node, provider_addr, tickets: std::sync::Mutex::new(std::collections::HashMap::new()) }
    }
}

#[async_trait]
impl BlobStore for IrohPublishBlobStore {
    async fn put_bytes(&self, bytes: &[u8]) -> aisle_publish::Result<String> {
        let ticket = self.node.put_bytes(bytes, b"publish-src").await
            .map_err(|e| aisle_publish::Error::Blob(e.to_string()))?;
        let hash_hex = blake3_hex(bytes);
        self.tickets.lock().unwrap().insert(hash_hex.clone(), ticket);
        Ok(hash_hex)
    }

    async fn get_bytes(&self, hash: &str) -> aisle_publish::Result<Vec<u8>> {
        let cached_ticket = self.tickets.lock().unwrap().get(hash).cloned();
        let ticket = match cached_ticket {
            Some(t) => t,
            None => {
                let h: Hash = hash.parse().map_err(|_| aisle_publish::Error::Blob(format!("invalid hash {hash}")))?;
                BlobTicket::new(self.provider_addr.clone(), h, BlobFormat::Raw)
            }
        };
        // 若本地没有，get_and_pin 会从 ticket provider 拉；若命中缓存 ticket 也校验哈希。
        let bytes = self.node.get_and_pin(&ticket, format!("fetch-{hash}")).await
            .map_err(|e| aisle_publish::Error::Blob(format!("iroh-blobs fetch failed: {e}")))?;
        verify_bytes(hash, &bytes)?;
        Ok(bytes)
    }

    async fn put_file(&self, path: &Path) -> aisle_publish::Result<String> {
        let bytes = tokio::fs::read(path).await?;
        self.put_bytes(&bytes).await
    }

    async fn get_file(&self, hash: &str, dest: &Path) -> aisle_publish::Result<()> {
        let bytes = self.get_bytes(hash).await?;
        if let Some(parent) = dest.parent() { tokio::fs::create_dir_all(parent).await?; }
        tokio::fs::write(dest, bytes).await?;
        Ok(())
    }
}

#[tokio::test]
async fn publish_blob_store_trait_runs_over_real_iroh_blobs() {
    tokio::time::timeout(Duration::from_secs(40), async {
        let ma = Arc::new(Membership::new());
        let mb = Arc::new(Membership::new());
        let ep_a = bind_member_ep(ma.clone()).await;
        let ep_b = bind_member_ep(mb.clone()).await;
        for m in [&ma, &mb] {
            seed_membership(m, ep_a.id());
            seed_membership(m, ep_b.id());
        }

        let da = tempfile::tempdir().unwrap();
        let db = tempfile::tempdir().unwrap();
        let blobs_a = Arc::new(BlobNode::open(da.path(), ep_a.clone(), Some(ma.clone()), Arc::new(MemberBlobPolicy)).await.unwrap());
        let blobs_b = Arc::new(BlobNode::open(db.path(), ep_b.clone(), Some(mb.clone()), Arc::new(MemberBlobPolicy)).await.unwrap());
        let router_a = Router::builder(ep_a.clone()).accept(BlobNode::alpn(), blobs_a.protocol()).spawn();

        // 发布端通过 BlobStore::put_file 存 bundle 文件；接收端 BlobStore::get_file 跨节点拉取。
        let store_a = IrohPublishBlobStore::new(blobs_a.clone(), loopback_addr(&ep_a));
        let store_b = IrohPublishBlobStore::new(blobs_b.clone(), loopback_addr(&ep_a));

        let src_file = da.path().join("src.bundle");
        let big: Vec<u8> = (0..180_000u32).map(|i| ((i * 37) % 251) as u8).collect();
        tokio::fs::write(&src_file, &big).await.unwrap();
        let hash = store_a.put_file(&src_file).await.unwrap();

        let dst_file = db.path().join("downloaded/src.bundle");
        store_b.get_file(&hash, &dst_file).await.unwrap();
        assert_eq!(tokio::fs::read(&dst_file).await.unwrap(), big);
        assert!(blobs_b.has_blob(Hash::new(&big)).await);

        // 未知哈希查询不会返回未校验内容。
        let bogus = "0".repeat(64);
        assert!(store_b.get_bytes(&bogus).await.is_err());

        router_a.shutdown().await.unwrap();
        ep_a.close().await;
        ep_b.close().await;
    }).await.expect("blob integration timed out");
}