use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use aisle_net::{
    ConnectInfo, Membership, MembershipHooks, MemberRecord, grpc_channel,
};
use aisle_sync::proto::{
    SyncFrame, SyncHello,
    sync_frame::Body,
    sync_service_client::SyncServiceClient,
};
use aisle_sync::{
    GrpcSyncService, LoroStore, MembershipPeerPolicy, RevocationGSet,
    SYNC_ALPN, SyncEngine, SyncProtocol, sync_with_server,
};
use iroh::{Endpoint, EndpointAddr, RelayMode, protocol::Router};
use iroh::endpoint::presets;
use iroh::endpoint::PortmapperConfig;
use tokio::sync::mpsc;
use tokio_stream::wrappers::UnboundedReceiverStream;

fn member_record(node: iroh::EndpointId) -> MemberRecord {
    MemberRecord {
        node,
        token: b"test-member-record".to_vec(),
        groups: vec!["dev".into()],
        expires_at: Some(SystemTime::now() + Duration::from_secs(3600)),
        revocation_ids: Vec::new(),
    }
}

fn loopback_addr(ep: &Endpoint) -> EndpointAddr {
    let mut addr = ep.bound_sockets().into_iter().next().unwrap();
    addr.set_ip(IpAddr::V4(Ipv4Addr::LOCALHOST));
    EndpointAddr::new(ep.id()).with_ip_addr(addr)
}

async fn bind_endpoint(membership: Option<Arc<Membership>>) -> Endpoint {
    let mut builder = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .portmapper_config(PortmapperConfig::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")
        .unwrap();
    if let Some(m) = membership {
        builder = builder.hooks(MembershipHooks::new(m));
    }
    builder.bind().await.unwrap()
}

struct Node {
    engine: Arc<SyncEngine>,
    store: Arc<LoroStore>,
    rev: Arc<RevocationGSet>,
}

fn make_node(dir: &std::path::Path) -> Node {
    let store = Arc::new(LoroStore::open(dir.join("loro"), "directory").unwrap());
    let rev = Arc::new(RevocationGSet::open(dir.join("rev")).unwrap());
    let engine = Arc::new(SyncEngine::new(store.clone(), rev.clone()));
    Node { engine, store, rev }
}

#[tokio::test]
async fn loro_store_persists_peer_id_snapshot_and_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let peer_id = {
        let store = LoroStore::open(dir.path(), "directory").unwrap();
        assert_ne!(store.peer_id(), 0);
        store.put("node-a", b"token-bytes-a").unwrap();
        store.put("config:region", b"east").unwrap();
        assert_eq!(store.keys().unwrap(), vec!["config:region", "node-a"]);
        store.peer_id()
    };
    {
        let reopened = LoroStore::open(dir.path(), "directory").unwrap();
        assert_eq!(reopened.peer_id(), peer_id, "重启后 PeerID 不变");
        assert_eq!(reopened.get("node-a").unwrap(), Some(b"token-bytes-a".to_vec()));
        assert_eq!(reopened.get("missing").unwrap(), None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join("state.loro")).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let pmode = std::fs::metadata(dir.path().join("peer.id")).unwrap().permissions().mode() & 0o777;
        assert_eq!(pmode, 0o600);
    }

    // 损坏的 peer.id 拒绝复用随机 PeerID（防止同一文档分叉出重复 OpID）。
    std::fs::write(dir.path().join("peer.id"), b"bad").unwrap();
    assert!(LoroStore::open(dir.path(), "directory").is_err());
}

#[test]
fn three_offline_replicas_converge_with_version_vectors_and_idempotent_replay() {
    let d1 = tempfile::tempdir().unwrap();
    let d2 = tempfile::tempdir().unwrap();
    let d3 = tempfile::tempdir().unwrap();
    let a = LoroStore::open(d1.path(), "directory").unwrap();
    let b = LoroStore::open(d2.path(), "directory").unwrap();
    let c = LoroStore::open(d3.path(), "directory").unwrap();
    assert_ne!(a.peer_id(), b.peer_id());
    assert_ne!(b.peer_id(), c.peer_id());

    // 三方互不相连时各自写入。
    a.put("a", b"1").unwrap();
    b.put("b", b"2").unwrap();
    c.put("c", b"3").unwrap();

    // a -> b，b 再汇合后 -> c，c 的新增再回流 a；全部走 Loro VersionVector。
    let a_vv_for_b = a.version_vector_bytes().unwrap();
    let b_vv_before = b.version_vector_bytes().unwrap();
    b.import_updates(&a.export_updates(&b_vv_before).unwrap()).unwrap();
    b.put("b-after-a", b"2b").unwrap();
    let b_export_to_c = b.export_updates(&c.version_vector_bytes().unwrap()).unwrap();
    c.import_updates(&b_export_to_c).unwrap();
    c.put("c-after-b", b"3c").unwrap();

    let c_updates_for_a = c.export_updates(&a_vv_for_b).unwrap();
    a.import_updates(&c_updates_for_a).unwrap();
    a.put("a-final", b"1f").unwrap();

    // 两两补齐直到全部包含 a-final 与 b-after-a 与 c-after-b。
    for _ in 0..3 {
        b.import_updates(&a.export_updates(&b.version_vector_bytes().unwrap()).unwrap()).unwrap();
        c.import_updates(&b.export_updates(&c.version_vector_bytes().unwrap()).unwrap()).unwrap();
        a.import_updates(&c.export_updates(&a.version_vector_bytes().unwrap()).unwrap()).unwrap();
    }

    for store in [&a, &b, &c] {
        assert_eq!(store.get("a").unwrap(), Some(b"1".to_vec()));
        assert_eq!(store.get("b").unwrap(), Some(b"2".to_vec()));
        assert_eq!(store.get("c").unwrap(), Some(b"3".to_vec()));
        assert_eq!(store.get("b-after-a").unwrap(), Some(b"2b".to_vec()));
        assert_eq!(store.get("c-after-b").unwrap(), Some(b"3c".to_vec()));
        assert_eq!(store.get("a-final").unwrap(), Some(b"1f".to_vec()));
    }

    // 重放相同 update 幂等，不报错也不产生新键。
    let dfresh = tempfile::tempdir().unwrap();
    let d = LoroStore::open(dfresh.path(), "directory").unwrap();
    let all_from_a = a.export_updates(&[]).unwrap();
    d.import_updates(&all_from_a).unwrap();
    d.import_updates(&all_from_a).unwrap(); // 重复导入幂等
    assert_eq!(d.keys().unwrap(), a.keys().unwrap());
    for key in a.keys().unwrap() {
        assert_eq!(d.get(&key).unwrap(), a.get(&key).unwrap());
    }
}

#[tokio::test]
async fn offline_changes_and_revocations_sync_over_real_iroh_alpn() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let tmp_a = tempfile::tempdir().unwrap();
        let tmp_b = tempfile::tempdir().unwrap();
        let node_a = make_node(tmp_a.path());
        let node_b = make_node(tmp_b.path());

        // 断网期间各自写目录状态与吊销标识。
        node_a.store.put("member:A", b"alice").unwrap();
        node_a.store.put("shared:A", b"from-a").unwrap();
        node_b.store.put("member:B", b"bob").unwrap();
        node_b.store.put("shared:B", b"from-b").unwrap();
        node_a.rev.insert(b"rev-authority-A").unwrap();
        node_b.rev.insert(b"rev-authority-B").unwrap();

        let members_a = Arc::new(Membership::new());
        let members_b = Arc::new(Membership::new());
        let ep_a = bind_endpoint(Some(members_a.clone())).await;
        let ep_b = bind_endpoint(Some(members_b.clone())).await;
        members_a.insert_preverified(member_record(ep_a.id())).unwrap();
        members_a.insert_preverified(member_record(ep_b.id())).unwrap();
        members_b.insert_preverified(member_record(ep_a.id())).unwrap();
        members_b.insert_preverified(member_record(ep_b.id())).unwrap();

        let policy_a = Arc::new(MembershipPeerPolicy::new(members_a.clone()));
        let server_svc = GrpcSyncService::new(node_a.engine.clone(), policy_a);
        let router_a = Router::builder(ep_a.clone())
            .accept(SYNC_ALPN, SyncProtocol::new(server_svc))
            .spawn();

        let conn = ep_b.connect(loopback_addr(&ep_a), SYNC_ALPN).await.unwrap();
        let stats = sync_with_server(&node_b.engine, grpc_channel(conn)).await.unwrap();
        assert!(stats.applied_remote_bytes > 0, "应拉到服务端增量");
        assert!(stats.sent_local_bytes > 0, "应推送本地离线增量");

        // sync_with_server 等到服务端确认后才返回，因此这里不做任何 sleep 直接断言双端一致。
        assert_eq!(node_a.store.get("member:B").unwrap(), Some(b"bob".to_vec()));
        assert_eq!(node_b.store.get("member:A").unwrap(), Some(b"alice".to_vec()));
        assert_eq!(node_a.store.get("shared:A").unwrap(), Some(b"from-a".to_vec()));
        assert_eq!(node_a.store.get("shared:B").unwrap(), Some(b"from-b".to_vec()));
        assert_eq!(node_b.store.get("shared:A").unwrap(), Some(b"from-a".to_vec()));
        assert_eq!(node_b.store.get("shared:B").unwrap(), Some(b"from-b".to_vec()));

        for node in [&node_a, &node_b] {
            assert_eq!(node.rev.len(), 2);
            assert!(node.rev.contains(b"rev-authority-A"));
            assert!(node.rev.contains(b"rev-authority-B"));
            assert!(node.rev.to_authz_set().contains(b"rev-authority-A"));
        }

        router_a.shutdown().await.unwrap();
        ep_a.close().await;
        ep_b.close().await;
    }).await.unwrap();
}

#[tokio::test]
async fn persistent_stream_pushes_live_updates_both_ways_and_acks() {
    tokio::time::timeout(Duration::from_secs(30), async {
        let tmp_a = tempfile::tempdir().unwrap();
        let tmp_b = tempfile::tempdir().unwrap();
        let node_a = make_node(tmp_a.path());
        let node_b = make_node(tmp_b.path());

        // 不开 EndpointHooks（只测试 SyncService 的应用层成员复查）；membership 白名单包含客户端。
        let members_a = Arc::new(Membership::new());
        let ep_a = bind_endpoint(None).await;
        let ep_b = bind_endpoint(None).await;
        members_a.insert_preverified(member_record(ep_b.id())).unwrap();

        let server_svc = GrpcSyncService::new(node_a.engine.clone(), Arc::new(MembershipPeerPolicy::new(members_a)));
        let router_a = Router::builder(ep_a.clone()).accept(SYNC_ALPN, SyncProtocol::new(server_svc)).spawn();

        let conn = ep_b.connect(loopback_addr(&ep_a), SYNC_ALPN).await.unwrap();
        let mut client = SyncServiceClient::new(grpc_channel(conn));
        let (req_tx, req_rx) = mpsc::unbounded_channel::<SyncFrame>();
        req_tx.send(node_b.engine.hello_frame().unwrap()).unwrap();
        let mut resp = client.exchange(UnboundedReceiverStream::new(req_rx)).await.unwrap().into_inner();

        // 首帧初始对账。
        let init = resp.message().await.unwrap().unwrap();
        let Body::Delta(init_delta) = init.body.unwrap() else { panic!("expected initial delta") };
        node_b.engine.apply_delta(&init_delta).unwrap();

        // 发一轮带 delta_id 的本地增量并等服务端落盘确认。
        let catchup = node_b.engine.catchup_frame(&init_delta.peer_version_vector).unwrap();
        let ack_id = catchup.delta_id;
        req_tx.send(SyncFrame { body: Some(Body::Delta(catchup)) }).unwrap();
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(10), resp.message()).await.unwrap().unwrap().unwrap();
            let Body::Delta(d) = frame.body.unwrap() else { panic!("expected delta") };
            node_b.engine.apply_delta(&d).unwrap();
            if d.ack_for == ack_id { break; }
        }

        // 服务端本地写立刻经在线流推到客户端（不需要重新握手）。
        node_a.store.put("live-a", b"pushed").unwrap();
        let pushed = tokio::time::timeout(Duration::from_secs(10), resp.message()).await.unwrap().unwrap().unwrap();
        let Body::Delta(pushed_d) = pushed.body.unwrap() else { panic!("expected live delta") };
        assert!(!pushed_d.loro_update.is_empty());
        node_b.engine.apply_delta(&pushed_d).unwrap();
        assert_eq!(node_b.store.get("live-a").unwrap(), Some(b"pushed".to_vec()));

        // 客户端本地 update 沿同一流反向发回服务端并收到 ack。
        let mut client_local_rx = node_b.store.subscribe_local();
        node_b.store.put("live-b", b"from-client").unwrap();
        let local_update = client_local_rx.recv().await.unwrap();
        req_tx.send(SyncFrame {
            body: Some(Body::Delta(aisle_sync::proto::SyncDelta {
                loro_update: local_update, revoked_ids: Vec::new(), peer_version_vector: Vec::new(), delta_id: 777, ack_for: 0,
            })),
        }).unwrap();
        loop {
            let frame = tokio::time::timeout(Duration::from_secs(10), resp.message()).await.unwrap().unwrap().unwrap();
            let Body::Delta(d) = frame.body.unwrap() else { panic!("expected delta") };
            if d.ack_for == 777 {
                assert_eq!(node_a.store.get("live-b").unwrap(), Some(b"from-client".to_vec()));
                break;
            }
            if !d.loro_update.is_empty() || !d.revoked_ids.is_empty() {
                node_b.engine.apply_delta(&d).unwrap();
            }
        }

        drop(req_tx);
        router_a.shutdown().await.unwrap();
        ep_a.close().await;
        ep_b.close().await;
    }).await.unwrap();
}

#[tokio::test]
async fn non_member_sync_rpc_rejected_and_bad_version_vector_is_invalid_argument() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let tmp = tempfile::tempdir().unwrap();
        let node_a = make_node(tmp.path());
        let ep_a = bind_endpoint(None).await;
        let ep_stranger = bind_endpoint(None).await;
        let members_a = Arc::new(Membership::new()); // 空成员表，陌生人不在其中
        let server_svc = GrpcSyncService::new(node_a.engine.clone(), Arc::new(MembershipPeerPolicy::new(members_a)));
        let router_a = Router::builder(ep_a.clone()).accept(SYNC_ALPN, SyncProtocol::new(server_svc)).spawn();

        // 没有 EndpointHooks 时底层 QUIC 能连，但 SyncService 自身拒绝非成员。
        let conn = ep_stranger.connect(loopback_addr(&ep_a), SYNC_ALPN).await.unwrap();
        let mut client = SyncServiceClient::new(grpc_channel(conn));
        let (tx, rx) = mpsc::unbounded_channel();
        tx.send(SyncFrame {
            body: Some(Body::Hello(SyncHello { version_vector: vec![1, 2, 3], revoked_ids: vec![] })),
        }).unwrap();
        let err = client.exchange(UnboundedReceiverStream::new(rx)).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        drop(tx);

        // 授权成员发非法 VersionVector → InvalidArgument，不 panic。
        let members_ok = Arc::new(Membership::new());
        members_ok.insert_preverified(member_record(ep_stranger.id())).unwrap();
        let tmp2 = tempfile::tempdir().unwrap();
        let node2 = make_node(tmp2.path());
        let svc2 = GrpcSyncService::new(node2.engine.clone(), Arc::new(MembershipPeerPolicy::new(members_ok)));
        let ep2 = bind_endpoint(None).await;
        let router2 = Router::builder(ep2.clone()).accept(SYNC_ALPN, SyncProtocol::new(svc2)).spawn();
        let conn2 = ep_stranger.connect(loopback_addr(&ep2), SYNC_ALPN).await.unwrap();
        let mut client2 = SyncServiceClient::new(grpc_channel(conn2));
        let (tx2, rx2) = mpsc::unbounded_channel();
        tx2.send(SyncFrame {
            body: Some(Body::Hello(SyncHello { version_vector: b"definitely-not-loro-vv".to_vec(), revoked_ids: vec![] })),
        }).unwrap();
        let res2 = client2.exchange(UnboundedReceiverStream::new(rx2)).await;
        let status = match res2 {
            Err(e) => e,
            Ok(r) => r.into_inner().message().await.expect_err("expected status error"),
        };
        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        drop(tx2);

        router_a.shutdown().await.unwrap();
        router2.shutdown().await.unwrap();
        ep_a.close().await;
        ep2.close().await;
        ep_stranger.close().await;
    }).await.unwrap();
}

// 仅为类型引用保留：确保 gRPC ConnectInfo 来自 aisle-net 的真实桥接类型。
#[allow(dead_code)]
fn _assert_connect_info(_: &ConnectInfo) {}