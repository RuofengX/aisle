use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use aisle_net::{Membership, MemberRecord};
use aisle_node::svc_bridge::{
    IrohClientTransport, IrohServerTransport, StaticPeerResolver, peer_id_from_endpoint, peer_io_stream,
};
use aisle_proto::sys::v1::{
    ExecRequest, ExecResponse, ListDirRequest, ListDirResponse, PeerInfoRequest, PeerInfoResponse,
    ReadFileRequest, ReadFileResponse,
    sys_service_client::SysServiceClient,
    sys_service_server::{SysService, SysServiceServer},
};
use aisle_svc::authz::{
    AuthInterceptorState, BiscuitAuthz, SystemAuthClock, VerifiedCache, build_capability_token,
};
use aisle_svc::lease::{LeaseDirectory, PresenceLease, SystemClock as LeaseSystemClock, sign_lease};
use aisle_svc::server::with_auth_resource;
use aisle_svc::transport::{
    ChannelConfig, ChannelFactory, PeerId, ServerTransport, balanced_channel,
};
use ed25519_dalek::SigningKey;
use iroh::protocol::Router;
use tonic::service::interceptor::InterceptedService;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

struct Backend {
    tag: &'static str,
}

#[tonic::async_trait]
impl SysService for Backend {
    async fn peer_info(&self, _r: Request<PeerInfoRequest>) -> Result<Response<PeerInfoResponse>, Status> {
        Ok(Response::new(PeerInfoResponse {
            node: self.tag.into(),
            online: true,
            arch: std::env::consts::ARCH.into(),
            labels: vec![],
            rtt_micros: 1,
        }))
    }
    async fn read_file(&self, _r: Request<ReadFileRequest>) -> Result<Response<ReadFileResponse>, Status> {
        Ok(Response::new(ReadFileResponse::default()))
    }
    async fn list_dir(&self, _r: Request<ListDirRequest>) -> Result<Response<ListDirResponse>, Status> {
        Ok(Response::new(ListDirResponse::default()))
    }
    async fn exec(&self, _r: Request<ExecRequest>) -> Result<Response<ExecResponse>, Status> {
        Ok(Response::new(ExecResponse::default()))
    }
}

fn bearer_interceptor(token: String) -> impl FnMut(Request<()>) -> Result<Request<()>, Status> + Clone {
    move |mut req: Request<()>| {
        let value = format!("Bearer {token}").parse().unwrap();
        req.metadata_mut().insert("authorization", value);
        Ok(req)
    }
}

fn seed(m: &Membership, ep: &iroh::Endpoint) {
    m.insert_preverified(MemberRecord {
        node: ep.id(),
        token: b"svc-bridge-member".to_vec(),
        groups: vec!["svc".into()],
        expires_at: Some(std::time::SystemTime::now() + Duration::from_secs(3600)),
        revocation_ids: vec![],
    }).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn svc_balanced_grpc_over_iroh_enforces_biscuit_and_switches_directory() {
    tokio::time::timeout(Duration::from_secs(40), async {
        let members_s1 = Arc::new(Membership::new());
        let members_s2 = Arc::new(Membership::new());
        let members_c = Arc::new(Membership::new());
        let make_member_ep = |m: Arc<Membership>| async move {
            iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
                .relay_mode(iroh::RelayMode::Disabled)
                .portmapper_config(iroh::endpoint::PortmapperConfig::Disabled)
                .clear_ip_transports()
                .bind_addr("127.0.0.1:0").unwrap()
                .hooks(aisle_net::MembershipHooks::new(m))
                .bind().await.unwrap()
        };
        let s1 = make_member_ep(members_s1.clone()).await;
        let s2 = make_member_ep(members_s2.clone()).await;
        let c = make_member_ep(members_c.clone()).await;
        let stranger = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
            .relay_mode(iroh::RelayMode::Disabled)
            .portmapper_config(iroh::endpoint::PortmapperConfig::Disabled)
            .clear_ip_transports()
            .bind_addr("127.0.0.1:0").unwrap()
            .bind().await.unwrap();
        for ep in [&s1, &s2, &c] { for m in [&members_s1, &members_s2, &members_c] { seed(m, ep); } }

        let biscuit_root = aisle_authz::RootKey::generate();
        let _ = biscuit_root.as_biscuit_private();
        let clock = Arc::new(SystemAuthClock);
        let verifier = Arc::new(BiscuitAuthz::new(
            biscuit_root.public().as_biscuit_public().clone(),
            Arc::new(tokio::sync::RwLock::new(HashSet::new())),
            clock.clone(),
        ));
        let auth_state = AuthInterceptorState::new(
            verifier,
            VerifiedCache::new(Duration::from_secs(5), clock.clone()),
            clock,
        );

        let resolver = Arc::new(StaticPeerResolver::new());
        let alpn = b"aisle/grpc/1".to_vec();

        let st1 = IrohServerTransport::new();
        let svc1 = with_auth_resource(SysServiceServer::new(Backend { tag: "backend-A" }), auth_state.clone(), "svc:demo");
        let in1 = peer_io_stream(st1.incoming());
        let router1 = Router::builder(s1.clone()).accept(&alpn, st1.protocol(Some(members_s1.clone()))).spawn();
        let t1_srv = tokio::spawn(async move {
            let _ = Server::builder().add_service(svc1).serve_with_incoming(in1).await;
        });

        let st2 = IrohServerTransport::new();
        let svc2 = with_auth_resource(SysServiceServer::new(Backend { tag: "backend-B" }), auth_state.clone(), "svc:demo");
        let in2 = peer_io_stream(st2.incoming());
        let t2_srv = tokio::spawn(async move {
            let _ = Server::builder().add_service(svc2).serve_with_incoming(in2).await;
        });
        let router2 = Router::builder(s2.clone()).accept(&alpn, st2.protocol(Some(members_s2.clone()))).spawn();

        let loopback = |ep: &iroh::Endpoint| {
            let mut a = ep.bound_sockets().into_iter().next().unwrap();
            a.set_ip(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
            iroh::EndpointAddr::new(ep.id()).with_ip_addr(a)
        };
        let p1 = peer_id_from_endpoint(s1.id());
        let p2 = peer_id_from_endpoint(s2.id());
        resolver.insert(p1, loopback(&s1));
        resolver.insert(p2, loopback(&s2));

        let client_peer = peer_id_from_endpoint(c.id());
        let client_transport = Arc::new(
            IrohClientTransport::new(c.clone(), alpn.clone(), resolver.clone() as Arc<dyn aisle_node::svc_bridge::PeerResolver>)
                .with_membership(members_c.clone()),
        );

        // 1) 静态成员间单个加密流上的 ACL 校验（先用 ChannelFactory + 单通道测试简单直接）。
        let factory = ChannelFactory::new(client_transport.clone(), ChannelConfig::new());
        let exp = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()) + 300;
        let token = build_capability_token(biscuit_root.as_biscuit_private(), client_peer, &[], &[("svc:demo", "PeerInfo")], exp).unwrap();

        let ch1 = factory.channel_for(p1);
        let mut authed1 = SysServiceClient::with_interceptor(ch1, bearer_interceptor(token.clone()));
        let info = authed1.peer_info(PeerInfoRequest { node: String::new() }).await.unwrap().into_inner();
        assert_eq!(info.node, "backend-A");

        // 无令牌被拒绝。
        let mut noauth = SysServiceClient::new(factory.channel_for(p1));
        assert!(noauth.peer_info(PeerInfoRequest::default()).await.is_err());

        // 偷来的令牌绑定的是另一个 node，TLS 对端不匹配被拒。
        let stolen = build_capability_token(biscuit_root.as_biscuit_private(), PeerId([0x99; 32]), &[], &[("svc:demo", "PeerInfo")], exp).unwrap();
        let mut bad_peer = SysServiceClient::with_interceptor(factory.channel_for(p1), bearer_interceptor(stolen));
        let status = bad_peer.peer_info(PeerInfoRequest::default()).await.unwrap_err();
        assert!(matches!(status.code(), tonic::Code::PermissionDenied | tonic::Code::Unauthenticated), "got {status:?}");

        // 2) 非成员 stranger 即使在 socket 层尝试连接，也因 EndpointHooks 准入失败无法完成业务流。
        let stranger_client = Arc::new(IrohClientTransport::new(stranger.clone(), alpn.clone(), resolver.clone()));
        let raw_transport: Arc<dyn aisle_svc::transport::ClientTransport> = stranger_client;
        match aisle_svc::transport::ClientTransport::open(&*raw_transport, p1).await {
            Err(_) => {}
            Ok(mut stream) => {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let _ = stream.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await;
                let mut buf = [0u8; 32];
                let read = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut buf)).await;
                match read {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {}
                    Ok(Ok(n)) => panic!("stranger received {n} unexpected business bytes from server"),
                }
            }
        }

        // 3) 真实租约目录 + p2c 均衡通道：两个健康副本都在目录中，摘除 B 后只打到 A。
        let directory = LeaseDirectory::new(Arc::new(LeaseSystemClock), None);
        let now_unix_ms = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        for (inst, ep) in [("inst-a", &s1), ("inst-b", &s2)] {
            let lsk = SigningKey::from_bytes(&ep.secret_key().to_bytes());
            let lease_peer = peer_id_from_endpoint(ep.id());
            let lease = PresenceLease {
                service_name: "demo".into(),
                instance_id: inst.into(),
                endpoint_id: lease_peer.0.to_vec(),
                version: "v1".into(),
                labels: std::collections::HashMap::new(),
                capacity: 10,
                seq: 1,
                nonce: 12345,
                expires_at_unix_ms: now_unix_ms + 60_000,
                serving: true,
            };
            directory.register(&sign_lease(&lsk, lease), true).unwrap();
        }

        // 预热两条底层 HTTP/2 连接，排除 p2c 在冷建连阶段偏向已就绪连接的测试抖动。
        for p in [p1, p2] {
            let mut warm = SysServiceClient::with_interceptor(factory.channel_for(p), bearer_interceptor(token.clone()));
            warm.peer_info(PeerInfoRequest::default()).await.unwrap();
        }
        let balanced = balanced_channel(directory.clone(), "demo", factory.clone());
        let authed_balanced = InterceptedService::new(balanced, bearer_interceptor(token.clone()));
        let mut balanced_client = SysServiceClient::new(authed_balanced);

        let mut seen = HashSet::new();
        for _ in 0..12 {
            let r = balanced_client.peer_info(PeerInfoRequest::default()).await.unwrap().into_inner();
            seen.insert(r.node);
        }
        assert!(seen.contains("backend-A") && seen.contains("backend-B"), "两副本应都被均衡到: {seen:?}");

        directory.remove("demo", "inst-b");
        for _ in 0..6 {
            let r = balanced_client.peer_info(PeerInfoRequest::default()).await.unwrap().into_inner();
            assert_eq!(r.node, "backend-A", "摘除 inst-b 后只能路由到 backend-A");
        }

        drop(router1);
        drop(router2);
        t1_srv.abort();
        t2_srv.abort();
        s1.close().await;
        s2.close().await;
        c.close().await;
        stranger.close().await;
    }).await.unwrap();
}