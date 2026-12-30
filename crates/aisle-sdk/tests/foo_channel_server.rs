//! 端到端验证：标准 `.proto`（tests/fixtures/foo.proto）经 tonic-prost-build 生成的
//! `FooClient` 直接消费 `ctx.svc_channel`；服务端 `ctx.svc_server()` 走流桥、
//! `Connected` peer 上下文、`tonic-health` 与 ACL 拦截器。

mod support;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aisle_sdk::app::RuntimeTransport;
use aisle_sdk::example::test_v1::foo_client::FooClient;
use aisle_sdk::example::test_v1::foo_server::{Foo, FooServer};
use aisle_sdk::example::test_v1::{EchoReply, EchoRequest, WriteReply, WriteRequest};
use aisle_sdk::proto::aisle::runtime::v1::ChannelEndpoint;
use aisle_sdk::server::{VerifiedCaller, bearer_acl_closure};
use aisle_sdk::transport::{
    AdapterDuplex, DuplexStream, PeerConnectInfo, StreamDialer, channel_from_stream,
};
use aisle_sdk::{AppContext, InstanceDeclaration, SvcServerBuilder};
use support::MockRuntime;
use tokio_stream::StreamExt as _;
use tonic::{Request, Response, Status};

#[derive(Debug)]
struct DemoFoo {
    instance_id: String,
}

#[tonic::async_trait]
impl Foo for DemoFoo {
    async fn echo(&self, request: Request<EchoRequest>) -> Result<Response<EchoReply>, Status> {
        let caller = request
            .extensions()
            .get::<VerifiedCaller>()
            .cloned()
            .ok_or_else(|| Status::internal("VerifiedCaller missing in extensions"))?;
        assert!(!caller.token_hash_hex.is_empty());
        Ok(Response::new(EchoReply {
            text: request.into_inner().text,
            instance_id: self.instance_id.clone(),
        }))
    }

    async fn write_once(
        &self,
        _request: Request<WriteRequest>,
    ) -> Result<Response<WriteReply>, Status> {
        Ok(Response::new(WriteReply { stored: true }))
    }
}

fn spawn_foo_server(builder: SvcServerBuilder, peer: &str) -> tokio::io::DuplexStream {
    let (client_end, server_end) = tokio::io::duplex(64 * 1024);
    let peer_info = PeerConnectInfo {
        endpoint_id: peer.to_string(),
        instance_id: Some("peer-instance".to_string()),
    };
    let server_io = AdapterDuplex::new(Box::new(server_end), peer_info);
    let incoming = tokio_stream::once(Ok::<_, std::io::Error>(server_io))
        .chain(futures_util::stream::pending());
    tokio::spawn(async move {
        let _ = builder
            .serve_on_stream(incoming, futures_util::future::pending::<()>())
            .await;
    });
    client_end
}

/// 将地址映射到内存 `DuplexStream` 的拨号器：每次拨号启动一个带 ACL 的 FooServer。
struct MapStreamDialer {
    token: String,
    dialed_addresses: Arc<Mutex<Vec<String>>>,
}

impl StreamDialer for MapStreamDialer {
    fn dial(
        &self,
        address: &str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = aisle_sdk::Result<Box<dyn DuplexStream>>> + Send + '_>,
    > {
        let token = self.token.clone();
        let hits = self.dialed_addresses.clone();
        let address_owned = address.to_string();
        Box::pin(async move {
            hits.lock().unwrap().push(address_owned.clone());
            let acl = bearer_acl_closure(Some(token), Some("peer-node-1".to_string()));
            let builder = SvcServerBuilder::new()
                .with_acl(acl)
                .add_service(FooServer::new(DemoFoo {
                    instance_id: address_owned,
                }));
            let client_end = spawn_foo_server(builder, "peer-node-1");
            Ok(Box::new(client_end) as Box<dyn DuplexStream>)
        })
    }
}

async fn connected_ctx(label: &str) -> (AppContext, MockRuntime) {
    let path = support::temp_socket_path(label);
    let runtime = MockRuntime::new(path.clone());
    runtime.serve().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let ctx = AppContext::connect_with(
        RuntimeTransport::Socket(path),
        "instance-foo",
        InstanceDeclaration::default(),
    )
    .await
    .expect("connect");
    ctx.cancel_auto_renew().await;
    (ctx, runtime)
}

#[tokio::test]
async fn foo_client_over_svc_channel_injects_token_and_balances_replicas() {
    let (mut ctx, runtime) = connected_ctx("foo-svc").await;
    *runtime.service_endpoints.lock().unwrap() = vec![
        ChannelEndpoint {
            instance_id: "r-a".into(),
            endpoint_id: "e-a".into(),
            address: "mem://replica-a".into(),
            version: "1".into(),
            labels: HashMap::new(),
        },
        ChannelEndpoint {
            instance_id: "r-b".into(),
            endpoint_id: "e-b".into(),
            address: "mem://replica-b".into(),
            version: "1".into(),
            labels: HashMap::new(),
        },
    ];
    let token = ctx.capability_token().token;
    let dialed = Arc::new(Mutex::new(Vec::new()));
    ctx.set_dialer(Arc::new(MapStreamDialer {
        token,
        dialed_addresses: dialed.clone(),
    }));

    // 标准 tonic-prost-build 生成的 FooClient 直接消费 SvcChannel（令牌已由通道注入）。
    let channel = ctx.svc_channel("demo-foo").await.expect("svc_channel");
    let mut client = FooClient::new(channel);
    for i in 0..20 {
        let reply = client
            .echo(EchoRequest {
                text: format!("m{i}"),
            })
            .await
            .expect("echo over p2c channel must pass server ACL");
        let inner = reply.into_inner();
        assert_eq!(inner.text, format!("m{i}"));
        assert!(
            inner.instance_id == "mem://replica-a" || inner.instance_id == "mem://replica-b",
            "replies must come from the two discovered replicas, got {}",
            inner.instance_id
        );
    }
    // 两个副本各自建独立流（未见跨副本串流）。
    let dialed_set: std::collections::HashSet<String> =
        dialed.lock().unwrap().iter().cloned().collect();
    assert_eq!(
        dialed_set,
        std::collections::HashSet::from([
            "mem://replica-a".to_string(),
            "mem://replica-b".to_string()
        ]),
        "each replica should be dialed via its own Channel"
    );
}

#[tokio::test]
async fn svc_server_enforces_acl_peer_binding_and_serves_tonic_health() {
    let (ctx, _runtime) = connected_ctx("foo-server").await;
    let _ = ctx.svc_server();

    // 构造服务构建器：正确 token = "secret-token"，绑定 peer = "peer-node-1"。
    let builder = SvcServerBuilder::new()
        .with_acl(bearer_acl_closure(
            Some("secret-token".to_string()),
            Some("peer-node-1".to_string()),
        ))
        .add_service(FooServer::new(DemoFoo {
            instance_id: "srv-1".to_string(),
        }));
    let reporter = builder.health_reporter();
    reporter
        .set_service_status("aisle.test.v1.Foo", tonic_health::ServingStatus::Serving)
        .await;

    // 1) 合法请求：带正确 Bearer token，连接 peer 匹配。
    let good_stream = spawn_foo_server(builder, "peer-node-1");
    let good_ch = channel_from_stream(Box::new(good_stream), Some(Duration::from_secs(5)))
        .await
        .expect("client channel");
    // 不带 metadata 调 Foo：服务端 ACL 拦截返回 UNAUTHENTICATED。
    let mut bare_client = FooClient::new(good_ch.clone());
    let err = bare_client
        .echo(EchoRequest { text: "hi".into() })
        .await
        .expect_err("missing token must be rejected by server ACL");
    assert_eq!(err.code(), tonic::Code::Unauthenticated);

    // 带正确 token 的生成客户端请求通过 ACL 并拿到业务响应。
    let mut authed_client = FooClient::new(good_ch.clone());
    let mut req = Request::new(EchoRequest {
        text: "ping".into(),
    });
    req.metadata_mut().insert(
        "authorization",
        tonic::metadata::MetadataValue::from_static("Bearer secret-token"),
    );
    let reply = authed_client.echo(req).await.expect("authorized echo");
    let inner = reply.into_inner();
    assert_eq!(inner.text, "ping");
    assert_eq!(inner.instance_id, "srv-1");

    // 错误 token → PERMISSION_DENIED。
    let mut bad_req = Request::new(EchoRequest { text: "x".into() });
    bad_req.metadata_mut().insert(
        "authorization",
        tonic::metadata::MetadataValue::from_static("Bearer wrong-token"),
    );
    let err = authed_client
        .echo(bad_req)
        .await
        .expect_err("wrong token denied");
    assert_eq!(err.code(), tonic::Code::PermissionDenied);

    // tonic-health 健康检查（默认无需业务 token）。
    let mut health_client = tonic_health::pb::health_client::HealthClient::new(good_ch);
    let check = health_client
        .check(tonic_health::pb::HealthCheckRequest {
            service: "aisle.test.v1.Foo".to_string(),
        })
        .await
        .expect("health check works without token");
    assert_eq!(
        check.into_inner().status(),
        tonic_health::pb::health_check_response::ServingStatus::Serving
    );

    // 2) peer 绑定：token 正确但底层流对端 EndpointId 不匹配 → PERMISSION_DENIED。
    let evil_stream = spawn_foo_server(
        SvcServerBuilder::new()
            .with_acl(bearer_acl_closure(
                Some("secret-token".to_string()),
                Some("peer-node-1".to_string()),
            ))
            .add_service(FooServer::new(DemoFoo {
                instance_id: "srv-evil".to_string(),
            })),
        "peer-node-EVIL",
    );
    let evil_ch = channel_from_stream(Box::new(evil_stream), Some(Duration::from_secs(5)))
        .await
        .expect("evil client channel");
    let mut evil_client = FooClient::new(evil_ch);
    let mut req = Request::new(EchoRequest {
        text: "spoof".into(),
    });
    req.metadata_mut().insert(
        "authorization",
        tonic::metadata::MetadataValue::from_static("Bearer secret-token"),
    );
    let err = evil_client
        .echo(req)
        .await
        .expect_err("peer != node must be denied");
    assert_eq!(err.code(), tonic::Code::PermissionDenied);
}
