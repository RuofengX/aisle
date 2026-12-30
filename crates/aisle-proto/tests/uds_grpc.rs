//! 真实 Unix Domain Socket 上的 tonic gRPC 端到端测试（JoinService + AdminService）。
//!
//! 验证 `tonic-prost-build` 生成的客户端/服务端桩能跑标准 HTTP/2 gRPC（含
//! unary 与 server-streaming），符合 docs/prd/sdk.md §3 的“gRPC over UDS”契约。

use std::pin::Pin;

use aisle_proto::admin::v1::admin_service_client::AdminServiceClient;
use aisle_proto::admin::v1::admin_service_server::{AdminService, AdminServiceServer};
use aisle_proto::admin::v1::*;
use aisle_proto::join::v1::join_service_client::JoinServiceClient;
use aisle_proto::join::v1::join_service_server::{JoinService, JoinServiceServer};
use aisle_proto::join::v1::*;
use tokio::net::{UnixListener, UnixStream};
use tokio_stream::wrappers::UnixListenerStream;

struct NodeService;

#[tonic::async_trait]
impl JoinService for NodeService {
    async fn join(
        &self,
        request: tonic::Request<JoinRequest>,
    ) -> Result<tonic::Response<JoinResponse>, tonic::Status> {
        if request.get_ref().member_token_base64.is_empty() {
            return Err(tonic::Status::invalid_argument("missing member token"));
        }
        Ok(tonic::Response::new(JoinResponse {
            endpoint_id_hex: "ab".repeat(32),
            known_members: 2,
        }))
    }

    async fn handshake(
        &self,
        _request: tonic::Request<JoinHandshakeRequest>,
    ) -> Result<tonic::Response<JoinHandshakeResponse>, tonic::Status> {
        Ok(tonic::Response::new(JoinHandshakeResponse {
            network_name: "testnet".into(),
            endpoint_id_hex: "cd".repeat(32),
            max_token_bytes: 65536,
        }))
    }
}

#[tonic::async_trait]
impl AdminService for NodeService {
    async fn get_status(
        &self,
        _: tonic::Request<GetStatusRequest>,
    ) -> Result<tonic::Response<GetStatusResponse>, tonic::Status> {
        Ok(tonic::Response::new(GetStatusResponse {
            endpoint_id_hex: "cd".repeat(32),
            network_name: "testnet".into(),
            http_ingress_addr: String::new(),
            member_count: 3,
            running_instances: 2,
            node_version: "0.1.0".into(),
            relay_urls: vec![],
            node_labels: vec![],
            virtual_ipv6: String::new(),
            virtual_prefix_hex: String::new(),
        }))
    }

    async fn list_members(
        &self,
        _: tonic::Request<ListMembersRequest>,
    ) -> Result<tonic::Response<ListMembersResponse>, tonic::Status> {
        Ok(tonic::Response::new(ListMembersResponse::default()))
    }

    async fn register_member(
        &self,
        _: tonic::Request<RegisterMemberRequest>,
    ) -> Result<tonic::Response<RegisterMemberResponse>, tonic::Status> {
        Ok(tonic::Response::new(RegisterMemberResponse::default()))
    }

    async fn revoke(
        &self,
        _: tonic::Request<RevokeRequest>,
    ) -> Result<tonic::Response<RevokeResponse>, tonic::Status> {
        Ok(tonic::Response::new(RevokeResponse::default()))
    }

    async fn grant_capability(
        &self,
        _: tonic::Request<GrantCapabilityRequest>,
    ) -> Result<tonic::Response<GrantCapabilityResponse>, tonic::Status> {
        Ok(tonic::Response::new(GrantCapabilityResponse::default()))
    }

    async fn revoke_capability(
        &self,
        _: tonic::Request<RevokeCapabilityRequest>,
    ) -> Result<tonic::Response<RevokeCapabilityResponse>, tonic::Status> {
        Ok(tonic::Response::new(RevokeCapabilityResponse::default()))
    }

    async fn submit_release(
        &self,
        _: tonic::Request<SubmitReleaseRequest>,
    ) -> Result<tonic::Response<SubmitReleaseResponse>, tonic::Status> {
        Ok(tonic::Response::new(SubmitReleaseResponse::default()))
    }

    async fn decide_capabilities(
        &self,
        _: tonic::Request<DecideCapabilitiesRequest>,
    ) -> Result<tonic::Response<DecideCapabilitiesResponse>, tonic::Status> {
        Ok(tonic::Response::new(DecideCapabilitiesResponse::default()))
    }

    async fn ping(&self, _: tonic::Request<PingRequest>) -> Result<tonic::Response<PingReply>, tonic::Status> { Ok(tonic::Response::new(PingReply::default())) }
    async fn list_capabilities(&self, _: tonic::Request<ListCapabilitiesRequest>) -> Result<tonic::Response<ListCapabilitiesResponse>, tonic::Status> { Ok(tonic::Response::new(ListCapabilitiesResponse::default())) }
    async fn publish_app(&self, _: tonic::Request<AppPublishRequest>) -> Result<tonic::Response<AppPublishReply>, tonic::Status> { Ok(tonic::Response::new(AppPublishReply::default())) }
    async fn get_apps_status(&self, _: tonic::Request<AppsStatusRequest>) -> Result<tonic::Response<AppsStatusResponse>, tonic::Status> { Ok(tonic::Response::new(AppsStatusResponse::default())) }
    async fn rollback_app(&self, _: tonic::Request<AppRollbackRequest>) -> Result<tonic::Response<AppRollbackReply>, tonic::Status> { Ok(tonic::Response::new(AppRollbackReply::default())) }
    async fn down_app(&self, _: tonic::Request<AppDownRequest>) -> Result<tonic::Response<AppDownReply>, tonic::Status> { Ok(tonic::Response::new(AppDownReply::default())) }
    async fn node_label_get(&self, _: tonic::Request<NodeLabelGetRequest>) -> Result<tonic::Response<NodeLabelReply>, tonic::Status> { Ok(tonic::Response::new(NodeLabelReply::default())) }
    async fn node_label_set(&self, _: tonic::Request<NodeLabelSetRequest>) -> Result<tonic::Response<NodeLabelReply>, tonic::Status> { Ok(tonic::Response::new(NodeLabelReply::default())) }

    type WatchStream = Pin<
        Box<
            dyn tonic::codegen::tokio_stream::Stream<Item = Result<WatchEvent, tonic::Status>>
                + Send,
        >,
    >;

    async fn watch(
        &self,
        _: tonic::Request<WatchRequest>,
    ) -> Result<tonic::Response<Self::WatchStream>, tonic::Status> {
        let items = vec![
            Ok(WatchEvent {
                event: Some(watch_event::Event::RevisionStatus(RevisionStatus {
                    app_id: "demo".into(),
                    revision_name: "rev-1".into(),
                    phase: RevisionPhase::Building as i32,
                    ..Default::default()
                })),
                timestamp_unix_ms: 1,
            }),
            Ok(WatchEvent {
                event: Some(watch_event::Event::RevisionStatus(RevisionStatus {
                    app_id: "demo".into(),
                    revision_name: "rev-1".into(),
                    phase: RevisionPhase::Ready as i32,
                    ..Default::default()
                })),
                timestamp_unix_ms: 2,
            }),
        ];
        Ok(tonic::Response::new(Box::pin(
            tonic::codegen::tokio_stream::iter(items),
        )))
    }
}

#[tokio::test]
async fn grpc_over_unix_socket_end_to_end() {
    let dir = std::env::temp_dir().join(format!("aisle-proto-uds-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("aisled.sock");
    let _ = std::fs::remove_file(&sock);

    let listener = UnixListener::bind(&sock).unwrap();
    let incoming = UnixListenerStream::new(listener);

    let server_task = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(JoinServiceServer::new(NodeService))
            .add_service(AdminServiceServer::new(NodeService))
            .serve_with_incoming(incoming)
            .await
            .unwrap();
    });

    // 客户端通过 UDS 连接器（与 iroh Duplex 连接器同一 tonic 模式）。
    let connect_sock = sock.clone();
    let channel = tonic::transport::Endpoint::from_static("http://[::1]:50051")
        .connect_with_connector(tower::service_fn(move |_uri| {
            let sock = connect_sock.clone();
            async move {
                let stream = UnixStream::connect(sock).await?;
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
            }
        }))
        .await
        .unwrap();

    let mut join_client = JoinServiceClient::new(channel.clone());
    let hs = join_client
        .handshake(JoinHandshakeRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(hs.network_name, "testnet");

    let joined = join_client
        .join(JoinRequest {
            member_token_base64: "QUJD".into(),
            display_name: "n1".into(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(joined.known_members, 2);

    let mut admin_client = AdminServiceClient::new(channel);
    let status = admin_client
        .get_status(GetStatusRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(status.member_count, 3);

    let mut stream = admin_client
        .watch(WatchRequest {
            app_id: "demo".into(),
            include_logs: false,
            include_build_logs: false,
            include_capability_requests: false,
        })
        .await
        .unwrap()
        .into_inner();

    use tonic::codegen::tokio_stream::StreamExt as _;
    let first = stream.next().await.unwrap().unwrap();
    let second = stream.next().await.unwrap().unwrap();
    assert_eq!(first.timestamp_unix_ms, 1);
    match second.event.unwrap() {
        watch_event::Event::RevisionStatus(s) => assert_eq!(s.phase, RevisionPhase::Ready as i32),
        other => panic!("unexpected event: {other:?}"),
    }

    server_task.abort();
    let _ = std::fs::remove_file(&sock);
    let _ = std::fs::remove_dir(&dir);
}
