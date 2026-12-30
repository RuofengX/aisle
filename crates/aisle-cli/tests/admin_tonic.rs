//! 真实 UDS + tonic `AdminServiceServer` 集成测试：验证编解码、Bearer metadata、错误脱敏与 Watch 流。

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aisle_cli::admin::tonic::TonicAdminClient;
use aisle_cli::admin::{AdminClient, GrantCapabilityInput, PublishAppInput, RevokeMemberInput, WatchFilter};
use aisle_cli::error::AdminError;
use aisle_cli::proto::v1 as pb;
use pb::admin_service_server::{AdminService, AdminServiceServer};
use tokio::net::UnixListener;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Code, Request, Response, Status};

const SECRET_TOKEN: &str = "test-only-super-secret-bearer-9f8e7d6c5b4a";

#[derive(Default)]
struct Recorded {
    calls: Vec<String>,
    auths: Vec<String>,
}

struct MockAdmin {
    rec: Arc<Mutex<Recorded>>,
}

fn auth<T>(req: &Request<T>) -> String {
    req.metadata()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

impl MockAdmin {
    fn note<T>(&self, label: impl Into<String>, req: &Request<T>) {
        let mut rec = self.rec.lock().unwrap();
        rec.calls.push(label.into());
        rec.auths.push(auth(req));
    }
}

#[tonic::async_trait]
impl AdminService for MockAdmin {
    type WatchStream = Pin<
        Box<dyn tonic::codegen::tokio_stream::Stream<Item = Result<pb::WatchEvent, Status>> + Send>,
    >;

    async fn get_status(
        &self,
        req: Request<pb::GetStatusRequest>,
    ) -> Result<Response<pb::GetStatusResponse>, Status> {
        self.note("get_status", &req);
        Ok(Response::new(pb::GetStatusResponse {
            endpoint_id_hex: "ab".repeat(32),
            network_name: "home-lan".into(),
            http_ingress_addr: String::new(),
            member_count: 3,
            running_instances: 4,
            node_version: "0.1.0-test".into(),
            relay_urls: vec!["https://relay.example.internal".into()],
            node_labels: vec!["zone=lab".into()],
            virtual_ipv6: String::new(),
            virtual_prefix_hex: String::new(),
        }))
    }

    async fn list_members(
        &self,
        req: Request<pb::ListMembersRequest>,
    ) -> Result<Response<pb::ListMembersResponse>, Status> {
        self.note("list_members", &req);
        Ok(Response::new(pb::ListMembersResponse {
            members: vec![pb::MemberInfo {
                endpoint_id_hex: "cd".repeat(32),
                display_name: "node-b".into(),
                groups: vec!["workers".into()],
                expires_at_unix: 1_900_000_000,
                revoked: false,
            }],
        }))
    }

    async fn register_member(
        &self,
        req: Request<pb::RegisterMemberRequest>,
    ) -> Result<Response<pb::RegisterMemberResponse>, Status> {
        let inner = req.get_ref().clone();
        assert!(inner.member_token_base64.starts_with("Q"));
        self.note(format!("register_member:{}", inner.member_token_base64), &req);
        Ok(Response::new(pb::RegisterMemberResponse {
            endpoint_id_hex: "11".repeat(32),
        }))
    }

    async fn revoke(
        &self,
        req: Request<pb::RevokeRequest>,
    ) -> Result<Response<pb::RevokeResponse>, Status> {
        let inner = req.get_ref().clone();
        self.note(
            format!(
                "revoke:ep={}:rid={}:proof={}",
                inner.endpoint_id_hex,
                hex::encode(&inner.revocation_identifier),
                inner.governance_proof_base64
            ),
            &req,
        );
        Ok(Response::new(pb::RevokeResponse {}))
    }

    async fn grant_capability(
        &self,
        req: Request<pb::GrantCapabilityRequest>,
    ) -> Result<Response<pb::GrantCapabilityResponse>, Status> {
        let cap = req.get_ref().capability.clone().expect("capability payload");
        assert_eq!(cap.instance_id, "inst-42");
        assert_eq!(cap.requested.len(), 2);
        assert_eq!(cap.ttl_seconds, 600);
        self.note(
            format!("grant_capability:{}", cap.instance_id),
            &req,
        );
        Ok(Response::new(pb::GrantCapabilityResponse {
            capability_token_base64: SECRET_TOKEN.into(),
            expires_at_unix: 1_900_000_600,
        }))
    }

    async fn revoke_capability(
        &self,
        req: Request<pb::RevokeCapabilityRequest>,
    ) -> Result<Response<pb::RevokeCapabilityResponse>, Status> {
        let rid = hex::encode(&req.get_ref().revocation_identifier);
        self.note(format!("revoke_capability:{rid}"), &req);
        Ok(Response::new(pb::RevokeCapabilityResponse {}))
    }

    async fn submit_release(
        &self,
        _: Request<pb::SubmitReleaseRequest>,
    ) -> Result<Response<pb::SubmitReleaseResponse>, Status> {
        Ok(Response::new(pb::SubmitReleaseResponse::default()))
    }

    async fn decide_capabilities(
        &self,
        req: Request<pb::DecideCapabilitiesRequest>,
    ) -> Result<Response<pb::DecideCapabilitiesResponse>, Status> {
        let r = req.get_ref();
        self.note(format!("decide:{}:{}", r.app_id, r.approve), &req);
        Ok(Response::new(pb::DecideCapabilitiesResponse {}))
    }

    async fn ping(
        &self,
        req: Request<pb::PingRequest>,
    ) -> Result<Response<pb::PingReply>, Status> {
        self.note(format!("ping:{}", req.get_ref().target), &req);
        match req.get_ref().target.as_str() {
            "deny" => Err(Status::permission_denied(format!(
                "缺少权限；请求携带 token={SECRET_TOKEN}"
            ))),
            "notfound" => Err(Status::not_found("目标应用 ghost-app 不存在")),
            "unavail" => Err(Status::unavailable("本机 aisled 正在重启")),
            "invalid" => Err(Status::invalid_argument("标签键不能为空")),
            "deadline" => Err(Status::deadline_exceeded("Raft 提交超时")),
            "slow" => {
                tokio::time::sleep(Duration::from_secs(2)).await;
                Ok(Response::new(pb::PingReply::default()))
            }
            other => Ok(Response::new(pb::PingReply {
                endpoint_id: "ab".repeat(32),
                rtt_ms: vec![1.5, 2.5],
                errors: vec![if other.is_empty() { "ignored".into() } else { String::new() }]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .collect(),
            })),
        }
    }

    async fn list_capabilities(
        &self,
        req: Request<pb::ListCapabilitiesRequest>,
    ) -> Result<Response<pb::ListCapabilitiesResponse>, Status> {
        let inst = req.get_ref().instance_id.clone();
        self.note(format!("list_capabilities:{inst}"), &req);
        Ok(Response::new(pb::ListCapabilitiesResponse {
            tokens: vec![pb::CapabilityTokenSummary {
                revocation_id_hex: "a1b2".into(),
                instance_id: inst,
                rights: vec!["cache:read".into()],
                expires_at_unix_ms: 1_900_000_000_000,
                revoked: false,
                sealed: true,
            }],
        }))
    }

    async fn publish_app(
        &self,
        req: Request<pb::AppPublishRequest>,
    ) -> Result<Response<pb::AppPublishReply>, Status> {
        let inner = req.get_ref().clone();
        self.note(
            format!("publish_app:{}:{}", inner.compose_path, inner.no_wait),
            &req,
        );
        assert!(!inner.expected_descriptor.is_empty());
        assert!(inner.minisig_signature.contains("untrusted comment") || !inner.minisig_signature.is_empty());
        Ok(Response::new(pb::AppPublishReply {
            app_id: "web".into(),
            version: "0.1.0".into(),
            commit_oid: "c".repeat(40),
            revision_names: vec!["rev-9".into()],
            wait_required: true,
        }))
    }

    async fn get_apps_status(
        &self,
        req: Request<pb::AppsStatusRequest>,
    ) -> Result<Response<pb::AppsStatusResponse>, Status> {
        self.note(format!("get_apps_status:{}", req.get_ref().app), &req);
        Ok(Response::new(pb::AppsStatusResponse {
            apps: vec![pb::AppStatusEntry {
                app_id: "web".into(),
                version: "0.1.0".into(),
                revisions: vec![pb::AppRevisionStatus {
                    revision_name: "rev-8".into(),
                    service: "api".into(),
                    node_endpoint_id: "ab".into(),
                    status: "Ready".into(),
                    source_blob_hash: "ff".into(),
                    build_progress_percent: 100,
                    replicas_assigned: 3,
                    health: "healthy".into(),
                    restarts: 0,
                    cpu_millis: 1,
                    memory_bytes: 1024,
                    failure_reason: String::new(),
                }],
                traffic_percent: BTreeMap::from([("rev-8".to_string(), 100)]).into_iter().collect(),
            }],
        }))
    }

    async fn rollback_app(
        &self,
        req: Request<pb::AppRollbackRequest>,
    ) -> Result<Response<pb::AppRollbackReply>, Status> {
        let r = req.get_ref().clone();
        self.note(format!("rollback:{}:{}", r.app, r.revision_name), &req);
        Ok(Response::new(pb::AppRollbackReply {
            app: r.app,
            active_revision: r.revision_name.clone(),
            traffic_percent: [(r.revision_name, 100)].into_iter().collect(),
        }))
    }

    async fn down_app(
        &self,
        req: Request<pb::AppDownRequest>,
    ) -> Result<Response<pb::AppDownReply>, Status> {
        let r = req.get_ref();
        self.note(format!("down:{}:{}", r.app, r.purge_data), &req);
        Ok(Response::new(pb::AppDownReply {
            stopped_apps: vec![r.app.clone()],
            stopped_instances: 3,
        }))
    }

    async fn node_label_get(
        &self,
        req: Request<pb::NodeLabelGetRequest>,
    ) -> Result<Response<pb::NodeLabelReply>, Status> {
        self.note(format!("label_get:{}", req.get_ref().key), &req);
        Ok(Response::new(pb::NodeLabelReply {
            labels: [("gpu".into(), "true".into())].into_iter().collect(),
        }))
    }

    async fn node_label_set(
        &self,
        req: Request<pb::NodeLabelSetRequest>,
    ) -> Result<Response<pb::NodeLabelReply>, Status> {
        let labels = req.get_ref().labels.clone();
        self.note(format!("label_set:{}", labels.get("zone").cloned().unwrap_or_default()), &req);
        Ok(Response::new(pb::NodeLabelReply { labels }))
    }

    async fn watch(
        &self,
        req: Request<pb::WatchRequest>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        let app = req.get_ref().app_id.clone();
        self.note(format!("watch:{app}"), &req);
        let items: Vec<Result<pb::WatchEvent, Status>> = vec![
            Ok(pb::WatchEvent {
                event: Some(pb::watch_event::Event::RevisionStatus(pb::RevisionStatus {
                    app_id: app.clone(),
                    service: "api".into(),
                    revision_name: "rev-1".into(),
                    endpoint_id_hex: "ab".into(),
                    phase: pb::RevisionPhase::Building as i32,
                    progress_percent: 40,
                    source_hash_hex: String::new(),
                    desired_replicas: 2,
                    ready_replicas: 0,
                    healthy: true,
                    restart_count: 0,
                    cpu_millis: 0,
                    memory_bytes: 0,
                    failure_reason: String::new(),
                })),
                timestamp_unix_ms: 1,
            }),
            Ok(pb::WatchEvent {
                event: Some(pb::watch_event::Event::Log(pb::LogLine {
                    app_id: app.clone(),
                    service: "api".into(),
                    revision_name: "rev-1".into(),
                    endpoint_id_hex: "ab".into(),
                    build_log: true,
                    line: "compiling demo v0.1.0".into(),
                })),
                timestamp_unix_ms: 2,
            }),
            Ok(pb::WatchEvent {
                event: Some(pb::watch_event::Event::RevisionStatus(pb::RevisionStatus {
                    app_id: app,
                    service: "api".into(),
                    revision_name: "rev-1".into(),
                    endpoint_id_hex: "ab".into(),
                    phase: pb::RevisionPhase::Ready as i32,
                    progress_percent: 100,
                    source_hash_hex: String::new(),
                    desired_replicas: 2,
                    ready_replicas: 2,
                    healthy: true,
                    restart_count: 0,
                    cpu_millis: 0,
                    memory_bytes: 0,
                    failure_reason: String::new(),
                })),
                timestamp_unix_ms: 3,
            }),
        ];
        Ok(Response::new(Box::pin(tokio_stream::iter(items))))
    }
}

struct RunningServer {
    socket: PathBuf,
    recorded: Arc<Mutex<Recorded>>,
    handle: JoinHandle<()>,
    _dir: tempfile::TempDir,
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn spawn_mock_server() -> RunningServer {
    let dir = tempfile::tempdir().unwrap();
    let dir_path = dir.path().join("sock-dir");
    std::fs::create_dir(&dir_path).unwrap();
    std::fs::set_permissions(&dir_path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = dir_path.join("aisled.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();

    let recorded = Arc::new(Mutex::new(Recorded::default()));
    let svc = MockAdmin { rec: recorded.clone() };
    let incoming = UnixListenerStream::new(listener);
    let handle = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(AdminServiceServer::new(svc))
            .serve_with_incoming(incoming)
            .await
            .expect("mock tonic server");
    });

    RunningServer { socket, recorded, handle, _dir: dir }
}

#[tokio::test]
async fn tonic_client_calls_all_methods_with_bearer_metadata() {
    let srv = spawn_mock_server().await;
    let client = TonicAdminClient::new(&srv.socket)
        .with_bearer_token(SECRET_TOKEN)
        .with_governance_proof("gov-proof-123");

    let status = client.status().await.unwrap();
    assert_eq!(status.network_name, "home-lan");
    assert_eq!(status.member_count, 3);

    let ping = client.ping("node-b", 2, Duration::from_secs(1)).await.unwrap();
    assert_eq!(ping.rtt_ms, vec![1.5, 2.5]);

    let members = client.list_members().await.unwrap();
    assert_eq!(members[0].display_name, "node-b");

    // 64 位 hex 节点名映射到 endpoint_id_hex。
    client
        .revoke_member(RevokeMemberInput {
            node: "ab".repeat(32),
            reason: Some("compromised".into()),
            revocation_identifier: None,
            governance_proof_base64: None,
        })
        .await
        .unwrap();
    // 普通 hex 吊销标识映射到 revocation_identifier 原始字节。
    client
        .revoke_member(RevokeMemberInput {
            node: "0102ff".into(),
            reason: None,
            revocation_identifier: None,
            governance_proof_base64: Some("per-call-proof-xyz".into()),
        })
        .await
        .unwrap();

    let ep = client.register_member("QUJD-token-b64", None).await.unwrap();
    assert_eq!(ep, "11".repeat(32));

    let granted = client
        .grant_capability(GrantCapabilityInput {
            instance_id: "inst-42".into(),
            rights: vec!["cache:read".into(), "kv:write".into()],
            ttl_seconds: 600,
            governance_proof_base64: None,
        })
        .await
        .unwrap();
    assert_eq!(granted.expires_at_unix, 1_900_000_600);

    let caps = client.list_capabilities(Some("inst-42")).await.unwrap();
    assert_eq!(caps[0].rights, vec!["cache:read"]);
    assert!(caps[0].sealed);

    client.revoke_capability(&[0xab, 0xcd], true, None).await.unwrap();

    let receipt = client
        .publish_app(PublishAppInput {
            compose_path: PathBuf::from("/tmp/compose.yaml"),
            app_filter: None,
            no_wait: false,
            expected_descriptor: b"{\"format_version\":1}".to_vec(),
            minisig_signature: "signature-box".into(),
            compose_json: b"{\"services\":{}}".to_vec(),
            source_bundle_path: None,
            bundle_ticket: None,
        })
        .await
        .unwrap();
    assert_eq!(receipt.revision_names, vec!["rev-9"]);

    let apps = client.get_apps_status(Some("web")).await.unwrap();
    assert_eq!(apps[0].traffic_percent.get("rev-8"), Some(&100));
    let rb = client.rollback_app("web", "rev-8").await.unwrap();
    assert_eq!(rb.active_revision, "rev-8");
    let down = client
        .down_app(None, Some("web"), true)
        .await
        .unwrap();
    assert_eq!(down.stopped_instances, 3);

    let labels = client
        .node_label_set(BTreeMap::from([("zone".to_string(), "east".to_string())]))
        .await
        .unwrap();
    assert_eq!(labels.get("zone").map(String::as_str), Some("east"));
    let got = client.node_label_get(Some("gpu")).await.unwrap();
    assert_eq!(got.get("gpu").map(String::as_str), Some("true"));
    client.decide_capability("web", true, 900).await.unwrap();

    let rec = srv.recorded.lock().unwrap();
    assert!(rec.calls.iter().any(|c| c == "get_status"));
    assert!(rec.calls.iter().any(|c| c.starts_with("revoke:ep=ababab")));
    assert!(rec.calls.iter().any(|c| c.contains("rid=0102ff") && c.contains("proof=per-call-proof-xyz")));
    assert!(rec.calls.iter().any(|c| c == "revoke_capability:abcd"));
    assert!(rec.calls.iter().any(|c| c.starts_with("publish_app:/tmp/compose.yaml:false")));

    // 每个请求（含 per-call proof 请求）都必须携带 Bearer metadata，且服务端只收到预期 token。
    assert_eq!(rec.auths.len(), rec.calls.len());
    for (call, a) in rec.calls.iter().zip(rec.auths.iter()) {
        if call.contains("proof=per-call-proof-xyz") {
            assert_eq!(a, "Bearer per-call-proof-xyz");
        } else {
            assert_eq!(a, &format!("Bearer {SECRET_TOKEN}"), "call={call}");
        }
    }
}

#[tokio::test]
async fn tonic_errors_are_human_readable_and_redact_tokens() {
    let srv = spawn_mock_server().await;
    let client = TonicAdminClient::new(&srv.socket)
        .with_bearer_token(SECRET_TOKEN)
        .with_timeout(Duration::from_millis(250));

    let err = client.ping("deny", 1, Duration::from_secs(1)).await.unwrap_err();
    let human = AdminError::from(err.clone()).to_string();
    assert!(human.contains("权限不足"), "{human}");
    assert!(!human.contains(SECRET_TOKEN), "泄露 token：{human}");
    assert!(!format!("{err:?}").contains(SECRET_TOKEN));

    let not_found = client.ping("notfound", 1, Duration::from_secs(1)).await.unwrap_err();
    assert!(not_found.explain().contains("找不到"));

    let unavailable = client.ping("unavail", 1, Duration::from_secs(1)).await.unwrap_err();
    assert!(matches!(unavailable, AdminError::Unavailable { .. }));
    assert!(unavailable.explain().contains("aisle up"));

    let invalid = client.ping("invalid", 1, Duration::from_secs(1)).await.unwrap_err();
    assert!(invalid.explain().contains("参数无效"));

    let deadline = client.ping("deadline", 1, Duration::from_secs(1)).await.unwrap_err();
    assert!(deadline.explain().contains("超时"));

    // 客户端自身超时（服务端 sleep 2s，客户端 timeout 250ms）。
    let slow = client.ping("slow", 1, Duration::from_secs(1)).await.unwrap_err();
    assert!(slow.explain().contains("超时"), "{}", slow.explain());
}

#[tokio::test]
async fn watch_streaming_delivers_events_in_order_over_uds() {
    let srv = spawn_mock_server().await;
    let client = TonicAdminClient::new(&srv.socket).with_bearer_token(SECRET_TOKEN);
    let mut stream = client
        .watch(WatchFilter {
            app_id: "demo-app".into(),
            include_logs: true,
            include_build_logs: true,
            include_capability_requests: false,
        })
        .await
        .unwrap();

    let mut items = Vec::new();
    use futures::StreamExt;
    while let Some(item) = stream.next().await {
        items.push(item.unwrap());
    }
    assert_eq!(items.len(), 3);
    match &items[0] {
        aisle_cli::admin::AdminEvent::Revision(r) => {
            assert_eq!(r.revision_name, "rev-1");
            assert_eq!(r.phase, pb::RevisionPhase::Building);
        }
        other => panic!("第一帧应为 Revision：{other:?}"),
    }
    match &items[1] {
        aisle_cli::admin::AdminEvent::Log(l) => assert_eq!(l.line, "compiling demo v0.1.0"),
        other => panic!("第二帧应为 Log：{other:?}"),
    }
    match &items[2] {
        aisle_cli::admin::AdminEvent::Revision(r) => assert_eq!(r.phase, pb::RevisionPhase::Ready),
        other => panic!("第三帧应为 Ready Revision：{other:?}"),
    }

    let rec = srv.recorded.lock().unwrap();
    assert!(rec.calls.iter().any(|c| c == "watch:demo-app"));
    assert!(rec.auths.iter().all(|a| a == &format!("Bearer {SECRET_TOKEN}")));
}

#[tokio::test]
async fn connect_missing_uds_is_unavailable_human_error() {
    let dir = tempfile::tempdir().unwrap();
    let client = TonicAdminClient::new(dir.path().join("missing.sock"))
        .with_timeout(Duration::from_secs(1));
    let err = client.status().await.unwrap_err();
    assert!(matches!(err, AdminError::Unavailable { .. }));
    assert!(err.explain().contains("aisle up"));
    // 确保 Code 导入未冗余且类型检查覆盖 tonic Code。
    assert_ne!(Code::Ok, Code::Unavailable);
}
