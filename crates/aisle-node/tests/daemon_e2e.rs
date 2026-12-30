//! 真实 `aisled` 二进制子进程端到端测试：
//! - 真实 UDS gRPC 管理面 / 实例私有运行时 socket；
//! - 真实 RootKey Biscuit 能力令牌验签、吊销与拒绝跨实例冒领；
//! - 真实 iroh QUIC 跨节点 `aisle/join/1` 准入与 `b"aisle/redis/1"` 缓存 ACL；
//! - SIGTERM 优雅停机与进程回收。

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aisle_authz::{
    AuthzError, CapabilityQuery, CapabilityRequest, RevocationSet, RootKey,
    decode_base64_url_safe, encode_token_base64, issue_capability_token,
    issue_member_token, verify_capability_token,
};
use aisle_net::alpn;
use aisle_net::discovery::EndpointConfig as NetEndpointConfig;
use aisle_net::duplex::grpc_channel;
use aisle_net::join::call_join;
use aisle_proto::admin::v1 as admin_pb;
use aisle_proto::admin::v1::admin_service_client::AdminServiceClient;
use aisle_proto::runtime::v1 as rt_pb;
use aisle_proto::runtime::v1::runtime_service_client::RuntimeServiceClient;
use iroh::{EndpointAddr, EndpointId, SecretKey};
use tokio::io::AsyncReadExt;
use tokio::process::{Child, Command};
use tonic::transport::Channel;
use tonic::{Code, Request};

fn now_unix() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn reserve_udp_port() -> u16 {
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap().port()
}

async fn connect_uds_channel(path: &Path) -> Channel {
    let path = path.to_path_buf();
    tonic::transport::Endpoint::try_from("http://localhost")
        .unwrap()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(10))
        .connect_with_connector(tower::service_fn(move |_: tonic::codegen::http::Uri| {
            let p = path.clone();
            async move {
                let s = tokio::net::UnixStream::connect(p).await?;
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(s))
            }
        }))
        .await
        .expect("connect UDS tonic channel")
}

struct DaemonProc {
    child: Child,
    node_dir: PathBuf,
    state_dir: PathBuf,
    data_dir: PathBuf,
    admin_socket: PathBuf,
    log_path: PathBuf,
    pub endpoint_id: EndpointId,
}

impl DaemonProc {
    async fn spawn(
        node_dir: &Path,
        node_seed: &[u8; 32],
        _root_seed: &[u8; 32],
        extra_config: serde_json::Value,
    ) -> Self {
        fs::create_dir_all(node_dir).unwrap();
        let node_dir = fs::canonicalize(node_dir).unwrap();
        fs::set_permissions(&node_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let data_dir = node_dir.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let node_key_file = node_dir.join("node.key");
        if !node_key_file.exists() {
            aisle_authz::keywrap::write_secret_file_atomic(&node_key_file, node_seed).unwrap();
        }

        let admin_socket = node_dir.join("aisled.sock");
        let secret = SecretKey::from_bytes(node_seed);
        let endpoint_id = secret.public();
        let listen_addr = format!("127.0.0.1:{}", reserve_udp_port());

        let mut cfg = serde_json::json!({
            "node_index": 0,
            "node_id": format!("node-{}", &hex::encode(endpoint_id.as_bytes())[..12]),
            "endpoint_id": hex::encode(endpoint_id.as_bytes()),
            "listen_addr": listen_addr,
            "admin_socket": admin_socket,
            "data_dir": data_dir,
            "node_key_file": node_key_file,
            "member_token_file": node_dir.join("member.biscuit"),
            "member_table_file": node_dir.join("members.json"),
            "members_dir": node_dir.join("members"),
            "network_name": "aisle-e2e",
        });
        if let (Some(base), Some(extra)) = (cfg.as_object_mut(), extra_config.as_object()) {
            for (k, v) in extra {
                base.insert(k.clone(), v.clone());
            }
        }
        let config_path = node_dir.join("config.json");
        fs::write(&config_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();

        let log_path = node_dir.join("aisled.log");
        let log_file = fs::File::create(&log_path).unwrap();
        let log_err = log_file.try_clone().unwrap();

        let mut cmd = Command::new(env!("CARGO_BIN_EXE_aisled"));
        cmd.arg("--config")
            .arg(&config_path)
            .arg("--state-dir")
            .arg(&node_dir)
            .arg("--data-dir")
            .arg(&data_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_file))
            .stderr(Stdio::from(log_err))
            .kill_on_drop(true);
        let child = cmd.spawn().expect("spawn aisled binary");
        let state_dir = node_dir.clone();
        let mut me = Self {
            child,
            node_dir,
            state_dir,
            data_dir,
            admin_socket,
            log_path,
            endpoint_id,
        };
        me.wait_ready().await;
        me
    }

    fn pid(&self) -> u32 {
        self.child.id().expect("child pid")
    }

    async fn wait_ready(&mut self) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!(
                    "aisled exited early with {status}; log:\n{}",
                    fs::read_to_string(&self.log_path).unwrap_or_default()
                );
            }
            if tokio::net::UnixStream::connect(&self.admin_socket).await.is_ok() {
                // 再确认真实 gRPC 可调用。
                let ch = connect_uds_channel(&self.admin_socket).await;
                let mut client = AdminServiceClient::new(ch);
                if tokio::time::timeout(
                    Duration::from_secs(1),
                    client.get_status(Request::new(admin_pb::GetStatusRequest {})),
                )
                .await
                .is_ok_and(|r| r.is_ok())
                {
                    return;
                }
            }
            assert!(tokio::time::Instant::now() < deadline, "admin socket not ready in time: {}", self.admin_socket.display());
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    async fn admin(&self) -> AdminServiceClient<Channel> {
        AdminServiceClient::new(connect_uds_channel(&self.admin_socket).await)
    }

    async fn runtime(&self, instance_id: &str) -> RuntimeServiceClient<Channel> {
        let sock = self.state_dir.join("instances").join(instance_id).join("runtime.sock");
        RuntimeServiceClient::new(connect_uds_channel(&sock).await)
    }

    fn instance_socket(&self, instance_id: &str) -> PathBuf {
        self.state_dir.join("instances").join(instance_id).join("runtime.sock")
    }

    async fn stop_sigterm(mut self) -> std::process::ExitStatus {
        let pid = self.pid();
        let out = Command::new("/usr/bin/kill")
            .args(["-TERM", &pid.to_string()])
            .output()
            .await
            .expect("run kill -TERM");
        assert!(out.status.success(), "kill -TERM failed: {out:?}");
        let status = tokio::time::timeout(Duration::from_secs(10), self.child.wait())
            .await
            .expect("aisled did not exit within 10s of SIGTERM")
            .expect("wait aisled child");
        assert!(status.success(), "aisled exited non-zero: {status}; log:\n{}", fs::read_to_string(&self.log_path).unwrap_or_default());
        assert!(!Path::new(&format!("/proc/{pid}")).exists(), "process {pid} still present after wait");
        status
    }
}

#[test]
fn cli_rejects_unknown_args_and_missing_config() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_aisled"))
        .args(["--bogus-flag", "x"])
        .output()
        .unwrap();
    assert!(!out.status.success());

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_aisled"))
        .args(["--config"])
        .output()
        .unwrap();
    assert!(!out.status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_admin_capability_runtime_and_persistence_e2e() {
    tokio::time::timeout(Duration::from_secs(90), async {
        let tmp = tempfile::Builder::new().prefix("aisled-e2e-admin").tempdir().unwrap();
        let node_dir = tmp.path().join("node1");
        let node_seed = [11u8; 32];
        let root_seed = [42u8; 32];
        let root_key = aisle_node::state::derive_root_key_from_node_seed(&node_seed).unwrap();
        let root_pub = root_key.public();
        let node_ep_id = SecretKey::from_bytes(&node_seed).public();

        let proc = DaemonProc::spawn(
            &node_dir,
            &node_seed,
            &root_seed,
            serde_json::json!({ "instance_ids": ["inst-alpha", "inst-beta"] }),
        )
        .await;

        // 目录与 socket 权限检查。
        assert_eq!(mode_of(&proc.state_dir), 0o700);
        assert_eq!(mode_of(&proc.data_dir), 0o700);
        assert_eq!(mode_of(&proc.admin_socket), 0o660);
        assert_eq!(mode_of(&proc.node_dir.join("node.key")), 0o600);
        assert!(!proc.node_dir.join("root.key").exists(), "daemon must not persist plaintext root.key");
        assert_eq!(
            fs::read_to_string(proc.node_dir.join("root_public_key.hex")).unwrap().trim(),
            root_pub.to_hex().unwrap()
        );
        let inst_sock = proc.instance_socket("inst-alpha");
        assert_eq!(mode_of(inst_sock.parent().unwrap()), 0o700);
        assert_eq!(mode_of(&inst_sock), 0o660);

        let mut admin = proc.admin().await;
        let st = admin.get_status(Request::new(admin_pb::GetStatusRequest {})).await.unwrap().into_inner();
        assert_eq!(st.endpoint_id_hex, hex::encode(node_ep_id.as_bytes()));
        assert!(st.member_count >= 1, "self is a member");
        assert_eq!(st.network_name, "aisle-e2e");

        // Watch 订阅 + 标签持久化。
        let mut watch_stream = admin
            .watch(Request::new(admin_pb::WatchRequest {
                app_id: String::new(),
                include_logs: true,
                include_build_logs: false,
                include_capability_requests: true,
            }))
            .await
            .unwrap()
            .into_inner();
        let set_reply = admin
            .node_label_set(Request::new(admin_pb::NodeLabelSetRequest {
                labels: [("role".to_string(), "worker".to_string()), ("zone".to_string(), "local".to_string())].into_iter().collect(),
                remove_keys: vec![],
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(set_reply.labels.get("role").map(String::as_str), Some("worker"));
        assert_eq!(mode_of(&proc.state_dir.join("labels.json")), 0o600);

        let ev = tokio::time::timeout(Duration::from_secs(5), tokio_stream::StreamExt::next(&mut watch_stream))
            .await
            .expect("watch event timeout")
            .expect("watch stream open")
            .expect("watch event ok");
        assert!(ev.timestamp_unix_ms > 0);

        let got = admin.node_label_get(Request::new(admin_pb::NodeLabelGetRequest { key: "role".into() })).await.unwrap().into_inner();
        assert_eq!(got.labels.len(), 1);
        assert_eq!(got.labels.get("role").map(String::as_str), Some("worker"));

        // Ping 本机成功；非本机不伪造 RTT。
        let pong = admin.ping(Request::new(admin_pb::PingRequest {
            target: st.endpoint_id_hex.clone(), count: 3, timeout_ms: 500,
        })).await.unwrap().into_inner();
        assert_eq!(pong.endpoint_id, st.endpoint_id_hex);
        assert_eq!(pong.rtt_ms.len(), 3);
        assert!(pong.errors.is_empty());
        let remote_ping = admin.ping(Request::new(admin_pb::PingRequest {
            target: "11".repeat(32), count: 1, timeout_ms: 100,
        })).await.unwrap().into_inner();
        assert!(!remote_ping.errors.is_empty() && remote_ping.rtt_ms.is_empty());

        // GrantCapability：真实 RootKey 签名、TTL 上限、验签与错误请求/权限拒绝。
        let granted = admin.grant_capability(Request::new(admin_pb::GrantCapabilityRequest {
            capability: Some(admin_pb::CapabilityRequest {
                app_id: "orders-app".into(),
                instance_id: "inst-alpha".into(),
                endpoint_id_hex: hex::encode(node_ep_id.as_bytes()),
                requested: vec![admin_pb::CapabilityRequested {
                    kind: "kv_prefix".into(),
                    resource: "kv:orders:".into(),
                    operations: vec!["read".into(), "write".into()],
                }],
                ttl_seconds: 120,
            }),
            governance_proof_base64: String::new(),
        })).await.unwrap().into_inner();
        assert!(granted.expires_at_unix > now_unix() && granted.expires_at_unix <= now_unix() + 130);
        let cap_bytes = decode_base64_url_safe(&granted.capability_token_base64).unwrap();
        let claims = verify_capability_token(
            &cap_bytes, &root_pub, &node_ep_id, &RevocationSet::new(), now_unix(),
            &CapabilityRequest { resource: "kv:orders:item-1".into(), operation: "read".into() },
        ).unwrap();
        assert_eq!(claims.app_id, "orders-app");
        assert_eq!(claims.expires_at_unix, granted.expires_at_unix);
        assert!(verify_capability_token(
            &cap_bytes, &root_pub, &node_ep_id, &RevocationSet::new(), now_unix(),
            &CapabilityRequest { resource: "kv:secret:x".into(), operation: "read".into() },
        ).is_err());

        // 超大 TTL 被压到上限（15 分钟）。
        let capped = admin.grant_capability(Request::new(admin_pb::GrantCapabilityRequest {
            capability: Some(admin_pb::CapabilityRequest {
                app_id: "cap-test".into(), instance_id: String::new(), endpoint_id_hex: String::new(),
                requested: vec![admin_pb::CapabilityRequested {
                    kind: "method".into(), resource: "svc:api".into(), operations: vec!["Call".into()],
                }],
                ttl_seconds: 86_400,
            }),
            governance_proof_base64: String::new(),
        })).await.unwrap().into_inner();
        assert!(capped.expires_at_unix - now_unix() <= 901);

        // ListCapabilities 只有摘要，RevokeCapability 后吊销生效且验签失败。
        let list = admin.list_capabilities(Request::new(admin_pb::ListCapabilitiesRequest {
            instance_id: "inst-alpha".into(),
        })).await.unwrap().into_inner();
        assert_eq!(list.tokens.len(), 1);
        assert!(!list.tokens[0].revoked);
        let rev_id_hex = list.tokens[0].revocation_id_hex.clone();
        assert!(!rev_id_hex.is_empty());
        admin.revoke_capability(Request::new(admin_pb::RevokeCapabilityRequest {
            revocation_identifier: hex::decode(&rev_id_hex).unwrap(),
            governance_proof_base64: String::new(),
        })).await.unwrap();
        let after_rev = admin.list_capabilities(Request::new(admin_pb::ListCapabilitiesRequest {
            instance_id: "inst-alpha".into(),
        })).await.unwrap().into_inner();
        assert!(after_rev.tokens[0].revoked);
        assert_eq!(
            verify_capability_token(
                &cap_bytes, &root_pub, &node_ep_id, &RevocationSet::from_identifiers([hex::decode(&rev_id_hex).unwrap()]), now_unix(),
                &CapabilityRequest { resource: "kv:orders:item-1".into(), operation: "read".into() },
            ),
            Err(AuthzError::Revoked)
        );

        // RegisterMember / ListMembers / Revoke。
        let member_secret = SecretKey::generate();
        let member_node = member_secret.public();
        let m_tok = issue_member_token(&root_key, &member_node, Some("member-c"), &["dev", "ops"], now_unix(), 3600).unwrap();
        let m_tok_b64 = encode_token_base64(&m_tok).unwrap();
        let reg = admin.register_member(Request::new(admin_pb::RegisterMemberRequest {
            member_token_base64: m_tok_b64.clone(),
            governance_proof_base64: String::new(),
        })).await.unwrap().into_inner();
        assert_eq!(reg.endpoint_id_hex, hex::encode(member_node.as_bytes()));
        let members_before = admin.list_members(Request::new(admin_pb::ListMembersRequest {})).await.unwrap().into_inner();
        let minfo = members_before.members.iter().find(|m| m.endpoint_id_hex == reg.endpoint_id_hex).unwrap();
        assert_eq!(minfo.display_name, "member-c");
        assert!(minfo.groups.contains(&"ops".to_string()));
        assert!(!minfo.revoked);

        // 伪根签发的成员令牌拒绝。
        let bad_root = RootKey::generate();
        let forged = issue_member_token(&bad_root, &member_node, Some("forger"), &["dev"], now_unix(), 3600).unwrap();
        let err = admin.register_member(Request::new(admin_pb::RegisterMemberRequest {
            member_token_base64: encode_token_base64(&forged).unwrap(),
            governance_proof_base64: String::new(),
        })).await.unwrap_err();
        assert_eq!(err.code(), Code::Unauthenticated);

        // 吊销成员令牌后 member_count 与 revoked 标志变化。
        let count_before_revoke = admin.get_status(Request::new(admin_pb::GetStatusRequest {})).await.unwrap().into_inner().member_count;
        admin.revoke(Request::new(admin_pb::RevokeRequest {
            revocation_identifier: m_tok.revocation_identifiers()[0].clone(),
            endpoint_id_hex: reg.endpoint_id_hex.clone(),
            governance_proof_base64: String::new(),
        })).await.unwrap();
        let count_after_revoke = admin.get_status(Request::new(admin_pb::GetStatusRequest {})).await.unwrap().into_inner().member_count;
        assert!(count_after_revoke < count_before_revoke);
        let members_after = admin.list_members(Request::new(admin_pb::ListMembersRequest {})).await.unwrap().into_inner();
        assert!(members_after.members.iter().find(|m| m.endpoint_id_hex == reg.endpoint_id_hex).unwrap().revoked);

        // 发布编排已接入：空描述拒绝（绝不伪造成功），未发布时 GetAppsStatus 返回真实空列表。
        let pub_err = admin.publish_app(Request::new(admin_pb::AppPublishRequest::default())).await.unwrap_err();
        assert_eq!(pub_err.code(), Code::InvalidArgument);
        let apps_now = admin.get_apps_status(Request::new(admin_pb::AppsStatusRequest::default())).await.unwrap().into_inner();
        assert!(apps_now.apps.is_empty());

        // 实例私有 socket：注册、令牌验签、续签、健康与服务发现。
        let mut rt_a = proc.runtime("inst-alpha").await;
        let reg_a = rt_a.register_instance(Request::new(rt_pb::RegisterInstanceRequest {
            instance_id: "inst-alpha".into(),
            service_name: "orders-svc".into(),
            app_id: "shop".into(),
            requested_capabilities: vec!["kv:session:* read".into(), "kv:cache:*".into()],
            placements: vec![],
            revision_name: "rev-1".into(),
            labels: vec!["gpu=false".into()],
        })).await.unwrap().into_inner();
        assert_eq!(reg_a.instance_id, "inst-alpha");
        assert_eq!(reg_a.endpoint_id, st.endpoint_id_hex);
        assert_eq!(reg_a.instance_public_key.len(), 32);
        assert!(reg_a.expires_at_unix_secs > reg_a.renew_after_unix_secs && reg_a.renew_after_unix_secs > now_unix());
        let rt_cap_bytes = decode_base64_url_safe(&reg_a.capability_token).unwrap();
        verify_capability_token(
            &rt_cap_bytes, &root_pub, &node_ep_id, &RevocationSet::new(), now_unix(),
            &CapabilityRequest { resource: "kv:session:abc".into(), operation: "read".into() },
        ).expect("runtime token read right verifies");
        verify_capability_token(
            &rt_cap_bytes, &root_pub, &node_ep_id, &RevocationSet::new(), now_unix(),
            &CapabilityRequest { resource: "kv:cache:1".into(), operation: "write".into() },
        ).expect("bare resource right mapped to write verifies");

        let renewed = rt_a.renew_token(Request::new(rt_pb::RenewTokenRequest {
            instance_id: "inst-alpha".into(), capability_token: reg_a.capability_token.clone(),
        })).await.unwrap().into_inner();
        let ren_bytes = decode_base64_url_safe(&renewed.capability_token).unwrap();
        verify_capability_token(
            &ren_bytes, &root_pub, &node_ep_id, &RevocationSet::new(), now_unix(),
            &CapabilityRequest { resource: "kv:session:abc".into(), operation: "read".into() },
        ).expect("renewed token verifies");

        // 在 inst-alpha socket 冒领 inst-beta 被拒。
        let spoof_reg = rt_a.register_instance(Request::new(rt_pb::RegisterInstanceRequest {
            instance_id: "inst-beta".into(), service_name: "evil".into(), app_id: "evil".into(),
            requested_capabilities: vec![], placements: vec![], revision_name: String::new(), labels: vec![],
        })).await.unwrap_err();
        assert_eq!(spoof_reg.code(), Code::PermissionDenied);
        let spoof_ren = rt_a.renew_token(Request::new(rt_pb::RenewTokenRequest {
            instance_id: "inst-beta".into(), capability_token: reg_a.capability_token.clone(),
        })).await.unwrap_err();
        assert_eq!(spoof_ren.code(), Code::PermissionDenied);

        // 管理 socket 也不是实例 socket（管理 socket 上没有 RuntimeService 路由）。
        // 在 inst-beta 私有 socket 上为 inst-alpha 续签同样被拒。
        let mut rt_b = proc.runtime("inst-beta").await;
        let cross_ren = rt_b.renew_token(Request::new(rt_pb::RenewTokenRequest {
            instance_id: "inst-alpha".into(), capability_token: reg_a.capability_token.clone(),
        })).await.unwrap_err();
        assert_eq!(cross_ren.code(), Code::PermissionDenied);

        // 未注册的实例 socket 上报健康不能伪造成功。
        let mut rt_default = proc.runtime("default").await;
        let health_unreg = rt_default.report_health(Request::new(rt_pb::ReportHealthRequest {
            serving: true, detail: "up".into(),
        })).await.unwrap_err();
        assert_eq!(health_unreg.code(), Code::FailedPrecondition);

        let hb = rt_a.heartbeat(Request::new(rt_pb::HeartbeatRequest {
            instance_id: "inst-alpha".into(), service_name: "orders-svc".into(), revision_name: "rev-1".into(),
            version: "0.1.0".into(), labels: vec!["zone=local".into()], capacity: 10, seq: 1, nonce: vec![1, 2],
            signature: vec![], ready: true,
        })).await.unwrap().into_inner();
        assert!(hb.expires_at_unix > now_unix());
        rt_a.report_health(Request::new(rt_pb::ReportHealthRequest {
            serving: true, detail: "serving ok".into(),
        })).await.unwrap();

        let resolved = rt_a.resolve_service(Request::new(rt_pb::ResolveServiceRequest {
            service_name: "orders-svc".into(), instance_id: String::new(),
        })).await.unwrap().into_inner();
        assert_eq!(resolved.instances.len(), 1);
        assert_eq!(resolved.instances[0].instance_id, "inst-alpha");
        assert!(resolved.instances[0].ready);
        let ch_ep = rt_a.open_channel(Request::new(rt_pb::OpenChannelRequest {
            service_name: "orders-svc".into(), protocol: "grpc".into(),
        })).await.unwrap().into_inner();
        assert_eq!(ch_ep.endpoints.len(), 1);

        // inst-beta 独立注册后，RenewToken 对伪根签发的令牌拒绝。
        let inst_b_reg = rt_b.register_instance(Request::new(rt_pb::RegisterInstanceRequest {
            instance_id: "inst-beta".into(), service_name: "billing-svc".into(), app_id: "shop".into(),
            requested_capabilities: vec!["kv:billing:* read".into()], placements: vec![], revision_name: "rev-1".into(), labels: vec![],
        })).await.unwrap().into_inner();
        assert_ne!(inst_b_reg.instance_public_key, reg_a.instance_public_key);
        let wrong_key = RootKey::generate();
        let wrong_tok = issue_capability_token(&wrong_key, &CapabilityQuery {
            rights: vec![CapabilityRequest { resource: "kv:billing:*".into(), operation: "read".into() }],
            node: node_ep_id, app_id: "shop".into(), expires_at_unix: now_unix() + 300,
        }).unwrap();
        let err = rt_b.renew_token(Request::new(rt_pb::RenewTokenRequest {
            instance_id: "inst-beta".into(), capability_token: encode_token_base64(&wrong_tok).unwrap(),
        })).await.unwrap_err();
        assert_eq!(err.code(), Code::Unauthenticated);

        // 吊销 inst-alpha 能力令牌后，续签立即失败。
        let ids = {
            let t = biscuit_auth::Biscuit::from(&rt_cap_bytes, &root_pub.as_biscuit_public()).unwrap();
            t.revocation_identifiers()
        };
        admin.revoke_capability(Request::new(admin_pb::RevokeCapabilityRequest {
            revocation_identifier: ids[0].clone(), governance_proof_base64: String::new(),
        })).await.unwrap();
        let revoked_renew = rt_a.renew_token(Request::new(rt_pb::RenewTokenRequest {
            instance_id: "inst-alpha".into(), capability_token: reg_a.capability_token.clone(),
        })).await.unwrap_err();
        assert_eq!(revoked_renew.code(), Code::Unauthenticated);

        // SIGTERM 优雅停机并重启：node.key、labels.json 持久化恢复，派生根公钥稳定且无 root.key。
        let admin_sock_path = proc.admin_socket.clone();
        let node_dir_keep = proc.node_dir.clone();
        proc.stop_sigterm().await;
        assert!(!admin_sock_path.exists(), "socket file cleaned on graceful shutdown");

        let proc2 = DaemonProc::spawn(
            &node_dir_keep,
            &node_seed,
            &root_seed,
            serde_json::json!({ "instance_ids": ["inst-alpha", "inst-beta"] }),
        ).await;
        assert_eq!(proc2.endpoint_id, node_ep_id);
        assert!(!proc2.node_dir.join("root.key").exists());
        assert_eq!(
            fs::read_to_string(proc2.node_dir.join("root_public_key.hex")).unwrap().trim(),
            root_pub.to_hex().unwrap(),
            "derived root public key stays stable across restart"
        );
        let mut admin2 = proc2.admin().await;
        let labels2 = admin2.node_label_get(Request::new(admin_pb::NodeLabelGetRequest { key: String::new() })).await.unwrap().into_inner();
        assert_eq!(labels2.labels.get("role").map(String::as_str), Some("worker"));
        assert_eq!(labels2.labels.get("zone").map(String::as_str), Some("local"));
        proc2.stop_sigterm().await;
    })
    .await
    .expect("full_admin_capability_runtime_and_persistence_e2e timed out");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_node_join_and_redis_cache_acl_e2e() {
    tokio::time::timeout(Duration::from_secs(90), async {
        let tmp = tempfile::Builder::new().prefix("aisled-e2e-join").tempdir().unwrap();
        let root_seed = [77u8; 32];
        let root_key = RootKey::from_seed(&root_seed).unwrap();
        let root_pub_hex = root_key.public().to_hex().unwrap();

        let seed_a = [101u8; 32];
        let seed_b = [102u8; 32];
        let id_a = SecretKey::from_bytes(&seed_a).public();
        let sk_b = SecretKey::from_bytes(&seed_b);
        let id_b = sk_b.public();

        let proc_a = DaemonProc::spawn(
            &tmp.path().join("nodeA"), &seed_a, &root_seed,
            serde_json::json!({ "root_public_key_hex": root_pub_hex }),
        ).await;
        let proc_b = DaemonProc::spawn(
            &tmp.path().join("nodeB"), &seed_b, &root_seed,
            serde_json::json!({ "root_public_key_hex": root_pub_hex }),
        ).await;

        // 确认两节点初始互不把对方当成员。
        let mut admin_a = proc_a.admin().await;
        let initial_members = admin_a.list_members(Request::new(admin_pb::ListMembersRequest {})).await.unwrap().into_inner();
        assert!(initial_members.members.iter().any(|m| m.endpoint_id_hex == hex::encode(id_a.as_bytes())));
        assert!(!initial_members.members.iter().any(|m| m.endpoint_id_hex == hex::encode(id_b.as_bytes())));

        // 读取 A 的真实 QUIC socket 地址。
        let info_text = fs::read_to_string(proc_a.state_dir.join("endpoint.json")).unwrap();
        let info: serde_json::Value = serde_json::from_str(&info_text).unwrap();
        let quic_sa: std::net::SocketAddr = info["listen_addr"].as_str().unwrap().parse().unwrap();
        let addr_a = EndpointAddr::new(id_a).with_ip_addr(quic_sa);

        // 用 B 的真实节点密钥在测试进程里起一个回环 iroh Endpoint 作为 join 客户端。
        let client_ep_cfg = NetEndpointConfig {
            bind_socket: Some("127.0.0.1:0".into()),
            loopback_only: true,
            allow_n0_public_services: false,
            enable_mdns: false,
            disable_portmapper: true,
            ..NetEndpointConfig::default()
        };
        let client_ep = client_ep_cfg.bind(Some(sk_b.clone()), None).await.unwrap().endpoint;

        let conn = tokio::time::timeout(Duration::from_secs(10), client_ep.connect(addr_a.clone(), alpn::JOIN))
            .await.expect("join connect timeout").expect("join ALPN connect to daemon A");

        // 1) 偷来的令牌（node 不是 TLS peer）在握手/应用层被拒。
        let other_secret = SecretKey::generate();
        let stolen = issue_member_token(&root_key, &other_secret.public(), Some("thief"), &["dev"], now_unix(), 3600).unwrap();
        let stolen_bytes = stolen.to_vec().unwrap();
        {
            let ch = grpc_channel(conn.clone());
            let st = call_join(ch, &stolen_bytes, "imposter").await.expect_err("stolen token must be rejected");
            assert!(matches!(st.code(), Code::PermissionDenied | Code::Unauthenticated), "unexpected code: {st}");
        }

        // 2) 伪根签发的令牌被拒。
        let wrong_root = RootKey::generate();
        let forged = issue_member_token(&wrong_root, &id_b, Some("b"), &["dev"], now_unix(), 3600).unwrap();
        {
            let ch = grpc_channel(conn.clone());
            let st = call_join(ch, &forged.to_vec().unwrap(), "forger").await.expect_err("forged root must fail");
            assert_eq!(st.code(), Code::Unauthenticated, "{st}");
        }

        // 3) 真实合法成员令牌跨节点 join 成功。
        let good = issue_member_token(&root_key, &id_b, Some("node-b"), &["dev", "voter"], now_unix(), 3600).unwrap();
        let resp = {
            let ch = grpc_channel(conn.clone());
            call_join(ch, &good.to_vec().unwrap(), "node-b").await.expect("valid join succeeds")
        };
        assert_eq!(resp.endpoint_id_hex, hex::encode(id_b.as_bytes()));
        assert!(resp.known_members >= 2);

        // 管理面 ListMembers / GetStatus 反映真实成员变化。
        let after_members = admin_a.list_members(Request::new(admin_pb::ListMembersRequest {})).await.unwrap().into_inner();
        let b_entry = after_members.members.iter().find(|m| m.endpoint_id_hex == hex::encode(id_b.as_bytes()))
            .expect("B appears in A member list after join");
        assert!(b_entry.groups.contains(&"voter".to_string()));
        assert!(!b_entry.revoked);
        let status_a = admin_a.get_status(Request::new(admin_pb::GetStatusRequest {})).await.unwrap().into_inner();
        assert!(status_a.member_count >= 2);

        // 4) 已认证成员 B 走真实 iroh 加密流连接 A 的内嵌 Redis 缓存：
        //    peer 前缀内 key 允许，其他前缀 key 被 ACL 拒绝。
        let cache_conn = tokio::time::timeout(Duration::from_secs(10), client_ep.connect(addr_a.clone(), alpn::REDIS))
            .await.expect("redis connect timeout").expect("member can connect REDIS ALPN");
        let (mut send, mut recv) = cache_conn.open_bi().await.expect("open cache bi stream");
        let b_prefix = hex::encode(id_b.as_bytes());

        let set_key = format!("{b_prefix}:k1");
        let set_cmd = format!("SET {set_key} hello-iroh\r\n");
        send.write_all(set_cmd.as_bytes()).await.unwrap();
        let set_reply = read_resp_reply(&mut recv).await;
        assert!(String::from_utf8_lossy(&set_reply).starts_with("+OK"), "SET reply: {:?}", String::from_utf8_lossy(&set_reply));

        send.write_all(format!("GET {set_key}\r\n").as_bytes()).await.unwrap();
        let get_reply = read_resp_reply(&mut recv).await;
        assert_eq!(&get_reply, b"$10\r\nhello-iroh\r\n");

        send.write_all(b"SET foreign:tenant:k1 nope\r\n").await.unwrap();
        let acl_reply = read_resp_reply(&mut recv).await;
        assert!(String::from_utf8_lossy(&acl_reply).starts_with("-NOPERM"), "ACL reply: {:?}", String::from_utf8_lossy(&acl_reply));

        cache_conn.close(0u32.into(), b"done");
        conn.close(0u32.into(), b"done");
        client_ep.close().await;

        // 两个 daemon 都 SIGTERM 干净退出。
        proc_b.stop_sigterm().await;
        proc_a.stop_sigterm().await;
    })
    .await
    .expect("cross_node_join_and_redis_cache_acl_e2e timed out");
}

async fn read_resp_reply<R: tokio::io::AsyncRead + Unpin>(recv: &mut R) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 1024];
    // 第一字节 2 秒内必须到，之后 100ms 内收集剩余回复帧字节。
    let n = tokio::time::timeout(Duration::from_secs(2), recv.read(&mut buf))
        .await.expect("redis first byte timeout").expect("redis read");
    if n == 0 {
        return out;
    }
    out.extend_from_slice(&buf[..n]);
    loop {
        match tokio::time::timeout(Duration::from_millis(80), recv.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => out.extend_from_slice(&buf[..n]),
            _ => break,
        }
        // 已够成帧则提前返回（单行 +OK / -ERR 或一条 bulk 字符串）。
        if is_complete_simple_resp(&out) {
            break;
        }
    }
    out
}

fn is_complete_simple_resp(b: &[u8]) -> bool {
    if b.starts_with(b"+") || b.starts_with(b"-") {
        return b.windows(2).any(|w| w == b"\r\n");
    }
    if b.starts_with(b"$") {
        if let Some(idx) = b.windows(2).position(|w| w == b"\r\n") {
            if let Ok(len_str) = std::str::from_utf8(&b[1..idx]) {
                if let Ok(len) = len_str.parse::<usize>() {
                    return b.len() >= idx + 2 + len + 2;
                }
            }
        }
    }
    false
}
