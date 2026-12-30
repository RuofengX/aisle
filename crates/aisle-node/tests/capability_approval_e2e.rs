#[path = "support/e2e_util.rs"]
mod e2e_util;

use std::path::Path;
use std::time::Duration;

use aisle_authz::{
    decode_base64_url_safe, verify_capability_token, CapabilityRequest, RevocationSet,
    RootPublicKey,
};
use aisle_proto::admin::v1 as admin_pb;
use aisle_proto::runtime::v1 as rt_pb;
use aisle_proto::runtime::v1::runtime_service_client::RuntimeServiceClient;
use biscuit_auth::builder::{AuthorizerBuilder, Scope};
use biscuit_auth::Biscuit;
use e2e_util::{connect_uds_channel, now_unix_secs, DaemonGuard};
use tonic::transport::Channel;
use tonic::{Code, Request};

const TEST_TIMEOUT_SECS: u64 = 90;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn capability_approval_queue_lifecycle_e2e() {
    let result = tokio::time::timeout(Duration::from_secs(TEST_TIMEOUT_SECS), run_case()).await;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(msg)) => panic!("capability approval e2e failed: {msg}"),
        Err(_) => panic!("capability approval e2e exceeded {TEST_TIMEOUT_SECS}s timeout"),
    }
}

async fn connect_runtime(sock: &Path) -> Result<RuntimeServiceClient<Channel>, String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if sock.exists() {
            if let Ok(ch) = connect_uds_channel(sock).await {
                return Ok(RuntimeServiceClient::new(ch));
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "runtime socket {} not connectable in 10s",
                sock.display()
            ));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn token_rights(token_b64: &str, root_pub: &RootPublicKey) -> Vec<(String, String)> {
    let bytes = decode_base64_url_safe(token_b64).expect("decode token base64");
    let limits = aisle_authz::AuthzLimits::strict();
    let token = Biscuit::from_with_limits(
        &bytes,
        root_pub.as_biscuit_public(),
        &limits.deserialization,
    )
    .expect("parse biscuit");
    let mut auth = AuthorizerBuilder::new()
        .scope(Scope::Authority)
        .set_limits(limits.run)
        .build(&token)
        .expect("authorizer");
    auth.query_all("right($r, $o) <- right($r, $o) trusting authority")
        .expect("query rights")
}

fn has_shell(rights: &[(String, String)]) -> bool {
    rights
        .iter()
        .any(|(r, o)| r == "shell" || r.starts_with("shell:") || o == "shell")
}

async fn next_approval_for(
    stream: &mut tonic::Streaming<admin_pb::WatchEvent>,
    instance_id: &str,
) -> Result<admin_pb::CapabilityApproval, String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return Err(format!(
                "watch stream never delivered CapabilityApproval for {instance_id}"
            ));
        }
        let next = tokio::time::timeout(left, stream.message())
            .await
            .map_err(|_| {
                format!("timed out waiting for Watch CapabilityApproval of {instance_id}")
            })?
            .map_err(|e| format!("watch stream error: {e}"))?
            .ok_or_else(|| "watch stream ended unexpectedly".to_string())?;
        if let Some(admin_pb::watch_event::Event::CapabilityApproval(cap)) = next.event {
            if cap.instance_id == instance_id {
                return Ok(cap);
            }
        }
    }
}

async fn run_case() -> Result<(), String> {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let root = std::fs::canonicalize(tmp.path()).map_err(|e| e.to_string())?;
    let instances = ["cap-inst-a", "cap-inst-b"];
    let (guard, mut admin) =
        DaemonGuard::spawn(&root.join("node"), serde_json::json!({}), &instances).await?;

    let test_result: Result<(), String> = async {
        let root_pub_hex = std::fs::read_to_string(guard.state_dir.join("root_public_key.hex"))
            .map_err(|e| e.to_string())?;
        let root_pub = RootPublicKey::from_hex(root_pub_hex.trim()).map_err(|e| e.to_string())?;
        let ep_json_text = std::fs::read_to_string(guard.state_dir.join("endpoint.json"))
            .map_err(|e| e.to_string())?;
        let ep_json: serde_json::Value =
            serde_json::from_str(&ep_json_text).map_err(|e| e.to_string())?;
        let ep_hex = ep_json
            .get("endpoint_id_hex")
            .and_then(|x| x.as_str())
            .unwrap_or("");
        let node_ep_id = aisle_authz::root::parse_endpoint_id(ep_hex).map_err(|e| e.to_string())?;

        let mut watch_stream = admin
            .watch(Request::new(admin_pb::WatchRequest {
                app_id: String::new(),
                include_logs: true,
                include_build_logs: false,
                include_capability_requests: true,
            }))
            .await
            .map_err(|e| format!("watch rpc failed: {e}"))?
            .into_inner();

        // ---------------- 实例 A：shell + governance 进入待审批队列 ----------------
        let mut rt_a = connect_runtime(&guard.runtime_sock("cap-inst-a")).await?;
        let reg_a = rt_a
            .register_instance(Request::new(rt_pb::RegisterInstanceRequest {
                instance_id: "cap-inst-a".into(),
                service_name: "svc-a".into(),
                app_id: "app-a".into(),
                requested_capabilities: vec![
                    "kv:demo read".into(),
                    "shell shell".into(),
                    "governance admin".into(),
                ],
                placements: vec![],
                revision_name: "rev-1".into(),
                labels: vec![],
            }))
            .await
            .map_err(|e| format!("register A failed: {e}"))?
            .into_inner();

        assert!(
            reg_a
                .pending_capabilities
                .iter()
                .any(|c| c.resource == "shell"),
            "pending_capabilities should expose shell: {:?}",
            reg_a.pending_capabilities
        );
        let init_rights = token_rights(&reg_a.capability_token, &root_pub);
        if has_shell(&init_rights) || init_rights.iter().any(|(r, _)| r.starts_with("governance")) {
            return Err(format!(
                "initial token leaked pending rights: {init_rights:?}"
            ));
        }
        if !init_rights
            .iter()
            .any(|(r, o)| r.starts_with("kv:demo") && o == "read")
        {
            return Err(format!("initial token lost auto kv right: {init_rights:?}"));
        }

        let cap_a = next_approval_for(&mut watch_stream, "cap-inst-a").await?;
        if cap_a.request_id.is_empty()
            || cap_a.app_id != "app-a"
            || cap_a.reason.is_empty()
            || !cap_a.requested.iter().any(|c| c.resource == "shell")
        {
            return Err(format!(
                "invalid CapabilityApproval watch payload: {cap_a:?}"
            ));
        }

        // 未批准前续签也不含 shell / governance。
        let pre_ren = rt_a
            .renew_token(Request::new(rt_pb::RenewTokenRequest {
                instance_id: "cap-inst-a".into(),
                capability_token: reg_a.capability_token.clone(),
            }))
            .await
            .map_err(|e| format!("pre-approve renew failed: {e}"))?
            .into_inner();
        let pre_rights = token_rights(&pre_ren.capability_token, &root_pub);
        if has_shell(&pre_rights) || pre_rights.iter().any(|(r, _)| r.starts_with("governance")) {
            return Err(format!(
                "pre-approval renew leaked pending rights: {pre_rights:?}"
            ));
        }

        // 批准：即便请求 ttl_seconds=3600，裸 shell 上限严格 900s。
        admin
            .decide_capabilities(Request::new(admin_pb::DecideCapabilitiesRequest {
                app_id: String::new(),
                approve: true,
                ttl_seconds: 3600,
                request_id: cap_a.request_id.clone(),
                instance_id: String::new(),
            }))
            .await
            .map_err(|e| format!("approve A failed: {e}"))?;

        let post_ren = rt_a
            .renew_token(Request::new(rt_pb::RenewTokenRequest {
                instance_id: "cap-inst-a".into(),
                capability_token: reg_a.capability_token.clone(),
            }))
            .await
            .map_err(|e| format!("post-approve renew failed: {e}"))?
            .into_inner();
        let post_bytes =
            decode_base64_url_safe(&post_ren.capability_token).map_err(|e| e.to_string())?;
        let shell_claims = verify_capability_token(
            &post_bytes,
            &root_pub,
            &node_ep_id,
            &RevocationSet::new(),
            now_unix_secs(),
            &CapabilityRequest {
                resource: "shell".into(),
                operation: "shell".into(),
            },
        )
        .map_err(|e| format!("renewed token missing approved shell right: {e}"))?;
        let ttl_now = now_unix_secs();
        if shell_claims.expires_at_unix - ttl_now > 900
            || post_ren.expires_at_unix_secs - ttl_now > 900
        {
            return Err(format!(
                "shell TTL exceeded 900s cap: claims_exp={} resp_exp={} now={ttl_now}",
                shell_claims.expires_at_unix, post_ren.expires_at_unix_secs
            ));
        }
        if shell_claims.expires_at_unix <= ttl_now {
            return Err("approved shell token already expired".to_string());
        }

        // 批准时已立即写入 state.caps，ListCapabilities 能看到 shell 权限记录。
        let caps_a = admin
            .list_capabilities(Request::new(admin_pb::ListCapabilitiesRequest {
                instance_id: "cap-inst-a".into(),
            }))
            .await
            .map_err(|e| e.to_string())?
            .into_inner();
        if !caps_a
            .tokens
            .iter()
            .any(|t| t.rights.iter().any(|r| r.starts_with("shell ")))
        {
            return Err(format!(
                "state.caps missing approved shell record: {:?}",
                caps_a.tokens
            ));
        }

        // ---------------- 实例 B：拒绝后保持无 shell 权限且幂等 ----------------
        let mut rt_b = connect_runtime(&guard.runtime_sock("cap-inst-b")).await?;
        let reg_b = rt_b
            .register_instance(Request::new(rt_pb::RegisterInstanceRequest {
                instance_id: "cap-inst-b".into(),
                service_name: "svc-b".into(),
                app_id: "app-b".into(),
                requested_capabilities: vec!["kv:other read".into(), "shell read".into()],
                placements: vec![],
                revision_name: "rev-1".into(),
                labels: vec![],
            }))
            .await
            .map_err(|e| format!("register B failed: {e}"))?
            .into_inner();
        let cap_b = next_approval_for(&mut watch_stream, "cap-inst-b").await?;

        for _ in 0..2 {
            admin
                .decide_capabilities(Request::new(admin_pb::DecideCapabilitiesRequest {
                    app_id: String::new(),
                    approve: false,
                    ttl_seconds: 0,
                    request_id: cap_b.request_id.clone(),
                    instance_id: String::new(),
                }))
                .await
                .map_err(|e| format!("deny B (incl. idempotent repeat) failed: {e}"))?;
        }

        let ren_b = rt_b
            .renew_token(Request::new(rt_pb::RenewTokenRequest {
                instance_id: "cap-inst-b".into(),
                capability_token: reg_b.capability_token.clone(),
            }))
            .await
            .map_err(|e| format!("renew B failed: {e}"))?
            .into_inner();
        let b_rights = token_rights(&ren_b.capability_token, &root_pub);
        if has_shell(&b_rights) || !b_rights.iter().any(|(r, _)| r.starts_with("kv:other")) {
            return Err(format!("denied instance B has wrong rights: {b_rights:?}"));
        }
        let b_tok = decode_base64_url_safe(&ren_b.capability_token).map_err(|e| e.to_string())?;
        if verify_capability_token(
            &b_tok,
            &root_pub,
            &node_ep_id,
            &RevocationSet::new(),
            now_unix_secs(),
            &CapabilityRequest {
                resource: "shell".into(),
                operation: "read".into(),
            },
        )
        .is_ok()
        {
            return Err("denied token unexpectedly verifies shell read".to_string());
        }

        // 参数校验：全空选择器 InvalidArgument；未知具体 request_id NotFound。
        let err_empty = admin
            .decide_capabilities(Request::new(admin_pb::DecideCapabilitiesRequest {
                app_id: String::new(),
                approve: true,
                ttl_seconds: 60,
                request_id: String::new(),
                instance_id: String::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err_empty.code(), Code::InvalidArgument);
        let err_missing = admin
            .decide_capabilities(Request::new(admin_pb::DecideCapabilitiesRequest {
                app_id: String::new(),
                approve: true,
                ttl_seconds: 60,
                request_id: "nonexistent-request-id-12345".into(),
                instance_id: String::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err_missing.code(), Code::NotFound);

        Ok(())
    }
    .await;

    drop(admin);
    guard.terminate_and_wait().await.and(test_result)
}
