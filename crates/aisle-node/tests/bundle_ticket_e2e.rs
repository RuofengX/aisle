#[path = "support/e2e_util.rs"]
mod e2e_util;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use aisle_authz::{encode_token_base64, issue_member_token, RootKey};
use aisle_net::blobs::{BlobNode, MemberBlobPolicy};
use aisle_net::discovery::EndpointConfig as NetEndpointConfig;
use aisle_net::membership::{MemberRecord, Membership, MembershipHooks};
use aisle_proto::admin::v1 as admin_pb;
use e2e_util::{init_repo, make_signed_case, raw_minisign_pubkey_hex, DaemonGuard};
use iroh::protocol::Router;
use minisign::{KeyAlgorithm, KeyPair};
use tonic::{Code, Request};

const TEST_TIMEOUT_SECS: u64 = 180;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bundle_ticket_cross_machine_pull_and_rejection_e2e() {
    let result = tokio::time::timeout(Duration::from_secs(TEST_TIMEOUT_SECS), run_case()).await;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(msg)) => panic!("bundle_ticket e2e failed: {msg}"),
        Err(_) => panic!("bundle_ticket e2e exceeded {TEST_TIMEOUT_SECS}s timeout"),
    }
}

async fn run_case() -> Result<(), String> {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let root = fs::canonicalize(tmp.path()).map_err(|e| e.to_string())?;
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;

    // 1. 上游 provider：独立 iroh Endpoint + BlobNode（不与 B 共享文件系统读取路径）。
    let provider_membership = Arc::new(Membership::new());
    let provider_secret = iroh::SecretKey::generate();
    let provider_ep_id = provider_secret.public();
    let ep_cfg = NetEndpointConfig {
        bind_socket: Some("127.0.0.1:0".to_string()),
        loopback_only: true,
        allow_n0_public_services: false,
        disable_portmapper: true,
        ..Default::default()
    };
    let provider_aisle_ep = ep_cfg
        .bind(
            Some(provider_secret.clone()),
            Some(MembershipHooks::new(provider_membership.clone())),
        )
        .await
        .map_err(|e| format!("bind provider endpoint failed: {e}"))?;

    let provider_blob_dir = root.join("provider-blobs");
    fs::create_dir_all(&provider_blob_dir).map_err(|e| e.to_string())?;
    fs::set_permissions(&provider_blob_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| e.to_string())?;
    let provider_blobs = Arc::new(
        BlobNode::open(
            &provider_blob_dir,
            provider_aisle_ep.endpoint.clone(),
            Some(provider_membership.clone()),
            Arc::new(MemberBlobPolicy),
        )
        .await
        .map_err(|e| format!("open provider BlobNode failed: {e}"))?,
    );
    let provider_router = Router::builder(provider_aisle_ep.endpoint.clone())
        .accept(BlobNode::alpn(), provider_blobs.protocol())
        .spawn();

    // 2. 有效 bundle 与“内容不同”的篡改 bundle 分别放入 provider blob store。
    let kp = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
    let trusted_hex = raw_minisign_pubkey_hex(&kp);
    let repo = root.join("provider-src");
    init_repo(&repo, "rev-ticket-marker", "ticketapp");
    let case = make_signed_case(
        &repo,
        &root.join("provider-bundle-dir"),
        "valid",
        "ticketapp",
        "0.1.0",
        1001,
        &kp,
    );

    let valid_ticket = provider_blobs
        .put_bytes(&case.bundle_bytes, b"release-valid")
        .await
        .map_err(|e| e.to_string())?
        .to_string();
    let mut tampered_bytes = case.bundle_bytes.clone();
    let mid = tampered_bytes.len() / 2;
    tampered_bytes[mid] ^= 0x5a;
    let tampered_ticket = provider_blobs
        .put_bytes(&tampered_bytes, b"release-tampered")
        .await
        .map_err(|e| e.to_string())?
        .to_string();

    // 3. 共享成员根签发给 provider 的成员令牌放进 members_dir，让 B 启动时把 provider 认定为成员。
    let member_root = RootKey::generate();
    let member_root_hex = member_root.public().to_hex().map_err(|e| e.to_string())?;
    let members_dir = root.join("members");
    fs::create_dir_all(&members_dir).map_err(|e| e.to_string())?;
    fs::set_permissions(&members_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| e.to_string())?;
    let provider_member_tok = issue_member_token(
        &member_root,
        &provider_ep_id,
        Some("blob-provider"),
        &["dev"],
        e2e_util::now_unix_secs(),
        3600,
    )
    .map_err(|e| e.to_string())?;
    let provider_member_b64 =
        encode_token_base64(&provider_member_tok).map_err(|e| e.to_string())?;
    aisle_authz::keywrap::write_secret_file_atomic(
        &members_dir.join("provider.biscuit"),
        provider_member_b64.as_bytes(),
    )
    .map_err(|e| format!("write provider member token failed: {e}"))?;

    let extra_cfg = serde_json::json!({
        "members_dir": members_dir,
        "root_public_key_hex": member_root_hex,
        "trusted_publisher_keys": [trusted_hex],
    });
    let (guard, mut admin) =
        DaemonGuard::spawn(&root.join("node-b"), extra_cfg, &["default"]).await?;

    // 把 B 的 EndpointId 加入 provider 成员表，使 provider 放行 B 的 iroh-blobs 拉取。
    let b_status = admin
        .get_status(Request::new(admin_pb::GetStatusRequest {}))
        .await
        .map_err(|e| e.to_string())?
        .into_inner();
    let b_node_id = aisle_authz::root::parse_endpoint_id(&b_status.endpoint_id_hex)
        .map_err(|e| e.to_string())?;
    provider_membership
        .insert_preverified(MemberRecord {
            node: b_node_id,
            token: b"b-member-token".to_vec(),
            groups: vec!["dev".to_string()],
            expires_at: None,
            revocation_ids: Vec::new(),
        })
        .map_err(|_| "insert B into provider membership failed")?;

    let test_result: Result<(), String> = async {
    // 4. 负向一：非法 ticket 字符串 -> InvalidArgument，B 无 Ready Revision。
    let bad_str_req = case.publish_req("", "definitely-not-a-blob-ticket");
    let err_str = admin
        .publish_app(Request::new(bad_str_req))
        .await
        .expect_err("malformed bundle_ticket must fail");
    if err_str.code() != Code::InvalidArgument {
        return Err(format!("expected InvalidArgument for malformed ticket, got {err_str:?}"));
    }

    // 5. 负向二：ticket 指向内容不同的 blob（哈希与签名描述不符）-> 非 OK，绝不进入构建/启动。
    let err_tamper = admin
        .publish_app(Request::new(case.publish_req("", &tampered_ticket)))
        .await
        .expect_err("hash mismatch ticket content must be rejected");
    if !matches!(err_tamper.code(), Code::PermissionDenied | Code::InvalidArgument) {
        return Err(format!("unexpected tampered ticket status: {err_tamper:?}"));
    }

    // SubmitRelease 同样透传 bundle_ticket 并拒绝哈希不符内容。
    let sr = admin
        .submit_release(Request::new(admin_pb::SubmitReleaseRequest {
            release_descriptor_json: case.descriptor_bytes.clone(),
            minisig: case.minisig.clone(),
            compose_desired_state_json: case.compose_json.clone(),
            app_id: case.descriptor.app_id.clone(),
            version: case.descriptor.version.clone(),
            revision_seq: case.descriptor.revision_seq,
            commit_oid: case.descriptor.commit_oid.clone(),
            source_blob_hash_hex: case.descriptor.source_blob_hash.clone(),
            vendor_blob_hash_hex: String::new(),
            build_digest_hex: case.descriptor.build_digest.clone(),
            source_bundle_path: String::new(),
            bundle_ticket: tampered_ticket.clone(),
        }))
        .await
        .map_err(|e| e.to_string())?
        .into_inner();
    if sr.accepted || !sr.rejection_reason.contains("PermissionDenied") {
        return Err(format!("SubmitRelease with mismatched ticket should fail with PermissionDenied reason, got accepted={} reason={}", sr.accepted, sr.rejection_reason));
    }

    let status_neg = admin
        .get_apps_status(Request::new(admin_pb::AppsStatusRequest::default()))
        .await
        .map_err(|e| e.to_string())?
        .into_inner();
    let any_ready = status_neg.apps.iter().any(|a| a.revisions.iter().any(|r| r.status == "Ready"));
    let any_proc = !e2e_util::pids_with_exe_under(&guard.data_dir.join("revisions")).is_empty();
    if any_ready || !status_neg.apps.is_empty() || any_proc {
        return Err("rejected bundle_ticket requests leaked revisions or processes".to_string());
    }

    // 6. 正向：删除 provider 本地 bundle 文件（B 也未拿到任何路径），只凭 BlobTicket 跨 iroh 拉取。
    fs::remove_file(&case.bundle_path).map_err(|e| e.to_string())?;
    assert!(!case.bundle_path.exists());
    let reply = admin
        .publish_app(Request::new(case.publish_req("", &valid_ticket)))
        .await
        .map_err(|e| e.to_string())?
        .into_inner();
    if reply.app_id != "ticketapp" || reply.revision_names.len() != 1 || reply.wait_required {
        return Err(format!("unexpected publish reply via ticket: {reply:?}"));
    }
    let rev_name = reply.revision_names[0].clone();
    let apps = admin
        .get_apps_status(Request::new(admin_pb::AppsStatusRequest { app: "ticketapp".into() }))
        .await
        .map_err(|e| e.to_string())?
        .into_inner();
    let entry = apps.apps.iter().find(|a| a.app_id == "ticketapp")
        .ok_or("ticketapp missing in AppsStatus")?;
    let rev_st = entry.revisions.iter().find(|r| r.revision_name == rev_name)
        .ok_or("ticket revision missing")?;
    if rev_st.status != "Ready" || rev_st.replicas_assigned < 1 {
        return Err(format!("ticket revision not Ready: {rev_st:?}"));
    }

    let private_copy = guard
        .data_dir
        .join("publish")
        .join("ticketapp")
        .join("1001")
        .join("source.bundle");
    let copied = fs::read(&private_copy).map_err(|e| format!("private bundle missing: {e}"))?;
    if copied != case.bundle_bytes {
        return Err("B private bundle bytes differ from original bundle".to_string());
    }

    let st = admin
        .get_status(Request::new(admin_pb::GetStatusRequest {}))
        .await
        .map_err(|e| e.to_string())?
        .into_inner();
    if st.http_ingress_addr.is_empty() {
        return Err("http_ingress_addr empty".to_string());
    }
    let http_client = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(10)).build().unwrap();
    let resp = http_client
        .get(format!("http://{}/ticketapp/api/", st.http_ingress_addr))
        .send()
        .await
        .map_err(|e| format!("ingress GET failed: {e}"))?;
    let code = resp.status().as_u16();
    let body = resp.text().await.unwrap_or_default();
    if code != 200 || !body.contains("MARKER=rev-ticket-marker") {
        return Err(format!("ingress check failed: status={code} body={body}"));
    }
    Ok(())
    }.await;

    let term_res = guard.terminate_and_wait().await;
    let _ = provider_router.shutdown().await;
    drop(provider_router);
    if let Ok(bn) = Arc::try_unwrap(provider_blobs) {
        let _ = tokio::time::timeout(Duration::from_secs(5), bn.shutdown()).await;
    }
    provider_aisle_ep.endpoint.close().await;
    test_result.and(term_res)
}
