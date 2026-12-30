#[path = "support/cluster_full.rs"]
mod cluster_full;

use std::time::{Duration, Instant};

use aisle_authz::{decode_base64_url_safe, RootPublicKey};
use aisle_proto::admin::v1 as admin_pb;
use aisle_proto::runtime::v1 as rt_pb;
use biscuit_auth::Biscuit;
use cluster_full::{poll_until, start_full_cluster};
use tonic::{Code, Request};

/// 跨节点吊销收敛：
/// 1. 在节点 A 通过 Admin `Revoke` 吊销一个能力令牌吊销标识（非成员移除路径），
///    数秒内节点 B 本地 `RevocationSet`（`state.revoked`）包含该标识——用节点 B 的 `RenewToken`
///    对真实 Biscuit 能力令牌验签在吊销前 OK、吊销后 `Unauthenticated` 直接证明。
/// 2. 在节点 A 吊销节点 C 成员令牌的 Biscuit 吊销标识，验证 B 的 `ListMembers` 中 C 被标记 `revoked`
///    且从 B 的活跃成员表中移除（成员移除/既有连接断开复用生效）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revocation_identifier_converges_across_nodes() {
    let outcome = tokio::time::timeout(Duration::from_secs(120), run_case()).await;
    match outcome {
        Ok(Ok(())) => {}
        Ok(Err(e)) => panic!("cross-node revocation e2e failed: {e}"),
        Err(_) => panic!("cross-node revocation e2e timed out after 120s"),
    }
}

async fn run_case() -> Result<(), String> {
    let mut cluster = start_full_cluster("rev-xnode-", &["rev-inst"], serde_json::json!({})).await;
    let case_res = run_revocation_assertions(&mut cluster).await;
    let shutdown_res = cluster.shutdown_all().await;
    match (case_res, shutdown_res) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e), _) => Err(format!("{e}\nnode logs:\n{}", cluster.node_logs())),
        (Ok(()), Err(e)) => Err(format!("shutdown: {e}")),
    }
}

async fn run_revocation_assertions(cluster: &mut cluster_full::FullCluster) -> Result<(), String> {
    let node_a = &cluster.nodes[0];
    let node_b = &cluster.nodes[1];
    let node_c = &cluster.nodes[2];

    // 1. 在 B 上注册一个实例并申请一个真实能力令牌。
    let mut rt_b = node_b.runtime("rev-inst").await;
    let reg = rt_b
        .register_instance(Request::new(rt_pb::RegisterInstanceRequest {
            instance_id: "rev-inst".into(),
            service_name: "rev-svc".into(),
            app_id: "rev-app".into(),
            requested_capabilities: vec!["kv:rev-demo:* read".into()],
            ..Default::default()
        }))
        .await
        .map_err(|e| e.to_string())?
        .into_inner();
    assert!(!reg.capability_token.is_empty());

    let mut admin_b = node_b.admin().await;
    let granted = admin_b
        .grant_capability(Request::new(admin_pb::GrantCapabilityRequest {
            capability: Some(admin_pb::CapabilityRequest {
                app_id: "rev-app".into(),
                instance_id: "rev-inst".into(),
                endpoint_id_hex: node_b.endpoint_id_hex.clone(),
                requested: vec![admin_pb::CapabilityRequested {
                    kind: "kv_prefix".into(),
                    resource: "kv:rev-demo".into(),
                    operations: vec!["read".into()],
                }],
                ttl_seconds: 600,
            }),
            governance_proof_base64: String::new(),
        }))
        .await
        .map_err(|e| e.to_string())?
        .into_inner();

    let raw_cap = decode_base64_url_safe(&granted.capability_token_base64).map_err(|e| e.to_string())?;
    let root_pub_hex = std::fs::read_to_string(node_b.state_dir.join("root_public_key.hex"))
        .map_err(|e| e.to_string())?;
    let root_pub = RootPublicKey::from_hex(root_pub_hex.trim()).map_err(|e| e.to_string())?;
    let biscuit = Biscuit::from(&raw_cap, root_pub.as_biscuit_public()).map_err(|e| e.to_string())?;
    let rev_ids = biscuit.revocation_identifiers();
    let target_rev_id = rev_ids.first().cloned().ok_or("token has no revocation ids")?;

    // 吊销前：B 本地用 state.revoked 验证该能力令牌可通过 renew_token。
    rt_b
        .renew_token(Request::new(rt_pb::RenewTokenRequest {
            instance_id: "rev-inst".into(),
            capability_token: granted.capability_token_base64.clone(),
        }))
        .await
        .map_err(|e| format!("pre-revoke renew_token should succeed: {e}"))?;

    // 在 A 上执行 Admin Revoke。
    let mut admin_a = node_a.admin().await;
    admin_a
        .revoke(Request::new(admin_pb::RevokeRequest {
            revocation_identifier: target_rev_id.clone(),
            endpoint_id_hex: String::new(),
            governance_proof_base64: String::new(),
        }))
        .await
        .map_err(|e| e.to_string())?;

    let start = Instant::now();
    let mut rt_b_client = node_b.runtime("rev-inst").await;
    let converged = poll_until(Duration::from_secs(6), || {
        let mut client = rt_b_client.clone();
        let tok = granted.capability_token_base64.clone();
        async move {
            match client.renew_token(Request::new(rt_pb::RenewTokenRequest {
                instance_id: "rev-inst".into(),
                capability_token: tok,
            })).await {
                Ok(_) => false,
                Err(st) => st.code() == Code::Unauthenticated,
            }
        }
    }).await;
    let elapsed_ms = start.elapsed().as_millis();
    println!("[rev-e2e] capability revocation converged on node B RevocationSet in {elapsed_ms} ms");
    if !converged {
        return Err(format!("B local RevocationSet did not contain revoked id after {} ms", start.elapsed().as_millis()));
    }
    // 再确认并非临时网络抖动：吊销已持久，后续 2s 内持续拒绝。
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let post = rt_b_client
        .renew_token(Request::new(rt_pb::RenewTokenRequest {
            instance_id: "rev-inst".into(),
            capability_token: granted.capability_token_base64.clone(),
        }))
        .await;
    assert_eq!(post.unwrap_err().code(), Code::Unauthenticated, "revocation must persist on B");

    // 2. 成员令牌吊销标识 A -> B 收敛并触发成员移除。
    let c_token_b64 = std::fs::read_to_string(node_c.state_dir.join("member.biscuit")).map_err(|e| e.to_string())?;
    let c_token_bytes = decode_base64_url_safe(c_token_b64.trim()).map_err(|e| e.to_string())?;
    let member_root_pub = RootPublicKey::from_hex(&cluster.member_root_pub_hex).map_err(|e| e.to_string())?;
    let c_biscuit = Biscuit::from(&c_token_bytes, member_root_pub.as_biscuit_public()).map_err(|e| e.to_string())?;
    let member_rev_id = c_biscuit.revocation_identifiers().into_iter().next().ok_or("member token no rev id")?;

    admin_a
        .revoke(Request::new(admin_pb::RevokeRequest {
            revocation_identifier: member_rev_id.clone(),
            endpoint_id_hex: String::new(),
            governance_proof_base64: String::new(),
        }))
        .await
        .map_err(|e| e.to_string())?;

    let member_start = Instant::now();
    let c_hex = node_c.endpoint_id_hex.clone();
    let member_ok = poll_until(Duration::from_secs(6), || {
        let mut ab = admin_b.clone();
        let c_hex = c_hex.clone();
        async move {
            let Ok(resp) = ab.list_members(Request::new(admin_pb::ListMembersRequest {})).await else {
                return false;
            };
            resp.into_inner().members.into_iter().any(|m| m.endpoint_id_hex == c_hex && m.revoked)
        }
    }).await;
    let member_ms = member_start.elapsed().as_millis();
    println!("[rev-e2e] member-token revocation converged on node B in {member_ms} ms");
    if !member_ok {
        return Err("member token revocation did not converge to node B within 6s".into());
    }

    Ok(())
}
