#[path = "support/e2e_util.rs"]
mod e2e_util;
#[path = "support/cluster_full.rs"]
mod cluster_full;

use std::collections::BTreeSet;
use std::fs;
use std::time::{Duration, Instant};

use aisle_node::desired_sync::compute_placement_set;
use aisle_proto::admin::v1 as admin_pb;
use cluster_full::{poll_until, start_full_cluster};
use e2e_util::{generate_lockfile, git, head_oid, make_signed_case, raw_minisign_pubkey_hex};
use minisign::{KeyAlgorithm, KeyPair};
use tonic::Request;

const APP_ID: &str = "xplace";

fn write_compose_with_deploy(repo: &std::path::Path, app_id: &str, marker: &str, deploy_yaml: &str) {
    e2e_util::write_fixture_source(repo, marker, app_id, "");
    // 在 services.api 下插入标准 Compose deploy 配置。
    let base = fs::read_to_string(repo.join("compose.yaml")).unwrap();
    let mut out = String::new();
    for line in base.lines() {
        out.push_str(line);
        out.push('\n');
        if line.trim() == "x-aisle:" {
            for dl in deploy_yaml.lines() {
                out.push_str("    ");
                out.push_str(dl);
                out.push('\n');
            }
        }
    }
    fs::write(repo.join("compose.yaml"), out).unwrap();
    generate_lockfile(repo);
}

/// 跨节点发布期望状态同步与放置收敛：
/// 场景 1：`replicas = 2` 无约束，在节点 A 真实发布，期望放置集合大小 2 且含 origin A；
///   另一个目标成员通过 `bundle_ticket` 跨 iroh-blobs 拉取并离线构建拉起 Ready，未放置节点不拉起；
///   `DownApp` 同步后全部节点实例停止、无孤儿进程。
/// 场景 2：`replicas = 1` + `node.labels.zone == solo` 约束（只有 C 设置 `zone=solo`），
///   验证 `node_labels` 跨节点同步后非 origin 的 C 单独收敛 Ready、其它非目标节点不运行。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_node_desired_publish_placement_and_down() {
    let result = tokio::time::timeout(Duration::from_secs(240), run_case()).await;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => panic!("cross-node desired publish e2e failed: {e}"),
        Err(_) => panic!("cross-node desired publish e2e timed out after 240s"),
    }
}

async fn run_case() -> Result<(), String> {
    let kp = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
    let trusted_hex = raw_minisign_pubkey_hex(&kp);
    let mut cluster = start_full_cluster(
        "pub-xnode-",
        &["default"],
        serde_json::json!({ "trusted_publisher_keys": [trusted_hex] }),
    )
    .await;

    let case_res = run_publish_assertions(&mut cluster, &kp).await;
    let shutdown_res = cluster.shutdown_all().await;
    match (case_res, shutdown_res) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(e), _) => Err(format!("{e}\nnode logs:\n{}", cluster.node_logs())),
        (Ok(()), Err(e)) => Err(format!("shutdown: {e}")),
    }
}

async fn run_publish_assertions(
    cluster: &mut cluster_full::FullCluster,
    kp: &KeyPair,
) -> Result<(), String> {
    let work_root = cluster.root.join("client-src");
    let repo = work_root.join("repo");
    e2e_util::init_repo(&repo, "init", APP_ID);

    let node_a = &cluster.nodes[0];
    let mut admin_a = node_a.admin().await;

    // ===== 场景 1：replicas = 2，origin 保留 + 确定性 R 个目标节点 =====
    write_compose_with_deploy(&repo, APP_ID, "marker-v1", "deploy:\n  replicas: 2");
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "v1"]);
    let _ = head_oid(&repo);

    let case1 = make_signed_case(&repo, &work_root.join("bundles"), "v1", APP_ID, "0.1.0", 1, kp);
    let publish_start = Instant::now();
    let reply1 = admin_a
        .publish_app(Request::new(case1.publish_req(case1.bundle_path.to_str().unwrap(), "")))
        .await
        .map_err(|e| format!("origin publish_app failed: {e}"))?
        .into_inner();
    let rev_name1 = reply1.revision_names.first().cloned().ok_or("origin no revision name")?;

    // 期望放置集合：按 spec 独立计算（3 个成员排序取前 2，origin 不在前 2 则替换最后一个）。
    let mut sorted_hex: Vec<String> = cluster.nodes.iter().map(|n| n.endpoint_id_hex.clone()).collect();
    sorted_hex.sort();
    let mut expected_nodes: BTreeSet<String> = sorted_hex.iter().take(2).cloned().collect();
    if !expected_nodes.contains(&node_a.endpoint_id_hex) {
        if let Some(last) = expected_nodes.iter().next_back().cloned() {
            expected_nodes.remove(&last);
        }
        expected_nodes.insert(node_a.endpoint_id_hex.clone());
    }
    // 同时与库内纯函数核对。
    let lib_set = compute_placement_set(
        &node_a.endpoint_id_hex,
        &node_a.endpoint_id_hex,
        Some(aisle_publish::compose::Replicas::Absolute(2)),
        &[],
        &sorted_hex,
        &|_| Default::default(),
    );
    assert_eq!(lib_set, expected_nodes, "pure placement matches independent spec calc");

    // 非 origin 的目标节点 Ready。
    for n in &cluster.nodes {
        let is_placed = expected_nodes.contains(&n.endpoint_id_hex);
        if is_placed && n.endpoint_id_hex != node_a.endpoint_id_hex {
            let admin_client = n.admin().await;
            let ready_ok = poll_until(Duration::from_secs(60), || {
                let mut admin = admin_client.clone();
                let app = APP_ID.to_string();
                let rev = rev_name1.clone();
                async move {
                    admin.get_apps_status(Request::new(admin_pb::AppsStatusRequest { app })).await
                        .ok()
                        .is_some_and(|r| r.into_inner().apps.iter().any(|a| a.app_id == APP_ID && a.revisions.iter().any(|r| r.revision_name == rev && r.status == "Ready")))
                }
            }).await;
            if !ready_ok {
                return Err(format!("target node {} did not become Ready within 60s", n.endpoint_id_hex));
            }
        }
    }
    let placed_converge_ms = publish_start.elapsed().as_millis();
    println!("[pub-e2e] replicas=2 expected placed nodes={} converged Ready on non-origin target(s) in {} ms", expected_nodes.len(), placed_converge_ms);

    for n in &cluster.nodes {
        let admin = n.admin().await;
        let mut admin = admin;
        let status = admin.get_apps_status(Request::new(admin_pb::AppsStatusRequest { app: APP_ID.into() })).await
            .map_err(|e| e.to_string())?.into_inner();
        let has_ready = status.apps.iter().any(|a| a.revisions.iter().any(|r| r.status == "Ready"));
        let in_expected = expected_nodes.contains(&n.endpoint_id_hex);
        if in_expected {
            if !has_ready {
                return Err(format!("expected placed node {} missing Ready revision", n.endpoint_id_hex));
            }
        } else {
            if has_ready || !n.leftover_app_pids().is_empty() {
                return Err(format!("non-placed node {} unexpectedly runs app (ready={has_ready}, pids={:?})", n.endpoint_id_hex, n.leftover_app_pids()));
            }
        }
    }

    // DownApp 同步停止全部节点托管实例。
    let down_start = Instant::now();
    admin_a
        .down_app(Request::new(admin_pb::AppDownRequest {
            compose_path: String::new(),
            app: APP_ID.into(),
            purge_data: false,
        }))
        .await
        .map_err(|e| format!("origin down_app failed: {e}"))?;

    let down_ok = poll_until(Duration::from_secs(30), || {
        let nodes: Vec<_> = cluster.nodes.iter().map(|n| (n.admin_socket.clone(), n.leftover_app_pids())).collect();
        async move {
            for (sock, pids) in &nodes {
                if !pids.is_empty() {
                    return false;
                }
                let Ok(ch) = cluster_full::connect_uds(sock).await else { return false };
                let mut admin = admin_pb::admin_service_client::AdminServiceClient::new(ch);
                match admin.get_apps_status(Request::new(admin_pb::AppsStatusRequest { app: APP_ID.into() })).await {
                    Ok(r) => {
                        if r.into_inner().apps.iter().any(|a| a.revisions.iter().any(|r| r.status == "Ready")) {
                            return false;
                        }
                    }
                    Err(_) => return false,
                }
            }
            true
        }
    }).await;
    let down_ms = down_start.elapsed().as_millis();
    println!("[pub-e2e] DownApp propagated and stopped all instances in {down_ms} ms");
    if !down_ok {
        return Err("DownApp did not stop all nodes' instances within 30s".into());
    }

    // ===== 场景 2：label constraints（node.labels.zone == solo）+ replicas = 1 =====
    // 只给节点 C（index 2）设置 zone=solo；origin A 与节点 B 无该标签。
    for i in 0..3usize {
        let mut admin = cluster.nodes[i].admin().await;
        let labels = if i == 2 {
            std::collections::BTreeMap::from([("zone".to_string(), "solo".to_string())])
        } else {
            std::collections::BTreeMap::from([("zone".to_string(), "other".to_string())])
        };
        admin.node_label_set(Request::new(admin_pb::NodeLabelSetRequest {
            labels,
            remove_keys: vec![],
        })).await.map_err(|e| format!("node_label_set node {i} failed: {e}"))?;
    }
    // 等 node_labels 通过 LoroStore 同步到其它节点（后台每 1.5s 写 + 每次写立即广播）。
    tokio::time::sleep(Duration::from_secs(2)).await;

    write_compose_with_deploy(
        &repo,
        APP_ID,
        "marker-v2-constrained",
        "deploy:\n  replicas: 1\n  placement:\n    constraints:\n      - \"node.labels.zone == solo\"",
    );
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "v2-constrained"]);
    let case2 = make_signed_case(&repo, &work_root.join("bundles"), "v2", APP_ID, "0.2.0", 2, kp);

    // origin A 本地执行发布（PublishManager 本地不筛 placement，origin 已有 Ready）；
    // 期望跨节点收敛放置集合只含 C：其它非 origin 节点 B 不拉起。
    admin_a
        .publish_app(Request::new(case2.publish_req(case2.bundle_path.to_str().unwrap(), "")))
        .await
        .map_err(|e| format!("origin v2 constrained publish failed: {e}"))?;

    let node_c = &cluster.nodes[2];
    let node_b = &cluster.nodes[1];
    let admin_c_client = node_c.admin().await;
    let rev_name2 = case2_rev(&case2);
    let c_ready = poll_until(Duration::from_secs(60), || {
        let mut admin = admin_c_client.clone();
        let rev_name2 = rev_name2.clone();
        async move {
            admin.get_apps_status(Request::new(admin_pb::AppsStatusRequest { app: APP_ID.into() })).await
                .ok()
                .is_some_and(|r| r.into_inner().apps.iter().any(|a| a.revisions.iter().any(|r| r.revision_name == rev_name2 && r.status == "Ready")))
        }
    }).await;
    if !c_ready {
        return Err("constrained node C did not converge to Ready within 60s".into());
    }

    // 给节点 B 留足多个收敛周期确认它未因同步通道拉起副本（B 本地非 origin 且无标签）。
    tokio::time::sleep(Duration::from_secs(4)).await;
    let mut admin_b = node_b.admin().await;
    let b_status = admin_b.get_apps_status(Request::new(admin_pb::AppsStatusRequest { app: APP_ID.into() })).await
        .map_err(|e| e.to_string())?.into_inner();
    let b_has_v2 = b_status.apps.iter().any(|a| a.revisions.iter().any(|r| r.status == "Ready" && r.revision_name == rev_name2));
    if b_has_v2 || !node_b.leftover_app_pids().is_empty() {
        return Err(format!("non-constrained node B should not run constrained v2 (b_has_v2={b_has_v2}, pids={:?})", node_b.leftover_app_pids()));
    }

    admin_a
        .down_app(Request::new(admin_pb::AppDownRequest {
            compose_path: String::new(),
            app: APP_ID.into(),
            purge_data: false,
        })).await.map_err(|e| e.to_string())?;
    let all_down = poll_until(Duration::from_secs(30), || {
        let nodes: Vec<_> = cluster.nodes.iter().map(|n| (n.admin_socket.clone(), n.leftover_app_pids())).collect();
        async move {
            for (sock, pids) in &nodes {
                if !pids.is_empty() {
                    return false;
                }
                let Ok(ch) = cluster_full::connect_uds(sock).await else { return false };
                let mut admin = admin_pb::admin_service_client::AdminServiceClient::new(ch);
                match admin.get_apps_status(Request::new(admin_pb::AppsStatusRequest { app: APP_ID.into() })).await {
                    Ok(r) => if r.into_inner().apps.iter().any(|a| a.revisions.iter().any(|r| r.status == "Ready")) { return false },
                    Err(_) => return false,
                }
            }
            true
        }
    }).await;
    if !all_down {
        return Err("scenario 2 DownApp did not clean C within 30s".into());
    }

    Ok(())
}

fn case2_rev(case: &e2e_util::SignedCase) -> String {
    aisle_publish::revision::RevisionName::new(&case.descriptor.commit_oid, &case.descriptor.build_digest).0
}
