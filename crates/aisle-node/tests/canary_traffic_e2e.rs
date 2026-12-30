#[path = "support/e2e_util.rs"]
mod e2e_util;

use std::fs;
use std::time::Duration;

use aisle_proto::admin::v1 as admin_pb;
use e2e_util::{commit_source, init_repo, make_signed_case, raw_minisign_pubkey_hex, DaemonGuard};
use minisign::{KeyAlgorithm, KeyPair};
use tonic::Request;

const TEST_TIMEOUT_SECS: u64 = 240;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_canary_traffic_weights_and_rollback_e2e() {
    let result = tokio::time::timeout(Duration::from_secs(TEST_TIMEOUT_SECS), run_case()).await;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(msg)) => panic!("canary traffic e2e failed: {msg}"),
        Err(_) => panic!("canary traffic e2e exceeded {TEST_TIMEOUT_SECS}s timeout"),
    }
}

async fn run_case() -> Result<(), String> {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let root = fs::canonicalize(tmp.path()).map_err(|e| e.to_string())?;

    let kp = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
    let trusted_hex = raw_minisign_pubkey_hex(&kp);
    let extra_cfg = serde_json::json!({ "trusted_publisher_keys": [trusted_hex] });
    let (guard, mut admin) =
        DaemonGuard::spawn(&root.join("node"), extra_cfg, &["default"]).await?;

    let test_result: Result<(), String> = async {
        let repo = root.join("canary-src");
        init_repo(&repo, "rev1-marker", "canaryapp");
        let case1 = make_signed_case(&repo, &root.join("bundles"), "rev1", "canaryapp", "0.1.0", 2001, &kp);

        let reply1 = admin
            .publish_app(Request::new(case1.publish_req(&case1.bundle_path.to_string_lossy(), "")))
            .await
            .map_err(|e| format!("publish rev1 failed: {e}"))?
            .into_inner();
        let rev1_name = reply1.revision_names.first().cloned().ok_or("rev1 name missing")?;

        let st = admin
            .get_status(Request::new(admin_pb::GetStatusRequest {}))
            .await
            .map_err(|e| e.to_string())?
            .into_inner();
        let base_url = format!("http://{}/canaryapp/api/", st.http_ingress_addr);
        let http = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(10)).build().unwrap();

        let apps1 = admin
            .get_apps_status(Request::new(admin_pb::AppsStatusRequest { app: "canaryapp".into() }))
            .await
            .map_err(|e| e.to_string())?
            .into_inner();
        let e1 = apps1.apps.iter().find(|a| a.app_id == "canaryapp").ok_or("app status missing after rev1")?;
        if e1.traffic_percent.get(&rev1_name).copied() != Some(100) {
            return Err(format!("rev1 initial traffic should be 100, got {:?}", e1.traffic_percent));
        }

        // 发布 rev2 并在 compose 声明首次灰度：新 Revision 30%，rev1 70%。
        let traffic_yaml = format!(
            "traffic:\n  - percent: 70\n    revisionName: \"{rev1_name}\"\n  - percent: 30\n    latestRevision: true"
        );
        commit_source(&repo, "rev2-marker", "canaryapp", &traffic_yaml);
        let case2 = make_signed_case(&repo, &root.join("bundles"), "rev2", "canaryapp", "0.2.0", 2002, &kp);
        let reply2 = admin
            .publish_app(Request::new(case2.publish_req(&case2.bundle_path.to_string_lossy(), "")))
            .await
            .map_err(|e| format!("publish rev2 with canary traffic failed: {e}"))?
            .into_inner();
        let rev2_name = reply2.revision_names.first().cloned().ok_or("rev2 name missing")?;

        let apps2 = admin
            .get_apps_status(Request::new(admin_pb::AppsStatusRequest { app: "canaryapp".into() }))
            .await
            .map_err(|e| e.to_string())?
            .into_inner();
        let e2 = apps2.apps.iter().find(|a| a.app_id == "canaryapp").ok_or("app status missing after rev2")?;
        let w1 = e2.traffic_percent.get(&rev1_name).copied().unwrap_or(0);
        let w2 = e2.traffic_percent.get(&rev2_name).copied().unwrap_or(0);
        if w1 != 70 || w2 != 30 {
            return Err(format!("expected traffic weights rev1=70 rev2=30, got {:?}", e2.traffic_percent));
        }

        let mut c1 = 0usize;
        let mut c2 = 0usize;
        for _ in 0..100 {
            let resp = http.get(&base_url).send().await.map_err(|e| format!("ingress request failed: {e}"))?;
            if resp.status().as_u16() != 200 {
                return Err(format!("ingress non-200 status: {}", resp.status()));
            }
            let body = resp.text().await.map_err(|e| e.to_string())?;
            if body.contains("MARKER=rev1-marker") {
                c1 += 1;
            } else if body.contains("MARKER=rev2-marker") {
                c2 += 1;
            } else {
                return Err(format!("unexpected ingress body: {body}"));
            }
        }
        if c1 == 0 || c2 == 0 || c1 + c2 != 100 {
            return Err(format!("unexpected canary request distribution: rev1={c1} rev2={c2}"));
        }

        // RollbackApp 回 rev1，确认 100% 回到旧版。
        let rb = admin
            .rollback_app(Request::new(admin_pb::AppRollbackRequest {
                app: "canaryapp".into(),
                revision_name: rev1_name.clone(),
            }))
            .await
            .map_err(|e| format!("rollback_app failed: {e}"))?
            .into_inner();
        if rb.active_revision != rev1_name || rb.traffic_percent.get(&rev1_name).copied() != Some(100) {
            return Err(format!("unexpected rollback reply: {rb:?}"));
        }
        for _ in 0..20 {
            let resp = http.get(&base_url).send().await.map_err(|e| format!("post-rollback GET failed: {e}"))?;
            let status = resp.status().as_u16();
            let body = resp.text().await.map_err(|e| e.to_string())?;
            if status != 200 || !body.contains("MARKER=rev1-marker") || body.contains("MARKER=rev2-marker") {
                return Err(format!("post-rollback traffic not 100% rev1: {body}"));
            }
        }

        let apps3 = admin
            .get_apps_status(Request::new(admin_pb::AppsStatusRequest { app: "canaryapp".into() }))
            .await
            .map_err(|e| e.to_string())?
            .into_inner();
        let e3 = apps3.apps.iter().find(|a| a.app_id == "canaryapp").ok_or("app status missing after rollback")?;
        if e3.traffic_percent.get(&rev1_name).copied() != Some(100)
            || e3.traffic_percent.get(&rev2_name).copied().unwrap_or(0) != 0
        {
            return Err(format!("post-rollback status traffic wrong: {:?}", e3.traffic_percent));
        }

        Ok(())
    }.await;

    drop(admin);
    guard.terminate_and_wait().await.and(test_result)
}
