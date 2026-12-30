//! 沙箱环境透传、`LocalChildLauncher`、`IngressProxy`、`RevisionController` 的真实进程/HTTP 集成测试。
//!
//! 测试全部使用真实编译的 `tests/fixtures/rust-service` 或真实 loopback axum server，
//! 测试结束显式回收所有子进程与 server 任务。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aisle_publish::launcher::{InstanceLaunchSpec, InstanceLauncher, LocalChildLauncher};
use aisle_publish::orchestrator::{
    IngressConfig, IngressProxy, RevisionController, RevisionControllerConfig, RevisionDeploySpec,
};
use aisle_publish::revision::{Revision, RevisionName, RevisionState, TrafficPlan, TrafficWeight};

use axum::body::Body;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use axum::Router;
use tempfile::TempDir;

struct AbortHandlesOnDrop(Vec<tokio::task::JoinHandle<()>>);

impl Drop for AbortHandlesOnDrop {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
}

fn copy_dir(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &dst.join(entry.file_name()));
        } else {
            std::fs::copy(entry.path(), dst.join(entry.file_name())).unwrap();
        }
    }
}

/// 每次在独立临时目录真实编译 fixture，返回的 `TempDir` 由调用方持有并在测试结束时自动删除。
fn build_fixture() -> (TempDir, PathBuf) {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rust-service");
    let work = tempfile::tempdir().unwrap();
    let dst = work.path().join("src");
    copy_dir(&src, &dst);
    let target = work.path().join("target");
    let out = std::process::Command::new("cargo")
        .args(["build", "--release", "--offline"])
        .current_dir(&dst)
        .env("CARGO_TARGET_DIR", &target)
        .output()
        .expect("cargo 可用");
    assert!(
        out.status.success(),
        "fixture 编译失败: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bin_dir = tempfile::tempdir().unwrap();
    let bin = bin_dir.path().join("rust-service");
    std::fs::copy(target.join("release/rust-service"), &bin).unwrap();
    (bin_dir, bin)
}

fn allocate_port() -> u16 {
    aisle_publish::launcher::allocate_loopback_port().unwrap()
}

fn make_revision(name: &str, seq: u64) -> Revision {
    Revision {
        name: RevisionName(name.to_string()),
        commit_oid: "0123456789abcdef0123456789abcdef01234567".into(),
        build_digest: format!("{seq:064x}"),
        revision_seq: seq,
        version: format!("1.0.{seq}"),
        state: RevisionState::Building,
        replicas: 0,
    }
}

fn weight_plan(entries: &[(&str, u8)]) -> TrafficPlan {
    TrafficPlan {
        weights: entries
            .iter()
            .map(|(name, percent)| TrafficWeight {
                revision: RevisionName(name.to_string()),
                percent: *percent,
                tag: None,
            })
            .collect(),
    }
}

async fn http_get_text(client: &reqwest::Client, url: &str) -> (StatusCode, String) {
    let resp = client.get(url).send().await.expect("HTTP 请求成功");
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    (status, body)
}

/// 子进程环境构造（纯函数，不修改进程级环境变量，并行测试安全）：
/// 同一断言集合覆盖「显式变量透传 + 宿主秘密/平台敏感键不透传 + allow_env_keys 白名单 + 空值。
#[test]
fn sandbox_child_env_passthrough_and_secret_isolation() {
    use std::collections::{BTreeMap, BTreeSet};
    use aisle_publish::sandbox::{LocalProcessSandbox, is_platform_host_secret_env};

    let mut ambient = BTreeMap::new();
    // 宿主 ambient：包含合法白名单键与必须被挡住的敏感/秘密键。
    ambient.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
    ambient.insert("HOME".to_string(), "/home/dev".to_string());
    ambient.insert("AISLE_RUNTIME_FD".to_string(), "9999".to_string());
    ambient.insert("AISLE_TEST_FAKE_TOKEN_1".to_string(), "ambient-secret".to_string());
    ambient.insert("GITHUB_TOKEN".to_string(), "gh-secret".to_string());

    // 1) 无白名单：显式 PORT / FD / ID / PATH 透传；宿主 secret 与未显式指定的
    //    AISLE_RUNTIME_FD 不透传。
    let mut explicit = BTreeMap::new();
    explicit.insert("PORT".to_string(), "18080".to_string());
    explicit.insert("AISLE_RUNTIME_FD".to_string(), "42".to_string());
    explicit.insert("AISLE_INSTANCE_ID".to_string(), "inst-explicit-1".to_string());
    explicit.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
    // 显式写入的平台宿主内部前缀（AISLE_HOST_/AISLE_INTERNAL_/AISLE_DAEMON_）一律拒绝。
    explicit.insert("AISLE_HOST_SECRET".to_string(), "must-not-pass".to_string());
    let out = LocalProcessSandbox::compute_child_env(&ambient, &explicit, None);
    assert_eq!(out.get("PORT").map(String::as_str), Some("18080"));
    assert_eq!(out.get("AISLE_RUNTIME_FD").map(String::as_str), Some("42"));
    assert_eq!(out.get("AISLE_INSTANCE_ID").map(String::as_str), Some("inst-explicit-1"));
    assert_eq!(out.get("PATH").map(String::as_str), Some("/usr/bin:/bin"));
    assert_eq!(out.get("HOME").map(String::as_str), Some("/home/dev"));
    // 宿主 ambient 里的 secret 绝不泄露；平台敏感前缀即使显式写入也被过滤。
    assert!(!out.contains_key("AISLE_TEST_FAKE_TOKEN_1"));
    assert!(!out.contains_key("GITHUB_TOKEN"));
    assert!(!out.contains_key("AISLE_HOST_SECRET"));
    assert!(is_platform_host_secret_env("AISLE_HOST_SECRET"));
    assert!(!is_platform_host_secret_env("GITHUB_TOKEN"));
    // 显式写入的普通应用变量（即便名字像 secret）按契约透传：显式即主人声明。
    let mut explicit_ok = BTreeMap::new();
    explicit_ok.insert("APP_API_TOKEN".to_string(), "app-defined".to_string());
    let out_ok = LocalProcessSandbox::compute_child_env(&ambient, &explicit_ok, None);
    assert_eq!(out_ok.get("APP_API_TOKEN").map(String::as_str), Some("app-defined"));

    // 2) 没有显式 FD 时，ambient 里的 AISLE_RUNTIME_FD 也不偷带。
    let mut only_port = BTreeMap::new();
    only_port.insert("PORT".to_string(), "18081".to_string());
    let out2 = LocalProcessSandbox::compute_child_env(&ambient, &only_port, None);
    assert_eq!(out2.get("PORT").map(String::as_str), Some("18081"));
    assert!(!out2.contains_key("AISLE_RUNTIME_FD"));
    assert!(!out2.contains_key("AISLE_TEST_FAKE_TOKEN_1"));

    // 3) allow_env_keys 白名单：只放行白名单内显式键。
    let allow: BTreeSet<String> = ["PORT", "AISLE_RUNTIME_FD", "PATH"]
        .into_iter()
        .map(str::to_string)
        .collect();
    let mut spec3 = BTreeMap::new();
    spec3.insert("PORT".to_string(), "18082".to_string());
    spec3.insert("AISLE_RUNTIME_FD".to_string(), "77".to_string());
    spec3.insert("AISLE_INSTANCE_ID".to_string(), "should-be-filtered".to_string());
    spec3.insert("APP_PUBLIC_FLAG".to_string(), "filtered-out".to_string());
    let out3 = LocalProcessSandbox::compute_child_env(&ambient, &spec3, Some(&allow));
    assert_eq!(out3.get("PORT").map(String::as_str), Some("18082"));
    assert_eq!(out3.get("AISLE_RUNTIME_FD").map(String::as_str), Some("77"));
    assert!(!out3.contains_key("AISLE_INSTANCE_ID"));
    assert!(!out3.contains_key("APP_PUBLIC_FLAG"));

    // 4) 显式空值透传为空串（调用方显式清空某变量）。
    let mut clear = BTreeMap::new();
    clear.insert("PATH".to_string(), String::new());
    let out4 = LocalProcessSandbox::compute_child_env(&ambient, &clear, None);
    assert_eq!(out4.get("PATH").map(String::as_str), Some(""));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_child_launcher_health_ready_and_reaps_process() {
    let (_bin_dir, bin) = build_fixture();
    let launcher = LocalChildLauncher::new().with_startup_timeout(Duration::from_secs(10));
    let port = allocate_port();
    let mut spec = InstanceLaunchSpec::new("inst-launcher-main", &bin, port);
    spec.app_id = "app.launcher".into();
    spec.service = "api".into();
    spec.revision_name = "rev-launcher".into();
    spec.env
        .insert("AISLE_FIXTURE_BODY".into(), "launcher-body".into());
    // 故意写一个错误的 PORT，验证启动器以 spec.port 为准强制注入。
    spec.env.insert("PORT".into(), "1".into());

    let launched = launcher
        .launch(&spec)
        .await
        .expect("真实 fixture 应启动并就绪");
    assert_eq!(launched.instance_id, "inst-launcher-main");
    assert_eq!(launched.port, port);
    assert_eq!(launched.base_url(), format!("http://127.0.0.1:{port}"));
    assert_eq!(
        launched.health_url(),
        format!("http://127.0.0.1:{port}/_/health")
    );
    assert_eq!(
        launched.ready_url(),
        format!("http://127.0.0.1:{port}/_/ready")
    );

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    assert_eq!(
        http_get_text(&client, &launched.health_url()).await.0,
        StatusCode::OK
    );
    assert_eq!(
        http_get_text(&client, &launched.ready_url()).await.0,
        StatusCode::OK
    );
    let (status, body) = http_get_text(&client, &format!("{}/hello", launched.base_url())).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "launcher-body");

    assert!(launcher.is_alive("inst-launcher-main").await);
    let pid = launched.pid.expect("本地子进程必有 pid");
    #[cfg(target_os = "linux")]
    assert!(PathBuf::from(format!("/proc/{pid}")).exists());

    launcher
        .stop("inst-launcher-main", Duration::from_millis(500))
        .await
        .unwrap();
    assert!(!launcher.is_alive("inst-launcher-main").await);
    #[cfg(target_os = "linux")]
    assert!(
        !PathBuf::from(format!("/proc/{pid}")).exists(),
        "stop 后 /proc/{pid} 必须不存在（已回收无僵尸）"
    );
    assert_eq!(launcher.managed_count(), 0);

    // 提前退出的进程立即报错并携带 stderr 尾部。
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let script_dir = tempfile::tempdir().unwrap();
        let script = script_dir.path().join("fail-fast.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\necho stderr-tail-boom-123 >&2\nexit 7\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let bad_spec = InstanceLaunchSpec::new("inst-fail-fast", &script, allocate_port());
        let err = launcher.launch(&bad_spec).await.unwrap_err().to_string();
        assert!(
            err.contains("stderr-tail-boom-123"),
            "错误应带 stderr 尾部: {err}"
        );
        assert!(err.contains('7'), "错误应带退出码: {err}");
        assert!(!launcher.is_alive("inst-fail-fast").await);
    }
}

#[derive(Clone)]
struct BackendState {
    label: &'static str,
    fail: Arc<AtomicBool>,
    hits: Arc<AtomicUsize>,
}

async fn backend_handler(State(st): State<BackendState>, req: axum::extract::Request) -> Response {
    let (parts, body) = req.into_parts();
    if !parts.uri.path().starts_with("/_/") {
        st.hits.fetch_add(1, Ordering::Relaxed);
    }
    let bytes = axum::body::to_bytes(body, 1024 * 1024)
        .await
        .unwrap_or_default();
    let ce_id = parts
        .headers
        .get("ce-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("missing")
        .to_string();
    let custom = parts
        .headers
        .get("x-test-header")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("none")
        .to_string();
    let leaked_route = if parts.headers.contains_key("x-aisle-app-id") {
        "yes"
    } else {
        "no"
    };
    let failing = st.fail.load(Ordering::Relaxed) && !parts.uri.path().starts_with("/_/");
    let status = if failing {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    let payload = if failing {
        "backend-503".to_string()
    } else {
        format!(
            "{}|{}|{}|{}",
            st.label,
            parts
                .uri
                .path_and_query()
                .map(|p| p.as_str())
                .unwrap_or("/"),
            parts.method,
            String::from_utf8_lossy(&bytes)
        )
    };
    Response::builder()
        .status(status)
        .header("content-type", "text/plain")
        .header("x-echo-ce-id", ce_id)
        .header("x-echo-custom", custom)
        .header("x-leaked-route-header", leaked_route)
        .body(Body::from(payload))
        .unwrap()
}

async fn start_backend(
    label: &'static str,
) -> (
    String,
    Arc<AtomicBool>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let fail = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));
    let state = BackendState {
        label,
        fail: fail.clone(),
        hits: hits.clone(),
    };
    let app: Router = Router::new().fallback(backend_handler).with_state(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{addr}"), fail, hits, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ingress_proxy_weights_failover_json_errors_and_scale_to_zero() {
    let (base_a, _fail_a, hits_a, task_a) = start_backend("A").await;
    let (base_b, fail_b, hits_b, task_b) = start_backend("B").await;

    let config = IngressConfig {
        request_timeout: Duration::from_secs(2),
        connect_timeout: Duration::from_millis(500),
        max_attempts: 3,
        max_buffered_wake_requests: 64,
        wake_timeout: Duration::from_secs(5),
        retry_after_secs: 2,
    };
    let proxy = IngressProxy::with_config(config);
    let (addr, proxy_task) = proxy.serve("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let _abort = AbortHandlesOnDrop(vec![task_a, task_b, proxy_task]);

    proxy.set_revision_endpoints("app.proxy", "api", "r1", vec![base_a.clone()]);
    proxy.set_revision_endpoints("app.proxy", "api", "r2", vec![base_b.clone()]);
    proxy
        .set_weights(
            "app.proxy",
            "api",
            vec![("r1".into(), 100), ("r2".into(), 0)],
        )
        .unwrap();

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let root = format!("http://{addr}");

    // 1. 100/0 只打到 A，并验证 path/query/method/body/header/ce-id 透传与转发。
    for _ in 0..20 {
        let (status, body) =
            http_get_text(&client, &format!("{root}/app.proxy/api/hello?x=7")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            body.starts_with("A|/hello?x=7|GET|"),
            "100% 应只打到 A: {body}"
        );
    }
    let post_resp = client
        .post(format!("{root}/app.proxy/api/echo?q=1"))
        .header("x-test-header", "custom-value")
        .body("hello-body")
        .send()
        .await
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::OK);
    assert_eq!(post_resp.headers()["x-echo-custom"], "custom-value");
    assert_ne!(post_resp.headers()["x-echo-ce-id"], "missing");
    assert_eq!(post_resp.headers()["x-leaked-route-header"], "no");
    assert_eq!(
        post_resp.text().await.unwrap(),
        "A|/echo?q=1|POST|hello-body"
    );

    // 请求头模式：原样保留 path。
    let via_header = client
        .get(format!("{root}/arbitrary/upstream/path"))
        .header("x-aisle-app-id", "app.proxy")
        .header("x-aisle-service", "api")
        .send()
        .await
        .unwrap();
    assert_eq!(via_header.status(), StatusCode::OK);
    assert_eq!(via_header.headers()["x-leaked-route-header"], "no");
    assert!(via_header
        .text()
        .await
        .unwrap()
        .starts_with("A|/arbitrary/upstream/path|GET|"));

    // 2. 50/50 两个后端都收到。
    proxy
        .set_weights(
            "app.proxy",
            "api",
            vec![("r1".into(), 50), ("r2".into(), 50)],
        )
        .unwrap();
    let mut count_a = 0;
    let mut count_b = 0;
    for _ in 0..200 {
        let (_, body) = http_get_text(&client, &format!("{root}/app.proxy/api/split")).await;
        if body.starts_with("A|") {
            count_a += 1;
        } else if body.starts_with("B|") {
            count_b += 1;
        }
    }
    assert_eq!(count_a + count_b, 200);
    assert!(
        count_a > 40 && count_b > 40,
        "50/50 分布异常: A={count_a} B={count_b}"
    );

    // 3. 后端 B 返回 503 后，请求自动落到健康后端 A。
    let a_before = hits_a.load(Ordering::Relaxed);
    let b_before = hits_b.load(Ordering::Relaxed);
    fail_b.store(true, Ordering::Relaxed);
    for _ in 0..60 {
        let (status, body) =
            http_get_text(&client, &format!("{root}/app.proxy/api/failover")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.starts_with("A|"), "B 503 后应自动落到 A，实际: {body}");
    }
    assert!(hits_a.load(Ordering::Relaxed) > a_before);
    assert!(
        hits_b.load(Ordering::Relaxed) > b_before,
        "确实尝试过坏后端后才切换"
    );
    fail_b.store(false, Ordering::Relaxed);

    // 4. 不存在的 app 返回 404 人话 JSON；已知服务无实例且无唤醒返回 503 + Retry-After。
    let missing = client
        .get(format!("{root}/missing-app/api/x"))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    assert!(missing.headers()["content-type"]
        .to_str()
        .unwrap()
        .starts_with("application/json"));
    let err_json: serde_json::Value = missing.json().await.unwrap();
    assert!(err_json["error"].as_str().unwrap().contains("missing-app"));

    proxy
        .set_weights("app.down", "api", vec![("r-none".into(), 100)])
        .unwrap();
    let down = client
        .get(format!("{root}/app.down/api/x"))
        .send()
        .await
        .unwrap();
    assert_eq!(down.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(down.headers().contains_key("retry-after"));
    let down_json: serde_json::Value = down.json().await.unwrap();
    assert!(down_json["error"].is_string());

    // 5. scale-to-zero：无实例且有 min_scale=0 唤醒闭包时并发请求只唤醒一次；有界队列满立即 503。
    let wake_calls = Arc::new(AtomicUsize::new(0));
    let wake_calls_in = wake_calls.clone();
    let wake_base = base_a.clone();
    proxy.set_revision_endpoints("app.zero", "api", "rz", vec![]);
    proxy
        .set_weights("app.zero", "api", vec![("rz".into(), 100)])
        .unwrap();
    proxy.set_scale_to_zero_waker(
        "app.zero",
        "api",
        "rz",
        0,
        Arc::new(move || {
            let calls = wake_calls_in.clone();
            let url = wake_base.clone();
            async move {
                calls.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(150)).await;
                Ok(vec![url])
            }
        }),
    );
    let mut wake_tasks = Vec::new();
    for i in 0..12 {
        let c = client.clone();
        let url = format!("{root}/app.zero/api/job/{i}");
        wake_tasks.push(tokio::spawn(async move { http_get_text(&c, &url).await }));
    }
    for t in wake_tasks {
        let (status, _) = t.await.unwrap();
        assert_eq!(status, StatusCode::OK);
    }
    assert_eq!(
        wake_calls.load(Ordering::Relaxed),
        1,
        "并发唤醒应去重只拉起一次"
    );

    // 有界队列满拒绝：单独配置 max_buffered_wake_requests = 1。
    let mut busy_cfg = IngressConfig::default();
    busy_cfg.max_buffered_wake_requests = 1;
    busy_cfg.wake_timeout = Duration::from_secs(5);
    let busy_proxy = IngressProxy::with_config(busy_cfg);
    busy_proxy
        .set_weights("app.busy", "api", vec![("rb".into(), 100)])
        .unwrap();
    busy_proxy.set_revision_endpoints("app.busy", "api", "rb", vec![]);
    busy_proxy.set_scale_to_zero_waker(
        "app.busy",
        "api",
        "rb",
        0,
        Arc::new(move || {
            let url = base_a.clone();
            async move {
                tokio::time::sleep(Duration::from_millis(300)).await;
                Ok(vec![url])
            }
        }),
    );
    let (busy_addr, busy_task) = busy_proxy
        .serve("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let _abort_busy = AbortHandlesOnDrop(vec![busy_task]);
    let busy_url = format!("http://{busy_addr}/app.busy/api/wake");
    let first = tokio::spawn({
        let c = client.clone();
        let u = busy_url.clone();
        async move { http_get_text(&c, &u).await }
    });
    tokio::time::sleep(Duration::from_millis(60)).await;
    let start_reject = tokio::time::Instant::now();
    let rejected = client.get(&busy_url).send().await.unwrap();
    assert_eq!(rejected.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(rejected.headers().contains_key("retry-after"));
    assert!(start_reject.elapsed() < Duration::from_millis(200));
    assert_eq!(first.await.unwrap().0, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revision_controller_failed_candidate_preserves_old_and_rollback() {
    let (_bin_dir, bin) = build_fixture();
    let launcher =
        Arc::new(LocalChildLauncher::new().with_startup_timeout(Duration::from_secs(10)));
    let launcher_dyn: Arc<dyn InstanceLauncher> = launcher.clone();
    let proxy = IngressProxy::with_config(IngressConfig {
        request_timeout: Duration::from_secs(3),
        ..IngressConfig::default()
    });
    let (addr, server) = proxy.serve("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let _abort = AbortHandlesOnDrop(vec![server]);

    let controller = RevisionController::with_config(
        "app.ctrl",
        "api",
        launcher_dyn,
        proxy,
        RevisionControllerConfig {
            ready_timeout: Duration::from_secs(10),
            stop_grace: Duration::from_millis(500),
            stop_on_rollback: true,
        },
    );
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let entry_url = format!("http://{addr}/app.ctrl/api/hello");

    // Revision 1 成功部署并 100% 接客。
    let rev1_name = RevisionName("rev-1".into());
    let mut spec1 = RevisionDeploySpec::new(make_revision("rev-1", 1), &bin);
    spec1
        .env
        .insert("AISLE_FIXTURE_BODY".into(), "body-v1".to_string());
    let r1 = controller.deploy(spec1).await.unwrap();
    assert!(r1.state.is_ready(), "Revision 1 应 Ready: {:?}", r1.state);
    assert_eq!(r1.replicas, 1);
    assert_eq!(http_get_text(&client, &entry_url).await.1, "body-v1");
    let rev1_instances = controller.instances(&rev1_name);
    assert_eq!(rev1_instances.len(), 1);
    assert!(launcher.is_alive(&rev1_instances[0].instance_id).await);

    // Revision 2 指向不存在的坏二进制：标 Failed 且带原因，旧版仍在服务。
    let rev2_name = RevisionName("rev-2".into());
    let mut spec2 = RevisionDeploySpec::new(
        make_revision("rev-2", 2),
        PathBuf::from(format!(
            "/nonexistent/aisle-bad-binary-{}",
            std::process::id()
        )),
    );
    spec2.min_scale = 1;
    let r2 = controller.deploy(spec2).await.unwrap();
    match &r2.state {
        RevisionState::Failed { reason } => {
            assert!(!reason.trim().is_empty(), "失败原因不能为空");
        }
        other => panic!("Revision 2 应标 Failed，实际: {other:?}"),
    }
    assert!(matches!(
        controller.revision(&rev2_name).unwrap().state,
        RevisionState::Failed { .. }
    ));
    assert!(controller.instances(&rev2_name).is_empty());
    assert_eq!(
        controller.current_plan().unwrap().weights,
        vec![TrafficWeight {
            revision: rev1_name.clone(),
            percent: 100,
            tag: None,
        }]
    );
    let (status_after_bad, body_after_bad) = http_get_text(&client, &entry_url).await;
    assert_eq!(status_after_bad, StatusCode::OK);
    assert_eq!(body_after_bad, "body-v1");
    assert!(launcher.is_alive(&rev1_instances[0].instance_id).await);

    // 无效权重计划直接拒绝且不扰动流量。
    let mut invalid = RevisionDeploySpec::new(make_revision("rev-bad-traffic", 99), &bin);
    invalid.traffic = Some(weight_plan(&[("rev-1", 60)]));
    assert!(controller.deploy(invalid).await.is_err());
    assert!(controller
        .revision(&RevisionName("rev-bad-traffic".into()))
        .is_none());

    // Revision 3 成功部署，先 50/50 灰度再切 100% 到 Rev 3。
    let rev3_name = RevisionName("rev-3".into());
    let mut spec3 = RevisionDeploySpec::new(make_revision("rev-3", 3), &bin);
    spec3
        .env
        .insert("AISLE_FIXTURE_BODY".into(), "body-v3".to_string());
    spec3.traffic = Some(weight_plan(&[("rev-1", 50), ("rev-3", 50)]));
    let r3 = controller.deploy(spec3).await.unwrap();
    assert!(r3.state.is_ready());

    let mut saw_v1 = 0;
    let mut saw_v3 = 0;
    for _ in 0..200 {
        let (s, b) = http_get_text(&client, &entry_url).await;
        assert_eq!(s, StatusCode::OK);
        if b == "body-v1" {
            saw_v1 += 1;
        } else if b == "body-v3" {
            saw_v3 += 1;
        }
    }
    assert!(
        saw_v1 > 40 && saw_v3 > 40,
        "50/50 应两边都有流量: v1={saw_v1} v3={saw_v3}"
    );

    controller
        .set_traffic(weight_plan(&[("rev-3", 100)]))
        .await
        .unwrap();
    for _ in 0..10 {
        assert_eq!(http_get_text(&client, &entry_url).await.1, "body-v3");
    }

    // 回滚到 Failed 的 Rev 2 被拒绝；手动 rollback 回 Rev 1 后停掉 Rev 3 实例并全量回 Rev 1。
    assert!(controller.rollback(&rev2_name).await.is_err());
    let rev3_instances_before = controller.instances(&rev3_name);
    assert!(!rev3_instances_before.is_empty());
    let plan_after_rollback = controller.rollback(&rev1_name).await.unwrap();
    assert_eq!(plan_after_rollback.weights[0].revision, rev1_name);
    for _ in 0..10 {
        let (s, b) = http_get_text(&client, &entry_url).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(b, "body-v1");
    }
    for inst in &rev3_instances_before {
        assert!(!launcher.is_alive(&inst.instance_id).await);
    }
    assert!(launcher.is_alive(&rev1_instances[0].instance_id).await);

    // 清理剩余子进程。
    controller.shutdown().await.unwrap();
    assert_eq!(launcher.managed_count(), 0, "测试结束前子进程全部回收");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revision_controller_min_scale_zero_wakes_and_scales_down() {
    let (_bin_dir, bin) = build_fixture();
    let launcher =
        Arc::new(LocalChildLauncher::new().with_startup_timeout(Duration::from_secs(10)));
    let launcher_dyn: Arc<dyn InstanceLauncher> = launcher.clone();
    let proxy = IngressProxy::new();
    let (addr, server) = proxy.serve("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let _abort = AbortHandlesOnDrop(vec![server]);

    let controller = RevisionController::with_config(
        "app.zero",
        "svc",
        launcher_dyn,
        proxy,
        RevisionControllerConfig {
            ready_timeout: Duration::from_secs(10),
            stop_grace: Duration::from_millis(400),
            stop_on_rollback: true,
        },
    );
    let name = RevisionName("rev-z".into());
    let mut spec = RevisionDeploySpec::new(make_revision("rev-z", 1), &bin);
    spec.min_scale = 0;
    spec.env
        .insert("AISLE_FIXTURE_BODY".into(), "zero-body".to_string());
    let rev = controller.deploy(spec).await.unwrap();
    assert!(rev.state.is_ready());
    assert_eq!(
        launcher.managed_count(),
        0,
        "min_scale=0 探针实例验证后应缩回 0"
    );

    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let url = format!("http://{addr}/app.zero/svc/job");
    // 首次请求经 HTTP 入口触发唤醒闭包拉起真实实例再转发。
    let (s1, b1) = http_get_text(&client, &url).await;
    assert_eq!(s1, StatusCode::OK, "唤醒请求失败: {b1}");
    assert_eq!(b1, "zero-body");
    assert_eq!(controller.instances(&name).len(), 1);

    let stopped = controller.scale_to_zero(&name).await.unwrap();
    assert_eq!(stopped, 1);
    assert_eq!(launcher.managed_count(), 0);

    let (s2, b2) = http_get_text(&client, &url).await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(b2, "zero-body");

    controller.scale_to_zero(&name).await.unwrap();
    assert_eq!(launcher.managed_count(), 0, "测试结束前子进程全部回收");
}
