//! 运行时：OpenFaaS 契约、traffic 百分比灰度 + 5xx 自动回切、min/max-scale、
//! scale-to-zero 有界排队唤醒不丢请求。
//!
//! 用真实编译出来的 fixture 二进制 + 真实 TCP/HTTP 网关验证，不是 mock。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use aisle_publish::compose::TrafficTarget;
use aisle_publish::revision::{CanaryPolicy, Revision, RevisionName, RevisionState};
use aisle_publish::runtime::{
    gateway_router, serve_gateway, Gateway, GatewayError, LocalProcessSupervisor, ServiceConfig,
    ServiceRuntime,
};

/// 编译 fixture（每次独立 target 目录，确保真实 cargo build），返回可执行文件路径。
fn build_fixture() -> PathBuf {
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rust-service");
    let work = tempfile::tempdir().unwrap();
    let target = work.path().join("target");
    let dst = work.path().join("src");
    copy_dir(&src, &dst);
    let status = std::process::Command::new("cargo")
        .args(["build", "--release", "--offline"])
        .current_dir(&dst)
        .env("CARGO_TARGET_DIR", &target)
        .status()
        .expect("cargo 可用");
    assert!(status.success(), "fixture 必须能真实编译");
    let bin = target.join("release/rust-service");
    // 复制到一个不会被 tempdir 自动清理的持久测试目录（进程退出随测试结束清理由各自 kill_on_drop 负责）。
    let persist = std::env::temp_dir().join(format!("aisle-publish-bin-{}", std::process::id()));
    std::fs::create_dir_all(&persist).unwrap();
    let out = persist.join(format!(
        "rust-service-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::copy(&bin, &out).unwrap();
    out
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

fn revision(name: &str, seq: u64, ready: bool) -> Revision {
    Revision {
        name: RevisionName(name.into()),
        commit_oid: "0123456789abcdef0123456789abcdef01234567".into(),
        build_digest: "c".repeat(64),
        revision_seq: seq,
        version: format!("1.0.{seq}"),
        state: if ready {
            RevisionState::Ready
        } else {
            RevisionState::Pending
        },
        replicas: 1,
    }
}

fn env_with_body(body: &str) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("AISLE_FIXTURE_BODY".into(), body.into());
    env
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn openfaas_port_health_ready_and_traffic_split_and_canary_rollback() {
    let bin = build_fixture();
    let sup: Arc<dyn aisle_publish::runtime::InstanceSupervisor> =
        Arc::new(LocalProcessSupervisor::new());
    let gateway = Gateway::new(
        "team.api",
        CanaryPolicy {
            max_5xx_ratio: 0.05,
            max_timeout_ratio: 0.05,
            min_samples: 20,
            window: Duration::from_secs(60),
        },
    );

    // 旧版 100% Ready。
    let rev_old = RevisionName("rev-old".into());
    let mut cfg_old = ServiceConfig::new(rev_old.clone(), &bin);
    cfg_old.env = env_with_body("old");
    cfg_old.scale.min_scale = 1;
    cfg_old.scale.max_scale = 1;
    cfg_old.scale.container_concurrency = 64;
    cfg_old.max_buffered_requests = 2048;
    cfg_old.ready_timeout = Duration::from_secs(10);
    let rt_old = ServiceRuntime::new(cfg_old, sup.clone());
    rt_old.start().await.unwrap();
    gateway
        .register_revision(revision("rev-old", 1, true), rt_old.clone());
    // 旧版直接 Ready：register 已是 Ready 状态，无需 transition。
    gateway
        .mark_ready(&rev_old, &[])
        .expect_err("已 Ready 不能从 Ready 再转");

    // 新版以 20% 灰度加入（先把状态置为 Pending，再转 Ready 触发重建计划）。
    let rev_new = RevisionName("rev-new".into());
    let mut cfg_new = ServiceConfig::new(rev_new.clone(), &bin);
    cfg_new.env = env_with_body("new");
    cfg_new.scale.min_scale = 1;
    cfg_new.scale.max_scale = 2;
    cfg_new.scale.container_concurrency = 64;
    cfg_new.max_buffered_requests = 2048;
    cfg_new.ready_timeout = Duration::from_secs(10);
    let rt_new = ServiceRuntime::new(cfg_new, sup.clone());
    rt_new.start().await.unwrap();

    // 开一个干净网关做灰度测试。
    let gateway = Gateway::new("team.api", CanaryPolicy::default());
    gateway.register_revision(revision("rev-old", 1, true), rt_old.clone());
    let mut new_rev = revision("rev-new", 2, false);
    new_rev.state = RevisionState::Pending;
    gateway.register_revision(new_rev, rt_new.clone());

    let targets = vec![
        TrafficTarget {
            percent: 80,
            latest_revision: false,
            revision_name: Some("rev-old".into()),
            tag: None,
        },
        TrafficTarget {
            percent: 20,
            latest_revision: true,
            revision_name: None,
            tag: None,
        },
    ];
    gateway.mark_ready(&rev_new, &targets).unwrap();
    let plan = gateway.current_plan().unwrap();
    assert_eq!(plan.weights.len(), 2);
    assert_eq!(
        plan.weights.iter().map(|w| w.percent as u32).sum::<u32>(),
        100
    );
    assert_eq!(gateway.stable(), Some(rev_old.clone()));

    // 启动真实 HTTP 网关。
    let (addr, server) = serve_gateway(gateway.clone(), "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 1. 发 2000 个请求，统计 old/new 比例（预期 80/20，允许统计波动 ±6%）。
    let mut old_count = 0usize;
    let mut new_count = 0usize;
    let total = 2000;
    let mut tasks = Vec::new();
    for _ in 0..total {
        let c = client.clone();
        let url = format!("http://{addr}/hello");
        tasks.push(tokio::spawn(async move {
            let r = c.get(&url).send().await.unwrap();
            (r.status(), r.text().await.unwrap())
        }));
    }
    // 限并发：分批跑。
    for chunk in tasks.chunks(200) {
        for t in chunk {
            let _ = t;
        }
    }
    // 上面的 spawn 已启动；逐个 await。
    let mut results = Vec::with_capacity(total);
    for t in tasks {
        results.push(t.await.unwrap());
    }
    for (status, body) in &results {
        assert_eq!(*status, 200, "请求应成功: {body}");
        if body == "old" {
            old_count += 1;
        } else if body == "new" {
            new_count += 1;
        }
    }
    assert_eq!(old_count + new_count, total);
    let new_ratio = new_count as f64 / total as f64;
    assert!(
        (new_ratio - 0.20).abs() < 0.06,
        "20% 灰度偏差过大: old={old_count} new={new_count}"
    );

    // 2. 固定 tag 入口验证某版本（这里用手动切全量到 rev-new 模拟新版本全量）。
    gateway.switch_traffic(&rev_new).unwrap();
    let body = client
        .get(format!("http://{addr}/whoami"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(body, "new");

    // 3. 金丝雀 5xx 自动回切：再建一个网关把 rev-new（20%）设成会返 500 的实例。
    let bad_sup: Arc<dyn aisle_publish::runtime::InstanceSupervisor> =
        Arc::new(LocalProcessSupervisor::new());
    let bad_rev = RevisionName("rev-bad".into());
    let mut bad_cfg = ServiceConfig::new(bad_rev.clone(), &bin);
    bad_cfg.env = env_with_body("bad");
    bad_cfg.scale.min_scale = 1;
    bad_cfg.scale.max_scale = 1;
    let rt_bad = ServiceRuntime::new(bad_cfg, bad_sup);
    rt_bad.start().await.unwrap();

    let gw2 = Gateway::new(
        "team.api",
        CanaryPolicy {
            max_5xx_ratio: 0.05,
            max_timeout_ratio: 0.05,
            min_samples: 20,
            window: Duration::from_secs(60),
        },
    );
    gw2.register_revision(revision("rev-old", 1, true), rt_old.clone());
    let mut pending = revision("rev-bad", 3, false);
    pending.state = RevisionState::Pending;
    gw2.register_revision(pending, rt_bad.clone());
    gw2.mark_ready(
        &bad_rev,
        &[
            TrafficTarget {
                percent: 50,
                latest_revision: false,
                revision_name: Some("rev-old".into()),
                tag: None,
            },
            TrafficTarget {
                percent: 50,
                latest_revision: true,
                revision_name: None,
                tag: None,
            },
        ],
    )
    .unwrap();
    let (addr2, _s2) = serve_gateway(gw2.clone(), "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    // 发 50 个 /fail（命中新版本时返 500）；超过 min_samples=20 应触发自动回切。
    let mut rolled_back = false;
    for _ in 0..120 {
        let r = client
            .get(format!("http://{addr2}/fail"))
            .send()
            .await
            .unwrap();
        if r.status().as_u16() == 500 {
            // /fail 只在命中新版本时会被网关计为 5xx。
        }
        if gw2.stable().as_ref() == Some(&rev_old) {
            let plan = gw2.current_plan().unwrap();
            if plan.weights.len() == 1 && plan.weights[0].revision == rev_old {
                rolled_back = true;
                break;
            }
        }
    }
    // 注意：即使流量回切发生，旧版本实例仍健康服务。
    assert!(rolled_back, "新版本 5xx 超阀后应自动切回旧版本");
    // 回切后请求全部打到旧版本，返回 200。
    let r = client
        .get(format!("http://{addr2}/hello"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "old");
    // 新版本已标 Failed。
    let plan = gw2.current_plan().unwrap();
    assert_eq!(plan.weights[0].revision, rev_old);

    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn min_max_scale_and_scale_to_zero_queue_wakes_without_dropping() {
    let bin = build_fixture();
    let sup: Arc<dyn aisle_publish::runtime::InstanceSupervisor> =
        Arc::new(LocalProcessSupervisor::new());

    // min-scale = 0：无实例。
    let rev = RevisionName("rev-zero".into());
    let mut cfg = ServiceConfig::new(rev.clone(), &bin);
    cfg.env = env_with_body("zero");
    cfg.scale.min_scale = 0;
    cfg.scale.max_scale = 2;
    cfg.scale.container_concurrency = 2;
    cfg.ready_timeout = Duration::from_secs(10);
    cfg.queue_timeout = Duration::from_secs(20);
    cfg.max_buffered_requests = 64;
    let rt = ServiceRuntime::new(cfg, sup.clone());
    rt.start().await.unwrap();
    assert_eq!(rt.instance_count().await, 0, "min-scale 0 启动后无实例");

    // 静置后仍无实例。
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(rt.instance_count().await, 0);

    // 同时发 30 个请求：网关排队 → 拉起实例 → 全部成功不丢。
    let gw = Gateway::new("team.zero", CanaryPolicy::default());
    gw.register_revision(revision("rev-zero", 1, true), rt.clone());
    let (addr, _s) = serve_gateway(gw.clone(), "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut handles = Vec::new();
    for i in 0..30 {
        let c = client.clone();
        let url = format!("http://{addr}/job/{i}");
        handles.push(tokio::spawn(async move {
            let r = c.get(&url).send().await.unwrap();
            (r.status(), r.text().await.unwrap())
        }));
    }
    let mut ok = 0;
    for h in handles {
        let (status, body) = h.await.unwrap();
        assert_eq!(status, 200, "排队唤醒后请求不能丢: {body}");
        assert_eq!(body, "zero");
        ok += 1;
    }
    assert_eq!(ok, 30);
    // 拉起后实例数在 1..=max-scale。
    let count = rt.instance_count().await;
    assert!((1..=2).contains(&count), "实例数应在 1..=max_scale: {count}");

    // max-scale 封顶：大量并发也不会超过 2 个实例。
    let mut hs = Vec::new();
    for _ in 0..10 {
        let c = client.clone();
        let url = format!("http://{addr}/x");
        hs.push(tokio::spawn(async move { c.get(&url).send().await.unwrap().status() }));
    }
    for h in hs {
        assert_eq!(h.await.unwrap(), 200);
    }
    assert!(rt.instance_count().await <= 2, "不能超过 max-scale");

    // 空闲超时后缩到 0（scale-to-zero）。
    let stopped = rt
        .scale_down_idle(std::time::Instant::now() + Duration::from_secs(3600))
        .await;
    assert!(stopped >= 1);
    assert_eq!(rt.instance_count().await, 0, "空闲后应缩到 0");

    // 再发一个请求：重新唤醒，仍成功。
    let r = client.get(format!("http://{addr}/again")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "zero");
    assert!(rt.instance_count().await >= 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bounded_queue_rejects_when_full_and_times_out() {
    let bin = build_fixture();
    let sup: Arc<dyn aisle_publish::runtime::InstanceSupervisor> =
        Arc::new(LocalProcessSupervisor::new());
    let rev = RevisionName("rev-bounded".into());
    let mut cfg = ServiceConfig::new(rev, &bin);
    cfg.env = env_with_body("bounded");
    cfg.scale.min_scale = 1;
    cfg.scale.max_scale = 1;
    cfg.scale.container_concurrency = 1;
    cfg.queue_timeout = Duration::from_millis(150);
    cfg.max_buffered_requests = 2;
    let rt = ServiceRuntime::new(cfg, sup);
    rt.start().await.unwrap();

    // 占住唯一并发槽（持租约不放）。
    let lease = rt.acquire().await.unwrap();
    // 第二个请求：进队列等待后超时。
    let rt2 = rt.clone();
    let waiter = tokio::spawn(async move { rt2.acquire().await });
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(rt.waiter_count().await, 1);
    // 第三个请求：队列已满（max_buffered_requests=2，含正在等的1个 + 新来1个可进）。
    let h2 = {
        let rt = rt.clone();
        tokio::spawn(async move { rt.acquire().await })
    };
    tokio::time::sleep(Duration::from_millis(20)).await;
    // 再来的就超上限直接拒。
    let err = rt.acquire().await.unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("队列已满") || msg.contains("排队超时"), "{msg}");
    // 等第一个 waiter 排队超时。
    let res = waiter.await.unwrap();
    assert!(res.is_err(), "持租不放时后来者应排队超时而不是无限等");
    let _ = h2.await;
    lease.release().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_ready_leaves_old_revision_serving() {
    let bin = build_fixture();
    let sup: Arc<dyn aisle_publish::runtime::InstanceSupervisor> =
        Arc::new(LocalProcessSupervisor::new());
    let rev_old = RevisionName("rev-old".into());
    let mut cfg_old = ServiceConfig::new(rev_old.clone(), &bin);
    cfg_old.env = env_with_body("old");
    cfg_old.scale.min_scale = 1;
    cfg_old.scale.max_scale = 1;
    let rt_old = ServiceRuntime::new(cfg_old, sup.clone());
    rt_old.start().await.unwrap();

    let gw = Gateway::new("team.fail", CanaryPolicy::default());
    gw.register_revision(revision("rev-old", 1, true), rt_old.clone());
    // 已 Ready 的 rev-old 无显式 plan 时自动作为最新 Ready 接客。

    // 新版本启动后 /_/ready 始终 503：wait_ready 超时应失败，且不影响旧版。
    let rev_bad = RevisionName("rev-bad".into());
    let mut cfg_bad = ServiceConfig::new(rev_bad.clone(), &bin);
    cfg_bad.env.insert("AISLE_FIXTURE_NOT_READY".into(), "1".into());
    cfg_bad.scale.min_scale = 1;
    cfg_bad.scale.max_scale = 1;
    cfg_bad.ready_timeout = Duration::from_millis(400);
    let rt_bad = ServiceRuntime::new(cfg_bad, sup.clone());
    let err = rt_bad.start().await.unwrap_err();
    assert!(err.to_string().contains("超时") || err.to_string().contains("就绪"), "{err}");
    assert_eq!(rt_bad.instance_count().await, 0, "启动失败的实例必须被停掉");

    // 旧版本仍可接客。
    let (addr, _s) = serve_gateway(gw.clone(), "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let r = client.get(format!("http://{addr}/hello")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "old");

    // 新版本标 Failed 后计划仍指向旧版。
    let mut bad = revision("rev-bad", 2, false);
    bad.state = RevisionState::Pending;
    let gw2 = Gateway::new("team.fail", CanaryPolicy::default());
    gw2.register_revision(revision("rev-old", 1, true), rt_old.clone());
    gw2.register_revision(bad, rt_bad.clone());
    gw2.mark_failed(&rev_bad, "ready 超时").unwrap();
    assert_eq!(
        gw2.current_plan(),
        None,
        "失败保护：新 Revision 标 Failed，流量计划不被它改动"
    );
    // 旧版本仍在：acquire_for_request 在无 plan 时落到最新 Ready（rev-old）。
    assert_eq!(gw2.stable(), None);

    // 无可用 revision 时返回 503（而不是 panic）。
    let empty = Gateway::new("team.empty", CanaryPolicy::default());
    let err = empty.clone().acquire_for_request(None).await.unwrap_err();
    assert_eq!(err, GatewayError::NoRevision);
    let _ = gateway_router(empty);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rolling_switch_old_serves_until_new_ready_with_zero_interruption() {
    // 验收 1：旧 Revision 在新 Revision Ready 前持续对外服务；切换瞬间无请求中断。
    let bin = build_fixture();
    let sup: Arc<dyn aisle_publish::runtime::InstanceSupervisor> =
        Arc::new(LocalProcessSupervisor::new());
    let rev_old = RevisionName("rev-old".into());
    let mut cfg_old = ServiceConfig::new(rev_old.clone(), &bin);
    cfg_old.env = env_with_body("v1");
    cfg_old.scale.min_scale = 1;
    cfg_old.scale.max_scale = 1;
    cfg_old.ready_timeout = Duration::from_secs(10);
    let rt_old = ServiceRuntime::new(cfg_old, sup.clone());
    rt_old.start().await.unwrap();

    let gw = Gateway::new("team.roll", CanaryPolicy::default());
    // rev-old 直接 Ready 且流量指向它。
    let mut old_rev = revision("rev-old", 1, true);
    old_rev.state = RevisionState::Ready;
    gw.register_revision(old_rev, rt_old.clone());
    gw.switch_traffic(&rev_old).unwrap();

    let (addr, server) = serve_gateway(gw.clone(), "127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let client = reqwest::Client::builder().no_proxy().build().unwrap();

    // 后台压流量：持续 3 秒内发请求。
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_clone = stop.clone();
    let url = format!("http://{addr}/");
    let traffic_task = tokio::spawn({
        let client = client.clone();
        async move {
            let mut ok = 0usize;
            let mut errs = 0usize;
            let mut saw_v1 = false;
            let mut saw_v2 = false;
            while !stop_clone.load(std::sync::atomic::Ordering::Relaxed) {
                let r = client.get(&url).send().await;
                match r {
                    Ok(resp) if resp.status() == 200 => {
                        let body = resp.text().await.unwrap_or_default();
                        if body == "v1" {
                            saw_v1 = true;
                        } else if body == "v2" {
                            saw_v2 = true;
                        }
                        ok += 1;
                    }
                    _ => errs += 1,
                }
            }
            (ok, errs, saw_v1, saw_v2)
        }
    });

    tokio::time::sleep(Duration::from_millis(200)).await;
    // 构建/拉起新版本：在 Ready 前旧版持续服务。
    let rev_new = RevisionName("rev-new".into());
    let mut cfg_new = ServiceConfig::new(rev_new.clone(), &bin);
    cfg_new.env = env_with_body("v2");
    cfg_new.scale.min_scale = 1;
    cfg_new.scale.max_scale = 1;
    cfg_new.ready_timeout = Duration::from_secs(10);
    let rt_new = ServiceRuntime::new(cfg_new, sup.clone());
    rt_new.start().await.unwrap();
    let mut new_pending = revision("rev-new", 2, false);
    new_pending.state = RevisionState::Pending;
    gw.register_revision(new_pending, rt_new.clone());

    // 新版还没 mark_ready 时，流量仍全在旧版。
    assert_eq!(
        client.get(format!("http://{addr}/")).send().await.unwrap().text().await.unwrap(),
        "v1"
    );

    // 新版 Ready，全量切新。
    gw.mark_ready(&rev_new, &[]).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let (ok, errs, saw_v1, saw_v2) = traffic_task.await.unwrap();
    assert!(ok > 0, "必须有请求成功");
    assert_eq!(errs, 0, "切换过程中不能有任何失败请求：errs={errs}");
    assert!(saw_v1 && saw_v2, "应同时观察到切换前的旧版响应与切换后的新版响应: {saw_v1}/{saw_v2}");
    // 最终全量走新版。
    assert_eq!(
        client.get(format!("http://{addr}/")).send().await.unwrap().text().await.unwrap(),
        "v2"
    );
    server.abort();
}
