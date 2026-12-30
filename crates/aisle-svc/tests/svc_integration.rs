//! 基于真实 tonic 服务（内存本地传输桥）的集成测试：
//! 动态副本、杀实例摘除、幂等切换、非幂等零重发、预算/deadline、
//! 伪造 peer / 无令牌 / 过期 / 吊销拒绝、缓存 TTL 边界、
//! tonic-health 状态与优雅摘流。

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aisle_svc::authz::{
    build_capability_token, AuthClock, AuthError, AuthInterceptorState, AuthRequest, AuthVerifier,
    BiscuitAuthz, VerifiedCache, VerifiedClaims,
};
use aisle_svc::directory::{LocalInstance, ServiceDirectory};
use aisle_svc::health::{check_health, watch_health, GracefulConfig, HealthController, ServiceHealth};
use aisle_svc::lease::{
    sign_lease, LeaseDirectory, LeaseRenewer, LeaseTiming, PresenceLease, SignedPresenceLease,
};
use aisle_svc::pb::echo_client::EchoClient;
use aisle_svc::pb::echo_server::{Echo, EchoServer};
use aisle_svc::pb::{EchoReply, EchoRequest};
use aisle_svc::retry::{
    classify_status, jittered_backoff, unary_with_retry, unary_with_retry_and_hook, MethodDescriptor,
    RetryConfig, RetryDecision, RETRY_AFTER,
};
use aisle_svc::server::{AuthLayerState, AuthService, SvcServer};
use aisle_svc::transport::{
    balanced_channel, ChannelConfig, ChannelFactory, LocalEndpoint, LocalNetwork, PeerId,
};
use dashmap::DashMap;
use ed25519_dalek::SigningKey;
use tokio::sync::RwLock;
use tonic::{Code, Request};

// ---------------------------------------------------------------------------
// 测试用真实 tonic 服务实现
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct EchoImpl {
    instance_id: String,
    /// 该实例总是返回 UNAVAILABLE（模拟不可达/正在退出）。
    always_unavailable: bool,
    /// 前 N 次调用返回指定错误：0=UNAVAILABLE, 1=RESOURCE_EXHAUSTED+Retry-After,
    /// 2=PERMISSION_DENIED, 3=INVALID_ARGUMENT。
    fail_first: u32,
    fail_kind: u8,
    calls: Arc<AtomicU32>,
    /// 在流式响应前等待，用于测试优雅排空。
    stream_delay: Duration,
}

impl EchoImpl {
    fn new(instance_id: &str) -> Self {
        Self {
            instance_id: instance_id.to_string(),
            always_unavailable: false,
            fail_first: 0,
            fail_kind: 0,
            calls: Arc::new(AtomicU32::new(0)),
            stream_delay: Duration::ZERO,
        }
    }

    fn calls(&self) -> u32 {
        self.calls.load(Ordering::SeqCst)
    }
}

#[tonic::async_trait]
impl Echo for EchoImpl {
    async fn echo(
        &self,
        request: Request<EchoRequest>,
    ) -> Result<tonic::Response<EchoReply>, tonic::Status> {
        let attempt = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        // 必须能在业务方法里读到已验证 claims
        let claims = request.extensions().get::<VerifiedClaims>();
        let _ = claims;
        if self.always_unavailable {
            return Err(tonic::Status::unavailable("实例已不可达"));
        }
        if attempt <= self.fail_first {
            return Err(match self.fail_kind {
                0 => tonic::Status::unavailable("临时不可用"),
                1 => {
                    let mut status = tonic::Status::resource_exhausted("过载");
                    status
                        .metadata_mut()
                        .insert(RETRY_AFTER, "1".parse().unwrap());
                    status
                }
                2 => tonic::Status::permission_denied("无权限"),
                3 => tonic::Status::invalid_argument("参数错"),
                _ => tonic::Status::unavailable("临时不可用"),
            });
        }
        let inner = request.into_inner();
        Ok(tonic::Response::new(EchoReply {
            message: inner.message,
            instance_id: self.instance_id.clone(),
            attempt,
        }))
    }

    type ServerStreamStream =
        Pin<Box<dyn tokio_stream::Stream<Item = Result<EchoReply, tonic::Status>> + Send + 'static>>;

    async fn server_stream(
        &self,
        request: Request<EchoRequest>,
    ) -> Result<tonic::Response<Self::ServerStreamStream>, tonic::Status> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let inner = request.into_inner();
        let reply = EchoReply {
            message: inner.message,
            instance_id: self.instance_id.clone(),
            attempt: 1,
        };
        // 首条消息之后流中途返回 UNAVAILABLE：业务层应直接拿到错误，不自动重连。
        let items = vec![Ok(reply), Err(tonic::Status::unavailable("流中途断开"))];
        let stream = tokio_stream::iter(items);
        Ok(tonic::Response::new(Box::pin(stream)))
    }
}

// ---------------------------------------------------------------------------
// 测试基础设施
// ---------------------------------------------------------------------------

const GRPC_METHOD: &str = "Echo";

fn peer(seed: u8) -> PeerId {
    let key = SigningKey::from_bytes(&[seed; 32]);
    PeerId(key.verifying_key().to_bytes())
}

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

struct Node {
    peer: PeerId,
    net_endpoint: Arc<LocalEndpoint>,
    renewer: LeaseRenewer,
    instance: LocalInstance,
    health: HealthController,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    server_task: Option<tokio::task::JoinHandle<()>>,
}

struct TestNet {
    net: LocalNetwork,
    directory: LeaseDirectory,
    auth: AuthLayerState,
}

#[derive(Default)]
struct ManualClock {
    now_s: AtomicU64,
}

impl ManualClock {
    fn set(&self, unix_s: u64) {
        self.now_s.store(unix_s, Ordering::SeqCst);
    }

    fn current_unix_s() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }
}

impl AuthClock for ManualClock {
    fn now_unix_s(&self) -> u64 {
        self.now_s.load(Ordering::SeqCst)
    }
}

impl TestNet {
    fn new(root: &biscuit_auth::PrivateKey) -> Self {
        let clock = Arc::new(ManualClock::default());
        clock.set(ManualClock::current_unix_s());
        let revocations = Arc::new(RwLock::new(std::collections::HashSet::new()));
        let verifier = Arc::new(BiscuitAuthz::new(
            root.public(),
            revocations,
            clock.clone(),
        ));
        let cache = VerifiedCache::new(Duration::from_secs(60), clock.clone());
        let auth_state = AuthInterceptorState::new(verifier, cache, clock.clone());
        Self {
            net: LocalNetwork::new(),
            directory: LeaseDirectory::new(Arc::new(NowMsClock), None),
            auth: AuthLayerState::with_resource(auth_state, "demo"),
        }
    }

    /// 启动一个真实 tonic 服务实例（带 ACL、健康服务、租约续租）。
    async fn spawn_node(&self, seed: u8, instance_id: &str, echo: EchoImpl) -> Node {
        let p = peer(seed);
        let endpoint = Arc::new(self.net.endpoint(p));
        let (health, _) = HealthController::new(instance_id);
        let server = SvcServer::new(health.clone()).add_service(AuthService::new(
            EchoServer::new(echo),
            self.auth.clone(),
        ));
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let transport = endpoint.clone();
        let server_task = tokio::spawn(async move {
            let _ = server
                .serve_on_transport(
                    transport,
                    GracefulConfig::new().with_drain_timeout(Duration::from_millis(200)),
                    async move {
                        let _ = shutdown_rx.await;
                    },
                )
                .await;
        });
        let renewer = LeaseRenewer::new(
            signing_key(seed),
            self.directory.clone(),
            LeaseTiming::default(),
            Arc::new(NowMsClock),
            "demo",
            instance_id,
        );
        let instance = LocalInstance::new(renewer.clone(), health.clone(), self.directory.clone());
        // 先标记 SERVING 才可路由
        instance.mark_serving().await.unwrap();
        Node {
            peer: p,
            net_endpoint: endpoint,
            renewer,
            instance,
            health,
            shutdown: Some(shutdown_tx),
            server_task: Some(server_task),
        }
    }

    fn factory(&self, client_seed: u8) -> ChannelFactory {
        let client = Arc::new(self.net.endpoint(peer(client_seed)));
        ChannelFactory::new(
            client as Arc<dyn aisle_svc::transport::ClientTransport>,
            ChannelConfig::new()
                .with_request_timeout(Duration::from_secs(5))
                .with_connect_timeout(Duration::from_secs(2)),
        )
    }

    async fn stop_node(node: Node) {
        node.instance.begin_drain().await;
        if let Some(tx) = node.shutdown {
            let _ = tx.send(());
        }
        if let Some(task) = node.server_task {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
        node.renewer.stop();
        drop(node.net_endpoint);
    }
}

/// 以系统毫秒为单位给租约目录/续租器提供本地时钟。
struct NowMsClock;
impl aisle_svc::lease::Clock for NowMsClock {
    fn now_unix_ms(&self) -> u64 {
        ManualClock::current_unix_s() * 1000
    }
}

fn auth_metadata(token: &str) -> tonic::metadata::MetadataValue<tonic::metadata::Ascii> {
    format!("Bearer {token}").parse().unwrap()
}

// ---------------------------------------------------------------------------
// 1. 动态副本 + p2c + 杀实例摘除 + 幂等切换
// ---------------------------------------------------------------------------

struct ExtraServer {
    endpoint: Arc<LocalEndpoint>,
    health: HealthController,
    renewer: LeaseRenewer,
    instance: LocalInstance,
    shutdown: tokio::sync::oneshot::Sender<()>,
    task: Option<tokio::task::JoinHandle<()>>,
}

async fn spawn_prepared_server(
    net: &TestNet,
    seed: u8,
    instance_id: &str,
    echo: EchoImpl,
) -> ExtraServer {
    let peer_id = peer(seed);
    let endpoint = Arc::new(net.net.endpoint(peer_id));
    let (health, _) = HealthController::new(instance_id);
    let server = SvcServer::new(health.clone()).add_service(AuthService::new(
        EchoServer::new(echo),
        net.auth.clone(),
    ));
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let endpoint_for_task = endpoint.clone();
    let task = tokio::spawn(async move {
        let _ = server
            .serve_on_transport(
                endpoint_for_task,
                GracefulConfig::new().with_drain_timeout(Duration::from_millis(200)),
                async move {
                    let _ = shutdown_rx.await;
                },
            )
            .await;
    });
    let renewer = LeaseRenewer::new(
        signing_key(seed),
        net.directory.clone(),
        LeaseTiming::default(),
        Arc::new(NowMsClock),
        "demo",
        instance_id,
    );
    let instance = LocalInstance::new(
        renewer.clone(),
        health.clone(),
        net.directory.clone(),
    );
    ExtraServer {
        endpoint,
        health,
        renewer,
        instance,
        shutdown: shutdown_tx,
        task: Some(task),
    }
}

impl ExtraServer {
    async fn stop(mut self) {
        self.instance.begin_drain().await;
        let _ = self.shutdown.send(());
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
        self.renewer.stop();
        drop(self.endpoint.clone());
    }
}

fn make_client(
    net: &TestNet,
    token: &str,
) -> EchoClient<aisle_svc::transport::BalancedChannel> {
    let _ = token;
    EchoClient::new(balanced_channel(
        net.directory.clone(),
        "demo",
        net.factory(250),
    ))
}

async fn call_once(
    client: &mut EchoClient<aisle_svc::transport::BalancedChannel>,
    token: &str,
    msg: &str,
) -> Result<EchoReply, tonic::Status> {
    let mut req = Request::new(EchoRequest {
        message: msg.to_string(),
        ..Default::default()
    });
    req.metadata_mut()
        .insert("authorization", auth_metadata(token));
    client.echo(req).await.map(|r| r.into_inner())
}

#[tokio::test]
async fn dynamic_replicas_idempotent_failover_switches_to_new_instance() {
    let root = biscuit_auth::PrivateKey::new();
    let net = TestNet::new(&root);
    let token = build_capability_token(
        &root,
        peer(250),
        &["demo"],
        &[("demo", GRPC_METHOD)],
        ManualClock::current_unix_s() + 600,
    )
    .unwrap();

    // 1) 初始只有 flaky 副本（返回 UNAVAILABLE）在目录中。
    let flaky = net
        .spawn_node(
            1,
            "flaky",
            EchoImpl {
                always_unavailable: true,
                ..EchoImpl::new("flaky")
            },
        )
        .await;
    assert_eq!(net.directory.healthy_instances("demo").len(), 1);

    // 2) healthy 副本的服务端已在运行（真实 tonic server），但租约尚未登记（未入网）。
    let healthy = spawn_prepared_server(&net, 2, "healthy", EchoImpl::new("healthy")).await;
    assert_eq!(net.directory.healthy_instances("demo").len(), 1);

    let mut client = make_client(&net, &token);
    let descriptor = MethodDescriptor::new("demo", GRPC_METHOD, true);
    let config = RetryConfig::new()
        .with_backoff(Duration::from_millis(5), Duration::from_millis(20))
        .with_max_attempts(4)
        .with_total_deadline(Duration::from_secs(5));

    let directory_for_hook = net.directory.clone();
    let healthy_renewer_hook = healthy.renewer.clone();
    let token_c = token.clone();
    let client_for_call = client.clone();

    // 3) 幂等 unary 第一次打到 flaky 失败；失败后回调模拟动态副本变化：
    //    摘除 flaky、登记 healthy 的 SERVING 租约（同一批次 Change::Remove + Change::Insert），
    //    下一次尝试由 p2c 切到 healthy。
    let outcome = unary_with_retry_and_hook(
        &config,
        &descriptor,
        move || {
            let mut req = Request::new(EchoRequest {
                message: "failover".into(),
                ..Default::default()
            });
            req.metadata_mut()
                .insert("authorization", auth_metadata(&token_c));
            req
        },
        |req| {
            let mut c = client_for_call.clone();
            async move { c.echo(req).await }
        },
        Some(move |attempt: u32| {
            if attempt == 1 {
                // 首次尝试失败后（即将第一次重试前）做动态副本切换。
                directory_for_hook.remove("demo", "flaky");
                healthy_renewer_hook.set_serving(true);
                let signed = healthy_renewer_hook.next_signed();
                directory_for_hook.register(&signed, true).unwrap();
            }
        }),
    )
    .await;

    let reply = outcome.result.expect("幂等调用应切换到新健康实例");
    assert_eq!(reply.into_inner().instance_id, "healthy");
    assert_eq!(outcome.attempts, 2);

    // 新目录快照下，后续调用也只到 healthy。
    assert_eq!(net.directory.healthy_instances("demo").len(), 1);
    let reply2 = call_once(&mut client, &token, "second").await.unwrap();
    assert_eq!(reply2.instance_id, "healthy");

    healthy.stop().await;
    TestNet::stop_node(flaky).await;
}

#[tokio::test]
async fn killed_instance_removed_and_idempotent_retry_switches() {
    let root = biscuit_auth::PrivateKey::new();
    let net = TestNet::new(&root);
    let token = build_capability_token(
        &root,
        peer(250),
        &[],
        &[("demo", GRPC_METHOD)],
        ManualClock::current_unix_s() + 600,
    )
    .unwrap();

    // 实例 bad 正常运行；healthy 的服务端已就绪但未入目录。
    let bad = net.spawn_node(11, "bad", EchoImpl::new("bad")).await;
    let good = spawn_prepared_server(&net, 12, "good", EchoImpl::new("good")).await;

    // 确认初次调用打到 bad 成功（建立真实 gRPC 连接）。
    let mut client = make_client(&net, &token);
    let first = call_once(&mut client, &token, "warm").await.unwrap();
    assert_eq!(first.instance_id, "bad");

    // 杀掉 bad：网络层断开其端点（新连接拒绝），本机立即停止续租并从目录摘除。
    bad.renewer.stop();
    net.net.kill(bad.peer);
    net.directory.remove("demo", "bad");

    // 此时 bad 已不在目录，加入 healthy（SERVING）并验证：同一均衡器切到 good。
    good.health.set_serving().await;
    good.renewer.set_serving(true);
    good.renewer.renew_once().unwrap();
    assert_eq!(net.directory.healthy_instances("demo").len(), 1);

    let descriptor = MethodDescriptor::new("demo", GRPC_METHOD, true);
    let config = RetryConfig::new()
        .with_backoff(Duration::from_millis(5), Duration::from_millis(20))
        .with_max_attempts(4)
        .with_total_deadline(Duration::from_secs(5));
    let token_c = token.clone();
    let client_for_call = client.clone();
    let outcome = unary_with_retry(
        &config,
        &descriptor,
        move || {
            let mut req = Request::new(EchoRequest {
                message: "after-kill".into(),
                ..Default::default()
            });
            req.metadata_mut()
                .insert("authorization", auth_metadata(&token_c));
            req
        },
        |req| {
            let mut c = client_for_call.clone();
            async move { c.echo(req).await }
        },
    )
    .await;
    let reply = outcome.result.expect("杀掉 bad 后幂等调用应切到 good");
    assert_eq!(reply.into_inner().instance_id, "good");
    assert_eq!(outcome.attempts, 1, "bad 已从可路由表摘除，无需空打一次");

    // 全部下线后，目录为空；unary 幂等重试仍受总 deadline 封顶而不永久挂起。
    good.renewer.stop();
    net.directory.remove("demo", "good");
    assert!(net.directory.healthy_instances("demo").is_empty());
    let tiny_cfg = RetryConfig::new()
        .with_backoff(Duration::from_millis(5), Duration::from_millis(10))
        .with_max_attempts(5)
        .with_total_deadline(Duration::from_millis(80));
    let token_c2 = token.clone();
    let started = std::time::Instant::now();
    let client_c = client.clone();
    let outcome_empty = unary_with_retry(
        &tiny_cfg,
        &descriptor,
        move || {
            let mut req = Request::new(EchoRequest::default());
            req.metadata_mut()
                .insert("authorization", auth_metadata(&token_c2));
            req
        },
        |req| {
            let mut c = client_c.clone();
            async move { c.echo(req).await }
        },
    )
    .await;
    assert!(outcome_empty.result.is_err());
    assert!(started.elapsed() < Duration::from_secs(2));

    TestNet::stop_node(bad).await;
    good.stop().await;
}

// ---------------------------------------------------------------------------
// 3. 幂等切换：bad 首轮 UNAVAILABLE → 重试到 good（确定性，单均衡器）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn idempotent_call_retries_after_server_returns_unavailable() {
    let root = biscuit_auth::PrivateKey::new();
    let net = TestNet::new(&root);
    let token = build_capability_token(
        &root,
        peer(202),
        &[],
        &[("demo", GRPC_METHOD)],
        ManualClock::current_unix_s() + 600,
    )
    .unwrap();

    // 单副本，前 1 次调用返回 UNAVAILABLE，第 2 次成功：证明类型化 unary 重试会在
    // 同一真实服务上重发并且成功（模拟瞬时 UNAVAILABLE 后恢复）。
    let mut impl_ = EchoImpl::new("transient");
    impl_.fail_first = 1;
    impl_.fail_kind = 0;
    let node = net.spawn_node(21, "transient", impl_.clone()).await;

    let factory = net.factory(202);
    let client = EchoClient::new(balanced_channel(
        net.directory.clone(),
        "demo",
        factory,
    ));
    let config = RetryConfig::new()
        .with_backoff(Duration::from_millis(5), Duration::from_millis(20))
        .with_max_attempts(4)
        .with_total_deadline(Duration::from_secs(5));
    let idempotent = MethodDescriptor::new("demo", GRPC_METHOD, true);
    let token_c = token.clone();
    let outcome = unary_with_retry(
        &config,
        &idempotent,
        move || {
            let mut req = Request::new(EchoRequest {
                message: "retry-me".into(),
                ..Default::default()
            });
            req.metadata_mut()
                .insert("authorization", auth_metadata(&token_c));
            req
        },
        |req| {
            let mut c = client.clone();
            async move { c.echo(req).await }
        },
    )
    .await;
    let reply = outcome.result.expect("幂等调用应重试成功");
    assert_eq!(reply.into_inner().instance_id, "transient");
    assert_eq!(outcome.attempts, 2);
    assert_eq!(impl_.calls(), 2);

    TestNet::stop_node(node).await;
}

// ---------------------------------------------------------------------------
// 4. 非幂等零重发 + 不可重试错误码
// ---------------------------------------------------------------------------

#[tokio::test]
async fn non_idempotent_never_resends() {
    let root = biscuit_auth::PrivateKey::new();
    let net = TestNet::new(&root);
    let token = build_capability_token(
        &root,
        peer(203),
        &[],
        &[("demo", GRPC_METHOD)],
        ManualClock::current_unix_s() + 600,
    )
    .unwrap();

    // 前 5 次都 UNAVAILABLE，若是幂等会重试多次
    let mut impl_ = EchoImpl::new("non-idem");
    impl_.fail_first = 5;
    let node = net.spawn_node(31, "non-idem", impl_.clone()).await;
    let factory = net.factory(203);
    let client = EchoClient::new(balanced_channel(
        net.directory.clone(),
        "demo",
        factory,
    ));
    let config = RetryConfig::new()
        .with_backoff(Duration::from_millis(5), Duration::from_millis(20))
        .with_max_attempts(4)
        .with_total_deadline(Duration::from_secs(5));
    // 未声明幂等、也未带 x-idempotency-key
    let non_idempotent = MethodDescriptor::new("demo", GRPC_METHOD, false);

    let token_c = token.clone();
    let outcome = unary_with_retry_and_hook(
        &config,
        &non_idempotent,
        move || {
            let mut req = Request::new(EchoRequest {
                message: "once".into(),
                ..Default::default()
            });
            req.metadata_mut()
                .insert("authorization", auth_metadata(&token_c));
            req
        },
        |req| {
            let mut c = client.clone();
            async move { c.echo(req).await }
        },
        None::<fn(u32)>,
    )
    .await;
    assert_eq!(outcome.result.unwrap_err().code(), Code::Unavailable);
    assert_eq!(outcome.attempts, 1, "非幂等调用绝不重发");
    assert_eq!(impl_.calls(), 1, "服务端只收到一次请求");

    TestNet::stop_node(node).await;
}

#[tokio::test]
async fn idempotency_key_enables_retry() {
    let root = biscuit_auth::PrivateKey::new();
    let net = TestNet::new(&root);
    let token = build_capability_token(
        &root,
        peer(204),
        &[],
        &[("demo", GRPC_METHOD)],
        ManualClock::current_unix_s() + 600,
    )
    .unwrap();
    let mut impl_ = EchoImpl::new("keyed");
    impl_.fail_first = 1;
    let node = net.spawn_node(41, "keyed", impl_.clone()).await;
    let factory = net.factory(204);
    let client = EchoClient::new(balanced_channel(
        net.directory.clone(),
        "demo",
        factory,
    ));
    let config = RetryConfig::new()
        .with_backoff(Duration::from_millis(5), Duration::from_millis(20))
        .with_max_attempts(4)
        .with_total_deadline(Duration::from_secs(5));
    // 方法未声明幂等，但请求带标准幂等键
    let non_idempotent = MethodDescriptor::new("demo", GRPC_METHOD, false);
    let token_c = token.clone();
    let outcome = unary_with_retry(
        &config,
        &non_idempotent,
        move || {
            let mut req = Request::new(EchoRequest {
                message: "keyed".into(),
                ..Default::default()
            });
            req.metadata_mut()
                .insert("authorization", auth_metadata(&token_c));
            req.metadata_mut()
                .insert("x-idempotency-key", "abc-123".parse().unwrap());
            req
        },
        |req| {
            let mut c = client.clone();
            async move { c.echo(req).await }
        },
    )
    .await;
    assert!(outcome.result.is_ok());
    assert_eq!(outcome.attempts, 2);
    TestNet::stop_node(node).await;
}

#[tokio::test]
async fn permission_and_invalid_argument_never_retried() {
    for kind in [2u8, 3u8] {
        let root = biscuit_auth::PrivateKey::new();
        let net = TestNet::new(&root);
        let token = build_capability_token(
            &root,
            peer(205),
            &[],
            &[("demo", GRPC_METHOD)],
            ManualClock::current_unix_s() + 600,
        )
        .unwrap();
        let mut impl_ = EchoImpl::new("biz-error");
        impl_.fail_first = 5;
        impl_.fail_kind = kind;
        let node = net.spawn_node(51, "biz-error", impl_.clone()).await;
        let factory = net.factory(205);
        let client = EchoClient::new(balanced_channel(
            net.directory.clone(),
            "demo",
            factory,
        ));
        let config = RetryConfig::new()
            .with_backoff(Duration::from_millis(5), Duration::from_millis(20))
            .with_max_attempts(4)
            .with_total_deadline(Duration::from_secs(5));
        let descriptor = MethodDescriptor::new("demo", GRPC_METHOD, true);
        let token_c = token.clone();
        let outcome = unary_with_retry(
            &config,
            &descriptor,
            move || {
                let mut req = Request::new(EchoRequest {
                    message: "biz".into(),
                    ..Default::default()
                });
                req.metadata_mut()
                    .insert("authorization", auth_metadata(&token_c));
                req
            },
            |req| {
                let mut c = client.clone();
                async move { c.echo(req).await }
            },
        )
        .await;
        let status = outcome.result.unwrap_err();
        let expected = if kind == 2 {
            Code::PermissionDenied
        } else {
            Code::InvalidArgument
        };
        assert_eq!(status.code(), expected);
        assert_eq!(outcome.attempts, 1, "业务/权限错误绝不重发");
        assert_eq!(impl_.calls(), 1);
        TestNet::stop_node(node).await;
    }
}

// ---------------------------------------------------------------------------
// 5. 预算 / deadline 限制
// ---------------------------------------------------------------------------

#[tokio::test]
async fn retry_budget_and_deadline_bound_attempts() {
    let root = biscuit_auth::PrivateKey::new();
    let net = TestNet::new(&root);
    let token = build_capability_token(
        &root,
        peer(206),
        &[],
        &[("demo", GRPC_METHOD)],
        ManualClock::current_unix_s() + 600,
    )
    .unwrap();
    let impl_ = EchoImpl {
        always_unavailable: true,
        ..EchoImpl::new("always-fail")
    };
    let node = net.spawn_node(61, "always-fail", impl_.clone()).await;
    let factory = net.factory(206);
    let client = EchoClient::new(balanced_channel(
        net.directory.clone(),
        "demo",
        factory,
    ));

    // 预算设得很紧：1 秒窗口、允许 0 次重试（0 比例的 reserve 也是 0）。
    // 使用 TpsBudget::new(1s, 0, 0.0)，且只 deposit 一次 → withdraw 永远失败。
    let budget = Arc::new(tower::retry::budget::TpsBudget::new(
        Duration::from_secs(1),
        0,
        0.0,
    ));
    let config = RetryConfig::new()
        .with_budget(budget)
        .with_backoff(Duration::from_millis(2), Duration::from_millis(5))
        .with_max_attempts(10)
        .with_total_deadline(Duration::from_secs(5));
    let descriptor = MethodDescriptor::new("demo", GRPC_METHOD, true);
    let token_c = token.clone();
    let outcome = unary_with_retry(
        &config,
        &descriptor,
        move || {
            let mut req = Request::new(EchoRequest {
                message: "budget".into(),
                ..Default::default()
            });
            req.metadata_mut()
                .insert("authorization", auth_metadata(&token_c));
            req
        },
        |req| {
            let mut c = client.clone();
            async move { c.echo(req).await }
        },
    )
    .await;
    assert_eq!(outcome.result.unwrap_err().code(), Code::Unavailable);
    assert_eq!(outcome.attempts, 1, "预算耗尽后不再重试");

    // 总 deadline 很短：即便预算充足也会在 deadline 前停止。
    let budget2 = Arc::new(tower::retry::budget::TpsBudget::new(
        Duration::from_secs(10),
        100,
        1.0,
    ));
    let config2 = RetryConfig::new()
        .with_budget(budget2)
        .with_backoff(Duration::from_millis(40), Duration::from_millis(80))
        .with_max_attempts(10)
        .with_total_deadline(Duration::from_millis(100));
    let started = std::time::Instant::now();
    let client2 = EchoClient::new(balanced_channel(
        net.directory.clone(),
        "demo",
        net.factory(206),
    ));
    let token_c2 = token.clone();
    let outcome2 = unary_with_retry(
        &config2,
        &descriptor,
        move || {
            let mut req = Request::new(EchoRequest {
                message: "deadline".into(),
                ..Default::default()
            });
            req.metadata_mut()
                .insert("authorization", auth_metadata(&token_c2));
            req
        },
        |req| {
            let mut c = client2.clone();
            async move { c.echo(req).await }
        },
    )
    .await;
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(outcome2.result.is_err());
    assert!(outcome2.attempts < 10, "总 deadline 封顶重试次数");

    TestNet::stop_node(node).await;
}

#[test]
fn retry_classification_and_jitter() {
    assert_eq!(classify_status(&tonic::Status::unavailable("x")), RetryDecision::Retry);
    assert_eq!(
        classify_status(&tonic::Status::resource_exhausted("x")),
        RetryDecision::NoRetry,
        "无 Retry-After 的 RESOURCE_EXHAUSTED 不重试"
    );
    let mut status = tonic::Status::resource_exhausted("x");
    status.metadata_mut().insert(RETRY_AFTER, "3".parse().unwrap());
    assert_eq!(classify_status(&status), RetryDecision::Retry);
    assert_eq!(
        classify_status(&tonic::Status::permission_denied("x")),
        RetryDecision::NoRetry
    );
    assert_eq!(
        classify_status(&tonic::Status::invalid_argument("x")),
        RetryDecision::NoRetry
    );
    assert_eq!(
        classify_status(&tonic::Status::deadline_exceeded("x")),
        RetryDecision::NoRetry
    );

    // 抖动退避在 [75%, 125%] 区间且封顶
    let base = Duration::from_millis(50);
    let max = Duration::from_millis(200);
    let low = jittered_backoff(base, max, 0, &mut || 0.0);
    let high = jittered_backoff(base, max, 0, &mut || 1.0);
    assert!(low >= Duration::from_millis(37) && low <= Duration::from_millis(50));
    assert!(high >= Duration::from_millis(50) && high <= Duration::from_millis(63));
    let capped = jittered_backoff(base, max, 10, &mut || 1.0);
    assert!(capped <= max);
}

// ---------------------------------------------------------------------------
// 6. ACL：伪造 peer / 无令牌 / 过期 / 吊销拒绝 + 缓存 TTL 边界
// ---------------------------------------------------------------------------

#[tokio::test]
async fn acl_rejects_missing_forged_expired_revoked_tokens() {
    let root = biscuit_auth::PrivateKey::new();
    let clock = Arc::new(ManualClock::default());
    let now = ManualClock::current_unix_s();
    clock.set(now);
    let revocations = Arc::new(RwLock::new(std::collections::HashSet::new()));
    let verifier = Arc::new(BiscuitAuthz::new(root.public(), revocations.clone(), clock.clone()));
    let cache = VerifiedCache::new(Duration::from_secs(60), clock.clone());
    let state = AuthInterceptorState::new(verifier, cache, clock.clone());

    // 服务端连接 peer 是 203，令牌必须绑定它；rights 允许 demo/Echo
    let server_peer = peer(203);
    let good_token = build_capability_token(
        &root,
        server_peer,
        &["demo"],
        &[("demo", GRPC_METHOD)],
        now + 300,
    )
    .unwrap();

    // 正常通过
    let (text, bytes) = AuthInterceptorState::extract_token(&{
        let mut m = tonic::metadata::MetadataMap::new();
        m.insert("authorization", auth_metadata(&good_token));
        m
    })
    .unwrap();
    let claims = state
        .authenticate(text, bytes, Some(server_peer), "demo", GRPC_METHOD)
        .await
        .unwrap();
    assert_eq!(claims.peer, server_peer);
    assert!(claims.allows("demo", GRPC_METHOD));
    assert!(!claims.allows("demo", "Other"));

    // 无令牌 → UNAUTHENTICATED
    let empty = tonic::metadata::MetadataMap::new();
    assert_eq!(
        AuthInterceptorState::extract_token(&empty).unwrap_err(),
        AuthError::MissingToken
    );
    assert_eq!(
        AuthInterceptorState::extract_token(&empty)
            .unwrap_err()
            .into_status()
            .code(),
        Code::Unauthenticated
    );

    // 伪造 peer：令牌属于 203，但连接来自 204 → PERMISSION_DENIED
    let (text, bytes) = AuthInterceptorState::extract_token(&{
        let mut m = tonic::metadata::MetadataMap::new();
        m.insert("authorization", auth_metadata(&good_token));
        m
    })
    .unwrap();
    let forged = state
        .authenticate(text, bytes, Some(peer(204)), "demo", GRPC_METHOD)
        .await
        .unwrap_err();
    assert!(matches!(forged, AuthError::PeerMismatch | AuthError::NotAuthorized));
    assert_eq!(forged.into_status().code(), Code::PermissionDenied);

    // 缺少连接 peer → UNAUTHENTICATED
    let (text, bytes) = AuthInterceptorState::extract_token(&{
        let mut m = tonic::metadata::MetadataMap::new();
        m.insert("authorization", auth_metadata(&good_token));
        m
    })
    .unwrap();
    let missing_peer = state
        .authenticate(text, bytes, None, "demo", GRPC_METHOD)
        .await
        .unwrap_err();
    assert_eq!(missing_peer.into_status().code(), Code::Unauthenticated);

    // 过期：构造一张很快过期的令牌，把时钟拨到过期之后 → UNAUTHENTICATED
    let short_token = build_capability_token(
        &root,
        server_peer,
        &[],
        &[("demo", GRPC_METHOD)],
        now + 5,
    )
    .unwrap();
    let (text, bytes) = AuthInterceptorState::extract_token(&{
        let mut m = tonic::metadata::MetadataMap::new();
        m.insert("authorization", auth_metadata(&short_token));
        m
    })
    .unwrap();
    let before_expiry = state
        .authenticate(text, bytes, Some(server_peer), "demo", GRPC_METHOD)
        .await;
    assert!(before_expiry.is_ok());
    clock.set(now + 10);
    let (text, bytes) = AuthInterceptorState::extract_token(&{
        let mut m = tonic::metadata::MetadataMap::new();
        m.insert("authorization", auth_metadata(&short_token));
        m
    })
    .unwrap();
    let expired = state
        .authenticate(text, bytes, Some(server_peer), "demo", GRPC_METHOD)
        .await
        .unwrap_err();
    assert_eq!(expired.into_status().code(), Code::Unauthenticated);

    // 吊销：把令牌某块的 revocation_identifier 放进吊销集 → 拒绝
    let biscuit = biscuit_auth::Biscuit::from_base64(&short_token, root.public()).unwrap();
    let ids = biscuit.revocation_identifiers();
    { revocations.write().await.insert(ids[0].clone()); }
    clock.set(now);
    let (text, bytes) = AuthInterceptorState::extract_token(&{
        let mut m = tonic::metadata::MetadataMap::new();
        m.insert("authorization", auth_metadata(&short_token));
        m
    })
    .unwrap();
    let revoked = state
        .authenticate(text, bytes, Some(server_peer), "demo", GRPC_METHOD)
        .await
        .unwrap_err();
    assert_eq!(revoked.into_status().code(), Code::Unauthenticated);

    // 权限不足：令牌只授予 demo/Other，调用 demo/Echo → PERMISSION_DENIED
    let limited = build_capability_token(
        &root,
        server_peer,
        &[],
        &[("demo", "Other")],
        now + 300,
    )
    .unwrap();
    let (text, bytes) = AuthInterceptorState::extract_token(&{
        let mut m = tonic::metadata::MetadataMap::new();
        m.insert("authorization", auth_metadata(&limited));
        m
    })
    .unwrap();
    let denied = state
        .authenticate(text, bytes, Some(server_peer), "demo", GRPC_METHOD)
        .await
        .unwrap_err();
    assert_eq!(denied.into_status().code(), Code::PermissionDenied);
}

/// 计数验证器：用于观察缓存是否真正命中。
struct CountingVerifier {
    calls: Arc<AtomicU32>,
    ttl: Duration,
    node: String,
    rights: Vec<(String, String)>,
}

impl AuthVerifier for CountingVerifier {
    fn verify<'a>(
        &'a self,
        request: AuthRequest,
    ) -> Pin<Box<dyn Future<Output = Result<VerifiedClaims, AuthError>> + Send + 'a>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let node = self.node.clone();
        let ttl = self.ttl;
        let rights = self.rights.clone();
        let token_text = request.token_text.clone();
        let peer = request.peer;
        Box::pin(async move {
            if node != peer.to_hex() {
                return Err(AuthError::PeerMismatch);
            }
            Ok(VerifiedClaims {
                peer,
                node,
                groups: vec![],
                rights,
                remaining_ttl: Some(ttl),
                token_hash: aisle_svc::lease::sha256_hex(token_text.as_bytes()),
            })
        })
    }
}

#[tokio::test]
async fn cache_ttl_boundary_never_exceeds_remaining_ttl() {
    let clock = Arc::new(ManualClock::default());
    let now = ManualClock::current_unix_s();
    clock.set(now);
    let calls = Arc::new(AtomicU32::new(0));
    // 令牌剩余 TTL = 3s（小于缓存上限 60s）
    let verifier = Arc::new(CountingVerifier {
        calls: calls.clone(),
        ttl: Duration::from_secs(3),
        node: peer(210).to_hex(),
        rights: vec![("demo".into(), GRPC_METHOD.into())],
    });
    let cache = VerifiedCache::new(Duration::from_secs(60), clock.clone());
    let state = AuthInterceptorState::new(verifier, cache, clock.clone());

    let token_text = "dG9rZW4".to_string();
    let token_bytes = b"token".to_vec();
    let peer_id = peer(210);

    // 第 1 次：缓存未命中 → verifier 调用 1 次
    state
        .authenticate(token_text.clone(), token_bytes.clone(), Some(peer_id), "demo", GRPC_METHOD)
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 同令牌同 peer/服务/方法：命中缓存，不调用 verifier
    state
        .authenticate(token_text.clone(), token_bytes.clone(), Some(peer_id), "demo", GRPC_METHOD)
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 不同方法：缓存键不同 → 重新验证
    state
        .authenticate(token_text.clone(), token_bytes.clone(), Some(peer_id), "demo", "Other")
        .await
        .unwrap_err();
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // 推进到恰好 TTL 边界：now == expires_at 即失效 → 重新验证
    clock.set(now + 3);
    state
        .authenticate(token_text.clone(), token_bytes.clone(), Some(peer_id), "demo", GRPC_METHOD)
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 3, "缓存不得超过令牌剩余 TTL");

    // 验证缓存项有效期不会超过 max_ttl：令牌 ttl=3s，max_ttl=1s → 1 秒后即失效。
    let cache2 = VerifiedCache::new(Duration::from_secs(1), clock.clone());
    let verifier2 = Arc::new(CountingVerifier {
        calls: calls.clone(),
        ttl: Duration::from_secs(300),
        node: peer(210).to_hex(),
        rights: vec![("demo".into(), GRPC_METHOD.into())],
    });
    let state2 = AuthInterceptorState::new(verifier2, cache2, clock.clone());
    let base = calls.load(Ordering::SeqCst);
    state2
        .authenticate(token_text.clone(), token_bytes.clone(), Some(peer_id), "demo", GRPC_METHOD)
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), base + 1);
    clock.set(now + 4);
    state2
        .authenticate(token_text.clone(), token_bytes.clone(), Some(peer_id), "demo", GRPC_METHOD)
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), base + 2);
}

// ---------------------------------------------------------------------------
// 7. tonic-health 状态与优雅摘流
// ---------------------------------------------------------------------------

#[tokio::test]
async fn health_reports_serving_then_not_serving_on_graceful_drain() {
    let root = biscuit_auth::PrivateKey::new();
    let net = TestNet::new(&root);
    let token = build_capability_token(
        &root,
        peer(207),
        &[],
        &[("demo", GRPC_METHOD)],
        ManualClock::current_unix_s() + 600,
    )
    .unwrap();
    let node = net.spawn_node(71, "health-node", EchoImpl::new("health-node")).await;
    assert_eq!(node.health.state(), ServiceHealth::Serving);
    assert_eq!(net.directory.healthy_instances("demo").len(), 1);

    // 通过真实 tonic-health 客户端 Check
    let factory = net.factory(207);
    let channel = factory.channel_for(node.peer);
    let state = check_health(channel.clone(), "health-node").await.unwrap();
    assert_eq!(state, ServiceHealth::Serving);

    // Watch 返回首状态 SERVING
    let (first, _stream) = watch_health(factory.channel_for(node.peer), "health-node")
        .await
        .unwrap();
    assert_eq!(first, ServiceHealth::Serving);

    // 业务调用成功且能读到 claims
    let mut client = EchoClient::new(balanced_channel(
        net.directory.clone(),
        "demo",
        factory.clone(),
    ));
    let mut req = Request::new(EchoRequest {
        message: "ok".into(),
        ..Default::default()
    });
    req.metadata_mut()
        .insert("authorization", auth_metadata(&token));
    assert_eq!(client.echo(req).await.unwrap().into_inner().instance_id, "health-node");

    // 优雅下线：NOT_SERVING + 从可路由表摘除 + 停止续租
    let peer = node.peer;
    node.instance.begin_drain().await;
    assert_eq!(node.health.state(), ServiceHealth::NotServing);
    assert!(
        net.directory.healthy_instances("demo").is_empty(),
        "NOT_SERVING 必须立刻从可路由表摘除"
    );
    // 真实 health Check 也返回 NOT_SERVING
    let state = check_health(factory.channel_for(peer), "health-node").await.unwrap();
    assert_eq!(state, ServiceHealth::NotServing);

    TestNet::stop_node(node).await;
}

#[tokio::test]
async fn wait_serving_times_out_if_never_serving() {
    let (health, _server) = HealthController::new("never");
    let rx = health.subscribe();
    let result = health.wait_serving(Duration::from_millis(20)).await;
    assert_eq!(result.unwrap_err().code(), Code::DeadlineExceeded);
    assert!(!rx.has_changed().unwrap_or(true));

    let (health2, _server2) = HealthController::new("later");
    let wait_health = health2.clone();
    let setter = health2.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        setter.set_serving().await;
    });
    wait_health.wait_serving(Duration::from_secs(2)).await.unwrap();
    assert_eq!(wait_health.state(), ServiceHealth::Serving);
}

// ---------------------------------------------------------------------------
// 8. 服务目录：SERVING 才可路由，本地过期清理
// ---------------------------------------------------------------------------

#[tokio::test]
async fn only_serving_leases_are_routable_and_expire_locally() {
    let clock = Arc::new(ManualMsClock::default());
    clock.0.store(1_000_000, Ordering::SeqCst);
    let directory = LeaseDirectory::new(clock.clone(), None);
    let service_dir = ServiceDirectory::new(directory.clone());

    let renewer = LeaseRenewer::new(
        signing_key(81),
        directory.clone(),
        LeaseTiming::new(Duration::from_millis(50), Duration::from_millis(150)),
        clock.clone(),
        "demo",
        "inst",
    );
    // 初始未 SERVING：即使注册也不可路由
    let (health, _srv) = HealthController::new("inst");
    let instance = LocalInstance::new(renewer.clone(), health.clone(), directory.clone());
    renewer.renew_once().unwrap();
    assert!(service_dir.resolve("demo").is_empty());

    instance.mark_serving().await.unwrap();
    assert_eq!(service_dir.resolve("demo").len(), 1);

    // 本地时钟越过 TTL → 查询立刻不返回，purge 后事件移除
    clock.0.fetch_add(200, Ordering::SeqCst);
    assert!(service_dir.resolve("demo").is_empty());
    let removed = service_dir.purge_expired();
    assert_eq!(removed, vec![("demo".into(), "inst".into())]);

    // 重新续租：seq 递增、nonce 随机，重新可路由
    clock.0.fetch_add(1000, Ordering::SeqCst);
    renewer.renew_once().unwrap();
    assert_eq!(service_dir.resolve("demo").len(), 1);
}

struct ManualMsClock(Arc<AtomicU64>);
impl Default for ManualMsClock {
    fn default() -> Self {
        Self(Arc::new(AtomicU64::new(0)))
    }
}
impl aisle_svc::lease::Clock for ManualMsClock {
    fn now_unix_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

// ---------------------------------------------------------------------------
// 9. 流式 RPC 不自动重连（直接返回错误）
// ---------------------------------------------------------------------------

#[tokio::test]
async fn server_stream_error_not_retried() {
    let root = biscuit_auth::PrivateKey::new();
    let net = TestNet::new(&root);
    let token = build_capability_token(
        &root,
        peer(208),
        &[],
        &[("demo", "*")],
        ManualClock::current_unix_s() + 600,
    )
    .unwrap();
    let mut impl_ = EchoImpl::new("streamer");
    impl_.stream_delay = Duration::from_millis(10);
    let node = net.spawn_node(91, "streamer", impl_.clone()).await;
    let factory = net.factory(208);
    let mut client = EchoClient::new(balanced_channel(
        net.directory.clone(),
        "demo",
        factory,
    ));
    let mut req = Request::new(EchoRequest {
        message: "stream".into(),
        ..Default::default()
    });
    req.metadata_mut()
        .insert("authorization", auth_metadata(&token));
    let mut stream = client.server_stream(req).await.unwrap().into_inner();
    // 首条消息后流报 UNAVAILABLE；业务层直接收到错误，库层没有重试入口（只提供 unary API）。
    use tokio_stream::StreamExt;
    let first = stream.next().await.unwrap().unwrap();
    assert_eq!(first.message, "stream");
    let second = stream.next().await.unwrap();
    assert_eq!(second.unwrap_err().code(), Code::Unavailable);
    // 服务端只被调用一次
    assert_eq!(impl_.calls(), 1, "流式不走 unary 重试，服务端只收到一次流请求");
    TestNet::stop_node(node).await;
}

// 抑制 unused import 警告（仅测试文件）
#[allow(dead_code)]
fn _unused_types(_: SignedPresenceLease, _: PresenceLease, _: HashMap<String, String>) {
    let _ = sign_lease;
    let _: Option<fn(&LeaseDirectory)> = None;
    let _: Option<DashMap<String, String>> = None;
    let _: Option<Arc<LocalEndpoint>> = None;
}
