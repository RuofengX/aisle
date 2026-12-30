//! 证明 `svc_channel` 能给标准 tonic 生成客户端使用：p2c 多副本、令牌 metadata 注入、
//! 以及幂等 unary 重试边界（仅 UNAVAILABLE / 带 Retry-After 的 RESOURCE_EXHAUSTED）。

mod support;

use std::sync::atomic::Ordering;
use std::time::Duration;

use aisle_sdk::app::RuntimeTransport;
use aisle_sdk::proto::aisle::runtime::v1::runtime_service_client::RuntimeServiceClient;
use aisle_sdk::proto::aisle::runtime::v1::{ChannelEndpoint, OpenChannelRequest};
use aisle_sdk::svc::{AuthInterceptor, RetryExecutor};
use aisle_sdk::{AppContext, InstanceDeclaration, SdkError};
use support::MockRuntime;

async fn start_endpoint(label: &str) -> MockRuntime {
    let runtime = MockRuntime::new(support::temp_socket_path(label));
    runtime.serve().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    runtime
}

#[tokio::test]
async fn svc_channel_works_with_generated_client_and_injects_token() {
    let ep1 = start_endpoint("svc-1").await;
    let ep2 = start_endpoint("svc-2").await;
    // 运行时入口（本机）也由 ep1 监听 socket 扮演；这里单独起一个控制面。
    let control = start_endpoint("svc-control").await;
    let addr1 = ep1.socket_path.to_string_lossy().to_string();
    let addr2 = ep2.socket_path.to_string_lossy().to_string();
    {
        let mut endpoints = control.service_endpoints.lock().unwrap();
        endpoints.push(ChannelEndpoint {
            instance_id: "i-1".into(),
            endpoint_id: "e-1".into(),
            address: addr1.clone(),
            version: "1".into(),
            labels: Default::default(),
        });
        endpoints.push(ChannelEndpoint {
            instance_id: "i-2".into(),
            endpoint_id: "e-2".into(),
            address: addr2.clone(),
            version: "1".into(),
            labels: Default::default(),
        });
    }
    let ctx = AppContext::connect_with(
        RuntimeTransport::Socket(control.socket_path.clone()),
        "instance-svc",
        InstanceDeclaration::default(),
    )
    .await
    .expect("connect");
    ctx.cancel_auto_renew().await;
    let channel = ctx.svc_channel("image-gen").await.expect("svc channel");
    assert_eq!(
        channel.current_authorization(),
        ctx.authorization_header().unwrap()
    );

    // 直接用标准 tonic-prost-build 生成的客户端消费 SvcChannel。
    let mut client = RuntimeServiceClient::new(channel);
    for i in 0..8 {
        let resp = client
            .open_channel(OpenChannelRequest {
                service_name: format!("call-{i}"),
                protocol: "grpc".into(),
            })
            .await
            .expect("generated client call through svc channel");
        assert_eq!(resp.into_inner().service_name, format!("call-{i}"));
    }
    // 两个副本都被 p2c 选到（8 次调用下概率极低只命中一个）。
    let total = ep1.captured.open_channels.load(Ordering::SeqCst)
        + ep2.captured.open_channels.load(Ordering::SeqCst);
    assert_eq!(total, 8);
    assert!(
        ep1.captured.open_channels.load(Ordering::SeqCst) > 0
            && ep2.captured.open_channels.load(Ordering::SeqCst) > 0,
        "p2c must spread calls across both healthy replicas"
    );
}

#[tokio::test]
async fn svc_channel_without_endpoints_reports_no_endpoint() {
    let control = start_endpoint("svc-empty").await;
    let ctx = AppContext::connect_with(
        RuntimeTransport::Socket(control.socket_path.clone()),
        "instance-svc-empty",
        InstanceDeclaration::default(),
    )
    .await
    .expect("connect");
    ctx.cancel_auto_renew().await;
    let err = match ctx.svc_channel("missing").await {
        Ok(_) => panic!("expected NoEndpoint"),
        Err(err) => err,
    };
    assert!(matches!(err, SdkError::NoEndpoint(name) if name == "missing"));
}

#[tokio::test]
async fn auth_interceptor_sets_authorization_metadata() {
    let mut interceptor = AuthInterceptor::new(std::sync::Arc::new(std::sync::RwLock::new(
        "Bearer tok-1".to_string(),
    )));
    use tonic::service::Interceptor;
    let req = interceptor
        .call(tonic::Request::new(()))
        .expect("interceptor ok");
    assert_eq!(
        req.metadata()
            .get("authorization")
            .unwrap()
            .to_str()
            .unwrap(),
        "Bearer tok-1"
    );
}

#[tokio::test]
async fn retry_only_for_idempotent_unavailable_and_rate_limited_resource_exhausted() {
    let executor = RetryExecutor::new();
    // 幂等 + 连续两次 UNAVAILABLE 后成功。
    let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let result: Result<tonic::Response<u64>, SdkError> = executor
        .unary(true, Duration::from_secs(2), || {
            let attempts = attempts.clone();
            async move {
                let n = attempts.fetch_add(1, Ordering::SeqCst);
                if n < 2 {
                    Err(tonic::Status::unavailable("leader moved"))
                } else {
                    Ok(tonic::Response::new(99u64))
                }
            }
        })
        .await;
    assert_eq!(result.unwrap().into_inner(), 99);
    assert_eq!(attempts.load(Ordering::SeqCst), 3);

    // 非幂等：失败直接返回，不重发。
    let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let result: Result<tonic::Response<u64>, SdkError> = executor
        .unary(false, Duration::from_secs(2), || {
            let attempts = attempts.clone();
            async move {
                attempts.fetch_add(1, Ordering::SeqCst);
                Err(tonic::Status::unavailable("leader moved"))
            }
        })
        .await;
    assert!(
        matches!(result, Err(SdkError::Runtime(status)) if status.code() == tonic::Code::Unavailable)
    );
    assert_eq!(attempts.load(Ordering::SeqCst), 1);

    // 权限/业务错误绝不重试。
    for code in [
        tonic::Code::PermissionDenied,
        tonic::Code::InvalidArgument,
        tonic::Code::Unauthenticated,
    ] {
        let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let result: Result<tonic::Response<u64>, SdkError> = executor
            .unary(true, Duration::from_secs(2), || {
                let attempts = attempts.clone();
                async move {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    Err(tonic::Status::new(code, "nope"))
                }
            })
            .await;
        assert!(result.is_err());
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "code {code:?} must not retry"
        );
    }

    // RESOURCE_EXHAUSTED 只有带 Retry-After 才重试。
    let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let result: Result<tonic::Response<u64>, SdkError> = executor
        .unary(true, Duration::from_secs(2), || {
            let attempts = attempts.clone();
            async move {
                attempts.fetch_add(1, Ordering::SeqCst);
                Err(tonic::Status::resource_exhausted("busy"))
            }
        })
        .await;
    assert!(result.is_err());
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        1,
        "no Retry-After => no retry"
    );

    let attempts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let result: Result<tonic::Response<u64>, SdkError> = executor
        .unary(true, Duration::from_secs(2), || {
            let attempts = attempts.clone();
            async move {
                let n = attempts.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    let mut status = tonic::Status::resource_exhausted("busy");
                    status
                        .metadata_mut()
                        .insert("retry-after", "1".parse().unwrap());
                    Err(status)
                } else {
                    Ok(tonic::Response::new(7u64))
                }
            }
        })
        .await;
    assert_eq!(result.unwrap().into_inner(), 7);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
}
