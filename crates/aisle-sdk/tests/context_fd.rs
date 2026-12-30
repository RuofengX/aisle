//! 证明 `AppContext::connect` 通过 `AISLE_RUNTIME_FD` 接管已连接 Unix socket fd 的
//! 所有权：能完成真实 gRPC 注册、析构后 fd 被关闭、且拒绝非 socket fd。

mod support;

use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aisle_sdk::app::{RUNTIME_FD_ENV, RUNTIME_SOCKET_ENV, discover_runtime_transport};
use aisle_sdk::proto::aisle::db::v1::db_service_server::DbServiceServer;
use aisle_sdk::proto::aisle::runtime::v1::runtime_service_server::RuntimeServiceServer;
use aisle_sdk::proto::aisle::sys::v1::sys_service_server::SysServiceServer;
use aisle_sdk::{AppContext, InstanceDeclaration, RuntimeTransport};
use support::{MockRuntime, fd_is_open};

/// 在已连接的 socketpair 服务端半端上运行 mock gRPC 服务。
async fn serve_on_connected_stream(runtime: MockRuntime) -> tokio::task::JoinHandle<()> {
    let (client, server) = UnixStream::pair().expect("socketpair");
    let client_fd = unsafe { libc::dup(client.as_raw_fd()) };
    drop(client);
    server.set_nonblocking(true).expect("nonblocking");
    let tokio_server = tokio::net::UnixStream::from_std(server).expect("tokio unix");
    let incoming = tokio_stream::once(Ok::<_, std::io::Error>(tokio_server));
    let db = runtime.clone();
    let sys = runtime.clone();
    let handle = tokio::spawn(async move {
        let _ = tonic::transport::Server::builder()
            .add_service(RuntimeServiceServer::new(runtime))
            .add_service(DbServiceServer::new(db))
            .add_service(SysServiceServer::new(sys))
            .serve_with_incoming(incoming)
            .await;
    });
    // 把 client_fd 借道线程局部返回；简单起见存到环境里不行，改为返回值。
    SERVER_FD.with(|_| {});
    CLIENT_FD.store(client_fd, Ordering::SeqCst);
    handle
}

use std::sync::atomic::AtomicI32;
static CLIENT_FD: AtomicI32 = AtomicI32::new(-1);
thread_local! {
    static SERVER_FD: () = ();
}

#[tokio::test]
async fn runtime_fd_ownership_and_real_grpc_registration() {
    let runtime = MockRuntime::new(support::temp_socket_path("fd"));
    let handle = serve_on_connected_stream(runtime.clone()).await;
    let client_fd = CLIENT_FD.load(Ordering::SeqCst);
    assert!(client_fd >= 0);
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert!(
        fd_is_open(client_fd),
        "dup'd fd must be open before connect"
    );
    let ctx = AppContext::connect_with(
        RuntimeTransport::ConnectedFd(client_fd),
        "instance-fd",
        InstanceDeclaration {
            app_id: "test-app".into(),
            service_name: "test".into(),
            ..Default::default()
        },
    )
    .await
    .expect("connect through runtime fd");
    assert_eq!(ctx.instance_id(), "instance-fd");
    assert_eq!(ctx.endpoint_id(), "endpoint-mock-1");
    assert_eq!(ctx.instance_public_key(), &[1, 2, 3, 4]);
    assert!(
        ctx.authorization_header()
            .unwrap()
            .starts_with("Bearer cap-token-")
    );
    assert_eq!(runtime.captured.registrations.load(Ordering::SeqCst), 1);

    // 自动续签任务在运行；取消后幂等且已结束。
    assert!(ctx.auto_renew_running());
    assert!(ctx.cancel_auto_renew().await);
    assert!(!ctx.auto_renew_running());
    assert!(!ctx.cancel_auto_renew().await);

    // 释放 AppContext 后接管的 fd 必须被关闭（无泄漏、无二次关闭 panic）。
    drop(ctx);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !fd_is_open(client_fd),
        "SDK must close the adopted runtime fd"
    );
    handle.abort();
}

#[tokio::test]
async fn non_socket_fd_is_rejected_without_being_closed() {
    let file = std::fs::File::open("/dev/null").expect("open /dev/null");
    let fd = unsafe { libc::dup(file.as_raw_fd()) };
    let err = AppContext::connect_with(
        RuntimeTransport::ConnectedFd(fd),
        "x",
        InstanceDeclaration::default(),
    )
    .await
    .expect_err("regular file fd must be rejected");
    assert!(matches!(err, aisle_sdk::SdkError::NotConnected(_)));
    // 拒绝时不得关闭调用方传入的 fd。
    assert!(fd_is_open(fd));
    unsafe { libc::close(fd) };
}

#[tokio::test]
async fn env_fd_takes_priority_over_management_socket() {
    // 该测试独占环境变量：cargo test 默认并行，单独一个测试进程内先检查/恢复。
    let prev_fd = std::env::var(RUNTIME_FD_ENV).ok();
    let prev_sock = std::env::var(RUNTIME_SOCKET_ENV).ok();
    unsafe {
        std::env::set_var(RUNTIME_FD_ENV, "7");
        std::env::set_var(RUNTIME_SOCKET_ENV, "/tmp/should-not-be-used.sock");
    }
    let transport = discover_runtime_transport().expect("discover");
    match transport {
        RuntimeTransport::ConnectedFd(fd) => assert_eq!(fd, 7),
        other => panic!("expected ConnectedFd, got {other:?}"),
    }
    unsafe {
        std::env::remove_var(RUNTIME_FD_ENV);
    }
    let fallback = discover_runtime_transport().expect("fallback");
    match fallback {
        RuntimeTransport::Socket(path) => {
            assert_eq!(path.to_string_lossy(), "/tmp/should-not-be-used.sock")
        }
        other => panic!("expected Socket fallback, got {other:?}"),
    }
    match prev_fd {
        Some(v) => unsafe { std::env::set_var(RUNTIME_FD_ENV, v) },
        None => {}
    }
    match prev_sock {
        Some(v) => unsafe { std::env::set_var(RUNTIME_SOCKET_ENV, v) },
        None => unsafe { std::env::remove_var(RUNTIME_SOCKET_ENV) },
    }
}

#[tokio::test]
async fn management_socket_fallback_connects_and_registers() {
    let path = support::temp_socket_path("socket");
    let runtime = MockRuntime::new(path.clone());
    runtime.serve().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let ctx = AppContext::connect_with(
        RuntimeTransport::Socket(path),
        "",
        InstanceDeclaration::default(),
    )
    .await
    .expect("connect over management socket");
    // 未提供实例 id 时由 aisled 分配。
    assert!(ctx.instance_id().starts_with("instance-"));
    ctx.cancel_auto_renew().await;
}
