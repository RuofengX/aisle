//! 证明 `AppContext::connect` 通过 `AISLE_RUNTIME_FD` 接管已连接 Unix socket fd 的
//! 所有权：能完成真实 gRPC 注册、析构后 fd 被关闭、且拒绝非 socket fd。

mod support;

use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use aisle_sdk::proto::aisle::db::v1::db_service_server::DbServiceServer;
use aisle_sdk::proto::aisle::runtime::v1::runtime_service_server::RuntimeServiceServer;
use aisle_sdk::proto::aisle::sys::v1::sys_service_server::SysServiceServer;
use aisle_sdk::{AppContext, InstanceDeclaration, RuntimeTransport};
use support::{MockRuntime, fd_is_open};

/// 在已连接的 socketpair 服务端半端上运行 mock gRPC 服务；返回 (client fd, 服务任务)。
///
/// 不依赖任何进程级共享状态：fd 直接作为返回值，测试并行也互不干扰。
async fn serve_on_connected_stream(runtime: MockRuntime) -> (i32, tokio::task::JoinHandle<()>) {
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
    (client_fd, handle)
}

/// 在 `drop(ctx)` 等待 tonic 后台连接任务释放接管的 fd 后，判断原 fd
/// 是否已经关闭。用 `(st_dev, st_ino)` 而不是只看 `fcntl(F_GETFD)`：并行测试
/// 可能复用同一个 fd 编号，此时编号虽“打开”但已指向另一个对象（不是泄漏）。
async fn wait_fd_released(fd: i32, expected: (u64, u64), timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::fstat(fd, &mut st) };
        if rc != 0 {
            return true; // EBADF：fd 已关闭
        }
        if st.st_dev != expected.0 || st.st_ino != expected.1 {
            return true; // 编号被别的对象复用，原来的 socket 已关闭
        }
        if Instant::now() >= deadline {
            return false;
        }
        // 必须 async 让出执行权：`#[tokio::test]` 默认单线程运行时，阻塞会饿死
        // tonic 后台连接任务，导致 fd 永远不被关闭。
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn fd_identity(fd: i32) -> (u64, u64) {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(fd, &mut st) };
    assert_eq!(rc, 0, "fstat on dup'd fd must succeed");
    (st.st_dev, st.st_ino)
}
#[tokio::test]
async fn runtime_fd_ownership_and_real_grpc_registration() {
    let runtime = MockRuntime::new(support::temp_socket_path("fd"));
    let (client_fd, handle) = serve_on_connected_stream(runtime.clone()).await;
    assert!(client_fd >= 0);
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert!(
        fd_is_open(client_fd),
        "dup'd fd must be open before connect"
    );
    let original = fd_identity(client_fd);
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
    // 关闭发生在 tonic 后台连接任务回收流时，给繁忙机器留出充足窗口。
    drop(ctx);
    assert!(
        wait_fd_released(client_fd, original, Duration::from_secs(5)).await,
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

#[test]
fn env_fd_takes_priority_over_management_socket() {
    // 用纯函数注入变量值，不修改进程级环境变量：与其它测试并行也安全，且同一
    // 个测试一次性覆盖 fd 优先 / 回退 socket / 非法 fd / 空串 / 默认路径全部行为。
    use aisle_sdk::app::resolve_runtime_transport;

    // 1) 非空 fd 优先于 socket 路径。
    let transport =
        resolve_runtime_transport(Some("7"), Some("/tmp/should-not-be-used.sock"), None)
            .expect("discover");
    match transport {
        RuntimeTransport::ConnectedFd(fd) => assert_eq!(fd, 7),
        other => panic!("expected ConnectedFd, got {other:?}"),
    }

    // 2) fd 为空/空白时回退到 socket 路径。
    for empty in [None, Some(""), Some("   ")] {
        let fallback = resolve_runtime_transport(empty, Some("/tmp/should-not-be-used.sock"), None)
            .expect("fallback");
        match fallback {
            RuntimeTransport::Socket(path) => {
                assert_eq!(path.to_string_lossy(), "/tmp/should-not-be-used.sock")
            }
            other => panic!("expected Socket fallback, got {other:?}"),
        }
    }

    // 3) fd 非数字或负数立即报错（不静默回退到 socket）。
    for bad in ["abc", "-1"] {
        let err = resolve_runtime_transport(Some(bad), Some("/tmp/x.sock"), None)
            .expect_err("invalid fd must be rejected");
        assert!(matches!(err, aisle_sdk::SdkError::NotConnected(_)), "{err:?}");
    }

    // 4) 全空：回退默认管理 socket。
    let default = resolve_runtime_transport(None, None, None).expect("default");
    match default {
        RuntimeTransport::Socket(path) => assert_eq!(
            path.to_string_lossy(),
            aisle_sdk::app::DEFAULT_MANAGEMENT_SOCKET
        ),
        other => panic!("expected default socket, got {other:?}"),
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
