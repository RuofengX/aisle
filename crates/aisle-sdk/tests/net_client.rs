//! SDK `NetClient` 集成测试：真实 tonic gRPC over Unix socket，mock 的
//! `aisle.net.v1.NetService` 挂在 mock 运行时的同一 socket 上（与生产一样，
//! `AppContext::service_address()` 指向它）。验证：
//! - `ctx.net()` 建通道并自动附带 `authorization: Bearer <token>`；
//! - `net_info()` 返回虚拟 IPv6、前缀、成员与 tun 批准状态；
//! - `tunnel()` 双向流：`send_packet` 到达服务端，服务端回送的包由
//!   `recv_packet` 取回，`into_split()` 后两半独立工作；
//! - 服务端 `PermissionDenied` 映射为 `SdkError::PermissionDenied`。

mod support;

use std::sync::atomic::Ordering;
use std::time::Duration;

use aisle_sdk::app::{AppContext, InstanceDeclaration, RuntimeTransport};
use aisle_sdk::error::SdkError;
use aisle_sdk::net::{NetInfo, NetPeerInfo};
use support::MockRuntime;

async fn connected_ctx(runtime: &MockRuntime, label: &str) -> AppContext {
    let _ = label;
    runtime.serve().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    AppContext::connect_with(
        RuntimeTransport::Socket(runtime.socket_path.clone()),
        "vpn",
        InstanceDeclaration {
            app_id: "aisle-vpn".into(),
            service_name: "vpn".into(),
            requested_capabilities: vec!["net:l3".into()],
            placements: vec![],
        },
    )
    .await
    .expect("connect + register instance")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ctx_net_net_info_and_tunnel_roundtrip() {
    let runtime = MockRuntime::new(support::temp_socket_path("net-client-ok"));
    let ctx = connected_ctx(&runtime, "net-client-ok").await;
    assert!(!ctx.instance_id().is_empty());

    let mut client = ctx.net().await.expect("ctx.net()");
    let info: NetInfo = client.net_info().await.expect("net_info");
    assert_eq!(info.endpoint_id_hex, "ab".repeat(32));
    assert_eq!(info.virtual_ipv6, "fd00:0:0:42::1");
    assert_eq!(info.prefix_hex, "fd00000000000042");
    assert!(info.tun_mode_approved);
    assert_eq!(
        info.peers,
        vec![NetPeerInfo {
            endpoint_id_hex: "cd".repeat(32),
            virtual_ipv6: "fd00:0:0:42::2".into(),
            display_name: "node-b".into(),
        }]
    );
    let auth = runtime.net_seen_auth.lock().unwrap().clone().unwrap();
    assert!(auth.starts_with("Bearer "), "authorization header missing: {auth}");

    let mut tunnel = client.tunnel().await.expect("tunnel");
    let packet = vec![0x60u8; 44];
    tunnel.send_packet(packet.clone()).await.expect("send_packet");
    let echoed = tokio::time::timeout(Duration::from_secs(5), tunnel.recv_packet())
        .await
        .expect("recv timed out")
        .expect("recv error")
        .expect("stream ended");
    assert_eq!(echoed, packet);
    assert_eq!(runtime.net_received_packets.lock().unwrap().as_slice(), &[packet]);

    // `into_split()` 后发送/接收两半独立工作。
    let (mut tx, mut rx) = tunnel.into_split();
    tx.send_packet(vec![0x60u8; 40]).await.expect("split send");
    let echoed2 = tokio::time::timeout(Duration::from_secs(5), rx.recv_packet())
        .await
        .expect("split recv timed out")
        .expect("split recv error")
        .expect("split stream ended");
    assert_eq!(echoed2, vec![0x60u8; 40]);

    // 超长包在本地即被拒绝，不发往服务端。
    let err = tx
        .send_packet(vec![0u8; 4096])
        .await
        .expect_err("oversize must fail");
    assert!(matches!(err, SdkError::InvalidArgument(_)), "unexpected: {err:?}");
    let err = tx
        .send_packet(Vec::new())
        .await
        .expect_err("empty must fail");
    assert!(matches!(err, SdkError::InvalidArgument(_)), "unexpected: {err:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn net_client_maps_unapproved_capability_to_permission_denied() {
    let runtime = MockRuntime::new(support::temp_socket_path("net-client-deny"));
    runtime.net_deny.store(1, Ordering::SeqCst);
    let ctx = connected_ctx(&runtime, "net-client-deny").await;
    let mut client = ctx.net().await.expect("ctx.net()");
    let err = client.net_info().await.expect_err("unapproved NetInfo must be denied");
    assert!(matches!(err, SdkError::PermissionDenied(_)), "got {err:?}");
    let err = client.tunnel().await.expect_err("unapproved Tunnel must be denied");
    assert!(matches!(err, SdkError::PermissionDenied(_)), "got {err:?}");
    let err = client
        .open_stream("fd00:0:0:42::2", 443)
        .await
        .expect_err("unapproved OpenStream must be denied");
    assert!(matches!(err, SdkError::PermissionDenied(_)), "got {err:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ctx_net_open_stream_sends_open_frame_roundtrips_and_half_closes() {
    let runtime = MockRuntime::new(support::temp_socket_path("net-stream-ok"));
    let ctx = connected_ctx(&runtime, "net-stream-ok").await;
    let mut client = ctx.net().await.expect("ctx.net()");

    // 参数校验：空目标 / 端口 0 在本地即拒，不发往服务端。
    assert!(matches!(
        client.open_stream("  ", 443).await,
        Err(SdkError::InvalidArgument(_))
    ));
    assert!(matches!(
        client.open_stream("fd00:0:0:42::2", 0).await,
        Err(SdkError::InvalidArgument(_))
    ));

    let mut stream = client
        .open_stream("fd00:0:0:42::2", 443)
        .await
        .expect("open_stream");
    // 服务端确实收到了 Open 首帧（目标虚拟 IPv6 + 端口）。
    let opened = runtime.net_stream_opened.lock().unwrap().clone();
    assert_eq!(opened, Some(("fd00:0:0:42::2".to_string(), 443)));

    // 数据双向回显。
    stream.send(b"hello-stream").await.expect("send");
    let echoed = tokio::time::timeout(Duration::from_secs(5), stream.recv())
        .await
        .expect("recv timed out")
        .expect("recv error")
        .expect("stream ended");
    assert_eq!(echoed, b"hello-stream");
    assert_eq!(runtime.net_stream_received.lock().unwrap().as_slice(), b"hello-stream");

    // 半关闭写方向：服务端读到 Close 后回 Close，客户端 recv 得 None（EOF）。
    stream.shutdown_write().await.expect("shutdown_write");
    let eof = tokio::time::timeout(Duration::from_secs(5), stream.recv())
        .await
        .expect("recv eof timed out")
        .expect("recv eof error");
    assert_eq!(eof, None);

    // into_split 后两半独立：再开一条流验证发送/接收半部。
    let stream2 = client
        .open_stream("fd00:0:0:42::9", 8080)
        .await
        .expect("open_stream 2");
    let (mut tx, mut rx) = stream2.into_split();
    tx.send(b"split-data").await.expect("split send");
    let got = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("split recv timed out")
        .expect("split recv error")
        .expect("split stream ended");
    assert_eq!(got, b"split-data");
    tx.shutdown_write().await.expect("split shutdown");
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .expect("split eof timed out")
            .expect("split eof error"),
        None
    );
}
