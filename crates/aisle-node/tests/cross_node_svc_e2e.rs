#[path = "support/cluster_full.rs"]
mod cluster_full;

use std::sync::Arc;
use std::time::{Duration, Instant};

use aisle_proto::sys::v1::sys_service_client::SysServiceClient;
use aisle_proto::sys::v1::sys_service_server::{SysService, SysServiceServer};
use aisle_proto::sys::v1::{
    ExecRequest, ExecResponse, ListDirRequest, ListDirResponse, PeerInfoRequest, PeerInfoResponse,
    ReadFileRequest, ReadFileResponse,
};
use aisle_proto::runtime::v1 as rt_pb;
use aisle_sdk::transport::{UnixSocketDialer, connect_stream_channel};
use cluster_full::{poll_until, start_full_cluster};
use tokio::sync::watch;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request, Response, Status};

struct NodeBBackend;

#[tonic::async_trait]
impl SysService for NodeBBackend {
    async fn peer_info(&self, _r: Request<PeerInfoRequest>) -> Result<Response<PeerInfoResponse>, Status> {
        Ok(Response::new(PeerInfoResponse {
            node: "backend-only-on-node-B".into(),
            online: true,
            arch: std::env::consts::ARCH.into(),
            labels: vec![],
            rtt_micros: 7,
        }))
    }
    async fn read_file(&self, _r: Request<ReadFileRequest>) -> Result<Response<ReadFileResponse>, Status> {
        Ok(Response::new(ReadFileResponse::default()))
    }
    async fn list_dir(&self, _r: Request<ListDirRequest>) -> Result<Response<ListDirResponse>, Status> {
        Ok(Response::new(ListDirResponse::default()))
    }
    async fn exec(&self, _r: Request<ExecRequest>) -> Result<Response<ExecResponse>, Status> {
        Ok(Response::new(ExecResponse::default()))
    }
}

/// 跨节点 `svc` 租约目录 + 本机桥接 UDS -> iroh `aisle/grpc/1` -> 远端实例 gRPC 纯字节透传：
/// - 实例只在节点 B 注册（外部测试 tonic gRPC 服务监听回环端口，经 `placements` 声明回环地址）；
/// - 节点 A `open_channel` 返回 `endpoint_id == B`、`address` 为节点 A 本地 UDS 桥路径；
/// - SDK `UnixSocketDialer` + `connect_stream_channel` 连该 UDS 完成真实 gRPC unary 调用（5s 内）；
/// - 停止 Heartbeat 后，未过期窗口内租约仍在，过期窗口（远小于 35s）内 A 的 `open_channel` 不再返回它；
/// - 停机后各节点 `sb/*.sock` 全部清理、无孤儿进程。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_node_svc_open_channel_bridge_and_lease_expiry() {
    let result = tokio::time::timeout(Duration::from_secs(90), run_case()).await;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => panic!("cross-node svc e2e failed: {e}"),
        Err(_) => panic!("cross-node svc e2e exceeded 90s timeout"),
    }
}

async fn run_case() -> Result<(), String> {
    let mut cluster = start_full_cluster(
        "svc-xnode-",
        &["svc-inst"],
        serde_json::json!({
            "svc_lease_ttl_ms": 8000,
            "instance_lease_ttl_ms": 6000,
        }),
    )
    .await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| e.to_string())?;
    let grpc_port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let (srv_stop_tx, srv_stop_rx) = watch::channel(false);
    let mut srv_handle = tokio::spawn(async move {
        let mut rx = srv_stop_rx;
        let _ = tonic::transport::Server::builder()
            .add_service(SysServiceServer::new(NodeBBackend))
            .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async move {
                while !*rx.borrow() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
    });

    let (hb_stop_tx, mut hb_stop_rx) = watch::channel(false);
    let b_runtime_path = cluster.nodes[1].runtime_sock("svc-inst");
    let mut hb_handle = tokio::spawn(async move {
        let ch = cluster_full::connect_uds(&b_runtime_path).await.unwrap();
        let mut rt_b = rt_pb::runtime_service_client::RuntimeServiceClient::new(ch);
        let mut seq = 1u64;
        loop {
            tokio::select! {
                _ = hb_stop_rx.changed() => break,
                _ = tokio::time::sleep(Duration::from_millis(200)) => {}
            }
            if *hb_stop_rx.borrow() {
                break;
            }
            let r = rt_b.heartbeat(Request::new(rt_pb::HeartbeatRequest {
                instance_id: "svc-inst".into(),
                service_name: "cross-echo".into(),
                revision_name: "rev-1".into(),
                version: "v1".into(),
                labels: vec![],
                capacity: 10,
                seq,
                nonce: uuid::Uuid::new_v4().as_bytes().to_vec(),
                signature: vec![],
                ready: true,
            })).await;
            if r.is_err() {
                // 心跳临时失败下个周期重试。
            }
            seq += 1;
            tokio::time::sleep(Duration::from_millis(1800)).await;
        }
    });

    let body_res: Result<(), String> = run_svc_assertions(&cluster, grpc_port, hb_stop_tx).await;

    // 确保心跳与测试 gRPC server 任务全部回收。
    hb_handle.abort();
    let _ = tokio::time::timeout(Duration::from_secs(3), &mut hb_handle).await;
    let _ = srv_stop_tx.send(true);
    if tokio::time::timeout(Duration::from_secs(3), &mut srv_handle).await.is_err() {
        srv_handle.abort();
        let _ = srv_handle.await;
    }

    let shutdown_res = cluster.shutdown_all().await;
    let mut bridge_files_ok = true;
    for n in &cluster.nodes {
        if let Ok(entries) = std::fs::read_dir(n.bridge_dir()) {
            for entry in entries.flatten() {
                if entry.path().extension().is_some_and(|ext| ext == "sock") {
                    bridge_files_ok = false;
                }
            }
        }
    }

    match (body_res, shutdown_res) {
        (Ok(()), Ok(())) if bridge_files_ok => Ok(()),
        (Ok(()), Ok(())) => Err("bridge .sock files remained after shutdown".into()),
        (Err(e), _) => Err(format!("{e}\nnode logs:\n{}", cluster.node_logs())),
        (Ok(()), Err(e)) => Err(format!("shutdown: {e}")),
    }
}

async fn run_svc_assertions(
    cluster: &cluster_full::FullCluster,
    grpc_port: u16,
    hb_stop_tx: watch::Sender<bool>,
) -> Result<(), String> {
    let node_a = &cluster.nodes[0];
    let node_b = &cluster.nodes[1];
    let node_c = &cluster.nodes[2];

    // 注册前 A 上没有 cross-echo。
    let mut rt_a = node_a.runtime("svc-inst").await;
    let before = rt_a
        .open_channel(Request::new(rt_pb::OpenChannelRequest {
            service_name: "cross-echo".into(),
            protocol: "grpc".into(),
        }))
        .await
        .map_err(|e| e.to_string())?
        .into_inner();
    assert!(before.endpoints.is_empty(), "before register A must have no cross-echo");

    // 只在 B 上注册实例并上报回环 gRPC 监听地址。
    let mut rt_b = node_b.runtime("svc-inst").await;
    rt_b.register_instance(Request::new(rt_pb::RegisterInstanceRequest {
        instance_id: "svc-inst".into(),
        service_name: "cross-echo".into(),
        app_id: "cross-echo-app".into(),
        requested_capabilities: vec![],
        placements: vec![format!("address=127.0.0.1:{grpc_port}")],
        revision_name: "rev-1".into(),
        labels: vec![],
    }))
    .await
    .map_err(|e| format!("register on B failed: {e}"))?;

    // C 本地 state.instances 不包含该实例（只通过租约目录看到远端副本）。
    let mut rt_c = node_c.runtime("svc-inst").await;
    let c_local_resolve = rt_c
        .resolve_service(Request::new(rt_pb::ResolveServiceRequest {
            service_name: "cross-echo".into(),
            instance_id: String::new(),
        }))
        .await
        .map_err(|e| e.to_string())?
        .into_inner();
    assert!(c_local_resolve.instances.is_empty(), "instance should only be registered on B");

    // 节点 A open_channel 发现远端实例。
    let discover_start = Instant::now();
    let found = poll_until(Duration::from_secs(15), || {
        let mut rt_a = rt_a.clone();
        let b_hex = node_b.endpoint_id_hex.clone();
        async move {
            match rt_a.open_channel(Request::new(rt_pb::OpenChannelRequest {
                service_name: "cross-echo".into(),
                protocol: "grpc".into(),
            })).await {
                Ok(r) => r.into_inner().endpoints.iter().any(|e| e.instance_id == "svc-inst" && e.endpoint_id == b_hex),
                Err(_) => false,
            }
        }
    }).await;
    let discover_ms = discover_start.elapsed().as_millis();
    if !found {
        return Err(format!("A open_channel did not discover B instance within 15s"));
    }
    println!("[svc-e2e] remote lease discovered by A open_channel in {discover_ms} ms");

    let open_resp = rt_a
        .open_channel(Request::new(rt_pb::OpenChannelRequest {
            service_name: "cross-echo".into(),
            protocol: "grpc".into(),
        }))
        .await
        .map_err(|e| e.to_string())?
        .into_inner();
    let ep = open_resp
        .endpoints
        .iter()
        .find(|e| e.instance_id == "svc-inst" && e.endpoint_id == node_b.endpoint_id_hex)
        .cloned()
        .ok_or("remote endpoint missing from A open_channel response")?;

    let sb_prefix = format!("{}/", node_a.bridge_dir().display());
    if !ep.address.starts_with(&sb_prefix) || !ep.address.ends_with(".sock") {
        return Err(format!("expected local bridge UDS under {sb_prefix}, got {}", ep.address));
    }
    if !std::path::Path::new(&ep.address).exists() {
        return Err(format!("bridge UDS {} does not exist on A", ep.address));
    }

    // 用 SDK UnixSocketDialer + connect_stream_channel 真实调用远端 gRPC unary。
    let dialer = Arc::new(UnixSocketDialer::new(None));
    let channel = connect_stream_channel(dialer, &ep.address);
    let mut sys_client = SysServiceClient::new(channel);
    for round in 0..3 {
        let info = tokio::time::timeout(
            Duration::from_secs(5),
            sys_client.peer_info(Request::new(PeerInfoRequest { node: format!("caller-{round}") })),
        )
        .await
        .map_err(|_| "cross-node gRPC call timed out (5s)".to_string())?
        .map_err(|e| format!("cross-node gRPC call failed: {e}"))?
        .into_inner();
        if info.node != "backend-only-on-node-B" || !info.online {
            return Err(format!("unexpected peer_info response: {:?}", info));
        }
    }

    // C 节点也通过租约目录看到同一远端实例（多节点租约目录一致）。
    let c_sees = poll_until(Duration::from_secs(5), || {
        let mut rt_c = rt_c.clone();
        let b_hex = node_b.endpoint_id_hex.clone();
        async move {
            rt_c.open_channel(Request::new(rt_pb::OpenChannelRequest {
                service_name: "cross-echo".into(),
                protocol: "grpc".into(),
            })).await.ok().is_some_and(|r| r.into_inner().endpoints.iter().any(|e| e.instance_id == "svc-inst" && e.endpoint_id == b_hex))
        }
    }).await;
    if !c_sees {
        return Err("node C did not discover B lease within 5s".into());
    }

    // 停止心跳：先验证未过期窗口内租约仍然存在。
    let _ = hb_stop_tx.send(true);
    let stop_hb_at = Instant::now();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let still_there = rt_a
        .open_channel(Request::new(rt_pb::OpenChannelRequest {
            service_name: "cross-echo".into(),
            protocol: "grpc".into(),
        }))
        .await
        .map_err(|e| e.to_string())?
        .into_inner()
        .endpoints
        .iter()
        .any(|e| e.instance_id == "svc-inst" && e.endpoint_id == node_b.endpoint_id_hex);
    if !still_there {
        return Err("lease disappeared inside the unexpired grace window".into());
    }

    // 过期窗口内（上限 30s < 35s）最终从 A open_channel 剔除。
    let gone = poll_until(Duration::from_secs(30), || {
        let mut rt_a = rt_a.clone();
        let b_hex = node_b.endpoint_id_hex.clone();
        async move {
            rt_a.open_channel(Request::new(rt_pb::OpenChannelRequest {
                service_name: "cross-echo".into(),
                protocol: "grpc".into(),
            })).await.ok().is_some_and(|r| !r.into_inner().endpoints.iter().any(|e| e.instance_id == "svc-inst" && e.endpoint_id == b_hex))
        }
    }).await;
    let expiry_ms = stop_hb_at.elapsed().as_millis();
    println!("[svc-e2e] stale lease removed from A open_channel {expiry_ms} ms after last heartbeat stop (limit 30000 ms)");
    if !gone {
        return Err(format!("stale lease still present on A after {} ms", stop_hb_at.elapsed().as_millis()));
    }

    Ok(())
}
