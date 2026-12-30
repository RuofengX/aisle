//! SDK 集成测试支撑：真实 tonic gRPC over Unix socket 的 in-memory 后端。

use std::os::fd::RawFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aisle_sdk::proto::aisle::db::v1::db_service_server::{DbService, DbServiceServer};
use aisle_sdk::proto::aisle::db::v1::{
    BeginRequest, BeginResponse, CommitRequest, CommitResponse, DbValue as ProtoDbValue,
    ExecuteRequest, ExecuteResponse, QueryRequest, QueryResponse, QueryRow, RollbackRequest,
    RollbackResponse,
};
use aisle_sdk::proto::aisle::runtime::v1::runtime_service_server::{
    RuntimeService, RuntimeServiceServer,
};
use aisle_sdk::proto::aisle::runtime::v1::{
    ChannelEndpoint, OpenChannelRequest, OpenChannelResponse, RegisterInstanceRequest,
    RegisterInstanceResponse, RenewTokenRequest, RenewTokenResponse,
};
use aisle_sdk::proto::aisle::net::v1::net_service_server::NetService;
use aisle_sdk::proto::aisle::net::v1::{
    NetInfoRequest, NetInfoResponse, NetPacket, NetPeer, NetStreamClose, NetStreamFrame,
    net_stream_frame,
};
use aisle_sdk::proto::aisle::sys::v1::sys_service_server::{SysService, SysServiceServer};
use aisle_sdk::proto::aisle::sys::v1::*;
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status};

pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 每个测试独立的 Unix socket 路径（位于 scratch/temp 目录）。
pub fn temp_socket_path(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "aisle-sdk-test-{}-{}-{}",
        std::process::id(),
        label,
        now_secs()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir.join("runtime.sock")
}

/// 测试中捕获的 gRPC 元数据与请求计数。
#[derive(Debug, Default)]
pub struct Captured {
    pub registrations: AtomicUsize,
    pub renewals: AtomicUsize,
    pub open_channels: AtomicUsize,
    pub last_authorization: Mutex<Option<String>>,
    pub last_exec_program: Mutex<Option<String>>,
    pub execute_tx_ids: Mutex<Vec<String>>,
    pub query_consistencies: Mutex<Vec<i32>>,
    pub query_params: Mutex<Vec<Vec<ProtoDbValue>>>,
    pub begin_count: AtomicUsize,
    pub commit_count: AtomicUsize,
    pub rollback_count: AtomicUsize,
    pub fail_first_execute: AtomicUsize,
}

/// 内存运行时后端：实现 RuntimeService + DbService + SysService。
#[derive(Clone)]
pub struct MockRuntime {
    pub captured: Arc<Captured>,
    pub socket_path: PathBuf,
    pub service_endpoints: Arc<Mutex<Vec<ChannelEndpoint>>>,
    pub issued_tokens: Arc<Mutex<Vec<String>>>,
    /// 当前合法令牌（服务端校验 authorization metadata 用）。
    pub valid_token: Arc<Mutex<String>>,
    /// `NetService`：最近一次 NetInfo 的 authorization metadata。
    pub net_seen_auth: Arc<Mutex<Option<String>>>,
    /// `NetService`：Tunnel 收到的包。
    pub net_received_packets: Arc<Mutex<Vec<Vec<u8>>>>,
    /// `NetService`：为 true 时一律返回 PermissionDenied（模拟未批准 net:l3）。
    pub net_deny: Arc<AtomicUsize>,
    /// `NetService.OpenStream`：服务端收到的首帧 `(target_virtual_ipv6, port)`。
    pub net_stream_opened: Arc<Mutex<Option<(String, u32)>>>,
    /// `NetService.OpenStream`：服务端收到的数据字节。
    pub net_stream_received: Arc<Mutex<Vec<u8>>>,
    counter: Arc<AtomicUsize>,
}

impl MockRuntime {
    pub fn new(socket_path: PathBuf) -> Self {
        Self {
            captured: Arc::new(Captured::default()),
            net_seen_auth: Arc::new(Mutex::new(None)),
            net_received_packets: Arc::new(Mutex::new(Vec::new())),
            net_deny: Arc::new(AtomicUsize::new(0)),
            net_stream_opened: Arc::new(Mutex::new(None)),
            net_stream_received: Arc::new(Mutex::new(Vec::new())),
            socket_path,
            service_endpoints: Arc::new(Mutex::new(Vec::new())),
            issued_tokens: Arc::new(Mutex::new(Vec::new())),
            valid_token: Arc::new(Mutex::new(String::new())),
            counter: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// 在 Unix socket 上启动全部 mock gRPC 服务，返回后台任务句柄。
    pub async fn serve(&self) -> tokio::task::JoinHandle<()> {
        let path = self.socket_path.clone();
        if path.exists() {
            let _ = std::fs::remove_file(&path);
        }
        let listener = UnixListener::bind(&path).expect("bind unix socket");
        let incoming = UnixListenerStream::new(listener);
        let runtime = self.clone();
        let db = self.clone();
        let sys = self.clone();
        let net = self.clone();
        tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(RuntimeServiceServer::new(runtime))
                .add_service(DbServiceServer::new(db))
                .add_service(SysServiceServer::new(sys))
                .add_service(
                    aisle_sdk::proto::aisle::net::v1::net_service_server::NetServiceServer::new(
                        net,
                    ),
                )
                .serve_with_incoming(incoming)
                .await;
        })
    }
}

fn authorize<T>(
    req: &Request<T>,
    valid: &Arc<Mutex<String>>,
    captured: &Arc<Captured>,
) -> Result<(), Status> {
    let header = req
        .metadata()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    if let Ok(mut guard) = captured.last_authorization.lock() {
        *guard = header.clone();
    }
    let expected = valid.lock().expect("valid token").clone();
    match header.as_deref() {
        Some(h) if h == format!("Bearer {expected}") => Ok(()),
        None => Err(Status::unauthenticated("missing authorization metadata")),
        Some(_) => Err(Status::unauthenticated("token mismatch")),
    }
}

#[tonic::async_trait]
impl NetService for MockRuntime {
    async fn net_info(
        &self,
        request: Request<NetInfoRequest>,
    ) -> Result<Response<NetInfoResponse>, Status> {
        *self.net_seen_auth.lock().unwrap() = request
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        if self.net_deny.load(Ordering::SeqCst) != 0 {
            return Err(Status::permission_denied(
                "capability token does not grant net:l3",
            ));
        }
        Ok(Response::new(NetInfoResponse {
            endpoint_id_hex: "ab".repeat(32),
            virtual_ipv6: "fd00:0:0:42::1".into(),
            prefix_hex: "fd00000000000042".into(),
            peers: vec![NetPeer {
                endpoint_id_hex: "cd".repeat(32),
                virtual_ipv6: "fd00:0:0:42::2".into(),
                display_name: "node-b".into(),
            }],
            tun_mode_approved: true,
        }))
    }

    type TunnelStream =
        std::pin::Pin<Box<dyn tokio_stream::Stream<Item = Result<NetPacket, Status>> + Send>>;

    async fn tunnel(
        &self,
        request: Request<tonic::Streaming<NetPacket>>,
    ) -> Result<Response<Self::TunnelStream>, Status> {
        let auth_ok = request
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("Bearer "));
        if self.net_deny.load(Ordering::SeqCst) != 0 || !auth_ok {
            return Err(Status::permission_denied(
                "capability token does not grant net:l3",
            ));
        }
        let mut inbound = request.into_inner();
        let seen = self.net_received_packets.clone();
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<NetPacket, Status>>(8);
        tokio::spawn(async move {
            while let Ok(Some(pkt)) = inbound.message().await {
                seen.lock().unwrap().push(pkt.packet.clone());
                if tx.send(Ok(NetPacket { packet: pkt.packet })).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(rx),
        )))
    }

    type OpenStreamStream =
        std::pin::Pin<Box<dyn tokio_stream::Stream<Item = Result<NetStreamFrame, Status>> + Send>>;

    /// Mock `OpenStream`：把收到的帧原样回显（首帧 Open 由服务端确认后，后续字节帧回显），
    /// 用于 SDK 单测验证首帧、数据传输、半关闭与 PermissionDenied。
    async fn open_stream(
        &self,
        request: Request<tonic::Streaming<NetStreamFrame>>,
    ) -> Result<Response<Self::OpenStreamStream>, Status> {
        let auth_ok = request
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.starts_with("Bearer "));
        if self.net_deny.load(Ordering::SeqCst) != 0 || !auth_ok {
            return Err(Status::permission_denied(
                "capability token does not grant net:l3",
            ));
        }
        let mut inbound = request.into_inner();
        let opened = self.net_stream_opened.clone();
        let received = self.net_stream_received.clone();
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<NetStreamFrame, Status>>(8);
        tokio::spawn(async move {
            // 首帧必须是 Open，否则回 InvalidArgument。
            match inbound.message().await {
                Ok(Some(NetStreamFrame { frame: Some(net_stream_frame::Frame::Open(open)) })) => {
                    *opened.lock().unwrap() = Some((open.target_virtual_ipv6, open.port));
                }
                Ok(_) => {
                    let _ = tx
                        .send(Err(Status::invalid_argument("first frame must be Open")))
                        .await;
                    return;
                }
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    return;
                }
            }
            while let Ok(Some(frame)) = inbound.message().await {
                match &frame.frame {
                    Some(net_stream_frame::Frame::Data(d)) => {
                        received.lock().unwrap().extend_from_slice(&d.payload);
                        // 回显数据并置半关闭（测试用）。
                        if tx.send(Ok(frame)).await.is_err() {
                            break;
                        }
                    }
                    Some(net_stream_frame::Frame::Close(_)) => {
                        let _ = tx
                            .send(Ok(NetStreamFrame {
                                frame: Some(net_stream_frame::Frame::Close(
                                    NetStreamClose { reason: "eof".into() },
                                )),
                            }))
                            .await;
                        break;
                    }
                    _ => {}
                }
            }
        });
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(rx),
        )))
    }
}

#[tonic::async_trait]
impl RuntimeService for MockRuntime {
    async fn register_instance(
        &self,
        request: Request<RegisterInstanceRequest>,
    ) -> Result<Response<RegisterInstanceResponse>, Status> {
        self.captured.registrations.fetch_add(1, Ordering::SeqCst);
        let req = request.into_inner();
        let n = self.counter.fetch_add(1, Ordering::SeqCst) + 1;
        let token = format!("cap-token-{n}");
        *self.valid_token.lock().expect("valid token") = token.clone();
        self.issued_tokens
            .lock()
            .expect("tokens")
            .push(token.clone());
        let now = now_secs();
        let instance_id = if req.instance_id.is_empty() {
            format!("instance-{n}")
        } else {
            req.instance_id.clone()
        };
        Ok(Response::new(RegisterInstanceResponse {
            instance_id,
            endpoint_id: "endpoint-mock-1".to_string(),
            instance_public_key: vec![1, 2, 3, 4],
            capability_token: token,
            expires_at_unix_secs: now + 300,
            renew_after_unix_secs: now + 300,
            service_address: self.socket_path.to_string_lossy().to_string(),
        }))
    }

    async fn renew_token(
        &self,
        request: Request<RenewTokenRequest>,
    ) -> Result<Response<RenewTokenResponse>, Status> {
        self.captured.renewals.fetch_add(1, Ordering::SeqCst);
        let req = request.into_inner();
        let n = self.counter.fetch_add(1, Ordering::SeqCst) + 1;
        let token = format!("cap-token-{n}");
        *self.valid_token.lock().expect("valid token") = token.clone();
        self.issued_tokens
            .lock()
            .expect("tokens")
            .push(token.clone());
        if req.capability_token.is_empty() {
            return Err(Status::unauthenticated("renew without current token"));
        }
        let now = now_secs();
        Ok(Response::new(RenewTokenResponse {
            capability_token: token,
            expires_at_unix_secs: now + 300,
            renew_after_unix_secs: now + 300,
        }))
    }

    async fn open_channel(
        &self,
        request: Request<OpenChannelRequest>,
    ) -> Result<Response<OpenChannelResponse>, Status> {
        self.captured.open_channels.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut guard) = self.captured.last_authorization.lock() {
            *guard = request
                .metadata()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
        }
        let req = request.into_inner();
        let endpoints = self.service_endpoints.lock().expect("endpoints").clone();
        Ok(Response::new(OpenChannelResponse {
            service_name: req.service_name,
            endpoints,
        }))
    }
}

#[tonic::async_trait]
impl DbService for MockRuntime {
    async fn execute(
        &self,
        request: Request<ExecuteRequest>,
    ) -> Result<Response<ExecuteResponse>, Status> {
        authorize(&request, &self.valid_token, &self.captured)?;
        let req = request.into_inner();
        if req.sql.is_empty() {
            return Err(Status::invalid_argument("empty sql"));
        }
        // 模拟一次 UNAVAILABLE 后成功，用于验证幂等重试。
        let remaining = self.captured.fail_first_execute.load(Ordering::SeqCst);
        if remaining > 0 {
            self.captured
                .fail_first_execute
                .fetch_sub(1, Ordering::SeqCst);
            return Err(Status::unavailable("simulated leader change"));
        }
        self.captured
            .execute_tx_ids
            .lock()
            .expect("tx ids")
            .push(req.tx_id.clone());
        Ok(Response::new(ExecuteResponse {
            rows_affected: 1,
            tx_id: req.tx_id,
        }))
    }

    async fn query(
        &self,
        request: Request<QueryRequest>,
    ) -> Result<Response<QueryResponse>, Status> {
        authorize(&request, &self.valid_token, &self.captured)?;
        let req = request.into_inner();
        self.captured
            .query_consistencies
            .lock()
            .expect("consistency")
            .push(req.consistency);
        self.captured
            .query_params
            .lock()
            .expect("params")
            .push(req.params.clone());
        let row = QueryRow {
            values: req
                .params
                .iter()
                .cloned()
                .chain(std::iter::once(ProtoDbValue {
                    value: Some(aisle_sdk::proto::aisle::db::v1::db_value::Value::TextValue(
                        format!("sql={}", req.sql),
                    )),
                }))
                .collect(),
        };
        Ok(Response::new(QueryResponse {
            columns: vec!["col".to_string()],
            rows: vec![row],
        }))
    }

    async fn begin(
        &self,
        request: Request<BeginRequest>,
    ) -> Result<Response<BeginResponse>, Status> {
        authorize(&request, &self.valid_token, &self.captured)?;
        self.captured.begin_count.fetch_add(1, Ordering::SeqCst);
        let n = self.counter.fetch_add(1, Ordering::SeqCst);
        Ok(Response::new(BeginResponse {
            tx_id: format!("tx-{n}"),
        }))
    }

    async fn commit(
        &self,
        request: Request<CommitRequest>,
    ) -> Result<Response<CommitResponse>, Status> {
        authorize(&request, &self.valid_token, &self.captured)?;
        self.captured.commit_count.fetch_add(1, Ordering::SeqCst);
        Ok(Response::new(CommitResponse {}))
    }

    async fn rollback(
        &self,
        request: Request<RollbackRequest>,
    ) -> Result<Response<RollbackResponse>, Status> {
        authorize(&request, &self.valid_token, &self.captured)?;
        self.captured.rollback_count.fetch_add(1, Ordering::SeqCst);
        Ok(Response::new(RollbackResponse {}))
    }
}

#[tonic::async_trait]
impl SysService for MockRuntime {
    async fn peer_info(
        &self,
        request: Request<PeerInfoRequest>,
    ) -> Result<Response<PeerInfoResponse>, Status> {
        authorize(&request, &self.valid_token, &self.captured)?;
        let req = request.into_inner();
        Ok(Response::new(PeerInfoResponse {
            node: if req.node.is_empty() {
                "endpoint-mock-1".to_string()
            } else {
                req.node
            },
            online: true,
            arch: "x86_64".to_string(),
            labels: vec![Label {
                key: "gpu".to_string(),
                value: "true".to_string(),
            }],
            rtt_micros: 1234,
        }))
    }

    async fn read_file(
        &self,
        request: Request<ReadFileRequest>,
    ) -> Result<Response<ReadFileResponse>, Status> {
        authorize(&request, &self.valid_token, &self.captured)?;
        let req = request.into_inner();
        Ok(Response::new(ReadFileResponse {
            content: req.path.into_bytes(),
            truncated: false,
        }))
    }

    async fn list_dir(
        &self,
        request: Request<ListDirRequest>,
    ) -> Result<Response<ListDirResponse>, Status> {
        authorize(&request, &self.valid_token, &self.captured)?;
        Ok(Response::new(ListDirResponse {
            entries: vec![DirEntry {
                name: "a.txt".to_string(),
                is_dir: false,
                size: 3,
            }],
        }))
    }

    async fn exec(&self, request: Request<ExecRequest>) -> Result<Response<ExecResponse>, Status> {
        authorize(&request, &self.valid_token, &self.captured)?;
        let req = request.into_inner();
        *self.captured.last_exec_program.lock().expect("program") = Some(req.program.clone());
        Ok(Response::new(ExecResponse {
            exit_code: 0,
            stdout: format!("ran {}", req.program).into_bytes(),
            stderr: Vec::new(),
            timed_out: false,
        }))
    }
}

/// 检查 fd 是否仍然有效（true = open）。
#[allow(dead_code)]
pub fn fd_is_open(fd: RawFd) -> bool {
    let rc = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    rc != -1
}

/// 把一对已连接的 UnixStream 拆出客户端 fd（供 AISLE_RUNTIME_FD 测试）。
#[allow(dead_code)]
pub fn connected_unix_pair() -> (
    std::os::unix::net::UnixStream,
    std::os::unix::net::UnixStream,
) {
    std::os::unix::net::UnixStream::pair().expect("unix socketpair")
}
