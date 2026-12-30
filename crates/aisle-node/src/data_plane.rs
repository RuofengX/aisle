//! 每实例数据面 `service.sock`：单 UDS 首字节协议嗅探分流 gRPC（Db + Sys）与 RESP 缓存。
//!
//! - 前 4 字节为 `PRI `（HTTP/2 preface 开头）→ 进入 tonic gRPC incoming；
//! - 其余字节（包括读取时预读的任何字节）原样保留交给 `aisle_cache::serve_connection`；
//! - 实例身份只取自 `service.sock` 所在的实例私有目录，绝不信任客户端自报身份。

use std::collections::BTreeSet;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use aisle_cache::server::{Caller, ConnContext, serve_connection};
use aisle_proto::db::v1 as db_pb;
use aisle_proto::db::v1::db_service_server::{DbService, DbServiceServer};
use aisle_proto::sys::v1::sys_service_server::SysServiceServer;
use aisle_raft::grpc::DbGrpcService;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{UnixListener, UnixStream};
use tonic::transport::Server;
use tonic::transport::server::Connected;
use tonic::{Request, Response, Status};

use crate::ipc::{bind_management_listener, into_tokio_listener, prepare_socket_dir};
use crate::shard_router::RoutedDbService;
use crate::state::{SharedState, now_unix_ms};
use crate::sys_service::SysServiceImpl;

static NEXT_CONN_ID: AtomicU64 = AtomicU64::new(1);

/// 保留嗅探阶段已读取字节的前缀缓冲流。
pub struct PrefixedStream<S> {
    inner: S,
    prefix: Vec<u8>,
    offset: usize,
}

impl<S> PrefixedStream<S> {
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self { inner, prefix, offset: 0 }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() && buf.remaining() > 0 {
            let n = (self.prefix.len() - self.offset).min(buf.remaining());
            buf.put_slice(&self.prefix[self.offset..self.offset + n]);
            self.offset += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S: Unpin> Unpin for PrefixedStream<S> {}

impl<S> Connected for PrefixedStream<S> {
    type ConnectInfo = ();

    fn connect_info(&self) -> Self::ConnectInfo {}
}

/// 读取最多 4 字节判断 HTTP/2 preface（`PRI `）或 RESP。
pub async fn sniff_unix_stream(mut stream: UnixStream) -> io::Result<(bool, PrefixedStream<UnixStream>)> {
    let mut prefix = Vec::with_capacity(4);
    let read_all = async {
        while prefix.len() < 4 {
            let mut chunk = [0u8; 4];
            let want = 4 - prefix.len();
            let n = tokio::io::AsyncReadExt::read(&mut stream, &mut chunk[..want]).await?;
            if n == 0 {
                break;
            }
            prefix.extend_from_slice(&chunk[..n]);
        }
        Ok::<(), io::Error>(())
    };
    tokio::time::timeout(Duration::from_secs(10), read_all)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "protocol sniff timed out"))??;
    if prefix.is_empty() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "connection closed before any byte"));
    }
    let is_h2 = prefix.starts_with(b"PRI ");
    Ok((is_h2, PrefixedStream::new(stream, prefix)))
}

/// 根据实例在 `SharedState` 中已获批且未吊销/未过期的 `right` 计算 RESP `Caller` 前缀。
///
/// 资源映射示例：`kv:demo:*`（`map_runtime_rights` 归一化为 `kv:demo`）与 `demo:*` 都映射到
/// 缓存 key 前缀 `demo:*`（SDK `ctx.kv("demo")` 写入 `demo:<key>`）。
pub fn caller_for_instance(state: &SharedState, instance_id: &str) -> Caller {
    let now_ms = now_unix_ms();
    let revoked = state.revoked.read().unwrap_or_else(|e| e.into_inner());
    let caps = state.caps.lock().unwrap_or_else(|e| e.into_inner());
    let mut prefixes = BTreeSet::new();
    for rec in caps.values() {
        if rec.instance_id != instance_id || rec.expires_at_unix_ms <= now_ms {
            continue;
        }
        if revoked.first_match(&rec.revocation_ids).is_some() {
            continue;
        }
        for right in &rec.rights {
            let resource = right.split_whitespace().next().unwrap_or("").trim();
            if resource.is_empty() {
                continue;
            }
            let candidate = if let Some(kv_rest) = resource.strip_prefix("kv:") {
                Some(kv_rest.to_string())
            } else if resource.starts_with("sys:")
                || resource.starts_with("db:")
                || resource.starts_with("file:")
                || resource.starts_with("instance:")
                || resource.starts_with("governance")
                || resource.starts_with("admin")
                || resource.contains('/')
            {
                None
            } else {
                Some(resource.to_string())
            };
            if let Some(mut pat) = candidate {
                if pat.is_empty() {
                    continue;
                }
                if !pat.contains('*') {
                    pat.push_str(":*");
                }
                prefixes.insert(pat);
            }
        }
    }
    let list: Vec<String> = prefixes.into_iter().collect();
    let refs: Vec<&str> = list.iter().map(String::as_str).collect();
    Caller::with_prefixes(format!("instance:{instance_id}"), &refs)
}

/// 数据面 DB 服务：先校验调用实例令牌的 `db:<database>` 权限，再交给多组路由或单组 `DbGrpcService`。
pub struct InstanceDbService {
    inner: Option<DbGrpcService>,
    routed: Option<RoutedDbService>,
    state: std::sync::Arc<crate::state::SharedState>,
    bound_instance_id: String,
}

impl std::fmt::Debug for InstanceDbService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstanceDbService")
            .field("instance", &self.bound_instance_id)
            .field("enabled", &(self.routed.is_some() || self.inner.is_some()))
            .field("sharded", &self.routed.is_some())
            .finish()
    }
}

impl InstanceDbService {
    fn disabled_err() -> Status {
        Status::failed_precondition("Raft DbService is not enabled on this node (requires >=3 voters)")
    }

    fn authorize_db<T>(&self, req: &tonic::Request<T>, database: &str, write: bool) -> Result<(), Status> {
        if database.trim().is_empty() {
            return Err(Status::invalid_argument("database must not be empty"));
        }
        let token = aisle_authz::extract_bearer_from_metadata(req.metadata())
            .map_err(|e| Status::unauthenticated(format!("missing Bearer capability token: {e}")))?;
        let revoked = self.state.revoked.read().unwrap_or_else(|e| e.into_inner());
        let resource = if database.starts_with("db:") { database.to_string() } else { format!("db:{database}") };
        let ops: &[&str] = if write { &["write"] } else { &["read", "write"] };
        for op in ops {
            let cand = aisle_authz::CapabilityRequest { resource: resource.clone(), operation: (*op).to_string() };
            if aisle_authz::verify_capability_token(
                &token,
                &self.state.root_public,
                &self.state.endpoint_id,
                &revoked,
                crate::state::now_unix(),
                &cand,
            ).is_ok() {
                return Ok(());
            }
        }
        Err(Status::permission_denied(format!("capability token does not grant {resource}")))
    }
}

#[tonic::async_trait]
impl DbService for InstanceDbService {
    async fn execute(
        &self,
        request: Request<db_pb::ExecuteRequest>,
    ) -> Result<Response<db_pb::ExecuteResponse>, Status> {
        self.authorize_db(&request, &request.get_ref().database, true)?;
        if let Some(routed) = &self.routed {
            return routed.execute(request).await;
        }
        match &self.inner {
            Some(svc) => svc.execute(request).await,
            None => Err(Self::disabled_err()),
        }
    }

    async fn query(
        &self,
        request: Request<db_pb::QueryRequest>,
    ) -> Result<Response<db_pb::QueryResponse>, Status> {
        self.authorize_db(&request, &request.get_ref().database, false)?;
        if let Some(routed) = &self.routed {
            return routed.query(request).await;
        }
        match &self.inner {
            Some(svc) => svc.query(request).await,
            None => Err(Self::disabled_err()),
        }
    }

    async fn begin(
        &self,
        request: Request<db_pb::BeginRequest>,
    ) -> Result<Response<db_pb::BeginResponse>, Status> {
        self.authorize_db(&request, &request.get_ref().database, false)?;
        if let Some(routed) = &self.routed {
            return routed.begin(request).await;
        }
        match &self.inner {
            Some(svc) => svc.begin(request).await,
            None => Err(Self::disabled_err()),
        }
    }

    async fn commit(
        &self,
        request: Request<db_pb::CommitRequest>,
    ) -> Result<Response<db_pb::CommitResponse>, Status> {
        self.authorize_db(&request, &request.get_ref().database, false)?;
        if let Some(routed) = &self.routed {
            return routed.commit(request).await;
        }
        match &self.inner {
            Some(svc) => svc.commit(request).await,
            None => Err(Self::disabled_err()),
        }
    }

    async fn rollback(
        &self,
        request: Request<db_pb::RollbackRequest>,
    ) -> Result<Response<db_pb::RollbackResponse>, Status> {
        self.authorize_db(&request, &request.get_ref().database, false)?;
        if let Some(routed) = &self.routed {
            return routed.rollback(request).await;
        }
        match &self.inner {
            Some(svc) => svc.rollback(request).await,
            None => Err(Self::disabled_err()),
        }
    }
}

/// 确保 `<state_dir>/instances/<dir>/service.sock` 已绑定并开始服务，返回 socket 路径。
/// 幂等：同一实例重复调用直接返回已绑定路径。
///
/// `<dir>` 统一使用 [`crate::ipc::instance_dir_name`]：超长/不安全 instance_id
/// 会被哈希截短为 `i-<32hex>`，避免 `instances/<id>/service.sock` 超过 `SUN_LEN`
/// （108 字节）导致 `bind()` 失败。
pub fn ensure_service_socket(state: &Arc<SharedState>, instance_id: &str) -> Result<std::path::PathBuf, String> {
    let mut bound = state.service_sockets.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = bound.get(instance_id) {
        if existing.exists() {
            return Ok(existing.clone());
        }
    }

    let dir = crate::ipc::instance_dir(&state.state_dir, instance_id);
    prepare_socket_dir(&dir).map_err(|e| format!("prepare instance dir {}: {e}", dir.display()))?;
    crate::state::ensure_private_dir(&dir.join("data"))?;
    let sock_path = dir.join("service.sock");
    let std_listener = bind_management_listener(&sock_path)
        .map_err(|e| format!("bind service.sock {}: {e}", sock_path.display()))?;
    let tok_listener: UnixListener = into_tokio_listener(std_listener)
        .map_err(|e| format!("into tokio listener for service.sock: {e}"))?;

    bound.insert(instance_id.to_string(), sock_path.clone());
    drop(bound);

    let sys_service = SysServiceImpl::new(state.clone(), instance_id.to_string());
    let db_service = {
        let routed_opt = state
            .shard_router
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(router) = routed_opt {
            InstanceDbService {
                inner: None,
                routed: Some(RoutedDbService::new(router)),
                state: state.clone(),
                bound_instance_id: instance_id.to_string(),
            }
        } else {
            let guard = state.raft_db.read().unwrap_or_else(|e| e.into_inner());
            InstanceDbService {
                inner: guard.as_ref().map(|db| DbGrpcService::new(db.clone())),
                routed: None,
                state: state.clone(),
                bound_instance_id: instance_id.to_string(),
            }
        }
    };

    let net_service = crate::net_service::NetServiceImpl::new(state.clone(), instance_id.to_string());
    let (h2_tx, h2_rx) = tokio::sync::mpsc::channel::<Result<PrefixedStream<UnixStream>, io::Error>>(128);
    let incoming = tokio_stream::wrappers::ReceiverStream::new(h2_rx);

    tokio::spawn(async move {
        let _ = Server::builder()
            .add_service(SysServiceServer::new(sys_service))
            .add_service(DbServiceServer::new(db_service))
            .add_service(aisle_proto::net::v1::net_service_server::NetServiceServer::new(net_service))
            .serve_with_incoming(incoming)
            .await;
    });

    let accept_state = state.clone();
    let accept_instance = instance_id.to_string();
    tokio::spawn(async move {
        loop {
            match tok_listener.accept().await {
                Ok((stream, _)) => {
                    let h2_tx = h2_tx.clone();
                    let st = accept_state.clone();
                    let inst = accept_instance.clone();
                    tokio::spawn(async move {
                        let Ok((is_h2, wrapped)) = sniff_unix_stream(stream).await else {
                            return;
                        };
                        if is_h2 {
                            let _ = h2_tx.send(Ok(wrapped)).await;
                        } else {
                            let caller = caller_for_instance(&st, &inst);
                            let conn_id = NEXT_CONN_ID.fetch_add(1, Ordering::Relaxed);
                            let ctx = ConnContext::external(conn_id, caller);
                            let cache = st.cache_state.clone();
                            let _ = serve_connection(wrapped, cache, ctx).await;
                        }
                    });
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
    });

    Ok(sock_path)
}
