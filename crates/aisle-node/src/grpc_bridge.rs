//! 跨节点 `svc` 桥：把 `open_channel` 返回的本机桥接 UDS 流量通过纯字节透传转发到
//! 本机实例 `rec.address` 或远端成员节点的 `aisle/grpc/1` 入站 handler。
//!
//! 线上格式：客户端桥在 iroh `open_bi()` 流首写入 `4 字节 LE 长度 + UTF-8 JSON` 帧头
//! （`{"instance_id": ..., "service_name": ...}`，上限 4 KiB），随后立即进行 HTTP/2/gRPC 原始字节
//! 双向透传，不再插入任何应用层确认帧，避免污染对端 HTTP/2 字节流。
//! 安全边界：入站连接必须是 `Membership` 当前成员；目标本机地址仅允许回环 TCP `SocketAddr`
//! 或本节点 `state_dir` 内的 Unix socket（防任意内网/公网 SSRF）。

use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use aisle_net::{ConnectInfo, Duplex};
use iroh::endpoint::{Connection, RecvStream, SendStream, VarInt};
use iroh::protocol::{AcceptError, ProtocolHandler};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};

use crate::state::{SharedState, now_unix};

pub const MAX_BRIDGE_HEADER_BYTES: u32 = 4096;
const BRIDGE_SUBDIR: &str = "sb";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeHeader {
    pub instance_id: String,
    pub service_name: String,
}

#[derive(Debug, Clone)]
pub struct BridgeTarget {
    pub peer_endpoint_hex: String,
    pub instance_id: String,
    pub service_name: String,
}

pub fn encode_header_frame(header: &BridgeHeader) -> io::Result<Vec<u8>> {
    let body = serde_json::to_vec(header).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if body.is_empty() || body.len() > MAX_BRIDGE_HEADER_BYTES as usize {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "bridge header length out of bounds"));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

pub async fn read_header_frame<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<BridgeHeader> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf);
    if len == 0 || len > MAX_BRIDGE_HEADER_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("bridge header len {len} out of bounds")));
    }
    let mut body = vec![0u8; len as usize];
    reader.read_exact(&mut body).await?;
    let header: BridgeHeader = serde_json::from_slice(&body)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("bridge header json invalid: {e}")))?;
    if header.instance_id.is_empty() && header.service_name.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bridge header needs instance_id or service_name"));
    }
    Ok(header)
}

/// 校验外部实例上报的监听地址：仅允许回环 `ip:port` TCP 地址，防任意远程地址注入。
pub fn validate_local_advertise_address(raw: &str) -> Option<String> {
    let sa = raw.trim().parse::<std::net::SocketAddr>().ok()?;
    if sa.ip().is_loopback() { Some(sa.to_string()) } else { None }
}

pub enum LocalBackendStream {
    Tcp(TcpStream),
    Uds(UnixStream),
}

impl AsyncRead for LocalBackendStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Self::Uds(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for LocalBackendStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, data),
            Self::Uds(s) => Pin::new(s).poll_write(cx, data),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            Self::Uds(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Self::Uds(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// 严格按 SSRF 规则拨号本机实例地址：回环 TCP 或 `state_dir` 下的真实 `.sock` 文件。
pub async fn dial_local_backend(state: &SharedState, address: &str) -> io::Result<LocalBackendStream> {
    let trimmed = address.trim();
    if trimmed.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "instance address is empty"));
    }
    if let Ok(sa) = trimmed.parse::<std::net::SocketAddr>() {
        if !sa.ip().is_loopback() {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "instance TCP address must be loopback"));
        }
        let stream = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(sa))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "local backend tcp connect timed out"))??;
        return Ok(LocalBackendStream::Tcp(stream));
    }
    let path = Path::new(trimmed);
    if trimmed.starts_with('/') && trimmed.ends_with(".sock") {
        let canon = path.canonicalize()?;
        let root = state.state_dir.canonicalize().unwrap_or_else(|_| state.state_dir.clone());
        if !canon.starts_with(&root) || canon.extension().is_none_or(|ext| ext != "sock") {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "uds backend must be a .sock inside state_dir"));
        }
        let stream = tokio::time::timeout(Duration::from_secs(5), UnixStream::connect(&canon))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "local backend uds connect timed out"))??;
        return Ok(LocalBackendStream::Uds(stream));
    }
    Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("unsupported instance address `{trimmed}`")))
}

/// 从 `member_table_file` 刷新 `(endpoint_id_hex -> listen_addr)` 回环直连地址表。
pub fn refresh_peer_socket_addrs(state: &SharedState) {
    let Some(path) = state.member_table_path.read().unwrap_or_else(|e| e.into_inner()).clone() else {
        return;
    };
    let Ok(text) = fs::read_to_string(&path) else { return };
    let Ok(nodes) = serde_json::from_str::<Vec<serde_json::Value>>(&text) else { return };
    let mut map = state.peer_socket_addrs.write().unwrap_or_else(|e| e.into_inner());
    for n in nodes {
        let (Some(ep_hex), Some(addr_str)) = (
            n.get("endpoint_id").and_then(|v| v.as_str()),
            n.get("listen_addr").and_then(|v| v.as_str()),
        ) else { continue };
        if let Ok(mut sa) = addr_str.trim().parse::<std::net::SocketAddr>() {
            if sa.ip().is_unspecified() {
                sa.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
            }
            map.insert(ep_hex.trim().to_ascii_lowercase(), sa);
        }
    }
}

/// 解析目标成员 iroh `EndpointAddr`：优先带外 `member_table_file` 回环 socket 直连，
/// 未收录时退回裸 `EndpointId` 交给 daemon 已配置的 `MemoryLookup` 解析。
pub fn resolve_peer_addr(state: &SharedState, endpoint: &iroh::Endpoint, peer_id: iroh::EndpointId) -> iroh::EndpointAddr {
    let hex_id = hex::encode(peer_id.as_bytes());
    let cached = state
        .peer_socket_addrs
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(&hex_id)
        .copied();
    let sa = match cached {
        Some(sa) => Some(sa),
        None => {
            refresh_peer_socket_addrs(state);
            state.peer_socket_addrs.read().unwrap_or_else(|e| e.into_inner()).get(&hex_id).copied()
        }
    };
    if let Some(sa) = sa {
        return iroh::EndpointAddr::new(peer_id).with_ip_addr(sa);
    }
    if peer_id == endpoint.id() {
        if let Some(mut bound) = endpoint.bound_sockets().into_iter().next() {
            if bound.ip().is_unspecified() {
                bound.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
            }
            return iroh::EndpointAddr::new(peer_id).with_ip_addr(bound);
        }
    }
    iroh::EndpointAddr::new(peer_id)
}

fn lookup_local_backend_address(
    state: &SharedState,
    instance_id: &str,
    service_name: &str,
) -> Option<String> {
    let now = now_unix();
    let instances = state.instances.read().unwrap_or_else(|e| e.into_inner());
    if !instance_id.is_empty() {
        if let Some(rec) = instances.get(instance_id) {
            if rec.is_live(now)
                && (service_name.is_empty() || rec.service_name == service_name)
                && !rec.address.is_empty()
            {
                return Some(rec.address.clone());
            }
        }
    }
    if !service_name.is_empty() {
        let mut candidates: Vec<_> = instances
            .values()
            .filter(|r| r.service_name == service_name && r.is_live(now) && !r.address.is_empty())
            .collect();
        candidates.sort_by(|a, b| a.instance_id.cmp(&b.instance_id));
        return candidates.first().map(|r| r.address.clone());
    }
    None
}

/// 目标 daemon 上的 `aisle/grpc/1` 入站协议：校验成员身份 -> 读帧头 -> 找本机 live 实例 -> 回环拨号透传。
#[derive(Clone)]
pub struct GrpcBridgeProtocol {
    state: Arc<SharedState>,
}

impl std::fmt::Debug for GrpcBridgeProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrpcBridgeProtocol").finish_non_exhaustive()
    }
}

impl GrpcBridgeProtocol {
    pub fn new(state: Arc<SharedState>) -> Self {
        Self { state }
    }
}

impl ProtocolHandler for GrpcBridgeProtocol {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        let remote = conn.remote_id();
        if !self.state.membership.is_member(remote) {
            conn.close(VarInt::from_u32(1), b"grpc bridge requires member identity");
            return Ok(());
        }
        while let Ok((send, recv)) = conn.accept_bi().await {
            let state = self.state.clone();
            tokio::spawn(async move {
                handle_inbound_bridge_stream(state, remote, send, recv).await;
            });
        }
        Ok(())
    }
}

async fn handle_inbound_bridge_stream(
    state: Arc<SharedState>,
    remote: iroh::EndpointId,
    send: SendStream,
    mut recv: RecvStream,
) {
    if !state.membership.is_member(remote) {
        return;
    }
    let header = match tokio::time::timeout(Duration::from_secs(5), read_header_frame(&mut recv)).await {
        Ok(Ok(h)) => h,
        _ => return,
    };
    let Some(address) = lookup_local_backend_address(&state, &header.instance_id, &header.service_name) else {
        return;
    };
    let Ok(mut backend) = dial_local_backend(&state, &address).await else {
        return;
    };
    let mut io = Duplex::new(send, recv, ConnectInfo::direct(remote));
    let _ = tokio::io::copy_bidirectional(&mut io, &mut backend).await;
}

async fn handle_bridge_uds_conn(
    state: Arc<SharedState>,
    mut uds: UnixStream,
    target: BridgeTarget,
) {
    if target.peer_endpoint_hex.eq_ignore_ascii_case(&state.endpoint_id_hex) {
        if let Some(address) = lookup_local_backend_address(&state, &target.instance_id, &target.service_name) {
            if let Ok(mut backend) = dial_local_backend(&state, &address).await {
                let _ = tokio::io::copy_bidirectional(&mut uds, &mut backend).await;
            }
        }
        return;
    }

    let Ok(peer_id) = target.peer_endpoint_hex.parse::<iroh::EndpointId>() else { return };
    if !state.membership.is_member(peer_id) {
        return;
    }
    let Some(endpoint) = state.iroh_endpoint.read().unwrap_or_else(|e| e.into_inner()).clone() else {
        return;
    };
    let peer_addr = resolve_peer_addr(&state, &endpoint, peer_id);
    let conn = match tokio::time::timeout(Duration::from_secs(5), endpoint.connect(peer_addr, aisle_net::alpn::GRPC)).await {
        Ok(Ok(c)) => c,
        _ => return,
    };
    if conn.remote_id() != peer_id {
        return;
    }
    let (mut send, recv) = match tokio::time::timeout(Duration::from_secs(5), conn.open_bi()).await {
        Ok(Ok(pair)) => pair,
        _ => return,
    };
    let frame = match encode_header_frame(&BridgeHeader {
        instance_id: target.instance_id,
        service_name: target.service_name,
    }) {
        Ok(f) => f,
        Err(_) => return,
    };
    if tokio::time::timeout(Duration::from_secs(5), async {
        send.write_all(&frame).await?;
        send.flush().await
    }).await.ok().and_then(|r| r.ok()).is_none() {
        return;
    }
    let mut io = Duplex::new(send, recv, ConnectInfo::direct(peer_id));
    let _ = tokio::io::copy_bidirectional(&mut uds, &mut io).await;
    // 显式持有底层 QUIC Connection 直到双向拷贝完成，避免提前释放句柄断开流。
    drop(conn);
}

/// 管理 `<data_dir>/sb/<hash16>.sock` 桥接 socket 的按需创建、映射反查、accept 生命周期与停机清理。
pub struct BridgeManager {
    state: Weak<SharedState>,
    dir: PathBuf,
    by_socket_name: Arc<Mutex<HashMap<String, BridgeTarget>>>,
    paths: Mutex<HashMap<String, PathBuf>>,
    handles: Mutex<Vec<JoinHandle<()>>>,
    stop_tx: watch::Sender<bool>,
}

impl std::fmt::Debug for BridgeManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeManager").field("dir", &self.dir).finish_non_exhaustive()
    }
}

impl BridgeManager {
    pub fn new(state: &Arc<SharedState>, data_dir: &Path) -> io::Result<Arc<Self>> {
        let dir = data_dir.join(BRIDGE_SUBDIR);
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        crate::ipc::prepare_socket_dir(&dir)?;
        // 清理上次异常退出遗留的陈旧桥接 socket。
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().is_some_and(|ext| ext == "sock") {
                    let _ = fs::remove_file(&p);
                }
            }
        }
        let (stop_tx, _) = watch::channel(false);
        Ok(Arc::new(Self {
            state: Arc::downgrade(state),
            dir,
            by_socket_name: Arc::new(Mutex::new(HashMap::new())),
            paths: Mutex::new(HashMap::new()),
            handles: Mutex::new(Vec::new()),
            stop_tx,
        }))
    }

    /// 为 `(endpoint_hex, instance_id)` 获取或按需创建本机桥接 UDS 路径（0600）。
    pub fn socket_address_for(
        &self,
        endpoint_hex: &str,
        instance_id: &str,
        service_name: &str,
    ) -> Result<String, String> {
        let key = format!("{endpoint_hex}\0{instance_id}");
        let mut paths_guard = self.paths.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = paths_guard.get(&key) {
            if existing.exists() {
                return Ok(existing.to_string_lossy().to_string());
            }
        }

        let hash = blake3::hash(format!("{endpoint_hex}\0{instance_id}").as_bytes()).to_hex().to_string();
        let socket_name = format!("{}.sock", &hash[..16]);
        let path = self.dir.join(&socket_name);
        if path.as_os_str().len() >= 100 {
            return Err(format!("bridge socket path too long ({} bytes)", path.as_os_str().len()));
        }
        let _ = fs::remove_file(&path);

        let std_listener = std::os::unix::net::UnixListener::bind(&path)
            .map_err(|e| format!("bind bridge uds {} failed: {e}", path.display()))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod 0600 bridge uds failed: {e}"))?;
        std_listener
            .set_nonblocking(true)
            .map_err(|e| format!("set bridge listener nonblocking failed: {e}"))?;
        let listener = UnixListener::from_std(std_listener)
            .map_err(|e| format!("tokio UnixListener from_std failed: {e}"))?;

        let target = BridgeTarget {
            peer_endpoint_hex: endpoint_hex.to_string(),
            instance_id: instance_id.to_string(),
            service_name: service_name.to_string(),
        };
        self.by_socket_name
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(socket_name.clone(), target);
        paths_guard.insert(key, path.clone());
        drop(paths_guard);

        let map = self.by_socket_name.clone();
        let weak_state = self.state.clone();
        let mut stop_rx = self.stop_tx.subscribe();
        let result_path = path.clone();
        let handle = tokio::spawn(async move {
            let mut children: JoinSet<()> = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => break,
                    _ = children.join_next(), if !children.is_empty() => {}
                    res = listener.accept() => {
                        match res {
                            Ok((stream, _)) => {
                                let target = map
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .get(&socket_name)
                                    .cloned();
                                let Some(state) = weak_state.upgrade() else { break };
                                let Some(target) = target else { continue };
                                children.spawn(async move {
                                    handle_bridge_uds_conn(state, stream, target).await;
                                });
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
            children.abort_all();
            while children.join_next().await.is_some() {}
            let _ = fs::remove_file(&path);
        });
        self.handles.lock().unwrap_or_else(|e| e.into_inner()).push(handle);
        Ok(result_path.to_string_lossy().to_string())
    }

    /// 停止全部桥接 accept/连接任务并删除 `<data_dir>/sb/*.sock`。
    pub async fn shutdown(&self) {
        let _ = self.stop_tx.send(true);
        let handles: Vec<JoinHandle<()>> =
            std::mem::take(&mut *self.handles.lock().unwrap_or_else(|e| e.into_inner()));
        let mut set: JoinSet<()> = JoinSet::new();
        for h in handles {
            set.spawn(async move {
                let _ = h.await;
            });
        }
        let drain = async {
            while set.join_next().await.is_some() {}
        };
        if tokio::time::timeout(Duration::from_secs(5), drain).await.is_err() {
            set.abort_all();
            while set.join_next().await.is_some() {}
        }
        self.by_socket_name.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.paths.lock().unwrap_or_else(|e| e.into_inner()).clear();
        if let Ok(entries) = fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().is_some_and(|ext| ext == "sock") {
                    let _ = fs::remove_file(p);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_frame_roundtrip_and_bounds() {
        let h = BridgeHeader { instance_id: "inst-1".into(), service_name: "echo".into() };
        let frame = encode_header_frame(&h).unwrap();
        let len = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
        assert_eq!(len, frame.len() - 4);
        assert_eq!(serde_json::from_slice::<BridgeHeader>(&frame[4..]).unwrap(), h);
        let bad_len = 5000u32.to_le_bytes();
        assert_eq!(bad_len.len(), 4);
        assert!(validate_local_advertise_address("127.0.0.1:12345").is_some());
        assert!(validate_local_advertise_address("10.0.0.5:12345").is_none());
        assert!(validate_local_advertise_address("0.0.0.0:80").is_none());
    }
}
