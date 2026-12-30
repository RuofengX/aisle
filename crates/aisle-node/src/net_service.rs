//! 每实例数据面 `NetService`（`aisle.net.v1`）：通用 L3 虚拟网络能力的 app 入口。
//!
//! 安全约束：
//! - 实例身份只取自 `service.sock` 所在实例目录（`bound_instance_id`），绝不信任
//!   客户端自报；
//! - 每个 RPC 都从 `authorization: Bearer <token>` 提取能力令牌，离线验签
//!   （`aisle_authz::verify_capability_token`）并检查 `net:l3` right：
//!   - `NetInfo` 需要 `net:l3 read`（也接受 `send`/`receive`）；
//!   - `Tunnel` 需要 `net:l3 send` **与** `net:l3 receive` 同时具备（PRD §7.2：
//!     双侧授权 + 本机审批）；
//! - `net:l3` 与 `shell`/`governance` 同级：`requires_capability_approval` 把它
//!   列为需本机主人显式审批、不可自动继承/续签获得；未批准时实例令牌不含该
//!   right，两个 RPC 都返回 `PermissionDenied`；
//! - 入站包做长度上限（2048）与 IPv6 头校验，源必须是本节点虚拟 IPv6；决策由
//!   [`crate::net_plane::NetPlane`] 统一执行（发送侧与送达侧端口白名单，中间跳只
//!   校验源与 TTL）；
//! - 每实例有界队列（64 包）满则丢包计数，绝不阻塞。

use std::pin::Pin;
use std::sync::Arc;

use aisle_authz::{CapabilityRequest, verify_capability_token};
use aisle_proto::net::v1 as pb;
use pb::net_service_server::NetService;
use tokio_stream::Stream;
use tonic::{Request, Response, Status, Streaming};

use crate::net_plane::MAX_L3_PACKET_BYTES;
use crate::state::{SharedState, now_unix};

/// 能力资源名（与 `map_runtime_rights` 的 `net:l3` 一致）。
pub const NET_L3_RESOURCE: &str = "net:l3";
/// 发送方向操作名。
pub const NET_OP_SEND: &str = "send";
/// 接收方向操作名。
pub const NET_OP_RECEIVE: &str = "receive";
/// 读取网络信息操作名。
pub const NET_OP_READ: &str = "read";

/// `net:l3` 资源名判断（供 `runtime_service` 审批分类与 `net_service` 校验共用）。
pub fn is_net_l3_resource(resource: &str) -> bool {
    resource == NET_L3_RESOURCE || resource.starts_with("net:")
}

fn cap(resource: &str, operation: &str) -> CapabilityRequest {
    CapabilityRequest {
        resource: resource.to_string(),
        operation: operation.to_string(),
    }
}

/// 每实例 `NetService`（挂在 `service.sock` 的 tonic Server 上）。
#[derive(Clone)]
pub struct NetServiceImpl {
    pub state: Arc<SharedState>,
    pub bound_instance_id: String,
}

impl std::fmt::Debug for NetServiceImpl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetServiceImpl")
            .field("instance", &self.bound_instance_id)
            .finish()
    }
}

impl NetServiceImpl {
    pub fn new(state: Arc<SharedState>, bound_instance_id: impl Into<String>) -> Self {
        Self {
            state,
            bound_instance_id: bound_instance_id.into(),
        }
    }

    fn authorize_candidates<T>(
        &self,
        req: &Request<T>,
        candidates: &[CapabilityRequest],
    ) -> Result<(), Status> {
        let token_bytes = aisle_authz::extract_bearer_from_metadata(req.metadata())
            .map_err(|e| Status::unauthenticated(format!("missing or invalid Bearer token: {e}")))?;
        let revoked = self.state.revoked.read().unwrap_or_else(|e| e.into_inner());
        let now = now_unix();
        for cand in candidates {
            if verify_capability_token(
                &token_bytes,
                &self.state.root_public,
                &self.state.endpoint_id,
                &revoked,
                now,
                cand,
            )
            .is_ok()
            {
                return Ok(());
            }
        }
        Err(Status::permission_denied(format!(
            "capability token does not grant required right for {NET_L3_RESOURCE} \
             (needs owner approval via DecideCapabilities)"
        )))
    }

    /// `Tunnel` 需要 `net:l3 send` 与 `net:l3 receive` 同时具备。
    fn authorize_tunnel<T>(&self, req: &Request<T>) -> Result<(), Status> {
        self.authorize_tunnel_claims(req).map(|_| ())
    }

    /// 同 [`Self::authorize_tunnel`]，额外返回本次调用所用令牌的吊销标识（
    /// 用二进制的 `Biscuit::revocation_identifiers`）与到期时间，
    /// 供长连接流周期检查“这个令牌是否被吊销了”。
    fn authorize_tunnel_claims<T>(
        &self,
        req: &Request<T>,
    ) -> Result<(Vec<Vec<u8>>, i64), Status> {
        let token_bytes = aisle_authz::extract_bearer_from_metadata(req.metadata())
            .map_err(|e| Status::unauthenticated(format!("missing or invalid Bearer token: {e}")))?;
        let revoked = self.state.revoked.read().unwrap_or_else(|e| e.into_inner());
        let now = now_unix();
        let mut claims_of_first: Option<aisle_authz::CapabilityClaims> = None;
        for op in [NET_OP_SEND, NET_OP_RECEIVE] {
            let cand = cap(NET_L3_RESOURCE, op);
            let claims = verify_capability_token(
                &token_bytes,
                &self.state.root_public,
                &self.state.endpoint_id,
                &revoked,
                now,
                &cand,
            )
            .map_err(|_| {
                Status::permission_denied(format!(
                    "capability token does not grant net:l3 {op} (owner approval required)"
                ))
            })?;
            if claims_of_first.is_none() {
                claims_of_first = Some(claims);
            }
        }
        let claims = claims_of_first.expect("two operations verified above");
        Ok((claims.revocation_ids, claims.expires_at_unix))
    }

    /// 本实例（`app_id`）是否已获本机主人批准的 `tun` 沙箱 profile。
    fn tun_mode_approved(&self) -> bool {
        if !self.state.approve_tun_profile {
            return false;
        }
        let approved_apps = &self.state.approved_tun_apps;
        if approved_apps.is_empty() {
            return false;
        }
        let instances = self.state.instances.read().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = instances.get(&self.bound_instance_id) else {
            return false;
        };
        approved_apps.iter().any(|a| a == &rec.app_id || a == &rec.service_name)
    }
}

/// 核心 → app 方向的流式响应体类型。
type NetPacketStream =
    Pin<Box<dyn Stream<Item = Result<pb::NetPacket, Status>> + Send + 'static>>;

/// Magic DNS 名字最大长度（RFC 1035 单 label 上限）。
pub const DNS_LABEL_MAX: usize = 63;
/// 规范化后为空时的回退长度：endpoint hex 前 12 位。
pub const DNS_FALLBACK_HEX_LEN: usize = 12;

/// Magic DNS 设备名规范化：小写、只保留 `[a-z0-9-]`、其它字符替换为 `-`、
/// 去掉首尾 `-`、连续 `-` 合并、截断到 63 字符。
///
/// 规范化后为空时回退为 `endpoint_id_hex` 前 [`DNS_FALLBACK_HEX_LEN`] 位（已小写）；
/// 若 endpoint hex 也异常（非 hex）则逐字符跑同一规范化，仍为空则用固定前缀 `node`。
pub fn normalize_dns_name(raw: &str, endpoint_id_hex: &str) -> String {
    fn sanitize(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let mut last_dash = false;
        for ch in input.chars() {
            let lower = ch.to_ascii_lowercase();
            let ch = if lower.is_ascii_lowercase() || lower.is_ascii_digit() {
                last_dash = false;
                lower
            } else if !last_dash {
                last_dash = true;
                '-'
            } else {
                continue;
            };
            out.push(ch);
        }
        let trimmed = out.trim_matches('-');
        if trimmed.len() > DNS_LABEL_MAX {
            trimmed[..DNS_LABEL_MAX].trim_end_matches('-').to_string()
        } else {
            trimmed.to_string()
        }
    }
    let primary = sanitize(raw);
    if !primary.is_empty() {
        return primary;
    }
    let hex_lower = endpoint_id_hex.trim().to_ascii_lowercase();
    let prefix: String = hex_lower.chars().take(DNS_FALLBACK_HEX_LEN).collect();
    let fallback = sanitize(&prefix);
    if !fallback.is_empty() {
        return fallback;
    }
    "node".to_string()
}

/// 给一组 `(endpoint_id_hex, 规范化裸名)` 确定性去重。
///
/// 不依赖输入顺序（内部先按 `endpoint_id_hex` 字典序排序）：第一个保留裸名，
/// 后续重名者依次得到 `-2`、`-3`…（追加后缀后仍截断到 63 字符，避免超长 label）。
/// 输入中的 `endpoint_id_hex` 应唯一（同一步骤内按 endpooint 去重）。
pub fn dedup_dns_names(entries: &[(String, String)]) -> Vec<(String, String)> {
    let mut sorted: Vec<(String, String)> = entries.to_vec();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));
    let mut used: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut out: Vec<(String, String)> = Vec::with_capacity(sorted.len());
    for (endpoint_hex, base) in sorted {
        if used.insert(base.clone()) {
            out.push((endpoint_hex, base));
            continue;
        }
        let mut n: u32 = 2;
        loop {
            let suffix = format!("-{n}");
            let keep = DNS_LABEL_MAX.saturating_sub(suffix.len());
            let stem: String = base.chars().take(keep).collect();
            let candidate = format!("{stem}{suffix}");
            if used.insert(candidate.clone()) {
                out.push((endpoint_hex, candidate));
                break;
            }
            n += 1;
        }
    }
    out
}

#[tonic::async_trait]
impl NetService for NetServiceImpl {
    async fn net_info(
        &self,
        request: Request<pb::NetInfoRequest>,
    ) -> Result<Response<pb::NetInfoResponse>, Status> {
        // NetInfo 需要 net:l3 任一操作（read / send / receive）即可：它只返回本节点
        // 公共网络信息与有效成员目录，不搬运包；但 `net:l3` 本身仍需本机主人审批。
        self.authorize_candidates(
            &request,
            &[
                cap(NET_L3_RESOURCE, NET_OP_READ),
                cap(NET_L3_RESOURCE, NET_OP_SEND),
                cap(NET_L3_RESOURCE, NET_OP_RECEIVE),
            ],
        )?;
        let Some(plane) = self
            .state
            .net_plane
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        else {
            return Err(Status::unavailable(
                "L3 network plane is not enabled on this node",
            ));
        };
        let prefix_hex = format!("{:016x}", self.state.virtual_prefix);
        let my_ipv6 = plane.vaddr.virtual_ipv6(self.state.endpoint_id).to_string();
        // Magic DNS 设备名：成员令牌 `name()` fact（经 `known_members.display_name`）→
        // 规范化 → 按 endpoint_id_hex 字典序确定性去重；缺省/空回退 endpoint hex 前 12 位。
        let raw_names: Vec<(String, String)> = {
            let known = self.state.known_members.read().unwrap_or_else(|e| e.into_inner());
            plane
                .peer_entries()
                .into_iter()
                .map(|(node, _addr)| {
                    let hex_id = hex::encode(node.as_bytes());
                    let raw = known.get(&hex_id).map(|k| k.display_name.clone()).unwrap_or_default();
                    (hex_id.clone(), normalize_dns_name(&raw, &hex_id))
                })
                .collect()
        };
        let deduped: std::collections::HashMap<String, String> =
            dedup_dns_names(&raw_names).into_iter().collect();
        let mut peers: Vec<pb::NetPeer> = plane
            .peer_entries()
            .into_iter()
            .map(|(node, addr)| {
                let hex_id = hex::encode(node.as_bytes());
                let display_name = deduped.get(&hex_id).cloned().unwrap_or_else(|| {
                    normalize_dns_name("", &hex_id)
                });
                pb::NetPeer {
                    endpoint_id_hex: hex_id,
                    virtual_ipv6: addr.to_string(),
                    display_name,
                }
            })
            .collect();
        peers.sort_by(|a, b| a.endpoint_id_hex.cmp(&b.endpoint_id_hex));
        Ok(Response::new(pb::NetInfoResponse {
            endpoint_id_hex: self.state.endpoint_id_hex.clone(),
            virtual_ipv6: my_ipv6,
            prefix_hex,
            peers,
            tun_mode_approved: self.tun_mode_approved(),
        }))
    }

    type TunnelStream = NetPacketStream;

    async fn tunnel(
        &self,
        request: Request<Streaming<pb::NetPacket>>,
    ) -> Result<Response<Self::TunnelStream>, Status> {
        self.authorize_tunnel(&request)?;
        let Some(plane) = self
            .state
            .net_plane
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        else {
            return Err(Status::unavailable(
                "L3 network plane is not enabled on this node",
            ));
        };

        let mut inbound = request.into_inner();
        let instance_id = self.bound_instance_id.clone();
        // 注册本地隧道：核心 → app 方向的有界队列（64 包）。同一实例重连时替换旧
        // 队列，旧流随之结束。
        let (mut local_rx, tunnel_gen) = plane.register_local_tunnel(&instance_id);

        let plane_for_in = plane.clone();
        let state_for_in = self.state.clone();
        let inst_for_in = instance_id.clone();
        let plane_for_out = plane.clone();
        let inst_for_out = instance_id.clone();

        // 出站方向（核心 → app）：把投递给本实例的包写成 tonic 响应流。
        let (resp_tx, resp_rx) =
            tokio::sync::mpsc::channel::<Result<pb::NetPacket, Status>>(64);
        let out_task = tokio::spawn(async move {
            loop {
                match local_rx.recv().await {
                    Some(packet) => {
                        if resp_tx.send(Ok(pb::NetPacket { packet })).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }
            plane_for_out.unregister_local_tunnel(&inst_for_out, tunnel_gen);
        });

        // 入站方向（app → 核心）：读 NetPacket，长度/IPv6 头校验后交给 NetPlane。
        let in_task = tokio::spawn(async move {
            // 每 500ms 检查一次该实例是否仍持有有效 `net:l3` 能力记录：被吊销/
            // 停用即停止隧道（关闭响应流）并计数。
            let mut revoke_check =
                tokio::time::interval(std::time::Duration::from_millis(500));
            loop {
                let next = tokio::select! {
                    biased;
                    _ = revoke_check.tick() => {
                        if !instance_has_live_net_right(&state_for_in, &inst_for_in) {
                            state_for_in.emit_log_event(
                                "aisled",
                                format!("net_tunnel_revoked instance={inst_for_in}"),
                            );
                            break;
                        }
                        continue;
                    }
                    msg = inbound.message() => msg,
                };
                match next {
                    Ok(Some(pkt)) => {
                        if pkt.packet.len() > MAX_L3_PACKET_BYTES {
                            // 超长包直接计入 malformed，不进平面。
                            use std::sync::atomic::{AtomicU64, Ordering};
                            let c: &AtomicU64 = &plane_for_in.counters.drop_malformed;
                            let _ = c.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        plane_for_in.ingest_from_app(pkt.packet).await;
                    }
                    Ok(None) => break,
                    Err(_) => break,
                }
            }
            plane_for_in.unregister_local_tunnel(&inst_for_in, tunnel_gen);
        });

        // 两个任务任一结束都收尾：用一个小任务等待并关闭响应流。
        let out_task = Arc::new(tokio::sync::Mutex::new(Some(out_task)));
        let out_guard = out_task.clone();
        tokio::spawn(async move {
            let _ = in_task.await;
            // 入站结束（app 关闭请求流）：通知出站任务退出，结束响应流。
            if let Some(handle) = out_guard.lock().await.take() {
                handle.abort();
            }
        });

        let stream = tokio_stream::wrappers::ReceiverStream::new(resp_rx);
        Ok(Response::new(Box::pin(stream)))
    }

    type OpenStreamStream = NetPacketStream2;

    /// 跨节点 TCP 字节流（`NetService.OpenStream`）。
    ///
    /// 权限：同 `Tunnel`，需 `net:l3 send` 与 `net:l3 receive` 同时具备（本机主人经
    /// `DecideCapabilities` 显式审批，不可自动继承）。
    ///
    /// 流程：
    /// 1. 首帧必须是 `NetStreamOpen{target_virtual_ipv6, port}`；
    /// 2. 按虚拟 IPv6 反查当前 live 成员（不在前缀内/不是成员 → `NOT_FOUND`）；
    /// 3. 经 `NetPlane::open_stream_to` 把端口送给目标节点（多跳走 Babel 选路，
    ///    目标节点只向回环 `127.0.0.1:<port>` 拨号并在自己的 `vpn_allowed_tcp_ports`
    ///    白名单内校验）；目标端拒绝时回 `PERMISSION_DENIED`/`UNAVAILABLE` 并携原因。
    /// 4. 双向透传：请求流 `data` → 目标字节流；目标字节流 → 响应流 `data`；
    ///    `close` 传递半关闭。每 500ms 检查本实例能力是否仍有效，被吊销即关流。
    async fn open_stream(
        &self,
        request: Request<Streaming<pb::NetStreamFrame>>,
    ) -> Result<Response<Self::OpenStreamStream>, Status> {
        let (token_revocation_ids, token_expires_at_unix) =
            self.authorize_tunnel_claims(&request)?;
        let Some(plane) = self
            .state
            .net_plane
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        else {
            return Err(Status::unavailable(
                "L3 network plane is not enabled on this node",
            ));
        };

        let mut inbound = request.into_inner();
        let first = inbound
            .message()
            .await?
            .ok_or_else(|| Status::invalid_argument("open_stream ended before the open frame"))?;
        let Some(pb::net_stream_frame::Frame::Open(open)) = first.frame else {
            return Err(Status::invalid_argument(
                "the first open_stream frame must be NetStreamOpen",
            ));
        };
        let target: std::net::Ipv6Addr = open
            .target_virtual_ipv6
            .trim()
            .parse()
            .map_err(|_| Status::invalid_argument("target_virtual_ipv6 is not a valid IPv6 address"))?;
        let port = u16::try_from(open.port)
            .map_err(|_| Status::invalid_argument("port must be 1..=65535"))?;
        if port == 0 {
            return Err(Status::invalid_argument("port must be 1..=65535"));
        }
        let live: Vec<iroh::EndpointId> = plane.live_member_ids();
        let Some(target_node) = plane.vaddr.resolve_node(target, live) else {
            return Err(Status::not_found(
                "target_virtual_ipv6 is not a live member of this network",
            ));
        };
        if target_node == plane.local {
            // 发给本节点自己：不经隧道，直接走本机 dialer（仍受本机白名单约束）。
            let allowed: Vec<u16> = plane.port_policy.allowed_tcp_ports.clone();
            let params = aisle_net::stream_handshake::encode_port_parameters(port);
            let stream = crate::local_dialer::dial_loopback_tcp(&allowed, &params)
                .await
                .map_err(|e| Status::unavailable(format!("local dial failed: {e}")))?;
            return self.pump_local_stream(
                stream,
                inbound,
                plane,
                token_revocation_ids,
                token_expires_at_unix,
            );
        }
        let stream = plane.open_stream_to(target_node, port).await.map_err(|e| {
            if e.contains("denied") {
                Status::permission_denied(e)
            } else if e.contains("not a live member") {
                Status::not_found(e)
            } else {
                Status::unavailable(e)
            }
        })?;
        self.pump_local_stream(
            stream,
            inbound,
            plane,
            token_revocation_ids,
            token_expires_at_unix,
        )
    }
}

impl NetServiceImpl {
    /// 把一条已建立的远端字节流与本 RPC 的请求流对接。请求侧 `NetStreamData` 写入
    /// 字节流，`NetStreamClose` 传递半关闭（`shutdown`）；字节流读出写回响应流。
    fn pump_local_stream(
        &self,
        stream: aisle_net::BoxByteStream,
        mut inbound: Streaming<pb::NetStreamFrame>,
        _plane: Arc<crate::net_plane::NetPlane>,
        token_revocation_ids: Vec<Vec<u8>>,
        token_expires_at_unix: i64,
    ) -> Result<Response<NetPacketStream2>, Status> {
        let (mut reader, mut writer) = tokio::io::split(stream);
        let (resp_tx, resp_rx) = tokio::sync::mpsc::channel::<Result<pb::NetStreamFrame, Status>>(64);
        let state = self.state.clone();
        let inst = self.bound_instance_id.clone();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tokio::spawn(async move {
            let up = async {
                loop {
                    match inbound.message().await {
                        Ok(Some(frame)) => match frame.frame {
                            Some(pb::net_stream_frame::Frame::Data(d)) => {
                                if !d.payload.is_empty()
                                    && writer.write_all(&d.payload).await.is_err()
                                {
                                    break;
                                }
                            }
                            Some(pb::net_stream_frame::Frame::Close(_)) => {
                                let _ = writer.shutdown().await;
                                break;
                            }
                            // 首帧之后的 Open 忽略。
                            _ => {}
                        },
                        Ok(None) => {
                            let _ = writer.shutdown().await;
                            break;
                        }
                        Err(_) => {
                            let _ = writer.shutdown().await;
                            break;
                        }
                    }
                }
            };
            let down = async {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match reader.read(&mut buf).await {
                        Ok(0) => {
                            let _ = resp_tx
                                .send(Ok(pb::NetStreamFrame {
                                    frame: Some(pb::net_stream_frame::Frame::Close(
                                        pb::NetStreamClose {
                                            reason: "eof".into(),
                                        },
                                    )),
                                }))
                                .await;
                            break;
                        }
                        Ok(n) => {
                            if resp_tx
                                .send(Ok(pb::NetStreamFrame {
                                    frame: Some(pb::net_stream_frame::Frame::Data(
                                        pb::NetStreamData {
                                            payload: buf[..n].to_vec(),
                                        },
                                    )),
                                }))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = resp_tx
                                .send(Err(Status::unavailable(format!(
                                    "target stream failed: {e}"
                                ))))
                                .await;
                            break;
                        }
                    }
                }
            };
            // 吊销/过期检查：每 500ms 看**本次调用所用令牌**是否已被吊销或过期。
            // 只看“该实例是否还有其它有效记录”不够：同实例后续审批/续签会签发
            // 新令牌，旧令牌被吊销后不能因旧记录而继续放行。
            let revoked = async {
                let mut tick = tokio::time::interval(std::time::Duration::from_millis(500));
                loop {
                    tick.tick().await;
                    let now = crate::state::now_unix();
                    let is_revoked = {
                        let rv = state.revoked.read().unwrap_or_else(|e| e.into_inner());
                        rv.first_match(&token_revocation_ids).is_some()
                    };
                    if is_revoked || now >= token_expires_at_unix {
                        state.emit_log_event(
                            "aisled",
                            format!(
                                "net_stream_closed instance={inst} reason={}",
                                if is_revoked { "token_revoked" } else { "token_expired" }
                            ),
                        );
                        break;
                    }
                }
            };
            tokio::select! {
                _ = up => {}
                _ = down => {}
                _ = revoked => {}
            }
        });
        Ok(Response::new(Box::pin(
            tokio_stream::wrappers::ReceiverStream::new(resp_rx),
        )))
    }
}

/// `OpenStream` 的响应流类型（与 `Tunnel` 的 `NetPacketStream` 同形，便于阅读）。
type NetPacketStream2 =
    Pin<Box<dyn Stream<Item = Result<pb::NetStreamFrame, Status>> + Send + 'static>>;

/// 该实例当前是否持有一条未过期、未吊销的 `net:l3` 能力记录。
pub fn instance_has_live_net_right(state: &SharedState, instance_id: &str) -> bool {
    let now_ms = crate::state::now_unix_ms();
    let revoked = state.revoked.read().unwrap_or_else(|e| e.into_inner());
    let caps = state.caps.lock().unwrap_or_else(|e| e.into_inner());
    caps.values().any(|rec| {
        rec.instance_id == instance_id
            && rec.expires_at_unix_ms > now_ms
            && revoked.first_match(&rec.revocation_ids).is_none()
            && rec
                .rights
                .iter()
                .any(|r| r.starts_with(&format!("{NET_L3_RESOURCE} ")))
    })
}

#[cfg(test)]
mod dns_name_tests {
    use super::{dedup_dns_names, normalize_dns_name};

    #[test]
    fn normalize_lowercases_and_strips_unsafe_chars() {
        assert_eq!(normalize_dns_name("Alice-Laptop", "aa"), "alice-laptop");
        assert_eq!(normalize_dns_name("  My  Mac!! ", "aa"), "my-mac");
        assert_eq!(normalize_dns_name("---x---", "aa"), "x");
        assert_eq!(normalize_dns_name("a..b", "aa"), "a-b");
        // 非 ASCII 全部被替换为 `-` 并去首尾，空则回退 endpoint hex 前 12 位。
        assert_eq!(normalize_dns_name("中文设备", "aa"), "aa");
        assert_eq!(normalize_dns_name("a中b", "aa"), "a-b");
    }

    #[test]
    fn normalize_falls_back_to_endpoint_hex_prefix_and_truncates() {
        assert_eq!(normalize_dns_name("", "0123456789ABCDEF"), "0123456789ab");
        assert_eq!(normalize_dns_name("---", "deadbeefcafe"), "deadbeefcafe");
        assert_eq!(normalize_dns_name("", ""), "node");
        // 超过 63 字符截断。
        let long = "a".repeat(80);
        assert_eq!(normalize_dns_name(&long, "aa").len(), 63);
        // 截断后末尾不能留 `-`。
        let tail_dash = format!("{}{}-xx", "a".repeat(62), "-");
        assert_eq!(normalize_dns_name(&tail_dash, "aa"), "a".repeat(62));
    }

    #[test]
    fn dedup_is_deterministic_and_independent_of_input_order() {
        let entries = vec![
            ("ff".repeat(32), normalize_dns_name("Node-1", &"ff".repeat(32))),
            ("aa".repeat(32), normalize_dns_name("node-1", &"aa".repeat(32))),
            ("11".repeat(32), normalize_dns_name("node-1", &"11".repeat(32))),
            ("22".repeat(32), normalize_dns_name("other", &"22".repeat(32))),
        ];
        let mut reversed = entries.clone();
        reversed.reverse();
        let a: std::collections::HashMap<_, _> = dedup_dns_names(&entries).into_iter().collect();
        let b: std::collections::HashMap<_, _> = dedup_dns_names(&reversed).into_iter().collect();
        assert_eq!(a, b);
        // 按 endpoint_id_hex 字典序：11… 裸名，22… 裸名（不同），aa… -2，ff… -3。
        assert_eq!(a[&"11".repeat(32)], "node-1");
        assert_eq!(a[&"22".repeat(32)], "other");
        assert_eq!(a[&"aa".repeat(32)], "node-1-2");
        assert_eq!(a[&"ff".repeat(32)], "node-1-3");
    }

    #[test]
    fn dedup_keeps_suffix_within_63_chars() {
        let base = "a".repeat(63);
        let entries = vec![
            ("11".repeat(32), base.clone()),
            ("22".repeat(32), base.clone()),
        ];
        let out: std::collections::HashMap<_, _> = dedup_dns_names(&entries).into_iter().collect();
        assert_eq!(out[&"11".repeat(32)].len(), 63);
        let second = &out[&"22".repeat(32)];
        assert_eq!(second.len(), 63);
        assert!(second.ends_with("-2"), "{second}");
    }
}
