//! net 模块：通用 L3 虚拟网络客户端（`aisle.net.v1.NetService`）。
//!
//! `aisle-vpn` 等需要收发虚拟 IPv6 包的 app 通过本客户端与本机 `aisled` 通信：
//! - [`NetClient::net_info`] 查询本节点虚拟 IPv6、网络前缀与当前有效成员目录；
//! - [`NetClient::tunnel`] 打开双向流：向上游推本机发出的 IPv6 包，并接收送达
//!   本机的 IPv6 包。
//!
//! 权限：`net:l3` 与 `shell`/`governance` 同级，需本机主人经 `aisled` 审批流
//! 显式批准；未批准时实例令牌不含 `net:l3` right，服务端一律返回
//! `PermissionDenied`。令牌通过 [`AuthInterceptor`] 从 `AppContext` 的共享
//! 令牌缓存自动注入 `authorization` metadata，续签后自动使用新值。

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::transport::Channel;

use crate::app::AppContext;
use crate::error::{Result, SdkError};
use crate::proto::aisle::net::v1::net_service_client::NetServiceClient;
use crate::proto::aisle::net::v1::{
    NetInfoRequest, NetPacket, NetPeer, NetStreamClose, NetStreamData, NetStreamFrame,
    NetStreamOpen, net_service_client,
};
use crate::proto::aisle::net::v1::net_stream_frame::Frame as StreamFrame;
use crate::svc::{AuthInterceptor, AuthedService};

/// 单包上限（含 40 字节 IPv6 固定头），与核心侧一致。
pub const MAX_PACKET_BYTES: usize = 2048;
/// 能力资源名：`net:l3`（操作 `send` / `receive`）。
pub const NET_L3_RESOURCE: &str = "net:l3";

/// 当前有效成员的虚拟地址映射。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetPeerInfo {
    /// 成员 `EndpointId`（64 字符小写 hex）。
    pub endpoint_id_hex: String,
    /// 该成员的虚拟 IPv6 文本形式。
    pub virtual_ipv6: String,
    /// Magic DNS 设备名（核心已按 DNS 安全规则规范化并去重，可直接用作 DNS label）。
    pub display_name: String,
}

/// 本节点 L3 网络信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetInfo {
    /// 本节点 `EndpointId`（64 字符小写 hex）。
    pub endpoint_id_hex: String,
    /// 本节点虚拟 IPv6 文本形式（如 `fd00:...`）。
    pub virtual_ipv6: String,
    /// 网络前缀高 64 位的 16 字符小写 hex。
    pub prefix_hex: String,
    /// 当前有效成员（不泄露非成员）。
    pub peers: Vec<NetPeerInfo>,
    /// 本机主人是否已为本实例批准 `tun` 沙箱 profile。
    pub tun_mode_approved: bool,
}

/// L3 隧道双向流。
///
/// `send_packet` 把本机发出的 IPv6 包交给 `aisled` 逐跳转发；`recv_packet`
/// 取回送达本机的 IPv6 包（`Ok(None)` 表示流已关闭）。内部请求侧是有界队列
/// （[`TUNNEL_SEND_QUEUE`] 包），队列满时 `send_packet` 等待而不是丢包。
pub struct NetTunnel {
    tx: mpsc::Sender<Vec<u8>>,
    rx: tonic::Streaming<NetPacket>,
}

/// 隧道发送半部（[`NetTunnel::into_split`] 产出），可独立跨任务移动。
pub struct NetTunnelSender {
    tx: mpsc::Sender<Vec<u8>>,
}

/// 隧道接收半部（[`NetTunnel::into_split`] 产出），可独立跨任务移动。
pub struct NetTunnelReceiver {
    rx: tonic::Streaming<NetPacket>,
}

/// 隧道请求侧有界队列容量。
pub const TUNNEL_SEND_QUEUE: usize = 64;

impl NetTunnel {
    /// 发送一个完整的 IPv6 包（≤ [`MAX_PACKET_BYTES`]）。
    pub async fn send_packet(&mut self, packet: Vec<u8>) -> Result<()> {
        check_packet_len(&packet)?;
        self.tx
            .send(packet)
            .await
            .map_err(|_| SdkError::Transport("net tunnel request stream closed".into()))
    }

    /// 接收下一个送达本机的 IPv6 包；`Ok(None)` 表示服务端关闭了流。
    pub async fn recv_packet(&mut self) -> Result<Option<Vec<u8>>> {
        self.rx
            .message()
            .await
            .map_err(map_net_status)
            .map(|opt| opt.map(|pkt| pkt.packet))
    }

    /// 拆成发送/接收两半，便于发送侧与 TUN 读循环、接收侧与 TUN 写循环分别
    /// 跑在独立任务里。
    pub fn into_split(self) -> (NetTunnelSender, NetTunnelReceiver) {
        (
            NetTunnelSender { tx: self.tx },
            NetTunnelReceiver { rx: self.rx },
        )
    }
}

impl std::fmt::Debug for NetTunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetTunnel").finish_non_exhaustive()
    }
}

impl NetTunnelSender {
    /// 发送一个完整的 IPv6 包（≤ [`MAX_PACKET_BYTES`]）。
    pub async fn send_packet(&mut self, packet: Vec<u8>) -> Result<()> {
        check_packet_len(&packet)?;
        self.tx
            .send(packet)
            .await
            .map_err(|_| SdkError::Transport("net tunnel request stream closed".into()))
    }
}

impl NetTunnelReceiver {
    /// 接收下一个送达本机的 IPv6 包；`Ok(None)` 表示服务端关闭了流。
    pub async fn recv_packet(&mut self) -> Result<Option<Vec<u8>>> {
        self.rx
            .message()
            .await
            .map_err(map_net_status)
            .map(|opt| opt.map(|pkt| pkt.packet))
    }
}

fn check_packet_len(packet: &[u8]) -> Result<()> {
    if packet.is_empty() {
        return Err(SdkError::InvalidArgument("packet must not be empty".into()));
    }
    if packet.len() > MAX_PACKET_BYTES {
        return Err(SdkError::InvalidArgument(format!(
            "packet is {} bytes, exceeds the {MAX_PACKET_BYTES}-byte L3 limit",
            packet.len()
        )));
    }
    Ok(())
}

fn map_net_status(status: tonic::Status) -> SdkError {
    match status.code() {
        tonic::Code::PermissionDenied => SdkError::PermissionDenied(status.message().to_string()),
        tonic::Code::Unauthenticated => SdkError::Unauthenticated(status.message().to_string()),
        _ => SdkError::Transport(format!("net service rpc failed: {status}")),
    }
}

/// 通用 L3 网络客户端（`aisle.net.v1.NetService`）。
///
/// 身份由 `service.sock` 所在实例目录决定（客户端无法自报）；每次调用自动附带
/// 来自 [`AppContext`] 令牌缓存的 `authorization` metadata。
#[derive(Clone)]
pub struct NetClient {
    inner: NetServiceClient<AuthedService>,
    default_timeout: Duration,
}

impl std::fmt::Debug for NetClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetClient")
            .field("default_timeout", &self.default_timeout)
            .finish_non_exhaustive()
    }
}

impl NetClient {
    /// 通过 `AppContext` 的实例数据面通道建立 L3 网络客户端。
    pub async fn connect(ctx: &AppContext) -> Result<Self> {
        let channel = ctx.single_endpoint_channel(ctx.service_address());
        Ok(Self::from_channel(channel, AuthInterceptor::for_context(ctx)))
    }

    /// 用显式通道 + 拦截器构造（测试或直连 `service.sock`）。
    pub fn from_channel(channel: Channel, interceptor: AuthInterceptor) -> Self {
        Self {
            inner: NetServiceClient::with_interceptor(channel, interceptor),
            default_timeout: Duration::from_secs(10),
        }
    }

    /// 查询本节点虚拟 IPv6、网络前缀、有效成员目录与 `tun` 批准状态。
    ///
    /// 需要实例令牌含 `net:l3 read`（或 `send`/`receive`）；未批准时服务端返回
    /// `PermissionDenied`。
    pub async fn net_info(&mut self) -> Result<NetInfo> {
        let resp = tokio::time::timeout(
            self.default_timeout,
            self.inner.net_info(NetInfoRequest {}),
        )
        .await
        .map_err(|_| SdkError::Transport("NetInfo timed out".into()))?
        .map_err(map_net_status)?
        .into_inner();
        Ok(NetInfo {
            endpoint_id_hex: resp.endpoint_id_hex,
            virtual_ipv6: resp.virtual_ipv6,
            prefix_hex: resp.prefix_hex,
            peers: resp
                .peers
                .into_iter()
                .map(|NetPeer {
                     endpoint_id_hex,
                     virtual_ipv6,
                     display_name,
                 }| NetPeerInfo {
                    endpoint_id_hex,
                    virtual_ipv6,
                    display_name,
                })
                .collect(),
            tun_mode_approved: resp.tun_mode_approved,
        })
    }

    /// 打开双向流隧道：向核心推本机发出的 IPv6 包，并接收送达本机的 IPv6 包。
    ///
    /// 需要实例令牌同时含 `net:l3 send` 与 `net:l3 receive`；未批准时立即返回
    /// `PermissionDenied`。
    pub async fn tunnel(&mut self) -> Result<NetTunnel> {
        let (tx, rx) = mpsc::channel::<NetPacket>(TUNNEL_SEND_QUEUE);
        let (req_tx, req_rx) = mpsc::channel::<Vec<u8>>(TUNNEL_SEND_QUEUE);
        // 把 Vec<u8> 队列桥接成 tonic 请求流：调用方只需 `send_packet(Vec<u8>)`。
        tokio::spawn(async move {
            let mut req_rx = req_rx;
            while let Some(packet) = req_rx.recv().await {
                if tx.send(NetPacket { packet }).await.is_err() {
                    break;
                }
            }
        });
        let resp = self
            .inner
            .tunnel(ReceiverStream::new(rx))
            .await
            .map_err(map_net_status)?;
        Ok(NetTunnel {
            tx: req_tx,
            rx: resp.into_inner(),
        })
    }

    /// 打开一条跨节点 TCP 字节流：到成员 `target_virtual_ipv6` 的 `port` 端口。
    ///
    /// 核心按虚拟 IPv6 反查成员（非成员/不在前缀内 → `NotFound`），经逐跳隧道（可多跳，
    /// 复用 Babel 选路）送到目标节点；目标节点只向**回环** `127.0.0.1:<port>` 拨号，
    /// 并在自己的 `vpn_allowed_tcp_ports` 白名单内校验（默认空 = 全拒）。
    ///
    /// 需要实例令牌同时含 `net:l3 send` 与 `net:l3 receive`（本机主人显式审批）。
    /// 本调用等待首帧（`NetStreamOpen`）与目标端握手完成：目标端拒绝端口时返回
    /// `SdkError::PermissionDenied`，拨号失败时返回 `SdkError::Transport`。
    pub async fn open_stream(&mut self, target_virtual_ipv6: &str, port: u16) -> Result<NetStream> {
        let target = target_virtual_ipv6.trim();
        if target.is_empty() {
            return Err(SdkError::InvalidArgument(
                "target_virtual_ipv6 must not be empty".into(),
            ));
        }
        if port == 0 {
            return Err(SdkError::InvalidArgument("port must be 1..=65535".into()));
        }
        // 请求流：首帧必须是 NetStreamOpen，后续由调用方的 `send`/`shutdown_write` 填入。
        // 用一个有界 channel（与 Tunnel 相同容量）做调用方 → tonic 的桥接：
        // 先排入 `Open` 帧，再交给 `NetService.OpenStream` 发起调用。
        let (frame_tx, frame_rx) = mpsc::channel::<NetStreamFrame>(TUNNEL_SEND_QUEUE);
        frame_tx
            .send(NetStreamFrame {
                frame: Some(StreamFrame::Open(NetStreamOpen {
                    target_virtual_ipv6: target.to_string(),
                    port: u32::from(port),
                })),
            })
            .await
            .map_err(|_| SdkError::Transport("open_stream request stream closed".into()))?;
        let (req_tx, mut req_rx) = mpsc::channel::<NetStreamFrame>(TUNNEL_SEND_QUEUE);
        // 桥接：先把已排好的首帧搬进 `req_rx` 的输入端（同一下游 `frame_rx`）。
        tokio::spawn(async move {
            while let Some(frame) = req_rx.recv().await {
                if frame_tx.send(frame).await.is_err() {
                    break;
                }
            }
        });
        // 等首帧真的送到服务端后再发起调用：`frame_rx` 是 `ReceiverStream`，
        // tonic 会把已排队的首帧作为请求流的第一条消息发出，服务端才能读到。
        let resp = self
            .inner
            .open_stream(ReceiverStream::new(frame_rx))
            .await
            .map_err(map_net_status)?;
        Ok(NetStream {
            tx: req_tx,
            rx: resp.into_inner(),
        })
    }
}

/// 一条跨节点 TCP 字节流（[`NetClient::open_stream`] 产出）。
///
/// 接口同一条 `AsyncRead + AsyncWrite` 流：`send` 写、`recv` 读、`shutdown_write` 半关闭。
/// 内部通过两帧队列与核心的 `NetService.OpenStream` gRPC 双向流对接。
pub struct NetStream {
    tx: mpsc::Sender<NetStreamFrame>,
    rx: tonic::Streaming<NetStreamFrame>,
}

impl NetStream {
    /// 发送一段字节（空切片直接忽略）。
    pub async fn send(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.tx
            .send(NetStreamFrame {
                frame: Some(StreamFrame::Data(NetStreamData {
                    payload: data.to_vec(),
                })),
            })
            .await
            .map_err(|_| SdkError::Transport("net stream send side closed".into()))
    }

    /// 接收一段字节；`Ok(None)` 表示对端已关闭（读到 EOF）。
    pub async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            match self
                .rx
                .message()
                .await
                .map_err(map_net_status)?
            {
                None => return Ok(None),
                Some(frame) => match frame.frame {
                    Some(StreamFrame::Data(d)) => {
                        if d.payload.is_empty() {
                            continue;
                        }
                        return Ok(Some(d.payload));
                    }
                    Some(StreamFrame::Close(_)) => return Ok(None),
                    // 重复的 Open 帧忽略。
                    Some(StreamFrame::Open(_)) | None => continue,
                },
            }
        }
    }

    /// 半关闭写方向（对端会读到 EOF）；读方向仍可继续。
    pub async fn shutdown_write(&mut self) -> Result<()> {
        self.tx
            .send(NetStreamFrame {
                frame: Some(StreamFrame::Close(NetStreamClose {
                    reason: "client_eof".into(),
                })),
            })
            .await
            .map_err(|_| SdkError::Transport("net stream send side closed".into()))
    }

    /// 拆成发送与接收两半，便于独立跨任务。
    pub fn into_split(self) -> (NetStreamSender, NetStreamReceiver) {
        (
            NetStreamSender { tx: self.tx },
            NetStreamReceiver { rx: self.rx },
        )
    }
}

impl std::fmt::Debug for NetStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetStream").finish_non_exhaustive()
    }
}

/// 发送半部（[`NetStream::into_split`] 产出）。
pub struct NetStreamSender {
    tx: mpsc::Sender<NetStreamFrame>,
}

impl NetStreamSender {
    pub async fn send(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.tx
            .send(NetStreamFrame {
                frame: Some(StreamFrame::Data(NetStreamData {
                    payload: data.to_vec(),
                })),
            })
            .await
            .map_err(|_| SdkError::Transport("net stream send side closed".into()))
    }

    pub async fn shutdown_write(&mut self) -> Result<()> {
        self.tx
            .send(NetStreamFrame {
                frame: Some(StreamFrame::Close(NetStreamClose {
                    reason: "client_eof".into(),
                })),
            })
            .await
            .map_err(|_| SdkError::Transport("net stream send side closed".into()))
    }
}

impl std::fmt::Debug for NetStreamSender {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetStreamSender").finish_non_exhaustive()
    }
}

/// 接收半部（[`NetStream::into_split`] 产出）。
pub struct NetStreamReceiver {
    rx: tonic::Streaming<NetStreamFrame>,
}

impl NetStreamReceiver {
    pub async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            match self
                .rx
                .message()
                .await
                .map_err(map_net_status)?
            {
                None => return Ok(None),
                Some(frame) => match frame.frame {
                    Some(StreamFrame::Data(d)) => {
                        if d.payload.is_empty() {
                            continue;
                        }
                        return Ok(Some(d.payload));
                    }
                    Some(StreamFrame::Close(_)) => return Ok(None),
                    Some(StreamFrame::Open(_)) | None => continue,
                },
            }
        }
    }
}

impl std::fmt::Debug for NetStreamReceiver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetStreamReceiver").finish_non_exhaustive()
    }
}

/// 供测试与工具复用：生成一个单调递增的请求幂等标记（不参与线格式）。
pub fn next_tunnel_sequence() -> u64 {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    SEQ.fetch_add(1, Ordering::Relaxed)
}

/// 编译期确认生成的 gRPC 客户端类型在当前 tonic 版本可用。
pub fn client_ctor() -> fn(Channel) -> net_service_client::NetServiceClient<Channel> {
    net_service_client::NetServiceClient::<Channel>::new
}
