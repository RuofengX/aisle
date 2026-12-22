//! Fabric 组网层：三层虚拟网络、确定性寻址、多载体、逐跳转发与状态传播。
//!
//! 边界：
//! - Fabric 使用 Auth 验证凭证、吊销与根公钥，但不改变 Auth 的授权结论。
//! - Flow 决定端到端路径，Fabric 按路径逐跳转发并执行身份绑定与环路检测。
//! - 密码鉴权不会关闭端到端加密、逐跳加密或来源地址校验。

use crate::auth::NodePublicIdentity;
use crate::types::{
    BoxFuture, EndpointAddress, IdentityPublicKey, Name, NetworkDescriptor, NetworkPrefix, NodeId,
    Path, PluginManifest, Signature, TrustSet, VirtualAddress,
};

pub use crate::types::{Credential, Revocation};

/// 载体类别；`Adapter` 表示经字节流/数据包流接入的外部硬件或自定义载体。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CarrierKind {
    Tcp,
    Quic,
    LocalIpc,
    Adapter,
}

/// 包类型：探测包与数据包共用端到端封装，仅以此字段区分。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PacketKind {
    Data,
    Probe,
}

/// 中继与目的端可见的元信息。
///
/// `seen` 是已见节点集合（用 `Vec` 表达，语义为集合，不含重复元素），用于替代跳数上限
/// 做环路检测；它随逐跳转发变化，逐跳链路保护其完整性。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketMetadata {
    pub source: VirtualAddress,
    pub source_identity: IdentityPublicKey,
    pub destination: VirtualAddress,
    pub kind: PacketKind,
    /// 源端分配的包标识，供目的端在去重器中使用。
    pub packet_id: u64,
    pub seen: Vec<NodeId>,
}

/// 线上传输的分组：`encrypted_body` 为端到端加密的正文，中继不可读。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WirePacket {
    pub metadata: PacketMetadata,
    pub encrypted_body: Vec<u8>,
}

/// 目的端完成端到端验签解密与来源绑定校验后的分组。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedPacket {
    pub source: VirtualAddress,
    pub source_identity: IdentityPublicKey,
    pub kind: PacketKind,
    pub packet_id: u64,
    pub body: Vec<u8>,
}

/// 邻居节点快照。邻居链路只用于存活维护与逐跳转发，不是端到端评分单位。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeighborInfo {
    pub node_id: NodeId,
    pub identity_public_key: IdentityPublicKey,
    pub virtual_address: VirtualAddress,
    pub endpoints: Vec<EndpointAddress>,
}

/// 节点以自身身份密钥签名的地址通告；无需密码或硬件钥匙授权。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddressAnnouncement {
    pub node_id: NodeId,
    pub identity_public_key: IdentityPublicKey,
    pub endpoints: Vec<EndpointAddress>,
    /// 单调递增序号，接收方拒绝回退。
    pub sequence: u64,
    pub signature: Signature,
}

/// 经流言传播的已签名状态单元。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GossipItem {
    Credential(Credential),
    AddressAnnouncement(AddressAnnouncement),
    Revocation(Revocation),
    PluginManifest(PluginManifest),
}

/// 逐跳握手状态机的推进结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeProgress {
    Pending,
    Complete,
}

/// Fabric 层错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FabricError {
    Tun(String),
    Carrier(String),
    StreamClosed,
    Crypto(String),
    Codec(String),
    IncompleteFrame,
    HandshakeFailed,
    LoopDetected,
    AddressMismatch,
    SourceIdentityMismatch,
    InvalidCredential,
    RevokedMember,
    UntrustedNetwork,
    InvalidAnnouncement,
    StaleAnnouncement,
    InvalidGossipSignature,
    DeterministicOwnershipConflict,
    UnknownDestination,
    NoNextHop,
}

/// TUN 虚拟网卡：挂载虚拟 IPv6 地址，与内核交换三层 IP 包。
pub trait TunDevice: Send + Sync {
    fn interface_name(&self) -> &str;

    fn configure(&self, address: VirtualAddress, prefix: NetworkPrefix) -> Result<(), FabricError>;

    fn set_enabled(&self, enabled: bool) -> Result<(), FabricError>;

    fn read_ip_packet<'a>(&'a self, buf: &'a mut [u8])
        -> BoxFuture<'a, Result<usize, FabricError>>;

    fn write_ip_packet<'a>(&'a self, packet: &'a [u8]) -> BoxFuture<'a, Result<(), FabricError>>;
}

/// 原始字节流抽象：TCP 或串口等流式硬件适配载体可实现它。
pub trait ByteStream: Send + Sync {
    fn read<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize, FabricError>>;

    fn write_all<'a>(&'a self, data: &'a [u8]) -> BoxFuture<'a, Result<(), FabricError>>;
}

/// 数据包流抽象：面向报文的硬件或链路适配（如按帧收发的 I2C 适配）。
pub trait PacketStream: Send + Sync {
    fn send_packet<'a>(&'a self, packet: &'a [u8]) -> BoxFuture<'a, Result<(), FabricError>>;

    fn recv_packet<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize, FabricError>>;
}

/// 已建立逐跳加密的单跳邻居链路，只承载协议帧，对上层隐藏链路加密细节。
pub trait Link: Send + Sync {
    fn peer(&self) -> &NeighborInfo;

    fn send_frame<'a>(&'a self, frame: &'a [u8]) -> BoxFuture<'a, Result<(), FabricError>>;

    fn recv_frame<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize, FabricError>>;

    fn close<'a>(&'a self) -> BoxFuture<'a, Result<(), FabricError>>;
}

/// 载体入站监听：接受新链路并完成逐跳握手后产出 `Link`。
pub trait Listener: Send + Sync {
    fn local_endpoint(&self) -> &EndpointAddress;

    fn accept<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn Link>, FabricError>>;
}

/// 载体出站拨号：不做 NAT 打洞；拨不通时可由上层改选经中继路径。
pub trait Dialer: Send + Sync {
    fn carrier(&self) -> CarrierKind;

    fn dial<'a>(
        &'a self,
        endpoint: &'a EndpointAddress,
    ) -> BoxFuture<'a, Result<Box<dyn Link>, FabricError>>;
}

/// sans-IO 线协议编解码：只处理字节切片，不执行任何 IO。
///
/// `decode` 返回 `Ok(None)` 表示输入字节不足一个完整帧；返回的 `usize` 为已消费字节数。
pub trait WireCodec: Send + Sync {
    fn encode(&self, packet: &WirePacket, out: &mut Vec<u8>) -> Result<(), FabricError>;

    fn decode(&self, input: &[u8]) -> Result<Option<(WirePacket, usize)>, FabricError>;
}

/// 纯后量子（ML-KEM 等，不做经典混合与经典降级）逐跳握手 sans-IO 状态机。
///
/// `incoming` 为收到的握手字节（首次发起可传 `None`），产生的出站握手字节追加到
/// `out`；会话密钥保留在实现内部，不通过返回值暴露。
pub trait HopHandshake: Send {
    fn step(
        &mut self,
        incoming: Option<&[u8]>,
        out: &mut Vec<u8>,
    ) -> Result<HandshakeProgress, FabricError>;
}

/// 端到端加密与认证：源与目的协商会话，中继只见 `PacketMetadata`。
///
/// `seal` 实现必须认证来源身份、来源/目的虚拟地址、`kind` 和 `packet_id` 等稳定字段
///（`seen` 由逐跳保护）；探测包和数据包使用同一套封装与验证规则。
pub trait EndToEndCipher: Send + Sync {
    fn seal(&self, metadata: &PacketMetadata, body: &[u8]) -> Result<Vec<u8>, FabricError>;

    fn open(
        &self,
        metadata: &PacketMetadata,
        encrypted_body: &[u8],
    ) -> Result<DecryptedPacket, FabricError>;
}

/// 确定性寻址与名字归属规则。
pub trait Addressing: Send + Sync {
    fn derive_virtual_address(
        &self,
        prefix: NetworkPrefix,
        identity: &IdentityPublicKey,
    ) -> VirtualAddress;

    /// 在同名候选凭证中选择归属者：按公钥字典序小者胜，与到达先后和分区无关。
    fn select_name_owner(
        &self,
        name: &Name,
        candidates: &[Credential],
    ) -> Result<IdentityPublicKey, FabricError>;

    /// 离线核对虚拟地址是否由该身份公钥与前缀导出。
    fn verify_address_binding(
        &self,
        address: VirtualAddress,
        prefix: NetworkPrefix,
        identity: &IdentityPublicKey,
    ) -> Result<(), FabricError>;
}

/// 邻居表：供存活维护、逐跳转发及 Flow 候选路径枚举读取。
pub trait NeighborTable: Send + Sync {
    fn neighbors(&self) -> Vec<NeighborInfo>;

    fn neighbor(&self, node_id: &NodeId) -> Option<NeighborInfo>;
}

/// 地址通告生成器：以节点身份私钥签名并附带单调序号，不经根操作授权。
pub trait AddressAnnouncer: Send + Sync {
    fn create_announcement(
        &self,
        endpoints: Vec<EndpointAddress>,
        sequence: u64,
    ) -> Result<AddressAnnouncement, FabricError>;
}

/// 邻居间流言传播抽象：只负责交换状态，不信任传播者。
pub trait Gossip: Send + Sync {
    fn publish<'a>(&'a self, item: GossipItem) -> BoxFuture<'a, Result<(), FabricError>>;

    fn next_batch<'a>(
        &'a self,
        max_items: usize,
    ) -> BoxFuture<'a, Result<Vec<GossipItem>, FabricError>>;

    /// 与指定邻居做状态补收/反熵，用于离线节点恢复后最终收敛。
    fn sync_with<'a>(&'a self, neighbor: &'a NodeId) -> BoxFuture<'a, Result<(), FabricError>>;
}

/// 状态传播接收侧验证器：逐条验签、核对序号与确定性归属。
pub trait GossipVerifier: Send + Sync {
    fn verify_item(&self, item: &GossipItem, trust: &TrustSet) -> Result<(), FabricError>;
}

/// 局域网发现：UDP 组播或广播发现邻居，结果作为地址通告的一种来源。
pub trait LanDiscovery: Send + Sync {
    fn discover<'a>(&'a self) -> BoxFuture<'a, Result<Vec<AddressAnnouncement>, FabricError>>;
}

/// Fabric 层核心抽象：虚拟网络接入、加密收发与逐跳中继转发。
pub trait Fabric: Send + Sync {
    fn local_identity(&self) -> &NodePublicIdentity;

    fn local_virtual_address(&self) -> VirtualAddress;

    fn trust_set(&self) -> &TrustSet;

    /// 使用已由 Auth 签发的凭证接入虚拟网络；不重新询问组网密码或硬件钥匙。
    fn join<'a>(
        &'a self,
        descriptor: &'a NetworkDescriptor,
        credential: &'a Credential,
    ) -> BoxFuture<'a, Result<(), FabricError>>;

    /// 按 Flow 给定的端到端路径发送数据或探测正文，内部执行端到端与逐跳加密。
    fn send_packet<'a>(
        &'a self,
        destination: VirtualAddress,
        kind: PacketKind,
        packet_id: u64,
        body: &'a [u8],
        path: &'a Path,
    ) -> BoxFuture<'a, Result<(), FabricError>>;

    /// 接收发往本机且已通过端到端身份与来源地址绑定校验的分组。
    fn receive_packet<'a>(&'a self) -> BoxFuture<'a, Result<DecryptedPacket, FabricError>>;

    /// 作为平等中继执行逐跳转发；发现已见节点或校验失败时丢弃并返回 `Ok(false)`。
    fn relay_packet<'a>(&'a self, packet: WirePacket) -> BoxFuture<'a, Result<bool, FabricError>>;
}
