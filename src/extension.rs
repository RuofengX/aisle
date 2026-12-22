//! Extension 扩展层：Python 插件的发布、邻里分发、本地配置、生命周期与 SDK。
//!
//! 边界：
//! - 每个节点独立决定安装与启用哪些插件，无中心应用商店或调度器。
//! - 发布与安装复用 Auth 的根操作授权（密码或 YubiKey 平行方式）；验证只依赖根公钥。
//! - 本地配置只存在本机，不进入清单、本体或流言；无配置不加载，删除配置即停用。
//! - 插件经 PyO3 与核心同进程、同权限运行，v1 不做沙箱或能力隔离；核心网络与加密
//!   约束不能被插件关闭。

use std::sync::Arc;
use std::time::SystemTime;

use crate::auth::AuthorizationProof;
use crate::types::{BoxFuture, Name, NodeId, TrustSet, VirtualAddress};

pub use crate::types::{ContentHash, PluginId, PluginManifest, PluginManifestBody, PluginVersion};

/// pip 软件包镜像地址（本地配置，不写入公开清单）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageMirror {
    pub url: String,
}

/// 只保存在本机的插件配置（TOML 文本）。
///
/// 本机秘密可存在此配置中，但严禁写入 `PluginManifestBody` 或随本体分发。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalPluginConfig {
    pub plugin_id: PluginId,
    pub toml: String,
}

/// 插件本地生命周期状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PluginLifecycleState {
    Installed,
    Enabled,
    Disabled,
    Failed,
}

/// 本机插件列表项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginInfo {
    pub manifest: PluginManifest,
    pub state: PluginLifecycleState,
    pub has_local_config: bool,
    pub last_error: Option<String>,
}

/// 运行中插件的健康状态，用于向本机报告普通 Python 异常或阻塞。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginHealth {
    Healthy,
    Blocked { since: SystemTime },
    Failed { message: String },
}

/// 虚拟网络套接字目标：按虚拟地址或按可读名字加端口。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocketTarget {
    Address { address: VirtualAddress, port: u16 },
    Name { name: Name, port: u16 },
}

/// 虚拟网络套接字地址。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketAddress {
    pub address: VirtualAddress,
    pub port: u16,
}

/// 出站策略钩子输入。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboundContext {
    pub source: VirtualAddress,
    pub destination: VirtualAddress,
    pub protocol: TransportProtocol,
    pub destination_port: u16,
}

/// 传输协议标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportProtocol {
    Tcp,
    Udp,
    Other(u8),
}

/// 出站策略钩子的决定。
///
/// 只能影响本地流量放行或建议走向，不能关闭身份验证、来源绑定、端到端加密或吊销检查。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundDecision {
    Allow,
    PreferPath(crate::types::Path),
    Deny,
}

/// 包拦截方向。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PacketDirection {
    Inbound,
    Outbound,
}

/// 交给包级拦截钩子的本地明文视图（仅在核心身份校验后或加密前调用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketHookInput {
    pub direction: PacketDirection,
    pub source: VirtualAddress,
    pub destination: VirtualAddress,
    pub body: Vec<u8>,
}

/// 包级拦截处理结果。`ReplaceBody` 只替换正文内容，不能伪造来源虚拟地址或绕过签名。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacketHookAction {
    Pass,
    Drop,
    ReplaceBody(Vec<u8>),
}

/// 网络事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkEvent {
    MemberAvailable {
        node_id: NodeId,
        name: Name,
        address: VirtualAddress,
    },
    MemberUnavailable {
        node_id: NodeId,
        address: VirtualAddress,
    },
    LocalAddressChanged {
        address: VirtualAddress,
    },
}

/// 钩子注册句柄，用于显式注销。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HookId(pub u64);

/// Extension 层错误（错误消息不得包含配置中的密码或令牌）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtensionError {
    AuthorizationFailed(String),
    InvalidManifestSignature,
    UntrustedRootKey,
    ContentHashMismatch,
    PackageUnavailable(ContentHash),
    PluginNotInstalled(PluginId),
    PluginAlreadyInstalled(PluginId),
    PluginNotConfigured(PluginId),
    MissingLocalConfig(PluginId),
    InvalidLocalConfig(String),
    DependencyInstallFailed(String),
    PythonException(String),
    PluginBlocked,
    Runtime(String),
    Socket(String),
    HookNotFound(HookId),
}

/// 运行中的插件实例句柄。
pub trait RunningPlugin: Send + Sync {
    fn plugin_id(&self) -> &PluginId;

    fn stop<'a>(&'a self) -> BoxFuture<'a, Result<(), ExtensionError>>;

    fn health(&self) -> PluginHealth;
}

/// Python 插件运行时/加载器抽象（PyO3 嵌入模型）。
///
/// 实现要求：
/// - 每个插件使用独立 venv，按清单 pip 依赖安装（可配本地镜像）；
/// - 插件与核心同进程同权限，恶意插件和原生崩溃不在隔离承诺内；
/// - 普通 Python 异常与阻塞调用不得占用 Fabric 数据面执行线程或阻止其他插件加载，
///   应转化为可查询的错误或 `PluginHealth` 状态。
pub trait PluginRuntime: Send + Sync {
    fn prepare_dependencies<'a>(
        &'a self,
        manifest: &'a PluginManifest,
        mirror: Option<&'a PackageMirror>,
    ) -> BoxFuture<'a, Result<(), ExtensionError>>;

    /// 在本地配置存在的前提下加载并启动插件，返回实例句柄。
    fn start<'a>(
        &'a self,
        manifest: PluginManifest,
        config: LocalPluginConfig,
        sdk: Arc<dyn ExtensionSdk>,
    ) -> BoxFuture<'a, Result<Box<dyn RunningPlugin>, ExtensionError>>;
}

/// 本地插件本体内容寻址存储；任一节点都可持有本体并供邻居拉取。
pub trait PackageStore: Send + Sync {
    /// 保存本体并返回计算出的内容哈希。
    fn put(&self, package: Vec<u8>) -> Result<ContentHash, ExtensionError>;

    fn get(&self, hash: &ContentHash) -> Result<Option<Vec<u8>>, ExtensionError>;

    fn contains(&self, hash: &ContentHash) -> Result<bool, ExtensionError>;
}

/// 插件清单离线验证器：只依赖信任锚根公钥，不信任传播者或发布者是否在线。
pub trait PluginManifestVerifier: Send + Sync {
    fn verify_manifest(
        &self,
        trust: &TrustSet,
        manifest: &PluginManifest,
    ) -> Result<(), ExtensionError>;

    fn verify_package_hash(
        &self,
        manifest: &PluginManifest,
        package: &[u8],
    ) -> Result<(), ExtensionError>;
}

/// 插件本体邻里拉取与分发抽象。
pub trait PackageDistributor: Send + Sync {
    /// 从持有本体的邻居拉取插件本体，返回前必须同时验证清单签名与本体内容哈希。
    ///
    /// `holders` 为空时由实现通过邻居/本地发现寻找持有者；本方法不访问中心商店。
    fn fetch<'a>(
        &'a self,
        trust: &'a TrustSet,
        manifest: &'a PluginManifest,
        holders: &'a [NodeId],
    ) -> BoxFuture<'a, Result<Vec<u8>, ExtensionError>>;

    /// 向邻居提供本机已持有的插件本体。
    fn serve(&self, hash: &ContentHash) -> Result<Vec<u8>, ExtensionError>;
}

/// SDK 虚拟网络套接字（基于 Fabric 虚拟网络，不改变核心安全约束）。
pub trait VirtualSocket: Send + Sync {
    fn local_address(&self) -> Option<SocketAddress>;

    fn peer_address(&self) -> Option<SocketAddress>;

    fn send<'a>(&'a self, data: &'a [u8]) -> BoxFuture<'a, Result<usize, ExtensionError>>;

    fn recv<'a>(&'a self, buf: &'a mut [u8]) -> BoxFuture<'a, Result<usize, ExtensionError>>;

    fn close(&self) -> Result<(), ExtensionError>;
}

/// SDK 虚拟网络监听套接字。
pub trait VirtualListener: Send + Sync {
    fn local_address(&self) -> SocketAddress;

    fn accept<'a>(&'a self) -> BoxFuture<'a, Result<Box<dyn VirtualSocket>, ExtensionError>>;
}

/// SDK 出站策略钩子。
pub trait OutboundPolicyHook: Send + Sync {
    fn decide(&self, context: &OutboundContext) -> Result<OutboundDecision, ExtensionError>;
}

/// SDK 包级拦截钩子。
pub trait PacketInterceptor: Send + Sync {
    fn intercept(&self, packet: PacketHookInput) -> Result<PacketHookAction, ExtensionError>;
}

/// SDK 网络事件订阅流。
pub trait EventSubscription: Send + Sync {
    /// 返回 `Ok(None)` 表示订阅已关闭。
    fn next_event<'a>(&'a self) -> BoxFuture<'a, Result<Option<NetworkEvent>, ExtensionError>>;
}

/// Extension SDK 句柄：向插件暴露虚拟网络套接字、名字解析与网络事件。
///
/// 通过该句柄建立的流量仍强制经过 Fabric 的身份校验、来源绑定与端到端加密。
pub trait ExtensionSdk: Send + Sync {
    fn local_address(&self) -> VirtualAddress;

    fn resolve_name(&self, name: &Name) -> Result<VirtualAddress, ExtensionError>;

    fn connect<'a>(
        &'a self,
        target: SocketTarget,
    ) -> BoxFuture<'a, Result<Box<dyn VirtualSocket>, ExtensionError>>;

    fn listen<'a>(
        &'a self,
        port: u16,
    ) -> BoxFuture<'a, Result<Box<dyn VirtualListener>, ExtensionError>>;

    fn subscribe_events(&self) -> Result<Box<dyn EventSubscription>, ExtensionError>;
}

/// 本机钩子注册表：仅管理本地钩子，不提供关闭核心安全机制的开关。
pub trait HookRegistry: Send + Sync {
    fn add_outbound_hook(
        &self,
        hook: Box<dyn OutboundPolicyHook>,
    ) -> Result<HookId, ExtensionError>;

    fn remove_outbound_hook(&self, id: HookId) -> Result<(), ExtensionError>;

    fn add_packet_hook(&self, hook: Box<dyn PacketInterceptor>) -> Result<HookId, ExtensionError>;

    fn remove_packet_hook(&self, id: HookId) -> Result<(), ExtensionError>;
}

/// Extension 层核心抽象：插件的列出、发布、安装与本地配置/生命周期管理。
///
/// 所有方法都只操作本机状态；安装或配置不会要求全网运行相同插件。
pub trait ExtensionHost: Send + Sync {
    fn list(&self) -> Result<Vec<PluginInfo>, ExtensionError>;

    /// 使用任一已启用的 Auth 方式授权 `PublishPlugin` 根操作并生成根钥签名清单。
    ///
    /// 实现须核对 `body.content_hash` 与 `package` 实际哈希一致，将本体存入本地存储
    /// 供邻里拉取，并经 Fabric 流言传播签名清单。
    fn publish<'a>(
        &'a self,
        package: Vec<u8>,
        body: PluginManifestBody,
        proof: AuthorizationProof,
    ) -> BoxFuture<'a, Result<PluginManifest, ExtensionError>>;

    /// 授权安装指定清单对应的插件。
    ///
    /// 实现须通过 Auth 验证 `InstallPlugin` 授权，离线验证清单签名与本体内容哈希，
    /// 并在依赖准备成功后才记录安装。任一步失败都不得启用插件并保留诊断错误。
    fn install<'a>(
        &'a self,
        manifest: PluginManifest,
        proof: AuthorizationProof,
        mirror: Option<PackageMirror>,
    ) -> BoxFuture<'a, Result<(), ExtensionError>>;

    /// 写入本机配置（仅本机保存）；配置存在是加载与启动的前提。
    fn configure<'a>(
        &'a self,
        config: LocalPluginConfig,
    ) -> BoxFuture<'a, Result<(), ExtensionError>>;

    /// 删除本机配置并停止运行实例（无配置即不加载）。
    fn clear_config<'a>(
        &'a self,
        plugin: &'a PluginId,
    ) -> BoxFuture<'a, Result<(), ExtensionError>>;

    /// 启用已安装且有本地配置的插件；不会绕过签名、哈希或依赖检查。
    fn enable<'a>(&'a self, plugin: &'a PluginId) -> BoxFuture<'a, Result<(), ExtensionError>>;

    /// 停止运行实例，但保留本地安装记录与配置。
    fn disable<'a>(&'a self, plugin: &'a PluginId) -> BoxFuture<'a, Result<(), ExtensionError>>;

    /// 停止并移除本机安装及本机配置；不影响其他节点或已传播的清单。
    fn remove<'a>(&'a self, plugin: &'a PluginId) -> BoxFuture<'a, Result<(), ExtensionError>>;
}
