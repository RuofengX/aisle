//! 跨层共享的基础标识、密码学字节包装与公开描述类型。
//!
//! 秘密类型故意不派生 `Debug`，避免被直接写入日志。具体清零、序列化与密码学
//! 行为由后续实现负责，本文件只声明数据形状。

use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;

/// boxed 异步返回类型，避免引入 `async-trait` 等第三方宏依赖。
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// 节点稳定身份标识（由节点身份公钥确定性派生），与可读名字 `Name` 区分。
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(pub Vec<u8>);

/// 网络名：信任边界的名称。
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NetworkName(pub String);

/// 成员在网络内的唯一可读名字。
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name(pub String);

/// 建网时确定的 IPv6 64 位网络前缀（高 64 位）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NetworkPrefix(pub u64);

/// 成员的 IPv6 虚拟地址：网络前缀 + 身份公钥派生的后 64 位。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct VirtualAddress(pub Ipv6Addr);

/// 硬件钥匙标识（用于在已登记列表中定位钥匙，不含 PIN 或秘密）。
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HardwareKeyId(pub Vec<u8>);

/// 节点 ML-DSA 身份验签公钥。
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdentityPublicKey(pub Vec<u8>);

/// 节点 ML-KEM 密钥交换公钥。
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KemPublicKey(pub Vec<u8>);

/// 网络 ML-DSA 根验签公钥。
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RootPublicKey(pub Vec<u8>);

/// ML-DSA 签名。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Signature(pub Vec<u8>);

/// 32 字节内容哈希（用于操作摘要绑定与插件本体寻址）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ContentHash(pub [u8; 32]);

/// 组网密码明文，仅在一次授权操作期间传入，使用后清零，禁止记录日志。
#[derive(Clone, PartialEq, Eq)]
pub struct Password(pub Vec<u8>);

/// 节点身份种子备份口令，与组网密码是不同用途的独立秘密。
#[derive(Clone, PartialEq, Eq)]
pub struct BackupPassphrase(pub Vec<u8>);

/// 硬件钥匙 PIN，仅随单次硬件操作传入，不持久化。
#[derive(Clone, PartialEq, Eq)]
pub struct HardwareKeyPin(pub Vec<u8>);

/// 解锁后的 ML-DSA 根钥明文材料，只在主机内存短暂使用并清零。
#[derive(Clone, PartialEq, Eq)]
pub struct RootKeyMaterial(pub Vec<u8>);

/// 可备份的节点身份种子（不是网络根钥）。
#[derive(Clone, PartialEq, Eq)]
pub struct NodeIdentitySeed(pub Vec<u8>);

/// 现实可达地址（TCP、QUIC 或本机 IPC 路径）。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EndpointAddress {
    Tcp(SocketAddr),
    Quic(SocketAddr),
    LocalIpc(PathBuf),
}

/// 局域网 UDP 组播/广播发现参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanDiscoveryParams {
    pub group: Ipv4Addr,
    pub port: u16,
}

/// 信任的根公钥与网络名组合，是离线验证的信任锚。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustSet {
    pub network_name: NetworkName,
    pub root_public_key: RootPublicKey,
}

/// 建网时固定的鉴权策略。
///
/// 密码与硬件钥匙是平行关系：`PasswordOrHardwareKey` 表示“任一即可”，不是双因素叠加。
/// v1 建网后不允许新增、停用或替换已启用方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthPolicy {
    PasswordOnly,
    HardwareKeyOnly,
    PasswordOrHardwareKey,
}

/// 本次根操作实际使用的鉴权方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthMethod {
    Password,
    HardwareKey,
}

/// 公开网络描述：可带外公开分发，不含密码、根钥明文或根钥密文。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkDescriptor {
    pub network_name: NetworkName,
    pub root_public_key: RootPublicKey,
    pub address_prefix: NetworkPrefix,
    pub bootstrap: Vec<EndpointAddress>,
    pub lan_discovery: Option<LanDiscoveryParams>,
    pub auth_policy: AuthPolicy,
}

/// 根钥直接签发的入网凭证。
///
/// 不写虚拟地址（由前缀和身份公钥派生）、不设有效期、不设委派签发者。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credential {
    pub network_name: NetworkName,
    pub name: Name,
    pub identity_public_key: IdentityPublicKey,
    pub key_exchange_public_key: KemPublicKey,
    pub root_public_key: RootPublicKey,
    pub signature: Signature,
}

/// 根钥签名的成员失效声明，验签后即生效，可经流言最终收敛。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Revocation {
    pub network_name: NetworkName,
    pub member: IdentityPublicKey,
    pub root_public_key: RootPublicKey,
    pub signature: Signature,
}

/// 端到端路径：选路、评分、换路和冗余的统一单位。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Path {
    /// 源节点之后的各跳节点序列（含中继与目的节点，不含源节点自身）。
    /// 直连时长度为 1；不设跳数上限，防环依赖已见节点集合。
    pub hops: Vec<NodeId>,
}

/// 插件标识。
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PluginId(pub String);

/// 插件版本字符串（如语义化版本文本，解析规则由实现负责）。
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PluginVersion(pub String);

/// 插件清单正文：参与根钥签名的公开字段。
///
/// 依赖为 pip requirement 字符串。清单不包含本机配置、镜像秘密、密码或令牌。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginManifestBody {
    pub plugin_id: PluginId,
    pub version: PluginVersion,
    pub content_hash: ContentHash,
    pub dependencies: Vec<String>,
}

/// 由网络根钥直接签名的插件清单，可离线验签并经流言传播。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginManifest {
    pub body: PluginManifestBody,
    pub root_public_key: RootPublicKey,
    pub signature: Signature,
}
