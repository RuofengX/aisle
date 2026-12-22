//! Auth 鉴权层：根钥保护、平行授权、节点身份、入网凭证、吊销与身份种子备份。
//!
//! 核心约束：
//! - `AuthPolicy` 在建网时固定；密码与硬件钥匙是平行“或”关系，任一已启用方式可独立授权。
//! - 公开 `NetworkDescriptor` 与 `EncryptedNetworkState` 必须成对带外导入并核对策略签名；
//!   仅知道密码无法恢复根钥密文。
//! - 数据面连接、转发与收发不依赖密码或硬件钥匙持续在场。

use crate::types::{
    AuthMethod, BackupPassphrase, BoxFuture, ContentHash, HardwareKeyId, HardwareKeyPin,
    IdentityPublicKey, KemPublicKey, Name, NetworkDescriptor, NetworkName, NodeId,
    NodeIdentitySeed, Password, RootKeyMaterial, RootPublicKey, Signature,
};

pub use crate::types::{AuthPolicy, Credential, Revocation, TrustSet};

/// 硬件钥匙公开描述：CTAP2 credential id 与本地索引标识，不含 PIN。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareKeyDescriptor {
    pub key_id: HardwareKeyId,
    pub credential_id: Vec<u8>,
}

/// 一次硬件钥匙操作所需的输入（PIN 只在本次调用期间使用）。
///
/// `key_id` 为 `None` 时，由实现识别当前插入并匹配的已登记钥匙；
/// 未登记钥匙不得完成授权。
#[derive(Clone, PartialEq, Eq)]
pub struct HardwareKeyAccess {
    pub key_id: Option<HardwareKeyId>,
    pub pin: HardwareKeyPin,
}

/// Argon2id 参数（随密码包裹密文版本化保存）。
///
/// 实现必须拒绝：salt 少于 16 字节、内存成本低于 64 MiB（67_108_864 字节）、
/// 迭代次数少于 3，以及非认证加密的包裹格式。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordKdfParams {
    pub version: u32,
    pub salt: Vec<u8>,
    pub memory_bytes: u64,
    pub iterations: u32,
    pub parallelism: u32,
}

/// 使用密码派生包裹钥加密根钥的结果（认证加密）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordKeyWrap {
    pub kdf: PasswordKdfParams,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// 使用单把硬件钥匙 CTAP2 hmac-secret 输出经 HKDF 派生包裹钥加密根钥的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareKeyWrap {
    pub descriptor: HardwareKeyDescriptor,
    pub hkdf_salt: Vec<u8>,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// 已启用硬件钥匙方式时的包裹集合：1 至 2 个槽位，两把钥匙地位完全相同。
///
/// `first` / `second` 只是容量上限的槽位表示，不代表主钥有更高权限；
/// 不支持第三个槽位，也不提供解登记接口。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardwareKeyWraps {
    pub first: HardwareKeyWrap,
    pub second: Option<HardwareKeyWrap>,
}

/// 与固定鉴权策略在类型层面一一对应的根钥包裹集合。
///
/// 例如 `PasswordOnly` 变体在类型上不可能夹带硬件钥匙包裹，反之亦然。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WrappedRootKeySet {
    PasswordOnly(PasswordKeyWrap),
    HardwareKeyOnly(HardwareKeyWraps),
    PasswordOrHardwareKey {
        password: PasswordKeyWrap,
        hardware_keys: HardwareKeyWraps,
    },
}

/// 根钥签名并绑定到网络描述摘要的鉴权策略。
///
/// 任何节点都必须核对该签名，并确认 `policy`、`descriptor.auth_policy` 与
/// `WrappedRootKeySet` 变体一致，防止篡改公开描述静默开启未允许的方式。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedAuthPolicy {
    pub network_name: NetworkName,
    pub policy: AuthPolicy,
    pub descriptor_digest: ContentHash,
    pub root_public_key: RootPublicKey,
    pub signature: Signature,
}

/// 可带外导出的加密网络状态。
///
/// 包含网络描述、已签名策略、指向同一根钥的各方式包裹密文、KDF/HKDF 参数与
/// 已登记钥匙描述；不包含密码、PIN 或根钥明文。与公开网络描述分开带外传递。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedNetworkState {
    pub descriptor: NetworkDescriptor,
    pub signed_policy: SignedAuthPolicy,
    pub wrapped_root_keys: WrappedRootKeySet,
}

/// 登记第二把（备份）硬件钥匙时的输入；登记动作仍需当前已启用方式授权。
#[derive(Clone, PartialEq, Eq)]
pub struct HardwareKeyEnrollmentRequest {
    pub descriptor: HardwareKeyDescriptor,
    pub pin: HardwareKeyPin,
}

/// 出示给 `RootAuthorizer` 的单一授权凭证：二选一，不叠加双因素。
#[derive(Clone, PartialEq, Eq)]
pub enum AuthorizationProof {
    Password(Password),
    HardwareKey(HardwareKeyAccess),
}

/// 根操作类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RootOperationKind {
    IssueCredential,
    RevokeMember,
    RegisterHardwareKey,
    PublishPlugin,
    InstallPlugin,
}

/// 一次具体根操作：`payload_digest` 是规范编码后的操作对象摘要。
///
/// 摘要必须绑定到实际操作内容（如入网字段、吊销对象、插件清单摘要或新钥匙包装），
/// 使针对一次操作的授权不能被挪用到其他对象上。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootOperation {
    pub kind: RootOperationKind,
    pub payload_digest: ContentHash,
}

/// 根操作授权结果：由根钥签名，记录实际使用的平行鉴权方式。
///
/// 验证方只需根公钥即可离线验证，不要求授权时使用的密码或钥匙在线。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorization {
    pub network_name: NetworkName,
    pub policy: AuthPolicy,
    pub method: AuthMethod,
    pub operation: RootOperation,
    pub root_public_key: RootPublicKey,
    pub signature: Signature,
}

/// 签发入网凭证所需的公开主体字段（`network_name` 必须与目标网络一致）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialSubject {
    pub network_name: NetworkName,
    pub name: Name,
    pub identity_public_key: IdentityPublicKey,
    pub key_exchange_public_key: KemPublicKey,
}

/// 身份种子备份保护方式：独立备份口令或硬件钥匙，与组网密码分离。
#[derive(Clone, PartialEq, Eq)]
pub enum IdentitySeedProtection {
    BackupPassphrase(BackupPassphrase),
    HardwareKey(HardwareKeyAccess),
}

/// 加密身份种子密文的保护格式（互斥变体，避免可选字段组合不一致）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentitySeedCiphertext {
    Passphrase {
        kdf: PasswordKdfParams,
        nonce: Vec<u8>,
        ciphertext: Vec<u8>,
    },
    HardwareKey {
        key_id: HardwareKeyId,
        hkdf_salt: Vec<u8>,
        nonce: Vec<u8>,
        ciphertext: Vec<u8>,
    },
}

/// 可导出的加密节点身份种子；恢复后公钥、虚拟地址和名字不变，无需根钥参与。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedIdentitySeed {
    pub format_version: u32,
    pub protection: IdentitySeedCiphertext,
}

/// 节点公开身份信息（不含私钥或种子）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodePublicIdentity {
    pub node_id: NodeId,
    pub identity_public_key: IdentityPublicKey,
    pub key_exchange_public_key: KemPublicKey,
}

/// Auth 层错误。错误内容不得携带密码、PIN、根钥或种子明文。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    MethodNotEnabled {
        policy: AuthPolicy,
        method: AuthMethod,
    },
    HardwareKeyNotRegistered(HardwareKeyId),
    HardwareKeySlotsFull,
    HardwareKeyRequired,
    HardwareKeyProtocol(String),
    AuthenticationFailed,
    InvalidPolicySignature,
    PolicyMismatch,
    PolicyAlreadyFixed,
    NetworkNameMismatch,
    UntrustedRootKey,
    WeakKdfParameters,
    UnsupportedCipherVersion,
    UnauthenticatedCiphertext,
    InvalidCredentialSignature,
    InvalidRevocationSignature,
    InvalidAuthorizationSignature,
    AuthorizationOperationMismatch,
    MemberRevoked,
    MalformedEncoding,
    SecretBackend(String),
}

/// Auth 层核心抽象：当前信任锚、固定策略，以及带外入网材料的一致性核验。
pub trait Auth: Send + Sync {
    fn trust_set(&self) -> &TrustSet;

    fn signed_policy(&self) -> &SignedAuthPolicy;

    /// 成对导入带外取得的公开网络描述与加密网络状态。
    ///
    /// 实现必须检查：外部描述与状态内嵌描述一致、签名策略有效且与公开
    /// `auth_policy` 一致、`wrapped_root_keys` 变体与策略一致、KDF 参数达到下限。
    /// 导入本身不解锁根钥；解锁后仍须核对根公钥等于信任集根公钥。
    fn import_network_material(
        &self,
        descriptor: &NetworkDescriptor,
        encrypted_state: &EncryptedNetworkState,
    ) -> Result<TrustSet, AuthError>;
}

/// 密码解锁器：Argon2id 派生包裹钥，认证加密包裹/解包同一网络根钥。
///
/// 实现负责清零密码缓冲、派生中间值、包裹钥和临时根钥；接口不持久化密码。
pub trait PasswordUnlocker: Send + Sync {
    fn wrap_root_key<'a>(
        &'a self,
        root_key: &'a RootKeyMaterial,
        password: Password,
        kdf: PasswordKdfParams,
    ) -> BoxFuture<'a, Result<PasswordKeyWrap, AuthError>>;

    fn unwrap_root_key<'a>(
        &'a self,
        wrapped: &'a PasswordKeyWrap,
        password: Password,
    ) -> BoxFuture<'a, Result<RootKeyMaterial, AuthError>>;
}

/// YubiKey / 硬件钥匙解锁器：CTAP2 PIN + hmac-secret，经 HKDF 派生包裹钥。
///
/// 硬件钥匙本身不执行后量子签名；解锁出的根钥在主机内存短暂使用后清零。
pub trait HardwareKeyUnlocker: Send + Sync {
    fn wrap_root_key<'a>(
        &'a self,
        root_key: &'a RootKeyMaterial,
        access: HardwareKeyAccess,
    ) -> BoxFuture<'a, Result<HardwareKeyWrap, AuthError>>;

    fn unwrap_root_key<'a>(
        &'a self,
        wrapped: &'a HardwareKeyWrap,
        access: HardwareKeyAccess,
    ) -> BoxFuture<'a, Result<RootKeyMaterial, AuthError>>;
}

/// 根操作授权器：用任一已启用方式解锁同一根钥，对具体 `RootOperation` 签名。
///
/// 实现不得把 `PasswordOrHardwareKey` 当成要求两者同时出示的双因素策略。
pub trait RootAuthorizer: Send + Sync {
    fn authorize_root_operation<'a>(
        &'a self,
        policy: &'a SignedAuthPolicy,
        operation: RootOperation,
        proof: AuthorizationProof,
    ) -> BoxFuture<'a, Result<Authorization, AuthError>>;
}

/// 根操作授权离线验证器：只需信任锚与固定策略，不依赖授权者在线。
pub trait AuthorizationVerifier: Send + Sync {
    fn verify_authorization(
        &self,
        trust: &TrustSet,
        policy: &SignedAuthPolicy,
        expected_operation: &RootOperation,
        authorization: &Authorization,
    ) -> Result<(), AuthError>;
}

/// 入网凭证签发器：根钥直接签名，不设委派签发者。
pub trait CredentialIssuer: Send + Sync {
    fn issue_credential<'a>(
        &'a self,
        subject: CredentialSubject,
        policy: &'a SignedAuthPolicy,
        proof: AuthorizationProof,
    ) -> BoxFuture<'a, Result<Credential, AuthError>>;
}

/// 入网凭证离线验证器：核对根公钥、网络名与根钥签名。
pub trait CredentialVerifier: Send + Sync {
    fn verify_credential(&self, credential: &Credential, trust: &TrustSet)
        -> Result<(), AuthError>;
}

/// 吊销声明签发器。
pub trait RevocationIssuer: Send + Sync {
    fn issue_revocation<'a>(
        &'a self,
        member: IdentityPublicKey,
        policy: &'a SignedAuthPolicy,
        proof: AuthorizationProof,
    ) -> BoxFuture<'a, Result<Revocation, AuthError>>;
}

/// 吊销声明验证器：验签离线完成；被吊销成员不得通过新握手检查。
pub trait RevocationVerifier: Send + Sync {
    fn verify_revocation(&self, revocation: &Revocation, trust: &TrustSet)
        -> Result<(), AuthError>;

    /// 检查成员是否出现在给定吊销集合中；集合内声明也必须先通过签名验证。
    fn check_not_revoked(
        &self,
        member: &IdentityPublicKey,
        revocations: &[Revocation],
        trust: &TrustSet,
    ) -> Result<(), AuthError>;
}

/// 硬件钥匙备份登记器：只向已启用硬件钥匙的网络补充第二槽位。
///
/// 登记需当前已启用任一方式授权；不会改变 `AuthPolicy`，也不能登记第三把或解登记。
pub trait HardwareKeyRegistrar: Send + Sync {
    fn register_backup_key<'a>(
        &'a self,
        state: &'a EncryptedNetworkState,
        current_proof: AuthorizationProof,
        new_key: HardwareKeyEnrollmentRequest,
    ) -> BoxFuture<'a, Result<EncryptedNetworkState, AuthError>>;
}

/// 节点身份种子备份抽象：使用独立备份口令或硬件钥匙导出/导入。
pub trait IdentitySeedBackup: Send + Sync {
    fn export_seed<'a>(
        &'a self,
        seed: &'a NodeIdentitySeed,
        protection: IdentitySeedProtection,
    ) -> BoxFuture<'a, Result<EncryptedIdentitySeed, AuthError>>;

    fn import_seed<'a>(
        &'a self,
        encrypted: &'a EncryptedIdentitySeed,
        protection: IdentitySeedProtection,
    ) -> BoxFuture<'a, Result<NodeIdentitySeed, AuthError>>;
}
