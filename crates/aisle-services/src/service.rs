//! 内置服务的业务交互层：目录、元数据、软件源三个服务的查询/写入用例。
//!
//! 每个服务都是普通 `svc` 应用：业务逻辑只依赖公开 SDK 的数据类型与上面的后端抽象。
//! 等 `aisle-proto` 统一下发 `DirectoryService` / `MetadataService` / `IndexService`
//! 的 `.proto` 后，只需把本层方法接到标准 `tonic` 生成的服务实现上。

use aisle_sdk::SdkError;
use aisle_sdk::release::{PublisherPolicy, VerifiedRelease};

use crate::backend::{BackendError, KeyValueBackend};
use crate::directory::{Lease, ServiceDirectory};
use crate::index::SoftwareIndex;
use crate::metadata::{MetadataStore, ShardGroup, ShardMap};

/// 服务错误：统一对外暴露为 gRPC 状态码可映射的类别。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceError {
    /// 未找到（gRPC `NOT_FOUND`）。
    NotFound(String),
    /// 参数非法（`INVALID_ARGUMENT`）。
    InvalidArgument(String),
    /// 权限/签名被拒（`PERMISSION_DENIED`）。
    PermissionDenied(String),
    /// 存储暂不可用（`UNAVAILABLE`）。
    Unavailable(String),
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServiceError::NotFound(m) => write!(f, "not found: {m}"),
            ServiceError::InvalidArgument(m) => write!(f, "invalid argument: {m}"),
            ServiceError::PermissionDenied(m) => write!(f, "permission denied: {m}"),
            ServiceError::Unavailable(m) => write!(f, "unavailable: {m}"),
        }
    }
}

impl std::error::Error for ServiceError {}

impl From<BackendError> for ServiceError {
    fn from(value: BackendError) -> Self {
        match value {
            BackendError::Unavailable(m) => ServiceError::Unavailable(m),
            BackendError::PermissionDenied(m) => ServiceError::PermissionDenied(m),
            BackendError::Corrupted(m) => ServiceError::InvalidArgument(m),
        }
    }
}

impl From<SdkError> for ServiceError {
    fn from(value: SdkError) -> Self {
        match value {
            SdkError::PermissionDenied(m) | SdkError::Unauthenticated(m) => {
                ServiceError::PermissionDenied(m)
            }
            SdkError::InvalidArgument(m) => ServiceError::InvalidArgument(m),
            other => ServiceError::Unavailable(other.to_string()),
        }
    }
}

/// 内置服务集合：三个普通 `svc` 应用的用例入口。
pub struct BuiltinServices<B: KeyValueBackend + Clone> {
    directory: ServiceDirectory<B>,
    metadata: MetadataStore<B>,
    index: SoftwareIndex<B>,
}

impl<B: KeyValueBackend + Clone> BuiltinServices<B> {
    /// 绑定三个服务（共享同一后端实现类型）。
    pub fn new(backend: B, policy: PublisherPolicy) -> Self {
        Self {
            directory: ServiceDirectory::new(backend.clone()),
            metadata: MetadataStore::new(backend.clone()),
            index: SoftwareIndex::new(backend, policy),
        }
    }

    /// 服务目录：按逻辑服务名解析健康实例。
    pub async fn resolve_service(
        &self,
        service_name: &str,
        now_unix_secs: i64,
    ) -> Result<Vec<Lease>, ServiceError> {
        if service_name.trim().is_empty() {
            return Err(ServiceError::InvalidArgument(
                "service_name must not be empty".to_string(),
            ));
        }
        Ok(self.directory.resolve(service_name, now_unix_secs).await?)
    }

    /// 服务目录：登记/续租实例。
    pub async fn announce(&self, lease: Lease, now_unix_secs: i64) -> Result<(), ServiceError> {
        Ok(self.directory.announce(lease, now_unix_secs).await?)
    }

    /// 服务目录：按标签筛选健康实例。
    pub async fn resolve_service_with_labels(
        &self,
        service_name: &str,
        labels: &[(String, String)],
        now_unix_secs: i64,
    ) -> Result<Vec<Lease>, ServiceError> {
        Ok(self
            .directory
            .resolve_with_labels(service_name, labels, now_unix_secs)
            .await?)
    }

    /// 元数据：写入配置。
    pub async fn put_config(&self, name: &str, value: &str) -> Result<(), ServiceError> {
        if name.trim().is_empty() {
            return Err(ServiceError::InvalidArgument(
                "config name must not be empty".to_string(),
            ));
        }
        Ok(self.metadata.put_config(name, value).await?)
    }

    /// 元数据：读取配置；不存在返回 `NotFound`。
    pub async fn get_config(&self, name: &str) -> Result<String, ServiceError> {
        self.metadata
            .get_config(name)
            .await?
            .ok_or_else(|| ServiceError::NotFound(format!("config {name}")))
    }

    /// 元数据：列出全部配置。
    pub async fn list_config(&self) -> Result<Vec<(String, String)>, ServiceError> {
        Ok(self.metadata.list_config().await?)
    }

    /// 元数据：保存 ShardMap（强制每个分组 voter >= 3）。
    pub async fn save_shard_map(&self, map: &ShardMap) -> Result<(), ServiceError> {
        Ok(self.metadata.save_shard_map(map).await?)
    }

    /// 元数据：读取 ShardMap。
    pub async fn load_shard_map(&self) -> Result<ShardMap, ServiceError> {
        Ok(self.metadata.load_shard_map().await?)
    }

    /// 元数据：按键查询分片组（按 Jump Hash 得到逻辑槽位）。
    pub async fn shard_for_key(&self, key: &[u8]) -> Result<ShardGroup, ServiceError> {
        self.metadata
            .shard_for_key(key)
            .await?
            .ok_or_else(|| ServiceError::NotFound("key does not map to any shard group".into()))
    }

    /// 软件源索引：登记一个校验过签名的发布描述。
    pub async fn publish_release(
        &self,
        descriptor_bytes: &[u8],
        signature_text: &str,
        publisher_key: &str,
    ) -> Result<VerifiedRelease, ServiceError> {
        Ok(self
            .index
            .publish(descriptor_bytes, signature_text, publisher_key)
            .await?)
    }

    /// 软件源索引：查询某应用最新已验签发布。
    pub async fn latest_release(
        &self,
        app_id: &str,
    ) -> Result<crate::index::IndexEntry, ServiceError> {
        self.index
            .latest(app_id)
            .await?
            .ok_or_else(|| ServiceError::NotFound(format!("no release for app {app_id}")))
    }

    /// 软件源索引：列出某应用全部发布。
    pub async fn list_releases(
        &self,
        app_id: &str,
    ) -> Result<Vec<crate::index::IndexEntry>, ServiceError> {
        Ok(self.index.list(app_id).await?)
    }
}
