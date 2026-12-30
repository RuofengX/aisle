//! 软件源索引：登记并校验带 Minisign 签名的发布描述。
//!
//! 索引本身不存源码；它把 `app_id`/`version`/`revision_seq` 映射到已验签的发布描述，
//! 并强制单调查询与签名验证（`publish.md` §3）。

use serde::{Deserialize, Serialize};

use aisle_sdk::release::{
    PublisherPolicy, ReleaseDescriptor, VerifiedRelease, check_monotonic_revision, verify_release,
};

use crate::backend::{BackendError, KeyValueBackend};

/// 软件源索引键前缀。
pub const INDEX_PREFIX: &str = "aisle:index:";

/// 一条已验收的发布记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexEntry {
    pub descriptor: ReleaseDescriptor,
    pub signature: String,
    pub public_key: String,
    /// 校验通过时的签名公钥（完整 Base64）。
    pub verified: bool,
}

/// 软件源索引查询服务。
pub struct SoftwareIndex<B: KeyValueBackend> {
    backend: B,
    policy: PublisherPolicy,
}

impl<B: KeyValueBackend> SoftwareIndex<B> {
    /// 绑定后端与开发者发布公钥策略。
    pub fn new(backend: B, policy: PublisherPolicy) -> Self {
        Self { backend, policy }
    }

    /// 登记/发布一个新的应用版本描述。
    ///
    /// 强制顺序（`publish.md` §3）：
    /// 1. 验 Minisign Ed25519 签名（`allow_legacy = false`）；
    /// 2. 查完整公钥在 `PublisherPolicy` 白名单且未吊销；
    /// 3. 校验描述字段形状（完整 commit OID、源码 blob 哈希等）；
    /// 4. 核对版本序号严格单调递增；
    /// 5. 写入索引。
    pub async fn publish(
        &self,
        descriptor_bytes: &[u8],
        signature_text: &str,
        publisher_public_key_base64: &str,
    ) -> Result<VerifiedRelease, BackendError> {
        let verified = verify_release(
            descriptor_bytes,
            signature_text,
            publisher_public_key_base64,
            &self.policy,
        )
        .map_err(|e| BackendError::PermissionDenied(format!("{e}")))?;
        let previous = self.latest_seq(&verified.descriptor.app_id).await?;
        check_monotonic_revision(previous, &verified.descriptor)
            .map_err(|e| BackendError::Corrupted(format!("{e}")))?;
        let entry = IndexEntry {
            descriptor: verified.descriptor.clone(),
            signature: signature_text.to_string(),
            public_key: verified.public_key_base64.clone(),
            verified: true,
        };
        let key = Self::entry_key(&entry.descriptor.app_id, entry.descriptor.revision_seq);
        self.backend
            .set(&key, &serde_json::to_vec(&entry).map_err(corrupted)?)
            .await?;
        Ok(verified)
    }

    fn entry_key(app_id: &str, seq: u64) -> String {
        format!("{INDEX_PREFIX}{app_id}:{seq:020}")
    }

    fn app_prefix(app_id: &str) -> String {
        format!("{INDEX_PREFIX}{app_id}:")
    }

    /// 某应用当前已登记的最大 `revision_seq`。
    pub async fn latest_seq(&self, app_id: &str) -> Result<Option<u64>, BackendError> {
        let raw = self.backend.scan_prefix(&Self::app_prefix(app_id)).await?;
        let mut latest: Option<u64> = None;
        for (_, value) in raw {
            let entry: IndexEntry = match serde_json::from_slice(&value) {
                Ok(entry) => entry,
                Err(_) => continue,
            };
            latest = Some(latest.map_or(entry.descriptor.revision_seq, |v| {
                v.max(entry.descriptor.revision_seq)
            }));
        }
        Ok(latest)
    }

    /// 查询某应用最新的已验签发布。
    pub async fn latest(&self, app_id: &str) -> Result<Option<IndexEntry>, BackendError> {
        let raw = self.backend.scan_prefix(&Self::app_prefix(app_id)).await?;
        let mut best: Option<IndexEntry> = None;
        for (_, value) in raw {
            let entry: IndexEntry = match serde_json::from_slice(&value) {
                Ok(entry) => entry,
                Err(_) => continue,
            };
            if best
                .as_ref()
                .map(|b| entry.descriptor.revision_seq > b.descriptor.revision_seq)
                .unwrap_or(true)
            {
                best = Some(entry);
            }
        }
        Ok(best)
    }

    /// 列出某应用的全部发布，按 `revision_seq` 升序。
    pub async fn list(&self, app_id: &str) -> Result<Vec<IndexEntry>, BackendError> {
        let raw = self.backend.scan_prefix(&Self::app_prefix(app_id)).await?;
        let mut entries: Vec<IndexEntry> = raw
            .into_iter()
            .filter_map(|(_, value)| serde_json::from_slice(&value).ok())
            .collect();
        entries.sort_by_key(|e| e.descriptor.revision_seq);
        Ok(entries)
    }

    /// 按 `app_id` + `revision_seq` 精确查询。
    pub async fn get(&self, app_id: &str, seq: u64) -> Result<Option<IndexEntry>, BackendError> {
        match self.backend.get(&Self::entry_key(app_id, seq)).await? {
            Some(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| BackendError::Corrupted(format!("index entry: {e}"))),
            None => Ok(None),
        }
    }

    /// 读取当前策略里的受信任发布公钥（供索引页面/CLI 展示）。
    pub fn trusted_keys(&self) -> Vec<String> {
        self.policy.allowed_keys().map(str::to_string).collect()
    }
}

fn corrupted<E: std::fmt::Display>(e: E) -> BackendError {
    BackendError::Corrupted(e.to_string())
}
