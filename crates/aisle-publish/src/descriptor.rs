//! 发布描述（Release Descriptor）JSON：固定字段、规范序列化与校验。
//!
//! 字段集合是发布协议的线格式契约（`publish.md` §3），因此用 `deny_unknown_fields`
//! 拒绍任何多余字段，并用结构体字段顺序固定序列化字节序（签名的就是这串原始字节）。

use serde::{Deserialize, Serialize};
use crate::{Error, Result};

/// 当前发布描述格式版本。
pub const FORMAT_VERSION: u32 = 1;

/// 规范序列化的发布描述。
///
/// 不实现 `Eq` 以外的字段派生；所有可选字段用 `Option` 与 `null` 表达，保证
/// “缺失”与“空”的编码唯一。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseDescriptor {
    pub format_version: u32,
    pub app_id: String,
    pub version: String,
    pub revision_seq: u64,
    pub commit_oid: String,
    pub source_blob_hash: String,
    pub vendor_blob_hash: Option<String>,
    pub build_digest: String,
    pub requested_capabilities: Vec<String>,
}

impl ReleaseDescriptor {
    /// 校验所有字段的格式；校验通过后才能签名或信任。
    pub fn validate(&self) -> Result<()> {
        if self.format_version != FORMAT_VERSION {
            return Err(Error::Descriptor(format!(
                "不支持的 format_version {}（当前只支持 {FORMAT_VERSION}）",
                self.format_version
            )));
        }
        validate_app_id(&self.app_id)?;
        semver::Version::parse(&self.version)
            .map_err(|e| Error::Descriptor(format!("version `{}` 不是合法语义版本: {e}", self.version)))?;
        validate_commit_oid(&self.commit_oid)?;
        validate_blake3_hex("source_blob_hash", &self.source_blob_hash)?;
        if let Some(v) = &self.vendor_blob_hash {
            validate_blake3_hex("vendor_blob_hash", v)?;
        }
        validate_blake3_hex("build_digest", &self.build_digest)?;
        if self.revision_seq == 0 {
            return Err(Error::Descriptor("revision_seq 必须 >= 1".into()));
        }
        for cap in &self.requested_capabilities {
            if cap.trim().is_empty() {
                return Err(Error::Descriptor(
                    "requested_capabilities 不能包含空字符串".into(),
                ));
            }
        }
        Ok(())
    }

    /// 规范序列化字节：签名的就是这串字节（不依赖调用方格式）。
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        serde_json::to_vec(self).map_err(Error::serde)
    }

    /// 从规范字节反序列化并校验。
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        let d: Self = serde_json::from_slice(bytes).map_err(Error::serde)?;
        d.validate()?;
        Ok(d)
    }

    /// 版本不回退：针对同一 `app_id` 的历史发布状态。
    ///
    /// 新发布的 `(semver, revision_seq)` 不得低于已接受的最新值。
    pub fn check_no_regress(&self, history: &ReleaseHistory) -> Result<()> {
        self.validate()?;
        if let Some(latest) = history.latest_for(&self.app_id) {
            let new_v = semver::Version::parse(&self.version)
                .map_err(|e| Error::Descriptor(format!("合法语义版本解析失败: {e}")))?;
            let old_v = semver::Version::parse(&latest.version)
                .map_err(|e| Error::Descriptor(format!("历史版本非法: {e}")))?;
            if new_v < old_v {
                return Err(Error::VersionPolicy(format!(
                    "应用 `{}` 版本回退: {} < {}",
                    self.app_id, new_v, old_v
                )));
            }
            if self.revision_seq < latest.revision_seq {
                return Err(Error::VersionPolicy(format!(
                    "应用 `{}` revision_seq 回退: {} < {}",
                    self.app_id, self.revision_seq, latest.revision_seq
                )));
            }
        }
        Ok(())
    }
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn validate_commit_oid(oid: &str) -> Result<()> {
    // SHA-1 40 个十六进制，或 SHA-256 仓库 64 个。
    if (oid.len() == 40 || oid.len() == 64)
        && is_hex(oid)
        && oid.bytes().all(|b| !b.is_ascii_uppercase())
    {
        Ok(())
    } else {
        Err(Error::Descriptor(format!(
            "commit_oid `{oid}` 不是完整的小写十六进制提交哈希"
        )))
    }
}

pub fn validate_blake3_hex(field: &str, value: &str) -> Result<()> {
    if value.len() == 64 && is_hex(value) && value.bytes().all(|b| !b.is_ascii_uppercase()) {
        Ok(())
    } else {
        Err(Error::Descriptor(format!(
            "{field} `{value}` 不是 64 位小写十六进制 BLAKE3 哈希"
        )))
    }
}

fn validate_app_id(app_id: &str) -> Result<()> {
    if app_id.is_empty()
        || app_id.len() > 128
        || !app_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
    {
        return Err(Error::Descriptor(format!(
            "app_id `{app_id}` 只允许字母数字、`.`、`_`、`-` 且不超 128 字节"
        )));
    }
    Ok(())
}

/// 已接受发布的版本历史（由本机元数据同步提供，生产用 db / CRDT 实现）。
#[derive(Debug, Clone, Default)]
pub struct ReleaseHistory {
    per_app: std::collections::BTreeMap<String, Vec<ReleaseDescriptor>>,
}

impl ReleaseHistory {
    pub fn new() -> Self {
        Self::default()
    }

    /// 记录一份已接受发布；同一 `(app_id, revision_seq)` 重复记录保留已有项。
    pub fn record(&mut self, d: ReleaseDescriptor) {
        let list = self.per_app.entry(d.app_id.clone()).or_default();
        if !list.iter().any(|e| e.revision_seq == d.revision_seq) {
            list.push(d);
        }
        list.sort_by_key(|e| e.revision_seq);
    }

    pub fn latest_for(&self, app_id: &str) -> Option<&ReleaseDescriptor> {
        self.per_app.get(app_id).and_then(|l| l.last())
    }

    pub fn list(&self, app_id: &str) -> &[ReleaseDescriptor] {
        self.per_app.get(app_id).map(|v| v.as_slice()).unwrap_or(&[])
    }
}
