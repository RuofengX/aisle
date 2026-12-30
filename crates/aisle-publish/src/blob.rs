//! 内容寻址 blob 存储接口（生产由 `iroh-blobs` 适配器实现）。
//!
//! 本 crate 只依赖这个 async trait，不引 iroh 依赖，也不自造分块格式。blob 的
//! 身份是它的 BLAKE3 哈希：存进去返回哈希，取出来必须重新哈希核对。

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;

use crate::{Error, Result};

/// 64 位小写十六进制 BLAKE3 哈希。
pub type BlobHash = String;

/// 计算字节的 BLAKE3 哈希（小写 hex）。
pub fn blake3_hex(bytes: &[u8]) -> BlobHash {
    blake3::hash(bytes).to_hex().to_string()
}

/// 计算文件的 BLAKE3 哈希（流式，不一次性读入内存）。
pub fn blake3_file(path: &Path) -> Result<BlobHash> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    std::io::copy(&mut file, &mut HasherWriter(&mut hasher))?;
    Ok(hasher.finalize().to_hex().to_string())
}

struct HasherWriter<'a>(&'a mut blake3::Hasher);

impl Write for HasherWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// 内容寻址 blob 存储抽象（对应 `iroh-blobs` 的 store + provider）。
#[async_trait]
pub trait BlobStore: Send + Sync {
    /// 存入字节，返回其 BLAKE3 哈希。
    async fn put_bytes(&self, bytes: &[u8]) -> Result<BlobHash>;
    /// 按哈希取出字节；实现必须拒绝哈希不匹配的内容。
    async fn get_bytes(&self, hash: &str) -> Result<Vec<u8>>;
    /// 存入文件（大文件流式），返回其 BLAKE3 哈希。
    async fn put_file(&self, path: &Path) -> Result<BlobHash>;
    /// 将 blob 取到指定文件路径；实现必须校验哈希。
    async fn get_file(&self, hash: &str, dest: &Path) -> Result<()>;
}

/// 校验字节与期望哈希一致。
pub fn verify_bytes(expected: &str, bytes: &[u8]) -> Result<()> {
    let actual = blake3_hex(bytes);
    if actual == expected {
        Ok(())
    } else {
        Err(Error::BlobHashMismatch {
            expected: expected.to_string(),
            actual,
        })
    }
}

/// 本地目录实现的 `BlobStore`（供单机测试与本地模式使用）。
///
/// 按哈希分片存文件，内容寻址天然去重；写入时先写临时文件再 rename，
/// 避免中断后留下半截 blob。
#[derive(Debug, Clone)]
pub struct LocalBlobStore {
    root: PathBuf,
}

impl LocalBlobStore {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        std::fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn blob_path(&self, hash: &str) -> PathBuf {
        self.root.join(hash)
    }
}

#[async_trait]
impl BlobStore for LocalBlobStore {
    async fn put_bytes(&self, bytes: &[u8]) -> Result<BlobHash> {
        let hash = blake3_hex(bytes);
        let path = self.blob_path(&hash);
        if path.exists() {
            // 内容寻址：已有同哈希文件即已完整。
            return Ok(hash);
        }
        let tmp = self.root.join(format!(".{hash}.tmp-{}", std::process::id()));
        std::fs::write(&tmp, bytes)?;
        std::fs::rename(&tmp, &path)?;
        Ok(hash)
    }

    async fn get_bytes(&self, hash: &str) -> Result<Vec<u8>> {
        let bytes = std::fs::read(self.blob_path(hash))
            .map_err(|e| Error::Blob(format!("读取 blob {hash} 失败: {e}")))?;
        verify_bytes(hash, &bytes)?;
        Ok(bytes)
    }

    async fn put_file(&self, path: &Path) -> Result<BlobHash> {
        let hash = blake3_file(path)?;
        let dest = self.blob_path(&hash);
        if dest.exists() {
            return Ok(hash);
        }
        // 先复制到同目录临时文件，再 rename。
        let tmp = self.root.join(format!(".{hash}.tmp-{}", std::process::id()));
        std::fs::copy(path, &tmp)?;
        std::fs::rename(&tmp, &dest)?;
        Ok(hash)
    }

    async fn get_file(&self, hash: &str, dest: &Path) -> Result<()> {
        let src = self.blob_path(hash);
        let actual = blake3_file(&src)
            .map_err(|e| Error::Blob(format!("读取 blob {hash} 失败: {e}")))?;
        if actual != hash {
            return Err(Error::BlobHashMismatch {
                expected: hash.to_string(),
                actual,
            });
        }
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(&src, dest)?;
        Ok(())
    }
}

/// 内存实现的 `BlobStore`（测试与临时传输用）。
#[derive(Debug, Default)]
pub struct MemoryBlobStore {
    inner: tokio::sync::Mutex<std::collections::HashMap<String, Arc<Vec<u8>>>>,
}

#[async_trait]
impl BlobStore for MemoryBlobStore {
    async fn put_bytes(&self, bytes: &[u8]) -> Result<BlobHash> {
        let hash = blake3_hex(bytes);
        self.inner
            .lock()
            .await
            .insert(hash.clone(), Arc::new(bytes.to_vec()));
        Ok(hash)
    }

    async fn get_bytes(&self, hash: &str) -> Result<Vec<u8>> {
        let map = self.inner.lock().await;
        let data = map
            .get(hash)
            .ok_or_else(|| Error::Blob(format!("blob {hash} 不存在")))?;
        verify_bytes(hash, data)?;
        Ok(data.as_ref().clone())
    }

    async fn put_file(&self, path: &Path) -> Result<BlobHash> {
        let bytes = std::fs::read(path)?;
        self.put_bytes(&bytes).await
    }

    async fn get_file(&self, hash: &str, dest: &Path) -> Result<()> {
        let bytes = self.get_bytes(hash).await?;
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(dest, bytes)?;
        Ok(())
    }
}
