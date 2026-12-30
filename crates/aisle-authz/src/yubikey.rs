//! YubiKey 插件内嵌单体分发（ADR 0008 方案 A）。
//!
//! 发行构建设置 `AISLE_YUBIKEY_PLUGIN=/path/to/age-plugin-yubikey` 时用 `include_bytes!`
//! 真正嵌入字节；平时不落地，选择 YubiKey 解锁时才释放到 `0700` 私有目录、校验 BLAKE3
//! 一致后执行，绝不查找 `PATH`。Linux 上插件仍依赖系统 `libpcsclite` 与运行中的 `pcscd`。

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum YubiKeyPluginError {
    #[error("age-plugin-yubikey was not embedded in this binary")]
    NotEmbedded,
    #[error("embedded plugin BLAKE3 mismatch after materialization")]
    HashMismatch,
    #[error("plugin I/O failed: {0}")]
    Io(String),
}

#[must_use]
pub fn embedded_yubikey_plugin_bytes() -> &'static [u8] {
    #[cfg(aisle_embedded_yubikey)]
    {
        include_bytes!(env!("AISLE_YUBIKEY_PLUGIN_PATH"))
    }
    #[cfg(not(aisle_embedded_yubikey))]
    {
        &[]
    }
}

#[must_use]
pub fn has_embedded_yubikey_plugin() -> bool {
    !embedded_yubikey_plugin_bytes().is_empty()
}

/// 释放到固定私有目录（0700）并保证文件模式为 0700、磁盘字节 BLAKE3 与内嵌字节一致。
pub fn release_yubikey_plugin(private_dir: &Path) -> Result<PathBuf, YubiKeyPluginError> {
    let bytes = embedded_yubikey_plugin_bytes();
    if bytes.is_empty() {
        return Err(YubiKeyPluginError::NotEmbedded);
    }
    fs::create_dir_all(private_dir).map_err(|e| YubiKeyPluginError::Io(e.to_string()))?;

    let target = private_dir.join("age-plugin-yubikey");
    let temp = private_dir.join(format!(".age-plugin-yubikey.{}.tmp", std::process::id()));
    let write_result = (|| -> Result<(), std::io::Error> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o700);
        }
        let mut file = opts.open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temp, &target)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(private_dir, fs::Permissions::from_mode(0o700))?;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temp);
        write_result.map_err(|e| YubiKeyPluginError::Io(e.to_string()))?;
    }

    let on_disk = fs::read(&target).map_err(|e| YubiKeyPluginError::Io(e.to_string()))?;
    if aisle_crypto::hash(&on_disk) != aisle_crypto::hash(bytes) {
        return Err(YubiKeyPluginError::HashMismatch);
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_build_flag_controls_release() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("private");
        if !has_embedded_yubikey_plugin() {
            assert!(matches!(release_yubikey_plugin(&target), Err(YubiKeyPluginError::NotEmbedded)));
            assert!(!target.exists(), "未内嵌时不得创建释放目录");
        } else {
            let released = release_yubikey_plugin(&target).unwrap();
            assert_eq!(fs::read(released).unwrap(), embedded_yubikey_plugin_bytes());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(target.join("age-plugin-yubikey")).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o700);
            }
        }
    }
}