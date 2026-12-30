//! 口令交互读取、秘密文件权限检查与根钥解包。
//!
//! 红线：
//! - 根私钥与口令绝不从环境变量或命令行参数读取（`--root-key-file` 只是密文路径）。
//! - 秘密文件必须是普通文件（非符号链接）且权限严格为 `0600`。
//! - 口令与种子使用 `zeroize` 在离开作用域时清零。

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use aisle_authz::RootKey;
use aisle_authz::keywrap;
use aisle_crypto::SecretSeed;
use minisign::{SecretKey, SecretKeyBox};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{CliError, CliResult};

const MAX_SECRET_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// 口令来源抽象：生产走 TTY 无回显输入，测试注入内存输入。
pub trait PasswordReader: Send + Sync {
    fn read_password(&self, prompt: &str) -> CliResult<Zeroizing<String>>;
}

impl<F> PasswordReader for F
where
    F: Fn(&str) -> CliResult<Zeroizing<String>> + Send + Sync,
{
    fn read_password(&self, prompt: &str) -> CliResult<Zeroizing<String>> {
        self(prompt)
    }
}

/// 生产口令读取器：优先 `/dev/tty` 无回显输入。
#[derive(Debug, Default, Clone, Copy)]
pub struct TtyPasswordReader;

impl PasswordReader for TtyPasswordReader {
    fn read_password(&self, prompt: &str) -> CliResult<Zeroizing<String>> {
        prompt_password(prompt).map(Zeroizing::new)
    }
}

/// 从 `/dev/tty` 无回显读取口令；没有控制终端时回退到 stdin。
pub fn prompt_password(prompt: &str) -> CliResult<String> {
    if let Ok(password) = rpassword::prompt_password(prompt) {
        return Ok(password);
    }

    eprint!("{prompt}");
    let _ = io::stderr().flush();

    // stdin 仍是终端时继续使用 rpassword 关闭回显。
    #[cfg(unix)]
    if unsafe { libc::isatty(libc::STDIN_FILENO) } == 1 {
        return rpassword::read_password().map_err(|e| {
            CliError::config(format!("无法从终端读取口令：{e}"))
        });
    }

    // 非交互管道：读取一行（调用方应明确通过管道传入，不会回显在终端上）。
    let mut line = Zeroizing::new(String::new());
    io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| CliError::config(format!("无法从 stdin 读取口令：{e}")))?;
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    if line.is_empty() {
        return Err(CliError::config("未读取到口令（输入为空）"));
    }
    Ok(std::mem::take(&mut *line))
}

/// 校验秘密文件权限：普通文件、非符号链接、权限严格 `0600`。
pub fn ensure_private_file(path: &Path) -> CliResult<()> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        CliError::config(format!("无法访问密钥文件 {}：{e}", path.display()))
    })?;
    if !meta.file_type().is_file() {
        return Err(CliError::config(format!(
            "密钥文件 {} 不是普通文件（拒绝符号链接或设备文件）",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(CliError::config(format!(
                "密钥文件 {} 权限为 {:04o}，必须为 0600；请执行 `chmod 600 {}` 后重试",
                path.display(),
                mode,
                path.display()
            )));
        }
    }
    Ok(())
}

/// 读取权限受控的秘密文件（非 `0600` 直接拒绝）。
pub fn read_private_file(path: &Path) -> CliResult<Vec<u8>> {
    ensure_private_file(path)?;
    let meta = fs::metadata(path)?;
    if meta.len() > MAX_SECRET_FILE_BYTES {
        return Err(CliError::config(format!(
            "密钥文件 {} 过大（{} 字节）",
            path.display(),
            meta.len()
        )));
    }
    fs::read(path).map_err(CliError::from)
}

/// 以 `0600` 权限原子写入秘密/密文文件。
pub fn write_secret_file(path: &Path, contents: &[u8]) -> CliResult<()> {
    keywrap::write_secret_file_atomic(path, contents)
        .map_err(|e| CliError::config(format!("写入密钥文件 {} 失败：{e}", path.display())))
}

/// 使用 age scrypt 口令解开 32 字节根种子；口令与明文返回对象都会清零。
pub fn decrypt_root_seed(ciphertext: &[u8], passphrase: &str) -> CliResult<SecretSeed> {
    keywrap::decrypt_seed_scrypt(ciphertext, passphrase).map_err(|e| match e {
        keywrap::KeywrapError::Decrypt => {
            CliError::config("根钥口令错误或 age 密文已损坏（未写出任何明文）")
        }
        other => CliError::config(format!("解开根钥失败：{other}")),
    })
}

/// 用口令包裹根种子并以 `0600` 原子写入指定路径。
pub fn encrypt_and_write_root_key(
    root: &RootKey,
    path: &Path,
    passphrase: &str,
) -> CliResult<()> {
    let mut seed = root
        .to_seed()
        .map_err(|e| CliError::config(format!("导出根种子失败：{e}")))?;
    let encrypted = keywrap::encrypt_seed_scrypt(seed.as_slice(), passphrase)
        .map_err(|e| CliError::config(format!("age 加密根钥失败：{e}")))?;
    seed.zeroize();
    write_secret_file(path, &encrypted)
}

/// 从 `0600` age 文件交互式解锁根钥；返回的 `RootKey` 不写盘。
pub fn unlock_root_key(path: &Path, reader: &dyn PasswordReader) -> CliResult<RootKey> {
    let ciphertext = read_private_file(path)?;
    let password = reader.read_password("请输入根钥文件口令： ")?;
    let seed = decrypt_root_seed(&ciphertext, password.as_str())?;
    RootKey::from_seed(seed.expose()).map_err(|e| CliError::config(format!("根钥种子无效：{e}")))
}

/// 读取开发者 Minisign 私钥（要求 `0600`，加密私钥的口令只交互读取）。
pub fn read_minisign_secret_key(
    path: &Path,
    reader: &dyn PasswordReader,
) -> CliResult<SecretKey> {
    let bytes = read_private_file(path)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| CliError::config(format!("Minisign 私钥 {} 不是有效文本", path.display())))?;
    let sk_box = SecretKeyBox::from_string(text)
        .map_err(|e| CliError::config(format!("解析 Minisign 私钥失败：{e}")))?;
    if let Ok(sk) = sk_box.clone().into_unencrypted_secret_key() {
        return Ok(sk);
    }
    let sk_box = SecretKeyBox::from_string(text)
        .map_err(|e| CliError::config(format!("重新解析 Minisign 私钥失败：{e}")))?;
    {
        let mut password = reader.read_password("请输入开发者 Minisign 私钥口令： ")?;
        let result = SecretKey::from_box(sk_box, Some(password.as_str().to_owned()))
            .map_err(|_| CliError::config("Minisign 私钥口令错误或私钥已损坏"));
        password.zeroize();
        result
    }
}

/// 生成治理短时证明（根钥签发的短时 Biscuit，URL-safe Base64）。
pub fn mint_governance_proof(
    root: &RootKey,
    ttl_secs: i64,
) -> CliResult<Zeroizing<String>> {
    use biscuit_auth::Biscuit;
    use biscuit_auth::builder::{fact, string};
    use biscuit_auth::builder_ext::BuilderExt;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let exp = now.saturating_add(ttl_secs.max(1) as u64);
    let proof = Biscuit::builder()
        .fact(fact("governance", &[string("root")]))
        .map_err(|e| CliError::config(format!("构造治理授权失败：{e}")))?
        .check_expiration_date(std::time::UNIX_EPOCH + std::time::Duration::from_secs(exp))
        .build(root.as_biscuit_private())
        .map_err(|e| CliError::config(format!("签发治理授权失败：{e}")))?;
    let encoded = aisle_authz::encode_token_base64(&proof)
        .map_err(|e| CliError::config(format!("编码治理授权失败：{e}")))?;
    Ok(Zeroizing::new(encoded))
}

/// 默认密钥存放目录（仅返回公开路径，不创建或读取文件）。
pub fn default_key_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".config")
        .join("aisle")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_file_permission_and_symlink_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        write_secret_file(&path, b"ciphertext").unwrap();
        assert!(ensure_private_file(&path).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(read_private_file(&path).is_err());
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(read_private_file(&path).unwrap(), b"ciphertext");
        let link = dir.path().join("link");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&path, &link).unwrap();
            assert!(ensure_private_file(&link).is_err());
        }
    }
}
