//! `aisle init` / `aisle join` 的公开网络描述与本地根钥落盘。
//!
//! 网络描述 JSON 只含公开字段（网络名、根公钥、group、成员数、ticket、引导地址），
//! 绝不写入根私钥或种子；根种子仅以 age 口令密文 `0600` 落盘。

use std::fs;
use std::path::{Path, PathBuf};

use aisle_authz::RootKey;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::cli::WrapMode;
use crate::error::{CliError, CliResult};
use crate::secrets::{self, PasswordReader};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkDescriptor {
    #[serde(alias = "network_name")]
    pub name: String,
    pub prefix: String,
    #[serde(alias = "root_public_key")]
    pub root_public_key_hex: String,
    #[serde(default = "default_group")]
    pub group: String,
    #[serde(default = "one")]
    pub member_count: u32,
    #[serde(default)]
    pub ticket: String,
    #[serde(default)]
    pub bootstrap: Vec<String>,
    pub created_at_unix: u64,
}

fn default_group() -> String {
    "default".into()
}
fn one() -> u32 {
    1
}

pub fn default_state_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("AISLE_STATE_DIR") {
        return PathBuf::from(dir);
    }
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME") {
        return PathBuf::from(xdg).join("aisle");
    }
    if let Some(home) = std::env::var_os("HOME") {
        return PathBuf::from(home).join(".local").join("state").join("aisle");
    }
    PathBuf::from(".aisle-state")
}

pub fn default_socket_path(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit.filter(|p| !p.as_os_str().is_empty()) {
        return p.to_path_buf();
    }
    if let Some(p) = std::env::var_os("AISLE_ADMIN_SOCKET").filter(|s| !s.is_empty()) {
        return PathBuf::from(p);
    }
    if let Some(p) = std::env::var_os("AISLE_SOCKET").filter(|s| !s.is_empty()) {
        return PathBuf::from(p);
    }
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR").filter(|s| !s.is_empty()) {
        return PathBuf::from(xdg).join("aisle").join("aisled.sock");
    }
    default_state_dir().join("aisled.sock")
}

pub fn ensure_private_dir(path: &Path) -> CliResult<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub struct InitOutput {
    pub descriptor: NetworkDescriptor,
    pub descriptor_path: PathBuf,
    pub root_key_path: PathBuf,
}

pub fn init_network(
    name: &str,
    prefix: Option<&str>,
    wrap: &WrapMode,
    state_dir: &Path,
    out: Option<&Path>,
    reader: &dyn PasswordReader,
) -> CliResult<InitOutput> {
    if !matches!(wrap, WrapMode::Password) {
        return Err(CliError::config(
            "当前仅支持 `--wrap password`（age scrypt 口令包裹）；硬件钥匙包裹请在有硬件令牌的机器上使用",
        ));
    }
    ensure_private_dir(state_dir)?;

    let mut password = reader.read_password("请设置网络根钥口令： ")?;
    let mut confirm = reader.read_password("请再次输入根钥口令确认： ")?;
    if password.as_str() != confirm.as_str() {
        return Err(CliError::config("两次输入的根钥口令不一致，未写入任何文件"));
    }
    if password.is_empty() {
        return Err(CliError::config("网络根钥口令不能为空"));
    }

    let root = RootKey::generate();
    let root_public_key_hex = root
        .public()
        .to_hex()
        .map_err(|e| CliError::config(format!("导出根公钥失败：{e}")))?;

    let root_key_path = state_dir.join("root-key.pass.age");
    secrets::encrypt_and_write_root_key(&root, &root_key_path, password.as_str())?;
    password.zeroize();
    confirm.zeroize();

    let mut random = [0u8; 16];
    getrandom::fill(&mut random)
        .map_err(|e| CliError::config(format!("生成网络 ticket 随机数失败：{e}")))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let descriptor = NetworkDescriptor {
        name: name.to_string(),
        prefix: prefix.unwrap_or("fd00::/64").to_string(),
        root_public_key_hex,
        group: default_group(),
        member_count: 1,
        ticket: format!("aisle:{}", hex::encode(random)),
        bootstrap: Vec::new(),
        created_at_unix: now,
    };

    let descriptor_path = out
        .map(Path::to_path_buf)
        .unwrap_or_else(|| state_dir.join("network.json"));
    let json = serde_json::to_vec_pretty(&descriptor)
        .map_err(|e| CliError::config(format!("序列化网络描述失败：{e}")))?;
    if let Some(parent) = descriptor_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    fs::write(&descriptor_path, json)?;

    Ok(InitOutput {
        descriptor,
        descriptor_path,
        root_key_path,
    })
}

pub fn read_network_descriptor(path: &Path) -> CliResult<NetworkDescriptor> {
    let text = fs::read_to_string(path)
        .map_err(|e| CliError::config(format!("读取网络描述 {} 失败：{e}", path.display())))?;
    let desc: NetworkDescriptor = serde_json::from_str(&text)
        .map_err(|e| CliError::config(format!("网络描述 JSON 格式错误：{e}")))?;
    if desc.name.trim().is_empty() || desc.root_public_key_hex.trim().is_empty() {
        return Err(CliError::config("网络描述缺少网络名或根公钥"));
    }
    Ok(desc)
}

pub fn read_member_token_base64(path: &Path) -> CliResult<Zeroizing<String>> {
    let bytes = secrets::read_private_file(path)?;
    if let Ok(text) = std::str::from_utf8(&bytes) {
        let trimmed = text.trim();
        if !trimmed.is_empty()
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/' | b'='))
        {
            return Ok(Zeroizing::new(trimmed.to_string()));
        }
    }
    if bytes.is_empty() {
        return Err(CliError::config("成员令牌文件为空"));
    }
    Ok(Zeroizing::new(URL_SAFE.encode(&bytes)))
}
