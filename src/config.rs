//! 状态目录与配置。

use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::identity::NodeKeys;

/// 缺省状态目录名。
pub const APP_DIR: &str = "aisle";

/// 状态目录。所有落盘文件都在这里，路径集中一处。
#[derive(Clone, Debug)]
pub struct Paths {
    pub dir: PathBuf,
}

impl Paths {
    /// 解析状态目录。参数优先，其次环境变量 AISLE_DIR，最后缺省目录。
    pub fn resolve(arg: Option<PathBuf>) -> Self {
        let dir = match arg {
            Some(path) => path,
            None => default_dir(),
        };
        Self { dir }
    }

    pub fn node_key(&self) -> PathBuf { self.dir.join("node.key") }
    pub fn membership(&self) -> PathBuf { self.dir.join("membership.bin") }
    pub fn trust(&self) -> PathBuf { self.dir.join("trust.bin") }
    pub fn config(&self) -> PathBuf { self.dir.join("config.toml") }

    pub fn ensure(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.dir)
    }
}

fn default_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("AISLE_DIR") {
        return PathBuf::from(dir);
    }
    match std::env::var_os("HOME") {
        Some(home) => PathBuf::from(home).join(".local/share").join(APP_DIR),
        None => PathBuf::from(".").join(APP_DIR),
    }
}

/// 配置。落盘格式是 TOML，人能直接改。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    pub network: String,
    pub name: String,
    #[serde(default = "default_listen")]
    pub listen: Vec<SocketAddr>,
    #[serde(default)]
    pub seed: Vec<SocketAddr>,
    #[serde(default = "default_probe_secs")]
    pub probe_interval_secs: u64,
}

fn default_listen() -> Vec<SocketAddr> {
    vec!["0.0.0.0:7777".parse().expect("常量地址")]
}

fn default_probe_secs() -> u64 {
    10
}

impl Default for Config {
    fn default() -> Self {
        Self {
            network: String::new(),
            name: String::new(),
            listen: default_listen(),
            seed: Vec::new(),
            probe_interval_secs: default_probe_secs(),
        }
    }
}

impl Config {
    pub fn load(paths: &Paths) -> std::io::Result<Self> {
        let text = std::fs::read_to_string(paths.config())?;
        toml::from_str(&text).map_err(invalid)
    }

    pub fn store(&self, paths: &Paths) -> std::io::Result<()> {
        let text = toml::to_string_pretty(self).map_err(invalid)?;
        std::fs::write(paths.config(), text)
    }
}

fn invalid<E: std::fmt::Display>(err: E) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, err.to_string())
}

/// 读二进制状态文件，格式是 postcard。
pub fn read_bin<T: DeserializeOwned>(path: &Path) -> std::io::Result<T> {
    let raw = std::fs::read(path)?;
    postcard::from_bytes(&raw).map_err(invalid)
}

/// 写二进制状态文件，格式是 postcard。
pub fn write_bin<T: Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    let raw = postcard::to_allocvec(value).map_err(invalid)?;
    std::fs::write(path, raw)
}

/// 写秘密文件。unix 下权限收到 0600。
pub fn write_secret(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::File::create(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// 读节点密钥。
pub fn load_keys(paths: &Paths) -> std::io::Result<NodeKeys> {
    let raw = std::fs::read(paths.node_key())?;
    let array: [u8; 64] = raw
        .as_slice()
        .try_into()
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "node.key 长度不是 64 字节"))?;
    Ok(NodeKeys::from_bytes(&array))
}
