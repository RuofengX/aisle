//! `aisle app publish` 的 Compose 解析、发布描述生成与 Minisign 签名。
//!
//! 不依赖 `aisle-publish` 重型构建链：这里用 `serde_yaml_ng` 做强类型最小校验，
//! 使用标准 `minisign` 0.11（Ed25519 + 预哈希）对规范 JSON 描述签名。

use std::collections::BTreeSet;
use std::io::Cursor;
use std::path::{Path, PathBuf};

use minisign::{KeyAlgorithm, KeyPair, PublicKey, PublicKeyBox, SecretKey};
use serde::Serialize;
use serde_yaml_ng::{Mapping, Value};

use crate::error::{CliError, CliResult};
use crate::secrets::{self, PasswordReader};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCompose {
    pub app_id: String,
    pub services: Vec<String>,
    pub requested_capabilities: Vec<String>,
    pub compose_json: Vec<u8>,
}

fn as_mapping<'a>(v: &'a Value, what: &str) -> CliResult<&'a Mapping> {
    v.as_mapping()
        .ok_or_else(|| CliError::config(format!("{what} 必须是 mapping")))
}

fn string_list(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_sequence)
        .map(|seq| seq.iter().filter_map(Value::as_str).map(str::to_string).collect())
        .unwrap_or_default()
}

/// 解析并校验 Compose 文件（`services` 非空、每个服务有明确运行来源）。
pub fn parse_compose(input: &str) -> CliResult<ParsedCompose> {
    let value: Value = serde_yaml_ng::from_str(input)
        .map_err(|e| CliError::config(format!("compose.yaml 不是合法 YAML：{e}")))?;
    let root = as_mapping(&value, "compose 顶层")?;
    let services_val = root
        .get(Value::from("services"))
        .ok_or_else(|| CliError::config("compose.yaml 缺少 `services` 字段"))?;
    let services_map = as_mapping(services_val, "`services`")?;
    if services_map.is_empty() {
        return Err(CliError::config("compose.yaml 的 `services` 不能为空"));
    }

    let mut names = Vec::new();
    let mut capabilities = BTreeSet::new();
    for (name_val, body) in services_map {
        let name = name_val
            .as_str()
            .ok_or_else(|| CliError::config("服务名必须是字符串"))?;
        if name.is_empty()
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(CliError::config(format!(
                "服务名 `{name}` 不合法（只允许字母数字、`-`、`_`）"
            )));
        }
        let map = as_mapping(body, &format!("services.{name}"))?;
        let x_aisle = map.get(Value::from("x-aisle"));
        if let Some(ext) = x_aisle {
            let ext_map = as_mapping(ext, &format!("services.{name}.x-aisle"))?;
            let source = ext_map
                .get(Value::from("source"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if source.trim().is_empty() {
                return Err(CliError::config(format!(
                    "services.{name}.x-aisle.source 不能为空"
                )));
            }
            if let Some(caps_val) = ext_map.get(Value::from("capabilities")) {
                let caps = as_mapping(caps_val, &format!("services.{name}.x-aisle.capabilities"))?;
                for (field, prefix) in [
                    ("db", "db"),
                    ("kv", "kv"),
                    ("services", "services"),
                    ("files", "files"),
                    ("net", "net"),
                ] {
                    for item in string_list(caps.get(Value::from(field))) {
                        capabilities.insert(format!("{prefix}:{item}"));
                    }
                }
            }
        }
        let has_origin = x_aisle.is_some()
            || map.get(Value::from("image")).is_some()
            || map.get(Value::from("build")).is_some()
            || map.get(Value::from("command")).is_some();
        if !has_origin {
            return Err(CliError::config(format!(
                "services.{name} 缺少运行来源（`x-aisle.source`、`image`、`build` 或 `command`）"
            )));
        }
        names.push(name.to_string());
    }

    let app_id = root
        .get(Value::from("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| names[0].clone());

    let compose_json = serde_json::to_vec(
        &serde_json::to_value(&value).map_err(|e| CliError::config(format!("YAML 转 JSON 失败：{e}")))?,
    )
    .map_err(|e| CliError::config(format!("序列化 compose JSON 失败：{e}")))?;

    Ok(ParsedCompose {
        app_id,
        services: names,
        requested_capabilities: capabilities.into_iter().collect(),
        compose_json,
    })
}

/// 与发布线格式一致的固定字段描述（顺序固定，签名的就是这份字节）。
#[derive(Debug, Clone, Serialize, serde::Deserialize, PartialEq, Eq)]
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

/// 生成官方 Git bundle 并返回 `(bundle 路径, commit_oid, bundle BLAKE3 hex)`。
///
/// 安全红线：必须是真实 Git 仓库、存在已提交 HEAD、已跟踪文件无未提交修改；bundle 存放在
/// `<repo_top>/.git/aisle-publish/` 下并通过 `git bundle verify` 自检，绝不把假哈希写进签名描述。
pub fn create_source_bundle(compose_path: &Path) -> CliResult<(PathBuf, String, String)> {
    let dir = compose_path.parent().unwrap_or_else(|| Path::new("."));
    let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
    let dir = dir.canonicalize().map_err(|e| CliError::config(format!("无法解析源码目录 {}：{e}", dir.display())))?;
    let git_out = |args: &[&str]| -> CliResult<std::process::Output> {
        std::process::Command::new("git")
            .arg("-C").arg(&dir).args(args)
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .map_err(|e| CliError::config(format!("无法运行 git：{e}")))
    };
    let inside = git_out(&["rev-parse", "--show-toplevel"])?;
    if !inside.status.success() {
        return Err(CliError::config("源码发布必须在已提交的 Git 仓库中（bundle 以 commit 为准，不做目录 rsync）"));
    }
    let top = PathBuf::from(String::from_utf8_lossy(&inside.stdout).trim().to_string());
    let dirty = git_out(&["status", "--porcelain", "--untracked-files=no"])?;
    if !dirty.stdout.is_empty() {
        return Err(CliError::config("Git 工作区存在未提交的已跟踪文件改动：请先 commit，再运行 `aisle app publish`"));
    }
    let head_out = git_out(&["rev-parse", "HEAD"])?;
    if !head_out.status.success() {
        return Err(CliError::config("Git 仓库还没有任何 commit，无法生成源码 bundle"));
    }
    let commit_oid = String::from_utf8_lossy(&head_out.stdout).trim().to_string();
    if commit_oid.len() != 40 || !commit_oid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CliError::config("无法解析有效的 40 位 Git commit OID"));
    }
    let bundle_dir = top.join(".git").join("aisle-publish");
    std::fs::create_dir_all(&bundle_dir)?;
    let bundle_path = bundle_dir.join(format!("{commit_oid}.bundle"));
    let create = std::process::Command::new("git")
        .arg("-C").arg(&top)
        .arg("bundle").arg("create").arg(&bundle_path).arg("HEAD")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .map_err(|e| CliError::config(format!("git bundle create 失败：{e}")))?;
    if !create.status.success() {
        return Err(CliError::config(format!("git bundle create 失败：{}", String::from_utf8_lossy(&create.stderr))));
    }
    let verify = std::process::Command::new("git")
        .arg("-C").arg(&top)
        .arg("bundle").arg("verify").arg(&bundle_path)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .map_err(|e| CliError::config(format!("git bundle verify 失败：{e}")))?;
    if !verify.status.success() {
        return Err(CliError::config("生成的源码 bundle 未通过 `git bundle verify`"));
    }
    let bytes = std::fs::read(&bundle_path)?;
    let hash = blake3::hash(&bytes).to_hex().to_string();
    Ok((bundle_path, commit_oid, hash))
}

pub fn build_release_descriptor(
    compose: &ParsedCompose,
    compose_path: &Path,
) -> CliResult<ReleaseDescriptor> {
    let (_path, commit_oid, source_blob_hash) = create_source_bundle(compose_path)?;
    let build_digest = blake3::hash(
        [compose.app_id.as_bytes(), b"\0", source_blob_hash.as_bytes()].concat().as_slice(),
    )
    .to_hex()
    .to_string();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .max(1);
    Ok(ReleaseDescriptor {
        format_version: 1,
        app_id: compose.app_id.clone(),
        version: "0.1.0".into(),
        revision_seq: now,
        commit_oid,
        source_blob_hash,
        vendor_blob_hash: None,
        build_digest,
        requested_capabilities: compose.requested_capabilities.clone(),
    })
}


pub struct SignedPublish {
    pub source_bundle_path: PathBuf,
    pub descriptor: ReleaseDescriptor,
    pub descriptor_json: Vec<u8>,
    pub minisig: String,
    pub public_key_hex: String,
    pub compose_json: Vec<u8>,
}

/// 读取 `0600` Minisign 私钥并用交互口令解锁，对发布描述做标准 Minisign Ed25519 签名。
pub fn sign_compose_publish(
    compose_path: &Path,
    key_path: &Path,
    reader: &dyn PasswordReader,
) -> CliResult<SignedPublish> {
    let text = std::fs::read_to_string(compose_path).map_err(|e| {
        CliError::config(format!("无法读取编排文件 {}：{e}", compose_path.display()))
    })?;
    let compose = parse_compose(&text)?;
    let (source_bundle_path, commit_oid, source_blob_hash) = create_source_bundle(compose_path)?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs().max(1);
    let descriptor = ReleaseDescriptor {
        format_version: 1,
        app_id: compose.app_id.clone(),
        version: "0.1.0".into(),
        revision_seq: now,
        commit_oid,
        source_blob_hash: source_blob_hash.clone(),
        vendor_blob_hash: None,
        build_digest: blake3::hash([compose.app_id.as_bytes(), b"\0", source_blob_hash.as_bytes()].concat().as_slice()).to_hex().to_string(),
        requested_capabilities: compose.requested_capabilities.clone(),
    };
    let descriptor_json = serde_json::to_vec(&descriptor)
        .map_err(|e| CliError::config(format!("序列化发布描述失败：{e}")))?;

    let sk = secrets::read_minisign_secret_key(key_path, reader)?;
    let mut out = sign_bytes_with_key(&descriptor_json, &compose.compose_json, sk)
        .map_err(|e| CliError::config(format!("Minisign 签名失败：{e}")))?;
    out.source_bundle_path = source_bundle_path;
    Ok(out)
}

fn sign_bytes_with_key(
    descriptor_json: &[u8],
    compose_json: &[u8],
    sk: SecretKey,
) -> Result<SignedPublish, String> {
    let pk = PublicKey::from_secret_key(&sk).map_err(|e| e.to_string())?;
    let sig_box = minisign::sign(
        Some(&pk),
        &sk,
        &mut Cursor::new(descriptor_json),
        None,
        None,
    )
    .map_err(|e| e.to_string())?;

    // 本地自验，确认签名与公钥确实匹配后才发往 aisled。
    minisign::verify(
        &pk,
        &sig_box,
        &mut Cursor::new(descriptor_json),
        true,
        false,
        false,
    )
    .map_err(|e| format!("签名自验失败：{e}"))?;

    let pk_bytes = pk.to_bytes();
    let key_bytes = &pk_bytes[pk_bytes.len().saturating_sub(32)..];
    let public_key_hex = hex::encode(key_bytes);
    let minisig = sig_box.into_string();

    // 仅解析调用方在内存中临时组装描述字段使用，避免未使用字段告警。
    let descriptor: ReleaseDescriptor = serde_json::from_slice(descriptor_json)
        .map_err(|e| format!("解析已签名描述失败：{e}"))?;

    Ok(SignedPublish {
        source_bundle_path: PathBuf::new(),
        descriptor,
        descriptor_json: descriptor_json.to_vec(),
        minisig,
        public_key_hex,
        compose_json: compose_json.to_vec(),
    })
}

/// 生成加密的开发者 Minisign Ed25519 私钥（`0600`）与公钥文件。
pub fn generate_minisign_key_files(
    secret_key_path: &Path,
    public_key_path: &Path,
    password: &str,
) -> CliResult<String> {
    let kp = KeyPair::generate_encrypted_keypair(KeyAlgorithm::Ed25519, Some(password.to_string()))
        .map_err(|e| CliError::config(format!("生成 Minisign 密钥失败：{e}")))?;
    let sk_box = kp
        .sk
        .to_box(Some("aisle developer release key"))
        .map_err(|e| CliError::config(format!("序列化私钥失败：{e}")))?
        .into_string();
    let pk_box = kp
        .pk
        .to_box()
        .map_err(|e| CliError::config(format!("序列化公钥失败：{e}")))?
        .into_string();

    secrets::write_secret_file(secret_key_path, sk_box.as_bytes())?;
    write_public_file(public_key_path, pk_box.as_bytes())?;
    let pk_bytes = kp.pk.to_bytes();
    Ok(hex::encode(&pk_bytes[pk_bytes.len().saturating_sub(32)..]))
}

fn write_public_file(path: &Path, bytes: &[u8]) -> CliResult<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))?;
    }
    Ok(())
}

/// 解析公钥文件并返回（公钥 hex, 规范化公钥盒文本）。
pub fn read_minisign_public_key(path: &Path) -> CliResult<(String, String)> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| CliError::config(format!("读取公钥 {} 失败：{e}", path.display())))?;
    let pk_box = PublicKeyBox::from_string(&text)
        .map_err(|e| CliError::config(format!("公钥盒格式错误：{e}")))?;
    let pk = PublicKey::from_box(pk_box)
        .map_err(|e| CliError::config(format!("解析 Minisign 公钥失败：{e}")))?;
    let bytes = pk.to_bytes();
    let hex_key = hex::encode(&bytes[bytes.len().saturating_sub(32)..]);
    let canonical_box = pk
        .to_box()
        .map_err(|e| CliError::config(format!("导出公钥盒失败：{e}")))?
        .into_string();
    Ok((hex_key, canonical_box))
}

#[cfg(test)]
mod git_bundle_tests {
    use super::*;

    fn git(dir: &Path, args: &[&str]) {
        let out = std::process::Command::new("git").args(args).current_dir(dir).output().unwrap();
        assert!(out.status.success(), "git {:?}: {}", args, String::from_utf8_lossy(&out.stderr));
    }

    #[test]
    fn real_git_bundle_hash_and_dirty_worktree_rejection() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-q"]);
        git(repo, &["config", "user.email", "dev@aisle.local"]);
        git(repo, &["config", "user.name", "dev"]);
        let compose = "name: demo\nservices:\n  api:\n    command: [\"./api\"]\n    x-aisle:\n      source: \"./\"\n";
        std::fs::write(repo.join("compose.yaml"), compose).unwrap();
        git(repo, &["add", "compose.yaml"]);
        git(repo, &["commit", "-qm", "c1"]);
        let (bundle, oid, hash) = create_source_bundle(&repo.join("compose.yaml")).unwrap();
        assert!(bundle.exists());
        assert_eq!(oid.len(), 40);
        assert_eq!(blake3::hash(&std::fs::read(bundle).unwrap()).to_hex().to_string(), hash);
        // 已跟踪文件脏修改拒绝。
        std::fs::write(repo.join("compose.yaml"), compose.replace("demo", "demo2")).unwrap();
        assert!(create_source_bundle(&repo.join("compose.yaml")).is_err());
    }
}
