//! 发布者信任集加载与 Minisign Ed25519 预哈希验签（fail-closed）。
//!
//! 信任来源（每次请求实时合并，支持运维免重启增删公钥）：
//! 1. `config.json` 的 `trusted_publisher_keys`（64 位公钥 hex 或标准 Minisign 公钥盒文本）；
//! 2. `<state_dir>/trusted_publishers.json`（必须是非符号链接的普通文件、权限 `0600`、属主为当前 euid、
//!    内容 JSON 字符串数组；不存在视为空；存在但不合规一律拒绝而非忽略）。
//!
//! 验签绑定完整 32 字节公钥体而非 8 字节短 keynum：从 `.minisig` 取 keynum 与候选公钥体拼成
//! Minisign `PublicKey` 后用 `minisign::verify(..., allow_legacy = false)` 做完整预哈希 Ed25519
//! 验签，只有候选公钥体本身能验证通过才返回该公钥。

use std::collections::BTreeSet;
use std::io::Cursor;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use aisle_publish::signing::ReleaseKey;
use minisign::{KeyAlgorithm, PublicKey, PublicKeyBox, SignatureBox};
use tonic::Status;

pub const TRUST_FILE_NAME: &str = "trusted_publishers.json";

fn parse_key_entry(entry: &str) -> Result<[u8; 32], Status> {
    let s = entry.trim();
    if s.is_empty() {
        return Err(Status::invalid_argument("受信任公钥项不能为空"));
    }
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = hex::decode(s)
            .map_err(|e| Status::invalid_argument(format!("受信任公钥 hex 解码失败: {e}")))?;
        return <[u8; 32]>::try_from(bytes.as_slice())
            .map_err(|_| Status::invalid_argument("受信任公钥 hex 必须解码为 32 字节"));
    }
    let pk_box = PublicKeyBox::from_string(s)
        .map_err(|e| Status::invalid_argument(format!("解析 Minisign 公钥盒失败: {e}")))?;
    let pk = PublicKey::from_box(pk_box)
        .map_err(|e| Status::invalid_argument(format!("解析 Minisign 公钥失败: {e}")))?;
    if pk.algorithm() != KeyAlgorithm::Ed25519 {
        return Err(Status::invalid_argument("受信任公钥必须是 Ed25519 公钥"));
    }
    Ok(ReleaseKey::from_minisign(&pk).0)
}

fn load_trust_file(state_dir: &Path, set: &mut BTreeSet<[u8; 32]>) -> Result<(), Status> {
    let path = state_dir.join(TRUST_FILE_NAME);
    let md = match std::fs::symlink_metadata(&path) {
        Ok(md) => md,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(Status::permission_denied(format!(
                "读取受信任公钥文件 {} 元数据失败: {e}",
                path.display()
            )))
        }
    };
    if md.file_type().is_symlink() || !md.file_type().is_file() {
        return Err(Status::permission_denied(format!(
            "受信任公钥文件 {} 必须是普通文件（不允许符号链接）",
            path.display()
        )));
    }
    let mode = md.permissions().mode() & 0o777;
    if mode != 0o600 {
        return Err(Status::permission_denied(format!(
            "受信任公钥文件 {} 权限必须为 0600，当前为 {mode:04o}",
            path.display()
        )));
    }
    if md.uid() != unsafe { libc::geteuid() } {
        return Err(Status::permission_denied(format!(
            "受信任公钥文件 {} 属主必须是当前运行用户",
            path.display()
        )));
    }
    let raw = std::fs::read(&path)
        .map_err(|e| Status::permission_denied(format!("读取受信任公钥文件失败: {e}")))?;
    let items: Vec<String> = serde_json::from_slice(&raw).map_err(|e| {
        Status::permission_denied(format!("受信任公钥文件 {} 必须是 JSON 字符串数组: {e}", path.display()))
    })?;
    for item in &items {
        let key = parse_key_entry(item).map_err(|e| {
            Status::permission_denied(format!("受信任公钥文件含非法公钥项: {}", e.message()))
        })?;
        set.insert(key);
    }
    Ok(())
}

/// 合并 config 与磁盘文件中的当前受信任 32 字节公钥集合（每次调用实时读取磁盘）。
pub fn trusted_key_set(state_dir: &Path, config_keys: &[String]) -> Result<BTreeSet<[u8; 32]>, Status> {
    let mut set = BTreeSet::new();
    for item in config_keys {
        set.insert(parse_key_entry(item)?);
    }
    load_trust_file(state_dir, &mut set)?;
    Ok(set)
}

/// 用受信任公钥集合对原始描述字节做 Minisign Ed25519 预哈希验签（`allow_legacy = false`）。
///
/// 成功返回签名者的 32 字节公钥体；任何解析失败、未受信任或签名不匹配都返回非 OK `Status`，
/// 调用方在此之前绝不执行 git bundle、构建或拉起进程。
pub fn verify_publisher_signature(
    state_dir: &Path,
    config_keys: &[String],
    descriptor_bytes: &[u8],
    minisig_text: &str,
) -> Result<[u8; 32], Status> {
    let sig_box = SignatureBox::from_string(minisig_text.trim())
        .map_err(|e| Status::unauthenticated(format!("解析 Minisign .minisig 签名失败: {e}")))?;
    if sig_box.algorithm() != KeyAlgorithm::Ed25519 {
        return Err(Status::unauthenticated("只接受 Minisign Ed25519 签名"));
    }
    if !sig_box.is_prehashed() {
        return Err(Status::unauthenticated("拒绝旧版非预哈希 Minisign 签名（allow_legacy=false）"));
    }
    let trusted = trusted_key_set(state_dir, config_keys)?;
    if trusted.is_empty() {
        return Err(Status::permission_denied(
            "本机未配置任何受信任的发布者公钥（请在 config trusted_publisher_keys 或 state_dir/trusted_publishers.json 配置 32 字节公钥 hex）",
        ));
    }

    for raw_key in &trusted {
        // PublicKey::from_bytes 布局：2 字节算法标识 "Ed" + 8 字节 keynum + 32 字节公钥体。
        let mut pk_bytes = Vec::with_capacity(42);
        pk_bytes.extend_from_slice(b"Ed");
        pk_bytes.extend_from_slice(sig_box.keynum());
        pk_bytes.extend_from_slice(raw_key);
        let Ok(pk) = PublicKey::from_bytes(&pk_bytes) else { continue };
        if pk.algorithm() != KeyAlgorithm::Ed25519 || ReleaseKey::from_minisign(&pk).0 != *raw_key {
            continue;
        }
        // quiet=true, output=false, allow_legacy=false（第 6 个参数拒绝非预哈希旧签名）。
        if minisign::verify(&pk, &sig_box, Cursor::new(descriptor_bytes), true, false, false).is_ok() {
            return Ok(*raw_key);
        }
    }

    Err(Status::unauthenticated(
        "Minisign 签名与所有受信任发布公钥均不匹配（公钥未受信任或描述/签名已被篡改）",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use minisign::{KeyPair, SecretKey};
    use std::os::unix::fs::PermissionsExt;

    fn sign_with(sk: &SecretKey, pk: &PublicKey, data: &[u8]) -> String {
        minisign::sign(Some(pk), sk, &mut Cursor::new(data), None, None)
            .unwrap()
            .into_string()
    }

    #[test]
    fn verifies_hex_and_box_trust_and_dynamic_file_updates() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let kp = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
        let other = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
        let raw_hex = hex::encode(ReleaseKey::from_minisign(&kp.pk).0);
        let pk_box = kp.pk.to_box().unwrap().into_string();

        let data = b"{\"hello\":\"world\"}";
        let sig = sign_with(&kp.sk, &kp.pk, data);

        // 初始只有 config 中的 hex 公钥。
        let cfg_keys = vec![raw_hex.clone()];
        let got = verify_publisher_signature(dir.path(), &cfg_keys, data, &sig).unwrap();
        assert_eq!(got, ReleaseKey::from_minisign(&kp.pk).0);

        // config 中公钥盒文本也可以。
        verify_publisher_signature(dir.path(), &[pk_box], data, &sig).unwrap();

        // 未在信任集里的另一把钥匙拒绝。
        let other_sig = sign_with(&other.sk, &other.pk, data);
        assert!(verify_publisher_signature(dir.path(), &cfg_keys, data, &other_sig).is_err());
        // 篡改数据字节拒绝。
        assert!(verify_publisher_signature(dir.path(), &cfg_keys, b"{\"hello\":\"evil\"}", &sig).is_err());

        // 运行时动态写入 0600 trusted_publishers.json 后无需改 config 立即生效。
        let trust_path = dir.path().join(TRUST_FILE_NAME);
        std::fs::write(&trust_path, serde_json::to_vec(&vec![hex::encode(ReleaseKey::from_minisign(&other.pk).0)]).unwrap()).unwrap();
        std::fs::set_permissions(&trust_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        verify_publisher_signature(dir.path(), &[], data, &other_sig).unwrap();

        // 非 0600 权限拒绝（fail-closed）。
        std::fs::set_permissions(&trust_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(verify_publisher_signature(dir.path(), &cfg_keys, data, &sig).is_err());
        std::fs::set_permissions(&trust_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        // 符号链接拒绝。
        std::fs::remove_file(&trust_path).unwrap();
        let target = dir.path().join("elsewhere.json");
        std::fs::write(&target, b"[]").unwrap();
        std::os::unix::fs::symlink(&target, &trust_path).unwrap();
        assert!(verify_publisher_signature(dir.path(), &cfg_keys, data, &sig).is_err());

        // 空信任集明确拒绝。
        std::fs::remove_file(&trust_path).unwrap();
        let err = verify_publisher_signature(dir.path(), &[], data, &sig).unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }
}
