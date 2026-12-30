//! `cargo vendor --locked` 离线依赖包生成、打包与沙箱内接入。
//!
//! 产物是一个 tar.gz（存进 `iroh-blobs` 后其 BLAKE3 写进 `vendor_blob_hash`），
//! 内含 `vendor/` 目录与一份 Cargo 标准 `.cargo/config.toml`。沙箱内直接解包到
//! 源码工作树根，构建命令带 `--locked --frozen` 就能完全离线编译。
//!
//! 打包不用 `cargo package`（会改写 `Cargo.toml` 且剥掉 workspace 配置），而是
//! 直接归档 `cargo vendor` 的输出目录。

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::{Error, Result};

/// vendor 包内的 `vendor/` 目录名。
pub const VENDOR_DIR: &str = "vendor";

/// 一次 `cargo vendor` 的结果。
pub struct VendoredBundle {
    /// 打包好的 `.tar.gz`。
    pub archive_path: PathBuf,
    /// `cargo vendor` 生成的 `.cargo/config.toml` 内容。
    pub cargo_config: String,
}

/// 在 `source_dir` 上执行 `cargo vendor --locked`，生成 vendor 目录并打包。
///
/// `out_dir` 下会写出 `vendor.tar.gz`。成功后会删除 `source_dir/vendor`，不污染源码树。
pub fn vendor_and_pack(
    cargo_program: &str,
    source_dir: &Path,
    out_dir: &Path,
) -> Result<VendoredBundle> {
    std::fs::create_dir_all(out_dir)?;
    let vendor_dir = source_dir.join(VENDOR_DIR);
    if vendor_dir.exists() {
        std::fs::remove_dir_all(&vendor_dir)?;
    }
    let output = Command::new(cargo_program)
        .arg("vendor")
        .arg("--locked")
        // 传相对路径 ./vendor，保证 cargo 输出的 directory 是相对路径，跨机器可解包。
        .arg(format!("./{VENDOR_DIR}"))
        .current_dir(source_dir)
        .env("CARGO_TERM_COLOR", "never")
        .output()
        .map_err(|e| Error::Vendor(format!("无法启动 `{cargo_program} vendor`: {e}")))?;
    if !output.status.success() {
        return Err(Error::Command {
            command: format!("{cargo_program} vendor --locked {VENDOR_DIR}"),
            code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    // cargo vendor 把接入配置打印到 stdout。
    let cargo_config = String::from_utf8_lossy(&output.stdout).to_string();
    if cargo_config.trim().is_empty() {
        // 无依赖的项目：cargo 只在 stderr 提示无依赖可 vendor，stdout 为空。
        // 我们写入一份标准 source replacement 配置，目录仍指向 ./vendor（可能为空）。
        std::fs::create_dir_all(&vendor_dir)?;
    }
    let config = if cargo_config.trim().is_empty() {
        "[source.crates-io]\nreplace-with = \"vendored-sources\"\n\n[source.vendored-sources]\ndirectory = \"./vendor\"\n".to_string()
    } else {
        // 把 directory 统一固定为相对路径 ./vendor，绝不把宿主机绝对路径打进归档。
        normalize_vendor_directory(&cargo_config)
    };
    let archive_path = out_dir.join("vendor.tar.gz");
    pack_vendor_dir(source_dir, &vendor_dir, &config, &archive_path)?;
    // 清理源目录里的 vendor（已进入归档）。
    if vendor_dir.exists() {
        std::fs::remove_dir_all(&vendor_dir)?;
    }
    Ok(VendoredBundle {
        archive_path,
        cargo_config: config,
    })
}

/// 把 `vendor/` 目录 + Cargo 标准 `.cargo/config.toml` 打成 tar.gz。
fn pack_vendor_dir(
    _source_dir: &Path,
    vendor_dir: &Path,
    cargo_config: &str,
    archive_path: &Path,
) -> Result<()> {
    let file = std::fs::File::create(archive_path)?;
    let enc = flate2::write::GzEncoder::new(file, flate2::Compression::default());
    let mut tar = tar::Builder::new(enc);
    // 写入 vendor/ 目录（相对路径，不嵌宿主绝对路径）。
    if vendor_dir.exists() {
        tar.append_dir_all(VENDOR_DIR, vendor_dir)?;
    } else {
        tar.append_dir(VENDOR_DIR, Path::new(VENDOR_DIR))?;
    }
    // 写入 .cargo/config.toml。
    let config_bytes = cargo_config.as_bytes();
    let mut header = tar::Header::new_gnu();
    header.set_size(config_bytes.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar.append_data(&mut header, ".cargo/config.toml", config_bytes)?;
    let enc = tar.into_inner()?;
    enc.finish()?;
    Ok(())
}

/// 把 `.cargo/config.toml` 里的 `directory` 规范为 `"./vendor"`，去掉相对 vendor 目录参数等宿主相关项。
pub fn normalize_vendor_directory(raw: &str) -> String {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("directory") && trimmed.contains('=') {
            out.push("directory = \"./vendor\"".to_string());
        } else {
            out.push(line.to_string());
        }
    }
    out.join("\n") + "\n"
}

/// 将 vendor tar.gz 解到沙箱工作树根（不覆盖已有 `Cargo.toml`）。
///
/// 拒绝任何逃出工作树根的绝对路径或 `..` 路径（防路径穿越）。
pub fn unpack_vendor(archive: &Path, worktree: &Path) -> Result<()> {
    let file = std::fs::File::open(archive)?;
    let dec = flate2::read::GzDecoder::new(file);
    let mut tar = tar::Archive::new(dec);
    for entry in tar.entries()? {
        let mut entry = entry?;
        let rel = entry.path()?.into_owned();
        if rel.is_absolute()
            || rel
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::RootDir))
        {
            return Err(Error::Vendor(format!(
                "vendor 包含不安全路径 `{}`",
                rel.display()
            )));
        }
        // 只允许 vendor/ 与 .cargo/ 下的内容。
        let first = rel.components().next().map(|c| c.as_os_str().to_string_lossy().to_string());
        if !matches!(first.as_deref(), Some("vendor") | Some(".cargo")) {
            return Err(Error::Vendor(format!(
                "vendor 归档包含非允许路径 `{}`",
                rel.display()
            )));
        }
        let dest = worktree.join(&rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        entry.unpack(&dest)?;
    }
    // 确认 .cargo/config.toml 存在。
    let cfg = worktree.join(".cargo/config.toml");
    if !cfg.exists() {
        return Err(Error::Vendor(
            "vendor 解包后缺少 .cargo/config.toml".into(),
        ));
    }
    Ok(())
}

/// 读取 vendor tar.gz 里的 `.cargo/config.toml` 文本（测试断言用）。
pub fn read_vendor_config(archive: &Path) -> Result<String> {
    let file = std::fs::File::open(archive)?;
    let dec = flate2::read::GzDecoder::new(file);
    let mut tar = tar::Archive::new(dec);
    for entry in tar.entries()? {
        let mut entry = entry?;
        let rel = entry.path()?.into_owned();
        if rel == Path::new(".cargo/config.toml") {
            let mut s = String::new();
            entry.read_to_string(&mut s)?;
            return Ok(s);
        }
    }
    Err(Error::Vendor("vendor 归档中缺少 .cargo/config.toml".into()))
}
