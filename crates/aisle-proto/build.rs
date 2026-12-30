//! 用 `tonic-prost-build` 0.14.11 从仓库 `proto/` 生成 gRPC 与消息代码。
//!
//! 本 crate 不自造 proto 编译器或 IDL：只是调用官方构建器。`protoc` 通过
//! `protoc-bin-vendored` 提供，保证不预装 protobuf-compiler 的机器也能构建。

use std::path::{Path, PathBuf};

fn collect_proto_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let mut entries = std::fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
    entries.sort_by_key(|e| e.path());
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            collect_proto_files(&path, out)?;
        } else if path.extension().is_some_and(|ext| ext == "proto") {
            out.push(path);
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_dir =
        PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").ok_or("CARGO_MANIFEST_DIR not set")?);
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .ok_or("crates/aisle-proto should sit two levels below repo root")?;
    let proto_root = repo_root.join("proto");

    // 全部 .proto 都以 `proto/` 为根目录，自动收集所有子目录，保留 import 路径。
    let mut protos = Vec::new();
    collect_proto_files(&proto_root, &mut protos)?;
    protos.sort();

    for proto in &protos {
        println!("cargo:rerun-if-changed={}", proto.display());
    }
    println!("cargo:rerun-if-changed={}", proto_root.display());

    // 不依赖系统 PATH 中的 protoc。
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    let protoc_include = protoc_bin_vendored::include_path()?;

    let mut config = tonic_prost_build::Config::new();
    config.protoc_executable(protoc);
    config.protoc_arg(format!("-I{}", protoc_include.display()));
    config.btree_map([".aisle"]);

    tonic_prost_build::configure()
        .build_client(true)
        .build_server(true)
        .build_transport(true)
.compile_with_config(config, &protos, &[proto_root])?;

    Ok(())
}
