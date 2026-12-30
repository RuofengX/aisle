//! Compiles `proto/net.proto` and `proto/join.proto` with tonic-prost-build.
//!
//! Uses the vendored protoc binary via `Config::protoc_executable` (no `unsafe`
//! environment mutation, safe under workspace `unsafe_code = "forbid"`).

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo:rerun-if-changed=proto/net.proto");
    println!("cargo:rerun-if-changed=proto/join.proto");
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    let mut config = tonic_prost_build::Config::new();
    config.protoc_executable(protoc);
    if let Ok(include) = protoc_bin_vendored::include_path() {
        config.protoc_arg(format!("-I{}", include.display()));
    }
    tonic_prost_build::configure()
        .build_client(true)
        .build_server(true)
        .compile_with_config(config, &["proto/net.proto", "proto/join.proto"], &["proto"])?;
    Ok(())
}
