fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var_os("PROTOC").is_none() {
        if let Ok(path) = protoc_bin_vendored::protoc_bin_path() {
            unsafe {
                std::env::set_var("PROTOC", path);
            }
        }
    }
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(
            &[
                "proto/aisle/runtime/v1/runtime.proto",
                "proto/aisle/db/v1/db.proto",
                "proto/aisle/sys/v1/sys.proto",
                "proto/aisle/net/v1/net.proto",
                "../../tests/fixtures/foo.proto",
            ],
            &["proto", "../../tests/fixtures"],
        )?;
    println!("cargo:rerun-if-changed=proto/aisle/runtime/v1/runtime.proto");
    println!("cargo:rerun-if-changed=proto/aisle/db/v1/db.proto");
    println!("cargo:rerun-if-changed=proto/aisle/sys/v1/sys.proto");
    println!("cargo:rerun-if-changed=proto/aisle/net/v1/net.proto");
    println!("cargo:rerun-if-changed=../../tests/fixtures/foo.proto");
    Ok(())
}
