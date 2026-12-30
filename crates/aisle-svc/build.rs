fn main() -> Result<(), Box<dyn std::error::Error>> {
    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    std::env::set_var("PROTOC", &protoc);

    println!("cargo:rerun-if-changed=proto/aisle/svc/v1/lease.proto");
    println!("cargo:rerun-if-changed=proto/aisle/svc/v1/echo.proto");

    tonic_prost_build::configure()
        .build_client(true)
        .build_server(true)
        .compile_protos(
            &[
                "proto/aisle/svc/v1/lease.proto",
                "proto/aisle/svc/v1/echo.proto",
            ],
            &["proto"],
        )?;
    Ok(())
}
