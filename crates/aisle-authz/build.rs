fn main() {
    println!("cargo:rerun-if-env-changed=AISLE_YUBIKEY_PLUGIN");
    println!("cargo:rustc-check-cfg=cfg(aisle_embedded_yubikey)");
    if let Some(path) = std::env::var_os("AISLE_YUBIKEY_PLUGIN") {
        let path = std::path::PathBuf::from(path);
        if path.is_file() {
            println!("cargo:rustc-cfg=aisle_embedded_yubikey");
            println!("cargo:rustc-env=AISLE_YUBIKEY_PLUGIN_PATH={}", path.display());
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
}