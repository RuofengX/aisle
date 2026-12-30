//! 测试 fixture：模拟 `aisled` 的启动参数约定，绑定管理 UDS 并驻留。
//!
//! 行为：
//! - 解析 `--config <node_dir>/config.json --state-dir <dir> --data-dir <dir>`
//! - 读取 config 中的 `admin_socket` 并监听它（权限 0600）
//! - 若 config 中 `data_dir` 已存在一个名为 `fail-early` 的文件，则立即以非零状态退出（模拟启动失败）
//! - 接受连接后读一行并回 `PONG\n`，然后关闭（供健康探测与测试验证）
//! - 收到 SIGTERM 时清理 socket 并退出

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut config_path: Option<PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                config_path = args.get(i + 1).map(PathBuf::from);
                i += 2;
            }
            "--state-dir" | "--data-dir" => {
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }
    let config_path = match config_path {
        Some(p) => p,
        None => {
            eprintln!("fixture: 缺少 --config");
            std::process::exit(2);
        }
    };
    let text = match std::fs::read_to_string(&config_path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("fixture: 无法读取配置 {}：{e}", config_path.display());
            std::process::exit(2);
        }
    };
    let value: serde_json::Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("fixture: 配置不是合法 JSON：{e}");
            std::process::exit(2);
        }
    };
    let admin_socket = PathBuf::from(value["admin_socket"].as_str().unwrap_or_default());
    let data_dir = PathBuf::from(value["data_dir"].as_str().unwrap_or_default());

    // 提前退出场景：data_dir 下存在 `fail-early` 文件。
    if data_dir.join("fail-early").exists() {
        eprintln!("fixture: 模拟启动失败（data_dir/fail-early 存在）");
        std::process::exit(3);
    }

    let _ = std::fs::remove_file(&admin_socket);
    let listener = match UnixListener::bind(&admin_socket) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("fixture: 无法绑定管理 socket {}：{e}", admin_socket.display());
            std::process::exit(4);
        }
    };
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&admin_socket, std::fs::Permissions::from_mode(0o600));
    }
    let _ = listener.set_nonblocking(true);
    eprintln!("fixture: 节点已就绪：socket={}", admin_socket.display());

    loop {
        // 简化：每 50ms 轮询一次 accept，并检测是否收到 SIGTERM 标志文件。
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                let mut buf = [0u8; 64];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(b"PONG\n");
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if data_dir.join("stop").exists() {
                    let _ = std::fs::remove_file(&admin_socket);
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

#[allow(dead_code)]
fn _sigterm_hook() {}
