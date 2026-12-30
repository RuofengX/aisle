//! publish 端到端测试用的轻量 Rust fixture：零外部依赖，真实 `cargo build` 可编过。
//!
//! 遵守 OpenFaaS Workloads 托管契约：
//! - 监听 `PORT` 环境变量指定的本机回环端口（未设置默认 8080）；
//! - `/_/health`（存活）与 `/_/ready`（就绪，返回 200；`AISLE_FIXTURE_NOT_READY=1`
//!   时返回 503 模拟未就绪）两个端点；
//! - 其余路径：`/fail` 返回 500（测试金丝雀回切用），其他返回 200 + 一段标识文本。

use std::io::{Read, Write};
use std::net::TcpListener;

fn main() {
    let port: u16 = std::env::var("PORT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(8080);
    let not_ready = std::env::var("AISLE_FIXTURE_NOT_READY").as_deref() == Ok("1");
    let body = std::env::var("AISLE_FIXTURE_BODY").unwrap_or_else(|_| "aisle-fixture-ok".to_string());
    let listener = TcpListener::bind(("127.0.0.1", port)).expect("bind loopback");
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let mut buf = [0u8; 8192];
        let n = stream.read(&mut buf).unwrap_or(0);
        if n == 0 {
            continue;
        }
        let req = String::from_utf8_lossy(&buf[..n]);
        let first = req.lines().next().unwrap_or("");
        let path = first.split_whitespace().nth(1).unwrap_or("/");
        let (status, payload) = match path {
            "/_/health" => ("200 OK", body.as_str()),
            "/_/ready" => {
                if not_ready {
                    ("503 Service Unavailable", "not ready")
                } else {
                    ("200 OK", body.as_str())
                }
            }
            "/fail" => ("500 Internal Server Error", "boom"),
            _ => ("200 OK", body.as_str()),
        };
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    }
}
