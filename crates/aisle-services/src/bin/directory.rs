//! `aisle-service-directory`：内置服务目录二进制（普通 `svc` 应用）。
//!
//! 只通过公开 `aisle-sdk` 接口运行：优先把 `AppContext::kv` 作为生产后端
//! （`SdkKvBackend`），手工本地调试且连不上 `aisled` 时回退内存后端。
//! 同时提供 OpenFaaS `/_/health` / `/_/ready` 端点并在 Ctrl-C 时优雅退出。

use std::time::Duration;

use aisle_sdk::AppContext;
use aisle_services::backend::MemoryBackend;
use aisle_services::directory::{DEFAULT_LEASE_TTL_SECS, DEFAULT_RENEW_INTERVAL_SECS};
use aisle_services::health::{DEFAULT_PORT, HealthState, spawn_health_server};
use aisle_services::{Lease, SdkKvBackend, ServiceDirectory};

fn lease_for(ctx: &AppContext, seq: u64) -> Lease {
    Lease {
        service_name: "aisle-service-directory".to_string(),
        instance_id: ctx.instance_id().to_string(),
        endpoint_id: ctx.endpoint_id().to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        labels: Vec::new(),
        capacity: 1024,
        seq,
        expires_at_unix_secs: Lease::now() + DEFAULT_LEASE_TTL_SECS as i64,
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ctx = match AppContext::connect().await {
        Ok(ctx) => Some(ctx),
        Err(err) => {
            eprintln!("directory: running without aisled runtime: {err}");
            None
        }
    };
    let now = Lease::now();
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_PORT);
    let health = HealthState::default();
    let (bound_port, health_task) = spawn_health_server(port, health.clone()).await?;
    health.set_ready(true);
    eprintln!("directory: health endpoints listening on 127.0.0.1:{bound_port}/_/health");

    match ctx {
        Some(ctx) => {
            // 生产路径：后端走公开 SDK 的 `kv` 接口。
            let backend = SdkKvBackend::open(&ctx, "aisle-directory").await?;
            let directory = ServiceDirectory::new(backend);
            let mut seq = 1u64;
            directory.announce(lease_for(&ctx, seq), now).await?;
            let mut ticker =
                tokio::time::interval(Duration::from_secs(DEFAULT_RENEW_INTERVAL_SECS));
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = async {
                    loop {
                        ticker.tick().await;
                        seq += 1;
                        let now = Lease::now();
                        if let Err(err) = directory.announce(lease_for(&ctx, seq), now).await {
                            eprintln!("directory: lease renew failed: {err}");
                        }
                    }
                } => {}
            }
            let _ = directory
                .withdraw("aisle-service-directory", ctx.instance_id())
                .await;
            if ctx.cancel_auto_renew().await {
                // 后台续签已取消。
            }
        }
        None => {
            // 本地手工调试回退：内存目录仍可演示核心逻辑。
            let directory: ServiceDirectory<MemoryBackend> =
                ServiceDirectory::new(MemoryBackend::new());
            let dummy = StandaloneIdentity;
            directory.announce(dummy.lease(), now).await?;
            let _ = tokio::signal::ctrl_c().await;
        }
    }
    health.set_ready(false);
    health_task.abort();
    Ok(())
}

struct StandaloneIdentity;

impl StandaloneIdentity {
    fn lease(&self) -> Lease {
        let now = Lease::now();
        Lease {
            service_name: "aisle-service-directory".to_string(),
            instance_id: "standalone-directory".to_string(),
            endpoint_id: String::new(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            labels: Vec::new(),
            capacity: 1024,
            seq: 1,
            expires_at_unix_secs: now + DEFAULT_LEASE_TTL_SECS as i64,
        }
    }
}
