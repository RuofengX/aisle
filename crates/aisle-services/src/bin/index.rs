//! `aisle-service-index`：内置软件源索引服务二进制（校验签名 Release 索引）。
//!
//! 只通过公开 `aisle-sdk` 接口工作；受信任发布公钥由 `PublisherPolicy` 给定
//! （在 `aisle-proto`/`aisle-authz` 集成前，可通过环境变量 `AISLE_TRUSTED_PUBLISHER_KEYS`
//! 以逗号分隔传入完整 Minisign 公钥 Base64，方便本地与测试部署）。

use aisle_sdk::{AppContext, PublisherPolicy};
use aisle_services::backend::MemoryBackend;
use aisle_services::health::{DEFAULT_PORT, HealthState, spawn_health_server};
use aisle_services::{SdkKvBackend, SoftwareIndex};

fn policy_from_env() -> PublisherPolicy {
    let mut policy = PublisherPolicy::new();
    if let Ok(keys) = std::env::var("AISLE_TRUSTED_PUBLISHER_KEYS") {
        for key in keys.split(',').map(str::trim).filter(|k| !k.is_empty()) {
            policy.trust_publisher_key(key);
        }
    }
    policy
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ctx = match AppContext::connect().await {
        Ok(ctx) => Some(ctx),
        Err(err) => {
            eprintln!("index: running without aisled runtime: {err}");
            None
        }
    };
    let policy = policy_from_env();
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_PORT);
    let health = HealthState::default();
    let (bound_port, health_task) = spawn_health_server(port, health.clone()).await?;
    health.set_ready(true);
    eprintln!("index: health endpoints listening on 127.0.0.1:{bound_port}/_/health");

    match ctx {
        Some(ctx) => {
            let backend = SdkKvBackend::open(&ctx, "aisle-index").await?;
            let index: SoftwareIndex<SdkKvBackend> = SoftwareIndex::new(backend, policy);
            eprintln!(
                "index: {} trusted publisher keys",
                index.trusted_keys().len()
            );
            tokio::signal::ctrl_c().await?;
            let _ = ctx.cancel_auto_renew().await;
        }
        None => {
            let index: SoftwareIndex<MemoryBackend> =
                SoftwareIndex::new(MemoryBackend::new(), policy);
            let _ = index.trusted_keys();
            tokio::signal::ctrl_c().await?;
        }
    }
    health.set_ready(false);
    health_task.abort();
    Ok(())
}
