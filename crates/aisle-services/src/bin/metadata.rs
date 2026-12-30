//! `aisle-service-metadata`：内置元数据配置与 ShardMap 查询服务二进制。
//!
//! 生产使用公开 `aisle-sdk` 的 `kv` 后端（`SdkKvBackend`），无 `aisled` 连接时回退内存后端；
//! 提供 OpenFaaS `/_/health` / `/_/ready` 端点并在 Ctrl-C 时优雅退出。

use aisle_sdk::AppContext;
use aisle_services::backend::MemoryBackend;
use aisle_services::health::{DEFAULT_PORT, HealthState, spawn_health_server};
use aisle_services::{MetadataStore, SdkKvBackend};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ctx = match AppContext::connect().await {
        Ok(ctx) => Some(ctx),
        Err(err) => {
            eprintln!("metadata: running without aisled runtime: {err}");
            None
        }
    };
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(DEFAULT_PORT);
    let health = HealthState::default();
    let (bound_port, health_task) = spawn_health_server(port, health.clone()).await?;
    health.set_ready(true);
    eprintln!("metadata: health endpoints listening on 127.0.0.1:{bound_port}/_/health");

    match ctx {
        Some(ctx) => {
            let backend = SdkKvBackend::open(&ctx, "aisle-metadata").await?;
            let store: MetadataStore<SdkKvBackend> = MetadataStore::new(backend);
            let map = store.load_shard_map().await?;
            eprintln!(
                "metadata: {} shard groups, slot_count {}",
                map.groups.len(),
                map.slot_count
            );
            tokio::signal::ctrl_c().await?;
            let _ = ctx.cancel_auto_renew().await;
        }
        None => {
            let store: MetadataStore<MemoryBackend> = MetadataStore::new(MemoryBackend::new());
            let _ = store.load_shard_map().await?;
            tokio::signal::ctrl_c().await?;
        }
    }
    health.set_ready(false);
    health_task.abort();
    Ok(())
}
