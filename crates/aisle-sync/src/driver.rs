//! 自动对账驱动：定期或本地文档更新时向成员节点发起 `aisle/sync/1` 双向同步。
//! 远端导入增量不会回声广播（`LoroStore` 内部已过滤），因此周期性双向对账不会形成回声风暴。

use std::sync::Arc;
use std::time::{Duration, Instant};

use iroh::{Endpoint, EndpointAddr, EndpointId};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::protocol::{SyncEngine, SyncError, SyncStats, sync_with_server};

/// 通过真实 iroh 加密连接与一个目标节点完成一轮 `aisle/sync/1` 对账。
pub async fn sync_iroh_peer(
    engine: &SyncEngine,
    endpoint: &Endpoint,
    target: EndpointId,
    addr: Option<EndpointAddr>,
) -> Result<SyncStats, SyncError> {
    let addr = addr.unwrap_or_else(|| EndpointAddr::new(target));
    let conn = endpoint
        .connect(addr, crate::SYNC_ALPN)
        .await
        .map_err(|e| SyncError::Rpc(format!("connect to peer sync ALPN failed: {e}")))?;
    sync_with_server(engine, aisle_net::grpc_channel(conn)).await
}

pub struct PeerSyncHandle {
    stop_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl PeerSyncHandle {
    pub async fn stop(mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(mut task) = self.task.take() {
            if tokio::time::timeout(Duration::from_secs(5), &mut task).await.is_err() {
                task.abort();
            }
        }
    }
}

impl Drop for PeerSyncHandle {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// 启动后台对账循环：每个周期对所有在线成员做一轮双向同步；本地写入后立即触发一轮（带最小间隔合并）。
/// `peers` 返回 `(目标 EndpointId, 可选带外 EndpointAddr)` 列表，本机 ID 会自动跳过。
pub fn start_periodic_sync(
    engine: Arc<SyncEngine>,
    endpoint: Endpoint,
    peers: Arc<dyn Fn() -> Vec<(EndpointId, Option<EndpointAddr>)> + Send + Sync>,
    interval: Duration,
) -> PeerSyncHandle {
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let mut local_rx = engine.store.subscribe_local();
    let local_id = endpoint.id();
    let period = interval.max(Duration::from_millis(50));

    let task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(period);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last_round = Instant::now() - period;

        loop {
            let triggered = tokio::select! {
                biased;
                _ = stop_rx.changed() => true,
                _ = ticker.tick() => false,
                msg = local_rx.recv() => {
                    match msg {
                        Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => false,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            };
            if triggered {
                break;
            }
            // 合并高频本地写入，至少间隔 period/2。
            if last_round.elapsed() < period / 2 {
                continue;
            }
            last_round = Instant::now();
            for (peer, addr) in peers() {
                if peer == local_id || *stop_rx.borrow() {
                    continue;
                }
                let _ = tokio::time::timeout(
                    Duration::from_secs(8),
                    sync_iroh_peer(&engine, &endpoint, peer, addr),
                )
                .await;
            }
        }
    });

    PeerSyncHandle { stop_tx, task: Some(task) }
}
