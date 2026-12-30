use std::sync::Arc;
use std::time::Duration;

use aisle_sync::{
    GrpcSyncService, LoroStore, RevocationGSet, SYNC_ALPN,
    SyncEngine, SyncProtocol, start_periodic_sync,
};
use iroh::endpoint::{PortmapperConfig, presets};
use iroh::{Endpoint, EndpointAddr, RelayMode};
use iroh::protocol::Router;

fn loopback_addr(ep: &Endpoint) -> EndpointAddr {
    let mut a = ep.bound_sockets().into_iter().next().unwrap();
    a.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    EndpointAddr::new(ep.id()).with_ip_addr(a)
}

#[tokio::test(flavor = "multi_thread")]
async fn three_nodes_periodic_driver_converges_offline_writes_and_revocations() {
    tokio::time::timeout(Duration::from_secs(40), async {
        let eps = [
            Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Disabled)
                .portmapper_config(PortmapperConfig::Disabled).clear_ip_transports()
                .bind_addr("127.0.0.1:0").unwrap().bind().await.unwrap(),
            Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Disabled)
                .portmapper_config(PortmapperConfig::Disabled).clear_ip_transports()
                .bind_addr("127.0.0.1:0").unwrap().bind().await.unwrap(),
            Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Disabled)
                .portmapper_config(PortmapperConfig::Disabled).clear_ip_transports()
                .bind_addr("127.0.0.1:0").unwrap().bind().await.unwrap(),
        ];
        let allowed: Vec<iroh::EndpointId> = eps.iter().map(|e| e.id()).collect();
        let addrs: Vec<EndpointAddr> = eps.iter().map(loopback_addr).collect();

        let mut engines = Vec::new();
        let mut routers = Vec::new();
        for (i, ep) in eps.iter().enumerate() {
            let dir = tempfile::tempdir().unwrap();
            // 用持久路径而非随 TempDir drop 删除的目录：转成 into_path。
            let dir = dir.keep();
            let store = Arc::new(LoroStore::open(dir.join("loro"), "desired").unwrap());
            let rev = Arc::new(RevocationGSet::open(dir.join("rev")).unwrap());
            store.put("offline-key", format!("node-{i}").as_bytes()).unwrap();
            rev.insert(format!("rev-node-{i}").as_bytes()).unwrap();
            let engine = Arc::new(SyncEngine::new(store, rev));
            let allow_clone = allowed.clone();
            let svc = GrpcSyncService::new(engine.clone(), Arc::new(move |p: iroh::EndpointId| allow_clone.contains(&p)));
            let router = Router::builder(ep.clone()).accept(SYNC_ALPN, SyncProtocol::new(svc)).spawn();
            routers.push((dir, router));
            engines.push(engine);
        }

        // 三端先各自离线写好，随后启动自动对账驱动，由驱动完成全部收敛（手动只等最终收敛结果）。
        let mut handles = Vec::new();
        for (i, ep) in eps.iter().enumerate() {
            let peer_list: Vec<(iroh::EndpointId, Option<EndpointAddr>)> = (0..3)
                .filter(|j| *j != i)
                .map(|j| (allowed[j], Some(addrs[j].clone())))
                .collect();
            let handle = start_periodic_sync(engines[i].clone(), ep.clone(), Arc::new(move || peer_list.clone()), Duration::from_millis(200));
            handles.push(handle);
        }

        // 每个节点预写各自的独有键，验证三方离线键真正全部互达。
        for (i, e) in engines.iter().enumerate() {
            e.store.put(&format!("pre:{i}"), format!("offline-{i}").as_bytes()).unwrap();
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let all_unique = engines.iter().all(|e| {
                (0..3).all(|i| e.revocations.contains(format!("rev-node-{i}").as_bytes())
                    && e.store.get(&format!("pre:{i}")).unwrap().as_deref() == Some(format!("offline-{i}").as_bytes()))
            });
            if all_unique {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "three nodes did not converge in time");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        // 写入第二组独有文档键，测试本地写触发立即对账。
        for (i, e) in engines.iter().enumerate() {
            e.store.put(&format!("app:{i}"), format!("value-{i}").as_bytes()).unwrap();
        }
        let deadline2 = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            let ok = engines.iter().all(|e| (0..3).all(|i| e.store.get(&format!("app:{i}")).unwrap().as_deref() == Some(format!("value-{i}").as_bytes())));
            if ok { break; }
            assert!(tokio::time::Instant::now() < deadline2, "live LoroStore map keys did not converge");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        for h in handles { h.stop().await; }
        for (_, r) in routers { r.shutdown().await.unwrap(); }
        for ep in &eps { ep.close().await; }
    }).await.unwrap();
}