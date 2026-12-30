//! 服务目录：实例租约登记、单调 seq、过期剔除与按服务名/标签解析。

use aisle_services::directory::{DEFAULT_LEASE_TTL_SECS, HeartbeatNotice};
use aisle_services::{Lease, MemoryBackend, ServiceDirectory};

fn lease(service: &str, instance: &str, seq: u64, now: i64) -> Lease {
    Lease {
        service_name: service.into(),
        instance_id: instance.into(),
        endpoint_id: format!("endpoint-{instance}"),
        version: "1.0.0".into(),
        labels: vec![("region".into(), "east".into())],
        capacity: 100,
        seq,
        expires_at_unix_secs: now + DEFAULT_LEASE_TTL_SECS as i64,
    }
}

#[tokio::test]
async fn announce_resolve_and_expire_leases() {
    let dir: ServiceDirectory<MemoryBackend> = ServiceDirectory::new(MemoryBackend::new());
    // 未登记的目录返回空列表，不报错。
    assert!(dir.resolve("image-gen", 1000).await.unwrap().is_empty());

    let now = 1_000_000i64;
    dir.announce(lease("image-gen", "i-1", 1, now), now)
        .await
        .unwrap();
    let leases = dir.resolve("image-gen", now).await.unwrap();
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].instance_id, "i-1");
    assert_eq!(leases[0].endpoint_id, "endpoint-i-1");
    assert_eq!(leases[0].labels, vec![("region".into(), "east".into())]);
}

#[tokio::test]
async fn stale_seq_cannot_overwrite_newer_lease() {
    let dir: ServiceDirectory<MemoryBackend> = ServiceDirectory::new(MemoryBackend::new());
    let now = 1_000_000i64;
    dir.announce(lease("svc", "i-1", 5, now), now)
        .await
        .unwrap();
    // 旧 seq 被拒。
    let err = dir
        .announce(lease("svc", "i-1", 4, now), now)
        .await
        .expect_err("stale seq rejected");
    assert!(matches!(
        err,
        aisle_services::backend::BackendError::Corrupted(_)
    ));
    // 相同 seq 也拒。
    assert!(
        dir.announce(lease("svc", "i-1", 5, now), now)
            .await
            .is_err()
    );
    // 新 seq 通过。
    dir.announce(lease("svc", "i-1", 6, now), now)
        .await
        .unwrap();
}

#[tokio::test]
async fn expired_leases_are_filtered_locally_and_purged() {
    let dir: ServiceDirectory<MemoryBackend> = ServiceDirectory::new(MemoryBackend::new());
    let now = 1_000_000i64;
    dir.announce(lease("svc", "i-1", 1, now), now)
        .await
        .unwrap();
    dir.announce(lease("svc", "i-2", 1, now), now)
        .await
        .unwrap();
    // 30 秒未续租即过期：读取方本地过滤。
    let later = now + DEFAULT_LEASE_TTL_SECS as i64 + 1;
    assert!(dir.resolve("svc", later).await.unwrap().is_empty());
    // 清理并确认已删除。
    let removed = dir.purge_expired("svc", later).await.unwrap();
    assert_eq!(removed, 2);
    assert!(dir.resolve("svc", later).await.unwrap().is_empty());
}

#[tokio::test]
async fn heartbeat_nonce_does_not_break_seq_ordering() {
    let dir: ServiceDirectory<MemoryBackend> = ServiceDirectory::new(MemoryBackend::new());
    let now = 1_000_000i64;
    dir.apply_heartbeat(
        HeartbeatNotice {
            lease: lease("svc", "i-1", 1, now),
            nonce: 123,
        },
        now,
    )
    .await
    .unwrap();
    dir.apply_heartbeat(
        HeartbeatNotice {
            lease: lease("svc", "i-1", 2, now),
            nonce: 456,
        },
        now,
    )
    .await
    .unwrap();
    assert_eq!(dir.resolve("svc", now).await.unwrap()[0].seq, 2);
}

#[tokio::test]
async fn resolve_by_labels_and_withdraw() {
    let dir: ServiceDirectory<MemoryBackend> = ServiceDirectory::new(MemoryBackend::new());
    let now = 1_000_000i64;
    let mut a = lease("svc", "i-1", 1, now);
    a.capacity = 500;
    a.labels = vec![("gpu".into(), "true".into())];
    let mut b = lease("svc", "i-2", 1, now);
    b.labels = vec![("region".into(), "west".into())];
    dir.announce(a, now).await.unwrap();
    dir.announce(b, now).await.unwrap();

    // 默认按容量降序。
    let all = dir.resolve("svc", now).await.unwrap();
    assert_eq!(all[0].instance_id, "i-1");
    let gpu = dir
        .resolve_with_labels("svc", &[("gpu".into(), "true".into())], now)
        .await
        .unwrap();
    assert_eq!(gpu.len(), 1);
    assert_eq!(gpu[0].instance_id, "i-1");
    // 没有匹配标签返回空。
    assert!(
        dir.resolve_with_labels("svc", &[("arch".into(), "arm".into())], now)
            .await
            .unwrap()
            .is_empty()
    );
    // 主动下线。
    dir.withdraw("svc", "i-1").await.unwrap();
    let after = dir.resolve("svc", now).await.unwrap();
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].instance_id, "i-2");
}
