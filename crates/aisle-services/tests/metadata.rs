//! 元数据配置 KV、ShardMap 查询与 voter>=3 硬约束。

use aisle_services::backend::BackendError;
use aisle_services::metadata::{LOGICAL_SLOT_COUNT, MIN_VOTERS};
use aisle_services::{MemoryBackend, MetadataStore, ShardGroup, ShardMap, ShardSlot};

fn group(id: u64, start: u32, end: u32, voters: &[&str]) -> ShardGroup {
    ShardGroup {
        group_id: id,
        slot_start: start,
        slot_end: end,
        voters: voters.iter().map(|s| s.to_string()).collect(),
    }
}

#[tokio::test]
async fn config_kv_roundtrip_and_listing() {
    let store: MetadataStore<MemoryBackend> = MetadataStore::new(MemoryBackend::new());
    assert_eq!(store.get_config("missing").await.unwrap(), None);
    store.put_config("cluster.name", "home").await.unwrap();
    store.put_config("cluster.region", "east").await.unwrap();
    assert_eq!(
        store.get_config("cluster.name").await.unwrap().as_deref(),
        Some("home")
    );
    let all = store.list_config().await.unwrap();
    assert_eq!(all.len(), 2);
    assert!(all.iter().any(|(k, v)| k == "cluster.name" && v == "home"));
    store.delete_config("cluster.name").await.unwrap();
    assert_eq!(store.get_config("cluster.name").await.unwrap(), None);
}

#[tokio::test]
async fn shard_map_enforces_three_voters_and_disjoint_slots() {
    let store: MetadataStore<MemoryBackend> = MetadataStore::new(MemoryBackend::new());
    let mut map = ShardMap::new();
    assert_eq!(map.slot_count, LOGICAL_SLOT_COUNT);

    // voters=2 被硬校验拒绝（TooFewVoters）。
    let err = map
        .add_group(group(1, 0, 128, &["node-a", "node-b"]))
        .expect_err("two voters must be rejected");
    match err {
        BackendError::Corrupted(msg) => assert!(msg.contains("TooFewVoters"), "{msg}"),
        other => panic!("unexpected error {other:?}"),
    }

    // voters=3 通过。
    map.add_group(group(1, 0, 128, &["node-a", "node-b", "node-c"]))
        .expect("three voters ok");
    map.add_group(group(
        2,
        128,
        256,
        &["node-d", "node-e", "node-f", "node-g"],
    ))
    .expect("four voters ok");
    assert_eq!(MIN_VOTERS, 3);

    // 槽位重叠被拒。
    let overlap = map
        .add_group(group(3, 100, 140, &["a", "b", "c"]))
        .expect_err("overlap rejected");
    assert!(matches!(overlap, BackendError::Corrupted(_)));

    // 重复/空 voter 被拒。
    assert!(map.add_group(group(4, 60, 70, &["a", "a", "b"])).is_err());
    assert!(map.add_group(group(5, 60, 70, &["a", "b", ""])).is_err());
    // 越界槽位被拒。
    assert!(map.add_group(group(6, 250, 257, &["a", "b", "c"])).is_err());

    // 保存与读取。
    store.save_shard_map(&map).await.unwrap();
    let loaded = store.load_shard_map().await.unwrap();
    assert_eq!(loaded, map);

    // 逻辑槽位查询（含键 → 槽位 Jump Hash 映射稳定且落在一个分组内）。
    let slot = ShardSlot::from_key(b"orders:o-1");
    assert!(slot.number() < LOGICAL_SLOT_COUNT);
    assert_eq!(
        ShardSlot::from_key(b"orders:o-1"),
        slot,
        "jump hash deterministic"
    );
    let owner = map.group_for_slot(slot).expect("slot covered");
    assert!(owner.slot_start <= slot.number() && slot.number() < owner.slot_end);
    let by_key = store
        .shard_for_key(b"orders:o-1")
        .await
        .unwrap()
        .expect("group for key");
    assert_eq!(by_key.group_id, owner.group_id);
    assert!(by_key.voters.len() >= MIN_VOTERS);
    // 未被任何组覆盖的槽位返回 None。
    let mut partial = ShardMap::new();
    partial
        .add_group(group(1, 0, 10, &["a", "b", "c"]))
        .unwrap();
    assert!(partial.group_for_slot(ShardSlot(200)).is_none());
}

#[tokio::test]
async fn shard_map_rejects_bad_slot_count_on_save() {
    let store: MetadataStore<MemoryBackend> = MetadataStore::new(MemoryBackend::new());
    let bad = ShardMap {
        slot_count: 128,
        groups: vec![group(1, 0, 128, &["a", "b", "c"])],
    };
    let err = store
        .save_shard_map(&bad)
        .await
        .expect_err("slot count fixed at 256");
    assert!(matches!(err, BackendError::Corrupted(_)));
}
