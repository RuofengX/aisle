//! 进程内 3 节点多组 iroh Raft 集成测试：
//! - `ShardMap` 默认布局与 `ShardDbRouter` 路由一致性；
//! - `RoutedDbService` 跨组事务拒绝（`InvalidArgument`）且原组会话仍可提交/回滚；
//! - `ShardMap` 持久化在控制组 SQL 表，CAS 冲突返回 `RevisionConflict`，优雅停机后从同一磁盘目录
//!   重启（`AisleNodeConfig.shard_map = None`）仍从控制组 SQL 表恢复同一 `ShardMap`。

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aisle_net::Membership;
use aisle_net::membership::MemberRecord;
use aisle_proto::db::v1 as db_pb;
use aisle_proto::db::v1::db_service_server::DbService;
use aisle_raft::api::{QueryRequest as HostQueryRequest};
use aisle_raft::api::Consistency;
use aisle_raft::db::{AisleNode, AisleNodeConfig, DbNodeConfig, default_openraft_config};
use aisle_raft::iroh_net::{IrohAddrResolver, RAFT_IROH_ALPN};
use aisle_raft::network::{AisleRaftService, ExtensionPeerIdentity, StrictPeerAuthenticator};
use aisle_raft::shard::{GroupPlacement, LOGICAL_SLOTS, ShardMap};
use aisle_raft::types::{RaftNode, SqlValue};
use aisle_raft::{IrohDuplexConnector, IrohNodeOptions};
use aisle_node::dev_raft::stop_all_dev_raft_nodes;
use aisle_node::shard_router::{
    CONTROL_GROUP_ID, RoutedDbService, ShardDbRouter, ShardRouterError, default_shard_map,
    resolve_data_group_count,
};
use iroh::endpoint::presets;
use iroh::{Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey};
use tonic::{Code, Request};

const K_TEST: u32 = 3;

struct InProcCluster {
    endpoints: Vec<Endpoint>,
    iroh_routers: Vec<iroh::protocol::Router>,
    groups_per_node: Vec<Vec<AisleNode>>,
}

impl InProcCluster {
    fn control_db(&self, node: usize) -> aisle_raft::db::DbNode {
        self.groups_per_node[node]
            .iter()
            .find(|n| n.group_id == CONTROL_GROUP_ID)
            .expect("control group exists")
            .db
            .clone()
    }

    fn data_dbs(&self, node: usize) -> BTreeMap<u32, aisle_raft::db::DbNode> {
        self.groups_per_node[node]
            .iter()
            .filter(|n| n.group_id != CONTROL_GROUP_ID)
            .map(|n| (n.group_id, n.db.clone()))
            .collect()
    }

    async fn shutdown(mut self) {
        let mut all_nodes = Vec::new();
        for groups in &mut self.groups_per_node {
            all_nodes.append(groups);
        }
        stop_all_dev_raft_nodes(all_nodes).await;
        for r in self.iroh_routers.drain(..) {
            let _ = tokio::time::timeout(Duration::from_secs(10), r.shutdown()).await;
        }
        for ep in self.endpoints.drain(..) {
            ep.close().await;
        }
    }
}

async fn bind_ep(secret: &SecretKey) -> Endpoint {
    Endpoint::builder(presets::Minimal)
        .secret_key(secret.clone())
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")
        .unwrap()
        .bind()
        .await
        .expect("bind loopback iroh endpoint")
}

/// 直接启动 3 节点 × (1 控制 + K 数据) 组的进程内集群（不经过 daemon 的 DevRaft 两阶段包装）。
async fn start_inproc_cluster(
    root: &std::path::Path,
    secrets: &[SecretKey],
    k: u32,
    initial_map: Option<ShardMap>,
    initialize_new_voters: bool,
) -> (InProcCluster, BTreeMap<u64, RaftNode>, BTreeSet<u64>) {
    let mut endpoints = Vec::new();
    for sk in secrets {
        endpoints.push(bind_ep(sk).await);
    }

    let mut peer_sockets = HashMap::new();
    for ep in &endpoints {
        if let Some(mut sa) = ep.bound_sockets().into_iter().next() {
            if sa.ip().is_unspecified() {
                sa.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
            }
            peer_sockets.insert(ep.id(), sa);
        }
    }
    let peer_sockets = Arc::new(peer_sockets);

    // 按 EndpointId hex 字典序映射 node_id = 1..=3。
    let mut hexes: Vec<String> = endpoints.iter().map(|ep| hex::encode(ep.id().as_bytes())).collect();
    hexes.sort();
    let mut voters = BTreeMap::new();
    for (idx, h) in hexes.iter().enumerate() {
        let raw: [u8; 32] = hex::decode(h).unwrap().try_into().unwrap();
        voters.insert((idx + 1) as u64, RaftNode::new(raw, h.clone()));
    }
    let voter_ids: BTreeSet<u64> = voters.keys().copied().collect();

    let mut groups_per_node = Vec::new();
    let mut iroh_routers = Vec::new();

    for ep in &endpoints {
        let membership = Arc::new(Membership::new());
        for peer_ep in &endpoints {
            membership
                .insert_preverified(MemberRecord {
                    node: peer_ep.id(),
                    token: Vec::new(),
                    groups: vec!["test".to_string()],
                    expires_at: None,
                    revocation_ids: Vec::new(),
                })
                .unwrap();
        }

        let shared_service = AisleRaftService::new(
            Arc::new(StrictPeerAuthenticator),
            Arc::new(ExtensionPeerIdentity),
        );
        let resolver: IrohAddrResolver = {
            let m = peer_sockets.clone();
            Arc::new(move |peer_id: EndpointId| {
                m.get(&peer_id).map(|sa| EndpointAddr::new(peer_id).with_ip_addr(*sa))
            })
        };
        let connector = Arc::new(IrohDuplexConnector::with_resolver(ep.clone(), resolver));
        let options = IrohNodeOptions {
            connector: Some(connector),
            channel_factory: None,
            membership: Some(membership.clone()),
        };

        let mut local = Vec::new();
        for gid in std::iter::once(0).chain(1..=k) {
            let dir = root.join(format!("node-{}", groups_per_node.len())).join(format!("group-{gid}"));
            std::fs::create_dir_all(&dir).unwrap();
            let node_id = (hexes.iter().position(|h| *h == hex::encode(ep.id().as_bytes())).unwrap()) as u64 + 1;
            let cfg = AisleNodeConfig {
                group_id: gid,
                node_id,
                endpoint_pubkey: *ep.id().as_bytes(),
                bind_addr: "127.0.0.1:0".to_string(),
                data_dir: dir,
                openraft_config: default_openraft_config(),
                db_config: DbNodeConfig {
                    write_timeout: Duration::from_millis(2000),
                    read_timeout: Duration::from_millis(1500),
                    session_timeout: Duration::from_secs(20),
                    catchup_timeout: Duration::from_secs(10),
                    reaper_interval: Duration::from_millis(100),
                },
                shard_map: initial_map.clone(),
            };
            let node = AisleNode::start_iroh_with_shared_service(
                cfg,
                ep.clone(),
                shared_service.clone(),
                options.clone(),
            )
            .await
            .expect("start_iroh_with_shared_service");
            local.push(node);
        }
        let protocol = aisle_raft::IrohRaftProtocol::with_membership(shared_service, membership);
        let router = iroh::protocol::Router::builder(ep.clone())
            .accept(RAFT_IROH_ALPN, protocol)
            .spawn();
        groups_per_node.push(local);
        iroh_routers.push(router);
    }

    let cluster = InProcCluster { endpoints, iroh_routers, groups_per_node };

    // node_id == 1 首次启动初始化各组 voter（重启时 WAL 已恢复 voter，无需重复 initialize）。
    if initialize_new_voters {
        let my1_idx = cluster.groups_per_node.iter().position(|g| g[0].node_id == 1).unwrap();
        for n in &cluster.groups_per_node[my1_idx] {
            if n.db.voter_ids().is_empty() {
                match tokio::time::timeout(Duration::from_secs(15), n.db.initialize_voters(&voters)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        let msg = e.to_string();
                        if !msg.contains("not allowed to initialize") && n.db.voter_ids().is_empty() {
                            panic!("initialize group {} failed: {e}", n.group_id);
                        }
                    }
                    Err(_) => panic!("initialize group {} timed out", n.group_id),
                }
            }
        }
    }

    // 等所有节点全部本地组就绪。
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let ready = cluster.groups_per_node.iter().all(|g| {
            g.iter().all(|n| !n.db.voter_ids().is_empty() && n.db.current_leader_hint().is_some())
        });
        if ready {
            break;
        }
        assert!(Instant::now() < deadline, "in-process raft groups failed to elect leaders");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    (cluster, voters, voter_ids)
}

fn pick_two_databases(router: &ShardDbRouter) -> (String, String, u32, u32) {
    for i in 0..5000u32 {
        let a = format!("tenant_alpha_{i}");
        let ga = router.group_id_for_database(&a);
        for j in 0..20u32 {
            let b = format!("tenant_beta_{i}_{j}");
            let gb = router.group_id_for_database(&b);
            if ga != gb {
                return (a, b, ga, gb);
            }
        }
    }
    panic!("could not find databases on distinct groups");
}

#[test]
fn default_shard_map_layout_and_constants() {
    assert_eq!(resolve_data_group_count(None), 8);
    assert_eq!(resolve_data_group_count(Some(0)), 8);
    assert_eq!(resolve_data_group_count(Some(5)), 5);
    assert_eq!(RAFT_IROH_ALPN, b"aisle/raft/1");
    assert_eq!(aisle_net::alpn::RAFT, RAFT_IROH_ALPN);

    let voters = BTreeSet::from([1u64, 2, 3]);
    let map8 = default_shard_map(8, &voters).unwrap();
    assert_eq!(map8.groups.len(), 8);
    for g in 1..=8u32 {
        assert_eq!(map8.slot_to_group.iter().filter(|x| **x == g).count(), 32);
        assert_eq!(map8.groups[&g].voter_node_ids, voters);
    }
    map8.validate().unwrap();

    let map3 = default_shard_map(3, &voters).unwrap();
    let sizes: Vec<usize> = (1..=3u32)
        .map(|g| map3.slot_to_group.iter().filter(|x| **x == g).count())
        .collect();
    assert_eq!(sizes.iter().sum::<usize>(), LOGICAL_SLOTS);
    assert_eq!(sizes.iter().min().unwrap() + 1, *sizes.iter().max().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn in_process_shard_map_persistence_cas_and_cross_group_tx() {
    tokio::time::timeout(Duration::from_secs(150), async {
        let tmp = tempfile::tempdir().unwrap();
        let secrets = vec![SecretKey::generate(), SecretKey::generate(), SecretKey::generate()];
        let voters: BTreeSet<u64> = BTreeSet::from([1u64, 2, 3]);
        let init_map = default_shard_map(K_TEST, &voters).unwrap();

        let (cluster, _, voter_ids) = start_inproc_cluster(
            tmp.path(),
            &secrets,
            K_TEST,
            Some(init_map.clone()),
            true,
        )
        .await;

        let r0 = ShardDbRouter::load_or_init(
            cluster.control_db(0),
            cluster.data_dbs(0),
            K_TEST,
            voter_ids.clone(),
        )
        .await
        .expect("load_or_init node 0");
        let r1 = ShardDbRouter::load_or_init(
            cluster.control_db(1),
            cluster.data_dbs(1),
            K_TEST,
            voter_ids.clone(),
        )
        .await
        .expect("load_or_init node 1");
        let r2 = ShardDbRouter::load_or_init(
            cluster.control_db(2),
            cluster.data_dbs(2),
            K_TEST,
            voter_ids.clone(),
        )
        .await
        .expect("load_or_init node 2");

        assert_eq!(r0.shard_map_snapshot(), init_map);
        assert_eq!(r1.shard_map_snapshot(), init_map);
        assert_eq!(r2.shard_map_snapshot(), init_map);
        assert_eq!(r0.group_ids(), vec![1, 2, 3]);

        // 路由映射一致性断言。
        for name in ["tenant_a", "tenant_b", "tenant_c", "orders", "billing"] {
            let expected = init_map.group_for_key(name.as_bytes()).unwrap().group_id;
            assert_eq!(r0.route_group_for_database(name), expected);
            assert_eq!(r0.group_id_for_database(name), expected);
        }

        // 跨组事务拒绝 + 原会话继续可用（在 g_a 所在 leader 节点上建 RoutedDbService）。
        let (db_a, db_b, ga, gb) = pick_two_databases(&r0);
        assert_ne!(ga, gb);
        let leader_idx = (0..3)
            .find(|i| cluster.data_dbs(*i)[&ga].is_leader())
            .expect("local leader for group ga exists");
        let router_leader = match leader_idx {
            0 => r0.clone(),
            1 => r1.clone(),
            _ => r2.clone(),
        };
        let svc = RoutedDbService::new(router_leader.clone());

        // 建表（非事务 execute 自动转发到组 leader）。
        svc.execute(Request::new(db_pb::ExecuteRequest {
            database: db_a.clone(),
            sql: "CREATE TABLE IF NOT EXISTS tx_items (id TEXT PRIMARY KEY, v INTEGER NOT NULL)".to_string(),
            params: vec![],
            request_id: uuid::Uuid::now_v7().to_string(),
            tx_id: String::new(),
        }))
        .await
        .expect("create tx_items via router");

        let begin = svc.begin(Request::new(db_pb::BeginRequest {
            database: db_a.clone(),
            consistency: db_pb::QueryConsistency::Linearizable as i32,
        })).await.expect("begin on group leader").into_inner();
        assert!(!begin.tx_id.is_empty());
        assert_eq!(router_leader.session_group(&begin.tx_id), Some(ga));

        let cross_exec = svc.execute(Request::new(db_pb::ExecuteRequest {
            database: db_b.clone(),
            sql: "INSERT INTO tx_items (id, v) VALUES ('evil', 1)".to_string(),
            params: vec![],
            request_id: uuid::Uuid::now_v7().to_string(),
            tx_id: begin.tx_id.clone(),
        })).await.expect_err("cross-group tx execute must be rejected");
        assert_eq!(cross_exec.code(), Code::InvalidArgument, "{cross_exec}");
        assert!(cross_exec.message().contains("cross-group"), "{cross_exec}");

        let cross_query = svc.query(Request::new(db_pb::QueryRequest {
            database: db_b.clone(),
            sql: "SELECT count(*) FROM tx_items".to_string(),
            params: vec![],
            consistency: db_pb::QueryConsistency::Linearizable as i32,
            tx_id: begin.tx_id.clone(),
        })).await.expect_err("cross-group tx query must be rejected");
        assert_eq!(cross_query.code(), Code::InvalidArgument, "{cross_query}");

        // 原会话在组 g_a 上仍能写入并提交。
        svc.execute(Request::new(db_pb::ExecuteRequest {
            database: db_a.clone(),
            sql: "INSERT INTO tx_items (id, v) VALUES ('kept', 42)".to_string(),
            params: vec![],
            request_id: uuid::Uuid::now_v7().to_string(),
            tx_id: begin.tx_id.clone(),
        })).await.expect("same-group tx execute still works after cross-group rejection");

        svc.commit(Request::new(db_pb::CommitRequest {
            database: db_a.clone(),
            tx_id: begin.tx_id.clone(),
        })).await.expect("commit on original group succeeds");
        assert_eq!(router_leader.session_group(&begin.tx_id), None);

        let check = svc.query(Request::new(db_pb::QueryRequest {
            database: db_a.clone(),
            sql: "SELECT v FROM tx_items WHERE id = 'kept'".to_string(),
            params: vec![],
            consistency: db_pb::QueryConsistency::Linearizable as i32,
            tx_id: String::new(),
        })).await.expect("linearizable query committed row").into_inner();
        assert_eq!(check.rows.len(), 1);

        // 非该组 leader 的节点通过 RoutedDbService 发起 Begin 也能自动转发到组 leader 并提交成功。
        let follower_idx = (0..3)
            .find(|i| !cluster.data_dbs(*i)[&ga].is_leader())
            .expect("a non-leader for group ga exists");
        let router_follower = match follower_idx {
            0 => r0.clone(),
            1 => r1.clone(),
            _ => r2.clone(),
        };
        let svc_follower = RoutedDbService::new(router_follower.clone());
        let fb = svc_follower.begin(Request::new(db_pb::BeginRequest {
            database: db_a.clone(),
            consistency: db_pb::QueryConsistency::Linearizable as i32,
        })).await.expect("begin on non-leader node forwards to group leader").into_inner();
        svc_follower.execute(Request::new(db_pb::ExecuteRequest {
            database: db_a.clone(),
            sql: "INSERT INTO tx_items (id, v) VALUES ('from_follower', 77)".to_string(),
            params: vec![],
            request_id: uuid::Uuid::now_v7().to_string(),
            tx_id: fb.tx_id.clone(),
        })).await.expect("tx execute on non-leader router");
        svc_follower.commit(Request::new(db_pb::CommitRequest {
            database: db_a.clone(),
            tx_id: fb.tx_id.clone(),
        })).await.expect("commit from non-leader router");
        assert_eq!(router_follower.session_group(&fb.tx_id), None);
        let cross_node_check = svc.query(Request::new(db_pb::QueryRequest {
            database: db_a.clone(),
            sql: "SELECT v FROM tx_items WHERE id = 'from_follower'".to_string(),
            params: vec![],
            consistency: db_pb::QueryConsistency::Linearizable as i32,
            tx_id: String::new(),
        })).await.expect("committed row from follower begin visible").into_inner();
        assert_eq!(cross_node_check.rows.len(), 1);
        assert_eq!(check.rows[0].values[0].value, Some(db_pb::db_value::Value::IntValue(42)));

        // 未知 tx_id 返回 NotFound；第二个会话跨组拒绝后可 Rollback。
        let unknown_tx = svc.rollback(Request::new(db_pb::RollbackRequest {
            database: db_a.clone(),
            tx_id: uuid::Uuid::now_v7().to_string(),
        })).await.expect_err("unknown tx rollback must fail");
        assert_eq!(unknown_tx.code(), Code::NotFound);

        let b2 = svc.begin(Request::new(db_pb::BeginRequest {
            database: db_a.clone(),
            consistency: db_pb::QueryConsistency::Linearizable as i32,
        })).await.unwrap().into_inner();
        let cross2 = svc.execute(Request::new(db_pb::ExecuteRequest {
            database: db_b.clone(),
            sql: "INSERT INTO tx_items (id, v) VALUES ('evil2', 2)".to_string(),
            params: vec![],
            request_id: uuid::Uuid::now_v7().to_string(),
            tx_id: b2.tx_id.clone(),
        })).await.unwrap_err();
        assert_eq!(cross2.code(), Code::InvalidArgument);
        svc.rollback(Request::new(db_pb::RollbackRequest {
            database: db_a.clone(),
            tx_id: b2.tx_id.clone(),
        })).await.expect("rollback after rejected cross-group statement");

        // CAS 测试：构造 slot 范围不同的 map2。
        let map1 = r0.shard_map_snapshot();
        let rev1 = r0.current_revision();
        assert_eq!(rev1, 1);
        let groups2: Vec<GroupPlacement> = (1..=K_TEST)
            .map(|g| GroupPlacement::new(g, voters.clone(), BTreeSet::new()))
            .collect();
        let map2 = ShardMap::from_group_ranges(
            groups2,
            vec![(1, 0..60), (2, 60..150), (3, 150..256)],
        )
        .unwrap();
        assert_ne!(map1, map2);

        assert!(matches!(
            r0.save_shard_map_cas(None, &map2).await,
            Err(ShardRouterError::RevisionConflict)
        ));
        assert!(matches!(
            r0.save_shard_map_cas(Some(999), &map2).await,
            Err(ShardRouterError::RevisionConflict)
        ));
        let rev2 = r0.save_shard_map_cas(Some(rev1), &map2).await.expect("valid CAS update");
        assert_eq!(rev2, 2);
        assert_eq!(r0.shard_map_snapshot(), map2);

        // 重启前用非 leader 组数据节点（restart 后 `shard_map=None` 也要被 install）确认。
        let Some(data0) = r0.data_db(1) else { panic!("data db 1 missing") };
        assert_eq!(data0.shard_map().await.unwrap(), map2);

        drop(svc);
        drop(router_leader);
        drop(r2);
        drop(r1);
        drop(r0);

        // 优雅停机，释放 WAL lock.hql。
        cluster.shutdown().await;
        for i in 0..3 {
            for gid in 0..=K_TEST {
                let lock = tmp.path()
                    .join(format!("node-{i}"))
                    .join(format!("group-{gid}"))
                    .join("wal")
                    .join("lock.hql");
                assert!(!lock.exists(), "lock.hql leaked at {}", lock.display());
            }
        }

        // 从同一批磁盘目录重启：故意传 `shard_map: None` 与错误的默认组数提示 `group_count = 7`，
        // 必须仍然从控制组 SQL 表读回停机前的 `map2`（revision=2, K=3），而不是重新生成默认映射。
        let (cluster2, _, voter_ids2) = start_inproc_cluster(
            tmp.path(),
            &secrets,
            K_TEST,
            None,
            false,
        )
        .await;

        let rr0 = ShardDbRouter::load_or_init(
            cluster2.control_db(0),
            cluster2.data_dbs(0),
            7, // 若从默认参数重建会生成 7 组；持久化恢复则忽略它。
            voter_ids2.clone(),
        )
        .await
        .expect("reloaded router from control SQL");

        assert_eq!(rr0.shard_map_snapshot(), map2, "reloaded ShardMap must equal pre-stop CAS map");
        assert_eq!(rr0.current_revision(), rev2);
        assert_eq!(rr0.group_ids(), vec![1, 2, 3]);

        // 直接从控制组 SQL 表查询原始行校验（不靠内存或默认构造函数）。
        let raw_rows = cluster2.control_db(0)
            .query(HostQueryRequest {
                sql: "SELECT revision, map_json FROM _aisle_shardmap_control WHERE singleton = 1".to_string(),
                params: vec![],
                consistency: Consistency::Linearizable,
            })
            .await
            .expect("direct SQL read of shard map table");
        assert_eq!(raw_rows.rows.len(), 1);
        assert_eq!(raw_rows.rows[0][0], SqlValue::Integer(rev2));
        let SqlValue::Text(json_text) = &raw_rows.rows[0][1] else { panic!("map_json not text") };
        let sql_map: ShardMap = serde_json::from_str(json_text).unwrap();
        assert_eq!(sql_map, map2);

        // 各数据组内部 ShardMapRegistry 也已被安装同一 map2。
        for (_, db) in cluster2.data_dbs(0) {
            assert_eq!(db.shard_map().await.unwrap(), map2);
        }

        drop(rr0);
        cluster2.shutdown().await;
        for i in 0..3 {
            for gid in 0..=K_TEST {
                let lock = tmp.path()
                    .join(format!("node-{i}"))
                    .join(format!("group-{gid}"))
                    .join("wal")
                    .join("lock.hql");
                assert!(!lock.exists(), "lock.hql leaked after restart stop at {}", lock.display());
            }
        }
    })
    .await
    .expect("shard_router_e2e timed out");
}
