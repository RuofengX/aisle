//! 3 个真实 `aisled` 子进程共享 `members_dir` 的**多组 iroh Raft**故障切换测试（默认 K=8 数据组 + group_id=0 控制组）。
//!
//! - 所有 Raft 流量跑在 iroh ALPN `b"aisle/raft/1"` 上：`RaftNode.addr` 为 64 位 hex EndpointId，进程无任何 Raft TCP 监听；
//! - 选 3 个映射到不同物理数据组的 database，通过本机 `service.sock` 建表/写入/LINEARIZABLE 读；
//! - SIGKILL 第 1 个 voter（剩 2/3 quorum）：各数据组写读继续成功；
//! - SIGKILL 第 2 个 voter（剩 1/3 voter）：强一致写与默认 LINEARIZABLE 读失败（不脑裂），
//!   而 `LOCAL_SNAPSHOT` 仍能读到已提交数据。

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use aisle_node::shard_router::{default_shard_map, group_id_in_map};
use aisle_proto::admin::v1::admin_service_client::AdminServiceClient;
use aisle_proto::admin::v1::{GetStatusRequest, GetStatusResponse};
use aisle_sdk::app::{AppContext, InstanceDeclaration, RuntimeTransport};
use aisle_sdk::db::{DbClient, DbValue, QueryConsistency};
use tonic::transport::Channel;

use support::{ClusterNode, poll_until, start_3node_cluster};

/// 通过 `/proc/<pid>/fd` 的 socket inode 精确过滤本进程拥有的 TCP LISTEN socket。
fn process_tcp_listens(pid: u32) -> BTreeMap<u16, String> {
    let mut inodes = BTreeSet::new();
    if let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) {
        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path()) {
                let s = target.to_string_lossy().to_string();
                if let Some(ino) = s.strip_prefix("socket:[").and_then(|x| x.strip_suffix(']')) {
                    inodes.insert(ino.to_string());
                }
            }
        }
    }
    let mut out = BTreeMap::new();
    for table in [format!("/proc/{pid}/net/tcp"), format!("/proc/{pid}/net/tcp6")] {
        let Ok(text) = fs::read_to_string(&table) else { continue };
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 || cols[3] != "0A" {
                continue;
            }
            if !inodes.contains(cols[9]) {
                continue;
            }
            let Some((ip_hex, port_hex)) = cols[1].split_once(':') else { continue };
            let Ok(port) = u16::from_str_radix(port_hex, 16) else { continue };
            let ip_str = if ip_hex.len() == 8 {
                let b: Vec<u8> = (0..4)
                    .map(|i| u8::from_str_radix(&ip_hex[i * 2..i * 2 + 2], 16).unwrap_or(0))
                    .collect();
                std::net::Ipv4Addr::new(b[3], b[2], b[1], b[0]).to_string()
            } else if ip_hex == "00000000000000000000000001000000" {
                "::1".to_string()
            } else {
                format!("raw:{ip_hex}")
            };
            out.insert(port, ip_str);
        }
    }
    out
}

fn process_rss_kb(pid: u32) -> u64 {
    if let Ok(text) = fs::read_to_string(format!("/proc/{pid}/status")) {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                return rest.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(0);
            }
        }
    }
    0
}

async fn admin_get_status(node: &ClusterNode) -> GetStatusResponse {
    let ch: Channel = support::connect_uds_channel(&node.admin_socket).await;
    let mut client = AdminServiceClient::new(ch);
    client.get_status(GetStatusRequest {}).await.expect("admin GetStatus").into_inner()
}

fn three_databases_on_distinct_groups() -> (Vec<String>, Vec<u32>) {
    let voters = BTreeSet::from([1u64, 2, 3]);
    let map = default_shard_map(8, &voters).unwrap();
    assert_eq!(map.groups.len(), 8);
    let mut names = Vec::new();
    let mut groups = Vec::new();
    for i in 0..2000u32 {
        let candidate = format!("shard_db_{i}");
        let g = group_id_in_map(&map, &candidate);
        assert_eq!(g, map.group_for_key(candidate.as_bytes()).unwrap().group_id);
        if !groups.contains(&g) {
            names.push(candidate);
            groups.push(g);
            if names.len() == 3 {
                return (names, groups);
            }
        }
    }
    panic!("could not find 3 database names on distinct groups");
}

async fn create_and_seed(db: &DbClient, node: &ClusterNode) {
    assert!(poll_until(Duration::from_secs(25), || {
        let db = db.clone();
        async move {
            db.execute(
                "CREATE TABLE IF NOT EXISTS failover_items (id TEXT PRIMARY KEY, val INTEGER NOT NULL)",
                vec![],
            )
            .await
            .is_ok()
        }
    }).await, "create table never succeeded; log={}", node.log_text());

    for (id, val) in [("a", 1i64), ("b", 2), ("c", 3)] {
        let ok = poll_until(Duration::from_secs(20), || {
            let db = db.clone();
            async move {
                db.execute(
                    "INSERT INTO failover_items (id, val) VALUES (?1, ?2)",
                    vec![DbValue::Text(id.into()), DbValue::Int(val)],
                )
                .await
                .is_ok()
            }
        }).await;
        assert!(ok, "initial insert {id} failed");
    }
    let initial = db.query("SELECT count(*) FROM failover_items", vec![]).await.unwrap();
    assert_eq!(initial.rows[0][0], DbValue::Int(3));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn three_aisled_processes_raft_failover_and_no_split_brain_e2e() {
    tokio::time::timeout(Duration::from_secs(180), async {
        // 不显式配置 raft_groups -> 默认 K=8 数据组（group 1..=8）+ 控制组 group 0（共 9 组/进程）。
        let t0 = Instant::now();
        let mut cluster = start_3node_cluster("aisle-raft-failover-e2e", &["main"]).await;
        let startup_ms = t0.elapsed().as_millis();

        // 1) 地址文件里的 addr 是 64 位小写 hex EndpointId（不是 socket 地址），持久目录含控制组+8 数据组。
        for node in &cluster.nodes {
            for gid in 0..=8u32 {
                assert!(
                    node.node_dir.join("data").join("raft").join(format!("group-{gid}")).is_dir(),
                    "raft group-{gid} dir missing on {}",
                    node.node_dir.display()
                );
            }
        }
        for id in 1..=3u32 {
            let path: PathBuf = cluster.members_dir.join(format!("raft-group0-node-{id}.json"));
            let text = fs::read_to_string(&path).unwrap();
            let v: serde_json::Value = serde_json::from_str(&text).unwrap();
            let addr = v["addr"].as_str().unwrap().to_string();
            assert_eq!(addr.len(), 64, "addr must be 64-char EndpointId hex: {addr}");
            assert!(addr.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
            assert!(addr.parse::<SocketAddr>().is_err(), "addr must NOT be socket addr: {addr}");
            assert_eq!(v["node_id"].as_u64().unwrap(), u64::from(id));
        }

        // 2) 验证子进程没有开启任何 Raft TCP LISTEN：唯一的 TCP LISTEN 是回环 HTTP IngressProxy。
        let mut rss_list = Vec::new();
        for node in &cluster.nodes {
            let pid = node.pid().unwrap();
            let status = admin_get_status(node).await;
            let ingress_sa: SocketAddr = status.http_ingress_addr.parse().expect("valid http_ingress_addr");
            let listens = process_tcp_listens(pid);
            assert_eq!(
                listens.keys().copied().collect::<BTreeSet<_>>(),
                BTreeSet::from([ingress_sa.port()]),
                "aisled pid {pid} has unexpected TCP LISTEN sockets (expected only http_ingress {ingress_sa}): {listens:?}"
            );
            assert!(listens.values().all(|ip| ip == "127.0.0.1" || ip == "::1"));
            rss_list.push(process_rss_kb(pid));
        }
        eprintln!(
            "[perf] default K=8 (9 groups/proc) 3-node ready in {startup_ms} ms; RSS per aisled (MB): {:?}",
            rss_list.iter().map(|kb| kb / 1024).collect::<Vec<_>>()
        );

        // 3) 挑 3 个映射到不同 group_id 的库，经实例 service.sock 建表写入。
        let (db_names, group_ids) = three_databases_on_distinct_groups();
        assert_ne!(group_ids[0], group_ids[1]);
        assert_ne!(group_ids[1], group_ids[2]);
        assert_ne!(group_ids[0], group_ids[2]);
        eprintln!("[perf] databases {db_names:?} route to physical groups {group_ids:?}");

        let ctx_a = AppContext::connect_with(
            RuntimeTransport::Socket(cluster.nodes[0].runtime_sock("main")),
            "main",
            InstanceDeclaration {
                app_id: "raft-app".into(),
                service_name: "raft-svc".into(),
                requested_capabilities: db_names.iter().map(|d| format!("db:{d}")).collect(),
                placements: vec![],
            },
        )
        .await
        .expect("register instance A on node 0");

        assert!(Path::new(ctx_a.service_address()).exists());
        let dbs = vec![
            ctx_a.db(&db_names[0]).await.unwrap(),
            ctx_a.db(&db_names[1]).await.unwrap(),
            ctx_a.db(&db_names[2]).await.unwrap(),
        ];
        for db in &dbs {
            create_and_seed(db, &cluster.nodes[0]).await;
        }

        // 4) SIGKILL 第 1 个 voter（节点 2）→ 剩 2/3 quorum，各分片组写读都继续成功。
        let killed_pid_2 = cluster.nodes[2].pid().unwrap();
        cluster.nodes[2].kill_and_wait().await;
        assert!(!Path::new(&format!("/proc/{killed_pid_2}")).exists());

        for db in &dbs {
            let wrote_after_first_kill = poll_until(Duration::from_secs(25), || {
                let db = db.clone();
                async move {
                    db.execute(
                        "INSERT INTO failover_items (id, val) VALUES (?1, ?2)",
                        vec![DbValue::Text("d".into()), DbValue::Int(4)],
                    )
                    .await
                    .is_ok()
                }
            })
            .await;
            assert!(wrote_after_first_kill, "2/3 quorum write must succeed after killing one voter");

            let read_after_first = poll_until(Duration::from_secs(15), || {
                let db = db.clone();
                async move {
                    match db.query("SELECT count(*) FROM failover_items", vec![]).await {
                        Ok(res) => res.rows.first().and_then(|r| r.first()) == Some(&DbValue::Int(4)),
                        Err(_) => false,
                    }
                }
            })
            .await;
            assert!(read_after_first, "LINEARIZABLE read after first kill must return 4 rows");
        }

        // 确保节点 0 本地 SQLite 已应用这 4 行（LOCAL_SNAPSHOT 读到 4），再杀第 2 个 voter。
        for db in &dbs {
            let applied_on_node0 = poll_until(Duration::from_secs(15), || {
                let db = db.clone();
                async move {
                    match db.query_with_consistency(
                        "SELECT count(*) FROM failover_items",
                        vec![],
                        QueryConsistency::LocalSnapshot,
                    ).await {
                        Ok(res) => res.rows.first().and_then(|r| r.first()) == Some(&DbValue::Int(4)),
                        Err(_) => false,
                    }
                }
            }).await;
            assert!(applied_on_node0, "node 0 local snapshot must have 4 rows before second kill");
        }

        // 5) 再 SIGKILL 节点 1 → 只剩节点 0 共 1/3 voter，绝不能脑裂。
        let killed_pid_1 = cluster.nodes[1].pid().unwrap();
        cluster.nodes[1].kill_and_wait().await;
        assert!(!Path::new(&format!("/proc/{killed_pid_1}")).exists());

        tokio::time::sleep(Duration::from_millis(400)).await;

        for db in &dbs {
            let (write_res, lin_query_res) = tokio::time::timeout(Duration::from_secs(22), async {
                tokio::join!(
                    db.execute(
                        "INSERT INTO failover_items (id, val) VALUES (?1, ?2)",
                        vec![DbValue::Text("must-not-commit".into()), DbValue::Int(99)],
                    ),
                    db.query("SELECT count(*) FROM failover_items", vec![]),
                )
            })
            .await
            .expect("strong-consistency ops must finish/fail within 22s with 1/3 voters");
            assert!(write_res.is_err(), "write with 1/3 voters must NOT succeed (no split brain)");
            assert!(lin_query_res.is_err(), "LINEARIZABLE query with 1/3 voters must NOT succeed (no split brain)");

            let snapshot_ok = poll_until(Duration::from_secs(12), || {
                let db = db.clone();
                async move {
                    match db.query_with_consistency(
                        "SELECT count(*) FROM failover_items",
                        vec![],
                        QueryConsistency::LocalSnapshot,
                    ).await {
                        Ok(res) => res.rows.first().and_then(|r| r.first()) == Some(&DbValue::Int(4)),
                        Err(_) => false,
                    }
                }
            })
            .await;
            assert!(snapshot_ok, "LOCAL_SNAPSHOT must still serve committed data from last surviving voter");
        }

        let node0_pid = cluster.nodes[0].pid().unwrap();
        drop(dbs);
        drop(ctx_a);
        cluster.kill_all().await;
        for pid in [killed_pid_2, killed_pid_1, node0_pid] {
            assert!(!Path::new(&format!("/proc/{pid}")).exists(), "aisled pid {pid} leaked");
        }
    })
    .await
    .expect("raft_process_failover_e2e timed out (180s budget)");
}
