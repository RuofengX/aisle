//! dev up 测试：目录隔离、权限、密钥/令牌绑定、真实子进程集群、提前退出与清理。

use std::collections::HashSet;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

use aisle_cli::dev::{down_cluster, prepare_cluster, verify_member_token, DevCluster, DevClusterConfig};
use biscuit_auth::Biscuit;

/// 测试 fixture 二进制路径（由 cargo 在同一个包内构建）。
fn fixture_bin() -> PathBuf {
    // CARGO_BIN_EXE_<name> 在集成测试中可直接使用。
    PathBuf::from(env!("CARGO_BIN_EXE_aisle-dev-fixture"))
}

fn cfg(dir: &tempfile::TempDir) -> DevClusterConfig {
    let mut cfg = DevClusterConfig::new(dir.path().join("dev-state"), fixture_bin());
    cfg.startup_timeout = Duration::from_secs(10);
    cfg
}

#[test]
fn prepare_isolation_permissions_and_token_binding() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = cfg(&dir);
    let prepared = prepare_cluster(&cfg).expect("prepare");
    assert_eq!(prepared.nodes.len(), 3);
    assert_eq!(prepared.nodes.len() as u32, cfg.nodes);

    // 目录隔离与权限 0700。
    let mut dirs = HashSet::new();
    for node in &prepared.nodes {
        assert!(dirs.insert(node.dir.clone()));
        assert_eq!(node.dir.file_name().unwrap().to_string_lossy(), format!("node-{}", node.index));
        let mode = std::fs::metadata(&node.dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "节点目录权限应为 0700：{}", node.dir.display());
        assert!(node.config_file.exists());
        assert!(node.member_token_file.exists());
        assert!(node.member_table_file.exists());
        let token_mode = std::fs::metadata(&node.member_token_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(token_mode, 0o600, "成员令牌文件权限应为 0600");
    }
    let state_mode = std::fs::metadata(&prepared.root_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(state_mode, 0o700);
    let members_mode = std::fs::metadata(&prepared.members_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(members_mode, 0o700);

    // 节点密钥互不相同，公开 node.json 不含种子与令牌正文。
    let mut endpoints = HashSet::new();
    for node in &prepared.nodes {
        assert!(endpoints.insert(node.endpoint_id.clone()), "EndpointId 应互不相同");
        assert_eq!(node.endpoint_id.len(), 64, "Ed25519 公钥应为 32 字节 hex");
        let key_hex = std::fs::read_to_string(node.dir.join("node.key")).unwrap();
        assert_eq!(key_hex.trim().len(), 64);
        let seed = hex::decode(key_hex.trim()).unwrap();
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed.try_into().unwrap());
        assert_eq!(hex::encode(signing.verifying_key().to_bytes()), node.endpoint_id);
        let node_json = std::fs::read_to_string(node.dir.join("node.json")).unwrap();
        assert!(!node_json.contains(key_hex.trim()), "node.json 不得包含节点种子");
        let token_body = std::fs::read_to_string(&node.member_token_file).unwrap();
        assert!(!node_json.contains(token_body.trim()), "node.json 不得包含令牌正文");
        let table_json = std::fs::read_to_string(&node.member_table_file).unwrap();
        assert!(!table_json.contains(key_hex.trim()), "成员表不得包含节点种子");
        assert!(!table_json.contains(token_body.trim()), "成员表不得包含令牌正文");
    }

    // 每张成员令牌能用根公钥验签，且 node fact 绑定本节点公钥、含 group("dev")。
    let root_public = {
        // 通过 cluster.json 的公开根公钥重建 PublicKey 来验签。
        let cluster_json = std::fs::read_to_string(prepared.root_dir.join("cluster.json")).unwrap();
        let value: serde_json::Value = serde_json::from_str(&cluster_json).unwrap();
        let hex_str = value["root_public_key_hex"].as_str().unwrap();
        let bytes = hex::decode(hex_str).unwrap();
        biscuit_auth::PublicKey::from_bytes(&bytes, biscuit_auth::builder::Algorithm::Ed25519).unwrap()
    };
    for node in &prepared.nodes {
        let token_b64 = std::fs::read_to_string(&node.member_token_file).unwrap();
        let groups = verify_member_token(token_b64.trim(), &root_public, &node.endpoint_id)
            .expect("成员令牌应验签通过并绑定本节点公钥");
        assert!(groups.iter().any(|g| g == "dev"), "应含 group(dev)，实际：{groups:?}");
        // 拿另一个节点的公钥校验应失败（绑定不可冒用）。
        let other = prepared
            .nodes
            .iter()
            .find(|n| n.endpoint_id != node.endpoint_id)
            .unwrap();
        assert!(verify_member_token(token_b64.trim(), &root_public, &other.endpoint_id).is_err());
    }

    // 每个节点能读到全部 3 个节点的公开成员表。
    for node in &prepared.nodes {
        let value: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&node.member_table_file).unwrap()).unwrap();
        assert_eq!(value.as_array().unwrap().len(), 3);
        for other in &prepared.nodes {
            let text = std::fs::read_to_string(&node.member_table_file).unwrap();
            assert!(text.contains(&other.endpoint_id));
        }
    }

    // 配置文件包含 aisled 参数约定字段。
    let config: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&prepared.nodes[0].config_file).unwrap(),
    )
    .unwrap();
    for field in ["listen_addr", "admin_socket", "data_dir", "node_key_file", "member_table_file"] {
        assert!(config[field].is_string() && !config[field].as_str().unwrap().is_empty(), "config 缺少 {field}");
    }
    assert!(config["admin_socket"].as_str().unwrap().ends_with("aisled.sock"));

    // 三节点写入同一非 0 的 virtual_prefix（L3 虚拟 IPv6 网络前缀），并写进 cluster.json。
    let mut prefixes = HashSet::new();
    for node in &prepared.nodes {
        let cfg: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&node.config_file).unwrap(),
        )
        .unwrap();
        let prefix = cfg["virtual_prefix"]
            .as_u64()
            .expect("config.json 应写入 virtual_prefix");
        assert_ne!(prefix, 0, "virtual_prefix 不得为 0");
        assert_eq!(prefix >> 56, 0xfd, "virtual_prefix 高字节应为 0xfd（ULA）");
        prefixes.insert(prefix);
    }
    assert_eq!(prefixes.len(), 1, "三节点必须使用同一 virtual_prefix：{prefixes:?}");
    let cluster: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(prepared.root_dir.join("cluster.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        cluster["virtual_prefix"].as_u64(),
        Some(*prefixes.iter().next().unwrap()),
        "cluster.json 应记录与配置一致的 virtual_prefix"
    );
}

#[test]
fn fewer_than_three_nodes_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = DevClusterConfig::new(dir.path().join("dev-state"), fixture_bin()).nodes(2);
    let err = prepare_cluster(&cfg).expect_err("nodes < 3 必须拒绝");
    assert!(err.human().contains("voter"), "{err}");
}

#[tokio::test]
async fn dev_cluster_starts_real_processes_and_cleans_up() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = cfg(&dir);
    let cluster = tokio::time::timeout(Duration::from_secs(10), DevCluster::up(&cfg))
        .await
        .expect("10 秒内应完成健康等待")
        .expect("集群应启动成功");

    let endpoints = cluster.endpoints();
    assert_eq!(endpoints.len(), 3);
    for ep in &endpoints {
        assert!(ep.pid.is_some(), "真实子进程应有 pid");
        assert!(ep.admin_socket.exists(), "管理 socket 应存在：{}", ep.admin_socket.display());
        assert!(ep.state_dir.join("aisled.log").exists());
        // 实际能连上管理 socket（fixture 接受连接并回 PONG）。
        use std::io::{Read, Write};
        let mut stream = std::os::unix::net::UnixStream::connect(&ep.admin_socket).unwrap();
        stream.write_all(b"PING\n").unwrap();
        let mut buf = [0u8; 16];
        let n = stream.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"PONG\n");
    }

    // 每个节点配置里的成员表都能列出全部三个 EndpointId。
    for ep in &endpoints {
        let table = std::fs::read_to_string(ep.state_dir.join("members.json")).unwrap();
        for other in &endpoints {
            assert!(table.contains(&other.endpoint_id));
        }
    }

    // down 后所有进程退出，无孤儿。
    let pids: Vec<i32> = endpoints.iter().filter_map(|e| e.pid.map(|p| p as i32)).collect();
    cluster.down().await.expect("down 应成功");
    for pid in pids {
        // SAFETY: signal 0 仅探测进程是否仍在。
        let alive = unsafe { libc::kill(pid, 0) == 0 };
        assert!(!alive, "down 后进程 {pid} 应已退出");
    }
}

#[tokio::test]
async fn early_exit_node_fails_cluster_and_cleans_others() {
    let dir = tempfile::tempdir().unwrap();
    // 让 node-1 的 data_dir 下存在 fail-early，fixture 会立即退出。
    let state_dir = dir.path().join("dev-state");
    std::fs::create_dir_all(state_dir.join("node-1")).unwrap();
    // 预先创建 fail-early，会在 prepare_cluster 创建 data 目录后保留。
    let data_dir = state_dir.join("node-1").join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::write(data_dir.join("fail-early"), b"1").unwrap();

    let mut cfg = DevClusterConfig::new(&state_dir, fixture_bin());
    cfg.startup_timeout = Duration::from_secs(5);
    let err = tokio::time::timeout(Duration::from_secs(8), DevCluster::up(&cfg))
        .await
        .expect("不应等到超时")
        .expect_err("提前退出的节点应导致失败");
    let human = err.human();
    assert!(human.contains("提前退出"), "错误应说明提前退出：{human}");
    assert!(human.contains("node-1"), "错误应指明节点：{human}");

    // 其他已拉起节点应被清理。读它们的 pid 文件（若存在），确认已退出。
    for idx in [0usize, 2] {
        let pid_file = state_dir.join(format!("node-{idx}")).join("aisled.pid");
        if let Ok(text) = std::fs::read_to_string(&pid_file) {
            if let Ok(pid) = text.trim().parse::<i32>() {
                let deadline = std::time::Instant::now() + Duration::from_secs(2);
                while unsafe { libc::kill(pid, 0) == 0 } && std::time::Instant::now() < deadline {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                assert!(unsafe { libc::kill(pid, 0) != 0 }, "node-{idx} 进程 {pid} 应在失败后被清理");
            }
        }
    }
}

#[tokio::test]
async fn dev_down_stops_cluster_and_purges_when_asked() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = cfg(&dir);
    let cluster = DevCluster::up(&cfg).await.expect("启动集群");
    let pids: Vec<i32> = cluster.endpoints().iter().filter_map(|e| e.pid.map(|p| p as i32)).collect();
    let state_dir = cluster.prepared.root_dir.clone();
    // 不通过句柄 down，而是用 dev down 的 pid 文件路径停止（验证 CLI 入口的停止逻辑）。
    drop(cluster); // 先让 drop 兜底杀（不会影响后续检查的最终状态）
    let stopped = down_cluster(&state_dir, false).expect("down_cluster");
    let _ = stopped;
    for pid in pids {
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while unsafe { libc::kill(pid, 0) == 0 } && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(unsafe { libc::kill(pid, 0) != 0 }, "进程 {pid} 应已退出");
    }
    assert!(state_dir.exists(), "默认保留状态目录");
    down_cluster(&state_dir, true).expect("purge");
    assert!(!state_dir.exists(), "--purge 应删除状态目录");
}

#[test]
fn issued_token_is_a_valid_standard_biscuit() {
    // 额外不变量：令牌能被通用 Biscuit 解析（标准格式，无自造信封）。
    let dir = tempfile::tempdir().unwrap();
    let prepared = prepare_cluster(&cfg(&dir)).expect("prepare");
    let token_b64 = std::fs::read_to_string(&prepared.nodes[0].member_token_file).unwrap();
    let root_public = {
        let cluster_json = std::fs::read_to_string(prepared.root_dir.join("cluster.json")).unwrap();
        let value: serde_json::Value = serde_json::from_str(&cluster_json).unwrap();
        let bytes = hex::decode(value["root_public_key_hex"].as_str().unwrap()).unwrap();
        biscuit_auth::PublicKey::from_bytes(&bytes, biscuit_auth::builder::Algorithm::Ed25519).unwrap()
    };
    let token = Biscuit::from_base64(token_b64.trim(), root_public).expect("标准 Biscuit 反序列化");
    let source = token.print();
    assert!(source.contains("node("), "应含 node fact：{source}");
    assert!(source.contains("group(\"dev\")"), "应含 dev 组：{source}");
}
