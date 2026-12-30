//! 服务交互测试：
//! 1. 三个内置服务通过 `BuiltinServices` 共享后端协同工作（发布 Release → 写配置与
//!    ShardMap → 解析服务目录健康副本并路由分片）；
//! 2. 生产后端 `SdkKvBackend` 通过真实 `aisle-sdk::Kv`（标准 redis 1.8 客户端）读写
//!    RESP 服务端，证明内置服务确实只通过公开 SDK 接口工作；
//! 3. OpenFaaS `/_/health` 与 `/_/ready` 契约端点可用。

use std::collections::HashMap;
use std::io::Cursor;
use std::sync::{Arc, Mutex};

use aisle_sdk::Kv;
use aisle_sdk::PublisherPolicy;
use aisle_sdk::release::ReleaseDescriptor;
use aisle_services::backend::MemoryBackend;
use aisle_services::directory::DEFAULT_LEASE_TTL_SECS;
use aisle_services::health::{HealthState, spawn_health_server};
use aisle_services::{
    BuiltinServices, Lease, SdkKvBackend, ServiceDirectory, ServiceError, ShardGroup, ShardMap,
};
use minisign::{KeyAlgorithm, KeyPair, sign};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn make_lease(service: &str, instance: &str, capacity: u32, gpu: bool) -> Lease {
    Lease {
        service_name: service.to_string(),
        instance_id: instance.to_string(),
        endpoint_id: format!("node-{instance}"),
        version: "0.1.2".to_string(),
        labels: if gpu {
            vec![("gpu".into(), "true".into())]
        } else {
            Vec::new()
        },
        capacity,
        seq: 1,
        expires_at_unix_secs: Lease::now() + DEFAULT_LEASE_TTL_SECS as i64,
    }
}

fn signed_release(kp: &KeyPair, seq: u64) -> (Vec<u8>, String) {
    let desc = ReleaseDescriptor {
        format_version: 1,
        app_id: "demo-api".to_string(),
        version: format!("0.1.{seq}"),
        revision_seq: seq,
        commit_oid: format!("{:040x}", seq * 7),
        source_blob_hash: Some("ab".repeat(32)),
        vendor_blob_hash: None,
        build_digest: "cd".repeat(32),
        requested_capabilities: vec!["db:orders".to_string(), "kv:session:*".to_string()],
    };
    let bytes = desc.canonical_bytes().unwrap();
    let sig = sign(
        Some(&kp.pk),
        &kp.sk,
        Cursor::new(&bytes),
        Some("timestamp:1700000000\tfile:release.json"),
        Some("signature from test release key"),
    )
    .unwrap();
    (bytes, sig.to_string())
}

#[tokio::test]
async fn three_builtin_services_interact_over_shared_backend() {
    let kp = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
    let pk = kp.pk.to_base64();
    let mut policy = PublisherPolicy::new();
    policy.trust_publisher_key(&pk);

    // 三个内置服务共享同一个 MemoryBackend（克隆共享 Arc 表）。
    let shared_backend = MemoryBackend::new();
    let services = BuiltinServices::new(shared_backend.clone(), policy.clone());

    // 1) 软件源发布新版本（验签通过）。
    let (bytes1, sig1) = signed_release(&kp, 1);
    let v1 = services
        .publish_release(&bytes1, &sig1, &pk)
        .await
        .expect("publish v1");
    assert_eq!(v1.descriptor.app_id, "demo-api");
    let (bytes2, sig2) = signed_release(&kp, 2);
    services
        .publish_release(&bytes2, &sig2, &pk)
        .await
        .expect("publish v2");
    assert_eq!(
        services
            .latest_release("demo-api")
            .await
            .unwrap()
            .descriptor
            .revision_seq,
        2
    );
    assert_eq!(services.list_releases("demo-api").await.unwrap().len(), 2);

    // 用另一把未登记私钥签名发布的版本被拒（PermissionDenied），索引不变。
    let stranger = KeyPair::generate_unencrypted_keypair(KeyAlgorithm::Ed25519).unwrap();
    let (bad_bytes, bad_sig) = signed_release(&stranger, 99);
    let err = services
        .publish_release(&bad_bytes, &bad_sig, &stranger.pk.to_base64())
        .await
        .expect_err("untrusted publisher rejected");
    assert!(matches!(err, ServiceError::PermissionDenied(_)));
    assert_eq!(services.list_releases("demo-api").await.unwrap().len(), 2);

    // 2) 元数据：保存 ShardMap 与配置。
    let mut map = ShardMap::new();
    map.add_group(ShardGroup {
        group_id: 1,
        slot_start: 0,
        slot_end: 128,
        voters: vec!["n1".into(), "n2".into(), "n3".into()],
    })
    .unwrap();
    map.add_group(ShardGroup {
        group_id: 2,
        slot_start: 128,
        slot_end: 256,
        voters: vec!["n4".into(), "n5".into(), "n6".into(), "n7".into()],
    })
    .unwrap();
    services.save_shard_map(&map).await.unwrap();
    services.put_config("traffic.demo-api", "10").await.unwrap();

    // 尚未查到对应分片的键与缺失配置返回结构化 NotFound。
    assert_eq!(
        services.get_config("no.such.config").await.unwrap_err(),
        ServiceError::NotFound("config no.such.config".into())
    );
    assert_eq!(services.get_config("traffic.demo-api").await.unwrap(), "10");

    // 3) 服务目录：实例租约 + 标签筛选。
    services
        .announce(make_lease("demo-api", "i-a", 300, true), Lease::now())
        .await
        .unwrap();
    services
        .announce(make_lease("demo-api", "i-b", 100, false), Lease::now())
        .await
        .unwrap();
    let resolved = services
        .resolve_service("demo-api", Lease::now())
        .await
        .unwrap();
    assert_eq!(resolved.len(), 2);
    let gpu_only = services
        .resolve_service_with_labels("demo-api", &[("gpu".into(), "true".into())], Lease::now())
        .await
        .unwrap();
    assert_eq!(gpu_only.len(), 1);
    assert_eq!(gpu_only[0].instance_id, "i-a");

    // 4) 跨服务联动：按发布版本给目录里的每个实例定位它应写的物理分片组。
    let latest = services.latest_release("demo-api").await.unwrap();
    let target_group = services.shard_for_key(b"orders:order-42").await.unwrap();
    assert!(target_group.voters.len() >= 3);
    for lease in &resolved {
        assert_eq!(lease.version, latest.descriptor.version);
    }

    // voters 缩减到 2 个组分片的错误 ShardMap 通过服务接口同样被拒。
    let mut bad_map = map.clone();
    bad_map.groups[0].voters.truncate(2);
    assert!(services.save_shard_map(&bad_map).await.is_err());
    // 空服务名查询返回 InvalidArgument。
    assert_eq!(
        services
            .resolve_service(" ", Lease::now())
            .await
            .unwrap_err(),
        ServiceError::InvalidArgument("service_name must not be empty".into())
    );

    // 确认后端共享：单独的 ServiceDirectory 句柄也能读到 BuiltinServices 写下的目录租约。
    let standalone_dir = ServiceDirectory::new(shared_backend);
    assert_eq!(
        standalone_dir
            .resolve("demo-api", Lease::now())
            .await
            .unwrap()
            .len(),
        2
    );
}

#[tokio::test]
async fn openfaas_health_and_ready_contract() {
    let state = HealthState::default();
    let (port, handle) = spawn_health_server(0, state.clone()).await.unwrap();
    assert!(!state.is_ready());

    let code_not_ready = http_get_status(port, "/_/ready").await;
    assert_eq!(code_not_ready, 429);
    assert_eq!(http_get_status(port, "/_/health").await, 200);

    state.set_ready(true);
    assert_eq!(http_get_status(port, "/_/ready").await, 200);
    assert_eq!(http_get_status(port, "/nope").await, 404);
    handle.abort();
}

async fn http_get_status(port: u16, path: &str) -> u16 {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut buf = vec![0u8; 512];
    let n = s.read(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf[..n])
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// 生产后端 `SdkKvBackend` 通过真实 `aisle-sdk::Kv`（redis 1.8）测试。

#[derive(Default)]
struct MiniRedis {
    strings: HashMap<String, Vec<u8>>,
}

async fn start_mini_redis() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let store = Arc::new(Mutex::new(MiniRedis::default()));
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let store = store.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                loop {
                    let mut chunk = [0u8; 4096];
                    let n = match socket.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    while let Some((args, rest)) = read_resp_command(&buf) {
                        buf.drain(..rest);
                        let mut out = Vec::new();
                        let cmd = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
                        let key = args
                            .get(1)
                            .map(|k| String::from_utf8_lossy(k).into_owned())
                            .unwrap_or_default();
                        {
                            let mut map = store.lock().unwrap();
                            match cmd.as_str() {
                                "PING" => out.extend_from_slice(b"+PONG\r\n"),
                                "SET" | "SETEX" => {
                                    let idx = if cmd == "SETEX" { 3 } else { 2 };
                                    if args.len() > idx {
                                        map.strings.insert(key, args[idx].clone());
                                        out.extend_from_slice(b"+OK\r\n");
                                    } else {
                                        out.extend_from_slice(b"-ERR bad args\r\n");
                                    }
                                }
                                "GET" => match map.strings.get(&key) {
                                    Some(v) => {
                                        out.extend_from_slice(
                                            format!("${}\r\n", v.len()).as_bytes(),
                                        );
                                        out.extend_from_slice(v);
                                        out.extend_from_slice(b"\r\n");
                                    }
                                    None => out.extend_from_slice(b"$-1\r\n"),
                                },
                                "DEL" => {
                                    let n = map.strings.remove(&key).is_some() as i64;
                                    out.extend_from_slice(format!(":{n}\r\n").as_bytes());
                                }
                                "SCAN" => {
                                    // 简化 SCAN：不支持 cursor 翻页（返回 0），仅按 MATCH 通配符过滤。
                                    let pattern = args
                                        .iter()
                                        .position(|a| a.eq_ignore_ascii_case(b"MATCH"))
                                        .and_then(|i| args.get(i + 1))
                                        .map(|p| String::from_utf8_lossy(p).into_owned())
                                        .unwrap_or_else(|| "*".to_string());
                                    let prefix = pattern.trim_end_matches('*').to_string();
                                    let matches: Vec<String> = map
                                        .strings
                                        .keys()
                                        .filter(|k| k.starts_with(&prefix))
                                        .cloned()
                                        .collect();
                                    out.extend_from_slice(b"*2\r\n$1\r\n0\r\n");
                                    out.extend_from_slice(
                                        format!("*{}\r\n", matches.len()).as_bytes(),
                                    );
                                    for k in matches {
                                        out.extend_from_slice(
                                            format!("${}\r\n{k}\r\n", k.len()).as_bytes(),
                                        );
                                    }
                                }
                                _ => out.extend_from_slice(b"+OK\r\n"),
                            }
                        }
                        if socket.write_all(&out).await.is_err() {
                            return;
                        }
                    }
                }
            });
        }
    });
    addr
}

fn find_crlf(buf: &[u8], from: usize) -> Option<usize> {
    (from..buf.len().saturating_sub(1)).find(|&i| buf[i] == b'\r' && buf[i + 1] == b'\n')
}

fn read_resp_command(buf: &[u8]) -> Option<(Vec<Vec<u8>>, usize)> {
    if buf.first() != Some(&b'*') {
        return None;
    }
    let line_end = find_crlf(buf, 0)?;
    let count: usize = std::str::from_utf8(&buf[1..line_end]).ok()?.parse().ok()?;
    let mut pos = line_end + 2;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        if pos >= buf.len() || buf[pos] != b'$' {
            return None;
        }
        let end = find_crlf(buf, pos)?;
        let len: usize = std::str::from_utf8(&buf[pos + 1..end]).ok()?.parse().ok()?;
        let start = end + 2;
        if buf.len() < start + len + 2 {
            return None;
        }
        args.push(buf[start..start + len].to_vec());
        pos = start + len + 2;
    }
    Some((args, pos))
}

#[tokio::test]
async fn directory_service_works_over_real_public_sdk_kv_backend() {
    let addr = start_mini_redis().await;
    let tcp = TcpStream::connect(&addr).await.unwrap();
    // 公开 SDK 接口 `Kv::from_stream`（命名空间前缀由 SDK 负责）。
    let kv = Kv::from_stream("svc-dir", tcp).await.expect("open sdk Kv");
    let backend = SdkKvBackend::new(kv.clone());
    let dir = ServiceDirectory::new(backend);
    let now = Lease::now();
    dir.announce(make_lease("kv-prod-svc", "inst-1", 50, false), now)
        .await
        .expect("announce via SdkKvBackend");

    // 物理 key 必须带 `svc-dir:` 命名空间前缀（由 SDK Kv 加上）。
    let mut conn = kv.connection();
    let scanned: redis::RedisResult<(u64, Vec<String>)> =
        redis::cmd("SCAN").arg(0).query_async(&mut conn).await;
    let raw: Vec<String> = scanned.map(|(_, k)| k).unwrap_or_default();
    assert!(
        raw.iter().any(|k| k.starts_with("svc-dir:")),
        "keys carry namespace prefix, got {raw:?}"
    );

    let resolved = dir
        .resolve("kv-prod-svc", now)
        .await
        .expect("resolve via SDK");
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].instance_id, "inst-1");
    assert_eq!(resolved[0].capacity, 50);

    dir.withdraw("kv-prod-svc", "inst-1").await.unwrap();
    assert!(dir.resolve("kv-prod-svc", now).await.unwrap().is_empty());
}
