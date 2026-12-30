//! 用真实 `redis` 1.8 `MultiplexedConnection` 验证 kv/queue：
//! namespace 前缀、标准命令、独立阻塞连接与 `BLMOVE` 处理成功后确认语义。
//!
//! 测试里用内存 RESP2 服务端（实现缓存 PRD 白名单命令子集）充当 `aisle/redis/1` 入口，
//! SDK 侧完全走标准 redis 客户端代码路径。

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use aisle_sdk::kv::{key_in_namespace, namespaced_key, validate_namespace};
use aisle_sdk::queue::{processing_key, queue_key, reclaim_processing};
use aisle_sdk::{Kv, Queue, SdkError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Default)]
struct Store {
    strings: HashMap<String, Vec<u8>>,
    hashes: HashMap<String, HashMap<String, Vec<u8>>>,
    lists: HashMap<String, VecDeque<Vec<u8>>>,
}

fn encode_bulk(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(format!("${}\r\n", data.len()).as_bytes());
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
}

fn encode_simple(out: &mut Vec<u8>, s: &str) {
    out.push(b'+');
    out.extend_from_slice(s.as_bytes());
    out.extend_from_slice(b"\r\n");
}

fn encode_int(out: &mut Vec<u8>, v: i64) {
    out.extend_from_slice(format!(":{v}\r\n").as_bytes());
}

fn encode_nil(out: &mut Vec<u8>) {
    out.extend_from_slice(b"$-1\r\n");
}

fn encode_error(out: &mut Vec<u8>, msg: &str) {
    out.push(b'-');
    out.extend_from_slice(msg.as_bytes());
    out.extend_from_slice(b"\r\n");
}

/// 最小 RESP2 数组解析：只处理客户端发来的命令（bulk string 数组）。
async fn read_command(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Option<Vec<Vec<u8>>> {
    loop {
        if let Some((cmd, consumed)) = try_parse(buf) {
            buf.drain(..consumed);
            return Some(cmd);
        }
        let mut chunk = [0u8; 4096];
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn try_parse(buf: &[u8]) -> Option<(Vec<Vec<u8>>, usize)> {
    if buf.is_empty() || buf[0] != b'*' {
        return None;
    }
    let mut pos = 0;
    let line_end = find_crlf(buf, pos)?;
    let count: usize = std::str::from_utf8(&buf[1..line_end]).ok()?.parse().ok()?;
    pos = line_end + 2;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        if pos >= buf.len() {
            return None;
        }
        if buf[pos] != b'$' {
            return None;
        }
        let len_end = find_crlf(buf, pos)?;
        let len: usize = std::str::from_utf8(&buf[pos + 1..len_end])
            .ok()?
            .parse()
            .ok()?;
        let data_start = len_end + 2;
        let data_end = data_start + len;
        if buf.len() < data_end + 2 {
            return None;
        }
        args.push(buf[data_start..data_end].to_vec());
        pos = data_end + 2;
    }
    Some((args, pos))
}

fn find_crlf(buf: &[u8], from: usize) -> Option<usize> {
    (from..buf.len().saturating_sub(1)).find(|&i| buf[i] == b'\r' && buf[i + 1] == b'\n')
}

async fn handle_command(store: Arc<Mutex<Store>>, args: Vec<Vec<u8>>, out: &mut Vec<u8>) {
    let cmd = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
    let key = args
        .get(1)
        .map(|k| String::from_utf8_lossy(k).into_owned())
        .unwrap_or_default();
    match cmd.as_str() {
        "PING" => encode_simple(out, "PONG"),
        "SET" => {
            let mut map = store.lock().unwrap();
            map.strings.insert(key, args[2].clone());
            encode_simple(out, "OK");
        }
        "SETEX" => {
            let mut map = store.lock().unwrap();
            map.strings.insert(key, args[3].clone());
            encode_simple(out, "OK");
        }
        "GET" => {
            let map = store.lock().unwrap();
            match map.strings.get(&key) {
                Some(v) => encode_bulk(out, v),
                None => encode_nil(out),
            }
        }
        "DEL" => {
            let mut map = store.lock().unwrap();
            let removed = map.strings.remove(&key).is_some()
                | map.hashes.remove(&key).is_some()
                | map.lists.remove(&key).is_some();
            encode_int(out, removed as i64);
        }
        "HSET" => {
            let mut map = store.lock().unwrap();
            let field = String::from_utf8_lossy(&args[2]).into_owned();
            map.hashes
                .entry(key)
                .or_default()
                .insert(field, args[3].clone());
            encode_int(out, 1);
        }
        "HGET" => {
            let map = store.lock().unwrap();
            let field = String::from_utf8_lossy(&args[2]).into_owned();
            match map.hashes.get(&key).and_then(|h| h.get(&field)) {
                Some(v) => encode_bulk(out, v),
                None => encode_nil(out),
            }
        }
        "INCRBY" => {
            let mut map = store.lock().unwrap();
            let delta: i64 = String::from_utf8_lossy(&args[2]).parse().unwrap_or(0);
            let current: i64 = map
                .strings
                .get(&key)
                .and_then(|v| String::from_utf8_lossy(v).parse().ok())
                .unwrap_or(0);
            let next = current + delta;
            map.strings.insert(key, next.to_string().into_bytes());
            encode_int(out, next);
        }
        "RPUSH" => {
            let mut map = store.lock().unwrap();
            let list = map.lists.entry(key).or_default();
            for item in &args[2..] {
                list.push_back(item.clone());
            }
            let len = list.len() as i64;
            encode_int(out, len);
        }
        "LPUSH" => {
            let mut map = store.lock().unwrap();
            let list = map.lists.entry(key).or_default();
            for item in &args[2..] {
                list.push_front(item.clone());
            }
            let len = list.len() as i64;
            encode_int(out, len);
        }
        "LLEN" => {
            let map = store.lock().unwrap();
            encode_int(
                out,
                map.lists.get(&key).map(|l| l.len()).unwrap_or(0) as i64,
            );
        }
        "LREM" => {
            let mut map = store.lock().unwrap();
            let count: i64 = String::from_utf8_lossy(&args[2]).parse().unwrap_or(1);
            let target = &args[3];
            let removed = if let Some(list) = map.lists.get_mut(&key) {
                let mut removed = 0i64;
                let mut remaining = count.unsigned_abs() as usize;
                // 支持正数（从头删）与 0（全删）。
                let mut i = 0;
                while i < list.len() && (count == 0 || remaining > 0) {
                    if &list[i] == target {
                        list.remove(i);
                        removed += 1;
                        if count > 0 {
                            remaining -= 1;
                        }
                    } else {
                        i += 1;
                    }
                }
                removed
            } else {
                0
            };
            encode_int(out, removed);
        }
        "RPOP" => {
            let mut map = store.lock().unwrap();
            match map.lists.get_mut(&key).and_then(|l| l.pop_back()) {
                Some(v) => encode_bulk(out, &v),
                None => encode_nil(out),
            }
        }
        "BLMOVE" => {
            // 服务端行为：轮询等待源列表非空（测试里最多等 200ms）。
            let dest = String::from_utf8_lossy(&args[2]).into_owned();
            let mut value = None;
            for _ in 0..40 {
                {
                    let mut map = store.lock().unwrap();
                    if let Some(v) = map.lists.get_mut(&key).and_then(|l| l.pop_front()) {
                        map.lists
                            .entry(dest.clone())
                            .or_default()
                            .push_back(v.clone());
                        value = Some(v);
                        break;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            match value {
                Some(v) => encode_bulk(out, &v),
                None => encode_nil(out),
            }
        }
        _ => encode_error(out, "ERR unknown command"),
    }
}

async fn run_server(
    store: Arc<Mutex<Store>>,
    listener: TcpListener,
    connections: Arc<Mutex<usize>>,
) {
    loop {
        let Ok((mut socket, _)) = listener.accept().await else {
            break;
        };
        *connections.lock().unwrap() += 1;
        let store = store.clone();
        tokio::spawn(async move {
            let mut buf = Vec::new();
            while let Some(args) = read_command(&mut socket, &mut buf).await {
                let mut out = Vec::new();
                handle_command(store.clone(), args, &mut out).await;
                if socket.write_all(&out).await.is_err() {
                    break;
                }
            }
        });
    }
}

async fn start_redis() -> (String, Arc<Mutex<Store>>, Arc<Mutex<usize>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().unwrap().to_string();
    let store = Arc::new(Mutex::new(Store::default()));
    let connections = Arc::new(Mutex::new(0usize));
    let store_clone = store.clone();
    let connections_clone = connections.clone();
    tokio::spawn(async move {
        run_server(store_clone, listener, connections_clone).await;
    });
    (addr, store, connections)
}

fn dialer_for(addr: String) -> Arc<dyn aisle_sdk::transport::StreamDialer> {
    use aisle_sdk::transport::{DuplexStream, StreamDialer};
    struct TcpDialer(String);
    impl StreamDialer for TcpDialer {
        fn dial(
            &self,
            address: &str,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = aisle_sdk::Result<Box<dyn DuplexStream>>>
                    + Send
                    + '_,
            >,
        > {
            let target = if address.is_empty() {
                self.0.clone()
            } else {
                address.to_string()
            };
            Box::pin(async move {
                let stream = tokio::net::TcpStream::connect(&target)
                    .await
                    .map_err(|e| SdkError::Transport(e.to_string()))?;
                Ok(Box::new(stream) as Box<dyn DuplexStream>)
            })
        }
    }
    Arc::new(TcpDialer(addr))
}

#[test]
fn namespace_prefixing_and_validation() {
    assert_eq!(namespaced_key("session", "token:1"), "session:token:1");
    assert_eq!(
        namespaced_key("session", "session:token:1"),
        "session:token:1"
    );
    assert!(key_in_namespace("session", "session:token:1"));
    assert!(!key_in_namespace("session", "other:token:1"));
    assert!(!key_in_namespace("session", "session:"));
    assert!(validate_namespace("session").is_ok());
    assert!(validate_namespace("").is_err());
    assert!(validate_namespace("bad*").is_err());
    assert!(validate_namespace(":bad").is_err());
}

#[tokio::test]
async fn kv_applies_namespace_and_standard_redis_commands() {
    let (addr, store, _connections) = start_redis().await;
    let dialer = dialer_for(addr.clone());
    let stream = dialer.dial("").await.expect("dial");
    let kv = Kv::from_stream(
        "session",
        Box::new(stream) as Box<dyn aisle_sdk::transport::DuplexStream>,
    )
    .await
    .expect("kv from stream");
    assert_eq!(kv.namespace(), "session");

    kv.set_ex("token:123", b"hello", 60).await.expect("set_ex");
    assert_eq!(
        kv.get("token:123").await.unwrap(),
        Some("hello".to_string())
    );
    // 物理键必须带命名空间前缀。
    assert_eq!(
        store
            .lock()
            .unwrap()
            .strings
            .get("session:token:123")
            .cloned(),
        Some(b"hello".to_vec())
    );
    kv.set("plain", b"world").await.expect("set");
    assert_eq!(kv.get("plain").await.unwrap(), Some("world".to_string()));
    assert!(kv.hset("hash", "field", b"v").await.unwrap());
    assert_eq!(
        kv.hget("hash", "field").await.unwrap(),
        Some("v".to_string())
    );
    assert_eq!(kv.incr("counter", 5).await.unwrap(), 5);
    assert_eq!(kv.incr("counter", 2).await.unwrap(), 7);
    assert_eq!(kv.del("plain").await.unwrap(), 1);
    assert_eq!(kv.get("plain").await.unwrap(), None);

    // 越界/非法命名空间在本地即被拒绝。
    assert!(
        Kv::from_stream("", Box::new(dialer.dial("").await.unwrap()))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn queue_push_blmove_and_ack_only_after_success() {
    let (addr, store, _connections) = start_redis().await;
    let dialer = dialer_for(addr.clone());
    let stream = dialer.dial("").await.expect("dial");
    let queue = Queue::from_stream(
        "jobs",
        Box::new(stream) as Box<dyn aisle_sdk::transport::DuplexStream>,
        dialer.clone(),
        addr.clone(),
    )
    .await
    .expect("queue");
    assert_eq!(queue.name(), "jobs");
    for i in 0..3u8 {
        queue
            .push(format!("job-{i}").as_bytes())
            .await
            .expect("push");
    }
    assert_eq!(queue.len().await.unwrap(), 3);

    let delivered = Arc::new(Mutex::new(Vec::<String>::new()));
    let fail_second = Arc::new(Mutex::new(0usize));
    let delivered_clone = delivered.clone();
    let fail_clone = fail_second.clone();
    let handle = queue
        .consumer("worker-1", move |item: Vec<u8>| {
            let delivered = delivered_clone.clone();
            let fail = fail_clone.clone();
            async move {
                let text = String::from_utf8_lossy(&item).into_owned();
                delivered.lock().unwrap().push(text.clone());
                let mut fail_guard = fail.lock().unwrap();
                if text == "job-1" && *fail_guard == 0 {
                    *fail_guard += 1;
                    return Err(SdkError::InvalidArgument(
                        "simulated handler failure".into(),
                    ));
                }
                Ok(())
            }
        })
        .await
        .expect("consumer");

    // 等待消费者拉取全部 3 条并确认 2 条。
    for _ in 0..100 {
        if delivered.lock().unwrap().len() >= 3 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    handle.stop().await;
    // 等旧 worker 的在途 BLMOVE 超时（真实服务端在连接关闭后即取消，测试替身按
    // BLMOVE 超时窗口结束），再模拟回收任务重投。
    tokio::time::sleep(std::time::Duration::from_millis(260)).await;

    let jobs = store
        .lock()
        .unwrap()
        .lists
        .get(&queue_key("jobs"))
        .cloned()
        .unwrap_or_default();
    assert!(jobs.is_empty(), "main queue drained");
    let processing = store
        .lock()
        .unwrap()
        .lists
        .get(&processing_key("jobs", "worker-1"))
        .cloned()
        .unwrap_or_default();
    assert_eq!(
        processing
            .iter()
            .map(|v| String::from_utf8_lossy(v).into_owned())
            .collect::<Vec<_>>(),
        vec!["job-1".to_string()],
        "failed job must stay in processing list and not be acknowledged"
    );

    // 超时回收：把 processing 残留挪回主队列，供另一个 worker 重新消费。
    let mut reclaim_conn = queue.blocking_connection().await.expect("blocking conn");
    let moved = reclaim_processing(&mut reclaim_conn, "jobs", "worker-1")
        .await
        .expect("reclaim");
    assert_eq!(moved, 1);
    assert_eq!(queue.len().await.unwrap(), 1);

    // 使用独立阻塞连接消费回收后的消息。
    let delivered2 = Arc::new(Mutex::new(Vec::<String>::new()));
    let delivered2_clone = delivered2.clone();
    let handle2 = queue
        .consumer("worker-2", move |item: Vec<u8>| {
            let delivered = delivered2_clone.clone();
            async move {
                delivered
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&item).into_owned());
                Ok(())
            }
        })
        .await
        .expect("consumer 2");
    for _ in 0..100 {
        if !delivered2.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    handle2.stop().await;
    assert_eq!(
        delivered2.lock().unwrap().clone(),
        vec!["job-1".to_string()]
    );
    let processing2 = store
        .lock()
        .unwrap()
        .lists
        .get(&processing_key("jobs", "worker-2"))
        .cloned()
        .unwrap_or_default();
    assert!(
        processing2.is_empty(),
        "successful job is acknowledged (removed)"
    );
}

#[tokio::test]
async fn blocking_consumer_uses_separate_connection_from_multiplexed() {
    let (addr, _store, connections) = start_redis().await;
    let dialer = dialer_for(addr.clone());
    let stream = dialer.dial("").await.expect("dial");
    let queue = Queue::from_stream("q2", Box::new(stream), dialer, addr)
        .await
        .expect("queue");
    let before = *connections.lock().unwrap();
    let _blocking = queue.blocking_connection().await.expect("blocking conn");
    let after = *connections.lock().unwrap();
    assert!(
        after > before,
        "blocking connection must open a separate socket, not reuse multiplexed connection"
    );
}
