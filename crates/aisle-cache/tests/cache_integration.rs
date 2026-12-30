//! 引擎 + 协议 + 服务层 + 队列集成测试。
//!
//! 大部分用例用 `tokio::io::duplex` 把真实 RESP 字节送进 `serve_connection`，
//! 再用字节级断言；另有用 redis 1.8 `MultiplexedConnection::new_with_config`
//! 直接把 redis-rs 接在同一个 duplex 流上的端到端用例。

use aisle_cache::engine::CacheEngine;
use aisle_cache::queue::{now_ms, QueueWorker, Reclaimer};
use aisle_cache::server::{
    handle_command, serve_connection, Caller, ConnContext, Forwarder, JumpRouter, LocalRouter,
    Router, ServerState,
};
use bytes::Bytes;
use redis::{AsyncCommands, ProtocolVersion, RedisConnectionInfo};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn state_local() -> Arc<ServerState> {
    let engine = CacheEngine::with_default_capacity();
    Arc::new(ServerState::new(engine, Arc::new(LocalRouter::new("n1"))))
}

/// 直接调用协议编解码：发送原始字节，返回第一条回复的字节片段（用于精确验证协议编码）。
async fn send_raw(state: Arc<ServerState>, ctx: ConnContext, bytes: &'static [u8]) -> String {
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let task = tokio::spawn(async move { serve_connection(server, state, ctx).await });
    client.write_all(bytes).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let n = client.read(&mut buf).await.unwrap();
    let s = String::from_utf8_lossy(&buf[..n]).to_string();
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    s
}

// 辅助：在一个连接上依次发送多条请求并读全部回复，直到连接关闭。
async fn pipeline_bytes(state: Arc<ServerState>, ctx: ConnContext, requests: &'static [u8]) -> String {
    let (mut client, server) = tokio::io::duplex(256 * 1024);
    let task = tokio::spawn(async move { serve_connection(server, state, ctx).await });
    client.write_all(requests).await.unwrap();
    // 发送 QUIT 触发正常关闭
    client.write_all(b"*1\r\n$4\r\nQUIT\r\n").await.unwrap();
    let mut out = Vec::new();
    let mut tmp = vec![0u8; 8192];
    loop {
        let n = client.read(&mut tmp).await.unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&tmp[..n]);
    }
    let _ = task.await;
    String::from_utf8_lossy(&out).to_string()
}

fn conn() -> ConnContext {
    ConnContext::external(7, Caller::open())
}

#[tokio::test]
async fn setex_get_expire_ttl_and_persist() {
    let state = state_local();
    let out = pipeline_bytes(
        state,
        conn(),
        b"*4\r\n$5\r\nSETEX\r\n$1\r\na\r\n$3\r\n100\r\n$5\r\nvalue\r\n\
          *2\r\n$3\r\nGET\r\n$1\r\na\r\n\
          *3\r\n$6\r\nEXPIRE\r\n$1\r\na\r\n$2\r\n50\r\n\
          *2\r\n$3\r\nTTL\r\n$1\r\na\r\n\
          *2\r\n$7\r\nPERSIST\r\n$1\r\na\r\n\
          *2\r\n$3\r\nTTL\r\n$1\r\na\r\n",
    ).await;
    assert!(out.contains("+OK\r\n"), "SETEX reply: {out:?}");
    assert!(out.contains("$5\r\nvalue\r\n"), "GET reply: {out:?}");
    assert!(out.contains(":50\r\n"), "EXPIRE/TTL reply: {out:?}");
    assert!(out.contains(":-1\r\n"), "PERSIST then TTL=-1: {out:?}");
}

#[tokio::test]
async fn hash_commands_and_wrongtype() {
    let state = state_local();
    let out = pipeline_bytes(
        state,
        conn(),
        b"*6\r\n$4\r\nHSET\r\n$2\r\nh1\r\n$2\r\nf1\r\n$2\r\nv1\r\n$2\r\nf2\r\n$2\r\nv2\r\n\
          *2\r\n$7\r\nHGETALL\r\n$2\r\nh1\r\n\
          *3\r\n$3\r\nSET\r\n$3\r\nstr\r\n$2\r\nv1\r\n\
          *2\r\n$3\r\nGET\r\n$3\r\nstr\r\n\
          *3\r\n$4\r\nHGET\r\n$3\r\nstr\r\n$2\r\nf1\r\n\
",
    ).await;
    assert!(out.contains(":2\r\n"), "HSET added count: {out:?}");
    assert!(out.contains("$2\r\nf1\r\n") && out.contains("$2\r\nv1\r\n"), "HGETALL: {out:?}");
    assert!(out.contains("-WRONGTYPE"), "type mismatch: {out:?}");
}

#[tokio::test]
async fn wrongtype_on_all_type_families() {
    let engine = CacheEngine::with_default_capacity();
    engine.execute(&[bs("SET"), bs("k"), bs("v")]).await;
    for args in [
        vec![bs("HGET"), bs("k"), bs("f")],
        vec![bs("HSET"), bs("k"), bs("f"), bs("v")],
        vec![bs("LPUSH"), bs("k"), bs("v")],
        vec![bs("LPOP"), bs("k")],
        vec![bs("BRPOP"), bs("k"), bs("0.01")],
        vec![bs("BLMOVE"), bs("k"), bs("dst"), bs("LEFT"), bs("LEFT"), bs("0.01")],
    ] {
        match engine.execute(&args).await {
            aisle_cache::Reply::Error(e) => assert!(e.starts_with("WRONGTYPE"), "{args:?} -> {e}"),
            other => panic!("{args:?} expected WRONGTYPE, got {other:?}"),
        }
    }
    // 哈希键上执行字符串命令
    engine.execute(&[bs("HSET"), bs("h"), bs("f"), bs("v")]).await;
    match engine.execute(&[bs("GET"), bs("h")]).await {
        aisle_cache::Reply::Error(e) => assert!(e.starts_with("WRONGTYPE")),
        other => panic!("expected WRONGTYPE, got {other:?}"),
    }
    match engine.execute(&[bs("INCR"), bs("h")]).await {
        aisle_cache::Reply::Error(e) => assert!(e.starts_with("WRONGTYPE")),
        other => panic!("expected WRONGTYPE, got {other:?}"),
    }
}

#[tokio::test]
async fn set_nx_xx_and_incr_family() {
    let engine = CacheEngine::with_default_capacity();
    // NX 首次成功，再次失败返回 Nil
    assert_eq!(
        engine.execute(&[bs("SET"), bs("a"), bs("1"), bs("NX")]).await,
        aisle_cache::Reply::Simple("OK".into())
    );
    assert_eq!(
        engine.execute(&[bs("SET"), bs("a"), bs("2"), bs("NX")]).await,
        aisle_cache::Reply::Nil
    );
    // XX 键存在时成功，不存在时 Nil
    assert_eq!(
        engine.execute(&[bs("SET"), bs("a"), bs("3"), bs("XX")]).await,
        aisle_cache::Reply::Simple("OK".into())
    );
    assert_eq!(
        engine.execute(&[bs("SET"), bs("missing"), bs("x"), bs("XX")]).await,
        aisle_cache::Reply::Nil
    );
    // EX 设 TTL
    engine.execute(&[bs("SET"), bs("e"), bs("v"), bs("EX"), bs("100")]).await;
    match engine.execute(&[bs("TTL"), bs("e")]).await {
        aisle_cache::Reply::Integer(n) => assert!((99..=100).contains(&n), "ttl {n}"),
        other => panic!("unexpected {other:?}"),
    }
    // INCR / DECR / INCRBY
    assert_eq!(engine.execute(&[bs("INCR"), bs("c")]).await, aisle_cache::Reply::Integer(1));
    assert_eq!(engine.execute(&[bs("INCRBY"), bs("c"), bs("10")]).await, aisle_cache::Reply::Integer(11));
    assert_eq!(engine.execute(&[bs("DECR"), bs("c")]).await, aisle_cache::Reply::Integer(10));
    match engine.execute(&[bs("INCRBY"), bs("c"), bs("nope")]).await {
        aisle_cache::Reply::Error(e) => assert!(e.contains("not an integer")),
        other => panic!("unexpected {other:?}"),
    }
    // SELECT 只接受 0
    assert_eq!(engine.execute(&[bs("SELECT"), bs("0")]).await, aisle_cache::Reply::Simple("OK".into()));
    match engine.execute(&[bs("SELECT"), bs("2")]).await {
        aisle_cache::Reply::Error(_) => {}
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test]
async fn capacity_evicts_without_unbounded_growth() {
    // 小容量：写入远多于容量上限的条目，entry_count 受 moka 淘汰约束。
    let engine = CacheEngine::new(64 * 1024);
    for i in 0..2000u32 {
        engine
            .execute(&[bs("SET"), bs(&format!("k{i}")), bs(&"x".repeat(256))])
            .await;
    }
    engine.cache().run_pending_tasks().await;
    let count = engine.cache().entry_count();
    assert!(count < 500, "moka should evict; entry_count={count}");
}

#[tokio::test]
async fn auth_and_hello_auth_and_noauth() {
    let engine = CacheEngine::with_default_capacity();
    let state = Arc::new(
        ServerState::new(engine, Arc::new(LocalRouter::new("n1")))
            .with_authenticator(|user, pass| {
                if pass == "secret" {
                    Some(Caller::with_prefixes(user, &["*"]))
                } else {
                    None
                }
            }),
    );
    let mut ctx = ConnContext::external(1, Caller {
        id: "anon".into(),
        prefixes: vec!["*".into()],
        authenticated: false,
    });
    // 未认证时数据命令被拒绝
    let r = handle_command(&state, &mut ctx, vec![bs("GET"), bs("k")]).await.unwrap();
    match r {
        aisle_cache::Reply::Error(e) => assert!(e.contains("NOAUTH"), "{e}"),
        other => panic!("expected NOAUTH, got {other:?}"),
    }
    // 错误密码
    let r = handle_command(&state, &mut ctx, vec![bs("AUTH"), bs("bad")]).await.unwrap();
    match r {
        aisle_cache::Reply::Error(e) => assert!(e.contains("WRONGPASS"), "{e}"),
        other => panic!("expected WRONGPASS, got {other:?}"),
    }
    // 正确密码
    let r = handle_command(&state, &mut ctx, vec![bs("AUTH"), bs("secret")]).await.unwrap();
    assert_eq!(r, aisle_cache::Reply::Simple("OK".into()));
    let r = handle_command(&state, &mut ctx, vec![bs("SET"), bs("k"), bs("v")]).await.unwrap();
    assert_eq!(r, aisle_cache::Reply::Simple("OK".into()));
    // HELLO 3 AUTH user pass 一步认证
    let mut ctx2 = ConnContext::external(2, Caller {
        id: "anon".into(),
        prefixes: vec!["*".into()],
        authenticated: false,
    });
    let r = handle_command(
        &state,
        &mut ctx2,
        vec![bs("HELLO"), bs("3"), bs("AUTH"), bs("app"), bs("secret")],
    )
    .await
    .unwrap();
    assert!(matches!(r, aisle_cache::Reply::Map(_)));
    assert_eq!(ctx2.pending_proto, Some(aisle_cache::Proto::Resp3));
    assert_eq!(ctx2.caller.id, "app");
    assert!(ctx2.caller.authenticated);
}

#[tokio::test]
async fn protocol_limits_disconnect_on_bad_frame() {
    // 超限 array 长度：serve_connection 返回错误并断开
    let limits = aisle_cache::Limits { max_array_len: 4, ..Default::default() };
    let engine = CacheEngine::with_default_capacity();
    let state = Arc::new(
        ServerState::new(engine, Arc::new(LocalRouter::new("n1"))).with_limits(limits),
    );
    let (mut client, server) = tokio::io::duplex(4096);
    let task = tokio::spawn(async move {
        let ctx = ConnContext::external(1, Caller::open());
        serve_connection(server, state, ctx).await
    });
    client.write_all(b"*100\r\n").await.unwrap();
    let mut buf = [0u8; 16];
    let n = client.read(&mut buf).await.unwrap_or(0);
    assert_eq!(n, 0, "server should close on oversized frame");
    let res = tokio::time::timeout(Duration::from_secs(2), task).await.unwrap().unwrap();
    assert!(res.is_err(), "serve_connection should report protocol error");
}

#[tokio::test]
async fn inline_commands_work_over_connection() {
    let state = state_local();
    let out = pipeline_bytes(state, conn(), b"SET inline-key val\r\nGET inline-key\r\n").await;
    assert!(out.contains("+OK\r\n") && out.contains("$3\r\nval\r\n"), "{out:?}");
}

#[tokio::test]
async fn single_request_without_quit_gets_reply() {
    let state = state_local();
    let out = send_raw(state, conn(), b"ECHO hi\r\n").await;
    assert_eq!(out, "$2\r\nhi\r\n");
}

#[tokio::test]
async fn list_lpush_brpop_blmove_and_ttl_expiry() {
    let state = state_local();
    let engine = state.engine.clone();
    // LPUSH
    let r = engine
        .execute(&[bs("LPUSH"), bs("q"), bs("a"), bs("b")])
        .await;
    assert_eq!(r, aisle_cache::Reply::Integer(2));
    // LRANGE
    let r = engine
        .execute(&[bs("LRANGE"), bs("q"), bs("0"), bs("-1")])
        .await;
    assert_eq!(
        r,
        aisle_cache::Reply::Array(vec![
            aisle_cache::Reply::Bulk(bs("b").to_vec()),
            aisle_cache::Reply::Bulk(bs("a").to_vec()),
        ])
    );
    // BRPOP 立即弹出
    let r = engine
        .execute(&[bs("BRPOP"), bs("q"), bs("1")])
        .await;
    assert_eq!(
        r,
        aisle_cache::Reply::Array(vec![
            aisle_cache::Reply::Bulk(bs("q").to_vec()),
            aisle_cache::Reply::Bulk(bs("a").to_vec()),
        ])
    );
    // BLMOVE q -> processing
    let r = engine
        .execute(&[bs("BLMOVE"), bs("q"), bs("processing"), bs("RIGHT"), bs("LEFT"), bs("1")])
        .await;
    assert_eq!(r, aisle_cache::Reply::Bulk(bs("b").to_vec()));
    assert_eq!(
        engine.execute(&[bs("LRANGE"), bs("processing"), bs("0"), bs("-1")]).await,
        aisle_cache::Reply::Array(vec![aisle_cache::Reply::Bulk(bs("b").to_vec())])
    );
    // 阻塞超时返回 Nil
    let start = std::time::Instant::now();
    let r = engine.execute(&[bs("BRPOP"), bs("empty"), bs("0.05")]).await;
    assert_eq!(r, aisle_cache::Reply::Nil);
    assert!(start.elapsed() >= Duration::from_millis(40));

    // SETEX 过期后自动失效（moka Expiry）
    engine
        .execute(&[bs("SETEX"), bs("tmp"), bs("1"), bs("v")])
        .await;
    assert_eq!(
        engine.execute(&[bs("GET"), bs("tmp")]).await,
        aisle_cache::Reply::Bulk(bs("v").to_vec())
    );
    engine
        .execute(&[bs("SET"), bs("short"), bs("v"), bs("PX"), bs("60")])
        .await;
    tokio::time::sleep(Duration::from_millis(130)).await;
    assert_eq!(
        engine.execute(&[bs("GET"), bs("short")]).await,
        aisle_cache::Reply::Nil
    );
}

fn bs(s: &str) -> Bytes {
    Bytes::from(s.to_string())
}

#[tokio::test]
async fn hello3_encoded_in_old_protocol_then_switches() {
    let state = state_local();
    // HELLO 3 用 RESP2 编码（数组），后续 PING 用 RESP3
    let out = pipeline_bytes(
        state,
        conn(),
        b"HELLO 3\r\nPING\r\nCOMMAND DOCS\r\n",
    ).await;
    assert!(out.starts_with("*12\r\n"), "HELLO 3 must be RESP2 array first: {out:?}");
    assert!(out.contains("$5\r\nproto\r\n:3\r\n"), "hello proto field: {out:?}");
    assert!(out.contains("+PONG\r\n"), "PING after hello: {out:?}");
    // COMMAND DOCS 不能回 +OK；RESP3 下应为空 Map `%0`
    assert!(out.contains("%0\r\n"), "COMMAND DOCS must be empty map not +OK: {out:?}");
    assert!(!out.contains("+OK\r\nCOMMAND"), "must not reply +OK to COMMAND DOCS: {out:?}");
}

#[tokio::test]
async fn command_docs_not_ok_and_unsupported_commands_keep_connection() {
    let state = state_local();
    let out = pipeline_bytes(
        state,
        conn(),
        b"COMMAND DOCS\r\n\
          XADD s '*' k v\r\n\
          EVAL 'return 1' 0\r\n\
          SAVE\r\n\
          *2\r\n$3\r\nGET\r\n$3\r\nfoo\r\n\
          PING\r\n",
    ).await;
    assert!(!out.starts_with("+OK"), "COMMAND DOCS gave +OK: {out:?}");
    assert_eq!(out.matches("ERR unknown command").count(), 3, "three unknown commands: {out:?}");
    assert!(out.contains("$-1\r\n"), "GET missing -> Nil after errors: {out:?}");
    // QUIT 在末尾追加 +OK，验证 PING 正常应答且连接未断
    assert!(out.contains("+PONG\r\n" ), "connection alive after errors: {out:?}");
}

#[tokio::test]
async fn wrong_number_of_args_error() {
    let state = state_local();
    let out = pipeline_bytes(state, conn(), b"GET\r\n").await;
    assert!(
        out.contains("ERR wrong number of arguments for 'get' command"),
        "wrong args error: {out:?}"
    );
}

#[tokio::test]
async fn acl_noperm_blocks_other_prefixes() {
    let state = state_local();
    let ctx = ConnContext::external(9, Caller::with_prefixes("billing-app", &["billing:*"]));
    let out = pipeline_bytes(
        state,
        ctx,
        b"SET orders:1 x\r\n\
          SET billing:1 y\r\n\
          GET billing:1\r\n",
    ).await;
    assert!(out.contains("-NOPERM"), "NOPERM expected: {out:?}");
    assert!(out.contains("$1\r\ny\r\n"), "allowed prefix works: {out:?}");
}

// ---------- 跨节点路由 / 跨槽多键 / hop 防环 ----------

struct CountingForwarder {
    calls: Arc<AtomicUsize>,
}

#[async_trait::async_trait]
impl Forwarder for CountingForwarder {
    async fn forward(&self, _target: &str, _caller: Caller, _args: Vec<Bytes>) -> aisle_cache::Reply {
        self.calls.fetch_add(1, Ordering::SeqCst);
        aisle_cache::Reply::Error("TRYAGAIN forwarded hop would recurse".into())
    }
}

#[tokio::test]
async fn cross_slot_multikey_returns_error() {
    let state = state_local();
    // 多键命令：DEL k1 k2 在同一节点是允许的
    let out = pipeline_bytes(state.clone(), conn(), b"DEL k1 k2\r\n").await;
    assert!(out.contains(":0\r\n"), "same-node multikey ok: {out:?}");

    // 多节点：构造 key 必然落到不同 owner
    let calls = Arc::new(AtomicUsize::new(0));
    let members: Vec<String> = (0..8).map(|i| format!("node{i}")).collect();
    let router = Arc::new(JumpRouter::new(
        "node0",
        members,
        Some(Arc::new(CountingForwarder { calls: calls.clone() })),
    ));
    // 找两个 owner 不同的 key
    let r = router.as_ref();
    let mut k1 = None;
    let mut k2 = None;
    'outer: for i in 0..200 {
        let a = format!("key:{i}");
        let oa = r.owner(a.as_bytes());
        for j in (i + 1)..220 {
            let b = format!("key:{j}");
            if r.owner(b.as_bytes()) != oa {
                k1 = Some(a);
                k2 = Some(b);
                break 'outer;
            }
        }
    }
    let (k1, k2) = (k1.unwrap(), k2.unwrap());
    let engine = CacheEngine::with_default_capacity();
    let state2 = Arc::new(ServerState::new(engine, router.clone()));
    let mut ctx = ConnContext::external(1, Caller::open());
    let reply = handle_command(
        &state2,
        &mut ctx,
        vec![bs("DEL"), bs(&k1), bs(&k2)],
    )
    .await
    .unwrap();
    match reply {
        aisle_cache::Reply::Error(e) => assert!(e.contains("CROSSSLOT"), "got {e}"),
        other => panic!("expected CROSSSLOT error, got {other:?}"),
    }
}

#[tokio::test]
async fn hash_tag_routes_same_owner() {
    let members: Vec<String> = (0..8).map(|i| format!("node{i}")).collect();
    let router = JumpRouter::new("node0", members, None);
    assert_eq!(router.owner(b"{user1}:a"), router.owner(b"{user1}:b"));
    assert_eq!(
        aisle_cache::server::hash_tag(b"prefix{tag}rest"),
        b"tag"
    );
    assert_eq!(aisle_cache::server::hash_tag(b"{}empty"), b"{}empty");
}

#[tokio::test]
async fn hop_one_prevents_forward_loop() {
    let calls = Arc::new(AtomicUsize::new(0));
    let members: Vec<String> = (0..8).map(|i| format!("node{i}")).collect();
    let router = Arc::new(JumpRouter::new(
        "node0",
        members,
        Some(Arc::new(CountingForwarder { calls: calls.clone() })),
    ));
    // 找一个归属不是 node0 的 key
    let mut key = None;
    for i in 0..1000 {
        let k = format!("k{i}");
        if router.owner(k.as_bytes()) != "node0" {
            key = Some(k);
            break;
        }
    }
    let key = key.unwrap();
    let engine = CacheEngine::with_default_capacity();
    let state = Arc::new(ServerState::new(engine, router.clone()));

    // 外部连接（hop=0）：转发给归属节点，caller 保留
    let mut ext = ConnContext::external(1, Caller::with_prefixes("app", &["*"]));
    let reply = handle_command(&state, &mut ext, vec![bs("GET"), bs(&key)]).await.unwrap();
    assert!(matches!(reply, aisle_cache::Reply::Error(_)));
    assert_eq!(calls.load(Ordering::SeqCst), 1, "hop=0 should forward once");

    // 内部转发连接（hop=1）：绝不再次转发，直接 TRYAGAIN
    let mut internal = ConnContext::internal(2, Caller::open());
    let reply = handle_command(&state, &mut internal, vec![bs("SET"), bs(&key), bs("v")])
        .await
        .unwrap();
    match reply {
        aisle_cache::Reply::Error(e) => assert!(e.contains("TRYAGAIN"), "got {e}"),
        other => panic!("expected TRYAGAIN, got {other:?}"),
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1, "hop=1 must not forward");

    // 归属本节点的 key，即使是 hop=1 也正常本地执行
    let mut local_key = None;
    for i in 0..1000 {
        let k = format!("k{i}");
        if router.owner(k.as_bytes()) == "node0" {
            local_key = Some(k);
            break;
        }
    }
    let local_key = local_key.unwrap();
    let reply = handle_command(
        &state,
        &mut ConnContext::internal(3, Caller::open()),
        vec![bs("GET"), bs(&local_key)],
    )
    .await
    .unwrap();
    assert_eq!(reply, aisle_cache::Reply::Nil);
}

#[tokio::test]
async fn blocking_limit_semaphore() {
    // 阻塞上限设为 1，但这里用 engine 层面验证阻塞命令可被信号量限制的信号：
    // 直接通过 ServerState blocking 并发上限。
    let engine = CacheEngine::with_default_capacity();
    let state = Arc::new(
        ServerState::new(engine, Arc::new(LocalRouter::new("n1"))).with_blocking_limit(1),
    );
    let permit = state.blocking.clone().try_acquire_owned().unwrap();
    let mut ctx = ConnContext::external(1, Caller::open());
    let reply = handle_command(&state, &mut ctx, vec![bs("BRPOP"), bs("q"), bs("0.01")]).await.unwrap();
    match reply {
        aisle_cache::Reply::Error(e) => assert!(e.contains("blocking clients"), "got {e}"),
        other => panic!("expected blocking limit error, got {other:?}"),
    }
    drop(permit);
}

// ---------- 队列 worker 超时回收 ----------

#[tokio::test]
async fn worker_claim_ack_and_timeout_reclaim() {
    let engine = CacheEngine::with_default_capacity();
    engine
        .execute(&[bs("LPUSH"), bs("jobs"), bs("m1"), bs("m2")])
        .await;
    let w1 = QueueWorker::new(
        engine.clone(),
        "jobs",
        "processing:w1",
        Duration::from_millis(80),
    );
    let w2 = QueueWorker::new(
        engine.clone(),
        "jobs",
        "processing:w2",
        Duration::from_millis(80),
    );
    // worker1 取走 m1，模拟崩溃（不 ack）
    let claimed = w1.claim().await.unwrap().unwrap();
    assert_eq!(claimed, bs("m1"));
    // processing 列表包含带时间戳的包装项
    assert_eq!(
        engine.execute(&[bs("LLEN"), bs("processing:w1")]).await,
        aisle_cache::Reply::Integer(1)
    );
    // 未超时：回收 0 条
    assert_eq!(w1.reclaim_expired().await, 0);
    // 等待租约过期
    tokio::time::sleep(Duration::from_millis(110)).await;
    // 由 Reclaimer 回收 worker1 的残留 -> 回到 jobs 尾部
    let reclaimer = Reclaimer::new(vec![w1.clone(), w2.clone()], Duration::from_millis(50));
    let n = reclaimer.reclaim_once().await;
    assert_eq!(n, 1);
    assert_eq!(
        engine.execute(&[bs("LLEN"), bs("processing:w1")]).await,
        aisle_cache::Reply::Integer(0)
    );
    // worker2 重新拿到 m1（另一 worker 消费成功）
    let got = w2.claim().await.unwrap().unwrap();
    assert_eq!(got, bs("m1"));
    // 确认后 processing 清空
    assert!(w2.ack(&got).await);
    assert_eq!(
        engine.execute(&[bs("LLEN"), bs("processing:w2")]).await,
        aisle_cache::Reply::Integer(0)
    );
    // 剩下的 m2 仍在主队列，可被正常消费
    let got2 = w1.claim().await.unwrap().unwrap();
    assert_eq!(got2, bs("m2"));
    let _ = now_ms();
}

// ---------- redis-rs 1.8 经 duplex 端到端 ----------

#[tokio::test]
async fn redis_crate_multiplexed_end_to_end() {
    let engine = CacheEngine::with_default_capacity();
    let state = Arc::new(ServerState::new(engine, Arc::new(LocalRouter::new("n1"))));
    let (client, server) = tokio::io::duplex(64 * 1024);
    let state_task = state.clone();
    tokio::spawn(async move {
        let ctx = state_task.new_external_context(Caller::open());
        let _ = serve_connection(server, state_task, ctx).await;
    });

    let info = RedisConnectionInfo::default()
        .set_protocol(ProtocolVersion::RESP2)
        .set_db(0);
    let config = redis::AsyncConnectionConfig::new();
    let (mut conn, driver) = redis::aio::MultiplexedConnection::new_with_config(&info, client, config)
        .await
        .expect("handshake with embedded server should succeed");
    tokio::spawn(driver);

    let _: () = conn.set_ex("redis:a", "v", 100).await.unwrap();
    let got: String = conn.get("redis:a").await.unwrap();
    assert_eq!(got, "v");
    let ttl: i64 = conn.ttl("redis:a").await.unwrap();
    assert!((1..=100).contains(&ttl), "ttl {ttl}");
    let _: i64 = conn.hset("redis:h", "f", "v").await.unwrap();
    let all: std::collections::HashMap<String, String> = conn.hgetall("redis:h").await.unwrap();
    assert_eq!(all.get("f").map(String::as_str), Some("v"));
    // 不支持的 XADD 返回错误，但连接仍可用
    let res: redis::RedisResult<()> = redis::cmd("XADD").arg("s").arg("*").arg("k").arg("v")
        .query_async(&mut conn)
        .await;
    assert!(res.is_err());
    let pong: String = redis::cmd("PING").query_async(&mut conn).await.unwrap();
    assert_eq!(pong, "PONG");
}

#[tokio::test]
async fn redis_crate_resp3_hello_end_to_end() {
    let engine = CacheEngine::with_default_capacity();
    let state = Arc::new(ServerState::new(engine, Arc::new(LocalRouter::new("n1"))));
    let (client, server) = tokio::io::duplex(64 * 1024);
    let state_task = state.clone();
    tokio::spawn(async move {
        let ctx = state_task.new_external_context(Caller::open());
        let _ = serve_connection(server, state_task, ctx).await;
    });
    let info = RedisConnectionInfo::default()
        .set_protocol(ProtocolVersion::RESP3)
        .set_db(0);
    let (mut conn, driver) = redis::aio::MultiplexedConnection::new_with_config(
        &info,
        client,
        redis::AsyncConnectionConfig::new(),
    )
    .await
    .expect("RESP3 handshake should succeed");
    tokio::spawn(driver);
    let _: () = conn.set("r3", "value").await.unwrap();
    let got: String = conn.get("r3").await.unwrap();
    assert_eq!(got, "value");
}
