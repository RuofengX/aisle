//! 内存引擎：moka::future::Cache + Expiry，键级原子更新，PRD 白名单命令。

use crate::protocol::Reply;
use bytes::Bytes;
use moka::future::Cache;
use moka::ops::compute::Op;
use moka::policy::Expiry;
use moka::Entry as MokaEntry;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Notify};

#[derive(Debug, Clone)]
pub enum Kind {
    Str(Bytes),
    Hash(HashMap<Bytes, Bytes>),
    List(VecDeque<Bytes>),
}

#[derive(Debug, Clone)]
pub struct Value {
    pub kind: Kind,
    pub expire_at: Option<Instant>,
}

impl Value {
    fn new(kind: Kind) -> Self {
        Self { kind, expire_at: None }
    }

    fn weight(&self) -> u32 {
        let body = match &self.kind {
            Kind::Str(b) => b.len(),
            Kind::Hash(h) => h.iter().map(|(k, v)| k.len() + v.len() + 16).sum(),
            Kind::List(l) => l.iter().map(|b| b.len() + 8).sum(),
        };
        64 + body as u32
    }
}

struct EntryExpiry;

impl Expiry<Bytes, Value> for EntryExpiry {
    fn expire_after_create(&self, _k: &Bytes, v: &Value, _created: Instant) -> Option<Duration> {
        v.expire_at.map(|at| at.saturating_duration_since(Instant::now()))
    }
    fn expire_after_read(
        &self,
        _k: &Bytes,
        v: &Value,
        _read_at: Instant,
        _dur: Option<Duration>,
        _last_modified: Instant,
    ) -> Option<Duration> {
        v.expire_at.map(|at| at.saturating_duration_since(Instant::now()))
    }
    fn expire_after_update(
        &self,
        _k: &Bytes,
        v: &Value,
        _now: Instant,
        _dur: Option<Duration>,
    ) -> Option<Duration> {
        v.expire_at.map(|at| at.saturating_duration_since(Instant::now()))
    }
}

#[derive(Clone)]
pub struct CacheEngine {
    cache: Cache<Bytes, Value>,
    waiters: Arc<Mutex<HashMap<Bytes, Arc<Notify>>>>,
}

/// 命令分类：由 server 用来判断是否需要路由/ACL/阻塞上限。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandKind {
    /// 本地无键命令（PING/INFO 等）。
    NoKey,
    /// 单键命令。
    SingleKey,
    /// 多键命令（需校验所有 key 归同一节点）。
    MultiKey,
    /// 阻塞命令（占用阻塞信号量，可跨越超时等待）。
    Blocking,
    /// 未知/不支持命令。
    Unknown,
}

const BLOCKING: &[&str] = &["brpop", "blmove"];
const MULTIKEY: &[&str] = &["del", "unlink", "exists"];

pub fn command_kind(cmd: &str) -> CommandKind {
    let c = cmd.to_ascii_lowercase();
    if BLOCKING.contains(&c.as_str()) {
        return CommandKind::Blocking;
    }
    if MULTIKEY.contains(&c.as_str()) {
        return CommandKind::MultiKey;
    }
    match c.as_str() {
        "get" | "set" | "setex" | "expire" | "pexpire" | "ttl" | "pttl" | "persist" | "incr"
        | "decr" | "incrby" | "hset" | "hget" | "hmset" | "hmget" | "hgetall" | "hdel"
        | "hexists" | "lpush" | "rpush" | "lpop" | "rpop" | "lrange" | "llen" => {
            CommandKind::SingleKey
        }
        "ping" | "echo" | "quit" | "select" | "hello" | "auth" | "client" | "info"
        | "command" => CommandKind::NoKey,
        _ => CommandKind::Unknown,
    }
}

impl CacheEngine {
    pub fn new(max_capacity: u64) -> Self {
        let cache = Cache::builder()
            .max_capacity(max_capacity)
            .weigher(|_k: &Bytes, v: &Value| v.weight())
            .expire_after(EntryExpiry)
            .build();
        Self {
            cache,
            waiters: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_default_capacity() -> Self {
        Self::new(256 * 1024 * 1024)
    }

    pub fn cache(&self) -> &Cache<Bytes, Value> {
        &self.cache
    }

    async fn waiter(&self, key: &Bytes) -> Arc<Notify> {
        let mut map = self.waiters.lock().await;
        map.entry(key.clone()).or_insert_with(|| Arc::new(Notify::new())).clone()
    }

    async fn wake(&self, key: &Bytes) {
        let map = self.waiters.lock().await;
        if let Some(n) = map.get(key) {
            n.notify_one();
        }
    }

    async fn mutate<R>(
        &self,
        key: Bytes,
        f: impl FnOnce(Option<&Value>) -> (Op<Value>, R) + Send + 'static,
    ) -> R
    where
        R: Send + 'static,
    {
        let slot = Arc::new(StdMutex::new(None));
        let slot2 = slot.clone();
        let mut f = Some(f);
        self.cache
            .entry(key)
            .and_compute_with(move |entry: Option<MokaEntry<Bytes, Value>>| {
                let f = f.take().expect("closure called once");
                let (op, r) = f(entry.as_ref().map(|e| e.value()));
                *slot2.lock().unwrap() = Some(r);
                async move { op }
            })
            .await;
        let r = slot.lock().unwrap().take().expect("mutation result stored");
        r
    }

    async fn get_value(&self, key: &Bytes) -> Option<Value> {
        self.cache.get(key).await
    }

    fn wrongtype() -> Reply {
        Reply::Error("WRONGTYPE Operation against a key holding the wrong kind of value".into())
    }

    fn wrong_args(cmd: &str) -> Reply {
        Reply::Error(format!(
            "ERR wrong number of arguments for '{}' command",
            cmd.to_ascii_lowercase()
        ))
    }

    fn unknown_command(args: &[Bytes]) -> Reply {
        let name = args.first().map(|b| String::from_utf8_lossy(b).to_string()).unwrap_or_default();
        let mut parts = vec![format!("ERR unknown command '{}', with args beginning with: ", name)];
        for a in args.iter().skip(1).take(8) {
            parts.push(format!("'{}' ", String::from_utf8_lossy(a)));
        }
        Reply::Error(parts.concat())
    }

    /// 执行一条已解析的命令（不含路由、ACL、HELLO 切协议等连接层逻辑）。
    pub async fn execute(&self, args: &[Bytes]) -> Reply {
        if args.is_empty() {
            return Reply::Error("ERR empty command".into());
        }
        let cmd = String::from_utf8_lossy(&args[0]).to_ascii_lowercase();
        match cmd.as_str() {
            "ping" => match args.len() {
                1 => Reply::Simple("PONG".into()),
                2 => Reply::Bulk(args[1].to_vec()),
                _ => Self::wrong_args("ping"),
            },
            "echo" => {
                if args.len() != 2 {
                    Self::wrong_args("echo")
                } else {
                    Reply::Bulk(args[1].to_vec())
                }
            }
            "quit" => Reply::ok(),
            "select" => {
                if args.len() != 2 {
                    return Self::wrong_args("select");
                }
                match std::str::from_utf8(&args[1]).ok().and_then(|s| s.parse::<i64>().ok()) {
                    Some(0) => Reply::ok(),
                    _ => Reply::Error("ERR DB index is out of range".into()),
                }
            }
            "client" => self.cmd_client(args),
            "info" => Reply::Bulk(b"# Server\r\nredis_version:7.2.0\r\nmode:standalone\r\nrole:master\r\n".to_vec()),
            "command" => self.cmd_command(args),
            "auth" => Reply::Error("ERR AUTH requires an authenticated connection".into()),
            "get" => self.cmd_get(args).await,
            "set" => self.cmd_set(args).await,
            "setex" => self.cmd_setex(args).await,
            "del" | "unlink" => self.cmd_del(args).await,
            "exists" => self.cmd_exists(args).await,
            "expire" | "pexpire" => self.cmd_expire(&cmd, args).await,
            "ttl" | "pttl" => self.cmd_ttl(&cmd, args).await,
            "persist" => self.cmd_persist(args).await,
            "incr" | "decr" | "incrby" => self.cmd_incr(&cmd, args).await,
            "hset" | "hmset" => self.cmd_hset(&cmd, args).await,
            "hget" | "hexists" | "hdel" => self.cmd_hash_one(&cmd, args).await,
            "hmget" => self.cmd_hmget(args).await,
            "hgetall" => self.cmd_hgetall(args).await,
            "lpush" | "rpush" => self.cmd_push(&cmd, args).await,
            "lpop" | "rpop" => self.cmd_pop(&cmd, args).await,
            "lrange" => self.cmd_lrange(args).await,
            "llen" => self.cmd_llen(args).await,
            "brpop" => self.cmd_brpop(args).await,
            "blmove" => self.cmd_blmove(args).await,
            _ => Self::unknown_command(args),
        }
    }

    fn cmd_client(&self, args: &[Bytes]) -> Reply {
        let sub = args.get(1).map(|b| String::from_utf8_lossy(b).to_ascii_lowercase()).unwrap_or_default();
        match sub.as_str() {
            "setname" | "setinfo" => Reply::ok(),
            "id" => Reply::Integer(1),
            "getname" => Reply::Nil,
            _ => Reply::ok(),
        }
    }

    fn cmd_command(&self, args: &[Bytes]) -> Reply {
        match args.get(1).map(|b| String::from_utf8_lossy(b).to_ascii_lowercase()) {
            None => Reply::Array(vec![]),
            Some(s) => match s.as_str() {
                "docs" => Reply::Map(vec![]),
                "count" => Reply::Integer(0),
                _ => Reply::Array(vec![]),
            },
        }
    }

    async fn cmd_get(&self, args: &[Bytes]) -> Reply {
        if args.len() != 2 {
            return Self::wrong_args("get");
        }
        match self.get_value(&args[1]).await {
            None => Reply::Nil,
            Some(Value { kind: Kind::Str(b), .. }) => Reply::Bulk(b.to_vec()),
            Some(_) => Self::wrongtype(),
        }
    }

    async fn cmd_set(&self, args: &[Bytes]) -> Reply {
        if args.len() < 3 {
            return Self::wrong_args("set");
        }
        let key = args[1].clone();
        let val = args[2].clone();
        let mut expire: Option<Duration> = None;
        let mut nx = false;
        let mut xx = false;
        let mut i = 3;
        while i < args.len() {
            let opt = String::from_utf8_lossy(&args[i]).to_ascii_uppercase();
            match opt.as_str() {
                "NX" => {
                    nx = true;
                    i += 1;
                }
                "XX" => {
                    xx = true;
                    i += 1;
                }
                "EX" | "PX" | "EXAT" | "PXAT" => {
                    if i + 1 >= args.len() {
                        return Reply::Error("ERR syntax error".into());
                    }
                    let n = match std::str::from_utf8(&args[i + 1]).ok().and_then(|s| s.parse::<i64>().ok()) {
                        Some(n) if n > 0 => n,
                        _ => return Reply::Error("ERR invalid expire time in 'set' command".into()),
                    };
                    expire = Some(match opt.as_str() {
                        "EX" => Duration::from_secs(n as u64),
                        "PX" => Duration::from_millis(n as u64),
                        "EXAT" => Duration::from_secs((n as u64).saturating_sub(now_unix_secs())),
                        _ => Duration::from_millis((n as u64).saturating_sub(now_unix_millis())),
                    });
                    i += 2;
                }
                "KEEPTTL" => {
                    i += 1;
                }
                _ => return Reply::Error("ERR syntax error".into()),
            }
        }
        if nx && xx {
            return Reply::Error("ERR syntax error".into());
        }
        let at = expire.map(|d| Instant::now() + d);
        let v = Value { kind: Kind::Str(val), expire_at: at };
        let outcome = self
            .mutate(key, move |cur| {
                if (nx && cur.is_some()) || (xx && cur.is_none()) {
                    return (Op::Nop, false);
                }
                (Op::Put(v), true)
            })
            .await;
        if outcome { Reply::ok() } else { Reply::Nil }
    }

    async fn cmd_setex(&self, args: &[Bytes]) -> Reply {
        if args.len() != 4 {
            return Self::wrong_args("setex");
        }
        let secs = match std::str::from_utf8(&args[2]).ok().and_then(|s| s.parse::<i64>().ok()) {
            Some(n) if n > 0 => n as u64,
            _ => return Reply::Error("ERR invalid expire time in 'setex' command".into()),
        };
        let v = Value { kind: Kind::Str(args[3].clone()), expire_at: Some(Instant::now() + Duration::from_secs(secs)) };
        let key = args[1].clone();
        self.mutate(key, move |_| (Op::Put(v), ())).await;
        Reply::ok()
    }

    async fn cmd_del(&self, args: &[Bytes]) -> Reply {
        if args.len() < 2 {
            return Self::wrong_args("del");
        }
        let mut n = 0;
        for k in &args[1..] {
            // remove 返回已存在的条目
            if self.cache.remove(k).await.is_some() {
                n += 1;
            }
        }
        Reply::Integer(n)
    }

    async fn cmd_exists(&self, args: &[Bytes]) -> Reply {
        if args.len() < 2 {
            return Self::wrong_args("exists");
        }
        let mut n = 0;
        for k in &args[1..] {
            if self.get_value(k).await.is_some() {
                n += 1;
            }
        }
        Reply::Integer(n)
    }

    async fn cmd_expire(&self, cmd: &str, args: &[Bytes]) -> Reply {
        if args.len() != 3 {
            return Self::wrong_args(cmd);
        }
        let key = args[1].clone();
        let ms = match std::str::from_utf8(&args[2]).ok().and_then(|s| s.parse::<i64>().ok()) {
            Some(n) => n,
            None => return Reply::Error("ERR value is not an integer or out of range".into()),
        };
        let dur = if cmd == "expire" {
            if ms <= 0 {
                return Reply::Integer(self.cache.remove(&key).await.is_some() as i64);
            }
            Duration::from_secs(ms as u64)
        } else {
            if ms <= 0 {
                return Reply::Integer(self.cache.remove(&key).await.is_some() as i64);
            }
            Duration::from_millis(ms as u64)
        };
        let at = Instant::now() + dur;
        self.mutate(key, move |cur| match cur {
            Some(v) => {
                let mut nv = v.clone();
                nv.expire_at = Some(at);
                (Op::Put(nv), 1)
            }
            None => (Op::Nop, 0),
        })
        .await;
        Reply::Integer(1)
    }

    async fn cmd_ttl(&self, cmd: &str, args: &[Bytes]) -> Reply {
        if args.len() != 2 {
            return Self::wrong_args(cmd);
        }
        match self.get_value(&args[1]).await {
            None => Reply::Integer(-2),
            Some(v) => match v.expire_at {
                None => Reply::Integer(-1),
                Some(at) => {
                    let rem = at.saturating_duration_since(Instant::now());
                    if cmd == "ttl" {
                        Reply::Integer(((rem.as_millis() + 999) / 1000) as i64)
                    } else {
                        Reply::Integer(rem.as_millis() as i64)
                    }
                }
            },
        }
    }

    async fn cmd_persist(&self, args: &[Bytes]) -> Reply {
        if args.len() != 2 {
            return Self::wrong_args("persist");
        }
        let key = args[1].clone();
        let changed = self
            .mutate(key, move |cur| match cur {
                Some(v) if v.expire_at.is_some() => {
                    let mut nv = v.clone();
                    nv.expire_at = None;
                    (Op::Put(nv), 1)
                }
                _ => (Op::Nop, 0),
            })
            .await;
        Reply::Integer(changed)
    }

    async fn cmd_incr(&self, cmd: &str, args: &[Bytes]) -> Reply {
        let by = match cmd {
            "incrby" => {
                if args.len() != 3 {
                    return Self::wrong_args(cmd);
                }
                match std::str::from_utf8(&args[2]).ok().and_then(|s| s.parse::<i64>().ok()) {
                    Some(n) => n,
                    None => return Reply::Error("ERR value is not an integer or out of range".into()),
                }
            }
            _ => {
                if args.len() != 2 {
                    return Self::wrong_args(cmd);
                }
                if cmd == "decr" { -1 } else { 1 }
            }
        };
        let key = args[1].clone();
        let res = self
            .mutate(key, move |cur| {
                let (cur_num, expire_at) = match cur {
                    None => (0i64, None),
                    Some(Value { kind: Kind::Str(b), expire_at }) => {
                        match std::str::from_utf8(b).ok().and_then(|s| s.parse::<i64>().ok()) {
                            Some(n) => (n, *expire_at),
                            None => {
                                return (Op::Nop, Err("ERR value is not an integer or out of range"));
                            }
                        }
                    }
                    Some(_) => return (Op::Nop, Err("WRONGTYPE Operation against a key holding the wrong kind of value")),
                };
                match cur_num.checked_add(by) {
                    Some(n) => {
                        let v = Value {
                            kind: Kind::Str(Bytes::from(n.to_string())),
                            expire_at,
                        };
                        (Op::Put(v), Ok(n))
                    }
                    None => (Op::Nop, Err("ERR increment or decrement would overflow")),
                }
            })
            .await;
        match res {
            Ok(n) => Reply::Integer(n),
            Err(e) => Reply::Error(e.into()),
        }
    }

    async fn cmd_hset(&self, cmd: &str, args: &[Bytes]) -> Reply {
        if args.len() < 4 || (args.len() - 2) % 2 != 0 {
            return Self::wrong_args(cmd);
        }
        let key = args[1].clone();
        let pairs: Vec<(Bytes, Bytes)> = args[2..]
            .chunks(2)
            .map(|c| (c[0].clone(), c[1].clone()))
            .collect();
        let res = self
            .mutate(key, move |cur| {
                let mut hmap = match cur {
                    None => HashMap::new(),
                    Some(Value { kind: Kind::Hash(m), .. }) => m.clone(),
                    Some(_) => {
                        return (Op::Nop, Err("WRONGTYPE Operation against a key holding the wrong kind of value"))
                    }
                };
                let expire_at = cur.and_then(|v| v.expire_at);
                let mut added = 0i64;
                for (f, v) in pairs {
                    if hmap.insert(f, v).is_none() {
                        added += 1;
                    }
                }
                (Op::Put(Value { kind: Kind::Hash(hmap), expire_at }), Ok(added))
            })
            .await;
        match res {
            Ok(added) => {
                if cmd == "hmset" {
                    Reply::ok()
                } else {
                    Reply::Integer(added)
                }
            }
            Err(e) => Reply::Error(e.into()),
        }
    }

    async fn cmd_hash_one(&self, cmd: &str, args: &[Bytes]) -> Reply {
        let ok_len = match cmd {
            "hget" | "hexists" => args.len() == 3,
            "hdel" => args.len() >= 3,
            _ => false,
        };
        if !ok_len {
            return Self::wrong_args(cmd);
        }
        let key = args[1].clone();
        if cmd == "hdel" {
            let fields: Vec<Bytes> = args[2..].to_vec();
            let res = self
                .mutate(key, move |cur| match cur {
                    None => (Op::Nop, Ok(0)),
                    Some(Value { kind: Kind::Hash(m), .. }) => {
                        let mut m = m.clone();
                        let mut n = 0i64;
                        for f in fields {
                            if m.remove(&f).is_some() {
                                n += 1;
                            }
                        }
                        (Op::Put(Value { kind: Kind::Hash(m), expire_at: cur.and_then(|v| v.expire_at) }), Ok(n))
                    }
                    Some(_) => (Op::Nop, Err("WRONGTYPE Operation against a key holding the wrong kind of value")),
                })
                .await;
            return match res {
                Ok(n) => Reply::Integer(n),
                Err(e) => Reply::Error(e.into()),
            };
        }
        match self.get_value(&key).await {
            None => Reply::Nil,
            Some(Value { kind: Kind::Hash(m), .. }) => match m.get(&args[2]) {
                None => {
                    if cmd == "hexists" { Reply::Integer(0) } else { Reply::Nil }
                }
                Some(v) => {
                    if cmd == "hexists" { Reply::Integer(1) } else { Reply::Bulk(v.to_vec()) }
                }
            },
            Some(_) => Self::wrongtype(),
        }
    }

    async fn cmd_hmget(&self, args: &[Bytes]) -> Reply {
        if args.len() < 3 {
            return Self::wrong_args("hmget");
        }
        match self.get_value(&args[1]).await {
            None => Reply::Array(vec![Reply::Nil; args.len() - 2]),
            Some(Value { kind: Kind::Hash(m), .. }) => Reply::Array(
                args[2..]
                    .iter()
                    .map(|f| match m.get(f) {
                        Some(v) => Reply::Bulk(v.to_vec()),
                        None => Reply::Nil,
                    })
                    .collect(),
            ),
            Some(_) => Self::wrongtype(),
        }
    }

    async fn cmd_hgetall(&self, args: &[Bytes]) -> Reply {
        if args.len() != 2 {
            return Self::wrong_args("hgetall");
        }
        match self.get_value(&args[1]).await {
            None => Reply::Array(vec![]),
            Some(Value { kind: Kind::Hash(m), .. }) => {
                let mut out = Vec::with_capacity(m.len() * 2);
                for (k, v) in m {
                    out.push(Reply::Bulk(k.to_vec()));
                    out.push(Reply::Bulk(v.to_vec()));
                }
                Reply::Array(out)
            }
            Some(_) => Self::wrongtype(),
        }
    }

    async fn cmd_push(&self, cmd: &str, args: &[Bytes]) -> Reply {
        if args.len() < 3 {
            return Self::wrong_args(cmd);
        }
        let left = cmd == "lpush";
        let key = args[1].clone();
        let vals: Vec<Bytes> = args[2..].to_vec();
        let res = self
            .mutate(key.clone(), move |cur| {
                let mut list = match cur {
                    None => VecDeque::new(),
                    Some(Value { kind: Kind::List(l), .. }) => l.clone(),
                    Some(_) => {
                        return (Op::Nop, Err("WRONGTYPE Operation against a key holding the wrong kind of value"))
                    }
                };
                for v in vals {
                    if left { list.push_front(v) } else { list.push_back(v) }
                }
                let len = list.len() as i64;
                (Op::Put(Value { kind: Kind::List(list), expire_at: cur.and_then(|v| v.expire_at) }), Ok(len))
            })
            .await;
        match res {
            Ok(len) => {
                self.wake(&key).await;
                Reply::Integer(len)
            }
            Err(e) => Reply::Error(e.into()),
        }
    }

    async fn cmd_pop(&self, cmd: &str, args: &[Bytes]) -> Reply {
        if args.len() != 2 && args.len() != 3 {
            return Self::wrong_args(cmd);
        }
        let count = if args.len() == 3 {
            match std::str::from_utf8(&args[2]).ok().and_then(|s| s.parse::<i64>().ok()) {
                Some(n) if n >= 0 => Some(n as usize),
                _ => return Reply::Error("ERR value is out of range, must be positive".into()),
            }
        } else {
            None
        };
        let left = cmd == "lpop";
        self.pop_exact(args[1].clone(), left, count).await
    }

    async fn pop_exact(&self, key: Bytes, left: bool, count: Option<usize>) -> Reply {
        let res = self
            .mutate(key, move |cur| match cur {
                None => (Op::Nop, Ok(PopOut::None)),
                Some(Value { kind: Kind::List(l), .. }) => {
                    let mut l = l.clone();
                    let expire_at = cur.and_then(|v| v.expire_at);
                    match count {
                        None => {
                            let item = if left { l.pop_front() } else { l.pop_back() };
                            match item {
                                None => (Op::Nop, Ok(PopOut::None)),
                                Some(x) => {
                                    let op = if l.is_empty() {
                                        Op::Remove
                                    } else {
                                        Op::Put(Value { kind: Kind::List(l), expire_at })
                                    };
                                    (op, Ok(PopOut::One(x)))
                                }
                            }
                        }
                        Some(n) => {
                            let mut v = Vec::new();
                            for _ in 0..n {
                                let item = if left { l.pop_front() } else { l.pop_back() };
                                match item {
                                    Some(x) => v.push(x),
                                    None => break,
                                }
                            }
                            if v.is_empty() {
                                (Op::Nop, Ok(PopOut::None))
                            } else {
                                let op = if l.is_empty() {
                                    Op::Remove
                                } else {
                                    Op::Put(Value { kind: Kind::List(l), expire_at })
                                };
                                (op, Ok(PopOut::Many(v)))
                            }
                        }
                    }
                }
                Some(_) => (Op::Nop, Err("WRONGTYPE Operation against a key holding the wrong kind of value")),
            })
            .await;
        match res {
            Err(e) => Reply::Error(e.into()),
            Ok(PopOut::None) => Reply::Nil,
            Ok(PopOut::One(x)) => Reply::Bulk(x.to_vec()),
            Ok(PopOut::Many(v)) => Reply::Array(v.into_iter().map(|b: Bytes| Reply::Bulk(b.to_vec())).collect()),
        }
    }

    async fn cmd_lrange(&self, args: &[Bytes]) -> Reply {
        if args.len() != 4 {
            return Self::wrong_args("lrange");
        }
        let start = match std::str::from_utf8(&args[2]).ok().and_then(|s| s.parse::<i64>().ok()) {
            Some(n) => n,
            None => return Reply::Error("ERR value is not an integer or out of range".into()),
        };
        let stop = match std::str::from_utf8(&args[3]).ok().and_then(|s| s.parse::<i64>().ok()) {
            Some(n) => n,
            None => return Reply::Error("ERR value is not an integer or out of range".into()),
        };
        match self.get_value(&args[1]).await {
            None => Reply::Array(vec![]),
            Some(Value { kind: Kind::List(l), .. }) => {
                let len = l.len() as i64;
                if len == 0 {
                    return Reply::Array(vec![]);
                }
                let mut s = if start < 0 { len + start } else { start };
                let mut e = if stop < 0 { len + stop } else { stop };
                if s < 0 { s = 0 }
                if e >= len { e = len - 1 }
                if s > e || s >= len {
                    return Reply::Array(vec![]);
                }
                let out: Vec<Reply> = l
                    .iter()
                    .skip(s as usize)
                    .take((e - s + 1) as usize)
                    .map(|b| Reply::Bulk(b.to_vec()))
                    .collect();
                Reply::Array(out)
            }
            Some(_) => Self::wrongtype(),
        }
    }

    async fn cmd_llen(&self, args: &[Bytes]) -> Reply {
        if args.len() != 2 {
            return Self::wrong_args("llen");
        }
        match self.get_value(&args[1]).await {
            None => Reply::Integer(0),
            Some(Value { kind: Kind::List(l), .. }) => Reply::Integer(l.len() as i64),
            Some(_) => Self::wrongtype(),
        }
    }

    async fn cmd_brpop(&self, args: &[Bytes]) -> Reply {
        if args.len() < 3 {
            return Self::wrong_args("brpop");
        }
        let timeout_s = match std::str::from_utf8(args.last().unwrap()).ok().and_then(|s| s.parse::<f64>().ok()) {
            Some(f) if f >= 0.0 => f,
            _ => return Reply::Error("ERR timeout is not a float or out of range".into()),
        };
        let keys: Vec<Bytes> = args[1..args.len() - 1].to_vec();
        let deadline = if timeout_s == 0.0 {
            None
        } else {
            Some(Instant::now() + Duration::from_secs_f64(timeout_s))
        };
        loop {
            for k in &keys {
                match self.pop_exact(k.clone(), false, None).await {
                    Reply::Bulk(b) => return Reply::Array(vec![Reply::Bulk(k.to_vec()), Reply::Bulk(b)]),
                    Reply::Error(e) => return Reply::Error(e),
                    _ => {}
                }
            }
            let notify = self.waiter(&keys[0]).await;
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    return Reply::Nil;
                }
                if tokio::time::timeout_at(tokio::time::Instant::from_std(dl), notify.notified()).await.is_err() {
                    return Reply::Nil;
                }
            } else {
                notify.notified().await;
            }
        }
    }

    async fn cmd_blmove(&self, args: &[Bytes]) -> Reply {
        if args.len() != 6 {
            return Self::wrong_args("blmove");
        }
        let src = args[1].clone();
        let dst = args[2].clone();
        let from_left = match String::from_utf8_lossy(&args[3]).to_ascii_uppercase().as_str() {
            "LEFT" => true,
            "RIGHT" => false,
            _ => return Reply::Error("ERR syntax error".into()),
        };
        let to_left = match String::from_utf8_lossy(&args[4]).to_ascii_uppercase().as_str() {
            "LEFT" => true,
            "RIGHT" => false,
            _ => return Reply::Error("ERR syntax error".into()),
        };
        let timeout_s = match std::str::from_utf8(&args[5]).ok().and_then(|s| s.parse::<f64>().ok()) {
            Some(f) if f >= 0.0 => f,
            _ => return Reply::Error("ERR timeout is not a float or out of range".into()),
        };
        let deadline = if timeout_s == 0.0 { None } else { Some(Instant::now() + Duration::from_secs_f64(timeout_s)) };
        loop {
            match self.blmove_once(&src, &dst, from_left, to_left).await {
                Ok(Some(b)) => return Reply::Bulk(b.to_vec()),
                Ok(None) => {}
                Err(e) => return Reply::Error(e),
            }
            let notify = self.waiter(&src).await;
            if let Some(dl) = deadline {
                if Instant::now() >= dl {
                    return Reply::Nil;
                }
                if tokio::time::timeout_at(tokio::time::Instant::from_std(dl), notify.notified()).await.is_err() {
                    return Reply::Nil;
                }
            } else {
                notify.notified().await;
            }
        }
    }

    async fn blmove_once(
        &self,
        src: &Bytes,
        dst: &Bytes,
        from_left: bool,
        to_left: bool,
    ) -> Result<Option<Bytes>, String> {
        // 先原子地从源弹出
        let popped = self
            .mutate(src.clone(), move |cur| match cur {
                None => (Op::Nop, Ok(PopOut::None)),
                Some(Value { kind: Kind::List(l), .. }) => {
                    let mut l = l.clone();
                    let expire_at = cur.and_then(|v| v.expire_at);
                    let item = if from_left { l.pop_front() } else { l.pop_back() };
                    match item {
                        None => (Op::Nop, Ok(PopOut::None)),
                        Some(x) => {
                            let op = if l.is_empty() {
                                Op::Remove
                            } else {
                                Op::Put(Value { kind: Kind::List(l), expire_at })
                            };
                            (op, Ok(PopOut::One(x)))
                        }
                    }
                }
                Some(_) => (Op::Nop, Err("WRONGTYPE Operation against a key holding the wrong kind of value".to_string())),
            })
            .await?;
        let item = match popped {
            PopOut::One(x) => x,
            _ => return Ok(None),
        };
        // 再推入目标列表
        let item_for_push = item.clone();
        let pushed: Result<(), String> = self
            .mutate(dst.clone(), move |cur| match cur {
                None => {
                    let mut l = VecDeque::new();
                    l.push_front(item_for_push.clone());
                    (Op::Put(Value::new(Kind::List(l))), Ok(()))
                }
                Some(Value { kind: Kind::List(l), .. }) => {
                    let mut l = l.clone();
                    if to_left { l.push_front(item_for_push.clone()) } else { l.push_back(item_for_push.clone()) }
                    let expire_at = cur.and_then(|v| v.expire_at);
                    (Op::Put(Value { kind: Kind::List(l), expire_at }), Ok(()))
                }
                Some(_) => (Op::Nop, Err("WRONGTYPE Operation against a key holding the wrong kind of value".to_string())),
            })
            .await;
        pushed?;
        self.wake(dst).await;
        Ok(Some(item.into()))
    }

    // ---- 队列 worker 内部辅助（不走客户端命令白名单）----

    /// 原子地从源队列弹出并写入带时间戳的 processing 条目；空队列返回 None。
    pub async fn queue_claim(&self, source: &Bytes, processing: &Bytes, now_ms: u64) -> Result<Option<Bytes>, String> {
        let item = match self.pop_exact(source.clone(), false, None).await {
            Reply::Bulk(b) => b,
            Reply::Error(e) => return Err(e),
            _ => return Ok(None),
        };
        let mut wrapped = Vec::with_capacity(8 + item.len());
        wrapped.extend_from_slice(&now_ms.to_be_bytes());
        wrapped.extend_from_slice(&item);
        let wrapped = Bytes::from(wrapped);
        let pushed = self
            .mutate(processing.clone(), move |cur| match cur {
                None => {
                    let mut l = VecDeque::new();
                    l.push_back(wrapped.clone());
                    (Op::Put(Value::new(Kind::List(l))), Ok(()))
                }
                Some(Value { kind: Kind::List(l), .. }) => {
                    let mut l = l.clone();
                    l.push_back(wrapped.clone());
                    let expire_at = cur.and_then(|v| v.expire_at);
                    (Op::Put(Value { kind: Kind::List(l), expire_at }), Ok(()))
                }
                Some(_) => (Op::Nop, Err("WRONGTYPE".to_string())),
            })
            .await;
        pushed.map_err(|e| e.to_string())?;
        Ok(Some(item.into()))
    }

    /// 确认消息：从 processing 列表移除匹配 payload 的条目，返回是否移除成功。
    pub async fn queue_ack(&self, processing: &Bytes, payload: &Bytes) -> bool {
        let payload = payload.clone();
        let res = self
            .mutate(processing.clone(), move |cur| match cur {
                None => (Op::Nop, false),
                Some(Value { kind: Kind::List(l), .. }) => {
                    let mut l = l.clone();
                    let expire_at = cur.and_then(|v| v.expire_at);
                    let pos = l.iter().position(|e| e.len() >= 8 && &e[8..] == &payload[..]);
                    match pos {
                        None => (Op::Nop, false),
                        Some(i) => {
                            l.remove(i);
                            let op = if l.is_empty() {
                                Op::Remove
                            } else {
                                Op::Put(Value { kind: Kind::List(l), expire_at })
                            };
                            (op, true)
                        }
                    }
                }
                Some(_) => (Op::Nop, false),
            })
            .await;
        res
    }

    /// 超时回收：把 processing 中时间戳 <= cutoff 的条目移回源队列尾部，返回回收数量。
    pub async fn queue_reclaim(&self, source: &Bytes, processing: &Bytes, cutoff_ms: u64) -> usize {
        let moved = self
            .mutate(processing.clone(), move |cur| match cur {
                None => (Op::Nop, Vec::new()),
                Some(Value { kind: Kind::List(l), .. }) => {
                    let mut keep = VecDeque::new();
                    let mut moved = Vec::new();
                    for e in l.iter() {
                        let stale = e.len() >= 8
                            && u64::from_be_bytes(e[..8].try_into().unwrap()) <= cutoff_ms;
                        if stale {
                            moved.push(e.clone());
                        } else {
                            keep.push_back(e.clone());
                        }
                    }
                    let op = if keep.is_empty() {
                        Op::Remove
                    } else {
                        Op::Put(Value {
                            kind: Kind::List(keep),
                            expire_at: cur.and_then(|v| v.expire_at),
                        })
                    };
                    (op, moved)
                }
                Some(_) => (Op::Nop, Vec::new()),
            })
            .await;
        if moved.is_empty() {
            return 0;
        }
        let n = moved.len();
        let payloads: Vec<Bytes> = moved
            .into_iter()
            .map(|e| Bytes::copy_from_slice(&e[8..]))
            .collect();
        self.mutate(source.clone(), move |cur| match cur {
            None => {
                let mut l = VecDeque::new();
                for p in payloads {
                    l.push_back(p);
                }
                (Op::Put(Value::new(Kind::List(l))), ())
            }
            Some(Value { kind: Kind::List(l), .. }) => {
                let mut l = l.clone();
                for p in payloads {
                    l.push_back(p);
                }
                let expire_at = cur.and_then(|v| v.expire_at);
                (Op::Put(Value { kind: Kind::List(l), expire_at }), ())
            }
            Some(_) => (Op::Nop, ()),
        })
        .await;
        self.wake(source).await;
        n
    }
}

enum PopOut {
    None,
    One(Bytes),
    Many(Vec<Bytes>),
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
