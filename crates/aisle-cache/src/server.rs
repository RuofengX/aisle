//! 连接层：每连接状态、ACL、jumphash 路由、单跳内部转发、阻塞上限。

use crate::engine::{command_kind, CacheEngine, CommandKind};
use crate::protocol::{encode_reply, Codec, Limits, Proto, ProtocolError, Reply};
use async_trait::async_trait;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Semaphore;
use tokio_util::codec::Framed;

/// 已验证的调用方身份。内部转发时原样保留，外部客户端无法伪造。
#[derive(Debug, Clone)]
pub struct Caller {
    pub id: String,
    /// 允许访问的 key 前缀模式，如 `billing:*`。
    pub prefixes: Vec<String>,
    pub authenticated: bool,
}

impl Caller {
    pub fn open() -> Self {
        Self { id: "default".into(), prefixes: vec!["*".into()], authenticated: true }
    }
    pub fn with_prefixes(id: impl Into<String>, prefixes: &[&str]) -> Self {
        Self {
            id: id.into(),
            prefixes: prefixes.iter().map(|s| s.to_string()).collect(),
            authenticated: true,
        }
    }
    pub fn allows(&self, key: &[u8]) -> bool {
        self.prefixes.iter().any(|p| acl_glob_match(p.as_bytes(), key))
    }
}

fn acl_glob_match(pattern: &[u8], key: &[u8]) -> bool {
    if pattern == b"*" {
        return true;
    }
    if let Some(stem) = pattern.strip_suffix(b"*") {
        key.starts_with(stem)
    } else {
        pattern == key
    }
}

/// 每连接状态。
#[derive(Debug, Clone)]
pub struct ConnContext {
    pub proto: Proto,
    pub id: u64,
    pub caller: Caller,
    /// 0 = 外部客户端连接；1 = 内部转发连接（外部不可伪造）。
    pub hop: u8,
    pub pending_proto: Option<Proto>,
    pub close: bool,
}

impl ConnContext {
    pub fn external(id: u64, caller: Caller) -> Self {
        Self {
            proto: Proto::Resp2,
            id,
            caller,
            hop: 0,
            pending_proto: None,
            close: false,
        }
    }
    /// 内部转发连接：hop=1，保留已验证的 caller。
    pub fn internal(id: u64, caller: Caller) -> Self {
        Self {
            proto: Proto::Resp2,
            id,
            caller,
            hop: 1,
            pending_proto: None,
            close: false,
        }
    }
}

/// 注入式转发钩子：真实部署里把请求经 iroh 流发到归属节点；测试里可直接路由。
#[async_trait]
pub trait Forwarder: Send + Sync {
    async fn forward(&self, target: &str, caller: Caller, args: Vec<Bytes>) -> Reply;
}

/// 路由接口：jumphash 寻主 + 内部转发。
pub trait Router: Send + Sync {
    fn local_id(&self) -> &str;
    fn owner(&self, key: &[u8]) -> String;
    fn forward<'a>(
        &'a self,
        target: &'a str,
        caller: Caller,
        args: Vec<Bytes>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Reply> + Send + 'a>>;
}

/// 单节点路由：所有 key 归本节点，不转发。
pub struct LocalRouter {
    local: String,
}

impl LocalRouter {
    pub fn new(local: impl Into<String>) -> Self {
        Self { local: local.into() }
    }
}

impl Router for LocalRouter {
    fn local_id(&self) -> &str {
        &self.local
    }
    fn owner(&self, _key: &[u8]) -> String {
        self.local.clone()
    }
    fn forward<'a>(
        &'a self,
        _target: &'a str,
        _caller: Caller,
        _args: Vec<Bytes>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Reply> + Send + 'a>> {
        Box::pin(async { Reply::Error("TRYAGAIN single node router cannot forward".into()) })
    }
}

/// 基于 jumphash 的多节点路由。
/// 使用固定密钥的 JumpHasher，保证所有节点对同一 key 算出同一归属。
pub struct JumpRouter {
    local: String,
    members: Vec<String>,
    hasher: jumphash::JumpHasher,
    forwarder: Option<Arc<dyn Forwarder>>,
}

impl JumpRouter {
    pub fn new(local: impl Into<String>, mut members: Vec<String>, forwarder: Option<Arc<dyn Forwarder>>) -> Self {
        let local = local.into();
        if !members.contains(&local) {
            members.push(local.clone());
        }
        members.sort();
        members.dedup();
        Self {
            local,
            members,
            // 固定密钥：跨节点独立计算得到一致的归属节点
            hasher: jumphash::JumpHasher::new_with_keys(0xA15E_CACE, 0x5EED_1234),
            forwarder,
        }
    }
    pub fn members(&self) -> &[String] {
        &self.members
    }
}

/// Redis `{hash-tag}` 规则：取第一个 `{` 与其后第一个 `}` 之间的非空子串。
pub fn hash_tag(key: &[u8]) -> &[u8] {
    if let Some(open) = key.iter().position(|b| *b == b'{') {
        if let Some(rel_close) = key[open + 1..].iter().position(|b| *b == b'}') {
            let close = open + 1 + rel_close;
            if close > open + 1 {
                return &key[open + 1..close];
            }
        }
    }
    key
}

impl Router for JumpRouter {
    fn local_id(&self) -> &str {
        &self.local
    }
    fn owner(&self, key: &[u8]) -> String {
        let tag = hash_tag(key);
        let slot = self.hasher.slot(&tag, self.members.len() as u32);
        self.members[slot as usize].clone()
    }
    fn forward<'a>(
        &'a self,
        target: &'a str,
        caller: Caller,
        args: Vec<Bytes>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Reply> + Send + 'a>> {
        Box::pin(async move {
            match &self.forwarder {
                Some(f) => f.forward(target, caller, args).await,
                None => Reply::Error(format!("TRYAGAIN no forwarder configured for target {target}")),
            }
        })
    }
}

type Authenticator = Arc<dyn Fn(&str, &str) -> Option<Caller> + Send + Sync>;

pub struct ServerState {
    pub engine: CacheEngine,
    pub router: Arc<dyn Router>,
    pub blocking: Arc<Semaphore>,
    pub limits: Limits,
    pub authenticator: Option<Authenticator>,
    next_conn: AtomicU64,
}

impl ServerState {
    pub fn new(engine: CacheEngine, router: Arc<dyn Router>) -> Self {
        Self {
            engine,
            router,
            blocking: Arc::new(Semaphore::new(64)),
            limits: Limits::default(),
            authenticator: None,
            next_conn: AtomicU64::new(1),
        }
    }
    pub fn with_blocking_limit(mut self, max: usize) -> Self {
        self.blocking = Arc::new(Semaphore::new(max));
        self
    }
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }
    pub fn with_authenticator(
        mut self,
        f: impl Fn(&str, &str) -> Option<Caller> + Send + Sync + 'static,
    ) -> Self {
        self.authenticator = Some(Arc::new(f));
        self
    }
    pub fn next_conn_id(&self) -> u64 {
        self.next_conn.next_id()
    }
    pub fn new_external_context(&self, caller: Caller) -> ConnContext {
        ConnContext::external(self.next_conn_id(), caller)
    }
}

trait NextId {
    fn next_id(&self) -> u64;
}
impl NextId for AtomicU64 {
    fn next_id(&self) -> u64 {
        self.fetch_add(1, Ordering::Relaxed)
    }
}

/// 提取命令涉及的 key（未列入白名单的命令返回空）。
pub fn keys_of(cmd: &str, args: &[Bytes], kind: CommandKind) -> Vec<Bytes> {
    match kind {
        CommandKind::SingleKey => args.get(1).cloned().into_iter().collect(),
        CommandKind::MultiKey => args[1..].to_vec(),
        CommandKind::Blocking => match cmd {
            "brpop" => {
                if args.len() >= 3 {
                    args[1..args.len() - 1].to_vec()
                } else {
                    vec![]
                }
            }
            "blmove" => {
                if args.len() >= 3 {
                    vec![args[1].clone(), args[2].clone()]
                } else {
                    vec![]
                }
            }
            _ => vec![],
        },
        CommandKind::NoKey | CommandKind::Unknown => vec![],
    }
}

fn hello_reply(ctx: &ConnContext, proto: u8) -> Reply {
    Reply::Map(vec![
        (Reply::bulk_string("server"), Reply::bulk_string("redis")),
        (Reply::bulk_string("redis_version"), Reply::bulk_string("7.2.0")),
        (Reply::bulk_string("proto"), Reply::Integer(proto as i64)),
        (Reply::bulk_string("id"), Reply::Integer(ctx.id as i64)),
        (Reply::bulk_string("mode"), Reply::bulk_string("standalone")),
        (Reply::bulk_string("role"), Reply::bulk_string("master")),
    ])
}

fn handle_hello(state: &ServerState, ctx: &mut ConnContext, args: &[Bytes]) -> Reply {
    let mut new_proto = None;
    if args.len() >= 2 {
        match std::str::from_utf8(&args[1]).ok() {
            Some("2") => new_proto = Some(Proto::Resp2),
            Some("3") => new_proto = Some(Proto::Resp3),
            _ => return Reply::Error("NOPROTO unsupported protocol version".into()),
        }
    }
    if args.len() >= 4 {
        let opt = String::from_utf8_lossy(&args[2]).to_ascii_uppercase();
        if opt == "AUTH" {
            let user = String::from_utf8_lossy(&args[3]).to_string();
            let pass = args.get(4).map(|b| String::from_utf8_lossy(b).to_string()).unwrap_or_default();
            match &state.authenticator {
                Some(f) => match f(&user, &pass) {
                    Some(c) => ctx.caller = c,
                    None => return Reply::Error("WRONGPASS invalid username-password pair".into()),
                },
                None => return Reply::Error("ERR AUTH requires an authenticated connection".into()),
            }
        }
    }
    let target = match new_proto {
        Some(Proto::Resp3) => 3,
        Some(Proto::Resp2) => 2,
        None => match ctx.proto {
            Proto::Resp3 => 3,
            Proto::Resp2 => 2,
        },
    };
    if let Some(p) = new_proto {
        // 先旧协议编码回复，发送后再由 serve_connection 切换协议状态。
        ctx.pending_proto = Some(p);
    }
    hello_reply(ctx, target)
}

fn handle_auth(state: &ServerState, ctx: &mut ConnContext, args: &[Bytes]) -> Reply {
    if args.len() < 2 || args.len() > 3 {
        return Reply::Error("ERR wrong number of arguments for 'auth' command".into());
    }
    let (user, pass) = if args.len() == 2 {
        ("default".to_string(), String::from_utf8_lossy(&args[1]).to_string())
    } else {
        (String::from_utf8_lossy(&args[1]).to_string(), String::from_utf8_lossy(&args[2]).to_string())
    };
    match &state.authenticator {
        Some(f) => match f(&user, &pass) {
            Some(c) => {
                ctx.caller = c;
                Reply::ok()
            }
            None => Reply::Error("WRONGPASS invalid username-password pair".into()),
        },
        None => Reply::Error("ERR AUTH requires an authenticated connection".into()),
    }
}

/// 处理一条命令。返回 `Some(reply)`；连接关闭由 `ctx.close` 指示。
pub async fn handle_command(state: &Arc<ServerState>, ctx: &mut ConnContext, args: Vec<Bytes>) -> Option<Reply> {
    if args.is_empty() {
        return Some(Reply::Error("ERR empty command".into()));
    }
    let cmd = String::from_utf8_lossy(&args[0]).to_ascii_lowercase();
    match cmd.as_str() {
        "quit" => {
            ctx.close = true;
            return Some(Reply::ok());
        }
        "hello" => return Some(handle_hello(state, ctx, &args)),
        "auth" => return Some(handle_auth(state, ctx, &args)),
        _ => {}
    }
    let kind = command_kind(&cmd);
    if kind == CommandKind::Unknown {
        return Some(state.engine.execute(&args).await);
    }
    // 未认证连接只允许控制类命令
    if !ctx.caller.authenticated && state.authenticator.is_some() {
        return Some(Reply::Error(
            "NOAUTH Authentication required.".into(),
        ));
    }
    let keys = keys_of(&cmd, &args, kind);
    // ACL：对每个 key 独立校验前缀
    for k in &keys {
        if !ctx.caller.allows(k) {
            return Some(Reply::Error(
                "NOPERM this user has no permissions to access one of the keys used as arguments".into(),
            ));
        }
    }
    // 路由
    if !keys.is_empty() {
        let local = state.router.local_id().to_string();
        let owners: Vec<String> = keys.iter().map(|k| state.router.owner(k)).collect();
        let distinct: BTreeSet<&String> = owners.iter().collect();
        if distinct.len() > 1 {
            return Some(Reply::Error(
                "CROSSSLOT Keys in request don't hash to the same slot".into(),
            ));
        }
        let owner = owners[0].clone();
        if owner != local {
            if ctx.hop >= 1 {
                return Some(Reply::Error(format!(
                    "TRYAGAIN internal forward hop={} cannot route key owned by {}",
                    ctx.hop, owner
                )));
            }
            // 内部转发 hop=1，保留已验证的 caller
            let reply = state.router.forward(&owner, ctx.caller.clone(), args).await;
            return Some(reply);
        }
    }
    // 阻塞命令信号量上限
    if kind == CommandKind::Blocking {
        match state.blocking.clone().try_acquire_owned() {
            Ok(_permit) => {
                let r = state.engine.execute(&args).await;
                return Some(r);
            }
            Err(_) => {
                return Some(Reply::Error(
                    "ERR max number of blocking clients reached".into(),
                ))
            }
        }
    }
    Some(state.engine.execute(&args).await)
}

/// 在给定流上服务一个 RESP 连接。
pub async fn serve_connection<S>(
    io: S,
    state: Arc<ServerState>,
    mut ctx: ConnContext,
) -> Result<(), ProtocolError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let limits = state.limits;
    let mut framed = Framed::new(io, Codec::new(ctx.proto, limits));
    loop {
        let next = match framed.next().await {
            None => break,
            Some(Ok(v)) => v,
            Some(Err(e)) => return Err(e),
        };
        if next.is_empty() {
            continue;
        }
        let reply = handle_command(&state, &mut ctx, next)
            .await
            .unwrap_or_else(|| Reply::Error("ERR empty command".into()));
        // 先用当前协议版本编码发出，再应用 HELLO 的协议切换
        framed.send(reply).await?;
        if let Some(p) = ctx.pending_proto.take() {
            ctx.proto = p;
            framed.codec_mut().set_proto(p);
        }
        if ctx.close {
            break;
        }
    }
    Ok(())
}

/// 单连接一次性处理（测试/内部转发简化入口）：读一条命令并返回编码后的回复字节。
pub async fn roundtrip_once(
    proto: Proto,
    state: &Arc<ServerState>,
    ctx: &mut ConnContext,
    request: &[u8],
) -> Result<Bytes, ProtocolError> {
    let mut buf = bytes::BytesMut::from(request);
    let args = match crate::protocol::decode_command(&mut buf, &state.limits)? {
        Some(a) => a,
        None => return Err(ProtocolError::InvalidFrame("incomplete request".into())),
    };
    let reply = handle_command(state, ctx, args)
        .await
        .unwrap_or_else(|| Reply::ok());
    let old_proto = ctx.proto;
    let out = encode_reply(&reply, old_proto);
    if let Some(p) = ctx.pending_proto.take() {
        ctx.proto = p;
    }
    let _ = proto;
    Ok(out.into())
}
