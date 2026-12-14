//! 守护进程：监听、拨号、维护邻居、探测路径。
//!
//! 一条连接一个任务。任务之间只通过 Shared 这把锁共享状态，
//! 出站消息走每条连接自己的 mpsc 通道。

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::net::TcpListener;
use tokio::sync::mpsc;

use crate::carrier::{tcp, Stream};
use crate::config::{Config, Paths};
use crate::identity::{Membership, NodeKeys, PublicId, Trust};
use crate::invite::Issuer;
use crate::mesh::PeerTable;
use crate::route::PathTable;
use crate::session::Session;
use crate::wire::{GrantBundle, Message};

/// 当前 unix 秒。
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|delta| delta.as_secs())
        .unwrap_or(0)
}

/// 进程内共享状态。
pub struct Shared {
    pub trust: Trust,
    pub peers: PeerTable,
    pub paths: PathTable,
    pub issuer: Issuer,
    pub links: HashMap<PublicId, mpsc::Sender<Message>>,
    pub pending: HashMap<u64, (PublicId, Instant)>,
}

/// 共享状态句柄。
pub type Handle = Arc<Mutex<Shared>>;

/// 跑起来。一直跑到所有任务结束。
pub async fn run(paths: Paths, config: Config) -> Result<(), Box<dyn std::error::Error>> {
    let keys = crate::config::load_keys(&paths)?;
    let me: Membership = crate::config::read_bin(&paths.membership())?;
    let trust: Trust = crate::config::read_bin(&paths.trust())?;
    me.verify(&trust, now_secs())?;

    let shared: Handle = Arc::new(Mutex::new(Shared {
        trust: trust.clone(),
        peers: PeerTable::default(),
        paths: PathTable::default(),
        issuer: Issuer::new(keys.clone(), trust.clone()),
        links: HashMap::new(),
        pending: HashMap::new(),
    }));

    tracing::info!(node = %keys.id(), network = %config.network, name = %config.name, "启动");

    let mut tasks = Vec::new();
    for addr in &config.listen {
        let listener = tcp::bind(*addr).await?;
        tracing::info!(%addr, "监听");
        tasks.push(tokio::spawn(listen_task(
            listener,
            keys.clone(),
            me.clone(),
            trust.clone(),
            shared.clone(),
        )));
    }
    if config.listen.is_empty() {
        tracing::warn!("没有监听地址，只能出站");
    }
    for addr in &config.seed {
        tasks.push(tokio::spawn(dial_task(
            *addr,
            keys.clone(),
            me.clone(),
            trust.clone(),
            shared.clone(),
        )));
    }
    tasks.push(tokio::spawn(probe_task(
        shared.clone(),
        config.probe_interval_secs,
    )));

    for task in tasks {
        let _ = task.await;
    }
    Ok(())
}

async fn listen_task(
    listener: TcpListener,
    keys: NodeKeys,
    me: Membership,
    trust: Trust,
    shared: Handle,
) {
    loop {
        match tcp::accept(&listener).await {
            Ok((remote, stream)) => {
                let keys = keys.clone();
                let me = me.clone();
                let trust = trust.clone();
                let shared = shared.clone();
                tokio::spawn(async move {
                    match Session::accept(stream, remote, &keys, Some(&me), Some(&trust), now_secs())
                        .await
                    {
                        Ok(session) => serve(session, shared).await,
                        Err(err) => tracing::warn!(%remote, "入站握手失败: {err}"),
                    }
                });
            }
            Err(err) => {
                tracing::warn!("接受连接失败: {err}");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

async fn dial_task(
    addr: std::net::SocketAddr,
    keys: NodeKeys,
    me: Membership,
    trust: Trust,
    shared: Handle,
) {
    let mut backoff = 1u64;
    loop {
        match tcp::dial(addr).await {
            Ok(stream) => {
                match Session::dial(stream, addr, &keys, Some(&me), Some(&trust), now_secs()).await {
                    Ok(session) => {
                        backoff = 1;
                        serve(session, shared.clone()).await;
                    }
                    Err(err) => tracing::warn!(%addr, "出站握手失败: {err}"),
                }
            }
            Err(err) => tracing::debug!(%addr, "连接失败: {err}"),
        }
        tokio::time::sleep(Duration::from_secs(backoff)).await;
        backoff = (backoff * 2).min(60);
    }
}

async fn serve(mut session: Session<Stream>, shared: Handle) {
    let remote = session.remote();
    let Some(identity) = session.peer().cloned() else {
        serve_join(session, shared).await;
        return;
    };

    let (sender, mut outgoing) = mpsc::channel::<Message>(32);
    {
        let mut state = shared.lock().expect("锁未中毒");
        state
            .peers
            .upsert(identity.membership.clone(), vec![remote], now_secs());
        state.links.insert(identity.node, sender);
    }
    tracing::info!(node = %identity.node, name = %identity.name, %remote, "链路建立");

    let advert = {
        let state = shared.lock().expect("锁未中毒");
        Message::Advert(state.peers.advert(32))
    };
    if session.send(&advert).await.is_err() {
        drop_link(&shared, &identity.node);
        return;
    }

    loop {
        tokio::select! {
            incoming = session.recv() => match incoming {
                Ok(message) => {
                    if !handle_incoming(&mut session, message, &shared).await {
                        break;
                    }
                }
                Err(err) => {
                    tracing::debug!(%remote, "链路断开: {err}");
                    break;
                }
            },
            outgoing_message = outgoing.recv() => match outgoing_message {
                Some(message) => {
                    if session.send(&message).await.is_err() {
                        break;
                    }
                }
                None => break,
            },
        }
    }

    drop_link(&shared, &identity.node);
    tracing::info!(node = %identity.node, "链路关闭");
}

async fn serve_join(mut session: Session<Stream>, shared: Handle) {
    loop {
        match session.recv().await {
            Ok(message) => {
                if !handle_incoming(&mut session, message, &shared).await {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

fn drop_link(shared: &Handle, node: &PublicId) {
    shared.lock().expect("锁未中毒").links.remove(node);
}

async fn handle_incoming(session: &mut Session<Stream>, message: Message, shared: &Handle) -> bool {
    match message {
        Message::Ping { nonce } => session.send(&Message::Pong { nonce }).await.is_ok(),
        Message::Pong { nonce } => {
            let entry = {
                let mut state = shared.lock().expect("锁未中毒");
                state.pending.remove(&nonce)
            };
            if let Some((node, sent)) = entry {
                let rtt_ms = sent.elapsed().as_secs_f64() * 1000.0;
                let addr = session.remote();
                shared
                    .lock()
                    .expect("锁未中毒")
                    .paths
                    .observe_ok(node, addr, rtt_ms, now_secs());
                tracing::debug!(%node, rtt_ms, "探测回应");
            }
            true
        }
        Message::Advert(list) => {
            let added = {
                let mut state = shared.lock().expect("锁未中毒");
                let trust = state.trust.clone();
                state.peers.merge(&list, &trust, now_secs())
            };
            if added > 0 {
                tracing::debug!(added, "邻居更新");
            }
            true
        }
        Message::Claim(claim) => {
            let peer_key = *session.peer_dh();
            if claim.dh != peer_key || session.peer().is_some() {
                let _ = session
                    .send(&Message::Deny("入网请求与本条链路不符".to_string()))
                    .await;
                return false;
            }
            let outcome = {
                let mut state = shared.lock().expect("锁未中毒");
                state.issuer.redeem(&claim, now_secs())
            };
            match outcome {
                Ok(membership) => {
                    tracing::info!(node = %membership.body.node, name = %membership.body.name, "签发入网凭证");
                    let trust = shared.lock().expect("锁未中毒").trust.clone();
                    let bundle = GrantBundle { membership, trust };
                    session.send(&Message::Grant(Box::new(bundle))).await.is_ok()
                }
                Err(err) => {
                    tracing::warn!("入网码无效: {err}");
                    session.send(&Message::Deny(err.to_string())).await.is_ok()
                }
            }
        }
        Message::Grant(_) => true,
        Message::Deny(reason) => {
            tracing::warn!("被拒: {reason}");
            true
        }
        Message::Bye => false,
    }
}

async fn probe_task(shared: Handle, interval_secs: u64) {
    let interval = Duration::from_secs(interval_secs.max(1));
    let mut nonce = 0u64;
    loop {
        tokio::time::sleep(interval).await;
        let targets: Vec<(PublicId, mpsc::Sender<Message>)> = {
            let state = shared.lock().expect("锁未中毒");
            state
                .links
                .iter()
                .map(|(node, sender)| (*node, sender.clone()))
                .collect()
        };
        for (node, sender) in targets {
            nonce = nonce.wrapping_add(1);
            shared
                .lock()
                .expect("锁未中毒")
                .pending
                .insert(nonce, (node, Instant::now()));
            if sender.send(Message::Ping { nonce }).await.is_err() {
                shared.lock().expect("锁未中毒").pending.remove(&nonce);
            }
        }
    }
}
