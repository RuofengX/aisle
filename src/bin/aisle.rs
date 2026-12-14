//! 命令行。

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Instant;

use clap::{Parser, Subcommand};

use aisle::carrier::tcp;
use aisle::config::{self, Config, Paths};
use aisle::daemon::now_secs;
use aisle::identity::{Membership, MembershipBody, NodeKeys, Trust};
use aisle::invite::{AuthKey, Claim, Issuer};
use aisle::session::Session;
use aisle::wire::Message;

#[derive(Parser)]
#[command(name = "aisle", version, about = "去中心化组网代理")]
struct Cli {
    /// 状态目录。缺省为 ~/.local/share/aisle。
    #[arg(long, global = true)]
    dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// 建网：生成本机身份、信任集与配置。
    Init {
        /// 网络名。
        #[arg(long)]
        network: String,
        /// 本机名。
        #[arg(long)]
        name: String,
        /// 监听地址，可给多个。
        #[arg(long)]
        listen: Vec<SocketAddr>,
        /// 引导对端地址，可给多个。
        #[arg(long)]
        seed: Vec<SocketAddr>,
    },
    /// 生成一条入网码。
    Invite {
        /// 备注，写进码里，便于分辨给谁。
        #[arg(long, default_value = "guest")]
        label: String,
        /// 有效期，秒。
        #[arg(long, default_value_t = 3600)]
        ttl: u64,
    },
    /// 用入网码加入他人的网络。
    Join {
        /// 入网码。
        code: String,
        /// 网络里某个节点的地址。
        #[arg(long)]
        addr: SocketAddr,
        /// 本机名。
        #[arg(long)]
        name: String,
    },
    /// 打印本机身份与配置。
    Status,
    /// 前台运行守护进程。
    Up,
    /// 握手一次并测往返时延。
    Ping {
        #[arg(long)]
        addr: SocketAddr,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let cli = Cli::parse();
    let paths = Paths::resolve(cli.dir);

    match cli.command {
        Command::Init {
            network,
            name,
            listen,
            seed,
        } => init(&paths, network, name, listen, seed),
        Command::Invite { label, ttl } => invite(&paths, &label, ttl),
        Command::Join { code, addr, name } => join(&paths, &code, addr, &name).await,
        Command::Status => status(&paths),
        Command::Up => {
            let config = Config::load(&paths)?;
            aisle::daemon::run(paths, config).await
        }
        Command::Ping { addr } => ping(&paths, addr).await,
    }
}

fn init(
    paths: &Paths,
    network: String,
    name: String,
    listen: Vec<SocketAddr>,
    seed: Vec<SocketAddr>,
) -> Result<(), Box<dyn std::error::Error>> {
    paths.ensure()?;
    if paths.node_key().exists() {
        return Err("状态目录里已经有身份，拒绝覆盖".into());
    }
    let keys = NodeKeys::generate();
    config::write_secret(&paths.node_key(), &*keys.to_bytes())?;

    let trust = Trust::new(&network, keys.id());
    config::write_bin(&paths.trust(), &trust)?;

    let membership = Membership::issue(
        MembershipBody {
            network: network.clone(),
            node: keys.id(),
            dh: keys.dh_public(),
            name: name.clone(),
            not_after: 0,
        },
        &keys,
    );
    config::write_bin(&paths.membership(), &membership)?;

    let mut config = Config {
        network: network.clone(),
        name: name.clone(),
        seed,
        ..Default::default()
    };
    if !listen.is_empty() {
        config.listen = listen;
    }
    config.store(paths)?;

    println!("网络: {network}");
    println!("节点: {name}");
    println!("公钥: {}", keys.id());
    println!("状态目录: {}", paths.dir.display());
    println!();
    println!("[警告] 当前是软件根档：建网密钥就在本机文件里，文件被复制即失去网络。");
    println!("[待办] 硬件根档（passkey 封根）在 M3 落地，届时 init 会要求按键确认。");
    Ok(())
}

fn invite(paths: &Paths, label: &str, ttl: u64) -> Result<(), Box<dyn std::error::Error>> {
    let keys = config::load_keys(paths)?;
    let trust: Trust = config::read_bin(&paths.trust())?;
    let issuer = Issuer::new(keys, trust);
    let code = issuer.auth_key(label, ttl, now_secs());
    println!("{}", code.encode());
    println!();
    println!("有效期 {ttl} 秒，单次使用，备注 {label}。");
    Ok(())
}

async fn join(
    paths: &Paths,
    code: &str,
    addr: SocketAddr,
    name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    paths.ensure()?;
    let auth = AuthKey::decode(code)?;
    let network = auth.body.network.clone();
    let keys = NodeKeys::generate();
    let claim = Claim::new(auth, &keys, name);

    let stream = tcp::dial(addr).await?;
    let mut session = Session::dial(stream, addr, &keys, None, None, now_secs()).await?;
    session.send(&Message::Claim(claim)).await?;

    match session.recv().await? {
        Message::Grant(bundle) => {
            if bundle.trust.network != network {
                return Err("网络名与入网码不符".into());
            }
            bundle.membership.verify(&bundle.trust, now_secs())?;
            if bundle.membership.body.node != keys.id() {
                return Err("凭证不是签给本机的".into());
            }
            if !bundle.membership.binds(&keys.dh_public()) {
                return Err("凭证绑定的密钥不是本机的".into());
            }
            config::write_secret(&paths.node_key(), &*keys.to_bytes())?;
            config::write_bin(&paths.membership(), &bundle.membership)?;
            config::write_bin(&paths.trust(), &bundle.trust)?;
            let config = Config {
                network: network.clone(),
                name: name.to_string(),
                seed: vec![addr],
                ..Default::default()
            };
            config.store(paths)?;
            println!("已加入网络 {network}，节点 {name}，公钥 {}", keys.id());
            Ok(())
        }
        Message::Deny(reason) => Err(format!("入网被拒: {reason}").into()),
        other => Err(format!("意外的消息: {other:?}").into()),
    }
}

fn status(paths: &Paths) -> Result<(), Box<dyn std::error::Error>> {
    let keys = config::load_keys(paths)?;
    let membership: Membership = config::read_bin(&paths.membership())?;
    let trust: Trust = config::read_bin(&paths.trust())?;
    let config = Config::load(paths)?;

    println!("状态目录: {}", paths.dir.display());
    println!("网络: {}", trust.network);
    println!("节点: {} ({})", membership.body.name, keys.id());
    println!(
        "有效期: {}",
        if membership.body.not_after == 0 {
            "不过期".to_string()
        } else {
            membership.body.not_after.to_string()
        }
    );
    println!("签发者: {}", membership.issuer);
    println!("信任签发者: {} 个", trust.issuers.len());
    println!("监听: {:?}", config.listen);
    println!("引导: {:?}", config.seed);
    println!("根档位: 软件根档（硬件根档待 M3）");
    Ok(())
}

async fn ping(paths: &Paths, addr: SocketAddr) -> Result<(), Box<dyn std::error::Error>> {
    let keys = config::load_keys(paths)?;
    let membership: Membership = config::read_bin(&paths.membership())?;
    let trust: Trust = config::read_bin(&paths.trust())?;

    let stream = tcp::dial(addr).await?;
    let mut session = Session::dial(
        stream,
        addr,
        &keys,
        Some(&membership),
        Some(&trust),
        now_secs(),
    )
    .await?;

    let peer = session
        .peer()
        .ok_or("对端没有给出可验证的身份")?
        .clone();
    println!("对端: {} ({})", peer.name, peer.node);

    let started = Instant::now();
    session.send(&Message::Ping { nonce: 1 }).await?;
    match session.recv().await? {
        Message::Pong { nonce } => {
            println!("pong {nonce}，往返 {} ms", started.elapsed().as_millis());
            Ok(())
        }
        other => Err(format!("意外的消息: {other:?}").into()),
    }
}
