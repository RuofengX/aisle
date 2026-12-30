//! `aisle dev up`：单机三节点隔离开发环境。
//!
//! 每个节点一个独立目录（`node-0` …）、独立 Ed25519 节点密钥、独立控制 socket
//! 与数据目录，以及用测试根钥真实签出的 Biscuit 成员令牌（authority 含
//! `node("<EndpointId 小写 hex>")`、`group("dev")` 与 TTL），满足 `voters >= 3`。
//!
//! ## aisled 启动参数约定（供 `aisled` 接入）
//!
//! ```text
//! aisled --config <node_dir>/config.json --state-dir <node_dir> --data-dir <node_dir>/data
//! ```
//!
//! `config.json` 中 `listen_addr` 为本节点回环预留端口，`admin_socket` 为本节点
//! 管理 Unix socket，`members_dir` 指向共享的成员材料目录（各节点从那里导入成员令牌）。
//! 健康探测以能否连接到 `admin_socket` 为准，不使用固定 sleep。

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use biscuit_auth::builder::{fact, string};
use biscuit_auth::builder_ext::BuilderExt;
use biscuit_auth::{Biscuit, PrivateKey};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use tokio::process::{Child, Command};

use crate::error::{CliError, CliResult};

/// 默认健康等待超时：PRD 要求 10 秒内拉起 3 个互通节点。
pub const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
/// Raft 强一致组 voter 下限。
pub const MIN_VOTERS: u32 = 3;
/// 成员令牌默认有效期。
pub const DEFAULT_TOKEN_TTL: Duration = Duration::from_secs(24 * 3600);
/// 开发集群固定网络名（用于派生三节点共用的 `virtual_prefix`）。
pub const DEV_NETWORK_NAME: &str = "aisle-dev";

/// 单机开发集群配置。
#[derive(Debug, Clone)]
pub struct DevClusterConfig {
    /// 根状态目录；每个节点建在其下的 `node-<i>`
    pub state_dir: PathBuf,
    /// 节点数，必须 >= 3
    pub nodes: u32,
    /// aisled 二进制路径（测试可注入 helper）
    pub aisled_bin: PathBuf,
    /// 健康等待总超时
    pub startup_timeout: Duration,
    /// 额外传给 aisled 的参数（测试或调试用）
    pub extra_args: Vec<String>,
}

impl DevClusterConfig {
    pub fn new(state_dir: impl Into<PathBuf>, aisled_bin: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            nodes: MIN_VOTERS,
            aisled_bin: aisled_bin.into(),
            startup_timeout: DEFAULT_STARTUP_TIMEOUT,
            extra_args: Vec::new(),
        }
    }

    pub fn nodes(mut self, nodes: u32) -> Self {
        self.nodes = nodes;
        self
    }

    pub fn startup_timeout(mut self, timeout: Duration) -> Self {
        self.startup_timeout = timeout;
        self
    }

    pub fn validate(&self) -> CliResult<()> {
        if self.nodes < MIN_VOTERS {
            return Err(CliError::usage(format!(
                "dev 节点数必须 >= {MIN_VOTERS}（Raft voter 下限），当前为 {}",
                self.nodes
            )));
        }
        if self.aisled_bin.as_os_str().is_empty() {
            return Err(CliError::usage("`--aisled-bin` 不能为空"));
        }
        if self.state_dir.as_os_str().is_empty() {
            return Err(CliError::usage("状态目录不能为空"));
        }
        if self.startup_timeout.is_zero() {
            return Err(CliError::usage("启动超时必须大于 0"));
        }
        Ok(())
    }
}

/// `node.json`：公开节点描述，**只含**公开 Key 与地址，不含种子或令牌正文。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PublicNode {
    pub index: u32,
    pub node_id: String,
    pub endpoint_id: String,
    pub listen_addr: String,
    pub admin_socket: String,
    pub state_dir: String,
    pub member_token_file: String,
    pub member_table_file: String,
}

/// 写入节点 `config.json` 的内容（aisled 接入约定）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeConfigFile {
    pub node_index: u32,
    pub node_id: String,
    pub endpoint_id: String,
    pub listen_addr: String,
    pub admin_socket: String,
    pub data_dir: String,
    pub node_key_file: String,
    pub member_token_file: String,
    pub member_table_file: String,
    pub members_dir: String,
    /// 虚拟 IPv6 网络前缀（高 64 位）；三节点写入同一值，同集群一致。
    /// 由根公钥 + 网络名确定性派生（见 `aisle_crypto::virtual_prefix_from_network`）。
    pub virtual_prefix: u64,
}

/// 单个已配置节点。
#[derive(Debug, Clone)]
pub struct PreparedNode {
    pub index: u32,
    pub dir: PathBuf,
    /// 节点 EndpointId（Ed25519 公钥小写 hex）。
    pub endpoint_id: String,
    pub listen_addr: String,
    pub admin_socket: PathBuf,
    pub config_file: PathBuf,
    pub member_token_file: PathBuf,
    pub member_table_file: PathBuf,
    /// 成员令牌是否通过库验签（不保留令牌正文）。
    pub member_table: Vec<PublicNode>,
}

/// 准备好的集群（尚未拉起进程）。
#[derive(Debug, Clone)]
pub struct PreparedCluster {
    pub root_dir: PathBuf,
    pub members_dir: PathBuf,
    pub nodes: Vec<PreparedNode>,
    /// 测试根钥公钥（完整 hex，供验签用，不是秘密）。
    pub root_public_key_hex: String,
    /// 三节点共用的虚拟 IPv6 网络前缀（由根公钥 + 网络名派生）。
    pub virtual_prefix: u64,
}

impl PreparedCluster {
    pub fn node(&self, index: usize) -> Option<&PreparedNode> {
        self.nodes.get(index)
    }
}

/// 生成隔离的节点目录、密钥、成员令牌与配置，不启动进程。
pub fn prepare_cluster(config: &DevClusterConfig) -> CliResult<PreparedCluster> {
    config.validate()?;

    let root_dir = &config.state_dir;
    fs::create_dir_all(root_dir).map_err(|e| {
        CliError::config(format!("无法创建开发环境状态目录 {}：{e}", root_dir.display()))
    })?;
    set_dir_0700(root_dir)?;

    let members_dir = root_dir.join("members");
    fs::create_dir_all(&members_dir)
        .map_err(|e| CliError::config(format!("无法创建成员材料目录 {}：{e}", members_dir.display())))?;
    set_dir_0700(&members_dir)?;

    // 测试根钥：只用于本机开发环境签发成员令牌，私钥不落盘。
    let root_key = PrivateKey::new();
    let root_public_key_hex = hex::encode(root_key.public().to_bytes());

    // 三节点共用的虚拟 IPv6 网络前缀：由根公钥 + 固定网络名确定性派生。
    let virtual_prefix = aisle_crypto::virtual_prefix_from_network(
        DEV_NETWORK_NAME,
        &root_key.public().to_bytes(),
    );

    let mut nodes = Vec::with_capacity(config.nodes as usize);
    for index in 0..config.nodes {
        let dir = root_dir.join(format!("node-{index}"));
        fs::create_dir_all(&dir)
            .map_err(|e| CliError::config(format!("无法创建节点目录 {}：{e}", dir.display())))?;
        set_dir_0700(&dir)?;
        let data_dir = dir.join("data");
        fs::create_dir_all(&data_dir)
            .map_err(|e| CliError::config(format!("无法创建节点数据目录 {}：{e}", data_dir.display())))?;
        set_dir_0700(&data_dir)?;

        // 独立节点密钥：32 字节种子 -> Ed25519 公钥（即 iroh EndpointId）。
        let seed = random_seed()?;
        let signing_key = SigningKey::from_bytes(&seed);
        let endpoint_id = hex::encode(signing_key.verifying_key().to_bytes());
        let node_id = format!("dev-node-{index}");

        let node_key_file = dir.join("node.key");
        write_private(&node_key_file, &hex::encode(seed))?;

        // 本节点管理 socket；成员令牌用根钥真实签发并落盘 0600。
        let admin_socket = dir.join("aisled.sock");
        let member_token_file = dir.join("member.biscuit");
        let token = issue_member_token(
            &root_key,
            &endpoint_id,
            &node_id,
            "dev",
            SystemTime::now() + DEFAULT_TOKEN_TTL,
        )?;
        // 自检：令牌能用根公钥验签且 node fact 绑定本节点公钥。
        verify_member_token(&token, &root_key.public(), &endpoint_id)?;
        write_private(&member_token_file, &token)?;
        // 同样落一份到共享成员材料目录，供其他节点导入。
        write_private(&members_dir.join(format!("node-{index}.biscuit")), &token)?;

        let listen_addr = reserve_loopback_addr()?;
        nodes.push(PreparedNode {
            index,
            dir: dir.clone(),
            endpoint_id,
            listen_addr,
            admin_socket,
            config_file: dir.join("config.json"),
            member_token_file,
            member_table_file: dir.join("members.json"),
            member_table: Vec::new(),
        });
    }

    // 写公开 node.json 与成员表（不含种子与令牌正文）。
    let public_nodes: Vec<PublicNode> = nodes
        .iter()
        .map(|node| PublicNode {
            index: node.index,
            node_id: format!("dev-node-{}", node.index),
            endpoint_id: node.endpoint_id.clone(),
            listen_addr: node.listen_addr.clone(),
            admin_socket: node.admin_socket.display().to_string(),
            state_dir: node.dir.display().to_string(),
            member_token_file: node.member_token_file.display().to_string(),
            member_table_file: node.member_table_file.display().to_string(),
        })
        .collect();

    for node in &mut nodes {
        node.member_table = public_nodes.clone();
        write_public_json(&node.dir.join("node.json"), &public_nodes[node.index as usize])?;
        write_public_json(&node.member_table_file, &public_nodes)?;
        let config_file = NodeConfigFile {
            node_index: node.index,
            node_id: format!("dev-node-{}", node.index),
            endpoint_id: node.endpoint_id.clone(),
            listen_addr: node.listen_addr.clone(),
            admin_socket: node.admin_socket.display().to_string(),
            data_dir: node.dir.join("data").display().to_string(),
            node_key_file: node.dir.join("node.key").display().to_string(),
            member_token_file: node.member_token_file.display().to_string(),
            member_table_file: node.member_table_file.display().to_string(),
            members_dir: members_dir.display().to_string(),
            virtual_prefix,
        };
        write_public_json(&node.config_file, &config_file)?;
    }

    write_public_json(
        &root_dir.join("cluster.json"),
        &serde_json::json!({
            "root_public_key_hex": root_public_key_hex,
            "members_dir": members_dir.display().to_string(),
            "virtual_prefix": virtual_prefix,
            "nodes": public_nodes,
        }),
    )?;

    Ok(PreparedCluster {
        virtual_prefix,
        root_dir: root_dir.clone(),
        members_dir,
        nodes,
        root_public_key_hex,
    })
}

/// 签发一张标准 Biscuit 成员令牌。
pub fn issue_member_token(
    root: &PrivateKey,
    endpoint_id_hex: &str,
    name: &str,
    group: &str,
    expires: SystemTime,
) -> CliResult<String> {
    let node_hex = endpoint_id_hex.to_ascii_lowercase();
    let token = Biscuit::builder()
        .fact(fact("node", &[string(&node_hex)]))
        .map_err(|e| CliError::config(format!("构造成员令牌 node fact 失败：{e}")))?
        .fact(fact("name", &[string(name)]))
        .map_err(|e| CliError::config(format!("构造成员令牌 name fact 失败：{e}")))?
        .fact(fact("group", &[string(group)]))
        .map_err(|e| CliError::config(format!("构造成员令牌 group fact 失败：{e}")))?
        .check_expiration_date(expires)
        .build(root)
        .map_err(|e| CliError::config(format!("根钥签发成员令牌失败：{e}")))?;
    token
        .to_base64()
        .map_err(|e| CliError::config(format!("序列化成员令牌失败：{e}")))
}

/// 用根公钥验签成员令牌，并校验 `node` fact 与给定 EndpointId 一致。
pub fn verify_member_token(token_b64: &str, root_public: &biscuit_auth::PublicKey, endpoint_id_hex: &str) -> CliResult<Vec<String>> {
    let token = Biscuit::from_base64(token_b64, root_public)
        .map_err(|e| CliError::config(format!("成员令牌验签失败：{e}")))?;
    let mut authorizer = token
        .authorizer()
        .map_err(|e| CliError::config(format!("无法为成员令牌构造验证器：{e}")))?;
    let (node,): (String,) = authorizer
        .query_exactly_one("node($n) <- node($n)")
        .map_err(|e| CliError::config(format!("成员令牌缺少可验证的 node fact：{e}")))?;
    if node != endpoint_id_hex.to_ascii_lowercase() {
        return Err(CliError::config(format!(
            "成员令牌 node 绑定 {} 与本节点公钥 {endpoint_id_hex} 不符",
            node
        )));
    }
    let groups: Vec<(String,)> = authorizer
        .query("group($g) <- group($g)")
        .map_err(|e| CliError::config(format!("查询成员令牌 group 失败：{e}")))?;
    Ok(groups.into_iter().map(|(g,)| g).collect())
}

/// 运行中的开发集群。
#[derive(Debug)]
pub struct DevCluster {
    pub prepared: PreparedCluster,
    processes: Vec<RunningNode>,
}

#[derive(Debug)]
struct RunningNode {
    pid: Option<u32>,
    child: Child,
    log_file: PathBuf,
}

impl DevCluster {
    /// 准备配置并拉起全部真实 `aisled` 子进程，等待管理 socket 全部健康。
    ///
    /// 任一节点提前退出或超时都会杀死已拉起的全部子进程并返回带日志尾部的错误。
    pub async fn up(config: &DevClusterConfig) -> CliResult<Self> {
        let prepared = {
            let owned = config.clone();
            tokio::task::spawn_blocking(move || prepare_cluster(&owned))
                .await
                .map_err(|e| CliError::config(format!("准备开发环境任务失败：{e}")))??
        };
        let startup_timeout = config.startup_timeout;
        let mut cluster = DevCluster {
            prepared,
            processes: Vec::new(),
        };
        let result = cluster.spawn_all(config, startup_timeout).await;
        match result {
            Ok(()) => Ok(cluster),
            Err(err) => {
                cluster.kill_all().await;
                Err(err)
            }
        }
    }

    async fn spawn_all(&mut self, config: &DevClusterConfig, timeout: Duration) -> CliResult<()> {
        for node in &self.prepared.nodes {
            let log_file = node.dir.join("aisled.log");
            let log = fs::File::create(&log_file)
                .map_err(|e| CliError::config(format!("无法创建日志 {}：{e}", log_file.display())))?;
            let log_err = log
                .try_clone()
                .map_err(|e| CliError::config(format!("无法复制日志句柄：{e}")))?;
            let mut cmd = Command::new(&config.aisled_bin);
            cmd.arg("--config")
                .arg(&node.config_file)
                .arg("--state-dir")
                .arg(&node.dir)
                .arg("--data-dir")
                .arg(node.dir.join("data"));
            for extra in &config.extra_args {
                cmd.arg(extra);
            }
            cmd.stdin(Stdio::null())
                .stdout(Stdio::from(log))
                .stderr(Stdio::from(log_err))
                .kill_on_drop(false);
            let child = cmd.spawn().map_err(|e| {
                CliError::config(format!(
                    "无法拉起 aisled（{}）节点 {}：{e}。请确认 aisled 已安装，或用 `--aisled-bin` 指定路径",
                    config.aisled_bin.display(),
                    node.index
                ))
            })?;
            let pid = child.id();
            if let Some(pid) = pid {
                let _ = fs::write(node.dir.join("aisled.pid"), format!("{pid}\n"));
            }
            self.processes.push(RunningNode {
                pid,
                child,
                log_file,
            });
        }

        // 健康探测：轮询两个条件——子进程仍存活 + 管理 socket 可连接。
        let deadline = tokio::time::Instant::now() + timeout;
        let mut healthy = vec![false; self.prepared.nodes.len()];
        loop {
            let mut pending = false;
            for (idx, node) in self.prepared.nodes.iter().enumerate() {
                if healthy[idx] {
                    continue;
                }
                // 先检查进程是否已提前退出。
                let proc = &mut self.processes[idx];
                if let Ok(Some(status)) = proc.child.try_wait() {
                    let tail = read_log_tail(&proc.log_file, 12);
                    return Err(CliError::config(format!(
                        "node-{} 的 aisled 提前退出（状态 {status}）。日志尾部：\n{tail}",
                        node.index
                    )));
                }
                if probe_admin_socket(&node.admin_socket).await {
                    healthy[idx] = true;
                } else {
                    pending = true;
                }
            }
            if !pending {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                let mut detail = String::new();
                for node in &self.prepared.nodes {
                    let tail = read_log_tail(&node.dir.join("aisled.log"), 6);
                    detail.push_str(&format!(
                        "\n[node-{}] 管理 socket {} 在 {} 秒内未就绪。日志尾部：\n{}",
                        node.index,
                        node.admin_socket.display(),
                        timeout.as_secs_f64(),
                        tail
                    ));
                }
                return Err(CliError::config(format!(
                    "开发集群健康等待超时（{} 秒）：{detail}",
                    timeout.as_secs()
                )));
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// 每个节点的公开信息（EndpointId 公钥、pid、state_dir、管理 socket）。
    pub fn endpoints(&self) -> Vec<NodeEndpoint> {
        self.prepared
            .nodes
            .iter()
            .enumerate()
            .map(|(idx, node)| NodeEndpoint {
                index: node.index,
                endpoint_id: node.endpoint_id.clone(),
                node_id: format!("dev-node-{}", node.index),
                pid: self.processes.get(idx).and_then(|p| p.pid),
                state_dir: node.dir.clone(),
                admin_socket: node.admin_socket.clone(),
                listen_addr: node.listen_addr.clone(),
            })
            .collect()
    }

    /// 分离子进程句柄让集群继续后台运行（不让 `Drop` 杀死已就绪节点）。
    pub fn detach(mut self) -> Vec<NodeEndpoint> {
        let endpoints = self.endpoints();
        self.processes.clear();
        endpoints
    }

    /// 停止全部节点：先 SIGTERM 优雅等待，超时再 SIGKILL，并 wait 回收避免僵尸。
    pub async fn down(mut self) -> CliResult<()> {
        self.stop_all().await;
        Ok(())
    }

    async fn stop_all(&mut self) {
        for proc in &mut self.processes {
            if let Some(pid) = proc.pid {
                // SAFETY: kill(2) 仅向自己拉起的子进程发信号。
                unsafe {
                    libc::kill(pid as libc::pid_t, libc::SIGTERM);
                }
            }
        }
        let grace = Duration::from_secs(5);
        let deadline = tokio::time::Instant::now() + grace;
        for proc in &mut self.processes {
            loop {
                match proc.child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) if tokio::time::Instant::now() < deadline => {
                        tokio::time::sleep(Duration::from_millis(15)).await;
                    }
                    _ => {
                        let _ = proc.child.start_kill();
                        let _ = proc.child.wait().await;
                        break;
                    }
                }
            }
        }
    }

    async fn kill_all(&mut self) {
        for proc in &mut self.processes {
            let _ = proc.child.start_kill();
        }
        for proc in &mut self.processes {
            let _ = proc.child.wait().await;
        }
    }
}

/// 输出给读者的一行节点摘要（不含任何秘密）。
#[derive(Debug, Clone)]
pub struct NodeEndpoint {
    pub index: u32,
    pub node_id: String,
    pub endpoint_id: String,
    pub pid: Option<u32>,
    pub state_dir: PathBuf,
    pub admin_socket: PathBuf,
    pub listen_addr: String,
}

impl NodeEndpoint {
    pub fn render(&self) -> String {
        format!(
            "node-{}  endpoint_id={}  pid={}  state_dir={}  admin_socket={}  listen={}",
            self.index,
            self.endpoint_id,
            self.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
            self.state_dir.display(),
            self.admin_socket.display(),
            self.listen_addr
        )
    }
}

impl Drop for DevCluster {
    fn drop(&mut self) {
        // 尽力兵底：同步发 SIGKILL，不让测试残留孤儿进程。
        for proc in &mut self.processes {
            if let Some(pid) = proc.pid {
                // SAFETY: 向自己拉起的子进程发信号。
                unsafe {
                    libc::kill(pid as libc::pid_t, libc::SIGKILL);
                }
            }
            let _ = proc.child.start_kill();
        }
    }
}

/// 探管理 socket：真实 `aisled` 必须完成 gRPC `GetStatus`（这发生在 Raft 就绪、服务面挂好之后），
/// 避免只凭 bind 后的 backlog connect 提前宣布成功；测试 fixture 的 `PONG` 行协议保留兼容。
async fn probe_admin_socket(path: &Path) -> bool {
    if !path.exists() {
        return false;
    }
    let p = path.to_path_buf();
    let grpc_ok = tokio::time::timeout(Duration::from_millis(800), async move {
        let channel = tonic::transport::Endpoint::from_static("http://aisle.local")
            .connect_with_connector(tower::service_fn(move |_| {
                let p = p.clone();
                async move {
                    tokio::net::UnixStream::connect(p)
                        .await
                        .map(hyper_util::rt::TokioIo::new)
                }
            }))
            .await
            .ok()?;
        let mut client = aisle_proto::admin::v1::admin_service_client::AdminServiceClient::new(channel);
        client
            .get_status(aisle_proto::admin::v1::GetStatusRequest {})
            .await
            .ok()
            .map(|_| ())
    })
    .await
    .ok()
    .flatten();
    if grpc_ok.is_some() {
        return true;
    }

    // 兼容轻量测试 fixture（PONG 行协议），不依赖固定 sleep。
    if let Ok(stream) = tokio::time::timeout(
        Duration::from_millis(400),
        tokio::net::UnixStream::connect(path),
    ).await {
        if let Ok(mut stream) = stream {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if stream.write_all(b"HEALTH\n").await.is_ok() {
                let mut buf = [0u8; 16];
                if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(400), stream.read(&mut buf)).await {
                    return String::from_utf8_lossy(&buf[..n]).contains("PONG");
                }
            }
        }
    }
    false
}

fn read_log_tail(path: &Path, max_lines: usize) -> String {
    let Ok(text) = fs::read_to_string(path) else {
        return "（无日志）".into();
    };
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    let tail = lines[start..].join("\n");
    if tail.trim().is_empty() {
        "（日志为空）".into()
    } else {
        tail
    }
}

fn random_seed() -> CliResult<[u8; 32]> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)
        .map_err(|e| CliError::config(format!("无法从系统随机源生成节点密钥：{e}")))?;
    Ok(seed)
}

/// 预留一个本机回环端口（绑 0 取端口后释放，交给 aisled 启动时使用）。
fn reserve_loopback_addr() -> CliResult<String> {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| CliError::config(format!("无法预留本机回环端口：{e}")))?;
    let addr = listener
        .local_addr()
        .map_err(|e| CliError::config(format!("无法读取预留端口地址：{e}")))?;
    drop(listener);
    Ok(addr.to_string())
}

fn set_dir_0700(path: &Path) -> CliResult<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .map_err(|e| CliError::config(format!("无法设置目录权限 0700（{}）：{e}", path.display())))
}

fn write_private(path: &Path, content: &str) -> CliResult<()> {
    write_file_with_mode(path, content, 0o600)
}

fn write_public_json<T: Serialize>(path: &Path, value: &T) -> CliResult<()> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|e| CliError::config(format!("序列化 {} 失败：{e}", path.display())))?;
    write_file_with_mode(path, &(text + "\n"), 0o644)
}

fn write_file_with_mode(path: &Path, content: &str, mode: u32) -> CliResult<()> {
    let mut file = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .map_err(|e| CliError::config(format!("无法写入 {}：{e}", path.display())))?;
    file.write_all(content.as_bytes())
        .map_err(|e| CliError::config(format!("写入 {} 失败：{e}", path.display())))?;
    file.sync_all().ok();
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| CliError::config(format!("无法设置权限 {mode:o}（{}）：{e}", path.display())))?;
    Ok(())
}

/// 清理开发环境目录（`dev down --purge` 用；默认保留状态）。
pub fn purge_cluster_dir(state_dir: &Path) -> CliResult<()> {
    if state_dir.exists() {
        fs::remove_dir_all(state_dir)
            .map_err(|e| CliError::config(format!("无法删除 {}：{e}", state_dir.display())))?;
    }
    Ok(())
}

/// `dev down`：停止指定状态目录下的开发环境。
///
/// 每个节点目录记录了自己的 pid 文件；这里读 pid、先 SIGTERM 再 SIGKILL 并回收（不依赖已有进程句柄）。
pub fn down_cluster(state_dir: &Path, purge: bool) -> CliResult<usize> {
    let mut stopped = 0usize;
    let cluster_file = state_dir.join("cluster.json");
    let members: Vec<PublicNode> = if cluster_file.exists() {
        serde_json::from_str::<serde_json::Value>(&fs::read_to_string(&cluster_file).unwrap_or_default())
            .ok()
            .and_then(|v| v.get("nodes").cloned())
            .and_then(|nodes| serde_json::from_value(nodes).ok())
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    for node in &members {
        let pid_file = PathBuf::from(&node.state_dir).join("aisled.pid");
        if let Ok(text) = fs::read_to_string(&pid_file) {
            if let Ok(pid) = text.trim().parse::<i32>() {
                if pid > 1 {
                    // SAFETY: 只向本机开发环境记录的子进程发信号。
                    unsafe {
                        libc::kill(pid, libc::SIGTERM);
                    }
                    let deadline = std::time::Instant::now() + Duration::from_millis(800);
                    while std::time::Instant::now() < deadline {
                        // SAFETY: signal 0 只探测进程是否存在。
                        let alive = unsafe { libc::kill(pid, 0) == 0 };
                        if !alive {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    // SAFETY: 超时仍未退出则强制终止。
                    unsafe {
                        if libc::kill(pid, 0) == 0 {
                            libc::kill(pid, libc::SIGKILL);
                        }
                    }
                    stopped += 1;
                }
            }
            let _ = fs::remove_file(&pid_file);
        }
    }
    if purge {
        purge_cluster_dir(state_dir)?;
    }
    Ok(stopped)
}

#[allow(dead_code)]
fn _unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
