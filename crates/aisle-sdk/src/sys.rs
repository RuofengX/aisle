//! sys 模块：基础节点能力（`SysService`）。
//!
//! 所有方法都是受限能力：需要相应 Biscuit 权限与目标本机策略批准，SDK 侧先做参数
//! 合法性与白名单校验，最终判定由服务端拦截器完成。

use std::path::PathBuf;
use std::time::Duration;

use tonic::transport::Channel;

use crate::app::AppContext;
use crate::error::{Result, SdkError};
use crate::proto::aisle::sys::v1::sys_service_client::SysServiceClient;
use crate::proto::aisle::sys::v1::{
    ExecRequest, Label, ListDirRequest, PeerInfoRequest, ReadFileRequest,
};
use crate::svc::{AuthInterceptor, AuthedService};

/// 节点能力客户端。
#[derive(Clone)]
pub struct SysClient {
    inner: SysServiceClient<AuthedService>,
    default_timeout: Duration,
}

impl std::fmt::Debug for SysClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SysClient")
            .field("default_timeout", &self.default_timeout)
            .finish_non_exhaustive()
    }
}

/// 节点在线状态、架构与标签。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerInfo {
    pub node: String,
    pub online: bool,
    pub arch: String,
    pub labels: Vec<(String, String)>,
    pub rtt: Duration,
}

/// 目录项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
}

/// 受控命令执行结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
}

/// 受控命令白名单：只允许明确列出的只读/运维程序，裸 shell 默认拒绝（`authz.md` §6）。
pub const ALLOWED_PROGRAMS: &[&str] = &[
    "uname",
    "hostname",
    "uptime",
    "df",
    "ls",
    "stat",
    "cat",
    "sha256sum",
    "b3sum",
    "cargo",
    "just",
    "git",
];

/// 检查程序名是否在受控白名单内（只接受不带路径分隔符的 basename）。
pub fn is_program_allowed(program: &str) -> bool {
    if program.is_empty()
        || program.contains('/')
        || program.contains('\\')
        || program.contains("..")
    {
        return false;
    }
    ALLOWED_PROGRAMS.contains(&program)
}

/// 检查路径是否在给定授权前缀内（规范化并阻止 `..` 穿越）。
pub fn path_within_prefix(path: &str, prefix: &str) -> bool {
    let candidate = normalize(path);
    let base = normalize(prefix);
    candidate.starts_with(&base)
}

fn normalize(path: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for component in PathBuf::from(path).components() {
        match component {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

impl SysClient {
    /// 通过 `AppContext` 建立节点能力客户端。
    pub async fn connect(ctx: &AppContext) -> Result<Self> {
        let channel = ctx.single_endpoint_channel(ctx.service_address());
        Ok(Self::from_channel(
            channel,
            AuthInterceptor::for_context(ctx),
        ))
    }

    /// 用显式通道 + 拦截器构造（测试或 `aisled` 直连）。
    pub fn from_channel(channel: Channel, interceptor: AuthInterceptor) -> Self {
        Self {
            inner: SysServiceClient::with_interceptor(channel, interceptor),
            default_timeout: Duration::from_secs(10),
        }
    }

    /// 查询目标节点（`node` 留空查本机）在线状态、架构与标签。
    pub async fn peer_info(&mut self, node: &str) -> Result<PeerInfo> {
        let resp = self
            .inner
            .peer_info(PeerInfoRequest {
                node: node.to_string(),
            })
            .await
            .map_err(map_sys_status)?
            .into_inner();
        let labels = resp
            .labels
            .into_iter()
            .map(|Label { key, value }| (key, value))
            .collect();
        Ok(PeerInfo {
            node: resp.node,
            online: resp.online,
            arch: resp.arch,
            labels,
            rtt: Duration::from_micros(resp.rtt_micros),
        })
    }

    /// 受控文件读取；`allowed_prefix` 为调用方从能力令牌解析出的授权目录前缀。
    pub async fn read_file(
        &mut self,
        path: &str,
        allowed_prefix: &str,
        max_bytes: Option<u64>,
    ) -> Result<(Vec<u8>, bool)> {
        if !path_within_prefix(path, allowed_prefix) {
            return Err(SdkError::PermissionDenied(format!(
                "path {path} is outside authorized prefix {allowed_prefix}"
            )));
        }
        let resp = self
            .inner
            .read_file(ReadFileRequest {
                path: path.to_string(),
                max_bytes: max_bytes.unwrap_or(4 * 1024 * 1024),
            })
            .await
            .map_err(map_sys_status)?
            .into_inner();
        Ok((resp.content, resp.truncated))
    }

    /// 受控目录列表。
    pub async fn list_dir(&mut self, path: &str, allowed_prefix: &str) -> Result<Vec<DirEntry>> {
        if !path_within_prefix(path, allowed_prefix) {
            return Err(SdkError::PermissionDenied(format!(
                "path {path} is outside authorized prefix {allowed_prefix}"
            )));
        }
        let resp = self
            .inner
            .list_dir(ListDirRequest {
                path: path.to_string(),
            })
            .await
            .map_err(map_sys_status)?
            .into_inner();
        Ok(resp
            .entries
            .into_iter()
            .map(|e| DirEntry {
                name: e.name,
                is_dir: e.is_dir,
                size: e.size,
            })
            .collect())
    }

    /// 受控白名单命令执行；不在白名单中的程序在本地即被拒绝，不发往服务端。
    pub async fn exec(
        &mut self,
        program: &str,
        args: Vec<String>,
        timeout: Option<Duration>,
    ) -> Result<ExecOutput> {
        if !is_program_allowed(program) {
            return Err(SdkError::PermissionDenied(format!(
                "program {program} is not in the controlled whitelist"
            )));
        }
        let timeout_ms = timeout
            .unwrap_or(self.default_timeout)
            .as_millis()
            .min(u64::MAX as u128) as u64;
        let resp = self
            .inner
            .exec(ExecRequest {
                program: program.to_string(),
                args,
                timeout_ms,
            })
            .await
            .map_err(map_sys_status)?
            .into_inner();
        Ok(ExecOutput {
            exit_code: resp.exit_code,
            stdout: resp.stdout,
            stderr: resp.stderr,
            timed_out: resp.timed_out,
        })
    }
}

fn map_sys_status(status: tonic::Status) -> SdkError {
    match status.code() {
        tonic::Code::PermissionDenied => SdkError::PermissionDenied(status.message().to_string()),
        tonic::Code::Unauthenticated => SdkError::Unauthenticated(status.message().to_string()),
        _ => SdkError::Sys(status.to_string()),
    }
}
