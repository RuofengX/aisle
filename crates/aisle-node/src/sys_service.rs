//! 实例数据面 `SysService`（`aisle.sys.v1`）：离线 Biscuit 验签 + 受限文件与命令能力。
//!
//! 安全约束：
//! - 每个 RPC 都从 `authorization: Bearer <token>` 提取能力令牌，调用
//!   `aisle_authz::verify_capability_token` 做真实离线验签、TTL、官方吊销标识、
//!   `node` 绑定与 `right` 前缀 Datalog 检查；
//! - `ReadFile`/`ListDir` 只能访问该实例私有目录内（canonicalize 后仍在根目录下）的路径；
//! - `Exec` 仅允许 SDK 同款白名单程序，从 `/usr/bin`/`/bin` 绝对路径启动，不经 shell。

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use aisle_authz::{CapabilityRequest, verify_capability_token};
use aisle_proto::sys::v1 as pb;
use pb::sys_service_server::SysService;
use tokio::io::AsyncReadExt;
use tonic::{Request, Response, Status};

use crate::state::{SharedState, now_unix};

/// 文件读取与命令输出的服务端硬上限（1 MiB）。
pub const MAX_OUTPUT_BYTES: u64 = 1024 * 1024;

/// 与 SDK `sys::ALLOWED_PROGRAMS` 保持一致的白名单。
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

pub fn is_program_allowed(program: &str) -> bool {
    !program.is_empty()
        && !program.contains('/')
        && !program.contains('\\')
        && !program.contains("..")
        && ALLOWED_PROGRAMS.contains(&program)
}

fn cap_request(resource: impl Into<String>, operation: &str) -> CapabilityRequest {
    CapabilityRequest { resource: resource.into(), operation: operation.to_string() }
}

#[derive(Clone)]
pub struct SysServiceImpl {
    pub state: Arc<SharedState>,
    pub bound_instance_id: String,
    pub instance_dir: PathBuf,
}

impl SysServiceImpl {
    pub fn new(state: Arc<SharedState>, bound_instance_id: impl Into<String>) -> Self {
        let bound_instance_id = bound_instance_id.into();
        // 与 `daemon.rs`/`data_plane.rs`/`publish_launcher.rs` 使用同一个目录命名 helper，
        // 确保 SysService 看到的实例私有根目录与实例实际数据目录完全一致。
        let instance_dir = crate::ipc::instance_dir(&state.state_dir, &bound_instance_id);
        Self { state, bound_instance_id, instance_dir }
    }

    /// 离线验签并确认令牌 `right` 覆盖任一候选 `(resource, operation)`。
    fn authorize_candidates<T>(
        &self,
        req: &Request<T>,
        candidates: &[CapabilityRequest],
    ) -> Result<(), Status> {
        let token_bytes = aisle_authz::extract_bearer_from_metadata(req.metadata())
            .map_err(|e| Status::unauthenticated(format!("missing or invalid Bearer token: {e}")))?;
        let revoked = self.state.revoked.read().unwrap_or_else(|e| e.into_inner());
        let now = now_unix();
        for cand in candidates {
            if verify_capability_token(
                &token_bytes,
                &self.state.root_public,
                &self.state.endpoint_id,
                &revoked,
                now,
                cand,
            )
            .is_ok()
            {
                return Ok(());
            }
        }
        Err(Status::permission_denied(
            "capability token does not grant the required sys right",
        ))
    }

    /// 把请求路径解析到实例私有根目录内（canonicalize 防 `..` 与符号链接逃逸）。
    fn resolve_inside_root(&self, raw_path: &str) -> Result<PathBuf, Status> {
        if raw_path.trim().is_empty() {
            return Err(Status::invalid_argument("path must not be empty"));
        }
        let root = self
            .instance_dir
            .canonicalize()
            .map_err(|e| Status::internal(format!("instance root canonicalize failed: {e}")))?;
        let candidate = if Path::new(raw_path).is_absolute() {
            PathBuf::from(raw_path)
        } else {
            root.join(raw_path)
        };
        let canonical = candidate.canonicalize().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                Status::not_found(format!("path not found: {raw_path}"))
            } else {
                Status::permission_denied(format!("path cannot be resolved safely: {raw_path}"))
            }
        })?;
        if !canonical.starts_with(&root) {
            return Err(Status::permission_denied(format!(
                "path {raw_path} escapes instance authorized directory"
            )));
        }
        Ok(canonical)
    }

    async fn file_auth<T>(&self, req: &Request<T>, canonical: &Path) -> Result<(), Status> {
        let path_str = canonical.to_string_lossy().to_string();
        let dir_str = canonical.parent().map(|p| p.to_string_lossy().to_string()).unwrap_or_default();
        let candidates = [
            cap_request("sys:read", "read"),
            cap_request("file:read", "read"),
            cap_request("sys:file:read", "read"),
            cap_request(&path_str, "read"),
            cap_request(&dir_str, "read"),
        ];
        self.authorize_candidates(req, &candidates)
    }
}

#[tonic::async_trait]
impl SysService for SysServiceImpl {
    async fn peer_info(
        &self,
        request: Request<pb::PeerInfoRequest>,
    ) -> Result<Response<pb::PeerInfoResponse>, Status> {
        self.authorize_candidates(
            &request,
            &[
                cap_request("sys:read", "read"),
                cap_request("sys:peer", "read"),
                cap_request("sys:info", "read"),
            ],
        )?;
        let labels = self
            .state
            .labels
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(k, v)| pb::Label { key: k.clone(), value: v.clone() })
            .collect();
        Ok(Response::new(pb::PeerInfoResponse {
            node: self.state.endpoint_id_hex.clone(),
            online: true,
            arch: std::env::consts::ARCH.to_string(),
            labels,
            rtt_micros: 0,
        }))
    }

    async fn read_file(
        &self,
        request: Request<pb::ReadFileRequest>,
    ) -> Result<Response<pb::ReadFileResponse>, Status> {
        let body = request.get_ref();
        let max_requested = body.max_bytes;
        let canonical = self.resolve_inside_root(&body.path)?;
        self.file_auth(&request, &canonical).await?;

        let meta = tokio::fs::metadata(&canonical)
            .await
            .map_err(|e| Status::not_found(format!("cannot stat file: {e}")))?;
        if !meta.is_file() {
            return Err(Status::invalid_argument("path is not a regular file"));
        }
        let limit = if max_requested == 0 {
            MAX_OUTPUT_BYTES
        } else {
            max_requested.min(MAX_OUTPUT_BYTES)
        };
        let file = tokio::fs::File::open(&canonical)
            .await
            .map_err(|e| Status::permission_denied(format!("cannot open file: {e}")))?;
        let mut content = Vec::new();
        file.take(limit.saturating_add(1))
            .read_to_end(&mut content)
            .await
            .map_err(|e| Status::internal(format!("read file failed: {e}")))?;
        let truncated = content.len() as u64 > limit || meta.len() > limit;
        if content.len() as u64 > limit {
            content.truncate(limit as usize);
        }
        Ok(Response::new(pb::ReadFileResponse { content, truncated }))
    }

    async fn list_dir(
        &self,
        request: Request<pb::ListDirRequest>,
    ) -> Result<Response<pb::ListDirResponse>, Status> {
        let canonical = self.resolve_inside_root(&request.get_ref().path)?;
        self.file_auth(&request, &canonical).await?;

        let mut rd = tokio::fs::read_dir(&canonical)
            .await
            .map_err(|e| Status::permission_denied(format!("cannot list directory: {e}")))?;
        let mut entries = Vec::new();
        while let Some(entry) = rd
            .next_entry()
            .await
            .map_err(|e| Status::internal(format!("readdir failed: {e}")))?
        {
            let md = entry
                .metadata()
                .await
                .map_err(|e| Status::internal(format!("entry metadata failed: {e}")))?;
            entries.push(pb::DirEntry {
                name: entry.file_name().to_string_lossy().to_string(),
                is_dir: md.is_dir(),
                size: if md.is_file() { md.len() } else { 0 },
            });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(Response::new(pb::ListDirResponse { entries }))
    }

    async fn exec(
        &self,
        request: Request<pb::ExecRequest>,
    ) -> Result<Response<pb::ExecResponse>, Status> {
        let program = request.get_ref().program.trim().to_string();
        if !is_program_allowed(&program) {
            return Err(Status::permission_denied(format!(
                "program '{program}' is not in the controlled whitelist"
            )));
        }
        let exec_candidates = [
            cap_request(format!("sys:exec:{program}"), "exec"),
            cap_request(format!("sys:exec:{program}"), "write"),
            cap_request("sys:exec", "exec"),
            cap_request("sys:exec", "write"),
        ];
        self.authorize_candidates(&request, &exec_candidates)?;

        let abs_program = ["/usr/bin", "/bin"]
            .iter()
            .map(|dir| Path::new(dir).join(&program))
            .find(|p| p.is_file())
            .ok_or_else(|| Status::failed_precondition(format!("program '{program}' not found in /usr/bin or /bin")))?;

        let args = request.get_ref().args.clone();
        let raw_timeout = request.get_ref().timeout_ms;
        let timeout_ms = if raw_timeout == 0 { 10_000 } else { raw_timeout.clamp(1, 30_000) };

        let mut cmd = tokio::process::Command::new(&abs_program);
        cmd.args(&args)
            .current_dir(&self.instance_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd
            .spawn()
            .map_err(|e| Status::internal(format!("spawn {program} failed: {e}")))?;
        let stdout_pipe = child.stdout.take().ok_or_else(|| Status::internal("missing child stdout pipe"))?;
        let stderr_pipe = child.stderr.take().ok_or_else(|| Status::internal("missing child stderr pipe"))?;
        let out_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut limited = stdout_pipe.take(MAX_OUTPUT_BYTES + 1);
            let _ = limited.read_to_end(&mut buf).await;
            buf.truncate(MAX_OUTPUT_BYTES as usize);
            buf
        });
        let err_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut limited = stderr_pipe.take(MAX_OUTPUT_BYTES + 1);
            let _ = limited.read_to_end(&mut buf).await;
            buf.truncate(MAX_OUTPUT_BYTES as usize);
            buf
        });

        match tokio::time::timeout(Duration::from_millis(timeout_ms), child.wait()).await {
            Ok(Ok(status)) => {
                let stdout = out_task.await.unwrap_or_default();
                let stderr = err_task.await.unwrap_or_default();
                Ok(Response::new(pb::ExecResponse {
                    exit_code: status.code().unwrap_or(-1),
                    stdout,
                    stderr,
                    timed_out: false,
                }))
            }
            Ok(Err(e)) => {
                let _ = child.kill().await;
                Err(Status::internal(format!("wait {program} failed: {e}")))
            }
            Err(_) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                let _ = out_task.await;
                let mut stderr = err_task.await.unwrap_or_default();
                if stderr.is_empty() {
                    stderr = b"command timed out and was killed".to_vec();
                }
                Ok(Response::new(pb::ExecResponse {
                    exit_code: -1,
                    stdout: Vec::new(),
                    stderr,
                    timed_out: true,
                }))
            }
        }
    }
}
