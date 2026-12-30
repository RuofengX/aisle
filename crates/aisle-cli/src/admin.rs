//! 本机管理面抽象与标准 gRPC over Unix Domain Socket 实现。
//!
//! 所有实现只连接本机 Unix socket（生产绝不监听管理 TCP）。治理凭证通过
//! metadata `authorization: Bearer ...` 或 proto 的 `governance_proof_base64`
//! 字段传递，错误文本统一脱敏，绝不回显 token 正文。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::time::Duration;

use async_trait::async_trait;
use futures::Stream;
use zeroize::Zeroize;

use crate::error::AdminError;
use crate::proto::v1 as pb;

/// 管理面事件流（长连接，不设普通一元请求的超时）。
pub type AdminEventStream =
    Pin<Box<dyn Stream<Item = Result<AdminEvent, AdminError>> + Send>>;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NodeStatus {
    pub endpoint_id_hex: String,
    pub network_name: String,
    pub member_count: u32,
    pub running_instances: u32,
    pub node_version: String,
    pub relay_urls: Vec<String>,
    pub node_labels: Vec<String>,
    /// 本节点虚拟 IPv6（旧 daemon 为空字符串）。
    pub virtual_ipv6: String,
    /// 网络前缀（高 64 位）的 16 字符小写 hex（旧 daemon 为空字符串）。
    pub virtual_prefix_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Member {
    pub endpoint_id_hex: String,
    pub display_name: String,
    pub groups: Vec<String>,
    pub expires_at_unix: i64,
    pub revoked: bool,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct PingOutcome {
    pub endpoint_id: String,
    pub rtt_ms: Vec<f64>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RevokeMemberInput {
    pub node: String,
    pub reason: Option<String>,
    /// 直接指定吊销标识字节；优先于从 `node` 推断。
    pub revocation_identifier: Option<Vec<u8>>,
    pub governance_proof_base64: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GrantCapabilityInput {
    pub instance_id: String,
    pub rights: Vec<String>,
    pub ttl_seconds: u64,
    pub governance_proof_base64: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GrantedCapability {
    pub expires_at_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CapabilitySummary {
    pub revocation_id_hex: String,
    pub instance_id: String,
    pub rights: Vec<String>,
    pub expires_at_unix_ms: i64,
    pub revoked: bool,
    pub sealed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PublishAppInput {
    pub compose_path: PathBuf,
    pub app_filter: Option<String>,
    pub no_wait: bool,
    pub expected_descriptor: Vec<u8>,
    pub minisig_signature: String,
    pub compose_json: Vec<u8>,
    pub source_bundle_path: Option<PathBuf>,
    pub bundle_ticket: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PublishReceipt {
    pub app_id: String,
    pub version: String,
    pub commit_oid: String,
    pub revision_names: Vec<String>,
    pub wait_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AppRevision {
    pub revision_name: String,
    pub service: String,
    pub node_endpoint_id: String,
    pub status: String,
    pub source_blob_hash: String,
    pub build_progress_percent: u32,
    pub replicas_assigned: u32,
    pub health: String,
    pub restarts: u32,
    pub failure_reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AppStatus {
    pub app_id: String,
    pub version: String,
    pub revisions: Vec<AppRevision>,
    pub traffic_percent: BTreeMap<String, u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RollbackOutcome {
    pub app: String,
    pub active_revision: String,
    pub traffic_percent: BTreeMap<String, u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DownOutcome {
    pub stopped_apps: Vec<String>,
    pub stopped_instances: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WatchFilter {
    pub app_id: String,
    pub include_logs: bool,
    pub include_build_logs: bool,
    pub include_capability_requests: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevisionEvent {
    pub app_id: String,
    pub service: String,
    pub revision_name: String,
    pub endpoint_id_hex: String,
    pub phase: pb::RevisionPhase,
    pub progress_percent: u32,
    pub desired_replicas: u32,
    pub ready_replicas: u32,
    pub healthy: bool,
    pub restart_count: u32,
    pub failure_reason: String,
}

impl Default for RevisionEvent {
    fn default() -> Self {
        Self {
            app_id: String::new(),
            service: String::new(),
            revision_name: String::new(),
            endpoint_id_hex: String::new(),
            phase: pb::RevisionPhase::Unspecified,
            progress_percent: 0,
            desired_replicas: 0,
            ready_replicas: 0,
            healthy: false,
            restart_count: 0,
            failure_reason: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LogEvent {
    pub app_id: String,
    pub service: String,
    pub revision_name: String,
    pub endpoint_id_hex: String,
    pub build_log: bool,
    pub line: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CapabilityApprovalEvent {
    pub app_id: String,
    pub instance_id: String,
    pub developer_key_hex: String,
    pub rights: Vec<String>,
    pub resources: Vec<String>,
    pub operations: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrafficEvent {
    pub app_id: String,
    pub splits: Vec<(String, u32)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminEvent {
    Revision(RevisionEvent),
    Log(LogEvent),
    CapabilityApproval(CapabilityApprovalEvent),
    Traffic(TrafficEvent),
}

impl AdminEvent {
    pub fn from_proto(event: pb::WatchEvent) -> Option<Self> {
        use pb::watch_event::Event as Oneof;
        match event.event? {
            Oneof::RevisionStatus(r) => Some(Self::Revision(RevisionEvent {
                app_id: r.app_id,
                service: r.service,
                revision_name: r.revision_name,
                endpoint_id_hex: r.endpoint_id_hex,
                phase: pb::RevisionPhase::try_from(r.phase)
                    .unwrap_or(pb::RevisionPhase::Unspecified),
                progress_percent: r.progress_percent,
                desired_replicas: r.desired_replicas,
                ready_replicas: r.ready_replicas,
                healthy: r.healthy,
                restart_count: r.restart_count,
                failure_reason: r.failure_reason,
            })),
            Oneof::Log(l) => Some(Self::Log(LogEvent {
                app_id: l.app_id,
                service: l.service,
                revision_name: l.revision_name,
                endpoint_id_hex: l.endpoint_id_hex,
                build_log: l.build_log,
                line: l.line,
            })),
            Oneof::CapabilityApproval(c) => {
                let mut resources = Vec::new();
                let mut operations = Vec::new();
                let mut rights = Vec::new();
                for item in &c.requested {
                    resources.push(item.resource.clone());
                    let ops = item.operations.join(",");
                    operations.push(ops.clone());
                    rights.push(format!("{}:{ops}", item.kind));
                }
                // proto 的 CapabilityApproval 携带 app_id；实例维度面板以 app_id 标识申请项。
                Some(Self::CapabilityApproval(CapabilityApprovalEvent {
                    instance_id: if c.instance_id.is_empty() { c.app_id.clone() } else { c.instance_id },
                    app_id: c.app_id,
                    developer_key_hex: c.developer_key_hex,
                    rights,
                    resources,
                    operations,
                    reason: c.reason,
                }))
            }
            Oneof::Traffic(t) => Some(Self::Traffic(TrafficEvent {
                app_id: t.app_id,
                splits: t
                    .splits
                    .into_iter()
                    .map(|s| (s.revision_name, s.percent))
                    .collect(),
            })),
        }
    }
}

fn unsupported(name: &str) -> AdminError {
    AdminError::Unsupported {
        detail: format!("{name} 未在当前 AdminClient 实现中提供"),
    }
}

/// 对象安全的本机管理客户端接口，便于 CLI、TUI 与测试注入共享。
#[async_trait]
pub trait AdminClient: Send + Sync {
    async fn ping(
        &self,
        target: &str,
        count: u32,
        timeout: Duration,
    ) -> Result<PingOutcome, AdminError> {
        let _ = (target, count, timeout);
        Err(unsupported("ping"))
    }

    async fn status(&self) -> Result<NodeStatus, AdminError> {
        Err(unsupported("status"))
    }

    async fn list_members(&self) -> Result<Vec<Member>, AdminError> {
        Err(unsupported("list_members"))
    }

    async fn revoke_member(&self, input: RevokeMemberInput) -> Result<(), AdminError> {
        let _ = input;
        Err(unsupported("revoke_member"))
    }

    async fn register_member(
        &self,
        member_token_base64: &str,
        governance_proof_base64: Option<&str>,
    ) -> Result<String, AdminError> {
        let _ = (member_token_base64, governance_proof_base64);
        Err(unsupported("register_member"))
    }

    async fn grant_capability(
        &self,
        input: GrantCapabilityInput,
    ) -> Result<GrantedCapability, AdminError> {
        let _ = input;
        Err(unsupported("grant_capability"))
    }

    async fn list_capabilities(
        &self,
        instance_id: Option<&str>,
    ) -> Result<Vec<CapabilitySummary>, AdminError> {
        let _ = instance_id;
        Err(unsupported("list_capabilities"))
    }

    async fn revoke_capability(
        &self,
        revocation_identifier: &[u8],
        broadcast: bool,
        governance_proof_base64: Option<&str>,
    ) -> Result<(), AdminError> {
        let _ = (revocation_identifier, broadcast, governance_proof_base64);
        Err(unsupported("revoke_capability"))
    }

    async fn publish_app(&self, input: PublishAppInput) -> Result<PublishReceipt, AdminError> {
        let _ = input;
        Err(unsupported("publish_app"))
    }

    async fn get_apps_status(&self, app: Option<&str>) -> Result<Vec<AppStatus>, AdminError> {
        let _ = app;
        Err(unsupported("get_apps_status"))
    }

    async fn rollback_app(&self, app: &str, revision: &str) -> Result<RollbackOutcome, AdminError> {
        let _ = (app, revision);
        Err(unsupported("rollback_app"))
    }

    async fn down_app(
        &self,
        compose_path: Option<&Path>,
        app: Option<&str>,
        purge_data: bool,
    ) -> Result<DownOutcome, AdminError> {
        let _ = (compose_path, app, purge_data);
        Err(unsupported("down_app"))
    }

    async fn node_label_get(
        &self,
        key: Option<&str>,
    ) -> Result<BTreeMap<String, String>, AdminError> {
        let _ = key;
        Err(unsupported("node_label_get"))
    }

    async fn node_label_set(
        &self,
        labels: BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, String>, AdminError> {
        let _ = labels;
        Err(unsupported("node_label_set"))
    }

    async fn decide_capability(
        &self,
        app_id: &str,
        approve: bool,
        ttl_seconds: u64,
    ) -> Result<(), AdminError> {
        let _ = (app_id, approve, ttl_seconds);
        Err(unsupported("decide_capability"))
    }

    /// 按实例精确审批（默认回退到按 app 审批，兼容只实现旧接口的测试替身）。
    async fn decide_capability_item(
        &self,
        app_id: &str,
        instance_id: &str,
        approve: bool,
        ttl_seconds: u64,
    ) -> Result<(), AdminError> {
        let _ = instance_id;
        self.decide_capability(app_id, approve, ttl_seconds).await
    }

    async fn watch(&self, filter: WatchFilter) -> Result<AdminEventStream, AdminError> {
        let _ = filter;
        Err(unsupported("watch"))
    }
}

/// 把 token 与 `Bearer ...` 片段从文本中清除，防止错误消息泄露凭证。
pub fn redact_secrets(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for secret in secrets {
        if !secret.is_empty() {
            out = out.replace(secret.as_str(), "<已隐藏>");
        }
    }
    if let Some(idx) = out.find("Bearer ") {
        let after = &out[idx + 7..];
        let end = after.find(char::is_whitespace).unwrap_or(after.len());
        let replacement = "Bearer <已隐藏>";
        out.replace_range(idx..idx + 7 + end, replacement);
    }
    out
}

pub mod tonic {
    use std::str::FromStr;

    use ::tonic as tonic_lib;
    use tonic_lib::codegen::http::Uri;
    use tonic_lib::metadata::{Ascii, MetadataValue};
    use tonic_lib::transport::{Channel, Endpoint};
    use tonic_lib::{Request, Status};
    use tower::service_fn;

    use super::*;

    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

    /// 标准 gRPC over 本机 Unix Domain Socket 的 `AdminClient` 实现。
    pub struct TonicAdminClient {
        socket_path: PathBuf,
        timeout: Duration,
        bearer_token: Option<String>,
        governance_proof_base64: Option<String>,
    }

    impl std::fmt::Debug for TonicAdminClient {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("TonicAdminClient")
                .field("socket_path", &self.socket_path)
                .field("timeout", &self.timeout)
                .field("bearer_token", &self.bearer_token.as_ref().map(|_| "<已隐藏>"))
                .field(
                    "governance_proof_base64",
                    &self.governance_proof_base64.as_ref().map(|_| "<已隐藏>"),
                )
                .finish()
        }
    }

    impl TonicAdminClient {
        pub fn new(socket_path: impl Into<PathBuf>) -> Self {
            Self {
                socket_path: socket_path.into(),
                timeout: DEFAULT_TIMEOUT,
                bearer_token: None,
                governance_proof_base64: None,
            }
        }

        pub fn socket_path(&self) -> &Path {
            &self.socket_path
        }

        pub fn with_timeout(mut self, timeout: Duration) -> Self {
            self.timeout = timeout.max(Duration::from_millis(1));
            self
        }

        pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
            self.bearer_token = Some(token.into());
            self
        }

        pub fn with_token(self, token: impl Into<String>) -> Self {
            self.with_bearer_token(token)
        }

        pub fn with_governance_proof(mut self, proof: impl Into<String>) -> Self {
            self.governance_proof_base64 = Some(proof.into());
            self
        }

        pub fn set_bearer_token(&mut self, token: Option<String>) {
            self.bearer_token = token;
        }

        fn secrets(&self) -> Vec<String> {
            self.bearer_token
                .iter()
                .chain(self.governance_proof_base64.iter())
                .cloned()
                .collect()
        }

        pub fn map_status(&self, status: Status) -> AdminError {
            status_to_admin_error(&status, &self.secrets())
        }

        async fn channel(&self) -> Result<Channel, AdminError> {
            if self.socket_path.as_os_str().is_empty() {
                return Err(AdminError::Unavailable {
                    detail: "管理 socket 路径为空".into(),
                });
            }
            let path = self.socket_path.clone();
            let endpoint = Endpoint::from_static("http://aisle.local");
            let connect = endpoint.connect_with_connector(
                service_fn(move |_: Uri| {
                    let path = path.clone();
                    async move {
                        let stream = tokio::net::UnixStream::connect(path).await?;
                        Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
                    }
                }),
            );
            match tokio::time::timeout(self.timeout, connect).await {
                Ok(Ok(channel)) => Ok(channel),
                Ok(Err(err)) => Err(AdminError::Unavailable {
                    detail: format!(
                        "无法连接 Unix socket {}：{err}",
                        self.socket_path.display()
                    ),
                }),
                Err(_) => Err(AdminError::Unavailable {
                    detail: format!(
                        "连接管理 socket {} 超时（{} 秒）",
                        self.socket_path.display(),
                        self.timeout.as_secs_f64()
                    ),
                }),
            }
        }

        async fn client(
            &self,
        ) -> Result<pb::admin_service_client::AdminServiceClient<Channel>, AdminError> {
            Ok(pb::admin_service_client::AdminServiceClient::new(
                self.channel().await?,
            ))
        }

        fn request<T>(&self, inner: T) -> Result<Request<T>, AdminError> {
            self.request_with_proof(inner, None)
        }

        fn request_with_proof<T>(
            &self,
            inner: T,
            proof: Option<&str>,
        ) -> Result<Request<T>, AdminError> {
            let mut req = Request::new(inner);
            let token = proof
                .filter(|p| !p.is_empty())
                .map(str::to_string)
                .or_else(|| self.bearer_token.clone());
            if let Some(token) = token {
                let header = format!("Bearer {token}");
                let value = MetadataValue::<Ascii>::from_str(&header).map_err(|_| {
                    AdminError::Rejected {
                        code: "InvalidArgument".into(),
                        detail: "治理凭证含有不能写入 HTTP metadata 的字符".into(),
                    }
                })?;
                req.metadata_mut().insert("authorization", value);
            }
            Ok(req)
        }

        fn proof(&self, per_call: Option<&str>) -> String {
            per_call
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| self.governance_proof_base64.clone())
                .unwrap_or_default()
        }

        async fn unary<T>(
            &self,
            fut: impl std::future::Future<Output = Result<T, Status>>,
        ) -> Result<T, AdminError> {
            match tokio::time::timeout(self.timeout, fut).await {
                Ok(Ok(value)) => Ok(value),
                Ok(Err(status)) => Err(self.map_status(status)),
                Err(_) => Err(AdminError::Rejected {
                    code: "Timeout".into(),
                    detail: format!("管理请求超过 {:.1} 秒未响应", self.timeout.as_secs_f64()),
                }),
            }
        }
    }

    #[async_trait]
    impl AdminClient for TonicAdminClient {
        async fn ping(
            &self,
            target: &str,
            count: u32,
            timeout: Duration,
        ) -> Result<PingOutcome, AdminError> {
            let mut client = self.client().await?;
            let req = self.request(pb::PingRequest {
                target: target.to_string(),
                count,
                timeout_ms: timeout.as_millis().min(u32::MAX as u128) as u32,
            })?;
            let resp = self.unary(client.ping(req)).await?.into_inner();
            Ok(PingOutcome {
                endpoint_id: resp.endpoint_id,
                rtt_ms: resp.rtt_ms,
                errors: resp.errors,
            })
        }

        async fn status(&self) -> Result<NodeStatus, AdminError> {
            let mut client = self.client().await?;
            let req = self.request(pb::GetStatusRequest {})?;
            let r = self.unary(client.get_status(req)).await?.into_inner();
            Ok(NodeStatus {
                endpoint_id_hex: r.endpoint_id_hex,
                network_name: r.network_name,
                member_count: r.member_count,
                running_instances: r.running_instances,
                node_version: r.node_version,
                relay_urls: r.relay_urls,
                node_labels: r.node_labels,
                virtual_ipv6: r.virtual_ipv6,
                virtual_prefix_hex: r.virtual_prefix_hex,
            })
        }

        async fn list_members(&self) -> Result<Vec<Member>, AdminError> {
            let mut client = self.client().await?;
            let req = self.request(pb::ListMembersRequest {})?;
            let r = self.unary(client.list_members(req)).await?.into_inner();
            Ok(r.members
                .into_iter()
                .map(|m| Member {
                    endpoint_id_hex: m.endpoint_id_hex,
                    display_name: m.display_name,
                    groups: m.groups,
                    expires_at_unix: m.expires_at_unix,
                    revoked: m.revoked,
                })
                .collect())
        }

        async fn revoke_member(&self, input: RevokeMemberInput) -> Result<(), AdminError> {
            let node = input.node.trim();
            let (revocation_identifier, endpoint_id_hex) =
                if let Some(id) = input.revocation_identifier.filter(|v| !v.is_empty()) {
                    (id, String::new())
                } else if node.len() == 64 && node.bytes().all(|b| b.is_ascii_hexdigit()) {
                    (Vec::new(), node.to_ascii_lowercase())
                } else {
                    let normalized = if node.len() % 2 == 1 {
                        format!("0{node}")
                    } else {
                        node.to_string()
                    };
                    match hex::decode(&normalized) {
                        Ok(bytes) if !bytes.is_empty() => (bytes, String::new()),
                        _ => {
                            return Err(AdminError::Rejected {
                                code: "InvalidArgument".into(),
                                detail: format!(
                                    "节点 `{node}` 不是 64 位 EndpointId hex，也无法解析为十六进制吊销标识"
                                ),
                            })
                        }
                    }
                };
            let proof = self.proof(input.governance_proof_base64.as_deref());
            let mut client = self.client().await?;
            let req = self.request_with_proof(pb::RevokeRequest {
                revocation_identifier,
                endpoint_id_hex,
                governance_proof_base64: proof,
            }, input.governance_proof_base64.as_deref())?;
            self.unary(client.revoke(req)).await?;
            Ok(())
        }

        async fn register_member(
            &self,
            member_token_base64: &str,
            governance_proof_base64: Option<&str>,
        ) -> Result<String, AdminError> {
            let proof = self.proof(governance_proof_base64);
            let mut client = self.client().await?;
            let req = self.request_with_proof(pb::RegisterMemberRequest {
                member_token_base64: member_token_base64.trim().to_string(),
                governance_proof_base64: proof,
            }, governance_proof_base64)?;
            let r = self.unary(client.register_member(req)).await?.into_inner();
            Ok(r.endpoint_id_hex)
        }

        async fn grant_capability(
            &self,
            input: GrantCapabilityInput,
        ) -> Result<GrantedCapability, AdminError> {
            let mut requested = Vec::new();
            for right in &input.rights {
                let (ns, op) = right.split_once(':').ok_or_else(|| AdminError::Rejected {
                    code: "InvalidArgument".into(),
                    detail: format!("权限 `{right}` 必须写成 NS:OP"),
                })?;
                requested.push(pb::CapabilityRequested {
                    kind: ns.trim().to_string(),
                    resource: ns.trim().to_string(),
                    operations: vec![op.trim().to_string()],
                });
            }
            let proof = self.proof(input.governance_proof_base64.as_deref());
            let mut client = self.client().await?;
            let req = self.request_with_proof(pb::GrantCapabilityRequest {
                capability: Some(pb::CapabilityRequest {
                    app_id: String::new(),
                    instance_id: input.instance_id,
                    endpoint_id_hex: String::new(),
                    requested,
                    ttl_seconds: input.ttl_seconds,
                }),
                governance_proof_base64: proof,
            }, input.governance_proof_base64.as_deref())?;
            let mut r = self.unary(client.grant_capability(req)).await?.into_inner();
            // 能力令牌正文不在 CLI 输出中展示，尽快清零。
            r.capability_token_base64.zeroize();
            Ok(GrantedCapability {
                expires_at_unix: r.expires_at_unix,
            })
        }

        async fn list_capabilities(
            &self,
            instance_id: Option<&str>,
        ) -> Result<Vec<CapabilitySummary>, AdminError> {
            let mut client = self.client().await?;
            let req = self.request(pb::ListCapabilitiesRequest {
                instance_id: instance_id.unwrap_or_default().to_string(),
            })?;
            let r = self.unary(client.list_capabilities(req)).await?.into_inner();
            Ok(r.tokens
                .into_iter()
                .map(|t| CapabilitySummary {
                    revocation_id_hex: t.revocation_id_hex,
                    instance_id: t.instance_id,
                    rights: t.rights,
                    expires_at_unix_ms: t.expires_at_unix_ms,
                    revoked: t.revoked,
                    sealed: t.sealed,
                })
                .collect())
        }

        async fn revoke_capability(
            &self,
            revocation_identifier: &[u8],
            broadcast: bool,
            governance_proof_base64: Option<&str>,
        ) -> Result<(), AdminError> {
            // 根 proto RevokeCapabilityRequest 暂无 broadcast 字段，由服务端默认策略决定广播。
            let _ = broadcast;
            if revocation_identifier.is_empty() {
                return Err(AdminError::Rejected {
                    code: "InvalidArgument".into(),
                    detail: "吊销标识不能为空".into(),
                });
            }
            let proof = self.proof(governance_proof_base64);
            let mut client = self.client().await?;
            let req = self.request_with_proof(pb::RevokeCapabilityRequest {
                revocation_identifier: revocation_identifier.to_vec(),
                governance_proof_base64: proof,
            }, governance_proof_base64)?;
            self.unary(client.revoke_capability(req)).await?;
            Ok(())
        }

        async fn publish_app(&self, input: PublishAppInput) -> Result<PublishReceipt, AdminError> {
            let mut client = self.client().await?;
            let req = self.request(pb::AppPublishRequest {
                compose_path: input.compose_path.to_string_lossy().into_owned(),
                app_filter: input.app_filter.unwrap_or_default(),
                no_wait: input.no_wait,
                expected_descriptor: input.expected_descriptor,
                minisig_signature: input.minisig_signature,
                compose_json: input.compose_json,
                source_bundle_path: input.source_bundle_path.map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
                bundle_ticket: input.bundle_ticket.unwrap_or_default(),
            })?;
            let r = self.unary(client.publish_app(req)).await?.into_inner();
            Ok(PublishReceipt {
                app_id: r.app_id,
                version: r.version,
                commit_oid: r.commit_oid,
                revision_names: r.revision_names,
                wait_required: r.wait_required,
            })
        }

        async fn get_apps_status(&self, app: Option<&str>) -> Result<Vec<AppStatus>, AdminError> {
            let mut client = self.client().await?;
            let req = self.request(pb::AppsStatusRequest {
                app: app.unwrap_or_default().to_string(),
            })?;
            let r = self.unary(client.get_apps_status(req)).await?.into_inner();
            Ok(r.apps
                .into_iter()
                .map(|a| AppStatus {
                    app_id: a.app_id,
                    version: a.version,
                    revisions: a
                        .revisions
                        .into_iter()
                        .map(|rev| AppRevision {
                            revision_name: rev.revision_name,
                            service: rev.service,
                            node_endpoint_id: rev.node_endpoint_id,
                            status: rev.status,
                            source_blob_hash: rev.source_blob_hash,
                            build_progress_percent: rev.build_progress_percent,
                            replicas_assigned: rev.replicas_assigned,
                            health: rev.health,
                            restarts: rev.restarts,
                            failure_reason: rev.failure_reason,
                        })
                        .collect(),
                    traffic_percent: a.traffic_percent.into_iter().collect(),
                })
                .collect())
        }

        async fn rollback_app(&self, app: &str, revision: &str) -> Result<RollbackOutcome, AdminError> {
            let mut client = self.client().await?;
            let req = self.request(pb::AppRollbackRequest {
                app: app.to_string(),
                revision_name: revision.to_string(),
            })?;
            let r = self.unary(client.rollback_app(req)).await?.into_inner();
            Ok(RollbackOutcome {
                app: r.app,
                active_revision: r.active_revision,
                traffic_percent: r.traffic_percent.into_iter().collect(),
            })
        }

        async fn down_app(
            &self,
            compose_path: Option<&Path>,
            app: Option<&str>,
            purge_data: bool,
        ) -> Result<DownOutcome, AdminError> {
            let mut client = self.client().await?;
            let req = self.request(pb::AppDownRequest {
                compose_path: compose_path
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                app: app.unwrap_or_default().to_string(),
                purge_data,
            })?;
            let r = self.unary(client.down_app(req)).await?.into_inner();
            Ok(DownOutcome {
                stopped_apps: r.stopped_apps,
                stopped_instances: r.stopped_instances,
            })
        }

        async fn node_label_get(
            &self,
            key: Option<&str>,
        ) -> Result<BTreeMap<String, String>, AdminError> {
            let mut client = self.client().await?;
            let req = self.request(pb::NodeLabelGetRequest {
                key: key.unwrap_or_default().to_string(),
            })?;
            let r = self.unary(client.node_label_get(req)).await?.into_inner();
            Ok(r.labels.into_iter().collect())
        }

        async fn node_label_set(
            &self,
            labels: BTreeMap<String, String>,
        ) -> Result<BTreeMap<String, String>, AdminError> {
            let mut client = self.client().await?;
            let req = self.request(pb::NodeLabelSetRequest {
                labels: labels.into_iter().collect(),
                remove_keys: Vec::new(),
            })?;
            let r = self.unary(client.node_label_set(req)).await?.into_inner();
            Ok(r.labels.into_iter().collect())
        }

        async fn decide_capability(
            &self,
            app_id: &str,
            approve: bool,
            ttl_seconds: u64,
        ) -> Result<(), AdminError> {
            self.decide_capability_item(app_id, "", approve, ttl_seconds).await
        }

        async fn decide_capability_item(
            &self,
            app_id: &str,
            instance_id: &str,
            approve: bool,
            ttl_seconds: u64,
        ) -> Result<(), AdminError> {
            let mut client = self.client().await?;
            let req = self.request(pb::DecideCapabilitiesRequest {
                app_id: app_id.to_string(),
                approve,
                ttl_seconds,
                request_id: String::new(),
                instance_id: instance_id.to_string(),
            })?;
            self.unary(client.decide_capabilities(req)).await?;
            Ok(())
        }

        async fn watch(&self, filter: WatchFilter) -> Result<AdminEventStream, AdminError> {
            // 长流只在建连阶段使用超时；连接成功后不套用短 RPC 超时。
            let mut client = self.client().await?;
            let req = self.request(pb::WatchRequest {
                app_id: filter.app_id,
                include_logs: filter.include_logs,
                include_build_logs: filter.include_build_logs,
                include_capability_requests: filter.include_capability_requests,
            })?;
            let connect_stream = client.watch(req);
            let stream = match tokio::time::timeout(self.timeout, connect_stream).await {
                Ok(Ok(resp)) => resp.into_inner(),
                Ok(Err(status)) => return Err(self.map_status(status)),
                Err(_) => {
                    return Err(AdminError::Rejected {
                        code: "Timeout".into(),
                        detail: "订阅管理事件流超时".into(),
                    })
                }
            };
            let redactions = self.secrets();
            let mapped = futures::StreamExt::filter_map(stream, move |item| {
                let out = match item {
                    Ok(ev) => AdminEvent::from_proto(ev).map(Ok),
                    Err(status) => Some(Err(status_to_admin_error(&status, &redactions))),
                };
                std::future::ready(out)
            });
            Ok(Box::pin(mapped))
        }
    }

    pub fn status_to_admin_error(status: &Status, secrets: &[String]) -> AdminError {
        let message = redact_secrets(status.message(), secrets);
        AdminError::from_grpc(status.code(), &message)
    }
}
