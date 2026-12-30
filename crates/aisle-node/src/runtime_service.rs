//! 实例私有运行时 socket gRPC（`aisle.runtime.v1.RuntimeService`）。
//!
//! 每条 UDS 在 `<state-dir>/instances/<instance_id>/runtime.sock` 绑定唯一实例上下文：
//! - 请求中的 `instance_id` 必须与 socket 绑定的实例一致，防止跨实例冒领；
//! - 能力令牌 `node` 绑定本节点 iroh `EndpointId`，`right(resource, operation)` 由根钥签名，
//!   可直接用 `aisle_authz::verify_capability_token` 验证。

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use aisle_authz::{
    CapabilityQuery, CapabilityRequest, decode_base64_url_safe, encode_token_base64,
    issue_capability_token,
};
use aisle_proto::admin::v1 as admin_pb;
use aisle_proto::runtime::v1 as pb;
use pb::runtime_service_server::RuntimeService;
use tonic::transport::server::UdsConnectInfo;
use tonic::{Request, Response, Status};

use crate::data_plane::ensure_service_socket;
use crate::state::{
    MAX_CAPABILITY_TTL_SECS, InstanceRecord, PendingCapApproval, SharedState, effective_uid,
    now_unix, now_unix_ms, verify_capability_for_peer,
};

pub const INSTANCE_LEASE_SECS: i64 = 90;

/// 从 `placements`（`address=`/`svc_address=`）或 `labels`（`svc_address=`/`address=`）提取实例外服务回环监听地址。
fn extract_advertised_address(placements: &[String], labels: &[String]) -> Option<String> {
    for entry in placements {
        if let Some((k, v)) = entry.split_once('=') {
            if matches!(k.trim(), "address" | "svc_address") {
                if let Some(sa) = crate::grpc_bridge::validate_local_advertise_address(v) {
                    return Some(sa);
                }
            }
        }
    }
    for entry in labels {
        if let Some((k, v)) = entry.split_once('=') {
            if matches!(k.trim(), "svc_address" | "address") {
                if let Some(sa) = crate::grpc_bridge::validate_local_advertise_address(v) {
                    return Some(sa);
                }
            }
        }
    }
    None
}

#[derive(Clone)]
pub struct RuntimeServiceImpl {
    pub state: Arc<SharedState>,
    pub bound_instance_id: String,
}

impl RuntimeServiceImpl {
    pub fn new(state: Arc<SharedState>, bound_instance_id: impl Into<String>) -> Self {
        Self { state, bound_instance_id: bound_instance_id.into() }
    }

    fn authorize_socket_peer<T>(&self, req: &Request<T>) -> Result<(), Status> {
        if let Some(uds) = req.extensions().get::<UdsConnectInfo>() {
            if let Some(cred) = uds.peer_cred {
                if Some(cred.uid()) != effective_uid() {
                    return Err(Status::permission_denied("runtime socket peer UID does not match daemon euid"));
                }
            }
        }
        Ok(())
    }

    fn check_bound_instance<T>(&self, req: &Request<T>, requested_instance: &str) -> Result<(), Status> {
        self.authorize_socket_peer(req)?;
        if requested_instance.trim().is_empty() {
            return Err(Status::invalid_argument("instance_id must not be empty"));
        }
        if requested_instance != self.bound_instance_id {
            return Err(Status::permission_denied(format!(
                "private runtime socket is bound to instance '{}' and cannot act for instance '{}'",
                self.bound_instance_id, requested_instance
            )));
        }
        Ok(())
    }

    fn issue_for_instance(
        &self,
        instance_id: &str,
        app_id: &str,
        rights: &[CapabilityRequest],
        max_expires: Option<i64>,
    ) -> Result<(String, i64, i64), Status> {
        issue_token_for_instance(&self.state, instance_id, app_id, rights, max_expires)
    }

    async fn renew_inner(
        &self,
        instance_id: &str,
        token_b64: &str,
    ) -> Result<(String, i64, i64), Status> {
        if token_b64.trim().is_empty() {
            return Err(Status::invalid_argument("capability token must not be empty"));
        }
        let bytes = decode_base64_url_safe(token_b64.trim())
            .map_err(|e| Status::unauthenticated(format!("capability token base64 invalid: {e}")))?;
        let claims = {
            let revoked = self.state.revoked.read().unwrap_or_else(|e| e.into_inner());
            verify_capability_for_peer(&bytes, &self.state.root_public, &self.state.endpoint_id, &revoked)
                .map_err(|e| Status::unauthenticated(format!("capability token verification failed: {e}")))?
        };
        let now = now_unix();
        let app_fallback = {
            let instances = self.state.instances.read().unwrap_or_else(|e| e.into_inner());
            let rec = instances.get(instance_id)
                .ok_or_else(|| Status::failed_precondition(format!("instance '{instance_id}' is not registered on this node")))?;
            if !rec.is_alive(now) {
                return Err(Status::failed_precondition(format!("instance '{instance_id}' lease has expired")));
            }
            rec.app_id.clone()
        };
        let app_id = if claims.app_id.is_empty() { app_fallback } else { claims.app_id };
        // 续签时重新应用本机主人预批准（节点配置可能已变）；仍在配置里的就继续生效。
        let svc_name = {
            let instances = self.state.instances.read().unwrap_or_else(|e| e.into_inner());
            instances
                .get(instance_id)
                .map(|r| r.service_name.clone())
                .unwrap_or_default()
        };
        apply_preapproved_rights(&self.state, instance_id, &app_id, &svc_name);
        let (rights, max_expires) =
            effective_instance_rights(&self.state, instance_id, Some(claims.rights));
        issue_token_for_instance(&self.state, instance_id, &app_id, &rights, max_expires)
    }
}

/// 本机主人预留批准（`DaemonConfig::preapproved_capabilities`）下，某实例可获得的高危
/// 能力列表。
///
/// 匹配键：`app_id`、`instance_id` 或 `service_name`（任一命中即可）。能力串写法与
/// SDK 的 `requested_capabilities` 一致（如 `"net:l3"` → `net:l3 send` +
/// `net:l3 receive`；`"kv:demo read"` → `kv:demo read`）。
pub(crate) fn preapproved_rights_for(
    state: &SharedState,
    instance_id: &str,
    app_id: &str,
    service_name: &str,
) -> Vec<CapabilityRequest> {
    let mut out: Vec<CapabilityRequest> = Vec::new();
    for key in [app_id, instance_id, service_name] {
        let key = key.trim();
        if key.is_empty() {
            continue;
        }
        let Some(list) = state.preapproved_capabilities.get(key) else {
            continue;
        };
        for r in map_runtime_rights(instance_id, list) {
            if requires_capability_approval(&r) && !out.contains(&r) {
                out.push(r);
            }
        }
    }
    out
}

/// 把预留批准的高危能力写入该实例的附加权限表（带 TTL 上限：
/// `net:l3`/`shell` 等高危能力仍受 900s 上限约束，与其他审批路径一致）。
///
/// 每次注册与续签时重新应用：节点配置里的预留批准是主人的**长期同意**，因此只要
/// 配置里仍写着，实例就拥有该 right；每次令牌 TTL 不超 900s。
pub(crate) fn apply_preapproved_rights(
    state: &SharedState,
    instance_id: &str,
    app_id: &str,
    service_name: &str,
) -> Vec<CapabilityRequest> {
    let rights = preapproved_rights_for(state, instance_id, app_id, service_name);
    if rights.is_empty() {
        return rights;
    }
    let now = now_unix();
    let ttl = MAX_PREAPPROVED_HIGH_RISK_TTL_SECS;
    let mut extras = state.approved_extra_rights.lock().unwrap_or_else(|e| e.into_inner());
    let per_inst = extras.entry(instance_id.to_string()).or_default();
    for r in &rights {
        per_inst.insert(
            (r.resource.clone(), r.operation.clone()),
            (r.clone(), now.saturating_add(ttl)),
        );
    }
    rights
}

/// 预留批准的高危能力单条令牌 TTL 上限（与 `DecideCapabilities` 对 `shell`/`net:l3` 的
/// 900s 上限一致）。
pub const MAX_PREAPPROVED_HIGH_RISK_TTL_SECS: i64 = 900;

/// 裸 shell 权限（含 `shell:` 子资源与显式 `shell` 操作）。
pub fn is_bare_shell_right(r: &CapabilityRequest) -> bool {
    r.resource == "shell" || r.resource.starts_with("shell:") || r.operation == "shell"
}

/// 必须经本机主人显式审批、不可自动授予或续签继承的权限。
///
/// `net:l3`（以及任何 `net:` 前缀的 L3 网络能力）与 `shell`/`governance` 同级：
/// 实例在 `compose.yaml` 声明的 `net` 能力不会自动进入令牌，必须经
/// `DecideCapabilities` 由本机主人显式批准；批准后的附加权限续签时才会带上。
pub fn requires_capability_approval(r: &CapabilityRequest) -> bool {
    is_bare_shell_right(r)
        || r.resource.starts_with("governance")
        || crate::net_service::is_net_l3_resource(&r.resource)
}

pub(crate) fn self_base_right(instance_id: &str) -> CapabilityRequest {
    CapabilityRequest {
        resource: format!("instance:{instance_id}"),
        operation: "read".to_string(),
    }
}

/// 计算实例当前可携带权限 = 基础 auto 权限 ∪ 未过期已批准附加权限（并剔除过期项）。
/// 返回 `(rights, 所有附加权限的最近到期时间)`，保证令牌不超出附加权限本身的有效期。
pub(crate) fn effective_instance_rights(
    state: &SharedState,
    instance_id: &str,
    fallback_auto: Option<Vec<CapabilityRequest>>,
) -> (Vec<CapabilityRequest>, Option<i64>) {
    let auto = {
        let map = state.instance_auto_rights.lock().unwrap_or_else(|e| e.into_inner());
        map.get(instance_id).cloned()
    };
    let mut merged: BTreeMap<(String, String), CapabilityRequest> = BTreeMap::new();
    let base = auto.or_else(|| {
        fallback_auto.map(|list| list.into_iter().filter(|r| !requires_capability_approval(r)).collect())
    });
    if let Some(list) = base {
        for r in list {
            merged.insert((r.resource.clone(), r.operation.clone()), r);
        }
    }

    let now = now_unix();
    let mut min_extra_exp: Option<i64> = None;
    {
        let mut extras = state.approved_extra_rights.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(per_inst) = extras.get_mut(instance_id) {
            per_inst.retain(|_, (_, exp)| *exp > now);
            for (r, exp) in per_inst.values() {
                merged.insert((r.resource.clone(), r.operation.clone()), r.clone());
                min_extra_exp = Some(min_extra_exp.map_or(*exp, |cur: i64| cur.min(*exp)));
            }
        }
    }

    if merged.is_empty() {
        let base_right = self_base_right(instance_id);
        merged.insert((base_right.resource.clone(), base_right.operation.clone()), base_right);
    }
    let rights: Vec<CapabilityRequest> = merged.into_values().collect();
    (rights, min_extra_exp)
}

pub(crate) fn issue_token_for_instance(
    state: &SharedState,
    instance_id: &str,
    app_id: &str,
    rights: &[CapabilityRequest],
    max_expires: Option<i64>,
) -> Result<(String, i64, i64), Status> {
    let ttl = state.default_ttl_seconds.clamp(10, MAX_CAPABILITY_TTL_SECS);
    let now = now_unix();
    let mut expires = now + ttl as i64;
    if let Some(mx) = max_expires {
        expires = expires.min(mx);
    }
    expires = expires.max(now + 1);
    let renew_after = now + ((expires - now) / 2).max(1);
    let query = CapabilityQuery {
        rights: rights.to_vec(),
        node: state.endpoint_id,
        app_id: app_id.to_string(),
        expires_at_unix: expires,
    };
    let token = issue_capability_token(&state.root_key, &query)
        .map_err(|e| Status::internal(format!("runtime capability signing failed: {e}")))?;
    let b64 = encode_token_base64(&token)
        .map_err(|e| Status::internal(format!("runtime capability encoding failed: {e}")))?;
    state.insert_capability_record(instance_id, rights, &token, expires, false);
    Ok((b64, expires, renew_after))
}

/// 把权限列表按 `(kind, resource, operations)` 聚合，供 runtime 与管理面 proto 共用。
pub(crate) fn group_capability_tuples(
    rights: &[CapabilityRequest],
) -> Vec<(String, String, Vec<String>)> {
    let mut grouped: BTreeMap<String, (String, BTreeSet<String>)> = BTreeMap::new();
    for r in rights {
        let kind = if is_bare_shell_right(r) {
            "shell"
        } else if r.resource.starts_with("governance") {
            "governance"
        } else if crate::net_service::is_net_l3_resource(&r.resource) {
            "net"
        } else {
            "capability"
        };
        let entry = grouped.entry(r.resource.clone()).or_insert_with(|| (kind.to_string(), BTreeSet::new()));
        entry.1.insert(r.operation.clone());
    }
    grouped
        .into_iter()
        .map(|(resource, (kind, ops))| (kind, resource, ops.into_iter().collect()))
        .collect()
}

/// 将 SDK `requested_capabilities` 字符串映射为 `(resource, operation)` 列表。
/// - `"resource operation"`（空白分隔）拆成显式资源与操作；
/// - `net:` 前缀的资源（如 `net:l3`）签发 `send` 与 `receive` 两种操作，与
///   `NetService.Tunnel` 的双侧授权一致（见 `net_service.rs`）；
/// - 其他字符串视为资源前缀，签发 `read` 与 `write` 两种操作；
/// - 空列表给实例自身基础权限，保证返回令牌总有可验 `right`。
pub fn map_runtime_rights(instance_id: &str, requested: &[String]) -> Vec<CapabilityRequest> {
    let mut out = Vec::new();
    for raw in requested {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        let res_part = if let Some((res, op)) = s.rsplit_once(char::is_whitespace) {
            let r = res.trim();
            let o = op.trim();
            if !r.is_empty() && !o.is_empty() {
                out.push(CapabilityRequest {
                    resource: r.strip_suffix('*').unwrap_or(r).to_string(),
                    operation: o.to_string(),
                });
                continue;
            }
            s
        } else {
            s
        };
        let prefix = res_part.strip_suffix('*').unwrap_or(res_part);
        let operations: &[&str] = if prefix == "net"
            || prefix.starts_with("net:")
        {
            &[crate::net_service::NET_OP_SEND, crate::net_service::NET_OP_RECEIVE]
        } else {
            &["read", "write"]
        };
        for op in operations {
            out.push(CapabilityRequest {
                resource: prefix.to_string(),
                operation: (*op).to_string(),
            });
        }
    }
    if out.is_empty() {
        let self_res = format!("instance:{instance_id}");
        out.push(CapabilityRequest { resource: self_res.clone(), operation: "read".to_string() });
        out.push(CapabilityRequest { resource: self_res, operation: "write".to_string() });
    }
    out.sort_by(|a, b| (&a.resource, &a.operation).cmp(&(&b.resource, &b.operation)));
    out.dedup();
    out
}

#[tonic::async_trait]
impl RuntimeService for RuntimeServiceImpl {
    async fn register_instance(
        &self,
        req: Request<pb::RegisterInstanceRequest>,
    ) -> Result<Response<pb::RegisterInstanceResponse>, Status> {
        self.check_bound_instance(&req, &req.get_ref().instance_id)?;
        let body = req.into_inner();
        let now = now_unix();
        let all_rights = map_runtime_rights(&body.instance_id, &body.requested_capabilities);
        let mut auto_rights: Vec<CapabilityRequest> = Vec::new();
        let mut pending_rights: Vec<CapabilityRequest> = Vec::new();
        for r in all_rights {
            if requires_capability_approval(&r) {
                pending_rights.push(r);
            } else {
                auto_rights.push(r);
            }
        }
        if auto_rights.is_empty() {
            auto_rights.push(self_base_right(&body.instance_id));
        }
        auto_rights.sort_by(|a, b| (&a.resource, &a.operation).cmp(&(&b.resource, &b.operation)));
        auto_rights.dedup();
        let app_id = if !body.app_id.trim().is_empty() {
            body.app_id.trim().to_string()
        } else if !body.service_name.trim().is_empty() {
            body.service_name.trim().to_string()
        } else {
            body.instance_id.clone()
        };

        // 本机主人预批准（`preapproved_capabilities`）：命中的高危能力直接写入
        // 附加权限表（不再进 pending），未命中的仍需 `DecideCapabilities` 审批。
        let preapproved: Vec<CapabilityRequest> = apply_preapproved_rights(
            &self.state,
            &body.instance_id,
            &body.app_id,
            &body.service_name,
        );
        let preapproved_keys: BTreeSet<(String, String)> = preapproved
            .iter()
            .map(|r| (r.resource.clone(), r.operation.clone()))
            .collect();
        pending_rights.retain(|r| !preapproved_keys.contains(&(r.resource.clone(), r.operation.clone())));

        let service_address = ensure_service_socket(&self.state, &body.instance_id)
            .map_err(|e| Status::internal(format!("bind service.sock failed: {e}")))?
            .to_string_lossy()
            .to_string();

        let pubkey = {
            let mut instances = self.state.instances.write().unwrap_or_else(|e| e.into_inner());
            let existing_key = instances.get(&body.instance_id).map(|r| r.public_key);
            let public_key = match existing_key {
                Some(pk) => pk,
                None => {
                    let identity = crate::supervisor::InstanceIdentity::generate()
                        .map_err(|e| Status::internal(format!("instance key generation failed: {e}")))?;
                    identity.public_key_bytes()
                }
            };
            let mut label_map = BTreeMap::new();
            for kv in &body.labels {
                if let Some((k, v)) = kv.split_once('=') {
                    label_map.insert(k.to_string(), v.to_string());
                } else {
                    label_map.insert(kv.clone(), "true".to_string());
                }
            }
            // RegisterInstance proto 无独立 address 字段：允许通过 `placements` 的 `address=ip:port`
            // 或 `labels` 的 `svc_address=ip:port` 声明实例外服务监听地址（严格限回环 TCP，防 SSRF）。
            let advertised_address = extract_advertised_address(&body.placements, &body.labels)
                .unwrap_or_else(|| service_address.clone());
            let instance_lease_secs = (self.state.instance_lease_ttl_ms.div_ceil(1000)).max(1) as i64;
            let rec = InstanceRecord {
                instance_id: body.instance_id.clone(),
                app_id: app_id.clone(),
                service_name: body.service_name.clone(),
                revision_name: body.revision_name.clone(),
                version: String::new(),
                labels: body.labels.clone(),
                capacity: 100,
                ready: true,
                serving: true,
                health_detail: "registered".to_string(),
                lease_expires_at_unix: now + instance_lease_secs,
                address: advertised_address,
                public_key,
                label_map,
            };
            let pk = rec.public_key;
            instances.insert(body.instance_id.clone(), rec);
            pk
        };

        {
            let mut map = self.state.instance_auto_rights.lock().unwrap_or_else(|e| e.into_inner());
            map.insert(body.instance_id.clone(), auto_rights.clone());
        }
        // 注册后的首次令牌：auto 权限 ∪ 已应用的主预批准。
        let (initial_rights, initial_max_exp) = effective_instance_rights(
            &self.state,
            &body.instance_id,
            Some(auto_rights.clone()),
        );
        let (token_b64, expires, renew_after) = self.issue_for_instance(
            &body.instance_id,
            &app_id,
            &initial_rights,
            initial_max_exp,
        )?;
        if let Some(rec) = self
            .state
            .instances
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&body.instance_id)
        {
            crate::lease_sync::publish_single_instance_lease(&self.state, rec);
        }

        let mut pending_capabilities = Vec::new();
        if !pending_rights.is_empty() {
            let request_id = uuid::Uuid::new_v4().to_string();
            let pending_app_id = if !body.app_id.trim().is_empty() {
                body.app_id.trim().to_string()
            } else {
                body.instance_id.clone()
            };
            let reason = "实例申请高危/治理能力，需本机主人在管理面审批后才会签入令牌".to_string();
            {
                let mut pending = self.state.pending_caps.lock().unwrap_or_else(|e| e.into_inner());
                pending.insert(request_id.clone(), PendingCapApproval {
                    request_id: request_id.clone(),
                    app_id: pending_app_id.clone(),
                    instance_id: body.instance_id.clone(),
                    rights: pending_rights.clone(),
                    reason: reason.clone(),
                    created_at_unix_ms: now_unix_ms(),
                });
            }

            let tuples = group_capability_tuples(&pending_rights);
            for (kind, resource, operations) in &tuples {
                pending_capabilities.push(pb::CapabilityRequested {
                    kind: kind.clone(),
                    resource: resource.clone(),
                    operations: operations.clone(),
                });
            }
            let requested = tuples
                .into_iter()
                .map(|(kind, resource, operations)| admin_pb::CapabilityRequested {
                    kind,
                    resource,
                    operations,
                })
                .collect();
            let ev = admin_pb::WatchEvent {
                event: Some(admin_pb::watch_event::Event::CapabilityApproval(admin_pb::CapabilityApproval {
                    app_id: pending_app_id,
                    developer_key_hex: String::new(),
                    requested,
                    reason,
                    instance_id: body.instance_id.clone(),
                    request_id,
                })),
                timestamp_unix_ms: now_unix_ms(),
            };
            let _ = self.state.events.send(ev);
        }
        self.state.emit_log_event(&app_id, format!("instance_registered id={}", body.instance_id));

        Ok(Response::new(pb::RegisterInstanceResponse {
            instance_id: body.instance_id.clone(),
            endpoint_id: self.state.endpoint_id_hex.clone(),
            instance_public_key: pubkey.to_vec(),
            capability_token: token_b64,
            expires_at_unix_secs: expires,
            renew_after_unix_secs: renew_after,
            service_address,
            pending_capabilities,
            connection_name: format!("instance-{}", body.instance_id),
        }))
    }

    async fn renew_token(
        &self,
        req: Request<pb::RenewTokenRequest>,
    ) -> Result<Response<pb::RenewTokenResponse>, Status> {
        self.check_bound_instance(&req, &req.get_ref().instance_id)?;
        let body = req.into_inner();
        let (token, expires, renew_after) = self.renew_inner(&body.instance_id, &body.capability_token).await?;
        Ok(Response::new(pb::RenewTokenResponse {
            capability_token: token,
            expires_at_unix_secs: expires,
            renew_after_unix_secs: renew_after,
        }))
    }

    async fn open_channel(
        &self,
        req: Request<pb::OpenChannelRequest>,
    ) -> Result<Response<pb::OpenChannelResponse>, Status> {
        self.authorize_socket_peer(&req)?;
        let body = req.into_inner();
        if body.service_name.trim().is_empty() {
            return Err(Status::invalid_argument("service_name must not be empty"));
        }
        // 合并前先从 LoroStore 同步一轮远端租约并清理过期项。
        crate::lease_sync::sync_store_leases_into_directory(&self.state);
        let now = now_unix();
        let bridge_mgr = self.state.bridge_manager.read().unwrap_or_else(|e| e.into_inner()).clone();

        // 以 instance_id 去重；同 instance_id 本机实例优先。
        let mut by_instance: BTreeMap<String, pb::ChannelEndpoint> = BTreeMap::new();
        {
            let instances = self.state.instances.read().unwrap_or_else(|e| e.into_inner());
            for rec in instances.values() {
                if rec.service_name == body.service_name && rec.is_live(now) {
                    let address = match &bridge_mgr {
                        Some(mgr) => mgr
                            .socket_address_for(&self.state.endpoint_id_hex, &rec.instance_id, &rec.service_name)
                            .unwrap_or_else(|_| rec.address.clone()),
                        None => rec.address.clone(),
                    };
                    by_instance.insert(rec.instance_id.clone(), pb::ChannelEndpoint {
                        instance_id: rec.instance_id.clone(),
                        endpoint_id: self.state.endpoint_id_hex.clone(),
                        address,
                        version: rec.version.clone(),
                        labels: rec.label_map.clone().into_iter().collect(),
                    });
                }
            }
        }

        for vl in self.state.lease_directory.healthy_instances(&body.service_name) {
            let lease = vl.lease;
            if by_instance.contains_key(&lease.instance_id) || lease.instance_id.is_empty() {
                continue;
            }
            let endpoint_hex = hex::encode(&lease.endpoint_id);
            let is_local = endpoint_hex == self.state.endpoint_id_hex;
            let ep_bytes: [u8; 32] = match lease.endpoint_id.as_slice().try_into() {
                Ok(arr) => arr,
                Err(_) => continue,
            };
            let Ok(ep_id) = iroh::PublicKey::from_bytes(&ep_bytes) else { continue };
            if !is_local && !self.state.membership.is_member(ep_id) {
                continue;
            }
            let address = match &bridge_mgr {
                Some(mgr) => match mgr.socket_address_for(&endpoint_hex, &lease.instance_id, &lease.service_name) {
                    Ok(p) => p,
                    Err(_) => continue,
                },
                None => continue,
            };
            by_instance.insert(lease.instance_id.clone(), pb::ChannelEndpoint {
                instance_id: lease.instance_id.clone(),
                endpoint_id: endpoint_hex,
                address,
                version: lease.version,
                labels: lease.labels.into_iter().collect(),
            });
        }

        let endpoints: Vec<pb::ChannelEndpoint> = by_instance.into_values().collect();
        Ok(Response::new(pb::OpenChannelResponse {
            service_name: body.service_name,
            endpoints,
        }))
    }

    async fn renew_capability(
        &self,
        req: Request<pb::RenewCapabilityRequest>,
    ) -> Result<Response<pb::RenewCapabilityResponse>, Status> {
        self.check_bound_instance(&req, &req.get_ref().instance_id)?;
        let body = req.into_inner();
        let (token, expires, _) = self.renew_inner(&body.instance_id, &body.capability_token_base64).await?;
        Ok(Response::new(pb::RenewCapabilityResponse {
            capability_token_base64: token,
            expires_at_unix: expires,
        }))
    }

    async fn heartbeat(
        &self,
        req: Request<pb::HeartbeatRequest>,
    ) -> Result<Response<pb::HeartbeatResponse>, Status> {
        self.check_bound_instance(&req, &req.get_ref().instance_id)?;
        let body = req.into_inner();
        let now = now_unix();
        let instance_lease_secs = (self.state.instance_lease_ttl_ms.div_ceil(1000)).max(1) as i64;
        let mut instances = self.state.instances.write().unwrap_or_else(|e| e.into_inner());
        let rec = instances.get_mut(&body.instance_id)
            .ok_or_else(|| Status::failed_precondition(format!("instance '{}' must RegisterInstance before Heartbeat", body.instance_id)))?;
        rec.lease_expires_at_unix = now + instance_lease_secs;
        rec.ready = body.ready;
        if let Some(addr) = extract_advertised_address(&[], &body.labels) {
            rec.address = addr;
        }
        if !body.version.is_empty() {
            rec.version = body.version;
        }
        if !body.labels.is_empty() {
            rec.labels = body.labels.clone();
            for kv in &body.labels {
                if let Some((k, v)) = kv.split_once('=') {
                    rec.label_map.insert(k.to_string(), v.to_string());
                }
            }
        }
        if body.capacity > 0 {
            rec.capacity = body.capacity;
        }
        let expires = rec.lease_expires_at_unix;
        let rec_snapshot = rec.clone();
        drop(instances);
        crate::lease_sync::publish_single_instance_lease(&self.state, &rec_snapshot);
        Ok(Response::new(pb::HeartbeatResponse { expires_at_unix: expires }))
    }

    async fn report_health(
        &self,
        req: Request<pb::ReportHealthRequest>,
    ) -> Result<Response<pb::ReportHealthResponse>, Status> {
        self.authorize_socket_peer(&req)?;
        let body = req.into_inner();
        let mut instances = self.state.instances.write().unwrap_or_else(|e| e.into_inner());
        let rec = instances.get_mut(&self.bound_instance_id).ok_or_else(|| {
            Status::failed_precondition(format!(
                "instance '{}' must RegisterInstance on its private socket before ReportHealth",
                self.bound_instance_id
            ))
        })?;
        rec.serving = body.serving;
        rec.health_detail = body.detail;
        if body.serving {
            rec.ready = true;
        }
        rec.lease_expires_at_unix = now_unix() + (self.state.instance_lease_ttl_ms.div_ceil(1000)).max(1) as i64;
        let rec_snapshot = rec.clone();
        drop(instances);
        if rec_snapshot.is_live(now_unix()) {
            crate::lease_sync::publish_single_instance_lease(&self.state, &rec_snapshot);
        }
        Ok(Response::new(pb::ReportHealthResponse {}))
    }

    async fn resolve_service(
        &self,
        req: Request<pb::ResolveServiceRequest>,
    ) -> Result<Response<pb::ResolveServiceResponse>, Status> {
        self.authorize_socket_peer(&req)?;
        let body = req.into_inner();
        if body.service_name.trim().is_empty() {
            return Err(Status::invalid_argument("service_name must not be empty"));
        }
        let now = now_unix();
        let instances = self.state.instances.read().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for rec in instances.values() {
            if rec.service_name != body.service_name {
                continue;
            }
            if !body.instance_id.is_empty() && rec.instance_id != body.instance_id {
                continue;
            }
            if !rec.is_live(now) {
                continue;
            }
            out.push(pb::ServiceInstance {
                service_name: rec.service_name.clone(),
                instance_id: rec.instance_id.clone(),
                revision_name: rec.revision_name.clone(),
                endpoint_id_hex: self.state.endpoint_id_hex.clone(),
                version: rec.version.clone(),
                labels: rec.labels.clone(),
                capacity: rec.capacity,
                ready: rec.ready,
                lease_expires_at_unix: rec.lease_expires_at_unix,
            });
        }
        Ok(Response::new(pb::ResolveServiceResponse { instances: out }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use aisle_authz::RootKey;
    use crate::config::{DaemonConfig, ResolvedConfig};

    #[tokio::test]
    async fn direct_register_on_unbound_private_dir_creates_service_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = ResolvedConfig {
            config_path: tmp.path().join("config.json"),
            state_dir: tmp.path().to_path_buf(),
            data_dir: tmp.path().join("data"),
            inner: DaemonConfig::default(),
        };
        let state = crate::state::SharedState::from_config(
            &cfg,
            RootKey::generate(),
            iroh::SecretKey::generate(),
            std::sync::Arc::new(aisle_net::membership::Membership::new()),
        )
        .unwrap();
        let svc = RuntimeServiceImpl::new(state, "adhoc-inst");
        let resp = svc
            .register_instance(Request::new(pb::RegisterInstanceRequest {
                instance_id: "adhoc-inst".into(),
                app_id: "adhoc-app".into(),
                requested_capabilities: vec!["kv:demo".into()],
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();

        let expected = tmp.path().join("instances").join("adhoc-inst").join("service.sock");
        assert_eq!(PathBuf::from(&resp.service_address), expected);
        assert!(expected.exists());
        assert!(resp.service_address.ends_with("service.sock"));
    }

    /// 回归：publish 生成的 instance_id 长达上百字节，直接拼
    /// `instances/<id>/service.sock` 会超过 `SUN_LEN`（108）导致 `bind()` 失败。
    /// 注册必须改走 `ipc::instance_dir_name` 的哈希短名，且 `service_address` 指向真实可用路径。
    #[tokio::test]
    async fn register_with_long_publish_instance_id_binds_short_service_socket() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = ResolvedConfig {
            config_path: tmp.path().join("config.json"),
            state_dir: tmp.path().to_path_buf(),
            data_dir: tmp.path().join("data"),
            inner: DaemonConfig::default(),
        };
        let state = crate::state::SharedState::from_config(
            &cfg,
            RootKey::generate(),
            iroh::SecretKey::generate(),
            std::sync::Arc::new(aisle_net::membership::Membership::new()),
        )
        .unwrap();
        let long_id = format!(
            "aisle-vpn-{}-{}-0-e20c6e41",
            "a".repeat(40),
            "b".repeat(64)
        );
        let svc = RuntimeServiceImpl::new(state, long_id.clone());
        let resp = svc
            .register_instance(Request::new(pb::RegisterInstanceRequest {
                instance_id: long_id.clone(),
                app_id: "aisle-vpn".into(),
                requested_capabilities: vec!["net:l3".into()],
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();

        let sock = PathBuf::from(&resp.service_address);
        assert!(sock.exists(), "service.sock must be bound at {}", sock.display());
        let dir_name = sock
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_string();
        assert_eq!(dir_name, crate::ipc::instance_dir_name(&long_id));
        assert!(dir_name.starts_with("i-"), "long id must hash to short dir: {dir_name}");
        // 路径总长必须小于 SUN_LEN（108 字节），否则 bind 会失败。
        assert!(
            sock.as_os_str().len() < 108,
            "service.sock path too long ({}): {}",
            sock.as_os_str().len(),
            sock.display()
        );
        // 数据目录也用同一目录命名（与 publish_launcher 一致）。
        let tmp_dir = sock.parent().unwrap().join("data");
        assert!(tmp_dir.is_dir(), "instance data dir should exist: {}", tmp_dir.display());
    }

    #[tokio::test]
    async fn approval_classification_and_expired_extra_rights_pruned() {
        assert!(requires_capability_approval(&CapabilityRequest { resource: "shell".into(), operation: "read".into() }));
        assert!(requires_capability_approval(&CapabilityRequest { resource: "shell:exec".into(), operation: "run".into() }));
        assert!(requires_capability_approval(&CapabilityRequest { resource: "/bin/sh".into(), operation: "shell".into() }));
        assert!(requires_capability_approval(&CapabilityRequest { resource: "governance".into(), operation: "admin".into() }));
        assert!(requires_capability_approval(&CapabilityRequest { resource: "governance:member".into(), operation: "write".into() }));
        assert!(!requires_capability_approval(&CapabilityRequest { resource: "instance:i-1".into(), operation: "read".into() }));
        assert!(!requires_capability_approval(&CapabilityRequest { resource: "kv:cache".into(), operation: "read".into() }));
        assert!(requires_capability_approval(&CapabilityRequest { resource: "net:l3".into(), operation: "send".into() }));
        assert!(requires_capability_approval(&CapabilityRequest { resource: "net:l3".into(), operation: "receive".into() }));
        assert!(requires_capability_approval(&CapabilityRequest { resource: "net:other".into(), operation: "read".into() }));

        let tmp = tempfile::tempdir().unwrap();
        let cfg = ResolvedConfig {
            config_path: tmp.path().join("config.json"),
            state_dir: tmp.path().to_path_buf(),
            data_dir: tmp.path().join("data"),
            inner: DaemonConfig::default(),
        };
        let state = crate::state::SharedState::from_config(
            &cfg,
            RootKey::generate(),
            iroh::SecretKey::generate(),
            std::sync::Arc::new(aisle_net::membership::Membership::new()),
        )
        .unwrap();
        let inst = "inst-exp-test";
        state.instance_auto_rights.lock().unwrap().insert(
            inst.to_string(),
            vec![CapabilityRequest { resource: "kv:auto".into(), operation: "read".into() }],
        );
        let now = now_unix();
        {
            let mut extras = state.approved_extra_rights.lock().unwrap();
            let per = extras.entry(inst.to_string()).or_default();
            let expired = CapabilityRequest { resource: "shell:expired".into(), operation: "shell".into() };
            let valid = CapabilityRequest { resource: "shell:valid".into(), operation: "shell".into() };
            per.insert((expired.resource.clone(), expired.operation.clone()), (expired, now - 5));
            per.insert((valid.resource.clone(), valid.operation.clone()), (valid, now + 42));
        }
        let (rights, max_exp) = effective_instance_rights(&state, inst, None);
        assert!(rights.iter().any(|r| r.resource == "shell:valid" && r.operation == "shell"));
        assert!(!rights.iter().any(|r| r.resource == "shell:expired"));
        assert_eq!(max_exp, Some(now + 42));
        assert!(state.approved_extra_rights.lock().unwrap().get(inst).unwrap().len() == 1);
    }

    #[test]
    fn map_runtime_rights_uses_send_receive_for_net_resources() {
        // `net:l3` 展开为 send + receive（NetService.Tunnel 的双侧授权），
        // 其他资源仍展开为 read + write。
        let rights = map_runtime_rights("i-1", &["net:l3".to_string(), "kv:demo".to_string()]);
        let has = |res: &str, op: &str| {
            rights
                .iter()
                .any(|r| r.resource == res && r.operation == op)
        };
        assert!(has("net:l3", "send"), "rights: {rights:?}");
        assert!(has("net:l3", "receive"), "rights: {rights:?}");
        assert!(!has("net:l3", "read"), "net:l3 must not grant read: {rights:?}");
        assert!(has("kv:demo", "read"));
        assert!(has("kv:demo", "write"));
        // 显式指定操作时保持原样。
        let explicit = map_runtime_rights("i-1", &["net:l3 send".to_string()]);
        assert_eq!(
            explicit,
            vec![CapabilityRequest {
                resource: "net:l3".into(),
                operation: "send".into()
            }]
        );
    }

    /// 节点配置里的预留批准（`preapproved_capabilities`）命中时，`register_instance`
    /// 直接把高危 `net:l3` 写进实例令牌（而不是进待审批队列）；受 900s 上限约束。
    #[tokio::test]
    async fn preapproved_capabilities_grant_net_l3_on_register() {
        let tmp = tempfile::tempdir().unwrap();
        let mut inner = DaemonConfig::default();
        inner
            .preapproved_capabilities
            .insert("aisle-vpn".to_string(), vec!["net:l3".to_string()]);
        let cfg = ResolvedConfig {
            config_path: tmp.path().join("config.json"),
            state_dir: tmp.path().to_path_buf(),
            data_dir: tmp.path().join("data"),
            inner,
        };
        let state = crate::state::SharedState::from_config(
            &cfg,
            RootKey::generate(),
            iroh::SecretKey::generate(),
            std::sync::Arc::new(aisle_net::membership::Membership::new()),
        )
        .unwrap();
        let svc = RuntimeServiceImpl::new(state.clone(), "inst-pre");
        let resp = svc
            .register_instance(Request::new(pb::RegisterInstanceRequest {
                instance_id: "inst-pre".into(),
                app_id: "aisle-vpn".into(),
                service_name: "vpn".into(),
                requested_capabilities: vec!["net:l3".into()],
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        // 返回的令牌必须已经带有 net:l3 send/receive（而不是等审批）。
        let raw = aisle_authz::decode_base64_url_safe(&resp.capability_token).unwrap();
        let root_pub = state.root_public;
        let endpoint = state.endpoint_id;
        let revoked = state.revoked.read().unwrap_or_else(|e| e.into_inner());
        for op in ["send", "receive"] {
            aisle_authz::verify_capability_token(
                &raw,
                &root_pub,
                &endpoint,
                &revoked,
                now_unix(),
                &CapabilityRequest {
                    resource: "net:l3".into(),
                    operation: op.into(),
                },
            )
            .unwrap_or_else(|e| panic!("preapproved net:l3 {op} must be in the issued token: {e}"));
        }
        drop(revoked);
        // TTL 不超过 900s（高危能力上限）。
        assert!(
            resp.expires_at_unix_secs - now_unix() <= MAX_PREAPPROVED_HIGH_RISK_TTL_SECS + 5,
            "preapproved net:l3 TTL must be capped at 900s, got {}",
            resp.expires_at_unix_secs - now_unix()
        );
        // 未配置预批准的同 app（另一个节点配置）不会拿到 net:l3。
        let mut inner2 = DaemonConfig::default();
        inner2.preapproved_capabilities.clear();
        let cfg2 = ResolvedConfig {
            config_path: tmp.path().join("config2.json"),
            state_dir: tmp.path().join("s2"),
            data_dir: tmp.path().join("s2/data"),
            inner: inner2,
        };
        let state2 = crate::state::SharedState::from_config(
            &cfg2,
            RootKey::generate(),
            iroh::SecretKey::generate(),
            std::sync::Arc::new(aisle_net::membership::Membership::new()),
        )
        .unwrap();
        let svc2 = RuntimeServiceImpl::new(state2.clone(), "inst-plain");
        let resp2 = svc2
            .register_instance(Request::new(pb::RegisterInstanceRequest {
                instance_id: "inst-plain".into(),
                app_id: "aisle-vpn".into(),
                requested_capabilities: vec!["net:l3".into()],
                ..Default::default()
            }))
            .await
            .unwrap()
            .into_inner();
        let raw2 = aisle_authz::decode_base64_url_safe(&resp2.capability_token).unwrap();
        let revoked2 = state2.revoked.read().unwrap_or_else(|e| e.into_inner());
        assert!(
            aisle_authz::verify_capability_token(
                &raw2,
                &state2.root_public,
                &state2.endpoint_id,
                &revoked2,
                now_unix(),
                &CapabilityRequest {
                    resource: "net:l3".into(),
                    operation: "send".into()
                }
            )
            .is_err(),
            "without preapproval, net:l3 must not be in the token"
        );
    }
}
