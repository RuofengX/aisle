//! 管理面 UDS gRPC（`aisle.admin.v1.AdminService`）。
//!
//! 安全边界：
//! - 只绑定本机 UDS（由 `daemon` 用 `ipc::bind_management_listener` 绑定，目录 0700 / socket 0660）；
//! - 每次请求校验 `SO_PEERCRED` 对端 UID == 当前进程 euid，或提供有效治理 Bearer 能力令牌；
//! - 根治理操作使用持久化 `RootKey` 签发真实短时 Biscuit 能力令牌；吊销直接写入吊销集并即时生效。

use std::sync::Arc;
use std::time::Instant;

use aisle_authz::{
    CapabilityQuery, CapabilityRequest, decode_base64_url_safe, encode_token_base64,
    extract_bearer_from_metadata, issue_capability_token,
};
use aisle_proto::admin::v1 as pb;
use pb::admin_service_server::AdminService;
use tonic::{Request, Response, Status};
use tonic::transport::server::UdsConnectInfo;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;

use crate::runtime_service::is_bare_shell_right;
use crate::state::{
    MAX_CAPABILITY_TTL_SECS, SharedState, effective_uid, now_unix, now_unix_ms,
    verify_capability_for_peer,
};

#[derive(Clone)]
pub struct AdminServiceImpl {
    pub state: Arc<SharedState>,
}

impl AdminServiceImpl {
    pub fn new(state: Arc<SharedState>) -> Self {
        Self { state }
    }

    fn authorize<T>(&self, req: &Request<T>) -> Result<(), Status> {
        if let Some(uds) = req.extensions().get::<UdsConnectInfo>() {
            if let Some(cred) = uds.peer_cred {
                if Some(cred.uid()) == effective_uid() {
                    return Ok(());
                }
            }
        }
        self.authorize_bearer(req)
    }

    fn authorize_bearer<T>(&self, req: &Request<T>) -> Result<(), Status> {
        let raw = extract_bearer_from_metadata(req.metadata())
            .map_err(|_| Status::unauthenticated("management access denied: local peer UID does not match euid and no valid Bearer token"))?;
        let revoked = self.state.revoked.read().unwrap_or_else(|e| e.into_inner());
        let limits = aisle_authz::AuthzLimits::strict();
        let token = biscuit_auth::Biscuit::from_with_limits(
            &raw,
            self.state.root_public.as_biscuit_public(),
            &limits.deserialization,
        )
        .map_err(|_| Status::permission_denied("invalid governance Bearer token"))?;
        let mut auth = biscuit_auth::builder::AuthorizerBuilder::new()
            .scope(biscuit_auth::builder::Scope::Authority)
            .set_limits(limits.run.clone())
            .build(&token)
            .map_err(|_| Status::permission_denied("invalid governance token facts"))?;
        let nodes: Vec<(String,)> = auth
            .query_all("node($n) <- node($n) trusting authority")
            .map_err(|_| Status::permission_denied("invalid governance token node"))?;
        let node_str = nodes.into_iter().next().map(|(n,)| n)
            .ok_or_else(|| Status::permission_denied("governance token missing node fact"))?;
        let node = aisle_authz::root::parse_endpoint_id(&node_str)
            .map_err(|_| Status::permission_denied("governance token node is invalid"))?;
        let claims = verify_capability_for_peer(&raw, &self.state.root_public, &node, &revoked)
            .map_err(|e| Status::permission_denied(format!("governance token rejected: {e}")))?;
        let has_governance_right = claims.rights.iter().any(|r| {
            r.resource == "governance" || r.resource.starts_with("admin")
        });
        if !has_governance_right {
            return Err(Status::permission_denied("governance token lacks governance/admin right"));
        }
        Ok(())
    }

    fn publish_manager(&self) -> Result<Arc<crate::publish_manager::PublishManager>, Status> {
        self.state
            .publish_manager
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| Status::failed_precondition("发布编排管理器尚未在 daemon 中就绪"))
    }

    fn check_governance_proof<T>(&self, req: &Request<T>, proof_b64: &str) -> Result<(), Status> {
        self.authorize(req)?;
        let trimmed = proof_b64.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        let bytes = decode_base64_url_safe(trimmed)
            .map_err(|e| Status::permission_denied(format!("governance proof is not valid base64: {e}")))?;
        let limits = aisle_authz::AuthzLimits::strict();
        biscuit_auth::Biscuit::from_with_limits(&bytes, self.state.root_public.as_biscuit_public(), &limits.deserialization)
            .map_err(|e| Status::permission_denied(format!("governance proof failed root signature verification: {e}")))?;
        Ok(())
    }
}

fn label_kv_vec(map: &std::collections::BTreeMap<String, String>) -> Vec<String> {
    map.iter().map(|(k, v)| format!("{k}={v}")).collect()
}

fn event_matches_app(ev: &pb::WatchEvent, filter: &str) -> bool {
    if filter.is_empty() {
        return true;
    }
    match &ev.event {
        Some(pb::watch_event::Event::RevisionStatus(s)) => s.app_id == filter,
        Some(pb::watch_event::Event::Log(l)) => l.app_id == filter,
        Some(pb::watch_event::Event::CapabilityApproval(c)) => c.app_id == filter,
        Some(pb::watch_event::Event::Traffic(t)) => t.app_id == filter,
        None => false,
    }
}

#[tonic::async_trait]
impl AdminService for AdminServiceImpl {
    async fn get_status(
        &self,
        req: Request<pb::GetStatusRequest>,
    ) -> Result<Response<pb::GetStatusResponse>, Status> {
        self.authorize(&req)?;
        let now = now_unix();
        let running = self
            .state
            .instances
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|i| i.is_live(now))
            .count() as u32;
        let labels = label_kv_vec(&self.state.labels.read().unwrap_or_else(|e| e.into_inner()));
        Ok(Response::new(pb::GetStatusResponse {
            endpoint_id_hex: self.state.endpoint_id_hex.clone(),
            network_name: self.state.network_name.clone(),
            http_ingress_addr: self
                .state
                .http_ingress_addr
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            member_count: self.state.membership.live_members().len() as u32,
            running_instances: running,
            node_version: env!("CARGO_PKG_VERSION").to_string(),
            relay_urls: self.state.relay_urls.clone(),
            node_labels: labels,
            virtual_ipv6: aisle_net::routing::VirtualAddrConfig::new(self.state.virtual_prefix)
                .virtual_ipv6(self.state.endpoint_id)
                .to_string(),
            virtual_prefix_hex: format!("{:016x}", self.state.virtual_prefix),
        }))
    }

    async fn list_members(
        &self,
        req: Request<pb::ListMembersRequest>,
    ) -> Result<Response<pb::ListMembersResponse>, Status> {
        self.authorize(&req)?;
        Ok(Response::new(pb::ListMembersResponse {
            members: self.state.member_info_snapshot(),
        }))
    }

    async fn register_member(
        &self,
        req: Request<pb::RegisterMemberRequest>,
    ) -> Result<Response<pb::RegisterMemberResponse>, Status> {
        let msg = req.get_ref();
        self.check_governance_proof(&req, &msg.governance_proof_base64)?;
        let b64 = msg.member_token_base64.trim();
        if b64.is_empty() {
            return Err(Status::invalid_argument("member_token_base64 must not be empty"));
        }
        let bytes = decode_base64_url_safe(b64)
            .map_err(|e| Status::invalid_argument(format!("member_token_base64 invalid: {e}")))?;
        let node_hex = match self.state.admit_local_member_token(&bytes) {
            Ok(h) => h,
            Err(first_err) => {
                let claims = {
                    let revoked = self.state.revoked.read().unwrap_or_else(|e| e.into_inner());
                    crate::state::verify_standalone_member(&bytes, &self.state.root_public, &revoked)
                        .map_err(|e| Status::unauthenticated(format!(
                            "member token verification failed: {first_err}; local-root check: {e}"
                        )))?
                };
                let verified = crate::state::to_net_verified_member(&claims);
                self.state
                    .membership
                    .accept_verified_record(verified, &bytes, claims.node)
                    .map_err(|e| Status::permission_denied(format!("membership insert rejected: {e:?}")))?;
                let h = hex::encode(claims.node.as_bytes());
                self.state.record_member(&claims);
                h
            }
        };
        self.state.emit_log_event("aisled", format!("member_registered endpoint={node_hex}"));
        Ok(Response::new(pb::RegisterMemberResponse { endpoint_id_hex: node_hex }))
    }

    async fn revoke(
        &self,
        req: Request<pb::RevokeRequest>,
    ) -> Result<Response<pb::RevokeResponse>, Status> {
        let msg = req.get_ref();
        self.check_governance_proof(&req, &msg.governance_proof_base64)?;
        if msg.revocation_identifier.is_empty() && msg.endpoint_id_hex.trim().is_empty() {
            return Err(Status::invalid_argument("revocation_identifier or endpoint_id_hex is required"));
        }
        if !msg.revocation_identifier.is_empty() {
            {
                let mut set = self.state.revoked.write().unwrap_or_else(|e| e.into_inner());
                set.insert(&msg.revocation_identifier);
            }
            if let Some(gset) = self.state.revocation_gset.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
                if let Err(e) = gset.insert(&msg.revocation_identifier) {
                    tracing::warn!(error = %e, "insert revocation into GSet failed");
                }
            }
            let removed = self.state.membership.apply_revocation_ids([msg.revocation_identifier.clone()]);
            let mut rnodes = self.state.revoked_nodes.write().unwrap_or_else(|e| e.into_inner());
            for node in removed {
                rnodes.insert(hex::encode(node.as_bytes()));
            }
        }
        if !msg.endpoint_id_hex.trim().is_empty() {
            let hex_id = msg.endpoint_id_hex.trim().to_ascii_lowercase();
            let ep = aisle_authz::root::parse_endpoint_id(&hex_id)
                .map_err(|_| Status::invalid_argument("endpoint_id_hex is not a valid Ed25519 public key hex"))?;
            self.state.membership.revoke_endpoint(ep);
            self.state.revoked_nodes.write().unwrap_or_else(|e| e.into_inner()).insert(hex_id);
        }
        self.state.emit_log_event("aisled", format!("member_revoked endpoint={}", msg.endpoint_id_hex));
        Ok(Response::new(pb::RevokeResponse {}))
    }

    async fn grant_capability(
        &self,
        req: Request<pb::GrantCapabilityRequest>,
    ) -> Result<Response<pb::GrantCapabilityResponse>, Status> {
        let msg = req.get_ref();
        self.check_governance_proof(&req, &msg.governance_proof_base64)?;
        let cap = msg.capability.as_ref()
            .ok_or_else(|| Status::invalid_argument("missing capability request body"))?;

        let mut rights = Vec::new();
        for item in &cap.requested {
            let resource = if item.resource.trim().is_empty() { item.kind.trim() } else { item.resource.trim() };
            if resource.is_empty() {
                return Err(Status::invalid_argument("capability requested entry has empty resource"));
            }
            let ops: Vec<String> = if item.operations.is_empty() {
                vec!["read".to_string(), "write".to_string(), "*".to_string()]
            } else {
                item.operations.iter().map(|s| s.trim()).filter(|s| !s.is_empty()).map(str::to_string).collect()
            };
            for op in ops {
                rights.push(CapabilityRequest { resource: resource.to_string(), operation: op });
            }
        }
        if rights.is_empty() {
            return Err(Status::invalid_argument("at least one capability right must be requested"));
        }
        rights.sort_by(|a, b| (&a.resource, &a.operation).cmp(&(&b.resource, &b.operation)));
        rights.dedup();

        let max_ttl = MAX_CAPABILITY_TTL_SECS;
        let ttl = if cap.ttl_seconds == 0 { self.state.default_ttl_seconds } else { cap.ttl_seconds }.clamp(1, max_ttl);
        let now = now_unix();
        let expires = now.checked_add(ttl as i64).ok_or_else(|| Status::invalid_argument("TTL overflow"))?;
        let node = if cap.endpoint_id_hex.trim().is_empty() {
            self.state.endpoint_id
        } else {
            aisle_authz::root::parse_endpoint_id(cap.endpoint_id_hex.trim())
                .map_err(|_| Status::invalid_argument("endpoint_id_hex is not a valid public key hex"))?
        };
        let app_id = if !cap.app_id.trim().is_empty() {
            cap.app_id.trim().to_string()
        } else if !cap.instance_id.trim().is_empty() {
            cap.instance_id.trim().to_string()
        } else {
            "default-app".to_string()
        };
        let query = CapabilityQuery {
            rights: rights.clone(),
            node,
            app_id: app_id.clone(),
            expires_at_unix: expires,
        };
        let token = issue_capability_token(&self.state.root_key, &query)
            .map_err(|e| Status::internal(format!("capability token signing failed: {e}")))?;
        let b64 = encode_token_base64(&token)
            .map_err(|e| Status::internal(format!("capability token encoding failed: {e}")))?;
        let summary_id = if !cap.instance_id.trim().is_empty() { cap.instance_id.trim() } else { app_id.as_str() };
        self.state.insert_capability_record(summary_id, &rights, &token, expires, false);
        self.state.emit_log_event(
            &app_id,
            format!("capability_granted subject={summary_id} rights={} ttl_secs={ttl}", rights.len()),
        );

        Ok(Response::new(pb::GrantCapabilityResponse {
            capability_token_base64: b64,
            expires_at_unix: expires,
        }))
    }

    async fn revoke_capability(
        &self,
        req: Request<pb::RevokeCapabilityRequest>,
    ) -> Result<Response<pb::RevokeCapabilityResponse>, Status> {
        let msg = req.get_ref();
        self.check_governance_proof(&req, &msg.governance_proof_base64)?;
        if msg.revocation_identifier.is_empty() {
            return Err(Status::invalid_argument("revocation_identifier bytes must not be empty"));
        }
        self.state.revoked.write().unwrap_or_else(|e| e.into_inner()).insert(&msg.revocation_identifier);
        if let Some(gset) = self.state.revocation_gset.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
            if let Err(e) = gset.insert(&msg.revocation_identifier) {
                tracing::warn!(error = %e, "insert revocation into GSet failed");
            }
        }
        self.state.membership.apply_revocation_ids([msg.revocation_identifier.clone()]);
        self.state.emit_log_event("aisled", format!("capability_revoked id={}", hex::encode(&msg.revocation_identifier)));
        Ok(Response::new(pb::RevokeCapabilityResponse {}))
    }

    async fn submit_release(
        &self,
        req: Request<pb::SubmitReleaseRequest>,
    ) -> Result<Response<pb::SubmitReleaseResponse>, Status> {
        self.authorize(&req)?;
        let pm = self.publish_manager()?;
        let inner = req.into_inner();
        let reply = pm.submit_release(inner.clone()).await?;
        crate::desired_sync::record_release_success(&self.state, &inner, &reply).await;
        Ok(Response::new(reply))
    }

    async fn decide_capabilities(
        &self,
        req: Request<pb::DecideCapabilitiesRequest>,
    ) -> Result<Response<pb::DecideCapabilitiesResponse>, Status> {
        self.authorize(&req)?;
        let msg = req.into_inner();
        let request_id = msg.request_id.trim().to_string();
        let instance_id = msg.instance_id.trim().to_string();
        let app_id = msg.app_id.trim().to_string();
        if request_id.is_empty() && instance_id.is_empty() && app_id.is_empty() {
            return Err(Status::invalid_argument(
                "DecideCapabilities 需指定 request_id、instance_id 或 app_id 之一",
            ));
        }

        // 锁顺序统一：先 pending_caps，再 rejected/extra，最后 caps；任何锁都不跨 .await 持有。
        let matched: Vec<crate::state::PendingCapApproval> = {
            let mut pending = self.state.pending_caps.lock().unwrap_or_else(|e| e.into_inner());
            let keys: Vec<String> = pending
                .values()
                .filter(|item| {
                    if !request_id.is_empty() {
                        item.request_id == request_id
                    } else if !instance_id.is_empty() {
                        item.instance_id == instance_id
                    } else {
                        item.app_id == app_id
                    }
                })
                .map(|item| item.request_id.clone())
                .collect();
            keys.into_iter().filter_map(|k| pending.remove(&k)).collect()
        };

        if matched.is_empty() && !request_id.is_empty() {
            let was_rejected = {
                let rejected = self.state.rejected_cap_request_ids.lock().unwrap_or_else(|e| e.into_inner());
                rejected.contains(&request_id)
            };
            if !msg.approve && was_rejected {
                return Ok(Response::new(pb::DecideCapabilitiesResponse {}));
            }
            return Err(Status::not_found(format!(
                "未找到 request_id={request_id} 对应的待审批能力申请（可能已被处理）"
            )));
        }

        if !msg.approve {
            let ids: Vec<String> = matched.iter().map(|m| m.request_id.clone()).collect();
            if !ids.is_empty() {
                let mut rejected = self.state.rejected_cap_request_ids.lock().unwrap_or_else(|e| e.into_inner());
                for id in ids {
                    rejected.insert(id);
                }
            }
            let insts: std::collections::BTreeSet<&str> =
                matched.iter().map(|m| m.instance_id.as_str()).collect();
            self.state.emit_log_event(
                if app_id.is_empty() { "aisled" } else { app_id.as_str() },
                format!(
                    "capability_approval_denied matched={} instances={}",
                    matched.len(),
                    insts.into_iter().collect::<Vec<_>>().join(",")
                ),
            );
            return Ok(Response::new(pb::DecideCapabilitiesResponse {}));
        }

        let now = now_unix();
        let mut affected_instances = Vec::new();
        {
            let mut extras = self.state.approved_extra_rights.lock().unwrap_or_else(|e| e.into_inner());
            for item in &matched {
                let per_inst = extras.entry(item.instance_id.clone()).or_default();
                for right in &item.rights {
                    let max_ttl: u64 = if is_bare_shell_right(right)
                        || crate::net_service::is_net_l3_resource(&right.resource)
                    {
                        900
                    } else {
                        3600
                    };
                    let requested_ttl = if msg.ttl_seconds == 0 { 900 } else { msg.ttl_seconds };
                    let ttl = requested_ttl.min(max_ttl).max(1) as i64;
                    let expires = now.saturating_add(ttl);
                    per_inst.insert(
                        (right.resource.clone(), right.operation.clone()),
                        (right.clone(), expires),
                    );
                }
                if !affected_instances.contains(&item.instance_id) {
                    affected_instances.push(item.instance_id.clone());
                }
            }
        }

        // 立即为受影响实例签发一份包含新批准权限的令牌并登记 `state.caps`，
        // 使基于 `state.caps` 的本机 ACL 立即生效；客户端下一次 RenewToken 也会拿到同样权限。
        for inst_id in &affected_instances {
            let (rights, max_expires) =
                crate::runtime_service::effective_instance_rights(&self.state, inst_id, None);
            let fallback_app = matched
                .iter()
                .find(|m| &m.instance_id == inst_id)
                .map(|m| m.app_id.as_str())
                .unwrap_or(inst_id.as_str())
                .to_string();
            let token_app_id = {
                let instances = self.state.instances.read().unwrap_or_else(|e| e.into_inner());
                instances.get(inst_id).map(|r| r.app_id.clone()).unwrap_or(fallback_app)
            };
            crate::runtime_service::issue_token_for_instance(
                &self.state,
                inst_id,
                &token_app_id,
                &rights,
                max_expires,
            )
            .map_err(|st| Status::internal(format!("签发已批准实例令牌失败: {}", st.message())))?;
        }

        let log_app = if !app_id.is_empty() {
            app_id.clone()
        } else {
            matched.first().map(|m| m.app_id.clone()).unwrap_or_else(|| "aisled".to_string())
        };
        self.state.emit_log_event(
            &log_app,
            format!(
                "capability_approval_approved requests={} instances={} ttl_requested={}",
                matched.len(),
                affected_instances.join(","),
                msg.ttl_seconds
            ),
        );
        Ok(Response::new(pb::DecideCapabilitiesResponse {}))
    }

    type WatchStream = std::pin::Pin<
        Box<dyn tokio_stream::Stream<Item = Result<pb::WatchEvent, Status>> + Send + 'static>,
    >;

    async fn watch(
        &self,
        req: Request<pb::WatchRequest>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        self.authorize(&req)?;
        let filter = req.into_inner().app_id;
        let rx = self.state.events.subscribe();
        let mut initial: Vec<Result<pb::WatchEvent, Status>> = self
            .state
            .publish_manager
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|pm| pm.watch_ready_snapshot(&filter))
            .unwrap_or_default()
            .into_iter()
            .map(Ok)
            .collect();
        // 待审批能力申请也放进初始快照：`aisle app status` / TUI 审批面板可见。
        {
            let pending = self.state.pending_caps.lock().unwrap_or_else(|e| e.into_inner());
            for item in pending.values() {
                let tuples = crate::runtime_service::group_capability_tuples(&item.rights);
                let requested: Vec<pb::CapabilityRequested> = tuples
                    .into_iter()
                    .map(|(kind, resource, operations)| pb::CapabilityRequested {
                        kind,
                        resource,
                        operations,
                    })
                    .collect();
                initial.push(Ok(pb::WatchEvent {
                    event: Some(pb::watch_event::Event::CapabilityApproval(
                        pb::CapabilityApproval {
                            app_id: item.app_id.clone(),
                            developer_key_hex: String::new(),
                            requested,
                            reason: item.reason.clone(),
                            instance_id: item.instance_id.clone(),
                            request_id: item.request_id.clone(),
                        },
                    )),
                    timestamp_unix_ms: now_unix_ms(),
                }));
            }
        }
        let live = BroadcastStream::new(rx).filter_map(move |item| match item {
            Ok(ev) if event_matches_app(&ev, &filter) => Some(Ok(ev)),
            Ok(_) => None,
            Err(_) => Some(Ok(pb::WatchEvent {
                event: Some(pb::watch_event::Event::Log(pb::LogLine {
                    app_id: "aisled".to_string(),
                    service: "watch".to_string(),
                    revision_name: String::new(),
                    endpoint_id_hex: String::new(),
                    build_log: false,
                    line: "watch stream lagged; client should re-read current state".to_string(),
                })),
                timestamp_unix_ms: now_unix_ms(),
            })),
        });
        let stream = tokio_stream::iter(initial).chain(live);
        Ok(Response::new(Box::pin(stream)))
    }

    async fn ping(
        &self,
        req: Request<pb::PingRequest>,
    ) -> Result<Response<pb::PingReply>, Status> {
        self.authorize(&req)?;
        let p = req.into_inner();
        let is_local = p.target.trim().is_empty()
            || p.target == "local"
            || p.target == "self"
            || p.target == self.state.endpoint_id_hex
            || p.target == self.state.node_id;
        if !is_local {
            return Ok(Response::new(pb::PingReply {
                endpoint_id: p.target,
                rtt_ms: Vec::new(),
                errors: vec!["remote ping is not wired to an iroh dial in this slice; only local target (empty / self / node EndpointId) is supported".to_string()],
            }));
        }
        let samples = p.count.clamp(1, 20);
        let mut rtt_ms = Vec::with_capacity(samples as usize);
        for _ in 0..samples {
            let start = Instant::now();
            tokio::task::yield_now().await;
            rtt_ms.push(start.elapsed().as_secs_f64() * 1000.0);
        }
        Ok(Response::new(pb::PingReply {
            endpoint_id: self.state.endpoint_id_hex.clone(),
            rtt_ms,
            errors: Vec::new(),
        }))
    }

    async fn list_capabilities(
        &self,
        req: Request<pb::ListCapabilitiesRequest>,
    ) -> Result<Response<pb::ListCapabilitiesResponse>, Status> {
        self.authorize(&req)?;
        let filter = req.into_inner().instance_id;
        Ok(Response::new(pb::ListCapabilitiesResponse {
            tokens: self.state.list_cap_summaries(filter.trim()),
        }))
    }

    async fn publish_app(
        &self,
        req: Request<pb::AppPublishRequest>,
    ) -> Result<Response<pb::AppPublishReply>, Status> {
        self.authorize(&req)?;
        let pm = self.publish_manager()?;
        let inner = req.into_inner();
        let reply = pm.publish_app(inner.clone()).await?;
        crate::desired_sync::record_publish_success(&self.state, &inner, &reply).await;
        Ok(Response::new(reply))
    }

    async fn get_apps_status(
        &self,
        req: Request<pb::AppsStatusRequest>,
    ) -> Result<Response<pb::AppsStatusResponse>, Status> {
        self.authorize(&req)?;
        let pm = self.publish_manager()?;
        let filter = req.into_inner().app;
        Ok(Response::new(pm.get_apps_status(&filter)))
    }

    async fn rollback_app(
        &self,
        req: Request<pb::AppRollbackRequest>,
    ) -> Result<Response<pb::AppRollbackReply>, Status> {
        self.authorize(&req)?;
        let pm = self.publish_manager()?;
        let inner = req.into_inner();
        let reply = pm.rollback_app(inner.clone()).await?;
        crate::desired_sync::record_rollback_success(&self.state, &inner, &reply).await;
        Ok(Response::new(reply))
    }

    async fn down_app(
        &self,
        req: Request<pb::AppDownRequest>,
    ) -> Result<Response<pb::AppDownReply>, Status> {
        self.authorize(&req)?;
        let pm = self.publish_manager()?;
        let inner = req.into_inner();
        let reply = pm.down_app(inner.clone()).await?;
        crate::desired_sync::record_down_success(&self.state, &inner, &reply).await;
        Ok(Response::new(reply))
    }

    async fn node_label_get(
        &self,
        req: Request<pb::NodeLabelGetRequest>,
    ) -> Result<Response<pb::NodeLabelReply>, Status> {
        self.authorize(&req)?;
        let key = req.into_inner().key;
        let map = self.state.labels.read().unwrap_or_else(|e| e.into_inner());
        let labels = if key.trim().is_empty() {
            map.clone()
        } else {
            map.get(&key).map(|v| std::collections::BTreeMap::from([(key, v.clone())])).unwrap_or_default()
        };
        Ok(Response::new(pb::NodeLabelReply {
            labels: labels.into_iter().collect(),
        }))
    }

    async fn node_label_set(
        &self,
        req: Request<pb::NodeLabelSetRequest>,
    ) -> Result<Response<pb::NodeLabelReply>, Status> {
        self.authorize(&req)?;
        let body = req.into_inner();
        for k in body.labels.keys().chain(body.remove_keys.iter()) {
            if k.trim().is_empty() {
                return Err(Status::invalid_argument("node label keys must not be empty"));
            }
        }
        let snapshot = {
            let mut map = self.state.labels.write().unwrap_or_else(|e| e.into_inner());
            for rk in &body.remove_keys {
                map.remove(rk);
            }
            for (k, v) in &body.labels {
                map.insert(k.clone(), v.clone());
            }
            map.clone()
        };
        self.state.persist_labels().map_err(Status::internal)?;
        crate::desired_sync::write_local_labels_to_store(&self.state);
        self.state.desired_notify.notify_one();
        let kv = label_kv_vec(&snapshot);
        self.state.emit_log_event("aisled", format!("node_labels_updated {}", kv.join(",")));
        Ok(Response::new(pb::NodeLabelReply {
            labels: snapshot.into_iter().collect(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    use aisle_authz::{CapabilityQuery, CapabilityRequest, RootKey};
    use aisle_net::membership::Membership;
    use pb::admin_service_server::AdminServiceServer;
    use tokio_stream::wrappers::TcpListenerStream;

    use crate::config::{DaemonConfig, ResolvedConfig};

    #[tokio::test]
    async fn non_uds_transport_rejected_without_valid_governance_bearer() {
        let tmp = tempfile::tempdir().unwrap();
        let inner = DaemonConfig {
            listen_addr: "127.0.0.1:0".into(),
            admin_socket: tmp.path().join("aisled.sock"),
            data_dir: tmp.path().join("data"),
            ..DaemonConfig::default()
        };
        let cfg = ResolvedConfig {
            config_path: tmp.path().join("config.json"),
            state_dir: tmp.path().to_path_buf(),
            data_dir: tmp.path().join("data"),
            inner,
        };
        let root = RootKey::generate();
        let node_secret = iroh::SecretKey::generate();
        let state = SharedState::from_config(
            &cfg,
            root,
            node_secret,
            Arc::new(Membership::new()),
        )
        .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let server_state = state.clone();
        let handle = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(AdminServiceServer::new(AdminServiceImpl::new(server_state)))
                .serve_with_incoming_shutdown(TcpListenerStream::new(listener), async move {
                    let mut rx = rx;
                    while !*rx.borrow() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await
                .unwrap();
        });

        let ch = tonic::transport::Endpoint::try_from(format!("http://{addr}"))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let mut client = pb::admin_service_client::AdminServiceClient::new(ch);

        // 非 UDS（没有 UdsConnectInfo / SO_PEERCRED）直接访问管理接口：拒绝。
        let err = client
            .get_status(Request::new(pb::GetStatusRequest {}))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
        let err = client
            .grant_capability(Request::new(pb::GrantCapabilityRequest {
                capability: Some(pb::CapabilityRequest {
                    app_id: "x".into(),
                    instance_id: String::new(),
                    endpoint_id_hex: String::new(),
                    requested: vec![pb::CapabilityRequested {
                        kind: "kv_prefix".into(), resource: "kv:a".into(), operations: vec!["read".into()],
                    }],
                    ttl_seconds: 60,
                }),
                governance_proof_base64: String::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);

        // 携带伪造的普通能力令牌（无 governance 权限）也不放行。
        let cap_tok = issue_capability_token(
            &state.root_key,
            &CapabilityQuery {
                rights: vec![CapabilityRequest { resource: "kv:public".into(), operation: "read".into() }],
                node: state.endpoint_id,
                app_id: "user".into(),
                expires_at_unix: now_unix() + 300,
            },
        )
        .unwrap();
        let mut req = Request::new(pb::GetStatusRequest {});
        req.metadata_mut().insert(
            "authorization",
            format!("Bearer {}", encode_token_base64(&cap_tok).unwrap()).parse().unwrap(),
        );
        let err = client.get_status(req).await.unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        // 携带 root 签发的真实 governance 能力令牌则通过验证。
        let gov_tok = issue_capability_token(
            &state.root_key,
            &CapabilityQuery {
                rights: vec![CapabilityRequest { resource: "governance".into(), operation: "admin".into() }],
                node: state.endpoint_id,
                app_id: "ops".into(),
                expires_at_unix: now_unix() + 300,
            },
        )
        .unwrap();
        let mut gov_req = Request::new(pb::GetStatusRequest {});
        gov_req.metadata_mut().insert(
            "authorization",
            format!("Bearer {}", encode_token_base64(&gov_tok).unwrap()).parse().unwrap(),
        );
        let ok = client.get_status(gov_req).await.expect("governance bearer accepted");
        assert_eq!(ok.into_inner().endpoint_id_hex, state.endpoint_id_hex);

        let _ = tx.send(true);
        tokio::time::timeout(Duration::from_secs(5), handle).await.unwrap().unwrap();
    }
}
