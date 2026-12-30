//! aisle 共享契约：仓库 `proto/` 下 `.proto` 经 `tonic-prost-build` 生成的
//! 类型与 gRPC 客户端/服务端桩。
//!
//! 本 crate 只做“生成代码的模块化导出”，不含任何业务逻辑或网络连接，
//! 也不手写 protobuf 编解码。模块名对应 `.proto` 的 package：
//!
//! * [`common::v1`] — 共享消息类型（能力声明、EndpointId 引用、令牌信封）。
//! * [`join::v1`] — `JoinService`：`b"aisle/join/1"` 上的新成员引导。
//! * [`admin::v1`] — `AdminService`：本机 UDS/命名管道管理控制面。
//! * [`runtime::v1`] — `RuntimeService`：每个应用实例私有 socket 的运行时接口。
//!
//! 使用方式：
//! ```ignore
//! use aisle_proto::join::v1::join_service_client::JoinServiceClient;
//! use aisle_proto::admin::v1::admin_service_server::AdminService;
//! ```

#![forbid(unsafe_code)]

/// 共享消息类型（`aisle.common.v1`）。
pub mod common {
    /// `aisle/common/v1/common.proto` 生成的类型。
    pub mod v1 {
        include!(concat!(env!("OUT_DIR"), "/aisle.common.v1.rs"));
    }
}

/// 新成员入网引导服务（`aisle.join.v1`）。
pub mod join {
    /// `aisle/join/v1/join.proto` 生成的类型与 `JoinService` 桩。
    pub mod v1 {
        include!(concat!(env!("OUT_DIR"), "/aisle.join.v1.rs"));
    }
}

/// 本机管理控制面（`aisle.admin.v1`）。
pub mod admin {
    /// `aisle/admin/v1/admin.proto` 生成的类型与 `AdminService` 桩。
    pub mod v1 {
        include!(concat!(env!("OUT_DIR"), "/aisle.admin.v1.rs"));
    }
}

/// 应用实例运行时接口（`aisle.runtime.v1`）。
pub mod runtime {
    /// `aisle/runtime/v1/runtime.proto` 生成的类型与 `RuntimeService` 桩。
    pub mod v1 {
        include!(concat!(env!("OUT_DIR"), "/aisle.runtime.v1.rs"));
    }
}

/// 分布式一致性数据库（`aisle.db.v1`）。
pub mod db {
    pub mod v1 {
        include!(concat!(env!("OUT_DIR"), "/aisle.db.v1.rs"));
    }
}

/// 本机节点受控能力（`aisle.sys.v1`）。
pub mod sys {
    pub mod v1 {
        include!(concat!(env!("OUT_DIR"), "/aisle.sys.v1.rs"));
    }
}

/// 通用 L3 虚拟网络能力（`aisle.net.v1`）：实例数据面 `NetService`。
pub mod net {
    pub mod v1 {
        include!(concat!(env!("OUT_DIR"), "/aisle.net.v1.rs"));
    }
}

#[cfg(test)]
mod db_sys_tests {
    use prost::Message;

    #[test]
    fn db_and_sys_service_messages_and_servers_compile() {
        use crate::db::v1::{DbValue, ExecuteRequest, QueryConsistency, db_value::Value};
        let req = ExecuteRequest {
            database: "orders".into(),
            sql: "INSERT INTO t VALUES (?1)".into(),
            params: vec![DbValue { value: Some(Value::TextValue("o-1".into())) }],
            request_id: "018f0000-0000-7000-8000-000000000001".into(),
            tx_id: String::new(),
        };
        let bytes = req.encode_to_vec();
        assert_eq!(ExecuteRequest::decode(bytes.as_slice()).unwrap(), req);
        assert_eq!(QueryConsistency::Linearizable as i32, 1);

        use crate::sys::v1::{ExecRequest, PeerInfoResponse};
        let er = ExecRequest { program: "/usr/bin/true".into(), args: vec![], timeout_ms: 1000 };
        assert_eq!(ExecRequest::decode(er.encode_to_vec().as_slice()).unwrap(), er);
        let info = PeerInfoResponse { node: "ab".into(), online: true, arch: "x86_64".into(), labels: vec![], rtt_micros: 10 };
        assert!(PeerInfoResponse::decode(info.encode_to_vec().as_slice()).unwrap().online);
    }
}

#[cfg(test)]
mod tests {
    use prost::Message;
    use tonic::codegen::Service;

    #[test]
    fn join_messages_prost_roundtrip_and_service_paths() {
        use crate::join::v1::{JoinRequest, JoinResponse};
        let req = JoinRequest {
            member_token_base64: "QUJD".to_string(),
            display_name: "node-1".to_string(),
        };
        let encoded = req.encode_to_vec();
        let decoded = JoinRequest::decode(encoded.as_slice()).unwrap();
        assert_eq!(decoded, req);

        let resp = JoinResponse {
            endpoint_id_hex: "ab".repeat(32),
            known_members: 3,
        };
        let decoded_resp = JoinResponse::decode(resp.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded_resp.known_members, 3);

        // tonic server service 生成的 gRPC 路由路径是标准 /package.Service/Method。
        let server = crate::join::v1::join_service_server::JoinServiceServer::new(DummyJoin);
        let service: &dyn std::any::Any = &server;
        assert!(
            service
                .downcast_ref::<crate::join::v1::join_service_server::JoinServiceServer<DummyJoin>>(
                )
                .is_some()
        );
    }

    #[test]
    fn admin_and_runtime_contract_types_exist_and_serialize() {
        use crate::admin::v1::{RevisionPhase, RevisionStatus, WatchEvent, watch_event::Event};
        use crate::runtime::v1::RegisterInstanceRequest;

        let ev = WatchEvent {
            event: Some(Event::RevisionStatus(RevisionStatus {
                app_id: "demo".to_string(),
                service: "api".to_string(),
                revision_name: "rev-1".to_string(),
                endpoint_id_hex: "00".repeat(32),
                phase: RevisionPhase::Ready as i32,
                progress_percent: 100,
                source_hash_hex: "ab".repeat(32),
                desired_replicas: 3,
                ready_replicas: 3,
                healthy: true,
                restart_count: 0,
                cpu_millis: 10,
                memory_bytes: 1024,
                failure_reason: String::new(),
            })),
            timestamp_unix_ms: 1_800_000_000_000,
        };
        let decoded = WatchEvent::decode(ev.encode_to_vec().as_slice()).unwrap();
        match decoded.event.unwrap() {
            Event::RevisionStatus(s) => {
                assert_eq!(s.phase, RevisionPhase::Ready as i32);
                assert_eq!(s.desired_replicas, 3);
            }
            _ => panic!("expected RevisionStatus oneof"),
        }

        let r = RegisterInstanceRequest {
            app_id: "demo".into(),
            instance_id: "inst-1".into(),
            service_name: "api".into(),
            revision_name: "rev-1".into(),
            requested_capabilities: vec!["kv:session:*".into()],
            placements: vec![],
            labels: vec!["gpu=false".into()],
        };
        assert_eq!(
            RegisterInstanceRequest::decode(r.encode_to_vec().as_slice()).unwrap(),
            r
        );

        // 编译期确认服务端 trait、客户端和 Service 路由常量可用。
        let _client_ctor: fn(
            tonic::transport::Channel,
        )
            -> crate::admin::v1::admin_service_client::AdminServiceClient<
            tonic::transport::Channel,
        > = crate::admin::v1::admin_service_client::AdminServiceClient::new;
        let _rt_client_ctor: fn(tonic::transport::Channel) -> crate::runtime::v1::runtime_service_client::RuntimeServiceClient<tonic::transport::Channel> = crate::runtime::v1::runtime_service_client::RuntimeServiceClient::new;
        let _server_ctor: fn(
            DummyAdmin,
        )
            -> crate::admin::v1::admin_service_server::AdminServiceServer<
            DummyAdmin,
        > = crate::admin::v1::admin_service_server::AdminServiceServer::new;
        let _rt_server_ctor: fn(DummyRuntime) -> crate::runtime::v1::runtime_service_server::RuntimeServiceServer<DummyRuntime> = crate::runtime::v1::runtime_service_server::RuntimeServiceServer::new;

        // Service 类型满足 tower Service。
        fn assert_tower_service<S, B>()
        where
            S: Service<tonic::codegen::http::Request<B>>,
        {
        }
        let _ = assert_tower_service::<
            crate::admin::v1::admin_service_server::AdminServiceServer<DummyAdmin>,
            tonic::body::Body,
        >;
    }

    #[tonic::async_trait]
    impl crate::join::v1::join_service_server::JoinService for DummyJoin {
        async fn join(
            &self,
            _request: tonic::Request<crate::join::v1::JoinRequest>,
        ) -> Result<tonic::Response<crate::join::v1::JoinResponse>, tonic::Status> {
            Ok(tonic::Response::new(crate::join::v1::JoinResponse {
                endpoint_id_hex: "00".repeat(32),
                known_members: 1,
            }))
        }

        async fn handshake(
            &self,
            _request: tonic::Request<crate::join::v1::JoinHandshakeRequest>,
        ) -> Result<tonic::Response<crate::join::v1::JoinHandshakeResponse>, tonic::Status>
        {
            Ok(tonic::Response::new(
                crate::join::v1::JoinHandshakeResponse {
                    network_name: "test".into(),
                    endpoint_id_hex: "00".repeat(32),
                    max_token_bytes: 65536,
                },
            ))
        }
    }

    struct DummyJoin;
    struct DummyAdmin;
    struct DummyRuntime;

    #[tonic::async_trait]
    impl crate::admin::v1::admin_service_server::AdminService for DummyAdmin {
        async fn get_status(
            &self,
            _: tonic::Request<crate::admin::v1::GetStatusRequest>,
        ) -> Result<tonic::Response<crate::admin::v1::GetStatusResponse>, tonic::Status> {
            Ok(tonic::Response::new(Default::default()))
        }
        async fn list_members(
            &self,
            _: tonic::Request<crate::admin::v1::ListMembersRequest>,
        ) -> Result<tonic::Response<crate::admin::v1::ListMembersResponse>, tonic::Status> {
            Ok(tonic::Response::new(Default::default()))
        }
        async fn register_member(
            &self,
            _: tonic::Request<crate::admin::v1::RegisterMemberRequest>,
        ) -> Result<tonic::Response<crate::admin::v1::RegisterMemberResponse>, tonic::Status>
        {
            Ok(tonic::Response::new(Default::default()))
        }
        async fn revoke(
            &self,
            _: tonic::Request<crate::admin::v1::RevokeRequest>,
        ) -> Result<tonic::Response<crate::admin::v1::RevokeResponse>, tonic::Status> {
            Ok(tonic::Response::new(Default::default()))
        }
        async fn grant_capability(
            &self,
            _: tonic::Request<crate::admin::v1::GrantCapabilityRequest>,
        ) -> Result<tonic::Response<crate::admin::v1::GrantCapabilityResponse>, tonic::Status>
        {
            Ok(tonic::Response::new(Default::default()))
        }
        async fn revoke_capability(
            &self,
            _: tonic::Request<crate::admin::v1::RevokeCapabilityRequest>,
        ) -> Result<tonic::Response<crate::admin::v1::RevokeCapabilityResponse>, tonic::Status>
        {
            Ok(tonic::Response::new(Default::default()))
        }
        async fn submit_release(
            &self,
            _: tonic::Request<crate::admin::v1::SubmitReleaseRequest>,
        ) -> Result<tonic::Response<crate::admin::v1::SubmitReleaseResponse>, tonic::Status>
        {
            Ok(tonic::Response::new(Default::default()))
        }
        async fn decide_capabilities(
            &self,
            _: tonic::Request<crate::admin::v1::DecideCapabilitiesRequest>,
        ) -> Result<tonic::Response<crate::admin::v1::DecideCapabilitiesResponse>, tonic::Status>
        {
            Ok(tonic::Response::new(Default::default()))
        }

        async fn ping(&self, _: tonic::Request<crate::admin::v1::PingRequest>) -> Result<tonic::Response<crate::admin::v1::PingReply>, tonic::Status> { Ok(tonic::Response::new(Default::default())) }
        async fn list_capabilities(&self, _: tonic::Request<crate::admin::v1::ListCapabilitiesRequest>) -> Result<tonic::Response<crate::admin::v1::ListCapabilitiesResponse>, tonic::Status> { Ok(tonic::Response::new(Default::default())) }
        async fn publish_app(&self, _: tonic::Request<crate::admin::v1::AppPublishRequest>) -> Result<tonic::Response<crate::admin::v1::AppPublishReply>, tonic::Status> { Ok(tonic::Response::new(Default::default())) }
        async fn get_apps_status(&self, _: tonic::Request<crate::admin::v1::AppsStatusRequest>) -> Result<tonic::Response<crate::admin::v1::AppsStatusResponse>, tonic::Status> { Ok(tonic::Response::new(Default::default())) }
        async fn rollback_app(&self, _: tonic::Request<crate::admin::v1::AppRollbackRequest>) -> Result<tonic::Response<crate::admin::v1::AppRollbackReply>, tonic::Status> { Ok(tonic::Response::new(Default::default())) }
        async fn down_app(&self, _: tonic::Request<crate::admin::v1::AppDownRequest>) -> Result<tonic::Response<crate::admin::v1::AppDownReply>, tonic::Status> { Ok(tonic::Response::new(Default::default())) }
        async fn node_label_get(&self, _: tonic::Request<crate::admin::v1::NodeLabelGetRequest>) -> Result<tonic::Response<crate::admin::v1::NodeLabelReply>, tonic::Status> { Ok(tonic::Response::new(Default::default())) }
        async fn node_label_set(&self, _: tonic::Request<crate::admin::v1::NodeLabelSetRequest>) -> Result<tonic::Response<crate::admin::v1::NodeLabelReply>, tonic::Status> { Ok(tonic::Response::new(Default::default())) }
        type WatchStream = std::pin::Pin<
            Box<
                dyn tonic::codegen::tokio_stream::Stream<
                        Item = Result<crate::admin::v1::WatchEvent, tonic::Status>,
                    > + Send,
            >,
        >;
        async fn watch(
            &self,
            _: tonic::Request<crate::admin::v1::WatchRequest>,
        ) -> Result<tonic::Response<Self::WatchStream>, tonic::Status> {
            Ok(tonic::Response::new(Box::pin(
                tonic::codegen::tokio_stream::empty(),
            )))
        }
    }

    #[tonic::async_trait]
    impl crate::runtime::v1::runtime_service_server::RuntimeService for DummyRuntime {
        async fn register_instance(
            &self,
            _: tonic::Request<crate::runtime::v1::RegisterInstanceRequest>,
        ) -> Result<tonic::Response<crate::runtime::v1::RegisterInstanceResponse>, tonic::Status>
        {
            Ok(tonic::Response::new(Default::default()))
        }
        async fn renew_token(&self, _: tonic::Request<crate::runtime::v1::RenewTokenRequest>) -> Result<tonic::Response<crate::runtime::v1::RenewTokenResponse>, tonic::Status> { Ok(tonic::Response::new(Default::default())) }
        async fn open_channel(&self, _: tonic::Request<crate::runtime::v1::OpenChannelRequest>) -> Result<tonic::Response<crate::runtime::v1::OpenChannelResponse>, tonic::Status> { Ok(tonic::Response::new(Default::default())) }
        async fn renew_capability(
            &self,
            _: tonic::Request<crate::runtime::v1::RenewCapabilityRequest>,
        ) -> Result<tonic::Response<crate::runtime::v1::RenewCapabilityResponse>, tonic::Status>
        {
            Ok(tonic::Response::new(Default::default()))
        }
        async fn heartbeat(
            &self,
            _: tonic::Request<crate::runtime::v1::HeartbeatRequest>,
        ) -> Result<tonic::Response<crate::runtime::v1::HeartbeatResponse>, tonic::Status> {
            Ok(tonic::Response::new(Default::default()))
        }
        async fn report_health(
            &self,
            _: tonic::Request<crate::runtime::v1::ReportHealthRequest>,
        ) -> Result<tonic::Response<crate::runtime::v1::ReportHealthResponse>, tonic::Status>
        {
            Ok(tonic::Response::new(Default::default()))
        }
        async fn resolve_service(
            &self,
            _: tonic::Request<crate::runtime::v1::ResolveServiceRequest>,
        ) -> Result<tonic::Response<crate::runtime::v1::ResolveServiceResponse>, tonic::Status>
        {
            Ok(tonic::Response::new(Default::default()))
        }
    }
}
