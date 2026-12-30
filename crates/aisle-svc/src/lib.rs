//! aisle-svc：分布式高可用无状态微服务的 SDK/运行时基础。
//!
//! 本 crate 只包含 svc 形态自身的可复用机制：
//! - [`lease`]：Ed25519 签名的实例租约、本地过期清理与 loro 同步接缝；
//! - [`directory`]：逻辑服务目录（服务名 → 健康实例），SERVING 才可路由；
//! - [`transport`]：与 aisle-net 解耦的双工流/通道工厂抽象，以及 `tower::balance::p2c` 负载均衡；
//! - [`retry`]：类型化 unary 幂等重试（`TpsBudget` + 抖动退避 + 总 deadline）；
//! - [`authz`]：tonic `Interceptor` + 注入的 `AuthVerifier`（Bearer Biscuit、peer 绑定、TTL 缓存）；
//! - [`health`]：`tonic-health` 状态与优雅上下线。
//!
//! 具体的 `.proto` 业务接口由开发者用标准 `tonic-prost-build` 生成，本 crate 不封装 RPC 宏。

pub mod authz;
pub mod directory;
pub mod health;
pub mod lease;
pub mod retry;
pub mod server;
pub mod transport;

pub use authz::{
    AuthError, AuthInterceptorState, AuthRequest, AuthVerifier, BiscuitAuthz, BiscuitInterceptor,
    TokenProvider, VerifiedCache, VerifiedClaims,
};
pub use directory::{LocalInstance, ServiceDirectory};
pub use health::{HealthController, ServiceHealth};
pub use lease::{LeaseDirectory, LeaseRenewer, LeaseTiming, LoroLeaseSync};
pub use retry::{unary_with_retry, MethodDescriptor, RetryConfig};
pub use server::{with_auth, with_auth_resource, AuthService, SvcServer};
pub use transport::{
    balanced_channel, balanced_service, BoxDuplex, ChannelConfig, ChannelFactory, ClientTransport,
    Duplex, PeerConnectInfo, PeerId, ServerTransport,
};

/// 由 `build.rs` 生成的标准 tonic/prost 类型（`aisle.svc.v1`）。
pub mod pb {
    tonic::include_proto!("aisle.svc.v1");
}
