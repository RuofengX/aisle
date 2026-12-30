# aisle-svc

实现 `docs/prd/svc.md` 的实例租约、健康与可路由目录、`tower::balance::p2c` 负载均衡、
类型化 unary 幂等重试，以及 Biscuit ACL 拦截器。

## 模块与 API

- `lease`：`PresenceLease` / `SignedPresenceLease`（本 crate `proto/aisle/svc/v1/lease.proto`）、
  Ed25519 验签（`canonical_signing_bytes` 对 labels 排序后长度前缀编码，双方字节级复现）、
  `seq` 严格递增 + `nonce` 防重放、`LeaseTiming`（默认 10s 续租 / 30s 过期）、
  `LeaseDirectory`（本地过期清理、`DirectoryEvent` 广播）、`LoroLeaseSync`（loro Map + VersionVector 增量导出/导入接缝）、
  `LeaseRenewer`（后台续租与清理）。
- `health` / `directory`：`HealthController`（封装 `tonic-health` `HealthReporter`/`HealthServer`）、
  `LocalInstance`（`mark_serving` 后才入可路由表，`begin_drain` 先置 `NOT_SERVING` 再摘路由并停止续租）。
- `transport`：`Duplex`（tokio `AsyncRead + AsyncWrite`）、`ClientTransport`（按 `PeerId` 开流）、
  `ServerTransport`（入站流，带已认证对端 `PeerId`）、`PeerIo`（`tonic::transport::server::Connected` → `PeerConnectInfo`）、
  `ChannelFactory`（每副本独立 `Channel`，使用 `http://aisle.local` + 注入 connector，不套 TLS）。
  `balanced_service` 返回 `tower::balance::p2c::Balance`，`balanced_channel` 用 `tower::buffer::Buffer` 包成可克隆通道。
  **不使用 `Channel::balance_channel`。**
- `retry`：`unary_with_retry` / `unary_with_retry_and_hook`。仅当方法声明 `idempotent` 或请求带
  `x-idempotency-key` 时重试；仅重试 `UNAVAILABLE` 和带 `Retry-After` 的 `RESOURCE_EXHAUSTED`；
  使用 `tower::retry::budget::TpsBudget`、带抖动的指数退避与总 deadline（单次尝试也受剩余 deadline 封顶）。
  流式 RPC 不走此入口。
- `authz`：`AuthVerifier` trait（可注入 `aisle-authz` 实现）与内置离线 `BiscuitAuthz`
  （`DeserializationLimits` 64KiB/8 块/仅 Ed25519，`max_steps = 10_000`，`revocation_identifiers()` 原始字节查吊销，
  `peer` 与令牌 `node` 强制比对，`trusting authority` 策略与 `right` 通配）。
  `VerifiedCache` 按 `(token_hash, peer, service, method)` 缓存且不超过剩余 TTL。
  服务端 `AuthService` 自动从 URI 取服务与方法、从 `ConnectInfo` 取 `PeerConnectInfo` 并把 `VerifiedClaims` 写入扩展；
  另提供 `BiscuitInterceptor`（tonic `Interceptor`）与 `BearerTokenInterceptor`（客户端注入 `Bearer`）。
- `server`：`SvcServer` 自动挂 `tonic-health` 服务、内置并发上限与 `load_shed`，在 `ServerTransport` 上跑 tonic，
  支持 `GracefulConfig`（默认 30s）优雅下线。

## 与 `aisle-net` / `aisle-authz` / `aisle-sdk` 的集成接缝

1. **传输（`aisle-net`）**：由上层实现 `ClientTransport`（内部 `open_bi()` 包 iroh `SendStream`+`RecvStream` 为 `BoxDuplex`）
   与 `ServerTransport`（返回已认证 `remote_id()` 对应的 `PeerId` 及 `Duplex` 流）。本 crate 不直接依赖 `iroh` 或 `aisle-net`。
2. **权限（`aisle-authz`）**：默认用 `BiscuitAuthz` 纯离线验证；若上层 `aisle-authz` 提供独立验证函数，实现 `AuthVerifier` 注入即可。
   `PeerId` 为 32 字节 Ed25519 公钥（与 iroh `EndpointId` 一致），与 Biscuit `node(hex)` 的十六进制字符串比对。
3. **同步（`aisle-sync`）**：`LoroLeaseSync` 实现 `LeaseSync`（`local_vv`/`export_updates`/`import_updates`），
   可由 `aisle-sync` 用 `aisle/sync/1` gRPC 流传输 update 字节并调用 `LeaseDirectory::register` 更新本地可路由表。
4. **SDK（`aisle-sdk`）**：`ctx.svc_channel(name)` 可组合 `LeaseDirectory` + `ChannelFactory` + `balanced_channel` 与 `BearerTokenInterceptor`；
   服务端 `ctx.svc().serve` 可用 `SvcServer` + `with_auth_resource` 挂载。

## 验证

在本目录运行 `cargo test`（自带 `[workspace]` 声明与 vendored `protoc`，不依赖根 workspace）。
