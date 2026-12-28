# svc：分布式高可用无状态微服务 PRD

## 1 目标

让开发者用标准 Rust/gRPC 方式编写无状态微服务，部署到多台电脑上后，通过**逻辑服务名**统一寻址调用，自动完成跨机加密连接、权限校验、负载均衡、健康剔除和幂等容错。

## 2 范围与边界

- svc 实例本身是**无状态原生独立进程**：不在本地文件保存必须唯一持久的数据，业务状态外置到 `db`（持久事实）或 `kv`（高速缓存）。
- 不负责有状态数据分片共识（见 `db.md`）与源码构建生命周期（见 `publish.md`）。
- 不引入 etcd、Consul、Kubernetes 或任何外部中心注册中心。

## 3 接口标准：Protocol Buffers + tonic gRPC

- 服务接口一律用标准 **`.proto`（Protocol Buffers）** 文件定义，通过 `tonic-prost-build`（`tonic` / `tonic-prost` **0.14.x**）编译生成 Rust 客户端与服务端代码。
- **直接采用 tonic 官方生成代码**：由 `.proto` 生成类型安全接口，不额外封装自定义 RPC 宏；跨语言客户端天然可用。
- 错误返回标准 gRPC `Status` 状态码（如 `UNAUTHENTICATED`、`PERMISSION_DENIED`、`UNAVAILABLE`、`DEADLINE_EXCEEDED`、`ALREADY_EXISTS`），不用自造错误帧。

## 4 跑在 iroh 上的传输桥（薄胶水，零新线协议）

- 分配专用 ALPN `b"aisle/grpc/1"`（可按命名空间拆分子 ALPN），实现 iroh `ProtocolHandler`。
- **连接前提**：进入 gRPC 处理前，底层 iroh 连接已通过 S2 的 `EndpointHooks` 成员准入检查，对端 `remote_id()` 已确认是合法成员。
- 服务端桥接：
  - 在一条 iroh 双向流上把 `SendStream` + `RecvStream` 组合成 `Duplex` 类型：实现 tokio `AsyncRead` / `AsyncWrite`（底层直接转调 iroh 流实现的同名 tokio trait，注意用完全限定语法调用避免歧义；`poll_shutdown` 发送 QUIC FIN），并实现 tonic 的 `Connected` trait，把已认证的 `peer_endpoint_id` 放入连接的 `ConnectInfo`。
  - 把 `Duplex` 的流包装成 `Stream<Item = Result<Duplex, io::Error>>` 传给 `tonic::transport::Server::builder().serve_with_incoming(...)`。
- 客户端桥接：
  - 用 `tonic::transport::Endpoint::from_static("http://aisle.local")`（**必须是 `http://`**，因为 iroh QUIC 已完成 TLS 加密，绝不能在内部再套一层 HTTPS/TLS）调 `connect_with_connector` 或 `connect_with_connector_lazy`。
  - connector 闭包通过 iroh `Connection::open_bi()` 开一条双向流，包装成 `Duplex` 后用 `hyper_util::rt::TokioIo::new(duplex)` 返回（tonic 客户端要求 hyper 1.x 的 `rt::Read + rt::Write` trait）。
- 一条 QUIC 双向流承载一条 HTTP/2 连接，在其上复用并发 gRPC 请求流；可通过建立少量连接池降低极端丢包时的跨流阻塞。
- 不依赖锁定其他 iroh 主版本的第三方桥接 crate，桥接代码直接在 `aisle` 内基于 `iroh` 与 `tonic` 公开接口实现。

## 5 服务发现与租约目录

不用中心注册中心，由两层机制组合（都是现有标准组件的轻量拼装）：

1. **实例租约（Presence Lease）**：
   - 每个运行中的服务实例向 `aisled` 登记自己的租约：`{service_name, instance_id, endpoint_id, version, labels, capacity, seq, expires_at}`（消息结构用 `.proto` 定义）。
   - 租约由该实例的 Ed25519 密钥（或节点密钥代签并绑定实例标识）签名，防止其他成员伪造不存在的健康实例。
   - 续租节奏默认：每 **10 秒**通过 `iroh-gossip` 服务目录话题广播一次续租通知（带单调递增 `seq` 或随机 `nonce` 避免官方 90 秒重复内容去重吞掉心跳），**30 秒**未续租即过期。过期判断在**每个读取方本地**进行，不要求全网时钟毫秒级同步（过期窗口留出充分余量）。
2. **离线补齐与目录存储**：
   - 各节点本地用并发 Map（`dashmap`）维护「服务名 → 健康实例列表」，定期清理过期项。
   - 为防止新入网或刚恢复联网的节点错过广播，服务目录期望状态同时记录在一个轻量的 `loro` 目录 Map 中（存实例租约与到期时间戳），按 `network.md` 的 `loro` VersionVector 增量机制离线补齐。
3. **本地与公网入口**：
   - 局域网同二层环境可用官方 `iroh-mdns-address-lookup` 辅助发现节点，但 mDNS 记录**只作节点地址提示，不当服务健康目录**。
   - 服务调用默认使用逻辑名 `svc("service-name")` 查本地目录，解析成 `(目标节点 EndpointId, 实例标识)` 集合。

## 6 健康检查与优雅上下线

- 采用 gRPC 官方标准健康检查协议 **gRPC Health Checking Protocol**，直接用现成 crate [`tonic-health`](https://crates.io/crates/tonic-health)（`HealthServer` / `HealthReporter` 提供 `Check` 与 `Watch` RPC）。
- 实例生命周期状态：
  - 启动后先完成初始化并等 `tonic-health` 报 `SERVING`（若由 publish 托管且是 HTTP 服务则看 `/_/ready`）后，才把租约标记为可路由。
  - 本地进程异常退出：本机 `aisled` 立即从本地可路由表摘除该实例并停止给它续租，再按监管策略重启。
  - 优雅下线（滚动更新/缩容）：先把健康状态改为 `NOT_SERVING`，停止接收新连接，给在途请求最多 N 秒（默认 30s）完成处理，然后关闭连接、停止续租退出。
- 客户端可定期用 `tonic-health` 的 `Watch` 复核重要副本是否仍存活，避免租约窗口内把请求发给刚假死的实例。

## 7 客户端负载均衡与容错（Tower 正确用法）

为避免调研中验证过的 tonic/Tower 坑，SDK 内部严格遵守以下规则：

- **不使用 `Channel::balance_channel`**：tonic 的 `balance_channel` 内部硬编码走 TCP `http_connector`，会绕过我们的 iroh connector 去连 TCP！
- **正确做法**：对目录里的每个健康实例副本，用 `connect_with_connector_lazy` 各建一条 `tonic::transport::Channel`，然后用 **`tower::balance::p2c`**（two random choices，带负载感知）或薄轮询把这些 `Channel` 聚合成一个 `Service`，直接传给 `tonic-prost` 生成的泛型客户端 `FooClient::new(svc)`。目录增删实例时同步增删底层 `Channel`。
- **超时不外包给猜测**：客户端 `Endpoint` 配置 `.timeout(...)` 和 `.concurrency_limit(...)`，服务端配置 `.concurrency_limit_per_connection(...)` 与 `.load_shed()`，均用 tonic 内置配置项。
- **重试不能直接用 `tower::retry::RetryLayer`**：tonic 的 HTTP body 类型不可 `Clone`，Tower 标准 retry 中间件会因无法克隆请求体而失败。改为在 SDK 的类型化 unary 调用包装层实现重试：
  - **只对幂等方法重试**：开发者在 `.proto` 方法选项或 SDK 注册表里声明 `idempotent = true`，或者请求带标准 metadata 幂等键（约定 `x-idempotency-key`）。非幂等方法默认失败即返回，不自动重发。
  - **只对安全状态码重试**：`UNAVAILABLE`（连接失败/节点失联/未处理）、带 `Retry-After` 的 `RESOURCE_EXHAUSTED`。收到 `PERMISSION_DENIED`、`INVALID_ARGUMENT` 等业务或权限错误绝不重试。
  - **限制风暴**：使用 `tower::retry::budget::TpsBudget` 限制重试频率，重试间隔用带随机抖动的指数退避（如 50ms、100ms、200ms），所有尝试总耗时受外层统一 deadline 封顶。
  - **流式 RPC 不自动中途重连**：服务端流或双向流一旦开始接收数据后断开，直接把错误交给业务层处理，避免重复消费。
- 熔断作为后续可选项（可评估 `tower-resilience-circuitbreaker`），首版用「健康检查剔除 + 实例连续失败临时冷却（本地内存状态）」即可满足高可用需求。

## 8 权限（ACL）接入

- **客户端自动附带凭证**：SDK 从本机 `aisled` 获取当前应用实例的短时 Biscuit 能力令牌，自动放进每次 gRPC 请求的 metadata `authorization`。
- **服务端拦截器强制检查**：用 tonic `Interceptor` 在业务方法执行前拦截：
  1. 从 metadata 解析 Biscuit（失败返回 `UNAUTHENTICATED`）。
  2. 从连接的 `ConnectInfo` 取已认证的远端节点 `EndpointId` 注入 authorizer 的 `peer(...)`，核对与令牌 `node(...)` 匹配，并核对连接仍在成员有效期内。
  3. 注入本次调用的资源与方法事实（如 `service("image-gen"), method("Render")`），用 `aisle-authz` 离线执行策略 + 查吊销集 + 核对目标本机策略。
  4. 不通过返回 `PERMISSION_DENIED`；通过后将已验证 claims 写入 `request.extensions_mut()` 供业务读取。
- **性能要求**：已验证令牌按令牌哈希做短时内存缓存（缓存时间不超过令牌剩余 TTL），避免每次 RPC 重复跑完整 Datalog；验签与缓存未命中验证在异步 worker 中执行，不阻塞网络 IO 循环。

## 9 与 publish 托管 HTTP 服务的关系

svc 默认内部通信是 gRPC；同时 publish 托管的函数型应用遵守 OpenFaaS Workloads HTTP 契约（监听 `PORT` 并提供 `/_/health`、`/_/ready`）。平台网关（基于标准 HTTP 反向代理）可以把外部 HTTP 请求或 CloudEvents 转发给这些 HTTP 实例；它们之间如果互相调用，同样优先走 gRPC 标准。

## 10 验收

1. 开发者只写一个 `.proto` 文件和 Rust 业务实现即可编译出服务端与客户端，仓库中无自定义 RPC 编解码器。
2. 3 个节点各跑 1 个实例，客户端通过 `svc("demo")` 调用成功；在抓包/代理视角下流量只走 iroh 加密 QUIC 流，不直连裸 TCP 端口。
3. 杀掉其中一个实例进程：本机立即摘除、远端在租约窗口（≤30 秒）内通过心跳超时与健康检查剔除；声明为幂等的 unary 调用在 1 秒内切换到其他健康实例成功；未声明幂等的写调用失败后不自动重发。
4. 并发压测时确认没有发生 `balance_channel` 直连裸 TCP 或 Tower body clone panic；重试风暴被 `TpsBudget` 和总 deadline 有效限制。
5. 无能力令牌、令牌过期、令牌属于别的节点（`peer` ≠ `node`）或被吊销时，RPC 一律返回 `UNAUTHENTICATED` 或 `PERMISSION_DENIED`。

## 11 关联文档与决策

- 传输底座：`docs/prd/network.md`；权限：`docs/prd/authz.md`；源码构建与托管：`docs/prd/publish.md`。
- [ADR 0001](../adr/0001-iroh-transport-substrate.md)、[ADR 0004](../adr/0004-two-layer-acl-with-biscuit.md)。
