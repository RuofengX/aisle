# 分层可信局域网架构与四类应用形态

状态：已接受。

## 背景

aisle 的本质是在不可信的真实网络之上重构一个**可信、高可用的局域网**，把网络设施（服务目录、配置元数据 KV、软件仓库）与网络服务（微服务、数据库、缓存队列）结合到一起。

架构对人不小的复杂度，必须通过**严格分层、每层对应独立 Cargo crate、用现成标准协议通信**来消化，让每一层能独立开发、测试和验收。用户同时明确指定了四类应用运行形态：`svc`、`db`、`kv`/`queue`、`publish`。

## 决策

1. **七层软件栈（S1~S7）与严格无环依赖**：
   - S1 `aisle-crypto`：哈希与密钥编码薄封装（零内部依赖）。
   - `aisle-proto`：共享 `.proto` 与 tonic-prost 生成代码（只依赖 tonic/prost）。
   - `aisle-authz`：纯离线权限与签名验证库（只依赖 `aisle-crypto`）。
   - S2 `aisle-net`：iroh 端点、ALPN、`EndpointHooks` 准入、自建 relay/discovery、`iroh-blobs`、`iroh-gossip`（依赖 `aisle-crypto`、`aisle-authz`、`aisle-proto`）。
   - S3 `aisle-sync`（loro 增量同步、GSet 吊销同步、租约心跳）与可选 `aisle-vpn`（TUN IPv6 兼容接入），均只依赖 S2 及以下。
   - S4 `aisle-raft`：`openraft` + `hiqlite-wal` + `hiqlite` `ExternalSqlite` 状态机与分片放置（依赖 `aisle-net`、`aisle-proto`、`aisle-crypto`）。
   - S6 `aisle-node`（`aisled`）与 `aisle-services`（内置网络服务微服务）：节点管家（进程监督、沙箱构建、放置调和、数据后端宿主、gRPC 控制面）与用 SDK 编写的内置网络服务。
   - S7 `aisle-sdk` 与 `aisle-cli`：面向开发者的 Rust SDK（`svc`/`db`/`kv`/`queue`/`events`/`sys`）与 CLI/`ratatui` TUI。
2. **原生服务平面与 L3 TUN 平面解耦**：原生微服务与 SDK 调用直接跑在 iroh 加密流上（无需 root/TUN 权限即可开发测试）；`aisle-vpn`（TUN/IPv6）仅为传统 TCP/IP 软件的可选兼容入口。
3. **内置网络服务自举（dogfooding）**：服务目录与名字解析、元数据 Raft KV、软件源索引全部作为普通原生微服务用 `aisle-sdk` 编写、由 `aisled` 托管，不写进核心特权代码。
4. **四类应用形态与技术协议绑定**：
   - **`svc`（高可用无状态微服务）**：`.proto` + tonic 0.14 gRPC 跑在 iroh 流上；租约目录 + `tonic-health` 健康检查 + Tower/SDK 幂等重试；无本地持久状态。
   - **`db`（分布式一致性数据库）**：`openraft` + `hiqlite-wal` + `hiqlite` `ExternalSqlite`，持久 SQL 与事务；固定逻辑槽位 + 物理分片 Raft 组（投票成员 >= 3）。
   - **`kv` 和 `queue`（高速缓存）**：讲标准 Redis RESP 协议；内嵌 `redis-protocol` + `moka` 内存模式（纯库内嵌于 `aisled`，不含 Valkey 隧道，不支持 Streams/Lua/落盘；见 ADR 0008）；定位为易失高速缓存而非持久账本。
   - **`publish`（类 Serverless CI/CD）**：Git bundle + Minisign + Cargo/`just` 沙箱构建 + Compose Spec（`x-aisle` 扩展）+ OpenFaaS HTTP 契约 + CloudEvents + Knative Revision/流量/伸缩模型。
5. **消息与控制协议一律用 Protocol Buffers `.proto`**：本机控制、节点间内部 RPC 与共享消息类型统一用 `.proto` 定义生成，不维护自造 JSON-RPC 或自定义二进制帧格式。
6. **无中心控制面**：不依赖 Kubernetes、etcd、Consul、公链或中心镜像仓库；离线公网环境用自建 `iroh-relay` 与 `iroh-dns-server` 即可闭环运行。

## 影响

- 详细分层契约与 crate 依赖白名单以 `docs/architecture/layers.md` 和 `docs/PRD.md` 为准。
- 旧 `src/` 下四层 trait 骨架属于旧结构，后续按本 ADR 的 crate 划分整体迁移替换。
