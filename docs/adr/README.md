# 决策记录（ADR）

以下为本项目的现行决策记录：

| ADR | 决策 |
| --- | --- |
| [0001](0001-iroh-transport-substrate.md) | 网络底座全面采用 iroh，用 `EndpointHooks` 零线协议准入（多跳自动路由另见 ADR 0007） |
| [0002](0002-raft-consensus-minimum-three-voters.md) | 共识采用 `openraft`，强一致投票成员数 >= 3，复用官方 gRPC 消息与 `hiqlite-wal` |
| [0003](0003-native-process-source-distribution.md) | 原生独立进程、Git bundle 源码分发、Cargo/`just` 沙箱构建与 Serverless 发布标准 |
| [0004](0004-two-layer-acl-with-biscuit.md) | Biscuit（Ed25519）统一承载成员凭证与能力令牌，双层 ACL 与双侧授权 |
| [0005](0005-trusted-lan-layered-architecture.md) | 分层可信局域网（S1~S7）与四类应用形态（svc / db / kv-queue / publish） |
| [0006](0006-unified-ed25519-and-age-keys.md) | 身份统一 Ed25519、静态密钥用标准 `age` 加密、发布用 Minisign |
| [0007](0007-multihop-hop-by-hop-routing.md) | 组网层内建自动路由与多跳逐跳转发（Babel 模型优先、方案甲、TTL 防环、逐段加密） |
| [0008](0008-embedded-base-and-unified-app-publish.md) | `aisled` 底座纯内嵌、单一 `aisle app publish` 入口、`gix` 优先与内嵌释放 YubiKey 插件 |
| [0009](0009-aisle-vpn-first-aisle-app.md) | aisle 生态 = 核心 + aisle apps；`aisle-vpn` 作为第一个 app，核心只提供通用 L3 逐跳能力 |
