# 网络底座全面采用 iroh，零自造传输协议

状态：已接受。

## 背景

aisle 底层确定采用 iroh。用户明确要求：有现成方案满足需要就直接用、相信成熟实现比自己的设计更好、尽可能少自创规约。本设计不在 iroh 之上叠加自造握手报文或自研多跳源路由帧。

- iroh 使用 TLS 1.3 + RFC 7250 Raw Public Key，`EndpointId`（Ed25519 公钥）直接绑定在证书公钥中，握手已证明对端持有私钥并建立端到端加密；公共或自建 relay 看不到正文。
- iroh 1.7 **不公开自定义节点 TLS verifier**；官方提供的扩展点是 `EndpointHooks`（`before_connect`/`after_handshake`）与 `ProtocolHandler` 包装。
- iroh 官方明确**不做多跳源路由**，核心模型为「打洞直连（含多路径）+ relay 中转」。

## 决策

1. **传输、加密与身份直接信任 iroh**：
   - 节点身份即 iroh `EndpointId`（Ed25519 公钥），节点密钥即 `iroh::SecretKey`。
   - 流加密、连接认证、NAT 打洞、多路径切换与 relay 回退全部交给 iroh 原生实现。
   - 撤销自研 ML-DSA 握手报文、自研可靠帧协议、自研外层重加密协议；控制与业务消息统一用标准 gRPC / Protocol Buffers（见 ADR 0003）。
2. **成员准入零自定义线协议**：
   - 成员凭证是一张 Biscuit 令牌（见 ADR 0004），本地维护 `EndpointId -> 已验证令牌` 的成员表。
   - 在官方 `EndpointHooks::after_handshake` 中检查 `conn.remote_id()` 是否在成员表中、未过期、未吊销；不在表中时只放行 `b"aisle/join/1"` ALPN。`before_connect` 同样拦截向非成员的非引导出站。
   - 吊销到达时通过 `weak_handle()` 主动关闭该成员的现有连接。
   - `b"aisle/join/1"` 承载标准 gRPC `JoinService`：新节点提交根钥预先离线签好的 Biscuit 成员令牌，服务端核对令牌 `node` 字段与已认证 `remote_id` 一致后登记成员。
3. **自建去中心化发现与中继**：
   - 基线使用 `presets::Minimal`，按需启用官方 `iroh-mdns-address-lookup`、自建 `iroh-dns-server`（Pkarr/DNS）与 `MemoryLookup`/`EndpointTicket`。
   - relay 通过 `RelayMode::Custom(RelayMap)` 只指向自有 `iroh-relay`；中继准入复用官方 `AccessControl` / `shared_token` / `access.http`。n0 公共服务仅作显式开启的可选加速。
4. **传播与内容分发直接用 iroh 官方 crate**：
   - Blob（源码 bundle、离线 vendor 包、数据库快照）走 `iroh-blobs`（`FsStore` + `BlobTicket` + BLAKE3 校验 + `RequestMode::Intercept` 权限检查）。
   - 广播通知与心跳走 `iroh-gossip`（遵守其默认 4096 字节消息上限与 90 秒内容去重规则，大内容传 `BlobTicket`）。
   - 离线增量收敛直接用 `loro` 官方 `VersionVector` 增量导出/导入机制跑在 iroh 流上的 gRPC streaming 上，**不引入 `iroh-docs`**（避免其旧 gossip/blobs 依赖锁定冲突与共享 `NamespaceSecret` 无法单独吊销的问题）。
5. **底层路径选择与多跳边界（多跳部分由 ADR 0007 细化）**：
   - 相邻两节点间的底层传输路径选择交给 iroh（直连打洞或 iroh relay 中转，由 iroh 原生处理）。
   - 成员之间跨非直连的多跳互通由组网层（`aisle-net`）内建的自动路由与逐跳转发提供（见 ADR 0007）；仍不做手工指定逐跳名单的源路由、自研评分公式或 `seen` 防环名单。
6. **加密与载体边界补充**：
   - 节点间端到端机密性由 iroh 的节点到节点 TLS 1.3 直接满足（relay 不见正文），应用无需叠加第二层自造加密封装。
   - TUN 为**可选兼容接入层**（用成熟 `tun-rs` crate，原生微服务与 SDK 不依赖 TUN/root 权限）；传输层统一使用 iroh QUIC。
   - 支持并默认利用 iroh 的 NAT 穿透与自建 relay 中转能力。

## 影响

- 自研代码量大幅缩减到标准库的接缝胶水（成员表查询钩子、Blob/Gossip 业务适配、loro 同步流桥接）。
- 密码学抗量子策略随之调整，见 ADR 0006。
