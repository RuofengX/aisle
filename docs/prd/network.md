# 组网、传输与传播底座 PRD

## 1 目标

为四类应用形态（svc、db、kv/queue、publish）提供无中心、跨公网可用、强制身份认证与加密的底层通信通道。**底层直接信任 iroh 1.7 的实现**，不自造传输握手、可靠流封装、地址票据或源路由协议。

## 2 范围与边界

- 负责：节点 `Endpoint` 生命周期、ALPN 协议路由、连接级成员准入与断开、地址发现、relay 中继配置、Blob 内容寻址分发、Gossip 广播、基于 `loro` 的离线增量补齐。
- 不负责：具体业务权限（由 S5 `aisle-authz` 和 gRPC 拦截器负责）、Raft 投票逻辑（由 S4 负责）、微服务实例发现目录的业务字段（由服务目录逻辑负责）。

## 3 iroh 基础端点与加密

- 每个 `aisled` 进程持有一个 `iroh::Endpoint`，持久化其 `SecretKey`（32 字节种子，用 `age` 加密落盘，见 `authz.md`）。公钥即 `EndpointId`，也就是该节点的节点公钥。
- 连接加密与认证完全交给 iroh 原生 QUIC/TLS 1.3（RFC 7250 Raw Public Key，`EndpointId` 绑定证书公钥）。TLS 握手已证明对端持有该私钥，天然防中间人；默认启用混合后量子套件 X25519MLKEM768。
- 节点到节点的连接是端到端加密：自建 `iroh-relay` 只转发密文，无法读取流内容。节点间传输机密性完全由 iroh 链路加密提供。
- 使用 iroh `Router` 按 ALPN 分发不同协议，实现标准 `ProtocolHandler`。

## 4 协议与 ALPN 约定

以下 ALPN 是模块间的**路由名称常量**，消息内容全部使用对应开放协议或标准 `.proto` 定义的 gRPC：

| ALPN 常量 | 用途 | 承载内容 |
| --- | --- | --- |
| `b"aisle/join/1"` | 新成员引导入网 | 标准 gRPC `JoinService`（提交 Biscuit 成员令牌） |
| `b"aisle/grpc/1"` | svc 微服务与 SDK 业务调用 | 标准 gRPC over HTTP/2（tonic），`.proto` 定义 |
| `b"aisle/redis/1"` | kv/queue 高速缓存 | 标准 Redis RESP2/RESP3 字节流 |
| `b"aisle/raft/1"` | Raft 共识 RPC（按分片路由） | 复用 openraft 官方 gRPC 示例模式的 `.proto` 与 tonic |
| `b"aisle/sync/1"` | `loro` 文档增量同步 / 吊销集对账 | `loro` 官方导出的 update 字节，用标准 gRPC streaming 承载 |
| `b"aisle/net/1"` | 组网层路由协议交换与多跳逐跳转发 | 标准 gRPC streaming（`.proto` 定义的路由更新与转发消息） |

`iroh-blobs` 与 `iroh-gossip` 使用各自官方协议的默认 ALPN（或官方 builder 提供的自定义 ALPN），不修改其线格式。

## 5 成员准入（零自定义握手报文）

不使用自定义握手消息。成员关系由「本地成员表 + `EndpointHooks` 查表」保证：

- 本地维护受保护的成员表：`EndpointId -> 已验证的 Biscuit 成员令牌（含 group、TTL、吊销状态）`。成员表初始来自本机配置/带外导入，运行中通过与在线成员的加密目录同步更新。
- 实现 iroh 官方 `EndpointHooks`（注册到 `Builder::hooks`）：
  - `after_handshake`：拿到 `conn.remote_id()` 与 ALPN。
    - 若 `remote_id` 在本地成员表中且令牌未过期、未被吊销 → 放行。
    - 若不在成员表中，但目标 ALPN 是 `b"aisle/join/1"` → 临时放行到入网引导服务（仅此一个服务可见）。
    - 其余情况立即拒绝连接。
  - `before_connect`：主动出站连接非成员且非 `join` 目标时同样拦截，避免把网络地址泄露给陌生人。
- 入网引导（`aisle/join/1`）流程：
  1. 新节点用本机持有的入网材料向引导节点的 `JoinService` 发起一次标准 gRPC 调用，参数就是它的 **Biscuit 成员令牌**（根钥持有者在离线状态下用根私钥签好）。
  2. 引导节点用 `aisle-authz` 验证令牌根签名与过期时间，检查令牌内的 `node` 字段必须等于 TLS 已认证的 `conn.remote_id()`（防拿别人令牌冒用），再查吊销集。
  3. 通过后把该成员写入本地成员表，并通过内部同步分发给其他在线成员。
- **吊销即时断开**：连接对象用 `conn.weak_handle()` 保存弱引用。吊销集更新到达时，遍历已连接连接查找 `remote_id` 属于被吊销者的条目，主动 `close` 连接并移出成员表。
- 钩子纪律：不在 `EndpointHooks` 内收发任何字节、不持 `Endpoint` 强引用；`incoming_filter` 只可用于可选的来源 IP 过滤，不当成员身份依据。

## 6 去中心化地址发现与中继

- 基线配置使用 `presets::Minimal`（不隐式连 n0 公共服务），按本地配置叠加以下官方组件：
  - 局域网发现：官方 `iroh-mdns-address-lookup`（全网统一同一版本）。
  - 自建互联网发现：官方 `iroh-dns-server`（pkarr / DNS）+ `PkarrPublisher` 与 `PkarrResolver`/`DnsAddressLookup`，服务端域名与密钥归用户网络自己持有。
  - 离线/小规模无 DNS 场景：`MemoryLookup` + 标准 `EndpointTicket` 带外分发节点地址；`EndpointTicket` 直接用 iroh-tickets 官方 crate 编解码。
  - 可选公共加速：显式配置后才开启 `presets::N0` 的公共发现或公共 relay，配置注释与 `status` 输出须明示正在使用外部公共服务。
- 中继（Relay）：
  - 节点通过 `RelayMode::Custom(RelayMap)` 只使用配置中列出的 relay。
  - 推荐在每个网络自建的公网/可达节点上运行官方 `iroh-relay`（独立进程或嵌入 `iroh_relay::server`）。
  - relay 准入复用官方能力：`AccessControl` trait、`shared_token` 或 `[access.http]` 回调（回调接口验成员令牌），吊销成员后可断开其中继会话。
  - 自建 relay 只要求公网可达或网络成员可达；relay 之间不级联串联。

## 7 组网层自动多跳逐跳路由（内建于 S2 `aisle-net`）

- **目标**：上层（`svc`、SDK 或 TUN 包入口）只指定最终目标节点（`EndpointId` 或对应虚拟 IPv6），中间经过多少个成员节点转发完全透明。
- **路由协议模型：优先采用 Babel（RFC 8966）**：
  - 在每条**已建立且通过成员准入**的邻居 iroh 连接上（专用 `b"aisle/net/1"` ALPN 的 gRPC 双向流），运行路由信息交换。路由消息使用标准 Babel 协议编码（经 `babel-protocol` 编解码）或按 `.proto` 封装的协议字段，走可靠有序流，**不塞 `iroh-gossip`**（避免 4096 字节上限与无序性导致路由震荡）。
  - 维护本地「目的节点/虚拟 IPv6 前缀 → 下一跳邻居 `EndpointId` + 标准度量 cost」路由表。
  - **度量只用标准量**：实测 RTT、丢包率（ETX）、跳数、管理员显式配置的固定链路 cost。不设计自创评分公式，不引入自创迟滞参数（协议自身的标准收敛规则按库默认配置）。非成员消息直接丢弃；成员资格吊销后其路由宣告立即失效。
- **逐跳查表转发（方案甲）**：
  - **IP 包**：包头目的地址始终为最终目标 D 的虚拟 IPv6。中间节点只做：IP `TTL` 减 1（为 0 丢弃并触发超时/不可达处理）、查本地路由表找下一跳 `EndpointId`、通过到该下一跳的 iroh 连接原样发出 IP 包。
  - **原生非 IP 流（如非 root 下的 gRPC 连接）**：S2 提供 `connect(target_endpoint_id)` 目标寻址接口；底层可直连时直接走 iroh；需要多跳时按同一张路由表选择下一跳邻居逐跳接力转发流（接力请求只带最终目标 `EndpointId` 与剩余跳数上限，每跳减一，不带中间节点列表），对上层仍是一条透明字节流。
- **加密与防伪造**：
  - 采用**逐段加密**：每一跳相邻两节点之间的流量由 iroh QUIC/TLS 1.3 加密保护。信任合法成员转发节点，不叠加 A→D 自造端到端加密信封。
  - 校验内层源地址：直连上游邻居 `conn.remote_id()` 发来的 IP 包，其源虚拟 IPv6 必须属于该上游节点本身（或本节点明确授权给它代理的地址段），防止成员节点冒充他人源地址发包。
- **与 `iroh-relay` 的关系**：`iroh-relay` 工作在底层 iroh 连接之下（纯密文中继，用于打洞失败时的传输层兜底）；S2 多跳是成员节点之间的应用/网络层转发。两者并存、互不替代。

## 8 内容分发与广播（iroh-blobs 与 iroh-gossip）

- **Blob 分发（源码包、离线依赖包、数据库快照、大文件）**：
  - 使用 `iroh-blobs` 的 `FsStore`（开启 `fs-store` feature）与 `BlobsProtocol` 注册进 `Router`。
  - 通过 BLAKE3 哈希与 `BlobTicket`（`iroh-blobs` 官方票据类型）定位与下载；下载端用 `Downloader`，下载后用 tag `pin` 防止被 GC 回收。
  - 下载权限在请求入口用 `RequestMode::Intercept` 做拦截检查，非成员或策略不允许返回官方权限中止原因。
  - 版本纪律：统一锁定与 `iroh` 1.7 兼容的 `iroh-blobs` 版本，不混用旧 0.35 线；数据库快照必须先调用数据库自带在线备份接口导出一致性文件后再放入 blobs。
- **广播 Gossip（心跳租约、变更通知、吊销提示）**：
  - 使用 `iroh-gossip`（HyParView + Plumtree）注册到 `Router`，为不同用途分独立话题与自定义 ALPN（如服务目录话题）。
  - 认识其官方限制：单条消息默认上限 **4096 字节**（全话题配置一致）；跨发送者不保证顺序；相同字节 90 秒内去重——周期性心跳需自带序号或随机 `nonce` 字段。
  - 载荷携带发送者签名（Ed25519，标准编码），验签后才更新本地状态；大内容只广播哈希与 `BlobTicket`，绝不塞大字节进 gossip。

## 9 增量同步与离线收敛（loro，不用 iroh-docs）

- 不引入 `iroh-docs`（它锁定旧版本 `iroh-gossip`/`iroh-blobs` 引发重复类型冲突，且写权限共享 `NamespaceSecret` 无法单点吊销写者）。
- 需要最终一致收敛的共享状态（成员表副本、目录配置）用 `loro` 文档：
  - 每个节点持有 `LoroDoc` 持久化文件，写入用 `LoroMap` 等容器。
  - 在线增量：本地变更触发 `subscribe_local_update`，把 `loro` 官方导出的二进制 update 通过 `aisle/sync/1` 的 gRPC streaming（或 `iroh-gossip` 小消息）推给邻居。
  - 离线补齐：重连或定期在 `aisle/sync/1` 流上交换双方 `VersionVector`，调用 `export(ExportMode::updates(&remote_vv))` 导出对方缺失增量，`import` 幂等合入。
  - `PeerID`（u64）持久化生成且不在数据回滚后复用，与节点 `EndpointId` 一一绑定。

## 10 可选 L3 IP 接入平面（aisle-vpn）与系统网络边界

> 实现形态修正（见 [ADR 0009](../adr/0009-aisle-vpn-first-aisle-app.md)）：`aisle-vpn` **不再作为核心 crate**，而是第一个一等公民 **aisle app**（`apps/aisle-vpn/`，经 `aisle app publish` 分发、由 `aisled` 以普通沙箱进程托管）。核心提供通用 L3 能力：`NetService`（`NetInfo`/`Tunnel` 双向流，挂在实例 `service.sock`，受能力令牌 `net:l3` 控制）+ `aisle/net/1` 上的 `Packet` 逐跳流 + 已实现的 `VirtualAddrConfig`/`forward_ipv6_to`/`SourcePolicy`/`BabelRouteTable`。完整设计见 [vpn-app.md](vpn-app.md)。

- 原生微服务与 SDK 默认走 S2 的加密流/多跳投递通道，不需要 TUN 和 root 权限。TUN 只是给传统 TCP/IP 软件互访的可选兼容层。
- `aisle-vpn` 是纯粹的**三层 TUN VPN**（不提供 SOCKS 代理或其它代理模式），需管理员 `setcap cap_net_admin+ep` 与本机主人显式批准（节点批准的命名沙箱 profile），未批准时 `/_/ready` 返回 503 且原因明确。
- 启用 TUN 模式时，`aisle-vpn` app 使用成熟 `tun-rs` crate 创建系统 TUN 网卡，配置 IPv6 虚拟地址 = 网络前缀（64 位）+ `EndpointId` 公钥哈希（后 64 位）。
- TUN 收到的 IP 包直接交给 S2 的多跳投递逻辑（按目的虚拟 IPv6 查 S2 路由表逐跳发送）；网络包过滤按成员令牌中的 `group` 做目的端口/协议白名单（默认拒绝），仅作粗粒度兜底。
- **严格非目标：不做系统级流量管理与网络路由接管**：
  - TUN **只用于成员节点之间的虚拟 IPv6 互通**，绝不把本机默认路由指向 TUN、不修改系统路由表做全局分流、不劫持本机访问公网的普通流量。
  - 不引入 `smoltcp` 等用户态协议栈来接管本机全局流量；`aisled` 底座也不修改宿主机防火墙/路由策略。

## 11 验收

1. 完全关闭 n0 公共服务（`presets::Minimal`），仅用自建 `iroh-relay` + 局域网 mDNS（或自建 `iroh-dns-server`）即可在跨 NAT 的 3 个节点间建立 iroh 连接。
2. 未持有效成员令牌的陌生节点连接任何业务 ALPN 均被 `after_handshake` 拒绝；连接 `aisle/join/1` 提交他人令牌（`node` 与 `remote_id` 不符）或伪造签名均被拒绝；提交正确根签名令牌后成为成员，后续业务 ALPN 正常访问。
3. 成员被吊销后，其既有连接在 10 秒内被对端主动关闭，后续新连接全部拒绝。
4. 超过 4096 字节的源码包/快照通过 `BlobTicket` 经 `iroh-blobs` 拉取成功，篡改任意字节导致 BLAKE3 校验失败；断网期间写入的 `loro` 状态在重连交换 `VersionVector` 后与对端一致。
5. 代码库中不存在自定义传输握手帧、源路由节点名单/`seen` 防环表或自研 TLS 证书验证器。
6. **多跳透明互通**：链式拓扑 A—B—C（A、C 无直连）中，非 root 运行的两个 gRPC 微服务通过目标 `EndpointId` 互调成功；IP 包逐跳 TTL 递减；人为构造环时包在 TTL 耗尽后停止转发；目标机不会把内层源 IP 属于伪造地址的包收下。
7. **系统网络不被接管**：运行 `aisled` 前后对比系统路由表与默认网关完全不变；TUN 仅承载成员节点之间的虚拟 IPv6 互通流量。

## 12 关联决策

[ADR 0001](../adr/0001-iroh-transport-substrate.md)、[ADR 0004](../adr/0004-two-layer-acl-with-biscuit.md)、[ADR 0006](../adr/0006-unified-ed25519-and-age-keys.md)、[ADR 0007](../adr/0007-multihop-hop-by-hop-routing.md)、[ADR 0008](../adr/0008-embedded-base-and-unified-app-publish.md)。
