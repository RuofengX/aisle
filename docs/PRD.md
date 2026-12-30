# aisle 产品需求文档

本文是 aisle 的产品总册。
领域词汇以 [CONTEXT.md](../CONTEXT.md) 为准；关键取舍见 [ADR 索引](adr/README.md)；分层契约见 [分层架构文档](architecture/layers.md)。

## 1 定位

**aisle 是一套「共识 / 组网 / ACL / 加密」技术底座 + Rust 编程 SDK，它在不可信的真实网络之上重构一个可信、高可用的局域网，把网络设施和网络服务结合在一起。**

- 传统程序在一台电脑上运行，只能使用本机资源。
- aisle 的程序是运行在各台电脑上的**原生 Rust 独立进程**，通过 Rust SDK 与统一寻址使用多台电脑的网络、数据、缓存与算力；它能做什么，由**能力令牌（ACL）与每台电脑的本机策略**共同决定。
- 传统局域网里的「网络设施」——服务发现与名字目录、元数据配置 KV、软件源仓库——在 aisle 里不是特权内核模块，而是**用同一套 SDK 编写的内置微服务**，与用户应用跑在同样的进程模型、权限与通信标准上。

## 2 最高设计原则

### 2.1 复用成熟实现，尽可能少自创规约

这是 aisle 技术选型的第一原则：

1. **相信 iroh 的实现**：底层网络身份、加密连接、NAT 穿透、中继、多路径、内容寻址分发与广播 Gossip 直接采用 iroh 1.7 及其生态官方 crate，不在上面叠自造握手报文或自造 TLS 验证器；成员间非直连的多跳互通由组网层自动逐跳路由透明完成（见 ADR 0007），不做手工源路由。
2. **能用开放标准就不另造格式**：
   - RPC 与控制接口：标准 **gRPC / Protocol Buffers**（`tonic`）。
   - 高速缓存与队列接口：标准 **Redis RESP2/RESP3** 公开协议。
   - 源码包与历史：**Git bundle / Git 仓库**标准格式。
   - 令牌与权限：**Biscuit** 标准令牌（Datalog 策略）。
   - 密钥文件加密：**age v1** 标准加密格式。
   - 发布签名：**Minisign** 标准签名格式。
   - 函数托管接口：**OpenFaaS Workloads HTTP** 契约。
   - 事件信封：**CloudEvents v1.0.2**（CNCF 标准）。
   - 生命周期与灰度：借 **Knative Serving** 的 Revision / traffic / min-scale 模型（不引入 Kubernetes）。
   - 编排文件：标准 **Compose Spec `compose.yaml`** 子集 + 官方允许的 `x-aisle` 扩展字段。
3. **只为「接缝」写薄胶水代码**：例如把 iroh 的 QUIC 双向流适配成 tonic 的流输入，或把 `openraft` 的 `RaftNetworkV2` 接口桥到 iroh 连接上。胶水代码只做类型转换与转发，不定义新的网络协议。

### 2.2 去中心化、无中心控制面

- 节点地位平等，任何节点都可转发、存储、传播和提供计算；运行不依赖中心协调服务器、Kubernetes、公链或外部数据库。
- 自建发现与中继（`iroh-dns-server` / Pkarr、局域网 mDNS、自有 `iroh-relay`）即可组成完整闭环；n0 的公共发现与中继只作为显式开启的可选加速项，可在配置中完全关闭。
- 热路径（gRPC 调用、缓存读写、文件传输、ACL 验签、CRDT 合并）全部本地或点对点完成，不经过共识投票。
- 共识（Raft）只用于强一致数据分片与元数据，且限定在参与该分片的小投票组内。

### 2.3 权限与安全底线

- **网络可达不等于有权限**：底层连接先过成员准入，具体每个方法、每个 key、每个目录的操作还要过应用层能力 ACL。
- **双侧授权**：一次跨机调用的生效权限 = 调用方所持能力令牌允许的权限 ∩ 目标电脑本机策略允许的权限。本机主人永远有一票否决权。
- **进程隔离**：应用以原生独立进程运行，不进入 `aisled` 内存空间；构建代码和运行代码都在受限沙箱与低权限用户下执行。
- **密钥角色分离**：网络根钥、节点 Endpoint 密钥、开发者发布钥、应用实例密钥各自独立生成，绝不共用私钥。

## 3 四类分布式应用形态

aisle 的应用运行时明确划分为四类，由 SDK 统一提供访问入口：

| 形态 | 定位 | 对外/线协议标准 | 核心引擎与底座 | 一致性与容错模型 | 数据持久性 |
| --- | --- | --- | --- | --- | --- |
| **svc** | 分布式高可用无状态微服务 | `.proto` + gRPC（tonic）；兼容 OpenFaaS HTTP 入口 | iroh QUIC 流 + Tower 负载均衡 + 租约目录 + `tonic-health` | 多副本跨节点放置；实例租约过期自动剔除；客户端对幂等调用做带退避的安全重试 | 实例本身无持久状态；状态外置到 `db` 或 `kv` |
| **db** | 分布式一致性数据库（事实数据源） | 参数化 SQL（gRPC `DbService`），底层状态机内嵌 SQLite | `openraft` 0.10 + `hiqlite-wal` + `hiqlite` `ExternalSqlite` | 固定逻辑槽位分片 + 每分片 **>=3 投票成员**的 Raft；过半在线即可读写；少数派分区拒绝强一致写 | 持久化 WAL + SQLite 文件，是系统的事实数据源 |
| **kv 和 queue** | 高速缓存（内存键值与轻量队列） | Redis **RESP2/RESP3** 公开协议 | `redis-protocol` 解析 + `moka` 内存引擎（纯库内嵌于 `aisled`，不支持 Streams/Lua/落盘） | 按 key/队列名一致性哈希定位节点；容量上限 + TTL/LRU 淘汰；故障可重建或重放，不承诺跨节点持久副本 | **易失内存缓存**：可能因节点宕机丢失，持久事实必须落 `db` |
| **publish** | 类 Serverless 的 CI/CD 范式 | Git bundle + Minisign + Cargo/`just` + Compose Spec + OpenFaaS HTTP + CloudEvents + Knative 生命周期 | `iroh-blobs` 源码分发 + 沙箱构建 + `aisled` 进程托管与路由网关 | 不可变 `Revision`；`traffic` 百分比灰度；构建/就绪失败保留旧版本；`min-scale`/`max-scale` 弹性伸缩（支持 scale-to-zero 缓冲唤醒） | 源码历史与每个 `Revision` 目录不可变保留；发布描述有签名可审计 |

四者的关系（**`aisle-vpn` 等 app 与这些形态的关系见 §3.5**）：**`publish` 负责把代码构建并部署成运行着的 `svc`（或带状态的组合服务）；`svc` 在运行中通过统一寻址调用 `db`（持久事实）和 `kv`/`queue`（高速缓存与异步队列）；所有跨机访问统一由底座提供加密连接与 Biscuit 权限控制。**

> **应用场景示例（普通 `aisle app`，不是内核功能）**：比如一个「出口代理」场景，可以用普通应用的方式实现——写一个监听本机回环端口的用户态 SOCKS5 程序，再加一个用 `aisle-sdk` 编写、部署在有公网出口的成员节点上的 `exit-svc` 微服务，通过 `aisle app publish` 像其他应用一样发布、扩缩容和授予 Biscuit 权限。它只是基于底座 `svc` 能力搭建的一个**普通应用示例**，不进 `aisled` 内核、不占用平台专用内核命令、也不是系统级流量管理。

## 3.5 aisle 生态：aisle 核心 + aisle apps

aisle 只交付两样东西：**aisle 核心**与**各种 aisle app**。

- **aisle 核心**（`aisled` 及 S1~S7 基础 crate）：只提供所有应用共享的通用底座——组网与加密连接、成员准入、Babel 自动多跳、Raft/SQL、内嵌缓存队列、ACL/能力令牌、发布与沙箱进程监管。**核心不内置任何具体业务功能**；需要新能力时，优先以核心的通用契约暴露给应用，而不是把产品塞进核心。
- **aisle app**：用 `aisle-sdk` 编写、经 `aisle app publish` 发布的原生 Rust 独立进程；与用户应用同等的进程模型、沙箱与能力令牌。服务目录、软件源仓库等内置网络服务同样是 app。
- **第一个一等公民 aisle app 是 `aisle-vpn`**（设计稿见 [vpn-app.md](prd/vpn-app.md) 与 [ADR 0009](adr/0009-aisle-vpn-first-aisle-app.md)）：让未改代码的传统 TCP/IP 程序通过虚拟 IPv6 与其它成员节点互通。它是纯粹的**三层 TUN VPN**（不提供 SOCKS 代理、不做用户态 TCP 栈），需管理员 `setcap cap_net_admin+ep` 与本机主人显式批准（`CAP_NET_ADMIN`）；核心只提供通用的 `NetService` 隧道与逐跳 IPv6 转发能力，TUN 设备、端口策略、用户态交互全部在 app 里。

## 4 分层架构与模块边界

采用 S1~S7 七层软件栈（S 编号与网络 OSI 的 L3 无关），每层对应独立 Cargo crate 并严格限制内部依赖：

| 层 | 模块 / crate | 职责 | 直接采用的现成实现 |
| --- | --- | --- | --- |
| S1 | `aisle-crypto` | 哈希（BLAKE3）、密钥编码、签名/验签工具薄封装 | `iroh` 密钥类型、`ed25519-dalek`、`blake3`、`biscuit-auth`、`minisign` |
| S2 | `aisle-net` | iroh 端点管理、ALPN 路由、`EndpointHooks` 成员准入、自建 relay/发现、Blob 与广播通道 | `iroh` 1.7、`iroh-blobs`、`iroh-gossip`、自建 `iroh-relay` / `iroh-dns-server` |
| S3 | `aisle-sync` | 协同状态增量同步（loro）、吊销集同步（GSet）、心跳目录 | `loro`、`crdts` |
| S4 | `aisle-raft` | Raft 组宿主、分片映射、强一致 KV/SQL 状态机；`voters>=3` 强制校验 | `openraft` 0.10、`hiqlite-wal`、`hiqlite`（`external-state-machine`）、`jumphash` |
| S5 | `aisle-authz` | 成员令牌与能力令牌离线验证、衰减与吊销检查、开发者发布钥信任、本机策略匹配 | `biscuit-auth` 7.1、`minisign-verify`、`age` 0.13 |
| S6 | `aisle-node`（`aisled`）+ `aisle-services` | 进程拉起监管、沙箱构建、放置调和、数据后端宿主、gRPC 管理与能力接口；内置网络服务（目录、元数据 KV、软件源） | `tonic`、`interprocess`、`landlock`、`seccompiler`、`caps`、`moka` |
| S7 | `aisle-sdk` + `aisle-cli` | Rust 编程 SDK（`svc`/`db`/`kv`/`queue`/`events`/`sys`）、`aisle` CLI、Compose 解析与 `ratatui` TUI | `tonic`、`redis` crate、`cloudevents-sdk`、`serde_yaml`、`ratatui` |

消息与控制格式统一用 **Protocol Buffers `.proto`** 定义并用 `tonic-prost-build` 编译生成，不维护自造二进制信封。详细 crate 依赖白名单见 [分层架构文档](architecture/layers.md)。

## 5 身份、加密与共识总则

- **统一 Ed25519**：节点身份直接使用 iroh `EndpointId`（Ed25519 公钥）；成员凭证是一张由网络根钥（独立 Ed25519 密钥对）签发的 **Biscuit** 令牌。详细见 [身份与权限](prd/authz.md) 和 [ADR 0006](adr/0006-unified-ed25519-and-age-keys.md)。
- **抗量子与密钥保护**：传输防「先存后解」由 iroh 默认的混合后量子密钥交换（X25519MLKEM768）承担；静态根钥与种子文件用 `age` 0.13（`age1pq` 混合后量子 recipient 或 scrypt 口令）加密保存；确有长期抗量子归档需求的发布物可选 Minisign 标准 `SLH-DSA` 算法。
- **组网层自动多跳与底座纯内嵌**：上层只指定目标节点，多跳查表转发对应用透明（见 [ADR 0007](adr/0007-multihop-hop-by-hop-routing.md)）；`aisled` 底座自身的组网、路由、`db`、缓存全部用内嵌 Rust 库实现，不为它们拉起外部守护进程子进程（见 [ADR 0008](adr/0008-embedded-base-and-unified-app-publish.md)）。
- **Raft 与 `voters >= 3` 硬约束**：网络允许 1~2 台节点建网、互访和使用弱一致功能；但任何声明为强一致的 Raft 组在初始化与成员变更时必须满足**投票成员数 >= 3**（learner 不计入票数），否则直接报错拒绝。本机开发用 `aisle dev` 自动拉起 3 进程模拟集群。详细见 [ADR 0002](adr/0002-raft-consensus-minimum-three-voters.md)。

## 6 工具链与依赖基线

- Rust 工具链基线 **>= 1.95**（`hiqlite` 0.17、`hiqlite-wal` 0.17 等依赖的最低要求）。`trim-paths` 在 Cargo >= 1.101 才稳定，作为可选优化项，不作首期硬依赖。
- 全 workspace 锁定同一 `iroh` 1.x 主版本线，并锁定与之兼容的 `iroh-blobs` / `iroh-gossip` 版本组合。不引入依赖旧版 iroh 的第三方桥（如旧 `tonic-iroh-transport`、`iroh-docs` 锁定旧 gossip/blobs 的问题）。

## 7 非目标

- 公链、代币、质押激励、智能合约世界账本；需要链结算的外部业务可通过标准 HTTP 桥接自行对接。
- 自研共识算法、自研 SQL 引擎、自研 RPC 或队列线协议、自研加密原语或自造证书格式。
- 源节点手工指定 A→B→C→D 逐跳名单的源路由（source routing）、自研路径评分/迟滞公式；自动多跳由组网层逐跳查表完成。
- 系统级流量管理与网络路由接管：接管本机默认路由、修改系统路由表做全局分流、TUN 全局流量劫持、用 `smoltcp` 等用户态协议栈接管本机全局流量等。
- 依赖 Kubernetes、etcd、Consul 等外部中心基础设施运行。
- 匿名网络、流量混淆或洋葱路由；成员与转发节点可见必要的连接元信息。
- 兼容 GitHub Actions 全量表达式与 action 生态；构建步骤只认 `justfile` / Cargo 命令标准。
- 给普通应用默认开启裸 shell 或 root 权限。

## 8 整体验收场景

1. **完全自建去中心化组网**：不配置任何 n0 公共服务地址，仅用 1 个自建 `iroh-relay` 与局域网发现/自建 DNS，3 台电脑完成建网与 Biscuit 成员入网；陌生人无法建立成员连接；成员吊销后现有连接被主动断开、新连接被拒绝。
2. **svc 无状态高可用**：3 节点运行同一 `.proto` 定义的 gRPC 微服务各 1 副本。跨机调用成功；杀掉其中 1 个进程后，租约过期自动从目录剔除，幂等请求自动切换到健康副本完成，非幂等请求不被盲目重复执行。
3. **db 一致性数据库**：3 个 voter 的分片写入数据后强一致读返回最新结果；宕机 1 个 voter 读写正常；离线到只剩 1 个 voter 时强一致写明确失败且不脑裂；尝试把 voter 缩到 2 个被硬校验拒绝；进程重启后数据从 WAL/SQLite 完整恢复。
4. **kv/queue 高速缓存**：未修改的 Rust `redis` 客户端经 iroh 流直连（或本地代理）以及 `redis-cli` 能完成握手、`SET/GET/SETEX/EXPIRE/HSET/HGET` 与基础队列出入队；无权限成员或越界 key 前缀被拒绝。
5. **publish 类 Serverless CI/CD 全流程**：开发者执行 `aisle app publish` 发布一个包含 `svc`（HTTP/gRPC 服务）并绑定 `db` 与 `kv` 的 `compose.yaml`（含 `x-aisle` 声明）。源码 `git bundle` 经 `iroh-blobs` 分发，目标节点验证 Minisign 签名与开发者信任后沙箱构建出不可变 `Revision`；`/_/ready` 通过后按 `traffic` 权重放量；新版本就绪失败自动保留旧 Revision；`min-scale=0` 的服务在首个请求到达时被拉起并完成转发；队列里的任务通过 CloudEvents 触发函数并按 2xx 确认消费。
6. **本机权限不可越界**：目标电脑本机策略未允许某应用写某目录或调某服务时，即使调用方持有更广的令牌，请求仍被目标 `aisled` 拒绝并返回标准权限错误。
7. **组网层自动多跳透明转发**：三节点链式拓扑 A—B—C 中 A 与 C 底层不可直连但均可直连 B 时，A 上应用只指定 C 的节点身份即可与 C 建立 gRPC/虚拟 IPv6 通信；B 自动按路由表转发并逐跳递减 TTL，出现环路配置时 TTL 耗尽即丢弃，且 A/C 应用代码不感知中间跳数。

## 9 分册索引

- [组网、传输与传播底座](prd/network.md)
- [身份、ACL、密钥保护与沙箱](prd/authz.md)
- [svc：分布式高可用无状态微服务](prd/svc.md)
- [db：分布式一致性数据库](prd/db.md)
- [kv 与 queue：高速缓存](prd/cache.md)
- [publish：类 Serverless CI/CD](prd/publish.md)
- [Rust SDK、CLI 与本机控制接口](prd/sdk.md)
