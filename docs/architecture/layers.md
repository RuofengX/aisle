# 分层架构契约：可信、高可用的局域网

本文规定 aisle 的分层边界与 Cargo crate 依赖白名单，与 [PRD 总册](../PRD.md) 及 [ADR 索引](../adr/README.md) 一致。

> **编号约定**：`S1~S7` 是 aisle 软件栈的分层编号，不是网络 OSI 模型的 L3。层号描述在架构图上的位置，**代码能否互相依赖以本文的「允许依赖的内部 crate」列为准**——那是一个严格无环的有向图（DAG）。

---

## 1. 两条平面

```text
传统 TCP/IP 程序（未改代码）                 原生 aisle 应用（Rust 独立进程）
  │ socket 读写虚拟 IPv6                       │ 用标准 tonic / redis / SQL 客户端或 aisle-sdk
  ▼                                           ▼ 通过预绑定私有 socket 走 gRPC 连本机 aisled
┌────────────────────────┐        ┌────────────────────────────────────────────┐
│ IP 兼容平面（可选）     │        │ 原生服务平面（默认，无需 TUN/root）          │
│ S3b aisle-vpn（tun-rs） │        │ svc: gRPC over iroh（tonic 0.14）            │
│ TUN + IPv6 + 组端口过滤 │        │ db:  SQL over openraft+SQLite（voter >= 3） │
└───────────┬────────────┘        │ kv/queue: Redis RESP 高速缓存               │
            │                     │ publish: Git bundle→沙箱 Cargo→Revision    │
            │                     └───────────────────┬────────────────────────┘
            │                                         │
            └─────────────────┬───────────────────────┘
                              ▼
          S2 aisle-net（iroh 1.7 QUIC 加密流 · EndpointHooks 成员准入 · iroh-blobs · iroh-gossip）
                              │
       互联网（NAT 穿透 / 自建 iroh-relay）/ 局域网 mDNS / 自建 iroh-dns-server
```

---

## 2. Crate 划分与依赖白名单

未来 Cargo workspace 拆分为下列成员。每个 crate 的 `Cargo.toml` 只允许声明白名单内的内部依赖，从编译层面杜绝循环依赖和跨层偷跑。

| 层 | Crate | 职责 | 明确不做什么 | 允许依赖的内部 crate |
| --- | --- | --- | --- | --- |
| S1 | `aisle-crypto` | BLAKE3 哈希、Ed25519 编码转换、内存清零辅助 | 网络、令牌策略 | 无 |
| —（共享契约） | `aisle-proto` | 仓库 `proto/` 下 `.proto` 文件的 `tonic-prost-build` 生成代码（`JoinService`、`DbService`、`AdminService`、`SysService`、Raft RPC 消息等） | 任何业务逻辑或网络连接 | 无（外部仅用 tonic/prost） |
| S5 | `aisle-authz` | 纯离线验证：Biscuit 成员/能力令牌（限额、衰减、`peer` 绑定、吊销 ID 查询）、Minisign 签名、开发者信任表、本机策略匹配 | 网络收发、Gossip 同步（吊销集合由参数传入） | `aisle-crypto` |
| S2 | `aisle-net` | `iroh::Endpoint` 与 `Router` 管理、`EndpointHooks` 成员准入与主动断连、`aisle/join/1` 引导 gRPC、自建 relay 与 address lookup、`iroh-blobs` 存取、`iroh-gossip` 广播、**自动路由表（Babel 模型）与多跳逐跳转发** | 手工源路由、自研路径评分公式、微服务业务逻辑 | `aisle-crypto`, `aisle-authz`, `aisle-proto` |
| S3a | `aisle-sync` | `loro` 文档持久化与增量同步流、吊销集 `crdts::GSet` 同步、心跳租约广播与过期清理 | 自定义反熵线协议、Raft 共识 | `aisle-net`, `aisle-crypto`, `aisle-authz`, `aisle-proto` |
| S3b（可选） | `aisle-vpn` | `tun-rs` 网卡、成员间虚拟 IPv6 互通（IP 包交给 S2 路由投递）、按 `group` 粗粒度包过滤 | 手工源路由、本机默认路由接管或系统级流量管理 | `aisle-net`, `aisle-authz` |
| S4 | `aisle-raft` | `openraft` 0.10 宿主（`voters>=3` 硬校验）、iroh gRPC `RaftNetworkV2` 桥、`hiqlite-wal` 日志、`hiqlite` `ExternalSqlite` 状态机、ShardMap 分片映射 | SQL 文本解析引擎（复用 SQLite 与确定性检查规则）、网络底层握手 | `aisle-net`, `aisle-proto`, `aisle-crypto` |
| S6a | `aisle-node`（含 `aisled` 二进制） | 本机 gRPC 管理服务（UDS/管道）、每实例私有 socket 与进程身份认证、进程监管与沙箱（`landlock`/`seccompiler`/`caps`）、沙箱 Cargo/`just` 构建器、放置调和器、内嵌缓存宿主（`moka` + `redis-protocol`）、`db`/`svc` 网关 | 具体业务微服务功能、为底座功能拉起外部守护进程子进程 | 上述全部基础 crate（可选引入 `aisle-vpn`） |
| S6b | `aisle-services` | 内置网络服务：服务目录与名字解析、元数据配置/分片映射查询服务、软件源仓库索引——全部是普通原生进程 | 直接调用 `aisled` 内部函数 | **只依赖 `aisle-sdk`** |
| S7a | `aisle-sdk` | 给开发者的 Rust 库：`svc`/`db`/`kv`/`queue`/`events`/`sys` 模块与令牌自动续期 | 在应用进程里直接跑 Raft 投票、持有节点私钥 | `aisle-proto`, `aisle-crypto`（外部用 `tonic`、`redis`、`cloudevents-sdk`） |
| S7b | `aisle-cli` | `aisle` CLI、`aisle dev`、Compose Spec 解析、`ratatui` TUI | 代替 `aisled` 做运行时决策 | `aisle-proto`, `aisle-crypto`, `aisle-authz` |

### 为什么这样切不会绕成一团？五条铁律

1. **`aisle-authz` 是纯函数式离线库，只依赖 `aisle-crypto`。** 它要查吊销集时，由调用方（`aisled` 或 `aisle-net` 钩子）把本地当前吊销集快照/只读接口传进去。因此 `aisle-authz` 既能被底层网络钩子用，也能被上层服务用，且永远不会形成依赖环。
2. **`aisled` 和 `aisle-sdk` 只通过 `aisle-proto` 通信。** 应用静态链接轻量 `aisle-sdk`，运行起来用标准 gRPC 连接 `aisled` 的本机私有 socket。两边不共享内部 crate、不用 `dlopen`，彻底规避 Rust 动态库 ABI 不稳定问题。
3. **内置网络服务（`aisle-services`）也是普通客户端。** 服务目录、元数据 KV、软件源仓库这些「网络设施」全部链接 `aisle-sdk`，以独立原生进程方式由 `aisled` 拉起和管理。它们没有后门，不能用 `aisled` 的内部函数——它们好用才证明 SDK 真的好使。
4. **Raft 跑在稳定的 `aisled` 里，不跑在应用子进程里。** 应用进程会随部署策略重启或换机器，不能让它们当投票成员导致集群成员表抖动。应用读写 `db` 通过 `aisled` 内的 Raft 组完成。
5. **`aisled` 底座自身纯内嵌，不为底座功能拉外部守护进程子进程。** 组网、路由、Raft、`db`、缓存全是进程内库调用；只有用户 `aisle app` 应用二进制、`cargo`/`just` 构建任务、以及作为普通应用附带的内置微服务（`aisle-services`）才以独立子进程运行（见 ADR 0008）。

---

## 3. 标准协议映射总表（这里最体现「少自创规约」）

| 我们要实现的功能 | 不自造的东西 | 直接用的现成标准 / crate | 我们只写的薄胶水 |
| --- | --- | --- | --- |
| 节点连接与加密 | 握手报文、TLS 配置、加密帧 | `iroh` 1.7（QUIC + TLS 1.3 Raw Public Key） | 无 |
| 成员准入与吊销断连 | 自定义握手验证协议 | `EndpointHooks` + `aisle-authz` 查表 | `after_handshake` 查本地成员表 + `weak_handle` 关闭 |
| 新成员入网 | 自造入网报文 | `b"aisle/join/1"` 上的标准 gRPC + Biscuit 令牌 | 一个 `JoinService` 方法校验并写表 |
| 地址发现与中继 | 自造地址簿、打洞协议 | `iroh-mdns-address-lookup`、自建 `iroh-dns-server`、`iroh-relay` | 读取配置填 `RelayMap` / `AddressLookup` |
| 大文件/源码包分发 | 分块、哈希树、P2P 下载协议 | `iroh-blobs` + `BlobTicket`（BLAKE3） | 调 `add`/`downloader` 并校验权限 |
| 消息广播 | Gossip 路由算法 | `iroh-gossip` | 序列化消息 + 签名 + 业务处理 |
| 离线状态收敛 | 区间对账算法 | `loro` `VersionVector` 增量导入导出 | 在 `b"aisle/sync/1"` gRPC stream 里传字节 |
| 微服务 RPC | RPC 帧、序列化协议、IDL 语法 | `.proto` + `tonic` 0.14 gRPC | `Duplex`/`TokioIo` 把 iroh 流喂给 tonic |
| 微服务健康与发现 | 自造健康检查包、中心注册中心 | `tonic-health` + 租约心跳（`iroh-gossip`） | 租约过期清理与目录查询 |
| 客户端负载与容错 | 自写调度与重试循环 | `tower::balance::p2c` + `TpsBudget` | 类型化 unary 幂等重试与总 deadline |
| 共识与选举 | Raft 算法 | `openraft` 0.10.2 | `RaftNetworkV2` 调内部 tonic 客户端 + `voters>=3` 检查 |
| 持久化日志 | 自写 WAL 文件格式 | `hiqlite-wal` 0.17 | 创建各分片目录实例并传 trait |
| SQL 状态机/快照 | 自写 SQLite 并发与备份逻辑 | `hiqlite` `ExternalSqlite`（`external-state-machine`） | `RaftStateMachine` 接口适配 + SQL 非确定性拦截 |
| 高速缓存与队列协议 | 自造缓存协议、自写 LRU/TTL、Streams/Lua 自实现 | 内嵌 RESP（`redis-protocol`）+ `moka`（纯库跑在 `aisled` 内） | RESP 子集命令映射、队列 `BLMOVE` 回收、不支持命令的标准报错 |
| 源码包与版本历史 | 自研 bundle 解析格式、tar 打包规则 | Git bundle 格式；`gix` 优先处理 Git 对象，`git` CLI 回退 bundle 缺口 | 生成/校验调用封装（实测 `gix` 支持矩阵）并存入 blobs |
| 多跳路由与逐跳转发 | 源路由列表、自研评分公式 | Babel（RFC 8966）模型，sans-IO 引擎（`babel-protocol` 候选） | 在 iroh 邻居流上的薄 Tokio I/O 适配、IP TTL 转发与源地址校验 |
| 发布签名 | 自造签名 JSON 信封 | `minisign` Ed25519（`.minisig`） | 固定发布描述 JSON 字段并验公钥绑定 |
| 密钥文件加密 | KDF 参数与密文格式 | `age` 0.13（scrypt 口令 / `age::pq`） | 调 `age::encrypt/decrypt` 后原子写盘 |
| 构建任务 | 自造任务图执行器 | `just` CLI + `cargo` CLI | 沙箱子进程执行与日志/超时控制 |
| 部署编排文件 | 私有部署 DSL | Compose Spec `compose.yaml` + `x-aisle` | `serde_yaml` 解析子集字段 |
| 函数托管接口 | 自定义 ABI 或插件加载器 | OpenFaaS Workloads（`PORT`、`/_/health`、`/_/ready`） | 反向代理与端口分配 |
| 事件与定时 | 自造事件格式 | CloudEvents v1.0.2 + PingSource cron 字段 | 队列/cron/webhook 转 HTTP POST 适配 |
| 灰度与伸缩 | 自造发布状态机术语 | Knative Revision / `traffic` / `min-scale` 概念 | 本地进程 supervisor 与路由权重切换 |
| 本机控制接口 | JSON-RPC 自定义方法协议 | gRPC（tonic）over UDS / 命名管道 | 实现 `AdminService` 等 `.proto` 服务 |

---
