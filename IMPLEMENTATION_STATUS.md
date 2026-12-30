# Aisle 实现进度与验收证据

更新时间：主工作区基线已通过 `cargo test --workspace --locked --no-fail-fast`（**408 passed / 0 failed / 0 warning**（`--locked`）），并通过 `scripts/check_workspace_contract.py` 的 13-crate 内部依赖白名单检查。

## 已完成并在主工作区复测通过的模块

| 模块 | 测试证据（主工作区实测） | 关键覆盖 |
| --- | --- | --- |
| `aisle-crypto` | 16 passed | BLAKE3、Ed25519/EndpointId、hex/z32、跨库密钥一致性、密钥清零与恒定时间比较 |
| `aisle-proto` | 4 passed（含真实 UDS gRPC） | 统一生成根 `proto/`：`JoinService`/`AdminService`/`RuntimeService`/`DbService`/`SysService` |
| `aisle-authz` | 50 passed | Biscuit 64KiB/8块/仅 Ed25519、`max_steps`、peer==node、TTL、前缀/操作/过期衰减、seal、authority 吊销、裸 shell 默认拒绝且 ≤15 分钟、本机一票否决、PublisherPolicy `policy_epoch`、Minisign+minisign-verify 双验签、age scrypt+`age1pq` 双包裹与 0600 原子写 |
| `aisle-net` | 36 passed（真实 iroh） | `EndpointHooks` 成员准入、吊销主动断连、iroh↔tonic `Duplex`、三节点多跳转发/TTL/源 IP 防伪、`babel-protocol` 真实引擎与出站自动连接 driver、`iroh-blobs` 拦截权限与 pin、`iroh-gossip` 签名/nonce 心跳防重、真实三节点 `JoinService` 入网、Minimal/自建 relay/mDNS/DNS/Pkarr/EndpointTicket |
| `aisle-sync` | 9 passed（走真实 `aisle/sync/1`） | 官方 `loro` 快照/VersionVector 增量、PeerID 持久化且 0600、三方离线补齐收敛、重放幂等、`crdts::GSet` 吊销同步、在线双向推送与确认、非成员拒绝、`StateBus` 与吊销集双向合并、自动周期/变更对账驱动（3 节点离线写入与吊销 0.27s 收敛） |
| `aisle-raft` | 55 passed（含真实 SDK `DbClient`、3 voter 测试与 iroh 加密流测试） | `openraft` 0.10.2 + `hiqlite-wal` + `ExternalSqlite`、WAL 重启恢复、Online Backup 快照跨目录安装与损坏保护、256 槽位/HRW/`voters>=3`/learner 追平迁移、gRPC `RaftNetworkV2` 分离复制/心跳/快照通道、`soft_ttl`、快照分块与取消、peer 防伪、`aisle.db.v1.DbService`、幂等、事务原子回滚、宕到 1 voter 拒强一致写；**新增**：事务内读己之写（私有快照 + savepoint 单语句回滚 + leader 写门控）、Raft RPC 走 iroh `b"aisle/raft/1"` 加密流（`start_iroh`/`start_iroh_with_shared_service`，零 TCP 监听、伪造 TLS 身份被拒）、`ForwardTx` 让非 leader 节点 `Begin/Execute/Query/Commit/Rollback` 自动转发到组 leader 会话（Drop 自动回滚防锁泄露） |
| `aisle-cache` | 39 passed | 官方 RESP2/RESP3 编解码、原版 `redis` 客户端实测、防环与 TTL 策略、moka、ACL、`BLMOVE` processing 回收、JumpHash 路由接口 |
| `aisle-svc` | 21 passed | 签名租约（seq/nonce 防重放）、tonic-health、仅 SERVING 可路由、p2c 独立副本 Channel、幂等安全重试与 TpsBudget/deadline、Biscuit 拦截与 TTL 缓存 |
| `aisle-publish` | 49 passed | Compose+x-aisle 严格解析、固定描述格式与版本不回退、Minisign 与信任策略、gix 读取 + git CLI bundle 能力矩阵、离线 `cargo vendor` 与 `--frozen` 沙箱构建、不可变 Revision、灰度/自动回切/零中断切换、scale-to-zero 有界排队不丢请求、CloudEvents 幂等与 PingSource、常驻队列 worker（取消不确认）、多实例 Cron 防重、增量 bundle 全量回退防投毒、仓库示例 `examples/compose.yaml` 解析测试；新增 `InstanceLauncher`/`LocalChildLauncher`、`RevisionController`（失败保旧版与手动回滚）、`IngressProxy`（权重路由/失败重试/scale-to-zero 去重唤醒与有界排队）与沙箱秘密 env 隔离测试 |
| `aisle-node` / `aisled` | 45 passed（含真实发布编排、3 进程多组 iroh Raft 故障切换、3 个跨节点 e2e 等子进程测试） | 0700/0660 socket、fd 传递与进程监管、真实 Linux Landlock/caps/no_new_privs/rlimit、`aisled` 二进制与管理/运行时 gRPC、跨节点 Join 与缓存 ACL；**实例 `service.sock` 数据面协议嗅探（同一 socket 跑 gRPC `DbService`+`SysService` 与 RESP 缓存）**，真实 `AppContext` 驱动 `ctx.db`/`ctx.kv`/`ctx.sys`；**DB/KV/Sys 三层 Biscuit 权限拦截**（db:<database>、kv 前缀、sys 白名单与目录 canonical 隔离）；**3 个真实 `aisled` 进程 Raft 集群杀 voter 故障切换与剩 1 voter 不脑裂**；移除明文 `root.key`（从 node.key 域分隔 BLAKE3 派生根钥）；`svc` iroh 传输桥（`aisle/grpc/1` 加密流 p2c 均衡、Biscuit peer 绑定、目录摘除切换）；**完整发布编排**：发布信任集（0600/属主/防软链）+ Minisign `allow_legacy=false` 验签 + bundle BLAKE3/防 TOCTOU/`git bundle verify`/commit 核对 + 离线 `--locked --frozen` 沙箱构建 + 不可变产物 + `SpawnSession` 传 fd 与 Landlock（含 bind 端口白名单）启动子进程 + `RevisionController`（失败保旧版、手动回滚）+ `IngressProxy` HTTP 入口与 Watch 快照；**本轮新增**：默认 8 数据分片 + 控制组 group 0 全部走 iroh `aisle/raft/1`（零 Raft TCP 监听，`raft-group0-node-*.json` addr 为 64 位 EndpointId hex）、`ShardDbRouter`/`RoutedDbService` 控制组 SQL 表 CAF 持久化 `ShardMap` 与按 database 路由、跨组事务拒绝；跨机 `bundle_ticket` 经 iroh-blobs 拉源码、`DecideCapabilities` 审批队列与续签联动（shell TTL ≤900s）、首次灰度权重透传；**跨节点闭环**：`aisle/sync/1` 自动对账与吊销双向收敛（~0.13–0.73s）、`desired/<app>` 期望状态经 Loro 同步并按 `replicas`/`node.labels` 放置约束在目标节点自动拉源码构建拉起/下线、节点签名租约目录（TTL 过期剔除）与跨机 `aisle/grpc/1` 成员专属流桥（SDK `ctx.svc_channel` 不改一行即可跨节点调 gRPC） |
| `aisle-sdk` | 32 passed | `AppContext` fd 接管与权限安全、令牌续签取消、参数化 DB 与默认 LINEARIZABLE、显式 UUIDv7 `execute_with_request_id`、事务回滚兜底、`FooClient` p2c 与服务端 ACL、namespace 与 BLMOVE、CloudEvent 与 sys 白名单、Minisign Release 验签 |
| `aisle-services` | 15 passed（含 2 个跨模块联测；重复的 shard_store 已删除，ShardMap 权威实现统一为 `aisle-node` `ShardDbRouter` + `aisle-raft` `ShardMap`） | 服务目录租约、元数据 ShardMap/JumpHash/voters>=3、签名软件源索引、跨服务共享后端；跨模块联测：SDK `Kv`→真实 iroh RESP 流→缓存 ACL，以及 `publish::BlobStore`→真实 `iroh-blobs` 跨节点校验拉取 |
| `aisle-cli` | 37 passed | 完整命令树且禁止 `compose` 及别名、秘密不进参数/env、真实 `kv proxy` 半关闭/并发限制/回环、`dev up/down` 隔离与清理、基于根 `aisle-proto` 的 UDS `AdminClient`（Bearer 注入、watch 流、人话错误且脱敏）、四视图 `ratatui` TUI（Voters/n0 提示、崩溃旧 Revision 与回滚建议、发布进度日志、审批 `a/d` 与脱敏 toast）、0600 秘密文件/符号链接拒绝 |

## 已跑通的跨二进制手工/脚本验收

- `cargo build -p aisle-node --bin aisled -p aisle-cli --bin aisle`
- `aisle dev up --nodes 3 --state-dir <tmp> --aisled-bin <target/debug/aisled>`：真实拉起 3 个 `aisled` 进程（`ps` 确认 3 个）。
- `aisle status`：返回真实节点 EndpointId、网络名 `aisle`、成员数 3。
- `aisle member list`：列出 3 个 `dev-node` 成员及 Biscuit 到期时间。
- `aisle node label set role=controller zone=a` 与 `get`：写入、读回持久化标签一致。
- `aisle dev down --purge`：3 个节点全部停止，`ps` 无残留。
- `examples/sdk-app` 独立 `cargo check` 编译通过（静态链接 SDK，遵守 `PORT`、`/_/health`、`/_/ready`）。

## 真实二进制黑盒端到端验收（未用任何测试桩）

在临时短路径目录（`/tmp/ab-*`，避免长 `TMPDIR` 超过 Unix socket `sun_path` 108 字节限制）下，用编译产出的 `target/debug/aisle` 和 `target/debug/aisled` 实测：

1. `aisle dev up --nodes 3`：拉起 3 个真实 `aisled` 进程，内部 3 voter Raft 组初始化完成后才通过健康检查。
2. 通过伪终端交互执行 `aisle key generate`：生成口令加密的 Minisign 开发者私钥（0600）和公钥文件。
3. 将开发者 32 字节公钥 hex 写入节点 `<state_dir>/trusted_publishers.json`（0600，动态生效）。
4. 在干净的临时 Git 仓库（零依赖 `PORT` OpenFaaS 服务，提交 `Cargo.lock` 与源码）执行真实 `aisle app publish`：
   - CLI 生成并通过 `git bundle verify` 校验官方 bundle，对 bundle BLAKE3 与固定描述做 Minisign 签名。
   - 服务端依次验信任、验签名、bundle BLAKE3 与 commit、`git bundle verify`、沙箱离线构建、不可变产物安装并启动沙箱子进程。
   - CLI 订阅状态直到 Ready，输出 `发布完成：所有目标 Revision 已进入 Ready`。
5. `aisle app status` 显示 Revision `Ready`、`healthy`、副本 `1`、Traffic 100%。
6. 向 `http://<http_ingress_addr>/<app_id>/<service>/` 发真实 HTTP GET，返回 **200**，body 为 `app=blackbox-v1 fd_ok=true`（子进程继承了有效的 `AISLE_RUNTIME_FD` socket 描述符）。
7. `aisle app down <app>` 停止 1 个实例；`aisle dev down --purge` 停止并清理 3 个节点。
8. 扫描 `/proc/*/cmdline`：引用临时目录的残留进程为 **0**。整套 workspace 测试结束后检查运行时测试进程残留也为 **0**。

同时 `aisle-node/tests/publish_daemon_e2e.rs` 还自动覆盖了：未信任公钥/篡改 bundle 字节/篡改描述拒绝且不启动进程、`revision_seq` 回退拒绝、第二版切流与回滚到第一版、坏候选进程（启动即退出）返回 `FailedPrecondition` 且记录 `Failed` 原因而旧 Revision 继续服务、`DownApp --purge` 数据目录清理边界（canonical 限制在 daemon app data 目录下）。

## 本轮补完的接缝（之前列为未完成，现已接入并在主工作区实测）

1. **跨机源码拉取 `bundle_ticket`**：`PublishApp` / 期望状态同步都会把 origin 上经校验落盘的 bundle 写入本地 `BlobNode` 并生成 `BlobTicket`；远端节点只凭 `bundle_ticket` 经 iroh-blobs 拉取（不依赖 origin 本机文件路径），哈希不符直接拒绝且不拉子进程。实测 3 节点跨机副本从发起到 Ready 约 1.5s。
2. **`DecideCapabilities` 与灰度初始权重**：daemon 侧实现了真实权限审批队列（Watch 推送带 `instance_id`/`request_id` 的申请、批准后 `RenewToken` 才含 shell 且 TTL ≤900s、拒绝后仍无权限）；首次部署可带 `x-aisle.traffic` 权重分流（实测 30%/70%），`RollbackApp` 切回 100%。
3. **默认 8 物理分片 + 控制组持久化 `ShardMap`**：`aisled` 启动控制组 `group_id=0` 与数据组 `1..=8`（`raft_groups` 可配，默认 8），`ShardMap` 存在控制组 SQL 表 `_aisle_shardmap_control` 并支持 revision CAS（冲突报 `RevisionConflict`）；跨重启从表恢复而不是靠内存默认重建。3 个真实进程共 27 个 Raft 组，启动到全部选主就绪实测约 0.9–1.2s。
4. **Raft 内部传输走 iroh 加密流**：所有分片组共享一个 `AisleRaftService`，挂在主 Router 唯一的 `aisle/raft/1` 协议上，零 Raft TCP 监听；测试用 `/proc/<pid>/net/tcp` + socket inode 核对每个进程唯一 TCP 监听是 HTTP 业务入口；TLS 对端身份与 voter 声明不符直接拒绝。
5. **跨节点 `svc` 租约与业务桥**：`aisled` 已接入节点签名 `PresenceLease`（写 `LoroStore` 经 `aisle/sync/1` 对账）；`RuntimeService::open_channel` 合并本机实例与跨节点健康租约并返回本机桥接 UDS；远端 `aisle/grpc/1` 只接受成员并严格只拨回环实例地址。实测跨机发现租约 ~0.73s、停止续租 13.1s 内从对端可路由列表剔除，SDK 不改一行即可跨机调用。
6. **事务内读己之写 + 非 leader 开事务**：事务内 `Query` 现在看到自己未提交的写入（SQLite Online Backup 私有快照 + 单语句 savepoint 回滚）；非该组 leader 的节点发起 `Begin` 会自动经 `ForwardTx` 转发到 leader 会话并在那里执行/提交，Drop 句柄也会异步回滚远端会话。
7. **跨节点期望状态同步**：`PublishApp`/`RollbackApp`/`DownApp` 写入 `desired/<app_id>` 经 Loro 同步；各节点按 `replicas` 与 `deploy.placement.constraints`（`node.labels.<k>` `Eq/Ne`）确定性计算放置集合，目标节点自动拉源码构建并拉起，`DownApp` 后全部节点实例停止；节点标签变更也同步参与放置。
8. **ShardMap 双轨清理**：删除了 `aisle-services/src/shard_store.rs`（与 `ShardDbRouter` 表名同为 `_aisle_shardmap_control` 但列名不同会互相冲突）；权威实现统一为 `aisle_node::shard_router::ShardDbRouter` + `aisle_raft::shard::ShardMap`。

## 仍然存在的边界（如实说明）

- **平台与硬件实测**：只在 Linux 实机测试；macOS/Windows 沙箱与 Windows 命名管道、跨物理机 mDNS 组播/公网自建 relay、真实 YubiKey 硬件解锁未实机验证。桥接 UDS 仅 Unix（Windows 无此路径）。
- **未额外接 gossip 广播**：租约、期望状态、节点标签全部经 `LoroStore` + `aisle/sync/1` 对账收敛（实测 0.13–0.73s），没有再叠加 iroh-gossip 直连广播。
- **回滚跨节点边界**：`Rollback` 期望状态会同步，但远端只对本地已有该应用 Revision 历史的节点执行回滚（版本单调性不允许把旧版本当新部署推到从未跑过该版本的节点）。
- **跨节点业务桥的当前承载面**：桥接层对 gRPC/HTTP 做纯字节透传，跨机调用已用真实 tonic gRPC 服务验证；跨机多跳（非直连）路由依赖现有 Babel 路由表与 `NET` 隧道能力，物理跨机链路只有本机 loopback 多进程实测。
- **`aisle-vpn`**：按 PRD 非目标属于可选增强，未实现。
- **Unix socket 路径长度**：受 `sun_path` 108 字节限制，`state_dir` 过长时 `aisled` 会明确报错，建议 `/tmp/...` 短路径或默认 XDG 目录。
- **提交状态**：所有改动都在 Delta 工作区里，尚未替你执行 `git commit` 或 push。
