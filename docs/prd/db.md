# db：分布式一致性数据库 PRD

## 1 目标

提供**持久化、强一致、支持事务 SQL** 的分布式数据库，作为整个局域网里所有应用共同信任的「事实数据源」。与易失的 `kv` 高速缓存明确分工：账本、订单、配置元数据、主数据放 `db`。

## 2 复用选型（不自研共识、不自研 SQL、不自写 SQLite 快照/去重）

全部基于经过验证的开源 crate 组合：

| 组件 | 直接采用的 crate / 方案 | 负责什么 |
| --- | --- | --- |
| 共识算法 | `openraft` **0.10.2**（精确锁定与 `hiqlite-wal` 兼容版本） | Leader 选举、日志复制、成员变更、快照触发 |
| Raft 网络传输 | 薄适配 `RaftNetworkV2` 跑在 iroh 流上的 tonic gRPC（复用 openraft 官方 `raft-kv-memstore-grpc` 示例的消息 `.proto`） | 把投票与日志 RPC 放到已认证的 iroh 通道上 |
| 持久化日志 | `hiqlite-wal` **0.17** | `RaftLogStorage` 实现：mmap WAL + CRC + 落盘同步 |
| SQL 状态机 | `hiqlite` **0.17** 开启 `external-state-machine` feature（`default-features = false`）的 `ExternalSqlite` | SQLite 串行写入队列、只读连接池、变更+回执同事务提交、命令去重、Online Backup 快照 |

- 版本纪律：`hiqlite-wal` 0.17 精确绑定 `openraft =0.10.2`，因此 `openraft` 版本必须与之严格对齐。`hiqlite` 的默认 feature 会自带 WebSocket/TCP 网络和固定拓扑，**必须关闭默认 feature**，只使用 `ExternalSqlite` 状态机，让共识与网络完全由 aisle 控制。
- 工具链：这些 crate 要求 Rust **>= 1.95**（本仓库当前默认工具链 1.100 满足）。
- 明确不选的方案：`sqld`（主从 WAL 流复制而非 Raft，不满足 >=3 投票硬约束）、`dqlite`（C 库修改版 LGPL 许可且无可用 Rust crate）、`turso` 新引擎 CDC（仍 Beta）、外部 `rqlite` 子进程（自带 Raft 不走 iroh，仅作将来外部数据库接入的备选）。

## 3 逻辑槽位与物理 Raft 组分离（避免线程爆炸）

- **逻辑槽位**：所有键/主键哈希通过 `jumphash`（Jump Hash）映射到固定数量的**逻辑槽位**（默认 **256** 个）。槽位数固定，因此加减逻辑分片映射不会让逻辑槽位编号本身变化。
- **物理分片 Raft 组**：一个 Raft 组负责多个逻辑槽位（例如默认 **8 个物理分片 Raft 组**，每组负责 32 个逻辑槽位；小型集群也可只建 1~4 个组）。
  - 这样一台电脑即使参与多个分片，也只跑几个 Raft 实例和对应的 `hiqlite-wal` 写线程，不会一台机器开 256 个同步写线程拖垮 IO。
- 分片映射表（`逻辑槽位范围 → 物理 Raft 组 ID → 该组 voter 列表`）记录在**元数据控制 Raft 组**（一个固定的 3 或 5 voter 的 Raft 组）中，并缓存到本地内存供快速查询。

## 4 投票成员 >= 3 的硬约束与成员变更

- `openraft` 本身允许 1 或 2 个 voter，所以 aisle **必须在外层强制拦截**：
  - 封装创建分片与调用 `Raft::initialize` 的入口，检查初始 voter 列表 `len() >= 3`，否则返回 `TooFewVoters` 错误并拒绝创建。
  - 封装成员变更 `change_membership` 的目标集合校验：目标 voter 集合 `len() < 3` 一律直接拒绝（learner 数量不计入 3 票门槛）。
  - 推荐 voter 数为奇数（3 或 5）：3 voter 容忍宕机 1 台，5 voter 容忍宕机 2 台。
- **初始放置与迁移流程**：
  - 用 **Rendezvous（HRW）哈希**对「物理分片组 ID + 候选节点 `EndpointId` 公钥字节」排序，结合节点本地存储标签选出初始前 N 个候选节点作为建议 voter（不能用 IP:端口做哈希种子，换 IP 会触发错误迁移）。
  - 一旦分片创建，**投票成员集合就以元数据 Raft 组里的记录为准**。节点上下线绝不自动触发重算 voter 表，防止绕过 Raft 共识造成脑裂。
  - 换机/扩容步骤固定为：新节点作为 **learner** 加入 → 等待 learner 日志追平 → 执行联合成员变更 `change_membership` 把 learner 提升为 voter → 移除旧 voter。全程通过 Raft 官方成员协议进行。

## 5 网络层：Raft RPC 走 iroh（不另开裸 TCP 端口）

- 实现 `openraft` 0.10 的 `RaftNetworkFactory` 与 `RaftNetworkV2` trait：
  - `C::NodeId` 固定为 `u64`（节点持久数字 ID，`hiqlite-wal` 也要求 `u64`），在元数据中保存 `u64 ↔ EndpointId` 的映射。
  - RPC 编码与消息直接复用 `openraft` 官方 `raft-kv-memstore-grpc` 示例中的 protobuf 定义（MIT/Apache 许可，注明出处），通过 tonic gRPC 跑在专用 ALPN `b"aisle/raft/1"` 的 iroh 加密流上（复用 `svc.md` 的 iroh ↔ tonic `Duplex` 桥）。
  - 底层 iroh 连接已由 `EndpointHooks` 校验为合法成员；在 Raft 服务处理入口额外核对 `conn.remote_id()` 必须属于该请求目标/来源 voter 声明的 `EndpointId`，防成员内其他机器伪造投票。
- 按官方 `RaftNetworkFactory` 的分离客户端接口：**复制、心跳、快照各自使用独立的 gRPC channel（对应独立 iroh bi-stream）**，防止传大快照时阻塞心跳导致误判宕机重选主。
- 实现必须遵守 openraft 0.10 语义：正确处理 `option.soft_ttl()`（发送超时前放弃）与 `cancel` 取消信号，以及 `full_snapshot` 分块传输完成后在目标端触发 `install_full_snapshot`。

## 6 状态机持久化与快照（ExternalSqlite 胶水）

- 每个物理分片组在本机独立目录下维护一个 `hiqlite-wal` WAL 和一个 SQLite 数据库文件。
- 实现 `RaftStateMachine` trait 包装 `ExternalSqlite`：
  - `apply`：把 Raft 日志中的业务条目（`DeterministicSqliteOperation`）按顺序交给 `ExternalSqlite` 执行；`ExternalSqlite` 保证「数据库写入 + `last_applied` 检查点 + 响应回执」在同一个 SQLite 事务里原子提交。`LogId` 与 `ExternalSqlite` 的 `CommitSequence` 之间由胶水层做密集序号映射；membership 变更条目调用其提交位置推进接口。
  - 快照：使用 `ExternalSqlite` 的 **Online Backup** 一致性备份接口生成快照文件流（不得直接 `cp` 正在写入的 `.db` 文件）；通过网络分块发给接收方后调用 `install_snapshot`。
  - 去重：客户端每次写请求携带唯一幂等请求 ID（UUIDv7），利用 `ExternalSqlite` 内置的 SHA-256 命令去重能力防止网络重试导致重复执行同一事务。

## 7 SQL 接口、路由与线性一致语义

- 对外接口定义在标准 `.proto`（`DbService`）：
  - `Execute(sql, params[], request_id, options)`：参数化写与 DDL。
  - `Query(sql, params[], consistency)`：参数化读，`consistency` 明确枚举 `LINEARIZABLE`（默认）或 `LOCAL_SNAPSHOT`（显式允许读旧快照的弱一致只读）。
  - 事务接口：`Begin → Execute/Query(tx_id) → Commit/Rollback`（事务会话绑定到 leader 连接，客户端断连或超时自动回滚）。
- **请求路由**：
  - SDK 先算 key/表主键所属逻辑槽位 → 查 ShardMap 得物理分片组 → 查当前已知 leader 提示发请求。
  - 发到 follower 的写请求：由 follower 在内部**转发给当前 Raft leader**（读取本地 `raft.metrics()` 的 leader 信息），而不是让客户端自己盲目广播；leader 变更导致未成功提交的请求返回标准可重试错误。
  - 线性一致读：必须先执行 `raft.ensure_linearizable(ReadPolicy::ReadIndex)` 确认本节点仍是最新 leader 且日志已应用到读点，再查 SQLite 只读连接。禁止直接读本地副本就宣称强一致读。
- **SQL 确定性约束（多副本结果一致的生命线）**：所有 voter 在 `apply` 时按相同 Raft 日志顺序执行完全相同的操作，因此禁止各副本各自产生不同结果：
  - **非确定性函数拦截**：在 SQL 预检层拒绝包含 `random()`、`randomblob()`、`CURRENT_TIMESTAMP`、`CURRENT_DATE`、`datetime('now')`、`'localtime'` 修饰符、以及跨语句依赖的 `last_insert_rowid()` 写入；需要时间与随机值时由 leader 在提案**之前**生成，作为绑定参数传入。
  - **主键建议**：跨分片或业务主键推荐 UUIDv7 / ULID 或应用显式 ID；同一快照重放相同日志序列时 SQLite 内部 rowid 分配是一致的，但不依赖跨分叉场景。
  - **连接级设置**：所有读写连接建立时统一执行 `PRAGMA foreign_keys=ON`（SQLite 该设置不随日志复制）；统一使用 `hiqlite` 重导出的 bundled SQLite 编译版本；禁止 `ATTACH DATABASE` 和 `load_extension`。
  - **线程纪律**：SQLite 操作全部在阻塞线程池/专用线程执行，绝不占用 async IO 工作线程。

## 8 故障行为表

| 场景 | db 行为 |
| --- | --- |
| 1 个 voter 宕机（3 voter 组） | 剩余 2 voter 过半，秒级选出新 leader，读写正常；宕机节点恢复后自动补齐 WAL 日志 |
| 2 个 voter 离线（仅剩 1 voter） | 无法凑够过半票数，**拒绝强一致写与线性一致读**，返回 `UNAVAILABLE`（提示可用 voter 不足），绝不本地强写 |
| 网络分区成 2+1 | 含 2 voter 的分区有过半票数继续服务；1 voter 分区停止强一致写入 |
| 快照过大 / 磁盘满 | 快照失败不影响在跑 leader 的内存状态机；磁盘写失败触发 WAL 报错并报警，禁止假成功返回 |
| 修改 voter 到 2 个 | 被外层硬校验直接拒绝 |

## 9 验收

1. 用 3 个节点（voters=3）创建 `db` 分片并建表插入数据；停掉任意 1 个 voter 后，写入与 `LINEARIZABLE` 读仍成功；再停 1 个后强一致写立即失败返回明确错误。
2. 调用底层管理接口尝试 `initialize`（voters=2）或 `change_membership`（目标 voters=2）均被拒绝；`aisle dev` 本机 3 进程测试集群可正常建库。
3. 在多节点并发写入带相同幂等请求 ID 的重试事务后，数据库只生效一次。
4. 提交包含 `random()` 或 `CURRENT_TIMESTAMP` 的非参数化 SQL 写请求被明确拒绝并提示改为参数传入；传入固定参数的相同 SQL 在 leader 切换重放后各副本查询结果完全一致。
5. 重启全部 voter 进程后，已提交数据完整恢复且 `last_applied` 不回退；快照导出与恢复后数据逐行一致。
6. 检查运行配置：`aisled` 的 Raft 数据收发全部走 `b"aisle/raft/1"` 的 iroh 加密流，无额外对外裸露的 Raft TCP 端口。

## 10 关联文档与决策

- 同步与分片放置依赖 `network.md` 与 `svc.md`；缓存分工见 `cache.md`。
- [ADR 0002](../adr/0002-raft-consensus-minimum-three-voters.md)。
