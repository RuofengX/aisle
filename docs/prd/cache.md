# kv 与 queue：高速缓存 PRD

## 1 定位与数据边界

- **`kv` 和 `queue` 是 aisle 的高速缓存层**，不是持久化主账本：
  - `kv`：高速内存键值与常用数据结构（字符串、哈希表、过期时间、原子计数），用于热点数据缓存、会话、限流计数、分布式临时状态。
  - `queue`：高速队列，用于任务派发、异步事件缓冲、解耦微服务削峰填谷。
- **易失性明确告知**：内存数据在节点断电、进程崩溃后会丢失。必须持久保存的数据必须写入 **`db`**；绝不能丢的关键任务遵循「先写 `db` 任务表落盘，再投队列通知」。
- **纯内嵌、无外部进程**：`kv`/`queue` 只保留一种实现方式——在 `aisled` 进程内部用 Rust 库（`redis-protocol` + `moka`）运行。**不使用、不内嵌、也不透传任何外部 Redis/Valkey 服务进程**，也不需要它们在目标机安装。
- 对外线协议采用 **Redis RESP2/RESP3 开放规范的子集**，让标准 Redis 客户端在支持的命令范围内不改代码直接连接。

## 2 内嵌架构：`redis-protocol` + `moka`

- **协议编解码**：`redis-protocol` 6.0.0（开 `codec` feature，使用 `tokio_util` 的 `Encoder/Decoder`），支持 RESP2/RESP3 双向编解码。
  - 安全限制：单帧最大长度、连接读写缓冲上限与嵌套深度上限全部显式配置；遇到非法帧立即断开连接，不做无上限重解析。
  - 必须支持 **inline 行命令**（非 `*` 开头的行按空格切词），因为标准客户端发 `HELLO 3\r\n` 时会使用 inline 文本格式。
  - 监听与接入：`aisled` 通过 iroh `Router` 注册专用 ALPN `b"aisle/redis/1"`。进入 RESP 解析前连接已通过 `EndpointHooks` 成员准入与吊销检查。
- **内存引擎**：`moka` 0.12.16 及以上（开启 `future` feature，使用 `moka::future::Cache`）：
  - 配置 `max_capacity`（按字节/权重计容量上限）与 TinyLFU 或 LRU 淘汰策略，绝不无限占用内存。
  - 使用 `moka` 的 `Expiry`（按条目过期）实现 `EXPIRE`/`PEXPIRE`/`TTL`/`PERSIST`，用条目过期参数实现 `SET EX/PX`。
  - 值类型为内部枚举（字节串、哈希 Map、列表 `VecDeque`）。哈希字段修改和列表操作通过 `cache.entry(key).and_compute_with(...).await` 做键级原子更新。
  - 对类型不符的操作返回 Redis 标准 `-WRONGTYPE` 错误文本。

## 3 支持的命令范围（明确白名单）

**明确只支持下列命令**（小写大写不敏感）：

- **连接兼容**：`PING`、`ECHO`、`QUIT`、`SELECT`（只接受 0，其他库编号返回错误）、`HELLO 2/3`、`AUTH`（映射为会话令牌/权限校验或要求使用已认证连接）、`CLIENT SETNAME` / `CLIENT SETINFO` / `CLIENT ID`（兼容桩）、`INFO`（仅支持 `INFO server` 或通用最小输出）、`COMMAND` / `COMMAND DOCS` / `COMMAND COUNT`（返回合法的最小结构）。
- **键值与 TTL**：`GET`、`SET`（支持 `EX`/`PX`/`NX`/`XX`）、`SETEX`（注意：`redis` crate 的 `set_ex` 发的是 `SETEX`）、`DEL`、`UNLINK`、`EXISTS`、`EXPIRE`、`PEXPIRE`、`TTL`、`PTTL`、`PERSIST`、`INCR`、`DECR`、`INCRBY`。
- **哈希**：`HSET`、`HGET`、`HMSET`、`HMGET`、`HGETALL`、`HDEL`、`HEXISTS`。
- **基础队列（List 语义）**：`LPUSH`、`RPUSH`、`LPOP`、`RPOP`、`LRANGE`、`LLEN`、`BRPOP`（带超时的阻塞读取）与 `BLMOVE`（弹出时原子挪入 processing 列表）。

**明确不支持的功能与命令（返回标准错误，不假装兼容）**：

- Redis Streams（`XADD`、`XREAD`、`XGROUP`、`XREADGROUP`、`XACK`、`XPENDING`、`XAUTOCLAIM` 等）→ 统一返回 Redis 原生未知命令错误 `-ERR unknown command`。
- Lua 脚本（`EVAL`、`EVALSHA`、`SCRIPT` 等）→ 统一返回 `-ERR unknown command`。
- RDB/AOF 持久化命令（`SAVE`、`BGSAVE`、`BGREWRITEAOF` 等）与复制集群总线命令（`REPLICAOF`、`SLAVEOF`、`CLUSTER` 系列）→ 统一返回 `-ERR unknown command`。
- 参数个数不对时统一回标准 `ERR wrong number of arguments for '...' command`；类型不对回 `WRONGTYPE`。

## 4 标准客户端接入与协议红线

- **Rust `redis` crate 直连 iroh 流**：使用 `redis` 1.8.x 的 `MultiplexedConnection::new_with_config(&conn_info, iroh_duplex_stream, config)`（此用法已在调研中实测通过），无需本地 TCP 代理。
- **本地回环代理（供 `fred`、`redis-cli` 等未集成 SDK 的工具）**：`aisle kv proxy --local-port <port>` 在本机 `127.0.0.1`（或权限受控 Unix socket）监听普通 RESP TCP，内部转发到目标缓存节点的 iroh RESP 流。不监听非本机回环地址。
- **握手协议细节（实测踩坑点，必须遵守）**：
  - 连接默认处于 RESP2。
  - 处理 `HELLO` 时，**先用旧协议版本编码把响应发出去，再切换连接的内部协议版本状态**。
  - RESP3 `HELLO` 返回 Map（含 `server: "redis"`、`redis_version: "7.2.0"`（声明兼容级别）、`proto: 3`、`id`、`mode`、`role`），RESP2 返回扁平键值数组。
  - `CLIENT SETINFO` 正常回 `+OK`（或兼容响应）；`redis-cli` 启动会先发 `COMMAND DOCS`，必须回合法的空 Map/Array 结构，不能回 `+OK`。

## 5 跨节点寻址与队列语义

- **服务端透明路由**：
  - 提供缓存服务的成员集合（`group` 含 `cache` 或本机配置启用）通过一致性哈希（`jumphash`）把 key 映射到某个缓存节点。
  - 客户端可以把请求发给**任意**缓存节点：key 归本节点就本地执行；不归本节点则在内部转发给归属节点并返回结果。
  - 防转发环路：内部转发请求在独立内部连接上下文标记 `hop=1`（外部客户端不可伪造此上下文）；带 `hop=1` 的请求若再次判定不归本节点，直接回标准 `-TRYAGAIN` 错误，绝不继续转发。
  - 多键命令若涉及落在不同节点的多个 key，返回标准错误；客户端可用 Redis 标准 `{hash-tag}` 让相关 key 落同一节点。
- **队列可靠性与消费纪律**：
  - 同一队列名固定落在同一个缓存节点上，避免消息被切散到不同内存队列。
  - 模式固定使用 **`BLMOVE` + 每 worker 独立 processing 列表 + 超时回收**：消费 worker 用 `BLMOVE` 把消息从主队列挪进自己的 processing 列表；处理成功后从 processing 列表删除；若 worker 崩溃或超时未确认，由回收任务把残留项挪回主队列重新投递（至少一次投递语义，消费端需按消息 ID 幂等处理）。
  - 对**绝对不能丢的任务**：不依赖纯内存队列兜底，先写 `db` 任务表（事务落盘）再向队列投一条轻量通知；消费者处理完同时更新 `db` 状态。
  - 阻塞命令（`BRPOP`/`BLMOVE` 阻塞形式）会占用连接：SDK 为阻塞消费维护**独立阻塞连接池**，不与普通缓存命令共享的 `MultiplexedConnection` 混用。

## 6 权限控制（ACL）

- 连接层：所有 RESP 请求所在的 iroh 连接均已通过成员准入。
- 会话层命名空间隔离：调用方成员 `group` 或应用实例能力令牌映射到允许读写的 key 前缀模式（如 `billing:*`）；越界操作返回 Redis 标准 `-NOPERM` 错误。
- 跨节点服务端转发时保留已验证的原始调用方身份（通过内部已认证的调用上下文传递，外部无法伪造），归属节点再次独立执行 key 前缀 ACL 检查。

## 7 验收

1. **客户端兼容**：未修改代码的 Rust `redis` 1.8.x 客户端经 iroh 流直连与本地代理两种方式执行 `SET`（EX）、`SETEX`、`GET`、`EXPIRE`、`TTL`、`HSET`、`HGETALL` 均成功；`fred` 10.x（RESP2 与 RESP3）与 `redis-cli` 连接执行 `PING`、`SET/GET` 正常。
2. **不支持命令的明确报错**：客户端发送 `XADD`、`XREADGROUP`、`EVAL`、`SAVE` 时收到标准 Redis 错误响应且连接保持可用，随后 `PING` 与 `GET` 仍能正常工作；代码库与配置中不存在任何 Valkey/外部 Redis 子进程启动或隧道配置项。
3. **内存边界与 TTL**：设小容量上限并连续写入超量数据，内存被 `moka` 正常淘汰且不无限增长；过期键自动失效；`HELLO 3` 返回 Map 被客户端正确解析。
4. **队列回收与分片**：3 个缓存节点写入 1000 个 key 跨节点读写全部命中；worker 用 `BLMOVE` 取走任务后模拟崩溃，超时回收任务将该消息重新投回主队列并由另一 worker 消费成功。
5. **ACL 与防环**：只有 `billing:*` 权限的实例访问其他前缀收到 `NOPERM`；伪造跨节点转发循环在一跳内被拦截并返回明确错误。

## 8 关联文档与决策

- 权限：`docs/prd/authz.md`；持久事实数据：`docs/prd/db.md`。
- [ADR 0008](../adr/0008-embedded-base-and-unified-app-publish.md)、[ADR 0005](../adr/0005-trusted-lan-layered-architecture.md)。
