# Rust SDK、CLI 与本机控制接口 PRD

## 1 目标

让开发者用最少的心智负担写出能在局域网多台电脑上协同运行的原生 Rust 程序，同时让运维者通过统一的 CLI 与 Compose 风格 TUI 管理整个分布式环境。

SDK 的核心理念：**只做标准协议和成熟客户端库之上的薄封装**。开发者既可以直接用标准 `tonic` 生成代码、`redis` crate 和 `cloudevents` crate，也可以用 SDK 提供的便利封装获得自动寻址、令牌注入与容错。

## 2 SDK 模块与 API 形态（crate `aisle-sdk`）

SDK 编译为普通的 Rust 库，静态链接进应用二进制；运行起来后通过**本机私有 socket 与 `aisled` 通信**获得身份凭证和受控访问通道。

### 2.1 连接与实例身份（`AppContext`）

- 应用由 `aisled` 拉起时，环境变量携带：`AISLE_INSTANCE_ID` 和 `AISLE_RUNTIME_FD`（`aisled` 预创建并已连接好的私有 Unix socket fd，见 `authz.md`）。开发者手动本地调试运行时，可通过本机用户授权的管理 socket 接入。
- `AppContext::connect().await` 通过这条私有 socket 与本机 `aisled` 建立标准 **gRPC 连接**（tonic over 已连接的 Unix stream），完成实例身份注册：
  - `aisled` 为该实例生成独立的 Ed25519 应用实例密钥对并注入实例上下文，向它签发初始短时能力令牌（由它声明的权限与 placements 审批结果决定）。
  - SDK 内部维护令牌缓存，在过期前自动向 `aisled` 请求续签，对上层完全透明。
- 开发者手动运行原生二进制（未经过 `aisled` 拉起）时，只拥有本机登录用户授权的默认本地开发权限，跨机受限能力需先向本机 `aisled` 申请。

### 2.2 `svc` 模块：无状态微服务调用

- 接口定义：开发者在自己 crate 的 `build.rs` 里用标准 `tonic-prost-build` 编译 `.proto`（SDK 文档提供标准模板），无需引入自定义宏。
- 客户端构造：
  ```rust
  let ctx = aisle_sdk::AppContext::connect().await?;
  // svc_channel 返回已接好 iroh 流、p2c 负载均衡与令牌拦截器的标准通道包装器；
  // ImageGenClient 由标准 tonic-prost-build 从 .proto 生成
  let channel = ctx.svc_channel("image-gen").await?;
  let mut client = image_gen::image_gen_client::ImageGenClient::new(channel);
  let reply = client.render(RenderRequest { prompt: "cat".into() }).await?;
  ```
- 内部封装了 `svc.md` 定义的：服务目录查询、`iroh` 流 `Duplex` 桥、每副本独立 `Channel`、`tower::balance::p2c` 负载均衡、metadata `authorization` 令牌注入与类型化 unary 幂等重试（声明 `idempotent` 的方法或显式 `.with_idempotency_key(...)` 开启）。
- 服务端构造：`ctx.svc().serve(MyServiceImpl)` 启动监听在自有 ALPN（或本机专用 gRPC 服务端口）上的 tonic 服务，自动挂载 `tonic-health` 健康上报与 ACL 拦截器，向本机目录登记租约。

### 2.3 `db` 模块：一致性数据库客户端

- 提供异步 `DbClient`，底层通过标准 `.proto` 的 `DbService` gRPC 调用 `aisled` 宿主的数据服务（或直接连分片 leader）：
  - `query(sql, params)` / `execute(sql, params)`：参数用强类型枚举 `DbValue`（对应 protobuf `Value` oneof：`Null / Int / Real / Text / Blob`），杜绝字符串拼接 SQL 注入。
  - 读一致性显式可选：`QueryConsistency::Linearizable`（默认）与 `QueryConsistency::LocalSnapshot`。
  - 事务：`let tx = db.begin().await?; ...; tx.commit().await?`（或失败 `rollback`）。
- 复杂多表 ORM 不在核心 SDK 重造：因为接口就是标准 SQL，开发者可自行接轻量 SQL 构造器，但事务与连接必须走 `aisle-sdk` 通道以满足线性一致路由。

### 2.4 `kv` 与 `queue` 模块：高速缓存与队列

- 底层直接复用标准 `redis` crate（1.8.x）的 `MultiplexedConnection`（SDK 通过 `new_with_config` 传入 iroh 流或本机代理流）。
- SDK 只做轻量 typed wrapper：
  - `ctx.kv("group-prefix")`：自动给 key 加上授权的命名空间前缀并做 ACL 预检，暴露 `get/set/set_ex/del/hget/hset` 等常用异步方法；高级命令可直接拿原生 `redis::AsyncCommands`。
  - `ctx.queue("jobs")`：提供 `push(item)` 和 `consumer(handler)` 便捷封装；使用 `BLMOVE` + 处理成功后确认的消费语义（不支持 Redis Streams 消费组命令，见 `cache.md`）。
  - 阻塞消费内部使用独立连接，不与普通命令共用复用连接。

### 2.5 `events` 与 `sys` 模块

- `events`：基于 `cloudevents-sdk` 的辅助方法构造 CloudEvent，通过标准 HTTP POST 发到目标服务地址或本地事件入口。
- `sys`（基础节点能力）：对应 `aisled` 暴露的标准 gRPC `SysService`（`.proto` 定义），提供：
  - `peer_info(node)`：查目标节点在线状态、架构与标签。
  - 受控文件读取/目录列表、受控白名单命令执行：用于发布和运维场景，全部要求相应 Biscuit 权限与目标本机审批，属于受限能力而非默认裸权限。

## 3 本机控制接口（gRPC over 本机套接字）

- 本机管理通道采用 **标准 gRPC（tonic）over Unix socket / Windows 命名管道**：
  - 消息全部用 `.proto` 定义（仓库统一放在 `proto/admin/v1/` 等目录），`tonic-prost-build` 生成服务端与客户端。
  - 优势：标准 HTTP/2 gRPC 协议支持一元、服务端流（日志/状态实时推送）、双向流；任何支持 gRPC 的语言都能写管理工具，调试可用通用工具。
- **安全**：
  - 只绑定本机文件系统 socket（Linux/macOS 放 `/run/aisle/aisled.sock` 或用户运行目录，Windows 用命名管道 `\\.\pipe\aisle`）。
  - 目录权限 `0700`、socket 权限 `0660` 限定属主与同组管理用户；Windows 设置 SDDL 限制属主用户 SID。绝不监听管理 TCP 端口。
  - 管理操作（签发成员令牌、吊销、授权高危 shell）若属于根治理操作，要求提供根钥授权证明（解锁根钥签发的短时治理授权 Biscuit 或在解锁会话内完成），普通本机用户不能无密码直接签新成员或签发根权限。

## 4 `aisle` CLI 命令结构

| 命令 | 作用 |
| --- | --- |
| `aisle init` | 创建网络：生成网络根钥、地址前缀与初始配置；按选择用密码（scrypt `age`）和/或恢复/硬件方式包裹根钥；输出公开网络描述与入网材料 |
| `aisle join` | 用网络描述 + 成员令牌/根授权材料加入网络，连接任一引导地址 |
| `aisle up` / `aisle down` | 启动 / 停止本机 `aisled`（Linux systemd / macOS launchd / Windows 服务） |
| `aisle status` | 查看本机节点身份、在线成员、relay/发现方式、运行的服务与分片状态 |
| `aisle ping <目标>` | 通过底层加密通道测试到目标节点的连通与往返时延（复用 gRPC/QUIC 探测） |
| `aisle member list / revoke <node>` | 查看成员（含组与 TTL）、执行吊销（根钥签名吊销声明并加入吊销集） |
| `aisle cap grant / list / revoke` | 给指定应用实例签发/查看/吊销 Biscuit 能力令牌 |
| `aisle app publish` | 发布编排应用：默认读 `./compose.yaml`，支持 `-f <文件>`、`--no-wait`；打包签名源码与依赖并触发构建部署，默认打开进度/日志/权限审批 TUI |
| `aisle app status / logs / rollback / down` | 应用运维：查看状态、聚合日志、切回旧 Revision 流量、按清单或应用名停止下线服务 |
| `aisle kv proxy` | 在本机回环开启标准 Redis 兼容代理，供 `redis-cli` 等外部工具使用 |
| `aisle node label set/get` | 设置/查看本机标签（如 `gpu=true`），供放置策略筛选 |
| `aisle dev up` | **单机三节点开发环境**：自动在本机启动 3 个独立 `aisled` 进程（各自目录与密钥、互相组网），一键组成满足 `voters>=3` 的完整三节点测试环境 |

## 5 `ratatui` TUI 通用设计

- 所有实时面板（应用部署视图、`aisle status --watch`、`aisle app logs -f`）统一用 `ratatui` 构建，数据来自 `aisled` 的 gRPC server-streaming。
- 断线重连：TUI 意外关闭不影响后台 `aisled` 与已部署服务；重新执行 `aisle app status` / `aisle app logs` 即可重连续看。
- 错误可读性：权限拒绝、签名失败、Raft 投票不足等错误在 TUI 里用一句人话说明原因和建议动作（例如「分片 voter 数为 3，当前仅 1 台在线；请启动另一台 voter 节点或加新节点为 voter」），而不是只显示内部 Rust Debug 字符串。

## 6 端到端示例代码（应用视角）

```rust
use aisle_sdk::AppContext;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // 由 aisled 拉起时通过预绑定 socket 认证自己并拿到短时能力令牌
    let ctx = AppContext::connect().await?;

    // 1. kv 高速缓存（底层是标准 redis 客户端）
    let cache = ctx.kv("session").await?;
    cache.set_ex("token:123", b"hello", 60).await?;

    // 2. db 一致性数据库（参数化 SQL，默认强一致读）
    let db = ctx.db("orders").await?;
    db.execute("CREATE TABLE IF NOT EXISTS orders (id TEXT PRIMARY KEY, item TEXT)", vec![]).await?;
    db.execute(
        "INSERT INTO orders (id, item) VALUES (?1, ?2)",
        vec![aisle_sdk::DbValue::Text("o-1".into()), aisle_sdk::DbValue::Text("book".into())],
    ).await?;

    // 3. svc 微服务调用（.proto 由标准 tonic-prost-build 生成）
    // let ch = ctx.svc_channel("image-gen").await?;

    Ok(())
}
```

## 7 验收

1. 示例程序作为普通 crate `cargo build --release` 编译通过，链接静态 SDK 库即可运行，不依赖任何动态库 ABI 与特定 `aisled` 二进制同版本重编。
2. `aisle dev up` 在 10 秒内在本机拉起 3 个互相连通的节点并自动配好测试成员令牌，随后 `aisle app publish -f examples/compose.yaml` 能直接把示例应用铺到这三个虚拟节点上。
3. `aisled` 的管理端口在 TCP `netstat` 中不可见（仅存在本机 socket 文件）；用非授权系统用户连接管理 socket 被拒绝。
4. 管理根操作（如签发新成员令牌、授权裸 shell）未提供根钥解锁授权时返回明确拒绝。

## 8 关联文档

- 四类应用详细协议：`svc.md`、`db.md`、`cache.md`、`publish.md`。
- [ADR 0003](../adr/0003-native-process-source-distribution.md)、[ADR 0005](../adr/0005-trusted-lan-layered-architecture.md)。
