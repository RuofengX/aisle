# aisle

**aisle 是一套「共识 / 组网 / ACL / 加密」技术底座 + Rust 编程 SDK，在不可信的真实网络之上重构一个可信、高可用的局域网，把网络设施与网络服务结合到一起。**

- 产品需求文档：[docs/PRD.md](docs/PRD.md)
- 领域词汇：[CONTEXT.md](CONTEXT.md)
- 分层架构契约：[docs/architecture/layers.md](docs/architecture/layers.md)
- 实现进度与验收证据：[IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md)
- 决策记录索引：[docs/adr/README.md](docs/adr/README.md)

## 工程结构（Cargo workspace）

| Crate | 层 / 定位 |
| --- | --- |
| `aisle-crypto` | S1：BLAKE3、Ed25519/EndpointId 编码与签名薄封装、秘密清零 |
| `aisle-proto` | 共享契约：统一编译根目录 `proto/` 下的 `.proto`（Join / Admin / Runtime / Db / Sys） |
| `aisle-authz` | S5：纯离线 Biscuit 成员/能力令牌验证、权限衰减与吊销、Minisign 发布信任、`age` 密钥包裹 |
| `aisle-net` | S2：iroh 1.7 加密端点、`EndpointHooks` 成员准入、吊销断连、iroh↔tonic `Duplex`、Babel 多跳与逐跳转发、blobs、gossip |
| `aisle-sync` | S3a：`loro` 持久化与 `VersionVector` 增量同步、`crdts::GSet` 吊销集、跑在 `aisle/sync/1` 上的对账流 |
| `aisle-raft` | S4：`openraft` 0.10.2 + `hiqlite-wal` + `hiqlite` `ExternalSqlite`，256 槽位分片、`voters >= 3` 硬约束 |
| `aisle-cache` | 内嵌 `kv`/`queue`：RESP2/RESP3 + `moka` + `BLMOVE` processing 回收，无外部 Redis/Valkey 子进程 |
| `aisle-svc` | `svc` 运行库：租约目录、`tonic-health`、`tower::balance::p2c`、幂等安全重试、Biscuit 拦截器 |
| `aisle-node` | S6a：`aisled` 本机私有 UDS、每实例预绑定 socket fd、进程监管与 Linux 沙箱 |
| `aisle-services` | S6b：只依赖 `aisle-sdk` 的内置普通微服务（服务目录、元数据/ShardMap、软件源索引） |
| `aisle-publish` | `publish`：Git bundle 分发、签名与信任校验、离线 vendor 沙箱构建、不可变 Revision、灰度回滚、scale-to-zero、CloudEvents |
| `aisle-sdk` | S7a：应用静态链接的 Rust SDK（`AppContext`、`svc`、`db`、`kv`、`queue`、`events`、`sys`） |
| `aisle-cli` | S7b：`aisle` CLI、`aisle dev` 三节点本机开发环境、本机回环缓存代理与 TUI |

依赖白名单由 `scripts/check_workspace_contract.py` 自动检查。

## 本地构建与测试

工具链见 `rust-toolchain.toml`（Rust 1.100，满足 PRD 的 >= 1.95 要求）。`protobuf` 编译器由 `protoc-bin-vendored` 提供，无需在系统预装 `protoc`。

```bash
# 分层依赖白名单、lock 跟踪、冲突标记与占位宏检查
python3 scripts/check_workspace_contract.py

# 全 workspace 测试
cargo test --workspace --locked --no-fail-fast

# 单机三节点开发环境（拉起 3 个真实 aisled 进程；返回时内嵌 3 voter Raft 组已就绪）
cargo build -p aisle-node --bin aisled -p aisle-cli --bin aisle
./target/debug/aisle dev up --nodes 3 --state-dir /tmp/aisle-dev --aisled-bin "$PWD/target/debug/aisled" --plain
./target/debug/aisle status --socket /tmp/aisle-dev/node-0/aisled.sock --plain
./target/debug/aisle member list --socket /tmp/aisle-dev/node-0/aisled.sock --plain
./target/debug/aisle dev down --state-dir /tmp/aisle-dev --purge --plain
```

## 用真实 CLI 发布一个应用（本机开发模式）

1. 开发者用 `aisle key generate --secret-key <sk> --public-key <pk>` 在交互终端生成口令加密的 Minisign 发布钥（0600 私钥）。
2. 首次将开发者公钥（32 字节原始公钥 hex）加入目标节点的信任文件 `<node_state_dir>/trusted_publishers.json`（普通文件、非软链、权限 `0600`，属主须为当前用户；daemon 每次发布请求动态读取）。
3. 在**干净的 Git 仓库**中提交包含 `Cargo.lock` 与 `compose.yaml`（`x-aisle.source` 非空）的应用，运行：

   ```bash
   ./target/debug/aisle app publish -f /path/to/compose.yaml --key <sk> --no-vendor \
     --socket /tmp/aisle-dev/node-0/aisled.sock --plain
   ./target/debug/aisle app status --socket /tmp/aisle-dev/node-0/aisled.sock --plain
   ```

4. 发布后通过 `GetStatus.http_ingress_addr` 返回的回环地址访问服务：`http://<http_ingress_addr>/<app_id>/<service>/`（`http_ingress_addr` 是不带 `http://` 前缀的 `ip:port`）。回滚使用 `aisle app rollback <app> <revision> --socket /tmp/aisle-dev/node-0/aisled.sock`，下线使用 `aisle app down <app> --socket /tmp/aisle-dev/node-0/aisled.sock`。

### 跨节点多副本（默认 8 数据分片 + iroh Raft + 期望状态同步）

在 `compose.yaml` 里写标准字段即可触发跨节点放置（`aisle dev up --nodes 3` 拉起的三节点开发集群同样适用）：

```yaml
deploy:
  replicas: 2                 # 期望在 2 个成员节点各拉 1 个实例（默认包含发起发布的节点）
  # replicas: "100%"          # 也可以写百分比：占符合约束成员节点数的比例；100% = 每个节点都部署
  placement:
    constraints: ["node.labels.zone == solo"]   # 可选：只在打了该标签的节点运行
```

- `replicas` 支持**绝对个数**（`2`）或**百分比**（`"100%"`、`"50%"`）：百分比按符合
  `constraints` 的成员节点数换算（向上取整，非零至少 1 个，`100%` 即全部合格节点）。
  `x-aisle.scale.min-scale` / `max-scale` 仍是每节点上的本地进程副本数。

- 发布后各节点经 `aisle/sync/1` 自动对账期望状态；目标节点凭 `bundle_ticket` 经 iroh-blobs 拉源码、验签、离线构建并拉起，不需要手动操作对端。`aisle app down <app>` 也会跨节点同步停止所有托管实例。
- `aisle node label set zone solo --socket ...` 写入的节点标签会同步参与后续放置计算。
- 在任意节点通过 `RuntimeService.OpenChannel`（SDK `ctx.svc_channel("服务名")` 内部调用）都能看到其它节点的健康实例租约，并由本机桥接 UDS 经 `aisle/grpc/1` 加密流跨机调用。
- 吊销（`aisle member revoke` / `aisle cap revoke`）经同一同步通道向各成员传播，实测亚秒级生效。

注意：Unix socket 路径受内核 `sun_path` 限制（通常 108 字节），`--state-dir` 建议使用较短路径（如 `/tmp/aisle-dev`）。

## 安全与运行边界

- 底座（组网、路由、Raft/SQL、ACL、缓存）全部以库形式内嵌在 `aisled` 中，不拉起外部 Redis、Valkey、Babel 守护进程或中心协调服务。
- 管理接口走本机 Unix socket（目录 `0700`、socket `0660`；Windows 命名管道为目标契约，尚未实机测试），不监听管理 TCP 端口。
- 应用以原生独立进程运行；默认拒绝裸 shell，裸 shell 仅允许本机主人批准的不超过 15 分钟短时租约。
- 不接管系统默认路由、不改全局路由表、不用 TUN 劫持公网流量。
