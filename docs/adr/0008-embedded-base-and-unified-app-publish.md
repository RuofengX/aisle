# `aisled` 底座纯内嵌收敛与 `aisle app publish` 单一入口

状态：已接受。收敛底座子进程边界、缓存后端范围、发布 CLI 入口、Git 库选型与硬件钥匙插件分发方式。

## 背景

用户在实现与分发细节上做出一揽子收敛拍板，目标是减少底座运行形态的外部依赖、简化 CLI 心智，同时把「底座」和「应用/构建」的子进程边界划分清楚。

## 决策

1. **底座纯内嵌库调用 vs 应用/构建子进程边界**：
   - **`aisled` 平台底座自身**（组网、自动路由、Raft 共识、SQL 数据库状态机、ACL 验证、`kv`/`queue` 高速缓存）全部用 Rust 库在 `aisled` 进程内运行。**`aisled` 不为这些底座功能拉起任何外部守护进程子进程**（不拉 Valkey、外部 `babeld`/`bird` 等）。
   - **不受此约束的两类子进程**：一是用户发布的 `aisle app` 应用二进制（按原生独立进程模型由 supervisor 拉起）；二是 `cargo`/`just` 沙箱构建任务子进程。
   - 内置网络服务（服务目录、软件源仓库等 `aisle-services`）定位为**随发行版附带、用 SDK 编写的普通 `svc` 应用二进制**，以应用子进程方式运行，可在配置中关闭或替换；它们不属于 `aisled` 进程本体。

2. **缓存与队列只保留内嵌模式，彻底删除 Valkey 隧道后端**：
   - `kv`/`queue` 只保留内嵌实现：`redis-protocol`（RESP2/RESP3 编解码）+ `moka`（内存缓存与过期淘汰），作为库直接在 `aisled` 进程内运行。
   - 删除本机 Valkey 子进程隧道模式，也不支持配置转发到外部 Valkey/Redis 地址。
   - **明确不支持的 Redis 能力**：Redis Streams（`XADD`/`XGROUP`/`XREADGROUP`/`XACK`/`XAUTOCLAIM` 等）、Lua 脚本（`EVAL` 等）、RDB/AOF 持久化命令（`SAVE`/`BGSAVE` 等）。客户端发来这些命令时统一返回 Redis 原生 `-ERR unknown command` 错误，不假装兼容。
   - 队列可靠性口径固定：普通高速任务用 `BLMOVE` + 每 worker processing 列表 + 超时回收；绝不能丢的关键任务遵循「先写 `db` 任务表落盘，再投队列做通知」。

3. **发布与运维 CLI 收敛到 `aisle app` 命名空间**：
   - **删除整个 `aisle compose up / down / ps / logs` 命令族**，不留兼容别名。UI 视觉布局仍参考 `docker compose up` / `lazydocker`，但命令入口和心智只属于 `aisle app`。
   - `compose.yaml` **文件格式保留不变**（Compose Spec 子集 + `x-aisle` 扩展字段），只是改用 `aisle app` 命令读取它。
   - 统一发布入口 `aisle app publish`：默认读取当前目录的 `compose.yaml` 批量发布；支持 `-f <路径>` 指定编排文件、`--no-wait`（只发布不等待 Ready）；发布过程与完成后默认弹出进度、日志与权限审批 TUI。
   - 运维命令统一为 `aisle app status` / `aisle app logs` / `aisle app rollback` / `aisle app down`（`app down` 按编排清单或应用标识停止并下线运行实例，替代原下线能力）。

4. **Git 源码操作优先使用纯 Rust `gix` 库，`git` CLI 作明确回退**：
   - 不把「目标节点必须预装 `git` 命令」作为硬前提：Git 仓库打开、对象读取、refs/commit 查询、远程 fetch 等 Git 操作**默认通过 `gix` 库内嵌完成**。
   - **关于 `.gitbundle` 标准文件的如实边界**（已核实）：`gix` 中的 `gix-pack::Bundle` 指 packfile 封装而非 Git bundle 文件；读取 bundle 的社区提案（issue #2633）未合入主线，且其提案本身也不包含 bundle 生成（`create`）与 `verify`。
   - 因此执行规则为：**凡是当前版本 `gix` 已验证支持的操作一律用 `gix`；`gix` 未覆盖的 bundle 文件封装/校验步骤（如带 prerequisites 的增量 bundle 生成或 `bundle verify`）回退标准 `git` CLI 子进程**（`git` CLI 作为超大众基础工具允许作为回退依赖）。**禁止自研 bundle 二进制格式解析器**。
   - 代码实施第一阶段必须做 `gix` bundle 支持矩阵实测（全量/增量 create、verify、unbundle/clone），把实测通过的子集固定在代码注释与测试中。

5. **YubiKey 插件采用「内嵌单体二进制 + 用时释放执行」（方案 A）**：
   - 构建 `aisled` / `aisle` 发行二进制时，用 `include_bytes!` 将对应平台的 `age-plugin-yubikey` 可执行文件内嵌进主二进制。
   - 平时不落地、不执行；用户选择 YubiKey 解锁时，将内嵌字节写入本机**私有固定目录**（权限 `0700`、仅当前用户可访问，写后校验内嵌文件的 SHA-256/BLAKE3 哈希一致），从该固定私有路径拉起子进程，按标准 age-plugin stdio 协议通信。
   - **不查找外部 `PATH`**、不要求用户自行预装插件。
   - 工程事实须写明：
     - Linux 上插件仍动态依赖系统 `libpcsclite.so` 和系统 `pcscd` 服务（这是操作系统访问 USB 智能卡的标准接口，不是额外业务守护进程）；没有 `pcscd` 时应给出明确引导提示。
     - macOS 按原始字节原样写文件（不附加隔离属性 `com.apple.quarantine`）可保留二进制原有的代码签名，放入 `0700` 目录避免其他用户篡改；发布打包时应对内嵌插件单独做好签名检查。

## 影响

- `aisled` 部署形态更纯粹：一个主二进制即可跑通组网、路由、数据库与缓存底座；只有用户应用、内置微服务和构建任务才产生独立子进程。
