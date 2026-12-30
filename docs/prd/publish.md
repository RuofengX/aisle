# publish：类 Serverless 的 CI/CD PRD

## 1 定位与范式

`publish` 是 aisle 四类应用形态之一，定位为**类 Serverless 的 CI/CD 范式**：

- 开发者只需要维护**标准 Git 仓库源码 + 一份标准 `compose.yaml`**，执行 `aisle app publish` 把代码推出去。
- 网络中的目标节点自动完成：**拉取源码 → 校验开发者签名与哈希 → 沙箱 Cargo 构建 → 生成不可变 `Revision` → 按放置策略在多台电脑启动原生进程 → 健康检查 → 按流量比例灰度接入**。
- 应用以「函数/服务即 HTTP 端点」的方式接收流量和事件：HTTP 请求、定时任务、队列消息、Webhook 统一转化为 **CloudEvents** 或标准 HTTP 请求发到进程的 `PORT` 端口；流量大小驱动副本伸缩（`min-scale` ~ `max-scale`），闲时可缩到 0。
- 全程**无中心 CI 服务器、无中心镜像仓库、无 Kubernetes**。底层传输、签名、构建命令、事件格式全部借用现成标准。

## 2 源码标准：Git bundle 分发（`gix` 优先，CLI 回退）

- **源码包格式**：标准 **Git bundle** 文件（记录完整提交历史/refs 与对象哈希校验）。支持全量 bundle 与以已发布 commit 为前置的增量 bundle。
  - 不把 `cargo package` 产物当分发包（它会改写 `Cargo.toml`、剥掉 workspace 配置且不能证明来源）。
- **Git 库选型：`gix` 优先，`git` CLI 明确回退（不自研 bundle 解析器）**：
  - Git 仓库读取、对象读取、refs/commit 解析、fetch 等操作**默认用纯 Rust `gix` 库内嵌完成**，不把「目标节点预装 `git` 命令」作为硬前提。
  - `.gitbundle` 文件的**生成（`create`）与校验（`verify`）**：实测表明 `gix` 0.91 中 `gix-pack::Bundle` 是 packfile 而非 Git bundle 文件格式，社区读取提案（#2633）未合入且不含生成/verify。因此**凡是 `gix` 当前版本实测已支持的操作一律走 `gix`；未支持的 bundle 文件封装/校验/解包子集回退标准 `git` CLI**（`git bundle create/verify/unbundle` 或 `git clone <bundle>`）。绝不在代码里自己手写 bundle 头或 pack 编码器。
  - 实现第一阶段必须跑一个「`gix` bundle 能力矩阵测试」，把当前版本支持哪些、回退哪些写成显式分支与测试断言；后续 `gix` 升级补齐后再切换默认路径。
- **内容寻址传输**：生成的 `git bundle` 文件作为普通文件存入 **`iroh-blobs`**，通过官方 `BlobTicket`（含 BLAKE3 哈希与提供者地址）分发到各节点。`iroh-blobs` 自动完成分块校验、按哈希去重与断点拉取，无需自造源码分块格式。
- **发布单元固定到 commit OID**：每次发布记录解析后的完整 **commit OID**（十六进制哈希），绝不只记录分支名。`Revision` 与确切源码提交一一对应。

## 3 发布签名：Minisign Ed25519（标准格式）

- 每次发布生成一份规范序列化的 JSON **发布描述（Release Descriptor）**，字段固定：
  - `format_version`（整数，当前 `1`）
  - `app_id`（应用标识字符串）、`version`（语义化版本字符串）、`revision_seq`（发布者单调递增的发布序号）
  - `commit_oid`（完整 Git 提交哈希）
  - `source_blob_hash`（源码 bundle 在 `iroh-blobs` 中的 BLAKE3 哈希）
  - `vendor_blob_hash`（可选，离线第三方依赖 vendor 包的 BLAKE3 哈希）
  - `build_digest`（构建相关配置与 `justfile` 内容的哈希）
  - `requested_capabilities`（该应用声明申请的权限列表，供本机审批预览）
- 用 **`minisign`**（显式 `KeyAlgorithm::Ed25519`）对上述 JSON 原始字节签名生成标准 `.minisig`，打包在发布信封中一起广播/存入元数据同步。
- 节点验证顺序（与 `authz.md` 一致）：
  1. 验 `.minisig` 签名（`allow_legacy=false`），取得签名公钥完整字节。
  2. 查该公钥在根钥签发的 `PublisherPolicy` 中（`release_key` fact）且未被吊销。
  3. 从 `iroh-blobs` 拉源码 bundle 后核对 BLAKE3 等于 `source_blob_hash`，校验 bundle（优先 `gix`，缺口部分回退 `git bundle verify`）并检出 `commit_oid`。
  4. 本机策略允许该开发者/该应用在这台机器构建运行，并且申请的权限通过本机审批（自动策略命中或 TUI 人工批准）。

## 4 构建标准：justfile + Cargo，沙箱执行

- **构建入口标准（不自造任务引擎）**：
  - 优先执行 `just --working-directory <src_dir> build`（调用 `just` CLI 子进程；若存在 `test` recipe 可在发布前本地 CI 执行 `just test`）。
  - 仓库没有 `justfile` 时回退到标准 Cargo 命令：`cargo build --release --locked`。
  - 明确**不实现 GitHub Actions YAML 兼容引擎**（表达式与 action 生态过于复杂且依赖容器）。外部 CI 系统的产物只需推一个 Git commit/tag 并触发发布即可。
- **第三方依赖离线可用**：
  - 默认从 crates.io 等公共 registry 拉依赖时仍受外网限制。为保证局域网内可重复构建，发布工具支持 `--vendor` 模式（默认开启）：本地执行 `cargo vendor --locked` 生成依赖目录，打包压缩后作为另一个 blob 存入 `iroh-blobs`，其哈希写入 `vendor_blob_hash`。
  - 构建沙箱内将 vendor 目录通过 Cargo 标准 `.cargo/config.toml` 的 `source.crates-io.replace-with = "vendored-sources"` 配置接入，构建命令带 `--locked --frozen`（等价 `--locked --offline`），构建时**完全不需要访问外网 crates.io**。
- **沙箱与资源约束**：
  - 每次构建在独立干净临时工作目录（`git clone` 该 bundle 后 checkout 指定 commit，不共享其他构建的脏工作树；可共享只读的编译缓存 target 目录仅限同信任级别或关闭缓存）中执行。
  - 构建进程在独立低权限用户与沙箱 profile（Landlock/seccomp/caps/rlimit，详见 `authz.md`）下运行：**默认禁止出网**（vendor 离线模式已保证可离线编译），限制 CPU 核数、内存上限、进程数和超时时间（默认如 15 分钟），实时采集 stdout/stderr 日志。
  - `build.rs` 和过程宏在沙箱内运行也碰不到节点私钥和其他应用目录。
- **产物定位与不可变 Revision**：
  - 构建完成后运行 `cargo metadata --format-version 1` 解析 `target_directory` 与实际 binary 目标名称，**不硬编码 `target/release/xxx`**。
  - 将编译出的二进制复制到独立不可变目录：`revisions/<commit_oid>-<build_config_digest>/<binary_name>`，计算二进制 BLAKE3 哈希并记录。
  - 该 `Revision` 目录一旦生成永不修改，旧 `Revision` 在新版本 Ready 之前继续对外服务。
- **工具链版本**：遵循仓库内 `rust-toolchain.toml`（不存在时用节点默认 Rust，须满足 >= 1.95）。Cargo 1.101+ 环境可配置 `trim-paths = "all"` 减少路径嵌入差异，但不把「跨机器二进制字节完全一致」作为前提假设。

## 5 编排文件：标准 Compose Spec + `x-aisle`

不自造 `aisle-compose.toml` 私有语法。直接采用官方 **Compose Spec `compose.yaml`**（[compose-spec](https://github.com/compose-spec/compose-spec)），使用其子集字段，aisle 特有声明放在官方明确允许的 **`x-aisle`** 扩展字段中（Compose Spec 规定所有 `x-` 前缀字段为实现扩展点）：

```yaml
services:
  api:
    command: ["./api-server"]            # 标准字段：Revision 二进制启动参数（未指定时默认运行唯一产物）
    environment:                         # 标准字段：非秘密环境变量（秘密用引用名，不进清单）
      APP_ENV: "production"
    ports:                               # 标准字段：对外/局域网暴露端口映射
      - "8080:8080"
    healthcheck:                         # 标准字段（也可默认用 OpenFaaS /_/health）
      test: ["HTTP", "/_/health"]
      interval: 10s
      timeout: 3s
    deploy:
      replicas: 3                        # 标准字段：放置节点数（整数，或 "100%" 这样的百分比；见下文）
      placement:
        constraints:                     # 标准字段：节点标签约束
          - node.labels.region == east
    x-aisle:
      source: "https://example.internal/team/api.git" # 或本地路径 / 已发布 bundle 引用
      capabilities:                      # 申请的能力（Biscuit 权限审批依据）
        db: ["orders_db"]
        kv: ["cache:*"]
        services: ["inventory"]
      scale:                             # 借用 Knative 语义
        min-scale: 1
        max-scale: 10
      traffic:                           # 可选灰度：指定旧/新版本比例（默认全量切最新 Ready）
        - percent: 90
          latestRevision: true
        - percent: 10
          revisionName: "rev-previous"
```

解析用 `serde` + `serde_yaml` 解析标准 YAML 结构即可，**不引入 K8s 客户端或 docker daemon**。`ports` 中的容器端口在原生进程模型里映射为进程监听本机回环端口与平台入口端口之间的转发。

## 6 函数托管与生命周期模型（OpenFaaS 契约 + Knative 模型）

- **函数/服务托管契约（OpenFaaS Workloads 标准）**：
  - 托管进程监听 `PORT` 环境变量指定的**本机回环端口**（由平台分配随机可用端口，未设置时默认 `8080`）。
  - 提供 `/_/health`（存活检查）与 `/_/ready`（就绪检查，实例可接客时返回 200，过载背压时可返回 429）两个 HTTP 端点。
  - 无状态：本地临时文件可随时清理，持久状态写 `db`。
  - 因为托管接口只是普通 HTTP，开发者可以直接用 `axum`、`actix-web` 或任意语言 HTTP 框架编写；外部 CI 若产出了 OpenFaaS 风格服务可零修改托管。
- **生命周期状态机（Knative 核心模型的无 K8s 版）**：
  - 一份期望配置（源码 commit + 构建参数 + 环境变量 + 资源配额）对应一个不可变 `Revision`。
  - `Revision` 状态：`Building` → `Pending`（已构建，拉起中）→ `Ready`（健康检查与 `/_/ready` 通过）或 `Failed`。
  - **失败保护**：构建失败、签名不符、`/_/ready` 超时或启动即崩溃 → `Revision` 标 `Failed`，**旧 `Revision` 继续提供服务**，不中断线上流量。
- **节点级放置（`deploy.replicas`）**：
  - 决定**哪些成员节点**各跑 1 个实例（集群总实例数由放置目标节点数表达）。
  - 支持**绝对个数**（`replicas: 2`）或**百分比**（`replicas: "100%"` / `"50%"`）：百分比按通过
    `deploy.placement.constraints` 过滤后的成员节点数换算，`ceil(合格节点数 × P / 100)`，非零
    百分比在存在合格节点时至少 1 个，`100%` 表示每个合格节点都部署。各节点用同一确定性函数
    计算，结果一致。
- **弹性伸缩（min-scale / max-scale）**：
  - 每个服务实例受本机 `aisled` 的进程 supervisor 管理。副本目标数由放置策略（哪些节点该跑）与伸缩配置共同决定。
  - `min-scale`：最少保持运行的实例数（延迟敏感服务设 `min-scale: 1`）。
  - `max-scale`：最大允许拉起的实例数；平台按单实例在途请求数是否超过 `containerConcurrency`（或队列积压长度）在范围内增减实例。
  - **scale-to-zero（`min-scale: 0`）**：
    - 原生进程没有容器镜像拉取和解压开销，本地二进制已就绪时冷启动通常只需几毫秒到几百毫秒，非常适合 scale-to-zero。
    - 无实例运行时，平台入口路由代理（HTTP 反向代理）收到请求后**暂存请求在内存等待队列（设最大缓冲数与排队超时）**，立即通知 supervisor 在该节点拉起实例；等 `/_/ready` 通过后把暂存请求转发过去。
    - 强连接池预热或冷启动较慢的服务，文档建议显式设 `min-scale: 1`。
- **流量路由与灰度（`traffic` 权重）**：
  - 平台入口代理（基于成熟 Rust HTTP 栈如 `axum` / `hyper` 反向代理实现，不自写 HTTP 协议解析器）按 `traffic` 中各 `Revision` 的 `percent` 权重（总和必须等于 100）分配请求，或用 `tag` 标签提供固定测试入口便于内部验证某版本。
  - 金丝雀发布期间监控新 `Revision` 的 HTTP 5xx 比例与超时率；若超过阈值（如 5xx 比例 > 5% 持续 1 分钟）自动把 `traffic` 权重切回稳定旧 `Revision` 并标记新版本异常。
  - 多机流量入口天然去中心：每台运行网关角色的节点都持有相同的 `traffic` 配置视图并独立路由到健康实例，不需要一台中心路由器。

## 7 事件触发（CloudEvents v1.0.2 标准）

- 所有异步事件统一用 **CloudEvents v1.0.2** 信封，Rust 侧使用官方 SDK `cloudevents-sdk` 0.9.x（crate 库名为 `cloudevents`，开启 `http-binding` 与对应运行时 feature，锁定 0.9 次版本并封装在 SDK 内隔离其 pre-1.0 API 变动）。
- **默认投递方式**：所有触发源最终都转换为一次对目标函数 `http://127.0.0.1:<PORT>/...` 的 **HTTP POST**：
  - HTTP 传输默认用 CloudEvents **binary content mode**（标准请求头 `ce-specversion`、`ce-id`、`ce-source`、`ce-type`、`ce-subject`、`ce-time`，body 放原始载荷）。
  - **定时触发（Cron）**：CloudEvents 核心规范没有 cron 绑定，直接借用 **Knative `PingSource`** 的字段子集（`schedule` cron 表达式、`timezone` 时区字符串），到点生成 `type: "dev.knative.sources.ping"` 的 CloudEvent，body 为配置的 `data`。
  - **队列触发（连接 `kv`/`queue`）**：消费者从队列拉取消息后封装为 CloudEvent POST 给函数实例；**收到 HTTP 2xx 响应才把该消息从 processing 列表移除确认**；返回非 2xx 或超时则按队列超时回收策略重新投递。CloudEvent 的 `ce-id` 作为函数侧幂等去重键（`publish` 提供基于本地 KV/db 的幂等检查辅助函数）。
  - **Webhook 触发**：平台 HTTP 入口接收外部 POST 请求，原样转发（`ce-type` 标识来源）或包装成 CloudEvent 发给函数。
- 定时调度器分布式防重：对于要求「同一时刻全网只触发一次」的 cron 任务，由 `db` 中记录 `(job_id, 时间槽)` 唯一键（强一致插入成功才触发）或由一个 3 voter 租约持有者触发，避免 N 台机器各触发一遍。

## 8 发布/运维命令与 TUI（`aisle app` 统一入口）

- **命令命名空间**：发布与部署运维统一走 `aisle app ...`，本系统不提供 `aisle compose ...` 子命令（不设别名），命令只走 `aisle app`。`compose.yaml` 文件格式本身保留不变。
- `aisle app publish`：
  - 默认读取当前目录的 `compose.yaml` 批量发布其中声明的全部服务；`-f <路径>` 指定其他编排文件；`--no-wait` 只发布并写入期望状态，不等 Ready 直接退出。
  - 流程：1) 检查本地 Git 仓库并打包 `git bundle`（用 `gix`/`git` 规则）与可选 vendor 包；2) 写入 `iroh-blobs`；3) 用开发者本机 Minisign Ed25519 私钥签名发布描述 JSON；4) 将签名发布描述与解析后的 `compose.yaml` 期望配置提交给本机 `aisled` 经成员同步分发；5) 未指定 `--no-wait` 时，打开实时进度与运维 TUI 直到所有目标 `Revision` Ready 或出现失败（之后可保持界面看日志，也可按 `q` 退出）。
- 运维命令：
  - `aisle app status [app]`：查看各服务/Revision 在目标节点的状态与健康。
  - `aisle app logs [service] [-f]`：聚合查看各节点运行日志。
  - `aisle app rollback <app> <revision>`：把 `traffic` 权重切回指定旧 Revision。
  - `aisle app down [-f compose.yaml | <app>]`：按编排文件或应用名停止并下线服务实例（默认保留数据目录）。

- **TUI 界面**（Rust `ratatui` crate 实现，布局参考 `docker compose up` 进度列表 + `lazydocker`）：
  - 通过 `aisled` 的 gRPC **server-streaming** 接口（标准 `.proto` 状态与日志消息）实时订阅状态，不用自造 TUI 推送协议。
  - 上半部分实例表：每行是「服务/Revision @ 目标节点」，列显示：`状态（Pulling / Building xx% / Pending / Ready / Failed）`、`源码哈希`、`已分配副本`、`健康检查`、`重启次数`、`当前 CPU/内存`。
  - 下半部分多 Tab 面板：`运行日志`（多机聚合实时滚动）｜`构建日志`（cargo/just 输出）｜`权限审批`（待批准的 `capabilities` 列表，按 `a` 批准、`d` 拒绝并选有效期）｜`流量与事件`（当前 `traffic` 百分比、CloudEvent 触发速率）。
  - 快捷键：`↑/↓` 选行、`Tab` 切面板、`r` 重启实例、`s` 停止服务、`a/d` 权限审批、`q` 退出界面（只 detach 界面，后台服务继续运行）。

## 9 验收

1. **端到端源码发布**：在一台开发机执行 `aisle app publish` 发布一个用 axum 写的 HTTP 服务（遵守 `PORT` 与 `/_/health`、`/_/ready`），目标节点拉取 `git bundle` 校验 BLAKE3 和 Minisign 签名成功，沙箱内离线 vendor 构建出二进制并启动 Ready；修改代码产生新 commit 再发布，新 `Revision` Ready 前旧服务请求零中断。
2. **签名与防篡改拦截**：用未在 `PublisherPolicy` 登记的开发者的密钥签名，或篡改 `git bundle` 一个字节，目标节点拒绝进入构建阶段并给出具体原因。
3. **灰度与回滚**：把 `traffic` 设为旧版本 80%、新版本 20% 发 1000 个请求，流量比例偏差在合理统计范围内；把新版本设为故意返回 500 并调大流量比例，自动回切机制将流量切回旧版本。
4. **scale-to-zero 唤醒**：`min-scale: 0` 的服务静置 60 秒后无运行进程；发送一个 HTTP 请求后平台在请求超时前自动拉起进程并返回正确响应，期间请求不丢失。
5. **事件触发闭环**：配置一个队列触发器，向队列投递 10 条消息，函数收到 `ce-id` 等标准 CloudEvents 头并处理返回 200 后消息被确认；第 3 条先故意返回 500 再返回 200，系统重投后最终恰好成功一次（函数按 `ce-id` 去重）。
6. **TUI 可用**：执行 `aisle app publish -f compose.yaml` 后 TUI 能看到 3 台节点上的构建进度、实时日志与权限申请，按 `q` 退出后服务继续正常运行；仓库 CLI 中不存在 `aisle compose` 子命令。

## 10 关联文档

- 签名与权限：`docs/prd/authz.md`；源码/产物分发底座：`docs/prd/network.md`；队列：`docs/prd/cache.md`；数据持久化：`docs/prd/db.md`。
