# 原生独立进程、Git 源码分发与 Serverless 发布标准

状态：已接受。

## 背景

aisle 的应用是跨多台电脑运行的原生程序，交付与运维采用「publish：类 Serverless 的 CI/CD 范式」。为了贯彻「尽可能少自创规约」，源码包、签名、构建任务、函数接口、部署描述与事件格式全部复用业界开放标准，不发明自有的包格式或清单 DSL。

## 决策

1. **运行形态：原生 Rust 独立进程**：
   - 应用以独立 OS 进程运行，不嵌入 `aisled` 地址空间、不用 `dlopen` 传递 Rust trait（规避 ABI 不稳定与权限共享问题）。
   - `aisled` 负责拉起、监管、资源限额、崩溃重启与沙箱隔离；应用运行在独立低权限用户/沙箱下。
   - `aisled` 与应用之间通过**已预绑定并传入子进程的私有 Unix socket / 命名管道**连接，承载**标准 gRPC**（`tonic`），不再自造 JSON-RPC 消息结构。`aisled` 用 fd 绑定与 OS 进程凭据确认对端实例身份。
2. **源码分发：Git bundle 标准格式**：
   - 源码包为 `git bundle` 文件（记录完整 `commit_oid`，支持全量与增量）。Git 仓库与对象操作默认通过纯 Rust `gix` 库内嵌完成；`.gitbundle` 文件在 `gix` 未支持覆盖的生成/校验步骤回退标准 `git` CLI（详见 ADR 0008）。不使用 `cargo package` 包或自造源码 tar 格式。
   - bundle 文件作为 blob 存入 `iroh-blobs` 分发（BLAKE3 内容寻址）。
3. **构建标准：Cargo + justfile + 沙箱**：
   - 构建步骤优先执行 `just build`（`just` CLI），无 `justfile` 时回退 `cargo build --release --locked`。
   - 支持 `cargo vendor` 离线依赖包（同样作 `iroh-blobs` blob 分发，通过 Cargo 标准 source replacement 与 `--frozen` 实现无外网构建）。
   - 构建在隔离工作树与沙箱子进程（默认禁外网、限时限量）中执行，防 `build.rs` 与过程宏投毒；用 `cargo metadata` 定位编译产物，生成不可变 `Revision` 目录。
   - 明确不做 GitHub Actions YAML 兼容执行器。
4. **开发者签名与信任**：
   - 发布描述为普通 JSON（版本、commit OID、bundle BLAKE3 哈希、构建配置摘要、申请权限等），用 **Minisign Ed25519** 标准格式签名。
   - 根钥签发一张 Biscuit 策略（`PublisherPolicy`）声明信任的开发者完整公钥（`release_key` fact）；开发者用私钥自行签名发版，无需根钥每次在场。
   - 每台电脑的本机策略独立决定是否拉取、编译与运行某开发者的包。
5. **部署描述与运行契约采用开放标准**：
   - 编排文件使用标准 **Compose Spec `compose.yaml`** 子集 + 官方允许的 `x-aisle` 扩展字段，不自造私有 TOML/YAML 格式。
   - 函数托管接口采用 **OpenFaaS Workloads HTTP** 契约（`PORT` 环境变量 + `/_/health` + `/_/ready`）。
   - 版本与流量生命周期借 **Knative Serving** 的 `Revision` / `traffic(percent)` / `min-scale` / `max-scale` 模型（无 K8s 依赖）。
   - 事件触发统一用 **CloudEvents v1.0.2**（`cloudevents-sdk`），所有触发源最终转成 HTTP POST 到函数端点。
   - TUI 用 `ratatui` 参考 `docker compose` 体验，通过 gRPC server-streaming 订阅状态与日志。

## 影响

- 应用不使用进程内嵌脚本运行时，统一为独立原生进程。
- 发布信任基于开发者 Minisign 签名 + Git bundle 源码 + Cargo 离线依赖。
- 运维形态为单守护进程 `aisled` + 本机 CLI + 本机 socket 管理接口（标准 gRPC），不监听管理 TCP 端口。
