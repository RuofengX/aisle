# 身份、ACL、密钥保护与沙箱 PRD

## 1 目标

回答「谁属于这个局域网、哪个程序能对哪台电脑的哪个资源做什么、密钥和代码凭什么可信」。全部基于开放标准（Ed25519、Biscuit、age、Minisign）与成熟 Rust crate 实现，不自造令牌结构、签名信封或密钥包裹格式。

## 2 密钥体系与角色分离（统一 Ed25519）

所有身份密钥统一使用 **Ed25519**（32 字节公钥、64 字节签名），与 iroh `EndpointId` 编码天然一致。**统一算法不等于共用私钥**，四类角色各自独立随机生成：

| 角色密钥 | 用途 | 存储与解锁 |
| --- | --- | --- |
| **网络根钥**（Ed25519） | 签发/吊销成员令牌、签发信任的开发者发布钥策略（`PublisherPolicy`） | 默认不落明文盘；`age` 加密保存，仅治理操作时短暂解锁到内存并清零 |
| **节点 Endpoint 密钥**（Ed25519） | 节点网络身份（`iroh::SecretKey` → `EndpointId`）、成员连接与节点间签名 | `age::pq` 加密保存，启动时由本机受保护恢复钥自动解锁供无人值守运行 |
| **开发者发布钥**（Ed25519） | 签名发布描述文件（Minisign） | 开发者本机保管（Minisign scrypt 加密私钥文件或硬件/外部 CI 持有），根钥通过 Biscuit 声明信任其公钥 |
| **应用实例密钥**（Ed25519） | 运行中的某个应用实例签名自己的心跳租约、证明实例身份 | 由 `aisled` 在拉起实例时生成注入内存，不落全局共享配置 |

- 后量子取舍：不自造 ML-DSA 签名协议。传输抗量子由 iroh 默认混合密钥交换保障；静态密钥由 `age` 0.13 的 `age1pq`（ML-KEM-768 + X25519）保护；确有长期归档防量子伪造需求的签名可选标准 Minisign `SLH-DSA` 格式。依据见 ADR 0006。

## 3 成员凭证：一张标准 Biscuit

成员凭证是一张由网络根钥签名的标准 Biscuit 令牌（`biscuit-auth` 7.1，默认 Ed25519）。

- authority 块固定谓词（这是应用 schema 约定，线格式完全由 Biscuit 官方 protobuf 标准决定）：
  - `node("<EndpointId 的小写 hex>")`：绑定持有该节点的公钥。
  - `name("<可读名>")`：可读名称提示（可选，归属冲突按公钥字典序确定性裁决）。
  - `group("<组名>")`：成员角色/组标签（可多个，用于粗粒度网络权限与 ACL 分组）。
  - `check if time($t), $t <= <过期时间>`（或使用官方 `check_expiration_date` API 设置 TTL，默认如 24 小时，可在线续签）。
- 验证安全红线（写进 `aisle-authz`）：
  - 用 `Biscuit::from_with_limits` 并显式配置 `DeserializationLimits`：限制最大字节数（如 64 KiB）、最大块数（如 8）、`allowed_internal_signing_algorithms` 只允许 `Algorithm::Ed25519`。
  - 构建 `Authorizer` 时设置 `AuthorizerLimits`（限制 `max_steps`，如 10_000，不用受机器负载波动的毫秒超时）。
  - 在 policy/authorizer 中显式使用 `trusting authority` 作用域。
  - **必须注入已认证连接身份**：authorizer 里同时放入 `peer("<实际连接对端 EndpointId hex>")`，策略要求 `peer($p)` 与 `node($p)` 相等。因为 Biscuit 本身不证明私钥持有，这一步由 iroh TLS 已认证的 `remote_id()` 提供，缺了它令牌就能被别的机器偷用。

## 4 应用层 ACL：Biscuit 能力令牌与衰减

- **双层权限模型**：
  1. 连接层（S2）：`EndpointHooks` 查成员令牌与吊销状态，决定「能不能连」。
  2. 请求层（各服务入口）：每次调用携带 Biscuit 能力令牌，验证「能对哪个资源做什么操作」。
- 能力令牌内容：authority 块声明 `right("<资源命名空间>", "<操作>")` 或更细粒度 fact（如 `path_prefix`、`method`、`db_namespace`），TTL 建议短（如 10~15 分钟，由 SDK 自动续期）。
- **权限单调衰减**：程序可把令牌交给下游子任务时，用 `token.append(block)` 追加 `check` 约束（例如只允许更小的路径前缀、只允许只读方法、更早的过期时间）。追加的 `check` 只能收紧权限；不再允许转授时调用官方 `seal()`。
- **跨进程第三方证明（可选能力）**：需要本机主人或外部组管理员背书时，使用 Biscuit 官方 `third_party_request()` → `create_block` → `append_third_party` 流程；策略中必须写死 `trusting <预期第三方公钥>`，不接受任意第三方签名。
- **令牌传输位置（标准协议承载，不自造报文）**：
  - gRPC 调用：放入标准 gRPC metadata `authorization`（值如 `Bearer <biscuit-url-safe-base64>`），由 tonic `Interceptor` 提取校验。
  - 本机管理 IPC：同样走 gRPC metadata。
  - RESP 缓存：连接层已做成员认证，缓存命名空间权限由成员/实例的 `group` 与服务端策略映射决定；如客户端显式发 `AUTH`，只映射为会话级令牌检查。
- **吊销机制（标准接口 + CRDT 传播）**：
  - 令牌验签通过后，调用官方 `revocation_identifiers()` 取全部块的吊销标识原始字节（`Vec<Vec<u8>>`，**不要比较 Base64 字符串**）。
  - 只要任一标识存在于本地吊销集合 `HashSet<Vec<u8>>` 中即拒绝。吊销 authority 块的 ID 会连带使所有由它派生的子令牌失效。
  - 吊销集数据用 `crdts::GSet`（只增集合）维护，通过 `aisle-sync` 在成员间同步；因为令牌有短 TTL，过期令牌可从活跃吊销缓存清理。
- **冲突规则写死**：不引入并发 ACL 状态决议图；同一资源上吊销优先于授权；策略版本号 `policy_epoch` 大者胜。

## 5 默认受控能力与双侧授权

平台默认向应用提供的通用受控能力只有四类：

1. 调用被授权微服务/应用的接口（按服务名 + RPC 方法或资源路径授权）。
2. 访问指定命名空间的 `db` 表/前缀或 `kv` 缓存 key 前缀。
3. 读写白名单目录内的文件（映射为具体路径前缀权限）。
4. 在沙箱里执行白名单程序任务（限定可执行程序、参数模式、CPU/内存/超时）。

**裸 shell 是高危特殊能力**：默认拒绝，必须由目标电脑本机主人在本机显式批准，并绑定不超过 15 分钟的短时租约，过期自动失效。

**双侧授权公式**（每个执行点都强制执行）：

```text
允许执行 ⇔ 能力令牌验证通过（签名、受众、peer_id、TTL、未吊销、Datalog 权限匹配）
        ∧ 目标电脑本机策略允许该应用/开发者/来源做此操作
```

## 6 开发者发布信任与 Minisign 签名

- 发布描述是一份规范化的 JSON 文档（字段固定：格式版本、`app_id`、语义版本 `version`、`commit_oid`、源码 `git bundle` 的 BLAKE3 哈希、构建配置摘要、申请的权限列表），用 **Minisign Ed25519** 签名产生标准 `.minisig` 文件。
- 用 Rust crate 实现：签名用 `minisign` 0.11，验签用 `minisign` 或 `minisign-verify` 0.3。必须显式指定 `KeyAlgorithm::Ed25519`（上游新版默认已是 SLH-DSA），验签参数 `allow_legacy = false`。
- 信任绑定不靠 8 字节短 key ID：网络根钥签发的 `PublisherPolicy`（同样是一张 Biscuit）中包含 `release_key("<开发者 Ed25519 公钥完整 hex>")` fact 及吊销状态。验证顺序：验 Minisign 签名（含完整公钥匹配）→ 查该公钥在 `PublisherPolicy` 中且未吊销 → 核对发布描述里的 bundle 哈希与实际拉取的 bundle 一致 → 核对版本不回退。

## 7 静态密钥保护（age 0.13）

- 节点种子、网络根钥等静态文件全部用标准 `age` v1 格式加密（`age` crate 0.13），不保存任何自造的 KDF 参数 + nonce + 密文结构。
- **无人值守存储**：用 `age` 0.13 的混合后量子 recipient（`age::pq`，`age1pq...`）加密，对应的解密身份文件由本机 OS 权限（`0600`）与系统 keyring（可用时）保护。
- **人的口令备份/恢复**：用 `age` 的 `scrypt::Recipient` 口令加密成独立 age 文件（内部为 scrypt 标准参数，文件头自描述）。口令不写入命令行参数、环境变量、日志或配置文件，交互式读取后立即清零。
- **密码与硬件/恢复方式平行授权同一根钥**：因为 scrypt recipient 不能与别的 recipient 混在同一个 age 文件，采用「同一根钥分别用口令 age 文件和硬件 recipient age 文件独立包裹」的方式——任何一份能解开同一 32 字节根种子即完成授权。两份文件可打包放在普通目录里带外分发，格式依然是标准 age 文件。
- **硬件钥匙路径（YubiKey 插件内嵌单体分发）**：构建发行二进制时用 `include_bytes!` 把 `age-plugin-yubikey` 可执行文件内嵌进主程序。平时不落地；用户选择 YubiKey 解锁时，释放到权限 `0700` 的本机私有固定目录并校验文件哈希一致后从该固定路径执行，按 age-plugin 标准 stdio 协议通信（**不查找 `PATH`、不要求预装**）。macOS 按原始字节写入（不加隔离属性）保留原代码签名。工程依赖提示：Linux 上插件仍需系统 `libpcsclite` 与运行中的 `pcscd` 服务才能访问 USB 钥匙。文档与 CLI 必须提示官方安全事实：其可提取种子的 PIV 模式不防高权限本机进程提取；治理签名在主机内存用解出的 Ed25519 根私钥短暂完成并清零。

## 8 本机 IPC 身份认证与应用沙箱

- **本机控制与数据通道**：`interprocess`（或 tokio Unix socket / Windows 命名管道）承载 **gRPC over UDS/named pipe**，协议用标准 `.proto`（`AdminService`、`RuntimeService`）。监听权限仅允许本机授权用户（目录权限 `0700`、socket 权限或 Windows 管道 SDDL/DACL）。
- **防同机进程冒充**：
  - 仅核对 PID/UID 不够（PID 会复用、同 UID 可仿冒）。`aisled` supervisor 为每个应用实例**单独预创建私有 socket 对/监听 fd**，在启动子进程时通过标准 fd 传递（如环境变量 `AISLE_RUNTIME_FD`）把已连接 socket 直接交给子进程。
  - 应用通过这条已绑定的私有 socket 连接 `aisled`，天然绑定到该进程实例；需要额外校验时用 `SO_PEERCRED` / `PeerPidfd`（Linux）或 `LocalPeerToken`（macOS）或 Windows SID 做辅助确认。
- **子进程沙箱（在独立子进程内执行，绝不污染 `aisled` 主进程）**：
  - 运行应用与执行 `cargo`/`just` 构建都在独立低权限用户/子进程中执行。
  - Linux：清空 capability（`caps`）→ 设置 `no_new_privs` → 文件/网络访问限制 `landlock`（0.4.x，关键权限用 `HardRequirement` 或显式检查返回状态，不允许默认 `BestEffort` 静默放行）→ 系统调用白名单 `seccompiler`（0.5）→ 资源限额 `rlimit` / cgroup（CPU、内存、最大进程数、文件大小）与执行超时。
  - macOS / Windows：首期使用独立低权限用户 + 目录权限与进程限额；沙箱能力边界在 `status` 与文档中如实标注，不假装跨平台 syscall 隔离已完全一致。
  - 不可信代码要求沙箱时，若内核沙箱初始化失败应 **fail-closed 拒绝启动**；只有本机主人在配置中显式允许降级才运行，并在日志/TUI 标红提示。

## 9 验收

1. 节点密钥 32 字节种子能直接转为 iroh 密钥与 Biscuit Ed25519 私钥；成员令牌里 `node` 与实际连接 `remote_id` 不符时即使签名有效也验权失败。
2. 超尺寸/超块数/非 Ed25519 的恶意构造 Biscuit 被 `DeserializationLimits` 拒绝；超限复杂查询被 `max_steps` 拒绝。
3. 持有者离线把一张目录读写令牌用 `append` 收窄为「子目录只读」，收窄后读子目录成功、写文件或读父目录失败；吊销父令牌 authority 的 `revocation_identifier` 后，所有派生令牌一并失效。
4. 同一个根种子分别生成 scrypt 口令 age 文件和 `age1pq` recipient age 文件，任一方式均可解锁同一根钥；错误口令解密失败且不明文落盘。
5. 用 Minisign Ed25519 签名的发布描述验签通过；换成未在 `PublisherPolicy` 中登记的开发者的合法签名，或因篡改 bundle 导致哈希不符，均被拒绝。
6. 在启用沙箱的 Linux 测试环境中，运行中的应用或 `build.rs` 尝试读取授权目录之外的文件、发起未授权外网连接或执行高危系统调用被沙箱拦截，而 `aisled` 主进程不受影响。

## 10 关联决策

[ADR 0004](../adr/0004-two-layer-acl-with-biscuit.md)、[ADR 0006](../adr/0006-unified-ed25519-and-age-keys.md)、[ADR 0003](../adr/0003-native-process-source-distribution.md)、[ADR 0008](../adr/0008-embedded-base-and-unified-app-publish.md)。
