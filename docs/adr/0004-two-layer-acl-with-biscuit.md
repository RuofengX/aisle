# 双层 ACL：Biscuit 统一承载成员凭证与能力令牌

状态：已接受。

## 背景

调研表明：

1. 所有 Overlay VPN 的网络 ACL 本质上都是数据包过滤，只能管 IP、端口和组，无法区分「哪个进程对哪个文件/方法做什么」。
2. `biscuit-auth` 7.1（Eclipse 官方 Rust 实现）原生使用 Ed25519，和 iroh `EndpointId` 密钥编码完全一致，且自带权限衰减、吊销标识与离线 Datalog 验证。
3. 如果成员凭证自造一套 struct、ACL 又自造一套格式，就要维护两套签名与吊销代码。

## 决策

1. **统一使用 Biscuit（`biscuit-auth` 7.1，Ed25519）**：
   - **成员凭证就是一张由网络根钥签发的 Biscuit 令牌**：authority 块含 `node("<EndpointId hex>")`、`group(...)`、初始 `right(...)` 与 TTL。删除自造 `Credential` struct，也不再使用 JWT（避免双令牌体系）。
   - **应用能力令牌也是 Biscuit**：包含资源与操作权利（如 `right` / `path_prefix` / `method`），通过 `append` 追加 `check` 实现权限只能收紧不能放大的离线衰减；不可再转授时可调用 `seal()`。
2. **防伪冒绑定（peer_id 匹配）**：
   - Biscuit 是持有者令牌，不能单独证明持有者拥有公钥对应私钥。因此验证时必须把已认证 iroh 连接的 `conn.remote_id()` 作为 `peer(...)` 事实注入，策略要求 `peer($p)` 与 `node($p)` 相等。
   - gRPC 调用从标准 metadata `authorization` 提取令牌，在 tonic `Interceptor` 中执行检查；将已认证 `peer_id` 通过连接上下文传入，不信客户端自报身份。
3. **强制反序列化与执行限额**：
   - 配置 `DeserializationLimits`（限制令牌大小、块数，`allowed_internal_signing_algorithms` 仅限 `Algorithm::Ed25519`）与 `AuthorizerLimits`（限制 `max_steps`）。策略事实域显式声明 `trusting authority` 或指定公钥。
4. **吊销模型（标准接口 + 现成 CRDT）**：
   - 用 `revocation_identifiers()` 返回的原始字节（`Vec<u8>`）建集合查询；吊销某块 ID 会使其所有派生后代令牌失效。
   - 吊销集合用 `crdts::GSet`（只增集合）经同步层传播，各节点本地离线查询。令牌带短 TTL（能力令牌如 10~15 分钟自动续期），过期标识可清理；遇到泄露时吊销成员 authority 块 ID。
   - 冲突规则固定：吊销优先于授权，策略版本号大者胜；不做并发 ACL 图状态决议。
5. **双层权限职责划分**：
   - 连接层（`EndpointHooks` + 可选 L3 TUN 组端口过滤）：管「能否建立网络连接」的粗粒度准入。
   - 请求层（gRPC Interceptor、RESP key 前缀 ACL、能力执行器）：管「具体操作是否允许」，强制点放在资源所在进程/服务端。
6. **默认四类受控能力 + 裸 shell 特例**：
   - 默认能力仅限：远端接口调用、指定命名空间的 `db`/`kv` 数据、白名单目录文件、沙箱内白名单程序执行。
   - 裸 shell 默认拒绝，须本机主人显式批准并绑定不超过 15 分钟的短租约。
   - **双侧授权**：调用方令牌允许 ∩ 目标电脑本机策略允许。本机策略始终有一票否决权。

## 影响

- 全链路只有一套令牌格式、一套签名算法和一套吊销标识机制。
- `PacketInterceptor` 等可窥探其他应用明文的特权钩子不向普通应用开放。
