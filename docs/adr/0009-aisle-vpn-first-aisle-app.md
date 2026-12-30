# `aisle-vpn` 是一等公民 aisle app，核心只提供通用 L3 能力

状态：提议（待确认）。

## 背景

PRD 原有的可选 `aisle-vpn` 列在核心分层 S3b（crate `aisle-vpn`，依赖 `aisle-net` 与 `aisle-authz`，由 `aisled` 可选引入）。实际落地时发现：

1. 用户明确提出「aisle 的生态就是 aisle 核心 + 各种 aisle app」，`aisle-vpn` 应作为**第一个 aisle app**，用与其它应用相同的进程模型、权限、发布与沙箱，检验 SDK 是否真够用（同 ADR 0008 对内置服务的「无后门」要求）。
2. 把 `aisle-vpn` 放进核心 crate 会让一个需要 `CAP_NET_ADMIN` 的组件跟着 `aisled` 主进程能力走，违背「底座不持有额外特权、沙箱 fail-closed」的边界。
3. 核心已有 `aisle_net::routing` 的虚拟地址与逐跳转发纯函数以及 `aisle/net/1` 的 Babel 路由与转发底座，把 TUN、端口策略白名单与用户态交互放在 app 里，核心只需补一层通用 `NetService` 契约。

## 决策

1. **`aisle-vpn` 是独立 aisle app**：放在 `apps/aisle-vpn/`，不属于核心 workspace 成员，只依赖 `aisle-sdk` 与 `tun-rs` 等第三方库，经 `aisle app publish` 发布、托管与升级。不再创建 `crates/aisle-vpn` 核心 crate。
2. **核心提供通用 L3 虚拟网络能力**（所有应用可复用，不绑定 VPN 产品）：
   - `aisle-net` 已有 `VirtualAddrConfig`、`forward_ipv6_to`、`SourcePolicy`、`BabelRouteTable`；新增 `net.proto` 的 `Packet` stream RPC（同 `aisle/net/1` ALPN，逐跳发 IPv6 包，中继不解析内容）
   - `aisle-proto` 新增 `aisle.net.v1.NetService`（`NetInfo`、`Tunnel` 双向流），挂在实例 `service.sock` 上，由实例能力令牌 `net:l3` 的 `send`/`receive` right 控制；`aisled` 主 Router 挂上 `alpn::NET` 并运行 Babel 邻居链接
   - 入站/出站包校验、TTL 递减、目的端口白名单策略（默认拒绝）、有界队列与限流计数都在核心完成；app 只读写整包
3. **单一形态：三层 TUN，特权边界明确**：`aisle-vpn` 只把 `/dev/net/tun` 与核心的 L3 包隧道接通，**不提供 SOCKS 代理或其它代理模式**（代理/出口场景属于其它 app 的事，不进 `aisle-vpn`）。需 `CAP_NET_ADMIN` 与管理员显式批准（管理员 `setcap` + 本机主人审批的命名沙箱 profile，仍启用 Landlock 文件限制与只允许 `/dev/net/tun`）。未批准时 `/_/ready` 503 且原因明确，不静默降级。
4. **系统路由边界不变**：默认不接管路由、不改网关；仅在显式 `add_prefix_route` 时由 app 增加/删除一条指向虚拟前缀的路由，验收断言默认路由前后一致。
5. **权限双审与审计**：`net:l3` 与 `shell`/`governance` 同级需本机主人显式审批、不可自动继承；对隧道开关与各类丢弃原因计数并产生 Watch 事件，不记录包内容。

## 影响

- 文档：新增 [vpn-app.md](../prd/vpn-app.md) 设计稿；[network.md](../prd/network.md) §10 的 `aisle-vpn` 仍为可选接入层，但实现形态从「核心可选 crate」修正为「aisle app」。
- 分层契约：`docs/architecture/layers.md` 中 S3b `aisle-vpn` 的 crate 行在实现落地时移除或改为「应用层：apps/aisle-vpn（不计入核心依赖白名单）」。
- `aisled` 不因启用 VPN 而获得新特权；未批准或沙箱失败时 app 启动失败但旧 Revision 继续服务。
- 其它基于 L3 的后续 app（如出口代理、协议桥）可直接复用核心 `NetService` 与新 `Packet` stream，而不必重复实现 TUN 与逐跳转发。
