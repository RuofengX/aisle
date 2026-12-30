# aisle-vpn：第一个 aisle app（L3 虚拟 IPv6 接入）设计稿

状态：设计稿（待确认）。配套决策见 [ADR 0009](../adr/0009-aisle-vpn-first-aisle-app.md)，边界依据见 [ADR 0007](../adr/0007-multihop-hop-by-hop-routing.md)、[ADR 0008](../adr/0008-embedded-base-and-unified-app-publish.md) 与 [network.md §10](network.md)。

## 1 定位：aisle 生态 = aisle 核心 + aisle apps

aisle 只有两层交付物：

1. **aisle 核心**（`aisled` 及 S1~S7 基础 crate）：只提供所有应用共享的底座——组网/加密连接、成员准入、Babel 多跳路由、Raft/SQL、内嵌缓存队列、ACL/能力令牌、发布与进程监管。核心不内置任何具体业务功能。
2. **aisle app**：用 `aisle-sdk` 编写、经 `aisle app publish` 分发的原生 Rust 独立进程（`aisle-services` 里的服务目录、软件源仓库也是同样形态的 app）。每台节点上由本机 `aisled` 托管（`AISLE_RUNTIME_FD` + 能力令牌 + 沙箱）。

**`aisle-vpn` 是第一个一等公民 aisle app**（不再是核心 workspace 里的 `aisle-vpn` crate）。它让未改任何代码的传统 TCP/IP 程序，通过虚拟 IPv6 与其它成员节点上的程序互通。核心只提供它需要的**通用 L3 虚拟网络能力**（见 §7），TUN 网卡、端口过滤策略、用户态交互全部属于这个 app。

```text
         传统程序（未改代码）                        原生 aisle 应用
  socket 读写虚拟 IPv6 (fd00:xxxx::/64)       aisle-sdk / tonic / redis / SQL
                  │                                         │
                  ▼  TUN 网卡 aisle0                                │
     ┌──────────────────────────┐                             │
     │  aisle app: aisle-vpn    │   （独立原生进程，被 aisled 托管、受沙箱与能力令牌约束）
     │  TUN ↔ 包校验 ↔ 流式隧道 │
     └────────────┬─────────────┘                             │
                  │ 实例私有 socket（AISLE_RUNTIME_FD，gRPC）  │
                  ▼                                           ▼
     ┌───────────────────────────────────────────────────────────────┐
     │          aisled 核心：NetService + Babel 路由 + 逐跳转发        │
     │   iroh 1.7 加密流（aisle/net/1）：IP 包逐跳发送 / 多跳接力       │
     └───────────────────────────────────────────────────────────────┘
                  │
          其它成员节点 aisled → 它的 aisle-vpn app → 它的 TUN → 它的传统程序
```

## 2 目标与非目标

### 目标
- 成员节点上任意未改代码的传统 IPv6 程序，能与其它成员节点的程序用虚拟 IPv6 互通（ping/TCP/UDP 均走同一套转发）。
- 复用核心已有能力：`aisle_net::routing::{VirtualAddrConfig, forward_ipv6_to, PacketAction, SourcePolicy, build_ipv6_packet}`、`BabelRouteTable` / `resolve_target`、`aisle/net/1`（`NetTunnel.Relay` 与 `Babel`）、成员租约与吊销、实例沙箱与能力令牌。
- 多跳拓扑（A—B—C，A 不直连 C）上自动经 B 转发；TTL 逐跳递减；源地址伪造丢弃；成员吊销即路由失效。
- 单一形态：三层 TUN（需本机主人显式批准）；不提供 SOCKS 代理模式、不做用户态 TCP 栈。

### 非目标
- 不做全局出口/VPN 网关、不接管默认路由、不改 iptables/nftables、不做 DNS 劫持或全局分流；不做公网匿名化。
- 不引入用户态 TCP/IP 协议栈（`smoltcp` 等）：TUN 只收发 IPv6 包，由主机内核处理 TCP/UDP 状态。
- 不自造隧道握手/加密：隧道只承载 IP 包，加密与成员准入完全复用 iroh QUIC/TLS 1.3 + `EndpointHooks`。
- 不做手工源路由/路径名单，不使用自创评分公式（沿用 ADR 0007）。

## 3 虚拟地址与成员目录

- 地址方案沿用已实现的 `aisle_net::routing::VirtualAddrConfig`：
  `虚拟 IPv6 = 网络前缀(高 64 位) | BLAKE3(节点 EndpointId 32 字节公钥)[..8]`（大端）。
- 网络前缀存于网络描述与节点配置（新增 `DaemonConfig.virtual_prefix: Option<u64>`，默认由网络名 + 根公钥派生并写回配置；开发集群 `aisle dev up` 显式生成）。
- 成员目录：核心在 `Membership` 变化时把每个成员的 `EndpointId` 映射为虚拟 IPv6（确定性，无需额外表）；反向由目标虚拟 IPv6 反查成员（成员数小，线性/小索引均可，实现放核心侧一次构建）。
- 只有当前有效成员（未过期未吊销）拥有可路由虚拟地址；吊销即从可路由集合移除。

## 4 数据平面

### 4.1 包格式与校验
- 只处理 IPv6（40 字节固定头 + `payload_len`）。核心校验 `len == 40 + payload_len`、`version == 6`、目的地址在虚拟前缀内；其他包直接丢弃并计数。
- 单包上限 2048 字节（含头）；TUN MTU 设 1280（IPv6 最小值）避免分片；不回 ICMPv6（丢弃计入计数器，可选后续增强）。

### 4.2 逐跳转发（核心侧，复用现有纯函数）
核心对每个来自 app 的本机出站包、以及每个从 `aisle/net/1` 收到的入站包，执行同一套决策（`forward_ipv6_to`）：
1. 来源校验：直连上游邻居 `conn.remote_id()` 发来的包，其 `src` 必须等于该邻居的虚拟 IPv6（或本机显式代理授权 `SourcePolicy`），否则 `DropSpoofedSource`。
2. 本机出站包（来自本机 app）的 `src` 必须是本节点虚拟 IPv6，否则拒绝（防本机应用冒用）。
3. `dst == 本节点虚拟 IPv6` → `DeliverLocal`（投递给本机 app 的隧道流）；`hop_limit <= 1` → `TtlExpired` 丢弃；查 Babel 路由无路由 → `Unreachable`；否则 `TTL-1`、`dst` 不变转发给下一跳（直连或经 Babel 选出的邻居），通过 `aisle/net/1` 的 IP 包流发出。
4. 环路由 TTL 自然耗尽（不使用 `seen` 列表）。

### 4.3 端口/协议白名单（粗粒度兜底）
- 默认拒绝：只有本机配置（或能力令牌 `net` right）允许的 TCP/UDP 目的端口可通过；在**发送侧**和**接收侧**各检查一次。
- 白名单放在网络配置（如 `vpn_policy.allowed_tcp_ports = [22, 443, 8080]`、`allowed_udp_ports = []`）；ICMPv6 默认允许（便于调试），可由配置关闭。
- 实现方式：核心解析 IPv6 头后的第一个上层头（仅 TCP=6 / UDP=17 端口字段，不遍历扩展头；带扩展头的包默认丢弃）。

### 4.4 反压与限流
- 每实例入站队列有界（如 64 包）：满则丢弃最新包并计数，绝不阻塞 Raft/其它 RPC。
- 每实例出站包速率受限于令牌桶（如 5000 包/秒，可配）；超限丢包计数，`/_/health` 暴露计数器。

## 5 运行形态（app 侧）：只有三层 TUN

`aisle-vpn` 不提供 SOCKS 代理（也不做用户态 TCP 栈）；只有下面这一种形态，需本机主人显式批准：
- `aisle-vpn` 打开 `/dev/net/tun`，创建名为 `aisle0` 的 TUN 设备并配置虚拟 IPv6 /64 前缀地址，读写原始 IPv6 包。
- **路由边界**：`aisled` 与 `aisle-vpn` 都**绝不改默认路由**。为让传统程序按虚拟 IPv6 找到 TUN，管理员可手工执行一条仅限网络前缀的路由命令（如 `ip -6 route add fd00:xxxx::/64 dev aisle0`）；可配置 `x-aisle.net.add_prefix_route: true` 让 app 在启动时自行添加、退出时删除这一条前缀路由（需要 `CAP_NET_ADMIN`）。测试断言默认路由/网关前后不变，路由表唯一变化是这一条前缀路由（若启用）。
- **特权模型（明确而诚实）**：`aisle0` 需要 `CAP_NET_ADMIN`。普通 `aisled` 启动的应用沙箱会清空 capability 并设 `no_new_privs`，因此 `tun` 模式使用单独命名的**本机主人显式批准 profile** `tun`：
  - app 二进制由本机管理员 `setcap cap_net_admin+ep` 授权（或通过 systemd 运行器 / 在 user namespace 内赋予），`aisled` 对该 app 不再清空 capability 且不设 `no_new_privs`，使 exec 时 file capability 能生效；
  - **内核约束（实现已按此取舍）**：`landlock_restrict_self` 对没有 `CAP_SYS_ADMIN` 的进程要求先设 `no_new_privs=1`，而 `no_new_privs=1` 会让 exec 忽略 `setcap` 的 file capability，两者互斥。因此 `tun` profile 跳过 Landlock（并在 `degraded_reasons` 里明确记录原因），只保留 rlimits 与 capability 不清空；默认 `Standard` profile 行为完全不变（清空 capability + `no_new_privs` + Landlock fail-closed，`/dev/net/tun` 被拒）；
  - 未获本机批准时 `aisled` 仍以普通沙箱启动 app，app 在 `/_/ready` 返回 `503` 并给明确原因（`tun_privileged_profile_not_approved` 或 `tun_device_open_denied`），不会假成功。
- 本机批准通过 `trusted_publishers`/`compose` 的 `x-aisle.net` 声明 + 本机主人审批流（同 `capabilities` 需要审批的资源）实现。

## 6 隧道协议与核心需要补的接缝（明确核心 vs app 边界）

`aisle-vpn` app 只通过本机实例私有通道（`AISLE_RUNTIME_FD` / `service.sock`）与本地 `aisled` 说话；所有跨节点行为都由 `aisled` 的通用核心能力完成。

### 6.1 新增根 proto 服务（`aisle.net.v1.NetService`，挂在实例数据面 `service.sock` 的 tonic 上）
```proto
package aisle.net.v1;

message NetInfoRequest {}
message NetInfoResponse {
  string endpoint_id_hex = 1;          // 本节点 64 位 hex
  string virtual_ipv6 = 2;             // 本节点虚拟 IPv6（字符串形式）
  string prefix = 3;                   // 网络前缀（如 fd00:...:/64 的 u64 hex）
  repeated Peer { peers = 4; }         // 当前有效成员的 EndpointId ↔ virtual_ipv6
  bool tun_mode_approved = 5;
}
message Peer { string endpoint_id_hex = 1; string virtual_ipv6 = 2; }

message Ipv6Packet { bytes packet = 1; }

service NetService {
  rpc NetInfo(NetInfoRequest) returns (NetInfoResponse);
  // 双向流：app 推本机发出的 IPv6 包，并接收送达本机的 IPv6 包。
  rpc Tunnel(stream Ipv6Packet) returns (stream Ipv6Packet);
}
```
- 在 `aisle-node` 的 `data_plane.rs` 嗅探分流出的 gRPC 路径上加 `NetServiceServer`；实例身份仍只取自 `service.sock` 所在目录（不信任自报）。
- 权限：打开 `Tunnel` 必须实例能力令牌含 `net:l3` 的 `send` 与 `receive` right（双侧授权 + 本机审批），且吊销后立即断开该流、停止收发包。
- 跨节点承载：在 `aisle_net` 现有 `net.proto` 的 `NetTunnel` 服务里新增 `rpc Packet(stream Ipv6Packet) returns (stream Ipv6Packet);`（同 `aisle/net/1` ALPN，逐跳发送；中继节点不解析包内容，只按 §4.2 决策转发）。
- `aisled` 内部：
  - 启动时创建 `BabelNetNode`（`BabelRouteTable` + `VirtualAddrConfig` + `Membership`）、把 `RelayProtocol` 与 Babel 链接 driver 挂到主 Router 的 `alpn::NET` 上（当前 daemon 尚未挂 `alpn::NET`，这是前提项）。
  - 成员连接维护：对每个在线成员建立到其 `aisle/net/1` 的连接用于路由交换与 IP 包流；吊销时 `Membership` 驱动清理。
  - 入站分派：收到的 IPv6 包按 §4.2 转发（`forward_ipv6_to`）；`DeliverLocal` 投递给本地隧道流（按本节点 `aisle-vpn` 实例）；`Forward` 走下一跳。
- 可选扩展（非本阶段必须）：`ctx.net().open_stream(target_virtual_ipv6, port)` 让 app 直接经多跳字节隧道连 TCP（复用 `relay::connect_tunneled`），供其它 L3-less app 使用；`aisle-vpn` 自身不用它。

### 6.2 其他核心改动
| 位置 | 改动 | 为什么必须 |
| --- | --- | --- |
| `aisle-proto` | 新增 `proto/aisle/net/v1/net.proto`（`NetService`） | 核心与 app 的唯一契约 |
| `aisle-net` | `net.proto` 加 `Packet` stream RPC；`BabelRouteTable` 暴露「虚拟 IPv6 → EndpointId」反向查；`forward_ipv6_to` 支持按目的端口做策略回调 | IP 包逐跳承载与端口白名单 |
| `aisle-node` | daemon 挂 `alpn::NET`（Relay + Babel）；`NetService` 进 `service.sock`；能力令牌校验 `net:l3`；入站队列/限流/计数器；`virtual_prefix` 配置 | 核心提供通用 L3 能力 |
| `aisle-publish` | `Capabilities` 加 `net: Vec<String>`；`x-aisle.net`（`mode`、`allowed_tcp_ports`、`add_prefix_route`）解析；`requires_capability_approval` 把 `net:` 列为需本机主人显式审批 | 权限与配置声明 |
| `aisle-node` 沙箱 | 命名 profile `tun`：保留 `CAP_NET_ADMIN`（管理员 `setcap` 授权）、允许 `/dev/net/tun` rw，Landlock 其它限制不变；默认仍 fail-closed；批准开关在节点配置与本机审批记录中 | TUN 模式需要 |
| `aisle-node` 启动器 | 允许 `compose` 的 `ports` 声明额外回环绑定端口（例如 Magic DNS 5354），沙箱 `allow_tcp_bind_ports` 含 `spec.port` + 声明端口 | Magic DNS 监听 |
| `aisle-sdk` | 新增 `NetClient`：`net_info()`、`tunnel()` 流封装、可选 `open_stream`；在 `AppContext` 暴露 `ctx.net()` | app 使用的 SDK 入口 |
| `aisle-cli` | `aisle app status aisle-vpn` 显示 Ready/TUN 模式/包计数；`aisle status` 显示本节点虚拟 IPv6 与前缀；`aisle dev up` 为 3 节点生成同一前缀 | 可观测性 |

## 7 权限模型（双层）

1. **成员准入**：`aisle-vpn` 不直接碰 iroh；跨节点 IP 包都在已通过 `EndpointHooks` 的成员连接上传送，陌生人不可达。
2. **实例能力**：`aisle-vpn` 在 `compose.yaml` 的 `x-aisle.capabilities.net: ["l3"]` 声明；本机主人需在 `aisled` 审批流显式批准（`net:l3` 与 `shell`/`governance` 同级不可自动授予），实例令牌含 `right("net:l3","send")`/`right("net:l3","receive")`；续签联动与吊销立即断流。
3. **端口白名单**（§4.3）在每跳发送与最终送达两端强制；越权包丢弃并计数，不回报内部细节。
4. **审计**：核心对每个 `net:l3` 隧道开启与关闭、丢弃原因（spoof/ttl/unreachable/denied_port/malformed）做计数与事件日志（Watch 事件），不记录包内容。

## 8 发布与生命周期

- 仓库布局：`apps/aisle-vpn/`（**不属于核心 workspace 成员**，独立 `Cargo.toml`，只依赖 `aisle-sdk` 路径与 `tun-rs` 等第三方库；构建经 `aisle app publish` 的离线 vendor 沙箱）。
- `apps/aisle-vpn/compose.yaml` 示例：
```yaml
name: aisle-vpn
services:
  vpn:
    command: ["./aisle-vpn"]
    environment:
      VPN_DNS_LISTEN: "127.0.0.1:5354"
    deploy:
      replicas: 3                # 每节点 1 个实例；由 desired_sync 放置
    x-aisle:
      source: "./apps/aisle-vpn"
      capabilities:
        net: ["l3"]
      net:
        mode: "tun"
        allowed_tcp_ports: [22, 443, 8080]
        allowed_udp_ports: []
        add_prefix_route: true
      scale:
        min-scale: 1
        max-scale: 1
```
- 每节点只跑 1 个 `aisle-vpn` 实例（放置模型与现有 `replicas` 按节点 1 副本一致）；app 的 OpenFaaS 健康契约照常：`/_/health` 永远 200、`/_/ready` 只有在 TUN 设备就绪且至少有一条 `net:l3` 隧道时 200，否则 503 并给出原因（`aisled` 保留旧 Revision）。
- 升级（新 Revision）失败不影响旧实例继续转发；`aisle app down aisle-vpn` 跨节点同步停掉全部实例并关闭 TUN 设备、删除前缀路由（若启用）。
- 吊销成员：成员表/路由表更新后其虚拟地址不再可路由；既有 `aisle/net/1` 连接被 `EndpointHooks` 主动关闭。

## 9 用户可观测与 CLI

- `aisle app status aisle-vpn`：Ready、本节点虚拟 IPv6、活跃隧道、收发包/丢弃计数。
- `aisle app logs aisle-vpn`：启动日志、TUN 权限被拒原因、策略拒绝计数（不打印包内容）。
- `aisle status`：本节点虚拟 IPv6 与网络前缀，供用户配置 `ping6` / 前缀路由。
- app HTTP 端点（可选）：`/status` 返回 JSON 统计（只绑定分配端口，需实例令牌；对外暴露由 ingress 路由决定）。

## 9.5 Magic DNS：用设备名解析虚拟 IPv6

目标：成员可用**设备名**（成员令牌 `name()` fact 的可读名）而非 64 位 hex 或 IPv6 文字地址访问对方，例如 `ping6 macbook.aisle`。

- **设备名来源与规范化（核心侧）**：`NetService.NetInfo` 的 `NetPeer` 新增 `display_name`。核心从成员令牌 `name()` fact 取名（缺省沿用 endpoint hex 前 16 位回退），并做 DNS 安全规范化：小写、只保留 `[a-z0-9-]`、其它字符换 `-`、连续 `-` 合并、去首尾 `-`、截断 63 字符；规范化后为空则回退 endpoint hex 前 12 位。
- **确定性去重**：按 `endpoint_id_hex` 字典序排序，第一个保留裸名，重名依次加 `-2`、`-3`（追加后缀后仍 ≤63 字符）。所有节点对同一成员集算出同一映射，不依赖本地成员表顺序。
- **app 内置应答器**（`apps/aisle-vpn/src/dns.rs`，用 `hickory-proto` 编解码，不引入重型 DNS server）：
  - 默认监听 `127.0.0.1:5353`（环境变量 `VPN_DNS_LISTEN` 可改；`VPN_DNS_ENABLED` 默认 true；`VPN_DNS_DOMAIN` 默认 `aisle`，空串表示只答裸名）。
  - `AAAA <name>` 与 `AAAA <name>.aisle` → 成员虚拟 IPv6（权威应答，TTL 30s）；`PTR <反向 ip6.arpa>` → `<name>.aisle.`；`A` → NOERROR/NODATA（不伪造 IPv4）；未知名 → `NXDOMAIN`；非 QUERY → `NOTIMP`；非 IN class → `REFUSED`；格式错误 → `FORMERR`。大小写与尾点不敏感。UDP 512 字节上限（EDNS 按其上限）超限置 TC=1；TCP 2 字节长度前缀、单连接多查询。
  - `/status` 增加 `dns { enabled, status, listen, domain, records }`；`GET /dns/records` 列出 `{name, fqdn, ipv6, endpoint_id_hex}`；`VPN_DNS_ENABLED=true` 且绑定失败时 `/_/ready` 返回 503 `dns_bind_failed`。
- **系统级解析（split DNS，默认开启）**：Magic DNS 应答器本身不递归、不转发；但 app 会在 TUN 与应答器就绪后把**单一域**（`VPN_DNS_DOMAIN`，默认 `aisle`）注册到宿主解析器（`VPN_SYSTEM_DNS`：`auto` 默认尽力注册、失败不影响 ready；`required` 失败则 `/_/ready` 503 `system_dns_failed`；`off` 关闭），让系统直接解析成员设备名（`ping6 macbook.aisle`、`curl http://macbook:8080/`）。
  - Linux 后端走 `systemd-resolved`：在 TUN 链路上设 `default-route no` → `domain <domain>` → `dns <loopback:port>`（split DNS，**绝不设置默认 DNS 路由**，其它域名仍走本机原有 DNS）；退出或 TUN 消失时 `resolvectl revert <link>` 恢复。
  - 只在「宿主 `resolved` 的链路表里同名且同 ifindex 的链路」上下发（比对 `resolvectl status` 与 `ip -o link show <name>`），避免跨 netns 误改宿主另一个接口。
  - 权限与失败处理：`org.freedesktop.resolve1` 的配置方法受 polkit `auth_admin_keep` 保护，无管理员授权的环境会返回交互认证/拒绝；app 把它归类为 `needs_admin` 并写入日志与 `/status` 的 `system_dns` 字段（`auto` 下不阻塞 ready，`required` 下 503）。授权方式与 TUN 同一层：root / 带 `CAP_NET_ADMIN` 的 systemd unit / polkit 规则 / sudoers 放行 `resolvectl`。
  - **严格非目标**：不接管默认 DNS 路由（不把 `~.` 或 `default-route yes` 给自己）、不递归、不转发、不改 `/etc/resolv.conf`（而是用解析器自己的 per-link API）、不改系统的全局 search domain 到其它链路、不碰 53 端口（默认保持回环非特权端口，除非用户显式 `VPN_DNS_LISTEN=127.0.0.1:53`）。
  - 其它平台后端（macOS `/etc/resolver/<domain>`、Windows NRPT）尚未实现：在那些平台上系统级注册记为 `skipped`/`failed`（`auto` 下不影响 ready），Magic DNS 仍可用 `dig @127.0.0.1 -p 5353 macbook.aisle AAAA`。

## 10 实施分解（建议按序，核心先行、app 并行）

1. **P1 核心契约**：`aisle-proto` 新增 `aisle.net.v1.NetService`；`aisle-net` `net.proto` 加 `Packet` stream 与反向地址查询/端口策略回调；`aisle-net` 单测覆盖逐跳 `Packet` 转发（TTL、源防伪、端口白名单、环）。
2. **P2 核心宿主**：`aisle-node` daemon 挂 `alpn::NET`（`RelayProtocol` + Babel 链接）、`NetService` 进 `service.sock`、能力令牌 `net:l3` 双端校验、有界队列/限流/计数器；`virtual_prefix` 配置与 `aisle dev up` 生成。
3. **P3 权限与沙箱**：`Capabilities.net`、`x-aisle.net` 解析、`requires_capability_approval` 加 `net:`；`tun` 沙箱 profile 与管理员 `setcap` 说明、额外端口绑定白名单；审批与吊销测试。
4. **P4 SDK 与 app**：`aisle-sdk` `NetClient`/`ctx.net()`；`apps/aisle-vpn` 实现三层 TUN（`tun-rs`）、`COMPOSE`/健康端点/统计。
5. **P5 CLI 与验收**：`aisle status`/`app status` 增加字段；Linux 用 `unshare -Urn` 建 3 个 netns 跑跨节点 ping6/TCP 互通（A—B—C 链式）、TTL、防伪、吊销、非成员拒绝、默认路由不变、`/dev/net/tun` 无权限时 `/_/ready` 503 的失败测试。

## 11 验收测试

1. **三层 TUN**：管理员 `setcap cap_net_admin+ep` 与节点批准后，A 的 `ping6 <C 虚拟 IPv6>` 通（A 与 C 无直连时经 B 转发）；`ip -6 route show default` 与运行前完全一致，路由表只多一条前缀路由（若 `add_prefix_route` 启用）。
2. **未批准 fail-closed**：未获本机批准/无 `CAP_NET_ADMIN` 时 app 的 `/_/ready` 返回 503 且原因明确，不静默降级；`aisle app status` 显示失败原因，旧 Revision（若有）继续服务。
3. **源防伪与 TTL**：构造 `src != 邻居虚拟 IPv6` 的包被 `DropSpoofedSource` 计数；环上包在 `hop_limit` 归零后停止；目的不在前缀/成员集时丢弃。
4. **端口白名单**：允许列表外的 TCP 端口在发送与接收侧都被拒并计数；白名单内端口互通。
5. **权限与吊销**：无 `net:l3` 令牌打开 `Tunnel` 返回 `PermissionDenied`；本机未批准 `net:l3` 时实例令牌不含该 right，续签仍不授予、批准后 `RenewToken` 才含；吊销后既有隧道流被关闭、包不再路由。
6. **发布与跨节点**：`aisle app publish -f apps/aisle-vpn/compose.yaml` 在 3 节点各自 Ready；`aisle app down aisle-vpn` 三节点停止且 TUN 设备/路由清理干净；升级坏版本时旧版本继续转发。
7. **非成员**：无有效成员令牌的节点连接 `aisle/net/1` 被 `EndpointHooks` 拒绝；伪造的 `aisle/net/1` 帧被拒绝。
8. **Magic DNS**：成员设备名经规范化/去重后 `dig @127.0.0.1 -p 5353 <name>.aisle AAAA` 返回该成员虚拟 IPv6；裸名与带域后缀、大小写与尾点等价；`A` 返回 NOERROR/NODATA；未知名 `NXDOMAIN`；重名按 endpoint hex 字典序确定性分配 `-2`；反向 `ip6.arpa` PTR 可查；UDP 与 TCP 均可用。
9. **系统级 DNS（split DNS）**：`VPN_SYSTEM_DNS=auto`（或 `required`）且宿主有 `systemd-resolved` 时，TUN 链路注册后 `resolvectl query <name>` 与 `getent hosts <name>` 解析到成员虚拟 IPv6；其它域名仍走原 DNS（默认路由未被接管）；退出后 `resolvectl revert` 清理干净，无残留 DNS 配置；无 polkit 授权时状态为 `failed` + `needs_admin`（`required` 下 `/_/ready` 503 `system_dns_failed`）；在非宿主 netns（`unshare -Urn`）里不误改宿主解析器。

## 12 关联决策

[ADR 0009](../adr/0009-aisle-vpn-first-aisle-app.md)、[ADR 0007](../adr/0007-multihop-hop-by-hop-routing.md)、[ADR 0005](../adr/0005-trusted-lan-layered-architecture.md)、[ADR 0004](../adr/0004-two-layer-acl-with-biscuit.md)、[ADR 0008](../adr/0008-embedded-base-and-unified-app-publish.md)、[network.md](network.md)、[publish.md](publish.md)、[authz.md](authz.md)。
