# aisle-vpn

第一个一等公民 aisle app（设计稿 `docs/prd/vpn-app.md`）：独立 crate（不在根 workspace），
经 `aisle app publish` 由各节点 `aisled` 托管。核心通过 `aisle.net.v1.NetService`
提供通用 L3 能力（`NetInfo` / `Tunnel` 双向 IPv6 包流），`net:l3` 需本机主人显式审批。

## 形态：单一的三层 TUN

`aisle-vpn` 只有一种运行形态：**三层 TUN**。它把 `/dev/net/tun`（`aisle0`）与核心的
通用 L3 包隧道 `NetService.Tunnel` 接通，让未改代码的传统 IPv6 程序经虚拟 IPv6
与其它成员节点互通。本 app 不提供 SOCKS 代理、也不做用户态 TCP 栈。

- 仅在 `NetInfo.tun_mode_approved == true`（节点 `config.json`：`approve_tun_profile: true`
  且 `approved_tun_apps` 包含 `aisle-vpn` 或 `vpn`）时尝试打开 `/dev/net/tun`；未批准保持
  fail-closed，`/_/ready` 返回 `503 tun_mode_not_approved`。
- 设备名 `aisle0`（`VPN_TUN_NAME` 可覆盖）、MTU 1280、地址 `<本节点虚拟 IPv6>/128`
  （单节点单地址，避免与同网段其它成员冲突）。
- TUN 读 → 校验（version=6、`len == 40 + payload_len`、源=本节点虚拟 IPv6、目的在
  虚拟前缀内、可选端口白名单）→ `send_packet`；`recv_packet` → 校验（目的=本节点、
  源在虚拟前缀内、可选端口白名单）→ 写 TUN。丢弃计数但不打印包内容。
- `VPN_ADD_PREFIX_ROUTE=true` 时用 `ip -6 route add <prefix>::/64 dev aisle0` 添加
  唯一一条前缀路由，退出/SIGTERM 时 `ip -6 route del`；**绝不修改默认路由**。
- 设备打开/配置失败（无 `CAP_NET_ADMIN`、Landlock 拒绝等）时 `/_/ready` 返回
  `503 tun_device_open_denied: <err>`，不静默降级。

## Magic DNS（成员设备名 → 虚拟 IPv6）

app 内置一个**权威应答器**（hickory-proto 编解码 + 自写最小 UDP/TCP 循环），
把成员设备的「设备名」解析到它的虚拟 IPv6。应答器本身只监听配置的回环地址（默认
`127.0.0.1:5353`），不递归、不转发；但它可以**按单个域注册到系统解析器**（见下节），
让系统直接解析成员设备名，而不是只让显式指定端口/地址的程序可用。

> 注意：很多宿主机 5353/udp 被 mDNS（Avahi）占着，且 Landlock 只放行
> `PORT` 与 `AISLE_EXTRA_BIND_PORTS` 的端口。因此本仓两份 `compose*.yaml` 都
> 显式用 `VPN_DNS_LISTEN: "127.0.0.1:5354"` 并把 `5354` 写进
> `AISLE_EXTRA_BIND_PORTS`。绑不上时 `/_/ready` 报 `503 dns_bind_failed: <err>`，
> app 按 1s→2s→4s→封顶 10s 退避重绑，端口释放后自动恢复 200。

## 系统级 DNS（`VPN_SYSTEM_DNS`，默认 `auto`）

只要 TUN 已配置、Magic DNS 已在监听，app 就尝试把**单一域**（`VPN_DNS_DOMAIN`，默认
`aisle`）注册到宿主解析器，使 `ping6 alice-laptop`、`curl http://alice-laptop:8080/`、
浏览器等无需任何 per-app 配置即可解析成员名：

```bash
# 启用后（默认 auto），系统解析：
resolvectl query alice-laptop        # → 成员虚拟 IPv6（search domain 补全）
resolvectl query alice-laptop.aisle  # → 成员虚拟 IPv6
curl http://alice-laptop:8080/       # 走系统解析器
```

实现（Linux `systemd-resolved` 后端）与关键约束：

- 通过 `resolvectl --no-ask-password` 在 TUN 链路（`VPN_TUN_NAME`，默认 `aisle0`）上
  按顺序设三项：`default-route no` → `domain <domain>` → `dns <loopback:port>`；
  **不接管默认 DNS 路由**，其它域名（公网、公司内网）仍走本机原有 DNS（split DNS）。
- 只在「宿主 `systemd-resolved` 自己枚举的链路表里存在同名且同 ifindex 的链路」时
  才下发（拿 `resolvectl status` 与 `ip -o link show <name>` 比对）：在其它 netns 里
  ifindex 指向宿主的另一个接口，绝不误改。
- 退出（SIGTERM/ctrl-c）或 TUN 消失时用 `resolvectl revert <link>` 恢复链路默认值；
  不会把系统解析器留在已失效的本地地址上。
- **权限**：`org.freedesktop.resolve1` 的配置方法默认受 polkit `auth_admin_keep`
  保护。无管理员授权的环境（普通用户、非交互服务）会得到交互认证要求/拒绝；
  app 把它归类为 `needs_admin`，在日志与 `GET /status` 的 `system_dns` 字段如实上报，
  不静默假装生效。可行授权方式：
  - 以 root（或带 `CAP_NET_ADMIN` 的 systemd unit）运行；
  - 或在 `/etc/polkit-1/rules.d/` 里为运行 app 的用户放行
    `org.freedesktop.resolve1.set-dns-servers` / `set-domains` / `set-default-route`；
  - 或者给 `resolvectl` 一条 `sudoers` NOPASSWD 规则。
  这些都不需要「比 TUN 本身更高」的权限：TUN 已经要求 `CAP_NET_ADMIN` + 管理员
  `setcap`，同一层授权即可覆盖。
- 三种模式：

| `VPN_SYSTEM_DNS` | 行为 |
| --- | --- |
| `auto`（默认） | 能注册就注册；无 `resolvectl`、非宿主 netns、无 polkit 授权等只记录 `skipped` / `failed` 状态，**不影响 `/_/ready`**（Magic DNS 仍可用 `dig @127.0.0.1 -p <port>`） |
| `required` | 必须注册成功；失败时 `/_/ready` 返回 `503 system_dns_failed: <err>`，fail-closed |
| `off` | 完全不碰系统 DNS，行为与旧版一致 |

> 系统 DNS 只覆盖单个域；`VPN_DNS_DOMAIN` 为空时无法注册（`auto` 下记为 `skipped`）。
> `VPN_DNS_LISTEN` 必须是回环地址（系统解析器只能连到本机回环）。

设备名来自成员令牌的 `name()` fact；核心在 `NetInfo.peers[].display_name` 里
返回已经过以下规范化与去重的结果：

- 小写、只保留 `[a-z0-9-]`，其他字符（含空格/标点/中文）替换为 `-`；
- 去首尾 `-`、连续 `-` 合并、截断到 63 字符（截断后不留尾 `-`）；
- 规范化后为空 → 回退为成员 `EndpointId` hex 前 12 位；
- 重名按 `endpoint_id_hex` 字典序确定性裁决：第一个保留裸名，后续加 `-2`、`-3`…
  （追加后缀后仍 ≤63 字符）。同一群成员在任何节点算出的名字完全一致。

### 用法

```bash
# 直接查内置应答器（不改系统配置；系统级注册见上一节）
dig @127.0.0.1 -p 5353 alice-laptop.aisle AAAA
# 也可以省略域后缀（VPN_DNS_DOMAIN 非空时两种写法都可）
dig @127.0.0.1 -p 5353 alice-laptop AAAA
# 反向 PTR（ip6.arpa）
dig @127.0.0.1 -p 5353 -x <成员虚拟 IPv6>

# 启用系统级 DNS（默认 auto）后，系统的解析器也能直接解析：
resolvectl query alice-laptop          # search domain 补全到 alice-laptop.aisle
resolvectl query alice-laptop.aisle
curl http://alice-laptop:8080/         # 走系统解析器
```

### 应答规则

| 查询 | 结果 |
| --- | --- |
| `AAAA <name>` / `AAAA <name>.<domain>` | 权威应答（AA=1，TTL 30s）该成员虚拟 IPv6 |
| `PTR <反向 ip6.arpa>` | 权威应答 `<name>.<domain>.` |
| `A`（IPv4） | NOERROR + 空答案（NODATA）——绝不伪造 IPv4；名字不存在则 NXDOMAIN |
| 其他类型（MX/TXT/SRV…） | 名存 → NOERROR/NODATA；名不存在 → NXDOMAIN |
| 名字不在成员表 / 域外名字 | NXDOMAIN（不递归、不转发） |
| 非 QUERY opcode（UPDATE/NOTIFY） | NOTIMP |
| 非 IN class | REFUSED |
| 格式错误/截断报文 | FORMERR（不崩溃）；读不到报文头则不回包 |
| 大小写与尾点 | 大小写不敏感，带尾点或不带均可；`VPN_DNS_DOMAIN` 为空时只答裸名 |

UDP 与 TCP 同时支持：UDP 响应 ≤ 512 字节（或 `VPN_DNS_MAX_UDP_BYTES`；有 EDNS 则
取其 payload 上限 4096），超限则置 TC=1 不带答案、保留问题段，客户端改走 TCP；
TCP 用 2 字节大端长度前缀，单连接可串行发多条查询（10s 上限）。每请求独立任务
并发处理；名字唯一使答案天然有界。

### 在 `/_/ready` 中的位置

- `VPN_DNS_ENABLED=false`（或 `0/no/off`）：DNS 不启动，不影响 `/_/ready`。
- `VPN_DNS_ENABLED=true`（默认）但**绑定失败**：`/_/ready` 返回 `503`，body 写
  `dns_bind_failed: <err>`（用户显式要求的能力，不静默降级）；`GET /status` 的
  `dns` 字段也会给 `status: "bind_failed"` 与 `error`。绑定失败后 app 按
  1s→2s→4s→封顶 10s 退避重试；端口释放后自动重绑，`/_/ready` 恢复 200。
- 系统级 DNS（`VPN_SYSTEM_DNS`）：`auto`（默认）下注册失败/跳过**不影响** `/_/ready`，
  但 `GET /status` 的 `system_dns` 字段会给出 `status`/`error`/`needs_admin`；
  `required` 下注册失败则 `/_/ready` 返回 `503 system_dns_failed: <err>`。
- 设备/隧道原因优先于 DNS 原因（先报更早阶段），避免掩盖真正卡住的环节。

### 可观测

- `GET /status` 新增 `dns { enabled, status, listen, domain, records: [{name, fqdn,
  ipv6, endpoint_id_hex}], error }`、`system_dns { status, backend?, link?, server?,
  domain?, reason?, error?, needs_admin?, required? }`；`stats.dns` 给
  `queries/udp_responses/tcp_responses/errors`。
- 额外提供 `GET /dns/records` 直接返回记录数组。
- 名字表由 supervisor 每次 `net_info` 后从 `peers[]` 重建，成员变更自动生效（无需重启）。

## 环境变量

| 变量 | 缺省 | 说明 |
| --- | --- | --- |
| `PORT` | `8080` | HTTP 控制/健康服务，仅绑定 `127.0.0.1` |
| `VPN_TUN_NAME` | `aisle0` | TUN 设备名 |
| `VPN_ADD_PREFIX_ROUTE` | `false` | `true` 时添加/删除 `<prefix>::/64 dev aisle0` |
| `VPN_DNS_ENABLED` | `true` | 是否启动内置 Magic DNS 应答器（`false` 后不影响 `/_/ready`） |
| `VPN_DNS_LISTEN` | `127.0.0.1:5353` | DNS 监听地址（`IP:PORT` 或纯端口，默认只绑回环） |
| `VPN_DNS_DOMAIN` | `aisle` | 域后缀；显式设为空串时只答裸名 |
| `VPN_DNS_MAX_UDP_BYTES` | `512` | UDP 应答尺寸上限（16..=4096）；压小可触发 TC=1 走 TCP 回退（测试用） |
| `VPN_SYSTEM_DNS` | `auto` | 是否把 Magic DNS 按域注册到宿主解析器：`off` / `auto`（能注册就注册，失败不影响 ready）/ `required`（失败则 503） |
| `VPN_ALLOWED_TCP_PORTS` / `VPN_ALLOWED_UDP_PORTS` | 未设置=不过滤 | 逗号分隔端口白名单；一旦设置（空串也算）即默认拒绝 |
| `VPN_ALLOW_ICMPV6` | `true` | app 侧是否放行 ICMPv6（仅在启用 app 侧过滤时生效） |
| `AISLE_EXTRA_BIND_PORTS` | — | 由 `aisled` 启动器解析进 Landlock `allow_tcp_bind_ports` |
| `AISLE_APP_ID` / `AISLE_SERVICE_NAME` | `""`（由核心回退为服务名）/ `vpn` | 注册实例时申报的 app/服务名（用于 `approved_tun_apps` 匹配） |

`AISLE_RUNTIME_FD` / `AISLE_INSTANCE_ID` 由 `aisled` 注入；手工运行调试时用
`AISLE_RUNTIME_SOCKET`（或 `--state-dir` 下的管理 socket）回退注册。

## HTTP 端点（仅 `127.0.0.1:PORT`）

- `GET /_/health`：永远 200（进程活着）。
- `GET /_/ready`：200 仅当 TUN 设备已配置且隧道已建立且（启用 DNS 时已绑定）；
  否则 503，body 写明原因（`tun_mode_not_approved`、`tun_device_open_denied: <err>`、
  `tun_device_not_ready`、`tunnel_not_ready: <detail>`、`dns_bind_failed: <err>`、
  `system_dns_failed: <err>`）。
- `GET /status`：JSON 统计（虚拟 IPv6、前缀、成员数、收发包/丢弃计数、TUN 状态、
  是否添加了前缀路由、Magic DNS 状态与记录、系统级 DNS 状态）。
- `GET /dns/records`：`[{name, fqdn, ipv6, endpoint_id_hex}]`。

## 权限

- `net:l3` 需本机主人经 `DecideCapabilities`（`aisle app approve <APP>` 或
  `aisle app approve --instance <INSTANCE>`，也可用 `--deny` 拒绝；或 `aisle app status`
  查看待审批项）显式批准；未批准时 `NetInfo`/`Tunnel`/`OpenStream` 均被核心
  `PermissionDenied`，`/_/ready` 503。
- 也可在节点 `config.json` 的 `preapproved_capabilities`（`app_id`/`instance_id`/`service_name`
  → 能力串列表，如 `{"aisle-vpn": ["net:l3"]}`）里**预先批准**，命中时
  `register_instance` 直接签入令牌（仍受 900s TTL 上限），适合无人值守发布。
- app 启动时以 `net:l3` 申报（`AISLE_APP_ID`/`AISLE_SERVICE_NAME` 由 compose 声明或被
  `aisled` 启动器注入，或默认空 app_id + `vpn`）；被拒时每秒尝试 `renew_token()`，批准后无需重启即生效。
- 节点 `config.json` 还可配置 `vpn_allowed_tcp_ports` / `vpn_allowed_udp_ports` /
  `vpn_allow_icmpv6`（核心逐跳策略）与 `virtual_prefix`（由 `aisle dev up` 写入）。
- 端口白名单在每跳发送/送达两端都校验（`vpn_allowed_tcp_ports` 等节点配置，与
  app 侧 `VPN_ALLOWED_TCP_PORTS` 纵深防御）。

## 发布

```bash
# 需先在节点 config.json 配置 approve_tun_profile / approved_tun_apps
aisle app publish -f apps/aisle-vpn/compose.yaml --key <sk> --no-vendor --no-tui --plain
```

本目录是独立 crate（`[workspace]`），本地验证：

```bash
cd apps/aisle-vpn
cargo build
cargo test
```

> 顶层 `name: aisle-vpn` 是标准 Compose 字段；现 `ComposeFile::parse` 已接受并存入
> `ComposeFile.name`（`aisle app publish` 走 `aisle-cli` 的 `parse_compose` 也会把它作为 `app_id`）。
