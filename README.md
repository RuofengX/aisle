# aisle

去中心化组网代理。形式向 Tailscale 看齐：一条命令起网，节点自动互连，流量自动走
观测最优的路径；区别是没有中心控制面，网络以自身为信任边界，鉴权用硬件 passkey。

当前状态：M0 骨架。已可建网、签发一次性入网码、入网、建立加密链路、互发控制消息、
测往返时延。数据面转发、passkey 根档、应用层尚未接入。

## 快速上手

~~~sh
cargo build --release

# 建网（软件根档，硬件根档待 M3）
./target/release/aisle init --network home --name node-a

# 前台跑起来
./target/release/aisled
~~~

在 node-a 上签发一条入网码，交给朋友的机器：

~~~sh
./target/release/aisle invite --label laptop --ttl 3600
~~~

朋友机器上兑换，addr 指向 node-a：

~~~sh
./target/release/aisle join aisle-xxxx-xxxx-xxxx --addr 10.0.0.1:7777 --name laptop
~~~

握手与往返时延自检：

~~~sh
./target/release/aisle ping --addr 10.0.0.1:7777
~~~

## 命令

| 命令 | 作用 |
|---|---|
| aisle init | 建网：生成本机身份、信任集与配置 |
| aisle invite | 生成一次性入网码 |
| aisle join | 用入网码加入他人网络 |
| aisle status | 打印本机身份与配置 |
| aisle ping | 对某地址握手一次并测往返 |
| aisle up | 前台运行守护进程 |
| aisled | 守护进程，与 aisle up 等价 |

## 代码结构

~~~
src/identity.rs   节点身份、入网凭证、信任集
src/invite.rs     入网码：签发与兑换
src/session.rs    一跳加密会话（Noise XX）
src/carrier/      载体：TCP 已实现，QUIC / I2C / 串口待接
src/mesh.rs       邻居表与流言合并
src/route.rs      路径评分与探测节奏
src/daemon.rs     守护进程：监听、拨号、邻居、探测
src/wire.rs       控制消息
src/config.rs     状态目录与配置
~~~

没有分层 crate，也没有层间泛型契约。模块之间是具体类型加具体函数，
全仓只有一个抽象：载体（双向字节流）。

## 文档

- [docs/design.md](docs/design.md)：设计正册，含取舍与风险
- [docs/roadmap.md](docs/roadmap.md)：里程碑与未交付项

## 许可

AGPL-3.0-only。见 [LICENSE](LICENSE)。

注意：crates.io 上名为 aisle 的 crate 属于别的项目，与本仓无关，本仓未发布到 crates.io。
