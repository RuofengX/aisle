//! `aisle-vpn` 纯逻辑库：IPv6 头校验、app 侧端口白名单、SOCKS5 握手解析、
//! Magic DNS 应答器与 `/_/ready` 状态判定。所有网络/进程 I/O 都在 `main.rs`，
//! 这里只放可单测的纯函数（DNS 报文编解码 + 查询应答逻辑）。

pub mod dns;
pub mod ipv6;
pub mod policy;
pub mod ready;
pub mod socks5;
