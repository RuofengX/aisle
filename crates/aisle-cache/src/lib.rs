//! 内嵌 RESP2/RESP3 高速缓存服务库（aisle 的 kv / queue 层）。
//!
//! - `protocol`：严格、有界的 RESP2/RESP3 编解码（支持 inline 命令）。
//! - `engine`：moka future cache + Expiry 的内存引擎与命令白名单。
//! - `server`：每连接状态、ACL、jumphash 路由、单跳内部转发。
//! - `queue`：BLMOVE + 每 worker processing 列表 + 超时回收。

pub mod engine;
pub mod protocol;
pub mod queue;
pub mod server;

pub use engine::CacheEngine;
pub use protocol::{Limits, Proto, ProtocolError, Reply};
pub use server::{
    handle_command, serve_connection, Caller, ConnContext, Forwarder, JumpRouter, LocalRouter,
    Router, ServerState,
};
