//! `aisle` CLI、`ratatui` TUI 与单机三节点开发环境。
//!
//! 所有本机管理操作通过 `admin::AdminClient` 抽象发出；`admin::tonic` 提供标准 gRPC
//! over 本机 Unix socket 的 tonic 适配器。本 crate 不代替 `aisled` 做运行时决策，不持有或
//! 打印任何私钥材料。

pub mod admin;
pub mod cli;
pub mod commands;
pub mod dev;
pub mod error;
pub mod network;
pub mod output;
pub mod proto;
pub mod proxy;
pub mod publish;
pub mod secrets;
pub mod tui;
