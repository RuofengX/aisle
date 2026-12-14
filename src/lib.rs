//! aisle：去中心化组网代理。
//!
//! 设计见 docs/design.md。代码只按模块分区，不建层抽象：
//! 模块之间是具体类型加具体函数，调用关系写死。

#![forbid(unsafe_code)]

pub mod carrier;
pub mod config;
pub mod daemon;
pub mod identity;
pub mod invite;
pub mod mesh;
pub mod route;
pub mod session;
pub mod wire;

pub use identity::{Membership, NodeKeys, PublicId, Trust};
pub use wire::Message;
