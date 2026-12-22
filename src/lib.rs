//! aisle 四层抽象 trait 骨架。
//!
//! 四层分别为 Auth（鉴权）、Fabric（组网）、Flow（流控）和 Extension（扩展）。
//! 本 crate 只定义 trait 与共享数据类型，不包含具体业务实现、mock、守护进程或 CLI。

pub mod auth;
pub mod extension;
pub mod fabric;
pub mod flow;
pub mod types;

pub use auth::{Authorization, AuthorizationProof, RootOperation, RootOperationKind};
pub use types::{
    BoxFuture, ContentHash, Credential, Name, NetworkName, NetworkPrefix, NodeId, Path,
    PluginManifest, Revocation, TrustSet, VirtualAddress,
};
