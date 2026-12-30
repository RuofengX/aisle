//! aisle 内置网络服务（普通 `svc` 应用核心）。
//!
//! 三个服务都是普通客户端应用，只通过公开的 `aisle-sdk` 接口工作，不调用 `aisled`
//! 内部函数；本 crate 只依赖 `aisle-sdk` 与通用外部 crate：
//! - [`directory`]：服务目录与名字解析（实例租约、续租序号、过期剔除）；
//! - [`metadata`]：元数据配置 KV 与 [ShardMap] 查询（固定逻辑槽位 → 物理 Raft 组）；
//! - [`index`]：软件源索引（校验 Minisign 签名发布描述，版本单调）。
//!
//! 每个服务的业务逻辑都通过 [`backend::KeyValueBackend`] 之类的抽象与存储交互：
//! 生产环境由 `aisle-sdk` 的 `Kv` 实现该接口，测试环境用内存替身证明逻辑。

pub mod backend;
pub mod directory;
pub mod health;
pub mod index;
pub mod metadata;
pub mod sdk_backend;
pub mod service;

pub use backend::{KeyValueBackend, MemoryBackend};
pub use directory::{HeartbeatNotice, Lease, ServiceDirectory};
pub use index::{IndexEntry, SoftwareIndex};
pub use metadata::{MetadataStore, ShardGroup, ShardMap, ShardSlot};
pub use sdk_backend::SdkKvBackend;
pub use service::{BuiltinServices, ServiceError};
