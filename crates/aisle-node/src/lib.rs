//! aisle-node 运行时库：本机 IPC 身份认证与进程监管。
//!
//! - [`ipc`]：本机管理 socket（0700 目录 / 0660 socket）与每实例预创建的私有 socket 对（`AISLE_RUNTIME_FD` / `AISLE_INSTANCE_ID`）。
//! - [`supervisor`]：受管进程生命周期、实例 Ed25519 密钥与重启策略。

pub mod admin_service;
pub mod cluster_sync;
pub mod config;
pub mod daemon;
pub mod data_plane;
pub mod desired_sync;
pub mod dev_raft;
pub mod grpc_bridge;
pub mod ipc;
pub mod lease_sync;
pub mod local_dialer;
pub mod net_plane;
pub mod net_service;
pub mod publish_launcher;
pub mod publish_manager;
pub mod publish_trust;
pub mod runtime_service;
pub mod sandbox;
pub mod shard_router;
pub mod state;
pub mod supervisor;
pub mod sys_service;
pub mod svc_bridge;
