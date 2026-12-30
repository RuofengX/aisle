//! aisle SDK：给开发者的 Rust 库。
//!
//! 只做标准协议与成熟客户端库之上的薄封装：标准 tonic gRPC、`redis` 1.8、
//! CloudEvents v1.0.2 与参数化 SQL 的结构化客户端。所有跨机传输通过
//! [`transport::StreamDialer`] 解耦；不在应用进程里持有节点私钥，也不依赖
//! `aisled` 内部 crate。

pub mod app;
pub mod db;
pub mod error;
pub mod events;
pub mod kv;
pub mod net;
pub mod queue;
pub mod release;
pub mod server;
pub mod svc;
pub mod sys;
pub mod transport;

pub use app::{AppContext, CachedToken, InstanceDeclaration, RuntimeTransport};
pub use app::declaration_from_env;
pub use db::{DbClient, DbValue, QueryConsistency, QueryResult, Transaction};
pub use error::{Result, SdkError};
pub use events::{CeIdDedup, CloudEventSpec};
pub use kv::Kv;
pub use net::{
    NetClient, NetInfo, NetPeerInfo, NetStream, NetStreamReceiver, NetStreamSender, NetTunnel,
};
pub use queue::Queue;
pub use release::{PublisherPolicy, ReleaseDescriptor, VerifiedRelease};
pub use server::{ServerAcl, SvcServerBuilder, VerifiedCaller};
pub use svc::{RetryExecutor, SvcChannel};
pub use sys::SysClient;

/// 由 `tonic-prost-build` 生成的线格式模块。
pub mod proto {
    pub mod aisle {
        pub mod runtime {
            pub mod v1 {
                tonic::include_proto!("aisle.runtime.v1");
            }
        }
        pub mod db {
            pub mod v1 {
                tonic::include_proto!("aisle.db.v1");
            }
        }
        pub mod sys {
            pub mod v1 {
                tonic::include_proto!("aisle.sys.v1");
            }
        }
        pub mod net {
            pub mod v1 {
                tonic::include_proto!("aisle.net.v1");
            }
        }
    }
}

/// 测试/示例 `.proto`（`tests/fixtures/foo.proto`）的生成代码。
pub mod example {
    pub mod test_v1 {
        tonic::include_proto!("aisle.test.v1");
    }
}
