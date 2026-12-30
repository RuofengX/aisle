# aisle-proto（共享契约）

从仓库 `proto/` 下的标准 Protocol Buffers `.proto` 文件经 `tonic-prost-build` **0.14.11** 生成 gRPC 客户端/服务端代码，不含业务逻辑。

- `.proto` 文件：
  - `proto/aisle/common/v1/common.proto` — 共享消息类型（`CapabilityRequested`、`EndpointRef`、`TokenEnvelope`、`Label`）。
  - `proto/aisle/join/v1/join.proto` — `aisle.join.v1.JoinService`（`Join`、`Handshake`），承载在 `b"aisle/join/1"` ALPN。
  - `proto/aisle/admin/v1/admin.proto` — `aisle.admin.v1.AdminService`（状态查询、成员登记/吊销、能力签发/吊销、发布提交与审批、`Watch` server-streaming）。
  - `proto/aisle/runtime/v1/runtime.proto` — `aisle.runtime.v1.RuntimeService`（实例注册、令牌续签、心跳租约、健康上报、服务寻址），跑在每个实例的私有 socket 上。
- Rust 模块：`aisle_proto::{common,join,admin,runtime}::v1`。
- 构建：`build.rs` 用 `protoc-bin-vendored` 自带 `protoc`，不要求宿主机预装 protobuf。
- 测试：`cargo test -p aisle-proto`（prost 编解码 roundtrip、服务端 trait 类型检查，以及真实 Unix Domain Socket 上的 tonic gRPC unary + server-streaming 端到端测试 `tests/uds_grpc.rs`）。
