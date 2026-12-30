//! aisle-net: iroh 1.7 endpoint/router management, membership admission,
//! tonic 0.14 duplex bridging over iroh QUIC streams.
//!
//! This crate is intentionally decoupled from `aisle-authz` and `aisle-proto`
//! through small injected traits. The real implementations plug into those
//! traits without changing the network hooks or the duplex bridge.

pub mod alpn;
pub mod babel;
pub mod blobs;
pub mod discovery;
pub mod duplex;
pub mod gossip;
pub mod join;
pub mod join_proto;
pub mod membership;
pub mod net_proto;
pub mod relay;
pub mod routing;
pub mod stream_handshake;
pub mod verifier;

pub use alpn::{AISLE_ALPNS, GRPC, JOIN, JOIN_ONLY_EXCEPTION, NET, NET_STREAM, RAFT, REDIS, SYNC};
pub use babel::{
    BabelConfig, BabelError, BabelLinkHandle, BabelNetNode, BabelRouteTable, NeighborSubscription,
    start_babel_link,
};
pub use blobs::{BlobAccessPolicy, BlobError, BlobNode, MemberBlobPolicy};
pub use discovery::{AisleEndpoint, DiscoveryError, EndpointConfig, EndpointStatus};
pub use duplex::{
    ConnectInfo, Duplex, IrohConnector, duplex_incoming, grpc_channel, grpc_endpoint,
};
pub use join::{JoinBootstrapService, JoinProtocol};
pub use membership::{
    JoinError, MemberRecord, MemberTokenVerifier, Membership, MembershipHooks, RecordInsertError,
    VerifiedMember,
};
pub use relay::{
    BabelFramesDuplex, BoxByteStream, ByteStream, FrameDuplex, IrohNetTransport, LocalDialer,
    PacketDuplex, PacketHandler, PacketReceiver, PacketSender, RelayProtocol, RelayService,
    connect, connect_tunneled, connect as relay_connect, grpc_channel_over_stream,
};
pub use routing::{
    DEFAULT_VIRTUAL_PREFIX, DirectOrRouted, Ipv6Header, NextHop, PacketAction, PortDeny,
    PortPolicy, RouteResolver, SourcePolicy, StaticRouteTable, VirtualAddrConfig,
    build_ipv6_packet, check_ipv6_ports, forward_ipv6_to, forward_ipv6_with_policy,
};
pub use verifier::{AuthzMemberVerifier, AuthzMemberVerifierError, VerifierErrorKind};
