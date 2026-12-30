mod client;
mod identity;
mod relay;
mod scatter;
mod server;
mod transport;
mod wire;

pub use client::{
    BusClient, ClientError, EmitStream, HelloOptions, RelayStream, RemoteBatch, RemoteSubscription,
};
pub use identity::{
    IdentityError, NodePublicKey, NodeSecret, PeerPolicy, PeerRole, TrustedPeers,
    client_tls_config, peer_public_key, server_tls_config,
};
pub use relay::{
    BandwidthPacer, RelayDeduplicator, RelayEndpoint, RelayError, RelayOutcome,
    RelayReceiverConfig, RelaySender, RelaySenderConfig, SpoolTracker,
};
pub use scatter::{
    NodeEndpoint, ScatterClient, ScatterConfig, ScatterError, ScatterOutcome, ScatterPolicy,
    ShardFailure, ShardMap, ShardRoute,
};
pub use server::{BusServer, BusServerHandle, ObjectError, ObjectHandler};
pub use transport::{
    BusTransport, Incoming, MultiplexedConnection, Multiplexer, PeerAuth, StreamRx, TlsBusListener,
    TransportError, UnixBusListener,
};
pub use wire::{
    BUS_MAGIC, FILE_CHUNK_BYTES, FLAG_END, FLAG_ZSTD, Frame, FrameKind, Message, QueryReplyEncoder,
    QuerySortOrder, WireError,
};
