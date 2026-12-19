//! Minecraft Java Edition protocol pieces for the Lilac proxy.
//!
//! Lilac only decodes the handful of packets a proxy has to understand
//! (handshake, status, login, configuration control, chat commands, join
//! game and the packets it must clean up on a server switch). Everything
//! else travels through as raw bytes, so new game content never breaks it.

pub mod buf;
pub mod codec;
mod ids;
pub mod minimessage;
pub mod nbt;
pub mod packets;
pub mod registry;
pub mod text;
pub mod version;

pub use buf::{ProtoError, Reader};
pub use ids::PacketKind;
pub use registry::{id_of, kind_of};
pub use version::ProtocolVersion;

/// Connection state, as the protocol defines it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum State {
    Handshake,
    Status,
    Login,
    Configuration,
    Play,
}

/// Which way a packet travels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// Server to client.
    Clientbound,
    /// Client to server.
    Serverbound,
}
