//! Transport-agnostic primitives for LANS.
//!
//! This crate deliberately knows nothing about operating system adapters,
//! sockets or the lobby server. It defines the virtual Ethernet frame,
//! the peer-to-peer wire messages, the MAC learning switch, share codes and
//! the UDP relay datagram format shared by client and server.

pub mod frame;
pub mod protocol;
pub mod relay;
pub mod share_code;
pub mod switch;
pub mod types;

pub use frame::{EthernetFrame, FrameError, MAX_FRAME_LEN};
pub use protocol::{Message, PROTOCOL_VERSION, ProtocolError, WIRE_VERSION};
pub use relay::{RelayDatagram, RelayProtocolError};
pub use share_code::ShareCode;
pub use switch::{Destination, Switch};
pub use types::{MacAddr, NetworkId, NodeId};
