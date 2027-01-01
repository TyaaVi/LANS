//! Platform-neutral virtual Ethernet adapter contract.

use std::fmt;
use std::net::Ipv4Addr;

use lans_core::MacAddr;

/// Default MTU of the virtual adapter. Chosen so an Ethernet frame fits into
/// one QUIC datagram without IP fragmentation on common paths.
pub const DEFAULT_MTU: u16 = 1200;

#[derive(Debug)]
pub enum AdapterError {
    /// This platform or this build does not provide the backend yet.
    Unsupported(&'static str),
    /// The frame handed to the backend is not a valid Ethernet frame.
    InvalidFrame(&'static str),
    Io(std::io::Error),
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported(what) => write!(f, "virtual adapter is unsupported: {what}"),
            Self::InvalidFrame(what) => write!(f, "invalid Ethernet frame: {what}"),
            Self::Io(err) => write!(f, "adapter I/O error: {err}"),
        }
    }
}

impl std::error::Error for AdapterError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for AdapterError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

#[derive(Debug, Clone)]
pub struct AdapterConfig {
    /// Name of the virtual adapter shown by the operating system.
    pub name: String,
    /// L3 MTU configured on the adapter; must not exceed the Ethernet payload limit.
    pub mtu: u16,
    /// Optional IPv4 address and prefix length assigned to the adapter.
    pub ipv4: Option<(Ipv4Addr, u8)>,
    /// Optional MAC address; generated locally when absent.
    pub mac: Option<[u8; 6]>,
}

/// Stable locally administered unicast MAC derived from a node id.
///
/// Keeping the MAC stable lets Windows reuse the same network profile instead
/// of creating a new `LANS N` profile on every session.
pub fn stable_local_mac(node_id: &[u8]) -> [u8; 6] {
    let digest = ring::digest::digest(&ring::digest::SHA256, node_id);
    let bytes = digest.as_ref();
    let mut mac = [bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]];
    mac[0] = (mac[0] | 0x02) & 0xfe;
    mac
}

impl Default for AdapterConfig {
    fn default() -> Self {
        Self {
            name: "LANS".to_owned(),
            mtu: DEFAULT_MTU,
            ipv4: None,
            mac: None,
        }
    }
}

/// A virtual L2 Ethernet adapter. Implementations are platform specific.
///
/// All methods take `&self` so reading and writing can happen on separate
/// threads while a session is running.
pub trait VirtualAdapter: Send + Sync {
    fn name(&self) -> &str;
    fn mac(&self) -> MacAddr;
    fn mtu(&self) -> u16;

    /// Blocking read of one outbound Ethernet frame sent by the OS into `buf`.
    /// Returns the number of bytes written.
    fn read_frame(&self, buf: &mut [u8]) -> Result<usize, AdapterError>;

    /// Write one inbound Ethernet frame received from a peer to the OS.
    fn write_frame(&self, frame: &[u8]) -> Result<(), AdapterError>;

    /// Stop the adapter and release its resources.
    fn shutdown(&self) -> Result<(), AdapterError>;
}
