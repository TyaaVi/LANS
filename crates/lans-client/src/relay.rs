//! UDP relay client transport.
//!
//! Sends and receives opaque payloads (normally encoded [`Message`]s) through
//! the relay server. Registration binds the client's UDP endpoint to its
//! network membership; re-sending registration refreshes NAT mappings.

use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use lans_core::relay::{MAX_RELAY_PACKET, RelayDatagram, RelayProtocolError};
use lans_core::{Message, NetworkId, NodeId, ProtocolError};
use tokio::net::UdpSocket;

const REGISTER_ATTEMPTS: usize = 3;
const REGISTER_TIMEOUT: Duration = Duration::from_millis(1500);

#[derive(Debug)]
pub enum RelayError {
    Io(std::io::Error),
    Protocol(RelayProtocolError),
    Message(ProtocolError),
    Timeout,
    Rejected(u8),
}

impl fmt::Display for RelayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "relay I/O error: {err}"),
            Self::Protocol(err) => write!(f, "relay protocol error: {err}"),
            Self::Message(err) => write!(f, "message error: {err}"),
            Self::Timeout => f.write_str("relay registration timed out"),
            Self::Rejected(code) => write!(f, "relay rejected request (code {code})"),
        }
    }
}

impl std::error::Error for RelayError {}

impl From<std::io::Error> for RelayError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<RelayProtocolError> for RelayError {
    fn from(value: RelayProtocolError) -> Self {
        Self::Protocol(value)
    }
}

impl From<ProtocolError> for RelayError {
    fn from(value: ProtocolError) -> Self {
        Self::Message(value)
    }
}

#[derive(Debug, Clone)]
pub struct InboundPayload {
    pub src: NodeId,
    pub payload: Vec<u8>,
    /// True when the datagram arrived directly from the peer, not via the relay.
    pub direct: bool,
}

/// Transport used by [`crate::LanNode`]: UDP relay or (feature `steam`) Steam
/// Networking Sockets.
#[derive(Clone)]
pub enum NodeTransport {
    Relay(RelayTransport),
    #[cfg(feature = "steam")]
    Steam(crate::steam::SteamTransport),
}

impl NodeTransport {
    pub async fn send_payload(&self, dst: NodeId, payload: &[u8]) -> Result<(), RelayError> {
        match self {
            Self::Relay(relay) => relay.send_payload(dst, payload).await,
            #[cfg(feature = "steam")]
            Self::Steam(steam) => steam.send_payload(dst, payload),
        }
    }

    pub async fn send_direct(
        &self,
        addr: SocketAddr,
        dst: NodeId,
        payload: &[u8],
    ) -> Result<(), RelayError> {
        match self {
            Self::Relay(relay) => relay.send_direct(addr, dst, payload).await,
            #[cfg(feature = "steam")]
            Self::Steam(steam) => steam.send_payload(dst, payload),
        }
    }

    pub async fn recv_inbound(&self) -> Result<InboundPayload, RelayError> {
        match self {
            Self::Relay(relay) => relay.recv_inbound().await,
            #[cfg(feature = "steam")]
            Self::Steam(steam) => steam.recv_inbound().await,
        }
    }

    /// Relay keepalive; Steam transport has nothing to refresh.
    pub async fn send_registration(&self) -> Result<(), RelayError> {
        match self {
            Self::Relay(relay) => relay.send_registration().await,
            #[cfg(feature = "steam")]
            Self::Steam(_) => Ok(()),
        }
    }
}

#[derive(Clone)]
pub struct RelayTransport {
    socket: Arc<UdpSocket>,
    relay_addr: SocketAddr,
    network: NetworkId,
    node: NodeId,
    /// Derived from the lobby session token; safe to send over plain UDP.
    relay_token: String,
}

fn is_transient_udp_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::Interrupted
    )
}

fn derive_relay_token(session_token: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, session_token.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

impl RelayTransport {
    /// Bind a local UDP socket and register it with the relay.
    pub async fn register(
        relay_addr: SocketAddr,
        network: NetworkId,
        node: NodeId,
        token: impl Into<String>,
    ) -> Result<Self, RelayError> {
        let bind_addr = if relay_addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(bind_addr).await?;
        let relay_token = derive_relay_token(&token.into());
        let transport = Self {
            socket: Arc::new(socket),
            relay_addr,
            network,
            node,
            relay_token,
        };
        transport.perform_registration().await?;
        Ok(transport)
    }

    async fn perform_registration(&self) -> Result<(), RelayError> {
        let register = RelayDatagram::Register {
            network: self.network,
            node: self.node,
            token: self.relay_token.clone(),
        }
        .encode()?;
        for _ in 0..REGISTER_ATTEMPTS {
            self.socket.send_to(&register, self.relay_addr).await?;
            let deadline = tokio::time::Instant::now() + REGISTER_TIMEOUT;
            let mut buf = [0u8; MAX_RELAY_PACKET];
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, self.socket.recv_from(&mut buf)).await {
                    Err(_) => break,
                    Ok(Err(err)) if is_transient_udp_error(&err) => continue,
                    Ok(Err(err)) => return Err(err.into()),
                    Ok(Ok((len, from))) => {
                        if from != self.relay_addr {
                            continue;
                        }
                        match RelayDatagram::decode(&buf[..len])? {
                            RelayDatagram::Registered => return Ok(()),
                            RelayDatagram::Error { code } => {
                                return Err(RelayError::Rejected(code));
                            }
                            _ => continue,
                        }
                    }
                }
            }
        }
        Err(RelayError::Timeout)
    }

    /// Re-send registration to keep the NAT mapping alive (and refresh it after roaming).
    pub async fn refresh(&self) -> Result<(), RelayError> {
        self.perform_registration().await
    }

    /// Send a registration datagram without waiting for an acknowledgement.
    /// Used as a periodic keepalive while the receive loop is busy.
    pub async fn send_registration(&self) -> Result<(), RelayError> {
        let register = RelayDatagram::Register {
            network: self.network,
            node: self.node,
            token: self.relay_token.clone(),
        }
        .encode()?;
        self.socket.send_to(&register, self.relay_addr).await?;
        Ok(())
    }

    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn network(&self) -> NetworkId {
        self.network
    }

    pub fn node(&self) -> NodeId {
        self.node
    }

    pub fn relay_addr(&self) -> SocketAddr {
        self.relay_addr
    }

    pub async fn send_payload(&self, dst: NodeId, payload: &[u8]) -> Result<(), RelayError> {
        let bytes = RelayDatagram::Data {
            src: self.node,
            dst,
            payload: payload.to_vec(),
        }
        .encode()?;
        self.socket.send_to(&bytes, self.relay_addr).await?;
        Ok(())
    }

    /// Send a data datagram directly to a peer's UDP endpoint (experimental P2P).
    /// Uses the same envelope as relay data; the payload is encrypted anyway.
    pub async fn send_direct(
        &self,
        addr: SocketAddr,
        dst: NodeId,
        payload: &[u8],
    ) -> Result<(), RelayError> {
        let bytes = RelayDatagram::Data {
            src: self.node,
            dst,
            payload: payload.to_vec(),
        }
        .encode()?;
        self.socket.send_to(&bytes, addr).await?;
        Ok(())
    }

    pub async fn send_message(&self, dst: NodeId, message: &Message) -> Result<(), RelayError> {
        let payload = message.encode()?;
        self.send_payload(dst, &payload).await
    }

    /// Wait for the next data payload addressed to this node, from either the
    /// relay or (once hole punching succeeds) directly from a peer.
    pub async fn recv_inbound(&self) -> Result<InboundPayload, RelayError> {
        loop {
            let mut buf = vec![0u8; MAX_RELAY_PACKET];
            let (len, from) = match self.socket.recv_from(&mut buf).await {
                Ok(value) => value,
                Err(err) if is_transient_udp_error(&err) => continue,
                Err(err) => return Err(err.into()),
            };
            let datagram = match RelayDatagram::decode(&buf[..len]) {
                Ok(datagram) => datagram,
                Err(err) => {
                    if from == self.relay_addr {
                        return Err(err.into());
                    }
                    continue;
                }
            };
            let from_relay = from == self.relay_addr;
            match datagram {
                RelayDatagram::Data { src, dst, payload } if dst == self.node => {
                    if !from_relay && src == self.node {
                        continue;
                    }
                    return Ok(InboundPayload {
                        src,
                        payload,
                        direct: !from_relay,
                    });
                }
                RelayDatagram::Data { .. } => continue,
                RelayDatagram::Error { code } if from_relay => {
                    return Err(RelayError::Rejected(code));
                }
                _ => continue,
            }
        }
    }

    /// Wait for the next data payload addressed to this node.
    pub async fn recv_payload(&self) -> Result<(NodeId, Vec<u8>), RelayError> {
        let inbound = self.recv_inbound().await?;
        Ok((inbound.src, inbound.payload))
    }

    pub async fn recv_message(&self) -> Result<(NodeId, Message), RelayError> {
        let (src, payload) = self.recv_payload().await?;
        let message = Message::decode(&payload)?;
        Ok((src, message))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_udp_errors_are_ignored() {
        use std::io::{Error, ErrorKind};
        assert!(is_transient_udp_error(&Error::new(
            ErrorKind::ConnectionReset,
            "ICMP port unreachable"
        )));
        assert!(is_transient_udp_error(&Error::new(
            ErrorKind::ConnectionRefused,
            "ICMP port unreachable"
        )));
        assert!(is_transient_udp_error(&Error::new(
            ErrorKind::Interrupted,
            "EINTR"
        )));
        assert!(!is_transient_udp_error(&Error::other("fatal")));
    }
}
