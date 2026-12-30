//! UDP relay datagrams shared by the client and the server relay.
//!
//! Layout: `[magic "GLRP": 4][version: 1][kind: 1][body...]`.
//!
//! The relay only forwards [`RelayDatagram::Data`] between members of the same
//! network. The client always includes its own node id; the relay verifies it
//! against the packet's source address.

use std::fmt;

use crate::protocol::MAX_MESSAGE_LEN;
use crate::types::{NetworkId, NodeId};

pub const RELAY_MAGIC: [u8; 4] = *b"GLRP";
pub const RELAY_VERSION: u8 = 1;
pub const MAX_TOKEN_LEN: usize = 128;
pub const MAX_RELAY_PAYLOAD: usize = MAX_MESSAGE_LEN;
/// Largest datagram the relay accepts (header + payload).
pub const MAX_RELAY_PACKET: usize = 6 + 32 + 32 + MAX_RELAY_PAYLOAD;

const KIND_REGISTER: u8 = 1;
const KIND_REGISTERED: u8 = 2;
const KIND_DATA: u8 = 3;
const KIND_ERROR: u8 = 4;

/// Error codes carried by [`RelayDatagram::Error`].
pub const ERR_BAD_PACKET: u8 = 1;
pub const ERR_UNKNOWN_NETWORK: u8 = 2;
pub const ERR_BAD_TOKEN: u8 = 3;
pub const ERR_NOT_REGISTERED: u8 = 4;
pub const ERR_UNKNOWN_NODE: u8 = 5;
pub const ERR_TOO_LARGE: u8 = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayDatagram {
    /// Client -> relay: bind this UDP endpoint to a network member.
    Register {
        network: NetworkId,
        node: NodeId,
        token: String,
    },
    /// Relay -> client: registration accepted.
    Registered,
    /// Either direction: opaque payload from one member to another.
    Data {
        src: NodeId,
        dst: NodeId,
        payload: Vec<u8>,
    },
    /// Relay -> client: request was rejected.
    Error { code: u8 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayProtocolError {
    TooShort,
    BadMagic,
    UnsupportedVersion(u8),
    UnknownKind(u8),
    InvalidToken,
    PayloadTooLarge(usize),
    InvalidLength,
}

impl fmt::Display for RelayProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => f.write_str("relay datagram is too short"),
            Self::BadMagic => f.write_str("bad relay magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported relay version {v}"),
            Self::UnknownKind(k) => write!(f, "unknown relay datagram kind {k}"),
            Self::InvalidToken => f.write_str("invalid relay token"),
            Self::PayloadTooLarge(len) => write!(f, "relay payload is too large ({len} bytes)"),
            Self::InvalidLength => f.write_str("invalid relay datagram length"),
        }
    }
}

impl std::error::Error for RelayProtocolError {}

impl RelayDatagram {
    pub fn encode(&self) -> Result<Vec<u8>, RelayProtocolError> {
        let mut out = Vec::with_capacity(6 + 64);
        out.extend_from_slice(&RELAY_MAGIC);
        out.push(RELAY_VERSION);
        match self {
            Self::Register {
                network,
                node,
                token,
            } => {
                let token = token.as_bytes();
                if token.is_empty() || token.len() > MAX_TOKEN_LEN {
                    return Err(RelayProtocolError::InvalidToken);
                }
                out.push(KIND_REGISTER);
                out.extend_from_slice(network.as_bytes());
                out.extend_from_slice(node.as_bytes());
                out.push(token.len() as u8);
                out.extend_from_slice(token);
            }
            Self::Registered => out.push(KIND_REGISTERED),
            Self::Data { src, dst, payload } => {
                if payload.len() > MAX_RELAY_PAYLOAD {
                    return Err(RelayProtocolError::PayloadTooLarge(payload.len()));
                }
                out.push(KIND_DATA);
                out.extend_from_slice(src.as_bytes());
                out.extend_from_slice(dst.as_bytes());
                out.extend_from_slice(payload);
            }
            Self::Error { code } => {
                out.push(KIND_ERROR);
                out.push(*code);
            }
        }
        if out.len() > MAX_RELAY_PACKET {
            return Err(RelayProtocolError::PayloadTooLarge(out.len()));
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RelayProtocolError> {
        if bytes.len() < 6 {
            return Err(RelayProtocolError::TooShort);
        }
        if bytes[..4] != RELAY_MAGIC {
            return Err(RelayProtocolError::BadMagic);
        }
        if bytes[4] != RELAY_VERSION {
            return Err(RelayProtocolError::UnsupportedVersion(bytes[4]));
        }
        let body = &bytes[6..];
        match bytes[5] {
            KIND_REGISTER => {
                // network 16 + node 32 + token_len 1 + token
                if body.len() < 16 + 32 + 1 {
                    return Err(RelayProtocolError::InvalidLength);
                }
                let mut network = [0u8; 16];
                network.copy_from_slice(&body[..16]);
                let mut node = [0u8; 32];
                node.copy_from_slice(&body[16..48]);
                let token_len = body[48] as usize;
                if token_len == 0 || token_len > MAX_TOKEN_LEN {
                    return Err(RelayProtocolError::InvalidToken);
                }
                let token_bytes = &body[49..];
                if token_bytes.len() != token_len {
                    return Err(RelayProtocolError::InvalidLength);
                }
                let token = std::str::from_utf8(token_bytes)
                    .map_err(|_| RelayProtocolError::InvalidToken)?
                    .to_owned();
                Ok(Self::Register {
                    network: NetworkId::from_bytes(network),
                    node: NodeId::from_bytes(node),
                    token,
                })
            }
            KIND_REGISTERED => {
                if !body.is_empty() {
                    return Err(RelayProtocolError::InvalidLength);
                }
                Ok(Self::Registered)
            }
            KIND_DATA => {
                if body.len() < 64 {
                    return Err(RelayProtocolError::InvalidLength);
                }
                let payload_len = body.len() - 64;
                if payload_len > MAX_RELAY_PAYLOAD {
                    return Err(RelayProtocolError::PayloadTooLarge(payload_len));
                }
                let mut src = [0u8; 32];
                src.copy_from_slice(&body[..32]);
                let mut dst = [0u8; 32];
                dst.copy_from_slice(&body[32..64]);
                Ok(Self::Data {
                    src: NodeId::from_bytes(src),
                    dst: NodeId::from_bytes(dst),
                    payload: body[64..].to_vec(),
                })
            }
            KIND_ERROR => {
                if body.len() != 1 {
                    return Err(RelayProtocolError::InvalidLength);
                }
                Ok(Self::Error { code: body[0] })
            }
            other => Err(RelayProtocolError::UnknownKind(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network() -> NetworkId {
        NetworkId::from_bytes([0x33; 16])
    }

    fn node(byte: u8) -> NodeId {
        NodeId::from_bytes([byte; 32])
    }

    #[test]
    fn roundtrips_all_variants() {
        let cases = [
            RelayDatagram::Register {
                network: network(),
                node: node(1),
                token: "deadbeef".to_owned(),
            },
            RelayDatagram::Registered,
            RelayDatagram::Data {
                src: node(1),
                dst: node(2),
                payload: vec![1, 2, 3, 4],
            },
            RelayDatagram::Error {
                code: ERR_BAD_TOKEN,
            },
        ];
        for case in cases {
            let bytes = case.encode().unwrap();
            assert_eq!(RelayDatagram::decode(&bytes).unwrap(), case);
        }
    }

    #[test]
    fn rejects_truncated_and_unknown_datagrams() {
        assert_eq!(
            RelayDatagram::decode(&[]),
            Err(RelayProtocolError::TooShort)
        );
        assert_eq!(
            RelayDatagram::decode(b"XXXX\x01\x02"),
            Err(RelayProtocolError::BadMagic)
        );
        assert_eq!(
            RelayDatagram::decode(b"GLRP\x02\x02"),
            Err(RelayProtocolError::UnsupportedVersion(2))
        );
        assert_eq!(
            RelayDatagram::decode(b"GLRP\x01\x7f"),
            Err(RelayProtocolError::UnknownKind(0x7f))
        );
        assert_eq!(
            RelayDatagram::decode(b"GLRP\x01\x02\x00"),
            Err(RelayProtocolError::InvalidLength)
        );
        assert_eq!(
            RelayDatagram::decode(b"GLRP\x01\x03\x00\x01"),
            Err(RelayProtocolError::InvalidLength)
        );
    }

    #[test]
    fn enforces_token_and_payload_limits() {
        let empty_token = RelayDatagram::Register {
            network: network(),
            node: node(1),
            token: String::new(),
        };
        assert_eq!(empty_token.encode(), Err(RelayProtocolError::InvalidToken));

        let big_payload = RelayDatagram::Data {
            src: node(1),
            dst: node(2),
            payload: vec![0u8; MAX_RELAY_PAYLOAD + 1],
        };
        assert_eq!(
            big_payload.encode(),
            Err(RelayProtocolError::PayloadTooLarge(MAX_RELAY_PAYLOAD + 1))
        );
    }
}
