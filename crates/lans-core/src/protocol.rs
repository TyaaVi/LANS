//! Peer-to-peer wire messages and their binary encoding.
//!
//! Layout: `[wire_version: u8][kind: u8][kind-specific payload...]`.
//! The outer version gates the envelope; `Hello` additionally negotiates the
//! application protocol version so mismatches are reported clearly.

use std::fmt;

use crate::frame::{EthernetFrame, FrameError};
use crate::types::NetworkId;

pub const WIRE_VERSION: u8 = 1;
pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_NAME_LEN: usize = 48;
pub const MAX_MESSAGE_LEN: usize = 2048;

const KIND_HELLO: u8 = 1;
const KIND_HELLO_ACK: u8 = 2;
const KIND_FRAME: u8 = 3;
const KIND_PING: u8 = 4;
const KIND_PONG: u8 = 5;
const KIND_BYE: u8 = 6;
const KIND_KEY_EXCHANGE: u8 = 7;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Hello {
        protocol_version: u16,
        network: NetworkId,
        name: String,
    },
    HelloAck {
        protocol_version: u16,
    },
    Frame(EthernetFrame),
    Ping {
        nonce: u64,
    },
    Pong {
        nonce: u64,
    },
    Bye,
    /// Ephemeral X25519 public key for forward-secret session keys.
    KeyExchange {
        public_key: [u8; 32],
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum ProtocolError {
    TooShort { len: usize },
    TooLong { len: usize },
    UnsupportedWireVersion(u8),
    UnknownKind(u8),
    InvalidPayload(&'static str),
    NameTooLong(usize),
    InvalidName,
    InvalidUtf8,
    Frame(FrameError),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { len } => write!(f, "message is too short ({len} bytes)"),
            Self::TooLong { len } => {
                write!(
                    f,
                    "message is too long ({len} bytes, maximum is {MAX_MESSAGE_LEN})"
                )
            }
            Self::UnsupportedWireVersion(v) => write!(f, "unsupported wire version {v}"),
            Self::UnknownKind(k) => write!(f, "unknown message kind {k}"),
            Self::InvalidPayload(what) => write!(f, "invalid payload: {what}"),
            Self::NameTooLong(len) => write!(
                f,
                "name is too long ({len} bytes, maximum is {MAX_NAME_LEN})"
            ),
            Self::InvalidName => f.write_str("display name must not be empty"),
            Self::InvalidUtf8 => f.write_str("display name is not valid UTF-8"),
            Self::Frame(e) => write!(f, "invalid Ethernet frame: {e}"),
        }
    }
}

impl std::error::Error for ProtocolError {}

impl From<FrameError> for ProtocolError {
    fn from(value: FrameError) -> Self {
        Self::Frame(value)
    }
}

impl Message {
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut out = vec![WIRE_VERSION];
        match self {
            Self::Hello {
                protocol_version,
                network,
                name,
            } => {
                let name = name.as_bytes();
                if name.is_empty() {
                    return Err(ProtocolError::InvalidName);
                }
                if name.len() > MAX_NAME_LEN {
                    return Err(ProtocolError::NameTooLong(name.len()));
                }
                out.push(KIND_HELLO);
                out.extend_from_slice(&protocol_version.to_be_bytes());
                out.extend_from_slice(network.as_bytes());
                out.push(name.len() as u8);
                out.extend_from_slice(name);
            }
            Self::HelloAck { protocol_version } => {
                out.push(KIND_HELLO_ACK);
                out.extend_from_slice(&protocol_version.to_be_bytes());
            }
            Self::Frame(frame) => {
                out.push(KIND_FRAME);
                out.extend_from_slice(frame.as_bytes());
            }
            Self::Ping { nonce } => {
                out.push(KIND_PING);
                out.extend_from_slice(&nonce.to_be_bytes());
            }
            Self::Pong { nonce } => {
                out.push(KIND_PONG);
                out.extend_from_slice(&nonce.to_be_bytes());
            }
            Self::Bye => out.push(KIND_BYE),
            Self::KeyExchange { public_key } => {
                out.push(KIND_KEY_EXCHANGE);
                out.extend_from_slice(public_key);
            }
        }
        if out.len() > MAX_MESSAGE_LEN {
            return Err(ProtocolError::TooLong { len: out.len() });
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < 2 {
            return Err(ProtocolError::TooShort { len: bytes.len() });
        }
        if bytes.len() > MAX_MESSAGE_LEN {
            return Err(ProtocolError::TooLong { len: bytes.len() });
        }
        let version = bytes[0];
        if version != WIRE_VERSION {
            return Err(ProtocolError::UnsupportedWireVersion(version));
        }
        let kind = bytes[1];
        let payload = &bytes[2..];
        match kind {
            KIND_HELLO => decode_hello(payload),
            KIND_HELLO_ACK => {
                if payload.len() != 2 {
                    return Err(ProtocolError::InvalidPayload("hello-ack must be 2 bytes"));
                }
                Ok(Self::HelloAck {
                    protocol_version: u16::from_be_bytes([payload[0], payload[1]]),
                })
            }
            KIND_FRAME => Ok(Self::Frame(EthernetFrame::from_slice(payload)?)),
            KIND_PING => decode_nonce(payload).map(|nonce| Self::Ping { nonce }),
            KIND_PONG => decode_nonce(payload).map(|nonce| Self::Pong { nonce }),
            KIND_BYE => {
                if !payload.is_empty() {
                    return Err(ProtocolError::InvalidPayload("bye must not carry data"));
                }
                Ok(Self::Bye)
            }
            KIND_KEY_EXCHANGE => {
                if payload.len() != 32 {
                    return Err(ProtocolError::InvalidPayload(
                        "key exchange must carry a 32-byte X25519 key",
                    ));
                }
                let mut public_key = [0u8; 32];
                public_key.copy_from_slice(payload);
                Ok(Self::KeyExchange { public_key })
            }
            other => Err(ProtocolError::UnknownKind(other)),
        }
    }
}

fn decode_hello(payload: &[u8]) -> Result<Message, ProtocolError> {
    const FIXED: usize = 2 + 16 + 1;
    if payload.len() < FIXED {
        return Err(ProtocolError::InvalidPayload("hello is truncated"));
    }
    let protocol_version = u16::from_be_bytes([payload[0], payload[1]]);
    let mut network = [0u8; 16];
    network.copy_from_slice(&payload[2..18]);
    let name_len = payload[18] as usize;
    if name_len == 0 {
        return Err(ProtocolError::InvalidName);
    }
    if name_len > MAX_NAME_LEN {
        return Err(ProtocolError::NameTooLong(name_len));
    }
    let rest = &payload[FIXED..];
    if rest.len() != name_len {
        return Err(ProtocolError::InvalidPayload("hello name length mismatch"));
    }
    let name = std::str::from_utf8(rest)
        .map_err(|_| ProtocolError::InvalidUtf8)?
        .to_owned();
    Ok(Message::Hello {
        protocol_version,
        network: NetworkId::from_bytes(network),
        name,
    })
}

fn decode_nonce(payload: &[u8]) -> Result<u64, ProtocolError> {
    if payload.len() != 8 {
        return Err(ProtocolError::InvalidPayload("nonce must be 8 bytes"));
    }
    Ok(u64::from_be_bytes(
        payload.try_into().expect("checked length"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::ETHERTYPE_ARP;

    fn hello() -> Message {
        Message::Hello {
            protocol_version: PROTOCOL_VERSION,
            network: NetworkId::from_bytes([7u8; 16]),
            name: "Player One".to_owned(),
        }
    }

    fn arp_frame() -> EthernetFrame {
        let mut raw = vec![0xff; 6];
        raw.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        raw.extend_from_slice(&ETHERTYPE_ARP.to_be_bytes());
        raw.extend_from_slice(&[0u8; 28]);
        EthernetFrame::parse(raw).unwrap()
    }

    #[test]
    fn all_messages_roundtrip() {
        let messages = [
            hello(),
            Message::HelloAck {
                protocol_version: PROTOCOL_VERSION,
            },
            Message::Frame(arp_frame()),
            Message::Ping {
                nonce: 0x0102030405060708,
            },
            Message::Pong { nonce: u64::MAX },
            Message::Bye,
            Message::KeyExchange {
                public_key: [9u8; 32],
            },
        ];
        for message in messages {
            let encoded = message.encode().unwrap();
            assert_eq!(Message::decode(&encoded).unwrap(), message);
        }
    }

    #[test]
    fn rejects_bad_envelopes() {
        assert_eq!(
            Message::decode(&[]),
            Err(ProtocolError::TooShort { len: 0 })
        );
        assert_eq!(
            Message::decode(&[2, KIND_BYE]),
            Err(ProtocolError::UnsupportedWireVersion(2))
        );
        assert_eq!(
            Message::decode(&[1, 0xfe]),
            Err(ProtocolError::UnknownKind(0xfe))
        );
        assert!(matches!(
            Message::decode(&[1, KIND_PING, 0, 1]),
            Err(ProtocolError::InvalidPayload(_))
        ));
        assert!(matches!(
            Message::decode(&[1, KIND_BYE, 1]),
            Err(ProtocolError::InvalidPayload(_))
        ));
        assert!(matches!(
            Message::decode(&[1, KIND_KEY_EXCHANGE, 1, 2, 3]),
            Err(ProtocolError::InvalidPayload(_))
        ));
    }

    #[test]
    fn validates_hello_name() {
        let too_long = "x".repeat(MAX_NAME_LEN + 1);
        let msg = Message::Hello {
            protocol_version: PROTOCOL_VERSION,
            network: NetworkId::from_bytes([0u8; 16]),
            name: too_long.clone(),
        };
        assert_eq!(
            msg.encode(),
            Err(ProtocolError::NameTooLong(too_long.len()))
        );

        let empty = Message::Hello {
            protocol_version: PROTOCOL_VERSION,
            network: NetworkId::from_bytes([0u8; 16]),
            name: String::new(),
        };
        assert_eq!(empty.encode(), Err(ProtocolError::InvalidName));
    }

    #[test]
    fn rejects_invalid_utf8_and_truncated_hello() {
        let mut raw = hello().encode().unwrap();
        assert_eq!(
            Message::decode(&raw[..raw.len() - 1]),
            Err(ProtocolError::InvalidPayload("hello name length mismatch"))
        );

        let mut bad_utf8 = vec![WIRE_VERSION, KIND_HELLO];
        bad_utf8.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        bad_utf8.extend_from_slice(&[0u8; 16]);
        bad_utf8.push(2);
        bad_utf8.extend_from_slice(&[0xff, 0xfe]);
        assert_eq!(Message::decode(&bad_utf8), Err(ProtocolError::InvalidUtf8));

        raw.truncate(10);
        assert!(Message::decode(&raw).is_err());
    }

    #[test]
    fn rejects_bad_frames_and_oversized_messages() {
        let bad_frame = [WIRE_VERSION, KIND_FRAME, 0, 1, 2];
        assert_eq!(
            Message::decode(&bad_frame),
            Err(ProtocolError::Frame(FrameError::TooShort { len: 3 }))
        );
        let oversized = vec![0u8; MAX_MESSAGE_LEN + 1];
        assert_eq!(
            Message::decode(&oversized),
            Err(ProtocolError::TooLong {
                len: MAX_MESSAGE_LEN + 1
            })
        );
    }
}
