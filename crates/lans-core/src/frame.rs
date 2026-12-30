//! Ethernet II frame view used by the virtual LAN.
//!
//! A frame is stored without the trailing FCS, exactly as TAP adapters and
//! ordinary socket captures hand it to user space.

use std::fmt;

use crate::types::MacAddr;

pub const ETH_HEADER_LEN: usize = 14;
pub const MAX_FRAME_LEN: usize = 1514;
pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_VLAN: u16 = 0x8100;
pub const ETHERTYPE_IPV6: u16 = 0x86dd;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameError {
    TooShort { len: usize },
    TooLong { len: usize },
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort { len } => {
                write!(
                    f,
                    "frame is too short ({len} bytes, need at least {ETH_HEADER_LEN})"
                )
            }
            Self::TooLong { len } => {
                write!(
                    f,
                    "frame is too long ({len} bytes, maximum is {MAX_FRAME_LEN})"
                )
            }
        }
    }
}

impl std::error::Error for FrameError {}

#[derive(Clone, PartialEq, Eq)]
pub struct EthernetFrame(Vec<u8>);

impl EthernetFrame {
    pub fn parse(bytes: Vec<u8>) -> Result<Self, FrameError> {
        let len = bytes.len();
        if len < ETH_HEADER_LEN {
            return Err(FrameError::TooShort { len });
        }
        if len > MAX_FRAME_LEN {
            return Err(FrameError::TooLong { len });
        }
        Ok(Self(bytes))
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, FrameError> {
        Self::parse(bytes.to_vec())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn dst(&self) -> MacAddr {
        mac_at(&self.0, 0)
    }

    pub fn src(&self) -> MacAddr {
        mac_at(&self.0, 6)
    }

    pub fn ethertype(&self) -> u16 {
        u16::from_be_bytes([self.0[12], self.0[13]])
    }

    pub fn payload(&self) -> &[u8] {
        &self.0[ETH_HEADER_LEN..]
    }

    pub fn is_broadcast(&self) -> bool {
        self.dst().is_broadcast()
    }

    pub fn is_multicast(&self) -> bool {
        self.dst().is_multicast()
    }

    pub fn is_unicast(&self) -> bool {
        self.dst().is_unicast()
    }
}

impl fmt::Debug for EthernetFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EthernetFrame")
            .field("dst", &self.dst())
            .field("src", &self.src())
            .field("ethertype", &format_args!("{:#06x}", self.ethertype()))
            .field("len", &self.0.len())
            .finish()
    }
}

fn mac_at(bytes: &[u8], offset: usize) -> MacAddr {
    let mut octets = [0u8; 6];
    octets.copy_from_slice(&bytes[offset..offset + 6]);
    MacAddr::from_octets(octets)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_frame() -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(&[0xff; 6]); // broadcast
        raw.extend_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        raw.extend_from_slice(&ETHERTYPE_ARP.to_be_bytes());
        raw.extend_from_slice(&[0u8; 28]); // minimal ARP payload
        raw
    }

    #[test]
    fn parses_header_fields() {
        let frame = EthernetFrame::parse(sample_frame()).unwrap();
        assert!(frame.is_broadcast());
        assert!(frame.is_multicast());
        assert!(!frame.is_unicast());
        assert_eq!(frame.src().to_string(), "02:11:22:33:44:55");
        assert_eq!(frame.ethertype(), ETHERTYPE_ARP);
        assert_eq!(frame.payload().len(), 28);
        assert_eq!(frame.as_bytes().len(), 14 + 28);
    }

    #[test]
    fn rejects_short_and_oversized_frames() {
        assert_eq!(
            EthernetFrame::from_slice(&[0u8; 13]),
            Err(FrameError::TooShort { len: 13 })
        );
        let oversized = vec![0u8; MAX_FRAME_LEN + 1];
        assert_eq!(
            EthernetFrame::from_slice(&oversized),
            Err(FrameError::TooLong {
                len: MAX_FRAME_LEN + 1
            })
        );
    }

    #[test]
    fn accepts_boundaries() {
        assert!(EthernetFrame::from_slice(&[0u8; ETH_HEADER_LEN]).is_ok());
        assert!(EthernetFrame::from_slice(&[0u8; MAX_FRAME_LEN]).is_ok());
    }
}
