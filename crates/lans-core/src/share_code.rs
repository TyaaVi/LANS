//! Human-friendly share codes for virtual networks.
//!
//! Five random bytes are encoded as eight Crockford Base32 characters and
//! displayed as `XXXX-XXXX`. Decoding tolerates hyphens, spaces, lowercase
//! and the usual Crockford confusions (`O` -> `0`, `I`/`L` -> `1`).

use std::fmt;
use std::str::FromStr;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
pub const SHARE_CODE_BYTES: usize = 5;
pub const SHARE_CODE_CHARS: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShareCode(pub [u8; SHARE_CODE_BYTES]);

impl ShareCode {
    pub const fn from_bytes(bytes: [u8; SHARE_CODE_BYTES]) -> Self {
        Self(bytes)
    }

    pub const fn bytes(&self) -> &[u8; SHARE_CODE_BYTES] {
        &self.0
    }
}

impl fmt::Display for ShareCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let encoded = encode_raw(self.0);
        write!(f, "{}-{}", &encoded[..4], &encoded[4..])
    }
}

impl fmt::Debug for ShareCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ShareCode({self})")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareCodeError;

impl fmt::Display for ShareCodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid share code; expected eight characters like K7M2-9QXA")
    }
}

impl std::error::Error for ShareCodeError {}

impl FromStr for ShareCode {
    type Err = ShareCodeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        decode(s).ok_or(ShareCodeError)
    }
}

/// Encode five bytes into the canonical `XXXX-XXXX` form.
pub fn encode(bytes: [u8; SHARE_CODE_BYTES]) -> String {
    ShareCode::from_bytes(bytes).to_string()
}

/// Decode a share code, tolerating lowercase, spaces and hyphens.
pub fn decode(input: &str) -> Option<ShareCode> {
    let mut symbols = [0u8; SHARE_CODE_CHARS];
    let mut len = 0usize;
    for byte in input.bytes() {
        if byte == b'-' || byte.is_ascii_whitespace() {
            continue;
        }
        if len == SHARE_CODE_CHARS {
            return None;
        }
        let normalized = match byte.to_ascii_uppercase() {
            b'O' => b'0',
            b'I' | b'L' => b'1',
            other => other,
        };
        symbols[len] = ALPHABET.iter().position(|&a| a == normalized)? as u8;
        len += 1;
    }
    if len != SHARE_CODE_CHARS {
        return None;
    }
    let mut value: u64 = 0;
    for symbol in symbols {
        value = (value << 5) | u64::from(symbol);
    }
    // 40 bits from 8 symbols -> exactly 5 bytes.
    let mut out = [0u8; SHARE_CODE_BYTES];
    for (index, slot) in out.iter_mut().enumerate() {
        let shift = 8 * (SHARE_CODE_BYTES - 1 - index);
        *slot = ((value >> shift) & 0xff) as u8;
    }
    Some(ShareCode::from_bytes(out))
}

fn encode_raw(bytes: [u8; SHARE_CODE_BYTES]) -> String {
    let mut value: u64 = 0;
    for byte in bytes {
        value = (value << 8) | u64::from(byte);
    }
    let mut out = [0u8; SHARE_CODE_CHARS];
    for slot in out.iter_mut().rev() {
        *slot = ALPHABET[(value & 31) as usize];
        value >>= 5;
    }
    String::from_utf8(out.to_vec()).expect("alphabet is ASCII")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_in_human_format() {
        let code = ShareCode::from_bytes([0x00; 5]);
        assert_eq!(code.to_string(), "0000-0000");
        let code = ShareCode::from_bytes([0xff; 5]);
        assert_eq!(code.to_string(), "ZZZZ-ZZZZ");
    }

    #[test]
    fn roundtrips_all_byte_values() {
        for seed in 0u16..=255 {
            let byte = seed as u8;
            let bytes = [byte, byte.wrapping_mul(3), byte ^ 0x5a, 0x11, 0xa5];
            let text = encode(bytes);
            assert_eq!(text.len(), 9);
            assert_eq!(text.as_bytes()[4], b'-');
            assert_eq!(decode(&text), Some(ShareCode::from_bytes(bytes)));
        }
    }

    #[test]
    fn tolerates_formatting_and_confusable_characters() {
        let original = ShareCode::from_bytes([0x01, 0x23, 0x45, 0x67, 0x89]);
        let text = original.to_string();
        let sloppy = format!(
            "  {}  ",
            text.to_lowercase().replace('0', "o").replace('1', "l")
        );
        assert_eq!(decode(&sloppy), Some(original));
    }

    #[test]
    fn rejects_bad_codes() {
        for bad in ["", "1234-567", "1234-56789", "1234-567U", "abcd-efg!"] {
            assert!(bad.parse::<ShareCode>().is_err(), "{bad}");
        }
    }
}
