//! Lightweight deterministic fuzz smoke tests: random and mutated inputs must
//! never panic the frame, protocol, relay or share-code parsers.

use lans_core::frame::MAX_FRAME_LEN;
use lans_core::relay::MAX_RELAY_PACKET;
use lans_core::{EthernetFrame, Message, RelayDatagram, ShareCode};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next() as usize) % bound
        }
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}

#[test]
fn random_bytes_do_not_panic_parsers() {
    let mut rng = Rng(0x1234_5678_9abc_def0);
    for _ in 0..3000 {
        let len = rng.below(700);
        let data = rng.bytes(len);
        let _ = EthernetFrame::parse(data.clone());
        let _ = Message::decode(&data);
        let _ = RelayDatagram::decode(&data);
        let text: String = data
            .iter()
            .take(rng.below(64))
            .map(|byte| {
                let alphabet = b"0123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_";
                alphabet[*byte as usize % alphabet.len()] as char
            })
            .collect();
        let _ = text.parse::<ShareCode>();
    }
}

#[test]
fn mutated_valid_messages_never_panic() {
    let mut rng = Rng(0xdead_beef_cafe_f00d);
    let samples: Vec<Vec<u8>> = vec![
        Message::Bye.encode().unwrap(),
        Message::Ping { nonce: 42 }.encode().unwrap(),
        Message::Pong { nonce: 42 }.encode().unwrap(),
        Message::KeyExchange {
            public_key: [7u8; 32],
        }
        .encode()
        .unwrap(),
    ];
    let mut frame = vec![0u8; 60];
    frame[12] = 0x08;
    frame[13] = 0x00;
    let valid_frame = EthernetFrame::parse(frame).unwrap().as_bytes().to_vec();
    let valid_datagram = RelayDatagram::Register {
        network: lans_core::NetworkId::from_bytes([1u8; 16]),
        node: lans_core::NodeId::from_bytes([2u8; 32]),
        token: "00".repeat(32),
    }
    .encode()
    .unwrap();

    for _ in 0..3000 {
        for base in samples.iter().chain([&valid_frame, &valid_datagram]) {
            let mut mutated = base.clone();
            if !mutated.is_empty() {
                let flips = 1 + rng.below(4);
                for _ in 0..flips {
                    let index = rng.below(mutated.len());
                    mutated[index] ^= 1 + (rng.next() as u8 % 255);
                }
                if rng.below(8) == 0 {
                    let cut = rng.below(mutated.len());
                    mutated.truncate(cut);
                }
            }
            let _ = EthernetFrame::parse(mutated.clone());
            let _ = Message::decode(&mutated);
            let _ = RelayDatagram::decode(&mutated);
        }
    }
}

#[test]
fn oversized_inputs_are_rejected_without_allocating_huge_buffers() {
    let big = vec![0u8; MAX_FRAME_LEN.max(MAX_RELAY_PACKET) + 1024];
    assert!(EthernetFrame::parse(big.clone()).is_err());
    assert!(Message::decode(&big).is_err());
    assert!(RelayDatagram::decode(&big).is_err());
}
