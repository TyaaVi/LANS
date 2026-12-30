//! Helper for LANS update manifests.
//!
//! `update-sign keygen` prints a PKCS#8 private key (hex, for GitHub Secrets)
//! and the matching Ed25519 public key (hex, for the app build / repo vars).
//! `update-sign sign <manifest> <private-key-hex>` prints the signature hex.

use std::env;
use std::fs;
use std::process::ExitCode;

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    let text = text.trim();
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().as_chunks::<2>().0 {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        out.push(((high << 4) | low) as u8);
    }
    Some(out)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("keygen") => {
            let rng = SystemRandom::new();
            let pkcs8 = match Ed25519KeyPair::generate_pkcs8(&rng) {
                Ok(document) => document,
                Err(_) => {
                    eprintln!("keygen failed");
                    return ExitCode::FAILURE;
                }
            };
            let key_pair = match Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()) {
                Ok(key_pair) => key_pair,
                Err(_) => {
                    eprintln!("could not parse generated key");
                    return ExitCode::FAILURE;
                }
            };
            println!("LANS_UPDATE_SIGNING_KEY={}", hex_encode(pkcs8.as_ref()));
            println!(
                "LANS_UPDATE_PUBLIC_KEY={}",
                hex_encode(key_pair.public_key().as_ref())
            );
            ExitCode::SUCCESS
        }
        Some("sign") => {
            let Some(path) = args.get(2) else {
                eprintln!("usage: update-sign sign <manifest> <private-key-hex>");
                return ExitCode::FAILURE;
            };
            let Some(key_hex) = args.get(3) else {
                eprintln!("usage: update-sign sign <manifest> <private-key-hex>");
                return ExitCode::FAILURE;
            };
            let Some(key_bytes) = hex_decode(key_hex) else {
                eprintln!("invalid private key hex");
                return ExitCode::FAILURE;
            };
            let key_pair = match Ed25519KeyPair::from_pkcs8(&key_bytes) {
                Ok(key_pair) => key_pair,
                Err(_) => {
                    eprintln!("invalid PKCS#8 Ed25519 private key");
                    return ExitCode::FAILURE;
                }
            };
            let data = match fs::read(path) {
                Ok(data) => data,
                Err(err) => {
                    eprintln!("could not read manifest: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let signature = key_pair.sign(&data);
            println!("{}", hex_encode(signature.as_ref()));
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("usage: update-sign <keygen|sign> ...");
            ExitCode::FAILURE
        }
    }
}
