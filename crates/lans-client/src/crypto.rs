//! End-to-end encryption between peers.
//!
//! The node id is the peer's long-term X25519 public key, which authenticates
//! the session. Each [`Identity`] also generates a fresh ephemeral X25519 key
//! pair. Peers exchange their ephemeral public keys in a statically encrypted
//! handshake ([`Message::KeyExchange`](lans_core::Message::KeyExchange));
//! all application traffic is then encrypted with directional keys derived
//! from the ephemeral shared secret, the static shared secret and both
//! identities. Because the ephemeral private keys are only kept for the
//! lifetime of the session, later compromise of the static keys does not
//! reveal recorded traffic (forward secrecy).
//!
//! Each message is sealed with ChaCha20-Poly1305 and a random 96-bit nonce;
//! the relay only sees the nonce and ciphertext.

use std::fmt;

use lans_core::NodeId;
use lans_core::relay::MAX_RELAY_PAYLOAD;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use x25519_dalek::{PublicKey, StaticSecret};

pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
const MIN_CIPHERTEXT_LEN: usize = NONCE_LEN + TAG_LEN;
const KEY_DOMAIN: &[u8] = b"lans-e2e-v1";
const SESSION_KEY_DOMAIN: &[u8] = b"lans-e2e-v2";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoError {
    PayloadTooLarge(usize),
    InvalidCiphertext,
    EncryptFailed,
    DecryptFailed,
    InvalidEphemeralKey,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PayloadTooLarge(len) => write!(
                f,
                "encrypted payload is too large ({len} bytes including envelope)"
            ),
            Self::InvalidCiphertext => f.write_str("ciphertext is too short"),
            Self::EncryptFailed => f.write_str("failed to encrypt payload"),
            Self::DecryptFailed => f.write_str("failed to decrypt payload"),
            Self::InvalidEphemeralKey => f.write_str("invalid ephemeral public key"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// A peer's session identity. The node id is the long-term X25519 public key;
/// the ephemeral key pair lives only for this session.
#[derive(Clone)]
pub struct Identity {
    secret: StaticSecret,
    public: PublicKey,
    ephemeral_secret: StaticSecret,
    ephemeral_public: PublicKey,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("node_id", &self.node_id())
            .field("ephemeral_public", &self.ephemeral_public_bytes())
            .finish_non_exhaustive()
    }
}

/// Directional keys derived from the static + ephemeral handshake.
#[derive(Clone, Copy)]
pub struct PeerKeys {
    send_key: [u8; 32],
    recv_key: [u8; 32],
}

impl fmt::Debug for PeerKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PeerKeys([redacted])")
    }
}

impl PeerKeys {
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        seal_with_key(&self.send_key, plaintext)
    }

    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        open_with_key(&self.recv_key, ciphertext)
    }
}

fn random_bytes32() -> [u8; 32] {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes).expect("OS random source is available");
    bytes
}

impl Identity {
    pub fn generate() -> Self {
        Self::from_secret_bytes(random_bytes32())
    }

    /// Restore a long-lived identity from its 32-byte static secret. The
    /// ephemeral key pair is still fresh for every session.
    pub fn from_secret_bytes(secret_bytes: [u8; 32]) -> Self {
        let secret = StaticSecret::from(secret_bytes);
        let public = PublicKey::from(&secret);
        let ephemeral_secret = StaticSecret::from(random_bytes32());
        let ephemeral_public = PublicKey::from(&ephemeral_secret);
        Self {
            secret,
            public,
            ephemeral_secret,
            ephemeral_public,
        }
    }

    /// Long-lived secret bytes for persistent identity storage.
    pub fn secret_key_bytes(&self) -> [u8; 32] {
        self.secret.to_bytes()
    }

    pub fn node_id(&self) -> NodeId {
        NodeId::from_bytes(self.public.to_bytes())
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.public.to_bytes()
    }

    pub fn ephemeral_public_bytes(&self) -> [u8; 32] {
        self.ephemeral_public.to_bytes()
    }

    /// Generate a fresh ephemeral key pair for rekeying. Existing peer
    /// sessions must re-derive their keys and exchange the new public key.
    pub fn rotate_ephemeral(&mut self) {
        self.ephemeral_secret = StaticSecret::from(random_bytes32());
        self.ephemeral_public = PublicKey::from(&self.ephemeral_secret);
    }

    /// Derive the directional session keys for `peer` from its ephemeral
    /// public key received in an authenticated key-exchange message.
    pub fn derive_peer_keys(
        &self,
        peer: &NodeId,
        peer_ephemeral: &[u8; 32],
    ) -> Result<PeerKeys, CryptoError> {
        let peer_ephemeral_public = PublicKey::from(*peer_ephemeral);
        let ephemeral_shared = self.ephemeral_secret.diffie_hellman(&peer_ephemeral_public);
        let ephemeral_bytes = *ephemeral_shared.as_bytes();
        if ephemeral_bytes.iter().all(|byte| *byte == 0) {
            return Err(CryptoError::InvalidEphemeralKey);
        }
        let static_shared = self.shared_secret(peer);
        let own_static = self.public.to_bytes();
        let peer_static = *peer.as_bytes();
        let own_ephemeral = self.ephemeral_public.to_bytes();

        let send_key = derive_session_key(
            &static_shared,
            &ephemeral_bytes,
            &own_static,
            &peer_static,
            &own_ephemeral,
            peer_ephemeral,
        );
        let recv_key = derive_session_key(
            &static_shared,
            &ephemeral_bytes,
            &peer_static,
            &own_static,
            peer_ephemeral,
            &own_ephemeral,
        );
        Ok(PeerKeys { send_key, recv_key })
    }

    /// Encrypt a handshake/message with the static long-term keys.
    pub fn encrypt(&self, peer: &NodeId, plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let total = plaintext.len() + MIN_CIPHERTEXT_LEN;
        if total > MAX_RELAY_PAYLOAD {
            return Err(CryptoError::PayloadTooLarge(total));
        }
        let shared = self.shared_secret(peer);
        let own_public = self.public.to_bytes();
        let peer_public = *peer.as_bytes();
        let key_bytes = derive_key(&shared, &own_public, &peer_public);
        seal_with_key(&key_bytes, plaintext)
    }

    /// Decrypt a handshake/message encrypted with the static long-term keys.
    pub fn decrypt(&self, peer: &NodeId, ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let shared = self.shared_secret(peer);
        let peer_public = *peer.as_bytes();
        let own_public = self.public.to_bytes();
        let key_bytes = derive_key(&shared, &peer_public, &own_public);
        open_with_key(&key_bytes, ciphertext)
    }

    fn shared_secret(&self, peer: &NodeId) -> [u8; 32] {
        let peer_public = PublicKey::from(*peer.as_bytes());
        let shared = self.secret.diffie_hellman(&peer_public);
        *shared.as_bytes()
    }
}

fn seal_with_key(key_bytes: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let total = plaintext.len() + MIN_CIPHERTEXT_LEN;
    if total > MAX_RELAY_PAYLOAD {
        return Err(CryptoError::PayloadTooLarge(total));
    }
    let key = LessSafeKey::new(
        UnboundKey::new(&CHACHA20_POLY1305, key_bytes).map_err(|_| CryptoError::EncryptFailed)?,
    );
    let mut nonce_bytes = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| CryptoError::EncryptFailed)?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut sealed = plaintext.to_vec();
    key.seal_in_place_append_tag(nonce, Aad::empty(), &mut sealed)
        .map_err(|_| CryptoError::EncryptFailed)?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&sealed);
    Ok(out)
}

fn open_with_key(key_bytes: &[u8; 32], ciphertext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if ciphertext.len() < MIN_CIPHERTEXT_LEN {
        return Err(CryptoError::InvalidCiphertext);
    }
    let nonce_bytes: [u8; NONCE_LEN] = ciphertext[..NONCE_LEN]
        .try_into()
        .map_err(|_| CryptoError::InvalidCiphertext)?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let key = LessSafeKey::new(
        UnboundKey::new(&CHACHA20_POLY1305, key_bytes).map_err(|_| CryptoError::DecryptFailed)?,
    );
    let mut in_out = ciphertext[NONCE_LEN..].to_vec();
    let plaintext = key
        .open_in_place(nonce, Aad::empty(), &mut in_out)
        .map_err(|_| CryptoError::DecryptFailed)?;
    Ok(plaintext.to_vec())
}

#[allow(clippy::too_many_arguments)]
fn derive_session_key(
    static_shared: &[u8; 32],
    ephemeral_shared: &[u8; 32],
    sender_static: &[u8; 32],
    receiver_static: &[u8; 32],
    sender_ephemeral: &[u8; 32],
    receiver_ephemeral: &[u8; 32],
) -> [u8; 32] {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(SESSION_KEY_DOMAIN);
    ctx.update(static_shared);
    ctx.update(ephemeral_shared);
    ctx.update(sender_static);
    ctx.update(receiver_static);
    ctx.update(sender_ephemeral);
    ctx.update(receiver_ephemeral);
    let digest = ctx.finish();
    let mut key = [0u8; 32];
    key.copy_from_slice(digest.as_ref());
    key
}

fn derive_key(shared: &[u8; 32], sender_public: &[u8; 32], receiver_public: &[u8; 32]) -> [u8; 32] {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(KEY_DOMAIN);
    ctx.update(shared);
    ctx.update(sender_public);
    ctx.update(receiver_public);
    let digest = ctx.finish();
    let mut key = [0u8; 32];
    key.copy_from_slice(digest.as_ref());
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identities_have_distinct_node_ids() {
        let a = Identity::generate();
        let b = Identity::generate();
        assert_ne!(a.node_id(), b.node_id());
        assert_eq!(a.node_id().as_bytes(), &a.public_key_bytes());
    }

    #[test]
    fn persistent_identity_keeps_node_id_across_restarts() {
        let secret = [0x42u8; 32];
        let first = Identity::from_secret_bytes(secret);
        let second = Identity::from_secret_bytes(secret);
        assert_eq!(first.node_id(), second.node_id());
        assert_eq!(first.secret_key_bytes(), secret);
        assert_ne!(
            first.ephemeral_public_bytes(),
            second.ephemeral_public_bytes()
        );
        assert_ne!(first.node_id(), Identity::generate().node_id());
    }

    #[test]
    fn roundtrips_both_directions() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let message = b"hello encrypted world";

        let sealed = alice.encrypt(&bob.node_id(), message).unwrap();
        assert_ne!(&sealed[NONCE_LEN..], message);
        assert_eq!(bob.decrypt(&alice.node_id(), &sealed).unwrap(), message);

        let reply = bob.encrypt(&alice.node_id(), b"reply").unwrap();
        assert_eq!(alice.decrypt(&bob.node_id(), &reply).unwrap(), b"reply");
    }

    #[test]
    fn wrong_peer_and_tampering_fail() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let mallory = Identity::generate();
        let sealed = alice.encrypt(&bob.node_id(), b"secret").unwrap();

        assert_eq!(
            mallory.decrypt(&alice.node_id(), &sealed),
            Err(CryptoError::DecryptFailed)
        );
        assert_eq!(
            bob.decrypt(&mallory.node_id(), &sealed),
            Err(CryptoError::DecryptFailed)
        );

        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(
            bob.decrypt(&alice.node_id(), &tampered),
            Err(CryptoError::DecryptFailed)
        );
    }

    #[test]
    fn rejects_short_and_oversized_payloads() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        assert_eq!(
            bob.decrypt(&alice.node_id(), b"short"),
            Err(CryptoError::InvalidCiphertext)
        );
        let oversized = vec![0u8; MAX_RELAY_PAYLOAD];
        assert!(matches!(
            alice.encrypt(&bob.node_id(), &oversized),
            Err(CryptoError::PayloadTooLarge(_))
        ));
    }

    #[test]
    fn nonces_are_unique_per_message() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let first = alice.encrypt(&bob.node_id(), b"same").unwrap();
        let second = alice.encrypt(&bob.node_id(), b"same").unwrap();
        assert_ne!(first[..NONCE_LEN], second[..NONCE_LEN]);
    }

    #[test]
    fn ephemeral_session_keys_agree_in_both_directions() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let mallory = Identity::generate();

        let alice_keys = alice
            .derive_peer_keys(&bob.node_id(), &bob.ephemeral_public_bytes())
            .unwrap();
        let bob_keys = bob
            .derive_peer_keys(&alice.node_id(), &alice.ephemeral_public_bytes())
            .unwrap();

        let from_alice = alice_keys.encrypt(b"forward secret hello").unwrap();
        assert_eq!(
            bob_keys.decrypt(&from_alice).unwrap(),
            b"forward secret hello"
        );

        let from_bob = bob_keys.encrypt(b"forward secret reply").unwrap();
        assert_eq!(
            alice_keys.decrypt(&from_bob).unwrap(),
            b"forward secret reply"
        );

        let mallory_keys = mallory
            .derive_peer_keys(&alice.node_id(), &alice.ephemeral_public_bytes())
            .unwrap();
        assert!(mallory_keys.decrypt(&from_alice).is_err());
        assert!(alice_keys.decrypt(&bob_keys.encrypt(b"x").unwrap()).is_ok());

        // A fresh ephemeral key pair must produce different session keys even
        // for the same pair of long-term identities.
        let alice_again = Identity::generate();
        let bob_again = Identity::generate();
        let fresh = alice_again
            .derive_peer_keys(&bob_again.node_id(), &bob_again.ephemeral_public_bytes())
            .unwrap();
        let old = alice
            .derive_peer_keys(&bob.node_id(), &bob.ephemeral_public_bytes())
            .unwrap();
        assert_ne!(fresh.send_key, old.send_key);

        // Rotating one side's ephemeral key must invalidate old keys and
        // establish matching new keys with the peer.
        let mut alice = Identity::generate();
        let bob = Identity::generate();
        let old_alice_keys = alice
            .derive_peer_keys(&bob.node_id(), &bob.ephemeral_public_bytes())
            .unwrap();
        let old_bob_keys = bob
            .derive_peer_keys(&alice.node_id(), &alice.ephemeral_public_bytes())
            .unwrap();
        alice.rotate_ephemeral();
        let new_alice_keys = alice
            .derive_peer_keys(&bob.node_id(), &bob.ephemeral_public_bytes())
            .unwrap();
        let new_bob_keys = bob
            .derive_peer_keys(&alice.node_id(), &alice.ephemeral_public_bytes())
            .unwrap();
        assert_ne!(new_alice_keys.send_key, old_alice_keys.send_key);
        let message = new_alice_keys.encrypt(b"after rekey").unwrap();
        assert_eq!(new_bob_keys.decrypt(&message).unwrap(), b"after rekey");
        assert!(old_bob_keys.decrypt(&message).is_err());
    }
}
