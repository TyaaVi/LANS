//! Virtual LAN node state machine: MAC learning + encrypted relay transport.
//!
//! Full-mesh topology: every node talks to every other node. Outbound frames
//! from the local TAP adapter are unicast to the learned owner or flooded to
//! all peers. Every message is encrypted end-to-end for the destination peer.
//!
//! Forward secrecy: each node has an ephemeral X25519 key pair generated for
//! the session. Peers exchange their ephemeral public keys with statically
//! encrypted `KeyExchange` messages (authenticated by the long-term node id),
//! then derive directional session keys. Application frames and direct probes
//! are never sent with the static key; frames produced before a peer's key
//! arrives are queued briefly and flushed after the handshake.

use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use lans_core::{Destination, EthernetFrame, MacAddr, Message, NodeId, ProtocolError, Switch};

use crate::crypto::{CryptoError, Identity, PeerKeys};
use crate::relay::{NodeTransport, RelayError};

const ENVELOPE_STATIC: u8 = 1;
const ENVELOPE_SESSION: u8 = 2;
const PENDING_FRAMES_PER_PEER: usize = 64;
/// Retry interval for a rekey announcement until the peer proves it has the
/// new key by sending a session-encrypted message back.
const REKEY_RETRY_INTERVAL: Duration = Duration::from_millis(200);

/// Local broadcast/multicast/unknown-unicast flood limit.
const LOCAL_FLOOD_RATE: f64 = 200.0;
const LOCAL_FLOOD_BURST: f64 = 400.0;
/// Per-peer limit for broadcast/multicast frames arriving from the network.
const INBOUND_FLOOD_RATE: f64 = 200.0;
const INBOUND_FLOOD_BURST: f64 = 400.0;

#[derive(Debug)]
pub enum NodeError {
    Relay(RelayError),
    Crypto(CryptoError),
    Protocol(ProtocolError),
}

impl fmt::Display for NodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Relay(err) => write!(f, "relay: {err}"),
            Self::Crypto(err) => write!(f, "crypto: {err}"),
            Self::Protocol(err) => write!(f, "protocol: {err}"),
        }
    }
}

impl std::error::Error for NodeError {}

impl From<RelayError> for NodeError {
    fn from(value: RelayError) -> Self {
        Self::Relay(value)
    }
}

impl From<CryptoError> for NodeError {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value)
    }
}

impl From<ProtocolError> for NodeError {
    fn from(value: ProtocolError) -> Self {
        Self::Protocol(value)
    }
}

#[derive(Debug, Clone)]
struct TokenBucket {
    tokens: f64,
    last: Instant,
    rate: f64,
    burst: f64,
}

impl TokenBucket {
    fn new(rate: f64, burst: f64) -> Self {
        Self {
            tokens: burst,
            last: Instant::now(),
            rate,
            burst,
        }
    }

    fn allow(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

pub struct LanNode {
    transport: NodeTransport,
    identity: Identity,
    own_mac: MacAddr,
    switch: Switch,
    peers: Vec<NodeId>,
    peer_endpoints: HashMap<NodeId, SocketAddr>,
    direct_ready: HashMap<NodeId, Instant>,
    sessions: HashMap<NodeId, PeerKeys>,
    peer_ephemeral: HashMap<NodeId, [u8; 32]>,
    pending_rekey: HashMap<NodeId, Instant>,
    pending: HashMap<NodeId, Vec<Vec<u8>>>,
    rekey_interval: Option<Duration>,
    last_rekey: Instant,
    flood_limiter: TokenBucket,
    inbound_flood: HashMap<NodeId, TokenBucket>,
    flood_dropped: u64,
    inbound_flood_dropped: u64,
}

impl LanNode {
    pub fn new(
        transport: NodeTransport,
        identity: Identity,
        own_mac: MacAddr,
        peers: Vec<NodeId>,
    ) -> Self {
        let mut node = Self {
            transport,
            identity,
            own_mac,
            switch: Switch::new(1024),
            peers: Vec::new(),
            peer_endpoints: HashMap::new(),
            direct_ready: HashMap::new(),
            sessions: HashMap::new(),
            peer_ephemeral: HashMap::new(),
            pending_rekey: HashMap::new(),
            pending: HashMap::new(),
            rekey_interval: None,
            last_rekey: Instant::now(),
            flood_limiter: TokenBucket::new(LOCAL_FLOOD_RATE, LOCAL_FLOOD_BURST),
            inbound_flood: HashMap::new(),
            flood_dropped: 0,
            inbound_flood_dropped: 0,
        };
        node.set_peers(peers);
        node
    }

    pub fn node_id(&self) -> NodeId {
        self.identity.node_id()
    }

    pub fn own_mac(&self) -> MacAddr {
        self.own_mac
    }

    pub fn transport(&self) -> &NodeTransport {
        &self.transport
    }

    pub fn peers(&self) -> &[NodeId] {
        &self.peers
    }

    /// Replace the peer list, dropping self and duplicates while keeping order.
    /// Routes learned behind removed peers are forgotten.
    pub fn set_peers(&mut self, peers: Vec<NodeId>) {
        let own = self.identity.node_id();
        let mut unique = Vec::with_capacity(peers.len());
        for node in peers {
            if node != own && !unique.contains(&node) {
                unique.push(node);
            }
        }
        let removed: Vec<NodeId> = self
            .peers
            .iter()
            .filter(|node| !unique.contains(node))
            .copied()
            .collect();
        for node in removed {
            self.switch.forget_node(node);
            self.peer_endpoints.remove(&node);
            self.direct_ready.remove(&node);
            self.sessions.remove(&node);
            self.peer_ephemeral.remove(&node);
            self.pending_rekey.remove(&node);
            self.pending.remove(&node);
            self.inbound_flood.remove(&node);
        }
        self.peers = unique;
    }

    /// Configure periodic ephemeral-key rotation (rekey). `None` disables it.
    pub fn set_rekey_interval(&mut self, interval: Option<Duration>) {
        self.rekey_interval = interval;
        self.last_rekey = Instant::now();
    }

    /// Update known direct UDP endpoints for peers (observed by the relay).
    /// Changing an endpoint resets the confirmed direct path for that peer.
    pub fn set_peer_endpoints(&mut self, endpoints: HashMap<NodeId, SocketAddr>) {
        for peer in &self.peers {
            let changed = self.peer_endpoints.get(peer) != endpoints.get(peer);
            if changed {
                self.direct_ready.remove(peer);
            }
        }
        self.peer_endpoints = endpoints;
    }

    /// Drop direct paths that have not delivered a datagram within `ttl`.
    pub fn expire_direct_paths(&mut self, ttl: Duration) {
        let now = Instant::now();
        self.direct_ready
            .retain(|_, seen| now.duration_since(*seen) < ttl);
    }

    pub fn direct_peer_count(&self) -> usize {
        self.direct_ready.len()
    }

    async fn send_key_exchange(&self, peer: NodeId) -> Result<(), NodeError> {
        let message = Message::KeyExchange {
            public_key: self.identity.ephemeral_public_bytes(),
        };
        let plaintext = message.encode()?;
        let sealed = self.identity.encrypt(&peer, &plaintext)?;
        let mut envelope = Vec::with_capacity(1 + sealed.len());
        envelope.push(ENVELOPE_STATIC);
        envelope.extend_from_slice(&sealed);
        self.transport.send_payload(peer, &envelope).await?;
        Ok(())
    }

    /// Send our ephemeral key to every peer that has not completed a handshake,
    /// and retry pending rekey announcements until a peer answers with traffic
    /// encrypted under the new session keys.
    pub async fn ensure_handshakes(&mut self) -> usize {
        let missing: Vec<NodeId> = self
            .peers
            .iter()
            .filter(|peer| !self.sessions.contains_key(peer))
            .copied()
            .collect();
        let mut sent = 0;
        for peer in missing {
            if self.send_key_exchange(peer).await.is_ok() {
                sent += 1;
            }
        }
        let now = Instant::now();
        let due: Vec<NodeId> = self
            .pending_rekey
            .iter()
            .filter(|(_, at)| now.duration_since(**at) >= REKEY_RETRY_INTERVAL)
            .map(|(peer, _)| *peer)
            .collect();
        for peer in due {
            let _ = self.send_key_exchange(peer).await;
            self.pending_rekey.insert(peer, Instant::now());
            sent += 1;
        }
        sent
    }

    async fn flush_pending(&mut self, peer: NodeId) {
        let Some(queue) = self.pending.remove(&peer) else {
            return;
        };
        let Some(keys) = self.sessions.get(&peer).copied() else {
            return;
        };
        for plaintext in queue {
            let Ok(sealed) = keys.encrypt(&plaintext) else {
                continue;
            };
            let mut envelope = Vec::with_capacity(1 + sealed.len());
            envelope.push(ENVELOPE_SESSION);
            envelope.extend_from_slice(&sealed);
            if self.direct_ready.contains_key(&peer)
                && let Some(addr) = self.peer_endpoints.get(&peer).copied()
                && self
                    .transport
                    .send_direct(addr, peer, &envelope)
                    .await
                    .is_ok()
            {
                continue;
            }
            let _ = self.transport.send_payload(peer, &envelope).await;
        }
    }

    async fn send_plaintext_to_peer(
        &mut self,
        peer: NodeId,
        plaintext: &[u8],
    ) -> Result<(), NodeError> {
        let Some(keys) = self.sessions.get(&peer).copied() else {
            {
                let queue = self.pending.entry(peer).or_default();
                if queue.len() < PENDING_FRAMES_PER_PEER {
                    queue.push(plaintext.to_vec());
                }
            }
            let _ = self.send_key_exchange(peer).await;
            return Ok(());
        };

        let sealed = keys.encrypt(plaintext)?;
        let mut envelope = Vec::with_capacity(1 + sealed.len());
        envelope.push(ENVELOPE_SESSION);
        envelope.extend_from_slice(&sealed);
        if self.direct_ready.contains_key(&peer)
            && let Some(addr) = self.peer_endpoints.get(&peer).copied()
        {
            self.transport.send_direct(addr, peer, &envelope).await?;
            return Ok(());
        }
        self.transport.send_payload(peer, &envelope).await?;
        Ok(())
    }

    /// Send a frame coming from the local virtual adapter.
    pub async fn send_frame(&mut self, frame: &EthernetFrame) -> Result<(), NodeError> {
        let plaintext = Message::Frame(frame.clone()).encode()?;
        match self.switch.route(frame.dst()) {
            Destination::Unicast(owner) if owner == self.identity.node_id() => Ok(()),
            Destination::Unicast(owner) => {
                if !self.peers.contains(&owner) {
                    return Ok(());
                }
                self.send_plaintext_to_peer(owner, &plaintext).await
            }
            Destination::Flood => {
                if !self.flood_limiter.allow(Instant::now()) {
                    self.flood_dropped += 1;
                    return Ok(());
                }
                let peers = self.peers.clone();
                for peer in peers {
                    self.send_plaintext_to_peer(peer, &plaintext).await?;
                }
                Ok(())
            }
        }
    }

    /// Send a small encrypted Ping directly to every peer whose endpoint and
    /// session keys are known. Any direct datagram received from a peer
    /// confirms the direct path.
    pub async fn probe_peers(&self) -> usize {
        let plaintext = match (Message::Ping { nonce: 0 }).encode() {
            Ok(bytes) => bytes,
            Err(_) => return 0,
        };
        let mut sent = 0;
        for peer in &self.peers {
            let Some(keys) = self.sessions.get(peer).copied() else {
                continue;
            };
            let Some(addr) = self.peer_endpoints.get(peer).copied() else {
                continue;
            };
            let Ok(sealed) = keys.encrypt(&plaintext) else {
                continue;
            };
            let mut envelope = Vec::with_capacity(1 + sealed.len());
            envelope.push(ENVELOPE_SESSION);
            envelope.extend_from_slice(&sealed);
            if self
                .transport
                .send_direct(addr, *peer, &envelope)
                .await
                .is_ok()
            {
                sent += 1;
            }
        }
        sent
    }

    /// Rotate our ephemeral key when the configured rekey interval elapsed and
    /// announce the new public key to all peers.
    pub async fn maybe_rekey(&mut self) {
        let Some(interval) = self.rekey_interval else {
            return;
        };
        if self.last_rekey.elapsed() < interval {
            return;
        }
        self.last_rekey = Instant::now();
        self.identity.rotate_ephemeral();
        self.sessions.clear();
        let known: Vec<(NodeId, [u8; 32])> = self
            .peer_ephemeral
            .iter()
            .map(|(peer, key)| (*peer, *key))
            .collect();
        for (peer, key) in known {
            if let Ok(keys) = self.identity.derive_peer_keys(&peer, &key) {
                self.sessions.insert(peer, keys);
            }
        }
        let peers = self.peers.clone();
        for peer in &peers {
            self.pending_rekey.insert(*peer, Instant::now());
        }
        for peer in peers {
            let _ = self.send_key_exchange(peer).await;
        }
    }

    /// Send handshakes/probes, expire stale direct paths.
    pub async fn refresh_direct(&mut self, ttl: Duration) -> usize {
        self.expire_direct_paths(ttl);
        self.maybe_rekey().await;
        self.ensure_handshakes().await;
        self.probe_peers().await
    }

    /// Decrypt a relay or direct payload from `from` and process the message.
    pub async fn on_encrypted_payload(
        &mut self,
        from: NodeId,
        payload: &[u8],
        direct: bool,
    ) -> Result<Option<EthernetFrame>, NodeError> {
        Ok(self
            .on_encrypted_payload_detailed(from, payload, direct)
            .await?
            .and_then(|(frame, local)| local.then_some(frame)))
    }

    /// Like `on_encrypted_payload`, but returns every Ethernet frame together
    /// with a flag telling whether it is addressed locally. Needed by the
    /// Steam host to bridge unicast frames between guests.
    pub async fn on_encrypted_payload_detailed(
        &mut self,
        from: NodeId,
        payload: &[u8],
        direct: bool,
    ) -> Result<Option<(EthernetFrame, bool)>, NodeError> {
        let Some((&kind, body)) = payload.split_first() else {
            return Err(CryptoError::InvalidCiphertext.into());
        };
        let (plaintext, session_encrypted) = match kind {
            ENVELOPE_STATIC => (self.identity.decrypt(&from, body)?, false),
            ENVELOPE_SESSION => {
                // Session traffic that arrives before our handshake completes
                // is simply stale/racing and can be dropped quietly.
                let Some(keys) = self.sessions.get(&from) else {
                    return Ok(None);
                };
                match keys.decrypt(body) {
                    Ok(plaintext) => (plaintext, true),
                    // Frames sent just before the peer processed our rekey (or
                    // vice versa) are expected; the retry loop re-syncs keys.
                    Err(CryptoError::DecryptFailed) => return Ok(None),
                    Err(err) => return Err(err.into()),
                }
            }
            _ => return Err(CryptoError::InvalidCiphertext.into()),
        };
        let message = Message::decode(&plaintext)?;
        if session_encrypted {
            // A message we could decrypt with the current session keys proves
            // the peer has our current ephemeral key; stop rekey retries.
            self.pending_rekey.remove(&from);
        }
        match message {
            Message::KeyExchange { public_key } => {
                if self.peers.contains(&from) && self.peer_ephemeral.get(&from) != Some(&public_key)
                {
                    let keys = self.identity.derive_peer_keys(&from, &public_key)?;
                    self.peer_ephemeral.insert(from, public_key);
                    self.sessions.insert(from, keys);
                    // Always answer with our current key: a peer that
                    // recreated its node state after a reconnect may no longer
                    // know it. This cannot loop: the answer carries the same
                    // key the receiver already stored, so it updates nothing
                    // and is not answered again.
                    let _ = self.send_key_exchange(from).await;
                    self.flush_pending(from).await;
                }
                Ok(None)
            }
            other => {
                // Only session-encrypted traffic is accepted after the handshake.
                if !session_encrypted {
                    return Ok(None);
                }
                if direct && self.peers.contains(&from) {
                    self.direct_ready.insert(from, Instant::now());
                }
                Ok(self.on_message_detailed(from, other))
            }
        }
    }

    fn on_message_detailed(
        &mut self,
        from: NodeId,
        message: Message,
    ) -> Option<(EthernetFrame, bool)> {
        match message {
            Message::Frame(frame) => {
                let dst = frame.dst();
                if dst == MacAddr::BROADCAST || dst.is_multicast() {
                    let limiter = self.inbound_flood.entry(from).or_insert_with(|| {
                        TokenBucket::new(INBOUND_FLOOD_RATE, INBOUND_FLOOD_BURST)
                    });
                    if !limiter.allow(Instant::now()) {
                        self.inbound_flood_dropped += 1;
                        return None;
                    }
                }
                self.switch.learn(frame.src(), from);
                let local = is_local_destination(self.own_mac, dst);
                Some((frame, local))
            }
            _ => None,
        }
    }
}

fn is_local_destination(own_mac: MacAddr, dst: MacAddr) -> bool {
    dst == own_mac || dst.is_multicast()
}

#[cfg(test)]
mod tests {
    use super::*;
    use lans_core::frame::{ETHERTYPE_ARP, ETHERTYPE_IPV4};

    fn frame(dst: MacAddr, src: MacAddr, ethertype: u16) -> EthernetFrame {
        let mut raw = vec![0u8; 60];
        raw[..6].copy_from_slice(&dst.octets());
        raw[6..12].copy_from_slice(&src.octets());
        raw[12..14].copy_from_slice(&ethertype.to_be_bytes());
        EthernetFrame::parse(raw).unwrap()
    }

    #[test]
    fn local_delivery_rules() {
        let own_mac = MacAddr::from_octets([0x02, 0, 0, 0, 0, 1]);
        let peer_mac = MacAddr::from_octets([0x02, 0, 0, 0, 0, 2]);
        let multicast = MacAddr::from_octets([0x01, 0x00, 0x5e, 0, 0, 1]);
        assert!(is_local_destination(own_mac, own_mac));
        assert!(is_local_destination(own_mac, MacAddr::BROADCAST));
        assert!(is_local_destination(own_mac, multicast));
        assert!(!is_local_destination(own_mac, peer_mac));
    }

    #[test]
    fn switch_learns_peer_mac_from_broadcast() {
        let peer = NodeId::from_bytes([0x22; 32]);
        let own_mac = MacAddr::from_octets([0x02, 0, 0, 0, 0, 1]);
        let peer_mac = MacAddr::from_octets([0x02, 0, 0, 0, 0, 2]);
        let mut switch = Switch::new(16);
        let arp_broadcast = frame(MacAddr::BROADCAST, peer_mac, ETHERTYPE_ARP);
        assert_eq!(switch.on_frame(&arp_broadcast, peer), Destination::Flood);
        assert_eq!(switch.route(peer_mac), Destination::Unicast(peer));

        // Frames to our own MAC are local; the switch table itself does not
        // need to know our MAC because local delivery is checked first.
        let to_us = frame(own_mac, peer_mac, ETHERTYPE_IPV4);
        assert!(is_local_destination(own_mac, to_us.dst()));
    }

    #[test]
    fn token_bucket_limits_bursts_and_refills() {
        let start = Instant::now();
        let mut bucket = TokenBucket {
            tokens: 2.0,
            last: start,
            rate: 1.0,
            burst: 2.0,
        };
        assert!(bucket.allow(start));
        assert!(bucket.allow(start));
        assert!(!bucket.allow(start));
        let later = start + Duration::from_secs(1);
        assert!(bucket.allow(later));
        assert!(!bucket.allow(later));
        let much_later = later + Duration::from_secs(10);
        assert!(bucket.allow(much_later));
        assert!(bucket.allow(much_later));
        assert!(!bucket.allow(much_later));
    }
}
