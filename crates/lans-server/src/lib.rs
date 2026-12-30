//! LANS lobby (HTTP) and UDP relay server.
//!
//! The HTTP API manages virtual networks, share codes and members. The UDP
//! relay forwards encrypted-looking opaque payloads between registered
//! members of the same network and rejects anything else. Both parts share
//! the same in-memory state; persistence is intentionally out of scope for
//! the MVP (a restart clears networks and registrations).

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::path::{Path as FsPath, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use lans_core::relay::{
    ERR_BAD_PACKET, ERR_BAD_TOKEN, ERR_NOT_REGISTERED, ERR_UNKNOWN_NODE, MAX_RELAY_PACKET,
    MAX_RELAY_PAYLOAD, RelayDatagram,
};
use lans_core::{NetworkId, NodeId, ShareCode};
use ring::rand::SecureRandom;
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::sync::RwLock;

pub const DEFAULT_MAX_MEMBERS: u8 = 8;
pub const MAX_MEMBERS_FREE: u8 = 8;
pub const MAX_NETWORK_NAME_CHARS: usize = 40;
pub const MAX_MEMBER_NAME_CHARS: usize = 32;

const VIRTUAL_SUBNET_PREFIX: [u8; 3] = [10, 42, 0];
const MAX_PASSWORD_CHARS: usize = 128;
const REGISTER_RATE: u32 = 50;
const REGISTER_BURST: u32 = 100;
const REGISTER_LIMITER_MAX_ENTRIES: usize = 4096;
const HTTP_LIMITER_MAX_ENTRIES: usize = 4096;

#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// UDP address clients should use for the relay (what the server tells them).
    pub public_relay: String,
    pub default_max_members: u8,
    pub max_members_cap: u8,
    /// Sustained per-node UDP relay data rate (packets per second).
    pub relay_rate: u32,
    /// Per-node UDP relay data burst allowance (packets).
    pub relay_burst: u32,
    /// Maximum number of networks kept by this server instance.
    pub max_networks: usize,
    /// General HTTP API rate per client IP (requests per second).
    pub http_rate: u32,
    /// General HTTP API burst per client IP (requests).
    pub http_burst: u32,
    /// Stricter HTTP rate for network creation/join attempts per client IP.
    pub http_auth_rate: u32,
    /// Burst for network creation/join attempts per client IP.
    pub http_auth_burst: u32,
    /// Trust the first address in `X-Forwarded-For` (use behind Caddy/reverse proxy).
    pub trust_proxy: bool,
    /// Optional JSON file where lobby state is persisted between restarts.
    pub state_file: Option<PathBuf>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            public_relay: "127.0.0.1:40000".to_owned(),
            default_max_members: DEFAULT_MAX_MEMBERS,
            max_members_cap: MAX_MEMBERS_FREE,
            relay_rate: 2000,
            relay_burst: 4000,
            max_networks: 1000,
            http_rate: 200,
            http_burst: 400,
            http_auth_rate: 10,
            http_auth_burst: 20,
            trust_proxy: false,
            state_file: None,
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    inner: Arc<Inner>,
}

struct Inner {
    config: ServerConfig,
    lobby: RwLock<LobbyState>,
    relay: Mutex<RelayTable>,
    register_limiter: Mutex<HashMap<IpAddr, RelayRateBucket>>,
    http_limiter: Mutex<HashMap<IpAddr, RelayRateBucket>>,
    http_auth_limiter: Mutex<HashMap<IpAddr, RelayRateBucket>>,
    relay_forwarded: AtomicU64,
    relay_dropped: AtomicU64,
    started: Instant,
}

impl AppState {
    pub fn new(config: ServerConfig) -> Self {
        let config = ServerConfig {
            default_max_members: config
                .default_max_members
                .clamp(2, config.max_members_cap.max(2)),
            max_members_cap: config.max_members_cap.max(2),
            relay_rate: config.relay_rate.max(1),
            relay_burst: config.relay_burst.max(1),
            max_networks: config.max_networks.max(1),
            http_rate: config.http_rate.max(1),
            http_burst: config.http_burst.max(1),
            http_auth_rate: config.http_auth_rate.max(1),
            http_auth_burst: config.http_auth_burst.max(1),
            ..config
        };
        let loaded = match &config.state_file {
            Some(path) => match load_lobby(path) {
                Ok(lobby) => lobby,
                Err(err) => {
                    eprintln!(
                        "lans-server: warning: could not load state from {}: {err}",
                        path.display()
                    );
                    None
                }
            },
            None => None,
        };
        Self {
            inner: Arc::new(Inner {
                config,
                lobby: RwLock::new(loaded.unwrap_or_default()),
                relay: Mutex::new(RelayTable::default()),
                register_limiter: Mutex::new(HashMap::new()),
                http_limiter: Mutex::new(HashMap::new()),
                http_auth_limiter: Mutex::new(HashMap::new()),
                relay_forwarded: AtomicU64::new(0),
                relay_dropped: AtomicU64::new(0),
                started: Instant::now(),
            }),
        }
    }

    pub fn config(&self) -> &ServerConfig {
        &self.inner.config
    }

    /// Number of relayed data datagrams forwarded so far (useful for tests/metrics).
    pub fn relay_forwarded(&self) -> u64 {
        self.inner.relay_forwarded.load(Ordering::Relaxed)
    }

    /// Number of relay data datagrams dropped by the per-node rate limiter.
    pub fn relay_dropped(&self) -> u64 {
        self.inner.relay_dropped.load(Ordering::Relaxed)
    }

    async fn validate_member(&self, network: NetworkId, node: NodeId, token: &str) -> bool {
        let lobby = self.inner.lobby.read().await;
        lobby
            .networks
            .get(&network)
            .and_then(|net| net.members.get(&node))
            .is_some_and(|member| relay_token_matches(member, token))
    }

    fn relay(&self) -> std::sync::MutexGuard<'_, RelayTable> {
        self.inner.relay.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn allow_register(&self, ip: IpAddr) -> bool {
        let mut limiter = self
            .inner
            .register_limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if limiter.len() >= REGISTER_LIMITER_MAX_ENTRIES {
            limiter.retain(|_, bucket| bucket.last.elapsed() < Duration::from_secs(60));
        }
        limiter
            .entry(ip)
            .or_insert_with(|| RelayRateBucket::new(REGISTER_RATE, REGISTER_BURST))
            .allow()
    }

    fn allow_http(&self, ip: IpAddr, auth_request: bool) -> bool {
        let (map, rate, burst) = if auth_request {
            (
                &self.inner.http_auth_limiter,
                self.inner.config.http_auth_rate,
                self.inner.config.http_auth_burst,
            )
        } else {
            (
                &self.inner.http_limiter,
                self.inner.config.http_rate,
                self.inner.config.http_burst,
            )
        };
        let mut limiter = map.lock().unwrap_or_else(|e| e.into_inner());
        if limiter.len() >= HTTP_LIMITER_MAX_ENTRIES {
            limiter.retain(|_, bucket| bucket.last.elapsed() < Duration::from_secs(60));
        }
        limiter
            .entry(ip)
            .or_insert_with(|| RelayRateBucket::new(rate, burst))
            .allow()
    }
}

#[derive(Default)]
struct LobbyState {
    networks: HashMap<NetworkId, Network>,
    by_code: HashMap<String, NetworkId>,
}

struct Network {
    id: NetworkId,
    share_code: String,
    name: String,
    password_hash: Option<String>,
    max_members: u8,
    host_node: NodeId,
    members: HashMap<NodeId, Member>,
    banned: HashSet<NodeId>,
}

#[derive(Clone)]
struct Member {
    node_id: NodeId,
    name: String,
    virtual_ip: Ipv4Addr,
    token_hash: [u8; 32],
    /// SHA-256 of the relay registration token, which is derived from the
    /// session token so the session token itself never travels over UDP.
    relay_token_hash: [u8; 32],
    is_host: bool,
}

#[derive(Debug, Clone)]
struct RelayRateBucket {
    tokens: f64,
    last: Instant,
    rate: f64,
    burst: f64,
}

impl RelayRateBucket {
    fn new(rate: u32, burst: u32) -> Self {
        Self {
            tokens: f64::from(burst),
            last: Instant::now(),
            rate: f64::from(rate),
            burst: f64::from(burst),
        }
    }

    fn allow(&mut self) -> bool {
        let now = Instant::now();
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

#[derive(Default)]
struct RelayTable {
    by_node: HashMap<NodeId, RelayPeer>,
    by_addr: HashMap<SocketAddr, NodeId>,
}

#[derive(Clone)]
struct RelayPeer {
    network: NetworkId,
    addr: SocketAddr,
    rate: RelayRateBucket,
}

impl RelayTable {
    fn register(
        &mut self,
        network: NetworkId,
        node: NodeId,
        addr: SocketAddr,
        rate: u32,
        burst: u32,
    ) {
        // Keep the current token bucket when a member refreshes its
        // registration, otherwise keepalive/re-register could reset the rate
        // limit and let a flooding client bypass it.
        let bucket = self
            .by_node
            .get(&node)
            .filter(|old| old.network == network)
            .map(|old| old.rate.clone())
            .unwrap_or_else(|| RelayRateBucket::new(rate, burst));
        if let Some(old) = self.by_node.insert(
            node,
            RelayPeer {
                network,
                addr,
                rate: bucket,
            },
        ) {
            self.by_addr.remove(&old.addr);
        }
        self.by_addr.insert(addr, node);
    }

    /// Consume one token for `node`; false means the node is flooding.
    fn allow(&mut self, node: NodeId) -> bool {
        self.by_node
            .get_mut(&node)
            .is_some_and(|peer| peer.rate.allow())
    }

    fn node_at(&self, addr: &SocketAddr) -> Option<(NetworkId, NodeId)> {
        let node = *self.by_addr.get(addr)?;
        let peer = self.by_node.get(&node)?;
        Some((peer.network, node))
    }

    fn peer(&self, network: NetworkId, node: NodeId) -> Option<SocketAddr> {
        self.by_node
            .get(&node)
            .filter(|peer| peer.network == network)
            .map(|peer| peer.addr)
    }

    fn forget_node(&mut self, node: NodeId) {
        if let Some(old) = self.by_node.remove(&node) {
            self.by_addr.remove(&old.addr);
        }
    }

    fn forget_network(&mut self, network: NetworkId) {
        let removed: Vec<NodeId> = self
            .by_node
            .iter()
            .filter(|(_, peer)| peer.network == network)
            .map(|(node, _)| *node)
            .collect();
        for node in removed {
            self.forget_node(node);
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedState {
    networks: Vec<PersistedNetwork>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedNetwork {
    id: String,
    share_code: String,
    name: String,
    password_hash: Option<String>,
    max_members: u8,
    host_node: String,
    members: Vec<PersistedMember>,
    #[serde(default)]
    banned: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedMember {
    node_id: String,
    name: String,
    virtual_ip: String,
    token_hash: String,
    relay_token_hash: String,
    is_host: bool,
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn hex_decode<const N: usize>(text: &str) -> Option<[u8; N]> {
    let bytes = text.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    for (index, slot) in out.iter_mut().enumerate() {
        let high = nibble(bytes[index * 2])?;
        let low = nibble(bytes[index * 2 + 1])?;
        *slot = (high << 4) | low;
    }
    Some(out)
}

fn lobby_to_persisted(lobby: &LobbyState) -> PersistedState {
    let mut networks: Vec<PersistedNetwork> = lobby
        .networks
        .values()
        .map(|network| PersistedNetwork {
            id: network.id.to_string(),
            share_code: network.share_code.clone(),
            name: network.name.clone(),
            password_hash: network.password_hash.clone(),
            max_members: network.max_members,
            host_node: network.host_node.to_string(),
            members: network
                .members
                .values()
                .map(|member| PersistedMember {
                    node_id: member.node_id.to_string(),
                    name: member.name.clone(),
                    virtual_ip: member.virtual_ip.to_string(),
                    token_hash: hex_encode(&member.token_hash),
                    relay_token_hash: hex_encode(&member.relay_token_hash),
                    is_host: member.is_host,
                })
                .collect(),
            banned: network.banned.iter().map(NodeId::to_string).collect(),
        })
        .collect();
    networks.sort_by(|a, b| a.id.cmp(&b.id));
    PersistedState { networks }
}

fn lobby_from_persisted(state: PersistedState) -> Result<LobbyState, String> {
    let mut lobby = LobbyState::default();
    for persisted in state.networks {
        let id = persisted
            .id
            .parse::<NetworkId>()
            .map_err(|_| format!("invalid network id '{}'", persisted.id))?;
        let host_node = persisted
            .host_node
            .parse::<NodeId>()
            .map_err(|_| format!("invalid host node id in network {id}"))?;
        let password_hash = persisted.password_hash;
        let mut members = HashMap::new();
        for member in persisted.members {
            let node_id = member
                .node_id
                .parse::<NodeId>()
                .map_err(|_| format!("invalid member node id in network {id}"))?;
            let virtual_ip = member
                .virtual_ip
                .parse::<Ipv4Addr>()
                .map_err(|_| format!("invalid virtual IP in network {id}"))?;
            let token_hash = hex_decode::<32>(&member.token_hash)
                .ok_or_else(|| format!("invalid token hash in network {id}"))?;
            let relay_token_hash = hex_decode::<32>(&member.relay_token_hash)
                .ok_or_else(|| format!("invalid relay token hash in network {id}"))?;
            members.insert(
                node_id,
                Member {
                    node_id,
                    name: member.name,
                    virtual_ip,
                    token_hash,
                    relay_token_hash,
                    is_host: member.is_host,
                },
            );
        }
        let mut banned = HashSet::new();
        for text in persisted.banned {
            banned.insert(
                text.parse::<NodeId>()
                    .map_err(|_| format!("invalid banned node id in network {id}"))?,
            );
        }
        let share_code = ShareCode::from_str(&persisted.share_code)
            .map(|code| code.to_string())
            .map_err(|_| format!("invalid share code in network {id}"))?;
        lobby.by_code.insert(share_code.clone(), id);
        lobby.networks.insert(
            id,
            Network {
                id,
                share_code,
                name: persisted.name,
                password_hash,
                max_members: persisted.max_members,
                host_node,
                members,
                banned,
            },
        );
    }
    Ok(lobby)
}

fn load_lobby(path: &FsPath) -> std::io::Result<Option<LobbyState>> {
    if !path.exists() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(path)?;
    if text.trim().is_empty() {
        return Ok(None);
    }
    let state: PersistedState = serde_json::from_str(&text)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    let lobby = lobby_from_persisted(state)
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))?;
    Ok(Some(lobby))
}

fn persist_lobby(state: &AppState, lobby: &LobbyState) {
    let Some(path) = &state.inner.config.state_file else {
        return;
    };
    let snapshot = lobby_to_persisted(lobby);
    match serde_json::to_string_pretty(&snapshot) {
        Ok(json) => {
            if let Err(err) = write_state_atomic(path, &json) {
                eprintln!(
                    "lans-server: warning: could not save state to {}: {err}",
                    path.display()
                );
            }
        }
        Err(err) => eprintln!("lans-server: warning: could not serialize state: {err}"),
    }
}

/// Write via a temporary file and rename, so a crash mid-write cannot leave a
/// truncated state file behind.
fn write_state_atomic(path: &FsPath, contents: &str) -> std::io::Result<()> {
    let mut tmp_name = path.as_os_str().to_os_string();
    tmp_name.push(".tmp");
    let tmp_path = PathBuf::from(tmp_name);
    let result = (|| -> std::io::Result<()> {
        use std::io::Write as _;
        let mut file = std::fs::File::create(&tmp_path)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    result
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

fn token_matches(member: &Member, token: &str) -> bool {
    let candidate = sha256(token.as_bytes());
    constant_time_eq(&candidate, &member.token_hash)
}

/// Relay registration token: hex(SHA-256(session token)).
fn relay_token_for(session_token: &str) -> String {
    let digest = sha256(session_token.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn relay_token_hash(session_token: &str) -> [u8; 32] {
    sha256(relay_token_for(session_token).as_bytes())
}

fn relay_token_matches(member: &Member, relay_token: &str) -> bool {
    let candidate = sha256(relay_token.as_bytes());
    constant_time_eq(&candidate, &member.relay_token_hash)
}

const PASSWORD_HASH_PREFIX: &str = "pbkdf2-sha256$";
const PASSWORD_HASH_ITERATIONS: u32 = 100_000;

/// Hash a new network password with PBKDF2-HMAC-SHA256 and a random salt.
/// Stored format: `pbkdf2-sha256$<iterations>$<salt_hex>$<hash_hex>`.
fn hash_password(password: &str) -> String {
    let salt = random_bytes::<16>();
    let iterations = NonZeroU32::new(PASSWORD_HASH_ITERATIONS).expect("non-zero iterations");
    let mut out = [0u8; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        &salt,
        password.as_bytes(),
        &mut out,
    );
    format!(
        "{PASSWORD_HASH_PREFIX}{PASSWORD_HASH_ITERATIONS}${}${}",
        hex_encode(&salt),
        hex_encode(&out)
    )
}

fn verify_password(stored: &str, password: &str) -> bool {
    if let Some(rest) = stored.strip_prefix(PASSWORD_HASH_PREFIX) {
        let mut parts = rest.split('$');
        let Some(iterations) = parts.next().and_then(|value| value.parse::<u32>().ok()) else {
            return false;
        };
        let Some(salt) = parts.next().and_then(hex_decode::<16>) else {
            return false;
        };
        let Some(expected) = parts.next().and_then(hex_decode::<32>) else {
            return false;
        };
        if parts.next().is_some() {
            return false;
        }
        let Some(iterations) = NonZeroU32::new(iterations) else {
            return false;
        };
        let mut candidate = [0u8; 32];
        ring::pbkdf2::derive(
            ring::pbkdf2::PBKDF2_HMAC_SHA256,
            iterations,
            &salt,
            password.as_bytes(),
            &mut candidate,
        );
        constant_time_eq(&candidate, &expected)
    } else {
        // Legacy state files used unsalted SHA-256 hex. Keep verifying them so
        // existing networks survive an upgrade; new passwords use PBKDF2.
        let Some(expected) = hex_decode::<32>(stored) else {
            return false;
        };
        let candidate = sha256(password.as_bytes());
        constant_time_eq(&candidate, &expected)
    }
}

fn password_matches(network: &Network, password: Option<&str>) -> bool {
    match &network.password_hash {
        None => true,
        Some(expected) => password.is_some_and(|password| verify_password(expected, password)),
    }
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let rng = ring::rand::SystemRandom::new();
    let mut out = [0u8; N];
    rng.fill(&mut out).expect("OS random source is available");
    out
}

fn random_token() -> String {
    let bytes = random_bytes::<32>();
    let mut out = String::with_capacity(64);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn clean_name(value: &str, what: &str, max_chars: usize) -> Result<String, ApiError> {
    let cleaned = value.trim();
    if cleaned.is_empty() {
        return Err(ApiError::bad_request(format!("{what} must not be empty")));
    }
    if cleaned.chars().count() > max_chars {
        return Err(ApiError::bad_request(format!(
            "{what} must be at most {max_chars} characters"
        )));
    }
    Ok(cleaned.to_owned())
}

fn normalize_password(password: Option<&str>) -> Option<&str> {
    password.filter(|p| !p.is_empty())
}

/// Pick the lowest free host octet in `10.42.0.0/24` (host is .2, guests
/// start at .3). Freed addresses are reused instead of leaking octets.
fn allocate_virtual_octet(network: &Network) -> Option<u8> {
    let used: HashSet<u8> = network
        .members
        .values()
        .map(|member| member.virtual_ip.octets()[3])
        .collect();
    (3..=254).find(|octet| !used.contains(octet))
}

fn validate_password(password: Option<&str>) -> Result<Option<&str>, ApiError> {
    let Some(password) = normalize_password(password) else {
        return Ok(None);
    };
    if password.chars().count() > MAX_PASSWORD_CHARS {
        return Err(ApiError::bad_request(format!(
            "password must be at most {MAX_PASSWORD_CHARS} characters"
        )));
    }
    Ok(Some(password))
}

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
}

impl ApiError {
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: message.into(),
        }
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: message.into(),
        }
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: message.into(),
        }
    }

    pub fn too_many_requests(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: message.into(),
        }
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.status.as_u16(), self.message)
    }
}

impl std::error::Error for ApiError {}

#[derive(Serialize)]
struct ErrorBody {
    error: String,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ErrorBody {
                error: self.message,
            }),
        )
            .into_response()
    }
}

#[derive(Debug, Deserialize)]
pub struct CreateNetworkRequest {
    pub network_name: String,
    pub node_name: String,
    pub node_id: String,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub max_members: Option<u8>,
}

#[derive(Debug, Deserialize)]
pub struct JoinNetworkRequest {
    pub node_name: String,
    pub node_id: String,
    #[serde(default)]
    pub password: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemberView {
    pub node_id: String,
    pub name: String,
    pub virtual_ip: String,
    pub is_host: bool,
    /// Observed public UDP endpoint of the member, once registered on the relay.
    pub endpoint: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SessionResponse {
    pub network_id: String,
    pub share_code: String,
    pub network_name: String,
    pub node_id: String,
    pub node_name: String,
    pub token: String,
    pub virtual_ip: String,
    pub is_host: bool,
    pub max_members: u8,
    pub relay: String,
    pub members: Vec<MemberView>,
}

#[derive(Debug, Serialize)]
pub struct NetworkResponse {
    pub network_id: String,
    pub share_code: String,
    pub network_name: String,
    pub max_members: u8,
    pub relay: String,
    pub members: Vec<MemberView>,
}

fn parse_node_id(text: &str) -> Result<NodeId, ApiError> {
    NodeId::from_str(text.trim())
        .map_err(|_| ApiError::bad_request("node_id must be a 64-character hex string"))
}

fn parse_code(text: &str) -> Result<String, ApiError> {
    ShareCode::from_str(text)
        .map(|code| code.to_string())
        .map_err(|_| ApiError::bad_request("invalid share code"))
}

fn network_view(network: &Network, relay: &str, relay_table: &RelayTable) -> NetworkResponse {
    let mut members: Vec<MemberView> = network
        .members
        .values()
        .map(|member| member_view(member, relay_table.peer(network.id, member.node_id)))
        .collect();
    members.sort_by(|a, b| a.virtual_ip.cmp(&b.virtual_ip));
    NetworkResponse {
        network_id: network.id.to_string(),
        share_code: network.share_code.clone(),
        network_name: network.name.clone(),
        max_members: network.max_members,
        relay: relay.to_owned(),
        members,
    }
}

fn member_view(member: &Member, endpoint: Option<SocketAddr>) -> MemberView {
    MemberView {
        node_id: member.node_id.to_string(),
        name: member.name.clone(),
        virtual_ip: member.virtual_ip.to_string(),
        is_host: member.is_host,
        endpoint: endpoint.map(|addr| addr.to_string()),
    }
}

fn session_response(
    network: &Network,
    member: &Member,
    token: String,
    relay: &str,
    relay_table: &RelayTable,
) -> SessionResponse {
    let mut members: Vec<MemberView> = network
        .members
        .values()
        .map(|entry| member_view(entry, relay_table.peer(network.id, entry.node_id)))
        .collect();
    members.sort_by(|a, b| a.virtual_ip.cmp(&b.virtual_ip));
    SessionResponse {
        network_id: network.id.to_string(),
        share_code: network.share_code.clone(),
        network_name: network.name.clone(),
        node_id: member.node_id.to_string(),
        node_name: member.name.clone(),
        token,
        virtual_ip: member.virtual_ip.to_string(),
        is_host: member.is_host,
        max_members: network.max_members,
        relay: relay.to_owned(),
        members,
    }
}

fn allocate_code(lobby: &LobbyState) -> Result<(ShareCode, String), ApiError> {
    for _ in 0..64 {
        let bytes = random_bytes::<5>();
        let code = ShareCode::from_bytes(bytes);
        let canonical = code.to_string();
        if !lobby.by_code.contains_key(&canonical) {
            return Ok((code, canonical));
        }
    }
    Err(ApiError {
        status: StatusCode::SERVICE_UNAVAILABLE,
        message: "could not allocate a unique share code".to_owned(),
    })
}

fn allocate_network_id(lobby: &LobbyState) -> NetworkId {
    loop {
        let id = NetworkId::from_bytes(random_bytes::<16>());
        if !lobby.networks.contains_key(&id) {
            return id;
        }
    }
}

fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers
        .get(axum::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let token = value.strip_prefix("Bearer ")?;
    (!token.is_empty()).then_some(token)
}

fn authenticate<'a>(network: &'a Network, headers: &HeaderMap) -> Result<&'a Member, ApiError> {
    let token = bearer_token(headers).ok_or_else(|| ApiError::forbidden("missing bearer token"))?;
    network
        .members
        .values()
        .find(|member| token_matches(member, token))
        .ok_or_else(|| ApiError::forbidden("invalid bearer token"))
}

pub fn build_router(state: AppState) -> Router {
    let rate_limit = middleware::from_fn_with_state(state.clone(), rate_limit_middleware);
    Router::new()
        .route("/health", get(health))
        .route("/stats", get(stats))
        .route("/api/v1/networks", post(create_network))
        .route("/api/v1/networks/{code}", get(get_network))
        .route("/api/v1/networks/{code}/join", post(join_network))
        .route("/api/v1/networks/{code}/leave", post(leave_network))
        .route(
            "/api/v1/networks/{code}/members/{node_id}",
            delete(kick_member),
        )
        // Lobby JSON bodies are tiny; cap them to keep malformed/oversized
        // requests from consuming memory.
        .layer(axum::extract::DefaultBodyLimit::max(16 * 1024))
        .layer(rate_limit)
        .with_state(state)
}

fn client_ip(config: &ServerConfig, request: &Request) -> IpAddr {
    if config.trust_proxy
        && let Some(value) = request
            .headers()
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
        && let Some(ip) = value
            .split(',')
            .next()
            .map(str::trim)
            .and_then(|ip| ip.parse::<IpAddr>().ok())
    {
        return ip;
    }
    request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

async fn rate_limit_middleware(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_owned();
    if path == "/health" || path == "/stats" {
        return next.run(request).await;
    }
    let auth_request =
        request.method() == Method::POST && (path == "/api/v1/networks" || path.ends_with("/join"));
    let ip = client_ip(&state.inner.config, &request);
    if !state.allow_http(ip, auth_request) {
        let mut response = ApiError::too_many_requests("too many requests").into_response();
        response.headers_mut().insert(
            axum::http::header::RETRY_AFTER,
            axum::http::HeaderValue::from_static("1"),
        );
        return response;
    }
    next.run(request).await
}

async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "ok": true }))
}

async fn stats(State(state): State<AppState>) -> Json<serde_json::Value> {
    let (networks, members, banned) = {
        let lobby = state.inner.lobby.read().await;
        let networks = lobby.networks.len();
        let members: usize = lobby.networks.values().map(|net| net.members.len()).sum();
        let banned: usize = lobby.networks.values().map(|net| net.banned.len()).sum();
        (networks, members, banned)
    };
    Json(serde_json::json!({
        "ok": true,
        "uptime_secs": state.inner.started.elapsed().as_secs(),
        "networks": networks,
        "members": members,
        "banned": banned,
        "relay_forwarded": state.relay_forwarded(),
        "relay_dropped": state.relay_dropped(),
        "max_networks": state.inner.config.max_networks,
        "max_members": state.inner.config.max_members_cap,
    }))
}

async fn create_network(
    State(state): State<AppState>,
    Json(req): Json<CreateNetworkRequest>,
) -> Result<(StatusCode, Json<SessionResponse>), ApiError> {
    let network_name = clean_name(&req.network_name, "network_name", MAX_NETWORK_NAME_CHARS)?;
    let node_name = clean_name(&req.node_name, "node_name", MAX_MEMBER_NAME_CHARS)?;
    let node_id = parse_node_id(&req.node_id)?;
    let max_members = req
        .max_members
        .unwrap_or(state.inner.config.default_max_members);
    if !(2..=state.inner.config.max_members_cap).contains(&max_members) {
        return Err(ApiError::bad_request(format!(
            "max_members must be between 2 and {}",
            state.inner.config.max_members_cap
        )));
    }
    let password = validate_password(req.password.as_deref())?;
    let password_hash = password.map(hash_password);

    let token = random_token();
    let token_hash = sha256(token.as_bytes());
    let relay_token_hash = relay_token_hash(&token);
    let relay = state.inner.config.public_relay.clone();

    let mut lobby = state.inner.lobby.write().await;
    if lobby.networks.len() >= state.inner.config.max_networks {
        return Err(ApiError::conflict("server is full: too many networks"));
    }
    let (_code, canonical_code) = allocate_code(&lobby)?;
    let network_id = allocate_network_id(&lobby);
    let host = Member {
        node_id,
        name: node_name.clone(),
        virtual_ip: Ipv4Addr::new(
            VIRTUAL_SUBNET_PREFIX[0],
            VIRTUAL_SUBNET_PREFIX[1],
            VIRTUAL_SUBNET_PREFIX[2],
            2,
        ),
        token_hash,
        relay_token_hash,
        is_host: true,
    };
    let mut members = HashMap::new();
    members.insert(node_id, host.clone());
    let network = Network {
        id: network_id,
        share_code: canonical_code.clone(),
        name: network_name.clone(),
        password_hash,
        max_members,
        host_node: node_id,
        members,
        banned: HashSet::new(),
    };
    let response = {
        let endpoints = state.relay();
        session_response(&network, &host, token, &relay, &endpoints)
    };
    lobby.networks.insert(network_id, network);
    lobby.by_code.insert(canonical_code, network_id);
    persist_lobby(&state, &lobby);
    drop(lobby);
    Ok((StatusCode::CREATED, Json(response)))
}

async fn join_network(
    State(state): State<AppState>,
    Path(raw_code): Path<String>,
    Json(req): Json<JoinNetworkRequest>,
) -> Result<Json<SessionResponse>, ApiError> {
    let code = parse_code(&raw_code)?;
    let node_name = clean_name(&req.node_name, "node_name", MAX_MEMBER_NAME_CHARS)?;
    let node_id = parse_node_id(&req.node_id)?;
    let password = validate_password(req.password.as_deref())?;
    let relay = state.inner.config.public_relay.clone();
    let token = random_token();
    let token_hash = sha256(token.as_bytes());
    let relay_token_hash = relay_token_hash(&token);

    let mut lobby = state.inner.lobby.write().await;
    let network_id = *lobby
        .by_code
        .get(&code)
        .ok_or_else(|| ApiError::not_found("network not found"))?;
    let network = lobby
        .networks
        .get_mut(&network_id)
        .ok_or_else(|| ApiError::not_found("network not found"))?;

    if !password_matches(network, password) {
        return Err(ApiError::forbidden("wrong network password"));
    }
    // Transparently upgrade legacy unsalted SHA-256 hashes after a successful
    // login; the plaintext password is only available at this point.
    if let Some(password) = password
        && let Some(stored) = network.password_hash.as_deref()
        && !stored.starts_with(PASSWORD_HASH_PREFIX)
    {
        network.password_hash = Some(hash_password(password));
    }
    if network.banned.contains(&node_id) {
        return Err(ApiError::forbidden("you are banned from this network"));
    }
    // The node id is the client's public key. Without proof of possession a
    // second join request must never take over an existing member's slot and
    // receive a fresh session token.
    if network.members.contains_key(&node_id) {
        return Err(ApiError::conflict(
            "node_id is already a member of this network",
        ));
    }

    if network.members.len() >= network.max_members as usize {
        return Err(ApiError::conflict("network is full"));
    }

    let Some(octet) = allocate_virtual_octet(network) else {
        return Err(ApiError::conflict("no virtual addresses left"));
    };
    let member = Member {
        node_id,
        name: node_name,
        virtual_ip: Ipv4Addr::new(
            VIRTUAL_SUBNET_PREFIX[0],
            VIRTUAL_SUBNET_PREFIX[1],
            VIRTUAL_SUBNET_PREFIX[2],
            octet,
        ),
        token_hash,
        relay_token_hash,
        is_host: false,
    };
    network.members.insert(node_id, member.clone());
    let endpoints = state.relay();
    let response = session_response(network, &member, token, &relay, &endpoints);
    drop(endpoints);
    persist_lobby(&state, &lobby);
    Ok(Json(response))
}

async fn get_network(
    State(state): State<AppState>,
    Path(raw_code): Path<String>,
    headers: HeaderMap,
) -> Result<Json<NetworkResponse>, ApiError> {
    let code = parse_code(&raw_code)?;
    let lobby = state.inner.lobby.read().await;
    let network_id = *lobby
        .by_code
        .get(&code)
        .ok_or_else(|| ApiError::not_found("network not found"))?;
    let network = lobby
        .networks
        .get(&network_id)
        .ok_or_else(|| ApiError::not_found("network not found"))?;
    authenticate(network, &headers)?;
    let endpoints = state.relay();
    Ok(Json(network_view(
        network,
        &state.inner.config.public_relay,
        &endpoints,
    )))
}

async fn leave_network(
    State(state): State<AppState>,
    Path(raw_code): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let code = parse_code(&raw_code)?;
    let mut lobby = state.inner.lobby.write().await;
    let network_id = *lobby
        .by_code
        .get(&code)
        .ok_or_else(|| ApiError::not_found("network not found"))?;
    let network = lobby
        .networks
        .get(&network_id)
        .ok_or_else(|| ApiError::not_found("network not found"))?;
    let member = authenticate(network, &headers)?.clone();
    let is_host = member.node_id == network.host_node;

    if is_host {
        if let Some(removed) = lobby.networks.remove(&network_id) {
            lobby.by_code.remove(&removed.share_code);
            state.relay().forget_network(network_id);
        }
    } else if let Some(network) = lobby.networks.get_mut(&network_id) {
        network.members.remove(&member.node_id);
        state.relay().forget_node(member.node_id);
    }
    persist_lobby(&state, &lobby);
    Ok(StatusCode::NO_CONTENT)
}

async fn kick_member(
    State(state): State<AppState>,
    Path((raw_code, raw_node)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let code = parse_code(&raw_code)?;
    let target = NodeId::from_str(raw_node.trim())
        .map_err(|_| ApiError::bad_request("node_id must be a 64-character hex string"))?;
    let mut lobby = state.inner.lobby.write().await;
    let network_id = *lobby
        .by_code
        .get(&code)
        .ok_or_else(|| ApiError::not_found("network not found"))?;
    let network = lobby
        .networks
        .get_mut(&network_id)
        .ok_or_else(|| ApiError::not_found("network not found"))?;
    let requester = authenticate(network, &headers)?.clone();
    if requester.node_id != network.host_node {
        return Err(ApiError::forbidden("only the host can kick members"));
    }
    if target == network.host_node {
        return Err(ApiError::bad_request("the host cannot kick themselves"));
    }
    if network.members.remove(&target).is_none() {
        return Err(ApiError::not_found("member not found"));
    }
    network.banned.insert(target);
    state.relay().forget_node(target);
    persist_lobby(&state, &lobby);
    Ok(StatusCode::NO_CONTENT)
}

/// Serve UDP relay datagrams forever using `state` for membership checks.
/// Windows reports ICMP "port unreachable" for a previous UDP send as
/// `WSAECONNRESET` / `WSAECONNREFUSED` on the next `recv_from` call. A relay
/// or client socket must not die because some stale peer endpoint went away.
fn is_transient_udp_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::Interrupted
    )
}

pub async fn run_relay(state: AppState, socket: UdpSocket) -> std::io::Result<()> {
    let mut buf = vec![0u8; MAX_RELAY_PACKET.max(MAX_RELAY_PAYLOAD + 128)];
    loop {
        let (len, from) = match socket.recv_from(&mut buf).await {
            Ok(value) => value,
            Err(err) if is_transient_udp_error(&err) => continue,
            Err(err) => return Err(err),
        };
        let datagram = match RelayDatagram::decode(&buf[..len]) {
            Ok(datagram) => datagram,
            Err(_) => {
                let _ = send(
                    &socket,
                    &from,
                    &RelayDatagram::Error {
                        code: ERR_BAD_PACKET,
                    },
                )
                .await;
                continue;
            }
        };
        match datagram {
            RelayDatagram::Register {
                network,
                node,
                token,
            } => {
                if !state.allow_register(from.ip()) {
                    continue;
                }
                if state.validate_member(network, node, &token).await {
                    let (rate, burst) = (
                        state.inner.config.relay_rate,
                        state.inner.config.relay_burst,
                    );
                    state.relay().register(network, node, from, rate, burst);
                    let _ = send(&socket, &from, &RelayDatagram::Registered).await;
                } else {
                    let _ = send(
                        &socket,
                        &from,
                        &RelayDatagram::Error {
                            code: ERR_BAD_TOKEN,
                        },
                    )
                    .await;
                }
            }
            RelayDatagram::Data { src, dst, payload } => {
                let Some((network, registered_node)) = state.relay().node_at(&from) else {
                    let _ = send(
                        &socket,
                        &from,
                        &RelayDatagram::Error {
                            code: ERR_NOT_REGISTERED,
                        },
                    )
                    .await;
                    continue;
                };
                if src != registered_node {
                    let _ = send(
                        &socket,
                        &from,
                        &RelayDatagram::Error {
                            code: ERR_NOT_REGISTERED,
                        },
                    )
                    .await;
                    continue;
                }
                if payload.len() > MAX_RELAY_PAYLOAD {
                    let _ = send(
                        &socket,
                        &from,
                        &RelayDatagram::Error {
                            code: ERR_BAD_PACKET,
                        },
                    )
                    .await;
                    continue;
                }
                // Per-node token bucket: drop floods silently instead of
                // amplifying errors or starving other members.
                if !state.relay().allow(registered_node) {
                    state.inner.relay_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                // Only members of the same network may reach each other: both
                // endpoints share `network` from the registration table, and
                // stale registrations are removed when a member leaves.
                let Some(dst_addr) = state.relay().peer(network, dst) else {
                    let _ = send(
                        &socket,
                        &from,
                        &RelayDatagram::Error {
                            code: ERR_UNKNOWN_NODE,
                        },
                    )
                    .await;
                    continue;
                };
                let forwarded = RelayDatagram::Data {
                    src: registered_node,
                    dst,
                    payload,
                };
                if send(&socket, &dst_addr, &forwarded).await.is_ok() {
                    state.inner.relay_forwarded.fetch_add(1, Ordering::Relaxed);
                }
            }
            RelayDatagram::Registered | RelayDatagram::Error { .. } => {
                // Clients never send these to the relay; ignore them.
            }
        }
    }
}

async fn send(
    socket: &UdpSocket,
    to: &SocketAddr,
    datagram: &RelayDatagram,
) -> std::io::Result<()> {
    let bytes = datagram
        .encode()
        .map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;
    socket.send_to(&bytes, to).await.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(byte: u8) -> NodeId {
        NodeId::from_bytes([byte; 32])
    }

    fn state() -> AppState {
        AppState::new(ServerConfig {
            public_relay: "127.0.0.1:40000".to_owned(),
            ..ServerConfig::default()
        })
    }

    async fn create(state: &AppState, host: NodeId) -> SessionResponse {
        let req = CreateNetworkRequest {
            network_name: "Test LAN".to_owned(),
            node_name: "Host".to_owned(),
            node_id: host.to_string(),
            password: None,
            max_members: None,
        };
        let mut lobby = state.inner.lobby.write().await;
        let token = random_token();
        let token_hash = sha256(token.as_bytes());
        let relay_token_hash = relay_token_hash(&token);
        let (code, canonical) = allocate_code(&lobby).unwrap();
        let network_id = allocate_network_id(&lobby);
        let host_member = Member {
            node_id: host,
            name: req.node_name.clone(),
            virtual_ip: Ipv4Addr::new(10, 42, 0, 2),
            token_hash,
            relay_token_hash,
            is_host: true,
        };
        let mut members = HashMap::new();
        members.insert(host, host_member.clone());
        let network = Network {
            id: network_id,
            share_code: canonical.clone(),
            name: req.network_name,
            password_hash: None,
            max_members: 8,
            host_node: host,
            members,
            banned: HashSet::new(),
        };
        let response = session_response(
            &network,
            &host_member,
            token,
            &state.inner.config.public_relay,
            &RelayTable::default(),
        );
        lobby.networks.insert(network_id, network);
        lobby.by_code.insert(canonical, network_id);
        let _ = code;
        response
    }

    #[tokio::test]
    async fn create_join_and_limits_work() {
        let state = state();
        let host = node(1);
        let created = create(&state, host).await;
        assert_eq!(created.virtual_ip, "10.42.0.2");
        assert_eq!(created.members.len(), 1);

        let mut lobby = state.inner.lobby.write().await;
        let network_id = NetworkId::from_str(&created.network_id).unwrap();
        let network = lobby.networks.get_mut(&network_id).unwrap();
        let guest = Member {
            node_id: node(2),
            name: "Guest".to_owned(),
            virtual_ip: Ipv4Addr::new(10, 42, 0, 3),
            token_hash: sha256(b"guest-token"),
            relay_token_hash: relay_token_hash("guest-token"),
            is_host: false,
        };
        network.members.insert(node(2), guest);
        assert_eq!(network.members.len(), 2);
        assert_eq!(
            network_view(network, "127.0.0.1:40000", &RelayTable::default())
                .members
                .len(),
            2
        );
    }

    #[tokio::test]
    async fn stats_reports_networks_members_and_counters() {
        let state = state();
        let created = create(&state, node(1)).await;
        assert!(created.share_code.len() >= 8);
        let Json(value) = stats(State(state.clone())).await;
        assert_eq!(value["ok"], true);
        assert_eq!(value["networks"], 1);
        assert_eq!(value["members"], 1);
        assert_eq!(value["banned"], 0);
        assert_eq!(value["relay_forwarded"], 0);
        assert_eq!(value["relay_dropped"], 0);
        assert_eq!(value["max_networks"], state.config().max_networks);
    }

    #[test]
    fn token_and_password_checks_are_strict() {
        let member = Member {
            node_id: node(1),
            name: "Host".to_owned(),
            virtual_ip: Ipv4Addr::new(10, 42, 0, 2),
            token_hash: sha256(b"secret"),
            relay_token_hash: relay_token_hash("secret"),
            is_host: true,
        };
        assert!(token_matches(&member, "secret"));
        assert!(!token_matches(&member, "secret2"));
        assert!(relay_token_matches(&member, &relay_token_for("secret")));
        assert!(!relay_token_matches(&member, "secret"));
        assert!(!relay_token_matches(&member, &relay_token_for("secret2")));

        let mut network = Network {
            id: NetworkId::from_bytes([0u8; 16]),
            share_code: "0000-0000".to_owned(),
            name: "Test".to_owned(),
            password_hash: Some(hex_encode(&sha256(b"hunter2"))),
            max_members: 8,
            host_node: node(1),
            members: HashMap::new(),
            banned: HashSet::new(),
        };
        assert!(password_matches(&network, Some("hunter2")));
        assert!(!password_matches(&network, Some("wrong")));
        assert!(!password_matches(&network, None));
        network.password_hash = None;
        assert!(password_matches(&network, None));
    }

    #[test]
    fn new_passwords_use_salted_pbkdf2() {
        let first = hash_password("correct horse");
        let second = hash_password("correct horse");
        assert!(first.starts_with("pbkdf2-sha256$100000$"));
        assert_ne!(first, second, "random salts must differ");
        assert!(!first.contains("correct horse"));
        assert!(verify_password(&first, "correct horse"));
        assert!(!verify_password(&first, "wrong horse"));
        assert!(verify_password(
            &hex_encode(&sha256(b"legacy-pass")),
            "legacy-pass"
        ));
        assert!(!verify_password("garbage", "legacy-pass"));
    }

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
        assert!(!is_transient_udp_error(&Error::new(
            ErrorKind::PermissionDenied,
            "fatal"
        )));
    }

    #[test]
    fn validate_names_and_codes() {
        assert_eq!(clean_name("  Host  ", "node_name", 32).unwrap(), "Host");
        assert!(clean_name("   ", "node_name", 32).is_err());
        assert!(clean_name(&"x".repeat(33), "node_name", 32).is_err());
        assert!("K7M2-9QXA".parse::<ShareCode>().is_ok());
        assert!(parse_code("bad").is_err());
        assert!("zz".parse::<NodeId>().is_err());
    }

    #[tokio::test]
    async fn lobby_state_persists_roundtrip() {
        let path = std::env::temp_dir().join(format!("lans-state-{}.json", random_token()));
        let config = ServerConfig {
            public_relay: "127.0.0.1:40000".to_owned(),
            state_file: Some(path.clone()),
            ..ServerConfig::default()
        };
        let state = AppState::new(config.clone());
        let host = node(7);
        let _created = create(&state, host).await;
        {
            let lobby = state.inner.lobby.read().await;
            persist_lobby(&state, &lobby);
        }
        assert!(path.exists());

        let reloaded = AppState::new(config);
        {
            let lobby = reloaded.inner.lobby.read().await;
            assert_eq!(lobby.networks.len(), 1);
            let network = lobby.networks.values().next().unwrap();
            assert_eq!(network.host_node, host);
            assert!(network.members.contains_key(&host));
            assert!(lobby.by_code.contains_key(&network.share_code));
        }
        let mut tmp_name = path.as_os_str().to_os_string();
        tmp_name.push(".tmp");
        assert!(!std::path::Path::new(&tmp_name).exists());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn relay_table_tracks_and_forgets_members() {
        let mut table = RelayTable::default();
        let net = NetworkId::from_bytes([1u8; 16]);
        let a: SocketAddr = "127.0.0.1:1001".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:1002".parse().unwrap();
        table.register(net, node(1), a, 2000, 4000);
        table.register(net, node(2), b, 2000, 4000);
        assert_eq!(table.peer(net, node(1)), Some(a));
        assert_eq!(table.node_at(&b), Some((net, node(2))));
        table.forget_node(node(1));
        assert_eq!(table.peer(net, node(1)), None);
        table.forget_network(net);
        assert_eq!(table.peer(net, node(2)), None);
    }

    #[test]
    fn relay_rate_limiter_drops_excess_packets() {
        let mut table = RelayTable::default();
        let net = NetworkId::from_bytes([2u8; 16]);
        let addr: SocketAddr = "127.0.0.1:1003".parse().unwrap();
        table.register(net, node(3), addr, 0, 2);
        assert!(table.allow(node(3)));
        assert!(table.allow(node(3)));
        assert!(!table.allow(node(3)));
        assert!(!table.allow(node(99)));

        // Re-registration must not reset the exhausted bucket.
        let new_addr: SocketAddr = "127.0.0.1:1004".parse().unwrap();
        table.register(net, node(3), new_addr, 0, 2);
        assert_eq!(table.peer(net, node(3)), Some(new_addr));
        assert!(!table.allow(node(3)));
    }

    #[tokio::test]
    async fn duplicate_node_join_cannot_hijack_member() {
        let state = state();
        let host = node(1);
        let created = create(&state, host).await;
        let request = JoinNetworkRequest {
            node_name: "Impostor".to_owned(),
            node_id: host.to_string(),
            password: None,
        };
        let result = join_network(
            State(state.clone()),
            Path(created.share_code.clone()),
            Json(request),
        )
        .await;
        let err = result.expect_err("duplicate node id must be rejected");
        assert_eq!(err.status, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn server_enforces_max_networks_and_password_length() {
        let state = AppState::new(ServerConfig {
            public_relay: "127.0.0.1:40000".to_owned(),
            max_networks: 1,
            ..ServerConfig::default()
        });
        let first = CreateNetworkRequest {
            network_name: "One".to_owned(),
            node_name: "Host".to_owned(),
            node_id: node(1).to_string(),
            password: Some("x".repeat(MAX_PASSWORD_CHARS + 1)),
            max_members: None,
        };
        let err = create_network(State(state.clone()), Json(first))
            .await
            .expect_err("overlong password must be rejected");
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        let first = CreateNetworkRequest {
            network_name: "One".to_owned(),
            node_name: "Host".to_owned(),
            node_id: node(1).to_string(),
            password: Some("secret".to_owned()),
            max_members: None,
        };
        let _ = create_network(State(state.clone()), Json(first))
            .await
            .expect("first network fits");

        let second = CreateNetworkRequest {
            network_name: "Two".to_owned(),
            node_name: "Host2".to_owned(),
            node_id: node(2).to_string(),
            password: None,
            max_members: None,
        };
        let err = create_network(State(state), Json(second))
            .await
            .expect_err("second network exceeds max_networks");
        assert_eq!(err.status, StatusCode::CONFLICT);
    }

    #[test]
    fn register_limiter_has_a_burst_allowance() {
        let state = state();
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        for _ in 0..REGISTER_BURST {
            assert!(state.allow_register(ip));
        }
        assert!(!state.allow_register(ip));
        assert!(state.allow_register("192.0.2.11".parse().unwrap()));
    }

    #[test]
    fn http_rate_limiter_has_general_and_auth_buckets() {
        let state = AppState::new(ServerConfig {
            public_relay: "127.0.0.1:40000".to_owned(),
            http_burst: 2,
            http_auth_burst: 1,
            ..ServerConfig::default()
        });
        let ip: IpAddr = "192.0.2.20".parse().unwrap();
        assert!(state.allow_http(ip, false));
        assert!(state.allow_http(ip, false));
        assert!(!state.allow_http(ip, false));
        assert!(state.allow_http(ip, true));
        assert!(!state.allow_http(ip, true));
        assert!(state.allow_http("192.0.2.21".parse().unwrap(), true));
    }

    #[test]
    fn validate_password_length() {
        assert_eq!(validate_password(None).unwrap(), None);
        assert_eq!(validate_password(Some("")).unwrap(), None);
        assert_eq!(validate_password(Some("secret")).unwrap(), Some("secret"));
        assert!(validate_password(Some(&"x".repeat(MAX_PASSWORD_CHARS))).is_ok());
        assert!(validate_password(Some(&"x".repeat(MAX_PASSWORD_CHARS + 1))).is_err());
    }

    #[tokio::test]
    async fn eight_members_fit_and_ninth_is_rejected() {
        let state = state();
        let host = node(1);
        let created = create(&state, host).await;
        for index in 2..=8u8 {
            let request = JoinNetworkRequest {
                node_name: format!("Player {index}"),
                node_id: node(index).to_string(),
                password: None,
            };
            let _ = join_network(
                State(state.clone()),
                Path(created.share_code.clone()),
                Json(request),
            )
            .await
            .expect("member up to 8 joins");
        }
        let ninth = JoinNetworkRequest {
            node_name: "Player 9".to_owned(),
            node_id: node(9).to_string(),
            password: None,
        };
        let err = join_network(
            State(state.clone()),
            Path(created.share_code.clone()),
            Json(ninth),
        )
        .await
        .expect_err("ninth member must be rejected");
        assert_eq!(err.status, StatusCode::CONFLICT);

        let network_id = NetworkId::from_str(&created.network_id).unwrap();
        let lobby = state.inner.lobby.read().await;
        let network = lobby.networks.get(&network_id).unwrap();
        assert_eq!(network.members.len(), 8);
        let mut ips: Vec<u8> = network
            .members
            .values()
            .map(|member| member.virtual_ip.octets()[3])
            .collect();
        ips.sort_unstable();
        assert_eq!(ips, vec![2, 3, 4, 5, 6, 7, 8, 9]);
    }

    #[tokio::test]
    async fn leaving_guest_frees_virtual_ip_for_reuse() {
        let state = state();
        let host = node(1);
        let created = create(&state, host).await;

        let guest = join_network(
            State(state.clone()),
            Path(created.share_code.clone()),
            Json(JoinNetworkRequest {
                node_name: "Guest".to_owned(),
                node_id: node(2).to_string(),
                password: None,
            }),
        )
        .await
        .expect("guest joins")
        .0;
        assert_eq!(guest.virtual_ip, "10.42.0.3");

        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            format!("Bearer {}", guest.token).parse().unwrap(),
        );
        leave_network(
            State(state.clone()),
            Path(created.share_code.clone()),
            headers,
        )
        .await
        .expect("guest leaves");

        let next_guest = join_network(
            State(state.clone()),
            Path(created.share_code.clone()),
            Json(JoinNetworkRequest {
                node_name: "Guest 2".to_owned(),
                node_id: node(3).to_string(),
                password: None,
            }),
        )
        .await
        .expect("next guest joins")
        .0;
        assert_eq!(next_guest.virtual_ip, "10.42.0.3");
    }
}
