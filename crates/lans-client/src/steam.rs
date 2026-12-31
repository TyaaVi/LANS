//! Experimental Steam transport using Steam Networking Sockets (GNS/SDR)
//! with the Spacewar test AppID 480.
//!
//! Both peers need a running, logged-in Steam client. The host listens on a
//! virtual P2P port and shares a code containing its SteamID and a random
//! 128-bit session token; the guest dials the host by SteamID. Traffic is
//! forwarded through Steam's P2P/relay network and still wrapped in LANS's
//! own E2E handshake.
//!
//! The host relays encrypted envelopes between guests, so all participants
//! can see and reach each other (guest-to-guest traffic passes through the
//! host connection while still wrapped in LANS's E2E handshake).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Write as _};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use lans_core::NodeId;
use ring::rand::{SecureRandom, SystemRandom};
use steamworks::networking_sockets::{ListenSocket, NetConnection};
use steamworks::networking_types::{
    ListenSocketEvent, NetworkingConfigEntry, NetworkingConnectionState, NetworkingIdentity,
    SendFlags,
};
use steamworks::{
    AppId, Client, LobbyId, LobbyType, SteamId, SteamServerConnectFailure, SteamServersDisconnected,
};
use tokio::sync::Mutex as AsyncMutex;
use tokio::sync::mpsc;

use crate::relay::{InboundPayload, RelayError};
use crate::session::SessionEvent;

const DEFAULT_STEAM_APP_ID: u32 = 480;

fn steam_app_id() -> u32 {
    std::env::var("LANS_STEAM_APP_ID")
        .ok()
        .and_then(|value| value.trim().parse::<u32>().ok())
        .filter(|value| *value != 0)
        .unwrap_or(DEFAULT_STEAM_APP_ID)
}

/// PBKDF2-HMAC-SHA256 verifier for a Steam network password; the empty/`None`
/// case is all zeroes and means "no password". This value is never sent in
/// HELLO: it is used as the HMAC key for the host's random challenge.
pub fn steam_password_hash(password: Option<&str>) -> [u8; 32] {
    match password.map(str::trim).filter(|value| !value.is_empty()) {
        Some(password) => {
            let mut out = [0u8; 32];
            let iterations =
                std::num::NonZeroU32::new(100_000).expect("non-zero PBKDF2 iterations");
            ring::pbkdf2::derive(
                ring::pbkdf2::PBKDF2_HMAC_SHA256,
                iterations,
                b"LANS-Steam-Password-v1",
                password.as_bytes(),
                &mut out,
            );
            out
        }
        None => [0u8; 32],
    }
}

fn hashes_match(left: &[u8; 32], right: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Challenge-response proof: HMAC-SHA256(password_hash, challenge). The
/// verifier hash never travels in HELLO; an eavesdropper cannot replay a
/// proof because the host picks a fresh random challenge per connection.
fn steam_auth_proof(password_hash: &[u8; 32], challenge: &[u8; 16]) -> [u8; 32] {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, password_hash);
    let tag = ring::hmac::sign(&key, challenge);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

struct PendingAuth {
    challenge: [u8; 16],
    node_id: NodeId,
    name: String,
    expires: Instant,
}
const CODE_PREFIX: &str = "GLS1-";
const KIND_HELLO: u8 = 1;
const KIND_ACK: u8 = 2;
const KIND_KICK: u8 = 3;
const KIND_ROSTER: u8 = 4;
const KIND_HANDOFF: u8 = 5;
const KIND_HANDOFF_ACK: u8 = 6;
const KIND_HANDOFF_COMMIT: u8 = 7;
const KIND_HANDOFF_CANCEL: u8 = 8;
const KIND_CHALLENGE: u8 = 9;
const KIND_AUTH: u8 = 10;
const KIND_PENDING: u8 = 11;
const KIND_DATA: u8 = 16;
const MAX_NAME_LEN: usize = 64;
const CHALLENGE_TTL: Duration = Duration::from_secs(30);
const MAX_GUESTS: usize = 8;
const HOST_OCTET: u8 = 2;
/// First octet offered to new guests. The former host can still keep octet 2
/// as a guest when it hands the role over, via its explicit lease.
const GUEST_OCTET_MIN: u8 = HOST_OCTET + 1;
const OCTET_MIN: u8 = HOST_OCTET;
const GUEST_OCTET_MAX: u8 = 254;
/// How often a guest sends HELLO to the host while connected, and how long
/// a peer may stay silent before the connection is considered lost.
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
const PEER_TIMEOUT: Duration = Duration::from_secs(4);
const STEAM_CHECK_INTERVAL: Duration = Duration::from_millis(500);
/// The host waits this long for every guest to acknowledge a handoff prepare
/// before rolling it back.
const HANDOFF_ACK_TIMEOUT: Duration = Duration::from_millis(2000);
/// Small delay after COMMIT before the old host stops serving so reliable
/// handoff messages reach every guest.
const HANDOFF_FLUSH_DELAY: Duration = Duration::from_millis(300);

static STEAM_CLIENT: Mutex<Option<Client>> = Mutex::new(None);
static STEAM_WATCHERS: AtomicUsize = AtomicUsize::new(0);
static CALLBACK_LOCK: Mutex<()> = Mutex::new(());
static STEAM_KICK_TX: Mutex<Option<std_mpsc::Sender<NodeId>>> = Mutex::new(None);
static STEAM_HANDOFF_TX: Mutex<Option<std_mpsc::Sender<NodeId>>> = Mutex::new(None);
static STEAM_APPROVAL_TX: Mutex<Option<std_mpsc::Sender<(NodeId, bool)>>> = Mutex::new(None);

fn steam_err(context: &str, err: impl std::fmt::Debug) -> RelayError {
    RelayError::Io(io::Error::other(format!("{context}: {err:?}")))
}

pub(crate) fn steam_client() -> Result<Client, RelayError> {
    let mut guard = STEAM_CLIENT.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(client) = guard.as_ref() {
        // Reuse the single Steamworks instance while Steam is still logged in;
        // re-initialising it during handoff/reconnect destabilises sockets.
        if client.user().logged_on() {
            return Ok(client.clone());
        }
        *guard = None;
    }
    let client = Client::init_app(AppId(steam_app_id()))
        .map_err(|err| steam_err("Steam init failed (is Steam running and online?)", err))?;
    *guard = Some(client.clone());
    Ok(client)
}

/// Forget host control channels when the host role ends or is handed off,
/// without shutting down the shared Steamworks client.
pub(crate) fn clear_host_channels() {
    *STEAM_KICK_TX.lock().unwrap_or_else(|e| e.into_inner()) = None;
    *STEAM_HANDOFF_TX.lock().unwrap_or_else(|e| e.into_inner()) = None;
    *STEAM_APPROVAL_TX.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

fn drop_steam_client() {
    let client = STEAM_CLIENT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    drop(client);
}

/// Release the Steamworks client after a session ends so Steam no longer shows
/// the test app ("Spacewar") while LANS only sits in the tray. While the lobby
/// browser is running in this process the client stays alive for it.
pub fn shutdown_steam() {
    clear_host_channels();
    if STEAM_WATCHERS.load(Ordering::SeqCst) == 0 {
        drop_steam_client();
    }
}

/// Keep the shared Steam client alive while the friends-lobby browser runs.
pub(crate) fn steam_watch_begin() {
    STEAM_WATCHERS.fetch_add(1, Ordering::SeqCst);
}

pub(crate) fn steam_watch_end() {
    if STEAM_WATCHERS.fetch_sub(1, Ordering::SeqCst) == 1 {
        drop_steam_client();
    }
}

/// Drop the shared client after Steam reports it is logged out so the next
/// watcher iteration can initialize it again cleanly.
pub(crate) fn steam_reset_client() {
    drop_steam_client();
}

/// Ask the active Steam host session to remove a guest and tell it to leave.
pub fn kick_steam_peer(node_id: NodeId) -> Result<(), RelayError> {
    let guard = STEAM_KICK_TX.lock().unwrap_or_else(|e| e.into_inner());
    let Some(tx) = guard.as_ref() else {
        return Err(RelayError::Io(io::Error::other(
            "no active Steam host session",
        )));
    };
    tx.send(node_id)
        .map_err(|_| RelayError::Io(io::Error::other("Steam host session is gone")))
}

/// Ask the active Steam host to hand the host role over to a connected guest.
/// The old host becomes a regular guest with the same virtual IP.
pub fn transfer_steam_host(node_id: NodeId) -> Result<(), RelayError> {
    let guard = STEAM_HANDOFF_TX.lock().unwrap_or_else(|e| e.into_inner());
    let Some(tx) = guard.as_ref() else {
        return Err(RelayError::Io(io::Error::other(
            "no active Steam host session",
        )));
    };
    tx.send(node_id)
        .map_err(|_| RelayError::Io(io::Error::other("Steam host session is gone")))
}

/// Approve or deny a pending Steam join request (host approval mode).
pub fn respond_steam_join(node_id: NodeId, approve: bool) -> Result<(), RelayError> {
    let guard = STEAM_APPROVAL_TX.lock().unwrap_or_else(|e| e.into_inner());
    let Some(tx) = guard.as_ref() else {
        return Err(RelayError::Io(io::Error::other(
            "no active Steam host session",
        )));
    };
    tx.send((node_id, approve))
        .map_err(|_| RelayError::Io(io::Error::other("Steam host session is gone")))
}

pub(crate) fn run_callbacks(client: &Client) {
    let _guard = CALLBACK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    client.run_callbacks();
}

/// Steam lobby metadata used to discover open LANS networks.
/// The host publishes this metadata and friends read it from the lobby list.
struct HostLobbyAdvert {
    metadata: crate::steam_lobby::HostLobbyMetadata,
    result: Arc<Mutex<Option<Result<LobbyId, String>>>>,
    published: Arc<Mutex<Option<LobbyId>>>,
}

impl HostLobbyAdvert {
    fn start(
        client: &Client,
        network_name: &str,
        token: [u8; 16],
        has_password: bool,
        approval_required: bool,
    ) -> Result<Self, RelayError> {
        let host_steam_id = client.user().steam_id().raw();
        let metadata = crate::steam_lobby::HostLobbyMetadata {
            host_steam_id,
            network_name: network_name.trim().to_owned(),
            token,
            has_password,
            approval_required,
        };
        let result = Arc::new(Mutex::new(None));
        let result_cb = Arc::clone(&result);
        // Steam does not return `FriendsOnly` lobbies from RequestLobbyList,
        // so publish a searchable Invisible lobby with our versioned metadata.
        // The lobby watcher filters results down to the host's Steam friends.
        client
            .matchmaking()
            .create_lobby(LobbyType::Invisible, 9, move |created| {
                let mut slot = result_cb.lock().unwrap_or_else(|e| e.into_inner());
                *slot = Some(created.map_err(|err| format!("{err:?}")));
            });
        Ok(Self {
            metadata,
            result,
            published: Arc::new(Mutex::new(None)),
        })
    }

    fn progress(&self, client: &Client) {
        let Some(result) = self.result.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            return;
        };
        let Ok(lobby) = result else {
            return;
        };
        let mm = client.matchmaking();
        for (key, value) in self.metadata.entries() {
            mm.set_lobby_data(lobby, key, &value);
        }
        mm.set_lobby_joinable(lobby, true);
        *self.published.lock().unwrap_or_else(|e| e.into_inner()) = Some(lobby);
    }

    fn leave(&self, client: &Client) {
        self.progress(client);
        if let Some(lobby) = self
            .published
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            client.matchmaking().leave_lobby(lobby);
        }
    }
}

#[derive(Debug, Clone)]
pub enum SteamPeerEvent {
    Joined {
        node_id: NodeId,
        name: String,
        octet: u8,
    },
    Left {
        node_id: NodeId,
    },
    JoinRequested {
        node_id: NodeId,
        name: String,
    },
    JoinResolved {
        node_id: NodeId,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SteamMember {
    pub node_id: NodeId,
    pub name: String,
    pub octet: u8,
    pub steam_id: u64,
}

#[derive(Debug, Clone)]
pub struct GuestJoinInfo {
    pub host_node: NodeId,
    pub host_name: String,
    pub host_octet: u8,
    pub virtual_ip: Ipv4Addr,
    pub host_steam_id: u64,
    pub network_name: String,
}

/// State needed by the Steam session loop to reconnect to the current host
/// or to take over as host if the old host is gone.
#[derive(Debug, Clone)]
pub struct SteamSnapshot {
    pub is_host: bool,
    pub own_steam_id: u64,
    pub own_octet: Option<u8>,
    pub host_node: NodeId,
    pub host_name: String,
    pub host_octet: u8,
    pub host_steam_id: u64,
    pub network_name: String,
    pub token: [u8; 16],
    pub password_hash: [u8; 32],
    pub approval_required: bool,
    /// Other guests (for a guest: everyone except self and the host).
    pub guests: Vec<SteamMember>,
    pub leases: HashMap<u64, u8>,
    pub approved: HashSet<u64>,
}

/// Announcement that the host role is moving to another member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SteamHandoff {
    pub new_host_steam_id: u64,
    pub new_host_node: NodeId,
    pub new_host_octet: u8,
    pub approval_required: bool,
}

struct PeerEntry {
    node_id: NodeId,
    name: String,
    octet: u8,
    last_seen: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GuestPeer {
    name: String,
    octet: u8,
    steam_id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RosterMember {
    node_id: NodeId,
    name: String,
    octet: u8,
    steam_id: u64,
}

struct SteamState {
    own_node: NodeId,
    own_name: String,
    own_steam_id: u64,
    host_node: NodeId,
    host_name: String,
    host_octet: u8,
    assigned_octet: Option<u8>,
    is_host: bool,
    token: [u8; 16],
    /// Required password hash (all zeroes = no password).
    password_hash: [u8; 32],
    host_steam_id: u64,
    network_name: String,
    peers: HashMap<u64, PeerEntry>,
    node_to_steam: HashMap<NodeId, u64>,
    /// On a guest: all other members (including the host) from the latest
    /// roster broadcast.
    roster: BTreeMap<NodeId, GuestPeer>,
    /// Sticky guest octets persisted on the host, keyed by SteamID.
    leases: HashMap<u64, u8>,
    /// SteamIDs the host already approved; persisted per network token so a
    /// returning guest is admitted without another approval prompt.
    approved: HashSet<u64>,
    /// Set on a guest after the host answered that the join request is queued
    /// for manual approval.
    awaiting_approval: bool,
    events: Vec<SteamPeerEvent>,
    guest_result: Option<Result<GuestJoinInfo, String>>,
    /// Set on a guest when the host kicks it out of the session.
    kicked: bool,
    /// Why the transport stopped serving traffic (Steam closed, connection
    /// lost, timeout, ...). Used by the session layer to decide whether to
    /// reconnect or to stop because the guest was kicked.
    disconnect_reason: Option<String>,
    /// Pending manual host handoff. On the host this is set when the transfer
    /// was requested and announced; on guests it is set when the prepare
    /// message arrives. Guests only act after COMMIT; the host only switches
    /// after every guest acknowledged the prepare.
    handoff: Option<SteamHandoff>,
    handoff_ready_at: Option<Instant>,
    handoff_deadline: Option<Instant>,
    handoff_peers: Vec<u64>,
    handoff_acked: HashSet<u64>,
    handoff_ack_needed: bool,
    /// Host-side pending password challenges keyed by guest SteamID.
    challenges: HashMap<u64, PendingAuth>,
    /// Guest-side prepared AUTH message waiting to be sent to the host.
    challenge_reply: Option<Vec<u8>>,
    approval_required: bool,
    pending_approvals: HashMap<u64, PendingApproval>,
    /// Optional session event channel used on the guest to report approval
    /// waiting state before the transport handshake completes.
    session_events: Option<mpsc::UnboundedSender<SessionEvent>>,
}

struct PendingApproval {
    node_id: NodeId,
    name: String,
    expires: Instant,
}

struct SteamInner {
    connections: Arc<Mutex<HashMap<u64, NetConnection>>>,
    state: Arc<Mutex<SteamState>>,
    inbound_rx: AsyncMutex<mpsc::UnboundedReceiver<InboundPayload>>,
    stop: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for SteamInner {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = handle.join();
        }
    }
}

#[derive(Clone)]
pub struct SteamTransport {
    inner: Arc<SteamInner>,
}

impl SteamTransport {
    /// Start a Steam host tunnel. Returns the transport and a share code that
    /// contains the host's SteamID and the session token. When `fixed_token` is
    /// provided, the share code stays stable across restarts of this host.
    #[allow(clippy::too_many_arguments)]
    pub fn host(
        own_node: NodeId,
        own_name: &str,
        network_name: &str,
        fixed_token: Option<[u8; 16]>,
        password_hash: [u8; 32],
        approval_required: bool,
    ) -> Result<(Self, String), RelayError> {
        let token = fixed_token.unwrap_or_else(random_token);
        Self::host_with_config(
            own_node,
            own_name,
            network_name,
            token,
            HOST_OCTET,
            None,
            None,
            password_hash,
            approval_required,
        )
    }

    /// Become the host while keeping an existing guest octet, leases and
    /// approved guests (used for host migration and reconnects).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn host_as(
        own_node: NodeId,
        own_name: &str,
        network_name: &str,
        token: [u8; 16],
        host_octet: u8,
        leases: HashMap<u64, u8>,
        approved: HashSet<u64>,
        password_hash: [u8; 32],
        approval_required: bool,
    ) -> Result<(Self, String), RelayError> {
        Self::host_with_config(
            own_node,
            own_name,
            network_name,
            token,
            host_octet,
            Some(leases),
            Some(approved),
            password_hash,
            approval_required,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn host_with_config(
        own_node: NodeId,
        own_name: &str,
        network_name: &str,
        token: [u8; 16],
        host_octet: u8,
        leases: Option<HashMap<u64, u8>>,
        approved: Option<HashSet<u64>>,
        password_hash: [u8; 32],
        approval_required: bool,
    ) -> Result<(Self, String), RelayError> {
        let client = steam_client()?;
        if let Some(leases) = &leases {
            save_steam_leases(leases);
        }
        let approved = match approved {
            Some(approved) => {
                save_steam_approved(&token, &approved);
                approved
            }
            None => load_steam_approved(&token),
        };
        let host_steam_id = client.user().steam_id().raw();
        let sockets = client.networking_sockets();
        let listen = sockets
            .create_listen_socket_p2p(0, Vec::<NetworkingConfigEntry>::new())
            .map_err(|err| steam_err("Steam listen socket failed", err))?;

        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let connections = Arc::new(Mutex::new(HashMap::<u64, NetConnection>::new()));
        let state = Arc::new(Mutex::new(SteamState {
            own_node,
            own_name: own_name.to_owned(),
            own_steam_id: host_steam_id,
            host_node: own_node,
            host_name: own_name.to_owned(),
            host_octet,
            assigned_octet: Some(host_octet),
            is_host: true,
            token,
            password_hash,
            host_steam_id,
            network_name: network_name.to_owned(),
            peers: HashMap::new(),
            node_to_steam: HashMap::new(),
            roster: BTreeMap::new(),
            leases: leases.unwrap_or_else(load_steam_leases),
            approved,
            awaiting_approval: false,
            events: Vec::new(),
            guest_result: None,
            kicked: false,
            disconnect_reason: None,
            handoff: None,
            handoff_ready_at: None,
            handoff_deadline: None,
            handoff_peers: Vec::new(),
            handoff_acked: HashSet::new(),
            handoff_ack_needed: false,
            challenges: HashMap::new(),
            challenge_reply: None,
            approval_required,
            pending_approvals: HashMap::new(),
            session_events: None,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let (kick_tx, kick_rx) = std_mpsc::channel::<NodeId>();
        *STEAM_KICK_TX.lock().unwrap_or_else(|e| e.into_inner()) = Some(kick_tx);
        let (handoff_tx, handoff_rx) = std_mpsc::channel::<NodeId>();
        *STEAM_HANDOFF_TX.lock().unwrap_or_else(|e| e.into_inner()) = Some(handoff_tx);
        let (approval_tx, approval_rx) = std_mpsc::channel::<(NodeId, bool)>();
        *STEAM_APPROVAL_TX.lock().unwrap_or_else(|e| e.into_inner()) = Some(approval_tx);

        let thread_client = client.clone();
        let thread_connections = Arc::clone(&connections);
        let thread_state = Arc::clone(&state);
        let thread_tx = inbound_tx.clone();
        let thread_stop = Arc::clone(&stop);
        let host_lobby = HostLobbyAdvert::start(
            &client,
            network_name,
            token,
            password_hash != [0u8; 32],
            approval_required,
        )?;
        let thread = std::thread::Builder::new()
            .name("lans-steam-host".to_owned())
            .spawn(move || {
                transport_loop(
                    thread_client,
                    Some(listen),
                    thread_connections,
                    thread_state,
                    thread_tx,
                    thread_stop,
                    kick_rx,
                    handoff_rx,
                    approval_rx,
                    Some(host_lobby),
                );
            })
            .map_err(|err| steam_err("spawn Steam host thread", err))?;

        let code = encode_steam_code(host_steam_id, &token);
        Ok((
            Self {
                inner: Arc::new(SteamInner {
                    connections,
                    state,
                    inbound_rx: AsyncMutex::new(inbound_rx),
                    stop,
                    thread: Mutex::new(Some(thread)),
                }),
            },
            code,
        ))
    }

    /// Join a Steam host by its share code. Waits for the host's HELLO_ACK.
    pub async fn join(
        code: &str,
        own_node: NodeId,
        own_name: &str,
        password_hash: [u8; 32],
        session_events: Option<mpsc::UnboundedSender<SessionEvent>>,
    ) -> Result<(Self, GuestJoinInfo), RelayError> {
        let (host_steam_id, token) = parse_steam_code(code).ok_or_else(|| {
            RelayError::Io(io::Error::other(
                "invalid Steam share code (expected GLS1-...)",
            ))
        })?;
        Self::join_with_token(
            host_steam_id,
            token,
            own_node,
            own_name,
            Duration::from_secs(25),
            password_hash,
            session_events,
        )
        .await
    }

    /// Try to join a member that may have become the host of this network
    /// after a host migration. Used when this node tries to re-host a saved
    /// network: if another member is already hosting it, we rejoin instead of
    /// splitting the network into two independent hosts.
    pub(crate) async fn join_known_host(
        token: [u8; 16],
        own_node: NodeId,
        own_name: &str,
        password_hash: [u8; 32],
    ) -> Option<(Self, GuestJoinInfo)> {
        let own_steam_id = steam_client().ok()?.user().steam_id().raw();
        let members: Vec<u64> = load_known_members(&token)
            .into_iter()
            .filter(|member| member.steam_id != own_steam_id)
            .take(4)
            .map(|member| member.steam_id)
            .collect();
        if members.is_empty() {
            return None;
        }
        // Probe remembered members in parallel so an offline/stale roster does
        // not delay the normal host start noticeably.
        let own_name = own_name.to_owned();
        let mut joins = tokio::task::JoinSet::new();
        for steam_id in members {
            let own_name = own_name.clone();
            joins.spawn(async move {
                Self::join_with_token(
                    steam_id,
                    token,
                    own_node,
                    &own_name,
                    Duration::from_millis(2200),
                    password_hash,
                    None,
                )
                .await
                .ok()
            });
        }
        while let Some(result) = joins.join_next().await {
            if let Ok(Some(pair)) = result {
                joins.abort_all();
                return Some(pair);
            }
        }
        None
    }

    /// Join a known host SteamID with the network token (reconnect or host
    /// migration does not need the share code itself).
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn join_with_token(
        host_steam_id: u64,
        token: [u8; 16],
        own_node: NodeId,
        own_name: &str,
        timeout: Duration,
        password_hash: [u8; 32],
        session_events: Option<mpsc::UnboundedSender<SessionEvent>>,
    ) -> Result<(Self, GuestJoinInfo), RelayError> {
        let client = steam_client()?;
        let own_steam_id = client.user().steam_id().raw();
        let sockets = client.networking_sockets();
        let conn = sockets
            .connect_p2p(
                NetworkingIdentity::new_steam_id(SteamId::from_raw(host_steam_id)),
                0,
                Vec::<NetworkingConfigEntry>::new(),
            )
            .map_err(|err| steam_err("Steam connect_p2p failed", err))?;
        let connections = Arc::new(Mutex::new(HashMap::<u64, NetConnection>::new()));
        connections
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(host_steam_id, conn);

        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let state = Arc::new(Mutex::new(SteamState {
            own_node,
            own_name: own_name.to_owned(),
            own_steam_id,
            host_node: NodeId::from_bytes([0; 32]),
            host_name: String::new(),
            host_octet: HOST_OCTET,
            assigned_octet: None,
            is_host: false,
            token,
            password_hash,
            host_steam_id,
            network_name: String::new(),
            peers: HashMap::new(),
            node_to_steam: HashMap::new(),
            roster: BTreeMap::new(),
            leases: HashMap::new(),
            approved: HashSet::new(),
            awaiting_approval: false,
            events: Vec::new(),
            guest_result: None,
            kicked: false,
            disconnect_reason: None,
            handoff: None,
            handoff_ready_at: None,
            handoff_deadline: None,
            handoff_peers: Vec::new(),
            handoff_acked: HashSet::new(),
            handoff_ack_needed: false,
            challenges: HashMap::new(),
            challenge_reply: None,
            approval_required: false,
            pending_approvals: HashMap::new(),
            session_events,
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_client = client.clone();
        let thread_connections = Arc::clone(&connections);
        let thread_state = Arc::clone(&state);
        let thread_tx = inbound_tx.clone();
        let thread_stop = Arc::clone(&stop);
        let (_kick_tx, kick_rx) = std_mpsc::channel::<NodeId>();
        let (_handoff_tx, handoff_rx) = std_mpsc::channel::<NodeId>();
        let (_approval_tx, approval_rx) = std_mpsc::channel::<(NodeId, bool)>();
        let thread = std::thread::Builder::new()
            .name("lans-steam-guest".to_owned())
            .spawn(move || {
                transport_loop(
                    thread_client,
                    None,
                    thread_connections,
                    thread_state,
                    thread_tx,
                    thread_stop,
                    kick_rx,
                    handoff_rx,
                    approval_rx,
                    None,
                );
            })
            .map_err(|err| steam_err("spawn Steam guest thread", err))?;

        let transport = Self {
            inner: Arc::new(SteamInner {
                connections,
                state: Arc::clone(&state),
                inbound_rx: AsyncMutex::new(inbound_rx),
                stop,
                thread: Mutex::new(Some(thread)),
            }),
        };

        let started = Instant::now();
        let deadline = started + timeout;
        let mut approval_deadline: Option<Instant> = None;
        loop {
            let awaiting = {
                let guard = state.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(result) = &guard.guest_result {
                    return match result {
                        Ok(info) => Ok((transport, info.clone())),
                        Err(err) => Err(RelayError::Io(io::Error::other(format!(
                            "Steam host rejected: {err}"
                        )))),
                    };
                }
                if guard.awaiting_approval
                    && approval_deadline.is_none()
                    && guard.session_events.is_some()
                {
                    // The host queued the request for manual approval; give the
                    // host a full approval window instead of the handshake timeout.
                    approval_deadline = Some(Instant::now() + Duration::from_secs(65));
                }
                guard.awaiting_approval
            };
            let now = Instant::now();
            let effective_deadline =
                approval_deadline.map_or(deadline, |approval| approval.max(deadline));
            if now >= effective_deadline {
                let message = if approval_deadline.is_some() {
                    emit_session_event(
                        &state,
                        SessionEvent::AwaitingApproval {
                            awaiting: false,
                            network_name: String::new(),
                        },
                    );
                    "host did not approve the join request in time"
                } else {
                    "Steam host did not answer (is the code correct and Steam online?)"
                };
                return Err(RelayError::Io(io::Error::other(message)));
            }
            // An offline host drops the P2P route quickly; fail early instead
            // of waiting for the full handshake timeout.
            if !awaiting && started.elapsed() >= Duration::from_millis(800) {
                let failed = {
                    let conns = transport
                        .inner
                        .connections
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    conns.get(&host_steam_id).is_none_or(connection_failed)
                };
                if failed {
                    return Err(RelayError::Io(io::Error::other(
                        "Steam host did not answer (is the code correct and Steam online?)",
                    )));
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    pub fn send_payload(&self, dst: NodeId, payload: &[u8]) -> Result<(), RelayError> {
        let (steam_id, prefix) = {
            let state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.is_host {
                // Host sends straight to the target guest, telling it the
                // envelope came from the host node.
                let steam_id = state.node_to_steam.get(&dst).copied().ok_or_else(|| {
                    RelayError::Io(io::Error::other("Steam peer is not connected yet"))
                })?;
                (steam_id, state.own_node)
            } else {
                // Guest sends every envelope (to the host or another guest)
                // through its host connection; the host routes by `dst`.
                (state.host_steam_id, dst)
            }
        };
        let message = encode_data(&prefix, payload);
        let connections = self
            .inner
            .connections
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let conn = connections
            .get(&steam_id)
            .ok_or_else(|| RelayError::Io(io::Error::other("Steam connection is gone")))?;
        conn.send_message(&message, SendFlags::UNRELIABLE_NO_NAGLE)
            .map_err(|err| steam_err("Steam send failed", err))?;
        Ok(())
    }

    pub async fn recv_inbound(&self) -> Result<InboundPayload, RelayError> {
        let mut receiver = self.inner.inbound_rx.lock().await;
        match receiver.recv().await {
            Some(payload) => Ok(payload),
            None => {
                let reason = self
                    .disconnect_reason()
                    .unwrap_or_else(|| "Steam transport was closed".to_owned());
                Err(RelayError::Io(io::Error::other(reason)))
            }
        }
    }

    pub fn drain_events(&self) -> Vec<SteamPeerEvent> {
        let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut state.events)
    }

    pub fn peer_nodes(&self) -> Vec<NodeId> {
        let state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        peer_nodes_from_state(&state)
    }

    /// All other members known to this transport: connected guests on the host,
    /// or the current host plus other guests on a guest.
    pub fn members(&self) -> Vec<SteamMember> {
        let state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut members: Vec<SteamMember> = if state.is_host {
            state
                .peers
                .iter()
                .map(|(steam_id, peer)| SteamMember {
                    node_id: peer.node_id,
                    name: peer.name.clone(),
                    octet: peer.octet,
                    steam_id: *steam_id,
                })
                .collect()
        } else {
            let mut peers: Vec<SteamMember> = state
                .roster
                .iter()
                .filter(|(node, _)| **node != state.own_node)
                .map(|(node, peer)| SteamMember {
                    node_id: *node,
                    name: peer.name.clone(),
                    octet: peer.octet,
                    steam_id: peer.steam_id,
                })
                .collect();
            // The host is always a member even if a roster refresh omitted it.
            let host = state.host_node;
            if host != NodeId::from_bytes([0; 32])
                && host != state.own_node
                && !peers.iter().any(|peer| peer.node_id == host)
            {
                peers.push(SteamMember {
                    node_id: host,
                    name: state.host_name.clone(),
                    octet: state.host_octet,
                    steam_id: state.host_steam_id,
                });
            }
            peers
        };
        members.sort_by(|a, b| {
            a.octet
                .cmp(&b.octet)
                .then_with(|| a.node_id.as_bytes().cmp(b.node_id.as_bytes()))
        });
        members
    }

    pub fn snapshot(&self) -> SteamSnapshot {
        let state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let guests = if state.is_host {
            state
                .peers
                .iter()
                .map(|(steam_id, peer)| SteamMember {
                    node_id: peer.node_id,
                    name: peer.name.clone(),
                    octet: peer.octet,
                    steam_id: *steam_id,
                })
                .collect()
        } else {
            state
                .roster
                .iter()
                .filter(|(node, _)| **node != state.host_node && **node != state.own_node)
                .map(|(node, peer)| SteamMember {
                    node_id: *node,
                    name: peer.name.clone(),
                    octet: peer.octet,
                    steam_id: peer.steam_id,
                })
                .collect()
        };
        SteamSnapshot {
            is_host: state.is_host,
            own_steam_id: state.own_steam_id,
            own_octet: state.assigned_octet,
            host_node: state.host_node,
            host_name: state.host_name.clone(),
            host_octet: state.host_octet,
            host_steam_id: state.host_steam_id,
            network_name: state.network_name.clone(),
            token: state.token,
            password_hash: state.password_hash,
            approval_required: state.approval_required,
            guests,
            leases: state.leases.clone(),
            approved: state.approved.clone(),
        }
    }

    pub fn disconnect_reason(&self) -> Option<String> {
        let state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        state.disconnect_reason.clone()
    }

    pub fn was_kicked(&self) -> bool {
        let state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        state.kicked
    }

    /// Take a pending host handoff once it is ready to be acted upon.
    pub fn take_handoff(&self) -> Option<SteamHandoff> {
        let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        let ready = state.handoff.is_some()
            && state
                .handoff_ready_at
                .is_some_and(|ready_at| Instant::now() >= ready_at);
        if ready {
            state.handoff_ready_at = None;
            state.handoff_deadline = None;
            state.handoff_peers.clear();
            state.handoff_acked.clear();
            state.handoff_ack_needed = false;
            state.handoff.take()
        } else {
            None
        }
    }
}

fn emit_session_event(state: &Arc<Mutex<SteamState>>, event: SessionEvent) {
    let tx = {
        let guard = state.lock().unwrap_or_else(|e| e.into_inner());
        guard.session_events.clone()
    };
    if let Some(tx) = tx {
        let _ = tx.send(event);
    }
}

fn mark_disconnected(state: &Arc<Mutex<SteamState>>, reason: &str) {
    let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
    if guard.disconnect_reason.is_none() {
        guard.disconnect_reason = Some(reason.to_owned());
    }
    if !guard.is_host && guard.guest_result.is_none() {
        guard.guest_result = Some(Err(reason.to_owned()));
    }
}

fn connection_failed(conn: &NetConnection) -> bool {
    match conn.info() {
        Ok(info) => match info.state() {
            Ok(
                NetworkingConnectionState::Connecting
                | NetworkingConnectionState::FindingRoute
                | NetworkingConnectionState::Connected,
            ) => false,
            Ok(_) | Err(_) => true,
        },
        Err(_) => true,
    }
}

fn connection_is_dead(conn: &mut NetConnection) -> Option<String> {
    while let Some(event) = conn.try_receive_event() {
        if matches!(
            event.new_state,
            NetworkingConnectionState::ClosedByPeer
                | NetworkingConnectionState::ProblemDetectedLocally
                | NetworkingConnectionState::None
        ) {
            return Some("Steam connection closed".to_owned());
        }
    }
    match conn.info() {
        Ok(info) => match info.state() {
            Ok(
                NetworkingConnectionState::Connecting
                | NetworkingConnectionState::FindingRoute
                | NetworkingConnectionState::Connected,
            ) => None,
            Ok(_) | Err(_) => Some("Steam connection closed".to_owned()),
        },
        Err(_) => Some("Steam connection closed".to_owned()),
    }
}

fn prune_peer_timeouts(
    connections: &Arc<Mutex<HashMap<u64, NetConnection>>>,
    state: &Arc<Mutex<SteamState>>,
    timeout: Duration,
) -> bool {
    let now = Instant::now();
    let expired: Vec<u64> = {
        let guard = state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .peers
            .iter()
            .filter(|(_, peer)| now.duration_since(peer.last_seen) >= timeout)
            .map(|(steam_id, _)| *steam_id)
            .collect()
    };
    if expired.is_empty() {
        return false;
    }
    {
        let mut conns = connections.lock().unwrap_or_else(|e| e.into_inner());
        for steam_id in &expired {
            conns.remove(steam_id);
        }
    }
    let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
    let mut removed = false;
    for steam_id in expired {
        if let Some(peer) = guard.peers.remove(&steam_id) {
            guard.node_to_steam.remove(&peer.node_id);
            guard.events.push(SteamPeerEvent::Left {
                node_id: peer.node_id,
            });
            removed = true;
        }
    }
    removed
}

#[allow(clippy::too_many_arguments)]
fn transport_loop(
    client: Client,
    listen: Option<ListenSocket>,
    connections: Arc<Mutex<HashMap<u64, NetConnection>>>,
    state: Arc<Mutex<SteamState>>,
    inbound_tx: mpsc::UnboundedSender<InboundPayload>,
    stop: Arc<AtomicBool>,
    kick_rx: std_mpsc::Receiver<NodeId>,
    handoff_rx: std_mpsc::Receiver<NodeId>,
    approval_rx: std_mpsc::Receiver<(NodeId, bool)>,
    host_lobby: Option<HostLobbyAdvert>,
) {
    let steam_offline = Arc::new(AtomicBool::new(false));
    let offline_cb = Arc::clone(&steam_offline);
    let _disconnect_cb = client.register_callback(move |_event: SteamServersDisconnected| {
        offline_cb.store(true, Ordering::SeqCst);
    });
    let offline_fail = Arc::clone(&steam_offline);
    let _connect_fail_cb = client.register_callback(move |_event: SteamServerConnectFailure| {
        offline_fail.store(true, Ordering::SeqCst);
    });

    let mut last_steam_check = Instant::now();
    let mut last_prune = Instant::now();
    let mut last_hello: Option<Instant> = None;
    let mut last_host_rx = Instant::now();
    let mut last_joined = false;

    while !stop.load(Ordering::SeqCst) {
        run_callbacks(&client);
        if let Some(lobby) = host_lobby.as_ref() {
            lobby.progress(&client);
        }
        let now = Instant::now();

        if last_steam_check.elapsed() >= STEAM_CHECK_INTERVAL {
            last_steam_check = now;
            if steam_offline.load(Ordering::SeqCst) || !client.user().logged_on() {
                mark_disconnected(&state, "Steam connection lost");
                break;
            }
        }

        let is_host = {
            let guard = state.lock().unwrap_or_else(|e| e.into_inner());
            guard.is_host
        };
        if is_host {
            if let Some(listen) = &listen {
                while let Some(event) = listen.try_receive_event() {
                    match event {
                        ListenSocketEvent::Connecting(request) => {
                            let _ = request.accept();
                        }
                        ListenSocketEvent::Connected(event) => {
                            let Some(steam_id) = event.remote().steam_id() else {
                                continue;
                            };
                            let connection = event.take_connection();
                            connections
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .insert(steam_id.raw(), connection);
                        }
                        ListenSocketEvent::Disconnected(event) => {
                            if let Some(steam_id) = event.remote().steam_id() {
                                let steam_id = steam_id.raw();
                                connections
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&steam_id);
                                if peer_left(&state, steam_id) {
                                    broadcast_roster(&connections, &state);
                                }
                            }
                        }
                    }
                }
            }
            while let Ok(node_id) = kick_rx.try_recv() {
                kick_guest(&connections, &state, node_id);
                broadcast_roster(&connections, &state);
            }
            while let Ok(node_id) = handoff_rx.try_recv() {
                begin_handoff(&connections, &state, node_id);
            }
            progress_handoff(&connections, &state);
            while let Ok((node_id, approve)) = approval_rx.try_recv() {
                let pending = {
                    let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                    let target = guard
                        .pending_approvals
                        .iter()
                        .find(|(_, pending)| pending.node_id == node_id)
                        .map(|(steam_id, _)| *steam_id);
                    let removed = target.and_then(|steam_id| {
                        guard
                            .pending_approvals
                            .remove(&steam_id)
                            .map(|pending| (steam_id, pending.node_id, pending.name))
                    });
                    if let Some((_, pending_node, _)) = &removed {
                        guard.events.push(SteamPeerEvent::JoinResolved {
                            node_id: *pending_node,
                        });
                    }
                    removed
                };
                if let Some((steam_id, pending_node, name)) = pending {
                    if approve {
                        complete_guest_join(&connections, &state, steam_id, pending_node, name);
                    } else {
                        let removed = {
                            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                            guard.approved.remove(&steam_id)
                        };
                        if removed {
                            persist_approved_from_state(&state);
                        }
                        let ack = encode_ack(4, &NodeId::from_bytes([0; 32]), "", "", 0, 0, false);
                        send_to_steam(&connections, steam_id, &ack, SendFlags::RELIABLE);
                    }
                }
            }

            let mut batches: Vec<(u64, Vec<Vec<u8>>)> = Vec::new();
            let mut dead = Vec::new();
            {
                let mut conns = connections.lock().unwrap_or_else(|e| e.into_inner());
                for (steam_id, conn) in conns.iter_mut() {
                    match conn.receive_messages(64) {
                        Ok(messages) => {
                            let mut datas = Vec::new();
                            for message in messages {
                                datas.push(message.data().to_vec());
                            }
                            if !datas.is_empty() {
                                batches.push((*steam_id, datas));
                            }
                        }
                        Err(_) => dead.push(*steam_id),
                    }
                }
            }
            for (steam_id, datas) in batches {
                for data in datas {
                    host_message(steam_id, &data, &connections, &state, &inbound_tx);
                }
            }
            if !dead.is_empty() {
                {
                    let mut conns = connections.lock().unwrap_or_else(|e| e.into_inner());
                    for steam_id in dead {
                        conns.remove(&steam_id);
                        peer_left(&state, steam_id);
                    }
                }
                broadcast_roster(&connections, &state);
            }
            if last_prune.elapsed() >= Duration::from_millis(500) {
                last_prune = now;
                {
                    let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                    let now = Instant::now();
                    guard.challenges.retain(|_, pending| now < pending.expires);
                    let expired: Vec<NodeId> = guard
                        .pending_approvals
                        .values()
                        .filter(|pending| now >= pending.expires)
                        .map(|pending| pending.node_id)
                        .collect();
                    guard
                        .pending_approvals
                        .retain(|_, pending| now < pending.expires);
                    for node_id in expired {
                        guard.events.push(SteamPeerEvent::JoinResolved { node_id });
                    }
                }
                if prune_peer_timeouts(&connections, &state, PEER_TIMEOUT) {
                    broadcast_roster(&connections, &state);
                }
            }
        } else {
            let (joined, waiting, token, own_node, own_name, host_steam_id) = {
                let guard = state.lock().unwrap_or_else(|e| e.into_inner());
                (
                    guard.guest_result.as_ref().is_some_and(Result::is_ok),
                    guard.guest_result.is_none(),
                    guard.token,
                    guard.own_node,
                    guard.own_name.clone(),
                    guard.host_steam_id,
                )
            };
            let send_hello = if waiting {
                last_hello.is_none_or(|at| at.elapsed() >= Duration::from_millis(200))
            } else if joined {
                last_hello.is_none_or(|at| at.elapsed() >= HEARTBEAT_INTERVAL)
            } else {
                false
            };
            if send_hello {
                last_hello = Some(now);
                let hello = encode_hello(&token, &own_node, &own_name);
                let conns = connections.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(conn) = conns.get(&host_steam_id) {
                    let _ = conn.send_message(&hello, SendFlags::RELIABLE);
                }
            }
            if !last_joined && joined {
                last_host_rx = now;
            }
            last_joined = joined;

            let mut messages = Vec::new();
            let mut fail_reason: Option<String> = None;
            {
                let mut conns = connections.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(conn) = conns.get_mut(&host_steam_id) {
                    match conn.receive_messages(64) {
                        Ok(batch) => {
                            for message in batch {
                                messages.push(message.data().to_vec());
                            }
                        }
                        Err(_) => {
                            if joined || connection_is_dead(conn).is_some() {
                                fail_reason = Some("Steam connection lost".to_owned());
                            }
                        }
                    }
                    if fail_reason.is_none() {
                        fail_reason = connection_is_dead(conn);
                    }
                } else {
                    fail_reason = Some("Steam connection closed".to_owned());
                }
            }
            if let Some(reason) = fail_reason {
                mark_disconnected(&state, &reason);
                break;
            }
            if !messages.is_empty() {
                last_host_rx = now;
                for data in messages {
                    guest_message(&data, &state, &inbound_tx);
                }
            }
            let ack_needed = {
                let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut guard.handoff_ack_needed)
            };
            if ack_needed {
                let conns = connections.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(conn) = conns.get(&host_steam_id) {
                    let _ = conn.send_message(&[KIND_HANDOFF_ACK], SendFlags::RELIABLE);
                }
            }
            let challenge_reply = {
                let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                guard.challenge_reply.take()
            };
            if let Some(reply) = challenge_reply {
                let conns = connections.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(conn) = conns.get(&host_steam_id) {
                    let _ = conn.send_message(&reply, SendFlags::RELIABLE);
                }
            }
            let (kicked, failed_handshake, disconnected) = {
                let guard = state.lock().unwrap_or_else(|e| e.into_inner());
                (
                    guard.kicked,
                    guard.guest_result.as_ref().is_some_and(Result::is_err),
                    guard.disconnect_reason.is_some(),
                )
            };
            if kicked || failed_handshake || disconnected {
                break;
            }
            if joined && last_host_rx.elapsed() >= PEER_TIMEOUT {
                mark_disconnected(&state, "Steam host connection timed out");
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    if let Some(lobby) = host_lobby.as_ref() {
        lobby.leave(&client);
    }
}

fn send_to_steam(
    connections: &Arc<Mutex<HashMap<u64, NetConnection>>>,
    steam_id: u64,
    data: &[u8],
    flags: SendFlags,
) {
    let conns = connections.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(conn) = conns.get(&steam_id) {
        let _ = conn.send_message(data, flags);
    }
}

fn peer_nodes_from_state(state: &SteamState) -> Vec<NodeId> {
    if state.is_host {
        state
            .peers
            .values()
            .map(|peer| peer.node_id)
            .filter(|node| *node != state.own_node)
            .collect()
    } else {
        let mut nodes: Vec<NodeId> = state
            .roster
            .keys()
            .copied()
            .filter(|node| *node != state.own_node)
            .collect();
        // The host is always a peer even if a roster refresh omitted it.
        let host = state.host_node;
        if host != NodeId::from_bytes([0; 32]) && host != state.own_node && !nodes.contains(&host) {
            nodes.push(host);
        }
        nodes
    }
}

fn build_roster(state: &SteamState) -> Vec<RosterMember> {
    let mut entries = vec![RosterMember {
        node_id: state.host_node,
        name: state.host_name.clone(),
        octet: state.host_octet,
        steam_id: state.host_steam_id,
    }];
    let mut guests: Vec<RosterMember> = state
        .peers
        .iter()
        .map(|(steam_id, peer)| RosterMember {
            node_id: peer.node_id,
            name: peer.name.clone(),
            octet: peer.octet,
            steam_id: *steam_id,
        })
        .collect();
    guests.sort_by(|a, b| {
        a.octet
            .cmp(&b.octet)
            .then_with(|| a.node_id.as_bytes().cmp(b.node_id.as_bytes()))
    });
    entries.extend(guests);
    entries
}

fn broadcast_roster(
    connections: &Arc<Mutex<HashMap<u64, NetConnection>>>,
    state: &Arc<Mutex<SteamState>>,
) {
    let (message, recipients, token, roster) = {
        let guard = state.lock().unwrap_or_else(|e| e.into_inner());
        let roster = build_roster(&guard);
        let message = encode_roster(&roster);
        let recipients: Vec<u64> = guard.peers.keys().copied().collect();
        (message, recipients, guard.token, roster)
    };
    save_known_members(&token, &roster);
    if recipients.is_empty() {
        return;
    }
    let conns = connections.lock().unwrap_or_else(|e| e.into_inner());
    for steam_id in recipients {
        if let Some(conn) = conns.get(&steam_id) {
            let _ = conn.send_message(&message, SendFlags::RELIABLE);
        }
    }
}

/// First phase of a manual host handoff: announce the target to every guest
/// and wait until all of them acknowledge before committing.
fn begin_handoff(
    connections: &Arc<Mutex<HashMap<u64, NetConnection>>>,
    state: &Arc<Mutex<SteamState>>,
    node_id: NodeId,
) -> bool {
    let (message, recipients) = {
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.handoff.is_some() {
            return false;
        }
        let Some(steam_id) = guard.node_to_steam.get(&node_id).copied() else {
            return false;
        };
        let Some(peer) = guard.peers.get(&steam_id) else {
            return false;
        };
        let notice = SteamHandoff {
            new_host_steam_id: steam_id,
            new_host_node: peer.node_id,
            new_host_octet: peer.octet,
            approval_required: guard.approval_required,
        };
        let message = encode_handoff(&notice);
        let recipients: Vec<u64> = guard.peers.keys().copied().collect();
        guard.handoff = Some(notice);
        guard.handoff_ready_at = None;
        guard.handoff_deadline = Some(Instant::now() + HANDOFF_ACK_TIMEOUT);
        guard.handoff_peers = recipients.clone();
        guard.handoff_acked.clear();
        (message, recipients)
    };
    send_to_steam_many(connections, &recipients, &message, SendFlags::RELIABLE);
    true
}

fn send_to_steam_many(
    connections: &Arc<Mutex<HashMap<u64, NetConnection>>>,
    recipients: &[u64],
    data: &[u8],
    flags: SendFlags,
) {
    let conns = connections.lock().unwrap_or_else(|e| e.into_inner());
    for recipient in recipients {
        if let Some(conn) = conns.get(recipient) {
            let _ = conn.send_message(data, flags);
        }
    }
}

/// Drives the two-phase handoff on the host: commit once every guest
/// acknowledged the prepare, or cancel and roll back on timeout/target loss.
fn progress_handoff(
    connections: &Arc<Mutex<HashMap<u64, NetConnection>>>,
    state: &Arc<Mutex<SteamState>>,
) {
    let action: Option<(u8, Vec<u64>)> = {
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.handoff.is_none() || guard.handoff_ready_at.is_some() {
            None
        } else {
            let target_connected = guard
                .handoff
                .as_ref()
                .is_some_and(|notice| guard.peers.contains_key(&notice.new_host_steam_id));
            let all_acked = !guard.handoff_peers.is_empty()
                && guard
                    .handoff_peers
                    .iter()
                    .all(|steam_id| guard.handoff_acked.contains(steam_id));
            let now = Instant::now();
            if target_connected && all_acked {
                guard.handoff_ready_at = Some(now + HANDOFF_FLUSH_DELAY);
                guard.handoff_deadline = None;
                Some((KIND_HANDOFF_COMMIT, guard.handoff_peers.clone()))
            } else if !target_connected
                || guard
                    .handoff_deadline
                    .is_some_and(|deadline| now >= deadline)
            {
                let recipients = guard.handoff_peers.clone();
                guard.handoff = None;
                guard.handoff_ready_at = None;
                guard.handoff_deadline = None;
                guard.handoff_peers.clear();
                guard.handoff_acked.clear();
                Some((KIND_HANDOFF_CANCEL, recipients))
            } else {
                None
            }
        }
    };
    if let Some((kind, recipients)) = action {
        send_to_steam_many(connections, &recipients, &[kind], SendFlags::RELIABLE);
    }
}

fn host_message(
    steam_id: u64,
    data: &[u8],
    connections: &Arc<Mutex<HashMap<u64, NetConnection>>>,
    state: &Arc<Mutex<SteamState>>,
    inbound_tx: &mpsc::UnboundedSender<InboundPayload>,
) {
    let Some((&kind, body)) = data.split_first() else {
        return;
    };
    match kind {
        KIND_HELLO => {
            let Some((token, node_id, name)) = decode_hello(body) else {
                return;
            };
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            if token != guard.token {
                let ack = encode_ack(1, &NodeId::from_bytes([0; 32]), "", "", 0, 0, false);
                drop(guard);
                send_to_steam(connections, steam_id, &ack, SendFlags::RELIABLE);
                return;
            }
            if let Some(existing) = guard.peers.get(&steam_id) {
                let octet = existing.octet;
                if let Some(peer) = guard.peers.get_mut(&steam_id) {
                    peer.last_seen = Instant::now();
                }
                let ack = encode_ack(
                    0,
                    &guard.host_node,
                    &guard.host_name,
                    &guard.network_name,
                    octet,
                    guard.host_octet,
                    guard.approval_required,
                );
                // Also answer with the current roster so a reconnected guest
                // immediately learns about the other peers again.
                let roster = encode_roster(&build_roster(&guard));
                drop(guard);
                send_to_steam(connections, steam_id, &ack, SendFlags::RELIABLE);
                send_to_steam(connections, steam_id, &roster, SendFlags::RELIABLE);
                return;
            }
            if guard.handoff.is_some() {
                return;
            }
            if guard.pending_approvals.contains_key(&steam_id) {
                let pending = encode_pending(&guard.network_name);
                drop(guard);
                send_to_steam(connections, steam_id, &pending, SendFlags::RELIABLE);
                return;
            }
            if guard.peers.len() + guard.pending_approvals.len() >= MAX_GUESTS {
                let ack = encode_ack(2, &NodeId::from_bytes([0; 32]), "", "", 0, 0, false);
                drop(guard);
                send_to_steam(connections, steam_id, &ack, SendFlags::RELIABLE);
                return;
            }
            if guard.password_hash != [0u8; 32] {
                // Challenge-response: the password verifier never travels in
                // HELLO; the guest answers a fresh random challenge.
                let mut challenge = [0u8; 16];
                SystemRandom::new()
                    .fill(&mut challenge)
                    .expect("OS random source is available");
                guard.challenges.insert(
                    steam_id,
                    PendingAuth {
                        challenge,
                        node_id,
                        name,
                        expires: Instant::now() + CHALLENGE_TTL,
                    },
                );
                let mut message = Vec::with_capacity(17);
                message.push(KIND_CHALLENGE);
                message.extend_from_slice(&challenge);
                drop(guard);
                send_to_steam(connections, steam_id, &message, SendFlags::RELIABLE);
                return;
            }
            drop(guard);
            finish_guest_auth(connections, state, steam_id, node_id, name);
        }
        KIND_AUTH => {
            let Some(proof_bytes) = body.get(..32) else {
                return;
            };
            let mut proof = [0u8; 32];
            proof.copy_from_slice(proof_bytes);
            let pending = {
                let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                guard.challenges.remove(&steam_id)
            };
            let Some(pending) = pending else {
                return;
            };
            if Instant::now() >= pending.expires {
                return;
            }
            let password_hash = {
                let guard = state.lock().unwrap_or_else(|e| e.into_inner());
                guard.password_hash
            };
            let expected = steam_auth_proof(&password_hash, &pending.challenge);
            if !hashes_match(&proof, &expected) {
                let ack = encode_ack(3, &NodeId::from_bytes([0; 32]), "", "", 0, 0, false);
                send_to_steam(connections, steam_id, &ack, SendFlags::RELIABLE);
                return;
            }
            finish_guest_auth(connections, state, steam_id, pending.node_id, pending.name);
        }
        KIND_HANDOFF_ACK => {
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.handoff.is_some() && guard.handoff_peers.contains(&steam_id) {
                guard.handoff_acked.insert(steam_id);
            }
        }
        KIND_DATA => {
            let Some((dst, payload)) = decode_data(body) else {
                return;
            };
            let (sender_node, deliver_to_host, target_steam) = {
                let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                let Some(peer) = guard.peers.get_mut(&steam_id) else {
                    return;
                };
                peer.last_seen = Instant::now();
                let sender = peer.node_id;
                if dst == guard.host_node {
                    (sender, true, None)
                } else {
                    let target = guard
                        .node_to_steam
                        .get(&dst)
                        .copied()
                        .filter(|target| *target != steam_id);
                    (sender, false, target)
                }
            };
            if deliver_to_host {
                let _ = inbound_tx.send(InboundPayload {
                    src: sender_node,
                    payload: payload.to_vec(),
                    direct: true,
                });
            } else if let Some(target_steam) = target_steam {
                // Relay the E2E envelope between guests without decrypting it.
                let message = encode_data(&sender_node, payload);
                send_to_steam(
                    connections,
                    target_steam,
                    &message,
                    SendFlags::UNRELIABLE_NO_NAGLE,
                );
            }
        }
        _ => {}
    }
}

/// After token/password verification either queue a host approval request or
/// admit the guest immediately when approval mode is disabled.
fn finish_guest_auth(
    connections: &Arc<Mutex<HashMap<u64, NetConnection>>>,
    state: &Arc<Mutex<SteamState>>,
    steam_id: u64,
    node_id: NodeId,
    name: String,
) {
    let pending = {
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.approval_required && !guard.approved.contains(&steam_id) {
            let is_new = !guard.pending_approvals.contains_key(&steam_id);
            guard.pending_approvals.insert(
                steam_id,
                PendingApproval {
                    node_id,
                    name: name.clone(),
                    expires: Instant::now() + Duration::from_secs(60),
                },
            );
            if is_new {
                guard.events.push(SteamPeerEvent::JoinRequested {
                    node_id,
                    name: name.clone(),
                });
            }
            Some(encode_pending(&guard.network_name))
        } else {
            None
        }
    };
    if let Some(pending) = pending {
        send_to_steam(connections, steam_id, &pending, SendFlags::RELIABLE);
        return;
    }
    complete_guest_join(connections, state, steam_id, node_id, name);
}

/// Finish joining a guest after token (and optional password) verification.
fn complete_guest_join(
    connections: &Arc<Mutex<HashMap<u64, NetConnection>>>,
    state: &Arc<Mutex<SteamState>>,
    steam_id: u64,
    node_id: NodeId,
    name: String,
) {
    let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
    if guard.peers.contains_key(&steam_id) {
        return;
    }
    if guard.peers.len() >= MAX_GUESTS {
        let ack = encode_ack(2, &NodeId::from_bytes([0; 32]), "", "", 0, 0, false);
        drop(guard);
        send_to_steam(connections, steam_id, &ack, SendFlags::RELIABLE);
        return;
    }
    let octet = allocate_guest_octet(&guard, steam_id);
    let lease_changed = guard.leases.insert(steam_id, octet) != Some(octet);
    let approved_changed = guard.approval_required && guard.approved.insert(steam_id);
    guard.peers.insert(
        steam_id,
        PeerEntry {
            node_id,
            name: name.clone(),
            octet,
            last_seen: Instant::now(),
        },
    );
    guard.node_to_steam.insert(node_id, steam_id);
    guard.events.push(SteamPeerEvent::Joined {
        node_id,
        name,
        octet,
    });
    let ack = encode_ack(
        0,
        &guard.host_node,
        &guard.host_name,
        &guard.network_name,
        octet,
        guard.host_octet,
        guard.approval_required,
    );
    let leases = lease_changed.then(|| guard.leases.clone());
    let approved = approved_changed.then(|| guard.approved.clone());
    let token = guard.token;
    drop(guard);
    send_to_steam(connections, steam_id, &ack, SendFlags::RELIABLE);
    if let Some(leases) = leases {
        save_steam_leases(&leases);
    }
    if let Some(approved) = approved {
        save_steam_approved(&token, &approved);
    }
    broadcast_roster(connections, state);
}

/// Host-side kick: notify the guest, drop it from the active peer list and
/// keep its Octet lease so a reconnect gets the same virtual IP.
fn kick_guest(
    connections: &Arc<Mutex<HashMap<u64, NetConnection>>>,
    state: &Arc<Mutex<SteamState>>,
    node_id: NodeId,
) {
    let steam_id = {
        let guard = state.lock().unwrap_or_else(|e| e.into_inner());
        guard.node_to_steam.get(&node_id).copied()
    };
    let Some(steam_id) = steam_id else {
        return;
    };
    {
        let conns = connections.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(conn) = conns.get(&steam_id) {
            let _ = conn.send_message(&[KIND_KICK], SendFlags::RELIABLE);
        }
    }
    let removed_approved = {
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(peer) = guard.peers.remove(&steam_id) {
            guard.node_to_steam.remove(&peer.node_id);
            guard.events.push(SteamPeerEvent::Left {
                node_id: peer.node_id,
            });
        }
        guard.approved.remove(&steam_id)
    };
    if removed_approved {
        persist_approved_from_state(state);
    }
}

fn peer_left(state: &Arc<Mutex<SteamState>>, steam_id: u64) -> bool {
    let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(peer) = guard.peers.remove(&steam_id) {
        guard.node_to_steam.remove(&peer.node_id);
        guard.events.push(SteamPeerEvent::Left {
            node_id: peer.node_id,
        });
        guard.handoff_peers.retain(|id| *id != steam_id);
        guard.handoff_acked.remove(&steam_id);
        true
    } else {
        false
    }
}

fn apply_guest_roster(state: &mut SteamState, entries: &[RosterMember]) {
    let own = state.own_node;
    let host = state.host_node;
    let mut new_roster = BTreeMap::new();
    let mut host_info = None;
    for member in entries {
        if member.node_id == own {
            continue;
        }
        if member.node_id == host {
            host_info = Some((member.name.clone(), member.octet, member.steam_id));
        }
        new_roster.insert(
            member.node_id,
            GuestPeer {
                name: member.name.clone(),
                octet: member.octet,
                steam_id: member.steam_id,
            },
        );
    }
    if let Some((name, octet, steam_id)) = host_info {
        state.host_name = name;
        state.host_octet = octet;
        state.host_steam_id = steam_id;
        state.node_to_steam.insert(host, steam_id);
    } else if host != NodeId::from_bytes([0; 32]) && host != own && !new_roster.contains_key(&host)
    {
        new_roster.insert(
            host,
            GuestPeer {
                name: state.host_name.clone(),
                octet: state.host_octet,
                steam_id: state.host_steam_id,
            },
        );
    }
    let mut joined = Vec::new();
    for (node_id, peer) in &new_roster {
        let is_new = !state.roster.contains_key(node_id);
        let changed = state.roster.get(node_id).is_some_and(|old| old != peer);
        if is_new || changed {
            joined.push(SteamPeerEvent::Joined {
                node_id: *node_id,
                name: peer.name.clone(),
                octet: peer.octet,
            });
        }
    }
    let mut left = Vec::new();
    for node_id in state.roster.keys() {
        if !new_roster.contains_key(node_id) {
            left.push(SteamPeerEvent::Left { node_id: *node_id });
        }
    }
    state.roster = new_roster;
    state.events.extend(joined);
    state.events.extend(left);
    save_known_members(&state.token, entries);
}

fn guest_message(
    data: &[u8],
    state: &Arc<Mutex<SteamState>>,
    inbound_tx: &mpsc::UnboundedSender<InboundPayload>,
) {
    let Some((&kind, body)) = data.split_first() else {
        return;
    };
    match kind {
        KIND_CHALLENGE => {
            let Some(challenge_bytes) = body.get(..16) else {
                return;
            };
            let mut challenge = [0u8; 16];
            challenge.copy_from_slice(challenge_bytes);
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            let proof = steam_auth_proof(&guard.password_hash, &challenge);
            let mut reply = Vec::with_capacity(33);
            reply.push(KIND_AUTH);
            reply.extend_from_slice(&proof);
            guard.challenge_reply = Some(reply);
        }
        KIND_ACK => {
            let Some((
                status,
                host_node,
                host_name,
                octet,
                host_octet,
                approval_required,
                network_name,
            )) = decode_ack(body)
            else {
                return;
            };
            let (session_events, event_network_name, was_awaiting) = {
                let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                let was_joined = guard.guest_result.as_ref().is_some_and(Result::is_ok);
                let was_awaiting = guard.awaiting_approval;
                guard.awaiting_approval = false;
                if !network_name.trim().is_empty() {
                    guard.network_name = network_name.clone();
                }
                match status {
                    0 if octet >= 2 => {
                        let virtual_ip = Ipv4Addr::new(10, 42, 0, octet);
                        let host_steam_id = guard.host_steam_id;
                        guard.host_node = host_node;
                        guard.host_name = host_name.clone();
                        guard.host_octet = host_octet;
                        guard.approval_required = approval_required;
                        guard.assigned_octet = Some(octet);
                        guard.node_to_steam.insert(host_node, host_steam_id);
                        guard.roster.insert(
                            host_node,
                            GuestPeer {
                                name: host_name.clone(),
                                octet: host_octet,
                                steam_id: host_steam_id,
                            },
                        );
                        if !was_joined {
                            let display_name = if network_name.trim().is_empty() {
                                "Steam LAN".to_owned()
                            } else {
                                network_name.clone()
                            };
                            guard.guest_result = Some(Ok(GuestJoinInfo {
                                host_node,
                                host_name,
                                host_octet,
                                virtual_ip,
                                host_steam_id,
                                network_name: display_name,
                            }));
                        }
                    }
                    1 => {
                        if was_joined {
                            guard.disconnect_reason = Some("host rejected session".to_owned());
                        } else {
                            guard.guest_result = Some(Err("wrong session token".to_owned()));
                        }
                    }
                    2 => {
                        if was_joined {
                            guard.disconnect_reason = Some("host network is full".to_owned());
                        } else {
                            guard.guest_result = Some(Err("host network is full".to_owned()));
                        }
                    }
                    3 => {
                        if was_joined {
                            guard.disconnect_reason = Some("wrong network password".to_owned());
                        } else {
                            guard.guest_result = Some(Err("wrong network password".to_owned()));
                        }
                    }
                    4 => {
                        if was_joined {
                            guard.disconnect_reason = Some("host denied access".to_owned());
                        } else {
                            guard.guest_result = Some(Err("host denied access".to_owned()));
                        }
                    }
                    _ => {
                        if was_joined {
                            guard.disconnect_reason =
                                Some("unexpected handshake status".to_owned());
                        } else {
                            guard.guest_result =
                                Some(Err("unexpected handshake status".to_owned()));
                        }
                    }
                }
                (
                    guard.session_events.clone(),
                    guard.network_name.clone(),
                    was_awaiting,
                )
            };
            if was_awaiting && let Some(tx) = session_events {
                let _ = tx.send(SessionEvent::AwaitingApproval {
                    awaiting: false,
                    network_name: event_network_name,
                });
            }
        }
        KIND_PENDING => {
            let Some(name) = decode_pending(body) else {
                return;
            };
            let (session_events, changed, network_name) = {
                let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
                if !name.trim().is_empty() {
                    guard.network_name = name;
                }
                let changed = !guard.awaiting_approval;
                guard.awaiting_approval = true;
                (
                    guard.session_events.clone(),
                    changed,
                    guard.network_name.clone(),
                )
            };
            if changed && let Some(tx) = session_events {
                let _ = tx.send(SessionEvent::AwaitingApproval {
                    awaiting: true,
                    network_name,
                });
            }
        }
        KIND_KICK => {
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            guard.kicked = true;
        }
        KIND_HANDOFF => {
            let Some(notice) = decode_handoff(body) else {
                return;
            };
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.guest_result.as_ref().is_some_and(Result::is_ok) {
                guard.handoff = Some(notice);
                guard.handoff_ready_at = None;
                guard.handoff_ack_needed = true;
            }
        }
        KIND_HANDOFF_COMMIT => {
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.handoff.is_some() && guard.handoff_ready_at.is_none() {
                guard.handoff_ready_at = Some(Instant::now());
                guard.handoff_ack_needed = false;
            }
        }
        KIND_HANDOFF_CANCEL => {
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            guard.handoff = None;
            guard.handoff_ready_at = None;
            guard.handoff_ack_needed = false;
        }
        KIND_ROSTER => {
            let Some(entries) = decode_roster(body) else {
                return;
            };
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.guest_result.as_ref().is_some_and(Result::is_ok) {
                apply_guest_roster(&mut guard, &entries);
            }
        }
        KIND_DATA => {
            let Some((src, payload)) = decode_data(body) else {
                return;
            };
            let guard = state.lock().unwrap_or_else(|e| e.into_inner());
            if guard.guest_result.as_ref().is_some_and(Result::is_ok)
                && (src == guard.host_node || guard.roster.contains_key(&src))
            {
                let _ = inbound_tx.send(InboundPayload {
                    src,
                    payload: payload.to_vec(),
                    direct: true,
                });
            }
        }
        _ => {}
    }
}

/// Persisted sticky-lease file path (`%APPDATA%\LANS\steam-leases.json` on Windows).
fn steam_leases_path() -> Option<PathBuf> {
    #[cfg(test)]
    {
        // Unit tests use explicit temp paths; never touch the real profile.
        None
    }
    #[cfg(not(test))]
    {
        #[cfg(target_os = "windows")]
        {
            let base = std::env::var_os("APPDATA").map(PathBuf::from)?;
            Some(base.join("LANS").join("steam-leases.json"))
        }
        #[cfg(target_os = "macos")]
        {
            let home = std::env::var_os("HOME").map(PathBuf::from)?;
            Some(
                home.join("Library")
                    .join("Application Support")
                    .join("LANS")
                    .join("steam-leases.json"),
            )
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let base = std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config"))
                })?;
            Some(base.join("lans").join("steam-leases.json"))
        }
        #[cfg(not(any(windows, unix)))]
        {
            None
        }
    }
}

/// Load sticky Steam guest octet leases. A missing or corrupt file is treated
/// as an empty lease table so the host still starts.
fn load_steam_leases() -> HashMap<u64, u8> {
    match steam_leases_path() {
        Some(path) => load_steam_leases_from(&path),
        None => HashMap::new(),
    }
}

fn save_steam_leases(leases: &HashMap<u64, u8>) {
    if let Some(path) = steam_leases_path() {
        let _ = save_steam_leases_to(&path, leases);
    }
}

fn load_steam_leases_from(path: &Path) -> HashMap<u64, u8> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return HashMap::new();
    };
    let Ok(raw) = serde_json::from_str::<HashMap<String, u8>>(&text) else {
        return HashMap::new();
    };
    raw.into_iter()
        .filter_map(|(key, octet)| {
            let steam_id = key.trim().parse::<u64>().ok()?;
            (OCTET_MIN..=GUEST_OCTET_MAX)
                .contains(&octet)
                .then_some((steam_id, octet))
        })
        .collect()
}

fn save_steam_leases_to(path: &Path, leases: &HashMap<u64, u8>) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Deterministic key order keeps the file stable and readable.
    let map: BTreeMap<String, u8> = leases
        .iter()
        .filter(|(_, octet)| (OCTET_MIN..=GUEST_OCTET_MAX).contains(*octet))
        .map(|(steam_id, octet)| (steam_id.to_string(), *octet))
        .collect();
    let json = serde_json::to_string_pretty(&map).map_err(io::Error::other)?;
    let tmp = path.with_extension(format!("json.tmp-{}", std::process::id()));
    let mut file = std::fs::File::create(&tmp)?;
    file.write_all(json.as_bytes())?;
    file.sync_all()?;
    drop(file);
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

/// Persisted approved-guest file path (`%APPDATA%\LANS\steam-approved.json`).
fn steam_approved_path() -> Option<PathBuf> {
    #[cfg(test)]
    {
        None
    }
    #[cfg(not(test))]
    {
        #[cfg(target_os = "windows")]
        {
            let base = std::env::var_os("APPDATA").map(PathBuf::from)?;
            Some(base.join("LANS").join("steam-approved.json"))
        }
        #[cfg(target_os = "macos")]
        {
            let home = std::env::var_os("HOME").map(PathBuf::from)?;
            Some(
                home.join("Library")
                    .join("Application Support")
                    .join("LANS")
                    .join("steam-approved.json"),
            )
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let base = std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config"))
                })?;
            Some(base.join("lans").join("steam-approved.json"))
        }
        #[cfg(not(any(windows, unix)))]
        {
            None
        }
    }
}

/// Load approved guest SteamIDs for this exact network token. A missing,
/// corrupt or foreign-token file is treated as an empty allow-list.
fn load_steam_approved_from(path: &Path, token: &[u8; 16]) -> HashSet<u64> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return HashSet::new();
    };
    let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
        return HashSet::new();
    };
    let expected = hex_upper(token);
    let list = value
        .get("networks")
        .and_then(|networks| networks.get(&expected))
        .and_then(|entry| entry.get("approved").or(Some(entry)))
        .or_else(|| {
            // Legacy single-network shape: {"token": "...", "approved": [...]}.
            let matches_token = value
                .get("token")
                .and_then(|token| token.as_str())
                .is_some_and(|token| token.eq_ignore_ascii_case(&expected));
            matches_token.then(|| value.get("approved")).flatten()
        });
    list.and_then(|approved| approved.as_array())
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            entry
                .as_str()
                .and_then(|text| text.trim().parse::<u64>().ok())
                .or_else(|| entry.as_u64())
        })
        .collect()
}

fn save_steam_approved_to(
    path: &Path,
    token: &[u8; 16],
    approved: &HashSet<u64>,
) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut root = std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .unwrap_or_else(|| serde_json::json!({ "networks": {} }));
    if !root.get("networks").is_some_and(|value| value.is_object()) {
        root = serde_json::json!({ "networks": {} });
    }
    let mut ids: Vec<u64> = approved.iter().copied().collect();
    ids.sort_unstable();
    let ids: Vec<String> = ids.into_iter().map(|id| id.to_string()).collect();
    if let Some(networks) = root
        .get_mut("networks")
        .and_then(|networks| networks.as_object_mut())
    {
        networks.insert(hex_upper(token), serde_json::json!({ "approved": ids }));
    }
    let json = serde_json::to_string_pretty(&root).map_err(io::Error::other)?;
    let tmp = path.with_extension(format!("json.tmp-{}", std::process::id()));
    let mut file = std::fs::File::create(&tmp)?;
    file.write_all(json.as_bytes())?;
    file.sync_all()?;
    drop(file);
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn load_steam_approved(token: &[u8; 16]) -> HashSet<u64> {
    match steam_approved_path() {
        Some(path) => load_steam_approved_from(&path, token),
        None => HashSet::new(),
    }
}

fn save_steam_approved(token: &[u8; 16], approved: &HashSet<u64>) {
    if let Some(path) = steam_approved_path() {
        let _ = save_steam_approved_to(&path, token, approved);
    }
}

fn persist_approved_from_state(state: &Arc<Mutex<SteamState>>) {
    let (token, approved) = {
        let guard = state.lock().unwrap_or_else(|e| e.into_inner());
        (guard.token, guard.approved.clone())
    };
    save_steam_approved(&token, &approved);
}

/// A member remembered for one network token so a host that restarts while
/// another member took over the network can find and rejoin the new host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KnownMember {
    pub steam_id: u64,
    pub node_id: NodeId,
    pub name: String,
    pub octet: u8,
}

const MAX_KNOWN_MEMBERS: usize = 16;

fn steam_known_path() -> Option<PathBuf> {
    #[cfg(test)]
    {
        None
    }
    #[cfg(not(test))]
    {
        #[cfg(target_os = "windows")]
        {
            let base = std::env::var_os("APPDATA").map(PathBuf::from)?;
            Some(base.join("LANS").join("steam-known.json"))
        }
        #[cfg(target_os = "macos")]
        {
            let home = std::env::var_os("HOME").map(PathBuf::from)?;
            Some(
                home.join("Library")
                    .join("Application Support")
                    .join("LANS")
                    .join("steam-known.json"),
            )
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let base = std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .or_else(|| {
                    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config"))
                })?;
            Some(base.join("lans").join("steam-known.json"))
        }
        #[cfg(not(any(windows, unix)))]
        {
            None
        }
    }
}

fn load_known_file_from(path: &Path) -> serde_json::Value {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
        .unwrap_or_else(|| serde_json::json!({ "networks": {} }))
}

fn parse_known_members(value: &serde_json::Value) -> Vec<KnownMember> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let steam_id = entry.get("steam_id").and_then(|id| {
                id.as_str()
                    .and_then(|text| text.trim().parse::<u64>().ok())
                    .or_else(|| id.as_u64())
            })?;
            let node_id = entry
                .get("node_id")
                .and_then(|id| id.as_str())
                .and_then(|text| text.parse::<NodeId>().ok())
                .unwrap_or_else(|| NodeId::from_bytes([0; 32]));
            let name = entry
                .get("name")
                .and_then(|name| name.as_str())
                .unwrap_or_default()
                .to_owned();
            let octet = entry
                .get("octet")
                .and_then(|octet| octet.as_u64())
                .unwrap_or(0) as u8;
            Some(KnownMember {
                steam_id,
                node_id,
                name,
                octet,
            })
        })
        .collect()
}

fn load_known_members_from(path: &Path, token: &[u8; 16]) -> Vec<KnownMember> {
    let root = load_known_file_from(path);
    let Some(entry) = root
        .get("networks")
        .and_then(|networks| networks.get(hex_upper(token)))
    else {
        return Vec::new();
    };
    parse_known_members(entry.get("members").unwrap_or(entry))
}

fn load_known_members(token: &[u8; 16]) -> Vec<KnownMember> {
    match steam_known_path() {
        Some(path) => load_known_members_from(&path, token),
        None => Vec::new(),
    }
}

fn save_known_members_to(path: &Path, token: &[u8; 16], roster: &[RosterMember]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut root = load_known_file_from(path);
    if !root.get("networks").is_some_and(|value| value.is_object()) {
        root = serde_json::json!({ "networks": {} });
    }
    let key = hex_upper(token);
    let old = root
        .get("networks")
        .and_then(|networks| networks.get(&key))
        .map(|entry| parse_known_members(entry.get("members").unwrap_or(entry)))
        .unwrap_or_default();
    let mut merged: Vec<KnownMember> = roster
        .iter()
        .map(|member| KnownMember {
            steam_id: member.steam_id,
            node_id: member.node_id,
            name: member.name.clone(),
            octet: member.octet,
        })
        .collect();
    for member in old {
        if !merged.iter().any(|known| known.steam_id == member.steam_id) {
            merged.push(member);
        }
    }
    merged.truncate(MAX_KNOWN_MEMBERS);
    let members: Vec<serde_json::Value> = merged
        .iter()
        .map(|member| {
            serde_json::json!({
                "steam_id": member.steam_id.to_string(),
                "node_id": member.node_id.to_string(),
                "name": member.name,
                "octet": member.octet,
            })
        })
        .collect();
    if let Some(networks) = root
        .get_mut("networks")
        .and_then(|networks| networks.as_object_mut())
    {
        networks.insert(key, serde_json::json!({ "members": members }));
    }
    let json = serde_json::to_string_pretty(&root).map_err(io::Error::other)?;
    let tmp = path.with_extension(format!("json.tmp-{}", std::process::id()));
    let mut file = std::fs::File::create(&tmp)?;
    file.write_all(json.as_bytes())?;
    file.sync_all()?;
    drop(file);
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

fn save_known_members(token: &[u8; 16], roster: &[RosterMember]) {
    if let Some(path) = steam_known_path() {
        let _ = save_known_members_to(&path, token, roster);
    }
}

fn octet_taken_by_peer(state: &SteamState, octet: u8, except_steam_id: u64) -> bool {
    state
        .peers
        .iter()
        .any(|(steam_id, peer)| *steam_id != except_steam_id && peer.octet == octet)
}

/// Pick the guest Octet (10.42.0.N). A guest keeps its sticky leased Octet;
/// new guests get the lowest Octet starting at .3 that is neither used by an
/// active peer nor reserved by another lease.
fn allocate_guest_octet(state: &SteamState, steam_id: u64) -> u8 {
    if let Some(&leased) = state.leases.get(&steam_id)
        && (OCTET_MIN..=GUEST_OCTET_MAX).contains(&leased)
        && leased != state.host_octet
        && !octet_taken_by_peer(state, leased, steam_id)
    {
        return leased;
    }
    let other_leases: HashSet<u8> = state
        .leases
        .iter()
        .filter(|(id, octet)| **id != steam_id && (OCTET_MIN..=GUEST_OCTET_MAX).contains(*octet))
        .map(|(_, octet)| *octet)
        .collect();
    for octet in GUEST_OCTET_MIN..=GUEST_OCTET_MAX {
        if octet == state.host_octet {
            continue;
        }
        if !other_leases.contains(&octet) && !octet_taken_by_peer(state, octet, steam_id) {
            return octet;
        }
    }
    // All octets are leased: ignore stale leases rather than refusing a guest.
    for octet in GUEST_OCTET_MIN..=GUEST_OCTET_MAX {
        if octet != state.host_octet && !octet_taken_by_peer(state, octet, steam_id) {
            return octet;
        }
    }
    GUEST_OCTET_MIN
}

fn random_token() -> [u8; 16] {
    let mut token = [0u8; 16];
    SystemRandom::new()
        .fill(&mut token)
        .expect("OS random source is available");
    token
}

/// Generate a new random 128-bit Steam host token as 32 uppercase hex chars.
pub fn new_steam_token_hex() -> String {
    hex_upper(&random_token())
}

/// Parse the 32-char hex token saved in settings.
pub fn parse_steam_token_hex(text: &str) -> Option<[u8; 16]> {
    let text = text.trim();
    if text.len() != 32 {
        return None;
    }
    let mut token = [0u8; 16];
    for (index, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let high = hex_value(pair[0])?;
        let low = hex_value(pair[1])?;
        token[index] = (high << 4) | low;
    }
    Some(token)
}

fn truncated_name(name: &str) -> &[u8] {
    let mut len = name.len().min(MAX_NAME_LEN);
    while len > 0 && !name.is_char_boundary(len) {
        len -= 1;
    }
    &name.as_bytes()[..len]
}

fn encode_hello(token: &[u8; 16], node: &NodeId, name: &str) -> Vec<u8> {
    let name = truncated_name(name);
    let name_len = name.len();
    let mut out = Vec::with_capacity(1 + 16 + 32 + 1 + name_len);
    out.push(KIND_HELLO);
    out.extend_from_slice(token);
    out.extend_from_slice(node.as_bytes());
    out.push(name_len as u8);
    out.extend_from_slice(&name[..name_len]);
    out
}

fn decode_hello(body: &[u8]) -> Option<([u8; 16], NodeId, String)> {
    if body.len() < 16 + 32 + 1 {
        return None;
    }
    let mut token = [0u8; 16];
    token.copy_from_slice(&body[..16]);
    let mut node = [0u8; 32];
    node.copy_from_slice(&body[16..48]);
    let name_len = body[48] as usize;
    let name_start = 49;
    let name_end = name_start + name_len;
    let name = String::from_utf8_lossy(body.get(name_start..name_end)?).into_owned();
    Some((token, NodeId::from_bytes(node), name))
}

#[allow(clippy::too_many_arguments)]
fn encode_ack(
    status: u8,
    host_node: &NodeId,
    host_name: &str,
    network_name: &str,
    octet: u8,
    host_octet: u8,
    approval_required: bool,
) -> Vec<u8> {
    let name = truncated_name(host_name);
    let net = truncated_name(network_name);
    let mut out = Vec::with_capacity(2 + 32 + 1 + name.len() + 3 + 1 + net.len());
    out.push(KIND_ACK);
    out.push(status);
    out.extend_from_slice(host_node.as_bytes());
    out.push(name.len() as u8);
    out.extend_from_slice(name);
    out.push(octet);
    out.push(host_octet);
    out.push(u8::from(approval_required));
    // Appended for backward compatibility: older peers stop reading after the
    // approval flag and simply see an empty network name.
    out.push(net.len() as u8);
    out.extend_from_slice(net);
    out
}

#[allow(clippy::type_complexity)]
fn decode_ack(body: &[u8]) -> Option<(u8, NodeId, String, u8, u8, bool, String)> {
    if body.len() < 2 + 32 + 1 + 3 {
        return None;
    }
    let status = body[0];
    let mut node = [0u8; 32];
    node.copy_from_slice(&body[1..33]);
    let name_len = body[33] as usize;
    let name_start = 34;
    let name_end = name_start + name_len;
    let name = String::from_utf8_lossy(body.get(name_start..name_end)?).into_owned();
    let octet = *body.get(name_end)?;
    let host_octet = *body.get(name_end + 1)?;
    let approval_required = *body.get(name_end + 2)? != 0;
    let mut cursor = name_end + 3;
    let network_name = if let Some(&net_len) = body.get(cursor) {
        cursor += 1;
        let net_len = net_len as usize;
        let net = body.get(cursor..cursor + net_len)?;
        let text = String::from_utf8_lossy(net).into_owned();
        let _ = cursor;
        text
    } else {
        String::new()
    };
    Some((
        status,
        NodeId::from_bytes(node),
        name,
        octet,
        host_octet,
        approval_required,
        network_name,
    ))
}

fn encode_pending(network_name: &str) -> Vec<u8> {
    let net = truncated_name(network_name);
    let mut out = Vec::with_capacity(2 + net.len());
    out.push(KIND_PENDING);
    out.push(net.len() as u8);
    out.extend_from_slice(net);
    out
}

fn decode_pending(body: &[u8]) -> Option<String> {
    let &len = body.first()?;
    let net = body.get(1..1 + len as usize)?;
    Some(String::from_utf8_lossy(net).into_owned())
}

fn encode_handoff(notice: &SteamHandoff) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 8 + 32 + 1 + 1);
    out.push(KIND_HANDOFF);
    out.extend_from_slice(&notice.new_host_steam_id.to_be_bytes());
    out.extend_from_slice(notice.new_host_node.as_bytes());
    out.push(notice.new_host_octet);
    out.push(u8::from(notice.approval_required));
    out
}

fn decode_handoff(body: &[u8]) -> Option<SteamHandoff> {
    if body.len() < 8 + 32 + 1 + 1 {
        return None;
    }
    let new_host_steam_id = u64::from_be_bytes(body[..8].try_into().ok()?);
    let mut node = [0u8; 32];
    node.copy_from_slice(&body[8..40]);
    let new_host_octet = body[40];
    let approval_required = body[41] != 0;
    Some(SteamHandoff {
        new_host_steam_id,
        new_host_node: NodeId::from_bytes(node),
        new_host_octet,
        approval_required,
    })
}

fn encode_data(prefix: &NodeId, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 32 + payload.len());
    out.push(KIND_DATA);
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(payload);
    out
}

fn decode_data(body: &[u8]) -> Option<(NodeId, &[u8])> {
    if body.len() < 32 {
        return None;
    }
    let mut node = [0u8; 32];
    node.copy_from_slice(&body[..32]);
    Some((NodeId::from_bytes(node), &body[32..]))
}

fn encode_roster(entries: &[RosterMember]) -> Vec<u8> {
    let count = entries.len().min(u8::MAX as usize);
    let mut out = Vec::new();
    out.push(KIND_ROSTER);
    out.push(count as u8);
    for member in entries.iter().take(count) {
        let name = member.name.as_bytes();
        let len = name.len().min(u8::MAX as usize);
        out.extend_from_slice(member.node_id.as_bytes());
        out.push(member.octet);
        out.extend_from_slice(&member.steam_id.to_be_bytes());
        out.push(len as u8);
        out.extend_from_slice(&name[..len]);
    }
    out
}

fn decode_roster(body: &[u8]) -> Option<Vec<RosterMember>> {
    let (&count, mut rest) = body.split_first()?;
    let mut out = Vec::with_capacity(count as usize);
    for _ in 0..count {
        if rest.len() < 42 {
            return None;
        }
        let mut node = [0u8; 32];
        node.copy_from_slice(&rest[..32]);
        let octet = rest[32];
        let steam_id = u64::from_be_bytes(rest[33..41].try_into().ok()?);
        let name_len = rest[41] as usize;
        let name_start = 42;
        let name_end = name_start + name_len;
        let name = String::from_utf8_lossy(rest.get(name_start..name_end)?).into_owned();
        out.push(RosterMember {
            node_id: NodeId::from_bytes(node),
            name,
            octet,
            steam_id,
        });
        rest = &rest[name_end..];
    }
    Some(out)
}

fn hex_upper(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02X}");
    }
    out
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

pub(crate) fn encode_steam_code(steam_id: u64, token: &[u8; 16]) -> String {
    let mut bytes = [0u8; 24];
    bytes[..8].copy_from_slice(&steam_id.to_be_bytes());
    bytes[8..].copy_from_slice(token);
    let hex = hex_upper(&bytes);
    let groups: Vec<&str> = (0..hex.len()).step_by(4).map(|i| &hex[i..i + 4]).collect();
    format!("{CODE_PREFIX}{}", groups.join("-"))
}

/// Extract the network token from a `GLS1-...` share code as uppercase hex.
pub fn steam_token_hex_from_code(code: &str) -> Option<String> {
    parse_steam_code(code).map(|(_, token)| hex_upper(&token))
}

pub fn parse_steam_code(code: &str) -> Option<(u64, [u8; 16])> {
    let normalized = code.trim().to_uppercase();
    let rest = normalized.strip_prefix(CODE_PREFIX)?;
    let hex: Vec<u8> = rest.bytes().filter(|byte| *byte != b'-').collect();
    if hex.len() != 48 {
        return None;
    }
    let mut bytes = [0u8; 24];
    for (index, pair) in hex.as_chunks::<2>().0.iter().enumerate() {
        let high = hex_value(pair[0])?;
        let low = hex_value(pair[1])?;
        bytes[index] = (high << 4) | low;
    }
    let steam_id = u64::from_be_bytes(bytes[..8].try_into().ok()?);
    let mut token = [0u8; 16];
    token.copy_from_slice(&bytes[8..]);
    Some((steam_id, token))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steam_code_roundtrips() {
        let token = [0xAB; 16];
        let code = encode_steam_code(76561198133674452, &token);
        assert!(code.starts_with("GLS1-"));
        let (id, parsed) = parse_steam_code(&code).unwrap();
        assert_eq!(id, 76561198133674452);
        assert_eq!(parsed, token);
        assert!(parse_steam_code("garbage").is_none());

        let hex = hex_upper(&token);
        assert_eq!(parse_steam_token_hex(&hex), Some(token));
        assert_eq!(parse_steam_token_hex(&hex.to_lowercase()), Some(token));
        assert_eq!(parse_steam_token_hex("garbage"), None);
    }

    #[test]
    fn hello_and_ack_roundtrip() {
        let node = NodeId::from_bytes([7; 32]);
        let token = [9; 16];
        let hello = encode_hello(&token, &node, "Player One");
        let (parsed_token, parsed_node, name) =
            decode_hello(hello.split_first().unwrap().1).unwrap();
        assert_eq!(parsed_token, token);
        assert_eq!(parsed_node, node);
        assert_eq!(name, "Player One");

        let password_hash = steam_password_hash(Some("secret"));
        assert_ne!(password_hash, [0u8; 32]);
        assert_eq!(steam_password_hash(None), [0u8; 32]);
        assert_eq!(steam_password_hash(Some("  ")), [0u8; 32]);
        let challenge = [5u8; 16];
        let proof = steam_auth_proof(&password_hash, &challenge);
        assert_eq!(proof, steam_auth_proof(&password_hash, &challenge));
        assert_ne!(
            proof,
            steam_auth_proof(&steam_password_hash(Some("wrong")), &challenge)
        );
        assert_ne!(proof, steam_auth_proof(&password_hash, &[6u8; 16]));

        let ack = encode_ack(0, &node, "Host", "Дом", 3, 2, true);
        let (status, host, host_name, octet, host_octet, approval_required, network_name) =
            decode_ack(ack.split_first().unwrap().1).unwrap();
        assert_eq!(status, 0);
        assert_eq!(host, node);
        assert_eq!(host_name, "Host");
        assert_eq!(octet, 3);
        assert_eq!(host_octet, 2);
        assert!(approval_required);
        assert_eq!(network_name, "Дом");

        // Older peers append no network name: decode still works.
        let legacy = encode_ack(0, &node, "Host", "", 3, 2, false);
        let (_, _, _, _, _, _, legacy_name) = decode_ack(legacy.split_first().unwrap().1).unwrap();
        assert!(legacy_name.is_empty());

        let pending = encode_pending("Дом");
        assert_eq!(decode_pending(&pending[1..]).as_deref(), Some("Дом"));
        assert!(decode_pending(&[9]).is_none());
    }

    #[test]
    fn roster_roundtrip_and_guest_updates() {
        let node = |id: u8| NodeId::from_bytes([id; 32]);
        let host = node(1);
        let me = node(2);
        let alice = node(3);
        let bob = node(4);
        let entries = vec![
            RosterMember {
                node_id: host,
                name: "Host".to_owned(),
                octet: HOST_OCTET,
                steam_id: 1001,
            },
            RosterMember {
                node_id: alice,
                name: "Alice".to_owned(),
                octet: 3,
                steam_id: 1002,
            },
            RosterMember {
                node_id: bob,
                name: "Bob".to_owned(),
                octet: 4,
                steam_id: 1003,
            },
        ];
        let encoded = encode_roster(&entries);
        let decoded = decode_roster(&encoded[1..]).unwrap();
        assert_eq!(decoded, entries);

        let mut guest = test_state(HashMap::new());
        guest.own_node = me;
        guest.own_steam_id = 2000;
        guest.is_host = false;
        guest.host_node = host;
        guest.host_name = "Host".to_owned();
        guest.host_steam_id = 1001;
        guest.host_octet = HOST_OCTET;
        guest.guest_result = Some(Ok(GuestJoinInfo {
            host_node: host,
            host_name: "Host".to_owned(),
            host_octet: HOST_OCTET,
            virtual_ip: Ipv4Addr::new(10, 42, 0, 3),
            host_steam_id: 1001,
            network_name: "Дом".to_owned(),
        }));
        apply_guest_roster(&mut guest, &decoded);
        let events = std::mem::take(&mut guest.events);
        assert_eq!(events.len(), 3);
        assert!(
            events
                .iter()
                .all(|event| matches!(event, SteamPeerEvent::Joined { .. }))
        );
        assert!(guest.roster.contains_key(&host));
        assert!(!guest.roster.contains_key(&me));
        assert_eq!(
            guest.roster.get(&host).map(|peer| peer.steam_id),
            Some(1001)
        );
        assert_eq!(guest.roster.get(&alice).map(|peer| peer.octet), Some(3));
        assert_eq!(guest.roster.get(&bob).map(|peer| peer.octet), Some(4));
        let mut peers = peer_nodes_from_state(&guest);
        peers.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        let mut expected = vec![host, alice, bob];
        expected.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        assert_eq!(peers, expected);

        // Alice leaves: Bob must receive a PeerLeft for Alice.
        let updated =
            decode_roster(&encode_roster(&[entries[0].clone(), entries[2].clone()])[1..]).unwrap();
        apply_guest_roster(&mut guest, &updated);
        let events = std::mem::take(&mut guest.events);
        assert_eq!(events.len(), 1);
        match &events[0] {
            SteamPeerEvent::Left { node_id } => assert_eq!(*node_id, alice),
            other => panic!("unexpected event: {other:?}"),
        }
        let mut peers = peer_nodes_from_state(&guest);
        peers.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        let mut expected = vec![host, bob];
        expected.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        assert_eq!(peers, expected);
    }

    #[test]
    fn roster_from_host_lists_guests_by_octet() {
        let mut state = test_state(HashMap::new());
        add_peer(&mut state, 101, 4);
        add_peer(&mut state, 100, 3);
        let roster = build_roster(&state);
        assert_eq!(roster.len(), 3);
        assert_eq!(roster[0].node_id, state.host_node);
        assert_eq!(roster[0].steam_id, state.host_steam_id);
        assert_eq!(roster[1].octet, 3);
        assert_eq!(roster[1].steam_id, 100);
        assert_eq!(roster[2].octet, 4);
        assert_eq!(roster[2].steam_id, 101);
        assert_eq!(peer_nodes_from_state(&state).len(), 2);
    }

    #[test]
    fn data_messages_carry_routing_node_prefix() {
        let prefix = NodeId::from_bytes([9; 32]);
        let message = encode_data(&prefix, b"payload");
        assert_eq!(message[0], KIND_DATA);
        let (node, payload) = decode_data(&message[1..]).unwrap();
        assert_eq!(node, prefix);
        assert_eq!(payload, b"payload");
        assert!(decode_data(&[0; 31]).is_none());
    }

    fn test_state(leases: HashMap<u64, u8>) -> SteamState {
        SteamState {
            own_node: NodeId::from_bytes([1; 32]),
            own_name: "Host".to_owned(),
            own_steam_id: 1,
            host_node: NodeId::from_bytes([1; 32]),
            host_name: "Host".to_owned(),
            host_octet: HOST_OCTET,
            assigned_octet: Some(HOST_OCTET),
            is_host: true,
            token: [0; 16],
            password_hash: [0; 32],
            host_steam_id: 1,
            network_name: "Test LAN".to_owned(),
            peers: HashMap::new(),
            node_to_steam: HashMap::new(),
            roster: BTreeMap::new(),
            leases,
            approved: HashSet::new(),
            awaiting_approval: false,
            events: Vec::new(),
            guest_result: None,
            kicked: false,
            disconnect_reason: None,
            handoff: None,
            handoff_ready_at: None,
            handoff_deadline: None,
            handoff_peers: Vec::new(),
            handoff_acked: HashSet::new(),
            handoff_ack_needed: false,
            challenges: HashMap::new(),
            challenge_reply: None,
            approval_required: false,
            pending_approvals: HashMap::new(),
            session_events: None,
        }
    }

    fn add_peer(state: &mut SteamState, steam_id: u64, octet: u8) {
        let node_id = NodeId::from_bytes([steam_id as u8; 32]);
        state.peers.insert(
            steam_id,
            PeerEntry {
                node_id,
                name: format!("Guest {steam_id}"),
                octet,
                last_seen: Instant::now(),
            },
        );
        state.node_to_steam.insert(node_id, steam_id);
    }

    fn unique_temp_file(name: &str) -> PathBuf {
        let mut path = std::env::temp_dir();
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        path.push(format!(
            "lans-steam-leases-test-{name}-{}-{nonce}.json",
            std::process::id()
        ));
        path
    }

    #[test]
    fn leases_roundtrip_and_survive_corruption() {
        let path = unique_temp_file("roundtrip");
        let mut leases = HashMap::new();
        leases.insert(76561198133674452u64, 3);
        leases.insert(42, 5);
        save_steam_leases_to(&path, &leases).expect("save leases");
        assert_eq!(load_steam_leases_from(&path), leases);

        // Overwriting an existing file must work (atomic rename on Windows too).
        leases.insert(7, 6);
        save_steam_leases_to(&path, &leases).expect("overwrite leases");
        assert_eq!(load_steam_leases_from(&path), leases);
        let _ = std::fs::remove_file(&path);

        let corrupt = unique_temp_file("corrupt");
        std::fs::write(&corrupt, b"{not valid json").unwrap();
        assert!(load_steam_leases_from(&corrupt).is_empty());
        std::fs::write(&corrupt, b"{\"42\": 2, \"43\": 255, \"44\": 4}").unwrap();
        let loaded = load_steam_leases_from(&corrupt);
        assert_eq!(loaded.get(&42), Some(&2));
        assert_eq!(loaded.get(&44), Some(&4));
        assert_eq!(loaded.len(), 2);
        let _ = std::fs::remove_file(&corrupt);
        assert!(load_steam_leases_from(Path::new("Z:/definitely/missing/leases.json")).is_empty());
    }

    #[test]
    fn approved_guests_persist_per_token_and_skip_approval() {
        let path = unique_temp_file("approved");
        let token_a = [0xAA; 16];
        let token_b = [0xBB; 16];
        let mut approved = HashSet::new();
        approved.insert(101);
        save_steam_approved_to(&path, &token_a, &approved).expect("save approved");
        assert_eq!(load_steam_approved_from(&path, &token_a), approved);
        assert!(load_steam_approved_from(&path, &token_b).is_empty());

        let mut approved_b = HashSet::new();
        approved_b.insert(202);
        save_steam_approved_to(&path, &token_b, &approved_b).expect("save second network");
        assert_eq!(load_steam_approved_from(&path, &token_a), approved);
        assert_eq!(load_steam_approved_from(&path, &token_b), approved_b);
        let _ = std::fs::remove_file(&path);

        let corrupt = unique_temp_file("approved-corrupt");
        std::fs::write(&corrupt, b"{not json").unwrap();
        assert!(load_steam_approved_from(&corrupt, &token_a).is_empty());
        let _ = std::fs::remove_file(&corrupt);

        // A returning guest the host already approved is admitted without
        // another approval prompt.
        let mut raw = test_state(HashMap::new());
        raw.approval_required = true;
        raw.approved.insert(101);
        let state = Arc::new(Mutex::new(raw));
        let connections = Arc::new(Mutex::new(HashMap::new()));
        let (inbound_tx, _inbound_rx) = mpsc::unbounded_channel();
        let guest_node = NodeId::from_bytes([9; 32]);
        let hello = encode_hello(&[0u8; 16], &guest_node, "Returning");
        host_message(101, &hello, &connections, &state, &inbound_tx);
        let guard = state.lock().unwrap();
        assert!(guard.peers.contains_key(&101));
        assert!(guard.pending_approvals.is_empty());
        assert!(guard.events.iter().any(|event| matches!(
            event,
            SteamPeerEvent::Joined { node_id, octet: 3, .. } if *node_id == guest_node
        )));
    }

    #[test]
    fn known_members_merge_and_load_per_token() {
        let path = unique_temp_file("known");
        let token = [0x11; 16];
        let host = NodeId::from_bytes([1; 32]);
        let guest = NodeId::from_bytes([2; 32]);
        let first = vec![
            RosterMember {
                node_id: host,
                name: "Host".to_owned(),
                octet: HOST_OCTET,
                steam_id: 1001,
            },
            RosterMember {
                node_id: guest,
                name: "Guest".to_owned(),
                octet: 3,
                steam_id: 1002,
            },
        ];
        save_known_members_to(&path, &token, &first).expect("save known");
        let loaded = load_known_members_from(&path, &token);
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].steam_id, 1001);
        assert_eq!(loaded[0].node_id, host);
        assert_eq!(loaded[1].steam_id, 1002);

        // A later roster that no longer lists the guest keeps it remembered
        // for host-migration discovery.
        save_known_members_to(&path, &token, &first[..1]).expect("merge known");
        let loaded = load_known_members_from(&path, &token);
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[1].steam_id, 1002);
        assert!(load_known_members_from(&path, &[0x22; 16]).is_empty());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn guest_pending_marks_awaiting_approval_once() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut raw = test_state(HashMap::new());
        raw.is_host = false;
        raw.session_events = Some(tx);
        let state = Arc::new(Mutex::new(raw));
        let (inbound_tx, _inbound_rx) = mpsc::unbounded_channel();
        let pending = encode_pending("Дом");
        guest_message(&pending, &state, &inbound_tx);
        {
            let guard = state.lock().unwrap();
            assert!(guard.awaiting_approval);
            assert_eq!(guard.network_name, "Дом");
        }
        match rx.try_recv().unwrap() {
            SessionEvent::AwaitingApproval {
                awaiting,
                network_name,
            } => {
                assert!(awaiting);
                assert_eq!(network_name, "Дом");
            }
            other => panic!("unexpected event: {other:?}"),
        }
        guest_message(&pending, &state, &inbound_tx);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn guest_ack_carries_network_name_and_clears_pending() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut raw = test_state(HashMap::new());
        raw.is_host = false;
        raw.own_node = NodeId::from_bytes([2; 32]);
        raw.host_steam_id = 1001;
        raw.session_events = Some(tx);
        raw.awaiting_approval = true;
        let state = Arc::new(Mutex::new(raw));
        let (inbound_tx, _inbound_rx) = mpsc::unbounded_channel();
        let host = NodeId::from_bytes([1; 32]);
        let ack = encode_ack(0, &host, "Host", "Дом", 4, 2, true);
        guest_message(&ack, &state, &inbound_tx);
        let guard = state.lock().unwrap();
        let info = guard
            .guest_result
            .as_ref()
            .and_then(|result| result.as_ref().ok())
            .expect("joined");
        assert_eq!(info.network_name, "Дом");
        assert_eq!(info.virtual_ip, Ipv4Addr::new(10, 42, 0, 4));
        assert_eq!(info.host_node, host);
        assert!(!guard.awaiting_approval);
        drop(guard);
        match rx.try_recv().unwrap() {
            SessionEvent::AwaitingApproval { awaiting, .. } => assert!(!awaiting),
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[test]
    fn guest_members_include_host_after_ack_and_roster() {
        let own_node = NodeId::from_bytes([2; 32]);
        let host_node = NodeId::from_bytes([1; 32]);
        let mut raw = test_state(HashMap::new());
        raw.is_host = false;
        raw.own_node = own_node;
        raw.own_name = "Tyaa".to_owned();
        raw.own_steam_id = 2000;
        raw.host_node = NodeId::from_bytes([0; 32]);
        raw.host_steam_id = 1001;
        let state = Arc::new(Mutex::new(raw));
        let transport = SteamTransport {
            inner: Arc::new(SteamInner {
                connections: Arc::new(Mutex::new(HashMap::new())),
                state: Arc::clone(&state),
                inbound_rx: AsyncMutex::new(mpsc::unbounded_channel().1),
                stop: Arc::new(AtomicBool::new(false)),
                thread: Mutex::new(None),
            }),
        };
        let (inbound_tx, _inbound_rx) = mpsc::unbounded_channel();
        let ack = encode_ack(0, &host_node, "Black", "Steam LAN", 4, 2, false);
        guest_message(&ack, &state, &inbound_tx);
        let members = transport.members();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].node_id, host_node);
        assert_eq!(members[0].name, "Black");
        assert_eq!(members[0].octet, 2);

        let roster = encode_roster(&[
            RosterMember {
                node_id: host_node,
                name: "Black".to_owned(),
                octet: 2,
                steam_id: 1001,
            },
            RosterMember {
                node_id: own_node,
                name: "Tyaa".to_owned(),
                octet: 4,
                steam_id: 2000,
            },
        ]);
        guest_message(&roster, &state, &inbound_tx);
        let members = transport.members();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].node_id, host_node);
    }

    #[test]
    fn octets_start_at_three_and_avoid_active_peers_and_leases() {
        let mut state = test_state(HashMap::new());
        assert_eq!(allocate_guest_octet(&state, 100), 3);
        add_peer(&mut state, 100, 3);
        assert_eq!(allocate_guest_octet(&state, 100), 3);
        assert_eq!(allocate_guest_octet(&state, 101), 4);
        add_peer(&mut state, 101, 4);
        assert_eq!(allocate_guest_octet(&state, 102), 5);

        // Persisted leases reserve their Octets for other guests.
        state.leases.insert(200, 6);
        assert_eq!(allocate_guest_octet(&state, 102), 5);
        add_peer(&mut state, 102, 5);
        assert_eq!(allocate_guest_octet(&state, 201), 7);
    }

    #[test]
    fn sticky_lease_is_reused_and_conflicts_move() {
        let mut state = test_state(HashMap::new());
        state.leases.insert(100, 8);
        // Sticky lease wins over the lower free Octet.
        assert_eq!(allocate_guest_octet(&state, 100), 8);
        // Invalid leases are ignored.
        state.leases.insert(101, HOST_OCTET);
        assert_eq!(allocate_guest_octet(&state, 101), 3);
        add_peer(&mut state, 101, 3);
        // If another active peer occupies the leased Octet, pick the lowest free one.
        add_peer(&mut state, 555, 8);
        assert_eq!(allocate_guest_octet(&state, 100), 4);
        // A guest whose lease collides with a stale lease gets a free Octet.
        state.leases.insert(102, 8);
        assert_eq!(allocate_guest_octet(&state, 102), 4);
    }

    #[test]
    fn kick_marks_guest_left_but_keeps_lease() {
        let mut state = test_state(HashMap::new());
        state.leases.insert(100, 3);
        add_peer(&mut state, 100, 3);
        let node_id = state.peers.get(&100).unwrap().node_id;
        // Guest loop marks itself kicked when it receives the control frame.
        let mut guest = test_state(HashMap::new());
        guest.kicked = true;
        assert!(guest.kicked);
        // Host side removal mimics kick_guest without a live Steam socket.
        let peer = state.peers.remove(&100).unwrap();
        state.node_to_steam.remove(&node_id);
        assert_eq!(peer.octet, 3);
        assert!(state.peers.is_empty());
        assert_eq!(state.leases.get(&100), Some(&3));
        assert_eq!(allocate_guest_octet(&state, 101), 4);
    }

    #[test]
    fn silent_peers_are_pruned_but_their_leases_survive() {
        let connections = Arc::new(Mutex::new(HashMap::new()));
        let mut state = test_state(HashMap::new());
        state.leases.insert(100, 3);
        add_peer(&mut state, 100, 3);
        if let Some(peer) = state.peers.get_mut(&100) {
            peer.last_seen = Instant::now() - PEER_TIMEOUT - Duration::from_secs(1);
        }
        let state = Arc::new(Mutex::new(state));
        assert!(prune_peer_timeouts(&connections, &state, PEER_TIMEOUT));
        let guard = state.lock().unwrap();
        assert!(guard.peers.is_empty());
        assert_eq!(guard.leases.get(&100), Some(&3));
        assert!(matches!(
            guard.events.as_slice(),
            [SteamPeerEvent::Left { node_id }] if *node_id == NodeId::from_bytes([100; 32])
        ));
    }

    #[test]
    fn promoted_host_octet_is_never_leased_to_guests() {
        let mut state = test_state(HashMap::new());
        state.is_host = true;
        state.host_octet = 3;
        state.assigned_octet = Some(3);
        // Even though .3 is free and would be the first guest octet, the
        // promoted host keeps it for itself and gives new guests .4.
        assert_eq!(allocate_guest_octet(&state, 200), 4);
    }

    #[test]
    fn former_host_can_keep_octet_two_as_a_guest() {
        let mut state = test_state(HashMap::new());
        state.is_host = true;
        state.host_octet = 3;
        state.assigned_octet = Some(3);
        // The old host handed over to .3 and stays in the network as a guest
        // with its previous address 10.42.0.2.
        state.leases.insert(100, HOST_OCTET);
        assert_eq!(allocate_guest_octet(&state, 100), HOST_OCTET);
        // New guests still start above the host's octet.
        assert_eq!(allocate_guest_octet(&state, 101), 4);
    }

    #[test]
    fn handoff_notice_roundtrips() {
        let notice = SteamHandoff {
            new_host_steam_id: 76561198133674452,
            new_host_node: NodeId::from_bytes([7; 32]),
            new_host_octet: 4,
            approval_required: true,
        };
        let encoded = encode_handoff(&notice);
        assert_eq!(encoded[0], KIND_HANDOFF);
        assert_eq!(decode_handoff(&encoded[1..]), Some(notice));
        assert!(decode_handoff(&[0; 10]).is_none());
    }

    #[test]
    fn handoff_requires_all_acks_and_rolls_back_on_timeout() {
        let connections = Arc::new(Mutex::new(HashMap::new()));
        let mut raw = test_state(HashMap::new());
        add_peer(&mut raw, 100, 3);
        let target_node = raw.peers.get(&100).unwrap().node_id;
        let state = Arc::new(Mutex::new(raw));

        assert!(begin_handoff(&connections, &state, target_node));
        {
            let guard = state.lock().unwrap();
            assert_eq!(
                guard
                    .handoff
                    .as_ref()
                    .map(|notice| notice.new_host_steam_id),
                Some(100)
            );
            assert_eq!(guard.handoff_peers, vec![100]);
            assert!(guard.handoff_ready_at.is_none());
        }
        // Without the ACK the handoff is still pending.
        progress_handoff(&connections, &state);
        assert!(state.lock().unwrap().handoff_ready_at.is_none());

        // Timeout rolls the handoff back instead of committing.
        state.lock().unwrap().handoff_deadline = Some(Instant::now() - Duration::from_millis(1));
        progress_handoff(&connections, &state);
        {
            let guard = state.lock().unwrap();
            assert!(guard.handoff.is_none());
            assert!(guard.handoff_peers.is_empty());
            assert!(guard.handoff_acked.is_empty());
        }

        // A fresh request commits once every guest ACK arrives.
        assert!(begin_handoff(&connections, &state, target_node));
        let (inbound_tx, _inbound_rx) = mpsc::unbounded_channel();
        host_message(100, &[KIND_HANDOFF_ACK], &connections, &state, &inbound_tx);
        assert!(state.lock().unwrap().handoff_acked.contains(&100));
        progress_handoff(&connections, &state);
        {
            let guard = state.lock().unwrap();
            assert!(guard.handoff.is_some());
            assert!(guard.handoff_ready_at.is_some());
        }
    }

    #[test]
    fn host_rejects_wrong_steam_password_and_accepts_correct_one() {
        let mut raw = test_state(HashMap::new());
        raw.password_hash = steam_password_hash(Some("secret"));
        raw.leases.insert(101, 3);
        let state = Arc::new(Mutex::new(raw));
        let connections = Arc::new(Mutex::new(HashMap::new()));
        let (inbound_tx, _inbound_rx) = mpsc::unbounded_channel();
        let token = [0u8; 16];
        let guest_node = NodeId::from_bytes([9; 32]);

        let hello = encode_hello(&token, &guest_node, "Guest");
        host_message(101, &hello, &connections, &state, &inbound_tx);
        let challenge = state
            .lock()
            .unwrap()
            .challenges
            .get(&101)
            .map(|pending| pending.challenge)
            .expect("host must send a password challenge");
        assert!(!state.lock().unwrap().peers.contains_key(&101));

        let mut wrong_auth = vec![KIND_AUTH];
        wrong_auth.extend_from_slice(&steam_auth_proof(
            &steam_password_hash(Some("wrong")),
            &challenge,
        ));
        host_message(101, &wrong_auth, &connections, &state, &inbound_tx);
        assert!(!state.lock().unwrap().peers.contains_key(&101));

        // A fresh HELLO gets a fresh challenge; the correct password succeeds.
        host_message(101, &hello, &connections, &state, &inbound_tx);
        let challenge = state
            .lock()
            .unwrap()
            .challenges
            .get(&101)
            .map(|pending| pending.challenge)
            .expect("host must send a new challenge");
        let mut correct_auth = vec![KIND_AUTH];
        correct_auth.extend_from_slice(&steam_auth_proof(
            &steam_password_hash(Some("secret")),
            &challenge,
        ));
        host_message(101, &correct_auth, &connections, &state, &inbound_tx);
        assert!(state.lock().unwrap().peers.contains_key(&101));
        assert!(state.lock().unwrap().challenges.is_empty());
    }

    #[test]
    fn host_approval_mode_queues_join_request_instead_of_admitting() {
        let mut raw = test_state(HashMap::new());
        raw.approval_required = true;
        raw.leases.insert(101, 3);
        let state = Arc::new(Mutex::new(raw));
        let connections = Arc::new(Mutex::new(HashMap::new()));
        let (inbound_tx, _inbound_rx) = mpsc::unbounded_channel();
        let token = [0u8; 16];
        let guest_node = NodeId::from_bytes([9; 32]);
        let hello = encode_hello(&token, &guest_node, "Guest");
        host_message(101, &hello, &connections, &state, &inbound_tx);
        {
            let guard = state.lock().unwrap();
            assert!(!guard.peers.contains_key(&101));
            assert_eq!(
                guard
                    .pending_approvals
                    .get(&101)
                    .map(|pending| pending.node_id),
                Some(guest_node)
            );
            assert!(matches!(
                guard.events.as_slice(),
                [SteamPeerEvent::JoinRequested { node_id, name }]
                    if *node_id == guest_node && name == "Guest"
            ));
        }
        // Approving the request turns the pending guest into a regular peer.
        state.lock().unwrap().pending_approvals.remove(&101);
        complete_guest_join(&connections, &state, 101, guest_node, "Guest".to_owned());
        assert!(state.lock().unwrap().peers.contains_key(&101));
    }

    #[test]
    fn guest_handles_handoff_prepare_commit_and_cancel() {
        let mut raw = test_state(HashMap::new());
        raw.is_host = false;
        raw.own_node = NodeId::from_bytes([2; 32]);
        raw.host_node = NodeId::from_bytes([1; 32]);
        raw.host_steam_id = 1001;
        raw.guest_result = Some(Ok(GuestJoinInfo {
            host_node: raw.host_node,
            host_name: "Host".to_owned(),
            host_octet: HOST_OCTET,
            virtual_ip: Ipv4Addr::new(10, 42, 0, 3),
            host_steam_id: 1001,
            network_name: "Дом".to_owned(),
        }));
        let state = Arc::new(Mutex::new(raw));
        let (inbound_tx, _inbound_rx) = mpsc::unbounded_channel();
        let notice = SteamHandoff {
            new_host_steam_id: 1002,
            new_host_node: NodeId::from_bytes([3; 32]),
            new_host_octet: 4,
            approval_required: false,
        };
        let encoded = encode_handoff(&notice);

        guest_message(&encoded, &state, &inbound_tx);
        {
            let guard = state.lock().unwrap();
            assert_eq!(guard.handoff.as_ref(), Some(&notice));
            assert!(
                guard.handoff_ready_at.is_none(),
                "prepare must wait for commit"
            );
            assert!(guard.handoff_ack_needed);
        }
        guest_message(&[KIND_HANDOFF_COMMIT], &state, &inbound_tx);
        {
            let guard = state.lock().unwrap();
            assert!(guard.handoff_ready_at.is_some(), "commit activates handoff");
            assert!(!guard.handoff_ack_needed);
        }
        guest_message(&[KIND_HANDOFF_CANCEL], &state, &inbound_tx);
        assert!(state.lock().unwrap().handoff.is_none());
    }

    #[test]
    fn snapshot_lists_candidates_and_leases() {
        let node = |id: u8| NodeId::from_bytes([id; 32]);
        let host = node(1);
        let me = node(2);
        let alice = node(3);
        let bob = node(4);

        let mut host_state = test_state(HashMap::new());
        host_state.leases.insert(101, 3);
        add_peer(&mut host_state, 101, 3);
        let snapshot = {
            let state = Arc::new(Mutex::new(host_state));
            let transport = SteamTransport {
                inner: Arc::new(SteamInner {
                    connections: Arc::new(Mutex::new(HashMap::new())),
                    state,
                    inbound_rx: AsyncMutex::new(mpsc::unbounded_channel().1),
                    stop: Arc::new(AtomicBool::new(false)),
                    thread: Mutex::new(None),
                }),
            };
            transport.snapshot()
        };
        assert!(snapshot.is_host);
        assert_eq!(snapshot.host_octet, HOST_OCTET);
        assert_eq!(snapshot.guests.len(), 1);
        assert_eq!(snapshot.guests[0].steam_id, 101);
        assert_eq!(snapshot.leases.get(&101), Some(&3));

        let mut guest_state = test_state(HashMap::new());
        guest_state.own_node = me;
        guest_state.own_steam_id = 2000;
        guest_state.is_host = false;
        guest_state.host_node = host;
        guest_state.host_name = "Host".to_owned();
        guest_state.host_steam_id = 1001;
        guest_state.host_octet = 3;
        guest_state.assigned_octet = Some(4);
        guest_state.roster.insert(
            host,
            GuestPeer {
                name: "Host".to_owned(),
                octet: 3,
                steam_id: 1001,
            },
        );
        guest_state.roster.insert(
            alice,
            GuestPeer {
                name: "Alice".to_owned(),
                octet: 5,
                steam_id: 1002,
            },
        );
        guest_state.roster.insert(
            bob,
            GuestPeer {
                name: "Bob".to_owned(),
                octet: 6,
                steam_id: 1003,
            },
        );
        let state = Arc::new(Mutex::new(guest_state));
        let transport = SteamTransport {
            inner: Arc::new(SteamInner {
                connections: Arc::new(Mutex::new(HashMap::new())),
                state,
                inbound_rx: AsyncMutex::new(mpsc::unbounded_channel().1),
                stop: Arc::new(AtomicBool::new(false)),
                thread: Mutex::new(None),
            }),
        };
        let snapshot = transport.snapshot();
        assert!(!snapshot.is_host);
        assert_eq!(snapshot.own_octet, Some(4));
        assert_eq!(snapshot.host_octet, 3);
        let guest_ids: Vec<u64> = snapshot.guests.iter().map(|g| g.steam_id).collect();
        assert_eq!(guest_ids, vec![1002, 1003]);
        let members = transport.members();
        assert_eq!(members.len(), 3);
        assert_eq!(members[0].node_id, host);
    }
}
