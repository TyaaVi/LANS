//! Live LANS session over the experimental Steam transport (feature `steam`).
//!
//! The virtual adapter stays open across Steam connection losses: the session
//! reconnects in the background (host restarts its listen socket, guests
//! rejoin) and, if the host does not come back, guests deterministically elect
//! a new host from the last known roster so the virtual LAN keeps running.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use lans_core::{EthernetFrame, NodeId};
use lans_platform::{AdapterConfig, DEFAULT_MTU, VirtualAdapter, open_adapter, stable_local_mac};
use tokio::sync::{mpsc, oneshot};

use crate::crypto::Identity;
use crate::node::LanNode;
use crate::relay::{NodeTransport, RelayError};
use crate::session::{SessionConfig, SessionError, SessionEvent};
use crate::steam::{
    GuestJoinInfo, SteamHandoff, SteamMember, SteamSnapshot, SteamTransport, clear_host_channels,
    encode_steam_code, parse_steam_code, shutdown_steam,
};

const STEAM_RELAY_LABEL: &str = "Steam (GNS)";
const TICK_INTERVAL: Duration = Duration::from_millis(100);
const RECONNECT_GRACE: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const CANDIDATE_WAIT: Duration = Duration::from_secs(12);
const RETRY_MIN: Duration = Duration::from_millis(500);
const RETRY_MAX: Duration = Duration::from_secs(2);
const PEER_PRUNE_DELAY: Duration = Duration::from_millis(1800);
/// After becoming host, keep the last known guests visible while they finish
/// their own grace period and reconnect to the new host.
const PROMOTED_PRUNE_DELAY: Duration = Duration::from_secs(15);

fn emit(events: &Option<mpsc::UnboundedSender<SessionEvent>>, event: SessionEvent) {
    if let Some(tx) = events {
        let _ = tx.send(event);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PeerView {
    name: String,
    ip: String,
}

fn sync_peer_view(
    members: Vec<SteamMember>,
    view: &mut HashMap<NodeId, PeerView>,
    prune_missing: bool,
    events: &Option<mpsc::UnboundedSender<SessionEvent>>,
) {
    let mut seen = HashSet::new();
    for member in members {
        if member.node_id == NodeId::from_bytes([0; 32]) {
            continue;
        }
        seen.insert(member.node_id);
        let ip = format!("10.42.0.{}", member.octet);
        let changed = view
            .get(&member.node_id)
            .is_none_or(|old| old.name != member.name || old.ip != ip);
        if changed {
            view.insert(
                member.node_id,
                PeerView {
                    name: member.name.clone(),
                    ip: ip.clone(),
                },
            );
            emit(
                events,
                SessionEvent::PeerJoined {
                    node_id: member.node_id,
                    name: member.name,
                    ip: Some(ip),
                },
            );
        }
    }
    if prune_missing {
        let removed: Vec<NodeId> = view
            .keys()
            .filter(|node| !seen.contains(node))
            .copied()
            .collect();
        for node in removed {
            if let Some(old) = view.remove(&node) {
                emit(
                    events,
                    SessionEvent::PeerLeft {
                        node_id: node,
                        name: old.name,
                    },
                );
            }
        }
    }
}

fn forget_peer(
    node: NodeId,
    view: &mut HashMap<NodeId, PeerView>,
    events: &Option<mpsc::UnboundedSender<SessionEvent>>,
) {
    if let Some(old) = view.remove(&node) {
        emit(
            events,
            SessionEvent::PeerLeft {
                node_id: node,
                name: old.name,
            },
        );
    }
}

enum LoopEnd {
    Shutdown,
    Lost,
    Handoff(SteamHandoff),
}

enum ReconnectOutcome {
    Shutdown,
    Promoted {
        transport: SteamTransport,
        share_code: String,
    },
    Guest {
        transport: SteamTransport,
        host_steam_id: u64,
        migrated: bool,
    },
}

fn octet_from_ip(ip: Ipv4Addr) -> u8 {
    ip.octets()[3]
}

/// Build the deterministic migration candidate list: self plus all other
/// guests (excluding the old host), ordered by (octet, node id).
fn migration_candidates(
    snap: &SteamSnapshot,
    own_node: NodeId,
    node_name: &str,
    own_octet: u8,
) -> Vec<SteamMember> {
    let mut candidates: Vec<SteamMember> = vec![SteamMember {
        node_id: own_node,
        name: node_name.to_owned(),
        octet: own_octet,
        steam_id: snap.own_steam_id,
    }];
    for guest in &snap.guests {
        if guest.node_id != own_node
            && guest.node_id != snap.host_node
            && guest.steam_id != snap.host_steam_id
        {
            candidates.push(guest.clone());
        }
    }
    candidates.sort_by(|a, b| {
        a.octet
            .cmp(&b.octet)
            .then_with(|| a.node_id.as_bytes().cmp(b.node_id.as_bytes()))
    });
    candidates
}

/// Guests already admitted by the old host stay approved after a host
/// migration; the old host itself is trusted as well.
fn approved_for_promotion(snap: &SteamSnapshot, own_steam_id: u64) -> HashSet<u64> {
    let mut approved = snap.approved.clone();
    approved.insert(own_steam_id);
    approved.insert(snap.host_steam_id);
    for guest in &snap.guests {
        approved.insert(guest.steam_id);
    }
    approved
}

/// A guest always knows the host from its join ACK. Announce the host
/// immediately and seed the peer view so the UI never waits for (or misses)
/// the first roster tick.
fn seed_host_peer(
    info: &GuestJoinInfo,
    own_node: NodeId,
    peer_view: &mut HashMap<NodeId, PeerView>,
    events: &Option<mpsc::UnboundedSender<SessionEvent>>,
) {
    if info.host_node == NodeId::from_bytes([0; 32]) || info.host_node == own_node {
        return;
    }
    let ip = format!("10.42.0.{}", info.host_octet);
    if peer_view
        .get(&info.host_node)
        .is_some_and(|peer| peer.name == info.host_name && peer.ip == ip)
    {
        return;
    }
    peer_view.insert(
        info.host_node,
        PeerView {
            name: info.host_name.clone(),
            ip: ip.clone(),
        },
    );
    emit(
        events,
        SessionEvent::PeerJoined {
            node_id: info.host_node,
            name: info.host_name.clone(),
            ip: Some(ip),
        },
    );
}

fn spawn_adapter_reader(adapter: &Arc<dyn VirtualAdapter>) -> mpsc::Receiver<Vec<u8>> {
    let (frame_tx, frame_rx) = mpsc::channel::<Vec<u8>>(256);
    let read_adapter = Arc::clone(adapter);
    tokio::spawn(async move {
        let _ = tokio::task::spawn_blocking(move || {
            let mut buf = vec![0u8; lans_core::MAX_FRAME_LEN + 64];
            let mut consecutive_errors = 0u32;
            loop {
                match read_adapter.read_frame(&mut buf) {
                    Ok(len) if len > 0 => {
                        consecutive_errors = 0;
                        if frame_tx.blocking_send(buf[..len].to_vec()).is_err() {
                            break;
                        }
                    }
                    Ok(_) => {
                        consecutive_errors = 0;
                    }
                    Err(err) => {
                        // A stop request (or an interrupted read during adapter
                        // teardown) ends the reader immediately.
                        if let lans_platform::AdapterError::Io(io_err) = &err
                            && io_err.kind() == std::io::ErrorKind::Interrupted
                        {
                            break;
                        }
                        // TAP drivers can return transient errors when Windows
                        // reconfigures the interface; retry briefly instead of
                        // killing a healthy session on a single read error.
                        consecutive_errors += 1;
                        if consecutive_errors > 100 {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
            }
        })
        .await;
    });
    frame_rx
}

async fn sleep_or_shutdown(
    duration: Duration,
    shutdown: &mut Option<oneshot::Receiver<()>>,
) -> bool {
    tokio::select! {
        _ = next_shutdown(shutdown) => true,
        _ = tokio::time::sleep(duration) => false,
    }
}

#[allow(clippy::too_many_arguments)]
async fn connect_as_guest(
    host_steam_id: u64,
    token: [u8; 16],
    password_hash: [u8; 32],
    own_node: NodeId,
    node_name: &str,
    expected_octet: u8,
) -> Option<SteamTransport> {
    match SteamTransport::join_with_token(
        host_steam_id,
        token,
        own_node,
        node_name,
        CONNECT_TIMEOUT,
        password_hash,
        None,
    )
    .await
    {
        Ok((transport, info)) => {
            if octet_from_ip(info.virtual_ip) == expected_octet {
                Some(transport)
            } else {
                // Keep the adapter IP stable; a different octet would make the
                // rest of the network see us under a wrong address.
                drop(transport);
                None
            }
        }
        Err(_) => None,
    }
}

async fn reconnect_guest(
    snap: &SteamSnapshot,
    identity: &Identity,
    node_name: &str,
    shutdown: &mut Option<oneshot::Receiver<()>>,
    events: &Option<mpsc::UnboundedSender<SessionEvent>>,
) -> Result<ReconnectOutcome, SessionError> {
    let own_node = identity.node_id();
    let token = snap.token;
    let own_octet = snap.own_octet.unwrap_or(3);

    // Give the old host a chance to come back (Steam restart, short network
    // blip) before migrating the network to a new host.
    let grace_deadline = Instant::now() + RECONNECT_GRACE;
    let mut delay = RETRY_MIN;
    while Instant::now() < grace_deadline {
        if sleep_or_shutdown(delay, shutdown).await {
            return Ok(ReconnectOutcome::Shutdown);
        }
        if let Some(transport) = connect_as_guest(
            snap.host_steam_id,
            token,
            snap.password_hash,
            own_node,
            node_name,
            own_octet,
        )
        .await
        {
            return Ok(ReconnectOutcome::Guest {
                transport,
                host_steam_id: snap.host_steam_id,
                migrated: false,
            });
        }
        delay = (delay * 2).min(RETRY_MAX);
    }

    // Deterministic election: all guests know the same roster and pick the
    // same lowest (octet, node id) candidate first. Self is included.
    let candidates = migration_candidates(snap, own_node, node_name, own_octet);

    let mut last_warn = Instant::now() - Duration::from_secs(10);
    loop {
        for candidate in &candidates {
            if candidate.node_id == own_node {
                // If our own network/Steam came back only after the grace
                // period, prefer rejoining the original host over splitting
                // the network into two independent hosts.
                if let Some(transport) = connect_as_guest(
                    snap.host_steam_id,
                    token,
                    snap.password_hash,
                    own_node,
                    node_name,
                    own_octet,
                )
                .await
                {
                    return Ok(ReconnectOutcome::Guest {
                        transport,
                        host_steam_id: snap.host_steam_id,
                        migrated: false,
                    });
                }
                let deadline = Instant::now() + CANDIDATE_WAIT;
                let mut promote_delay = RETRY_MIN;
                loop {
                    if sleep_or_shutdown(promote_delay, shutdown).await {
                        return Ok(ReconnectOutcome::Shutdown);
                    }
                    let mut leases: HashMap<u64, u8> = snap
                        .guests
                        .iter()
                        .filter(|guest| {
                            guest.node_id != own_node && guest.steam_id != snap.own_steam_id
                        })
                        .map(|guest| (guest.steam_id, guest.octet))
                        .collect();
                    // Keep the old host's virtual IP reserved when it reconnects.
                    leases.insert(snap.host_steam_id, snap.host_octet);
                    let approved = approved_for_promotion(snap, snap.own_steam_id);
                    match SteamTransport::host_as(
                        own_node,
                        node_name,
                        &snap.network_name,
                        token,
                        own_octet,
                        leases,
                        approved,
                        snap.password_hash,
                        snap.approval_required,
                    ) {
                        Ok((transport, share_code)) => {
                            return Ok(ReconnectOutcome::Promoted {
                                transport,
                                share_code,
                            });
                        }
                        Err(_) => {
                            if Instant::now() >= deadline {
                                break;
                            }
                            promote_delay = (promote_delay * 2).min(RETRY_MAX);
                        }
                    }
                }
            } else {
                let deadline = Instant::now() + CANDIDATE_WAIT;
                let mut try_delay = RETRY_MIN;
                loop {
                    if sleep_or_shutdown(try_delay, shutdown).await {
                        return Ok(ReconnectOutcome::Shutdown);
                    }
                    if let Some(transport) = connect_as_guest(
                        candidate.steam_id,
                        token,
                        snap.password_hash,
                        own_node,
                        node_name,
                        own_octet,
                    )
                    .await
                    {
                        return Ok(ReconnectOutcome::Guest {
                            transport,
                            host_steam_id: candidate.steam_id,
                            migrated: true,
                        });
                    }
                    if Instant::now() >= deadline {
                        break;
                    }
                    try_delay = (try_delay * 2).min(RETRY_MAX);
                }
            }
        }
        if last_warn.elapsed() >= Duration::from_secs(10) {
            last_warn = Instant::now();
            emit(
                events,
                SessionEvent::Warning(
                    "Steam: хост недоступен, ожидание восстановления сети…".to_owned(),
                ),
            );
        }
        if sleep_or_shutdown(Duration::from_secs(2), shutdown).await {
            return Ok(ReconnectOutcome::Shutdown);
        }
    }
}

/// Host a Steam session. Emits `Lobby` (with the Steam share code), `AdapterReady`
/// (10.42.0.2/24 unless this node was promoted), `PeerJoined`/`PeerLeft`,
/// `DirectPath`, warnings and errors.
#[allow(clippy::too_many_arguments)]
pub async fn run_steam_host_events(
    identity: Identity,
    network_name: String,
    node_name: String,
    steam_token: Option<[u8; 16]>,
    password_hash: [u8; 32],
    approval_required: bool,
    config: SessionConfig,
    events: Option<mpsc::UnboundedSender<SessionEvent>>,
    shutdown: Option<oneshot::Receiver<()>>,
) -> Result<(), SessionError> {
    let own_node = identity.node_id();
    // If this node saved a network token, another member may have taken over
    // as host while this app was closed. Rejoin that host instead of creating
    // a second network with the same token.
    if let Some(token) = steam_token
        && let Some((transport, info)) =
            SteamTransport::join_known_host(token, own_node, &node_name, password_hash).await
    {
        let share_code = encode_steam_code(info.host_steam_id, &token);
        let display_name = if info.network_name.trim().is_empty() {
            network_name.clone()
        } else {
            info.network_name.clone()
        };
        emit(
            &events,
            SessionEvent::Lobby {
                network_name: display_name,
                share_code: share_code.clone(),
                virtual_ip: info.virtual_ip.to_string(),
                relay: STEAM_RELAY_LABEL.to_owned(),
                host_token: None,
                host_node: Some(info.host_node),
            },
        );
        emit(
            &events,
            SessionEvent::RoleChanged {
                is_host: false,
                share_code: share_code.clone(),
                host_name: Some(info.host_name.clone()),
                host_node: Some(info.host_node),
            },
        );
        let adapter = open_adapter(&AdapterConfig {
            name: config.adapter_name.clone(),
            mtu: config.adapter_mtu.min(DEFAULT_MTU),
            ipv4: Some((info.virtual_ip, 24)),
            mac: Some(stable_local_mac(own_node.as_bytes())),
        })?;
        let adapter: Arc<dyn VirtualAdapter> = Arc::from(adapter);
        emit(
            &events,
            SessionEvent::AdapterReady {
                name: adapter.name().to_owned(),
                mac: adapter.mac().to_string(),
                ip: info.virtual_ip,
                mtu: adapter.mtu(),
                relay: SocketAddr::from(([0, 0, 0, 0], 0)),
            },
        );
        let frame_rx = spawn_adapter_reader(&adapter);
        let mut peer_view = HashMap::new();
        seed_host_peer(&info, own_node, &mut peer_view, &events);
        let result = guest_session_loop(
            transport,
            share_code,
            adapter.clone(),
            frame_rx,
            identity,
            node_name,
            config,
            events,
            shutdown,
            peer_view,
        )
        .await;
        let _ = adapter.shutdown();
        return result;
    }
    let (transport, code) = SteamTransport::host(
        own_node,
        &node_name,
        &network_name,
        steam_token,
        password_hash,
        approval_required,
    )
    .map_err(SessionError::Relay)?;
    let virtual_ip = Ipv4Addr::new(10, 42, 0, 2);
    emit(
        &events,
        SessionEvent::Lobby {
            network_name,
            share_code: code.clone(),
            virtual_ip: virtual_ip.to_string(),
            relay: STEAM_RELAY_LABEL.to_owned(),
            host_token: None,
            host_node: Some(own_node),
        },
    );
    let adapter = open_adapter(&AdapterConfig {
        name: config.adapter_name.clone(),
        mtu: config.adapter_mtu.min(DEFAULT_MTU),
        ipv4: Some((virtual_ip, 24)),
        mac: Some(stable_local_mac(own_node.as_bytes())),
    })?;
    let adapter: Arc<dyn VirtualAdapter> = Arc::from(adapter);
    emit(
        &events,
        SessionEvent::AdapterReady {
            name: adapter.name().to_owned(),
            mac: adapter.mac().to_string(),
            ip: virtual_ip,
            mtu: adapter.mtu(),
            relay: SocketAddr::from(([0, 0, 0, 0], 0)),
        },
    );
    let frame_rx = spawn_adapter_reader(&adapter);
    let result = host_session_loop(
        transport,
        code,
        adapter.clone(),
        frame_rx,
        identity,
        node_name,
        config,
        events,
        shutdown,
        PEER_PRUNE_DELAY,
        HashMap::new(),
    )
    .await;
    let _ = adapter.shutdown();
    result
}

/// Join a Steam session by a `GLS1-...` share code.
pub async fn run_steam_join_events(
    identity: Identity,
    code: String,
    node_name: String,
    password_hash: [u8; 32],
    config: SessionConfig,
    events: Option<mpsc::UnboundedSender<SessionEvent>>,
    shutdown: Option<oneshot::Receiver<()>>,
) -> Result<(), SessionError> {
    let own_node = identity.node_id();
    if parse_steam_code(&code).is_none() {
        return Err(SessionError::Relay(RelayError::Io(std::io::Error::other(
            "invalid Steam share code (expected GLS1-...)",
        ))));
    }
    let (transport, info) =
        SteamTransport::join(&code, own_node, &node_name, password_hash, events.clone())
            .await
            .map_err(SessionError::Relay)?;
    emit(
        &events,
        SessionEvent::Lobby {
            network_name: info.network_name.clone(),
            share_code: code.clone(),
            virtual_ip: info.virtual_ip.to_string(),
            relay: STEAM_RELAY_LABEL.to_owned(),
            host_token: None,
            host_node: Some(info.host_node),
        },
    );
    let adapter = open_adapter(&AdapterConfig {
        name: config.adapter_name.clone(),
        mtu: config.adapter_mtu.min(DEFAULT_MTU),
        ipv4: Some((info.virtual_ip, 24)),
        mac: Some(stable_local_mac(own_node.as_bytes())),
    })?;
    let adapter: Arc<dyn VirtualAdapter> = Arc::from(adapter);
    emit(
        &events,
        SessionEvent::AdapterReady {
            name: adapter.name().to_owned(),
            mac: adapter.mac().to_string(),
            ip: info.virtual_ip,
            mtu: adapter.mtu(),
            relay: SocketAddr::from(([0, 0, 0, 0], 0)),
        },
    );
    let frame_rx = spawn_adapter_reader(&adapter);
    let mut peer_view = HashMap::new();
    seed_host_peer(&info, own_node, &mut peer_view, &events);
    let result = guest_session_loop(
        transport,
        code,
        adapter.clone(),
        frame_rx,
        identity,
        node_name,
        config,
        events,
        shutdown,
        peer_view,
    )
    .await;
    let _ = adapter.shutdown();
    result
}

#[allow(clippy::too_many_arguments)]
async fn host_session_loop(
    mut transport: SteamTransport,
    mut code: String,
    adapter: Arc<dyn VirtualAdapter>,
    mut frame_rx: mpsc::Receiver<Vec<u8>>,
    mut identity: Identity,
    node_name: String,
    config: SessionConfig,
    events: Option<mpsc::UnboundedSender<SessionEvent>>,
    mut shutdown: Option<oneshot::Receiver<()>>,
    peer_prune_delay: Duration,
    mut peer_view: HashMap<NodeId, PeerView>,
) -> Result<(), SessionError> {
    loop {
        match run_transport_loop(
            &transport,
            &adapter,
            &mut frame_rx,
            &mut identity,
            &config,
            &events,
            &mut shutdown,
            peer_prune_delay,
            &mut peer_view,
        )
        .await?
        {
            LoopEnd::Shutdown => return Ok(()),
            LoopEnd::Handoff(notice) => {
                emit(&events, SessionEvent::Reconnecting { reconnecting: true });
                let snap = transport.snapshot();
                drop(transport);
                clear_host_channels();
                while frame_rx.try_recv().is_ok() {}
                let own_octet = snap.own_octet.unwrap_or(2);
                let own_node = identity.node_id();
                let new_code = encode_steam_code(notice.new_host_steam_id, &snap.token);
                let mut delay = RETRY_MIN;
                let mut last_warn = Instant::now() - Duration::from_secs(10);
                let new_transport = loop {
                    if sleep_or_shutdown(delay, &mut shutdown).await {
                        return Ok(());
                    }
                    if let Some(new_transport) = connect_as_guest(
                        notice.new_host_steam_id,
                        snap.token,
                        snap.password_hash,
                        own_node,
                        &node_name,
                        own_octet,
                    )
                    .await
                    {
                        break new_transport;
                    }
                    if last_warn.elapsed() >= Duration::from_secs(10) {
                        last_warn = Instant::now();
                        emit(
                            &events,
                            SessionEvent::Warning("Steam: ожидание нового хоста…".to_owned()),
                        );
                    }
                    delay = (delay * 2).min(RETRY_MAX);
                };
                let new_host_name = new_transport.snapshot().host_name;
                emit(
                    &events,
                    SessionEvent::RoleChanged {
                        is_host: false,
                        share_code: new_code.clone(),
                        host_name: Some(new_host_name),
                        host_node: Some(notice.new_host_node),
                    },
                );
                emit(
                    &events,
                    SessionEvent::Reconnecting {
                        reconnecting: false,
                    },
                );
                return Box::pin(guest_session_loop(
                    new_transport,
                    new_code,
                    adapter,
                    frame_rx,
                    identity,
                    node_name,
                    config,
                    events,
                    shutdown,
                    peer_view,
                ))
                .await;
            }
            LoopEnd::Lost => {
                let reason = transport
                    .disconnect_reason()
                    .unwrap_or_else(|| "Steam transport closed".to_owned());
                emit(&events, SessionEvent::Reconnecting { reconnecting: true });
                emit(
                    &events,
                    SessionEvent::Warning(format!(
                        "Steam: соединение потеряно ({reason}), переподключение…"
                    )),
                );
                let snap = transport.snapshot();
                drop(transport);
                shutdown_steam();
                let mut delay = RETRY_MIN;
                let mut last_warn = Instant::now() - Duration::from_secs(10);
                transport = loop {
                    if sleep_or_shutdown(delay, &mut shutdown).await {
                        return Ok(());
                    }
                    match SteamTransport::host_as(
                        identity.node_id(),
                        &node_name,
                        &snap.network_name,
                        snap.token,
                        snap.host_octet,
                        snap.leases.clone(),
                        snap.approved.clone(),
                        snap.password_hash,
                        snap.approval_required,
                    ) {
                        Ok((new_transport, new_code)) => {
                            if new_code != code {
                                code = new_code.clone();
                                emit(
                                    &events,
                                    SessionEvent::RoleChanged {
                                        is_host: true,
                                        share_code: new_code,
                                        host_name: None,
                                        host_node: Some(identity.node_id()),
                                    },
                                );
                            }
                            emit(
                                &events,
                                SessionEvent::Reconnecting {
                                    reconnecting: false,
                                },
                            );
                            emit(
                                &events,
                                SessionEvent::Warning("Steam: соединение восстановлено".to_owned()),
                            );
                            break new_transport;
                        }
                        Err(_) => {
                            if last_warn.elapsed() >= Duration::from_secs(10) {
                                last_warn = Instant::now();
                                emit(
                                    &events,
                                    SessionEvent::Warning(
                                        "Steam: ожидание запуска Steam…".to_owned(),
                                    ),
                                );
                            }
                            delay = (delay * 2).min(RETRY_MAX);
                        }
                    }
                };
                while frame_rx.try_recv().is_ok() {}
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn guest_session_loop(
    mut transport: SteamTransport,
    mut share_code: String,
    adapter: Arc<dyn VirtualAdapter>,
    mut frame_rx: mpsc::Receiver<Vec<u8>>,
    mut identity: Identity,
    node_name: String,
    config: SessionConfig,
    events: Option<mpsc::UnboundedSender<SessionEvent>>,
    mut shutdown: Option<oneshot::Receiver<()>>,
    mut peer_view: HashMap<NodeId, PeerView>,
) -> Result<(), SessionError> {
    let mut prune_delay = PEER_PRUNE_DELAY;
    loop {
        match run_transport_loop(
            &transport,
            &adapter,
            &mut frame_rx,
            &mut identity,
            &config,
            &events,
            &mut shutdown,
            prune_delay,
            &mut peer_view,
        )
        .await?
        {
            LoopEnd::Shutdown => return Ok(()),
            LoopEnd::Handoff(notice) => {
                emit(&events, SessionEvent::Reconnecting { reconnecting: true });
                let snap = transport.snapshot();
                drop(transport);
                clear_host_channels();
                while frame_rx.try_recv().is_ok() {}
                let own_node = identity.node_id();
                let own_octet = snap.own_octet.unwrap_or(3);
                if notice.new_host_node == own_node {
                    // We are the chosen new host. The old host stays in the
                    // network as a regular guest with its previous IP (the
                    // address is reserved in the lease table below).
                    let mut leases: HashMap<u64, u8> = snap
                        .guests
                        .iter()
                        .map(|guest| (guest.steam_id, guest.octet))
                        .collect();
                    leases.insert(snap.host_steam_id, snap.host_octet);
                    let mut delay = Duration::ZERO;
                    let (new_transport, new_code) = loop {
                        if !delay.is_zero() && sleep_or_shutdown(delay, &mut shutdown).await {
                            return Ok(());
                        }
                        let approved = approved_for_promotion(&snap, snap.own_steam_id);
                        match SteamTransport::host_as(
                            own_node,
                            &node_name,
                            &snap.network_name,
                            snap.token,
                            own_octet,
                            leases.clone(),
                            approved,
                            snap.password_hash,
                            notice.approval_required,
                        ) {
                            Ok(pair) => break pair,
                            Err(_) => {
                                delay = if delay.is_zero() {
                                    RETRY_MIN
                                } else {
                                    (delay * 2).min(RETRY_MAX)
                                };
                            }
                        }
                    };
                    emit(
                        &events,
                        SessionEvent::RoleChanged {
                            is_host: true,
                            share_code: new_code.clone(),
                            host_name: None,
                            host_node: Some(own_node),
                        },
                    );
                    emit(
                        &events,
                        SessionEvent::Reconnecting {
                            reconnecting: false,
                        },
                    );
                    return Box::pin(host_session_loop(
                        new_transport,
                        new_code,
                        adapter,
                        frame_rx,
                        identity,
                        node_name,
                        config,
                        events,
                        shutdown,
                        PROMOTED_PRUNE_DELAY,
                        peer_view,
                    ))
                    .await;
                }
                let new_code = encode_steam_code(notice.new_host_steam_id, &snap.token);
                let mut delay = RETRY_MIN;
                let mut last_warn = Instant::now() - Duration::from_secs(10);
                let new_transport = loop {
                    if sleep_or_shutdown(delay, &mut shutdown).await {
                        return Ok(());
                    }
                    if let Some(new_transport) = connect_as_guest(
                        notice.new_host_steam_id,
                        snap.token,
                        snap.password_hash,
                        own_node,
                        &node_name,
                        own_octet,
                    )
                    .await
                    {
                        break new_transport;
                    }
                    if last_warn.elapsed() >= Duration::from_secs(10) {
                        last_warn = Instant::now();
                        emit(
                            &events,
                            SessionEvent::Warning("Steam: ожидание нового хоста…".to_owned()),
                        );
                    }
                    delay = (delay * 2).min(RETRY_MAX);
                };
                let new_host_name = new_transport.snapshot().host_name;
                emit(
                    &events,
                    SessionEvent::RoleChanged {
                        is_host: false,
                        share_code: new_code.clone(),
                        host_name: Some(new_host_name),
                        host_node: Some(notice.new_host_node),
                    },
                );
                emit(
                    &events,
                    SessionEvent::Reconnecting {
                        reconnecting: false,
                    },
                );
                share_code = new_code;
                prune_delay = PROMOTED_PRUNE_DELAY;
                transport = new_transport;
                continue;
            }
            LoopEnd::Lost => {
                if transport.was_kicked() {
                    return Err(SessionError::Relay(RelayError::Io(std::io::Error::other(
                        "Steam: removed by host",
                    ))));
                }
                let reason = transport
                    .disconnect_reason()
                    .unwrap_or_else(|| "Steam transport closed".to_owned());
                emit(&events, SessionEvent::Reconnecting { reconnecting: true });
                emit(
                    &events,
                    SessionEvent::Warning(format!(
                        "Steam: соединение потеряно ({reason}), переподключение…"
                    )),
                );
                let snap = transport.snapshot();
                drop(transport);
                shutdown_steam();
                while frame_rx.try_recv().is_ok() {}
                match reconnect_guest(&snap, &identity, &node_name, &mut shutdown, &events).await? {
                    ReconnectOutcome::Shutdown => return Ok(()),
                    ReconnectOutcome::Promoted {
                        transport: new_transport,
                        share_code: new_code,
                    } => {
                        // The old host is gone for good; other guests finish
                        // their own grace period and reconnect to us shortly.
                        forget_peer(snap.host_node, &mut peer_view, &events);
                        emit(
                            &events,
                            SessionEvent::RoleChanged {
                                is_host: true,
                                share_code: new_code.clone(),
                                host_name: None,
                                host_node: Some(identity.node_id()),
                            },
                        );
                        emit(
                            &events,
                            SessionEvent::Reconnecting {
                                reconnecting: false,
                            },
                        );
                        return Box::pin(host_session_loop(
                            new_transport,
                            new_code,
                            adapter,
                            frame_rx,
                            identity,
                            node_name,
                            config,
                            events,
                            shutdown,
                            PROMOTED_PRUNE_DELAY,
                            peer_view,
                        ))
                        .await;
                    }
                    ReconnectOutcome::Guest {
                        transport: new_transport,
                        host_steam_id,
                        migrated,
                    } => {
                        if migrated {
                            forget_peer(snap.host_node, &mut peer_view, &events);
                            let new_code = encode_steam_code(host_steam_id, &snap.token);
                            if new_code != share_code {
                                share_code = new_code.clone();
                                let new_host_name = new_transport.snapshot().host_name;
                                emit(
                                    &events,
                                    SessionEvent::RoleChanged {
                                        is_host: false,
                                        share_code: new_code,
                                        host_name: Some(new_host_name),
                                        host_node: Some(new_transport.snapshot().host_node),
                                    },
                                );
                            }
                        }
                        emit(
                            &events,
                            SessionEvent::Reconnecting {
                                reconnecting: false,
                            },
                        );
                        emit(
                            &events,
                            SessionEvent::Warning("Steam: соединение восстановлено".to_owned()),
                        );
                        transport = new_transport;
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_transport_loop(
    transport: &SteamTransport,
    adapter: &Arc<dyn VirtualAdapter>,
    frame_rx: &mut mpsc::Receiver<Vec<u8>>,
    identity: &mut Identity,
    config: &SessionConfig,
    events: &Option<mpsc::UnboundedSender<SessionEvent>>,
    shutdown: &mut Option<oneshot::Receiver<()>>,
    peer_prune_delay: Duration,
    peer_view: &mut HashMap<NodeId, PeerView>,
) -> Result<LoopEnd, SessionError> {
    let own_mac = adapter.mac();
    // Every transport generation gets a fresh ephemeral key so peers notice
    // the reconnect and re-run the E2E key exchange in both directions.
    identity.rotate_ephemeral();
    let mut node = LanNode::new(
        NodeTransport::Steam(transport.clone()),
        identity.clone(),
        own_mac,
        transport.peer_nodes(),
    );
    node.set_rekey_interval(config.rekey_interval);

    let mut ticker = tokio::time::interval(TICK_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut reported_direct = 0usize;
    let mut initial_sync_done = false;
    let prune_missing_after = Instant::now() + peer_prune_delay;

    loop {
        tokio::select! {
            _ = next_shutdown(shutdown) => return Ok(LoopEnd::Shutdown),
            maybe_frame = frame_rx.recv() => {
                let Some(bytes) = maybe_frame else {
                    return Err(SessionError::Config("adapter reader stopped".to_owned()));
                };
                match EthernetFrame::parse(bytes) {
                    Ok(frame) => {
                        if let Err(err) = node.send_frame(&frame).await {
                            let message = format!("Не удалось отправить кадр: {err}");
                            emit(events, SessionEvent::Warning(message));
                        }
                    }
                    Err(err) => {
                        emit(events, SessionEvent::Warning(format!(
                            "отброшен некорректный кадр: {err}"
                        )));
                    }
                }
            }
            inbound = transport.recv_inbound() => {
                match inbound {
                    Ok(inbound) => {
                        match node
                            .on_encrypted_payload_detailed(inbound.src, &inbound.payload, true)
                            .await
                        {
                            Ok(Some((frame, local))) => {
                                if local
                                    && let Err(err) = adapter.write_frame(frame.as_bytes())
                                {
                                    let message = format!(
                                        "Не удалось записать кадр в адаптер: {err}"
                                    );
                                    emit(events, SessionEvent::Warning(message));
                                }
                            }
                            Ok(None) => {}
                            Err(err) => {
                                let message = format!(
                                    "Ошибка обработки пакета от {}: {err}",
                                    inbound.src.short()
                                );
                                emit(events, SessionEvent::Warning(message));
                            }
                        }
                        let direct = node.direct_peer_count();
                        if direct != reported_direct {
                            reported_direct = direct;
                            emit(events, SessionEvent::DirectPath { peers: direct });
                        }
                    }
                    Err(_) => return Ok(LoopEnd::Lost),
                }
            }
            _ = ticker.tick() => {
                if let Some(notice) = transport.take_handoff() {
                    return Ok(LoopEnd::Handoff(notice));
                }
                for event in transport.drain_events() {
                    match event {
                        crate::steam::SteamPeerEvent::JoinRequested { node_id, name } => {
                            emit(events, SessionEvent::JoinRequested { node_id, name });
                        }
                        crate::steam::SteamPeerEvent::JoinResolved { node_id } => {
                            emit(events, SessionEvent::JoinResolved { node_id });
                        }
                        _ => {}
                    }
                }
                sync_peer_view(
                    transport.members(),
                    peer_view,
                    Instant::now() >= prune_missing_after,
                    events,
                );
                if !initial_sync_done {
                    initial_sync_done = true;
                    emit(events, SessionEvent::PeersSynced);
                }
                node.set_peers(transport.peer_nodes());
                node.ensure_handshakes().await;
                node.maybe_rekey().await;
                let direct = node.direct_peer_count();
                if direct != reported_direct {
                    reported_direct = direct;
                    emit(events, SessionEvent::DirectPath { peers: direct });
                }
            }
        }
    }
}

async fn next_shutdown(receiver: &mut Option<oneshot::Receiver<()>>) {
    match receiver {
        Some(rx) => {
            let _ = rx.await;
        }
        None => std::future::pending::<()>().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(node: u8, name: &str, octet: u8, steam_id: u64) -> SteamMember {
        SteamMember {
            node_id: NodeId::from_bytes([node; 32]),
            name: name.to_owned(),
            octet,
            steam_id,
        }
    }

    #[test]
    fn peer_view_tracks_joins_and_prunes_missing_peers() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let events = Some(tx);
        let mut view = HashMap::new();
        let host = member(1, "Host", 2, 1001);
        let alice = member(2, "Alice", 3, 1002);

        sync_peer_view(vec![host.clone(), alice.clone()], &mut view, true, &events);
        assert!(matches!(
            rx.try_recv().unwrap(),
            SessionEvent::PeerJoined { name, .. } if name == "Host"
        ));
        assert!(matches!(
            rx.try_recv().unwrap(),
            SessionEvent::PeerJoined { name, .. } if name == "Alice"
        ));

        // During the grace window a temporarily missing peer stays visible.
        sync_peer_view(vec![host.clone()], &mut view, false, &events);
        assert!(rx.try_recv().is_err());
        assert!(view.contains_key(&alice.node_id));

        // Once pruning is allowed, the disappeared peer produces PeerLeft.
        sync_peer_view(vec![host], &mut view, true, &events);
        match rx.try_recv().unwrap() {
            SessionEvent::PeerLeft { node_id, name } => {
                assert_eq!(node_id, alice.node_id);
                assert_eq!(name, "Alice");
            }
            other => panic!("unexpected event: {other:?}"),
        }
        assert!(!view.contains_key(&alice.node_id));
    }

    #[test]
    fn seed_host_peer_announces_host_immediately() {
        let own = NodeId::from_bytes([2; 32]);
        let host = NodeId::from_bytes([1; 32]);
        let info = GuestJoinInfo {
            host_node: host,
            host_name: "Black".to_owned(),
            host_octet: 2,
            virtual_ip: Ipv4Addr::new(10, 42, 0, 4),
            host_steam_id: 1001,
            network_name: "Steam LAN".to_owned(),
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let events = Some(tx);
        let mut view = HashMap::new();
        seed_host_peer(&info, own, &mut view, &events);
        assert!(view.contains_key(&host));
        match rx.try_recv().unwrap() {
            SessionEvent::PeerJoined { node_id, name, ip } => {
                assert_eq!(node_id, host);
                assert_eq!(name, "Black");
                assert_eq!(ip.as_deref(), Some("10.42.0.2"));
            }
            other => panic!("unexpected event: {other:?}"),
        }
        // Seeding with an existing host does not duplicate the event.
        seed_host_peer(&info, own, &mut view, &events);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn approved_for_promotion_trusts_roster_and_old_host() {
        let snap = SteamSnapshot {
            is_host: false,
            own_steam_id: 2000,
            own_octet: Some(4),
            host_node: NodeId::from_bytes([1; 32]),
            host_name: "Old Host".to_owned(),
            host_octet: 2,
            host_steam_id: 1001,
            network_name: "Дом".to_owned(),
            token: [7; 16],
            password_hash: [0; 32],
            approval_required: true,
            guests: vec![member(4, "Bob", 4, 1004), member(3, "Alice", 3, 1003)],
            leases: HashMap::new(),
            approved: HashSet::from([1003]),
        };
        let promoted = approved_for_promotion(&snap, snap.own_steam_id);
        assert!(promoted.contains(&1003));
        assert!(promoted.contains(&1004));
        assert!(promoted.contains(&1001));
        assert!(promoted.contains(&2000));
    }

    #[test]
    fn migration_candidates_are_sorted_and_exclude_the_old_host() {
        let own = NodeId::from_bytes([9; 32]);
        let snap = SteamSnapshot {
            is_host: false,
            own_steam_id: 2000,
            own_octet: Some(5),
            host_node: NodeId::from_bytes([1; 32]),
            host_name: "Old Host".to_owned(),
            host_octet: 2,
            host_steam_id: 1001,
            network_name: "Дом".to_owned(),
            token: [7; 16],
            password_hash: [0; 32],
            approval_required: false,
            guests: vec![
                member(1, "Old Host", 2, 1001),
                member(4, "Bob", 4, 1004),
                member(3, "Alice", 3, 1003),
            ],
            leases: HashMap::new(),
            approved: HashSet::new(),
        };
        let candidates = migration_candidates(&snap, own, "Me", 5);
        let names: Vec<&str> = candidates
            .iter()
            .map(|member| member.name.as_str())
            .collect();
        assert_eq!(names, vec!["Alice", "Bob", "Me"]);
        assert_eq!(candidates[2].steam_id, 2000);
        assert!(
            candidates
                .iter()
                .all(|candidate| candidate.node_id != snap.host_node)
        );
    }
}
