//! Live virtual-LAN session: lobby polling + relay transport + TAP adapter.
//!
//! `run_live` takes a freshly created/joined lobby session, opens the virtual
//! Ethernet adapter, registers with the relay and pumps frames in both
//! directions until Ctrl+C or until the network disappears.
//!
//! `run_with_adapter` is the same loop with an already opened adapter, which
//! keeps the networking logic testable without TAP driver privileges.
//!
//! The `*_events` variants accept an event channel and a shutdown signal for
//! embedding into the desktop GUI.

use std::collections::HashMap;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use lans_core::{EthernetFrame, NetworkId, NodeId};
use lans_platform::{
    AdapterConfig, AdapterError, DEFAULT_MTU, VirtualAdapter, open_adapter, parse_virtual_ipv4,
    stable_local_mac,
};
use tokio::sync::{mpsc, oneshot};

use crate::api::{LobbyClient, LobbyError, SessionInfo};
use crate::crypto::Identity;
use crate::node::LanNode;
use crate::relay::{NodeTransport, RelayError, RelayTransport};

pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
pub const DEFAULT_DIRECT_PROBE_INTERVAL: Duration = Duration::from_millis(500);
/// How often session ephemeral keys are rotated (post-compromise security).
pub const DEFAULT_REKEY_INTERVAL: Duration = Duration::from_secs(300);
/// A confirmed direct path expires if no direct datagram arrived within this time.
pub const DIRECT_PATH_TTL: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub enum SessionEvent {
    /// Persistent identity of this node (public key = Node ID).
    Identity {
        node_id: NodeId,
    },
    /// Created/joined lobby information, available before the adapter opens.
    Lobby {
        network_name: String,
        share_code: String,
        virtual_ip: String,
        relay: String,
        /// Present only for the host (used for moderation actions like kicking).
        host_token: Option<String>,
        /// Current host node (after host migration the host may not be the
        /// node that created the network, and may not be at 10.42.0.2).
        host_node: Option<NodeId>,
    },
    /// Virtual adapter is created and configured.
    AdapterReady {
        name: String,
        mac: String,
        ip: Ipv4Addr,
        mtu: u16,
        relay: SocketAddr,
    },
    PeerJoined {
        node_id: NodeId,
        name: String,
        ip: Option<String>,
    },
    PeerLeft {
        node_id: NodeId,
        name: String,
    },
    /// The initial roster of peers that were already in the network has been
    /// reported; later `PeerJoined` events are actual new arrivals.
    PeersSynced,
    /// Number of peers with a confirmed direct path (0 = all traffic via relay).
    DirectPath {
        peers: usize,
    },
    /// Steam host migration changed the host role or the invite code.
    RoleChanged {
        is_host: bool,
        share_code: String,
        host_name: Option<String>,
        host_node: Option<NodeId>,
    },
    /// A Steam guest asks the host for approval to join the network.
    JoinRequested {
        node_id: NodeId,
        name: String,
    },
    /// A pending Steam join request was approved, denied or expired.
    JoinResolved {
        node_id: NodeId,
    },
    /// A Steam guest is waiting for the host to approve its join request.
    AwaitingApproval {
        awaiting: bool,
        network_name: String,
    },
    /// The session is trying to recover its transport without stopping.
    Reconnecting {
        reconnecting: bool,
    },
    Warning(String),
    Error(String),
    Stopped,
}

#[derive(Debug)]
pub enum SessionError {
    Adapter(AdapterError),
    Relay(RelayError),
    Lobby(LobbyError),
    Config(String),
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Adapter(err) => write!(f, "{err}"),
            Self::Relay(err) => write!(f, "{err}"),
            Self::Lobby(err) => write!(f, "{err}"),
            Self::Config(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<AdapterError> for SessionError {
    fn from(value: AdapterError) -> Self {
        Self::Adapter(value)
    }
}

impl From<RelayError> for SessionError {
    fn from(value: RelayError) -> Self {
        Self::Relay(value)
    }
}

impl From<LobbyError> for SessionError {
    fn from(value: LobbyError) -> Self {
        Self::Lobby(value)
    }
}

#[derive(Debug, Clone)]
pub struct SessionConfig {
    pub adapter_name: String,
    pub adapter_mtu: u16,
    pub poll_interval: Duration,
    pub keepalive_interval: Duration,
    /// How often to probe peers directly; `None` disables direct P2P (relay only).
    pub direct_probe_interval: Option<Duration>,
    /// How often to rotate ephemeral session keys; `None` disables rekeying.
    pub rekey_interval: Option<Duration>,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            adapter_name: "LANS".to_owned(),
            adapter_mtu: DEFAULT_MTU,
            poll_interval: DEFAULT_POLL_INTERVAL,
            keepalive_interval: DEFAULT_KEEPALIVE_INTERVAL,
            direct_probe_interval: Some(DEFAULT_DIRECT_PROBE_INTERVAL),
            rekey_interval: Some(DEFAULT_REKEY_INTERVAL),
        }
    }
}

struct SessionTarget {
    network_id: NetworkId,
    own_node: NodeId,
    relay_addr: SocketAddr,
    virtual_ip: Ipv4Addr,
}

async fn parse_target(session: &SessionInfo) -> Result<SessionTarget, SessionError> {
    let network_id = session
        .network_id
        .parse::<NetworkId>()
        .map_err(|_| SessionError::Config("invalid network id in lobby response".to_owned()))?;
    let own_node = session
        .node_id
        .parse::<NodeId>()
        .map_err(|_| SessionError::Config("invalid node id in lobby response".to_owned()))?;
    let relay_addr = resolve_relay(&session.relay).await?;
    let virtual_ip = parse_virtual_ipv4(&session.virtual_ip)?;
    Ok(SessionTarget {
        network_id,
        own_node,
        relay_addr,
        virtual_ip,
    })
}

/// `--public-relay` may be either `IP:port` or `hostname:port` (e.g. a domain
/// pointing at the VPS). Resolve hostnames via the system resolver.
async fn resolve_relay(value: &str) -> Result<SocketAddr, SessionError> {
    let value = value.trim();
    if let Ok(addr) = value.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if !value.contains(':') {
        return Err(SessionError::Config(format!(
            "invalid relay address '{value}' (expected host:port)"
        )));
    }
    let addrs = tokio::net::lookup_host(value)
        .await
        .map_err(|err| SessionError::Config(format!("could not resolve relay '{value}': {err}")))?;
    let mut fallback = None;
    for addr in addrs {
        if addr.is_ipv4() {
            return Ok(addr);
        }
        if fallback.is_none() {
            fallback = Some(addr);
        }
    }
    fallback.ok_or_else(|| SessionError::Config(format!("relay '{value}' has no addresses")))
}

fn emit(events: &Option<mpsc::UnboundedSender<SessionEvent>>, event: SessionEvent) {
    if let Some(tx) = events {
        let _ = tx.send(event);
    }
}

/// Open the real platform adapter and run a live session until interrupted.
pub async fn run_live(
    lobby: LobbyClient,
    session: SessionInfo,
    config: SessionConfig,
    identity: Identity,
) -> Result<(), SessionError> {
    run_live_events(lobby, session, config, identity, None, None).await
}

/// Run a live session using an already opened virtual adapter.
pub async fn run_with_adapter(
    lobby: LobbyClient,
    session: SessionInfo,
    config: SessionConfig,
    adapter: Arc<dyn VirtualAdapter>,
    identity: Identity,
) -> Result<(), SessionError> {
    run_with_adapter_events(lobby, session, config, adapter, identity, None, None).await
}

/// Open the real adapter and run a session, reporting status events to the GUI.
pub async fn run_live_events(
    lobby: LobbyClient,
    session: SessionInfo,
    config: SessionConfig,
    identity: Identity,
    events: Option<mpsc::UnboundedSender<SessionEvent>>,
    shutdown: Option<oneshot::Receiver<()>>,
) -> Result<(), SessionError> {
    let host_node = session
        .members
        .iter()
        .find(|member| member.is_host)
        .and_then(|member| member.node_id.parse::<NodeId>().ok())
        .or_else(|| {
            session
                .is_host
                .then(|| session.node_id.parse::<NodeId>().ok())
                .flatten()
        });
    emit(
        &events,
        SessionEvent::Lobby {
            network_name: session.network_name.clone(),
            share_code: session.share_code.clone(),
            virtual_ip: session.virtual_ip.clone(),
            relay: session.relay.clone(),
            host_token: session.is_host.then(|| session.token.clone()),
            host_node,
        },
    );
    let target = parse_target(&session).await?;
    let adapter: Arc<dyn VirtualAdapter> = match open_adapter(&AdapterConfig {
        name: config.adapter_name.clone(),
        mtu: config.adapter_mtu,
        ipv4: Some((target.virtual_ip, 24)),
        mac: Some(stable_local_mac(target.own_node.as_bytes())),
    }) {
        Ok(adapter) => Arc::from(adapter),
        Err(err) => {
            let _ = lobby
                .leave_network(&session.share_code, &session.token)
                .await;
            return Err(err.into());
        }
    };
    run_with_adapter_events(lobby, session, config, adapter, identity, events, shutdown).await
}

/// Run a session with an already opened adapter and report status events.
pub async fn run_with_adapter_events(
    lobby: LobbyClient,
    session: SessionInfo,
    config: SessionConfig,
    adapter: Arc<dyn VirtualAdapter>,
    identity: Identity,
    events: Option<mpsc::UnboundedSender<SessionEvent>>,
    shutdown: Option<oneshot::Receiver<()>>,
) -> Result<(), SessionError> {
    let result = run_session_loop(
        &lobby,
        &session,
        &config,
        Arc::clone(&adapter),
        identity,
        &events,
        shutdown,
    )
    .await;
    let _ = adapter.shutdown();
    if let Err(err) = lobby
        .leave_network(&session.share_code, &session.token)
        .await
    {
        let message = format!("не удалось корректно выйти из сети: {err}");
        eprintln!("lans: {message}");
        emit(&events, SessionEvent::Warning(message));
    }
    result
}

async fn run_session_loop(
    lobby: &LobbyClient,
    session: &SessionInfo,
    config: &SessionConfig,
    adapter: Arc<dyn VirtualAdapter>,
    identity: Identity,
    events: &Option<mpsc::UnboundedSender<SessionEvent>>,
    mut shutdown: Option<oneshot::Receiver<()>>,
) -> Result<(), SessionError> {
    let target = parse_target(session).await?;
    let own_node = target.own_node;
    let own_mac = adapter.mac();

    emit(
        events,
        SessionEvent::AdapterReady {
            name: adapter.name().to_owned(),
            mac: own_mac.to_string(),
            ip: target.virtual_ip,
            mtu: adapter.mtu(),
            relay: target.relay_addr,
        },
    );

    let mut initial_peers = Vec::new();
    let mut known_names: HashMap<NodeId, String> = HashMap::new();
    let mut known_ips: HashMap<NodeId, String> = HashMap::new();
    for member in &session.members {
        if let Ok(node) = member.node_id.parse::<NodeId>() {
            known_names.insert(node, member.name.clone());
            if !member.virtual_ip.trim().is_empty() {
                known_ips.insert(node, member.virtual_ip.clone());
            }
            if node != own_node {
                initial_peers.push(node);
            }
        }
    }
    // Members that were already in the network when we joined would otherwise
    // never produce a PeerJoined event (the poll loop already knows them).
    for (node, name) in &known_names {
        if *node != own_node {
            emit(
                events,
                SessionEvent::PeerJoined {
                    node_id: *node,
                    name: name.clone(),
                    ip: known_ips.get(node).cloned(),
                },
            );
        }
    }
    emit(events, SessionEvent::PeersSynced);

    let transport = RelayTransport::register(
        target.relay_addr,
        target.network_id,
        own_node,
        session.token.clone(),
    )
    .await?;
    let mut node = LanNode::new(
        NodeTransport::Relay(transport.clone()),
        identity,
        own_mac,
        initial_peers,
    );
    node.set_rekey_interval(config.rekey_interval);

    println!(
        "Адаптер: {} ({}) IP {}/24, MTU {}",
        adapter.name(),
        adapter.mac(),
        target.virtual_ip,
        adapter.mtu()
    );
    println!("Релей: {}; нажмите Ctrl+C для выхода", target.relay_addr);
    for (node, name) in &known_names {
        if *node != own_node {
            println!("  участник: {name} ({})", node.short());
        }
    }

    // Blocking TAP reads run on a dedicated blocking thread and forward frames
    // into the async event loop.
    let (frame_tx, mut frame_rx) = mpsc::channel::<Vec<u8>>(256);
    let read_adapter = Arc::clone(&adapter);
    tokio::spawn(async move {
        let _ = tokio::task::spawn_blocking(move || {
            let mut buf = vec![0u8; lans_core::MAX_FRAME_LEN + 64];
            loop {
                match read_adapter.read_frame(&mut buf) {
                    Ok(len) if len > 0 => {
                        if frame_tx.blocking_send(buf[..len].to_vec()).is_err() {
                            break;
                        }
                    }
                    Ok(_) => continue,
                    Err(_) => break,
                }
            }
        })
        .await;
    });

    let code = session.share_code.clone();
    let token = session.token.clone();
    let mut poll = tokio::time::interval(config.poll_interval);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut keepalive = tokio::time::interval(config.keepalive_interval);
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    keepalive.tick().await; // first tick is immediate; skip it
    let mut direct_probe = config.direct_probe_interval.map(|interval| {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker
    });
    let mut reported_direct = 0usize;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("Завершение сессии…");
                return Ok(());
            }
            _ = next_shutdown(&mut shutdown) => {
                println!("Завершение сессии…");
                return Ok(());
            }
            maybe_frame = frame_rx.recv() => {
                let Some(bytes) = maybe_frame else {
                    return Err(SessionError::Config("adapter reader stopped".to_owned()));
                };
                match EthernetFrame::parse(bytes) {
                    Ok(frame) => {
                        if let Err(err) = node.send_frame(&frame).await {
                            eprintln!("lans: не удалось отправить кадр: {err}");
                            emit(events, SessionEvent::Warning(format!("не удалось отправить кадр: {err}")));
                        }
                    }
                    Err(err) => {
                        eprintln!("lans: отброшен некорректный исходящий кадр: {err}");
                    }
                }
            }
            inbound = transport.recv_inbound() => {
                match inbound {
                    Ok(inbound) => {
                        match node
                            .on_encrypted_payload(inbound.src, &inbound.payload, inbound.direct)
                            .await
                        {
                            Ok(Some(frame)) => {
                                if let Err(err) = adapter.write_frame(frame.as_bytes()) {
                                    eprintln!("lans: не удалось записать кадр в адаптер: {err}");
                                    emit(events, SessionEvent::Warning(format!("не удалось записать кадр в адаптер: {err}")));
                                }
                            }
                            Ok(None) => {}
                            Err(err) => {
                                let message = format!(
                                    "отброшено некорректное сообщение от {}: {err}",
                                    inbound.src.short()
                                );
                                eprintln!("lans: {message}");
                                emit(events, SessionEvent::Warning(message));
                            }
                        }
                        report_direct(node.direct_peer_count(), &mut reported_direct, events);
                    }
                    Err(err) => {
                        let message = format!("ошибка приёма от релея: {err}");
                        eprintln!("lans: {message}");
                        emit(events, SessionEvent::Warning(message));
                    }
                }
            }
            _ = poll.tick() => {
                match lobby.get_network(&code, &token).await {
                    Ok(info) => {
                        let mut new_peers = Vec::new();
                        let mut names = HashMap::new();
                        let mut ips = HashMap::new();
                        let mut endpoints = HashMap::new();
                        for member in &info.members {
                            if let Ok(node_id) = member.node_id.parse::<NodeId>() {
                                names.insert(node_id, member.name.clone());
                                if !member.virtual_ip.trim().is_empty() {
                                    ips.insert(node_id, member.virtual_ip.clone());
                                }
                                if let Some(endpoint) = &member.endpoint
                                    && let Ok(addr) = endpoint.parse::<SocketAddr>()
                                {
                                    endpoints.insert(node_id, addr);
                                }
                                if node_id != own_node {
                                    new_peers.push(node_id);
                                }
                            }
                        }
                        for (node_id, name) in &names {
                            if *node_id != own_node && !known_names.contains_key(node_id) {
                                println!("+ участник: {name} ({})", node_id.short());
                                emit(events, SessionEvent::PeerJoined { node_id: *node_id, name: name.clone(), ip: ips.get(node_id).cloned() });
                            }
                        }
                        for (node_id, name) in &known_names {
                            if *node_id != own_node && !names.contains_key(node_id) {
                                println!("- участник вышел: {name} ({})", node_id.short());
                                emit(events, SessionEvent::PeerLeft { node_id: *node_id, name: name.clone() });
                            }
                        }
                        known_names = names;
                        node.set_peers(new_peers);
                        node.set_peer_endpoints(endpoints);
                        node.ensure_handshakes().await;
                        node.maybe_rekey().await;
                    }
                    Err(err @ LobbyError::Api { status, .. })
                        if status == 404 || status == 403 =>
                    {
                        return Err(SessionError::Lobby(err));
                    }
                    Err(err) => {
                        let message = format!("не удалось обновить список участников: {err}");
                        eprintln!("lans: {message}");
                        emit(events, SessionEvent::Warning(message));
                    }
                }
            }
            _ = keepalive.tick() => {
                if let Err(err) = transport.send_registration().await {
                    let message = format!("не удалось продлить регистрацию на релее: {err}");
                    eprintln!("lans: {message}");
                    emit(events, SessionEvent::Warning(message));
                }
            }
            _ = next_direct_probe(&mut direct_probe) => {
                let _ = node.refresh_direct(DIRECT_PATH_TTL).await;
                report_direct(node.direct_peer_count(), &mut reported_direct, events);
            }
        }
    }
}

fn report_direct(
    peers: usize,
    reported: &mut usize,
    events: &Option<mpsc::UnboundedSender<SessionEvent>>,
) {
    if peers == *reported {
        return;
    }
    if peers > 0 {
        println!("Прямое P2P-соединение установлено (пиров: {peers})");
    } else {
        println!("Прямой путь потерян, снова через релей (пиров: 0)");
    }
    *reported = peers;
    emit(events, SessionEvent::DirectPath { peers });
}

async fn next_shutdown(receiver: &mut Option<oneshot::Receiver<()>>) {
    match receiver {
        Some(rx) => {
            let _ = rx.await;
        }
        None => std::future::pending::<()>().await,
    }
}

async fn next_direct_probe(interval: &mut Option<tokio::time::Interval>) {
    match interval {
        Some(ticker) => {
            ticker.tick().await;
        }
        None => std::future::pending::<()>().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_session_config_is_sane() {
        let config = SessionConfig::default();
        assert_eq!(config.adapter_name, "LANS");
        assert_eq!(config.adapter_mtu, DEFAULT_MTU);
        assert!(config.poll_interval <= Duration::from_secs(5));
        assert!(config.keepalive_interval <= Duration::from_secs(30));
        assert!(config.direct_probe_interval.is_some());
        assert!(config.rekey_interval.is_some());
    }
}
