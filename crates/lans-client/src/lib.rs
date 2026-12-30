//! Client-side library for LANS: lobby HTTP API, UDP relay transport and
//! the virtual LAN node state machine.

pub mod api;
pub mod crypto;
pub mod node;
pub mod relay;
pub mod session;
#[cfg(feature = "steam")]
pub mod steam;
#[cfg(feature = "steam")]
pub mod steam_lobby;
#[cfg(feature = "steam")]
pub mod steam_session;

pub use api::{
    CreateNetworkRequest, JoinNetworkRequest, LobbyClient, LobbyError, MemberInfo, NetworkInfo,
    SessionInfo,
};
pub use crypto::{CryptoError, Identity};
pub use node::{LanNode, NodeError};
pub use relay::{InboundPayload, NodeTransport, RelayError, RelayTransport};
pub use session::{
    SessionConfig, SessionError, SessionEvent, run_live, run_live_events, run_with_adapter,
    run_with_adapter_events,
};
#[cfg(feature = "steam")]
pub use steam::{
    GuestJoinInfo, SteamHandoff, SteamMember, SteamPeerEvent, SteamSnapshot, SteamTransport,
    kick_steam_peer, new_steam_token_hex, parse_steam_code, parse_steam_token_hex,
    respond_steam_join, shutdown_steam, steam_password_hash, steam_token_hex_from_code,
    transfer_steam_host,
};
#[cfg(feature = "steam")]
pub use steam_lobby::{SteamLobby, SteamLobbyUpdate, SteamLobbyWatcher};
#[cfg(feature = "steam")]
pub use steam_session::{run_steam_host_events, run_steam_join_events};

use lans_core::NodeId;
use ring::rand::SecureRandom;

/// Generate a fresh random node identifier (later this becomes a public-key fingerprint).
pub fn generate_node_id() -> NodeId {
    let rng = ring::rand::SystemRandom::new();
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes).expect("OS random source is available");
    NodeId::from_bytes(bytes)
}
