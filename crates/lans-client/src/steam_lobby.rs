//! Friends' Steam lobby advertisement and discovery for Steam networks.
//!
//! The host publishes a searchable `Invisible` Steam lobby with versioned
//! metadata (Steam does not return `FriendsOnly` lobbies from RequestLobbyList).
//! Friends can list matching lobbies without exchanging a code; the watcher
//! keeps only lobby owners from the local Steam friends list, and the lobby
//! metadata carries the same 128-bit network token as `GLS1-...` codes.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc as std_mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use steamworks::{
    Client, FriendFlags, LobbyId, LobbyKey, LobbyListFilter, SteamId, StringFilter,
    StringFilterKind,
};

use crate::steam::parse_steam_token_hex;

pub const LOBBY_SCHEMA_VERSION: &str = "2";
pub const LOBBY_PROTOCOL_VERSION: &str = "1";

const KEY_LANS: &str = "lans";
const KEY_SCHEMA: &str = "lans_schema";
const KEY_PROTO: &str = "lans_proto";
const KEY_HOST: &str = "lans_host";
const KEY_TOKEN: &str = "token";
const KEY_NAME: &str = "name";
const KEY_PASSWORD: &str = "password";
const KEY_APPROVAL: &str = "approval";

const FAST_INTERVAL: Duration = Duration::from_secs(5);
const BACKGROUND_INTERVAL: Duration = Duration::from_secs(20);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const BACKOFF_SECONDS: [u64; 3] = [10, 20, 30];

type LobbyListResult = Result<Vec<LobbyId>, String>;
type PendingLobbyRequest = (std_mpsc::Receiver<LobbyListResult>, Instant);

/// Metadata written to the host's Steam lobby.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostLobbyMetadata {
    pub(crate) host_steam_id: u64,
    pub(crate) network_name: String,
    pub(crate) token: [u8; 16],
    pub(crate) has_password: bool,
    pub(crate) approval_required: bool,
}

impl HostLobbyMetadata {
    /// Key/value pairs for `Matchmaking::set_lobby_data`.
    pub(crate) fn entries(&self) -> Vec<(&'static str, String)> {
        vec![
            (KEY_LANS, "1".to_owned()),
            (KEY_SCHEMA, LOBBY_SCHEMA_VERSION.to_owned()),
            (KEY_PROTO, LOBBY_PROTOCOL_VERSION.to_owned()),
            (KEY_HOST, self.host_steam_id.to_string()),
            (KEY_TOKEN, hex_upper(&self.token)),
            (KEY_NAME, self.network_name.clone()),
            (KEY_PASSWORD, flag(self.has_password)),
            (KEY_APPROVAL, flag(self.approval_required)),
        ]
    }
}

fn flag(value: bool) -> String {
    if value {
        "1".to_owned()
    } else {
        "0".to_owned()
    }
}

fn hex_upper(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02X}");
    }
    out
}

/// Parse and validate lobby metadata. Foreign, malformed, or unsupported
/// versions are ignored so they never appear in the friends list.
pub(crate) fn parse_lobby_metadata<F>(get: F) -> Option<HostLobbyMetadata>
where
    F: Fn(&str) -> Option<String>,
{
    if get(KEY_LANS).as_deref() != Some("1") {
        return None;
    }
    if get(KEY_SCHEMA).as_deref() != Some(LOBBY_SCHEMA_VERSION) {
        return None;
    }
    if get(KEY_PROTO).as_deref() != Some(LOBBY_PROTOCOL_VERSION) {
        return None;
    }
    let host_steam_id = get(KEY_HOST)?.parse::<u64>().ok().filter(|id| *id != 0)?;
    let token = parse_steam_token_hex(&get(KEY_TOKEN)?)?;
    let network_name = get(KEY_NAME)?.trim().to_owned();
    if network_name.is_empty() {
        return None;
    }
    let has_password = get(KEY_PASSWORD).as_deref() == Some("1");
    let approval_required = get(KEY_APPROVAL).as_deref() == Some("1");
    Some(HostLobbyMetadata {
        host_steam_id,
        network_name,
        token,
        has_password,
        approval_required,
    })
}

/// One open friends' Steam network shown in the pop-up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SteamLobby {
    /// Normal `GLS1-...` code reconstructed from lobby metadata.
    pub code: String,
    pub network_name: String,
    pub host_name: String,
    pub has_password: bool,
    pub approval_required: bool,
}

/// Latest result from the lobby watcher thread.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SteamLobbyUpdate {
    pub lobbies: Vec<SteamLobby>,
    pub steam_online: bool,
    pub error: Option<String>,
    pub loaded: bool,
}

/// Background Steam Matchmaking watcher. Runs in the GUI process only while
/// the Connect tab with Steam selected is visible.
pub struct SteamLobbyWatcher {
    stop: Arc<AtomicBool>,
    fast: Arc<AtomicBool>,
    refresh: std_mpsc::Sender<()>,
    thread: Option<JoinHandle<()>>,
}

impl SteamLobbyWatcher {
    pub fn start(updates: std_mpsc::Sender<SteamLobbyUpdate>) -> Result<Self, String> {
        crate::steam::steam_watch_begin();
        let stop = Arc::new(AtomicBool::new(false));
        let fast = Arc::new(AtomicBool::new(false));
        let (refresh_tx, refresh_rx) = std_mpsc::channel();
        let thread_stop = Arc::clone(&stop);
        let thread_fast = Arc::clone(&fast);
        let thread = match thread::Builder::new()
            .name("lans-steam-lobbies".to_owned())
            .spawn(move || {
                lobby_watch_loop(updates, thread_stop, thread_fast, refresh_rx);
            }) {
            Ok(thread) => thread,
            Err(err) => {
                crate::steam::steam_watch_end();
                return Err(format!("spawn Steam lobby watcher: {err}"));
            }
        };
        Ok(Self {
            stop,
            fast,
            refresh: refresh_tx,
            thread: Some(thread),
        })
    }

    pub fn set_fast(&self, fast: bool) {
        self.fast.store(fast, Ordering::SeqCst);
    }

    pub fn refresh(&self) {
        let _ = self.refresh.send(());
    }
}

impl Drop for SteamLobbyWatcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.refresh.send(());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        crate::steam::steam_watch_end();
    }
}

fn refresh_interval(fast: bool) -> Duration {
    if fast {
        FAST_INTERVAL
    } else {
        BACKGROUND_INTERVAL
    }
}

fn next_backoff(step: &mut usize) -> Duration {
    let index = (*step).min(BACKOFF_SECONDS.len() - 1);
    *step = (index + 1).min(BACKOFF_SECONDS.len() - 1);
    Duration::from_secs(BACKOFF_SECONDS[index])
}

fn lobby_watch_loop(
    updates: std_mpsc::Sender<SteamLobbyUpdate>,
    stop: Arc<AtomicBool>,
    fast: Arc<AtomicBool>,
    refresh_rx: std_mpsc::Receiver<()>,
) {
    let mut client: Option<Client> = None;
    let mut pending: Option<PendingLobbyRequest> = None;
    let mut next_init = Instant::now();
    let mut next_request = Instant::now();
    let mut backoff_step = 0usize;
    let mut online: Option<bool> = None;

    while !stop.load(Ordering::SeqCst) {
        let mut refresh_now = false;
        while refresh_rx.try_recv().is_ok() {
            refresh_now = true;
        }
        if refresh_now {
            next_request = Instant::now();
        }

        if let Some(current) = client.as_ref()
            && !current.user().logged_on()
        {
            client = None;
            crate::steam::steam_reset_client();
            pending = None;
            if online != Some(false) {
                online = Some(false);
                let _ = updates.send(SteamLobbyUpdate {
                    lobbies: Vec::new(),
                    steam_online: false,
                    error: None,
                    loaded: true,
                });
            }
            next_init = Instant::now() + Duration::from_secs(1);
        }

        if client.is_none() && Instant::now() >= next_init {
            match crate::steam::steam_client() {
                Ok(new_client) if new_client.user().logged_on() => {
                    client = Some(new_client);
                    if online != Some(true) {
                        online = Some(true);
                        next_request = Instant::now();
                        let _ = updates.send(SteamLobbyUpdate {
                            lobbies: Vec::new(),
                            steam_online: true,
                            error: None,
                            loaded: false,
                        });
                    }
                }
                Ok(_) => {
                    crate::steam::steam_reset_client();
                    if online != Some(false) {
                        online = Some(false);
                        let _ = updates.send(SteamLobbyUpdate {
                            lobbies: Vec::new(),
                            steam_online: false,
                            error: None,
                            loaded: true,
                        });
                    }
                    next_init = Instant::now() + Duration::from_secs(1);
                }
                Err(_) => {
                    if online != Some(false) {
                        online = Some(false);
                        let _ = updates.send(SteamLobbyUpdate {
                            lobbies: Vec::new(),
                            steam_online: false,
                            error: None,
                            loaded: true,
                        });
                    }
                    next_init = Instant::now() + Duration::from_secs(1);
                }
            }
        }

        if let Some(current) = client.as_ref() {
            crate::steam::run_callbacks(current);

            let finished = if let Some((rx, started)) = pending.as_ref() {
                match rx.try_recv() {
                    Ok(result) => Some(Ok(result)),
                    Err(std_mpsc::TryRecvError::Empty) => {
                        if started.elapsed() >= REQUEST_TIMEOUT {
                            Some(Err("Steam lobby request timed out".to_owned()))
                        } else {
                            None
                        }
                    }
                    Err(std_mpsc::TryRecvError::Disconnected) => {
                        Some(Err("Steam lobby request closed".to_owned()))
                    }
                }
            } else {
                None
            };

            if let Some(outcome) = finished {
                pending = None;
                match outcome {
                    Ok(Ok(lobbies)) => {
                        backoff_step = 0;
                        let parsed = parse_lobby_list(current, lobbies);
                        let _ = updates.send(SteamLobbyUpdate {
                            lobbies: parsed,
                            steam_online: true,
                            error: None,
                            loaded: true,
                        });
                        next_request =
                            Instant::now() + refresh_interval(fast.load(Ordering::SeqCst));
                    }
                    Ok(Err(err)) | Err(err) => {
                        let _ = updates.send(SteamLobbyUpdate {
                            lobbies: Vec::new(),
                            steam_online: true,
                            error: Some(err),
                            loaded: true,
                        });
                        next_request = Instant::now() + next_backoff(&mut backoff_step);
                    }
                }
            }

            if pending.is_none() && Instant::now() >= next_request {
                let (tx, rx) = std_mpsc::channel();
                let mm = current.matchmaking();
                mm.set_lobby_list_filter(LobbyListFilter {
                    string: Some(vec![StringFilter(
                        LobbyKey::new(KEY_LANS),
                        "1",
                        StringFilterKind::Equal,
                    )]),
                    count: Some(64),
                    ..Default::default()
                });
                mm.request_lobby_list(move |result| {
                    let _ = tx.send(result.map_err(|err| format!("{err:?}")));
                });
                pending = Some((rx, Instant::now()));
            }
        }

        thread::sleep(Duration::from_millis(20));
    }
}

fn parse_lobby_list(client: &Client, lobby_ids: Vec<LobbyId>) -> Vec<SteamLobby> {
    let mm = client.matchmaking();
    let friends = client.friends();
    let own_steam_id = client.user().steam_id().raw();
    let mut out = Vec::new();
    for lobby in lobby_ids {
        // `GetLobbyOwner` returns 0 for lobbies the local user is not in, so
        // the host SteamID travels in the validated lobby metadata instead.
        let Some(metadata) = parse_lobby_metadata(|key| mm.lobby_data(lobby, key)) else {
            continue;
        };
        let owner = metadata.host_steam_id;
        if owner == own_steam_id {
            continue;
        }
        let reported_owner = mm.lobby_owner(lobby).raw();
        if reported_owner != 0 && reported_owner != owner {
            continue;
        }
        // The advertised lobby is searchable by other LANS clients; only
        // surface networks hosted by the local user's Steam friends.
        let friend = friends.get_friend(SteamId::from_raw(owner));
        if !friend.has_friend(FriendFlags::IMMEDIATE) {
            continue;
        }
        let host_name = {
            let name = friend.name();
            let trimmed = name.trim();
            if trimmed.is_empty() {
                "Steam".to_owned()
            } else {
                trimmed.to_owned()
            }
        };
        out.push(SteamLobby {
            code: crate::steam::encode_steam_code(owner, &metadata.token),
            network_name: metadata.network_name,
            host_name,
            has_password: metadata.has_password,
            approval_required: metadata.approval_required,
        });
    }
    out.sort_by(|a, b| {
        a.network_name
            .to_lowercase()
            .cmp(&b.network_name.to_lowercase())
            .then_with(|| a.host_name.to_lowercase().cmp(&b.host_name.to_lowercase()))
            .then_with(|| a.code.cmp(&b.code))
    });
    out.dedup_by(|a, b| a.code == b.code);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn metadata_map(meta: &HostLobbyMetadata) -> std::collections::HashMap<&'static str, String> {
        meta.entries().into_iter().collect()
    }

    #[test]
    fn lobby_metadata_roundtrips() {
        let token = [0xAB; 16];
        let meta = HostLobbyMetadata {
            host_steam_id: 76561198123456789,
            network_name: "Steam LAN".to_owned(),
            token,
            has_password: true,
            approval_required: true,
        };
        let map = metadata_map(&meta);
        let parsed = parse_lobby_metadata(|key| map.get(key).cloned()).unwrap();
        assert_eq!(parsed, meta);
    }

    #[test]
    fn lobby_metadata_rejects_foreign_or_bad_lobbies() {
        let base = HostLobbyMetadata {
            host_steam_id: 76561198123456789,
            network_name: "LAN".to_owned(),
            token: [0x11; 16],
            has_password: false,
            approval_required: false,
        };
        let map = metadata_map(&base);
        assert!(parse_lobby_metadata(|key| map.get(key).cloned()).is_some());

        let mut bad_host = map.clone();
        bad_host.insert(KEY_HOST, "0".to_owned());
        assert!(parse_lobby_metadata(|key| bad_host.get(key).cloned()).is_none());

        let mut old_schema = map.clone();
        old_schema.insert(KEY_SCHEMA, "1".to_owned());
        assert!(parse_lobby_metadata(|key| old_schema.get(key).cloned()).is_none());

        let mut old_proto = map.clone();
        old_proto.insert(KEY_PROTO, "2".to_owned());
        assert!(parse_lobby_metadata(|key| old_proto.get(key).cloned()).is_none());

        let mut bad_token = map.clone();
        bad_token.insert(KEY_TOKEN, "short".to_owned());
        assert!(parse_lobby_metadata(|key| bad_token.get(key).cloned()).is_none());

        let mut empty_name = map;
        empty_name.insert(KEY_NAME, "   ".to_owned());
        assert!(parse_lobby_metadata(|key| empty_name.get(key).cloned()).is_none());
    }

    #[test]
    fn refresh_intervals_and_backoff_match_policy() {
        assert_eq!(refresh_interval(true), Duration::from_secs(5));
        assert_eq!(refresh_interval(false), Duration::from_secs(20));
        let mut step = 0;
        assert_eq!(next_backoff(&mut step), Duration::from_secs(10));
        assert_eq!(next_backoff(&mut step), Duration::from_secs(20));
        assert_eq!(next_backoff(&mut step), Duration::from_secs(30));
        assert_eq!(next_backoff(&mut step), Duration::from_secs(30));
    }
}
