//! LANS desktop GUI: host or join a virtual LAN.
//!
//! The GUI itself runs with normal user rights, so system features such as
//! Print Screen keep working. The privileged virtual-LAN session (TAP adapter,
//! firewall rules) runs in a separate elevated helper process
//! (`LANS --worker ...`, see [`worker`]).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod helper_service;
mod i18n;
mod local_server;
mod settings;
mod steam_lobby_process;
mod theme;
mod tofu;
mod ui;
mod update;
mod worker;

use std::collections::{HashMap, VecDeque};
use std::process::Command;
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui;
use i18n::Lang;
use lans_client::SteamLobby;
use lans_core::NodeId;
use local_server::{LocalServer, LocalServerError};
use settings::{AppSettings, CloseAction, Language, ThemeSetting};
use steam_lobby_process::SteamLobbyProcess;
use theme::{Palette, ResolvedTheme};
use tray_icon::{
    Icon as TrayIconImage, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
};
use ui::{
    ButtonKind, ButtonStyle, Icon, bold_font, font, mono_font, paint_button, paint_icon,
    paint_shadow, paint_text_field, paint_text_option, rounded, text_width, with_opacity,
};
use update::{UpdateStatus, Updater};
use worker::{WorkerCommand, WorkerConnection, WorkerEvent};

const WINDOW_W: f32 = 540.0;
const WINDOW_H: f32 = 564.0;
const TITLEBAR_H: f32 = 42.0;
const CONTENT_PAD_X: f32 = 20.0;
const CONTENT_PAD_TOP: f32 = 18.0;
const CONTENT_PAD_BOTTOM: f32 = 20.0;
const TOPBAR_H: f32 = 36.0;
const FORM_ROW_H: f32 = 48.0;
const FORM_PAD_X: f32 = 13.0;
const FORM_LABEL_W: f32 = 132.0;
const FORM_LABEL_GAP: f32 = 14.0;
const MEMBER_ROW_H: f32 = 52.0;
const MEMBERS_MAX_H: f32 = 319.0;
const FOOTER_BTN_H: f32 = 42.0;
const MEMBERS_ANIM: f32 = 0.19;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransportMode {
    Server,
    Steam,
}

impl TransportMode {
    fn as_setting(self) -> &'static str {
        match self {
            TransportMode::Server => "server",
            TransportMode::Steam => "steam",
        }
    }

    fn from_setting(value: Option<&str>) -> Self {
        if value == Some("server") {
            TransportMode::Server
        } else {
            TransportMode::Steam
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Host,
    Join,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Screen {
    Network,
    Create,
    Join,
    Settings,
    Server,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FieldId {
    Network,
    Name,
    Code,
    Password,
    Server,
}

struct ParsedCode {
    transport: TransportMode,
    code: String,
}

/// Parse a plain LANS share code: `GLS1-...` is Steam, `XXXX-XXXX` is the
/// custom-server transport. URL invite links are not supported.
fn parse_join_code(text: &str) -> Option<ParsedCode> {
    let code = text.trim();
    if code.is_empty() || code.chars().any(char::is_whitespace) {
        return None;
    }
    let valid = code.len() >= 5
        && code.len() <= 128
        && code.contains('-')
        && code
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
    if !valid {
        return None;
    }
    let transport = if code.starts_with("GLS1-") {
        TransportMode::Steam
    } else {
        TransportMode::Server
    };
    Some(ParsedCode {
        transport,
        code: code.to_owned(),
    })
}

#[cfg(windows)]
fn local_time_hms() -> String {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    let mut time: SYSTEMTIME = unsafe { std::mem::zeroed() };
    unsafe { GetLocalTime(&mut time) };
    format!("{:02}:{:02}:{:02}", time.wHour, time.wMinute, time.wSecond)
}

#[cfg(not(windows))]
fn local_time_hms() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
        % 86_400;
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

#[cfg(windows)]
fn hidden_command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

#[cfg(not(windows))]
fn hidden_command(program: &str) -> Command {
    Command::new(program)
}

/// Send four ICMP echo requests like `ping -n 4` and return one sample per
/// request (`None` for a lost reply).
fn ping_peer_samples(ip: &str) -> Vec<Option<u32>> {
    #[cfg(windows)]
    let output = hidden_command("ping")
        .args(["-n", "4", "-w", "1000", ip])
        .output();
    #[cfg(not(windows))]
    let output = hidden_command("ping")
        .args(["-c", "4", "-W", "1", ip])
        .output();
    let mut samples: Vec<Option<u32>> = match output {
        Ok(output) => parse_ping_rtts_ms(&output.stdout)
            .into_iter()
            .map(Some)
            .collect(),
        Err(_) => Vec::new(),
    };
    while samples.len() < 4 {
        samples.push(None);
    }
    samples.truncate(4);
    samples
}

/// Extract all ICMP round-trip times from the bytes of `ping` reply lines.
/// Works with localized output where the time unit is not valid UTF-8 (CP866).
fn parse_ping_rtts_ms(output: &[u8]) -> Vec<u32> {
    let mut samples = Vec::new();
    let mut index = 0;
    while index + 4 <= output.len() {
        if output[index..index + 4].eq_ignore_ascii_case(b"ttl=") {
            let mut pos = index;
            while pos > 0 && output[pos - 1] == b' ' {
                pos -= 1;
            }
            // Skip the time-unit suffix ("ms", "мс" in CP866 or UTF-8).
            while pos > 0 {
                let byte = output[pos - 1];
                if byte.is_ascii_alphabetic() || byte >= 0x80 {
                    pos -= 1;
                } else {
                    break;
                }
            }
            while pos > 0 && output[pos - 1].is_ascii_whitespace() {
                pos -= 1;
            }
            let digits_end = pos;
            while pos > 0 && output[pos - 1].is_ascii_digit() {
                pos -= 1;
            }
            if pos < digits_end {
                let mut prefix = pos;
                while prefix > 0 && output[prefix - 1].is_ascii_whitespace() {
                    prefix -= 1;
                }
                if prefix > 0
                    && (output[prefix - 1] == b'=' || output[prefix - 1] == b'<')
                    && let Ok(text) = std::str::from_utf8(&output[pos..digits_end])
                    && let Ok(value) = text.parse::<u32>()
                {
                    samples.push(value.max(1));
                }
            }
            index += 4;
        } else {
            index += 1;
        }
    }
    samples
}

#[cfg(test)]
fn parse_ping_rtt_ms(output: &[u8]) -> Option<u32> {
    parse_ping_rtts_ms(output).into_iter().next()
}

/// Plain HTTP to a non-loopback lobby leaks passwords and session tokens.
fn is_insecure_lobby_url(url: &str) -> bool {
    let trimmed = url.trim();
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or_default();
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next().unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or_default()
    };
    let lower = host.to_ascii_lowercase();
    if matches!(lower.as_str(), "localhost" | "127.0.0.1" | "::1")
        || lower.ends_with(".local")
        || !lower.contains('.')
    {
        return false;
    }
    if let Ok(ip) = lower.parse::<std::net::Ipv4Addr>() {
        return !(ip.is_loopback() || ip.is_private() || ip.is_link_local());
    }
    true
}

/// Local address used for the default IPv4 route; changes when Wi-Fi / the
/// active network interface changes. UDP connect sends no packets.
fn default_local_ipv4() -> Option<std::net::Ipv4Addr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    match socket.local_addr().ok()? {
        std::net::SocketAddr::V4(addr) if !addr.ip().is_unspecified() => Some(*addr.ip()),
        _ => None,
    }
}

fn non_empty(value: String) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

// ---------------------------------------------------------------------------
// Session model

#[derive(Clone)]
struct LobbyDetails {
    network_name: String,
    share_code: String,
    virtual_ip: String,
    relay: String,
    host_token: Option<String>,
}

#[derive(Clone)]
struct AdapterInfo {
    mtu: u16,
}

#[derive(Clone)]
struct PeerUi {
    name: String,
    ip: Option<String>,
    ping_ms: Option<u32>,
    ping_history: VecDeque<Option<u32>>,
}

struct ActiveSession {
    commands: std_mpsc::Sender<WorkerCommand>,
    mode: Mode,
    transport: TransportMode,
    own_name: String,
    pending_title: String,
    lobby: Option<LobbyDetails>,
    adapter: Option<AdapterInfo>,
    peers: HashMap<NodeId, PeerUi>,
    direct_peers: usize,
    session_id: u64,
    running: bool,
    stop_requested: bool,
    stop_was_connecting: bool,
    lost: bool,
    reconnecting: bool,
    own_node_id: Option<NodeId>,
    host_node: Option<NodeId>,
    awaiting_approval: bool,
    awaiting_initial_peers: bool,
    reconnect_blocked: bool,
}

impl ActiveSession {
    fn new(
        commands: std_mpsc::Sender<WorkerCommand>,
        mode: Mode,
        transport: TransportMode,
        own_name: String,
        title: String,
        session_id: u64,
    ) -> Self {
        Self {
            commands,
            mode,
            transport,
            own_name,
            pending_title: title,
            lobby: None,
            adapter: None,
            peers: HashMap::new(),
            direct_peers: 0,
            session_id,
            running: true,
            stop_requested: false,
            stop_was_connecting: false,
            lost: false,
            reconnecting: false,
            own_node_id: None,
            host_node: None,
            awaiting_approval: false,
            awaiting_initial_peers: false,
            reconnect_blocked: false,
        }
    }

    fn request_stop(&mut self) {
        self.stop_requested = true;
        let _ = self.commands.send(WorkerCommand::Stop);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionState {
    Running,
    Connecting,
    Reconnecting,
    Stopped,
    Relay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogLevel {
    Info,
    Success,
    Warn,
    Error,
}

struct LogEntry {
    time: String,
    key: &'static str,
    level: LogLevel,
    args: Vec<(&'static str, String)>,
}

struct PingResult {
    node_id: NodeId,
    samples: Vec<Option<u32>>,
}

#[derive(Clone)]
struct TooltipState {
    key: &'static str,
    text: String,
    anchor: egui::Rect,
    since: Instant,
}

struct TooltipCandidate {
    key: &'static str,
    text: String,
    anchor: egui::Rect,
}

#[derive(Clone)]
struct SteamLobbyPopupSnapshot {
    lobbies: Vec<SteamLobby>,
    error: Option<String>,
    loaded: bool,
    online: bool,
}

#[derive(Clone)]
struct SteamLobbySelection {
    network_name: String,
    host_name: String,
    has_password: bool,
    approval_required: bool,
}

struct ToastState {
    key: &'static str,
    created: Instant,
    until: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NoticeKind {
    Warn,
    Success,
    Neutral,
}

#[derive(Clone)]
struct Notice {
    id: u64,
    kind: NoticeKind,
    text: String,
    created: Instant,
    expires: Instant,
}

const NOTICE_W: f32 = 320.0;
const NOTICE_GAP: f32 = 8.0;
const NOTICE_TTL: Duration = Duration::from_millis(4000);

#[derive(Clone)]
struct ContextMenuState {
    node_id: NodeId,
    name: String,
    ip: Option<String>,
    pending: bool,
    anchor: egui::Pos2,
    copied_until: Option<Instant>,
    rect: Option<egui::Rect>,
}

struct NetworkSnapshot {
    title: String,
    state: SessionState,
    lobby: Option<LobbyDetails>,
    adapter: Option<AdapterInfo>,
    peers: Vec<(NodeId, PeerUi)>,
    own_name: String,
    direct_peers: usize,
    transport: TransportMode,
    mode: Mode,
    has_active: bool,
    can_kick: bool,
    host_node: Option<NodeId>,
    awaiting_approval: bool,
}

fn command_mode(command: &WorkerCommand) -> Mode {
    match command {
        WorkerCommand::Host { .. } | WorkerCommand::SteamHost { .. } => Mode::Host,
        _ => Mode::Join,
    }
}

fn command_transport(command: &WorkerCommand) -> TransportMode {
    match command {
        WorkerCommand::Host { .. } | WorkerCommand::Join { .. } | WorkerCommand::Kick { .. } => {
            TransportMode::Server
        }
        _ => TransportMode::Steam,
    }
}

fn command_node_name(command: &WorkerCommand) -> String {
    match command {
        WorkerCommand::Host { node_name, .. }
        | WorkerCommand::Join { node_name, .. }
        | WorkerCommand::SteamHost { node_name, .. }
        | WorkerCommand::SteamJoin { node_name, .. } => node_name.clone(),
        _ => String::new(),
    }
}

fn command_host_network(command: &WorkerCommand) -> Option<String> {
    match command {
        WorkerCommand::Host { network_name, .. }
        | WorkerCommand::SteamHost { network_name, .. } => Some(network_name.clone()),
        _ => None,
    }
}

/// Whether a connected peer is the current host. In host mode the local node
/// is the host, so no peer is. Otherwise the host is identified by node id
/// (after host migration it may keep a guest virtual IP such as 10.42.0.3).
fn peer_is_host(snap: &NetworkSnapshot, node: NodeId) -> bool {
    snap.mode == Mode::Join && snap.host_node == Some(node)
}

fn command_session(command: &WorkerCommand) -> u64 {
    match command {
        WorkerCommand::Host { session, .. }
        | WorkerCommand::Join { session, .. }
        | WorkerCommand::SteamHost { session, .. }
        | WorkerCommand::SteamJoin { session, .. } => *session,
        _ => 0,
    }
}

fn set_command_session(command: &mut WorkerCommand, session_id: u64) {
    match command {
        WorkerCommand::Host { session, .. }
        | WorkerCommand::Join { session, .. }
        | WorkerCommand::SteamHost { session, .. }
        | WorkerCommand::SteamJoin { session, .. } => *session = session_id,
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// App

struct LansApp {
    screen: Screen,
    last_non_settings: Screen,
    screen_anim_start: Instant,
    screen_anim_from: Screen,
    tab_anim_start: Instant,

    language: Language,
    lang: Lang,
    theme_setting: ThemeSetting,
    resolved_theme: ResolvedTheme,
    theme_poll_last: Instant,
    reduced_motion: bool,
    autoconnect_setting: bool,
    ping_interval_secs: u32,
    notifications_enabled: bool,
    steam_online: bool,
    steam_check_last: Instant,
    steam_lobby_watch: Option<SteamLobbyProcess>,
    steam_lobbies: Vec<SteamLobby>,
    steam_lobbies_error: Option<String>,
    steam_lobbies_loaded: bool,
    steam_lobbies_online: Option<bool>,
    steam_lobbies_updated_at: Option<Instant>,
    steam_lobby_logged_error: Option<String>,
    steam_lobby_popup_open: bool,
    steam_lobby_popup_last: Option<SteamLobbyPopupSnapshot>,
    steam_lobby_seen: HashMap<String, Instant>,
    steam_lobby_scroll: f32,
    steam_lobby_focus: Option<usize>,
    steam_lobby_selection: Option<SteamLobbySelection>,
    steam_lobby_icon_rect: Option<egui::Rect>,
    steam_lobby_popup_rect: Option<egui::Rect>,
    steam_lobby_watch_was_open: bool,
    start_in_tray_setting: bool,
    close_action: CloseAction,

    mode: Mode,
    transport: TransportMode,
    host_transport: TransportMode,
    join_transport: TransportMode,
    server_url: String,
    host_network: String,
    name: String,
    host_password: String,
    join_password: String,
    host_approval: bool,
    pending_join_requests: Vec<(NodeId, String)>,
    tofu: tofu::TofuStore,
    join_code: String,
    host_token: String,
    host_code: String,
    form_loading: Option<Instant>,
    form_error: Option<&'static str>,
    invalid_field: Option<FieldId>,
    focus_field: Option<FieldId>,
    paste_anim: f32,
    paste_anim_from: f32,
    paste_anim_target: f32,
    paste_anim_start: Instant,
    tab_line_x: f32,
    tab_line_w: f32,
    tab_line_from_x: f32,
    tab_line_from_w: f32,
    tab_line_to_x: f32,
    tab_line_to_w: f32,
    tab_line_start: Instant,
    tab_line_initialized: bool,
    form_panel_h: f32,
    form_panel_from: f32,
    form_panel_to: f32,
    form_panel_start: Instant,
    form_panel_initialized: bool,
    transport_anim_start: Instant,
    status_rgb: [f32; 3],
    local_server: LocalServer,
    local_server_running_last: bool,
    local_server_lan: bool,
    local_server_created: bool,
    local_server_url: String,
    server_tab_new_until: Option<Instant>,
    updater: Updater,

    active: Option<ActiveSession>,
    worker: Option<WorkerConnection>,
    worker_pending: Option<std_mpsc::Receiver<Result<WorkerConnection, String>>>,
    pending_command: Option<WorkerCommand>,
    pending_reconnect: Option<WorkerCommand>,
    auto_reconnect_at: Option<Instant>,
    auto_reconnect_attempt: u32,
    /// True when the current connection attempt is a retry of a session that
    /// was established before; such attempts keep retrying with backoff.
    reconnect_chain: bool,
    /// True for an Auto-connect launch: if the saved Steam host is unreachable,
    /// start the same network locally so another member can rejoin it later.
    auto_host_fallback: bool,
    /// Network title kept across an automatic reconnect so the header does not
    /// briefly fall back to the default name.
    reconnect_title: Option<String>,
    net_fingerprint: Option<std::net::Ipv4Addr>,
    net_check_last: Instant,
    last_command: Option<WorkerCommand>,
    last_mode: Option<Mode>,
    journal: Vec<LogEntry>,
    journal_open: bool,
    journal_popover_rect: Option<egui::Rect>,
    journal_log: egui::Vec2,
    journal_offset: f32,
    journal_stick: bool,
    journal_pending_bottom: bool,

    status_pinned: bool,
    status_popover_rect: Option<egui::Rect>,
    status_pulse_start: Option<Instant>,
    last_net_state: SessionState,
    context_menu: Option<ContextMenuState>,
    context_menu_last: Option<ContextMenuState>,
    quit_modal_open: bool,
    about_modal_open: bool,
    update_dialog_open: bool,
    copied_until: Option<Instant>,
    toast: Option<ToastState>,
    notices: Arc<Mutex<Vec<Notice>>>,
    next_notice_id: u64,
    next_session_id: u64,
    tooltip: Option<TooltipState>,
    next_tooltip: Option<TooltipCandidate>,

    members_scroll: f32,
    members_anim_from: f32,
    members_anim_to: f32,
    members_anim_start: Instant,
    members_anim_h: f32,
    focused_peer: Option<NodeId>,

    ping_tx: std_mpsc::Sender<PingResult>,
    ping_rx: std_mpsc::Receiver<PingResult>,
    /// In-flight pings; the bool marks manual pings that log their result.
    ping_inflight: HashMap<NodeId, bool>,
    bg_ping_last: Instant,
    ping_beat: Option<(NodeId, Instant)>,

    tray: Option<TrayIcon>,
    tray_actions: Option<std_mpsc::Receiver<TrayAction>>,
    tray_menu_pos: Option<(f32, f32)>,
    tray_menu_opened_at: Instant,
    tray_menu_stage: u8,
    tray_menu_force_close: bool,
}

impl LansApp {
    fn new(cc: &eframe::CreationContext<'_>, saved: AppSettings) -> Self {
        ui::configure_fonts(&cc.egui_ctx);
        let theme_setting = saved.theme;
        let resolved_theme = theme::resolve_theme(theme_setting);
        let palette = Palette::for_theme(resolved_theme);
        theme::apply_style(&cc.egui_ctx, resolved_theme, &palette);

        let language = saved.language;
        let lang = i18n::resolve_language(language);
        let host_transport = TransportMode::from_setting(saved.host_transport.as_deref());
        let join_transport = TransportMode::from_setting(saved.join_transport.as_deref());
        let transport = host_transport;
        let server_url =
            non_empty(saved.server_url.clone().unwrap_or_default()).unwrap_or_default();
        let name = non_empty(saved.host_name.clone().unwrap_or_default())
            .or_else(|| non_empty(saved.join_name.clone().unwrap_or_default()))
            .unwrap_or_default();
        let last_mode = match saved.last_mode.as_deref() {
            Some("host") => Some(Mode::Host),
            Some("join") => Some(Mode::Join),
            _ => None,
        };
        let (tray, tray_actions) = match build_tray(&cc.egui_ctx) {
            Some((tray, actions)) => (Some(tray), Some(actions)),
            None => (None, None),
        };
        let (ping_tx, ping_rx) = std_mpsc::channel();
        let mut app = Self {
            screen: Screen::Create,
            last_non_settings: Screen::Create,
            screen_anim_start: Instant::now() - Duration::from_secs(1),
            screen_anim_from: Screen::Create,
            tab_anim_start: Instant::now() - Duration::from_secs(1),
            language,
            lang,
            theme_setting,
            resolved_theme,
            theme_poll_last: Instant::now(),
            reduced_motion: theme::reduced_motion(),
            autoconnect_setting: saved.autoconnect,
            ping_interval_secs: settings::normalize_ping_interval(saved.ping_interval_secs),
            notifications_enabled: saved.notifications,
            steam_online: false,
            steam_check_last: Instant::now() - Duration::from_secs(2),
            steam_lobby_watch: None,
            steam_lobbies: Vec::new(),
            steam_lobbies_error: None,
            steam_lobbies_loaded: false,
            steam_lobbies_online: None,
            steam_lobbies_updated_at: None,
            steam_lobby_logged_error: None,
            steam_lobby_popup_open: false,
            steam_lobby_popup_last: None,
            steam_lobby_seen: HashMap::new(),
            steam_lobby_scroll: 0.0,
            steam_lobby_focus: None,
            steam_lobby_selection: None,
            steam_lobby_icon_rect: None,
            steam_lobby_popup_rect: None,
            steam_lobby_watch_was_open: false,
            start_in_tray_setting: saved.start_in_tray,
            close_action: saved.close_action,
            mode: Mode::Host,
            transport,
            host_transport,
            join_transport,
            server_url,
            host_network: saved.host_network.clone().unwrap_or_default(),
            name,
            host_password: if last_mode == Some(Mode::Host) {
                saved.saved_password.clone().unwrap_or_default()
            } else {
                String::new()
            },
            join_password: if last_mode == Some(Mode::Join) {
                saved.saved_password.clone().unwrap_or_default()
            } else {
                String::new()
            },
            host_approval: saved.host_approval,
            pending_join_requests: Vec::new(),
            tofu: tofu::TofuStore::load(),
            join_code: saved.join_code.clone().unwrap_or_default(),
            host_token: saved.host_token.clone().unwrap_or_default(),
            host_code: saved.host_code.clone().unwrap_or_default(),
            form_loading: None,
            form_error: None,
            invalid_field: None,
            focus_field: None,
            paste_anim: 1.0,
            paste_anim_from: 1.0,
            paste_anim_target: 1.0,
            paste_anim_start: Instant::now(),
            tab_line_x: 0.0,
            tab_line_w: 0.0,
            tab_line_from_x: 0.0,
            tab_line_from_w: 0.0,
            tab_line_to_x: 0.0,
            tab_line_to_w: 0.0,
            tab_line_start: Instant::now(),
            tab_line_initialized: false,
            form_panel_h: 0.0,
            form_panel_from: 0.0,
            form_panel_to: 0.0,
            form_panel_start: Instant::now(),
            form_panel_initialized: false,
            transport_anim_start: Instant::now() - Duration::from_secs(1),
            status_rgb: [112.0, 218.0, 164.0],
            local_server: LocalServer::new(),
            local_server_running_last: false,
            local_server_lan: true,
            local_server_created: saved.local_server_created,
            local_server_url: saved.local_server_url.clone().unwrap_or_default(),
            server_tab_new_until: None,
            updater: Updater::new(),
            active: None,
            worker: None,
            worker_pending: None,
            pending_command: None,
            pending_reconnect: None,
            auto_reconnect_at: None,
            auto_reconnect_attempt: 0,
            reconnect_chain: false,
            auto_host_fallback: false,
            reconnect_title: None,
            net_fingerprint: None,
            net_check_last: Instant::now(),
            last_command: None,
            last_mode,
            journal: Vec::new(),
            journal_open: false,
            journal_popover_rect: None,
            journal_log: egui::Vec2::ZERO,
            journal_offset: 0.0,
            journal_stick: true,
            journal_pending_bottom: false,
            status_pinned: false,
            status_popover_rect: None,
            status_pulse_start: None,
            last_net_state: SessionState::Stopped,
            context_menu: None,
            context_menu_last: None,
            quit_modal_open: false,
            about_modal_open: false,
            update_dialog_open: false,
            copied_until: None,
            toast: None,
            notices: Arc::new(Mutex::new(Vec::new())),
            next_notice_id: 1,
            next_session_id: 1,
            tooltip: None,
            next_tooltip: None,
            members_scroll: 0.0,
            members_anim_from: 0.0,
            members_anim_to: 0.0,
            members_anim_start: Instant::now(),
            members_anim_h: 0.0,
            focused_peer: None,
            ping_tx,
            ping_rx,
            ping_inflight: HashMap::new(),
            bg_ping_last: Instant::now(),
            ping_beat: None,
            tray,
            tray_actions,
            tray_menu_pos: None,
            tray_menu_opened_at: Instant::now(),
            tray_menu_stage: 0,
            tray_menu_force_close: false,
        };
        if saved.start_in_tray {
            if app.tray.is_some() {
                app.log("log.tray", LogLevel::Info, &[]);
                cc.egui_ctx
                    .send_viewport_cmd(egui::ViewportCommand::RequestPaintWhileHidden);
            } else {
                cc.egui_ctx
                    .send_viewport_cmd(egui::ViewportCommand::Visible(true));
            }
        }
        if app.autoconnect_setting {
            app.try_autoconnect();
        }
        if matches!(app.updater.status, UpdateStatus::Idle) {
            app.updater.start_check();
        }
        app
    }

    fn t(&self, key: &str) -> &'static str {
        i18n::tr(self.lang, key)
    }

    fn tf(&self, key: &str, args: &[(&str, &str)]) -> String {
        i18n::fmt(self.lang, key, args)
    }

    fn log(&mut self, key: &'static str, level: LogLevel, args: &[(&'static str, String)]) {
        self.journal.push(LogEntry {
            time: local_time_hms(),
            key,
            level,
            args: args.to_vec(),
        });
        if self.journal.len() > 300 {
            self.journal.remove(0);
        }
        if self.journal_stick {
            self.journal_pending_bottom = true;
        }
    }

    fn notify(&mut self, kind: NoticeKind, text: String) {
        if !self.notifications_enabled {
            return;
        }
        let now = Instant::now();
        let mut list = self.notices.lock().unwrap_or_else(|e| e.into_inner());
        list.retain(|notice| now < notice.expires);
        if let Some(existing) = list
            .iter_mut()
            .find(|notice| notice.kind == kind && notice.text == text)
        {
            existing.expires = now + NOTICE_TTL;
            return;
        }
        let id = self.next_notice_id;
        self.next_notice_id = self.next_notice_id.wrapping_add(1).max(1);
        list.push(Notice {
            id,
            kind,
            text,
            created: now,
            expires: now + NOTICE_TTL,
        });
        if list.len() > 4 {
            let overflow = list.len() - 4;
            list.drain(0..overflow);
        }
    }

    fn show_toast(&mut self, key: &'static str) {
        let now = Instant::now();
        self.toast = Some(ToastState {
            key,
            created: now,
            until: now + Duration::from_millis(1600),
        });
    }

    fn navigate(&mut self, screen: Screen) {
        if self.screen != screen {
            let previous = self.screen;
            let was_form = matches!(previous, Screen::Create | Screen::Join);
            let is_form = matches!(screen, Screen::Create | Screen::Join);
            self.screen = screen;
            if !(was_form && is_form) {
                self.screen_anim_start = Instant::now();
                self.screen_anim_from = previous;
            }
            if is_form {
                self.tab_anim_start = Instant::now();
            }
        }
        if !matches!(screen, Screen::Settings | Screen::Server) {
            self.last_non_settings = screen;
        }
        if screen != Screen::Join {
            self.steam_lobby_popup_open = false;
            self.steam_lobby_selection = None;
        }
        self.context_menu = None;
        self.journal_open = false;
        self.journal_pending_bottom = false;
        self.status_pinned = false;
        self.status_popover_rect = None;
        self.tooltip = None;
        self.next_tooltip = None;
    }

    fn session_state(&self) -> SessionState {
        if let Some(active) = &self.active {
            if !active.running {
                SessionState::Stopped
            } else if active.reconnecting {
                SessionState::Reconnecting
            } else if active.lobby.is_none() || active.adapter.is_none() {
                SessionState::Connecting
            } else if !active.peers.is_empty() && active.direct_peers == 0 {
                SessionState::Relay
            } else {
                SessionState::Running
            }
        } else if self.pending_command.is_some() {
            SessionState::Connecting
        } else {
            SessionState::Stopped
        }
    }

    fn refresh_theme(&mut self, ctx: &egui::Context) {
        let resolved = theme::resolve_theme(self.theme_setting);
        if resolved != self.resolved_theme {
            self.resolved_theme = resolved;
            let palette = Palette::for_theme(resolved);
            theme::apply_style(ctx, resolved, &palette);
            ctx.request_repaint();
        }
    }

    fn apply_language(&mut self) {
        self.lang = i18n::resolve_language(self.language);
    }

    fn transport_for_mode(&self, mode: Mode) -> TransportMode {
        match mode {
            Mode::Host => self.host_transport,
            Mode::Join => self.join_transport,
        }
    }

    fn set_transport_for_mode(&mut self, mode: Mode, transport: TransportMode) {
        match mode {
            Mode::Host => self.host_transport = transport,
            Mode::Join => self.join_transport = transport,
        }
    }

    fn current_settings(&self) -> AppSettings {
        AppSettings {
            server_url: Some(self.server_url.clone()),
            host_network: Some(self.host_network.clone()),
            host_name: Some(self.name.clone()),
            join_code: Some(self.join_code.clone()),
            join_name: Some(self.name.clone()),
            host_transport: Some(self.host_transport.as_setting().to_owned()),
            join_transport: Some(self.join_transport.as_setting().to_owned()),
            legacy_transport: None,
            host_token: Some(self.host_token.trim().to_owned()),
            host_code: Some(self.host_code.trim().to_owned()),
            last_mode: self.last_mode.map(|mode| {
                match mode {
                    Mode::Host => "host",
                    Mode::Join => "join",
                }
                .to_owned()
            }),
            host_approval: self.host_approval,
            saved_password: non_empty(match self.last_mode.unwrap_or(self.mode) {
                Mode::Host => self.host_password.clone(),
                Mode::Join => self.join_password.clone(),
            })
            .map(|password| settings::seal_secret(&password)),
            local_server_created: self.local_server_created,
            local_server_lan: self.local_server_lan,
            local_server_url: non_empty(self.local_server_url.clone()),
            language: self.language,
            theme: self.theme_setting,
            autoconnect: self.autoconnect_setting,
            ping_interval_secs: self.ping_interval_secs,
            notifications: self.notifications_enabled,
            start_in_tray: self.start_in_tray_setting,
            close_action: self.close_action,
        }
    }

    fn persist_settings(&self) {
        settings::save_settings(&self.current_settings());
    }

    fn export_diagnostics(&mut self) {
        use std::fmt::Write as _;
        let mut out = String::new();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_secs())
            .unwrap_or(0);
        let _ = writeln!(out, "LANS diagnostics");
        let _ = writeln!(out, "version: {}", env!("CARGO_PKG_VERSION"));
        let _ = writeln!(
            out,
            "os: {} / {}",
            std::env::consts::OS,
            std::env::consts::ARCH
        );
        let _ = writeln!(out, "unix_time: {now}");
        let _ = writeln!(
            out,
            "system_locale_ru: {}",
            i18n::system_locale_is_russian(std::env::var("LANG").ok().as_deref())
        );
        let _ = writeln!(out, "transport_form: {:?}", self.transport);
        let _ = writeln!(out, "mode_form: {:?}", self.mode);
        let _ = writeln!(out, "server_url: {}", self.server_url.trim());
        let _ = writeln!(
            out,
            "local_server_running: {}",
            self.local_server_running_last
        );
        let _ = writeln!(out, "language_setting: {}", self.language.as_str());
        let _ = writeln!(out, "theme_setting: {}", self.theme_setting.as_str());
        let _ = writeln!(out, "autoconnect: {}", self.autoconnect_setting);
        let _ = writeln!(out, "ping_interval_secs: {}", self.ping_interval_secs);
        let _ = writeln!(out, "close_action: {}", self.close_action.as_str());
        let _ = writeln!(out, "steam_discovery_loaded: {}", self.steam_lobbies_loaded);
        let _ = writeln!(
            out,
            "steam_discovery_online: {:?}",
            self.steam_lobbies_online
        );
        let _ = writeln!(out, "steam_discovery_lobbies: {}", self.steam_lobbies.len());
        let _ = writeln!(
            out,
            "steam_discovery_error: {}",
            self.steam_lobbies_error.is_some()
        );
        let _ = writeln!(
            out,
            "steam_discovery_age_secs: {}",
            self.steam_lobbies_updated_at
                .map(|at| at.elapsed().as_secs())
                .unwrap_or(9999)
        );
        let _ = writeln!(
            out,
            "host_token_present: {}",
            !self.host_token.trim().is_empty()
        );
        let snap = self.network_snapshot();
        let _ = writeln!(out, "session_state: {:?}", snap.state);
        let _ = writeln!(out, "session_title: {}", snap.title);
        let _ = writeln!(out, "session_transport: {:?}", snap.transport);
        let _ = writeln!(out, "session_mode: {:?}", snap.mode);
        let _ = writeln!(out, "direct_peers: {}", snap.direct_peers);
        if let Some(lobby) = &snap.lobby {
            let _ = writeln!(out, "share_code: <redacted>");
            let _ = writeln!(out, "virtual_ip: {}", lobby.virtual_ip);
            let _ = writeln!(out, "relay: {}", lobby.relay);
        }
        if let Some(adapter) = &snap.adapter {
            let _ = writeln!(out, "adapter_mtu: {}", adapter.mtu);
        }
        if let Some(own_id) = self.active.as_ref().and_then(|active| active.own_node_id) {
            let _ = writeln!(out, "own_node_id: {}", own_id);
            let _ = writeln!(out, "own_fingerprint: {}", own_id.fingerprint());
        }
        let _ = writeln!(out, "peers: {}", snap.peers.len());
        for (node, peer) in &snap.peers {
            let _ = writeln!(
                out,
                "  - {} [{}] fingerprint={} ip={} ping={:?}",
                peer.name,
                node.short(),
                node.fingerprint(),
                peer.ip.as_deref().unwrap_or("-"),
                peer.ping_ms
            );
        }
        let _ = writeln!(out, "journal ({} entries):", self.journal.len());
        let secret_code = snap
            .lobby
            .as_ref()
            .map(|lobby| lobby.share_code.clone())
            .filter(|code| !code.trim().is_empty());
        for entry in &self.journal {
            let level = match entry.level {
                LogLevel::Info => "INFO",
                LogLevel::Success => "OK",
                LogLevel::Warn => "WARN",
                LogLevel::Error => "ERROR",
            };
            let mut message = entry_message(self.lang, entry);
            if let Some(code) = &secret_code {
                message = message.replace(code.as_str(), "****");
            }
            let _ = writeln!(out, "[{}] {} {}", entry.time, level, message);
        }
        let base = settings::settings_path()
            .and_then(|path| path.parent().map(|parent| parent.to_path_buf()))
            .unwrap_or_else(std::env::temp_dir);
        let _ = std::fs::create_dir_all(&base);
        let path = base.join(format!("diagnostics-{now}.txt"));
        match std::fs::write(&path, out) {
            Ok(()) => self.log(
                "log.diagnosticsSaved",
                LogLevel::Success,
                &[("path", path.to_string_lossy().into_owned())],
            ),
            Err(err) => self.log(
                "log.diagnosticsFailed",
                LogLevel::Error,
                &[("err", err.to_string())],
            ),
        }
    }

    fn open_diagnostics_folder(&mut self) {
        let dir = settings::settings_path()
            .and_then(|path| path.parent().map(|parent| parent.to_path_buf()))
            .unwrap_or_else(std::env::temp_dir);
        let _ = std::fs::create_dir_all(&dir);
        open_folder(&dir);
    }

    fn network_snapshot(&self) -> NetworkSnapshot {
        let state = self.session_state();
        let transport = self
            .active
            .as_ref()
            .map(|active| active.transport)
            .unwrap_or(self.transport);
        let mode = self
            .active
            .as_ref()
            .map(|active| active.mode)
            .unwrap_or(self.mode);
        let own_name = self
            .active
            .as_ref()
            .map(|active| active.own_name.clone())
            .filter(|name| !name.trim().is_empty())
            .unwrap_or_else(|| self.name.trim().to_owned());
        let mut snapshot = NetworkSnapshot {
            title: self.t("network.defaultSteam").to_owned(),
            state,
            lobby: None,
            adapter: None,
            peers: Vec::new(),
            own_name,
            direct_peers: 0,
            transport,
            mode,
            has_active: self.active.is_some(),
            can_kick: false,
            host_node: self.active.as_ref().and_then(|active| active.host_node),
            awaiting_approval: self
                .active
                .as_ref()
                .is_some_and(|active| active.awaiting_approval),
        };
        if let Some(active) = &self.active {
            snapshot.host_node = active.host_node;
            snapshot.title = active
                .lobby
                .as_ref()
                .map(|lobby| lobby.network_name.clone())
                .filter(|name| !name.trim().is_empty())
                .unwrap_or_else(|| active.pending_title.clone());
            snapshot.lobby = active.lobby.clone();
            snapshot.adapter = active.adapter.clone();
            snapshot.direct_peers = active.direct_peers;
            let mut peers: Vec<(NodeId, PeerUi)> = active
                .peers
                .iter()
                .map(|(id, peer)| (*id, peer.clone()))
                .collect();
            peers.sort_by(|a, b| {
                a.1.name
                    .to_lowercase()
                    .cmp(&b.1.name.to_lowercase())
                    .then_with(|| a.0.short().cmp(&b.0.short()))
            });
            snapshot.peers = peers;
            snapshot.can_kick = active.running
                && active.mode == Mode::Host
                && (active.transport == TransportMode::Steam
                    || active
                        .lobby
                        .as_ref()
                        .is_some_and(|lobby| lobby.host_token.is_some()));
        } else if let Some(command) = &self.last_command {
            let host_name = command_host_network(command);
            if let Some(name) = host_name.filter(|name| !name.trim().is_empty()) {
                snapshot.title = name;
            }
        }
        snapshot
    }

    // -----------------------------------------------------------------------
    // Form submission / worker plumbing

    fn validate_form(
        &self,
        mode: Mode,
        transport: TransportMode,
    ) -> Result<(), (FieldId, &'static str)> {
        if transport == TransportMode::Server && self.server_url.trim().is_empty() {
            return Err((FieldId::Server, "error.serverAddress"));
        }
        if mode == Mode::Host && self.host_network.trim().is_empty() {
            return Err((FieldId::Network, "error.networkName"));
        }
        if mode == Mode::Join && self.join_code.trim().is_empty() {
            return Err((FieldId::Code, "error.inviteCode"));
        }
        if mode == Mode::Join && self.join_code.trim().chars().count() < 8 {
            return Err((FieldId::Code, "error.inviteShort"));
        }
        if self.name.trim().is_empty() {
            return Err((FieldId::Name, "error.name"));
        }
        Ok(())
    }

    fn build_command(&mut self, mode: Mode) -> WorkerCommand {
        let adapter_name = "LANS".to_owned();
        let node_name = self.name.trim().to_owned();
        match mode {
            Mode::Host => {
                let network_name = self.host_network.trim().to_owned();
                if self.transport == TransportMode::Steam {
                    if self.host_token.trim().is_empty() {
                        self.host_token = lans_client::new_steam_token_hex();
                    }
                    let password = non_empty(self.host_password.clone());
                    WorkerCommand::SteamHost {
                        session: 0,
                        network_name,
                        node_name,
                        adapter_name,
                        token: Some(self.host_token.trim().to_owned()),
                        password,
                        approve_guests: self.host_approval,
                    }
                } else {
                    let password = non_empty(self.host_password.clone());
                    WorkerCommand::Host {
                        session: 0,
                        server: self.server_url.trim().to_owned(),
                        network_name,
                        node_name,
                        password,
                        max_members: 8,
                        adapter_name,
                    }
                }
            }
            Mode::Join => {
                let code = self.join_code.trim().to_owned();
                if self.transport == TransportMode::Steam {
                    let password = non_empty(self.join_password.clone());
                    WorkerCommand::SteamJoin {
                        session: 0,
                        code,
                        node_name,
                        adapter_name,
                        password,
                    }
                } else {
                    let password = non_empty(self.join_password.clone());
                    WorkerCommand::Join {
                        session: 0,
                        server: self.server_url.trim().to_owned(),
                        code,
                        node_name,
                        password,
                        adapter_name,
                    }
                }
            }
        }
    }

    fn submit_form(&mut self) {
        if self.form_loading.is_some() {
            return;
        }
        let mode = self.mode;
        let transport = self.transport;
        if let Err((field, key)) = self.validate_form(mode, transport) {
            self.form_error = Some(key);
            self.invalid_field = Some(field);
            self.focus_field = Some(field);
            return;
        }
        self.form_error = None;
        self.invalid_field = None;
        let command = self.build_command(mode);
        self.persist_settings();
        self.log(
            if mode == Mode::Host {
                "log.creatingNetwork"
            } else {
                "log.connectingNetwork"
            },
            LogLevel::Info,
            &[],
        );
        self.form_loading = Some(Instant::now());
        self.auto_reconnect_at = None;
        self.auto_reconnect_attempt = 0;
        self.reconnect_chain = false;
        self.auto_host_fallback = false;
        self.reconnect_title = None;
        self.launch_command(command);
    }

    fn launch_command(&mut self, mut command: WorkerCommand) {
        self.stop_steam_lobby_watch();
        self.next_session_id = self.next_session_id.wrapping_add(1).max(1);
        set_command_session(&mut command, self.next_session_id);
        let mode = command_mode(&command);
        let transport = command_transport(&command);
        self.mode = mode;
        self.transport = transport;
        self.set_transport_for_mode(mode, transport);
        self.last_mode = Some(mode);
        self.last_command = Some(command.clone());
        self.persist_settings();
        if self.worker.is_none() {
            self.pending_command = Some(command);
            if self.worker_pending.is_none() {
                let (tx, rx) = std_mpsc::channel();
                self.worker_pending = Some(rx);
                self.log("log.workerStart", LogLevel::Info, &[]);
                self.log("log.uac", LogLevel::Info, &[]);
                std::thread::spawn(move || {
                    let _ = tx.send(worker::connect_worker());
                });
            }
        } else {
            self.begin_session(command);
        }
    }

    fn begin_session(&mut self, command: WorkerCommand) {
        let Some(worker) = &self.worker else {
            self.log("log.workerUnavailable", LogLevel::Error, &[]);
            self.form_error = Some("error.worker");
            self.form_loading = None;
            return;
        };
        if let Err(err) = worker.commands.send(command.clone()) {
            self.log(
                "log.workerFailed",
                LogLevel::Error,
                &[("err", err.to_string())],
            );
            self.worker = None;
            self.form_error = Some("error.worker");
            self.form_loading = None;
            return;
        }
        let mode = command_mode(&command);
        let transport = command_transport(&command);
        self.mode = mode;
        self.transport = transport;
        self.last_command = Some(command.clone());
        let own_name = command_node_name(&command);
        let title = self
            .reconnect_title
            .take()
            .filter(|name| !name.trim().is_empty())
            .or_else(|| command_host_network(&command).filter(|name| !name.trim().is_empty()))
            .unwrap_or_else(|| self.t("network.defaultSteam").to_owned());
        let session_id = command_session(&command);
        self.active = Some(ActiveSession::new(
            worker.commands.clone(),
            mode,
            transport,
            own_name,
            title,
            session_id,
        ));
        self.ping_inflight.clear();
        self.ping_beat = None;
        self.pending_join_requests.clear();
        self.bg_ping_last = Instant::now();
        self.members_scroll = 0.0;
        self.members_anim_from = 0.0;
        self.members_anim_to = 0.0;
        self.members_anim_h = 0.0;
        self.focused_peer = None;
        self.context_menu = None;
    }

    fn try_autoconnect(&mut self) {
        self.log("log.autoconnect", LogLevel::Info, &[]);
        let Some(mode) = self.last_mode else {
            self.log("log.noLastSession", LogLevel::Warn, &[]);
            return;
        };
        let transport = self.transport_for_mode(mode);
        if self.validate_form(mode, transport).is_err() {
            self.log("log.noLastSession", LogLevel::Warn, &[]);
            return;
        }
        self.mode = mode;
        self.transport = transport;
        self.auto_reconnect_attempt = 0;
        self.auto_reconnect_at = None;
        self.reconnect_chain = false;
        self.auto_host_fallback = true;
        self.reconnect_title = None;
        let command = self.build_command(mode);
        self.persist_settings();
        self.navigate(Screen::Network);
        self.launch_command(command);
    }

    fn schedule_auto_reconnect(&mut self) {
        if self.last_command.is_none() {
            return;
        }
        let delay_ms = 800u64
            .saturating_mul(1u64 << self.auto_reconnect_attempt.min(4))
            .min(12_000);
        self.auto_reconnect_attempt = self.auto_reconnect_attempt.saturating_add(1);
        self.auto_reconnect_at = Some(Instant::now() + Duration::from_millis(delay_ms));
    }

    fn poll_auto_reconnect(&mut self, ctx: &egui::Context) {
        let Some(at) = self.auto_reconnect_at else {
            return;
        };
        if self.active.as_ref().is_some_and(|active| active.running) {
            self.auto_reconnect_at = None;
            return;
        }
        let now = Instant::now();
        if now >= at {
            self.auto_reconnect_at = None;
            self.log("log.reconnecting", LogLevel::Info, &[]);
            self.retry_last_session();
        } else {
            ctx.request_repaint_after(at.saturating_duration_since(now));
        }
    }

    fn on_worker_failed(&mut self, err: String) {
        self.log("log.workerFailed", LogLevel::Error, &[("err", err)]);
        self.pending_command = None;
        if self.form_loading.is_some() {
            self.form_loading = None;
            self.form_error = Some("error.worker");
        } else if self.active.is_none() && self.screen == Screen::Network {
            self.log("log.sessionLost", LogLevel::Warn, &[]);
        }
    }

    /// Auto-connect to an unreachable Steam guest network falls back to hosting
    /// the same network (same token/name) so other members can rejoin it once
    /// they open LANS.
    fn schedule_host_fallback(&mut self, failed_mode: Mode, lower: &str) -> bool {
        let unreachable = lower.contains("did not answer")
            || lower.contains("timed out")
            || lower.contains("could not connect")
            || lower.contains("connection closed")
            || lower.contains("connection lost");
        if !self.auto_host_fallback
            || failed_mode != Mode::Join
            || self.transport != TransportMode::Steam
            || !unreachable
        {
            return false;
        }
        let Some(token_hex) = lans_client::steam_token_hex_from_code(&self.join_code) else {
            return false;
        };
        let network_name = {
            let name = self.host_network.trim();
            if name.is_empty() {
                self.t("network.defaultSteam").to_owned()
            } else {
                name.to_owned()
            }
        };
        let node_name = self.name.trim().to_owned();
        if node_name.is_empty() {
            return false;
        }
        let password =
            non_empty(self.join_password.clone()).or_else(|| non_empty(self.host_password.clone()));
        self.host_password = password.clone().unwrap_or_default();
        self.join_password = self.host_password.clone();
        self.host_token = token_hex.clone();
        self.host_network = network_name.clone();
        self.mode = Mode::Host;
        self.transport = TransportMode::Steam;
        self.last_mode = Some(Mode::Host);
        self.reconnect_title = Some(network_name.clone());
        self.auto_host_fallback = false;
        self.form_error = None;
        self.invalid_field = None;
        self.context_menu = None;
        self.pending_reconnect = Some(WorkerCommand::SteamHost {
            session: 0,
            network_name,
            node_name,
            adapter_name: "LANS".to_owned(),
            token: Some(token_hex),
            password,
            approve_guests: self.host_approval,
        });
        self.log("log.rehosting", LogLevel::Warn, &[]);
        self.persist_settings();
        true
    }

    fn retry_last_session(&mut self) {
        self.log("log.reconnecting", LogLevel::Info, &[]);
        let Some(command) = self.last_command.clone() else {
            return;
        };
        self.reconnect_chain = true;
        self.auto_host_fallback = false;
        self.reconnect_title = self.active.as_ref().and_then(|active| {
            let title = active
                .lobby
                .as_ref()
                .map(|lobby| lobby.network_name.clone())
                .filter(|name| !name.trim().is_empty())
                .unwrap_or_else(|| active.pending_title.clone());
            (!title.trim().is_empty()).then_some(title)
        });
        if let Some(active) = self.active.as_mut() {
            if active.running {
                // Wait for the old worker session to emit `Stopped` before
                // launching the replacement, otherwise the stale Stopped event
                // would be applied to the new session.
                active.request_stop();
                self.pending_reconnect = Some(command);
                return;
            }
            active.request_stop();
        }
        self.pending_reconnect = None;
        self.active = None;
        self.ping_inflight.clear();
        self.ping_beat = None;
        self.members_scroll = 0.0;
        self.context_menu = None;
        self.status_pinned = false;
        self.launch_command(command);
    }

    fn spawn_ping(&mut self, node_id: NodeId, ip: String, log_result: bool) {
        if self.ping_inflight.contains_key(&node_id) {
            return;
        }
        self.ping_inflight.insert(node_id, log_result);
        let tx = self.ping_tx.clone();
        std::thread::spawn(move || {
            let samples = ping_peer_samples(&ip);
            let _ = tx.send(PingResult { node_id, samples });
        });
    }

    fn poll_ping(&mut self, ctx: &egui::Context) {
        loop {
            match self.ping_rx.try_recv() {
                Ok(result) => {
                    let log_result = self.ping_inflight.remove(&result.node_id).unwrap_or(false);
                    let mut to_log = None;
                    let successful: Vec<u32> = result.samples.iter().filter_map(|s| *s).collect();
                    let last_ms = result.samples.iter().filter_map(|s| *s).next_back();
                    if let Some(active) = self.active.as_mut()
                        && let Some(peer) = active.peers.get_mut(&result.node_id)
                    {
                        peer.ping_ms = last_ms;
                        for sample in result.samples.iter().copied() {
                            peer.ping_history.push_back(sample);
                        }
                        while peer.ping_history.len() > 24 {
                            peer.ping_history.pop_front();
                        }
                        to_log = Some((peer.name.clone(), last_ms, successful));
                    }
                    if let Some((name, _, successful)) = to_log {
                        if !successful.is_empty() {
                            let average = successful.iter().sum::<u32>() / successful.len() as u32;
                            if log_result {
                                self.log(
                                    "log.pingOk",
                                    LogLevel::Success,
                                    &[("name", name), ("ms", average.to_string())],
                                );
                            }
                            if !self.reduced_motion {
                                self.ping_beat = Some((result.node_id, Instant::now()));
                            }
                        } else if log_result {
                            self.log("log.pingNoResponse", LogLevel::Info, &[("name", name)]);
                        }
                    }
                }
                Err(std_mpsc::TryRecvError::Empty) => break,
                Err(std_mpsc::TryRecvError::Disconnected) => break,
            }
        }

        if self.active.is_some() && self.ping_interval_secs > 0 {
            let interval = Duration::from_secs(self.ping_interval_secs as u64);
            if self.bg_ping_last.elapsed() >= interval {
                // A round starts now; if a ping is already in flight skip this
                // round instead of piling up checks.
                self.bg_ping_last = Instant::now();
                if self.ping_inflight.is_empty() {
                    let mut targets = Vec::new();
                    if let Some(active) = &self.active {
                        for (node, peer) in &active.peers {
                            if let Some(ip) = peer.ip.as_ref().filter(|ip| !ip.trim().is_empty()) {
                                targets.push((*node, ip.clone()));
                            }
                        }
                    }
                    for (node, ip) in targets {
                        self.spawn_ping(node, ip, false);
                    }
                }
            } else {
                let remaining = interval
                    .saturating_sub(self.bg_ping_last.elapsed())
                    .min(Duration::from_secs(1));
                ctx.request_repaint_after(remaining.max(Duration::from_millis(100)));
            }
        }
        if !self.ping_inflight.is_empty() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        if let Some((_, started)) = self.ping_beat {
            if started.elapsed() < Duration::from_millis(320) {
                ctx.request_repaint_after(Duration::from_millis(16));
            } else {
                self.ping_beat = None;
            }
        }
    }

    fn handle_worker_event(&mut self, event: WorkerEvent) {
        match event {
            WorkerEvent::Identity { node_id } => {
                if let Ok(node) = node_id.parse::<NodeId>()
                    && let Some(active) = self.active.as_mut()
                {
                    active.own_node_id = Some(node);
                }
            }
            WorkerEvent::Lobby {
                network_name,
                share_code,
                virtual_ip,
                relay,
                host_token,
                host_node,
            } => {
                let host_node = host_node.and_then(|node| node.parse::<NodeId>().ok());
                let mut connected_to_existing = false;
                if let Some(active) = self.active.as_mut() {
                    let first_lobby = active.lobby.is_none();
                    let joining_existing = active.mode == Mode::Join
                        || host_node
                            .is_some_and(|host| active.own_node_id.is_some_and(|own| own != host));
                    active.pending_title = network_name.clone();
                    active.awaiting_approval = false;
                    active.host_node = host_node;
                    if joining_existing {
                        active.awaiting_initial_peers = true;
                        connected_to_existing = first_lobby;
                    }
                    active.lobby = Some(LobbyDetails {
                        network_name: network_name.clone(),
                        share_code: share_code.clone(),
                        virtual_ip,
                        relay,
                        host_token,
                    });
                }
                if !network_name.trim().is_empty() && self.host_network != network_name {
                    self.host_network = network_name.clone();
                    self.persist_settings();
                }
                self.log(
                    "log.created",
                    LogLevel::Info,
                    &[("name", network_name), ("code", share_code)],
                );
                if connected_to_existing {
                    let text = self.t("notify.connected").to_owned();
                    self.notify(NoticeKind::Success, text);
                }
            }
            WorkerEvent::AdapterReady {
                name: _,
                mac,
                ip,
                mtu,
                relay,
            } => {
                let relay_label = if relay == "0.0.0.0:0" {
                    "Steam".to_owned()
                } else {
                    relay
                };
                if let Some(active) = self.active.as_mut() {
                    active.adapter = Some(AdapterInfo { mtu });
                    active.awaiting_approval = false;
                }
                self.auto_reconnect_at = None;
                self.auto_reconnect_attempt = 0;
                self.log(
                    "log.adapter",
                    LogLevel::Info,
                    &[
                        ("mac", mac),
                        ("ip", format!("{ip}/24")),
                        ("mtu", mtu.to_string()),
                        ("relay", relay_label),
                    ],
                );
            }
            WorkerEvent::PeerJoined { node_id, name, ip } => {
                let Ok(node) = node_id.parse::<NodeId>() else {
                    return;
                };
                let ip_display = ip.clone().unwrap_or_else(|| "—".to_owned());
                let initial_peer = self
                    .active
                    .as_ref()
                    .is_some_and(|active| active.awaiting_initial_peers);
                if let Some(active) = self.active.as_mut() {
                    active.peers.insert(
                        node,
                        PeerUi {
                            name: name.clone(),
                            ip: ip.clone(),
                            ping_ms: None,
                            ping_history: VecDeque::new(),
                        },
                    );
                }
                let is_new_peer = self.tofu.observe(&node.to_string(), &name);
                self.log(
                    if is_new_peer {
                        "log.newPeer"
                    } else {
                        "log.join"
                    },
                    if is_new_peer {
                        LogLevel::Warn
                    } else {
                        LogLevel::Success
                    },
                    &[
                        ("name", name.clone()),
                        ("ip", ip_display),
                        ("fingerprint", node.fingerprint()),
                    ],
                );
                if let Some(ip) = ip.filter(|value| !value.trim().is_empty()) {
                    self.spawn_ping(node, ip, false);
                }
                if !initial_peer {
                    let text = self.tf("notify.joined", &[("name", name.as_str())]);
                    self.notify(NoticeKind::Neutral, text);
                }
            }
            WorkerEvent::PeersSynced => {
                if let Some(active) = self.active.as_mut() {
                    active.awaiting_initial_peers = false;
                }
            }
            WorkerEvent::PeerLeft { node_id, name } => {
                let Ok(node) = node_id.parse::<NodeId>() else {
                    return;
                };
                let existed = self
                    .active
                    .as_mut()
                    .is_some_and(|active| active.peers.remove(&node).is_some());
                self.ping_inflight.remove(&node);
                if self.focused_peer == Some(node) {
                    self.focused_peer = None;
                }
                if self
                    .context_menu
                    .as_ref()
                    .is_some_and(|menu| menu.node_id == node)
                {
                    self.context_menu = None;
                }
                if existed {
                    self.log("log.left", LogLevel::Info, &[("name", name.clone())]);
                    let text = self.tf("notify.left", &[("name", name.as_str())]);
                    self.notify(NoticeKind::Neutral, text);
                }
            }
            WorkerEvent::DirectPath { peers } => {
                let previous = self
                    .active
                    .as_ref()
                    .map(|active| active.direct_peers)
                    .unwrap_or(0);
                if let Some(active) = self.active.as_mut() {
                    active.direct_peers = peers;
                }
                if peers > 0 && previous != peers {
                    self.log(
                        "log.p2p",
                        LogLevel::Success,
                        &[("peers", peers.to_string())],
                    );
                } else if peers == 0 && previous > 0 {
                    self.log("log.p2pLost", LogLevel::Warn, &[]);
                }
            }
            WorkerEvent::RoleChanged {
                is_host,
                share_code,
                host_name,
                host_node,
            } => {
                let host_node = host_node
                    .and_then(|node| node.parse::<NodeId>().ok())
                    .or_else(|| {
                        is_host
                            .then(|| self.active.as_ref().and_then(|active| active.own_node_id))
                            .flatten()
                    });
                let session_info = self.active.as_ref().map(|active| {
                    (
                        active.pending_title.clone(),
                        active
                            .lobby
                            .as_ref()
                            .map(|lobby| lobby.network_name.clone()),
                        active.own_name.clone(),
                    )
                });
                self.pending_join_requests.clear();
                let new_mode = if is_host { Mode::Host } else { Mode::Join };
                if let Some(active) = self.active.as_mut() {
                    active.mode = new_mode;
                    active.transport = TransportMode::Steam;
                    active.awaiting_approval = false;
                    if let Some(node) = host_node {
                        active.host_node = Some(node);
                    }
                    if let Some(lobby) = active.lobby.as_mut() {
                        lobby.share_code = share_code.clone();
                        if !is_host {
                            lobby.host_token = None;
                        }
                    }
                }
                let network_name = session_info
                    .as_ref()
                    .and_then(|(title, lobby_name, _)| {
                        lobby_name
                            .clone()
                            .filter(|name| !name.trim().is_empty())
                            .or_else(|| (!title.trim().is_empty()).then(|| title.clone()))
                    })
                    .unwrap_or_else(|| self.host_network.clone());
                let node_name = session_info
                    .as_ref()
                    .map(|(_, _, name)| name.clone())
                    .unwrap_or_else(|| self.name.clone());
                self.mode = new_mode;
                self.transport = TransportMode::Steam;
                self.set_transport_for_mode(new_mode, TransportMode::Steam);
                self.last_mode = Some(new_mode);
                if is_host {
                    // Running a promoted host must keep the same network name,
                    // token and password when the app restarts.
                    if !network_name.trim().is_empty() {
                        self.host_network = network_name.clone();
                    }
                    if self.host_password.trim().is_empty() && !self.join_password.trim().is_empty()
                    {
                        self.host_password = self.join_password.clone();
                    }
                    if let Some(token_hex) = lans_client::steam_token_hex_from_code(&share_code) {
                        self.host_token = token_hex.clone();
                        let password = non_empty(self.host_password.clone());
                        self.last_command = Some(WorkerCommand::SteamHost {
                            session: 0,
                            network_name,
                            node_name,
                            adapter_name: "LANS".to_owned(),
                            token: Some(token_hex),
                            password,
                            approve_guests: self.host_approval,
                        });
                    }
                    self.log("log.becameHost", LogLevel::Success, &[("code", share_code)]);
                } else {
                    if self.join_password.trim().is_empty() && !self.host_password.trim().is_empty()
                    {
                        self.join_password = self.host_password.clone();
                    }
                    self.join_code = share_code.clone();
                    let password = non_empty(self.join_password.clone());
                    self.last_command = Some(WorkerCommand::SteamJoin {
                        session: 0,
                        code: share_code.clone(),
                        node_name,
                        adapter_name: "LANS".to_owned(),
                        password,
                    });
                    self.log("log.hostChanged", LogLevel::Warn, &[("code", share_code)]);
                }
                self.persist_settings();
                let text = if is_host {
                    self.t("notify.becameHost").to_owned()
                } else if let Some(name) = host_name.filter(|name| !name.trim().is_empty()) {
                    self.tf("notify.hostChanged", &[("name", name.as_str())])
                } else {
                    self.t("notify.hostChangedGeneric").to_owned()
                };
                self.notify(NoticeKind::Neutral, text);
            }
            WorkerEvent::JoinRequested { node_id, name } => {
                if let Ok(node) = node_id.parse::<NodeId>()
                    && !self
                        .pending_join_requests
                        .iter()
                        .any(|(pending, _)| *pending == node)
                {
                    self.pending_join_requests.push((node, name));
                }
            }
            WorkerEvent::JoinResolved { node_id } => {
                if let Ok(node) = node_id.parse::<NodeId>() {
                    self.pending_join_requests
                        .retain(|(pending, _)| *pending != node);
                    if let Some(menu) = &self.context_menu
                        && menu.node_id == node
                        && menu.pending
                    {
                        self.context_menu = None;
                    }
                }
            }
            WorkerEvent::AwaitingApproval {
                awaiting,
                network_name,
            } => {
                let was = self
                    .active
                    .as_ref()
                    .is_some_and(|active| active.awaiting_approval);
                if let Some(active) = self.active.as_mut() {
                    active.awaiting_approval = awaiting;
                    if awaiting && !network_name.trim().is_empty() {
                        active.pending_title = network_name.clone();
                    }
                }
                if awaiting && !was {
                    self.log("log.awaitingApproval", LogLevel::Info, &[]);
                    if !network_name.trim().is_empty() {
                        self.context_menu = None;
                    }
                }
            }
            WorkerEvent::Reconnecting { reconnecting } => {
                let was = self
                    .active
                    .as_ref()
                    .is_some_and(|active| active.reconnecting);
                if let Some(active) = self.active.as_mut() {
                    active.reconnecting = reconnecting;
                }
                if reconnecting && !was {
                    let text = self.t("notify.reconnecting").to_owned();
                    self.notify(NoticeKind::Warn, text);
                } else if !reconnecting && was {
                    let text = self.t("notify.reconnected").to_owned();
                    self.notify(NoticeKind::Success, text);
                }
            }
            WorkerEvent::TransferFailed { message } => {
                self.log(
                    "log.transferFailed",
                    LogLevel::Error,
                    &[("message", message)],
                );
            }
            WorkerEvent::Warning { message } => {
                self.log("log.warning", LogLevel::Warn, &[("message", message)]);
            }
            WorkerEvent::Kicked { node_id } => {
                let Ok(node) = node_id.parse::<NodeId>() else {
                    return;
                };
                let removed = self
                    .active
                    .as_mut()
                    .and_then(|active| active.peers.remove(&node));
                self.ping_inflight.remove(&node);
                if let Some(menu) = &self.context_menu
                    && menu.node_id == node
                {
                    self.context_menu = None;
                }
                let name = removed
                    .map(|peer| peer.name)
                    .unwrap_or_else(|| node.short().to_owned());
                self.log("log.kicked", LogLevel::Warn, &[("name", name)]);
            }
            WorkerEvent::KickFailed { node_id, message } => {
                let node = node_id.parse::<NodeId>().ok();
                let name = node
                    .and_then(|node| {
                        self.active
                            .as_ref()
                            .and_then(|active| active.peers.get(&node))
                            .map(|peer| peer.name.clone())
                    })
                    .unwrap_or_else(|| {
                        node_id
                            .get(..8)
                            .map(str::to_owned)
                            .unwrap_or(node_id.clone())
                    });
                self.log(
                    "log.kickFailed",
                    LogLevel::Warn,
                    &[("name", name), ("error", message)],
                );
            }
            WorkerEvent::Error { session, message } => {
                // Ignore errors that belong to an already replaced session.
                if self
                    .active
                    .as_ref()
                    .is_none_or(|active| active.session_id != session)
                {
                    return;
                }
                self.log(
                    "log.error",
                    LogLevel::Error,
                    &[("message", message.clone())],
                );
                let lower = message.to_ascii_lowercase();
                if (lower.contains("removed by host") || lower.contains("kicked"))
                    && let Some(active) = self.active.as_mut()
                {
                    // Being removed by the host is final: do not reconnect.
                    active.reconnect_blocked = true;
                }
                let (initial, failed_mode) = {
                    let active = self.active.as_ref().expect("checked above");
                    (active.lobby.is_none(), active.mode)
                };
                if !initial || self.reconnect_chain {
                    return;
                }
                if self.schedule_host_fallback(failed_mode, &lower) {
                    return;
                }
                let mapped = if lower.contains("wrong network password")
                    || lower.contains("wrong password")
                {
                    Some(("error.wrongPassword", FieldId::Password))
                } else if lower.contains("network not found")
                    || lower.contains("invalid share code")
                    || lower.contains("invalid steam share code")
                    || lower.contains("wrong session token")
                {
                    Some(("error.inviteNotFound", FieldId::Code))
                } else if lower.contains("denied access") {
                    Some(("error.joinDenied", FieldId::Password))
                } else if lower.contains("did not approve") {
                    Some(("error.approvalTimeout", FieldId::Password))
                } else if lower.contains("network is full") {
                    Some(("error.networkFull", FieldId::Password))
                } else if lower.contains("did not answer")
                    || lower.contains("timed out")
                    || lower.contains("could not connect")
                    || lower.contains("connection closed")
                    || lower.contains("connection lost")
                {
                    if self.steam_lobby_selection.is_some() {
                        Some(("steamFriends.networkClosed", FieldId::Code))
                    } else {
                        Some(("error.hostUnreachable", FieldId::Password))
                    }
                } else {
                    None
                };
                self.active = None;
                self.pending_command = None;
                self.form_loading = None;
                self.pending_join_requests.clear();
                self.ping_inflight.clear();
                self.ping_beat = None;
                self.context_menu = None;
                self.auto_reconnect_at = None;
                self.auto_reconnect_attempt = 0;
                self.reconnect_chain = false;
                if let Some((key, field)) = mapped {
                    self.form_error = Some(key);
                    self.invalid_field = Some(field);
                } else {
                    self.form_error = Some("error.connectFailed");
                    self.invalid_field = None;
                }
                self.navigate(if failed_mode == Mode::Host {
                    Screen::Create
                } else {
                    Screen::Join
                });
            }
            WorkerEvent::Stopped { session } => {
                let Some(active) = self.active.as_mut() else {
                    return;
                };
                if active.session_id != session || !active.running {
                    return;
                }
                active.running = false;
                let intentional = active.stop_requested;
                let cancelled = active.stop_was_connecting;
                let had_lobby = active.lobby.is_some();
                let blocked = active.reconnect_blocked;
                let failed_mode = active.mode;
                active.lost = !intentional;
                self.ping_inflight.clear();
                self.ping_beat = None;
                self.pending_join_requests.clear();
                if intentional {
                    if cancelled {
                        self.log("log.cancelled", LogLevel::Warn, &[]);
                    } else {
                        self.log("log.sessionStopped", LogLevel::Info, &[]);
                    }
                } else {
                    self.log("log.sessionLost", LogLevel::Warn, &[]);
                }
                if let Some(command) = self.pending_reconnect.take() {
                    self.active = None;
                    self.ping_inflight.clear();
                    self.ping_beat = None;
                    self.members_scroll = 0.0;
                    self.context_menu = None;
                    self.status_pinned = false;
                    self.reconnect_chain = true;
                    self.launch_command(command);
                    return;
                }
                if !intentional {
                    if (had_lobby || self.reconnect_chain) && !blocked {
                        self.schedule_auto_reconnect();
                    } else if !had_lobby && !self.reconnect_chain {
                        // The very first connection failed before a session was
                        // established: return to the form instead of looping.
                        self.active = None;
                        self.form_loading = None;
                        self.context_menu = None;
                        self.auto_reconnect_at = None;
                        self.auto_reconnect_attempt = 0;
                        if self.form_error.is_none() {
                            self.form_error = Some("error.connectFailed");
                        }
                        self.navigate(if failed_mode == Mode::Host {
                            Screen::Create
                        } else {
                            Screen::Join
                        });
                    } else if blocked {
                        self.auto_reconnect_at = None;
                        self.auto_reconnect_attempt = 0;
                        self.reconnect_chain = false;
                    }
                }
            }
            WorkerEvent::Disconnected => {
                self.pending_reconnect = None;
                self.worker = None;
                self.pending_join_requests.clear();
                let active_state = self.active.as_ref().map(|active| {
                    (
                        active.running,
                        active.lobby.is_some(),
                        active.reconnect_blocked,
                        active.mode,
                    )
                });
                let Some((was_running, had_lobby, blocked, failed_mode)) = active_state else {
                    if self.pending_command.is_some() {
                        self.on_worker_failed("helper disconnected".to_owned());
                    } else {
                        self.log("log.workerDisconnected", LogLevel::Info, &[]);
                    }
                    return;
                };
                if !was_running {
                    if self.active.is_none() && self.pending_command.is_some() {
                        self.on_worker_failed("helper disconnected".to_owned());
                    } else if self.active.is_none() {
                        self.log("log.workerDisconnected", LogLevel::Info, &[]);
                    }
                    return;
                }
                if let Some(active) = self.active.as_mut() {
                    active.running = false;
                    active.lost = true;
                }
                self.ping_inflight.clear();
                self.log("log.workerDisconnected", LogLevel::Error, &[]);
                self.log("log.sessionLost", LogLevel::Warn, &[]);
                if (had_lobby || self.reconnect_chain) && !blocked {
                    self.schedule_auto_reconnect();
                } else if !had_lobby && !self.reconnect_chain {
                    self.active = None;
                    self.form_loading = None;
                    self.auto_reconnect_at = None;
                    self.auto_reconnect_attempt = 0;
                    if self.form_error.is_none() {
                        self.form_error = Some("error.connectFailed");
                    }
                    self.navigate(if failed_mode == Mode::Host {
                        Screen::Create
                    } else {
                        Screen::Join
                    });
                } else {
                    self.auto_reconnect_at = None;
                    self.auto_reconnect_attempt = 0;
                    self.reconnect_chain = false;
                }
            }
        }
    }

    fn poll_worker(&mut self, ctx: &egui::Context) {
        let pending_result = self
            .worker_pending
            .as_ref()
            .and_then(|rx| match rx.try_recv() {
                Ok(result) => Some(result),
                Err(std_mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(80));
                    None
                }
                Err(std_mpsc::TryRecvError::Disconnected) => {
                    Some(Err("helper startup thread stopped".to_owned()))
                }
            });
        match pending_result {
            Some(Ok(connection)) => {
                self.worker_pending = None;
                self.worker = Some(connection);
                if let Some(command) = self.pending_command.take() {
                    self.begin_session(command);
                }
                ctx.request_repaint();
            }
            Some(Err(err)) => {
                self.worker_pending = None;
                self.on_worker_failed(err);
            }
            None => {}
        }

        let mut events = Vec::new();
        if let Some(worker) = &self.worker {
            while let Ok(event) = worker.events.try_recv() {
                events.push(event);
            }
        }
        for event in events {
            self.handle_worker_event(event);
        }
        // Worker died and reader thread closed the channel.
        if let Some(worker) = &self.worker
            && matches!(
                worker.events.try_recv(),
                Err(std_mpsc::TryRecvError::Disconnected)
            )
        {
            self.handle_worker_event(WorkerEvent::Disconnected);
        }
    }

    fn poll_local_server(&mut self) {
        let running = self.local_server.is_running();
        if self.local_server_running_last && !running {
            self.log("log.localServerExited", LogLevel::Warn, &[]);
            self.form_error = Some("error.localServer");
            self.stop_session_if_local_server();
        }
        self.local_server_running_last = running;
    }

    fn process_tray_events(&mut self, ctx: &egui::Context) {
        let Some(actions) = &self.tray_actions else {
            return;
        };
        while let Ok(action) = actions.try_recv() {
            match action {
                TrayAction::Show => {
                    if self.tray_menu_pos.is_some() {
                        self.tray_menu_force_close = true;
                    }
                    ctx.request_repaint();
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                TrayAction::Menu { x, y } => {
                    if self.tray_menu_pos.is_some() {
                        self.tray_menu_force_close = true;
                        ctx.request_repaint();
                    } else {
                        let ppp = ctx.input(|input| {
                            input
                                .viewport()
                                .native_pixels_per_point
                                .unwrap_or_else(|| ctx.pixels_per_point())
                        });
                        self.tray_menu_pos = Some((x / ppp, y / ppp));
                        self.tray_menu_opened_at = Instant::now();
                        self.tray_menu_stage = 1;
                        ctx.request_repaint();
                    }
                }
            }
        }
    }

    #[cfg(windows)]
    fn poll_show_event(&mut self, ctx: &egui::Context) {
        use std::sync::atomic::Ordering;
        use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
        use windows_sys::Win32::System::Threading::WaitForSingleObject;

        let handle = SHOW_EVENT.load(Ordering::Relaxed);
        if handle == 0 {
            return;
        }
        let signaled =
            unsafe { WaitForSingleObject(handle as *mut core::ffi::c_void, 0) } == WAIT_OBJECT_0;
        if !signaled {
            return;
        }
        if self.tray_menu_pos.is_some() {
            self.tray_menu_force_close = true;
        }
        ctx.request_repaint();
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
    }

    fn handle_close_request(&mut self, ctx: &egui::Context) {
        if self.close_action == CloseAction::Tray && self.tray.is_some() {
            self.log("log.tray", LogLevel::Info, &[]);
            self.persist_settings();
            self.toast = None;
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaintWhileHidden);
            ctx.request_repaint();
        } else if !self.quit_modal_open {
            self.quit_modal_open = true;
            self.context_menu = None;
            self.journal_open = false;
            self.status_pinned = false;
            ctx.request_repaint();
        }
    }

    fn quit_immediately(&mut self) -> ! {
        self.persist_settings();
        if let Some(active) = self.active.as_mut() {
            active.request_stop();
        }
        if let Some(worker) = &self.worker {
            let _ = worker.commands.send(WorkerCommand::Stop);
        }
        self.worker = None;
        self.active = None;
        self.local_server.stop();
        self.tray = None;
        std::process::exit(0);
    }

    fn tick(&mut self, ctx: &egui::Context, window_rect: egui::Rect) {
        self.poll_local_server();
        let server_tab_available = self.local_server_running_last || self.active.is_none();
        if self.screen == Screen::Server && !server_tab_available {
            let target = if self.active.is_some() {
                Screen::Network
            } else {
                self.last_non_settings
            };
            self.navigate(target);
            self.server_tab_new_until = None;
        }
        self.poll_auto_reconnect(ctx);
        if self.net_check_last.elapsed() >= Duration::from_secs(2) {
            self.net_check_last = Instant::now();
            if let Some(current) = default_local_ipv4() {
                if let Some(previous) = self.net_fingerprint
                    && previous != current
                    && self.pending_reconnect.is_none()
                    && self
                        .active
                        .as_ref()
                        .is_some_and(|active| active.running && !active.stop_requested)
                {
                    self.log(
                        "log.networkChanged",
                        LogLevel::Warn,
                        &[("from", previous.to_string()), ("to", current.to_string())],
                    );
                    self.retry_last_session();
                }
                self.net_fingerprint = Some(current);
            }
        }
        if self.steam_check_last.elapsed() >= Duration::from_secs(1) {
            self.steam_check_last = Instant::now();
            self.steam_online = steam_is_logged_in();
        }

        // System theme changes while in "System" mode.
        if self.theme_setting == ThemeSetting::System {
            if self.theme_poll_last.elapsed() >= Duration::from_millis(800) {
                self.theme_poll_last = Instant::now();
                let resolved = theme::system_theme();
                if resolved != self.resolved_theme {
                    self.resolved_theme = resolved;
                    let palette = Palette::for_theme(resolved);
                    theme::apply_style(ctx, resolved, &palette);
                    ctx.request_repaint();
                }
            }
            ctx.request_repaint_after(Duration::from_millis(800));
        }

        // Transition from the loading form button to the network screen once
        // the helper accepted the session (keep the spinner visible briefly).
        if let Some(started) = self.form_loading {
            if matches!(self.screen, Screen::Create | Screen::Join)
                && self.active.is_some()
                && started.elapsed() >= Duration::from_millis(450)
            {
                self.form_loading = None;
                self.navigate(Screen::Network);
                self.members_anim_from = 0.0;
                self.members_anim_to = 0.0;
                self.members_anim_h = 0.0;
                ctx.request_repaint();
            } else {
                ctx.request_repaint_after(Duration::from_millis(16));
            }
        }

        if let Some(until) = self.copied_until {
            if Instant::now() >= until {
                self.copied_until = None;
            } else {
                ctx.request_repaint_after(Duration::from_millis(50));
            }
        }
        if let Some(toast) = &self.toast {
            if Instant::now() >= toast.until {
                self.toast = None;
            } else {
                ctx.request_repaint_after(Duration::from_millis(50));
            }
        }

        // Context menu outside click / copy feedback.
        if let Some(menu) = self.context_menu.as_mut()
            && let Some(copied_until) = menu.copied_until
            && Instant::now() >= copied_until
        {
            self.context_menu = None;
        }
        if self.context_menu.is_some() {
            let escape = ctx.input(|i| i.key_pressed(egui::Key::Escape));
            if escape {
                self.context_menu = None;
            } else if let Some(menu) = &self.context_menu {
                let click = ctx.input(|i| {
                    i.pointer
                        .any_click()
                        .then(|| i.pointer.interact_pos())
                        .flatten()
                });
                if let (Some(pos), Some(rect)) = (click, menu.rect)
                    && !rect.contains(pos)
                {
                    self.context_menu = None;
                }
            }
        }

        // Journal popover outside click.
        if self.journal_open {
            let escape = ctx.input(|i| i.key_pressed(egui::Key::Escape));
            if escape {
                self.journal_open = false;
            } else {
                let click = ctx.input(|i| {
                    i.pointer
                        .any_click()
                        .then(|| i.pointer.interact_pos())
                        .flatten()
                });
                if let Some(pos) = click {
                    let journal_btn = self.journal_button_rect(window_rect);
                    let inside_popover = self
                        .journal_popover_rect
                        .is_some_and(|rect| rect.contains(pos));
                    let inside_button = journal_btn.is_some_and(|rect| rect.contains(pos));
                    if !inside_popover && !inside_button {
                        self.journal_open = false;
                    }
                }
            }
        }

        // Status popover pinned outside click is handled in render_network so
        // clicking the dot toggles correctly. Escape closes overlays globally.
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            if self.about_modal_open {
                self.about_modal_open = false;
            } else if self.quit_modal_open {
                self.quit_modal_open = false;
            } else {
                if self.context_menu.is_some() {
                    self.context_menu = None;
                }
                if self.journal_open {
                    self.journal_open = false;
                }
                if self.status_pinned {
                    self.status_pinned = false;
                }
            }
        }
    }

    fn journal_button_rect(&self, window_rect: egui::Rect) -> Option<egui::Rect> {
        let content = content_rect(window_rect);
        let topbar = egui::Rect::from_min_size(
            egui::pos2(content.left(), content.top()),
            egui::vec2(content.width(), TOPBAR_H),
        );
        match self.screen {
            Screen::Network => Some(egui::Rect::from_min_size(
                egui::pos2(content.right() - 108.0, topbar.center().y - 18.0),
                egui::vec2(36.0, 36.0),
            )),
            Screen::Server => Some(egui::Rect::from_min_size(
                egui::pos2(content.right() - 72.0, topbar.center().y - 18.0),
                egui::vec2(36.0, 36.0),
            )),
            _ => None,
        }
    }

    // -----------------------------------------------------------------------
    // Frame rendering

    fn render_window(&mut self, ui: &mut egui::Ui, palette: &Palette) {
        let window_rect = ui.max_rect();
        let painter = ui.painter().clone();
        painter.rect_filled(window_rect, 0.0, palette.window);

        self.render_titlebar(ui, window_rect, palette);

        let content = content_rect(window_rect);
        let duration = match self.screen {
            Screen::Network => 0.24,
            Screen::Settings | Screen::Server => 0.22,
            Screen::Create | Screen::Join => 0.18,
        };
        let elapsed = if self.reduced_motion {
            duration
        } else {
            self.screen_anim_start.elapsed().as_secs_f32()
        };
        let progress = (elapsed / duration).clamp(0.0, 1.0);
        let ease = 1.0 - (1.0 - progress).powi(3);
        let animate = progress < 1.0;
        let remaining = 1.0 - ease;
        let offset = if self.reduced_motion {
            egui::vec2(0.0, 0.0)
        } else {
            match self.screen {
                Screen::Network => egui::vec2(-16.0 * remaining, 0.0),
                Screen::Settings => egui::vec2(18.0 * remaining, 0.0),
                Screen::Server => {
                    if self.screen_anim_from == Screen::Settings {
                        egui::vec2(-16.0 * remaining, 0.0)
                    } else {
                        egui::vec2(16.0 * remaining, 0.0)
                    }
                }
                Screen::Create | Screen::Join => {
                    if matches!(
                        self.screen_anim_from,
                        Screen::Settings | Screen::Network | Screen::Server
                    ) {
                        egui::vec2(-16.0 * remaining, 0.0)
                    } else {
                        egui::vec2(0.0, 0.0)
                    }
                }
            }
        };
        if animate {
            ui.multiply_opacity(ease.max(0.01));
        }
        let transform = egui::emath::TSTransform::from_translation(offset);
        ui.with_visual_transform(transform, |ui| match self.screen {
            Screen::Network => self.render_network(ui, content, palette),
            Screen::Create | Screen::Join => self.render_form(ui, content, palette),
            Screen::Settings => self.render_settings(ui, content, palette),
            Screen::Server => self.render_server(ui, content, palette),
        });
        if animate {
            ui.set_opacity(1.0);
            ui.ctx().request_repaint_after(Duration::from_millis(16));
        }

        self.render_journal_popover(ui.ctx(), window_rect, palette);
        self.render_context_menu(ui.ctx(), window_rect, palette);
        self.render_about_modal(ui.ctx(), window_rect, palette);
        self.render_update_dialog(ui.ctx(), window_rect, palette);
        self.render_quit_modal(ui.ctx(), window_rect, palette);
        self.render_toast(ui.ctx(), window_rect, palette);
        self.render_tooltip(ui.ctx(), window_rect, palette);
    }

    fn render_titlebar(&mut self, ui: &mut egui::Ui, window_rect: egui::Rect, palette: &Palette) {
        let titlebar =
            egui::Rect::from_min_size(window_rect.min, egui::vec2(window_rect.width(), TITLEBAR_H));
        let painter = ui.painter().clone();
        painter.rect_filled(titlebar, 0.0, palette.titlebar);
        painter.line_segment(
            [
                egui::pos2(titlebar.left(), titlebar.bottom()),
                egui::pos2(titlebar.right(), titlebar.bottom()),
            ],
            egui::Stroke::new(1.0, palette.titlebar_border),
        );

        // App title: "LAN" + accent pixel S mark.
        let title_font = bold_font(12.0);
        let title_pos = egui::pos2(titlebar.left() + 16.0, titlebar.center().y);
        painter.text(
            title_pos,
            egui::Align2::LEFT_CENTER,
            "LAN",
            title_font.clone(),
            palette.title_text,
        );
        let lan_w = text_width(&painter, "LAN", title_font);
        ui::paint_logo_s(
            &painter,
            egui::pos2(title_pos.x + lan_w + 0.5, titlebar.center().y - 5.5),
            11.0,
            palette.accent,
        );

        // Window controls (settings gear, minimize, close).
        let button_w = 34.0;
        let button_h = 28.0;
        let gap = 2.0;
        let right = titlebar.right() - 10.0;
        let close_rect = egui::Rect::from_min_size(
            egui::pos2(right - button_w, titlebar.center().y - button_h / 2.0),
            egui::vec2(button_w, button_h),
        );
        let min_rect = egui::Rect::from_min_size(
            egui::pos2(close_rect.left() - gap - button_w, close_rect.top()),
            egui::vec2(button_w, button_h),
        );
        let gear_rect = egui::Rect::from_min_size(
            egui::pos2(min_rect.left() - gap - button_w, close_rect.top()),
            egui::vec2(button_w, button_h),
        );
        let show_server_tab = self.local_server_running_last || self.active.is_none();
        let server_rect = egui::Rect::from_min_size(
            egui::pos2(gear_rect.left() - gap - button_w, close_rect.top()),
            egui::vec2(button_w, button_h),
        );

        // Drag area (everything left of the controls).
        let drag_right = if show_server_tab {
            server_rect.left()
        } else {
            gear_rect.left()
        };
        let drag_rect = egui::Rect::from_min_max(
            titlebar.min,
            egui::pos2(drag_right - 6.0, titlebar.bottom()),
        );
        let drag_resp = ui.interact(
            drag_rect,
            ui.scope_id().with("titlebar_drag"),
            egui::Sense::click_and_drag(),
        );
        let pressed_on_titlebar = ui.input(|i| i.pointer.primary_pressed())
            && ui
                .ctx()
                .pointer_interact_pos()
                .is_some_and(|pos| drag_rect.contains(pos));
        if pressed_on_titlebar || drag_resp.drag_started() {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::StartDrag);
        }

        let settings_active = self.screen == Screen::Settings;
        let hover_bg = palette.hover_tint;
        let draw_window_button = |ui: &mut egui::Ui,
                                  rect: egui::Rect,
                                  id: &'static str,
                                  icon: Icon,
                                  color: egui::Color32,
                                  active: bool,
                                  is_new: bool|
         -> egui::Response {
            let resp = ui.interact(rect, ui.scope_id().with(id), egui::Sense::click());
            let p = ui.painter();
            if active || is_new {
                p.rect_filled(rect, rounded(7.0), palette.accent_bg);
            } else if resp.hovered() {
                p.rect_filled(rect, rounded(7.0), hover_bg);
            }
            if is_new {
                p.rect_stroke(
                    rect.shrink(1.0),
                    rounded(6.0),
                    egui::Stroke::new(1.0, with_opacity(palette.accent, 0.45)),
                    egui::StrokeKind::Inside,
                );
                p.circle_filled(
                    egui::pos2(rect.right() - 6.0, rect.top() + 6.5),
                    2.0,
                    palette.accent,
                );
            }
            let icon_color = if active || is_new {
                palette.accent
            } else if resp.hovered() {
                palette.text
            } else {
                color
            };
            let icon_rect = egui::Rect::from_center_size(rect.center(), egui::Vec2::splat(15.0));
            paint_icon(p, icon, icon_rect, icon_color, 1.65);
            resp
        };

        if show_server_tab {
            let now = Instant::now();
            let is_new = self.server_tab_new_until.is_some_and(|until| now < until);
            if let Some(until) = self.server_tab_new_until {
                if now < until {
                    ui.ctx()
                        .request_repaint_after(until.saturating_duration_since(now));
                } else {
                    self.server_tab_new_until = None;
                }
            }
            let server_active = self.screen == Screen::Server;
            let server_btn = draw_window_button(
                ui,
                server_rect,
                "titlebar_server",
                Icon::Server,
                palette.window_control,
                server_active,
                is_new,
            );
            if server_btn.clicked() {
                if self.screen == Screen::Server {
                    let target = if self.active.is_some() {
                        Screen::Network
                    } else {
                        self.last_non_settings
                    };
                    self.navigate(target);
                } else {
                    self.navigate(Screen::Server);
                    self.server_tab_new_until = None;
                }
            }
        }
        let gear = draw_window_button(
            ui,
            gear_rect,
            "titlebar_settings",
            Icon::Settings,
            palette.window_control,
            settings_active,
            false,
        );
        if gear.clicked() {
            if self.screen == Screen::Settings {
                let target = self.last_non_settings;
                self.navigate(target);
            } else {
                self.navigate(Screen::Settings);
            }
        }
        let minimize = draw_window_button(
            ui,
            min_rect,
            "titlebar_minimize",
            Icon::Minimize,
            palette.window_control,
            false,
            false,
        );
        if minimize.clicked() {
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }
        let close = draw_window_button(
            ui,
            close_rect,
            "titlebar_close",
            Icon::Close,
            palette.window_close,
            false,
            false,
        );
        if close.clicked() {
            self.handle_close_request(ui.ctx());
        }
    }

    fn set_tooltip(&mut self, key: &'static str, text: &str, anchor: egui::Rect) {
        if self.quit_modal_open
            || self.context_menu.is_some()
            || (self.about_modal_open && key != "diag_folder")
        {
            return;
        }
        self.next_tooltip = Some(TooltipCandidate {
            key,
            text: text.to_owned(),
            anchor,
        });
    }

    // -----------------------------------------------------------------------
    // Network screen

    fn render_network(&mut self, ui: &mut egui::Ui, content: egui::Rect, palette: &Palette) {
        let snap = self.network_snapshot();
        let pending_rows: Vec<(NodeId, String)> = self
            .pending_join_requests
            .iter()
            .filter(|(node, _)| !snap.peers.iter().any(|(peer, _)| peer == node))
            .cloned()
            .collect();
        let now = Instant::now();
        if snap.state != self.last_net_state {
            if snap.state == SessionState::Running && !self.reduced_motion {
                self.status_pulse_start = Some(now);
            }
            self.last_net_state = snap.state;
        }
        let painter = ui.painter().clone();
        let topbar = egui::Rect::from_min_size(
            egui::pos2(content.left(), content.top()),
            egui::vec2(content.width(), TOPBAR_H),
        );
        let group_w = 4.0 * 36.0;
        let group_rect = egui::Rect::from_min_size(
            egui::pos2(content.right() - group_w, topbar.center().y - 18.0),
            egui::vec2(group_w, 36.0),
        );
        let segment = |index: usize| {
            egui::Rect::from_min_size(
                egui::pos2(group_rect.left() + index as f32 * 36.0, group_rect.top()),
                egui::vec2(36.0, 36.0),
            )
        };
        let copy_rect = segment(0);
        let journal_rect = segment(1);
        let retry_rect = segment(2);
        let leave_rect = segment(3);

        // Title + status dot.
        let first_action_left = group_rect.left();
        let title_font = bold_font(23.0);
        let max_title_w = (first_action_left - 12.0 - 22.0 - 12.0 - content.left()).max(40.0);
        let title = ui::ellipsize(&painter, &snap.title, title_font.clone(), max_title_w);
        let title_rect = painter.text(
            egui::pos2(content.left(), topbar.center().y),
            egui::Align2::LEFT_CENTER,
            &title,
            title_font.clone(),
            palette.text,
        );
        let dot_center = egui::pos2(title_rect.right() + 12.0 + 11.0, topbar.center().y);
        let dot_btn_rect = egui::Rect::from_center_size(dot_center, egui::Vec2::splat(22.0));
        let dot_resp = ui.interact(
            dot_btn_rect,
            ui.scope_id().with("status_dot"),
            egui::Sense::click(),
        );
        if dot_resp.clicked() {
            self.status_pinned = !self.status_pinned;
        }

        let pointer = ui.input(|input| input.pointer.hover_pos());
        let hover_dot = pointer.is_some_and(|pos| dot_btn_rect.contains(pos));
        let hover_pop = pointer.is_some_and(|pos| {
            self.status_popover_rect.is_some_and(|rect| {
                rect.contains(pos)
                    || (pos.x >= rect.left()
                        && pos.x <= rect.right()
                        && pos.y >= dot_btn_rect.top()
                        && pos.y <= rect.bottom())
            })
        });
        let show_status_popover = self.status_pinned || hover_dot || hover_pop;
        if self.status_pinned {
            let click_outside =
                ui.input(|input| input.pointer.any_click() && !hover_dot && !hover_pop);
            if click_outside {
                self.status_pinned = false;
            }
        }

        // Status dot colors (smooth transition between states) and pulse.
        let target_rgb = match snap.state {
            SessionState::Running => palette.success,
            SessionState::Connecting | SessionState::Reconnecting | SessionState::Relay => {
                palette.amber
            }
            SessionState::Stopped => palette.danger,
        };
        let target_rgb = [
            f32::from(target_rgb.r()),
            f32::from(target_rgb.g()),
            f32::from(target_rgb.b()),
        ];
        let factor = if self.reduced_motion { 1.0 } else { 0.22 };
        let mut settled = true;
        for (current, target) in self.status_rgb.iter_mut().zip(target_rgb) {
            let delta = target - *current;
            if delta.abs() > 0.8 {
                settled = false;
            }
            *current += delta * factor;
            if (target - *current).abs() <= 0.5 {
                *current = target;
            }
        }
        if !settled && !self.reduced_motion {
            ui.ctx().request_repaint_after(Duration::from_millis(16));
        }
        let state_color = egui::Color32::from_rgb(
            self.status_rgb[0].round().clamp(0.0, 255.0) as u8,
            self.status_rgb[1].round().clamp(0.0, 255.0) as u8,
            self.status_rgb[2].round().clamp(0.0, 255.0) as u8,
        );
        if let Some(start) = self.status_pulse_start {
            let elapsed = now.saturating_duration_since(start).as_secs_f32();
            let duration = 0.5;
            if elapsed >= duration || self.reduced_motion {
                self.status_pulse_start = None;
            } else {
                let t = elapsed / duration;
                let ease = 1.0 - (1.0 - t).powi(3);
                let radius = 5.0 + 15.0 * ease;
                let alpha = (1.0 - t).powi(2) * 0.55;
                painter.circle_stroke(
                    dot_center,
                    radius,
                    egui::Stroke::new(1.6, with_opacity(state_color, alpha)),
                );
                ui.ctx().request_repaint_after(Duration::from_millis(16));
            }
        }
        let hover_scale = if dot_resp.hovered() { 1.15 } else { 1.0 };
        let pulsing = matches!(
            snap.state,
            SessionState::Connecting | SessionState::Reconnecting
        );
        let pulse = if pulsing {
            if self.reduced_motion {
                1.0
            } else {
                let time = now.duration_since(self.screen_anim_start).as_secs_f32();
                let wave = (time * std::f32::consts::TAU / 1.1).sin() * 0.5 + 0.5;
                0.8 + 0.2 * wave
            }
        } else {
            1.0
        };
        let dot_radius = 5.0 * hover_scale * pulse;
        if pulsing {
            let wave = if self.reduced_motion {
                0.5
            } else {
                let time = now.duration_since(self.screen_anim_start).as_secs_f32();
                (time * std::f32::consts::TAU / 1.1).sin() * 0.5 + 0.5
            };
            painter.circle_filled(
                dot_center,
                dot_radius,
                with_opacity(state_color, 0.45 + 0.55 * wave),
            );
            if !self.reduced_motion {
                ui.ctx().request_repaint_after(Duration::from_millis(16));
            }
        } else {
            painter.circle_filled(dot_center, dot_radius, state_color);
        }

        // Header actions: bare icon segments with hover highlight (no container bubble).
        let can_copy = snap
            .lobby
            .as_ref()
            .is_some_and(|lobby| !lobby.share_code.trim().is_empty())
            && matches!(
                snap.state,
                SessionState::Running | SessionState::Relay | SessionState::Reconnecting
            );
        let copied = self.copied_until.is_some_and(|until| now < until);
        let retry_resp = ui::paint_icon_segment(
            ui,
            retry_rect,
            "retry",
            Icon::Retry,
            false,
            self.last_command.is_some(),
            palette,
        );
        if retry_resp.clicked() {
            self.retry_last_session();
        }
        let leave_resp = ui::paint_icon_segment(
            ui,
            leave_rect,
            "leave_network",
            Icon::Leave,
            false,
            true,
            palette,
        );
        if leave_resp.clicked() {
            self.leave_network();
            return;
        }
        let journal_resp = ui::paint_icon_segment(
            ui,
            journal_rect,
            "journal_toggle",
            Icon::Journal,
            self.journal_open,
            true,
            palette,
        );
        if journal_resp.clicked() {
            self.journal_open = !self.journal_open;
            if self.journal_open {
                self.journal_stick = true;
                self.journal_pending_bottom = true;
                self.status_pinned = false;
                self.context_menu = None;
            }
        }
        let copy_resp = ui::paint_icon_segment(
            ui,
            copy_rect,
            "copy_code",
            if copied { Icon::Check } else { Icon::Copy },
            copied,
            can_copy,
            palette,
        );
        if copy_resp.clicked()
            && let Some(code) = snap.lobby.as_ref().map(|lobby| lobby.share_code.clone())
        {
            ui.ctx().copy_text(code);
            self.log("log.codeCopied", LogLevel::Success, &[]);
            self.copied_until = Some(Instant::now() + Duration::from_millis(1500));
            ui.ctx().request_repaint_after(Duration::from_millis(50));
        }

        // Divider.
        let divider_y = topbar.bottom() + 22.0;
        ui::horizontal_line(
            &painter,
            content.left(),
            content.right(),
            divider_y,
            palette.border,
        );
        let section_top = divider_y + 1.0 + 18.0;
        let heading_font = bold_font(13.0);
        painter.text(
            egui::pos2(content.left(), section_top + 8.5),
            egui::Align2::LEFT_CENTER,
            self.t("participants"),
            heading_font.clone(),
            palette.text,
        );
        if snap.state != SessionState::Connecting {
            let heading_w = text_width(&painter, self.t("participants"), heading_font);
            let count = (snap.peers.len() + 1 + pending_rows.len()).to_string();
            painter.text(
                egui::pos2(content.left() + heading_w + 8.0, section_top + 9.5),
                egui::Align2::LEFT_CENTER,
                count,
                font(11.5),
                palette.muted,
            );
        }

        let members_top = section_top + 17.0 + 10.0;
        let members_left = content.left();
        let members_width = content.width();
        let connecting = snap.state == SessionState::Connecting;
        let row_count = if connecting {
            0
        } else {
            snap.peers.len() + 1 + pending_rows.len()
        };
        let content_inner_h = if connecting {
            MEMBER_ROW_H
        } else if row_count == 0 {
            0.0
        } else {
            row_count as f32 * MEMBER_ROW_H + (row_count.saturating_sub(1)) as f32
        };
        let target_h = if connecting {
            MEMBER_ROW_H
        } else {
            content_inner_h.min(MEMBERS_MAX_H)
        };
        if self.reduced_motion {
            self.members_anim_from = target_h;
            self.members_anim_to = target_h;
            self.members_anim_start = now;
            self.members_anim_h = target_h;
        } else if (self.members_anim_to - target_h).abs() > 0.01 {
            self.members_anim_from = current_members_height(self);
            self.members_anim_to = target_h;
            self.members_anim_start = now;
        }
        let anim_t = if self.reduced_motion {
            1.0
        } else {
            (now.duration_since(self.members_anim_start).as_secs_f32() / MEMBERS_ANIM)
                .clamp(0.0, 1.0)
        };
        if anim_t < 1.0 {
            let eased = 1.0 - (1.0 - anim_t).powi(3);
            self.members_anim_h =
                self.members_anim_from + (self.members_anim_to - self.members_anim_from) * eased;
            ui.ctx().request_repaint_after(Duration::from_millis(16));
        } else {
            self.members_anim_h = target_h;
        }
        let block_h = self.members_anim_h.max(0.0);
        let block_rect = egui::Rect::from_min_size(
            egui::pos2(members_left, members_top),
            egui::vec2(members_width, block_h),
        );
        let inner_clip = block_rect;
        if inner_clip.height() > 0.5 {
            let clip_painter = painter.with_clip_rect(inner_clip);
            if connecting {
                let center_y = block_rect.top() + MEMBER_ROW_H / 2.0;
                let spinner_center = egui::pos2(block_rect.left() + FORM_PAD_X + 7.0, center_y);
                let time = ui.input(|input| input.time);
                ui::paint_spinner(
                    &clip_painter,
                    spinner_center,
                    6.0,
                    time,
                    with_opacity(palette.muted, 0.22),
                    palette.accent,
                );
                let loading_text = if snap.awaiting_approval {
                    self.t("loading.awaitingApproval")
                } else {
                    self.t("loading.row")
                };
                clip_painter.text(
                    egui::pos2(spinner_center.x + 7.0 + 9.0, center_y),
                    egui::Align2::LEFT_CENTER,
                    loading_text,
                    font(12.0),
                    palette.muted,
                );
                ui.ctx().request_repaint_after(Duration::from_millis(16));
            } else {
                let max_scroll = (content_inner_h - inner_clip.height()).max(0.0);
                if max_scroll > 0.0 && pointer.is_some_and(|pos| block_rect.contains(pos)) {
                    let delta = ui.input(|input| input.smooth_scroll_delta.y);
                    if delta != 0.0 {
                        self.members_scroll = (self.members_scroll - delta).clamp(0.0, max_scroll);
                    }
                } else if max_scroll == 0.0 {
                    self.members_scroll = 0.0;
                }
                self.members_scroll = self.members_scroll.clamp(0.0, max_scroll);
                let scroll = self.members_scroll;

                // Build row data.
                struct RowData {
                    node: Option<NodeId>,
                    name: String,
                    role: &'static str,
                    role_is_host: bool,
                    ip: Option<String>,
                    ping: Option<u32>,
                    ping_history: Vec<Option<u32>>,
                    is_self: bool,
                    pending: bool,
                }
                let mut rows: Vec<RowData> = Vec::with_capacity(row_count);
                let self_ip = snap
                    .lobby
                    .as_ref()
                    .map(|lobby| lobby.virtual_ip.clone())
                    .filter(|ip| !ip.trim().is_empty());
                rows.push(RowData {
                    node: None,
                    name: if snap.own_name.trim().is_empty() {
                        self.t("you").to_owned()
                    } else {
                        snap.own_name.clone()
                    },
                    role: self.t("you"),
                    role_is_host: false,
                    ip: self_ip,
                    ping: None,
                    ping_history: Vec::new(),
                    is_self: true,
                    pending: false,
                });
                for (node, peer) in &snap.peers {
                    let is_host_peer = peer_is_host(&snap, *node);
                    rows.push(RowData {
                        node: Some(*node),
                        name: peer.name.clone(),
                        role: if is_host_peer {
                            self.t("host")
                        } else {
                            self.t("guest")
                        },
                        role_is_host: is_host_peer,
                        ip: peer.ip.clone(),
                        ping: peer.ping_ms,
                        ping_history: peer.ping_history.iter().copied().collect(),
                        is_self: false,
                        pending: false,
                    });
                }
                for (node, name) in &pending_rows {
                    rows.push(RowData {
                        node: Some(*node),
                        name: name.clone(),
                        role: self.t("guest"),
                        role_is_host: false,
                        ip: None,
                        ping: None,
                        ping_history: Vec::new(),
                        is_self: false,
                        pending: true,
                    });
                }

                // Separators and rows.
                let reduced_motion = self.reduced_motion;
                let ctx = ui.ctx().clone();
                for (index, row) in rows.iter().enumerate() {
                    let reveal = if reduced_motion {
                        1.0
                    } else {
                        let elapsed = now.duration_since(self.screen_anim_start).as_secs_f32();
                        let reveal = cascade_alpha(elapsed, index);
                        if reveal < 1.0 {
                            ctx.request_repaint_after(Duration::from_millis(16));
                        }
                        reveal
                    };
                    let row_top = inner_clip.top() + index as f32 * (MEMBER_ROW_H + 1.0) - scroll;
                    let row_rect = egui::Rect::from_min_size(
                        egui::pos2(inner_clip.left(), row_top),
                        egui::vec2(inner_clip.width(), MEMBER_ROW_H),
                    );
                    if row_rect.bottom() < inner_clip.top() - 1.0
                        || row_rect.top() > inner_clip.bottom() + 1.0
                    {
                        continue;
                    }
                    let mut row_painter = clip_painter.clone();
                    row_painter.multiply_opacity(reveal.max(0.01));
                    let clip_painter = row_painter;
                    if index > 0 {
                        let sep_y = row_top - 1.0;
                        if sep_y >= inner_clip.top() && sep_y <= inner_clip.bottom() {
                            ui::horizontal_line(
                                &clip_painter,
                                inner_clip.left(),
                                inner_clip.right(),
                                sep_y,
                                palette.border_soft,
                            );
                        }
                    }
                    let visible_rect = row_rect.intersect(inner_clip);
                    let row_hovered =
                        pointer.is_some_and(|pos| visible_rect.contains(pos)) && row.node.is_some();
                    let hover_t = if reduced_motion {
                        if row_hovered { 1.0 } else { 0.0 }
                    } else {
                        let raw = ctx.animate_bool_with_time(
                            egui::Id::unique(("member_hover", index)),
                            row_hovered,
                            0.12,
                        );
                        1.0 - (1.0 - raw).powi(3)
                    };
                    if hover_t > 0.001 {
                        clip_painter.rect_filled(
                            row_rect,
                            0.0,
                            with_opacity(palette.row_hover, hover_t),
                        );
                    }
                    if row.is_self {
                        let marker = egui::Rect::from_min_size(
                            egui::pos2(row_rect.left(), row_rect.top() + 15.0),
                            egui::vec2(2.0, MEMBER_ROW_H - 30.0),
                        );
                        clip_painter.rect_filled(marker, rounded(1.0), palette.accent);
                    }

                    // Name + role badge.
                    let name_x = row_rect.left() + FORM_PAD_X;
                    let name_font = bold_font(14.0);
                    let role_text = row.role.to_uppercase();
                    let role_font = bold_font(9.5);
                    let role_w = text_width(&clip_painter, &role_text, role_font.clone());
                    let has_sparkline = row
                        .ping_history
                        .iter()
                        .filter(|value| value.is_some())
                        .count()
                        >= 2;
                    let spark_w = if has_sparkline { 34.0 } else { 0.0 };
                    let ping_space = if row.is_self {
                        13.0
                    } else if row.pending {
                        // Reserve room for the allow/deny icon buttons.
                        58.0
                    } else if let Some(ms) = row.ping {
                        let unit = self.t("ping.unit");
                        let text = format!("{ms} {unit}");
                        13.0 + 5.0
                            + 6.0
                            + text_width(&clip_painter, &text, bold_font(11.0))
                            + spark_w
                    } else {
                        13.0 + 5.0 + spark_w
                    };
                    let max_name_w =
                        (row_rect.right() - ping_space - 7.0 - role_w - name_x).max(30.0);
                    let name =
                        ui::ellipsize(&clip_painter, &row.name, name_font.clone(), max_name_w);
                    let name_rect = clip_painter.text(
                        egui::pos2(name_x, row_rect.top() + 17.5),
                        egui::Align2::LEFT_CENTER,
                        &name,
                        name_font,
                        if row.pending {
                            palette.soft
                        } else {
                            palette.text
                        },
                    );
                    let role_color = if row.pending {
                        palette.dim
                    } else if row.role_is_host {
                        palette.accent
                    } else {
                        palette.muted
                    };
                    clip_painter.text(
                        egui::pos2(name_rect.right() + 7.0, row_rect.top() + 19.5),
                        egui::Align2::LEFT_CENTER,
                        &role_text,
                        role_font,
                        role_color,
                    );

                    // IP (or pending status for a join request).
                    let (ip_text, ip_color) = if row.pending {
                        (self.t("joinRequest.pending").to_owned(), palette.dim)
                    } else {
                        let text = row
                            .ip
                            .clone()
                            .filter(|ip| !ip.trim().is_empty())
                            .unwrap_or_else(|| "—".to_owned());
                        let color = if row.ip.is_some() {
                            palette.ip_text
                        } else {
                            palette.dim
                        };
                        (text, color)
                    };
                    clip_painter.text(
                        egui::pos2(name_x, row_rect.top() + 34.5),
                        egui::Align2::LEFT_CENTER,
                        &ip_text,
                        mono_font(12.0),
                        ip_color,
                    );

                    // Ping badge (guests only; pending requests show actions).
                    if !row.is_self && !row.pending {
                        let center_y = row_rect.center().y;
                        if let Some(ms) = row.ping {
                            let unit = self.t("ping.unit");
                            let text = format!("{ms} {unit}");
                            let text_font = bold_font(11.0);
                            let text_w = text_width(&clip_painter, &text, text_font.clone());
                            let group_w = 5.0 + 6.0 + text_w;
                            let group_left = row_rect.right() - 13.0 - group_w;
                            if has_sparkline {
                                let spark_left = group_left - 8.0 - 34.0;
                                let spark_rect = egui::Rect::from_min_size(
                                    egui::pos2(spark_left, center_y - 6.0),
                                    egui::vec2(34.0, 12.0),
                                );
                                let values: Vec<u32> =
                                    row.ping_history.iter().filter_map(|value| *value).collect();
                                let max_ms =
                                    values.iter().copied().max().unwrap_or(1).max(1) as f32;
                                let step = if row.ping_history.len() > 1 {
                                    spark_rect.width() / (row.ping_history.len() - 1) as f32
                                } else {
                                    0.0
                                };
                                let mut points: Vec<Option<egui::Pos2>> = Vec::new();
                                for (index, sample) in row.ping_history.iter().enumerate() {
                                    let x = spark_rect.left() + index as f32 * step;
                                    let y = match sample {
                                        Some(ms) => {
                                            spark_rect.bottom()
                                                - (*ms as f32 / max_ms).clamp(0.0, 1.0)
                                                    * spark_rect.height()
                                        }
                                        None => spark_rect.bottom(),
                                    };
                                    points.push(Some(egui::pos2(x, y)));
                                }
                                for pair in points.windows(2) {
                                    if let (Some(a), Some(b)) = (pair[0], pair[1]) {
                                        clip_painter.line_segment(
                                            [a, b],
                                            egui::Stroke::new(
                                                1.3,
                                                with_opacity(palette.accent, 0.85),
                                            ),
                                        );
                                    }
                                }
                                if let Some(last) = points.iter().rev().flatten().next() {
                                    clip_painter.circle_filled(*last, 1.6, palette.accent);
                                }
                            }
                            let color = if ms < 60 {
                                palette.success
                            } else if ms < 100 {
                                palette.amber
                            } else {
                                palette.danger
                            };
                            let mut radius = 2.5;
                            if let Some((beat_node, started)) = self.ping_beat
                                && Some(beat_node) == row.node
                            {
                                let t = (started.elapsed().as_secs_f32() / 0.32).clamp(0.0, 1.0);
                                radius *= 1.0 + 0.7 * (t * std::f32::consts::PI).sin();
                            }
                            clip_painter.circle_filled(
                                egui::pos2(group_left + 2.5, center_y),
                                radius,
                                color,
                            );
                            clip_painter.text(
                                egui::pos2(group_left + 5.0 + 6.0, center_y),
                                egui::Align2::LEFT_CENTER,
                                &text,
                                text_font,
                                color,
                            );
                            let measured: Vec<u32> =
                                row.ping_history.iter().filter_map(|value| *value).collect();
                            if !measured.is_empty() && (has_sparkline || measured.len() > 1) {
                                let total = row.ping_history.len();
                                let ok = measured.len();
                                let min = measured.iter().copied().min().unwrap_or(ms);
                                let max = measured.iter().copied().max().unwrap_or(ms);
                                let avg = measured.iter().copied().sum::<u32>() / ok as u32;
                                let tooltip = if self.lang == Lang::En {
                                    format!(
                                        "{ms} ms · avg {avg} · min {min} · max {max} · loss {}/{}",
                                        total - ok,
                                        total
                                    )
                                } else {
                                    format!(
                                        "{ms} мс · средн. {avg} · мин {min} · макс {max} · потери {}/{}",
                                        total - ok,
                                        total
                                    )
                                };
                                let hit_rect = egui::Rect::from_min_size(
                                    egui::pos2(
                                        group_left - spark_w - 4.0,
                                        row_rect.center().y - 11.0,
                                    ),
                                    egui::vec2(group_w + spark_w + 4.0, 22.0),
                                )
                                .intersect(visible_rect);
                                if hit_rect.width() > 0.0 && hit_rect.height() > 0.0 {
                                    let node =
                                        row.node.unwrap_or_else(|| NodeId::from_bytes([0; 32]));
                                    let badge_resp = ui.interact(
                                        hit_rect,
                                        ui.scope_id().with(("ping_badge", node)),
                                        egui::Sense::hover(),
                                    );
                                    if badge_resp.hovered() {
                                        self.set_tooltip("ping", &tooltip, hit_rect);
                                    }
                                }
                            }
                        } else {
                            let dot_center = egui::pos2(row_rect.right() - 13.0 - 2.5, center_y);
                            clip_painter.circle_filled(dot_center, 2.5, palette.dim);
                            let hit_rect =
                                egui::Rect::from_center_size(dot_center, egui::vec2(18.0, 22.0))
                                    .intersect(visible_rect);
                            if hit_rect.width() > 0.0 && hit_rect.height() > 0.0 {
                                let node = row.node.unwrap_or_else(|| NodeId::from_bytes([0; 32]));
                                let badge_resp = ui.interact(
                                    hit_rect,
                                    ui.scope_id().with(("ping_badge", node)),
                                    egui::Sense::hover(),
                                );
                                if badge_resp.hovered() {
                                    let tip = if row.pending {
                                        self.t("joinRequest.pending")
                                    } else {
                                        self.t("ping.noResponse")
                                    };
                                    self.set_tooltip("ping", tip, hit_rect);
                                }
                            }
                        }
                    }

                    // Context menu / focus interaction for guest rows.
                    if let Some(node) = row.node
                        && visible_rect.width() > 0.0
                        && visible_rect.height() > 0.0
                    {
                        let resp = ui.interact(
                            visible_rect,
                            ui.scope_id().with(("member_row", node)),
                            egui::Sense::click(),
                        );
                        if resp.clicked() {
                            resp.request_focus();
                            self.focused_peer = Some(node);
                        }
                        if resp.secondary_clicked() {
                            let anchor = ui
                                .input(|input| input.pointer.interact_pos())
                                .or(resp.interact_pointer_pos())
                                .unwrap_or(visible_rect.center());
                            self.open_context_menu(node, &row.name, row.ip.clone(), anchor);
                        } else if resp.has_focus()
                            && ui.input(|input| {
                                input.key_pressed(egui::Key::F10) && input.modifiers.shift
                            })
                        {
                            let anchor =
                                egui::pos2(visible_rect.left() + 32.0, visible_rect.bottom() + 4.0);
                            self.open_context_menu(node, &row.name, row.ip.clone(), anchor);
                        }
                    }

                    // Incoming join request: check = allow, cross = deny.
                    if row.pending
                        && let Some(node) = row.node
                        && visible_rect.width() > 0.0
                        && visible_rect.height() > 0.0
                    {
                        let btn = 22.0;
                        let gap = 2.0;
                        let center_y = row_rect.center().y;
                        let deny_rect = egui::Rect::from_center_size(
                            egui::pos2(row_rect.right() - FORM_PAD_X + 2.0 - btn / 2.0, center_y),
                            egui::vec2(btn, btn),
                        );
                        let approve_rect = egui::Rect::from_center_size(
                            egui::pos2(deny_rect.left() - gap - btn / 2.0, center_y),
                            egui::vec2(btn, btn),
                        );
                        let mut chosen: Option<bool> = None;
                        for (approve, rect, icon, color, hover_color, salt) in [
                            (
                                true,
                                approve_rect,
                                Icon::Check,
                                palette.success,
                                palette.accent,
                                "approve_join",
                            ),
                            (
                                false,
                                deny_rect,
                                Icon::Cross,
                                palette.muted,
                                palette.danger,
                                "deny_join",
                            ),
                        ] {
                            let hit = rect.intersect(visible_rect);
                            if hit.width() <= 0.0 || hit.height() <= 0.0 {
                                continue;
                            }
                            let resp = ui.interact(
                                hit,
                                ui.scope_id().with((salt, node)),
                                egui::Sense::click(),
                            );
                            let hovered = resp.hovered();
                            let pressed = resp.is_pointer_button_down_on();
                            let hover_t = if reduced_motion {
                                if hovered && !pressed { 1.0 } else { 0.0 }
                            } else {
                                ui.ctx().animate_bool_with_time(
                                    resp.id.with("hover"),
                                    hovered && !pressed,
                                    0.12,
                                )
                            };
                            let press_t = if reduced_motion {
                                if pressed { 1.0 } else { 0.0 }
                            } else {
                                ui.ctx().animate_bool_with_time(
                                    resp.id.with("press"),
                                    pressed,
                                    0.08,
                                )
                            };
                            let icon_color =
                                ui::mix(color, hover_color, hover_t.max(press_t * 0.6));
                            let icon_size = 14.0 - 0.5 * press_t;
                            let icon_rect = egui::Rect::from_center_size(
                                rect.center(),
                                egui::vec2(icon_size, icon_size),
                            );
                            paint_icon(&clip_painter, icon, icon_rect, icon_color, 1.65);
                            if resp.clicked() {
                                chosen = Some(approve);
                            }
                        }
                        if let Some(approve) = chosen {
                            self.pending_join_requests
                                .retain(|(pending, _)| *pending != node);
                            if self
                                .context_menu
                                .as_ref()
                                .is_some_and(|menu| menu.node_id == node && menu.pending)
                            {
                                self.context_menu = None;
                            }
                            if let Some(active) = &self.active {
                                let _ = active.commands.send(WorkerCommand::SteamApprove {
                                    node_id: node.to_string(),
                                    approve,
                                });
                            }
                            self.log(
                                if approve {
                                    "log.joinApproved"
                                } else {
                                    "log.joinDenied"
                                },
                                if approve {
                                    LogLevel::Success
                                } else {
                                    LogLevel::Warn
                                },
                                &[("name", row.name.clone())],
                            );
                        }
                    }
                }

                // Thin scrollbar hint when the list overflows.
                if max_scroll > 0.0 && content_inner_h > 0.0 {
                    let track_top = inner_clip.top() + 2.0;
                    let track_h = (inner_clip.height() - 4.0).max(10.0);
                    let thumb_h = (inner_clip.height() / content_inner_h * track_h).max(24.0);
                    let thumb_t = if max_scroll > 0.0 {
                        scroll / max_scroll
                    } else {
                        0.0
                    };
                    let thumb_y = track_top + (track_h - thumb_h) * thumb_t;
                    let thumb_rect = egui::Rect::from_min_size(
                        egui::pos2(block_rect.right() - 6.0 - 2.0, thumb_y),
                        egui::vec2(4.0, thumb_h),
                    );
                    painter.rect_filled(thumb_rect, rounded(2.0), palette.scrollbar);
                }
            }
        }

        // Inline "connection lost" reason on the stopped state.
        let lost_reason = if snap.state == SessionState::Stopped {
            if snap.has_active {
                self.active.as_ref().is_some_and(|active| active.lost)
            } else {
                true
            }
        } else {
            false
        };
        if lost_reason {
            painter.text(
                egui::pos2(content.left() + 2.0, block_rect.bottom() + 10.0),
                egui::Align2::LEFT_TOP,
                self.t("session.lost"),
                font(11.5),
                palette.danger,
            );
        }

        // Status popover painted on top of the network content.
        if show_status_popover {
            self.paint_status_popover(
                &painter,
                &snap,
                egui::pos2(dot_btn_rect.left() - 8.0, dot_btn_rect.bottom() + 8.0),
                window_bounds_from_content(content),
                palette,
                state_color,
            );
        } else {
            self.status_popover_rect = None;
        }
    }

    fn open_context_menu(
        &mut self,
        node_id: NodeId,
        name: &str,
        ip: Option<String>,
        anchor: egui::Pos2,
    ) {
        let pending = self
            .pending_join_requests
            .iter()
            .any(|(pending, _)| *pending == node_id);
        self.context_menu = Some(ContextMenuState {
            node_id,
            name: name.to_owned(),
            ip,
            pending,
            anchor,
            copied_until: None,
            rect: None,
        });
        self.status_pinned = false;
        self.journal_open = false;
        self.tooltip = None;
        self.focused_peer = Some(node_id);
    }

    /// Fully leave the current network: stop the virtual adapter/session worker
    /// (which also calls the server's leave endpoint), clear local session state
    /// and return to the Connect screen.
    fn leave_network(&mut self) {
        let had_network = self.active.is_some() || self.pending_command.is_some();
        let was_connecting =
            self.pending_command.is_some() || self.session_state() == SessionState::Connecting;
        if let Some(active) = self.active.as_mut() {
            active.stop_requested = true;
            active.stop_was_connecting = was_connecting;
            let _ = active.commands.send(WorkerCommand::Stop);
        }
        self.pending_reconnect = None;
        self.auto_reconnect_at = None;
        self.auto_reconnect_attempt = 0;
        self.reconnect_chain = false;
        self.auto_host_fallback = false;
        self.reconnect_title = None;
        if self.pending_command.is_some() {
            self.pending_command = None;
            self.form_loading = None;
        }
        self.form_error = None;
        self.invalid_field = None;
        self.active = None;
        self.ping_inflight.clear();
        self.ping_beat = None;
        self.pending_join_requests.clear();
        self.members_scroll = 0.0;
        self.context_menu = None;
        self.status_pinned = false;
        self.journal_open = false;
        if had_network {
            if was_connecting {
                self.log("log.cancelled", LogLevel::Warn, &[]);
            } else {
                self.log("log.leftNetwork", LogLevel::Info, &[]);
            }
        }
        self.mode = Mode::Join;
        self.navigate(Screen::Join);
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_status_popover(
        &mut self,
        painter: &egui::Painter,
        snap: &NetworkSnapshot,
        origin: egui::Pos2,
        window_rect: egui::Rect,
        palette: &Palette,
        status_color: egui::Color32,
    ) {
        let state = snap.state;
        let (status_text, status_text_color, status_dot) = match state {
            SessionState::Running | SessionState::Relay => {
                (self.t("status.running"), status_color, status_color)
            }
            SessionState::Connecting if snap.awaiting_approval => (
                self.t("status.awaitingApproval"),
                status_color,
                status_color,
            ),
            SessionState::Connecting => (self.t("status.connecting"), status_color, status_color),
            SessionState::Reconnecting => {
                (self.t("status.reconnecting"), status_color, status_color)
            }
            SessionState::Stopped => (self.t("status.stopped"), palette.muted, palette.danger),
        };
        let channel = match (&snap.lobby, snap.transport) {
            (Some(lobby), _) if !lobby.relay.trim().is_empty() && lobby.relay != "0.0.0.0:0" => {
                lobby.relay.clone()
            }
            (_, TransportMode::Steam) => "Steam (GNS)".to_owned(),
            _ => "UDP relay".to_owned(),
        };
        let (p2p_text, p2p_color) = match state {
            SessionState::Connecting | SessionState::Reconnecting => ("—".to_owned(), palette.soft),
            SessionState::Stopped => ("—".to_owned(), palette.soft),
            SessionState::Relay => (self.t("popover.relay").to_owned(), palette.amber),
            SessionState::Running => (
                self.tf("popover.direct", &[("n", &snap.direct_peers.to_string())]),
                palette.success,
            ),
        };
        let adapter_ready = snap.adapter.is_some();
        let not_ready = matches!(state, SessionState::Connecting | SessionState::Reconnecting);
        let adapter_text = if not_ready {
            "—".to_owned()
        } else if adapter_ready {
            self.t("popover.ready").to_owned()
        } else {
            "—".to_owned()
        };
        let adapter_color = if !not_ready && adapter_ready {
            palette.success
        } else {
            palette.soft
        };
        let mtu_text = if not_ready {
            "—".to_owned()
        } else {
            snap.adapter
                .as_ref()
                .map(|adapter| adapter.mtu.to_string())
                .unwrap_or_else(|| "1200".to_owned())
        };
        let key_font = font(11.0);
        let val_font = font(11.0);
        let status_font = bold_font(11.0);
        let rows: [(&str, &str, egui::Color32); 4] = [
            (self.t("popover.channel"), &channel, palette.soft),
            (self.t("popover.p2p"), &p2p_text, p2p_color),
            (self.t("popover.adapter"), &adapter_text, adapter_color),
            (self.t("popover.mtu"), &mtu_text, palette.soft),
        ];
        let status_w = 6.0 + 7.0 + text_width(painter, status_text, status_font.clone());
        let mut key_w: f32 = 0.0;
        let mut val_w: f32 = 0.0;
        for (key, val, _) in rows {
            key_w = key_w.max(text_width(painter, key, key_font.clone()));
            val_w = val_w.max(text_width(painter, val, val_font.clone()));
        }
        let grid_w = key_w + 14.0 + val_w;
        let width = (status_w.max(grid_w) + 20.0).clamp(140.0, 220.0);
        let row_h = 14.0;
        let grid_gap = 5.0;
        let grid_h = 4.0 * row_h + 3.0 * grid_gap;
        let show_progress = not_ready && !self.reduced_motion;
        let progress_extra = if show_progress { 9.0 } else { 0.0 };
        let height = 9.0 + 14.0 + 8.0 + grid_h + 10.0 + progress_extra;
        let mut left = origin.x;
        if left + width > window_rect.right() - 8.0 {
            left = window_rect.right() - width - 8.0;
        }
        left = left.max(8.0);
        let top = origin.y.min(window_rect.bottom() - height - 8.0).max(8.0);
        let rect = egui::Rect::from_min_size(egui::pos2(left, top), egui::vec2(width, height));
        paint_shadow(
            painter,
            rect,
            10.0,
            with_opacity(palette.shadow, 0.9),
            28,
            10,
        );
        painter.rect_filled(rect, rounded(10.0), palette.popover);
        painter.rect_stroke(
            rect,
            rounded(10.0),
            egui::Stroke::new(1.0, palette.popover_border),
            egui::StrokeKind::Inside,
        );
        let content_left = rect.left() + 10.0;
        let mut y = rect.top() + 9.0;
        painter.circle_filled(egui::pos2(content_left + 3.0, y + 7.0), 3.0, status_dot);
        painter.text(
            egui::pos2(content_left + 6.0 + 7.0, y + 7.0),
            egui::Align2::LEFT_CENTER,
            status_text,
            status_font,
            status_text_color,
        );
        y += 14.0 + 8.0;
        if show_progress {
            let track = egui::Rect::from_min_size(
                egui::pos2(content_left, y - 3.0),
                egui::vec2(rect.width() - 20.0, 3.0),
            );
            painter.rect_filled(track, rounded(2.0), with_opacity(status_color, 0.18));
            let time = painter.ctx().input(|input| input.time) as f32;
            let cycle = (time * 0.9) % 1.0;
            let bar_w = (track.width() * 0.42).max(20.0);
            let travel = (track.width() - bar_w).max(0.0);
            let bar = egui::Rect::from_min_size(
                egui::pos2(track.left() + travel * cycle, track.top()),
                egui::vec2(bar_w, track.height()),
            );
            painter.rect_filled(bar, rounded(2.0), status_color);
            painter
                .ctx()
                .request_repaint_after(Duration::from_millis(16));
            y += progress_extra;
        }
        for (index, (key, val, color)) in rows.iter().enumerate() {
            if index > 0 {
                y += grid_gap;
            }
            painter.text(
                egui::pos2(content_left, y + row_h / 2.0),
                egui::Align2::LEFT_CENTER,
                *key,
                key_font.clone(),
                palette.dim,
            );
            painter.text(
                egui::pos2(rect.right() - 10.0, y + row_h / 2.0),
                egui::Align2::RIGHT_CENTER,
                *val,
                val_font.clone(),
                *color,
            );
            y += row_h;
        }
        self.status_popover_rect = Some(rect);
    }

    // -----------------------------------------------------------------------
    // Create / join forms

    fn render_form(&mut self, ui: &mut egui::Ui, content: egui::Rect, palette: &Palette) {
        let mode = self.mode;
        let loading = self.form_loading.is_some();
        let painter = ui.painter().clone();
        let lang = self.lang;
        let t = |key: &str| i18n::tr(lang, key);

        // Flat tabs: align the divider with the network screen topbar divider.
        let divider_y = content.top() + TOPBAR_H + 22.0;
        let tabs_bottom = divider_y;
        ui::horizontal_line(
            &painter,
            content.left(),
            content.right(),
            tabs_bottom,
            palette.border_soft,
        );
        let tab_font = bold_font(23.0);
        let tabs = [
            (Mode::Host, t("createNetwork"), Screen::Create),
            (Mode::Join, t("connect"), Screen::Join),
        ];
        let topbar_center_y = content.top() + TOPBAR_H / 2.0;
        let tab_widths = [
            text_width(&painter, tabs[0].1, tab_font.clone()),
            text_width(&painter, tabs[1].1, tab_font.clone()),
        ];
        let tab_positions = [content.left(), content.left() + tab_widths[0] + 22.0];
        let selected_index = usize::from(mode == Mode::Join);
        let target_x = tab_positions[selected_index];
        let target_w = tab_widths[selected_index];
        if !self.tab_line_initialized {
            self.tab_line_initialized = true;
            self.tab_line_x = target_x;
            self.tab_line_w = target_w;
            self.tab_line_from_x = target_x;
            self.tab_line_from_w = target_w;
            self.tab_line_to_x = target_x;
            self.tab_line_to_w = target_w;
            self.tab_line_start = Instant::now();
        } else if (self.tab_line_to_x - target_x).abs() > 0.01
            || (self.tab_line_to_w - target_w).abs() > 0.01
        {
            self.tab_line_from_x = self.tab_line_x;
            self.tab_line_from_w = self.tab_line_w;
            self.tab_line_to_x = target_x;
            self.tab_line_to_w = target_w;
            self.tab_line_start = Instant::now();
        }
        let line_elapsed = if self.reduced_motion {
            1.0
        } else {
            self.tab_line_start.elapsed().as_secs_f32() / 0.18
        };
        let line_t = line_elapsed.clamp(0.0, 1.0);
        let line_ease = 1.0 - (1.0 - line_t).powi(3);
        self.tab_line_x =
            self.tab_line_from_x + (self.tab_line_to_x - self.tab_line_from_x) * line_ease;
        self.tab_line_w =
            self.tab_line_from_w + (self.tab_line_to_w - self.tab_line_from_w) * line_ease;
        if line_t < 1.0 {
            ui.ctx().request_repaint_after(Duration::from_millis(16));
        }
        for (index, (tab_mode, label, target_screen)) in tabs.into_iter().enumerate() {
            let x = tab_positions[index];
            let w = tab_widths[index];
            let rect = egui::Rect::from_min_size(
                egui::pos2(x - 2.0, content.top() - 2.0),
                egui::vec2(w + 4.0, TOPBAR_H + 4.0),
            );
            let resp = ui.interact(
                rect,
                ui.scope_id().with(("form_tab", tab_mode == Mode::Host)),
                if loading {
                    egui::Sense::hover()
                } else {
                    egui::Sense::click()
                },
            );
            let selected = mode == tab_mode;
            let color = if selected {
                palette.text
            } else if loading {
                palette.dim
            } else if resp.hovered() {
                palette.soft
            } else {
                palette.muted
            };
            painter.text(
                egui::pos2(x, topbar_center_y),
                egui::Align2::LEFT_CENTER,
                label,
                tab_font.clone(),
                color,
            );
            if resp.clicked() && !selected && !loading {
                self.form_error = None;
                self.invalid_field = None;
                self.mode = tab_mode;
                self.transport = self.transport_for_mode(tab_mode);
                self.navigate(target_screen);
                self.tab_anim_start = Instant::now();
                ui.ctx().request_repaint();
            }
        }
        let tab_line_y = content.top() + TOPBAR_H;
        painter.line_segment(
            [
                egui::pos2(self.tab_line_x, tab_line_y),
                egui::pos2(self.tab_line_x + self.tab_line_w, tab_line_y),
            ],
            egui::Stroke::new(2.0, palette.accent),
        );

        // Panel geometry: password is always shown; server-only rows expand
        // below the common rows when the custom-server transport is selected.
        let server_rows: &[&'static str] = if self.transport == TransportMode::Server {
            &["server.address"]
        } else {
            &[]
        };
        let approval_row = mode == Mode::Host && self.transport == TransportMode::Steam;
        let panel_top = tabs_bottom + 16.0;
        let panel_left = content.left();
        let panel_width = content.width();
        let target_panel_h = 4.0 * FORM_ROW_H
            + server_rows.len() as f32 * FORM_ROW_H
            + if approval_row { FORM_ROW_H } else { 0.0 };
        if !self.form_panel_initialized {
            self.form_panel_initialized = true;
            self.form_panel_h = target_panel_h;
            self.form_panel_from = target_panel_h;
            self.form_panel_to = target_panel_h;
            self.form_panel_start = Instant::now();
        } else if (self.form_panel_to - target_panel_h).abs() > 0.01 {
            self.form_panel_from = self.form_panel_h;
            self.form_panel_to = target_panel_h;
            self.form_panel_start = Instant::now();
        }
        let panel_elapsed = if self.reduced_motion {
            1.0
        } else {
            self.form_panel_start.elapsed().as_secs_f32() / 0.22
        };
        let panel_t = panel_elapsed.clamp(0.0, 1.0);
        let panel_ease = 1.0 - (1.0 - panel_t).powi(3);
        self.form_panel_h =
            self.form_panel_from + (self.form_panel_to - self.form_panel_from) * panel_ease;
        if panel_t < 1.0 {
            ui.ctx().request_repaint_after(Duration::from_millis(16));
        }
        let panel_height = self.form_panel_h;
        let panel_bottom = panel_top + panel_height;
        let panel_rect = egui::Rect::from_min_size(
            egui::pos2(panel_left, panel_top),
            egui::vec2(panel_width, panel_height),
        );

        let control_x = panel_left + FORM_PAD_X + FORM_LABEL_W + FORM_LABEL_GAP;
        let input_right = panel_rect.right() - FORM_PAD_X;
        let clip_painter = painter.with_clip_rect(panel_rect);
        let disabled = loading;
        let pointer = ui.input(|input| input.pointer.hover_pos());
        let ctx = ui.ctx().clone();
        let reduced_motion = self.reduced_motion;

        // Flat row label with a full-width separator between rows. Input rows
        // get an animated soft hover/focus background and a focus accent that
        // grows outward from the center; in the rest state there are no lines.
        let draw_shell = |row_rect: egui::Rect,
                          label: &str,
                          invalid: bool,
                          focused: bool,
                          anim_id: Option<&'static str>,
                          row_alpha: f32| {
            let mut row_painter = clip_painter.clone();
            row_painter.multiply_opacity(row_alpha.max(0.001));
            let clip_painter = row_painter;
            let mut hover_t = 0.0_f32;
            let mut focus_t = if focused { 1.0 } else { 0.0 };
            if let Some(id) = anim_id {
                let hovered = pointer.is_some_and(|pos| row_rect.contains(pos));
                if reduced_motion {
                    hover_t = if hovered && !focused { 1.0 } else { 0.0 };
                } else {
                    let base = egui::Id::unique(id);
                    let raw_h =
                        ctx.animate_bool_with_time(base.with("hover"), hovered && !focused, 0.12);
                    let raw_f = ctx.animate_bool_with_time(base.with("focus"), focused, 0.14);
                    hover_t = 1.0 - (1.0 - raw_h).powi(3);
                    focus_t = 1.0 - (1.0 - raw_f).powi(3);
                }
                let accent_bg = 0.07 * focus_t;
                if accent_bg > 0.001 {
                    clip_painter.rect_filled(
                        row_rect,
                        0.0,
                        with_opacity(palette.accent, accent_bg),
                    );
                }
                let hover_bg = hover_t * (1.0 - focus_t);
                if hover_bg > 0.001 {
                    clip_painter.rect_filled(
                        row_rect,
                        0.0,
                        with_opacity(palette.hover_tint, hover_bg),
                    );
                }
            }
            if row_rect.top() > panel_top + 0.5 {
                ui::horizontal_line(
                    &clip_painter,
                    panel_rect.left(),
                    panel_rect.right(),
                    row_rect.top(),
                    palette.border_soft,
                );
            }
            if focus_t > 0.001 {
                let y = row_rect.bottom() - 1.0;
                let mid = (control_x + input_right) * 0.5;
                let half = (input_right - control_x) * 0.5 * focus_t;
                clip_painter.line_segment(
                    [egui::pos2(mid - half, y), egui::pos2(mid + half, y)],
                    egui::Stroke::new(2.0, with_opacity(palette.accent, focus_t)),
                );
            }
            let label_color = if invalid {
                palette.danger
            } else {
                ui::mix(palette.muted, palette.soft, focus_t.max(hover_t * 0.45))
            };
            clip_painter.text(
                egui::pos2(row_rect.left() + FORM_PAD_X, row_rect.center().y),
                egui::Align2::LEFT_CENTER,
                label,
                bold_font(11.5),
                label_color,
            );
        };

        let cascade_elapsed = if self.reduced_motion {
            10.0
        } else {
            let start = self.screen_anim_start.max(self.tab_anim_start);
            Instant::now()
                .saturating_duration_since(start)
                .as_secs_f32()
        };
        // Transport is shared by both tabs, so it stays put; the rest cascade.
        let row_cascade = |index: usize| cascade_alpha(cascade_elapsed, index);
        if !self.reduced_motion && cascade_elapsed < 0.42 {
            ctx.request_repaint_after(Duration::from_millis(16));
        }
        let transport_elapsed = if self.reduced_motion {
            10.0
        } else {
            Instant::now()
                .saturating_duration_since(self.transport_anim_start)
                .as_secs_f32()
        };
        if !self.reduced_motion && transport_elapsed < 0.34 {
            ctx.request_repaint_after(Duration::from_millis(16));
        }

        let option_enabled = !disabled;
        let mut clicked_transport: Option<TransportMode> = None;
        let mut paste_clicked = false;

        // Row 0: transport.
        let row_rect = egui::Rect::from_min_size(
            egui::pos2(panel_left, panel_top),
            egui::vec2(panel_width, FORM_ROW_H),
        );
        draw_shell(row_rect, t("transport"), false, false, None, 1.0);
        let transport_clip = clip_painter.clone();
        let mut clicked = None;
        let transport_font = bold_font(12.5);
        let transport_options = [
            (
                TransportMode::Steam,
                t("transport.steam"),
                self.transport == TransportMode::Steam,
            ),
            (
                TransportMode::Server,
                t("transport.server"),
                self.transport == TransportMode::Server,
            ),
        ];
        let transport_layout: Vec<(f32, f32, f32)> = transport_options
            .iter()
            .map(|(transport_mode, label, _)| {
                let label_w = text_width(&transport_clip, label, transport_font.clone());
                let (dot_w, gap) = if *transport_mode == TransportMode::Steam {
                    (5.0, 6.0)
                } else {
                    (0.0, 0.0)
                };
                (label_w, dot_w, gap)
            })
            .collect();
        let mut option_x = control_x;
        for (index, (_, label, selected)) in transport_options.into_iter().enumerate() {
            let (label_w, dot_w, gap) = transport_layout[index];
            let content_w = dot_w + gap + label_w;
            let option_rect = egui::Rect::from_min_size(
                egui::pos2(option_x - 4.0, row_rect.center().y - 12.0),
                egui::vec2(content_w + 8.0, 24.0),
            );
            let resp = ui.interact(
                option_rect,
                ui.scope_id().with(("transport_opt", index)),
                if option_enabled {
                    egui::Sense::click()
                } else {
                    egui::Sense::hover()
                },
            );
            let hovered = option_enabled && resp.hovered();
            if dot_w > 0.0 {
                let dot_color = if self.steam_online {
                    palette.success
                } else {
                    palette.dim
                };
                transport_clip.circle_filled(
                    egui::pos2(option_x + dot_w / 2.0, row_rect.center().y + 2.0),
                    dot_w / 2.0,
                    if option_enabled {
                        dot_color
                    } else {
                        with_opacity(dot_color, 0.4)
                    },
                );
                if hovered {
                    let tip = if self.steam_online {
                        t("steam.online")
                    } else {
                        t("steam.offline")
                    };
                    self.set_tooltip("steam_status", tip, option_rect);
                }
            }
            let color = if selected {
                palette.accent
            } else if !option_enabled {
                with_opacity(palette.dim, 0.5)
            } else if hovered {
                palette.soft
            } else {
                palette.dim
            };
            transport_clip.text(
                egui::pos2(option_x + dot_w + gap + label_w / 2.0, row_rect.center().y),
                egui::Align2::CENTER_CENTER,
                label,
                transport_font.clone(),
                color,
            );
            if resp.clicked() && option_enabled {
                clicked = Some(index);
            }
            option_x += content_w + 16.0;
        }
        if let Some(index) = clicked {
            let new_transport = if index == 0 {
                TransportMode::Steam
            } else {
                TransportMode::Server
            };
            if new_transport != self.transport {
                clicked_transport = Some(new_transport);
            }
        }
        if let Some(new_transport) = clicked_transport {
            self.transport = new_transport;
            self.set_transport_for_mode(mode, new_transport);
            self.transport_anim_start = Instant::now();
            self.form_error = None;
            self.invalid_field = None;
            self.steam_lobby_popup_open = false;
            self.steam_lobby_popup_last = None;
            if new_transport != TransportMode::Steam {
                self.steam_lobby_selection = None;
            }
            self.persist_settings();
        }

        self.steam_lobby_icon_rect = None;
        if mode == Mode::Join && self.transport == TransportMode::Steam && !disabled {
            let enabled = self.steam_lobbies_icon_enabled();
            let icon_rect = egui::Rect::from_center_size(
                egui::pos2(input_right - 11.0, row_rect.center().y),
                egui::vec2(22.0, 26.0),
            );
            self.steam_lobby_icon_rect = Some(icon_rect);
            let resp = ui.interact(
                icon_rect,
                ui.scope_id().with("steam_lobbies_btn"),
                if enabled {
                    egui::Sense::click()
                } else {
                    egui::Sense::hover()
                },
            );
            let hovered = resp.hovered();
            let hover_t = if self.reduced_motion {
                if hovered && enabled { 1.0 } else { 0.0 }
            } else {
                ctx.animate_bool_with_time(resp.id.with("hover"), hovered && enabled, 0.12)
            };
            let base_color = if enabled {
                palette.muted
            } else {
                with_opacity(palette.dim, 0.4)
            };
            let color = if !enabled {
                base_color
            } else if self.steam_lobby_popup_open {
                palette.accent
            } else {
                ui::mix(base_color, palette.accent, hover_t)
            };
            let glyph_rect =
                egui::Rect::from_center_size(icon_rect.center(), egui::vec2(15.0, 15.0));
            paint_icon(&painter, Icon::Friends, glyph_rect, color, 1.7);
            if enabled && !self.steam_lobbies.is_empty() {
                let count = self.steam_lobbies.len();
                let label = if count > 99 {
                    "99+".to_owned()
                } else {
                    count.to_string()
                };
                let badge_font = bold_font(8.0);
                let text_w = text_width(&painter, &label, badge_font.clone());
                let badge_w = (text_w + 7.0).max(14.0);
                let badge_rect = egui::Rect::from_center_size(
                    egui::pos2(icon_rect.right() - 3.0, icon_rect.top() + 3.0),
                    egui::vec2(badge_w, 14.0),
                );
                painter.rect_filled(badge_rect, rounded(7.0), palette.accent);
                painter.text(
                    badge_rect.center(),
                    egui::Align2::CENTER_CENTER,
                    &label,
                    badge_font,
                    palette.window,
                );
            }
            if enabled && resp.clicked() {
                self.steam_lobby_popup_open = !self.steam_lobby_popup_open;
                if self.steam_lobby_popup_open {
                    self.steam_lobby_scroll = 0.0;
                    self.steam_lobby_focus = None;
                    let now = Instant::now();
                    self.steam_lobby_seen.clear();
                    for lobby in &self.steam_lobbies {
                        self.steam_lobby_seen.insert(lobby.code.clone(), now);
                    }
                    if let Some(process) = self.steam_lobby_watch.as_mut() {
                        process.set_fast(true);
                        process.refresh();
                    }
                } else if let Some(process) = self.steam_lobby_watch.as_mut() {
                    process.set_fast(false);
                }
                ctx.request_repaint();
            }
        }

        // Tab-specific row (Network name / Invite code), visually row 3.
        let network_alpha = row_cascade(0);
        if mode == Mode::Host {
            let row = egui::Rect::from_min_size(
                egui::pos2(panel_left, panel_top + 3.0 * FORM_ROW_H),
                egui::vec2(panel_width, FORM_ROW_H),
            );
            let invalid = self.invalid_field == Some(FieldId::Network);
            let field_id = ui.scope_id().with("field_network");
            let focused = ui.memory(|memory| memory.has_focus(field_id));
            draw_shell(
                row,
                t("network.name"),
                invalid,
                focused,
                Some("form_input_network"),
                network_alpha,
            );
            let input_rect = egui::Rect::from_min_max(
                egui::pos2(control_x, row.center().y - 15.0),
                egui::pos2(input_right, row.center().y + 15.0),
            );
            let hint = "";
            let prev_opacity = ui.opacity();
            ui.multiply_opacity(network_alpha);
            let resp = paint_text_field(
                ui,
                input_rect,
                "field_network",
                &mut self.host_network,
                hint,
                font(13.0),
                palette.text,
                palette.dim,
                false,
                !disabled,
            );
            ui.set_opacity(prev_opacity);
            if self.focus_field == Some(FieldId::Network) {
                resp.request_focus();
                self.focus_field = None;
            }
            if resp.changed() {
                if self.invalid_field == Some(FieldId::Network) {
                    self.invalid_field = None;
                }
                if self.form_error == Some("error.networkName") {
                    self.form_error = None;
                }
            }
        } else {
            let row = egui::Rect::from_min_size(
                egui::pos2(panel_left, panel_top + 3.0 * FORM_ROW_H),
                egui::vec2(panel_width, FORM_ROW_H),
            );
            let invalid = self.invalid_field == Some(FieldId::Code);
            let field_id = ui.scope_id().with("field_code");
            let focused = ui.memory(|memory| memory.has_focus(field_id));
            draw_shell(
                row,
                t("invite.code"),
                invalid,
                focused,
                Some("form_input_code"),
                network_alpha,
            );
            let mut code_clip = clip_painter.clone();
            code_clip.multiply_opacity(network_alpha.max(0.001));
            let paste_target = if !disabled
                && !focused
                && self.focus_field != Some(FieldId::Code)
                && self.join_code.trim().is_empty()
            {
                1.0
            } else {
                0.0
            };
            if (paste_target - self.paste_anim_target).abs() > 0.001 {
                self.paste_anim_from = self.paste_anim;
                self.paste_anim_target = paste_target;
                self.paste_anim_start = Instant::now();
            }
            let paste_elapsed = if self.reduced_motion {
                1.0
            } else {
                self.paste_anim_start.elapsed().as_secs_f32() / 0.18
            };
            let paste_t = paste_elapsed.clamp(0.0, 1.0);
            let paste_ease = 1.0 - (1.0 - paste_t).powi(3);
            self.paste_anim =
                self.paste_anim_from + (self.paste_anim_target - self.paste_anim_from) * paste_ease;
            if paste_t < 1.0 {
                ui.ctx().request_repaint_after(Duration::from_millis(16));
            }
            let paste_p = self.paste_anim.clamp(0.0, 1.0);
            let paste_label = t("paste");
            let paste_w = text_width(&code_clip, paste_label, bold_font(11.0));
            let paste_x = control_x - (1.0 - paste_p) * (paste_w + 14.0);
            let paste_rect = egui::Rect::from_min_size(
                egui::pos2(paste_x, row.center().y - 12.0),
                egui::vec2(paste_w + 4.0, 24.0),
            );
            if paste_p > 0.03 {
                let paste_resp = ui.interact(
                    paste_rect,
                    ui.scope_id().with("paste_code"),
                    if option_enabled && paste_p > 0.5 {
                        egui::Sense::click()
                    } else {
                        egui::Sense::hover()
                    },
                );
                let hovered = option_enabled && paste_p > 0.5 && paste_resp.hovered();
                code_clip.text(
                    paste_rect.center(),
                    egui::Align2::CENTER_CENTER,
                    paste_label,
                    bold_font(11.0),
                    with_opacity(
                        if hovered {
                            palette.accent
                        } else {
                            palette.muted
                        },
                        paste_p,
                    ),
                );
                if paste_resp.clicked() && option_enabled && paste_p > 0.5 {
                    paste_clicked = true;
                }
            }
            let input_left = control_x + (paste_w + 14.0) * paste_p;
            let input_rect = egui::Rect::from_min_max(
                egui::pos2(input_left, row.center().y - 15.0),
                egui::pos2(input_right, row.center().y + 15.0),
            );
            let prev_opacity = ui.opacity();
            ui.multiply_opacity(network_alpha);
            let resp = paint_text_field(
                ui,
                input_rect,
                "field_code",
                &mut self.join_code,
                "",
                mono_font(12.0),
                palette.text,
                palette.dim,
                false,
                !disabled,
            );
            ui.set_opacity(prev_opacity);
            if self.focus_field == Some(FieldId::Code) {
                resp.request_focus();
                self.focus_field = None;
            }
            if resp.changed() {
                self.steam_lobby_selection = None;
            }
            if resp.changed() || resp.clicked() || resp.gained_focus() {
                if self.invalid_field == Some(FieldId::Code) {
                    self.invalid_field = None;
                }
                if matches!(
                    self.form_error,
                    Some("error.inviteCode")
                        | Some("error.inviteShort")
                        | Some("error.inviteNotFound")
                ) {
                    self.form_error = None;
                }
            }
        }

        // Shared row: your name (visually row 1, stays static across tabs).
        let name_row = egui::Rect::from_min_size(
            egui::pos2(panel_left, panel_top + FORM_ROW_H),
            egui::vec2(panel_width, FORM_ROW_H),
        );
        let invalid = self.invalid_field == Some(FieldId::Name);
        let field_id = ui.scope_id().with("field_name");
        let focused = ui.memory(|memory| memory.has_focus(field_id));
        draw_shell(
            name_row,
            t("your.name"),
            invalid,
            focused,
            Some("form_input_name"),
            1.0,
        );
        let input_rect = egui::Rect::from_min_max(
            egui::pos2(control_x, name_row.center().y - 15.0),
            egui::pos2(input_right, name_row.center().y + 15.0),
        );
        let resp = paint_text_field(
            ui,
            input_rect,
            "field_name",
            &mut self.name,
            "",
            font(13.0),
            palette.text,
            palette.dim,
            false,
            !disabled,
        );
        if self.focus_field == Some(FieldId::Name) {
            resp.request_focus();
            self.focus_field = None;
        }
        if resp.changed() && self.invalid_field == Some(FieldId::Name) {
            self.invalid_field = None;
            if self.form_error == Some("error.name") {
                self.form_error = None;
            }
        }

        // Shared row: password (visually row 2, stays static across tabs and transports).
        let password_row = egui::Rect::from_min_size(
            egui::pos2(panel_left, panel_top + 2.0 * FORM_ROW_H),
            egui::vec2(panel_width, FORM_ROW_H),
        );
        let invalid = self.invalid_field == Some(FieldId::Password);
        let field_id = ui.scope_id().with("field_password");
        let focused = ui.memory(|memory| memory.has_focus(field_id));
        draw_shell(
            password_row,
            t("password"),
            invalid,
            focused,
            Some("form_input_password"),
            1.0,
        );
        let value = if mode == Mode::Host {
            &mut self.host_password
        } else {
            &mut self.join_password
        };
        let input_rect = egui::Rect::from_min_max(
            egui::pos2(control_x, password_row.center().y - 15.0),
            egui::pos2(input_right, password_row.center().y + 15.0),
        );
        let hint = t("placeholder.optional");
        let hint_color = if invalid {
            ui::mix(palette.window, palette.danger, 0.55)
        } else {
            palette.dim
        };
        let resp = paint_text_field(
            ui,
            input_rect,
            "field_password",
            value,
            hint,
            font(13.0),
            palette.text,
            hint_color,
            true,
            !disabled,
        );
        if resp.changed() {
            if self.invalid_field == Some(FieldId::Password) {
                self.invalid_field = None;
            }
            if self.form_error == Some("error.wrongPassword") {
                self.form_error = None;
            }
        }

        // Transport-specific rows below the shared fields.
        let mut extra_row_titles: Vec<&'static str> = Vec::new();
        if approval_row {
            extra_row_titles.push("approveGuests");
        }
        extra_row_titles.extend_from_slice(server_rows);
        let server_clip = painter.with_clip_rect(panel_rect);
        let approve_alpha = animated_presence(
            ui.ctx(),
            self.reduced_motion,
            "form_row_approve",
            approval_row,
        );
        let server_addr_alpha = animated_presence(
            ui.ctx(),
            self.reduced_motion,
            "form_row_server_addr",
            self.transport == TransportMode::Server,
        );

        for (slot, key) in extra_row_titles.iter().enumerate() {
            let index = 4 + slot;
            let alpha = match *key {
                "approveGuests" => approve_alpha,
                "server.address" => server_addr_alpha,
                _ => 1.0,
            };
            // Tab switches replay the regular cascade; Steam/Custom switches
            // animate only these transport-specific rows (shared fields stay put).
            let tab_cascade = row_cascade(index - 3);
            let switch_cascade = cascade_alpha(transport_elapsed, index - 4);
            let cascade = tab_cascade.min(switch_cascade);
            let effective_alpha = alpha * cascade;
            if effective_alpha <= 0.001 {
                continue;
            }
            let slide = (1.0 - effective_alpha) * 6.0;
            let row_top = panel_top + index as f32 * FORM_ROW_H + slide;
            if row_top >= panel_rect.bottom() - 1.0 {
                continue;
            }
            let mut row_clip = server_clip.clone();
            row_clip.multiply_opacity(effective_alpha);
            let row_rect = egui::Rect::from_min_size(
                egui::pos2(panel_left, row_top),
                egui::vec2(panel_width, FORM_ROW_H),
            );
            let invalid = *key == "server.address" && self.invalid_field == Some(FieldId::Server);
            let interact_row = !disabled;
            let is_input_row = *key == "server.address";
            let focused = is_input_row
                && ui.memory(|memory| memory.has_focus(ui.scope_id().with("field_server")));
            let anim_id = if is_input_row {
                Some("form_input_server")
            } else {
                None
            };
            let (hover_t, focus_t) = if let Some(id) = anim_id {
                let hovered = pointer.is_some_and(|pos| row_rect.contains(pos)) && !focused;
                if reduced_motion {
                    (
                        if hovered { 1.0 } else { 0.0 },
                        if focused { 1.0 } else { 0.0 },
                    )
                } else {
                    let base = egui::Id::unique(id);
                    let raw_h = ctx.animate_bool_with_time(base.with("hover"), hovered, 0.12);
                    let raw_f = ctx.animate_bool_with_time(base.with("focus"), focused, 0.14);
                    (1.0 - (1.0 - raw_h).powi(3), 1.0 - (1.0 - raw_f).powi(3))
                }
            } else {
                (0.0, 0.0)
            };
            if is_input_row {
                let accent_bg = 0.07 * focus_t;
                if accent_bg > 0.001 {
                    row_clip.rect_filled(row_rect, 0.0, with_opacity(palette.accent, accent_bg));
                }
                let hover_bg = hover_t * (1.0 - focus_t);
                if hover_bg > 0.001 {
                    row_clip.rect_filled(row_rect, 0.0, with_opacity(palette.hover_tint, hover_bg));
                }
            }
            ui::horizontal_line(
                &row_clip,
                panel_rect.left(),
                panel_rect.right(),
                row_rect.top(),
                palette.border_soft,
            );
            if focus_t > 0.001 {
                let y = row_rect.bottom() - 1.0;
                let mid = (control_x + input_right) * 0.5;
                let half = (input_right - control_x) * 0.5 * focus_t;
                row_clip.line_segment(
                    [egui::pos2(mid - half, y), egui::pos2(mid + half, y)],
                    egui::Stroke::new(2.0, with_opacity(palette.accent, focus_t)),
                );
            }
            let label_color = if invalid {
                palette.danger
            } else {
                ui::mix(palette.muted, palette.soft, focus_t.max(hover_t * 0.45))
            };
            row_clip.text(
                egui::pos2(row_rect.left() + FORM_PAD_X, row_rect.center().y),
                egui::Align2::LEFT_CENTER,
                t(key),
                bold_font(11.5),
                label_color,
            );
            let prev_opacity = ui.opacity();
            ui.multiply_opacity(effective_alpha);
            match *key {
                "approveGuests" => {
                    let clicked = paint_options(
                        ui,
                        &row_clip,
                        palette,
                        control_x,
                        false,
                        row_rect.center().y,
                        &[
                            (t("settings.off"), !self.host_approval),
                            (t("settings.on"), self.host_approval),
                        ],
                        "host_approval",
                        interact_row,
                    );
                    if let Some(index) = clicked {
                        self.host_approval = index == 1;
                        self.persist_settings();
                    }
                }
                "server.address" if interact_row => {
                    let input_rect = egui::Rect::from_min_max(
                        egui::pos2(control_x, row_rect.center().y - 15.0),
                        egui::pos2(input_right, row_rect.center().y + 15.0),
                    );
                    let hint = t("placeholder.server");
                    let hint_color = if invalid {
                        ui::mix(palette.window, palette.danger, 0.55)
                    } else {
                        palette.dim
                    };
                    let resp = paint_text_field(
                        ui,
                        input_rect,
                        "field_server",
                        &mut self.server_url,
                        hint,
                        mono_font(12.0),
                        palette.text,
                        hint_color,
                        false,
                        !disabled,
                    );
                    if self.focus_field == Some(FieldId::Server) {
                        resp.request_focus();
                        self.focus_field = None;
                    }
                    if resp.changed() && self.invalid_field == Some(FieldId::Server) {
                        self.invalid_field = None;
                        if self.form_error == Some("error.serverAddress") {
                            self.form_error = None;
                        }
                    }
                }
                _ => {}
            }
            ui.set_opacity(prev_opacity);
        }

        // Inline error note below the panel.
        if let Some(key) = self.form_error {
            let error_top = panel_bottom + 10.0;
            painter.text(
                egui::pos2(content.left() + 2.0, error_top),
                egui::Align2::LEFT_TOP,
                t(key),
                font(11.0),
                palette.danger,
            );
        }
        let insecure_http =
            self.transport == TransportMode::Server && is_insecure_lobby_url(&self.server_url);
        let hint_top = panel_bottom
            + if self.form_error.is_some() {
                27.0
            } else {
                10.0
            };
        if insecure_http {
            painter.text(
                egui::pos2(content.left() + 2.0, hint_top),
                egui::Align2::LEFT_TOP,
                t("form.insecureHttp"),
                font(10.5),
                palette.amber,
            );
        }
        if self.form_error.is_none()
            && mode == Mode::Join
            && self.transport == TransportMode::Steam
            && let Some(selection) = &self.steam_lobby_selection
        {
            let text = self.steam_lobby_selection_text(selection);
            painter.text(
                egui::pos2(content.left() + 2.0, panel_bottom + 10.0),
                egui::Align2::LEFT_TOP,
                text,
                font(10.5),
                palette.muted,
            );
        }
        // Paste invite from the clipboard.
        if paste_clicked {
            self.paste_invite();
        }

        // Footer primary action.
        let footer_rect = egui::Rect::from_min_size(
            egui::pos2(content.left(), content.bottom() - FOOTER_BTN_H),
            egui::vec2(content.width(), FOOTER_BTN_H),
        );
        let (label, loading_state) = if loading {
            (
                if mode == Mode::Host {
                    t("loading.creating")
                } else {
                    t("loading.connecting")
                },
                true,
            )
        } else {
            (
                if mode == Mode::Host {
                    t("createNetwork")
                } else {
                    t("connect")
                },
                false,
            )
        };
        let submit_resp = paint_button(
            ui,
            footer_rect,
            "form_submit",
            label,
            ButtonKind::Primary,
            ButtonStyle {
                icon: None,
                loading: loading_state,
                enabled: !loading,
            },
            palette,
        );
        if loading {
            ui.ctx().request_repaint_after(Duration::from_millis(16));
        }
        if submit_resp.clicked() {
            if self.steam_lobby_popup_open
                && mode == Mode::Join
                && self.transport == TransportMode::Steam
            {
                self.steam_lobby_popup_open = false;
            } else {
                self.submit_form();
            }
        }
        if mode == Mode::Join && self.transport == TransportMode::Steam {
            self.render_steam_lobbies_popup(&ctx, content, panel_top, palette);
        }
    }

    fn apply_join_code(&mut self, parsed: ParsedCode) {
        self.mode = Mode::Join;
        self.transport = parsed.transport;
        self.set_transport_for_mode(Mode::Join, parsed.transport);
        self.join_code = parsed.code;
        if self.transport == TransportMode::Steam {
            self.join_password.clear();
        }
        self.form_error = None;
        self.invalid_field = None;
        self.focus_field = Some(FieldId::Code);
        self.steam_lobby_selection = None;
        self.steam_lobby_popup_open = false;
        self.navigate(Screen::Join);
        self.persist_settings();
    }

    fn paste_invite(&mut self) {
        let text = match arboard::Clipboard::new() {
            Ok(mut clipboard) => match clipboard.get_text() {
                Ok(text) => text,
                Err(err) => {
                    self.log(
                        "log.clipboardError",
                        LogLevel::Error,
                        &[("err", err.to_string())],
                    );
                    return;
                }
            },
            Err(err) => {
                self.log(
                    "log.clipboardError",
                    LogLevel::Error,
                    &[("err", err.to_string())],
                );
                return;
            }
        };
        match parse_join_code(&text) {
            Some(parsed) => {
                self.apply_join_code(parsed);
                self.log("log.pasted", LogLevel::Info, &[]);
            }
            None => {
                self.log("log.pasteFailed", LogLevel::Warn, &[]);
            }
        }
    }

    fn stop_steam_lobby_watch(&mut self) {
        self.steam_lobby_watch = None;
        self.steam_lobby_watch_was_open = false;
        self.steam_lobby_popup_open = false;
        self.steam_lobby_popup_last = None;
        self.steam_lobby_icon_rect = None;
        self.steam_lobby_popup_rect = None;
        self.steam_lobbies_online = None;
    }

    fn steam_lobbies_icon_enabled(&self) -> bool {
        self.steam_online && self.steam_lobbies_online != Some(false)
    }

    fn poll_steam_lobbies(&mut self, ctx: &egui::Context) {
        let mut updates = Vec::new();
        let mut disconnected = false;
        if let Some(process) = &self.steam_lobby_watch {
            loop {
                match process.try_recv() {
                    Ok(update) => updates.push(update),
                    Err(std_mpsc::TryRecvError::Empty) => break,
                    Err(std_mpsc::TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }
        if disconnected {
            self.steam_lobby_watch = None;
            self.steam_lobbies_online = Some(false);
            self.steam_lobbies_error = Some("Steam lobby watcher process stopped".to_owned());
            self.steam_lobbies_loaded = true;
            self.steam_lobby_popup_open = false;
        }
        for update in updates {
            self.steam_lobbies = update.lobbies;
            let now = Instant::now();
            let live_codes: std::collections::HashSet<String> = self
                .steam_lobbies
                .iter()
                .map(|lobby| lobby.code.clone())
                .collect();
            self.steam_lobby_seen
                .retain(|code, _| live_codes.contains(code));
            for code in live_codes {
                self.steam_lobby_seen.entry(code).or_insert(now);
            }
            self.steam_lobbies_online = Some(update.steam_online);
            self.steam_lobbies_loaded = update.loaded;
            self.steam_lobbies_updated_at = Some(Instant::now());
            self.steam_lobbies_error = update.error;
            if let Some(err) = &self.steam_lobbies_error {
                if self.steam_lobby_logged_error.as_deref() != Some(err.as_str()) {
                    self.steam_lobby_logged_error = Some(err.clone());
                    self.log(
                        "log.steamFriendsFailed",
                        LogLevel::Warn,
                        &[("err", err.clone())],
                    );
                }
            } else {
                self.steam_lobby_logged_error = None;
            }
            if !update.steam_online && self.steam_lobby_popup_open {
                self.steam_lobby_popup_open = false;
            }
            if self
                .steam_lobby_focus
                .is_some_and(|i| i >= self.steam_lobbies.len())
            {
                self.steam_lobby_focus = self.steam_lobbies.len().checked_sub(1);
            }
            ctx.request_repaint();
        }
    }

    fn sync_steam_lobby_watch(&mut self, ctx: &egui::Context) {
        let active_here = matches!(self.screen, Screen::Join)
            && self.mode == Mode::Join
            && self.transport == TransportMode::Steam
            && self.active.is_none()
            && self.pending_command.is_none()
            && self.form_loading.is_none()
            && self.steam_online;
        if !active_here {
            if self.steam_lobby_watch.is_some() {
                self.stop_steam_lobby_watch();
            }
            self.steam_lobby_popup_open = false;
            return;
        }
        let fast = self.steam_lobby_popup_open;
        if self.steam_lobby_watch.is_none() {
            match SteamLobbyProcess::start() {
                Ok(mut process) => {
                    if fast {
                        process.set_fast(true);
                    }
                    process.refresh();
                    self.steam_lobby_watch = Some(process);
                    self.steam_lobby_logged_error = None;
                }
                Err(err) => {
                    self.steam_lobbies_error = Some(err);
                    self.steam_lobbies_loaded = true;
                    self.steam_lobbies_online = Some(false);
                }
            }
        } else if let Some(process) = self.steam_lobby_watch.as_mut() {
            if fast != self.steam_lobby_watch_was_open {
                process.set_fast(fast);
            }
            if fast && !self.steam_lobby_watch_was_open {
                process.refresh();
            }
        }
        self.steam_lobby_watch_was_open = fast;
        ctx.request_repaint_after(Duration::from_millis(120));
    }

    fn select_steam_lobby(&mut self, lobby: SteamLobby) {
        if self.form_loading.is_some() || self.active.is_some() || self.pending_command.is_some() {
            return;
        }
        self.mode = Mode::Join;
        self.transport = TransportMode::Steam;
        self.set_transport_for_mode(Mode::Join, TransportMode::Steam);
        self.join_code = lobby.code;
        self.join_password.clear();
        self.form_error = None;
        self.invalid_field = None;
        self.steam_lobby_popup_open = false;
        self.steam_lobby_selection = Some(SteamLobbySelection {
            network_name: lobby.network_name,
            host_name: lobby.host_name,
            has_password: lobby.has_password,
            approval_required: lobby.approval_required,
        });
        self.persist_settings();
        if lobby.has_password {
            self.focus_field = Some(FieldId::Password);
        } else {
            self.focus_field = None;
            self.submit_form();
        }
    }

    fn steam_lobby_selection_text(&self, selection: &SteamLobbySelection) -> String {
        let mut parts = vec![
            selection.network_name.clone(),
            self.tf(
                "steamFriends.host",
                &[("name", selection.host_name.as_str())],
            ),
        ];
        let mut flags = Vec::new();
        if selection.has_password {
            flags.push(self.t("steamFriends.password"));
        }
        if selection.approval_required {
            flags.push(self.t("steamFriends.approval"));
        }
        if !flags.is_empty() {
            parts.push(flags.join(&format!(" {} ", self.t("steamFriends.and"))));
        }
        parts.join(" · ")
    }

    fn render_steam_lobbies_popup(
        &mut self,
        ctx: &egui::Context,
        content: egui::Rect,
        panel_top: f32,
        palette: &Palette,
    ) {
        let open = self.steam_lobby_popup_open && self.steam_lobbies_icon_enabled();
        if !open && self.steam_lobby_popup_open {
            self.steam_lobby_popup_open = false;
        }
        let anim = if self.reduced_motion {
            if open { 1.0 } else { 0.0 }
        } else {
            ctx.animate_bool_with_time(egui::Id::unique("lans_steam_lobbies_anim"), open, 0.14)
        };
        if !open && anim <= 0.001 {
            self.steam_lobby_popup_last = None;
            self.steam_lobby_popup_rect = None;
            return;
        }
        if (open && anim < 1.0) || (!open && anim > 0.0) {
            ctx.request_repaint_after(Duration::from_millis(16));
        }
        let online = self.steam_lobbies_icon_enabled();
        let snapshot = if open {
            let snap = SteamLobbyPopupSnapshot {
                lobbies: self.steam_lobbies.clone(),
                error: self.steam_lobbies_error.clone(),
                loaded: self.steam_lobbies_loaded,
                online,
            };
            self.steam_lobby_popup_last = Some(snap.clone());
            snap
        } else {
            self.steam_lobby_popup_last
                .clone()
                .unwrap_or(SteamLobbyPopupSnapshot {
                    lobbies: Vec::new(),
                    error: None,
                    loaded: true,
                    online: false,
                })
        };

        let popup_left = content.left() + FORM_PAD_X + FORM_LABEL_W + FORM_LABEL_GAP;
        let popup_width = content.right() - popup_left - FORM_PAD_X;
        let rows = snapshot.lobbies.len();
        let max_rows = 4usize;
        let visible_rows = rows.min(max_rows);
        let body_height = if rows > 0 {
            visible_rows as f32 * 45.0
        } else {
            76.0
        };
        let popup_height = body_height + 2.0;
        let top = panel_top + FORM_ROW_H;
        let ease = 1.0 - (1.0 - anim).powi(3);
        let pos = egui::pos2(popup_left, top - 3.0 * (1.0 - ease));
        let popup_rect = egui::Rect::from_min_size(pos, egui::vec2(popup_width, popup_height));
        self.steam_lobby_popup_rect = Some(popup_rect);

        let max_scroll = rows.saturating_sub(max_rows) as f32 * 45.0;
        if open
            && rows > max_rows
            && let Some(pointer) = ctx.pointer_hover_pos()
            && popup_rect.contains(pointer)
        {
            let delta = ctx.input(|i| i.smooth_scroll_delta.y);
            if delta != 0.0 {
                self.steam_lobby_scroll = (self.steam_lobby_scroll - delta).clamp(0.0, max_scroll);
                ctx.request_repaint();
            }
        }
        self.steam_lobby_scroll = self.steam_lobby_scroll.clamp(0.0, max_scroll);
        let scroll = self.steam_lobby_scroll;
        let mut clicked_index: Option<usize> = None;
        let focus_index = self.steam_lobby_focus;
        let content_rect = popup_rect.shrink(1.0);

        let area = egui::Area::new(egui::Id::unique("lans_steam_lobbies_popup"))
            .fixed_pos(pos)
            .order(egui::Order::Foreground)
            .interactable(true);
        area.show(ctx, |ui| {
            let (rect, _) =
                ui.allocate_exact_size(egui::vec2(popup_width, popup_height), egui::Sense::hover());
            let prev_opacity = ui.opacity();
            ui.multiply_opacity(ease.max(0.01));
            let painter = ui.painter().clone();
            ui::paint_shadow(
                &painter,
                rect,
                8.0,
                with_opacity(palette.shadow, ease * 0.7),
                16,
                4,
            );
            painter.rect_filled(rect, rounded(8.0), palette.popover);
            painter.rect_stroke(
                rect,
                rounded(8.0),
                egui::Stroke::new(1.0, palette.popover_border),
                egui::StrokeKind::Inside,
            );
            let clip = painter.with_clip_rect(content_rect);
            if snapshot.lobbies.is_empty() {
                let (title, hint, color) = if !snapshot.online {
                    (
                        self.t("steamFriends.steamOffline"),
                        Some(self.t("steamFriends.offlineHint")),
                        palette.amber,
                    )
                } else if snapshot.error.is_some() {
                    (self.t("steamFriends.loadFailed"), None, palette.amber)
                } else if !snapshot.loaded {
                    (self.t("steamFriends.loading"), None, palette.muted)
                } else {
                    (
                        self.t("steamFriends.emptyTitle"),
                        Some(self.t("steamFriends.emptyHint")),
                        palette.soft,
                    )
                };
                let text_x = content_rect.left() + 12.0;
                let center_y = content_rect.center().y;
                if let Some(hint) = hint {
                    clip.text(
                        egui::pos2(text_x, center_y - 8.0),
                        egui::Align2::LEFT_CENTER,
                        title,
                        bold_font(11.5),
                        color,
                    );
                    clip.text(
                        egui::pos2(text_x, center_y + 8.5),
                        egui::Align2::LEFT_CENTER,
                        hint,
                        font(9.5),
                        palette.dim,
                    );
                } else {
                    clip.text(
                        egui::pos2(text_x, center_y),
                        egui::Align2::LEFT_CENTER,
                        title,
                        bold_font(11.5),
                        color,
                    );
                }
            } else {
                let password_label = self.t("steamFriends.password");
                let approval_label = self.t("steamFriends.approval");
                for (index, lobby) in snapshot.lobbies.iter().enumerate() {
                    let appear = if self.reduced_motion {
                        1.0
                    } else {
                        let elapsed = self
                            .steam_lobby_seen
                            .get(&lobby.code)
                            .map(|seen| seen.elapsed().as_secs_f32())
                            .unwrap_or(10.0);
                        let alpha = cascade_alpha(elapsed, index);
                        if alpha < 1.0 {
                            ctx.request_repaint_after(Duration::from_millis(16));
                        }
                        alpha
                    };
                    if appear <= 0.001 {
                        continue;
                    }
                    let row_top =
                        content_rect.top() + index as f32 * 45.0 - scroll + (1.0 - appear) * 2.0;
                    if row_top + 45.0 <= content_rect.top() || row_top >= content_rect.bottom() {
                        continue;
                    }
                    let row_rect = egui::Rect::from_min_size(
                        egui::pos2(content_rect.left(), row_top),
                        egui::vec2(content_rect.width(), 45.0),
                    );
                    let mut row_clip = clip.with_clip_rect(content_rect.intersect(row_rect));
                    row_clip.multiply_opacity(appear.max(0.01));
                    let hovered = open
                        && ctx
                            .pointer_hover_pos()
                            .is_some_and(|pointer| row_rect.contains(pointer));
                    if hovered {
                        row_clip.rect_filled(row_rect, 0.0, with_opacity(palette.accent, 0.06));
                    }
                    if open && focus_index == Some(index) {
                        row_clip.rect_filled(row_rect, 0.0, with_opacity(palette.accent, 0.08));
                    }
                    let left = row_rect.left() + 12.0;
                    let max_name_w = row_rect.width() - 24.0;
                    let name =
                        ellipsize_text(&row_clip, &lobby.network_name, bold_font(12.5), max_name_w);
                    row_clip.text(
                        egui::pos2(left, row_rect.center().y - 7.5),
                        egui::Align2::LEFT_CENTER,
                        &name,
                        bold_font(12.5),
                        palette.text,
                    );
                    let sub_y = row_rect.center().y + 8.0;
                    let max_x = row_rect.right() - 12.0;
                    let sub_font = font(9.5);
                    let mut x = left;
                    let host_text =
                        self.tf("steamFriends.host", &[("name", lobby.host_name.as_str())]);
                    let host_text = ellipsize_text(
                        &row_clip,
                        &host_text,
                        sub_font.clone(),
                        (max_x - x).max(0.0),
                    );
                    row_clip.text(
                        egui::pos2(x, sub_y),
                        egui::Align2::LEFT_CENTER,
                        &host_text,
                        sub_font.clone(),
                        palette.muted,
                    );
                    x += text_width(&row_clip, &host_text, sub_font.clone());
                    if lobby.has_password {
                        paint_lobby_flag(
                            &row_clip,
                            &mut x,
                            max_x,
                            sub_y,
                            Icon::Lock,
                            password_label,
                            palette.amber,
                            palette,
                        );
                    }
                    if lobby.approval_required {
                        paint_lobby_flag(
                            &row_clip,
                            &mut x,
                            max_x,
                            sub_y,
                            Icon::Approval,
                            approval_label,
                            palette.accent,
                            palette,
                        );
                    }
                    if open {
                        let resp = ui.interact(
                            row_rect,
                            ui.scope_id().with(("steam_lobby_row", index)),
                            egui::Sense::click(),
                        );
                        if resp.clicked() {
                            clicked_index = Some(index);
                        }
                    }
                    if index + 1 < rows {
                        row_clip.line_segment(
                            [
                                egui::pos2(content_rect.left(), row_rect.bottom() - 1.0),
                                egui::pos2(content_rect.right(), row_rect.bottom() - 1.0),
                            ],
                            egui::Stroke::new(1.0, palette.border_soft),
                        );
                    }
                }
            }
            ui.set_opacity(prev_opacity);
        });

        if open {
            if let Some(index) = clicked_index {
                if let Some(lobby) = snapshot.lobbies.get(index).cloned() {
                    self.select_steam_lobby(lobby);
                }
            } else {
                let up = ctx.input(|i| i.key_pressed(egui::Key::ArrowUp));
                let down = ctx.input(|i| i.key_pressed(egui::Key::ArrowDown));
                let enter = ctx.input(|i| i.key_pressed(egui::Key::Enter));
                let escape = ctx.input(|i| i.key_pressed(egui::Key::Escape));
                if !snapshot.lobbies.is_empty() {
                    if down {
                        self.steam_lobby_focus = Some(match self.steam_lobby_focus {
                            None => 0,
                            Some(index) => (index + 1).min(snapshot.lobbies.len() - 1),
                        });
                        ctx.request_repaint();
                    }
                    if up {
                        self.steam_lobby_focus = Some(match self.steam_lobby_focus {
                            None => snapshot.lobbies.len() - 1,
                            Some(index) => index.saturating_sub(1),
                        });
                        ctx.request_repaint();
                    }
                    if enter
                        && let Some(index) = self.steam_lobby_focus
                        && let Some(lobby) = snapshot.lobbies.get(index).cloned()
                    {
                        self.select_steam_lobby(lobby);
                    }
                }
                if escape {
                    self.steam_lobby_popup_open = false;
                } else if ctx.input(|i| i.pointer.any_click())
                    && let Some(pointer) = ctx.pointer_interact_pos()
                {
                    let inside_popup = popup_rect.contains(pointer);
                    let inside_icon = self
                        .steam_lobby_icon_rect
                        .is_some_and(|rect| rect.contains(pointer));
                    if !inside_popup && !inside_icon {
                        self.steam_lobby_popup_open = false;
                    }
                }
            }
        }
    }

    fn active_uses_local_server(&self) -> bool {
        let Some(active) = &self.active else {
            return false;
        };
        if active.transport != TransportMode::Server {
            return false;
        }
        let local = non_empty(self.local_server_url.clone())
            .unwrap_or_else(|| local_server::preview_url(true));
        let current = self.server_url.trim();
        !current.is_empty()
            && current
                .trim_end_matches('/')
                .eq_ignore_ascii_case(local.trim_end_matches('/'))
    }

    fn stop_session_if_local_server(&mut self) {
        if !self.active_uses_local_server() {
            return;
        }
        if let Some(active) = self.active.as_mut() {
            active.stop_requested = true;
            let _ = active.commands.send(WorkerCommand::Stop);
        }
        self.active = None;
        self.pending_command = None;
        self.pending_reconnect = None;
        self.form_loading = None;
        self.auto_reconnect_at = None;
        self.auto_reconnect_attempt = 0;
        self.reconnect_chain = false;
        self.ping_inflight.clear();
        self.ping_beat = None;
        self.pending_join_requests.clear();
        self.members_scroll = 0.0;
        self.context_menu = None;
        self.status_pinned = false;
        self.log("log.sessionStopped", LogLevel::Info, &[]);
    }

    fn stop_local_server(&mut self) {
        if self.local_server.stop() {
            self.local_server_running_last = false;
            self.log("log.localServerStopped", LogLevel::Info, &[]);
            self.stop_session_if_local_server();
        }
    }

    fn create_network_on_local_server(&mut self, url: String) {
        self.mode = Mode::Host;
        self.transport = TransportMode::Server;
        self.server_url = url;
        self.set_transport_for_mode(Mode::Host, TransportMode::Server);
        if self.host_network.trim().is_empty() {
            self.host_network = "LAN".to_owned();
        }
        if let Err((field, key)) = self.validate_form(Mode::Host, TransportMode::Server) {
            self.form_error = Some(key);
            self.invalid_field = Some(field);
            let mode = self.mode;
            self.navigate(if mode == Mode::Host {
                Screen::Create
            } else {
                Screen::Join
            });
            return;
        }
        let command = self.build_command(Mode::Host);
        self.auto_reconnect_at = None;
        self.auto_reconnect_attempt = 0;
        self.reconnect_chain = false;
        self.auto_host_fallback = false;
        self.reconnect_title = None;
        self.log("log.creatingNetwork", LogLevel::Info, &[]);
        self.launch_command(command);
        self.navigate(Screen::Network);
    }

    fn start_local_server(&mut self, lan: bool) {
        let custom_url = non_empty(self.local_server_url.clone());
        let result = if custom_url.is_some() {
            self.local_server.start_with_url(custom_url.as_deref())
        } else {
            self.local_server.start(lan)
        };
        match result {
            Ok(url) => {
                self.local_server_running_last = true;
                let first_created = !self.local_server_created;
                self.local_server_lan = lan;
                self.local_server_created = true;
                if first_created {
                    self.server_tab_new_until = Some(Instant::now() + Duration::from_millis(1600));
                }
                if matches!(
                    self.form_error,
                    Some(
                        "error.localServer" | "error.localServerPort" | "error.localServerAddress"
                    )
                ) {
                    self.form_error = None;
                }
                self.local_server_url = url.clone();
                self.server_url = url.clone();
                self.persist_settings();
                self.log("log.localServerStarted", LogLevel::Success, &[("url", url)]);
            }
            Err(LocalServerError::InvalidAddress) => {
                self.form_error = Some("error.localServerAddress");
                self.log(
                    "log.localServerFailed",
                    LogLevel::Error,
                    &[("err", "invalid local server address".to_owned())],
                );
            }
            Err(LocalServerError::MissingBinary) => {
                self.form_error = Some("error.localServer");
                self.log("log.localServerMissing", LogLevel::Error, &[]);
            }
            Err(LocalServerError::PortInUse) => {
                self.form_error = Some("error.localServerPort");
                self.log(
                    "log.localServerFailed",
                    LogLevel::Error,
                    &[("err", "ports 8080/40000 are already in use".to_owned())],
                );
            }
            Err(LocalServerError::Exited) => {
                self.form_error = Some("error.localServer");
                self.log(
                    "log.localServerFailed",
                    LogLevel::Error,
                    &[("err", "lans-server.exe exited immediately".to_owned())],
                );
            }
            Err(LocalServerError::Spawn(err)) => {
                self.form_error = Some("error.localServer");
                self.log(
                    "log.localServerFailed",
                    LogLevel::Error,
                    &[("err", err.to_string())],
                );
            }
        }
    }

    // -----------------------------------------------------------------------
    // Local server screen

    fn render_server(&mut self, ui: &mut egui::Ui, content: egui::Rect, palette: &Palette) {
        let lang = self.lang;
        let t = |key: &str| i18n::tr(lang, key);
        let painter = ui.painter().clone();
        let ctx = ui.ctx().clone();
        let reduced_motion = self.reduced_motion;
        let running = self.local_server_running_last;
        let topbar = egui::Rect::from_min_size(
            egui::pos2(content.left(), content.top()),
            egui::vec2(content.width(), TOPBAR_H),
        );
        let title = t("server.title");
        let title_font = bold_font(23.0);
        let title_rect = painter.text(
            egui::pos2(content.left(), topbar.center().y),
            egui::Align2::LEFT_CENTER,
            title,
            title_font.clone(),
            palette.text,
        );
        let status_color = if running {
            palette.success
        } else {
            palette.dim
        };
        painter.circle_filled(
            egui::pos2(title_rect.right() + 16.0, topbar.center().y),
            4.5,
            status_color,
        );
        let journal_rect = egui::Rect::from_min_size(
            egui::pos2(content.right() - 72.0, topbar.center().y - 18.0),
            egui::vec2(36.0, 36.0),
        );
        let journal_resp = ui::paint_icon_segment(
            ui,
            journal_rect,
            "server_journal",
            Icon::Journal,
            self.journal_open,
            true,
            palette,
        );
        if journal_resp.clicked() {
            self.journal_open = !self.journal_open;
            if self.journal_open {
                self.journal_stick = true;
                self.journal_pending_bottom = true;
                self.status_pinned = false;
                self.context_menu = None;
            }
        }
        let power_rect = egui::Rect::from_min_size(
            egui::pos2(content.right() - 36.0, topbar.center().y - 18.0),
            egui::vec2(36.0, 36.0),
        );
        let power_resp = ui::paint_icon_segment(
            ui,
            power_rect,
            "server_power",
            Icon::Power,
            false,
            true,
            palette,
        );
        if power_resp.clicked() {
            if running {
                self.stop_local_server();
            } else {
                self.start_local_server(true);
            }
        }
        let divider_y = topbar.bottom() + 22.0;
        ui::horizontal_line(
            &painter,
            content.left(),
            content.right(),
            divider_y,
            palette.border,
        );
        let panel_top = divider_y + 1.0 + 18.0;
        let panel_left = content.left();
        let panel_width = content.width();
        let row_h = 46.0;
        let rows = 4usize;
        let panel_rect = egui::Rect::from_min_size(
            egui::pos2(panel_left, panel_top),
            egui::vec2(panel_width, rows as f32 * row_h),
        );
        let mut row_alphas = [1.0f32; 4];
        if !reduced_motion {
            let entry_elapsed = self.screen_anim_start.elapsed().as_secs_f32();
            for (index, alpha) in row_alphas.iter_mut().enumerate() {
                *alpha = cascade_alpha(entry_elapsed, index);
                if *alpha < 1.0 {
                    ctx.request_repaint_after(Duration::from_millis(16));
                }
            }
        }
        let display_url = non_empty(self.local_server_url.clone())
            .unwrap_or_else(|| local_server::preview_url(true));
        let relay = local_server::relay_address(&display_url);
        let mut edited_url = self.local_server_url.clone();
        let local_session = running && self.active_uses_local_server();
        let invite_code = if local_session {
            self.active
                .as_ref()
                .and_then(|active| active.lobby.as_ref())
                .map(|lobby| lobby.share_code.trim().to_owned())
                .filter(|code| !code.is_empty())
        } else {
            None
        };
        let network_value = if local_session {
            match &self.active {
                Some(active) => {
                    let title = active
                        .lobby
                        .as_ref()
                        .map(|lobby| lobby.network_name.clone())
                        .filter(|name| !name.trim().is_empty())
                        .unwrap_or_else(|| active.pending_title.clone());
                    format!(
                        "{} · {} {}",
                        title,
                        active.peers.len() + 1,
                        t("server.members")
                    )
                }
                None => "—".to_owned(),
            }
        } else {
            "—".to_owned()
        };
        let row_rect = |index: usize| {
            egui::Rect::from_min_size(
                egui::pos2(panel_left, panel_top + index as f32 * row_h),
                egui::vec2(panel_width, row_h),
            )
        };
        for (index, &alpha) in row_alphas.iter().enumerate() {
            let row = row_rect(index);
            if index > 0 {
                ui::horizontal_line(
                    &painter,
                    panel_rect.left(),
                    panel_rect.right(),
                    row.top(),
                    with_opacity(palette.border_soft, alpha),
                );
            }
            let label = match index {
                0 => t("server.httpAddress"),
                1 => t("server.udpRelay"),
                2 => t("server.network"),
                _ => t("server.code"),
            };
            painter.text(
                egui::pos2(row.left() + FORM_PAD_X, row.center().y),
                egui::Align2::LEFT_CENTER,
                label,
                bold_font(11.5),
                with_opacity(palette.muted, alpha),
            );
            match index {
                0 => {
                    let value_left = row.left() + FORM_PAD_X + FORM_LABEL_W + FORM_LABEL_GAP;
                    if running {
                        painter.text(
                            egui::pos2(value_left, row.center().y),
                            egui::Align2::LEFT_CENTER,
                            &display_url,
                            mono_font(10.5),
                            with_opacity(palette.text, alpha),
                        );
                    } else {
                        let field_right = row.right() - FORM_PAD_X;
                        let input_rect = egui::Rect::from_min_max(
                            egui::pos2(value_left, row.center().y - 15.0),
                            egui::pos2(field_right, row.center().y + 15.0),
                        );
                        let hint = local_server::preview_url(true);
                        let _ = paint_text_field(
                            ui,
                            input_rect,
                            "server_http_url",
                            &mut edited_url,
                            &hint,
                            mono_font(10.5),
                            palette.text,
                            palette.dim,
                            false,
                            true,
                        );
                    }
                }
                1 => {
                    let value_left = row.left() + FORM_PAD_X + FORM_LABEL_W + FORM_LABEL_GAP;
                    painter.text(
                        egui::pos2(value_left, row.center().y),
                        egui::Align2::LEFT_CENTER,
                        &relay,
                        mono_font(10.5),
                        with_opacity(if running { palette.text } else { palette.dim }, alpha),
                    );
                }
                2 => {
                    let value_left = row.left() + FORM_PAD_X + FORM_LABEL_W + FORM_LABEL_GAP;
                    painter.text(
                        egui::pos2(value_left, row.center().y),
                        egui::Align2::LEFT_CENTER,
                        &network_value,
                        font(11.5),
                        with_opacity(
                            if network_value == "—" {
                                palette.dim
                            } else {
                                palette.success
                            },
                            alpha,
                        ),
                    );
                }
                _ => {
                    let value_left = row.left() + FORM_PAD_X + FORM_LABEL_W + FORM_LABEL_GAP;
                    let code_font = if invite_code.is_some() {
                        mono_font(10.5)
                    } else {
                        font(11.5)
                    };
                    let shown = invite_code
                        .as_deref()
                        .map(|code| ui::ellipsize(&painter, code, code_font.clone(), 250.0))
                        .unwrap_or_else(|| "—".to_owned());
                    painter.text(
                        egui::pos2(value_left, row.center().y),
                        egui::Align2::LEFT_CENTER,
                        shown,
                        code_font,
                        with_opacity(
                            if invite_code.is_some() {
                                palette.text
                            } else {
                                palette.dim
                            },
                            alpha,
                        ),
                    );
                }
            }
        }
        if edited_url != self.local_server_url {
            self.local_server_url = edited_url;
            self.persist_settings();
        }
        if let Some(key) = self.form_error {
            painter.text(
                egui::pos2(content.left() + 2.0, panel_rect.bottom() + 12.0),
                egui::Align2::LEFT_TOP,
                t(key),
                font(10.5),
                palette.danger,
            );
        }
        let footer_gap = 10.0;
        let footer_w = (content.width() - footer_gap) / 2.0;
        let footer_top = content.bottom() - FOOTER_BTN_H;
        let code_rect = egui::Rect::from_min_size(
            egui::pos2(content.left(), footer_top),
            egui::vec2(footer_w, FOOTER_BTN_H),
        );
        let address_rect = egui::Rect::from_min_size(
            egui::pos2(content.left() + footer_w + footer_gap, footer_top),
            egui::vec2(footer_w, FOOTER_BTN_H),
        );
        let pending_start = self.pending_command.is_some();
        let any_active = self.active.is_some();
        let local_starting =
            pending_start || (self.active_uses_local_server() && invite_code.is_none());
        let primary_label = if invite_code.is_some() {
            t("server.copyCode")
        } else if local_starting {
            t("loading.creating")
        } else {
            t("createNetwork")
        };
        let code_resp = paint_button(
            ui,
            code_rect,
            "server_primary_action",
            primary_label,
            ButtonKind::Primary,
            ButtonStyle {
                icon: None,
                loading: local_starting && invite_code.is_none() && running,
                enabled: invite_code.is_some() || (running && !any_active && !pending_start),
            },
            palette,
        );
        let address_resp = paint_button(
            ui,
            address_rect,
            "server_copy_address",
            t("server.copyAddress"),
            ButtonKind::Secondary,
            ButtonStyle {
                icon: None,
                loading: false,
                enabled: running,
            },
            palette,
        );
        if code_resp.clicked() {
            if let Some(code) = &invite_code {
                ui.ctx().copy_text(code.clone());
                self.log("log.codeCopied", LogLevel::Success, &[]);
                self.show_toast("copied");
            } else if running && !any_active && !pending_start {
                self.create_network_on_local_server(display_url.clone());
            }
        }
        if address_resp.clicked() {
            ui.ctx().copy_text(display_url.clone());
            self.log("log.codeCopied", LogLevel::Success, &[]);
            self.show_toast("copied");
        }
    }

    // -----------------------------------------------------------------------
    // Settings screen

    fn render_settings(&mut self, ui: &mut egui::Ui, content: egui::Rect, palette: &Palette) {
        let lang = self.lang;
        let t = |key: &str| i18n::tr(lang, key);
        let painter = ui.painter().clone();
        let pointer = ui.input(|input| input.pointer.hover_pos());
        let ctx = ui.ctx().clone();
        let reduced_motion = self.reduced_motion;
        let topbar = egui::Rect::from_min_size(
            egui::pos2(content.left(), content.top()),
            egui::vec2(content.width(), TOPBAR_H),
        );
        painter.text(
            egui::pos2(content.left(), topbar.center().y),
            egui::Align2::LEFT_CENTER,
            t("settings.title"),
            bold_font(23.0),
            palette.text,
        );
        let divider_y = topbar.bottom() + 22.0;
        ui::horizontal_line(
            &painter,
            content.left(),
            content.right(),
            divider_y,
            palette.border,
        );
        let panel_top = divider_y + 1.0 + 18.0;
        let panel_left = content.left();
        let panel_width = content.width();
        let rows = 8usize;
        let settings_row_h = 44.0;
        let panel_bottom = panel_top + rows as f32 * settings_row_h;
        let panel_rect = egui::Rect::from_min_size(
            egui::pos2(panel_left, panel_top),
            egui::vec2(panel_width, panel_bottom - panel_top),
        );
        let options_right = panel_rect.right() - FORM_PAD_X + 4.0;
        let mut row_alphas = [1.0f32; 8];
        if !reduced_motion {
            let entry_elapsed = self.screen_anim_start.elapsed().as_secs_f32();
            for (index, alpha) in row_alphas.iter_mut().enumerate() {
                *alpha = cascade_alpha(entry_elapsed, index);
                if *alpha < 1.0 {
                    ctx.request_repaint_after(Duration::from_millis(16));
                }
            }
        }

        let row_rect = |index: usize| {
            egui::Rect::from_min_size(
                egui::pos2(panel_left, panel_top + index as f32 * settings_row_h),
                egui::vec2(panel_width, settings_row_h),
            )
        };
        let mut about_clicked = false;
        for (index, &alpha) in row_alphas.iter().enumerate() {
            let row = row_rect(index);
            let hovered = pointer.is_some_and(|pos| row.contains(pos));
            let hover_t = if reduced_motion {
                if hovered { 1.0 } else { 0.0 }
            } else {
                let raw = ctx.animate_bool_with_time(
                    egui::Id::unique(("settings_row_hover", index)),
                    hovered,
                    0.12,
                );
                1.0 - (1.0 - raw).powi(3)
            };
            if hover_t * alpha > 0.001 {
                painter.rect_filled(row, 0.0, with_opacity(palette.hover_tint, hover_t * alpha));
            }
            if index > 0 {
                ui::horizontal_line(
                    &painter,
                    panel_rect.left(),
                    panel_rect.right(),
                    row.top(),
                    with_opacity(palette.border_soft, alpha),
                );
            }
            let label = match index {
                0 => t("settings.language"),
                1 => t("settings.theme"),
                2 => t("settings.autoconnect"),
                3 => t("settings.ping"),
                4 => t("settings.notifications"),
                5 => t("settings.startTray"),
                6 => t("settings.minimizeToTray"),
                _ => t("settings.about"),
            };
            if index == 7 {
                let about_resp = ui.interact(
                    row,
                    ui.scope_id().with("settings_about_row"),
                    egui::Sense::click(),
                );
                painter.text(
                    egui::pos2(row.left() + FORM_PAD_X, row.center().y),
                    egui::Align2::LEFT_CENTER,
                    label,
                    bold_font(11.5),
                    with_opacity(ui::mix(palette.muted, palette.soft, hover_t), alpha),
                );
                painter.text(
                    egui::pos2(row.right() - FORM_PAD_X, row.center().y),
                    egui::Align2::RIGHT_CENTER,
                    format!("v{}", env!("CARGO_PKG_VERSION")),
                    font(11.5),
                    with_opacity(palette.dim, alpha),
                );
                if about_resp.clicked() && alpha > 0.5 {
                    about_clicked = true;
                }
                continue;
            }
            painter.text(
                egui::pos2(row.left() + FORM_PAD_X, row.center().y),
                egui::Align2::LEFT_CENTER,
                label,
                bold_font(11.5),
                with_opacity(palette.muted, alpha),
            );
        }
        if about_clicked {
            self.about_modal_open = true;
            self.tooltip = None;
            ui.ctx().request_repaint();
        }

        // Row 0: language.
        let language_labels = [
            t("settings.system"),
            t("settings.russian"),
            t("settings.english"),
        ];
        let prev_opacity = ui.opacity();
        ui.multiply_opacity(row_alphas[0]);
        let clicked = paint_options(
            ui,
            &painter,
            palette,
            options_right,
            true,
            row_rect(0).center().y,
            &[
                (language_labels[0], self.language == Language::System),
                (language_labels[1], self.language == Language::Ru),
                (language_labels[2], self.language == Language::En),
            ],
            "setting_language",
            true,
        );
        ui.set_opacity(prev_opacity);
        if let Some(index) = clicked {
            self.language = match index {
                1 => Language::Ru,
                2 => Language::En,
                _ => Language::System,
            };
            self.apply_language();
            self.persist_settings();
            self.tooltip = None;
            ui.ctx().request_repaint();
        }

        // Row 1: theme.
        let theme_labels = [
            t("settings.themeSystem"),
            t("settings.dark"),
            t("settings.light"),
        ];
        let prev_opacity = ui.opacity();
        ui.multiply_opacity(row_alphas[1]);
        let clicked = paint_options(
            ui,
            &painter,
            palette,
            options_right,
            true,
            row_rect(1).center().y,
            &[
                (theme_labels[0], self.theme_setting == ThemeSetting::System),
                (theme_labels[1], self.theme_setting == ThemeSetting::Dark),
                (theme_labels[2], self.theme_setting == ThemeSetting::Light),
            ],
            "setting_theme",
            true,
        );
        ui.set_opacity(prev_opacity);
        if let Some(index) = clicked {
            self.theme_setting = match index {
                0 => ThemeSetting::System,
                2 => ThemeSetting::Light,
                _ => ThemeSetting::Dark,
            };
            self.refresh_theme(ui.ctx());
            self.persist_settings();
            ui.ctx().request_repaint();
        }

        // Row 2: autoconnect.
        let off_on = [t("settings.off"), t("settings.on")];
        let prev_opacity = ui.opacity();
        ui.multiply_opacity(row_alphas[2]);
        let clicked = paint_options(
            ui,
            &painter,
            palette,
            options_right,
            true,
            row_rect(2).center().y,
            &[
                (off_on[0], !self.autoconnect_setting),
                (off_on[1], self.autoconnect_setting),
            ],
            "setting_autoconnect",
            true,
        );
        ui.set_opacity(prev_opacity);
        if let Some(index) = clicked {
            self.autoconnect_setting = index == 1;
            self.auto_reconnect_at = None;
            self.auto_reconnect_attempt = 0;
            self.persist_settings();
            if self.autoconnect_setting && self.active.is_none() && self.last_mode.is_some() {
                self.try_autoconnect();
            }
        }

        // Row 3: background ping.
        let ping_values = [0u32, 10, 30, 60];
        let ping_labels = [
            t("settings.off"),
            t("ping.10s"),
            t("ping.30s"),
            t("ping.1m"),
        ];
        let prev_opacity = ui.opacity();
        ui.multiply_opacity(row_alphas[3]);
        let clicked = paint_options(
            ui,
            &painter,
            palette,
            options_right,
            true,
            row_rect(3).center().y,
            &[
                (ping_labels[0], self.ping_interval_secs == ping_values[0]),
                (ping_labels[1], self.ping_interval_secs == ping_values[1]),
                (ping_labels[2], self.ping_interval_secs == ping_values[2]),
                (ping_labels[3], self.ping_interval_secs == ping_values[3]),
            ],
            "setting_ping",
            true,
        );
        ui.set_opacity(prev_opacity);
        if let Some(index) = clicked {
            self.ping_interval_secs = ping_values[index];
            self.bg_ping_last = Instant::now();
            self.persist_settings();
        }

        // Row 4: desktop notifications.
        let prev_opacity = ui.opacity();
        ui.multiply_opacity(row_alphas[4]);
        let clicked = paint_options(
            ui,
            &painter,
            palette,
            options_right,
            true,
            row_rect(4).center().y,
            &[
                (off_on[0], !self.notifications_enabled),
                (off_on[1], self.notifications_enabled),
            ],
            "setting_notifications",
            true,
        );
        ui.set_opacity(prev_opacity);
        if let Some(index) = clicked {
            self.notifications_enabled = index == 1;
            if !self.notifications_enabled
                && let Ok(mut list) = self.notices.lock()
            {
                list.clear();
            }
            self.persist_settings();
        }

        // Row 5: start in tray.
        let prev_opacity = ui.opacity();
        ui.multiply_opacity(row_alphas[5]);
        let clicked = paint_options(
            ui,
            &painter,
            palette,
            options_right,
            true,
            row_rect(5).center().y,
            &[
                (off_on[0], !self.start_in_tray_setting),
                (off_on[1], self.start_in_tray_setting),
            ],
            "setting_tray",
            true,
        );
        ui.set_opacity(prev_opacity);
        if let Some(index) = clicked {
            self.start_in_tray_setting = index == 1;
            self.persist_settings();
        }

        // Row 6: minimize to tray.
        let prev_opacity = ui.opacity();
        ui.multiply_opacity(row_alphas[6]);
        let clicked = paint_options(
            ui,
            &painter,
            palette,
            options_right,
            true,
            row_rect(6).center().y,
            &[
                (off_on[0], self.close_action == CloseAction::Exit),
                (off_on[1], self.close_action == CloseAction::Tray),
            ],
            "setting_close",
            true,
        );
        ui.set_opacity(prev_opacity);
        if let Some(index) = clicked {
            self.close_action = if index == 1 {
                CloseAction::Tray
            } else {
                CloseAction::Exit
            };
            self.persist_settings();
        }

        // Footer: "Done" full width, no exit button here.
        let footer_rect = egui::Rect::from_min_size(
            egui::pos2(content.left(), content.bottom() - FOOTER_BTN_H),
            egui::vec2(content.width(), FOOTER_BTN_H),
        );
        let done_resp = paint_button(
            ui,
            footer_rect,
            "settings_done",
            t("done"),
            ButtonKind::Primary,
            ButtonStyle::default_enabled(),
            palette,
        );
        if done_resp.clicked() {
            let target = self.last_non_settings;
            self.navigate(target);
        }
    }

    // -----------------------------------------------------------------------
    // Overlays (journal, context menu, modal, toast, tooltip)

    fn render_journal_popover(
        &mut self,
        ctx: &egui::Context,
        window_rect: egui::Rect,
        palette: &Palette,
    ) {
        let open = self.journal_open;
        let anim = if self.reduced_motion {
            if open { 1.0 } else { 0.0 }
        } else {
            ctx.animate_bool_with_time(egui::Id::unique("lans_journal_anim"), open, 0.14)
        };
        if !open && anim <= 0.001 {
            self.journal_popover_rect = None;
            self.journal_log = egui::Vec2::ZERO;
            return;
        }
        if (open && anim < 1.0) || (!open && anim > 0.0) {
            ctx.request_repaint_after(Duration::from_millis(16));
        }
        let content = content_rect(window_rect);
        let pos = egui::pos2(content.right() - 360.0, content.top() + TOPBAR_H + 10.0);
        let ease = 1.0 - (1.0 - anim).powi(3);
        let shifted_pos = pos + egui::vec2(0.0, -3.0 * (1.0 - ease));
        let lang = self.lang;
        let title = i18n::tr(lang, "journal");
        let copy_tooltip = i18n::tr(lang, "copyJournal");
        let entries = &self.journal;
        let journal_text = entries
            .iter()
            .map(|entry| {
                let prefix = match entry.level {
                    LogLevel::Warn => "! ",
                    LogLevel::Error => "A- ",
                    _ => "",
                };
                format!("{} {}{}", entry.time, prefix, entry_message(lang, entry))
            })
            .collect::<Vec<_>>()
            .join("\n");
        let was_pending_bottom = self.journal_pending_bottom;
        let offset = self.journal_offset;
        let mut new_offset = offset;
        let mut new_stick = self.journal_stick;
        let mut new_log_size = self.journal_log;
        let mut copy_clicked = false;
        let area = egui::Area::new(egui::Id::unique("lans_journal"))
            .order(egui::Order::Foreground)
            .fixed_pos(shifted_pos)
            .constrain(false)
            .interactable(open);
        let shown = area.show(ctx, |ui| {
            ui.multiply_opacity(ease.max(0.01));
            egui::Frame::new()
                .fill(palette.panel)
                .stroke(egui::Stroke::new(1.0, palette.border))
                .corner_radius(12)
                .inner_margin(egui::Margin {
                    left: 13,
                    right: 13,
                    top: 11,
                    bottom: 12,
                })
                .shadow(egui::epaint::Shadow {
                    offset: [0, 14],
                    blur: 36,
                    spread: 0,
                    color: with_opacity(palette.shadow, 0.9),
                })
                .show(ui, |ui| {
                    ui.set_width(334.0);
                    ui.set_min_width(334.0);
                    ui.set_max_width(334.0);
                    ui.horizontal(|ui| {
                        ui.set_width(334.0);
                        ui.label(
                            egui::RichText::new(title)
                                .size(12.0)
                                .color(palette.soft)
                                .family(egui::FontFamily::Name(std::sync::Arc::from(
                                    ui::BOLD_FAMILY,
                                ))),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let (rect, resp) = ui
                                .allocate_exact_size(egui::vec2(20.0, 20.0), egui::Sense::click());
                            let resp = resp.on_hover_text(copy_tooltip);
                            if resp.hovered() {
                                ui.painter().rect_filled(
                                    rect.shrink(2.0),
                                    rounded(6.0),
                                    palette.hover_tint,
                                );
                            }
                            let color = if resp.hovered() {
                                palette.soft
                            } else {
                                palette.muted
                            };
                            paint_icon(
                                ui.painter(),
                                Icon::Copy,
                                egui::Rect::from_center_size(rect.center(), egui::vec2(14.0, 14.0)),
                                color,
                                1.6,
                            );
                            if resp.clicked() {
                                ui.ctx().copy_text(journal_text.clone());
                                copy_clicked = true;
                            }
                        });
                    });
                    ui.add_space(6.0);
                    let mut builder = egui::ScrollArea::vertical()
                        .id_salt("lans_journal_scroll")
                        .max_height(200.0)
                        .auto_shrink([false, true])
                        .stick_to_bottom(self.journal_stick);
                    if !self.journal_stick {
                        builder = builder.vertical_scroll_offset(offset);
                    }
                    let output = builder.show(ui, |ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        if entries.is_empty() {
                            ui.label(
                                egui::RichText::new(i18n::tr(lang, "log.empty"))
                                    .size(10.5)
                                    .color(palette.dim),
                            );
                        }
                        for entry in entries {
                            let message = entry_message(lang, entry);
                            let color = match entry.level {
                                LogLevel::Info => palette.muted,
                                LogLevel::Success => palette.success,
                                LogLevel::Warn => palette.amber,
                                LogLevel::Error => palette.danger,
                            };
                            let prefix = match entry.level {
                                LogLevel::Warn => "! ",
                                LogLevel::Error => "× ",
                                _ => "",
                            };
                            ui.horizontal_wrapped(|ui| {
                                ui.spacing_mut().item_spacing.x = 0.0;
                                ui.label(
                                    egui::RichText::new(format!("{} ", entry.time))
                                        .monospace()
                                        .size(10.5)
                                        .color(palette.dim),
                                );
                                let full = format!("{prefix}{message}");
                                ui.label(
                                    egui::RichText::new(full)
                                        .monospace()
                                        .size(10.5)
                                        .color(color),
                                );
                            });
                        }
                    });
                    new_offset = output.state.clamped_offset().y;
                    new_log_size = output.content_size;
                    let viewport_h = output.inner_rect.height();
                    new_stick = new_offset + viewport_h >= new_log_size.y - 8.0;
                    if was_pending_bottom {
                        new_stick = true;
                    }
                })
        });
        let rect = shown.response.rect;
        self.journal_popover_rect = Some(rect);
        self.journal_offset = new_offset;
        self.journal_stick = new_stick;
        self.journal_log = new_log_size;
        if was_pending_bottom {
            self.journal_pending_bottom = false;
            self.journal_stick = true;
            ctx.request_repaint();
        }
        if copy_clicked {
            self.show_toast("copied");
            ctx.request_repaint();
        }
    }

    fn render_context_menu(
        &mut self,
        ctx: &egui::Context,
        window_rect: egui::Rect,
        palette: &Palette,
    ) {
        let open = self.context_menu.is_some();
        if let Some(menu) = &self.context_menu {
            self.context_menu_last = Some(menu.clone());
        }
        let Some(menu) = self
            .context_menu
            .clone()
            .or_else(|| self.context_menu_last.clone())
        else {
            return;
        };
        let anim = if self.reduced_motion {
            if open { 1.0 } else { 0.0 }
        } else {
            ctx.animate_bool_with_time(egui::Id::unique("lans_context_menu_anim"), open, 0.14)
        };
        if !open && anim <= 0.001 {
            self.context_menu_last = None;
            return;
        }
        if (open && anim < 1.0) || (!open && anim > 0.0) {
            ctx.request_repaint_after(Duration::from_millis(16));
        }
        let ease = 1.0 - (1.0 - anim).powi(3);
        let lang = self.lang;
        let t = |key: &str| i18n::tr(lang, key);
        let now = Instant::now();
        let kick_label = t("context.kick");
        let transfer_label = t("context.transferHost");
        let copy_label = if menu.copied_until.is_some_and(|until| now < until) {
            t("context.copied")
        } else {
            t("context.copyIp")
        };
        let ping_label = t("context.ping");
        let snapshot = self.network_snapshot();
        let can_kick = snapshot.can_kick;
        let can_transfer =
            snapshot.mode == Mode::Host && snapshot.transport == TransportMode::Steam;
        let labels = if menu.pending {
            Vec::new()
        } else if can_transfer {
            vec![ping_label, copy_label, transfer_label, kick_label]
        } else {
            vec![ping_label, copy_label, kick_label]
        };
        let label_font = font(12.5);
        let mut max_label_w: f32 = 0.0;
        for label in &labels {
            max_label_w = max_label_w.max(measure_text(ctx, label, label_font.clone()));
        }
        let width = if menu.pending {
            6.0 * 2.0 + 30.0 * 2.0 + 2.0
        } else {
            (max_label_w + 17.0 + 10.0 + 19.0 + 12.0 + 2.0).max(148.0)
        };
        let height = if menu.pending {
            6.0 * 2.0 + 24.0
        } else {
            6.0 * 2.0 + labels.len() as f32 * 34.0 + 11.0
        };
        let mut left = menu.anchor.x;
        let mut top = menu.anchor.y;
        if left + width > window_rect.right() - 8.0 {
            left = menu.anchor.x - width;
        }
        if top + height > window_rect.bottom() - 8.0 {
            top = menu.anchor.y - height;
        }
        left = left.clamp(8.0, (window_rect.right() - width - 8.0).max(8.0));
        top = top.clamp(8.0, (window_rect.bottom() - height - 8.0).max(8.0));
        let base_pos = egui::pos2(left, top);
        let pos = base_pos + egui::vec2(0.0, -3.0 * (1.0 - ease));
        let copied = menu.copied_until.is_some_and(|until| now < until);

        #[derive(Clone, Copy, PartialEq, Eq)]
        enum MenuAction {
            Ping,
            Copy,
            Transfer,
            Kick,
            Approve,
            Deny,
        }
        let mut clicked_action: Option<MenuAction> = None;
        let area = egui::Area::new(egui::Id::unique("lans_context_menu"))
            .order(egui::Order::Foreground)
            .fixed_pos(pos)
            .constrain(false)
            .interactable(open);
        let shown = area.show(ctx, |ui| {
            ui.multiply_opacity(ease.max(0.01));
            let (rect, _) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::hover());
            let painter = ui.painter();
            paint_shadow(
                painter,
                rect,
                11.0,
                with_opacity(palette.shadow, 0.95),
                34,
                14,
            );
            painter.rect_filled(rect, rounded(11.0), palette.popover);
            painter.rect_stroke(
                rect,
                rounded(11.0),
                egui::Stroke::new(1.0, palette.popover_border),
                egui::StrokeKind::Inside,
            );
            // Surface interaction consumes clicks inside the menu.
            let _surface = ui.interact(
                rect,
                ui.scope_id().with("menu_surface"),
                egui::Sense::click(),
            );
            let mut y = rect.top() + 6.0;
            let pointer = if open {
                ui.input(|input| input.pointer.hover_pos())
            } else {
                None
            };
            #[allow(clippy::too_many_arguments)]
            let mut draw_item = |ui: &mut egui::Ui,
                                 y: f32,
                                 icon: Option<Icon>,
                                 label: &str,
                                 action: MenuAction,
                                 danger: bool,
                                 accent: bool,
                                 muted: bool,
                                 confirm: bool,
                                 enabled: bool|
             -> f32 {
                let item_rect = egui::Rect::from_min_size(
                    egui::pos2(rect.left() + 6.0, y),
                    egui::vec2(rect.width() - 12.0, 34.0),
                );
                let hovered = enabled && pointer.is_some_and(|pos| item_rect.contains(pos));
                let resp = ui.interact(
                    item_rect,
                    ui.scope_id().with(("menu_item", action as u8)),
                    if enabled {
                        egui::Sense::click()
                    } else {
                        egui::Sense::hover()
                    },
                );
                let hovered = hovered && resp.hovered();
                let p = ui.painter();
                if hovered {
                    let fill = if danger {
                        palette.danger_menu_hover
                    } else {
                        palette.menu_hover
                    };
                    p.rect_filled(item_rect, rounded(7.0), fill);
                } else if confirm {
                    p.rect_filled(item_rect, rounded(7.0), palette.danger_menu_confirm);
                }
                let base_color = if danger {
                    palette.danger
                } else if muted || !enabled {
                    with_opacity(palette.dim, if enabled { 0.7 } else { 0.45 })
                } else if accent {
                    if hovered {
                        palette.text
                    } else {
                        palette.accent
                    }
                } else if hovered {
                    palette.text
                } else {
                    palette.soft
                };
                let text_x = if let Some(icon) = icon {
                    let icon_color = if danger {
                        palette.danger
                    } else if !enabled {
                        with_opacity(palette.dim, 0.45)
                    } else if hovered {
                        palette.accent
                    } else {
                        palette.muted
                    };
                    let icon_rect = egui::Rect::from_center_size(
                        egui::pos2(item_rect.left() + 9.0 + 8.5, item_rect.center().y),
                        egui::Vec2::splat(17.0),
                    );
                    paint_icon(p, icon, icon_rect, icon_color, 1.6);
                    item_rect.left() + 9.0 + 17.0 + 10.0
                } else {
                    item_rect.left() + 10.0
                };
                p.text(
                    egui::pos2(text_x, item_rect.center().y),
                    egui::Align2::LEFT_CENTER,
                    label,
                    label_font.clone(),
                    base_color,
                );
                if resp.clicked() && enabled {
                    clicked_action = Some(action);
                }
                y + 34.0
            };
            if menu.pending {
                let buttons = [
                    (
                        0usize,
                        MenuAction::Approve,
                        Icon::Check,
                        palette.success,
                        palette.accent,
                    ),
                    (
                        1usize,
                        MenuAction::Deny,
                        Icon::Cross,
                        palette.muted,
                        palette.danger,
                    ),
                ];
                for (index, action, icon, base_color, hover_color) in buttons {
                    let btn_rect = egui::Rect::from_min_size(
                        egui::pos2(rect.left() + 6.0 + index as f32 * 32.0, rect.top() + 6.0),
                        egui::vec2(30.0, 24.0),
                    );
                    let resp = ui.interact(
                        btn_rect,
                        ui.scope_id().with(("menu_pending", index)),
                        if open {
                            egui::Sense::click()
                        } else {
                            egui::Sense::hover()
                        },
                    );
                    let hovered = open && resp.hovered();
                    let color = if hovered { hover_color } else { base_color };
                    paint_icon(
                        ui.painter(),
                        icon,
                        egui::Rect::from_center_size(btn_rect.center(), egui::vec2(14.0, 14.0)),
                        color,
                        1.65,
                    );
                    if resp.clicked() && open {
                        clicked_action = Some(action);
                    }
                }
            } else {
                y = draw_item(
                    ui,
                    y,
                    Some(Icon::Ping),
                    ping_label,
                    MenuAction::Ping,
                    false,
                    false,
                    false,
                    false,
                    true,
                );
                y = draw_item(
                    ui,
                    y,
                    Some(Icon::Copy),
                    copy_label,
                    MenuAction::Copy,
                    false,
                    false,
                    copied,
                    false,
                    true,
                );
                if can_transfer {
                    y = draw_item(
                        ui,
                        y,
                        Some(Icon::Host),
                        transfer_label,
                        MenuAction::Transfer,
                        false,
                        false,
                        false,
                        false,
                        true,
                    );
                }
                // Separator.
                let sep_y = y + 5.0;
                ui::horizontal_line(
                    ui.painter(),
                    rect.left() + 12.0,
                    rect.right() - 12.0,
                    sep_y,
                    palette.border_soft,
                );
                y = sep_y + 6.0;
                let _ = draw_item(
                    ui,
                    y,
                    Some(Icon::Kick),
                    kick_label,
                    MenuAction::Kick,
                    true,
                    false,
                    false,
                    false,
                    can_kick,
                );
            }
            rect
        });
        if let Some(menu) = self.context_menu.as_mut() {
            menu.rect = Some(shown.response.rect);
        }
        let Some(action) = clicked_action else {
            return;
        };
        match action {
            MenuAction::Ping => {
                self.context_menu = None;
                if let Some(active) = self.active.as_ref()
                    && let Some(peer) = active.peers.get(&menu.node_id)
                {
                    if let Some(ip) = peer.ip.clone().filter(|ip| !ip.trim().is_empty()) {
                        self.spawn_ping(menu.node_id, ip, true);
                    } else {
                        if let Some(active) = self.active.as_mut()
                            && let Some(peer) = active.peers.get_mut(&menu.node_id)
                        {
                            peer.ping_ms = None;
                        }
                        self.log(
                            "log.pingNoResponse",
                            LogLevel::Info,
                            &[("name", menu.name.clone())],
                        );
                    }
                }
            }
            MenuAction::Copy => {
                if let Some(ip) = menu.ip.clone().filter(|ip| !ip.trim().is_empty()) {
                    ctx.copy_text(ip.clone());
                    self.log("log.copiedIp", LogLevel::Info, &[("ip", ip)]);
                    if let Some(state) = self.context_menu.as_mut() {
                        state.copied_until = Some(Instant::now() + Duration::from_millis(650));
                    }
                    ctx.request_repaint_after(Duration::from_millis(50));
                } else {
                    self.context_menu = None;
                }
            }
            MenuAction::Approve | MenuAction::Deny => {
                let approve = matches!(action, MenuAction::Approve);
                self.context_menu = None;
                self.pending_join_requests
                    .retain(|(node, _)| *node != menu.node_id);
                if let Some(active) = &self.active {
                    let _ = active.commands.send(WorkerCommand::SteamApprove {
                        node_id: menu.node_id.to_string(),
                        approve,
                    });
                }
                self.log(
                    if approve {
                        "log.joinApproved"
                    } else {
                        "log.joinDenied"
                    },
                    if approve {
                        LogLevel::Success
                    } else {
                        LogLevel::Warn
                    },
                    &[("name", menu.name.clone())],
                );
            }
            MenuAction::Transfer => {
                if !can_transfer {
                    return;
                }
                self.context_menu = None;
                let commands = self.active.as_ref().map(|active| active.commands.clone());
                if let Some(commands) = commands {
                    let _ = commands.send(WorkerCommand::SteamTransferHost {
                        node_id: menu.node_id.to_string(),
                    });
                    self.log(
                        "log.transferStarted",
                        LogLevel::Info,
                        &[("name", menu.name.clone())],
                    );
                }
            }
            MenuAction::Kick => {
                let Some(active) = self.active.as_ref() else {
                    self.context_menu = None;
                    return;
                };
                if !can_kick {
                    return;
                }
                self.context_menu = None;
                let mode = active.mode;
                let transport = active.transport;
                let lobby = active.lobby.clone();
                if mode == Mode::Host {
                    spawn_kick(
                        &active.commands,
                        transport,
                        lobby,
                        menu.node_id,
                        self.server_url.trim().to_owned(),
                    );
                }
            }
        }
    }

    fn render_about_modal(
        &mut self,
        ctx: &egui::Context,
        window_rect: egui::Rect,
        palette: &Palette,
    ) {
        let open = self.about_modal_open;
        let anim = if self.reduced_motion {
            if open { 1.0 } else { 0.0 }
        } else {
            ctx.animate_bool_with_time(egui::Id::unique("lans_about_anim"), open, 0.16)
        };
        if !open && anim <= 0.001 {
            return;
        }
        let mut interactive = open;
        if open && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.about_modal_open = false;
            interactive = false;
        }
        if (open && anim < 1.0) || (!open && anim > 0.0) {
            ctx.request_repaint_after(Duration::from_millis(16));
        }
        let ease = 1.0 - (1.0 - anim).powi(3);
        let lang = self.lang;
        let t = |key: &str| i18n::tr(lang, key);
        let version = self.tf("about.version", &[("version", env!("CARGO_PKG_VERSION"))]);
        let update_status = self.updater.status.clone();
        let (update_action_label, update_enabled) = match &update_status {
            UpdateStatus::Disabled => (t("update.check").to_owned(), false),
            UpdateStatus::Idle | UpdateStatus::UpToDate | UpdateStatus::Error(_) => {
                (t("update.check").to_owned(), true)
            }
            UpdateStatus::Checking => (t("update.checking").to_owned(), false),
            UpdateStatus::Available(_) => (t("update.download").to_owned(), true),
            UpdateStatus::Downloading => (t("update.downloading").to_owned(), false),
            UpdateStatus::Ready(_) => (t("update.install").to_owned(), true),
        };
        let error_text = match &update_status {
            UpdateStatus::Error(err) => {
                Some(i18n::fmt(lang, "update.error", &[("err", err.as_str())]))
            }
            _ => None,
        };
        let name_font = bold_font(20.0);
        let version_font = font(11.5);
        let desc_font = font(12.5);
        let feat_font = font(11.0);
        let action_font = bold_font(12.0);
        let error_font = font(11.0);
        let desc_text = t("about.description");
        let feat_text = t("about.features");
        let export_text = t("about.exportDiagnostics");
        let glyph_h = 28.0;
        let glyph_w = glyph_h / 7.0 * 5.0;
        let action_gap = 14.0;
        let icon_gap = 10.0;
        let folder_w = 24.0;
        let update_w = measure_text(ctx, &update_action_label, action_font.clone());
        let export_w = measure_text(ctx, export_text, action_font.clone());
        let actions_w = update_w + action_gap + export_w + icon_gap + folder_w;
        let header_w = glyph_w
            + 10.0
            + measure_text(ctx, "LANS", name_font.clone())
            + 16.0
            + measure_text(ctx, &version, version_font.clone());
        let mut content_w = actions_w
            .max(header_w)
            .max(measure_text(ctx, desc_text, desc_font.clone()))
            .max(measure_text(ctx, feat_text, feat_font.clone()))
            .max(240.0);
        if let Some(err) = &error_text {
            content_w = content_w.max(measure_text(ctx, err, error_font.clone()));
        }
        let card_w = (content_w + 36.0).min((window_rect.width() - 32.0).max(240.0));
        let inner_w = card_w - 36.0;
        let row_h = 28.0;
        let actions_top = 118.0;
        let base_h = actions_top + row_h + 16.0;
        let card_h = if error_text.is_some() {
            base_h + 18.0
        } else {
            base_h
        };
        let card_x = window_rect.center().x - card_w / 2.0;
        let card_y = window_rect.center().y - card_h / 2.0 + 6.0 * (1.0 - ease);
        let card_rect =
            egui::Rect::from_min_size(egui::pos2(card_x, card_y), egui::vec2(card_w, card_h));
        let mut close = false;
        let mut export = false;
        let mut update_clicked = false;
        let mut folder_clicked = false;
        let mut folder_hover: Option<egui::Rect> = None;
        let area = egui::Area::new(egui::Id::unique("lans_about_modal"))
            .order(egui::Order::Foreground)
            .fixed_pos(window_rect.min)
            .constrain(false)
            .interactable(interactive);
        area.show(ctx, |ui| {
            let (full_rect, backdrop) =
                ui.allocate_exact_size(window_rect.size(), egui::Sense::click());
            ui.multiply_opacity(ease.max(0.01));
            let painter = ui.painter().clone();
            painter.rect_filled(full_rect, 0.0, palette.modal_backdrop);
            if backdrop.clicked() {
                let pos = ui.input(|input| input.pointer.interact_pos());
                if !pos.is_some_and(|pos| card_rect.contains(pos)) {
                    close = true;
                }
            }
            paint_shadow(
                &painter,
                card_rect,
                13.0,
                with_opacity(palette.shadow, 0.95),
                38,
                14,
            );
            painter.rect_filled(card_rect, rounded(13.0), palette.panel2);
            painter.rect_stroke(
                card_rect,
                rounded(13.0),
                egui::Stroke::new(1.0, palette.border),
                egui::StrokeKind::Inside,
            );
            let inner_left = card_rect.left() + 18.0;
            let glyph_top = card_rect.top() + 18.0;
            ui::paint_logo_s(
                &painter,
                egui::pos2(inner_left, glyph_top),
                glyph_h,
                palette.accent,
            );
            let header_center_y = glyph_top + glyph_h / 2.0;
            painter.text(
                egui::pos2(inner_left + glyph_w + 10.0, header_center_y),
                egui::Align2::LEFT_CENTER,
                "LANS",
                name_font.clone(),
                palette.text,
            );
            painter.text(
                egui::pos2(card_rect.right() - 18.0, header_center_y),
                egui::Align2::RIGHT_CENTER,
                &version,
                version_font.clone(),
                palette.muted,
            );
            painter.text(
                egui::pos2(inner_left, card_rect.top() + 60.0),
                egui::Align2::LEFT_TOP,
                desc_text,
                desc_font.clone(),
                palette.soft,
            );
            painter.text(
                egui::pos2(inner_left, card_rect.top() + 82.0),
                egui::Align2::LEFT_TOP,
                feat_text,
                feat_font.clone(),
                palette.dim,
            );
            ui::horizontal_line(
                &painter,
                inner_left,
                card_rect.right() - 18.0,
                card_rect.top() + 106.0,
                palette.border_soft,
            );
            let action_y = card_rect.top() + actions_top + row_h / 2.0;
            let mut x = inner_left;
            let (clicked, w) = paint_flat_text_button(
                ui,
                &painter,
                palette,
                x,
                action_y,
                &update_action_label,
                action_font.clone(),
                update_enabled,
                true,
                "about_update",
            );
            if clicked {
                update_clicked = true;
            }
            x += w + action_gap;
            let (clicked, w) = paint_flat_text_button(
                ui,
                &painter,
                palette,
                x,
                action_y,
                export_text,
                action_font.clone(),
                true,
                false,
                "about_export",
            );
            if clicked {
                export = true;
            }
            x += w + icon_gap;
            let folder_rect = egui::Rect::from_min_size(
                egui::pos2(x, action_y - 12.0),
                egui::vec2(folder_w, 24.0),
            );
            let folder_resp = ui.interact(
                folder_rect,
                ui.scope_id().with("about_diag_folder"),
                egui::Sense::click(),
            );
            let hovered = folder_resp.hovered();
            paint_icon(
                &painter,
                Icon::Folder,
                egui::Rect::from_center_size(folder_rect.center(), egui::Vec2::splat(16.0)),
                if hovered {
                    palette.accent
                } else {
                    palette.muted
                },
                1.6,
            );
            if hovered {
                folder_hover = Some(folder_rect);
            }
            if folder_resp.clicked() {
                folder_clicked = true;
            }
            if let Some(err) = &error_text {
                let text = ui::ellipsize(&painter, err, error_font.clone(), inner_w);
                painter.text(
                    egui::pos2(inner_left, card_rect.top() + actions_top + row_h + 4.0),
                    egui::Align2::LEFT_TOP,
                    text,
                    error_font.clone(),
                    palette.danger,
                );
            }
        });
        if let Some(rect) = folder_hover {
            self.set_tooltip("diag_folder", t("tooltip.diagnosticsFolder"), rect);
        }
        if export {
            self.export_diagnostics();
        }
        if folder_clicked {
            self.open_diagnostics_folder();
        }
        if update_clicked {
            match self.updater.status.clone() {
                UpdateStatus::Available(_) => self.open_update_dialog(),
                UpdateStatus::Ready(path) => {
                    let sha = self
                        .updater
                        .manifest
                        .as_ref()
                        .map(|manifest| manifest.installer_sha256.clone());
                    match update::launch_installer(&path, sha.as_deref()) {
                        Ok(()) => self.quit_immediately(),
                        Err(err) => self.updater.status = UpdateStatus::Error(err),
                    }
                }
                _ => self.updater.start_check(),
            }
        }
        if close {
            self.about_modal_open = false;
        }
    }

    fn open_update_dialog(&mut self) {
        if let UpdateStatus::Available(manifest) = self.updater.status.clone() {
            self.updater.start_download(manifest);
        }
        self.update_dialog_open = true;
        self.about_modal_open = false;
    }

    fn render_update_dialog(
        &mut self,
        ctx: &egui::Context,
        window_rect: egui::Rect,
        palette: &Palette,
    ) {
        let open = self.update_dialog_open;
        let anim = if self.reduced_motion {
            if open { 1.0 } else { 0.0 }
        } else {
            ctx.animate_bool_with_time(egui::Id::unique("lans_update_dialog_anim"), open, 0.16)
        };
        if !open && anim <= 0.001 {
            return;
        }
        let mut interactive = open;
        if open && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.update_dialog_open = false;
            interactive = false;
        }
        if (open && anim < 1.0) || (!open && anim > 0.0) {
            ctx.request_repaint_after(Duration::from_millis(16));
        }
        let ease = 1.0 - (1.0 - anim).powi(3);
        let lang = self.lang;
        let t = |key: &str| i18n::tr(lang, key);
        let status = self.updater.status.clone();
        let version = self
            .updater
            .manifest
            .as_ref()
            .map(|manifest| manifest.version.clone())
            .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
        let title = self.tf("update.dialogTitle", &[("version", version.as_str())]);
        let dialog_text = match &status {
            UpdateStatus::Downloading => t("update.dialogDownloading"),
            _ => t("update.dialogText"),
        };
        let title_font = bold_font(13.5);
        let text_font = font(11.5);
        let action_font = bold_font(11.5);
        let dialog_width = 280.0;
        let body_lines = wrap_text_lines(ctx, dialog_text, text_font.clone(), dialog_width);
        let (primary_label, primary_enabled) = match &status {
            UpdateStatus::Available(_) => (t("update.download").to_owned(), true),
            UpdateStatus::Downloading => (t("update.downloading").to_owned(), false),
            UpdateStatus::Ready(_) => (t("update.install").to_owned(), true),
            UpdateStatus::Error(_) => (t("update.check").to_owned(), true),
            _ => (t("update.check").to_owned(), true),
        };
        let error_text = match &status {
            UpdateStatus::Error(err) => {
                Some(i18n::fmt(lang, "update.error", &[("err", err.as_str())]))
            }
            _ => None,
        };
        let primary_w = measure_text(ctx, &primary_label, action_font.clone());
        let content_w = primary_w
            .max(measure_text(ctx, &title, title_font.clone()))
            .max(
                body_lines
                    .iter()
                    .map(|line| measure_text(ctx, line, text_font.clone()))
                    .fold(0.0_f32, f32::max),
            )
            .max(230.0)
            .min((window_rect.width() - 52.0).max(200.0));
        let content_w = content_w.max(200.0);
        let card_w = content_w + 32.0;
        let card_h = 15.0
            + 18.0
            + 6.0
            + body_lines.len() as f32 * 16.0
            + 12.0
            + 26.0
            + 12.0
            + error_text.as_ref().map_or(0.0, |_| 18.0);
        let card_x = window_rect.center().x - card_w / 2.0;
        let card_y = window_rect.center().y - card_h / 2.0 + 6.0 * (1.0 - ease);
        let card_rect =
            egui::Rect::from_min_size(egui::pos2(card_x, card_y), egui::vec2(card_w, card_h));
        let mut close = false;
        let mut primary_clicked = false;
        let mut close_hover: Option<egui::Rect> = None;
        let area = egui::Area::new(egui::Id::unique("lans_update_dialog"))
            .order(egui::Order::Foreground)
            .fixed_pos(window_rect.min)
            .constrain(false)
            .interactable(interactive);
        area.show(ctx, |ui| {
            let (full_rect, backdrop) =
                ui.allocate_exact_size(window_rect.size(), egui::Sense::click());
            ui.multiply_opacity(ease.max(0.01));
            let painter = ui.painter().clone();
            painter.rect_filled(full_rect, 0.0, palette.modal_backdrop);
            if backdrop.clicked() {
                let pos = ui.input(|input| input.pointer.interact_pos());
                if !pos.is_some_and(|pos| card_rect.contains(pos)) {
                    close = true;
                }
            }
            paint_shadow(
                &painter,
                card_rect,
                13.0,
                with_opacity(palette.shadow, 0.95),
                38,
                14,
            );
            painter.rect_filled(card_rect, rounded(12.0), palette.popover);
            painter.rect_stroke(
                card_rect,
                rounded(12.0),
                egui::Stroke::new(1.0, palette.popover_border),
                egui::StrokeKind::Inside,
            );
            let inner_left = card_rect.left() + 16.0;
            let inner_right = card_rect.right() - 16.0;
            let actions_center_y = card_rect.bottom() - 12.0 - 13.0;
            painter.text(
                egui::pos2(inner_left, card_rect.top() + 15.0),
                egui::Align2::LEFT_TOP,
                &title,
                title_font.clone(),
                palette.text,
            );
            let mut y = card_rect.top() + 15.0 + 18.0 + 6.0;
            for line in &body_lines {
                painter.text(
                    egui::pos2(inner_left, y),
                    egui::Align2::LEFT_TOP,
                    line,
                    text_font.clone(),
                    palette.muted,
                );
                y += 16.0;
            }
            let close_rect = egui::Rect::from_min_size(
                egui::pos2(inner_right - 22.0, card_rect.top() + 9.0),
                egui::vec2(22.0, 22.0),
            );
            let close_resp = ui.interact(
                close_rect,
                ui.scope_id().with("update_close"),
                egui::Sense::click(),
            );
            let close_hovered = close_resp.hovered();
            paint_icon(
                &painter,
                Icon::Close,
                egui::Rect::from_center_size(close_rect.center(), egui::Vec2::splat(13.0)),
                if close_hovered {
                    palette.text
                } else {
                    palette.muted
                },
                1.6,
            );
            if close_hovered {
                close_hover = Some(close_rect);
            }
            if close_resp.clicked() {
                close = true;
            }
            let (clicked, _) = paint_flat_text_button(
                ui,
                &painter,
                palette,
                inner_left,
                actions_center_y,
                &primary_label,
                action_font.clone(),
                primary_enabled,
                true,
                "update_primary",
            );
            if clicked {
                primary_clicked = true;
            }
            if let Some(err) = &error_text {
                let text = ui::ellipsize(&painter, err, font(10.5), card_w - 32.0);
                painter.text(
                    egui::pos2(inner_left, card_rect.bottom() - 58.0),
                    egui::Align2::LEFT_TOP,
                    text,
                    font(10.5),
                    palette.danger,
                );
            }
        });
        if let Some(rect) = close_hover {
            self.set_tooltip("update_close", t("close"), rect);
        }
        if primary_clicked {
            match self.updater.status.clone() {
                UpdateStatus::Available(manifest) => self.updater.start_download(manifest),
                UpdateStatus::Ready(path) => {
                    let sha = self
                        .updater
                        .manifest
                        .as_ref()
                        .map(|manifest| manifest.installer_sha256.clone());
                    match update::launch_installer(&path, sha.as_deref()) {
                        Ok(()) => self.quit_immediately(),
                        Err(err) => self.updater.status = UpdateStatus::Error(err),
                    }
                }
                UpdateStatus::Error(_) => self.updater.start_check(),
                _ => {}
            }
        }
        if close {
            self.update_dialog_open = false;
        }
    }

    fn render_quit_modal(
        &mut self,
        ctx: &egui::Context,
        window_rect: egui::Rect,
        palette: &Palette,
    ) {
        let open = self.quit_modal_open;
        let anim = if self.reduced_motion {
            if open { 1.0 } else { 0.0 }
        } else {
            ctx.animate_bool_with_time(egui::Id::unique("lans_quit_modal_anim"), open, 0.16)
        };
        if !open && anim <= 0.001 {
            return;
        }
        let mut interactive = open;
        if open && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.quit_modal_open = false;
            interactive = false;
        }
        if (open && anim < 1.0) || (!open && anim > 0.0) {
            ctx.request_repaint_after(Duration::from_millis(16));
        }
        let ease = 1.0 - (1.0 - anim).powi(3);
        let lang = self.lang;
        let t = |key: &str| i18n::tr(lang, key);
        let card_w = 340.0;
        let card_h = 132.0;
        let card_x = window_rect.center().x - card_w / 2.0;
        let card_y = window_rect.center().y - card_h / 2.0 + 6.0 * (1.0 - ease);
        let card_rect =
            egui::Rect::from_min_size(egui::pos2(card_x, card_y), egui::vec2(card_w, card_h));
        let mut stay = false;
        let mut exit = false;
        let area = egui::Area::new(egui::Id::unique("lans_quit_modal"))
            .order(egui::Order::Foreground)
            .fixed_pos(window_rect.min)
            .constrain(false)
            .interactable(interactive);
        area.show(ctx, |ui| {
            let (full_rect, backdrop) =
                ui.allocate_exact_size(window_rect.size(), egui::Sense::click());
            ui.multiply_opacity(ease.max(0.01));
            let painter = ui.painter();
            painter.rect_filled(full_rect, 0.0, palette.modal_backdrop);
            if backdrop.clicked() {
                let pos = ui.input(|input| input.pointer.interact_pos());
                if !pos.is_some_and(|pos| card_rect.contains(pos)) {
                    stay = true;
                }
            }
            let card_painter = ui.painter().clone();
            paint_shadow(
                &card_painter,
                card_rect,
                13.0,
                with_opacity(palette.shadow, 0.95),
                38,
                14,
            );
            card_painter.rect_filled(card_rect, rounded(13.0), palette.panel2);
            card_painter.rect_stroke(
                card_rect,
                rounded(13.0),
                egui::Stroke::new(1.0, palette.border),
                egui::StrokeKind::Inside,
            );
            let inner_left = card_rect.left() + 18.0;
            card_painter.text(
                egui::pos2(inner_left, card_rect.top() + 18.0),
                egui::Align2::LEFT_TOP,
                t("modal.quitTitle"),
                bold_font(14.0),
                palette.text,
            );
            card_painter.text(
                egui::pos2(inner_left, card_rect.top() + 18.0 + 21.0 + 6.0),
                egui::Align2::LEFT_TOP,
                t("modal.quitText"),
                font(12.0),
                palette.muted,
            );
            let btn_gap = 10.0;
            let btn_w = (card_w - 36.0 - btn_gap) / 2.0;
            let btn_h = 38.0;
            let btn_y = card_rect.bottom() - 16.0 - btn_h;
            let stay_rect =
                egui::Rect::from_min_size(egui::pos2(inner_left, btn_y), egui::vec2(btn_w, btn_h));
            let exit_rect = egui::Rect::from_min_size(
                egui::pos2(inner_left + btn_w + btn_gap, btn_y),
                egui::vec2(btn_w, btn_h),
            );
            if paint_button(
                ui,
                stay_rect,
                "quit_stay",
                t("modal.stay"),
                ButtonKind::Secondary,
                ButtonStyle::default_enabled(),
                palette,
            )
            .clicked()
            {
                stay = true;
            }
            if paint_button(
                ui,
                exit_rect,
                "quit_exit",
                t("modal.exit"),
                ButtonKind::Danger,
                ButtonStyle::default_enabled(),
                palette,
            )
            .clicked()
            {
                exit = true;
            }
        });
        if stay {
            self.quit_modal_open = false;
        } else if exit {
            self.quit_modal_open = false;
            self.log("log.exiting", LogLevel::Info, &[]);
            self.show_toast("toast.closed");
            self.quit_immediately();
        }
    }

    fn render_toast(&mut self, ctx: &egui::Context, window_rect: egui::Rect, palette: &Palette) {
        let Some(toast) = &self.toast else {
            return;
        };
        let now = Instant::now();
        if now >= toast.until {
            self.toast = None;
            return;
        }
        let age = now.saturating_duration_since(toast.created).as_secs_f32();
        let remaining = toast.until.saturating_duration_since(now).as_secs_f32();
        let in_t = (age / 0.14).clamp(0.0, 1.0);
        let out_t = (remaining / 0.16).clamp(0.0, 1.0);
        let ease_in = 1.0 - (1.0 - in_t).powi(3);
        let ease_out = 1.0 - (1.0 - out_t).powi(3);
        let appear = ease_in.min(ease_out).max(0.01);
        let text = self.t(toast.key);
        let layer = ctx.layer_painter(egui::LayerId::new(
            egui::Order::Tooltip,
            egui::Id::unique("lans_toast"),
        ));
        let font_id = bold_font(12.0);
        let icon = 15.0;
        let gap = 9.0;
        let pad_x = 13.0;
        let text_w = text_width(&layer, text, font_id.clone());
        let width = pad_x * 2.0 + icon + gap + text_w;
        let height = 34.0;
        let rect = egui::Rect::from_min_size(
            egui::pos2(
                window_rect.center().x - width / 2.0,
                window_rect.top() + 54.0 - 4.0 * (1.0 - ease_in),
            ),
            egui::vec2(width, height),
        );
        layer.rect_filled(rect, rounded(10.0), with_opacity(palette.toast_bg, appear));
        layer.rect_stroke(
            rect,
            rounded(10.0),
            egui::Stroke::new(1.0, with_opacity(palette.success_border, appear)),
            egui::StrokeKind::Inside,
        );
        let icon_rect = egui::Rect::from_center_size(
            egui::pos2(rect.left() + pad_x + icon / 2.0, rect.center().y),
            egui::Vec2::splat(icon),
        );
        paint_icon(
            &layer,
            Icon::Check,
            icon_rect,
            with_opacity(palette.success, appear),
            2.0,
        );
        layer.text(
            egui::pos2(rect.left() + pad_x + icon + gap, rect.center().y),
            egui::Align2::LEFT_CENTER,
            text,
            font_id,
            with_opacity(palette.success, appear),
        );
        if age < 0.14 || remaining < 0.16 {
            ctx.request_repaint_after(Duration::from_millis(16));
        } else {
            ctx.request_repaint_after(Duration::from_millis(50));
        }
    }

    fn render_notifications(&mut self, ctx: &egui::Context, palette: &Palette) {
        if !self.notifications_enabled {
            return;
        }
        let now = Instant::now();
        let items: Vec<Notice> = {
            let mut guard = self.notices.lock().unwrap_or_else(|e| e.into_inner());
            guard.retain(|notice| now < notice.expires);
            guard.clone()
        };
        if items.is_empty() {
            return;
        }
        let notice_font = font(11.5);
        let heights: Vec<f32> = items
            .iter()
            .map(|notice| {
                let lines =
                    wrap_text_lines(ctx, &notice.text, notice_font.clone(), NOTICE_W - 24.0);
                let line_count = lines.len().max(1);
                20.0 + line_count as f32 * 16.0
            })
            .collect();
        let total_h =
            heights.iter().sum::<f32>() + NOTICE_GAP * items.len().saturating_sub(1) as f32;
        let (work_x, work_y, work_w, work_h) = work_area_rect();
        let ppp = ctx
            .input(|input| input.viewport().native_pixels_per_point)
            .unwrap_or_else(|| ctx.pixels_per_point())
            .max(0.5);
        let margin = 16.0;
        let pos_x = (work_x + work_w) / ppp - NOTICE_W - margin;
        let pos_y = (work_y + work_h) / ppp - total_h - margin;
        let builder = egui::ViewportBuilder::default()
            .with_title("LANS_NOTIFY")
            .with_decorations(false)
            .with_resizable(false)
            .with_inner_size(egui::vec2(NOTICE_W, total_h))
            .with_position(egui::pos2(pos_x.max(0.0), pos_y.max(0.0)))
            .with_always_on_top()
            .with_taskbar(false)
            .with_active(false)
            .with_visible(true);
        let shared = Arc::clone(&self.notices);
        let palette = *palette;
        let reduced_motion = self.reduced_motion;
        let next_expiry = items
            .iter()
            .map(|notice| notice.expires.saturating_duration_since(now))
            .min()
            .unwrap_or(Duration::from_secs(1));
        ctx.request_repaint_after(next_expiry.min(Duration::from_millis(500)));
        ctx.show_viewport_deferred(
            egui::ViewportId::from_hash_of("lans_notifications"),
            builder,
            move |ui, _class| {
                #[cfg(windows)]
                prepare_notification_window();
                let now = Instant::now();
                let items: Vec<Notice> = {
                    let mut guard = shared.lock().unwrap_or_else(|e| e.into_inner());
                    guard.retain(|notice| now < notice.expires);
                    guard.clone()
                };
                if items.is_empty() {
                    ui.ctx().request_repaint_of(egui::ViewportId::ROOT);
                    return;
                }
                let line_font = font(11.5);
                let heights: Vec<f32> = items
                    .iter()
                    .map(|notice| {
                        let lines = wrap_text_lines(
                            ui.ctx(),
                            &notice.text,
                            line_font.clone(),
                            NOTICE_W - 24.0,
                        );
                        let line_count = lines.len().max(1);
                        20.0 + line_count as f32 * 16.0
                    })
                    .collect();
                let total_h =
                    heights.iter().sum::<f32>() + NOTICE_GAP * items.len().saturating_sub(1) as f32;
                let (full_rect, _) =
                    ui.allocate_exact_size(egui::vec2(NOTICE_W, total_h), egui::Sense::hover());
                let painter = ui.painter().clone();
                painter.rect_filled(full_rect, 0.0, palette.window);
                let mut y = full_rect.top();
                let mut animating = false;
                for (notice, height) in items.iter().zip(heights.iter()) {
                    let age = now.saturating_duration_since(notice.created).as_secs_f32();
                    let remaining = notice.expires.saturating_duration_since(now).as_secs_f32();
                    let appear_t = if reduced_motion {
                        1.0
                    } else {
                        (age / 0.18).clamp(0.0, 1.0)
                    };
                    let out_t = if reduced_motion {
                        1.0
                    } else {
                        (remaining / 0.16).clamp(0.0, 1.0)
                    };
                    if appear_t < 1.0 || out_t < 1.0 {
                        animating = true;
                    }
                    let appear = (1.0 - (1.0 - appear_t).powi(3)) * (1.0 - (1.0 - out_t).powi(3));
                    let card_rect = egui::Rect::from_min_size(
                        egui::pos2(full_rect.left() + 10.0 * (1.0 - appear), y),
                        egui::vec2(NOTICE_W, *height),
                    );
                    let resp = ui.interact(
                        card_rect,
                        ui.scope_id().with(("lans_notice", notice.id)),
                        egui::Sense::click(),
                    );
                    let color = match notice.kind {
                        NoticeKind::Warn => palette.amber,
                        NoticeKind::Success => palette.success,
                        NoticeKind::Neutral => palette.muted,
                    };
                    painter.rect_filled(
                        card_rect,
                        rounded(9.0),
                        with_opacity(palette.panel2, appear),
                    );
                    painter.rect_stroke(
                        card_rect,
                        rounded(9.0),
                        egui::Stroke::new(1.0, with_opacity(palette.border, appear)),
                        egui::StrokeKind::Inside,
                    );
                    let strip = egui::Rect::from_min_max(
                        egui::pos2(card_rect.left() + 0.5, card_rect.top() + 8.0),
                        egui::pos2(card_rect.left() + 2.5, card_rect.bottom() - 8.0),
                    );
                    painter.rect_filled(strip, rounded(1.0), with_opacity(color, appear));
                    let lines =
                        wrap_text_lines(ui.ctx(), &notice.text, line_font.clone(), NOTICE_W - 24.0);
                    let lines = if lines.is_empty() {
                        vec![String::new()]
                    } else {
                        lines
                    };
                    let mut line_y = card_rect.top() + 10.0;
                    for line in lines {
                        painter.text(
                            egui::pos2(card_rect.left() + 12.0, line_y),
                            egui::Align2::LEFT_TOP,
                            line,
                            line_font.clone(),
                            with_opacity(palette.soft, appear),
                        );
                        line_y += 16.0;
                    }
                    if resp.hovered() {
                        painter.rect_stroke(
                            card_rect,
                            rounded(9.0),
                            egui::Stroke::new(1.0, with_opacity(palette.border_hover, appear)),
                            egui::StrokeKind::Inside,
                        );
                    }
                    if resp.clicked() {
                        if let Ok(mut guard) = shared.lock() {
                            guard.retain(|item| item.id != notice.id);
                        }
                        let ctx = ui.ctx();
                        ctx.send_viewport_cmd_to(
                            egui::ViewportId::ROOT,
                            egui::ViewportCommand::Visible(true),
                        );
                        ctx.send_viewport_cmd_to(
                            egui::ViewportId::ROOT,
                            egui::ViewportCommand::Minimized(false),
                        );
                        ctx.send_viewport_cmd_to(
                            egui::ViewportId::ROOT,
                            egui::ViewportCommand::Focus,
                        );
                        ctx.request_repaint_of(egui::ViewportId::ROOT);
                        ctx.request_repaint();
                    }
                    y += *height + NOTICE_GAP;
                }
                if animating {
                    ui.ctx().request_repaint_after(Duration::from_millis(16));
                }
                let next = shared.lock().ok().and_then(|guard| {
                    guard
                        .iter()
                        .map(|notice| notice.expires.saturating_duration_since(Instant::now()))
                        .min()
                });
                if let Some(delay) = next {
                    ui.ctx()
                        .request_repaint_after(delay.max(Duration::from_millis(50)));
                }
            },
        );
    }

    fn render_tooltip(&mut self, ctx: &egui::Context, window_rect: egui::Rect, palette: &Palette) {
        if self.quit_modal_open || self.context_menu.is_some() {
            self.next_tooltip = None;
            self.tooltip = None;
            return;
        }
        match (self.next_tooltip.take(), self.tooltip.as_mut()) {
            (Some(candidate), Some(existing)) if existing.key == candidate.key => {
                existing.text = candidate.text;
                existing.anchor = candidate.anchor;
            }
            (Some(candidate), _) => {
                self.tooltip = Some(TooltipState {
                    key: candidate.key,
                    text: candidate.text,
                    anchor: candidate.anchor,
                    since: Instant::now(),
                });
            }
            (None, _) => {
                self.tooltip = None;
            }
        }
        let Some(tip) = &self.tooltip else {
            return;
        };
        let age = tip.since.elapsed().as_secs_f32();
        let delay = if tip.key == "steam_status" { 0.6 } else { 0.0 };
        if age < delay {
            ctx.request_repaint_after(Duration::from_millis(30));
            return;
        }
        let elapsed = if self.reduced_motion {
            0.12
        } else {
            age - delay
        };
        let progress = (elapsed / 0.12).clamp(0.0, 1.0);
        let ease = 1.0 - (1.0 - progress).powi(3);
        if progress < 1.0 {
            ctx.request_repaint_after(Duration::from_millis(16));
        }
        let font_id = font(11.0);
        let layer = ctx.layer_painter(egui::LayerId::new(
            egui::Order::Tooltip,
            egui::Id::unique("lans_tooltip"),
        ));
        let text_w = text_width(&layer, &tip.text, font_id.clone());
        let width = text_w + 16.0;
        let height = 25.0;
        let mut x = tip.anchor.center().x - width / 2.0;
        let mut y = tip.anchor.top() - height - 8.0 + 2.0 * (1.0 - ease);
        if y < 4.0 {
            y = tip.anchor.bottom() + 8.0 - 2.0 * (1.0 - ease);
        }
        x = x.clamp(6.0, (window_rect.right() - width - 6.0).max(6.0));
        let rect = egui::Rect::from_min_size(egui::pos2(x, y), egui::vec2(width, height));
        layer.rect_filled(rect, rounded(8.0), with_opacity(palette.popover, ease));
        layer.rect_stroke(
            rect,
            rounded(8.0),
            egui::Stroke::new(1.0, with_opacity(palette.popover_border, ease)),
            egui::StrokeKind::Inside,
        );
        layer.text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            &tip.text,
            font_id,
            with_opacity(palette.soft, ease),
        );
    }

    // -----------------------------------------------------------------------
    // Tray menu

    fn render_tray_menu(&mut self, ctx: &egui::Context, palette: &Palette) {
        const MENU_W: f32 = 184.0;
        let viewport_id = egui::ViewportId::from_hash_of("lans_tray_menu");
        let Some((cursor_x, cursor_y)) = self.tray_menu_pos else {
            // Keep the tray menu viewport uncreated while closed: a persistent
            // offscreen window titled "LANS_MENU" is visible to shell/status-bar
            // tools (e.g. YASB) and can be mistaken for a second LANS window.
            return;
        };
        let snap = self.network_snapshot();
        let can_copy = snap
            .lobby
            .as_ref()
            .is_some_and(|lobby| !lobby.share_code.trim().is_empty())
            && snap.has_active;
        let can_stop = self
            .active
            .as_ref()
            .is_some_and(|active| active.running || active.stop_requested);
        let extra_items = usize::from(can_copy) + usize::from(can_stop);
        let menu_h: f32 = 88.0 + extra_items as f32 * 34.0;
        let (monitor_w, monitor_h) = ctx
            .input(|input| input.viewport().monitor_size)
            .map(|size| (size.x, size.y))
            .unwrap_or((1920.0, 1080.0));
        let mut x = cursor_x - MENU_W + 14.0;
        let mut y = if cursor_y > monitor_h * 0.5 {
            cursor_y - menu_h - 10.0
        } else {
            cursor_y + 18.0
        };
        x = x.clamp(8.0, (monitor_w - MENU_W - 8.0).max(8.0));
        y = y.clamp(8.0, (monitor_h - menu_h - 8.0).max(8.0));

        let stage = self.tray_menu_stage;
        let builder = egui::ViewportBuilder::default()
            .with_title("LANS_MENU")
            .with_inner_size([MENU_W, menu_h])
            .with_position([x, y])
            .with_decorations(false)
            .with_resizable(false)
            .with_always_on_top()
            .with_taskbar(false)
            .with_visible(stage >= 2);
        let ppp = ctx
            .input(|input| input.viewport().native_pixels_per_point)
            .unwrap_or_else(|| ctx.pixels_per_point());
        let force_close = self.tray_menu_force_close;
        self.tray_menu_force_close = false;
        let menu_rect = (x, y, MENU_W, menu_h);
        let outside_click = self.tray_menu_opened_at.elapsed() > Duration::from_millis(220)
            && cursor_click_outside_menu(menu_rect, ppp);
        let main_clicked = ctx.input(|input| input.pointer.any_click());
        let mut open_main = false;
        let mut quit = false;
        let mut copy_code = false;
        let mut stop_network = false;
        let mut close_menu = false;
        let lang = self.lang;
        let open_label = i18n::tr(lang, "tray.open");
        let exit_label = i18n::tr(lang, "tray.exit");
        let copy_label = i18n::tr(lang, "tray.copyCode");
        let stop_label = i18n::tr(lang, "tray.stopNetwork");
        ctx.show_viewport_immediate(viewport_id, builder, |ui, _class| {
            #[cfg(windows)]
            prepare_tray_menu_window(x, y, MENU_W, menu_h, ppp);
            let child = ui.ctx().clone();
            if stage == 1 {
                // First frame: create the window hidden, apply DWM flags and move
                // it to the final position before it is ever shown (avoids a
                // one-frame flash at the screen center).
                child.send_viewport_cmd(egui::ViewportCommand::OuterPosition(egui::pos2(x, y)));
                child.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                if force_close {
                    close_menu = true;
                }
                return;
            }
            if stage == 2 {
                child.send_viewport_cmd(egui::ViewportCommand::OuterPosition(egui::pos2(x, y)));
                child.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                child.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
            let escape = child.input(|input| input.key_pressed(egui::Key::Escape));
            if force_close || outside_click || main_clicked || escape {
                close_menu = true;
                child.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                return;
            }
            egui::CentralPanel::default()
                .frame(
                    egui::Frame::new()
                        .fill(palette.panel)
                        .stroke(egui::Stroke::new(1.0, palette.border))
                        .inner_margin(egui::Margin::same(5)),
                )
                .show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 2.0;
                    if tray_menu_item(ui, open_label, false, palette).clicked() {
                        open_main = true;
                        close_menu = true;
                    }
                    if can_copy && tray_menu_item(ui, copy_label, false, palette).clicked() {
                        copy_code = true;
                        close_menu = true;
                    }
                    if can_stop && tray_menu_item(ui, stop_label, false, palette).clicked() {
                        stop_network = true;
                        close_menu = true;
                    }
                    let y = ui.cursor().top();
                    let rect = ui.max_rect();
                    ui.painter().line_segment(
                        [
                            egui::pos2(rect.left() + 6.0, y + 1.0),
                            egui::pos2(rect.right() - 6.0, y + 1.0),
                        ],
                        egui::Stroke::new(1.0, palette.border),
                    );
                    ui.add_space(4.0);
                    if tray_menu_item(ui, exit_label, true, palette).clicked() {
                        quit = true;
                        close_menu = true;
                    }
                });
            if close_menu {
                child.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            }
        });
        if close_menu || open_main || quit {
            self.tray_menu_pos = None;
            self.tray_menu_stage = 0;
            ctx.request_repaint();
        } else {
            match self.tray_menu_stage {
                1 => {
                    self.tray_menu_stage = 2;
                    ctx.request_repaint_after(Duration::from_millis(12));
                }
                2 => {
                    self.tray_menu_stage = 3;
                }
                _ => {}
            }
        }
        if copy_code
            && let Some(code) = self
                .active
                .as_ref()
                .and_then(|active| active.lobby.as_ref())
                .map(|lobby| lobby.share_code.clone())
        {
            ctx.copy_text(code);
            self.copied_until = Some(Instant::now() + Duration::from_millis(1500));
            self.log("log.codeCopied", LogLevel::Success, &[]);
        }
        if stop_network {
            self.leave_network();
            ctx.request_repaint();
        }
        if open_main {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }
        if quit {
            self.quit_immediately();
        }
        if self.tray_menu_pos.is_some() {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
    }
}

fn current_members_height(app: &LansApp) -> f32 {
    if app.members_anim_h > 0.0 {
        app.members_anim_h
    } else {
        app.members_anim_to
    }
}

fn measure_text(ctx: &egui::Context, text: &str, font_id: egui::FontId) -> f32 {
    ctx.fonts_mut(|fonts| {
        fonts
            .layout_no_wrap(text.to_owned(), font_id, egui::Color32::WHITE)
            .size()
            .x
    })
}

fn wrap_text_lines(
    ctx: &egui::Context,
    text: &str,
    font_id: egui::FontId,
    max_width: f32,
) -> Vec<String> {
    let mut lines = Vec::new();
    for raw_line in text.lines() {
        let raw = raw_line.trim().trim_start_matches(['-', '*', '•']).trim();
        if raw.is_empty() {
            continue;
        }
        let mut current = String::new();
        for word in raw.split_whitespace() {
            let candidate = if current.is_empty() {
                word.to_owned()
            } else {
                format!("{current} {word}")
            };
            if !current.is_empty() && measure_text(ctx, &candidate, font_id.clone()) > max_width {
                lines.push(current);
                current = word.to_owned();
            } else {
                current = candidate;
            }
        }
        if !current.is_empty() {
            lines.push(current);
        }
    }
    lines
}

/// Whether the Steam client is running and logged in. On Windows Steam
/// publishes the active user id in the registry under ActiveProcess.
fn steam_is_logged_in() -> bool {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::System::Registry::{
            HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW,
        };
        let subkey: Vec<u16> = "Software\\Valve\\Steam\\ActiveProcess\0"
            .encode_utf16()
            .collect();
        let value: Vec<u16> = "ActiveUser\0".encode_utf16().collect();
        let mut data: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_DWORD,
                std::ptr::null_mut(),
                (&mut data as *mut u32).cast(),
                &mut size,
            )
        };
        status == 0 && data != 0
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

fn work_area_rect() -> (f32, f32, f32, f32) {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Foundation::RECT;
        use windows_sys::Win32::UI::WindowsAndMessaging::{SPI_GETWORKAREA, SystemParametersInfoW};
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        let ok = unsafe {
            SystemParametersInfoW(SPI_GETWORKAREA, 0, (&mut rect as *mut RECT).cast(), 0)
        };
        if ok != 0 && rect.right > rect.left && rect.bottom > rect.top {
            return (
                rect.left as f32,
                rect.top as f32,
                (rect.right - rect.left) as f32,
                (rect.bottom - rect.top) as f32,
            );
        }
    }
    (0.0, 0.0, 1920.0, 1080.0)
}

fn open_folder(path: &std::path::Path) {
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("explorer.exe").arg(path).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(path).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(path).spawn();
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
    }
}

fn content_rect(window_rect: egui::Rect) -> egui::Rect {
    egui::Rect::from_min_max(
        egui::pos2(
            window_rect.left() + CONTENT_PAD_X,
            window_rect.top() + TITLEBAR_H + CONTENT_PAD_TOP,
        ),
        egui::pos2(
            window_rect.right() - CONTENT_PAD_X,
            window_rect.bottom() - CONTENT_PAD_BOTTOM,
        ),
    )
}

fn window_bounds_from_content(content: egui::Rect) -> egui::Rect {
    egui::Rect::from_min_max(
        egui::pos2(
            content.left() - CONTENT_PAD_X,
            content.top() - TITLEBAR_H - CONTENT_PAD_TOP,
        ),
        egui::pos2(
            content.right() + CONTENT_PAD_X,
            content.bottom() + CONTENT_PAD_BOTTOM,
        ),
    )
}

fn entry_message(lang: Lang, entry: &LogEntry) -> String {
    let args: Vec<(&str, &str)> = entry
        .args
        .iter()
        .map(|(key, value)| (*key, value.as_str()))
        .collect();
    i18n::fmt(lang, entry.key, &args)
}

/// Borderless text action used in the About/update dialogs (no pill background).
#[allow(clippy::too_many_arguments)]
fn paint_flat_text_button(
    ui: &mut egui::Ui,
    painter: &egui::Painter,
    palette: &Palette,
    x: f32,
    center_y: f32,
    label: &str,
    font_id: egui::FontId,
    enabled: bool,
    accent: bool,
    id: &'static str,
) -> (bool, f32) {
    let width = ui::text_width(painter, label, font_id.clone());
    let rect = egui::Rect::from_min_max(
        egui::pos2(x - 4.0, center_y - 14.0),
        egui::pos2(x + width + 4.0, center_y + 14.0),
    );
    let resp = ui.interact(
        rect,
        ui.scope_id().with(id),
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    let hovered = enabled && resp.hovered();
    let color = if !enabled {
        with_opacity(palette.dim, 0.65)
    } else if accent {
        if hovered {
            palette.text
        } else {
            palette.accent
        }
    } else if hovered {
        palette.text
    } else {
        palette.muted
    };
    painter.text(
        egui::pos2(x, center_y),
        egui::Align2::LEFT_CENTER,
        label,
        font_id,
        color,
    );
    (enabled && resp.clicked(), width)
}

fn ellipsize_text(
    painter: &egui::Painter,
    text: &str,
    font_id: egui::FontId,
    max_width: f32,
) -> String {
    if max_width <= 0.0 {
        return String::new();
    }
    if text_width(painter, text, font_id.clone()) <= max_width {
        return text.to_owned();
    }
    let ellipsis = "…";
    let ellipsis_w = text_width(painter, ellipsis, font_id.clone());
    let mut out = String::new();
    for ch in text.chars() {
        let mut candidate = out.clone();
        candidate.push(ch);
        if text_width(painter, &candidate, font_id.clone()) + ellipsis_w > max_width {
            break;
        }
        out.push(ch);
    }
    out.push_str(ellipsis);
    out
}

#[allow(clippy::too_many_arguments)]
fn paint_lobby_flag(
    painter: &egui::Painter,
    x: &mut f32,
    max_x: f32,
    y: f32,
    icon: Icon,
    label: &str,
    color: egui::Color32,
    palette: &Palette,
) {
    if *x + 18.0 >= max_x {
        return;
    }
    let sep_font = font(9.5);
    *x += 4.0;
    painter.text(
        egui::pos2(*x, y),
        egui::Align2::LEFT_CENTER,
        "·",
        sep_font.clone(),
        palette.dim,
    );
    *x += text_width(painter, "·", sep_font) + 4.0;
    let icon_rect = egui::Rect::from_center_size(egui::pos2(*x + 4.5, y), egui::vec2(9.0, 9.0));
    paint_icon(painter, icon, icon_rect, color, 1.7);
    *x += 13.0;
    let remaining = (max_x - *x).max(0.0);
    let text = ellipsize_text(painter, label, font(9.5), remaining);
    painter.text(
        egui::pos2(*x, y),
        egui::Align2::LEFT_CENTER,
        &text,
        font(9.5),
        color,
    );
    *x += text_width(painter, &text, font(9.5));
}

/// Shared staggered entrance curve for rows on Settings / Create / Connect /
/// Network: each row fades and slides in slightly after the previous one.
fn cascade_alpha(elapsed_secs: f32, index: usize) -> f32 {
    let raw = ((elapsed_secs - 0.05 - index as f32 * 0.025) / 0.16).clamp(0.0, 1.0);
    1.0 - (1.0 - raw).powi(3)
}

/// Smoothly animate a conditional field/row in or out; returns eased 0..1.
fn animated_presence(
    ctx: &egui::Context,
    reduced_motion: bool,
    id: &'static str,
    present: bool,
) -> f32 {
    if reduced_motion {
        return if present { 1.0 } else { 0.0 };
    }
    let raw = ctx.animate_bool_with_time(egui::Id::unique(id), present, 0.2);
    1.0 - (1.0 - raw).powi(3)
}

#[allow(clippy::too_many_arguments)]
fn paint_options(
    ui: &mut egui::Ui,
    painter: &egui::Painter,
    palette: &Palette,
    anchor_x: f32,
    right_aligned: bool,
    center_y: f32,
    options: &[(&str, bool)],
    id_base: &'static str,
    enabled: bool,
) -> Option<usize> {
    let font_id = bold_font(12.5);
    let widths: Vec<f32> = options
        .iter()
        .map(|(label, _)| text_width(painter, label, font_id.clone()))
        .collect();
    let total: f32 = widths.iter().sum::<f32>() + 16.0 * (options.len().saturating_sub(1) as f32);
    let mut x = if right_aligned {
        anchor_x - 4.0 - total
    } else {
        anchor_x
    };
    let mut clicked = None;
    for (index, ((label, selected), width)) in options.iter().zip(widths.iter()).enumerate() {
        let rect = egui::Rect::from_min_size(
            egui::pos2(x - 4.0, center_y - 12.0),
            egui::vec2(*width + 8.0, 24.0),
        );
        let resp = paint_text_option(
            ui,
            rect,
            (id_base, index),
            label,
            *selected,
            palette,
            enabled,
        );
        if resp.clicked() {
            clicked = Some(index);
        }
        x += *width + 16.0;
    }
    clicked
}

fn spawn_kick(
    commands: &std_mpsc::Sender<WorkerCommand>,
    transport: TransportMode,
    lobby: Option<LobbyDetails>,
    node_id: NodeId,
    server_url: String,
) {
    if transport == TransportMode::Steam {
        let _ = commands.send(WorkerCommand::SteamKick {
            node_id: node_id.to_string(),
        });
        return;
    }
    let Some(lobby) = lobby else {
        return;
    };
    let Some(token) = lobby.host_token else {
        return;
    };
    let _ = commands.send(WorkerCommand::Kick {
        server: server_url,
        code: lobby.share_code,
        token,
        node_id: node_id.to_string(),
    });
}

// ---------------------------------------------------------------------------
// Window / tray / single instance platform glue

fn main() -> eframe::Result {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 2 && args[1] == "--steam-lobby-watch" {
        steam_lobby_process::run_child_process();
        return Ok(());
    }
    #[cfg(windows)]
    if args.len() == 2 && args[1] == "--service" {
        helper_service::run_dispatcher();
    }
    if args.len() == 4 && args[1] == "--worker" {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .thread_name("lans-worker")
            .build()
            .expect("failed to create Tokio runtime");
        if let Err(err) = runtime.block_on(worker::run_worker(args[2].clone(), args[3].clone())) {
            eprintln!("LANS worker: {err}");
        }
        return Ok(());
    }
    #[cfg(windows)]
    let show_event = create_show_event();
    std::thread::spawn(update::cleanup_old_update_installers);
    #[cfg(windows)]
    if !acquire_single_instance(show_event) {
        return Ok(());
    }
    #[cfg(windows)]
    SHOW_EVENT.store(show_event, std::sync::atomic::Ordering::Relaxed);

    let boot_settings = settings::load_settings();
    let start_hidden = boot_settings.start_in_tray;
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([WINDOW_W, WINDOW_H])
            .with_min_inner_size([WINDOW_W, WINDOW_H])
            .with_max_inner_size([WINDOW_W, WINDOW_H])
            .with_resizable(false)
            .with_decorations(false)
            .with_maximize_button(false)
            .with_minimize_button(true)
            .with_visible(!start_hidden)
            .with_title("LANS")
            .with_icon(std::sync::Arc::new({
                let (rgba, width, height) = make_icon_rgba();
                egui::IconData {
                    rgba,
                    width,
                    height,
                }
            })),
        ..Default::default()
    };
    eframe::run_native(
        "LANS",
        options,
        Box::new(move |cc| Ok(Box::new(LansApp::new(cc, boot_settings)))),
    )
}

/// App/tray icon: dark tile with a large dusty-blue "S" (readable at tray size).
fn make_icon_rgba() -> (Vec<u8>, u32, u32) {
    const SIZE: usize = 64;
    let mut rgba = vec![0u8; SIZE * SIZE * 4];
    let glyph: [u8; 7] = [
        0b01110, 0b10001, 0b10000, 0b01110, 0b00001, 0b10001, 0b01110,
    ];
    let cell = 8usize;
    let text_w = 5 * cell;
    let text_h = 7 * cell;
    let x0 = (SIZE - text_w) / 2;
    let y0 = (SIZE - text_h) / 2;
    let radius = 14.0_f32;
    let half = SIZE as f32 / 2.0;
    let inner = half - 1.5 - radius;

    for y in 0..SIZE {
        for x in 0..SIZE {
            let px = x as f32 + 0.5;
            let py = y as f32 + 0.5;
            let qx = (px - half).abs() - inner;
            let qy = (py - half).abs() - inner;
            let dist =
                (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt() + qx.max(qy).min(0.0) - radius;
            if dist > 0.0 {
                continue;
            }
            let idx = (y * SIZE + x) * 4;
            let t = (x + y) as f32 / (2.0 * (SIZE - 1) as f32);
            let r = 25.0 - 9.0 * t;
            let g = 31.0 - 11.0 * t;
            let b = 42.0 - 13.0 * t;
            rgba[idx] = r as u8;
            rgba[idx + 1] = g as u8;
            rgba[idx + 2] = b as u8;
            rgba[idx + 3] = 255;

            if x >= x0 && x < x0 + text_w && y >= y0 && y < y0 + text_h {
                let gx = (x - x0) / cell;
                let gy = (y - y0) / cell;
                if glyph[gy] & (1 << (4 - gx)) != 0 {
                    rgba[idx] = 143;
                    rgba[idx + 1] = 168;
                    rgba[idx + 2] = 214;
                }
            }
        }
    }
    (rgba, SIZE as u32, SIZE as u32)
}

enum TrayAction {
    Show,
    Menu { x: f32, y: f32 },
}

fn build_tray(
    egui_ctx: &egui::Context,
) -> Option<(TrayIcon, std::sync::mpsc::Receiver<TrayAction>)> {
    let (rgba, width, height) = make_icon_rgba();
    let icon = TrayIconImage::from_rgba(rgba, width, height).ok()?;
    let (action_tx, action_rx) = std::sync::mpsc::channel::<TrayAction>();

    let icon_ctx = egui_ctx.clone();
    TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
        let action = match event {
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            }
            | TrayIconEvent::DoubleClick {
                button: MouseButton::Left,
                ..
            } => Some(TrayAction::Show),
            TrayIconEvent::Click {
                button: MouseButton::Right,
                button_state: MouseButtonState::Up,
                position,
                ..
            } => Some(TrayAction::Menu {
                x: position.x as f32,
                y: position.y as f32,
            }),
            _ => None,
        };
        if let Some(action) = action {
            let _ = action_tx.send(action);
            icon_ctx.request_repaint();
        }
    }));

    let tray = TrayIconBuilder::new()
        .with_tooltip("LANS")
        .with_icon(icon)
        .build()
        .ok()?;
    Some((tray, action_rx))
}

#[cfg(windows)]
static SHOW_EVENT: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);

#[cfg(windows)]
fn create_show_event() -> isize {
    use windows_sys::Win32::System::Threading::CreateEventW;

    let name: Vec<u16> = "Local\\LANS_ShowWindow"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe { CreateEventW(std::ptr::null(), 0, 0, name.as_ptr()) };
    handle as isize
}

#[cfg(windows)]
fn acquire_single_instance(show_event: isize) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError};
    use windows_sys::Win32::System::Threading::{CreateMutexW, SetEvent};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AllowSetForegroundWindow, FindWindowW, GetWindowThreadProcessId, SW_RESTORE, SW_SHOW,
        SetForegroundWindow, ShowWindow,
    };

    let name: Vec<u16> = "Local\\LANS_SingleInstance"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if handle.is_null() {
        return true;
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe { CloseHandle(handle) };
        let title: Vec<u16> = "LANS".encode_utf16().chain(std::iter::once(0)).collect();
        let hwnd = unsafe { FindWindowW(std::ptr::null(), title.as_ptr()) };
        if show_event != 0 {
            if !hwnd.is_null() {
                let mut pid = 0u32;
                unsafe { GetWindowThreadProcessId(hwnd, &mut pid) };
                if pid != 0 {
                    unsafe { AllowSetForegroundWindow(pid) };
                }
            }
            // Signal the running instance through its named event instead of
            // calling ShowWindow directly from this process. An external
            // ShowWindow leaves winit's internal visibility flag stale, so a
            // later close-to-tray request would silently do nothing.
            if unsafe { SetEvent(show_event as *mut core::ffi::c_void) } != 0 {
                return false;
            }
        }
        if !hwnd.is_null() {
            // Fallback if the named event is unavailable: reveal the window
            // directly, matching the old behavior.
            unsafe {
                ShowWindow(hwnd, SW_SHOW);
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            }
        }
        return false;
    }
    true
}

#[cfg(windows)]
fn prepare_notification_window() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, GWL_EXSTYLE, GetWindowLongPtrW, SWP_FRAMECHANGED, SWP_NOACTIVATE, SWP_NOMOVE,
        SWP_NOSIZE, SWP_NOZORDER, SetWindowLongPtrW, SetWindowPos, WS_EX_NOACTIVATE,
        WS_EX_TOOLWINDOW,
    };
    let wide: Vec<u16> = "LANS_NOTIFY"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let hwnd = unsafe { FindWindowW(std::ptr::null(), wide.as_ptr()) };
    if hwnd.is_null() {
        return;
    }
    unsafe {
        let ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
        let no_activate = (WS_EX_NOACTIVATE as isize) | (WS_EX_TOOLWINDOW as isize);
        if ex_style & no_activate != no_activate {
            SetWindowLongPtrW(hwnd, GWL_EXSTYLE, ex_style | no_activate);
            SetWindowPos(
                hwnd,
                std::ptr::null_mut(),
                0,
                0,
                0,
                0,
                SWP_NOACTIVATE | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED,
            );
        }
    }
}

#[cfg(windows)]
fn prepare_tray_menu_window(x: f32, y: f32, w: f32, h: f32, ppp: f32) {
    use windows_sys::Win32::Graphics::Dwm::{
        DWMWA_TRANSITIONS_FORCEDISABLED, DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_DONOTROUND,
        DwmSetWindowAttribute,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SWP_NOACTIVATE, SWP_NOZORDER, SetWindowPos,
    };
    let wide: Vec<u16> = "LANS_MENU"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let hwnd = unsafe { FindWindowW(std::ptr::null(), wide.as_ptr()) };
    if hwnd.is_null() {
        return;
    }
    let disabled: i32 = 1;
    let corner: i32 = DWMWCP_DONOTROUND;
    let left = (x * ppp).round() as i32;
    let top = (y * ppp).round() as i32;
    let width = (w * ppp).round() as i32;
    let height = (h * ppp).round() as i32;
    unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_TRANSITIONS_FORCEDISABLED as u32,
            (&disabled as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        );
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE as u32,
            (&corner as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        );
        // Egui/winit apply the requested size/position asynchronously on Windows;
        // put the (still hidden) popup at its final rect synchronously so showing
        // it can never flash the default 1920x1032 window at the screen center.
        SetWindowPos(
            hwnd,
            std::ptr::null_mut(),
            left,
            top,
            width,
            height,
            SWP_NOACTIVATE | SWP_NOZORDER,
        );
    }
}

#[cfg(windows)]
fn cursor_click_outside_menu(rect: (f32, f32, f32, f32), ppp: f32) -> bool {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        GetAsyncKeyState, VK_LBUTTON, VK_RBUTTON,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::GetCursorPos;
    let left_down = (unsafe { GetAsyncKeyState(VK_LBUTTON as i32) } & 0x8000u16 as i16) != 0;
    let right_down = (unsafe { GetAsyncKeyState(VK_RBUTTON as i32) } & 0x8000u16 as i16) != 0;
    if !(left_down || right_down) {
        return false;
    }
    let mut point = windows_sys::Win32::Foundation::POINT { x: 0, y: 0 };
    if unsafe { GetCursorPos(&mut point) } == 0 {
        return false;
    }
    let cx = point.x as f32 / ppp;
    let cy = point.y as f32 / ppp;
    let (x, y, w, h) = rect;
    !(cx >= x && cx <= x + w && cy >= y && cy <= y + h)
}

#[cfg(not(windows))]
fn cursor_click_outside_menu(_rect: (f32, f32, f32, f32), _ppp: f32) -> bool {
    false
}

fn tray_menu_item(
    ui: &mut egui::Ui,
    text: &str,
    danger: bool,
    palette: &Palette,
) -> egui::Response {
    let width = ui.available_width();
    let (rect, response) = ui.allocate_exact_size(egui::vec2(width, 32.0), egui::Sense::click());
    let hovered = response.hovered();
    if hovered {
        ui.painter().rect_filled(
            rect,
            rounded(0.0),
            if danger {
                palette.danger_bg
            } else {
                palette.panel_hover
            },
        );
    }
    ui.painter().text(
        egui::pos2(rect.left() + 10.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        text,
        font(13.0),
        if danger {
            palette.danger
        } else if hovered {
            palette.text
        } else {
            palette.soft
        },
    );
    response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, text.to_owned()));
    response
}

impl eframe::App for LansApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let palette = Palette::for_theme(self.resolved_theme);

        self.process_tray_events(&ctx);
        #[cfg(windows)]
        self.poll_show_event(&ctx);
        if self.updater.poll() {
            match self.updater.status.clone() {
                UpdateStatus::Available(manifest) => {
                    self.updater.start_download(manifest);
                    if !self.update_dialog_open {
                        self.open_update_dialog();
                    }
                }
                UpdateStatus::Ready(_)
                    if self.updater.manifest.is_some() && !self.update_dialog_open =>
                {
                    self.open_update_dialog();
                }
                _ => {}
            }
            ctx.request_repaint();
        }
        if self.updater.is_busy() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        self.poll_worker(&ctx);
        self.poll_steam_lobbies(&ctx);
        self.sync_steam_lobby_watch(&ctx);
        self.poll_ping(&ctx);

        let close_requested = ctx.input(|input| input.viewport().close_requested());
        if close_requested {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.handle_close_request(&ctx);
        }

        self.next_tooltip = None;
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(palette.window))
            .show(ui, |ui| {
                let window_rect = ui.max_rect();
                self.tick(&ctx, window_rect);
                self.render_window(ui, &palette);
            });

        self.render_tray_menu(&ctx, &palette);
        self.render_notifications(&ctx, &palette);

        // Make sure the UI keeps processing background work while hidden in
        // the tray (session events, pings, tray clicks).
        let has_notices = self
            .notices
            .lock()
            .map(|list| !list.is_empty())
            .unwrap_or(false);
        if self.tray.is_some()
            || self.active.is_some()
            || self.pending_command.is_some()
            || self.worker_pending.is_some()
            || self.local_server_running_last
            || has_notices
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaintWhileHidden);
        }
        if has_notices {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
        if self.tray.is_some() {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
        if self.worker_pending.is_some() || self.form_loading.is_some() {
            ctx.request_repaint_after(Duration::from_millis(80));
        }
        if self.session_state() == SessionState::Connecting && self.active.is_some() {
            ctx.request_repaint_after(Duration::from_millis(50));
        }
    }
}

impl Drop for LansApp {
    fn drop(&mut self) {
        self.stop_steam_lobby_watch();
        if let Some(active) = self.active.as_mut() {
            active.request_stop();
        }
        if let Some(worker) = &self.worker {
            let _ = worker.commands.send(WorkerCommand::Stop);
        }
        self.active = None;
        self.local_server.stop();
        self.persist_settings();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_codes() {
        let steam_code = "GLS1-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-1111-2222-3333-4444-5555-6666";
        let parsed = parse_join_code(steam_code).expect("parse plain steam code");
        assert_eq!(parsed.transport, TransportMode::Steam);
        assert_eq!(parsed.code, steam_code);

        let parsed = parse_join_code("  K7M2-9QXA  ").expect("parse plain server code");
        assert_eq!(parsed.transport, TransportMode::Server);
        assert_eq!(parsed.code, "K7M2-9QXA");
    }

    #[test]
    fn parse_join_code_rejects_non_codes() {
        assert!(parse_join_code("https://example.com").is_none());
        assert!(parse_join_code("просто текст").is_none());
        assert!(parse_join_code("lans://join?server=https%3A%2F%2Fx&code=ABCD").is_none());
        assert!(parse_join_code("ABCD").is_none());
        assert!(parse_join_code("").is_none());
    }

    #[test]
    fn ping_rtt_is_parsed_from_reply() {
        let parse = |text: &str| parse_ping_rtt_ms(text.as_bytes());
        assert_eq!(
            parse("Reply from 10.42.0.3: bytes=32 time=5ms TTL=128"),
            Some(5)
        );
        assert_eq!(
            parse("Reply from 10.42.0.4: bytes=32 time=37ms TTL=128"),
            Some(37)
        );
        assert_eq!(
            parse("Ответ от 10.42.0.3: число байт=32 время=37мс TTL=128"),
            Some(37)
        );
        // CP866-encoded "мс" on Russian Windows is not valid UTF-8.
        assert_eq!(
            parse_ping_rtt_ms(b"Reply from 10.42.0.3: bytes=32 time=37\xAC\xE1 TTL=128"),
            Some(37)
        );
        assert_eq!(
            parse("Reply from 10.42.0.4: bytes=32 time<1ms TTL=128"),
            Some(1)
        );
        assert_eq!(
            parse("Reply from 10.42.0.4: bytes=32 time=37 ms TTL=128"),
            Some(37)
        );
        assert_eq!(parse("Request timed out."), None);
        let full = "Reply from 10.42.0.4: bytes=32 time=37ms TTL=128\n\n\
                    Ping statistics for 10.42.0.4:\n    Minimum = 37ms, Maximum = 39ms, Average = 37ms";
        assert_eq!(parse(full), Some(37));
    }

    #[test]
    fn parses_all_four_ping_samples() {
        let output = b"Reply from 10.42.0.3: bytes=32 time=5ms TTL=128\r\n\
Reply from 10.42.0.3: bytes=32 time=7ms TTL=128\r\n\
Reply from 10.42.0.3: bytes=32 time=6ms TTL=128\r\n\
Reply from 10.42.0.3: bytes=32 time=8ms TTL=128\r\n";
        assert_eq!(parse_ping_rtts_ms(output), vec![5, 7, 6, 8]);
    }

    #[test]
    fn ping_thresholds_follow_the_mockup() {
        let color_for = |ms: u32| {
            if ms < 60 {
                "good"
            } else if ms < 100 {
                "warn"
            } else {
                "bad"
            }
        };
        assert_eq!(color_for(18), "good");
        assert_eq!(color_for(59), "good");
        assert_eq!(color_for(60), "warn");
        assert_eq!(color_for(74), "warn");
        assert_eq!(color_for(99), "warn");
        assert_eq!(color_for(100), "bad");
        assert_eq!(color_for(128), "bad");
    }

    #[test]
    fn form_validation_reports_the_right_field() {
        let app = test_app();
        // Empty server address is checked first for the custom server transport.
        let mut app = app;
        app.transport = TransportMode::Server;
        app.mode = Mode::Host;
        assert_eq!(
            app.validate_form(Mode::Host, TransportMode::Server).err(),
            Some((FieldId::Server, "error.serverAddress"))
        );
        app.server_url = "http://127.0.0.1:8080".to_owned();
        assert_eq!(
            app.validate_form(Mode::Host, TransportMode::Server).err(),
            Some((FieldId::Network, "error.networkName"))
        );
        app.host_network = "Steam LAN".to_owned();
        assert_eq!(
            app.validate_form(Mode::Host, TransportMode::Server).err(),
            Some((FieldId::Name, "error.name"))
        );
        app.name = "Tyaa".to_owned();
        assert!(app.validate_form(Mode::Host, TransportMode::Server).is_ok());

        app.join_code = "short".to_owned();
        assert_eq!(
            app.validate_form(Mode::Join, TransportMode::Server).err(),
            Some((FieldId::Code, "error.inviteShort"))
        );
        app.join_code = "ABCD-EFGH".to_owned();
        assert!(app.validate_form(Mode::Join, TransportMode::Server).is_ok());
        app.join_code.clear();
        assert_eq!(
            app.validate_form(Mode::Join, TransportMode::Steam).err(),
            Some((FieldId::Code, "error.inviteCode"))
        );
    }

    #[test]
    fn adapter_name_is_always_lans() {
        let mut app = test_app();
        app.name = "Tyaa".to_owned();
        app.host_network = "Steam LAN".to_owned();
        app.transport = TransportMode::Steam;
        let cmd = app.build_command(Mode::Host);
        match cmd {
            WorkerCommand::SteamHost { adapter_name, .. } => assert_eq!(adapter_name, "LANS"),
            _ => panic!("expected steam host"),
        }
        app.transport = TransportMode::Server;
        let cmd = app.build_command(Mode::Host);
        match cmd {
            WorkerCommand::Host { adapter_name, .. } => assert_eq!(adapter_name, "LANS"),
            _ => panic!("expected server host"),
        }
        let cmd = app.build_command(Mode::Join);
        match cmd {
            WorkerCommand::Join { adapter_name, .. } => assert_eq!(adapter_name, "LANS"),
            _ => panic!("expected server join"),
        }
    }

    #[test]
    fn transport_choice_is_remembered_per_tab() {
        let mut app = test_app();
        app.mode = Mode::Host;
        app.transport = TransportMode::Server;
        app.set_transport_for_mode(Mode::Host, TransportMode::Server);
        // Switching to the Connect tab keeps Connect's own Steam choice.
        app.mode = Mode::Join;
        app.transport = app.transport_for_mode(Mode::Join);
        assert_eq!(app.transport, TransportMode::Steam);
        // Switching back to Create restores its custom-server choice.
        app.mode = Mode::Host;
        app.transport = app.transport_for_mode(Mode::Host);
        assert_eq!(app.transport, TransportMode::Server);
        assert_eq!(app.join_transport, TransportMode::Steam);
        let settings = app.current_settings();
        assert_eq!(settings.host_transport.as_deref(), Some("server"));
        assert_eq!(settings.join_transport.as_deref(), Some("steam"));
    }

    #[test]
    fn insecure_lobby_url_warning_only_for_non_loopback_http() {
        assert!(!is_insecure_lobby_url("http://192.168.1.10:8080"));
        assert!(is_insecure_lobby_url("http://vpn.example.com:8080"));
        assert!(!is_insecure_lobby_url("http://127.0.0.1:8080"));
        assert!(!is_insecure_lobby_url("http://localhost:8080"));
        assert!(!is_insecure_lobby_url("http://[::1]:8080"));
        assert!(!is_insecure_lobby_url("https://vpn.example.com"));
        assert!(!is_insecure_lobby_url("vpn.example.com"));
    }

    fn test_app() -> LansApp {
        let (ping_tx, ping_rx) = std_mpsc::channel();
        LansApp {
            screen: Screen::Create,
            last_non_settings: Screen::Create,
            screen_anim_start: Instant::now(),
            screen_anim_from: Screen::Create,
            tab_anim_start: Instant::now(),
            language: Language::System,
            lang: Lang::Ru,
            theme_setting: ThemeSetting::Dark,
            resolved_theme: ResolvedTheme::Dark,
            theme_poll_last: Instant::now(),
            reduced_motion: false,
            autoconnect_setting: false,
            ping_interval_secs: 10,
            notifications_enabled: true,
            steam_online: false,
            steam_check_last: Instant::now(),
            steam_lobby_watch: None,
            steam_lobbies: Vec::new(),
            steam_lobbies_error: None,
            steam_lobbies_loaded: false,
            steam_lobbies_online: None,
            steam_lobbies_updated_at: None,
            steam_lobby_logged_error: None,
            steam_lobby_popup_open: false,
            steam_lobby_popup_last: None,
            steam_lobby_seen: HashMap::new(),
            steam_lobby_scroll: 0.0,
            steam_lobby_focus: None,
            steam_lobby_selection: None,
            steam_lobby_icon_rect: None,
            steam_lobby_popup_rect: None,
            steam_lobby_watch_was_open: false,
            start_in_tray_setting: false,
            close_action: CloseAction::Tray,
            mode: Mode::Host,
            transport: TransportMode::Steam,
            host_transport: TransportMode::Steam,
            join_transport: TransportMode::Steam,
            server_url: String::new(),
            host_network: String::new(),
            name: String::new(),
            host_password: String::new(),
            join_password: String::new(),
            host_approval: false,
            pending_join_requests: Vec::new(),
            tofu: tofu::TofuStore::load(),
            join_code: String::new(),
            host_token: String::new(),
            host_code: String::new(),
            form_loading: None,
            form_error: None,
            invalid_field: None,
            focus_field: None,
            paste_anim: 1.0,
            paste_anim_from: 1.0,
            paste_anim_target: 1.0,
            paste_anim_start: Instant::now(),
            tab_line_x: 0.0,
            tab_line_w: 0.0,
            tab_line_from_x: 0.0,
            tab_line_from_w: 0.0,
            tab_line_to_x: 0.0,
            tab_line_to_w: 0.0,
            tab_line_start: Instant::now(),
            tab_line_initialized: false,
            form_panel_h: 0.0,
            form_panel_from: 0.0,
            form_panel_to: 0.0,
            form_panel_start: Instant::now(),
            form_panel_initialized: false,
            transport_anim_start: Instant::now() - Duration::from_secs(1),
            status_rgb: [112.0, 218.0, 164.0],
            local_server: LocalServer::new(),
            local_server_running_last: false,
            local_server_lan: false,
            local_server_created: false,
            local_server_url: String::new(),
            server_tab_new_until: None,
            updater: Updater::new(),
            active: None,
            worker: None,
            worker_pending: None,
            pending_command: None,
            pending_reconnect: None,
            auto_reconnect_at: None,
            auto_reconnect_attempt: 0,
            reconnect_chain: false,
            auto_host_fallback: false,
            reconnect_title: None,
            net_fingerprint: None,
            net_check_last: Instant::now(),
            last_command: None,
            last_mode: None,
            journal: Vec::new(),
            journal_open: false,
            journal_popover_rect: None,
            journal_log: egui::Vec2::ZERO,
            journal_offset: 0.0,
            journal_stick: true,
            journal_pending_bottom: false,
            status_pinned: false,
            status_popover_rect: None,
            status_pulse_start: None,
            last_net_state: SessionState::Stopped,
            context_menu: None,
            context_menu_last: None,
            quit_modal_open: false,
            about_modal_open: false,
            update_dialog_open: false,
            copied_until: None,
            toast: None,
            notices: Arc::new(Mutex::new(Vec::new())),
            next_notice_id: 1,
            next_session_id: 1,
            tooltip: None,
            next_tooltip: None,
            members_scroll: 0.0,
            members_anim_from: 0.0,
            members_anim_to: 0.0,
            members_anim_start: Instant::now(),
            members_anim_h: 0.0,
            focused_peer: None,
            ping_tx,
            ping_rx,
            ping_inflight: HashMap::new(),
            bg_ping_last: Instant::now(),
            ping_beat: None,
            tray: None,
            tray_actions: None,
            tray_menu_pos: None,
            tray_menu_opened_at: Instant::now(),
            tray_menu_stage: 0,
            tray_menu_force_close: false,
        }
    }

    fn active_for_test(app: &mut LansApp, session_id: u64) {
        let (tx, _rx) = std_mpsc::channel();
        app.last_command = Some(WorkerCommand::SteamHost {
            session: session_id,
            network_name: "Test".to_owned(),
            node_name: "Me".to_owned(),
            adapter_name: "LANS".to_owned(),
            token: None,
            password: None,
            approve_guests: false,
        });
        app.active = Some(ActiveSession::new(
            tx,
            Mode::Host,
            TransportMode::Steam,
            "Me".to_owned(),
            "Test".to_owned(),
            session_id,
        ));
    }

    fn mark_lobby(app: &mut LansApp) {
        if let Some(active) = app.active.as_mut() {
            active.lobby = Some(LobbyDetails {
                network_name: "Test".to_owned(),
                share_code: "GLS1-TEST".to_owned(),
                virtual_ip: "10.42.0.2".to_owned(),
                relay: "Steam (GNS)".to_owned(),
                host_token: None,
            });
        }
    }

    #[test]
    fn stale_session_events_are_ignored() {
        let mut app = test_app();
        active_for_test(&mut app, 5);
        mark_lobby(&mut app);
        app.handle_worker_event(WorkerEvent::Stopped { session: 4 });
        assert!(app.active.as_ref().is_some_and(|active| active.running));
        assert!(app.auto_reconnect_at.is_none());
        app.handle_worker_event(WorkerEvent::Error {
            session: 4,
            message: "old session error".to_owned(),
        });
        assert!(!app.journal.iter().any(|entry| entry.key == "log.error"));
        app.handle_worker_event(WorkerEvent::Stopped { session: 5 });
        assert!(!app.active.as_ref().is_some_and(|active| active.running));
        assert!(app.auto_reconnect_at.is_some());
        assert!(
            app.journal
                .iter()
                .any(|entry| entry.key == "log.sessionLost")
        );
        app.handle_worker_event(WorkerEvent::Error {
            session: 5,
            message: "fresh error".to_owned(),
        });
        assert!(app.journal.iter().any(|entry| entry.key == "log.error"));
    }

    #[test]
    fn initial_failure_returns_to_form_without_reconnect_loop() {
        let mut app = test_app();
        app.last_mode = Some(Mode::Join);
        app.navigate(Screen::Network);
        active_for_test(&mut app, 9);
        app.active.as_mut().unwrap().mode = Mode::Join;
        app.handle_worker_event(WorkerEvent::Error {
            session: 9,
            message: "Steam host rejected: host denied access".to_owned(),
        });
        assert!(app.active.is_none());
        assert!(app.auto_reconnect_at.is_none());
        assert!(!app.reconnect_chain);
        assert_eq!(app.screen, Screen::Join);
        assert_eq!(app.form_error, Some("error.joinDenied"));
        // The matching Stopped event for the cleaned-up session is ignored.
        app.handle_worker_event(WorkerEvent::Stopped { session: 9 });
        assert!(app.auto_reconnect_at.is_none());
    }

    #[test]
    fn autoconnect_falls_back_to_hosting_unreachable_steam_network() {
        let mut app = test_app();
        let code = format!("GLS1-{}", "AB".repeat(24));
        app.mode = Mode::Join;
        app.transport = TransportMode::Steam;
        app.last_mode = Some(Mode::Join);
        app.name = "Tyaa".to_owned();
        app.host_network = "Steam LAN".to_owned();
        app.join_code = code;
        app.join_password = "secret".to_owned();
        app.auto_host_fallback = true;
        app.navigate(Screen::Network);
        active_for_test(&mut app, 21);
        app.active.as_mut().unwrap().mode = Mode::Join;
        app.active.as_mut().unwrap().transport = TransportMode::Steam;
        app.handle_worker_event(WorkerEvent::Error {
            session: 21,
            message: "relay error: Steam host rejected: Steam host did not answer".to_owned(),
        });
        assert!(app.active.is_some(), "waits for Stopped before rehosting");
        assert!(!app.auto_host_fallback);
        assert_eq!(app.screen, Screen::Network);
        assert!(app.form_error.is_none());
        assert_eq!(app.last_mode, Some(Mode::Host));
        assert!(app.journal.iter().any(|entry| entry.key == "log.rehosting"));
        match app.pending_reconnect.as_ref() {
            Some(WorkerCommand::SteamHost {
                network_name,
                node_name,
                token,
                password,
                ..
            }) => {
                assert_eq!(network_name, "Steam LAN");
                assert_eq!(node_name, "Tyaa");
                assert_eq!(token.as_deref(), Some("AB".repeat(16).as_str()));
                assert_eq!(password.as_deref(), Some("secret"));
            }
            other => panic!("unexpected pending command: {other:?}"),
        }
    }

    #[test]
    fn autoconnect_does_not_rehost_on_wrong_password() {
        let mut app = test_app();
        let code = format!("GLS1-{}", "AB".repeat(24));
        app.mode = Mode::Join;
        app.transport = TransportMode::Steam;
        app.name = "Tyaa".to_owned();
        app.join_code = code;
        app.auto_host_fallback = true;
        app.navigate(Screen::Network);
        active_for_test(&mut app, 22);
        app.active.as_mut().unwrap().mode = Mode::Join;
        app.active.as_mut().unwrap().transport = TransportMode::Steam;
        app.handle_worker_event(WorkerEvent::Error {
            session: 22,
            message: "Steam host rejected: wrong network password".to_owned(),
        });
        assert!(app.active.is_none());
        assert!(app.pending_reconnect.is_none());
        assert_eq!(app.form_error, Some("error.wrongPassword"));
        assert_eq!(app.screen, Screen::Join);
    }

    #[test]
    fn joining_existing_network_notifies_connected_not_peer_joined() {
        let mut app = test_app();
        let own = NodeId::from_bytes([1; 32]);
        let host = NodeId::from_bytes([2; 32]);
        active_for_test(&mut app, 30);
        {
            let active = app.active.as_mut().unwrap();
            active.mode = Mode::Join;
            active.own_node_id = Some(own);
        }
        app.handle_worker_event(WorkerEvent::Lobby {
            network_name: "Net".to_owned(),
            share_code: "GLS1-TEST".to_owned(),
            virtual_ip: "10.42.0.3".to_owned(),
            relay: "Steam (GNS)".to_owned(),
            host_token: None,
            host_node: Some(host.to_string()),
        });
        let connected = app.t("notify.connected").to_owned();
        assert!(
            app.notices
                .lock()
                .unwrap()
                .iter()
                .any(|notice| notice.text == connected)
        );
        assert!(app.active.as_ref().unwrap().awaiting_initial_peers);

        app.handle_worker_event(WorkerEvent::PeerJoined {
            node_id: host.to_string(),
            name: "Host".to_owned(),
            ip: Some("10.42.0.2".to_owned()),
        });
        let host_joined = app.tf("notify.joined", &[("name", "Host")]);
        assert!(
            !app.notices
                .lock()
                .unwrap()
                .iter()
                .any(|notice| notice.text == host_joined)
        );

        app.handle_worker_event(WorkerEvent::PeersSynced);
        assert!(!app.active.as_ref().unwrap().awaiting_initial_peers);
        app.handle_worker_event(WorkerEvent::PeerJoined {
            node_id: NodeId::from_bytes([3; 32]).to_string(),
            name: "Guest".to_owned(),
            ip: Some("10.42.0.4".to_owned()),
        });
        let guest_joined = app.tf("notify.joined", &[("name", "Guest")]);
        assert!(
            app.notices
                .lock()
                .unwrap()
                .iter()
                .any(|notice| notice.text == guest_joined)
        );
    }

    #[test]
    fn initial_stop_without_error_does_not_reconnect() {
        let mut app = test_app();
        active_for_test(&mut app, 11);
        app.handle_worker_event(WorkerEvent::Stopped { session: 11 });
        assert!(app.active.is_none());
        assert!(app.auto_reconnect_at.is_none());
        assert_eq!(app.form_error, Some("error.connectFailed"));
    }

    #[test]
    fn established_session_loss_keeps_auto_reconnect() {
        let mut app = test_app();
        active_for_test(&mut app, 12);
        mark_lobby(&mut app);
        app.handle_worker_event(WorkerEvent::Stopped { session: 12 });
        assert!(app.auto_reconnect_at.is_some());
        assert!(app.active.is_some());
    }

    #[test]
    fn kicked_guest_does_not_reconnect() {
        let mut app = test_app();
        active_for_test(&mut app, 13);
        mark_lobby(&mut app);
        app.handle_worker_event(WorkerEvent::Error {
            session: 13,
            message: "Steam: removed by host".to_owned(),
        });
        app.handle_worker_event(WorkerEvent::Stopped { session: 13 });
        assert!(app.auto_reconnect_at.is_none());
        assert!(app.active.is_some());
    }

    #[test]
    fn awaiting_approval_updates_network_state() {
        let mut app = test_app();
        active_for_test(&mut app, 14);
        app.active.as_mut().unwrap().mode = Mode::Join;
        app.handle_worker_event(WorkerEvent::AwaitingApproval {
            awaiting: true,
            network_name: "Дом".to_owned(),
        });
        let snap = app.network_snapshot();
        assert!(snap.awaiting_approval);
        assert_eq!(snap.title, "Дом");
        assert_eq!(snap.state, SessionState::Connecting);
        assert!(
            app.journal
                .iter()
                .any(|entry| entry.key == "log.awaitingApproval")
        );
    }

    #[test]
    fn host_peer_detection_uses_host_node_not_octet_two() {
        let mut app = test_app();
        let own_node = NodeId::from_bytes([1; 32]);
        let host_node = NodeId::from_bytes([2; 32]);
        let (tx, _rx) = std_mpsc::channel();
        let mut active = ActiveSession::new(
            tx,
            Mode::Join,
            TransportMode::Steam,
            "Me".to_owned(),
            "Дом".to_owned(),
            15,
        );
        active.own_node_id = Some(own_node);
        active.host_node = Some(host_node);
        active.lobby = Some(LobbyDetails {
            network_name: "Дом".to_owned(),
            share_code: "GLS1-TEST".to_owned(),
            virtual_ip: "10.42.0.4".to_owned(),
            relay: "Steam (GNS)".to_owned(),
            host_token: None,
        });
        app.active = Some(active);
        let snap = app.network_snapshot();
        assert_eq!(snap.host_node, Some(host_node));
        assert!(peer_is_host(&snap, host_node));
        assert!(!peer_is_host(&snap, own_node));
        // In host mode no peer is marked as the host.
        app.active.as_mut().unwrap().mode = Mode::Host;
        let snap = app.network_snapshot();
        assert!(!peer_is_host(&snap, host_node));
    }

    #[test]
    fn role_change_to_host_remembers_network_and_command() {
        let mut app = test_app();
        active_for_test(&mut app, 16);
        app.active.as_mut().unwrap().mode = Mode::Join;
        app.join_password = "secret".to_owned();
        let code = format!("GLS1-{}", "AB".repeat(24));
        app.handle_worker_event(WorkerEvent::RoleChanged {
            is_host: true,
            share_code: code,
            host_name: None,
            host_node: None,
        });
        assert_eq!(app.last_mode, Some(Mode::Host));
        assert!(!app.host_network.is_empty());
        assert_eq!(app.host_password, "secret");
        match &app.last_command {
            Some(WorkerCommand::SteamHost {
                network_name,
                token,
                ..
            }) => {
                assert_eq!(network_name, "Test");
                assert!(token.is_some());
            }
            other => panic!("unexpected last command: {other:?}"),
        }
    }

    #[test]
    fn role_change_to_guest_rewrites_last_command() {
        let mut app = test_app();
        active_for_test(&mut app, 17);
        let host_node = NodeId::from_bytes([9; 32]);
        app.handle_worker_event(WorkerEvent::RoleChanged {
            is_host: false,
            share_code: "GLS1-BBBB".to_owned(),
            host_name: Some("Friend".to_owned()),
            host_node: Some(host_node.to_string()),
        });
        assert_eq!(app.last_mode, Some(Mode::Join));
        assert_eq!(app.join_code, "GLS1-BBBB");
        assert_eq!(app.active.as_ref().unwrap().host_node, Some(host_node));
        match &app.last_command {
            Some(WorkerCommand::SteamJoin { code, .. }) => assert_eq!(code, "GLS1-BBBB"),
            other => panic!("unexpected last command: {other:?}"),
        }
    }

    #[test]
    fn auto_reconnect_backoff_is_bounded() {
        let mut app = test_app();
        active_for_test(&mut app, 7);
        for _ in 0..12 {
            app.schedule_auto_reconnect();
        }
        assert_eq!(app.auto_reconnect_attempt, 12);
        let at = app.auto_reconnect_at.expect("retry scheduled");
        let max = Instant::now() + Duration::from_secs(12) + Duration::from_millis(250);
        assert!(at <= max);
    }

    #[test]
    fn commands_roundtrip_session_id() {
        let mut app = test_app();
        app.name = "Me".to_owned();
        app.host_network = "LAN".to_owned();
        let mut command = app.build_command(Mode::Host);
        set_command_session(&mut command, 42);
        assert_eq!(command_session(&command), 42);
    }

    #[test]
    fn insecure_http_warning_only_for_public_hosts() {
        assert!(!is_insecure_lobby_url("http://192.168.1.100:8080"));
        assert!(!is_insecure_lobby_url("http://10.0.0.5:8080"));
        assert!(!is_insecure_lobby_url("http://127.0.0.1:8080"));
        assert!(!is_insecure_lobby_url("http://localhost:8080"));
        assert!(!is_insecure_lobby_url("http://lans-pc:8080"));
        assert!(!is_insecure_lobby_url("https://vpn.example.com"));
        assert!(is_insecure_lobby_url("http://vpn.example.com"));
        assert!(is_insecure_lobby_url("http://8.8.8.8:8080"));
    }

    #[test]
    fn local_network_fingerprint_is_optional_and_valid() {
        if let Some(ip) = default_local_ipv4() {
            assert!(!ip.is_loopback());
            assert!(!ip.is_unspecified());
        }
    }

    fn test_lobby(name: &str, has_password: bool) -> SteamLobby {
        SteamLobby {
            code: "GLS1-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-1111-2222-3333-4444-5555-6666".to_owned(),
            network_name: name.to_owned(),
            host_name: "Host".to_owned(),
            has_password,
            approval_required: true,
        }
    }

    #[test]
    fn selecting_password_lobby_focuses_password_and_keeps_selection() {
        let mut app = test_app();
        app.screen = Screen::Join;
        app.mode = Mode::Join;
        app.transport = TransportMode::Steam;
        app.steam_lobby_popup_open = true;
        app.select_steam_lobby(test_lobby("Locked LAN", true));
        assert_eq!(app.join_code, test_lobby("x", false).code);
        assert_eq!(app.focus_field, Some(FieldId::Password));
        assert!(!app.steam_lobby_popup_open);
        assert!(app.form_loading.is_none());
        let selected = app.steam_lobby_selection.as_ref().unwrap();
        assert_eq!(selected.network_name, "Locked LAN");
        let text = app.steam_lobby_selection_text(selected);
        assert!(text.contains("Locked LAN"));
        assert!(text.contains("Host"));
        assert!(text.contains("пароль и подтверждение"));
    }

    #[test]
    fn selecting_open_lobby_starts_steam_join_immediately() {
        let mut app = test_app();
        app.screen = Screen::Join;
        app.mode = Mode::Join;
        app.transport = TransportMode::Steam;
        app.name = "Tyaa".to_owned();
        app.select_steam_lobby(test_lobby("Open LAN", false));
        assert!(app.form_loading.is_some());
        match &app.last_command {
            Some(WorkerCommand::SteamJoin { code, password, .. }) => {
                assert!(code.starts_with("GLS1-"));
                assert_eq!(password, &None);
            }
            other => panic!("unexpected command: {other:?}"),
        }
        assert!(app.steam_lobby_selection.is_some());
    }

    #[test]
    fn steam_lobbies_icon_respects_online_and_offline_state() {
        let mut app = test_app();
        assert!(!app.steam_lobbies_icon_enabled());
        app.steam_online = true;
        assert!(app.steam_lobbies_icon_enabled());
        app.steam_lobbies_online = Some(false);
        assert!(!app.steam_lobbies_icon_enabled());
        app.steam_lobbies_online = Some(true);
        assert!(app.steam_lobbies_icon_enabled());
    }
}
