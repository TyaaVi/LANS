//! Privileged session helper.
//!
//! TAP adapter creation, firewall rules and the live virtual-LAN session need
//! administrator rights on Windows. To keep the GUI at normal integrity level
//! (so system features such as Print Screen keep working), the GUI starts this
//! helper through UAC (`LANS.exe --worker <addr> <token>`) and talks to
//! it over a loopback TCP connection.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use lans_client::{
    CreateNetworkRequest, Identity, JoinNetworkRequest, LobbyClient, SessionConfig, SessionEvent,
    run_live_events, run_steam_host_events, run_steam_join_events,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader as TokioBufReader};
use tokio::net::TcpStream as TokioTcpStream;
use tokio::sync::{mpsc as tokio_mpsc, oneshot};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum WorkerCommand {
    Host {
        #[serde(default)]
        session: u64,
        server: String,
        network_name: String,
        node_name: String,
        password: Option<String>,
        max_members: u8,
        adapter_name: String,
    },
    Join {
        #[serde(default)]
        session: u64,
        server: String,
        code: String,
        node_name: String,
        password: Option<String>,
        adapter_name: String,
    },
    SteamHost {
        #[serde(default)]
        session: u64,
        network_name: String,
        node_name: String,
        adapter_name: String,
        #[serde(default)]
        token: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        approve_guests: bool,
    },
    SteamJoin {
        #[serde(default)]
        session: u64,
        code: String,
        node_name: String,
        adapter_name: String,
        #[serde(default)]
        password: Option<String>,
    },
    Kick {
        server: String,
        code: String,
        token: String,
        node_id: String,
    },
    SteamKick {
        node_id: String,
    },
    SteamTransferHost {
        node_id: String,
    },
    SteamApprove {
        node_id: String,
        approve: bool,
    },
    Stop,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum WorkerEvent {
    Identity {
        node_id: String,
    },
    Lobby {
        network_name: String,
        share_code: String,
        virtual_ip: String,
        relay: String,
        host_token: Option<String>,
        #[serde(default)]
        host_node: Option<String>,
    },
    AdapterReady {
        name: String,
        mac: String,
        ip: String,
        mtu: u16,
        relay: String,
    },
    PeerJoined {
        node_id: String,
        name: String,
        ip: Option<String>,
    },
    PeerLeft {
        node_id: String,
        name: String,
    },
    /// The initial roster of peers that were already in the network is known.
    PeersSynced,
    DirectPath {
        peers: usize,
    },
    /// Host migration changed our role and/or the Steam invite code.
    RoleChanged {
        is_host: bool,
        share_code: String,
        host_name: Option<String>,
        #[serde(default)]
        host_node: Option<String>,
    },
    JoinRequested {
        node_id: String,
        name: String,
    },
    JoinResolved {
        node_id: String,
    },
    /// A Steam guest is waiting for the host to approve its join request.
    AwaitingApproval {
        awaiting: bool,
        network_name: String,
    },
    Reconnecting {
        reconnecting: bool,
    },
    Warning {
        message: String,
    },
    Kicked {
        node_id: String,
    },
    KickFailed {
        node_id: String,
        message: String,
    },
    TransferFailed {
        message: String,
    },
    Error {
        #[serde(default)]
        session: u64,
        message: String,
    },
    Stopped {
        #[serde(default)]
        session: u64,
    },
    /// Sent by the GUI-side reader thread when the helper connection closes.
    Disconnected,
}

impl From<SessionEvent> for WorkerEvent {
    fn from(event: SessionEvent) -> Self {
        match event {
            SessionEvent::Identity { node_id } => Self::Identity {
                node_id: node_id.to_string(),
            },
            SessionEvent::Lobby {
                network_name,
                share_code,
                virtual_ip,
                relay,
                host_token,
                host_node,
            } => Self::Lobby {
                network_name,
                share_code,
                virtual_ip,
                relay,
                host_token,
                host_node: host_node.map(|node| node.to_string()),
            },
            SessionEvent::AdapterReady {
                name,
                mac,
                ip,
                mtu,
                relay,
            } => Self::AdapterReady {
                name,
                mac,
                ip: ip.to_string(),
                mtu,
                relay: relay.to_string(),
            },
            SessionEvent::PeerJoined { node_id, name, ip } => Self::PeerJoined {
                node_id: node_id.to_string(),
                name,
                ip,
            },
            SessionEvent::PeerLeft { node_id, name } => Self::PeerLeft {
                node_id: node_id.to_string(),
                name,
            },
            SessionEvent::PeersSynced => Self::PeersSynced,
            SessionEvent::DirectPath { peers } => Self::DirectPath { peers },
            SessionEvent::RoleChanged {
                is_host,
                share_code,
                host_name,
                host_node,
            } => Self::RoleChanged {
                is_host,
                share_code,
                host_name,
                host_node: host_node.map(|node| node.to_string()),
            },
            SessionEvent::JoinRequested { node_id, name } => Self::JoinRequested {
                node_id: node_id.to_string(),
                name,
            },
            SessionEvent::JoinResolved { node_id } => Self::JoinResolved {
                node_id: node_id.to_string(),
            },
            SessionEvent::AwaitingApproval {
                awaiting,
                network_name,
            } => Self::AwaitingApproval {
                awaiting,
                network_name,
            },
            SessionEvent::Reconnecting { reconnecting } => Self::Reconnecting { reconnecting },
            SessionEvent::Warning(message) => Self::Warning { message },
            SessionEvent::Error(message) => Self::Error {
                session: 0,
                message,
            },
            SessionEvent::Stopped => Self::Stopped { session: 0 },
        }
    }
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

/// Helper-side entry point (`LANS --worker <addr> <token>`).
pub async fn run_worker(addr: String, token: String) -> Result<(), String> {
    let stream = TokioTcpStream::connect(&addr)
        .await
        .map_err(|err| format!("connect {addr}: {err}"))?;
    let (read_half, mut write_half) = stream.into_split();
    write_half
        .write_all(format!("{token}\n").as_bytes())
        .await
        .map_err(|err| format!("auth write: {err}"))?;
    write_half
        .flush()
        .await
        .map_err(|err| format!("auth flush: {err}"))?;

    let mut reader = TokioBufReader::new(read_half);
    let (out_tx, mut out_rx) = tokio_mpsc::channel::<WorkerEvent>(512);
    fn queue_event(tx: &tokio_mpsc::Sender<WorkerEvent>, event: WorkerEvent) {
        // Keep the bounded queue from growing without limit if the GUI stalls.
        let _ = tx.try_send(event);
    }
    tokio::spawn(async move {
        while let Some(event) = out_rx.recv().await {
            let Ok(mut line) = serde_json::to_string(&event) else {
                continue;
            };
            line.push('\n');
            if write_half.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if write_half.flush().await.is_err() {
                break;
            }
        }
    });

    let mut shutdown: Option<oneshot::Sender<()>> = None;
    let mut session_task: Option<tokio::task::JoinHandle<()>> = None;
    let mut line = String::new();

    loop {
        line.clear();
        let read = reader
            .read_line(&mut line)
            .await
            .map_err(|err| format!("read command: {err}"))?;
        if read == 0 {
            // GUI closed the connection: stop the session and exit.
            if let Some(tx) = shutdown.take() {
                let _ = tx.send(());
            }
            if let Some(task) = session_task.take() {
                let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
            }
            std::process::exit(0);
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let command: WorkerCommand = match serde_json::from_str(trimmed) {
            Ok(command) => command,
            Err(err) => {
                queue_event(
                    &out_tx,
                    WorkerEvent::Warning {
                        message: format!("служебный процесс: некорректная команда: {err}"),
                    },
                );
                continue;
            }
        };

        match command {
            WorkerCommand::Host { .. }
            | WorkerCommand::Join { .. }
            | WorkerCommand::SteamHost { .. }
            | WorkerCommand::SteamJoin { .. } => {
                if session_task
                    .as_ref()
                    .is_some_and(|task| !task.is_finished())
                {
                    queue_event(
                        &out_tx,
                        WorkerEvent::Error {
                            session: command_session(&command),
                            message: "сессия уже запущена".to_owned(),
                        },
                    );
                    continue;
                }
                let _ = shutdown.take();
                let _ = session_task.take();

                let session = command_session(&command);
                let (shutdown_tx, shutdown_rx) = oneshot::channel();
                let (event_tx, mut event_rx) = tokio_mpsc::unbounded_channel::<SessionEvent>();
                let out = out_tx.clone();
                tokio::spawn(async move {
                    while let Some(event) = event_rx.recv().await {
                        let mut worker_event = WorkerEvent::from(event);
                        match &mut worker_event {
                            WorkerEvent::Error { session: id, .. }
                            | WorkerEvent::Stopped { session: id } => *id = session,
                            _ => {}
                        }
                        let _ = out.send(worker_event).await;
                    }
                });
                let events_for_task = event_tx.clone();
                let task = tokio::spawn(async move {
                    if let Err(err) =
                        run_command(command, events_for_task.clone(), shutdown_rx).await
                    {
                        let _ = events_for_task.send(SessionEvent::Error(err));
                    }
                    let _ = events_for_task.send(SessionEvent::Stopped);
                });
                shutdown = Some(shutdown_tx);
                session_task = Some(task);
            }
            WorkerCommand::Stop => {
                if let Some(tx) = shutdown.take() {
                    let _ = tx.send(());
                }
                // Keep the handle if teardown takes longer than the wait, so a
                // following session command cannot overlap the old adapter/session.
                if let Some(task) = session_task.as_mut() {
                    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
                }
                if session_task.as_ref().is_some_and(|task| task.is_finished()) {
                    session_task = None;
                }
            }
            WorkerCommand::Kick {
                server,
                code,
                token,
                node_id,
            } => {
                let out = out_tx.clone();
                tokio::spawn(async move {
                    let lobby = LobbyClient::new(server);
                    let event = match lobby.kick_member(&code, &token, &node_id).await {
                        Ok(()) => WorkerEvent::Kicked { node_id },
                        Err(err) => WorkerEvent::KickFailed {
                            node_id,
                            message: err.to_string(),
                        },
                    };
                    let _ = out.send(event).await;
                });
            }
            WorkerCommand::SteamKick { node_id } => {
                let event = match node_id.parse::<lans_core::NodeId>() {
                    Ok(id) => match lans_client::kick_steam_peer(id) {
                        Ok(()) => WorkerEvent::Kicked { node_id },
                        Err(err) => WorkerEvent::KickFailed {
                            node_id,
                            message: err.to_string(),
                        },
                    },
                    Err(err) => WorkerEvent::KickFailed {
                        node_id,
                        message: format!("invalid node id: {err}"),
                    },
                };
                queue_event(&out_tx, event);
            }
            WorkerCommand::SteamTransferHost { node_id } => {
                let outcome = match node_id.parse::<lans_core::NodeId>() {
                    Ok(id) => lans_client::transfer_steam_host(id).map_err(|err| err.to_string()),
                    Err(err) => Err(format!("invalid node id: {err}")),
                };
                if let Err(message) = outcome {
                    queue_event(&out_tx, WorkerEvent::TransferFailed { message });
                }
            }
            WorkerCommand::SteamApprove { node_id, approve } => {
                let outcome = match node_id.parse::<lans_core::NodeId>() {
                    Ok(id) => {
                        lans_client::respond_steam_join(id, approve).map_err(|err| err.to_string())
                    }
                    Err(err) => Err(format!("invalid node id: {err}")),
                };
                if let Err(message) = outcome {
                    queue_event(
                        &out_tx,
                        WorkerEvent::Warning {
                            message: format!("join approval failed: {message}"),
                        },
                    );
                }
            }
        }
    }
}

fn identity_path() -> Option<std::path::PathBuf> {
    crate::settings::config_dir().map(|dir| dir.join("identity.key"))
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn decode_hex_32(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    if text.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        out[index] = ((high << 4) | low) as u8;
    }
    Some(out)
}

/// Load the persistent node identity (same Node ID/fingerprint across app
/// restarts), or create and persist a new one. On Windows the 32-byte secret
/// is protected with DPAPI.
fn load_or_create_identity() -> Identity {
    let Some(path) = identity_path() else {
        return Identity::generate();
    };
    if let Ok(text) = std::fs::read_to_string(&path)
        && let Some(plain) = crate::settings::unseal_secret(text.trim())
        && let Some(secret) = decode_hex_32(&plain)
    {
        return Identity::from_secret_bytes(secret);
    }
    let identity = Identity::generate();
    let sealed = crate::settings::seal_secret(&encode_hex(&identity.secret_key_bytes()));
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = path.with_extension(format!("key.tmp-{}", std::process::id()));
    if std::fs::write(&tmp, sealed.as_bytes()).is_ok() && std::fs::rename(&tmp, &path).is_err() {
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::write(&path, sealed.as_bytes());
    }
    identity
}

async fn run_command(
    command: WorkerCommand,
    events: tokio_mpsc::UnboundedSender<SessionEvent>,
    shutdown: oneshot::Receiver<()>,
) -> Result<(), String> {
    match command {
        WorkerCommand::Host {
            server,
            network_name,
            node_name,
            password,
            max_members,
            adapter_name,
            ..
        } => {
            let lobby = LobbyClient::new(server);
            let identity = load_or_create_identity();
            let _ = events.send(SessionEvent::Identity {
                node_id: identity.node_id(),
            });
            let request = CreateNetworkRequest {
                network_name,
                node_name,
                node_id: identity.node_id().to_string(),
                password,
                max_members: Some(max_members),
            };
            let session = lobby
                .create_network(&request)
                .await
                .map_err(|err| err.to_string())?;
            let config = SessionConfig {
                adapter_name,
                ..SessionConfig::default()
            };
            run_live_events(
                lobby,
                session,
                config,
                identity,
                Some(events),
                Some(shutdown),
            )
            .await
            .map_err(|err| err.to_string())
        }
        WorkerCommand::Join {
            server,
            code,
            node_name,
            password,
            adapter_name,
            ..
        } => {
            let lobby = LobbyClient::new(server);
            let identity = load_or_create_identity();
            let _ = events.send(SessionEvent::Identity {
                node_id: identity.node_id(),
            });
            let request = JoinNetworkRequest {
                node_name,
                node_id: identity.node_id().to_string(),
                password,
            };
            let session = lobby
                .join_network(&code, &request)
                .await
                .map_err(|err| err.to_string())?;
            let config = SessionConfig {
                adapter_name,
                ..SessionConfig::default()
            };
            run_live_events(
                lobby,
                session,
                config,
                identity,
                Some(events),
                Some(shutdown),
            )
            .await
            .map_err(|err| err.to_string())
        }
        WorkerCommand::SteamHost {
            network_name,
            node_name,
            adapter_name,
            token,
            password,
            approve_guests,
            ..
        } => {
            let identity = load_or_create_identity();
            let _ = events.send(SessionEvent::Identity {
                node_id: identity.node_id(),
            });
            let config = SessionConfig {
                adapter_name,
                ..SessionConfig::default()
            };
            let steam_token = token
                .as_deref()
                .and_then(lans_client::parse_steam_token_hex);
            let password_hash = lans_client::steam_password_hash(password.as_deref());
            let result = run_steam_host_events(
                identity,
                network_name,
                node_name,
                steam_token,
                password_hash,
                approve_guests,
                config,
                Some(events),
                Some(shutdown),
            )
            .await
            .map_err(|err| err.to_string());
            lans_client::shutdown_steam();
            result
        }
        WorkerCommand::SteamJoin {
            code,
            node_name,
            adapter_name,
            password,
            ..
        } => {
            let identity = load_or_create_identity();
            let _ = events.send(SessionEvent::Identity {
                node_id: identity.node_id(),
            });
            let config = SessionConfig {
                adapter_name,
                ..SessionConfig::default()
            };
            let password_hash = lans_client::steam_password_hash(password.as_deref());
            let result = run_steam_join_events(
                identity,
                code,
                node_name,
                password_hash,
                config,
                Some(events),
                Some(shutdown),
            )
            .await
            .map_err(|err| err.to_string());
            lans_client::shutdown_steam();
            result
        }
        _ => Ok(()),
    }
}

pub struct WorkerConnection {
    pub commands: mpsc::Sender<WorkerCommand>,
    pub events: mpsc::Receiver<WorkerEvent>,
}

/// Start the elevated helper and wait for it to connect back and authenticate.
/// Blocks the calling thread; call it from a background thread.
pub fn connect_worker() -> Result<WorkerConnection, String> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|err| err.to_string())?;
    let addr = listener.local_addr().map_err(|err| err.to_string())?;
    let token = Identity::generate().node_id().to_string();
    let exe = std::env::current_exe().map_err(|err| err.to_string())?;
    let params = format!("--worker {addr} {token}");

    listener
        .set_nonblocking(true)
        .map_err(|err| err.to_string())?;
    #[cfg(target_os = "windows")]
    let mut service_requested = crate::helper_service::request_worker(&addr.to_string(), &token);
    #[cfg(not(target_os = "windows"))]
    let service_requested = false;
    #[cfg(not(target_os = "windows"))]
    {
        std::process::Command::new(&exe)
            .arg("--worker")
            .arg(addr.to_string())
            .arg(&token)
            .spawn()
            .map_err(|err| format!("не удалось запустить служебный процесс: {err}"))?;
    }
    #[cfg(target_os = "windows")]
    let mut fallback_launched = !service_requested;
    #[cfg(target_os = "windows")]
    if !service_requested {
        launch_elevated_worker(&exe, &params)?;
    }

    let started = Instant::now();
    loop {
        #[cfg(target_os = "windows")]
        if service_requested && !fallback_launched && started.elapsed() > Duration::from_secs(8) {
            launch_elevated_worker(&exe, &params)?;
            fallback_launched = true;
            service_requested = false;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                stream
                    .set_nonblocking(false)
                    .map_err(|err| err.to_string())?;
                let probe = stream.try_clone().map_err(|err| err.to_string())?;
                probe
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .map_err(|err| err.to_string())?;
                let mut reader = BufReader::new(probe);
                let mut line = String::new();
                if reader.read_line(&mut line).is_ok() && line.trim() == token.as_str() {
                    // Clear the handshake timeout on BOTH duplicated handles: the
                    // reader thread uses `probe`, so leaving a 5s timeout there
                    // would look like a dead helper after 5s of idle time.
                    reader
                        .get_ref()
                        .set_read_timeout(None)
                        .map_err(|err| err.to_string())?;
                    stream
                        .set_read_timeout(None)
                        .map_err(|err| err.to_string())?;
                    return finish_connection(stream, reader);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if started.elapsed() > CONNECT_TIMEOUT {
                    return Err("служебный процесс не подключился (таймаут)".to_owned());
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(err) => return Err(err.to_string()),
        }
    }
}

#[cfg(target_os = "windows")]
fn launch_elevated_worker(exe: &std::path::Path, params: &str) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file: Vec<u16> = exe
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let params_wide: Vec<u16> = params.encode_utf16().chain(std::iter::once(0)).collect();
    let result = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params_wide.as_ptr(),
            std::ptr::null(),
            SW_HIDE,
        )
    };
    if result as isize <= 32 {
        return Err("запрос прав администратора отклонён или не выполнен".to_owned());
    }
    Ok(())
}

fn finish_connection(
    stream: TcpStream,
    mut reader: BufReader<TcpStream>,
) -> Result<WorkerConnection, String> {
    let mut writer = stream.try_clone().map_err(|err| err.to_string())?;
    let (command_tx, command_rx) = mpsc::channel::<WorkerCommand>();
    std::thread::spawn(move || {
        while let Ok(command) = command_rx.recv() {
            let Ok(mut line) = serde_json::to_string(&command) else {
                continue;
            };
            line.push('\n');
            if writer.write_all(line.as_bytes()).is_err() {
                break;
            }
            if writer.flush().is_err() {
                break;
            }
        }
    });

    let (event_tx, event_rx) = mpsc::channel::<WorkerEvent>();
    std::thread::spawn(move || {
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Ok(event) = serde_json::from_str::<WorkerEvent>(trimmed)
                        && event_tx.send(event).is_err()
                    {
                        break;
                    }
                }
            }
        }
        let _ = event_tx.send(WorkerEvent::Disconnected);
    });

    Ok(WorkerConnection {
        commands: command_tx,
        events: event_rx,
    })
}
