//! Background `lans-server` sidecar used by the "Local server" form action.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::Duration;

pub struct LocalServer {
    child: Option<Child>,
    adopted_port: Option<u16>,
}

#[derive(Debug)]
pub enum LocalServerError {
    MissingBinary,
    InvalidAddress,
    PortInUse,
    Exited,
    Spawn(std::io::Error),
}

/// Parse an advertised HTTP address (`http://host:port`) into host and port.
fn parse_advertised(url: &str) -> Option<(String, u16)> {
    let trimmed = url.trim();
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed);
    let authority = rest.split('/').next().unwrap_or("").trim();
    if authority.is_empty() || authority.contains('@') || authority.contains(' ') {
        return None;
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped.find(']')?;
        let host = &stripped[..end];
        let tail = &stripped[end + 1..];
        let port = if let Some(port) = tail.strip_prefix(':') {
            port.parse::<u16>().ok()?
        } else if tail.is_empty() {
            LOBBY_PORT
        } else {
            return None;
        };
        (host.to_owned(), port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        let port = port.parse::<u16>().ok()?;
        (host.to_owned(), port)
    } else {
        (authority.to_owned(), LOBBY_PORT)
    };
    if host.is_empty()
        || port == 0
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return None;
    }
    Some((host, port))
}

/// Probe a locally running LANS lobby server (`/health`) so an orphaned
/// `lans-server.exe` from a previous GUI run can be reused instead of erroring.
fn probe_health(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(350)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(350)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(350)));
    if stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut buf = [0u8; 512];
    let Ok(n) = stream.read(&mut buf) else {
        return false;
    };
    let response = String::from_utf8_lossy(&buf[..n]);
    response.contains("200 OK") && response.contains("\"ok\":true")
}

impl LocalServer {
    pub fn new() -> Self {
        Self {
            child: None,
            adopted_port: None,
        }
    }

    pub fn is_running(&mut self) -> bool {
        if let Some(child) = self.child.as_mut() {
            return match child.try_wait() {
                Ok(None) => true,
                Ok(Some(_)) | Err(_) => {
                    self.child = None;
                    false
                }
            };
        }
        if let Some(port) = self.adopted_port {
            if probe_health(port) {
                return true;
            }
            self.adopted_port = None;
        }
        false
    }

    /// Start the sidecar. `lan == false` binds only 127.0.0.1 (this PC);
    /// `lan == true` binds 0.0.0.0 and advertises the detected LAN IPv4 as the
    /// public relay so other PCs in the local network can connect.
    /// Returns the lobby URL to show/use by the host.
    pub fn start(&mut self, lan: bool) -> Result<String, LocalServerError> {
        self.start_inner(lan, None)
    }

    /// Start using an edited advertised HTTP address (or auto LAN when empty).
    pub fn start_with_url(&mut self, url: Option<&str>) -> Result<String, LocalServerError> {
        let trimmed = url.map(str::trim).filter(|value| !value.is_empty());
        self.start_inner(true, trimmed)
    }

    fn start_inner(
        &mut self,
        lan: bool,
        advertised: Option<&str>,
    ) -> Result<String, LocalServerError> {
        let ip = lan.then(detect_lan_ipv4).flatten();
        let (host, lobby_port, bind_addr, public_relay) = if let Some(url) = advertised {
            let (host, port) = parse_advertised(url).ok_or(LocalServerError::InvalidAddress)?;
            let relay = if host.eq_ignore_ascii_case("localhost")
                || host == "127.0.0.1"
                || host == "0.0.0.0"
            {
                None
            } else {
                Some(format!("{host}:{RELAY_PORT}"))
            };
            (host, port, Ipv4Addr::UNSPECIFIED, relay)
        } else {
            let host = match (lan, ip) {
                (true, Some(ip)) => ip.to_string(),
                _ => "127.0.0.1".to_owned(),
            };
            let bind = if lan {
                Ipv4Addr::UNSPECIFIED
            } else {
                Ipv4Addr::LOCALHOST
            };
            let relay = if lan {
                ip.map(|ip| format!("{ip}:{RELAY_PORT}"))
            } else {
                None
            };
            (host, LOBBY_PORT, bind, relay)
        };
        let url = format!("http://{host}:{lobby_port}");
        if self.is_running() {
            return Ok(url);
        }
        let binary = find_server_binary().ok_or(LocalServerError::MissingBinary)?;
        let ports_free = TcpListener::bind((bind_addr, lobby_port)).is_ok()
            && UdpSocket::bind((bind_addr, RELAY_PORT)).is_ok();
        if !ports_free {
            if probe_health(lobby_port) {
                self.adopted_port = Some(lobby_port);
                return Ok(url);
            }
            return Err(LocalServerError::PortInUse);
        }
        let bind_host = if bind_addr.is_unspecified() {
            "0.0.0.0"
        } else {
            "127.0.0.1"
        };
        let mut args = vec![
            "--http".to_owned(),
            format!("{bind_host}:{lobby_port}"),
            "--udp".to_owned(),
            format!("{bind_host}:{RELAY_PORT}"),
        ];
        if let Some(relay) = public_relay {
            args.push("--public-relay".to_owned());
            args.push(relay);
        }
        self.adopted_port = None;
        let mut command = Command::new(&binary);
        command
            .args(&args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = command.spawn().map_err(LocalServerError::Spawn)?;
        // Catch immediate bind/argument failures instead of reporting success.
        std::thread::sleep(Duration::from_millis(120));
        match child.try_wait() {
            Ok(None) => {
                self.child = Some(child);
                Ok(url)
            }
            Ok(Some(_)) | Err(_) => {
                let _ = child.kill();
                if probe_health(lobby_port) {
                    self.adopted_port = Some(lobby_port);
                    return Ok(url);
                }
                Err(LocalServerError::Exited)
            }
        }
    }

    pub fn stop(&mut self) -> bool {
        let was_adopted = self.adopted_port.take().is_some();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
            return true;
        }
        if was_adopted {
            #[cfg(windows)]
            {
                // An adopted orphan has no Child handle; stop the local sidecar by name.
                let _ = Command::new("taskkill")
                    .args(["/F", "/IM", "lans-server.exe"])
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            }
            return true;
        }
        false
    }
}

impl Drop for LocalServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn server_binary_name() -> &'static str {
    if cfg!(windows) {
        "lans-server.exe"
    } else {
        "lans-server"
    }
}

const LOBBY_PORT: u16 = 8080;
const RELAY_PORT: u16 = 40000;

#[cfg(test)]
fn server_args(lan: bool, ip: Option<Ipv4Addr>) -> Vec<String> {
    let bind = if lan { "0.0.0.0" } else { "127.0.0.1" };
    let mut args = vec![
        "--http".to_owned(),
        format!("{bind}:{LOBBY_PORT}"),
        "--udp".to_owned(),
        format!("{bind}:{RELAY_PORT}"),
    ];
    if lan && let Some(ip) = ip {
        args.push("--public-relay".to_owned());
        args.push(format!("{ip}:{RELAY_PORT}"));
    }
    args
}

fn server_url(lan: bool, ip: Option<Ipv4Addr>) -> String {
    match (lan, ip) {
        (true, Some(ip)) => format!("http://{ip}:{LOBBY_PORT}"),
        _ => format!("http://127.0.0.1:{LOBBY_PORT}"),
    }
}

/// Address that will be used the next time the local server is started.
pub fn preview_url(lan: bool) -> String {
    server_url(lan, lan.then(detect_lan_ipv4).flatten())
}

/// Derive the UDP relay address (`host:40000`) from the HTTP URL.
pub fn relay_address(server_url: &str) -> String {
    let rest = server_url
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let authority = rest.split('/').next().unwrap_or(rest);
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next().unwrap_or(authority)
    } else {
        authority
            .rsplit_once(':')
            .map(|(host, _)| host)
            .unwrap_or(authority)
    };
    format!("{host}:{RELAY_PORT}")
}

/// Best-effort local LAN IPv4 detection. UDP connect does not send packets;
/// it only asks the OS which source address would be used for a default route.
fn detect_lan_ipv4() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    match socket.local_addr().ok()? {
        SocketAddr::V4(addr) if !addr.ip().is_loopback() && !addr.ip().is_unspecified() => {
            Some(*addr.ip())
        }
        _ => None,
    }
}

pub fn find_server_binary_in(directory: &Path) -> Option<PathBuf> {
    let candidate = directory.join(server_binary_name());
    candidate.is_file().then_some(candidate)
}

pub fn find_server_binary() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let directory = exe.parent()?;
    find_server_binary_in(directory)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_adjacent_server_binary() {
        let mut dir = std::env::temp_dir();
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or(0);
        dir.push(format!(
            "lans-local-server-test-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(find_server_binary_in(&dir).is_none());
        let binary = dir.join(server_binary_name());
        std::fs::write(&binary, b"stub").unwrap();
        assert_eq!(find_server_binary_in(&dir), Some(binary.clone()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stopping_an_unstarted_server_is_harmless() {
        let mut server = LocalServer::new();
        assert!(!server.is_running());
        assert!(!server.stop());
        assert!(!server.is_running());
    }

    #[test]
    fn server_args_bind_public_and_advertise_lan_relay() {
        let ip = Some(Ipv4Addr::new(192, 168, 1, 50));
        let lan_args = server_args(true, ip);
        assert!(
            lan_args
                .windows(2)
                .any(|pair| pair == ["--http", "0.0.0.0:8080"])
        );
        assert!(
            lan_args
                .windows(2)
                .any(|pair| pair == ["--udp", "0.0.0.0:40000"])
        );
        assert!(
            lan_args
                .windows(2)
                .any(|pair| pair == ["--public-relay", "192.168.1.50:40000"])
        );
        let fallback = server_args(true, None);
        assert!(!fallback.iter().any(|arg| arg == "--public-relay"));
        assert_eq!(server_url(true, ip), "http://192.168.1.50:8080");
        assert_eq!(server_url(true, None), "http://127.0.0.1:8080");

        let local_args = server_args(false, ip);
        assert!(
            local_args
                .windows(2)
                .any(|pair| pair == ["--http", "127.0.0.1:8080"])
        );
        assert!(
            local_args
                .windows(2)
                .any(|pair| pair == ["--udp", "127.0.0.1:40000"])
        );
        assert!(!local_args.iter().any(|arg| arg == "--public-relay"));
        assert_eq!(server_url(false, ip), "http://127.0.0.1:8080");
        assert_eq!(preview_url(false), "http://127.0.0.1:8080");
        assert_eq!(
            relay_address("http://192.168.1.50:8080"),
            "192.168.1.50:40000"
        );
        assert_eq!(relay_address("http://127.0.0.1:8080/"), "127.0.0.1:40000");
    }
}
