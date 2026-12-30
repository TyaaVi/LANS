//! Cross-platform TAP backend built on `tun-rs`.
//!
//! Creates a virtual L2 Ethernet adapter:
//! - Windows: TAP-Windows6 (`tap0901` driver), administrator rights required;
//! - Linux: TAP via `/dev/net/tun`, `CAP_NET_ADMIN` required;
//! - macOS: a pair of `feth` interfaces (still experimental).
//!
//! The adapter is automatically removed when dropped (`persist(false)`).
//!
//! On Windows the adapter is created without layer-3 parameters first and
//! then configured through `tun-rs` with a `netsh` fallback. Some Windows /
//! TAP driver combinations reject `DeviceBuilder::ipv4()` or `mtu()` with
//! `ERROR_INVALID_PARAMETER` (os error 87); this path keeps those failures
//! recoverable instead of aborting the whole session.

use std::fmt;
use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use lans_core::MacAddr;
use ring::rand::SecureRandom;
use tun_rs::{DeviceBuilder, Layer, SyncDevice};

use crate::adapter::{AdapterConfig, AdapterError, VirtualAdapter};

pub struct TunRsAdapter {
    device: SyncDevice,
    name: String,
    mac: MacAddr,
    mtu: u16,
    stop: AtomicBool,
    active_readers: AtomicUsize,
}

impl fmt::Debug for TunRsAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunRsAdapter")
            .field("name", &self.name)
            .field("mac", &self.mac)
            .field("mtu", &self.mtu)
            .finish()
    }
}

impl TunRsAdapter {
    pub fn open(config: &AdapterConfig) -> Result<Self, AdapterError> {
        if config.name.is_empty() {
            return Err(AdapterError::InvalidFrame("adapter name must not be empty"));
        }
        #[cfg(target_os = "windows")]
        {
            open_windows(config)
        }
        #[cfg(not(target_os = "windows"))]
        {
            open_unix(config)
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn open_unix(config: &AdapterConfig) -> Result<TunRsAdapter, AdapterError> {
    let mac = match config.mac {
        Some(mac) => normalize_local_mac(mac),
        None => random_local_mac(),
    };
    let mut builder = DeviceBuilder::new()
        .name(config.name.clone())
        .layer(Layer::L2)
        .mtu(config.mtu)
        .mac_addr(mac);
    if let Some((ip, prefix)) = config.ipv4 {
        builder = builder.ipv4(ip, prefix, None);
    }
    let device = builder
        .build_sync()
        .map_err(|err| wrap_open_error(&config.name, err))?;
    Ok(TunRsAdapter {
        device,
        name: config.name.clone(),
        mac: MacAddr::from_octets(mac),
        mtu: config.mtu,
        stop: AtomicBool::new(false),
        active_readers: AtomicUsize::new(0),
    })
}

#[cfg(target_os = "windows")]
fn open_windows(config: &AdapterConfig) -> Result<TunRsAdapter, AdapterError> {
    let preferred_mac = match config.mac {
        Some(mac) => normalize_local_mac(mac),
        None => random_local_mac(),
    };

    // Create without MTU/IP first: those are applied below with fallbacks.
    let (device, used_mac) = match DeviceBuilder::new()
        .name(config.name.clone())
        .layer(Layer::L2)
        .mac_addr(preferred_mac)
        .build_sync()
    {
        Ok(device) => {
            let actual = device
                .mac_address()
                .map(MacAddr::from_octets)
                .unwrap_or_else(|_| MacAddr::from_octets(preferred_mac));
            (device, actual)
        }
        Err(first_err) => {
            let device = DeviceBuilder::new()
                .name(config.name.clone())
                .layer(Layer::L2)
                .build_sync()
                .map_err(|second_err| {
                    wrap_open_error(
                        &config.name,
                        io::Error::new(
                            second_err.kind(),
                            format!(
                                "custom MAC failed ({first_err}); default MAC failed ({second_err})"
                            ),
                        ),
                    )
                })?;
            let actual = device
                .mac_address()
                .map(MacAddr::from_octets)
                .unwrap_or_else(|_| MacAddr::from_octets(random_local_mac()));
            (device, actual)
        }
    };

    let actual_name = device.name().unwrap_or_else(|_| config.name.clone());

    let mut mtu = config.mtu;
    if device.set_mtu(config.mtu).is_err() {
        let args = vec![
            "interface".to_owned(),
            "ipv4".to_owned(),
            "set".to_owned(),
            "subinterface".to_owned(),
            format!("name={actual_name}"),
            format!("mtu={}", config.mtu),
            "store=active".to_owned(),
        ];
        if run_netsh(&args).is_err() {
            if let Ok(current) = device.mtu() {
                mtu = current;
            }
            eprintln!(
                "lans-platform: warning: could not set MTU {} on '{actual_name}'; using {mtu}",
                config.mtu
            );
        }
    }

    if let Some((ip, prefix)) = config.ipv4
        && device.add_address_v4(ip, prefix).is_err()
    {
        let mask = prefix_to_mask(prefix)?;
        let args = vec![
            "interface".to_owned(),
            "ipv4".to_owned(),
            "set".to_owned(),
            "address".to_owned(),
            format!("name={actual_name}"),
            "source=static".to_owned(),
            format!("addr={ip}"),
            format!("mask={mask}"),
            "gateway=none".to_owned(),
        ];
        if let Err(first_netsh_err) = run_netsh(&args) {
            // A stale address on this or an older adapter name, or from a
            // previous crashed session, makes Windows reject the static IP
            // with "The object already exists".
            clear_conflicting_lan_ip(&actual_name, ip);
            if let Err(netsh_err) = run_netsh(&args) {
                return Err(AdapterError::Io(io::Error::other(format!(
                    "could not configure IPv4 {ip}/{prefix} on '{actual_name}' via netsh: {netsh_err} (first attempt: {first_netsh_err})"
                ))));
            }
        }
    }

    apply_firewall_rule(&actual_name);

    Ok(TunRsAdapter {
        device,
        name: actual_name.clone(),
        mac: used_mac,
        mtu,
        stop: AtomicBool::new(false),
        active_readers: AtomicUsize::new(0),
    })
}

/// Best-effort Windows Firewall rules for the virtual LAN session:
/// - inbound traffic on the virtual adapter interface (game traffic);
/// - inbound UDP for this executable, needed for direct P2P probes, which
///   arrive on the physical adapter.
///
/// Can be disabled with `LANS_NO_FIREWALL=1`.
#[cfg(target_os = "windows")]
fn firewall_disabled() -> bool {
    std::env::var_os("LANS_NO_FIREWALL").is_some()
}

#[cfg(target_os = "windows")]
fn apply_firewall_rule(alias: &str) {
    if firewall_disabled() {
        return;
    }
    let escaped = alias.replace('\'', "''");
    let exe = std::env::current_exe()
        .ok()
        .map(|path| path.to_string_lossy().replace('\'', "''"))
        .unwrap_or_default();
    let script = format!(
        "$ErrorActionPreference='SilentlyContinue'; \
         Remove-NetFirewallRule -DisplayName 'LANS virtual LAN ({escaped})' | Out-Null; \
         Remove-NetFirewallRule -DisplayName 'LANS P2P (UDP)' | Out-Null; \
         $rule = New-NetFirewallRule -DisplayName 'LANS virtual LAN ({escaped})' \
             -Direction Inbound -Action Allow -InterfaceAlias '{escaped}' -Profile Any; \
         $p2p = New-NetFirewallRule -DisplayName 'LANS P2P (UDP)' \
             -Direction Inbound -Action Allow -Program '{exe}' -Protocol UDP -Profile Any; \
         $connProfile = $null; \
         for ($i = 0; $i -lt 15 -and -not $connProfile; $i++) {{ \
             $connProfile = Get-NetConnectionProfile -InterfaceAlias '{escaped}' -ErrorAction SilentlyContinue; \
             if (-not $connProfile) {{ Start-Sleep -Milliseconds 200 }} \
         }}; \
         if ($connProfile) {{ Set-NetConnectionProfile -InterfaceIndex $connProfile.InterfaceIndex \
             -NetworkCategory Private -ErrorAction SilentlyContinue | Out-Null }}; \
         if ($rule -and $p2p) {{ exit 0 }} else {{ exit 1 }}"
    );
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    match std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(output) if output.status.success() => {}
        Ok(_) | Err(_) => eprintln!(
            "lans-platform: warning: could not add Windows Firewall rules for '{alias}' \
             (set LANS_NO_FIREWALL=1 to silence)"
        ),
    }
}

#[cfg(target_os = "windows")]
fn remove_firewall_rule(alias: &str) {
    if firewall_disabled() {
        return;
    }
    let escaped = alias.replace('\'', "''");
    let script = format!(
        "$ErrorActionPreference='SilentlyContinue'; \
         Remove-NetFirewallRule -DisplayName 'LANS virtual LAN ({escaped})' | Out-Null; \
         Remove-NetFirewallRule -DisplayName 'LANS P2P (UDP)' | Out-Null"
    );
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

#[cfg(target_os = "windows")]
fn clear_conflicting_lan_ip(actual_name: &str, ip: Ipv4Addr) {
    let alias = actual_name.replace('\'', "''");
    let script = format!(
        "$ErrorActionPreference='SilentlyContinue'; \
         Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | \
           Where-Object {{ $_.IPAddress -eq '{ip}' -and ($_.InterfaceAlias -in @('{alias}','LANS','LANS-Guest')) }} | \
           Remove-NetIPAddress -Confirm:$false | Out-Null"
    );
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

#[cfg(target_os = "windows")]
fn run_netsh(args: &[String]) -> Result<(), String> {
    let output = std::process::Command::new("netsh")
        .args(args)
        .output()
        .map_err(|err| err.to_string())?;
    if output.status.success() {
        Ok(())
    } else {
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        Err(format!(
            "netsh exited with {}: {stdout} {stderr}",
            output.status
        ))
    }
}

fn wrap_open_error(name: &str, err: io::Error) -> AdapterError {
    let hint = if err.kind() == io::ErrorKind::PermissionDenied {
        "; run the client as administrator / with CAP_NET_ADMIN"
    } else {
        "; make sure the TAP driver is installed (TAP-Windows6 on Windows) and no adapter with this name is broken"
    };
    AdapterError::Io(io::Error::new(
        err.kind(),
        format!("could not create L2 adapter '{name}': {err}{hint}"),
    ))
}

impl VirtualAdapter for TunRsAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn mac(&self) -> MacAddr {
        self.mac
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    fn read_frame(&self, buf: &mut [u8]) -> Result<usize, AdapterError> {
        self.active_readers.fetch_add(1, Ordering::SeqCst);
        #[cfg(target_os = "windows")]
        let result = loop {
            if self.stop.load(Ordering::SeqCst) {
                break Err(AdapterError::Io(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "adapter shutdown",
                )));
            }
            match self.device.try_recv(buf) {
                Ok(len) => break Ok(len),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(err) => break Err(AdapterError::Io(err)),
            }
        };
        #[cfg(not(target_os = "windows"))]
        let result = loop {
            if self.stop.load(Ordering::SeqCst) {
                break Err(AdapterError::Io(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "adapter shutdown",
                )));
            }
            match self.device.recv(buf) {
                Ok(len) => break Ok(len),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => break Err(AdapterError::Io(err)),
            }
        };
        self.active_readers.fetch_sub(1, Ordering::SeqCst);
        result
    }

    fn write_frame(&self, frame: &[u8]) -> Result<(), AdapterError> {
        if frame.len() < lans_core::frame::ETH_HEADER_LEN {
            return Err(AdapterError::InvalidFrame(
                "frame is shorter than Ethernet header",
            ));
        }
        if frame.len() > lans_core::MAX_FRAME_LEN {
            return Err(AdapterError::InvalidFrame("frame exceeds Ethernet maximum"));
        }
        let written = self.device.send(frame)?;
        if written != frame.len() {
            return Err(AdapterError::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                "adapter accepted only part of the frame",
            )));
        }
        Ok(())
    }

    fn shutdown(&self) -> Result<(), AdapterError> {
        // Wake the reader loop, then wait until it leaves `read_frame` so the
        // old adapter handle/interface is fully released before a reconnect
        // can reuse the same adapter name.
        self.stop.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_millis(800);
        while self.active_readers.load(Ordering::SeqCst) > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        // Give the reader thread a moment to drop its Arc<dyn VirtualAdapter>
        // (and with it the old TAP interface) before a reconnect can open the
        // adapter name again.
        std::thread::sleep(Duration::from_millis(20));
        #[cfg(target_os = "windows")]
        {
            let _ = self.device.shutdown();
            remove_firewall_rule(&self.name);
        }
        Ok(())
    }
}

#[cfg(target_os = "windows")]
impl Drop for TunRsAdapter {
    fn drop(&mut self) {
        remove_firewall_rule(&self.name);
    }
}

fn normalize_local_mac(mut octets: [u8; 6]) -> [u8; 6] {
    // Locally administered, unicast.
    octets[0] = (octets[0] | 0x02) & 0xfe;
    octets
}

fn random_local_mac() -> [u8; 6] {
    let rng = ring::rand::SystemRandom::new();
    let mut octets = [0u8; 6];
    rng.fill(&mut octets)
        .expect("OS random source is available");
    octets[0] = (octets[0] | 0x02) & 0xfe;
    octets
}

fn prefix_to_mask(prefix: u8) -> Result<Ipv4Addr, AdapterError> {
    if prefix > 32 {
        return Err(AdapterError::InvalidFrame("invalid IPv4 prefix length"));
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    Ok(Ipv4Addr::from(mask))
}

/// Parse a virtual IPv4 address returned by the lobby server.
pub fn parse_virtual_ipv4(text: &str) -> Result<Ipv4Addr, AdapterError> {
    let text = text.split('/').next().unwrap_or(text);
    text.parse::<Ipv4Addr>()
        .map_err(|_| AdapterError::InvalidFrame("invalid virtual IPv4 address"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_macs_are_local_and_unicast() {
        for _ in 0..16 {
            let octets = random_local_mac();
            let first = octets[0];
            assert_eq!(first & 0x01, 0, "multicast bit must be clear");
            assert_ne!(first & 0x02, 0, "local bit must be set");
        }
    }

    #[test]
    fn explicit_mac_is_normalized() {
        let octets = normalize_local_mac([0x03, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert_eq!(octets[0], 0x02);
    }

    #[test]
    fn parses_virtual_ip() {
        assert_eq!(
            parse_virtual_ipv4("10.42.0.2").unwrap(),
            Ipv4Addr::new(10, 42, 0, 2)
        );
        assert!(parse_virtual_ipv4("nope").is_err());
    }

    #[test]
    fn prefix_converts_to_mask() {
        assert_eq!(prefix_to_mask(24).unwrap(), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(prefix_to_mask(16).unwrap(), Ipv4Addr::new(255, 255, 0, 0));
        assert_eq!(
            prefix_to_mask(32).unwrap(),
            Ipv4Addr::new(255, 255, 255, 255)
        );
        assert!(prefix_to_mask(33).is_err());
    }
}
