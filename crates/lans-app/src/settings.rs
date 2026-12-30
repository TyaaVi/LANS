//! Persistent GUI settings stored in `%APPDATA%\LANS\settings.json`.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Language {
    #[default]
    System,
    Ru,
    En,
}

impl Language {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Ru => "ru",
            Self::En => "en",
        }
    }
}

impl Serialize for Language {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Language {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Ok(match value.as_str() {
            "ru" => Self::Ru,
            "en" => Self::En,
            _ => Self::System,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ThemeSetting {
    System,
    #[default]
    Dark,
    Light,
}

impl ThemeSetting {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }
}

impl Serialize for ThemeSetting {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ThemeSetting {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Ok(match value.as_str() {
            "system" => Self::System,
            "light" => Self::Light,
            _ => Self::Dark,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CloseAction {
    #[default]
    Tray,
    Exit,
}

impl CloseAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tray => "tray",
            Self::Exit => "exit",
        }
    }
}

impl Serialize for CloseAction {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CloseAction {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Ok(match value.as_str() {
            "exit" => Self::Exit,
            _ => Self::Tray,
        })
    }
}

pub const fn default_ping_interval() -> u32 {
    10
}

pub fn normalize_ping_interval(seconds: u32) -> u32 {
    match seconds {
        0 | 10 | 30 | 60 => seconds,
        _ => default_ping_interval(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    // Form / session state from earlier LANS versions.
    pub server_url: Option<String>,
    pub host_network: Option<String>,
    pub host_name: Option<String>,
    pub join_code: Option<String>,
    pub join_name: Option<String>,
    pub host_transport: Option<String>,
    pub join_transport: Option<String>,
    /// Deprecated single-transport value from older versions; migrated into
    /// `host_transport` / `join_transport` on load and no longer written.
    #[serde(rename = "transport", skip_serializing)]
    pub legacy_transport: Option<String>,
    pub host_token: Option<String>,
    pub host_code: Option<String>,
    pub last_mode: Option<String>,
    pub host_approval: bool,
    /// Password of the saved group, sealed with DPAPI at rest.
    pub saved_password: Option<String>,
    /// Set once the built-in local server has been started at least once.
    pub local_server_created: bool,
    /// Preferred bind scope of the local server (false = this PC, true = LAN).
    pub local_server_lan: bool,
    /// Custom advertised HTTP address of the local server (empty = auto LAN).
    pub local_server_url: Option<String>,

    // Mockup settings screen.
    pub language: Language,
    pub theme: ThemeSetting,
    pub autoconnect: bool,
    #[serde(alias = "ping_minutes")]
    pub ping_interval_secs: u32,
    pub notifications: bool,
    pub start_in_tray: bool,
    pub close_action: CloseAction,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            server_url: None,
            host_network: None,
            host_name: None,
            join_code: None,
            join_name: None,
            host_transport: None,
            join_transport: None,
            legacy_transport: None,
            host_token: None,
            host_code: None,
            last_mode: None,
            host_approval: false,
            saved_password: None,
            local_server_created: false,
            local_server_lan: false,
            local_server_url: None,
            language: Language::System,
            theme: ThemeSetting::Dark,
            autoconnect: false,
            ping_interval_secs: default_ping_interval(),
            notifications: true,
            start_in_tray: false,
            close_action: CloseAction::Tray,
        }
    }
}

impl AppSettings {
    fn sanitize(&mut self) {
        self.ping_interval_secs = normalize_ping_interval(self.ping_interval_secs);
        if self
            .join_name
            .as_deref()
            .is_some_and(|value| matches!(value, "Player" | "Игрок"))
        {
            self.join_name = None;
        }
        if self.host_transport.is_none() {
            self.host_transport = self.legacy_transport.clone();
        }
        if self.join_transport.is_none() {
            self.join_transport = self.legacy_transport.clone();
        }
        self.legacy_transport = None;
    }
}

/// Portable mode: when `portable.txt` or `portable` sits next to the exe,
/// settings live beside the executable instead of `%APPDATA%`.
fn portable_dir_from(exe_dir: &std::path::Path) -> Option<PathBuf> {
    let marker = ["portable.txt", "portable"]
        .iter()
        .any(|name| exe_dir.join(name).is_file());
    marker.then(|| exe_dir.to_path_buf())
}

fn portable_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    portable_dir_from(exe.parent()?)
}

pub fn settings_path() -> Option<PathBuf> {
    if let Some(dir) = portable_dir() {
        return Some(dir.join("settings.json"));
    }
    #[cfg(target_os = "windows")]
    {
        let base = std::env::var_os("APPDATA").map(PathBuf::from)?;
        Some(base.join("LANS").join("settings.json"))
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME").map(PathBuf::from)?;
        Some(
            home.join("Library")
                .join("Application Support")
                .join("LANS")
                .join("settings.json"),
        )
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let base = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))?;
        Some(base.join("lans").join("settings.json"))
    }
    #[cfg(not(any(windows, unix)))]
    {
        None
    }
}

pub fn parse_settings(text: &str) -> AppSettings {
    let text = text.trim_start_matches('\u{feff}');
    let mut settings: AppSettings = serde_json::from_str(text).unwrap_or_default();
    settings.sanitize();
    settings
}

const SECRET_PREFIX: &str = "dpapi:";

/// Directory containing `settings.json` (portable dir or `%APPDATA%\LANS`).
pub fn config_dir() -> Option<PathBuf> {
    settings_path()?.parent().map(|parent| parent.to_path_buf())
}

/// Protect a small secret (identity key, share code, pending invite) with
/// DPAPI when available, falling back to plain text on non-Windows systems.
pub(crate) fn seal_secret(plain: &str) -> String {
    if plain.starts_with(SECRET_PREFIX) {
        return plain.to_owned();
    }
    match protect_secret(plain) {
        Some(protected) => format!("{SECRET_PREFIX}{protected}"),
        None => plain.to_owned(),
    }
}

pub(crate) fn unseal_secret(text: &str) -> Option<String> {
    match text.strip_prefix(SECRET_PREFIX) {
        Some(encoded) => unprotect_secret(encoded),
        None => Some(text.to_owned()),
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn hex_decode(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() / 2);
    for pair in text.as_bytes().as_chunks::<2>().0 {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        out.push(((high << 4) | low) as u8);
    }
    Some(out)
}

#[cfg(target_os = "windows")]
fn protect_secret(plain: &str) -> Option<String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    };
    let bytes = plain.as_bytes();
    if bytes.is_empty() || bytes.len() > u32::MAX as usize {
        return None;
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 || output.pbData.is_null() {
        return None;
    }
    let result = unsafe {
        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
        let encoded = hex_encode(slice);
        LocalFree(output.pbData as _);
        encoded
    };
    Some(result)
}

#[cfg(target_os = "windows")]
fn unprotect_secret(encoded: &str) -> Option<String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
    };
    let bytes = hex_decode(encoded)?;
    if bytes.is_empty() || bytes.len() > u32::MAX as usize {
        return None;
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 || output.pbData.is_null() {
        return None;
    }
    let result = unsafe {
        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize);
        let plain = String::from_utf8_lossy(slice).into_owned();
        LocalFree(output.pbData as _);
        plain
    };
    Some(result)
}

#[cfg(not(target_os = "windows"))]
fn protect_secret(_plain: &str) -> Option<String> {
    None
}

#[cfg(not(target_os = "windows"))]
fn unprotect_secret(_encoded: &str) -> Option<String> {
    None
}

fn seal_optional(value: &mut Option<String>) {
    if let Some(plain) = value
        .as_deref()
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .filter(|text| !text.starts_with(SECRET_PREFIX))
    {
        *value = Some(seal_secret(plain));
    }
}

fn unseal_optional(value: &mut Option<String>) {
    if let Some(text) = value.as_deref()
        && let Some(encoded) = text.strip_prefix(SECRET_PREFIX)
    {
        *value = Some(unprotect_secret(encoded).unwrap_or_default());
    }
}

fn seal_settings(settings: &AppSettings) -> AppSettings {
    let mut sealed = settings.clone();
    seal_optional(&mut sealed.host_token);
    // Share codes are bearer secrets too: hide them at rest like host_token.
    seal_optional(&mut sealed.host_code);
    seal_optional(&mut sealed.join_code);
    seal_optional(&mut sealed.saved_password);
    sealed
}

fn unseal_settings(settings: &mut AppSettings) {
    unseal_optional(&mut settings.host_token);
    unseal_optional(&mut settings.host_code);
    unseal_optional(&mut settings.join_code);
    unseal_optional(&mut settings.saved_password);
}

pub fn load_settings() -> AppSettings {
    let Some(path) = settings_path() else {
        return AppSettings::default();
    };
    let Some(text) = std::fs::read_to_string(&path).ok() else {
        return AppSettings::default();
    };
    let mut settings = parse_settings(&text);
    unseal_settings(&mut settings);
    if settings.join_name.is_none()
        && let Some(name) = settings.host_name.clone()
        && matches!(name.as_str(), "Player" | "Игрок")
    {
        settings.host_name = None;
    }
    settings
}

pub fn save_settings(settings: &AppSettings) {
    let Some(path) = settings_path() else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let sealed = seal_settings(settings);
    let Ok(json) = serde_json::to_string_pretty(&sealed) else {
        return;
    };
    let tmp = path.with_extension(format!("json.tmp-{}", std::process::id()));
    if std::fs::write(&tmp, json.as_bytes()).is_ok() && std::fs::rename(&tmp, &path).is_err() {
        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::write(&path, json.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_the_approved_settings() {
        let settings = AppSettings::default();
        assert_eq!(settings.language, Language::System);
        assert_eq!(settings.theme, ThemeSetting::Dark);
        assert!(!settings.autoconnect);
        assert_eq!(settings.ping_interval_secs, 10);
        assert!(settings.notifications);
        assert!(!settings.start_in_tray);
        assert_eq!(settings.close_action, CloseAction::Tray);
    }

    #[test]
    fn missing_fields_and_bad_values_fall_back() {
        let parsed = parse_settings(
            r#"{
                "host_name": "Tyaa",
                "server_url": "http://127.0.0.1:8080",
                "language": "klingon",
                "theme": "neon",
                "close_action": "explode",
                "ping_minutes": 77
            }"#,
        );
        assert_eq!(parsed.host_name.as_deref(), Some("Tyaa"));
        assert_eq!(parsed.language, Language::System);
        assert_eq!(parsed.theme, ThemeSetting::Dark);
        assert_eq!(parsed.close_action, CloseAction::Tray);
        assert_eq!(parsed.ping_interval_secs, 10);
        assert!(!parsed.autoconnect);
        assert!(!parsed.start_in_tray);
        assert!(parse_settings("not json at all").host_name.is_none());
    }

    #[test]
    fn roundtrips_all_fields() {
        let settings = AppSettings {
            server_url: Some("http://example.test:8080".to_owned()),
            host_network: Some("Steam LAN".to_owned()),
            host_name: Some("Tyaa".to_owned()),
            join_code: Some("ABCD-EFGH".to_owned()),
            join_name: Some("Tyaa".to_owned()),
            host_transport: Some("steam".to_owned()),
            join_transport: Some("server".to_owned()),
            legacy_transport: None,
            host_token: Some("AABB".to_owned()),
            host_code: Some("GLS1-AAAA".to_owned()),
            last_mode: Some("host".to_owned()),
            host_approval: true,
            saved_password: Some("secret".to_owned()),
            local_server_created: true,
            local_server_lan: true,
            local_server_url: Some("http://192.168.1.100:8080".to_owned()),
            language: Language::En,
            theme: ThemeSetting::Light,
            autoconnect: true,
            ping_interval_secs: 30,
            notifications: false,
            start_in_tray: true,
            close_action: CloseAction::Exit,
        };
        let json = serde_json::to_string(&settings).unwrap();
        let parsed = parse_settings(&json);
        assert_eq!(parsed.language, Language::En);
        assert_eq!(parsed.theme, ThemeSetting::Light);
        assert!(parsed.autoconnect);
        assert_eq!(parsed.ping_interval_secs, 30);
        assert!(!parsed.notifications);
        assert!(parsed.start_in_tray);
        assert_eq!(parsed.close_action, CloseAction::Exit);
        assert_eq!(parsed.last_mode.as_deref(), Some("host"));
        assert_eq!(parsed.host_code.as_deref(), Some("GLS1-AAAA"));
        assert!(parsed.host_approval);
        assert_eq!(parsed.saved_password.as_deref(), Some("secret"));
        assert!(parsed.local_server_created);
        assert!(parsed.local_server_lan);
        assert_eq!(
            parsed.local_server_url.as_deref(),
            Some("http://192.168.1.100:8080")
        );
        assert_eq!(parsed.host_transport.as_deref(), Some("steam"));
        assert_eq!(parsed.join_transport.as_deref(), Some("server"));
        let saved: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(
            saved.get("transport").is_none(),
            "legacy key must not be rewritten"
        );
    }

    #[test]
    fn legacy_single_transport_migrates_to_both_tabs() {
        let parsed = parse_settings(r#"{"transport":"server"}"#);
        assert_eq!(parsed.host_transport.as_deref(), Some("server"));
        assert_eq!(parsed.join_transport.as_deref(), Some("server"));
        let per_tab = parse_settings(
            r#"{"transport":"server","host_transport":"steam","join_transport":"server"}"#,
        );
        assert_eq!(per_tab.host_transport.as_deref(), Some("steam"));
        assert_eq!(per_tab.join_transport.as_deref(), Some("server"));
    }

    #[test]
    fn portable_marker_switches_settings_directory() {
        let mut dir = std::env::temp_dir();
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or(0);
        dir.push(format!("lans-portable-test-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(portable_dir_from(&dir).is_none());
        std::fs::write(dir.join("portable.txt"), b"LANS portable").unwrap();
        assert_eq!(portable_dir_from(&dir), Some(dir.clone()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn dpapi_roundtrip_protects_host_token() {
        let protected = protect_secret("AABBCCDD").expect("DPAPI protect");
        assert_ne!(protected, "AABBCCDD");
        assert_eq!(unprotect_secret(&protected).as_deref(), Some("AABBCCDD"));

        let settings = AppSettings {
            host_token: Some("AABBCCDD".to_owned()),
            host_code: Some("ABCD-EFGH".to_owned()),
            join_code: Some("WXYZ-1234".to_owned()),
            saved_password: Some("group-secret".to_owned()),
            ..Default::default()
        };
        let mut sealed = seal_settings(&settings);
        for value in [
            sealed.host_token.as_deref().unwrap(),
            sealed.host_code.as_deref().unwrap(),
            sealed.join_code.as_deref().unwrap(),
            sealed.saved_password.as_deref().unwrap(),
        ] {
            assert!(value.starts_with(SECRET_PREFIX));
        }
        assert!(!sealed.host_token.as_deref().unwrap().contains("AABBCCDD"));
        assert!(!sealed.host_code.as_deref().unwrap().contains("ABCD-EFGH"));
        unseal_settings(&mut sealed);
        assert_eq!(sealed.host_token.as_deref(), Some("AABBCCDD"));
        assert_eq!(sealed.host_code.as_deref(), Some("ABCD-EFGH"));
        assert_eq!(sealed.join_code.as_deref(), Some("WXYZ-1234"));
    }

    #[test]
    fn hex_roundtrip() {
        let bytes = [0u8, 1, 15, 16, 127, 128, 255];
        assert_eq!(hex_decode(&hex_encode(&bytes)).unwrap(), bytes);
        assert!(hex_decode("abc").is_none());
        assert!(hex_decode("zz").is_none());
    }

    #[test]
    fn legacy_player_placeholder_is_removed() {
        let parsed = parse_settings(r#"{"join_name":"Player","host_name":"Игрок"}"#);
        assert!(parsed.join_name.is_none());
        assert_eq!(parsed.host_name.as_deref(), Some("Игрок"));
        assert_eq!(normalize_ping_interval(10), 10);
        assert_eq!(normalize_ping_interval(30), 30);
        assert_eq!(normalize_ping_interval(60), 60);
        assert_eq!(normalize_ping_interval(0), 0);
        assert_eq!(normalize_ping_interval(9), 10);
        let legacy = parse_settings(r#"{"ping_minutes":30}"#);
        assert_eq!(legacy.ping_interval_secs, 30);
        // A UTF-8 BOM from other editors must not reset all settings.
        let with_bom = parse_settings("\u{feff}{\"language\":\"ru\",\"theme\":\"light\"}");
        assert_eq!(with_bom.language, Language::Ru);
        assert_eq!(with_bom.theme, ThemeSetting::Light);
    }
}
