//! Installer-only auto-update: fetches `latest.json` and its Ed25519 signature
//! from GitHub Releases, verifies both, downloads `LANS-Setup-*.exe`, checks
//! SHA-256 and lets the user launch the installer.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Duration;

use ring::digest::{Context as DigestContext, SHA256};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub version: String,
    #[serde(default)]
    pub notes: String,
    pub installer_url: String,
    pub installer_sha256: String,
    #[serde(default)]
    pub installer_size: Option<u64>,
}

#[derive(Debug, Clone)]
pub enum UpdateStatus {
    Disabled,
    Idle,
    Checking,
    UpToDate,
    Available(UpdateManifest),
    Downloading,
    Ready(PathBuf),
    Error(String),
}

enum UpdateMsg {
    Checked(Result<Option<UpdateManifest>, String>),
    Downloaded(Result<PathBuf, String>),
}

pub struct Updater {
    pub status: UpdateStatus,
    pub manifest: Option<UpdateManifest>,
    receiver: Option<Receiver<UpdateMsg>>,
}

impl Default for Updater {
    fn default() -> Self {
        Self::new()
    }
}

impl Updater {
    pub fn new() -> Self {
        let status = if update_config().is_some() {
            UpdateStatus::Idle
        } else {
            UpdateStatus::Disabled
        };
        Self {
            status,
            manifest: None,
            receiver: None,
        }
    }

    pub fn is_busy(&self) -> bool {
        matches!(
            self.status,
            UpdateStatus::Checking | UpdateStatus::Downloading
        )
    }

    pub fn start_check(&mut self) {
        if self.is_busy() {
            return;
        }
        let Some(config) = update_config() else {
            self.status = UpdateStatus::Disabled;
            return;
        };
        let (tx, rx) = mpsc::channel();
        self.receiver = Some(rx);
        self.status = UpdateStatus::Checking;
        thread::spawn(move || {
            let result = check_for_update(&config);
            let _ = tx.send(UpdateMsg::Checked(result));
        });
    }

    pub fn start_download(&mut self, manifest: UpdateManifest) {
        if self.is_busy() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.receiver = Some(rx);
        self.status = UpdateStatus::Downloading;
        thread::spawn(move || {
            let result = download_installer(&manifest);
            let _ = tx.send(UpdateMsg::Downloaded(result));
        });
    }

    /// Poll the background worker. Returns true when the status changed.
    pub fn poll(&mut self) -> bool {
        let Some(receiver) = self.receiver.as_ref() else {
            return false;
        };
        let message = match receiver.try_recv() {
            Ok(message) => Some(message),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                self.receiver = None;
                self.status = UpdateStatus::Error("update worker stopped".to_owned());
                return true;
            }
        };
        let Some(message) = message else {
            return false;
        };
        self.receiver = None;
        match message {
            UpdateMsg::Checked(Ok(Some(manifest))) => {
                self.manifest = Some(manifest.clone());
                self.status = UpdateStatus::Available(manifest);
            }
            UpdateMsg::Checked(Ok(None)) => self.status = UpdateStatus::UpToDate,
            UpdateMsg::Checked(Err(err)) => self.status = UpdateStatus::Error(err),
            UpdateMsg::Downloaded(Ok(path)) => self.status = UpdateStatus::Ready(path),
            UpdateMsg::Downloaded(Err(err)) => self.status = UpdateStatus::Error(err),
        }
        true
    }
}

#[derive(Debug, Clone)]
struct UpdateConfig {
    repo: String,
    public_key: [u8; 32],
}

fn env_or_build(name: &str, build_value: Option<&'static str>) -> Option<String> {
    // Runtime overrides are useful for local development, but release builds
    // must only trust the repository/key embedded at compile time.
    #[cfg(debug_assertions)]
    if let Ok(value) = std::env::var(name)
        && !value.trim().is_empty()
    {
        return Some(value);
    }
    let _ = name;
    build_value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn update_config() -> Option<UpdateConfig> {
    let repo = env_or_build("LANS_UPDATE_REPO", option_env!("LANS_UPDATE_REPO"))?;
    if !valid_repo(&repo) {
        return None;
    }
    let key_text = env_or_build(
        "LANS_UPDATE_PUBLIC_KEY",
        option_env!("LANS_UPDATE_PUBLIC_KEY"),
    )?;
    let public_key = decode_hex_32(&key_text)?;
    Some(UpdateConfig { repo, public_key })
}

fn valid_repo(repo: &str) -> bool {
    let mut parts = repo.split('/');
    let owner = parts.next().unwrap_or_default();
    let name = parts.next().unwrap_or_default();
    parts.next().is_none()
        && !owner.is_empty()
        && !name.is_empty()
        && repo
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'))
}

fn decode_hex_32(text: &str) -> Option<[u8; 32]> {
    let bytes = decode_hex(text.trim())?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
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

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

pub fn verify_manifest_signature(
    public_key: &[u8; 32],
    manifest: &[u8],
    signature_hex: &str,
) -> Result<(), String> {
    let signature =
        decode_hex(signature_hex.trim()).ok_or_else(|| "invalid signature encoding".to_owned())?;
    let verifier = UnparsedPublicKey::new(&ED25519, public_key);
    verifier
        .verify(manifest, &signature)
        .map_err(|_| "manifest signature verification failed".to_owned())
}

/// Compare dotted numeric versions (`v1.2.3`, `1.2.3-beta`); pre-release
/// suffixes are ignored for update ordering.
pub fn version_is_newer(remote: &str, current: &str) -> bool {
    fn parts(version: &str) -> Vec<u32> {
        let version = version.trim().trim_start_matches(['v', 'V']);
        let core = version
            .split(['-', '+'])
            .next()
            .unwrap_or(version)
            .to_owned();
        let mut out: Vec<u32> = core
            .split('.')
            .map(|part| part.parse::<u32>().unwrap_or(0))
            .collect();
        out.resize(4, 0);
        out.truncate(4);
        out
    }
    parts(remote) > parts(current)
}

fn validate_manifest(manifest: UpdateManifest) -> Result<UpdateManifest, String> {
    if !manifest.installer_url.starts_with("https://") {
        return Err("installer URL must use HTTPS".to_owned());
    }
    if manifest.installer_sha256.len() != 64
        || !manifest
            .installer_sha256
            .chars()
            .all(|c| c.is_ascii_hexdigit())
    {
        return Err("invalid installer SHA-256".to_owned());
    }
    if manifest.version.trim().is_empty() {
        return Err("manifest has no version".to_owned());
    }
    Ok(manifest)
}

async fn http_get_bytes(url: &str, timeout: Duration) -> Result<Vec<u8>, String> {
    let client = reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::limited(8))
        .user_agent(format!("LANS-Updater/{CURRENT_VERSION}"))
        .build()
        .map_err(|err| err.to_string())?;
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|err| err.to_string())?;
    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status().as_u16()));
    }
    response
        .bytes()
        .await
        .map(|bytes| bytes.to_vec())
        .map_err(|err| err.to_string())
}

fn block_on<F: std::future::Future>(future: F) -> Result<F::Output, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| err.to_string())?;
    Ok(runtime.block_on(future))
}

fn check_for_update(config: &UpdateConfig) -> Result<Option<UpdateManifest>, String> {
    let base = format!(
        "https://github.com/{}/releases/latest/download",
        config.repo
    );
    let manifest_url = format!("{base}/latest.json");
    let signature_url = format!("{base}/latest.json.sig");
    let (manifest_bytes, signature_bytes) = block_on(async {
        let manifest = http_get_bytes(&manifest_url, Duration::from_secs(20)).await?;
        let signature = http_get_bytes(&signature_url, Duration::from_secs(20)).await?;
        Ok::<_, String>((manifest, signature))
    })??;
    let signature_text = String::from_utf8(signature_bytes)
        .map_err(|_| "signature is not valid UTF-8".to_owned())?;
    verify_manifest_signature(&config.public_key, &manifest_bytes, &signature_text)?;
    let manifest: UpdateManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|err| format!("invalid manifest: {err}"))?;
    let manifest = validate_manifest(manifest)?;
    if version_is_newer(&manifest.version, CURRENT_VERSION) {
        Ok(Some(manifest))
    } else {
        Ok(None)
    }
}

fn sha256_bytes(bytes: &[u8]) -> String {
    let mut context = DigestContext::new(&SHA256);
    context.update(bytes);
    encode_hex(context.finish().as_ref())
}

fn download_installer(manifest: &UpdateManifest) -> Result<PathBuf, String> {
    let manifest = validate_manifest(manifest.clone())?;
    if !manifest.installer_url.starts_with("https://") {
        return Err("installer URL must use HTTPS".to_owned());
    }
    let bytes = block_on(http_get_bytes(
        &manifest.installer_url,
        Duration::from_secs(300),
    ))??;
    if let Some(size) = manifest.installer_size
        && bytes.len() as u64 != size
    {
        return Err("installer size mismatch".to_owned());
    }
    let actual = sha256_bytes(&bytes);
    if !actual.eq_ignore_ascii_case(&manifest.installer_sha256) {
        return Err("installer SHA-256 mismatch".to_owned());
    }
    let filename = manifest
        .installer_url
        .rsplit('/')
        .next()
        .unwrap_or("LANS-Setup.exe")
        .split('?')
        .next()
        .unwrap_or("LANS-Setup.exe");
    if !filename.starts_with("LANS-Setup-") || !filename.ends_with(".exe") {
        return Err("unexpected installer file name".to_owned());
    }
    let dir = std::env::temp_dir().join("LANS-update");
    std::fs::create_dir_all(&dir).map_err(|err| err.to_string())?;
    let path = dir.join(filename);
    std::fs::write(&path, bytes).map_err(|err| err.to_string())?;
    Ok(path)
}

/// Remove previously downloaded update installers from `%TEMP%\LANS-update`.
/// Best-effort: files still in use or unreadable are skipped.
pub fn cleanup_old_update_installers() {
    cleanup_old_update_installers_in(&std::env::temp_dir().join("LANS-update"));
}

fn cleanup_old_update_installers_in(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name.starts_with("LANS-Setup-") && name.ends_with(".exe") {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Start the downloaded NSIS installer. Windows shows UAC because the
/// installer requests administrator rights.
pub fn launch_installer(path: &Path, expected_sha256: Option<&str>) -> Result<(), String> {
    if !path.is_file() {
        return Err("installer file is missing".to_owned());
    }
    if path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_none_or(|ext| !ext.eq_ignore_ascii_case("exe"))
    {
        return Err("installer must be an .exe".to_owned());
    }
    let expected = expected_sha256.ok_or_else(|| "installer checksum is missing".to_owned())?;
    let bytes = std::fs::read(path).map_err(|err| err.to_string())?;
    if !sha256_bytes(&bytes).eq_ignore_ascii_case(expected) {
        return Err("installer SHA-256 changed before launch".to_owned());
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        let verb: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
        let file: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SW_SHOWNORMAL = 1. The `runas` verb raises the UAC prompt;
        // without it Windows returns ERROR_ELEVATION_REQUIRED (740).
        let result = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
            )
        };
        let code = result as isize;
        if code <= 32 {
            return Err(format!(
                "не удалось запустить установщик с правами администратора (код {code})"
            ));
        }
        Ok(())
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::process::Command::new(path)
            .spawn()
            .map(|_| ())
            .map_err(|err| err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_comparison_handles_prefixes_and_suffixes() {
        assert!(version_is_newer("1.0.1", "1.0.0"));
        assert!(version_is_newer("v1.2.0", "1.1.9"));
        assert!(version_is_newer("1.0.10", "1.0.9"));
        assert!(version_is_newer("2.0", "1.9.9"));
        assert!(!version_is_newer("1.0.0", "1.0.0"));
        assert!(!version_is_newer("1.0.0-beta", "1.0.0"));
        assert!(!version_is_newer("0.9.9", "1.0.0"));
    }

    #[test]
    fn hex_helpers_roundtrip_and_validate_repo() {
        let bytes = [0u8, 1, 15, 16, 127, 128, 255];
        assert_eq!(decode_hex(&encode_hex(&bytes)).unwrap(), bytes);
        assert!(decode_hex("abc").is_none());
        assert!(valid_repo("owner/LANS"));
        assert!(valid_repo("my-org/lans.app"));
        assert!(!valid_repo("owner"));
        assert!(!valid_repo("owner/repo/extra"));
        assert!(!valid_repo("owner/repo with space"));
    }

    #[test]
    fn manifest_signature_verifies_and_rejects_tampering() {
        use ring::rand::SystemRandom;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let public = key_pair.public_key().as_ref().to_vec();
        let public_key: [u8; 32] = public.try_into().unwrap();
        let manifest = br#"{"version":"1.0.1","installer_url":"https://example.invalid/LANS-Setup-1.0.1.exe","installer_sha256":"00"}"#;
        let signature = key_pair.sign(manifest);
        verify_manifest_signature(&public_key, manifest, &encode_hex(signature.as_ref())).unwrap();
        assert!(
            verify_manifest_signature(
                &public_key,
                br#"{"version":"9.9.9"}"#,
                &encode_hex(signature.as_ref())
            )
            .is_err()
        );
        let mut tampered_sig = signature.as_ref().to_vec();
        tampered_sig[0] ^= 0xff;
        assert!(
            verify_manifest_signature(&public_key, manifest, &encode_hex(&tampered_sig)).is_err()
        );
    }

    #[test]
    fn manifest_validation_requires_https_and_sha256() {
        let mut manifest = UpdateManifest {
            version: "1.0.1".to_owned(),
            notes: String::new(),
            installer_url: "https://github.com/a/b/releases/download/v1/LANS-Setup-1.0.1.exe"
                .to_owned(),
            installer_sha256: "a".repeat(64),
            installer_size: Some(10),
        };
        assert!(validate_manifest(manifest.clone()).is_ok());
        manifest.installer_url = "http://example.com/x.exe".to_owned();
        assert!(validate_manifest(manifest.clone()).is_err());
        manifest.installer_url = "https://example.com/x.exe".to_owned();
        manifest.installer_sha256 = "not-a-hash".to_owned();
        assert!(validate_manifest(manifest).is_err());
    }

    #[test]
    fn sha256_matches_known_value() {
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn launch_installer_rejects_missing_or_mismatched_checksum() {
        let path =
            std::env::temp_dir().join(format!("lans-update-test-{}.exe", std::process::id()));
        std::fs::write(&path, b"installer bytes").unwrap();
        assert!(launch_installer(&path, None).is_err());
        assert!(launch_installer(&path, Some(&"0".repeat(64))).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn cleanup_removes_only_lans_setup_installers() {
        let dir = std::env::temp_dir().join(format!("lans-update-cleanup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let old = dir.join("LANS-Setup-1.2.3.exe");
        let keep = dir.join("notes.txt");
        let other = dir.join("other-setup.exe");
        std::fs::write(&old, b"old").unwrap();
        std::fs::write(&keep, b"keep").unwrap();
        std::fs::write(&other, b"other").unwrap();
        cleanup_old_update_installers_in(&dir);
        assert!(!old.exists());
        assert!(keep.exists());
        assert!(other.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
