//! Operating-system virtual Ethernet adapters.
//!
//! The rest of the application talks only to [`VirtualAdapter`]. All desktop
//! platforms share the `tun-rs` L2 backend; each OS module exposes a stable
//! entry point and backend name.

pub mod adapter;
mod tunrs;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
pub mod unsupported;
#[cfg(target_os = "windows")]
pub mod windows;

pub use adapter::{AdapterConfig, AdapterError, DEFAULT_MTU, VirtualAdapter};
pub use tunrs::parse_virtual_ipv4;

#[cfg(target_os = "windows")]
pub const BACKEND_NAME: &str = windows::BACKEND_NAME;
#[cfg(target_os = "linux")]
pub const BACKEND_NAME: &str = linux::BACKEND_NAME;
#[cfg(target_os = "macos")]
pub const BACKEND_NAME: &str = macos::BACKEND_NAME;
#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
pub const BACKEND_NAME: &str = unsupported::BACKEND_NAME;

/// Open the virtual Ethernet adapter for the current platform.
#[cfg(target_os = "windows")]
pub fn open_adapter(config: &AdapterConfig) -> Result<Box<dyn VirtualAdapter>, AdapterError> {
    windows::open(config)
}

#[cfg(target_os = "linux")]
pub fn open_adapter(config: &AdapterConfig) -> Result<Box<dyn VirtualAdapter>, AdapterError> {
    linux::open(config)
}

#[cfg(target_os = "macos")]
pub fn open_adapter(config: &AdapterConfig) -> Result<Box<dyn VirtualAdapter>, AdapterError> {
    macos::open(config)
}

#[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
pub fn open_adapter(config: &AdapterConfig) -> Result<Box<dyn VirtualAdapter>, AdapterError> {
    unsupported::open(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_name_is_present() {
        assert!(!BACKEND_NAME.is_empty());
        assert!(!BACKEND_NAME.contains("planned"));
    }

    #[test]
    fn default_config_uses_safe_mtu() {
        let config = AdapterConfig::default();
        assert_eq!(config.mtu, DEFAULT_MTU);
        assert!(config.mtu <= 1500);
    }
}
