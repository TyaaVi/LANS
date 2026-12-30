//! macOS virtual Ethernet backend: L2 `feth` pair via `tun-rs`.
//! Experimental; requires administrator rights.

use crate::adapter::{AdapterConfig, AdapterError, VirtualAdapter};
use crate::tunrs::TunRsAdapter;

pub const BACKEND_NAME: &str = "macos-feth (experimental)";

pub fn open(config: &AdapterConfig) -> Result<Box<dyn VirtualAdapter>, AdapterError> {
    TunRsAdapter::open(config).map(|adapter| Box::new(adapter) as Box<dyn VirtualAdapter>)
}
