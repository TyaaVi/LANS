//! Windows virtual Ethernet backend: TAP-Windows6 via `tun-rs`.
//! Administrator rights and the TAP-Windows6 driver (`tap0901`) are required.

use crate::adapter::{AdapterConfig, AdapterError, VirtualAdapter};
use crate::tunrs::TunRsAdapter;

pub const BACKEND_NAME: &str = "windows-tap (TAP-Windows6)";

pub fn open(config: &AdapterConfig) -> Result<Box<dyn VirtualAdapter>, AdapterError> {
    TunRsAdapter::open(config).map(|adapter| Box::new(adapter) as Box<dyn VirtualAdapter>)
}
