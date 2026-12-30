//! Linux virtual Ethernet backend: TAP via `tun-rs` (`/dev/net/tun`).

use crate::adapter::{AdapterConfig, AdapterError, VirtualAdapter};
use crate::tunrs::TunRsAdapter;

pub const BACKEND_NAME: &str = "linux-tap (/dev/net/tun)";

pub fn open(config: &AdapterConfig) -> Result<Box<dyn VirtualAdapter>, AdapterError> {
    TunRsAdapter::open(config).map(|adapter| Box::new(adapter) as Box<dyn VirtualAdapter>)
}
