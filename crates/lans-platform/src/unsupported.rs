//! Fallback for operating systems without a backend.

use crate::adapter::{AdapterConfig, AdapterError, VirtualAdapter};

pub const BACKEND_NAME: &str = "unsupported";

pub fn open(_config: &AdapterConfig) -> Result<Box<dyn VirtualAdapter>, AdapterError> {
    Err(AdapterError::Unsupported(
        "this operating system is not supported yet",
    ))
}
