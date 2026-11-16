//! Kernel WireGuard tunnel lifecycle.

use std::fmt;
use std::time::SystemTime;

use crate::config::WgConfig;

pub mod kernel;
pub use kernel::KernelTunnel;

#[allow(async_fn_in_trait)]
pub trait Tunnel {
    async fn up(&mut self, cfg: &WgConfig) -> Result<(), TunnelError>;
    async fn down(&mut self) -> Result<(), TunnelError>;
    async fn last_handshake(&self) -> Result<Option<SystemTime>, TunnelError>;
}

#[derive(Debug)]
pub enum TunnelError {
    KernelWireGuardMissing,
    Netlink(String),
    WireGuard(String),
}

impl fmt::Display for TunnelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TunnelError::KernelWireGuardMissing => f.write_str(
                "kernel WireGuard is not available: the wireguard kernel module is missing or cannot be loaded",
            ),
            TunnelError::Netlink(m) => write!(f, "netlink error: {m}"),
            TunnelError::WireGuard(m) => write!(f, "WireGuard error: {m}"),
        }
    }
}

impl std::error::Error for TunnelError {}
