//! Kernel WireGuard tunnel lifecycle.

use std::fmt;

pub mod kernel;
pub use kernel::KernelTunnel;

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
