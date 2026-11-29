//! Kernel WireGuard tunnel lifecycle.

use std::fmt;
use std::time::SystemTime;

pub mod kernel;
pub use kernel::KernelTunnel;

/// Current status of a WireGuard interface and its latest peer handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeStatus {
    /// The WireGuard link does not exist.
    Missing,
    /// The WireGuard link exists, but no handshake has completed yet.
    Never,
    /// Most recent handshake timestamp reported by the kernel.
    At(SystemTime),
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
