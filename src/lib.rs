//! vpn-sidecar: connects a torrent client's network namespace to a VPN
//! provider over kernel WireGuard, and keeps traffic inside the tunnel.

pub mod config;
#[cfg(target_os = "linux")] pub mod firewall;
pub mod net;
pub mod tunnel;
