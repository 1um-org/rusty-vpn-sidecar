//! vpn-sidecar: connects a torrent client's network namespace to a VPN
//! provider over kernel WireGuard, and keeps traffic inside the tunnel.

pub mod config;
pub mod net;
pub mod tunnel;
