//! vpn-sidecar: connects a torrent client's network namespace to a VPN
//! provider over kernel WireGuard, and keeps traffic inside the tunnel.

pub mod config;
pub mod env;
pub mod health;
#[cfg(target_os = "linux")] pub mod firewall;
pub mod net;
pub mod pia;
pub mod run;
pub mod startup;
pub mod tunnel;
