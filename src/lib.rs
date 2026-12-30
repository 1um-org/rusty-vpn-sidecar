//! vpn-sidecar: connects a torrent client's network namespace to a VPN
//! provider over kernel WireGuard, and keeps traffic inside the tunnel.

pub mod config;
pub mod env;
#[cfg(target_os = "linux")]
pub mod firewall;
pub mod health;
pub mod net;
pub mod netns;
pub mod pia;
pub mod run;
pub mod runfile;
pub mod startup;
pub mod telemetry;
#[cfg(any(target_os = "linux", all(unix, test)))]
pub mod telemetry_counters;
#[cfg(any(target_os = "linux", all(unix, test)))]
pub mod telemetry_persist;
pub mod tunnel;
