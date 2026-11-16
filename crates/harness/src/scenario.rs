//! Shared test setup. DESIGN.md section 5 "Common vpn setup".
use crate::docker::Compose;
use crate::Result;

pub const SIDECAR_LAN: &str = "10.231.0.10";
pub const NOVPN_LAN: &str = "10.231.0.11";
pub const ENDPOINT: &str = "10.231.0.2:51820";
pub const VPN_SERVER_INET: &str = "10.232.0.2";
pub const ECHO_URL: &str = "http://10.232.0.10:8080/";

pub struct Session {
    pub compose: Compose,
    /// Torrent bytes, already being seeded by `seeder`.
    pub torrent: Vec<u8>,
}

/// require_sidecar, Compose::new, payload, `up` profile vpn, wait `vpn` healthy (120 s), seed.
pub fn setup_vpn(_test_id: &str) -> Result<Session> {
    unimplemented!()
}

/// Compose::new, payload, `up` profile novpn, seed.
pub fn setup_novpn(_test_id: &str) -> Result<Session> {
    unimplemented!()
}

/// MAC of eth0 in the sidecar namespace (`cat /sys/class/net/eth0/address` in `capture`).
pub fn sidecar_mac(_s: &Session) -> Result<[u8; 6]> {
    unimplemented!()
}

/// Number of complete records in `<run>/pcap/eth0.pcap` now.
pub fn pcap_count(_s: &Session) -> Result<usize> {
    unimplemented!()
}

/// Probe from the sidecar namespace: `curl -s --max-time 5 ECHO_URL` in `capture`; Ok(body) or Err.
pub fn probe_echo(_s: &Session) -> Result<String> {
    unimplemented!()
}
