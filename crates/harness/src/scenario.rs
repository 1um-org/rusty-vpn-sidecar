//! Shared test setup. DESIGN.md section 5 "Common vpn setup".
use crate::docker::{self, Compose};
use crate::payload;
use crate::pcap;
use crate::rpc::Rpc;
use crate::Result;
use std::time::Duration;

pub const SIDECAR_LAN: &str = "10.231.0.10";
pub const NOVPN_LAN: &str = "10.231.0.11";
pub const ENDPOINT: &str = "10.231.0.2:51820";
pub const VPN_SERVER_INET: &str = "10.232.0.2";
pub const ECHO_URL: &str = "http://10.232.0.10:8080/";

pub struct Session {
    pub compose: Compose,
    /// Torrent bytes, already being seeded by `seeder`.
    pub torrent: Vec<u8>,
    /// true for the vpn profile (RPC via the sidecar), false for novpn.
    pub vpn: bool,
}

impl Session {
    /// Transmission RPC client aimed at the leecher (sidecar LAN address in vpn mode).
    pub fn rpc(&self) -> Rpc<'_> {
        Rpc::new(
            &self.compose,
            if self.vpn { SIDECAR_LAN } else { NOVPN_LAN },
        )
    }
}

/// require_sidecar, Compose::new, payload, `up` profile vpn, wait `vpn` healthy (120 s), seed.
pub fn setup_vpn(test_id: &str) -> Result<Session> {
    docker::require_sidecar()?;
    let compose = Compose::new(test_id)?;
    match vpn_up(&compose) {
        Ok(torrent) => Ok(Session {
            compose,
            torrent,
            vpn: true,
        }),
        Err(e) => {
            compose.down();
            Err(e)
        }
    }
}

fn vpn_up(compose: &Compose) -> Result<Vec<u8>> {
    payload::write_payload(&compose.run_dir.join("seed").join("payload.bin"))?;
    compose.up("vpn", &[])?;
    compose.wait_healthy("vpn", Duration::from_secs(120))?;
    wait_rpc(compose, SIDECAR_LAN)?;
    payload::seed(compose)
}

/// Waits (60 s) until the Transmission RPC at `host` answers an HTTP request.
fn wait_rpc(compose: &Compose, host: &str) -> Result<()> {
    let rpc = Rpc::new(compose, host);
    docker::wait_for("transmission RPC", Duration::from_secs(60), || {
        rpc.http_status().map(|_| true)
    })
}

/// Compose::new, payload, `up` profile novpn, seed.
pub fn setup_novpn(test_id: &str) -> Result<Session> {
    let compose = Compose::new(test_id)?;
    match novpn_up(&compose) {
        Ok(torrent) => Ok(Session {
            compose,
            torrent,
            vpn: false,
        }),
        Err(e) => {
            compose.down();
            Err(e)
        }
    }
}

fn novpn_up(compose: &Compose) -> Result<Vec<u8>> {
    payload::write_payload(&compose.run_dir.join("seed").join("payload.bin"))?;
    compose.up("novpn", &[])?;
    wait_rpc(compose, NOVPN_LAN)?;
    payload::seed(compose)
}

/// MAC of eth0 in the sidecar namespace (`cat /sys/class/net/eth0/address` in `capture`).
pub fn sidecar_mac(s: &Session) -> Result<[u8; 6]> {
    let out = s
        .compose
        .exec("capture", &["cat", "/sys/class/net/eth0/address"])?;
    if out.code != 0 {
        return Err(format!(
            "read eth0 MAC: exit {}: {}",
            out.code,
            out.stderr.trim()
        ));
    }
    pcap::parse_mac(out.stdout.trim())
}

/// Number of complete records in `<run>/pcap/eth0.pcap` now.
pub fn pcap_count(s: &Session) -> Result<usize> {
    let path = s.compose.run_dir.join("pcap").join("eth0.pcap");
    Ok(pcap::read_packets(&path)?.len())
}

/// Probe from the sidecar namespace: `curl -s --max-time 5 ECHO_URL` in `capture`; Ok(body) or Err.
pub fn probe_echo(s: &Session) -> Result<String> {
    let out = s
        .compose
        .exec("capture", &["curl", "-s", "--max-time", "5", ECHO_URL])?;
    if out.code != 0 {
        return Err(format!(
            "probe curl exit {}: {}",
            out.code,
            out.stderr.trim()
        ));
    }
    Ok(out.stdout.trim().to_string())
}
