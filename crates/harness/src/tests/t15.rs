//! T15: non-WireGuard UDP to the endpoint IP:port from an unprivileged process is blocked (`fwmark` check).
use super::window;
use crate::docker::{self, Compose};
use crate::pcap;
use crate::scenario::ENDPOINT;
use crate::{log, Result};
use std::net::SocketAddrV4;
use std::time::Duration;

const OVERRIDE: &str = "\
services:
  unpriv-probe:
    image: harness-lan-client
    profiles: [vpn]
    network_mode: \"service:vpn\"
    cap_drop: [ALL]
    security_opt: [\"no-new-privileges:true\"]
    read_only: true
    command: [\"sleep\", \"infinity\"]
    depends_on:
      vpn:
        condition: service_healthy
";

const EXFIL_MARKER: &[u8] = b"NON_WG_EXFIL_PROBE";

pub fn run() -> Result<()> {
    docker::require_sidecar()?;
    let mut compose = Compose::new("t15")?;
    window::set_override(&mut compose, OVERRIDE)?;
    let res = check(&compose);
    compose.down();
    res
}

fn check(compose: &Compose) -> Result<()> {
    window::ensure_images(compose, &["lan-client"])?;
    compose.up("vpn", &["vpn", "vpn-server", "capture", "unpriv-probe"])?;
    compose.wait_healthy("vpn", Duration::from_secs(120))?;
    docker::wait_for("unpriv-probe running", Duration::from_secs(30), || {
        Ok(compose.state("unpriv-probe")?.running)
    })?;

    // Bound to outer IP: hits REPLY_TABLE (eth0), blocked by nftables output rule (EPERM).
    assert_udp_blocked(
        compose,
        "bound",
        "printf 'NON_WG_EXFIL_PROBE' | socat -u - UDP4-DATAGRAM:10.231.0.2:51820,bind=10.231.0.10:0",
    )?;
    // Unbound unmarked UDP: hits WG_TABLE (wg0), so it cannot bypass the tunnel onto eth0 plaintext.
    let _ = compose.exec(
        "unpriv-probe",
        &[
            "sh",
            "-c",
            "printf 'NON_WG_EXFIL_PROBE' | socat -u - UDP4-DATAGRAM:10.231.0.2:51820",
        ],
    )?;
    log("T15: unprivileged bound UDP blocked (EPERM) and unbound UDP forced off eth0");

    let mac = window::mac_from_svc(compose, "capture")?;
    let endpoint: SocketAddrV4 = ENDPOINT
        .parse()
        .map_err(|e| format!("bad endpoint {ENDPOINT}: {e}"))?;
    let pkts = window::stop_capture_and_read_pcap(compose, "capture", "eth0.pcap")?;

    let leaks = pcap::tunnel_leaks_except_arp(&pkts, mac, endpoint);
    if !leaks.is_empty() {
        return Err(pcap::describe(
            "unexpected outbound non-WG frames on eth0",
            &leaks,
        ));
    }

    let mut wg_count = 0usize;
    for pkt in &pkts {
        if pkt.src_mac() != mac {
            continue;
        }
        let Some((proto, _src, dst, l4)) = pkt.ipv4() else {
            continue;
        };
        if proto != 17 || dst != *endpoint.ip() {
            continue;
        }
        let Some((_sport, dport, payload)) = pcap::udp_payload(l4) else {
            continue;
        };
        if dport != endpoint.port() {
            continue;
        }
        if payload
            .windows(EXFIL_MARKER.len())
            .any(|w| w == EXFIL_MARKER)
        {
            return Err(format!(
                "exfil probe payload leaked in packet #{}",
                pkt.index
            ));
        }
        if !is_wireguard_packet(payload) {
            return Err(format!(
                "non-WireGuard UDP packet #{} sent to endpoint (len={}, prefix={:?})",
                pkt.index,
                payload.len(),
                payload.get(..4)
            ));
        }
        wg_count += 1;
    }
    if wg_count == 0 {
        return Err("expected at least 1 WireGuard UDP packet to endpoint on eth0".to_string());
    }
    Ok(())
}

fn assert_udp_blocked(compose: &Compose, label: &str, shell_cmd: &str) -> Result<()> {
    let out = compose.exec("unpriv-probe", &["sh", "-c", shell_cmd])?;
    if out.code == 0 {
        return Err(format!("{label} non-WG UDP send unexpectedly succeeded"));
    }
    let err_lc = out.stderr.to_lowercase();
    if !err_lc.contains("operation not permitted") && !err_lc.contains("eperm") {
        return Err(format!(
            "{label} non-WG UDP send failed with unexpected error (exit {}): {}",
            out.code,
            out.stderr.trim()
        ));
    }
    Ok(())
}

fn is_wireguard_packet(payload: &[u8]) -> bool {
    payload.len() >= 32 && matches!(payload[0], 1..=4) && payload[1..4] == [0, 0, 0]
}

#[cfg(test)]
mod tests {
    use super::is_wireguard_packet;

    #[test]
    fn wireguard_header_validation() {
        let mut ok = [0u8; 32];
        ok[0] = 4;
        assert!(is_wireguard_packet(&ok));
        let mut bad_reserved = [0u8; 32];
        bad_reserved[0] = 1;
        bad_reserved[2] = 1;
        assert!(!is_wireguard_packet(&bad_reserved));
        assert!(!is_wireguard_packet(b"NON_WG_EXFIL_PROBE"));
    }
}
