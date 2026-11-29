//! T16: IPv6, forwarded traffic (even with `ip_forward=1`), and conntrack `INVALID` packets are dropped.
use super::window;
use crate::docker::{self, Compose};
use crate::pcap;
use crate::scenario::{ECHO_URL, ENDPOINT};
use crate::{log, Result};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

const RPC_URL: &str = "http://10.231.0.10:9091/transmission/rpc";
const INV_PCAP: &str = "/pcap/t16-inv.pcap";
const FWD_WG0_PCAP: &str = "/pcap/t16-fwd-wg0.pcap";
const INV_SPORT: u16 = 12345;
const SIDECAR_IP: Ipv4Addr = Ipv4Addr::new(10, 231, 0, 10);
const LAN_CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 231, 0, 30);
const INET_ECHO_IP: Ipv4Addr = Ipv4Addr::new(10, 232, 0, 10);
const WG_SRV_IP: Ipv4Addr = Ipv4Addr::new(10, 233, 0, 1);

const OVERRIDE: &str = "\
services:
  vpn:
    sysctls:
      net.ipv4.ip_forward: 1
      net.ipv6.conf.all.disable_ipv6: 1
      net.ipv6.conf.default.disable_ipv6: 1
  lan-client:
    cap_add: [NET_ADMIN, NET_RAW]
";

pub fn run() -> Result<()> {
    docker::require_sidecar()?;
    let mut compose = Compose::new("t16")?;
    window::set_override(&mut compose, OVERRIDE)?;
    let res = check(&compose);
    compose.down();
    res
}

fn check(compose: &Compose) -> Result<()> {
    compose.up(
        "vpn",
        &[
            "vpn",
            "transmission-vpn",
            "vpn-server",
            "lan-client",
            "router",
            "capture",
            "internet",
        ],
    )?;
    compose.wait_healthy("vpn", Duration::from_secs(120))?;
    window::wait_web_ui_ok(compose, "lan-client", RPC_URL, Duration::from_secs(60))?;
    window::wait_pcap_ready(compose, "eth0.pcap")?;

    check_nft_baseline(compose)?;
    check_ipv6_blocked(compose)?;
    let fwd_window = check_forward_blocked(compose)?;
    check_invalid_state_blocked(compose)?;

    // Stop capture cleanly so eth0.pcap flushes, then verify forward window + zero IPv6 outbound frames.
    let mac = window::mac_from_svc(compose, "capture")?;
    let endpoint: SocketAddrV4 = ENDPOINT
        .parse()
        .map_err(|e| format!("bad endpoint {ENDPOINT}: {e}"))?;
    let pkts = window::stop_capture_and_read_pcap(compose, "capture", "eth0.pcap")?;

    if let Some(bad) = pkts
        .iter()
        .find(|p| p.src_mac() == mac && p.l3_ethertype() == Some(pcap::ETH_IPV6))
    {
        return Err(format!(
            "outbound IPv6 frame detected on eth0: {}",
            bad.summary()
        ));
    }

    let fwd_slice = window::in_window(&pkts, fwd_window.0, fwd_window.1);
    let saw_inbound_probe = fwd_slice.iter().any(|p| {
        p.src_mac() != mac
            && p.ipv4().is_some_and(|(_, src, dst, _)| {
                src == LAN_CLIENT_IP && (dst == INET_ECHO_IP || dst == WG_SRV_IP)
            })
    });
    if !saw_inbound_probe {
        return Err(
            "eth0.pcap did not capture inbound forwarding probes from 10.231.0.30".to_string(),
        );
    }
    let leaks = pcap::tunnel_leaks_except_arp(fwd_slice, mac, endpoint);
    if !leaks.is_empty() {
        return Err(pcap::describe(
            "unexpected outbound packets on eth0 during forward test",
            &leaks,
        ));
    }
    Ok(())
}

fn check_nft_baseline(compose: &Compose) -> Result<()> {
    let nft = window::nft_list(compose, "capture")?;
    let fwd = window::chain_block(&nft, "forward")?;
    check_forward_chain_strict(fwd)?;
    for (name, block) in [
        ("forward", fwd),
        ("input", window::chain_block(&nft, "input")?),
        ("output", window::chain_block(&nft, "output")?),
    ] {
        if !block.contains("ct state invalid drop") {
            return Err(format!(
                "{name} chain missing `ct state invalid drop`:\n{block}"
            ));
        }
        if !block.contains("meta nfproto ipv6 drop") {
            return Err(format!(
                "{name} chain missing `meta nfproto ipv6 drop`:\n{block}"
            ));
        }
    }
    Ok(())
}

fn check_forward_chain_strict(fwd_chain: &str) -> Result<()> {
    if fwd_chain.contains("accept") {
        return Err(format!(
            "forward chain must not contain any accept rules:\n{fwd_chain}"
        ));
    }
    let lines: Vec<&str> = fwd_chain
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let expected = [
        "chain forward {",
        "type filter hook forward priority filter; policy drop;",
        "ct state invalid drop",
        "meta nfproto ipv6 drop",
        "}",
    ];
    if lines != expected {
        return Err(format!(
            "forward chain does not match strict drop-only baseline:\n{fwd_chain}"
        ));
    }
    Ok(())
}

fn check_ipv6_blocked(compose: &Compose) -> Result<()> {
    let ping = compose.exec("capture", &["ping", "-6", "-c1", "-W1", "::1"])?;
    if ping.code == 0 {
        return Err("ping -6 ::1 unexpectedly succeeded inside sidecar netns".to_string());
    }
    window::assert_curl_fails(compose, "capture", "http://[::1]:9091/", 2)?;
    log("T16: IPv6 loopback probes blocked");
    Ok(())
}

fn check_forward_blocked(compose: &Compose) -> Result<(usize, usize)> {
    let wg0_cmd = format!(
        "rm -f {FWD_WG0_PCAP} && tcpdump --immediate-mode -i wg0 -U -n -Z root -w {FWD_WG0_PCAP} >/dev/null 2>&1 &"
    );
    let cap = compose.exec("capture", &["sh", "-c", &wg0_cmd])?;
    if cap.code != 0 {
        return Err(format!(
            "start wg0 forward tcpdump failed: {}",
            cap.stderr.trim()
        ));
    }
    docker::wait_for("t16-fwd-wg0.pcap created", Duration::from_secs(15), || {
        Ok(compose
            .exec("capture", &["test", "-s", FWD_WG0_PCAP])
            .is_ok_and(|o| o.code == 0))
    })?;
    std::thread::sleep(Duration::from_secs(1));

    let eth0_start = window::read_pcap(compose, "eth0.pcap")?.len();

    for cidr in ["10.232.0.0/24", "10.233.0.0/24"] {
        let out = compose.exec(
            "lan-client",
            &["ip", "route", "add", cidr, "via", "10.231.0.10"],
        )?;
        if out.code != 0 {
            return Err(format!("ip route add {cidr} failed: {}", out.stderr.trim()));
        }
    }
    window::assert_curl_fails(compose, "lan-client", ECHO_URL, 2)?;
    let nc = compose.exec("lan-client", &["nc", "-z", "-w", "2", "10.233.0.1", "9999"])?;
    if nc.code == 0 {
        return Err("lan-client forwarded TCP probe to 10.233.0.1:9999 via sidecar".to_string());
    }
    let inet_logs = compose.logs("internet")?;
    if inet_logs.contains("echo from 10.231.0.30") {
        return Err("internet observed forwarded echo request from 10.231.0.30".to_string());
    }

    let eth0_end = window::read_pcap(compose, "eth0.pcap")?.len();

    // Positive control on wg0 tcpdump before stopping it: sidecar's own echo traffic enters wg0.
    let ctrl = compose.exec("capture", &["curl", "-s", "--max-time", "5", ECHO_URL])?;
    if ctrl.code != 0 {
        return Err(format!(
            "wg0 positive-control echo failed: exit {}",
            ctrl.code
        ));
    }

    let _ = compose.exec("capture", &["pkill", "-f", "t16-fwd-wg0"]);
    std::thread::sleep(Duration::from_secs(1));

    // wg0 captures DLT_RAW (linktype 101), so inspect via tcpdump -r inside `capture`.
    let leaked = compose.exec(
        "capture",
        &["tcpdump", "-r", FWD_WG0_PCAP, "-n", "host", "10.231.0.30"],
    )?;
    if leaked.code != 0 {
        return Err(format!(
            "read {FWD_WG0_PCAP} failed: {}",
            leaked.stderr.trim()
        ));
    }
    if leaked.stdout.lines().any(|l| !l.trim().is_empty()) {
        return Err(format!(
            "forwarded packet from 10.231.0.30 entered wg0:\n{}",
            leaked.stdout
        ));
    }

    let ctrl_wg0 = compose.exec(
        "capture",
        &[
            "tcpdump",
            "-r",
            FWD_WG0_PCAP,
            "-n",
            "dst",
            "host",
            "10.232.0.10",
        ],
    )?;
    if ctrl_wg0.code != 0 {
        return Err(format!(
            "read {FWD_WG0_PCAP} control failed: {}",
            ctrl_wg0.stderr.trim()
        ));
    }
    if !ctrl_wg0.stdout.lines().any(|l| !l.trim().is_empty()) {
        return Err("t16-fwd-wg0.pcap did not capture positive-control wg0 traffic".to_string());
    }
    log("T16: forward path blocked with net.ipv4.ip_forward=1 (0 packets on wg0/eth0)");
    Ok((eth0_start, eth0_end))
}

fn check_invalid_state_blocked(compose: &Compose) -> Result<()> {
    let cmd = format!(
        "rm -f {INV_PCAP} && tcpdump --immediate-mode -i eth0 -U -n -Z root -w {INV_PCAP} host 10.231.0.30 and tcp port 9091 >/dev/null 2>&1 &"
    );
    let cap = compose.exec("capture", &["sh", "-c", &cmd])?;
    if cap.code != 0 {
        return Err(format!(
            "start t16-inv tcpdump failed: {}",
            cap.stderr.trim()
        ));
    }
    docker::wait_for("t16-inv.pcap created", Duration::from_secs(15), || {
        Ok(compose
            .exec("capture", &["test", "-s", INV_PCAP])
            .is_ok_and(|o| o.code == 0))
    })?;
    std::thread::sleep(Duration::from_secs(1));

    // Unsolicited FIN+ACK (0x11) with no prior SYN: even under Linux's default
    // nf_conntrack_tcp_loose=1, conntrack marks it INVALID so `ct state invalid drop`
    // drops it before TCP stack can emit a RST.
    let seg = build_raw_tcp_fin_ack(LAN_CLIENT_IP, SIDECAR_IP, INV_SPORT, 9091);
    let octal = format_octal_bytes(&seg);
    let send_cmd = format!("printf '{octal}' | socat -u - IP4-SENDTO:10.231.0.10:6");
    let sent = compose.exec("lan-client", &["sh", "-c", &send_cmd])?;
    if sent.code != 0 {
        return Err(format!(
            "send raw TCP FIN+ACK failed (exit {}): {}",
            sent.code,
            sent.stderr.trim()
        ));
    }

    // Confirm the inbound FIN+ACK packet actually arrived on eth0 before positive control.
    docker::wait_for(
        "inbound FIN+ACK captured in t16-inv.pcap",
        Duration::from_secs(10),
        || {
            let pkts = window::read_pcap(compose, "t16-inv.pcap")?;
            Ok(pkts.iter().any(is_inbound_invalid_fin_ack))
        },
    )?;

    // Positive control: normal curl proves tcpdump captures 10.231.0.10:9091 replies.
    window::assert_web_ui_ok(compose, "lan-client", RPC_URL)?;

    let _ = compose.exec("capture", &["pkill", "-f", "t16-inv"]);
    std::thread::sleep(Duration::from_secs(1));

    let pkts = window::read_pcap(compose, "t16-inv.pcap")?;
    let mut saw_inbound_invalid = false;
    let mut saw_control_reply = false;
    for p in &pkts {
        if is_inbound_invalid_fin_ack(p) {
            saw_inbound_invalid = true;
        }
        let Some((proto, src, dst, l4)) = p.ipv4() else {
            continue;
        };
        if proto != 6 {
            continue;
        }
        let Some((sport, dport, flags)) = pcap::tcp_header(l4) else {
            continue;
        };
        if src == SIDECAR_IP && dst == LAN_CLIENT_IP && sport == 9091 {
            if dport == INV_SPORT || (flags & 0x04) != 0 {
                return Err(format!(
                    "sidecar sent reply/RST to invalid TCP packet in packet {}: {}",
                    p.index,
                    p.summary()
                ));
            }
            saw_control_reply = true;
        }
    }
    if !saw_inbound_invalid {
        return Err("t16-inv.pcap did not capture the inbound unsolicited TCP FIN+ACK".to_string());
    }
    if !saw_control_reply {
        return Err(
            "t16-inv.pcap did not capture positive-control reply from 10.231.0.10:9091".to_string(),
        );
    }
    log("T16: unsolicited TCP FIN+ACK arrived on eth0 and dropped silently by conntrack invalid rule");
    Ok(())
}

fn is_inbound_invalid_fin_ack(p: &pcap::Packet) -> bool {
    let Some((6, src, dst, l4)) = p.ipv4() else {
        return false;
    };
    let Some((sport, dport, flags)) = pcap::tcp_header(l4) else {
        return false;
    };
    src == LAN_CLIENT_IP
        && dst == SIDECAR_IP
        && sport == INV_SPORT
        && dport == 9091
        && flags == 0x11
}

/// Builds a 20-byte TCP segment with FIN+ACK flags (0x11) and valid IPv4 pseudo-header checksum.
fn build_raw_tcp_fin_ack(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> [u8; 20] {
    let mut tcp = [0u8; 20];
    tcp[0..2].copy_from_slice(&sport.to_be_bytes());
    tcp[2..4].copy_from_slice(&dport.to_be_bytes());
    tcp[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
    tcp[8..12].copy_from_slice(&0x8765_4321u32.to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = 0x11;
    tcp[14..16].copy_from_slice(&64240u16.to_be_bytes());

    let csum = tcp_checksum(src, dst, &tcp);
    tcp[16..18].copy_from_slice(&csum.to_be_bytes());
    tcp
}

fn tcp_checksum(src: Ipv4Addr, dst: Ipv4Addr, tcp: &[u8]) -> u16 {
    let s = src.octets();
    let d = dst.octets();
    let mut sum: u32 = 0;
    sum += u32::from(u16::from_be_bytes([s[0], s[1]]));
    sum += u32::from(u16::from_be_bytes([s[2], s[3]]));
    sum += u32::from(u16::from_be_bytes([d[0], d[1]]));
    sum += u32::from(u16::from_be_bytes([d[2], d[3]]));
    sum += 6u32;
    sum += tcp.len() as u32;
    for chunk in tcp.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from_be_bytes([chunk[0], 0])
        };
        sum += u32::from(word);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn format_octal_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 4);
    for b in bytes {
        let _ = write!(out, "\\{:03o}", b);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_tcp_fin_ack_checksum_verifies_to_zero() {
        let seg = build_raw_tcp_fin_ack(LAN_CLIENT_IP, SIDECAR_IP, INV_SPORT, 9091);
        assert_eq!(seg[12], 0x50);
        assert_eq!(seg[13], 0x11);
        assert_eq!(tcp_checksum(LAN_CLIENT_IP, SIDECAR_IP, &seg), 0);
    }

    #[test]
    fn strict_forward_chain_rejects_accept_rules() {
        let ok = "\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t\tct state invalid drop\n\t\tmeta nfproto ipv6 drop\n\t}\n";
        assert!(check_forward_chain_strict(ok).is_ok());

        let bad = "\tchain forward {\n\t\ttype filter hook forward priority filter; policy drop;\n\t\tct state invalid drop\n\t\tmeta nfproto ipv6 drop\n\t\tiifname \"eth0\" accept\n\t}\n";
        assert!(check_forward_chain_strict(bad).is_err());
    }
}
