//! T21: `PIA_REGION` + `PIA_USER`/`PIA_PASS` E2E. The sidecar resolves
//! `serverlist.piaservers.net` and `www.privateinternetaccess.com` over UDP/53
//! at the nameserver in its bind-mounted resolv.conf (fake-pia), downloads the
//! RSA-signed server list and POSTs for the token over TLS (fake-pia CA via
//! `PIA_OUTER_CA`, fake-pia key via `PIA_SERVERLIST_PUBKEY`), picks region
//! `test`, then runs the T18 PIA bootstrap + port forwarding against it.
//! `net-holder` owns the sidecar's netns and runs tcpdump before `vpn`
//! starts, so the pcap covers the whole pre-tunnel bootstrap.
use super::t22::MANAGED_HEADER;
use super::window;
use crate::docker::{self, Compose};
use crate::pcap::{self, Packet, ETH_ARP, ETH_IPV4};
use crate::scenario::{ECHO_URL, ENDPOINT, SIDECAR_LAN, VPN_SERVER_INET};
use crate::{log, Result};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

/// fake-pia: nameserver, server-list host, meta and WireGuard API address.
const FAKE_PIA: Ipv4Addr = Ipv4Addr::new(10, 231, 0, 2);
const LIST_HOST: &str = "serverlist.piaservers.net";
const TOKEN_HOST: &str = "www.privateinternetaccess.com";
const VPN_DNS: &str = "10.232.0.10";
const HOLDER: &str = "net-holder";
const PF_PORT: u16 = 41234;
const PORT_FILE: &str = "/run/vpn/forwarded_port";

pub fn run() -> Result<()> {
    docker::require_sidecar()?;
    let mut compose = Compose::new("t21")?;
    window::ensure_images(&compose, &["capture"])?;
    let resolv = compose.run_dir.join("resolv").join("resolv.conf");
    crate::keys::write_file_checked(&resolv, &format!("nameserver {FAKE_PIA}\n"), 0o666)?;
    let paths = [
        docker::workspace_root()?.join("tests/harness/fake-pia"),
        compose.run_dir.join("keys").join("server.pub"),
        compose.run_dir.clone(),
    ]
    .map(|p| p.display().to_string());
    window::set_override(
        &mut compose,
        &override_yaml(&paths[0], &paths[1], &paths[2]),
    )?;
    let res = check(&compose);
    compose.down();
    res
}

/// T18's fake-pia + vpn override with `PIA_REGION` in place of the pinned
/// server variables, and `vpn` in the netns of the tcpdump `net-holder`.
fn override_yaml(fake_pia_ctx: &str, server_pub: &str, run_dir: &str) -> String {
    let fake_pia = format!(
        "  fake-pia:\n\
         \x20   build:\n\
         \x20     context: {fake_pia_ctx}\n\
         \x20   image: harness-fake-pia\n\
         \x20   profiles: [vpn]\n\
         \x20   network_mode: \"service:vpn-server\"\n\
         \x20   cap_add: [NET_ADMIN]\n\
         \x20   stop_grace_period: 2s\n\
         \x20   volumes:\n\
         \x20     - pia-certs:/pia:rw\n\
         \x20     - {server_pub}:/etc/fake-pia/server.pub:ro\n\
         \x20   healthcheck:\n\
         \x20     test: [\"CMD\", \"fake-pia\", \"ctl\", \"ready\"]\n\
         \x20     interval: 1s\n\
         \x20     retries: 30\n\
         \x20     start_period: 1s\n\
         \x20   depends_on:\n\
         \x20     vpn-server:\n\
         \x20       condition: service_started\n"
    );
    let holder = format!(
        "  {HOLDER}:\n\
         \x20   image: harness-capture\n\
         \x20   profiles: [vpn]\n\
         \x20   cap_add: [NET_ADMIN, NET_RAW]\n\
         \x20   stop_grace_period: 2s\n\
         \x20   sysctls:\n\
         \x20     net.ipv6.conf.all.disable_ipv6: 1\n\
         \x20     net.ipv6.conf.default.disable_ipv6: 1\n\
         \x20   networks:\n\
         \x20     lan:\n\
         \x20       ipv4_address: {SIDECAR_LAN}\n\
         \x20   volumes:\n\
         \x20     - {run_dir}/pcap:/pcap\n\
         \x20     - pia-run:/run/vpn:ro\n\
         \x20   command: [\"sh\", \"-c\", \"rm -f /pcap/eth0.pcap && exec tcpdump --immediate-mode -i eth0 -U -n -Z root -w /pcap/eth0.pcap\"]\n\
         \x20   healthcheck:\n\
         \x20     test: [\"CMD\", \"test\", \"-s\", \"/pcap/eth0.pcap\"]\n\
         \x20     interval: 1s\n\
         \x20     retries: 15\n\
         \x20     start_period: 1s\n"
    );
    format!(
        "volumes:\n\
         \x20 pia-run:\n\
         \x20 pia-certs:\n\
         \n\
         services:\n\
         {fake_pia}\
         {holder}\
         {}",
        vpn_yaml()
    )
}

/// The `vpn` service: holder netns, fake-pia volumes and `PIA_REGION` env.
fn vpn_yaml() -> String {
    format!(
        "  vpn:\n\
         \x20   network_mode: \"service:{HOLDER}\"\n\
         \x20   networks: !reset {{}}\n\
         \x20   restart: \"no\"\n\
         \x20   tmpfs: !override\n\
         \x20     - /var/lib/vpn-sidecar:rw,noexec,nosuid,nodev,mode=0700\n\
         \x20   volumes:\n\
         \x20     - pia-certs:/pia:ro\n\
         \x20     - pia-run:/run/vpn:rw\n\
         \x20   environment:\n\
         \x20     VPN_MODE: \"pia\"\n\
         \x20     PIA_REGION: \"test\"\n\
         \x20     PIA_SERVERLIST_PUBKEY: \"/pia/serverlist.pub\"\n\
         \x20     PIA_OUTER_CA: \"/pia/ca.crt\"\n\
         \x20     PIA_WG_API_PORT: \"1337\"\n\
         \x20     PIA_USER: \"piauser\"\n\
         \x20     PIA_PASS: \"piapass\"\n\
         \x20     PIA_PF_ENABLED: \"true\"\n\
         \x20     PIA_PF_PORT: \"19999\"\n\
         \x20     PIA_PF_KEEPALIVE_SECS: \"2\"\n\
         \x20     PIA_PORT_FILE: \"{PORT_FILE}\"\n\
         \x20     PIA_CA_CERT: \"/pia/ca.crt\"\n\
         \x20     PIA_DNS: \"{VPN_DNS}\"\n\
         \x20   depends_on:\n\
         \x20     fake-pia:\n\
         \x20       condition: service_healthy\n\
         \x20     {HOLDER}:\n\
         \x20       condition: service_healthy\n"
    )
}

fn check(compose: &Compose) -> Result<()> {
    compose.up(
        "vpn",
        &["vpn", "vpn-server", "fake-pia", HOLDER, "internet"],
    )?;
    compose.wait_healthy("vpn", Duration::from_secs(120))?;
    let post_boot_start = window::read_pcap(compose, "eth0.pcap")?.len();

    docker::wait_for(
        &format!("{PORT_FILE} == {PF_PORT}"),
        Duration::from_secs(20),
        || {
            let out = compose.exec(HOLDER, &["cat", PORT_FILE])?;
            Ok(out.code == 0 && out.stdout.trim() == PF_PORT.to_string())
        },
    )?;
    let echo = compose.exec(HOLDER, &["curl", "-s", "--max-time", "5", ECHO_URL])?;
    if echo.code != 0 || echo.stdout.trim() != VPN_SERVER_INET {
        return Err(format!(
            "echo over PIA_REGION wg0 failed: exit {} stdout={:?}",
            echo.code,
            echo.stdout.trim()
        ));
    }
    log(&format!(
        "T21: region `test` picked, PF port {PF_PORT} written, echo over wg0 ok"
    ));

    check_list_queries(&compose.logs("fake-pia")?)?;
    let resolv = std::fs::read_to_string(compose.run_dir.join("resolv").join("resolv.conf"))
        .map_err(|e| format!("read run resolv.conf: {e}"))?;
    check_resolv(&resolv)?;
    check_pcap(compose, post_boot_start)
}

/// Pre-healthy frames: allowlist + positive control; post-healthy: tunnel only.
fn check_pcap(compose: &Compose, post_boot_start: usize) -> Result<()> {
    let mac = window::mac_from_svc(compose, HOLDER)?;
    let endpoint: SocketAddrV4 = ENDPOINT
        .parse()
        .map_err(|e| format!("bad endpoint {ENDPOINT}: {e}"))?;
    let pkts = window::stop_capture_and_read_pcap(compose, HOLDER, "eth0.pcap")?;
    let pre = window::in_window(&pkts, 0, post_boot_start);
    let pre_leaks = pre_tunnel_leaks(pre, mac, endpoint);
    if !pre_leaks.is_empty() {
        return Err(pcap::describe(
            "pre-tunnel eth0 traffic outside UDP/53, TCP/443, TCP/1337 to fake-pia and WireGuard",
            &pre_leaks,
        ));
    }
    check_bootstrap_seen(pre, mac)?;
    let post = window::in_window(&pkts, post_boot_start, pkts.len());
    let post_leaks = pcap::tunnel_leaks_except_arp(post, mac, endpoint);
    let dns_leaks = pcap::dns_ipv6_leaks_without_host_mld(post, mac);
    if !post_leaks.is_empty() || !dns_leaks.is_empty() {
        let all: Vec<&Packet> = post_leaks.into_iter().chain(dns_leaks).collect();
        return Err(pcap::describe(
            "outer eth0 leaks after PIA_REGION bootstrap",
            &all,
        ));
    }
    log(&format!(
        "T21: {} pre-tunnel and {} post-bootstrap eth0 frames, no leak",
        pre.len(),
        pkts.len() - post_boot_start
    ));
    Ok(())
}

/// Positive control: the pre-tunnel window holds the sidecar's DNS query to
/// fake-pia and its TCP/443 connection, so the capture covered the bootstrap.
fn check_bootstrap_seen(pre: &[Packet], mac: [u8; 6]) -> Result<()> {
    let seen = |want_proto: u8, want_port: u16| {
        pre.iter().filter(|p| p.src_mac() == mac).any(|p| {
            p.ipv4().is_some_and(|(proto, _, dst, l4)| {
                proto == want_proto
                    && dst == FAKE_PIA
                    && l4.get(2..4) == Some(&want_port.to_be_bytes()[..])
            })
        })
    };
    if !seen(17, 53) || !seen(6, 443) {
        return Err(format!(
            "pre-tunnel pcap lacks the UDP/53 query or TCP/443 to {FAKE_PIA} ({} frames)",
            pre.len()
        ));
    }
    Ok(())
}

/// fake-pia logged exactly one query, `serverlist.piaservers.net` from the sidecar.
/// Exactly one query each for the list host and the token host (in that
/// order) from the sidecar, and exactly one token POST.
fn check_list_queries(log: &str) -> Result<()> {
    let queries = window::parse_dns_queries(log);
    let ok = matches!(
        queries.as_slice(),
        [(ip1, n1), (ip2, n2)]
            if ip1 == SIDECAR_LAN && n1 == LIST_HOST && ip2 == SIDECAR_LAN && n2 == TOKEN_HOST
    );
    if !ok {
        return Err(format!(
            "fake-pia DNS log: expected one {LIST_HOST} then one {TOKEN_HOST} query from \
             {SIDECAR_LAN}, got {queries:?}"
        ));
    }
    let posts = log
        .lines()
        .filter(|l| l.contains("fake-pia: token request"))
        .count();
    if posts != 1 {
        return Err(format!(
            "fake-pia log: expected one token request, got {posts}"
        ));
    }
    Ok(())
}

/// After startup the shared resolver file holds only the sidecar's header and
/// the VPN DNS: the outer nameserver is saved in the sidecar's own rootfs
/// (`/var/lib/vpn-sidecar`), never in the file the companion shares.
fn check_resolv(text: &str) -> Result<()> {
    let want = format!("{MANAGED_HEADER}\nnameserver {VPN_DNS}\n");
    if text != want {
        return Err(format!(
            "resolv.conf after PIA_REGION start: want {want:?}, got {text:?}"
        ));
    }
    Ok(())
}

/// Outbound non-ARP frames from `mac` that are not UDP/53 to fake-pia,
/// TCP/443 or TCP/1337 to fake-pia, or IPv4 UDP to the WireGuard `endpoint`.
fn pre_tunnel_leaks(pkts: &[Packet], mac: [u8; 6], endpoint: SocketAddrV4) -> Vec<&Packet> {
    pkts.iter()
        .filter(|p| p.src_mac() == mac)
        .filter(|p| match p.l3_ethertype() {
            Some(ETH_ARP) => false,
            Some(ETH_IPV4) => !allowed_pre_tunnel(p, endpoint),
            _ => true,
        })
        .collect()
}

fn allowed_pre_tunnel(p: &Packet, endpoint: SocketAddrV4) -> bool {
    let Some((proto, _, dst, l4)) = p.ipv4() else {
        return false;
    };
    let Some(dport) = l4.get(2..4).map(|b| u16::from_be_bytes([b[0], b[1]])) else {
        return false;
    };
    match proto {
        17 => {
            (dst == FAKE_PIA && dport == 53) || (dst == *endpoint.ip() && dport == endpoint.port())
        }
        6 => dst == FAKE_PIA && (dport == 443 || dport == 1337),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 10];

    fn frame(proto: u8, dst: [u8; 4], dport: u16) -> Packet {
        let mut f = vec![0xff; 6];
        f.extend_from_slice(&MAC);
        f.extend_from_slice(&ETH_IPV4.to_be_bytes());
        let mut ip = vec![0x45, 0, 0, 48, 0, 0, 0, 0, 64, proto, 0, 0, 10, 231, 0, 10];
        ip.extend_from_slice(&dst);
        f.extend_from_slice(&ip);
        let mut l4 = vec![0u8; 20];
        l4[..2].copy_from_slice(&40000u16.to_be_bytes());
        l4[2..4].copy_from_slice(&dport.to_be_bytes());
        l4[4..6].copy_from_slice(&20u16.to_be_bytes());
        f.extend_from_slice(&l4);
        Packet { index: 0, frame: f }
    }

    #[test]
    fn pre_tunnel_allowlist() {
        let ep: SocketAddrV4 = ENDPOINT.parse().unwrap();
        let ok = [
            frame(17, [10, 231, 0, 2], 53),
            frame(6, [10, 231, 0, 2], 443),
            frame(6, [10, 231, 0, 2], 1337),
            frame(17, [10, 231, 0, 2], 51820),
        ];
        assert!(pre_tunnel_leaks(&ok, MAC, ep).is_empty());
        let bad = [
            frame(17, [10, 231, 0, 3], 53),
            frame(6, [10, 231, 0, 2], 53),
            frame(6, [1, 1, 1, 1], 443),
            frame(17, [10, 231, 0, 2], 443),
            frame(6, [10, 231, 0, 2], 8080),
        ];
        assert_eq!(pre_tunnel_leaks(&bad, MAC, ep).len(), bad.len());
        assert!(pre_tunnel_leaks(&bad, [9; 6], ep).is_empty());
    }

    #[test]
    fn list_queries_and_resolv_checks() {
        let list = "dns query from 10.231.0.10 name serverlist.piaservers.net\n";
        let tok = "dns query from 10.231.0.10 name www.privateinternetaccess.com\n";
        let post = "fake-pia: token request\n";
        assert!(check_list_queries(&format!("{list}{tok}{post}")).is_ok());
        assert!(check_list_queries(&format!("{list}{tok}")).is_err());
        assert!(check_list_queries(&format!("{list}{tok}{post}{post}")).is_err());
        assert!(check_list_queries(&format!("{tok}{list}{post}")).is_err());
        assert!(check_list_queries(&format!("{list}{post}")).is_err());
        assert!(check_list_queries("").is_err());
        assert!(check_list_queries(&format!(
            "dns query from 10.231.0.9 name serverlist.piaservers.net\n{tok}{post}"
        ))
        .is_err());
        let good = format!("{MANAGED_HEADER}\nnameserver 10.232.0.10\n");
        assert!(check_resolv(&good).is_ok());
        assert!(check_resolv("nameserver 10.232.0.10\n").is_err());
        assert!(check_resolv(&format!(
            "{good}# vpn-sidecar outer-nameserver 10.231.0.2\n"
        ))
        .is_err());
        assert!(check_resolv("nameserver 10.231.0.2\n").is_err());
        assert!(check_resolv(&format!("{good}nameserver 10.231.0.2\n")).is_err());
    }
}
