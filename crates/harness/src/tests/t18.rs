//! T18: Fake-PIA TLS bootstrap + port-forwarding lifecycle E2E.
//!
//! Containerized counterpart to the netns-isolated privileged integration test
//! `cargo run -p priv-runner --locked -- pia` (`tests/pia.rs`), exercising the
//! compiled `vpn-sidecar:dev` container with `VPN_MODE=pia`, pinned servers and
//! `PIA_USER`/`PIA_PASS`: the token comes from fake-pia's `POST
//! /api/client/v2/token` (resolved at fake-pia's DNS, `PIA_OUTER_CA`), then
//! SAN/CN-only TLS `/addKey` and `/run/vpn/forwarded_port` + `wg0` nft
//! lifecycle (initial acquisition -> rotation P1->P2 -> FailAll close). No DNS
//! query reaches the internet resolver.
use super::window;
use crate::docker::{self, Compose};
use crate::pcap;
use crate::scenario::{ECHO_URL, ENDPOINT, VPN_SERVER_INET};
use crate::{log, Result};
use std::net::SocketAddrV4;
use std::time::Duration;

const P1: u16 = 41234;
const P2: u16 = 41235;
const PORT_FILE: &str = "/run/vpn/forwarded_port";

pub fn run() -> Result<()> {
    docker::require_sidecar()?;
    let mut compose = Compose::new("t18")?;
    let resolv = compose.run_dir.join("resolv").join("resolv.conf");
    crate::keys::write_file_checked(&resolv, "nameserver 10.231.0.2\n", 0o666)?;
    let fake_pia_ctx = docker::workspace_root()?.join("tests/harness/fake-pia");
    let server_pub = compose.run_dir.join("keys").join("server.pub");
    let override_yaml = format!(
        "volumes:\n\
         \x20 pia-run:\n\
         \x20 pia-certs:\n\
         \n\
         services:\n\
         \x20 fake-pia:\n\
         \x20   build:\n\
         \x20     context: {}\n\
         \x20   image: harness-fake-pia\n\
         \x20   profiles: [vpn]\n\
         \x20   network_mode: \"service:vpn-server\"\n\
         \x20   cap_add: [NET_ADMIN]\n\
         \x20   stop_grace_period: 2s\n\
         \x20   volumes:\n\
         \x20     - pia-certs:/pia:rw\n\
         \x20     - {}:/etc/fake-pia/server.pub:ro\n\
         \x20   healthcheck:\n\
         \x20     test: [\"CMD\", \"fake-pia\", \"ctl\", \"ready\"]\n\
         \x20     interval: 1s\n\
         \x20     retries: 30\n\
         \x20     start_period: 1s\n\
         \x20   depends_on:\n\
         \x20     vpn-server:\n\
         \x20       condition: service_started\n\
         \n\
         \x20 vpn:\n\
         \x20   tmpfs: !override\n\
         \x20     - /var/lib/vpn-sidecar:rw,noexec,nosuid,nodev,mode=0700\n\
         \x20   volumes:\n\
         \x20     - pia-certs:/pia:ro\n\
         \x20     - pia-run:/run/vpn:rw\n\
         \x20   environment:\n\
         \x20     VPN_MODE: \"pia\"\n\
         \x20     PIA_SERVER_IP: \"10.231.0.2\"\n\
         \x20     PIA_SERVER_CN: \"wg.pia.test\"\n\
         \x20     PIA_WG_API_PORT: \"1337\"\n\
         \x20     PIA_USER: \"piauser\"\n\
         \x20     PIA_PASS: \"piapass\"\n\
         \x20     PIA_PF_ENABLED: \"true\"\n\
         \x20     PIA_PF_PORT: \"19999\"\n\
         \x20     PIA_PF_KEEPALIVE_SECS: \"2\"\n\
         \x20     PIA_PORT_FILE: \"{PORT_FILE}\"\n\
         \x20     PIA_CA_CERT: \"/pia/ca.crt\"\n\
         \x20     PIA_OUTER_CA: \"/pia/ca.crt\"\n\
         \x20     PIA_DNS: \"10.232.0.10\"\n\
         \x20   depends_on:\n\
         \x20     fake-pia:\n\
         \x20       condition: service_healthy\n\
         \n\
         \x20 capture:\n\
         \x20   volumes:\n\
         \x20     - pia-run:/run/vpn:ro\n",
        fake_pia_ctx.display(),
        server_pub.display()
    );
    window::set_override(&mut compose, &override_yaml)?;
    let res = check(&compose);
    compose.down();
    res
}

fn check(compose: &Compose) -> Result<()> {
    compose.up(
        "vpn",
        &["vpn", "vpn-server", "fake-pia", "capture", "internet"],
    )?;
    compose.wait_healthy("vpn", Duration::from_secs(120))?;
    window::wait_pcap_ready(compose, "eth0.pcap")?;
    let post_boot_start = window::read_pcap(compose, "eth0.pcap")?.len();

    // The token host is resolved at fake-pia; none reaches the internet resolver.
    let pre_dns = window::parse_dns_queries(&compose.logs("internet")?);
    if !pre_dns.is_empty() {
        return Err(format!(
            "DNS queries logged during PIA bootstrap: {pre_dns:?}"
        ));
    }

    wait_port_file(compose, Some(P1))?;
    check_pf_nft(compose, Some(P1))?;

    let listen_cmd = format!(
        "nc -lk -p {P1} -e /bin/true >/dev/null 2>&1 & \
         nc -lk -p {P2} -e /bin/true >/dev/null 2>&1 & \
         nc -lk -p 9091 -e /bin/true >/dev/null 2>&1 &"
    );
    let out = compose.exec("capture", &["sh", "-c", &listen_cmd])?;
    if out.code != 0 {
        return Err(format!(
            "start listeners in capture failed: {}",
            out.stderr.trim()
        ));
    }
    docker::wait_for(
        "capture listeners 41234, 41235, 9091 ready",
        Duration::from_secs(10),
        || {
            Ok([P1, P2, 9091].iter().all(|port| {
                compose
                    .exec(
                        "capture",
                        &["nc", "-z", "-w", "1", "127.0.0.1", &port.to_string()],
                    )
                    .is_ok_and(|o| o.code == 0)
            }))
        },
    )?;

    assert_wg_connect(compose, P1, true)?;
    assert_wg_connect(compose, 9091, false)?;
    log(&format!(
        "T18: initial PF port {P1} open on wg0 and 9091 blocked"
    ));

    // Verify tunnel data & DNS routing after PIA bootstrap.
    let echo = compose.exec("capture", &["curl", "-s", "--max-time", "5", ECHO_URL])?;
    if echo.code != 0 || echo.stdout.trim() != VPN_SERVER_INET {
        return Err(format!(
            "echo over PIA wg0 failed: exit {} stdout={:?}",
            echo.code,
            echo.stdout.trim()
        ));
    }
    let _ = compose.exec("capture", &["nslookup", "t18-up.example.test"]);

    // Rotate P1 -> P2.
    ctl(compose, &["rotate", &P2.to_string()])?;
    wait_port_file(compose, Some(P2))?;
    check_pf_nft(compose, Some(P2))?;
    assert_wg_connect(compose, P2, true)?;
    assert_wg_connect(compose, P1, false)?;
    log(&format!(
        "T18: rotated PF port {P1} -> {P2}; {P2} open and {P1} closed"
    ));

    // Transient no-answer/timeout mode: keeps same signature, zero getSignature calls, P2 stays open.
    let s0 = fake_pia_stats(compose)?;
    ctl(compose, &["timeout"])?;
    docker::wait_for(
        "fake-pia observes >=2 bindPort timeouts",
        Duration::from_secs(30),
        || {
            let st = fake_pia_stats(compose)?;
            Ok(st.bind_port_timeouts >= s0.bind_port_timeouts + 2)
        },
    )?;
    let s_to = fake_pia_stats(compose)?;
    if s_to.get_sig_calls != s0.get_sig_calls {
        return Err(format!(
            "timeout triggered unexpected getSignature calls: before={} after={}",
            s0.get_sig_calls, s_to.get_sig_calls
        ));
    }
    wait_port_file(compose, Some(P2))?;
    check_pf_nft(compose, Some(P2))?;
    assert_wg_connect(compose, P2, true)?;

    // Restore Active for P2: bindPort recovers with the exact same signature and zero getSignature calls.
    ctl(compose, &["rotate", &P2.to_string()])?;
    docker::wait_for(
        "bindPort recovers with same signature after timeout",
        Duration::from_secs(30),
        || {
            let st = fake_pia_stats(compose)?;
            Ok(st.bind_port_ok > s_to.bind_port_ok)
        },
    )?;
    let s_rec = fake_pia_stats(compose)?;
    if s_rec.get_sig_calls != s0.get_sig_calls {
        return Err(format!(
            "timeout recovery triggered unexpected getSignature calls: before={} after={}",
            s0.get_sig_calls, s_rec.get_sig_calls
        ));
    }
    if s_rec.bind_port_matched <= s_to.bind_port_matched {
        return Err(format!(
            "recovered bindPort did not reuse P2 signature: before={} after={}",
            s_to.bind_port_matched, s_rec.bind_port_matched
        ));
    }
    let vpn_logs = compose.logs("vpn")?;
    if !vpn_logs.lines().any(|l| {
        l.contains("outage_transition ")
            && l.contains("\"trigger\":\"pf_transient\"")
            && l.contains("\"pf_lease\":\"kept\"")
            && l.contains("\"outcome\":\"recovered\"")
    }) {
        return Err(format!(
            "vpn logs missing expected redacted outage_transition recovery line:\n{vpn_logs}"
        ));
    }
    log("T18: timeout preserved P2 lease with zero getSignature calls and emitted outage_transition");

    // Transient HTTP 503 mode: also keeps same signature and P2 open.
    ctl(compose, &["fail-transient"])?;
    docker::wait_for(
        "fake-pia observes >=1 bindPort 503",
        Duration::from_secs(15),
        || {
            let st = fake_pia_stats(compose)?;
            Ok(st.bind_port_5xx > s_rec.bind_port_5xx)
        },
    )?;
    let s_503 = fake_pia_stats(compose)?;
    if s_503.get_sig_calls != s0.get_sig_calls {
        return Err(format!(
            "HTTP 503 triggered unexpected getSignature calls: before={} after={}",
            s0.get_sig_calls, s_503.get_sig_calls
        ));
    }
    wait_port_file(compose, Some(P2))?;
    check_pf_nft(compose, Some(P2))?;

    // Trigger FailAll (explicit 403 refusal) -> re-acquires via getSignature, refuses, removes port file and closes P2 on wg0.
    ctl(compose, &["fail-all"])?;
    wait_port_file(compose, None)?;
    check_pf_nft(compose, None)?;
    assert_wg_connect(compose, P2, false)?;
    let s_fail = fake_pia_stats(compose)?;
    if s_fail.get_sig_calls <= s_503.get_sig_calls {
        return Err(format!(
            "explicit FailAll refusal did not trigger getSignature re-acquire: before={} after={}",
            s_503.get_sig_calls, s_fail.get_sig_calls
        ));
    }
    log(&format!(
        "T18: FailAll removed port file and closed {P2} on wg0"
    ));

    let mac = window::mac_from_svc(compose, "capture")?;
    let endpoint: SocketAddrV4 = ENDPOINT
        .parse()
        .map_err(|e| format!("bad endpoint {ENDPOINT}: {e}"))?;
    let pkts = window::stop_capture_and_read_pcap(compose, "capture", "eth0.pcap")?;

    let dns_leaks = pcap::dns_ipv6_leaks_without_host_mld(&pkts, mac);
    if !dns_leaks.is_empty() {
        return Err(pcap::describe(
            "DNS/IPv6 leaks on eth0 during PIA run",
            &dns_leaks,
        ));
    }
    let post_boot_leaks = pcap::tunnel_leaks_except_arp(
        window::in_window(&pkts, post_boot_start, pkts.len()),
        mac,
        endpoint,
    );
    if !post_boot_leaks.is_empty() {
        return Err(pcap::describe(
            "outer eth0 leaks after PIA bootstrap completed",
            &post_boot_leaks,
        ));
    }

    let queries = window::check_dns_sources(&compose.logs("internet")?)?;
    if !queries
        .iter()
        .any(|(ip, n)| ip == VPN_SERVER_INET && n == "t18-up.example.test")
    {
        return Err(
            "post-bootstrap nslookup t18-up.example.test did not reach fakenet via VPN server"
                .to_string(),
        );
    }
    Ok(())
}

#[derive(Default)]
struct FakePiaStats {
    get_sig_calls: usize,
    bind_port_ok: usize,
    bind_port_timeouts: usize,
    bind_port_5xx: usize,
    bind_port_matched: usize,
}

fn fake_pia_stats(compose: &Compose) -> Result<FakePiaStats> {
    let out = compose.exec("fake-pia", &["fake-pia", "ctl", "stats"])?;
    if out.code != 0 {
        return Err(format!("fake-pia ctl stats failed: {}", out.stderr.trim()));
    }
    let mut stats = FakePiaStats::default();
    for line in out.stdout.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let n: usize = v
            .trim()
            .parse()
            .map_err(|e| format!("bad fake-pia stat {line:?}: {e}"))?;
        match k.trim() {
            "get_sig_calls" => stats.get_sig_calls = n,
            "bind_port_ok" => stats.bind_port_ok = n,
            "bind_port_timeouts" => stats.bind_port_timeouts = n,
            "bind_port_5xx" => stats.bind_port_5xx = n,
            "bind_port_matched" => stats.bind_port_matched = n,
            _ => {}
        }
    }
    Ok(stats)
}

fn ctl(compose: &Compose, args: &[&str]) -> Result<()> {
    let mut full = vec!["fake-pia", "ctl"];
    full.extend_from_slice(args);
    let out = compose.exec("fake-pia", &full)?;
    if out.code != 0 {
        return Err(format!(
            "fake-pia ctl {} failed: {}",
            args.join(" "),
            out.stderr.trim()
        ));
    }
    Ok(())
}

fn wait_port_file(compose: &Compose, expected: Option<u16>) -> Result<()> {
    let label = match expected {
        Some(p) => format!("{PORT_FILE} == {p}"),
        None => format!("{PORT_FILE} removed"),
    };
    docker::wait_for(&label, Duration::from_secs(20), || match expected {
        Some(p) => {
            let out = compose.exec("capture", &["cat", PORT_FILE])?;
            Ok(out.code == 0 && out.stdout.trim() == p.to_string())
        }
        None => {
            let out = compose.exec("capture", &["test", "!", "-e", PORT_FILE])?;
            Ok(out.code == 0)
        }
    })
}

fn check_pf_nft(compose: &Compose, active: Option<u16>) -> Result<()> {
    let nft = window::nft_list(compose, "capture")?;
    let input = window::chain_block(&nft, "input")?;
    if nft.contains(" 443 ") || nft.contains(" 1337 ") {
        return Err(format!(
            "runtime nft unexpectedly retains bootstrap ports 443/1337:\n{nft}"
        ));
    }
    if nft.lines().any(|l| l.contains("wg0") && l.contains("9091")) {
        return Err(format!("nft unexpectedly mentions 9091 on wg0:\n{nft}"));
    }
    match active {
        Some(port) => {
            let tcp_rule = format!("iifname \"wg0\" meta nfproto ipv4 tcp dport {port} accept");
            let udp_rule = format!("iifname \"wg0\" meta nfproto ipv4 udp dport {port} accept");
            if !input.contains(&tcp_rule) || !input.contains(&udp_rule) {
                return Err(format!(
                    "input chain missing PF tcp/udp accept for {port}:\n{input}"
                ));
            }
            let stale = if port == P1 { P2 } else { P1 }.to_string();
            if input.contains(&stale) {
                return Err(format!(
                    "input chain still contains stale PF port {stale}:\n{input}"
                ));
            }
        }
        None => {
            for port in [P1, P2] {
                if input.contains(&port.to_string()) {
                    return Err(format!(
                        "input chain still contains closed PF port {port}:\n{input}"
                    ));
                }
            }
        }
    }
    Ok(())
}

fn assert_wg_connect(compose: &Compose, port: u16, expect_open: bool) -> Result<()> {
    let out = compose.exec(
        "vpn-server",
        &["nc", "-z", "-w", "3", "10.233.0.2", &port.to_string()],
    )?;
    if expect_open && out.code != 0 {
        return Err(format!(
            "vpn-server could not connect to 10.233.0.2:{port} over wg0"
        ));
    }
    if !expect_open && out.code == 0 {
        return Err(format!(
            "vpn-server unexpectedly connected to 10.233.0.2:{port} over wg0"
        ));
    }
    Ok(())
}
