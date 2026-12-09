//! Firewall integration tests. They change the network namespace they run in,
//! so privileged tests are `#[ignore]` and run in a container with NET_ADMIN:
//!
//! cargo run -p priv-runner --locked -- firewall

#![cfg(target_os = "linux")]

mod common;

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;

use common::{
    expected_bootstrap_ruleset, expected_drop_all_ruleset, expected_runtime_ruleset,
    expected_serverlist_bootstrap_ruleset,
};
use vpn_sidecar::env::{Ipv4Cidr, MAX_RPC_CIDRS, MAX_RPC_PORTS};
use vpn_sidecar::firewall::{
    apply_bootstrap, apply_drop_all, apply_runtime, apply_serverlist_bootstrap,
    RuntimeFirewallConfig, TABLE,
};
use vpn_sidecar::net::{self, Nl};
use vpn_sidecar::startup::{startup, LinuxSteps};

/// The tests share one kernel firewall table, so they must not run concurrently.
static LOCK: Mutex<()> = Mutex::new(());

/// Test-only: read the live `vpn_sidecar` table with the `nft` binary.
fn table_listing() -> String {
    let out = Command::new("nft")
        .args(["list", "table", "inet", TABLE])
        .output()
        .expect("run nft (test-only)");
    assert!(
        out.status.success(),
        "nft list table inet {TABLE} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("utf8")
}

fn sample_runtime_cfg(outer_iface: &str, forwarded_port: Option<u16>) -> RuntimeFirewallConfig {
    RuntimeFirewallConfig {
        outer_iface: outer_iface.to_string(),
        endpoint_ip: Ipv4Addr::new(10, 9, 9, 9),
        endpoint_port: 51820,
        wg_fwmark: 0xca6c,
        rpc_ports: vec![9091],
        rpc_allow_cidrs: vec![
            Ipv4Cidr {
                addr: Ipv4Addr::new(10, 0, 0, 0),
                prefix: 8,
            },
            Ipv4Cidr {
                addr: Ipv4Addr::new(192, 168, 1, 5),
                prefix: 32,
            },
        ],
        forwarded_port,
    }
}

fn detect_outer_iface() -> String {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    rt.block_on(async {
        let nl = Nl::connect().expect("netlink connect");
        let gw = net::default_gateway_v4(nl.handle())
            .await
            .expect("default_gateway_v4")
            .expect("missing IPv4 default gateway");
        nl.link_name_by_index(gw.oif)
            .await
            .expect("link_name_by_index")
            .expect("outer iface missing")
    })
}

fn set_so_mark(sock: &UdpSocket, mark: u32) {
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            (&mark as *const u32).cast::<libc::c_void>(),
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    assert_eq!(
        rc,
        0,
        "setsockopt SO_MARK failed: {}",
        std::io::Error::last_os_error()
    );
}

#[test]
#[ignore = "needs NET_ADMIN container"]
fn atomic_transitions_drop_all_bootstrap_and_runtime() {
    let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());

    // drop_all twice
    apply_drop_all().expect("first drop-all");
    apply_drop_all().expect("second drop-all");
    assert_eq!(table_listing(), expected_drop_all_ruleset());

    // bootstrap on custom outer interface with duplicate target deduplicated
    let targets = [
        (Ipv4Addr::new(198, 51, 100, 10), 443),
        (Ipv4Addr::new(198, 51, 100, 10), 443),
        (Ipv4Addr::new(198, 51, 100, 11), 8443),
    ];
    apply_bootstrap("ens3", &targets).expect("bootstrap");
    let boot_out = table_listing();
    assert_eq!(boot_out, expected_bootstrap_ruleset("ens3", &targets));
    assert!(!boot_out.contains("wg0"), "bootstrap must not allow wg0");
    assert!(!boot_out.contains("9091"), "bootstrap must not allow RPC");
    assert!(!boot_out.contains("udp"), "bootstrap must not allow UDP");

    // PIA_REGION: DNS-only, then HTTPS-only to the server list, then bootstrap
    let dns = [Ipv4Addr::new(192, 0, 2, 53), Ipv4Addr::new(192, 0, 2, 53)];
    apply_serverlist_bootstrap("ens3", &dns, &[]).expect("serverlist dns");
    let dns_out = table_listing();
    assert_eq!(
        dns_out,
        expected_serverlist_bootstrap_ruleset("ens3", &dns, &[])
    );
    assert!(dns_out.contains("udp dport 53 accept"));
    assert!(!dns_out.contains("tcp"), "DNS step must not allow TCP");
    let list = [Ipv4Addr::new(198, 51, 100, 20)];
    apply_serverlist_bootstrap("ens3", &[], &list).expect("serverlist https");
    let list_out = table_listing();
    assert_eq!(
        list_out,
        expected_serverlist_bootstrap_ruleset("ens3", &[], &list)
    );
    assert!(!list_out.contains("udp"), "HTTPS step must not allow UDP");
    apply_bootstrap("ens3", &targets).expect("bootstrap after serverlist");
    assert_eq!(
        table_listing(),
        expected_bootstrap_ruleset("ens3", &targets)
    );

    // runtime without forwarded_port
    let cfg_no_pf = sample_runtime_cfg("ens3", None);
    apply_runtime(&cfg_no_pf).expect("runtime without pf");
    let rt_out = table_listing();
    assert_eq!(rt_out, expected_runtime_ruleset(&cfg_no_pf));
    assert!(!rt_out.contains("198.51.100"), "bootstrap rules leaked");

    // runtime with forwarded_port
    let cfg_pf = sample_runtime_cfg("ens3", Some(51413));
    apply_runtime(&cfg_pf).expect("runtime with pf");
    let pf_out = table_listing();
    assert_eq!(pf_out, expected_runtime_ruleset(&cfg_pf));
    assert!(pf_out.contains("tcp dport 51413 accept"));
    assert!(pf_out.contains("udp dport 51413 accept"));

    // back to drop_all atomically clears runtime rules
    apply_drop_all().expect("restore drop-all");
    assert_eq!(table_listing(), expected_drop_all_ruleset());
}

#[test]
#[ignore = "needs NET_ADMIN container"]
fn runtime_ruleset_enforces_hardening_invariants_and_max_limits() {
    let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());

    let cfg = sample_runtime_cfg("enp1s0", Some(51413));
    apply_runtime(&cfg).expect("apply hardened runtime");
    let out = table_listing();
    assert_eq!(out, expected_runtime_ruleset(&cfg));

    // Security invariants visible in kernel ruleset:
    assert!(
        out.contains("chain forward {\n\t\ttype filter hook forward priority filter; policy drop;")
    );
    assert!(out.contains("ct state invalid drop"));
    assert!(out.contains("meta nfproto ipv6 drop"));
    assert!(out.contains("ip saddr 127.0.0.11 drop"));
    assert!(out.contains("ip daddr 127.0.0.11 drop"));
    assert!(out.contains("meta mark 0x0000ca6c"));
    assert!(out.contains("iifname \"enp1s0\""));
    assert!(out.contains("ip saddr 10.0.0.0/8"));
    assert!(out.contains("ip saddr 192.168.1.5 tcp dport 9091 accept"));
    assert!(
        !out.contains("eth0"),
        "hardcoded eth0 must not appear: {out}"
    );

    // wg0 must NEVER have an unconditional accept or permit 9091
    for line in out.lines() {
        let t = line.trim();
        assert_ne!(
            t, "iifname \"wg0\" accept",
            "unconditional wg0 accept: {out}"
        );
        if t.contains("iifname \"wg0\"") {
            assert!(!t.contains("9091"), "wg0 must never permit 9091: {t}");
        }
    }

    // Max capacity batch: 8 RPC ports x 16 CIDRs = 256 RPC rules + baseline/tunnel rules
    let max_cfg = RuntimeFirewallConfig {
        outer_iface: "enp1s0".into(),
        endpoint_ip: Ipv4Addr::new(10, 9, 9, 9),
        endpoint_port: 51820,
        wg_fwmark: 0xca6c,
        rpc_ports: (9001..=9008).collect(),
        rpc_allow_cidrs: (0..16)
            .map(|i| Ipv4Cidr {
                addr: Ipv4Addr::new(10, i, 0, 0),
                prefix: 16,
            })
            .collect(),
        forwarded_port: Some(51413),
    };
    assert_eq!(max_cfg.rpc_ports.len(), MAX_RPC_PORTS);
    assert_eq!(max_cfg.rpc_allow_cidrs.len(), MAX_RPC_CIDRS);
    apply_runtime(&max_cfg).expect("max-capacity runtime ruleset");
    assert_eq!(table_listing(), expected_runtime_ruleset(&max_cfg));
}

#[test]
#[ignore = "needs NET_ADMIN container"]
fn live_kernel_packet_enforcement() {
    let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let outer_iface = detect_outer_iface();

    let cfg = sample_runtime_cfg(&outer_iface, None);
    apply_runtime(&cfg).expect("apply runtime");

    // 1. Unmarked UDP to VPN endpoint fails with EPERM.
    let unmarked = UdpSocket::bind("0.0.0.0:0").expect("bind unmarked udp");
    let err = unmarked
        .send_to(
            b"unmarked-leak",
            SocketAddr::from((cfg.endpoint_ip, cfg.endpoint_port)),
        )
        .expect_err("unmarked UDP to endpoint must fail");
    assert_eq!(err.raw_os_error(), Some(libc::EPERM), "got {err:?}");

    // 2. SO_MARK UDP to VPN endpoint passes the output firewall rule.
    let marked = UdpSocket::bind("0.0.0.0:0").expect("bind marked udp");
    set_so_mark(&marked, cfg.wg_fwmark);
    let sent = marked
        .send_to(
            b"wg-marked",
            SocketAddr::from((cfg.endpoint_ip, cfg.endpoint_port)),
        )
        .expect("marked UDP to endpoint must pass output rule");
    assert_eq!(sent, 9);

    // 3. SO_MARK UDP to wrong port or wrong IP is still dropped (EPERM).
    let wrong_port_err = marked
        .send_to(
            b"wrong-port",
            SocketAddr::from((cfg.endpoint_ip, cfg.endpoint_port + 1)),
        )
        .expect_err("marked UDP to wrong port must fail");
    assert_eq!(wrong_port_err.raw_os_error(), Some(libc::EPERM));
    let wrong_ip_err = marked
        .send_to(
            b"wrong-ip",
            SocketAddr::from((Ipv4Addr::new(10, 9, 9, 8), cfg.endpoint_port)),
        )
        .expect_err("marked UDP to wrong IP must fail");
    assert_eq!(wrong_ip_err.raw_os_error(), Some(libc::EPERM));

    // 4. Docker embedded DNS 127.0.0.11 UDP fails with EPERM, and TCP is blocked even with a live listener.
    let dns_udp_err = unmarked
        .send_to(b"dns", SocketAddr::from((Ipv4Addr::new(127, 0, 0, 11), 53)))
        .expect_err("UDP to 127.0.0.11 must fail");
    assert_eq!(
        dns_udp_err.raw_os_error(),
        Some(libc::EPERM),
        "got {dns_udp_err:?}"
    );

    let dns_tcp_srv = TcpListener::bind("127.0.0.11:0").expect("bind 127.0.0.11 listener");
    let dns_tcp_addr = dns_tcp_srv.local_addr().unwrap();
    let dns_tcp_err = TcpStream::connect_timeout(&dns_tcp_addr, Duration::from_millis(250))
        .expect_err("TCP to 127.0.0.11 must be blocked");
    assert!(
        dns_tcp_err.raw_os_error() == Some(libc::EPERM)
            || dns_tcp_err.kind() == ErrorKind::TimedOut,
        "unexpected TCP 127.0.0.11 error: {dns_tcp_err:?}"
    );

    // 5. Ordinary loopback 127.0.0.1 still works (UDP and TCP).
    let lo_srv = UdpSocket::bind("127.0.0.1:0").expect("bind lo udp listener");
    let lo_addr = lo_srv.local_addr().unwrap();
    let lo_cli = UdpSocket::bind("127.0.0.1:0").expect("bind lo udp client");
    lo_cli
        .send_to(b"ok", lo_addr)
        .expect("loopback 127.0.0.1 UDP must work");
    let mut buf = [0u8; 8];
    let (n, _) = lo_srv.recv_from(&mut buf).expect("recv lo");
    assert_eq!(&buf[..n], b"ok");
    let lo_tcp_srv = TcpListener::bind("127.0.0.1:0").expect("bind lo tcp listener");
    let _lo_tcp_cli = TcpStream::connect_timeout(
        &lo_tcp_srv.local_addr().unwrap(),
        Duration::from_millis(250),
    )
    .expect("loopback 127.0.0.1 TCP must work");

    // 6. IPv6 [::1] fails (EPERM if IPv6 enabled on lo, or unreachable/EADDRNOTAVAIL if disabled).
    if let Ok(v6) = UdpSocket::bind("[::]:0") {
        let v6_err = v6
            .send_to(b"v6", "[::1]:53")
            .expect_err("IPv6 UDP to [::1] must fail");
        assert!(
            matches!(
                v6_err.raw_os_error(),
                Some(libc::EPERM | libc::ENETUNREACH | libc::EADDRNOTAVAIL)
            ),
            "unexpected IPv6 UDP error: {v6_err:?}"
        );
    }
    let v6_tcp =
        TcpStream::connect_timeout(&"[::1]:53".parse().unwrap(), Duration::from_millis(250));
    assert!(v6_tcp.is_err(), "IPv6 TCP to [::1] must fail");

    // 7. Non-tunnel ping is dropped.
    let status = Command::new("ping")
        .args(["-c1", "-W1", "10.9.9.8"])
        .status()
        .expect("run ping (test-only)");
    assert!(!status.success(), "ping to 10.9.9.8 should be dropped");

    // 8. Bootstrap mode also blocks UDP with SO_MARK and 127.0.0.11.
    apply_bootstrap(&outer_iface, &[(Ipv4Addr::new(10, 9, 9, 9), 443)]).expect("bootstrap");
    let boot_udp_err = marked
        .send_to(
            b"no-udp",
            SocketAddr::from((cfg.endpoint_ip, cfg.endpoint_port)),
        )
        .expect_err("bootstrap must block UDP even with mark");
    assert_eq!(boot_udp_err.raw_os_error(), Some(libc::EPERM));
    let boot_dns_err = unmarked
        .send_to(b"dns", SocketAddr::from((Ipv4Addr::new(127, 0, 0, 11), 53)))
        .expect_err("bootstrap must block 127.0.0.11");
    assert_eq!(boot_dns_err.raw_os_error(), Some(libc::EPERM));
}

#[test]
#[ignore = "needs NET_ADMIN container"]
fn malformed_config_leaves_drop_all_in_place() {
    let _g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let path = std::env::temp_dir().join(format!("vpn-sidecar-bad-{}.conf", std::process::id()));
    std::fs::write(&path, "[Interface]\nnonsense").expect("write malformed config");
    let mut steps = LinuxSteps::new(path.clone());
    let mut log = |_: &str| {};
    let res = rt.block_on(startup(&mut steps, &mut log));
    let _ = std::fs::remove_file(&path);
    assert!(res.is_err(), "malformed config must fail startup");
    assert_eq!(table_listing(), expected_drop_all_ruleset());
}

#[test]
fn expected_drop_all_ruleset_format() {
    let want = "table inet vpn_sidecar {\n\
\tchain forward {\n\
\t\ttype filter hook forward priority filter; policy drop;\n\
\t\tct state invalid drop\n\
\t\tmeta nfproto ipv6 drop\n\
\t}\n\n\
\tchain input {\n\
\t\ttype filter hook input priority filter; policy drop;\n\
\t\tct state invalid drop\n\
\t\tmeta nfproto ipv6 drop\n\
\t\tip saddr 127.0.0.11 drop\n\
\t\tip daddr 127.0.0.11 drop\n\
\t\tiifname \"lo\" accept\n\
\t}\n\n\
\tchain output {\n\
\t\ttype filter hook output priority filter; policy drop;\n\
\t\tct state invalid drop\n\
\t\tmeta nfproto ipv6 drop\n\
\t\tip daddr 127.0.0.11 drop\n\
\t\tip saddr 127.0.0.11 drop\n\
\t\toifname \"lo\" accept\n\
\t}\n\
}\n";
    assert_eq!(expected_drop_all_ruleset(), want);
}

#[test]
fn expected_bootstrap_ruleset_dedups_targets() {
    let s = expected_bootstrap_ruleset(
        "ens3",
        &[
            (Ipv4Addr::new(198, 51, 100, 10), 443),
            (Ipv4Addr::new(198, 51, 100, 10), 443),
        ],
    );
    assert_eq!(s.matches("tcp dport 443 accept").count(), 1);
    assert!(s.contains(
        "iifname \"ens3\" ip saddr 198.51.100.10 tcp sport 443 ct state established,related accept"
    ));
    assert!(s.contains("oifname \"ens3\" ip daddr 198.51.100.10 tcp dport 443 accept"));
}

#[test]
fn expected_serverlist_bootstrap_ruleset_has_udp53_and_tcp443_only() {
    let s = expected_serverlist_bootstrap_ruleset(
        "ens3",
        &[Ipv4Addr::new(192, 0, 2, 53)],
        &[Ipv4Addr::new(198, 51, 100, 20)],
    );
    assert!(s.contains(
        "iifname \"ens3\" ip saddr 192.0.2.53 udp sport 53 ct state established,related accept"
    ));
    assert!(s.contains("oifname \"ens3\" ip daddr 192.0.2.53 udp dport 53 accept"));
    assert!(s.contains("oifname \"ens3\" ip daddr 198.51.100.20 tcp dport 443 accept"));
    assert_eq!(s.matches("\"ens3\"").count(), 4);
}

#[test]
fn expected_runtime_ruleset_with_and_without_forwarded_port() {
    let no_pf = sample_runtime_cfg("ens3", None);
    let s_no_pf = expected_runtime_ruleset(&no_pf);
    assert!(
        s_no_pf.contains("iifname \"wg0\" meta nfproto ipv4 ct state established,related accept")
    );
    assert!(s_no_pf.contains(
        "oifname \"ens3\" meta mark 0x0000ca6c ip daddr 10.9.9.9 udp dport 51820 accept"
    ));
    assert!(s_no_pf.contains("iifname \"ens3\" ip saddr 10.0.0.0/8 tcp dport 9091 accept"));
    assert!(s_no_pf.contains("iifname \"ens3\" ip saddr 192.168.1.5 tcp dport 9091 accept"));
    assert!(!s_no_pf.contains("51413"));

    let with_pf = sample_runtime_cfg("ens3", Some(51413));
    let s_pf = expected_runtime_ruleset(&with_pf);
    assert!(s_pf.contains("iifname \"wg0\" meta nfproto ipv4 tcp dport 51413 accept"));
    assert!(s_pf.contains("iifname \"wg0\" meta nfproto ipv4 udp dport 51413 accept"));
}
