//! Privileged integration test for the kernel WireGuard tunnel.
//! Run with: cargo run -p priv-runner --locked -- tunnel

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, SystemTime};

use base64::Engine;
use rtnetlink::RouteMessageBuilder;
use vpn_sidecar::config::{Interface, IpCidr, Key, Peer, WgConfig};
use vpn_sidecar::net::{self, Nl};
use vpn_sidecar::tunnel::kernel::WG_FWMARK;
use vpn_sidecar::tunnel::{HandshakeStatus, KernelTunnel};

const IFACE: &str = "sbwg-test";

fn key_file(dir: &str, name: &str) -> Key {
    let path = format!("{dir}/{name}");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .unwrap_or_else(|e| panic!("{path}: bad base64: {e}"));
    Key(bytes
        .try_into()
        .unwrap_or_else(|_| panic!("{path}: not 32 bytes")))
}

fn build_cfg() -> WgConfig {
    let dir = std::env::var("SB_KEYS_DIR").expect("SB_KEYS_DIR not set");
    let endpoint: SocketAddr = std::env::var("SB_PEER_ENDPOINT")
        .expect("SB_PEER_ENDPOINT not set")
        .parse()
        .expect("SB_PEER_ENDPOINT is not ip:port");
    WgConfig {
        interface: Interface {
            private_key: key_file(&dir, "client.key"),
            addresses: vec![IpCidr {
                addr: Ipv4Addr::new(10, 233, 0, 2).into(),
                prefix: 32,
            }],
            dns: vec![],
            mtu: None,
        },
        peer: Peer {
            public_key: key_file(&dir, "server.pub"),
            preshared_key: None,
            endpoint,
            allowed_ips: vec![IpCidr {
                addr: Ipv4Addr::UNSPECIFIED.into(),
                prefix: 0,
            }],
            persistent_keepalive: Some(1),
        },
    }
}

async fn link_exists() -> bool {
    let nl = Nl::connect().expect("netlink connect");
    nl.link_index(IFACE).await.is_ok_and(|o| o.is_some())
}

/// Assigns `10.233.0.2/32` on `sbwg-test` and adds a /32 route to the tunnel
/// peer's inner address so probe datagrams trigger a WireGuard handshake.
async fn setup_probe_route(cfg: &WgConfig) {
    let nl = Nl::connect().expect("netlink connect");
    let h = nl.handle();
    net::add_addresses(h, IFACE, &cfg.interface.addresses)
        .await
        .expect("add tunnel address");
    let idx = nl.require_link_index(IFACE).await.expect("get link");
    assert_eq!(
        net::ipv4_addresses(h, idx).await.expect("ipv4_addresses"),
        vec![(Ipv4Addr::new(10, 233, 0, 2), 32)]
    );
    let route = RouteMessageBuilder::<Ipv4Addr>::new()
        .destination_prefix(Ipv4Addr::new(10, 233, 0, 1), 32)
        .output_interface(idx)
        .build();
    h.route()
        .add(route)
        .replace()
        .execute()
        .await
        .expect("add route");
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "needs a privileged Linux container: cargo run -p priv-runner --locked -- tunnel"]
async fn kernel_tunnel_handshakes_and_tears_down() {
    let cfg = build_cfg();
    let mut tunnel = KernelTunnel::new(IFACE);

    tunnel.up(&cfg).await.expect("first up");
    tunnel.up(&cfg).await.expect("second up must be idempotent");
    assert!(link_exists().await, "link {IFACE} should exist after up");
    assert_eq!(
        tunnel.fwmark().await.expect("fwmark after up"),
        Some(WG_FWMARK),
        "kernel WireGuard fwmark must be 0x{WG_FWMARK:x}"
    );

    tunnel.reapply(&cfg).await.expect("reapply");
    assert_eq!(
        tunnel.fwmark().await.expect("fwmark after reapply"),
        Some(WG_FWMARK),
        "kernel WireGuard fwmark must remain 0x{WG_FWMARK:x} after reapply"
    );

    setup_probe_route(&cfg).await;

    let sock = UdpSocket::bind("10.233.0.2:0").expect("bind probe udp");
    let mut handshake = None;
    for _ in 0..40 {
        let _ = sock.send_to(b"sb-handshake-probe", "10.233.0.1:9");
        if let Some(t) = tunnel.last_handshake().await.expect("last_handshake") {
            handshake = Some(t);
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let handshake = handshake.expect("no handshake within 20s");
    assert_eq!(
        tunnel
            .handshake_status()
            .await
            .expect("handshake_status after handshake"),
        HandshakeStatus::At(handshake)
    );
    let age = SystemTime::now()
        .duration_since(handshake)
        .expect("handshake time is in the future");
    assert!(age < Duration::from_secs(30), "handshake is {age:?} old");

    // Verify interface byte counters are readable and survive KernelTunnel::reapply
    // (peer transfer counters reset on ReplacePeers, whereas interface counters persist).
    let before_reapply = vpn_sidecar::telemetry::read_interface_counters(IFACE)
        .expect("wg0 interface counters readable while link is up");
    assert!(
        before_reapply.tx_bytes > 0,
        "expected non-zero tx_bytes after handshake/probe: {before_reapply:?}"
    );
    tunnel
        .reapply(&cfg)
        .await
        .expect("reapply preserves counters");
    let after_reapply = vpn_sidecar::telemetry::read_interface_counters(IFACE)
        .expect("wg0 interface counters readable after reapply");
    assert!(
        after_reapply.tx_bytes >= before_reapply.tx_bytes
            && after_reapply.rx_bytes >= before_reapply.rx_bytes,
        "interface counters regressed across reapply: before={before_reapply:?} after={after_reapply:?}"
    );

    tunnel.down().await.expect("first down");
    assert!(
        !link_exists().await,
        "link {IFACE} should be gone after down"
    );
    tunnel.down().await.expect("second down must be Ok");
    assert_eq!(
        tunnel
            .last_handshake()
            .await
            .expect("last_handshake after down"),
        None
    );
    assert_eq!(
        tunnel
            .handshake_status()
            .await
            .expect("handshake_status after down"),
        HandshakeStatus::Missing
    );
}
