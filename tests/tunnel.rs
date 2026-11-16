//! Privileged integration test for the kernel WireGuard tunnel.
//! Run with: cargo run -p priv-runner --locked -- tunnel

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, SystemTime};

use base64::Engine;
use futures::TryStreamExt;
use rtnetlink::RouteMessageBuilder;
use vpn_sidecar::config::{IpCidr, Interface, Key, Peer, WgConfig};
use vpn_sidecar::tunnel::{KernelTunnel, Tunnel};

const IFACE: &str = "sbwg-test";

fn key_file(dir: &str, name: &str) -> Key {
    let path = format!("{dir}/{name}");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .unwrap_or_else(|e| panic!("{path}: bad base64: {e}"));
    Key(bytes.try_into().unwrap_or_else(|_| panic!("{path}: not 32 bytes")))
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
            addresses: vec![IpCidr { addr: Ipv4Addr::new(10, 233, 0, 2).into(), prefix: 32 }],
            dns: vec![],
            mtu: None,
        },
        peer: Peer {
            public_key: key_file(&dir, "server.pub"),
            preshared_key: None,
            endpoint,
            allowed_ips: vec![IpCidr { addr: Ipv4Addr::UNSPECIFIED.into(), prefix: 0 }],
            persistent_keepalive: Some(1),
        },
    }
}

async fn link_exists() -> bool {
    let (conn, handle, _) = rtnetlink::new_connection().expect("netlink connect");
    let task = tokio::spawn(conn);
    let found = handle
        .link()
        .get()
        .match_name(IFACE.to_string())
        .execute()
        .try_next()
        .await
        .map(|m| m.is_some())
        .unwrap_or(false);
    task.abort();
    found
}

/// Adds a /32 route to the tunnel peer's inner address and sends one datagram,
/// so the kernel has traffic to trigger a handshake with.
async fn provoke_handshake() {
    let (conn, handle, _) = rtnetlink::new_connection().expect("netlink connect");
    let task = tokio::spawn(conn);
    let idx = handle
        .link()
        .get()
        .match_name(IFACE.to_string())
        .execute()
        .try_next()
        .await
        .expect("get link")
        .expect("link missing")
        .header
        .index;
    let route = RouteMessageBuilder::<Ipv4Addr>::new()
        .destination_prefix(Ipv4Addr::new(10, 233, 0, 1), 32)
        .output_interface(idx)
        .build();
    handle.route().add(route).replace().execute().await.expect("add route");
    task.abort();

    let sock = UdpSocket::bind("0.0.0.0:0").expect("bind udp");
    let _ = sock.send_to(b"sb-handshake-probe", "10.233.0.1:9");
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "needs a privileged Linux container: cargo run -p priv-runner --locked -- tunnel"]
async fn kernel_tunnel_handshakes_and_tears_down() {
    let cfg = build_cfg();
    let mut tunnel = KernelTunnel::new(IFACE);

    tunnel.up(&cfg).await.expect("first up");
    tunnel.up(&cfg).await.expect("second up must be idempotent");
    assert!(link_exists().await, "link {IFACE} should exist after up");

    provoke_handshake().await;

    let mut handshake = None;
    for _ in 0..40 {
        if let Some(t) = tunnel.last_handshake().await.expect("last_handshake") {
            handshake = Some(t);
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let handshake = handshake.expect("no handshake within 20s");
    let age = SystemTime::now()
        .duration_since(handshake)
        .expect("handshake time is in the future");
    assert!(age < Duration::from_secs(30), "handshake is {age:?} old");

    tunnel.down().await.expect("first down");
    assert!(!link_exists().await, "link {IFACE} should be gone after down");
    tunnel.down().await.expect("second down must be Ok");
    assert_eq!(tunnel.last_handshake().await.expect("last_handshake after down"), None);
}
