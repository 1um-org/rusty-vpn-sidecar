//! S2 spike: configure a kernel WireGuard tunnel over netlink, no wg/ip binaries.
//! Env: WG_PRIVATE_KEY, WG_PEER_PUBLIC_KEY, WG_ENDPOINT (ip:port), WG_ADDRESS (ip/prefix),
//! WG_PEER_IP (tunnel address of peer, for the endpoint-route check only).
//! Stays alive after setup and prints the peer's last handshake every 2s (test evidence).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use futures::TryStreamExt;
use rtnetlink::packet_route::rule::RuleAction;
use rtnetlink::{new_connection, LinkUnspec, LinkWireguard, RouteMessageBuilder};
use wireguard_uapi::linux::set::{AllowedIp, Device, Peer};
use wireguard_uapi::{DeviceInterface, WgSocket};

const IFACE: &str = "wg0";

fn key32(env: &str) -> [u8; 32] {
    let v = std::env::var(env).unwrap_or_else(|_| panic!("{env} not set"));
    let b = base64::engine::general_purpose::STANDARD
        .decode(v.trim())
        .unwrap_or_else(|e| panic!("{env}: bad base64: {e}"));
    b.try_into().unwrap_or_else(|_| panic!("{env}: not 32 bytes"))
}

fn fail(stage: &str, e: impl std::fmt::Display) -> ! {
    eprintln!("FAIL {stage}: {e}");
    std::process::exit(1)
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let priv_key = key32("WG_PRIVATE_KEY");
    let peer_pub = key32("WG_PEER_PUBLIC_KEY");
    let endpoint: SocketAddr = std::env::var("WG_ENDPOINT").unwrap().parse().unwrap();
    let address: (IpAddr, u8) = {
        let s = std::env::var("WG_ADDRESS").unwrap();
        let (ip, p) = s.split_once('/').unwrap();
        (ip.parse().unwrap(), p.parse().unwrap())
    };

    let (conn, handle, _) = new_connection().unwrap_or_else(|e| fail("netlink connect", e));
    tokio::spawn(conn);

    // 1. Original default gateway (read from the kernel, before any change).
    let routes: Vec<_> = handle
        .route()
        .get(RouteMessageBuilder::<Ipv4Addr>::new().build())
        .execute()
        .try_collect()
        .await
        .unwrap_or_else(|e| fail("route dump", e));
    let gw: Ipv4Addr = routes
        .iter()
        .filter(|r| r.header.destination_prefix_length == 0)
        .find_map(|r| {
            r.attributes.iter().find_map(|a| match a {
                rtnetlink::packet_route::route::RouteAttribute::Gateway(
                    rtnetlink::packet_route::route::RouteAddress::Inet(g),
                ) => Some(*g),
                _ => None,
            })
        })
        .unwrap_or_else(|| fail("default gateway", "none found"));
    println!("original default gateway: {gw}");

    // 2. Create the wireguard link.
    handle
        .link()
        .add(LinkWireguard::new(IFACE).build())
        .execute()
        .await
        .unwrap_or_else(|e| fail("create wg0", e));

    let idx = handle
        .link()
        .get()
        .match_name(IFACE.to_string())
        .execute()
        .try_next()
        .await
        .unwrap_or_else(|e| fail("get wg0", e))
        .unwrap_or_else(|| fail("get wg0", "not found"))
        .header
        .index;

    // 3. WireGuard config over generic netlink (private key, peer, endpoint, allowed-ips, keepalive).
    let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    let allowed_vec = vec![AllowedIp { ipaddr: &any, cidr_mask: Some(0) }];
    let peer = Peer::from_public_key(&peer_pub)
        .endpoint(&endpoint)
        .persistent_keepalive_interval(25)
        .allowed_ips(allowed_vec);
    let mut wg = WgSocket::connect().unwrap_or_else(|e| fail("wg connect", e));
    wg.set_device(
        Device::from_ifname(IFACE)
            .private_key(&priv_key)
            .peers(vec![peer]),
    )
    .unwrap_or_else(|e| fail("set wg device", e));
    println!("wireguard config applied");

    // 4. Address and link up.
    handle
        .address()
        .add(idx, address.0, address.1)
        .execute()
        .await
        .unwrap_or_else(|e| fail("address add", e));
    handle
        .link()
        .set(LinkUnspec::new_with_index(idx).up().build())
        .execute()
        .await
        .unwrap_or_else(|e| fail("link up", e));

    // 5. Route to endpoint via original gateway (keeps handshake packets off the tunnel).
    let IpAddr::V4(ep4) = endpoint.ip() else { fail("endpoint", "v6 not supported") };
    let r = RouteMessageBuilder::<Ipv4Addr>::new()
        .destination_prefix(ep4, 32)
        .gateway(gw)
        .build();
    handle.route().add(r).execute().await.unwrap_or_else(|e| fail("endpoint route", e));

    // 6. Default route via wg0 (replace the original default).
    let d = RouteMessageBuilder::<Ipv4Addr>::new().output_interface(idx).build();
    handle
        .route()
        .add(d)
        .replace()
        .execute()
        .await
        .unwrap_or_else(|e| fail("default route", e));

    // 7. Policy rule: endpoint destination always uses the main table (priority 100).
    handle
        .rule()
        .add()
        .v4()
        .destination_prefix(ep4, 32)
        .action(RuleAction::ToTable)
        .table_id(254)
        .priority(100)
        .execute()
        .await
        .unwrap_or_else(|e| fail("ip rule", e));
    println!("routes and rule installed; staying up");

    // 8. Report last handshake forever (kept alive for inspection).
    loop {
        let dev = wg
            .get_device(DeviceInterface::from_name(IFACE))
            .unwrap_or_else(|e| fail("get device", e));
        for p in &dev.peers {
            let hs = p.last_handshake_time;
            println!("peer endpoint={:?} tx={} rx={} allowed={:?}", p.endpoint, p.tx_bytes, p.rx_bytes,
                p.allowed_ips.iter().map(|a| format!("{}/{}", a.ipaddr, a.cidr_mask)).collect::<Vec<_>>());
            let ago = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .checked_sub(hs)
                .unwrap_or_default();
            if hs.is_zero() {
                println!("last handshake: never");
            } else {
                println!("last handshake: {} (unix), {}s ago", hs.as_secs(), ago.as_secs());
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}
