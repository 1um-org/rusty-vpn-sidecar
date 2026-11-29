//! Privileged tests for src/net. Run inside a container whose eth0 is on a
//! docker network (run with `cargo run -p priv-runner --locked -- net`).

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::MetadataExt;
use std::time::Duration;

use futures::TryStreamExt;
use rtnetlink::packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourMessage, NeighbourState,
};
use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute, RouteMessage, RouteScope};
use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute, RuleMessage};
use rtnetlink::packet_route::AddressFamily;
use rtnetlink::{LinkUnspec, LinkWireguard, RouteMessageBuilder};
use vpn_sidecar::config::IpCidr;
use vpn_sidecar::net::{self, Gateway, Nl, REPLY_RULE_PRIORITY, REPLY_TABLE};

const WG: &str = "wgnet0";

async fn setup() -> (Nl, u32, u32) {
    let nl = Nl::connect().expect("netlink");
    let h = nl.handle();
    let _ = h.link().add(LinkWireguard::new(WG).build()).execute().await;
    let wg = nl.require_link_index(WG).await.expect("wgnet0");
    h.link()
        .set(LinkUnspec::new_with_index(wg).up().build())
        .execute()
        .await
        .unwrap();
    let eth0 = nl.require_link_index("eth0").await.expect("eth0");
    (nl, wg, eth0)
}

fn route_table(r: &RouteMessage) -> u32 {
    r.attributes
        .iter()
        .find_map(|a| match a {
            RouteAttribute::Table(t) => Some(*t),
            _ => None,
        })
        .unwrap_or(r.header.table as u32)
}

fn oif(r: &RouteMessage) -> Option<u32> {
    r.attributes.iter().find_map(|a| match a {
        RouteAttribute::Oif(i) => Some(*i),
        _ => None,
    })
}

fn gateway(r: &RouteMessage) -> Option<Ipv4Addr> {
    r.attributes.iter().find_map(|a| match a {
        RouteAttribute::Gateway(RouteAddress::Inet(g)) => Some(*g),
        _ => None,
    })
}

fn destination(r: &RouteMessage) -> Option<Ipv4Addr> {
    r.attributes.iter().find_map(|a| match a {
        RouteAttribute::Destination(RouteAddress::Inet(d)) => Some(*d),
        _ => None,
    })
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "needs a privileged Linux container: cargo run -p priv-runner --locked -- net"]
async fn apply_is_idempotent_and_routes_as_specified() {
    let (nl, wg, eth0) = setup().await;
    let h = nl.handle();
    let (eth0_ip, eth0_prefix) = net::ipv4_addresses(h, eth0).await.unwrap()[0];
    let gw: Gateway = net::default_gateway_v4(h)
        .await
        .unwrap()
        .expect("default gateway");
    assert_eq!(gw.oif, eth0);

    let addrs = vec![
        IpCidr { addr: "10.233.0.2".parse().unwrap(), prefix: 32 },
        IpCidr { addr: "fd00::2".parse().unwrap(), prefix: 128 },
    ];
    let endpoint: Ipv4Addr = "10.241.0.2".parse().unwrap();
    let dns = [IpAddr::V4("10.232.0.10".parse().unwrap())];
    let resolv = std::path::Path::new("/etc/resolv.conf");
    let ino_before = std::fs::metadata(resolv).unwrap().ino();

    for _ in 0..2 {
        let skipped = net::add_addresses(h, WG, &addrs).await.unwrap();
        assert_eq!(skipped.len(), 1, "fd00::2 must be skipped");
        let next_hop = net::add_endpoint_route(h, endpoint, &gw).await.unwrap();
        assert_eq!(next_hop, endpoint, "endpoint is on eth0's prefix, so it is on-link");
        net::set_default_route(h, WG).await.unwrap();
        net::add_reply_rule(
            h,
            eth0_ip,
            eth0_prefix,
            &gw,
            REPLY_TABLE,
            REPLY_RULE_PRIORITY,
        )
        .await
        .unwrap();
        net::write_resolver(resolv, &dns).unwrap();
    }

    // Address on wgnet0: exactly 10.233.0.2/32.
    assert_eq!(
        net::ipv4_addresses(h, wg).await.unwrap(),
        vec![("10.233.0.2".parse().unwrap(), 32)]
    );

    // Main table: exactly one IPv4 default, via wgnet0.
    let main: Vec<RouteMessage> = h
        .route()
        .get(RouteMessageBuilder::<Ipv4Addr>::new().table_id(254).build())
        .execute()
        .try_collect()
        .await
        .unwrap();
    let defaults: Vec<_> = main
        .iter()
        .filter(|r| r.header.destination_prefix_length == 0 && route_table(r) == 254)
        .collect();
    assert_eq!(defaults.len(), 1, "exactly one IPv4 default in main");
    assert_eq!(oif(defaults[0]), Some(wg), "default oif must be wgnet0");

    // Endpoint host route: on-link via eth0 (endpoint is inside eth0's prefix).
    assert!(net::on_link(endpoint, &net::ipv4_addresses(h, eth0).await.unwrap()));
    let ep = main
        .iter()
        .find(|r| r.header.destination_prefix_length == 32 && destination(r) == Some(endpoint))
        .expect("endpoint route");
    assert_eq!(gateway(ep), None);
    assert_eq!(oif(ep), Some(eth0));
    assert_eq!(ep.header.scope, RouteScope::Link);

    // Reply table: exactly one default, via the gateway on eth0.
    check_reply_table(h, eth0, eth0_ip, eth0_prefix, &gw).await;

    // Policy rule for the eth0 address: one rule, action ToTable, priority.
    let matching = reply_rules(h, eth0_ip).await;
    assert_eq!(matching.len(), 1, "one reply rule, no duplicates");
    assert!(
        matches!(matching[0].header.action, RuleAction::ToTable),
        "rule action must be ToTable"
    );
    assert!(matching[0]
        .attributes
        .iter()
        .any(|a| matches!(a, RuleAttribute::Table(tb) if *tb == REPLY_TABLE)));
    assert!(matching[0]
        .attributes
        .iter()
        .any(|a| matches!(a, RuleAttribute::Priority(p) if *p == REPLY_RULE_PRIORITY)));

    // The reply rule and table do not depend on wg0: deleting wgnet0 keeps them.
    h.link().del(wg).execute().await.unwrap();
    let after_del = reply_rules(h, eth0_ip).await;
    assert_eq!(after_del.len(), 1, "reply rule survives wg0 deletion");
    assert!(after_del[0]
        .attributes
        .iter()
        .any(|a| matches!(a, RuleAttribute::Priority(p) if *p == REPLY_RULE_PRIORITY)));
    check_reply_table(h, eth0, eth0_ip, eth0_prefix, &gw).await;

    // resolv.conf: exact content, same inode.
    assert_eq!(
        std::fs::read_to_string(resolv).unwrap(),
        "nameserver 10.232.0.10\n"
    );
    assert_eq!(std::fs::metadata(resolv).unwrap().ino(), ino_before);
}

/// IPv4 policy rules whose source is `src`.
async fn reply_rules(h: &rtnetlink::Handle, src: Ipv4Addr) -> Vec<RuleMessage> {
    common::ipv4_rules(h)
        .await
        .unwrap()
        .into_iter()
        .filter(|r| {
            r.attributes
                .iter()
                .any(|a| matches!(a, RuleAttribute::Source(IpAddr::V4(s)) if *s == src))
        })
        .collect()
}

/// Checks the reply table: exactly one default via the gateway on eth0, and
/// exactly one link-scope route for eth0's network on eth0.
async fn check_reply_table(
    h: &rtnetlink::Handle,
    eth0: u32,
    eth0_ip: Ipv4Addr,
    eth0_prefix: u8,
    gw: &Gateway,
) {
    let t: Vec<RouteMessage> = h
        .route()
        .get(RouteMessageBuilder::<Ipv4Addr>::new().table_id(REPLY_TABLE).build())
        .execute()
        .try_collect()
        .await
        .unwrap();
    let tdef: Vec<_> = t
        .iter()
        .filter(|r| r.header.destination_prefix_length == 0 && route_table(r) == REPLY_TABLE)
        .collect();
    assert_eq!(tdef.len(), 1, "exactly one default in table {REPLY_TABLE}");
    assert_eq!(gateway(tdef[0]), Some(gw.addr));
    assert_eq!(oif(tdef[0]), Some(eth0));

    let net_addr = net::network_v4(eth0_ip, eth0_prefix);
    let subnet: Vec<_> = t
        .iter()
        .filter(|r| {
            r.header.destination_prefix_length == eth0_prefix
                && route_table(r) == REPLY_TABLE
                && destination(r) == Some(net_addr)
        })
        .collect();
    assert_eq!(subnet.len(), 1, "exactly one link route for {net_addr}/{eth0_prefix}");
    assert_eq!(oif(subnet[0]), Some(eth0));
    assert_eq!(subnet[0].header.scope, RouteScope::Link);
    assert_eq!(gateway(subnet[0]), None);
}

/// IPv4 neighbour entry for `ip` on interface index `idx`, from a netlink dump.
async fn neighbour(h: &rtnetlink::Handle, idx: u32, ip: Ipv4Addr) -> Option<NeighbourMessage> {
    let all: Vec<NeighbourMessage> = h
        .neighbours()
        .get()
        .set_address_family(AddressFamily::Inet)
        .execute()
        .try_collect()
        .await
        .unwrap();
    all.into_iter().find(|m| {
        m.header.ifindex == idx
            && m.attributes
                .iter()
                .any(|a| matches!(a, NeighbourAttribute::Destination(NeighbourAddress::Inet(d)) if *d == ip))
    })
}

fn lladdr(m: &NeighbourMessage) -> Option<Vec<u8>> {
    m.attributes.iter().find_map(|a| match a {
        NeighbourAttribute::LinkLayerAddress(b) => Some(b.clone()),
        _ => None,
    })
}

/// Sorts before `apply_is_idempotent_and_routes_as_specified`, which moves the
/// default route off eth0 (libtest runs tests in name order), so the gateway is
/// still the default gateway here.
#[tokio::test(flavor = "current_thread")]
#[ignore = "needs a privileged Linux container: cargo run -p priv-runner --locked -- net"]
async fn a_gateway_neighbour_is_pinned_permanent_with_same_mac() {
    let (nl, _wg, eth0) = setup().await;
    let h = nl.handle();
    let gw: Gateway = net::default_gateway_v4(h)
        .await
        .unwrap()
        .expect("default gateway");
    assert_eq!(gw.oif, eth0);

    // Any datagram to the gateway makes the kernel ARP for it.
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    sock.send_to(b"arp", (gw.addr, 9)).unwrap();
    std::thread::sleep(Duration::from_secs(1));

    let before = neighbour(h, eth0, gw.addr).await.expect("gateway neighbour");
    let mac = lladdr(&before).expect("gateway link-layer address");

    assert!(net::refresh_neighbour(h, "eth0", gw.addr).await.unwrap());
    let after = neighbour(h, eth0, gw.addr).await.expect("gateway neighbour after refresh");
    assert_eq!(after.header.state, NeighbourState::Reachable);
    assert_eq!(lladdr(&after), Some(mac.clone()));

    // Already reachable: still Ok(true), entry unchanged.
    assert!(net::refresh_neighbour(h, "eth0", gw.addr).await.unwrap());
    let again = neighbour(h, eth0, gw.addr).await.expect("gateway neighbour");
    assert_eq!(again.header.state, NeighbourState::Reachable);
    assert_eq!(lladdr(&again), Some(mac));
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "needs a privileged Linux container: cargo run -p priv-runner --locked -- net"]
async fn z_add_reply_rule_rejects_invalid_prefix() {
    let nl = Nl::connect().expect("netlink");
    let gw = Gateway {
        addr: Ipv4Addr::new(10, 241, 0, 1),
        oif: 1,
    };
    let err0 = net::add_reply_rule(
        nl.handle(),
        Ipv4Addr::new(10, 241, 0, 3),
        0,
        &gw,
        REPLY_TABLE,
        REPLY_RULE_PRIORITY,
    )
    .await
    .unwrap_err();
    assert!(matches!(err0, net::NetError::InvalidPrefix(0)), "{err0}");

    let err33 = net::add_reply_rule(
        nl.handle(),
        Ipv4Addr::new(10, 241, 0, 3),
        33,
        &gw,
        REPLY_TABLE,
        REPLY_RULE_PRIORITY,
    )
    .await
    .unwrap_err();
    assert!(matches!(err33, net::NetError::InvalidPrefix(33)), "{err33}");
}
