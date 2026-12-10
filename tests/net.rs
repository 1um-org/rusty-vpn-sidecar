//! Privileged tests for src/net. Run inside a container whose outer interface
//! is on a docker network (run with `cargo run -p priv-runner --locked -- net`).

mod common;

use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::MetadataExt;
use std::time::Duration;

use futures::TryStreamExt;
use rtnetlink::packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourMessage, NeighbourState,
};
use rtnetlink::packet_route::route::{
    RouteAddress, RouteAttribute, RouteMessage, RouteScope, RouteType,
};
use rtnetlink::packet_route::rule::{
    RuleAction, RuleAttribute, RuleFlags, RuleMessage, RulePortRange,
};
use rtnetlink::packet_route::AddressFamily;
use rtnetlink::{LinkDummy, LinkUnspec, LinkVeth, LinkWireguard, RouteMessageBuilder};
use vpn_sidecar::config::IpCidr;
use vpn_sidecar::net::{
    self, Gateway, Nl, REPLY_RULE_PRIORITY, REPLY_TABLE, WG_BLACKHOLE_METRIC, WG_RULE_PRIORITY,
    WG_TABLE,
};
use vpn_sidecar::tunnel::kernel::WG_FWMARK;

const WG: &str = "wgnet0";

async fn detect_outer(nl: &Nl) -> (Gateway, String) {
    let gw = net::default_gateway_v4(nl.handle())
        .await
        .unwrap()
        .expect("default gateway");
    let iface = nl
        .link_name_by_index(gw.oif)
        .await
        .unwrap()
        .expect("outer iface name");
    (gw, iface)
}

async fn setup() -> (Nl, u32, Gateway, String) {
    let nl = Nl::connect().expect("netlink");
    let h = nl.handle();
    let _ = h.link().add(LinkWireguard::new(WG).build()).execute().await;
    let wg = nl.require_link_index(WG).await.expect("wgnet0");
    h.link()
        .set(LinkUnspec::new_with_index(wg).up().build())
        .execute()
        .await
        .unwrap();
    let (gw, outer_iface) = detect_outer(&nl).await;
    (nl, wg, gw, outer_iface)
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

fn route_metric(r: &RouteMessage) -> u32 {
    r.attributes
        .iter()
        .find_map(|a| match a {
            RouteAttribute::Priority(p) => Some(*p),
            _ => None,
        })
        .unwrap_or(0)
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

fn rule_table(r: &RuleMessage) -> u32 {
    r.attributes
        .iter()
        .find_map(|a| match a {
            RuleAttribute::Table(t) => Some(*t),
            _ => None,
        })
        .unwrap_or(r.header.table as u32)
}

fn rule_priority(r: &RuleMessage) -> Option<u32> {
    r.attributes.iter().find_map(|a| match a {
        RuleAttribute::Priority(p) => Some(*p),
        _ => None,
    })
}

fn rule_fwmark(r: &RuleMessage) -> Option<u32> {
    r.attributes.iter().find_map(|a| match a {
        RuleAttribute::FwMark(m) => Some(*m),
        _ => None,
    })
}

fn rule_fwmask(r: &RuleMessage) -> Option<u32> {
    r.attributes.iter().find_map(|a| match a {
        RuleAttribute::FwMask(m) => Some(*m),
        _ => None,
    })
}

fn rule_source_v4(r: &RuleMessage) -> Option<Ipv4Addr> {
    r.attributes.iter().find_map(|a| match a {
        RuleAttribute::Source(IpAddr::V4(s)) => Some(*s),
        _ => None,
    })
}

fn has_l4_selector(r: &RuleMessage) -> bool {
    r.attributes.iter().any(|a| {
        matches!(
            a,
            RuleAttribute::IpProtocol(_)
                | RuleAttribute::SourcePortRange(_)
                | RuleAttribute::DestinationPortRange(_)
        )
    })
}

async fn routes_in_table(h: &rtnetlink::Handle, table: u32) -> Vec<RouteMessage> {
    let all: Vec<RouteMessage> = h
        .route()
        .get(
            RouteMessageBuilder::<Ipv4Addr>::new()
                .table_id(table)
                .build(),
        )
        .execute()
        .try_collect()
        .await
        .unwrap();
    all.into_iter()
        .filter(|r| route_table(r) == table)
        .collect()
}

async fn cleanup_rules_at(h: &rtnetlink::Handle, priority: u32, table: u32) {
    for r in common::ipv4_rules(h).await.unwrap() {
        if rule_priority(&r) == Some(priority) || rule_table(&r) == table {
            let _ = h.rule().del(r).execute().await;
        }
    }
}

async fn cleanup_routes_in_table(h: &rtnetlink::Handle, table: u32) {
    for r in routes_in_table(h, table).await {
        let _ = h.route().del(r).execute().await;
    }
}

async fn wg_rules(h: &rtnetlink::Handle) -> Vec<RuleMessage> {
    common::ipv4_rules(h)
        .await
        .unwrap()
        .into_iter()
        .filter(|r| rule_priority(r) == Some(WG_RULE_PRIORITY) || rule_table(r) == WG_TABLE)
        .collect()
}

/// IPv4 policy rules at `REPLY_RULE_PRIORITY` or referencing `REPLY_TABLE`.
async fn reply_rules_all(h: &rtnetlink::Handle) -> Vec<RuleMessage> {
    common::ipv4_rules(h)
        .await
        .unwrap()
        .into_iter()
        .filter(|r| rule_priority(r) == Some(REPLY_RULE_PRIORITY) || rule_table(r) == REPLY_TABLE)
        .collect()
}

fn assert_wg_rule_exact(rules: &[RuleMessage], fwmark: u32) {
    assert_eq!(rules.len(), 1, "expected 1 WG rule, got {rules:?}");
    let r = &rules[0];
    assert!(matches!(r.header.action, RuleAction::ToTable), "{r:?}");
    assert_eq!(r.header.flags, RuleFlags::Invert, "{r:?}");
    assert_eq!(rule_priority(r), Some(WG_RULE_PRIORITY), "{r:?}");
    assert_eq!(rule_table(r), WG_TABLE, "{r:?}");
    assert_eq!(rule_fwmark(r), Some(fwmark), "{r:?}");
    assert_eq!(rule_fwmask(r).unwrap_or(u32::MAX), u32::MAX, "{r:?}");
    assert!(!has_l4_selector(r), "{r:?}");
    assert_eq!(rule_source_v4(r), None, "{r:?}");
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "needs a privileged Linux container: cargo run -p priv-runner --locked -- net"]
async fn b_apply_tunnel_routing_and_reply_rules_are_idempotent() {
    let (nl, wg, gw, _outer_iface) = setup().await;
    let h = nl.handle();
    let outer_addrs = net::ipv4_addresses(h, gw.oif).await.unwrap();
    let (outer_ip, outer_prefix) = outer_addrs[0];

    // Pre-seed stale rules at WG_RULE_PRIORITY (missing Invert + wrong mark) and
    // REPLY_RULE_PRIORITY (stale IP + L4 dport selector) to prove cleanup.
    let mut stale_wg = h
        .rule()
        .add()
        .v4()
        .action(RuleAction::ToTable)
        .table_id(WG_TABLE)
        .priority(WG_RULE_PRIORITY)
        .fw_mark(0x1111);
    stale_wg.message_mut().header.table = 0;
    stale_wg.execute().await.unwrap();

    let mut stale_reply = h
        .rule()
        .add()
        .v4()
        .source_prefix(Ipv4Addr::new(192, 0, 2, 99), 32)
        .action(RuleAction::ToTable)
        .table_id(REPLY_TABLE)
        .priority(REPLY_RULE_PRIORITY);
    stale_reply.message_mut().header.table = 0;
    stale_reply
        .message_mut()
        .attributes
        .push(RuleAttribute::DestinationPortRange(RulePortRange {
            start: 9091,
            end: 9091,
        }));
    stale_reply.execute().await.unwrap();

    let addrs = vec![
        IpCidr {
            addr: "10.233.0.2".parse().unwrap(),
            prefix: 32,
        },
        IpCidr {
            addr: "fd00::2".parse().unwrap(),
            prefix: 128,
        },
    ];
    let endpoint: Ipv4Addr = "10.241.0.2".parse().unwrap();
    let dns = [IpAddr::V4("10.232.0.10".parse().unwrap())];
    let resolv = std::path::Path::new("/etc/resolv.conf");
    let ino_before = std::fs::metadata(resolv).unwrap().ino();

    for _ in 0..2 {
        let skipped = net::add_addresses(h, WG, &addrs).await.unwrap();
        assert_eq!(skipped.len(), 1, "fd00::2 must be skipped");
        let next_hop = net::add_endpoint_route(h, endpoint, &gw).await.unwrap();
        assert_eq!(
            next_hop, endpoint,
            "endpoint is on outer prefix, so it is on-link"
        );
        net::add_reply_rules(h, &outer_addrs, &gw, REPLY_TABLE, REPLY_RULE_PRIORITY)
            .await
            .unwrap();
        net::apply_tunnel_routing(h, WG, WG_FWMARK).await.unwrap();
        net::write_resolver(resolv, &dns).unwrap();
    }

    // Address on wgnet0: exactly 10.233.0.2/32.
    assert_eq!(
        net::ipv4_addresses(h, wg).await.unwrap(),
        vec![("10.233.0.2".parse().unwrap(), 32)]
    );

    // Main table default route MUST NOT be replaced by wgnet0.
    let main = routes_in_table(h, 254).await;
    let defaults: Vec<_> = main
        .iter()
        .filter(|r| r.header.destination_prefix_length == 0)
        .collect();
    assert_eq!(defaults.len(), 1, "main default route stays untouched");
    assert_eq!(
        oif(defaults[0]),
        Some(gw.oif),
        "main default oif stays outer iface"
    );
    assert_eq!(gateway(defaults[0]), Some(gw.addr));

    // Endpoint host route: on-link via outer iface.
    assert!(net::on_link(endpoint, &outer_addrs));
    let ep = main
        .iter()
        .find(|r| r.header.destination_prefix_length == 32 && destination(r) == Some(endpoint))
        .expect("endpoint route");
    assert_eq!(gateway(ep), None);
    assert_eq!(oif(ep), Some(gw.oif));
    assert_eq!(ep.header.scope, RouteScope::Link);

    // WG_TABLE: default dev wgnet0 metric 0 + blackhole default metric 1000.
    let wg_routes = routes_in_table(h, WG_TABLE).await;
    let wg_unicast: Vec<_> = wg_routes
        .iter()
        .filter(|r| r.header.destination_prefix_length == 0 && r.header.kind == RouteType::Unicast)
        .collect();
    assert_eq!(wg_unicast.len(), 1, "one unicast default in WG_TABLE");
    assert_eq!(oif(wg_unicast[0]), Some(wg));
    assert_eq!(route_metric(wg_unicast[0]), 0);

    let wg_blackhole: Vec<_> = wg_routes
        .iter()
        .filter(|r| {
            r.header.destination_prefix_length == 0 && r.header.kind == RouteType::BlackHole
        })
        .collect();
    assert_eq!(wg_blackhole.len(), 1, "one blackhole default in WG_TABLE");
    assert_eq!(route_metric(wg_blackhole[0]), WG_BLACKHOLE_METRIC);

    // WG policy rule: priority 200 not fwmark 0xca6c lookup 51820, stale removed, no duplicates.
    assert_wg_rule_exact(&wg_rules(h).await, WG_FWMARK);

    // Reply table & rules: stale removed, no duplicates, no L4 selectors.
    check_reply_table(h, gw.oif, outer_ip, outer_prefix, &gw).await;
    let r_rules = reply_rules_all(h).await;
    assert_eq!(
        r_rules.len(),
        outer_addrs.len(),
        "one reply rule per outer ip"
    );
    for r in &r_rules {
        assert!(matches!(r.header.action, RuleAction::ToTable));
        assert_eq!(rule_table(r), REPLY_TABLE);
        assert_eq!(rule_priority(r), Some(REPLY_RULE_PRIORITY));
        assert!(
            !has_l4_selector(r),
            "reply rule must have no L4 port selector"
        );
    }

    // Deleting wgnet0 removes `default dev wgnet0`, while `blackhole default`,
    // the priority 200 rule, `REPLY_TABLE`, and `main` default all remain intact.
    h.link().del(wg).execute().await.unwrap();
    let wg_after = routes_in_table(h, WG_TABLE).await;
    assert!(
        !wg_after.iter().any(|r| r.header.kind == RouteType::Unicast),
        "wgnet0 route must vanish on link delete"
    );
    let bh_after: Vec<_> = wg_after
        .iter()
        .filter(|r| {
            r.header.destination_prefix_length == 0 && r.header.kind == RouteType::BlackHole
        })
        .collect();
    assert_eq!(
        bh_after.len(),
        1,
        "blackhole default must survive wg0 deletion"
    );
    assert_eq!(route_metric(bh_after[0]), WG_BLACKHOLE_METRIC);
    assert_wg_rule_exact(&wg_rules(h).await, WG_FWMARK);
    check_reply_table(h, gw.oif, outer_ip, outer_prefix, &gw).await;
    assert_eq!(reply_rules_all(h).await.len(), outer_addrs.len());

    // resolv.conf: exact content, same inode.
    assert_eq!(
        std::fs::read_to_string(resolv).unwrap(),
        format!(
            "{}\nnameserver 10.232.0.10\n",
            vpn_sidecar::net::resolv::MANAGED_HEADER
        )
    );
    assert_eq!(std::fs::metadata(resolv).unwrap().ino(), ino_before);

    // Clean up routing state before subsequent tests.
    cleanup_rules_at(h, WG_RULE_PRIORITY, WG_TABLE).await;
    cleanup_rules_at(h, REPLY_RULE_PRIORITY, REPLY_TABLE).await;
    cleanup_routes_in_table(h, WG_TABLE).await;
    cleanup_routes_in_table(h, REPLY_TABLE).await;
    let _ = h.route().del(ep.clone()).execute().await;
}

/// Checks the reply table: exactly one default via the gateway on `outer_oif`, and
/// exactly one link-scope route for the outer subnet on `outer_oif`.
async fn check_reply_table(
    h: &rtnetlink::Handle,
    outer_oif: u32,
    outer_ip: Ipv4Addr,
    outer_prefix: u8,
    gw: &Gateway,
) {
    let t = routes_in_table(h, REPLY_TABLE).await;
    let tdef: Vec<_> = t
        .iter()
        .filter(|r| r.header.destination_prefix_length == 0)
        .collect();
    assert_eq!(tdef.len(), 1, "exactly one default in table {REPLY_TABLE}");
    assert_eq!(gateway(tdef[0]), Some(gw.addr));
    assert_eq!(oif(tdef[0]), Some(outer_oif));

    let net_addr = net::network_v4(outer_ip, outer_prefix);
    let subnet: Vec<_> = t
        .iter()
        .filter(|r| {
            r.header.destination_prefix_length == outer_prefix && destination(r) == Some(net_addr)
        })
        .collect();
    assert_eq!(
        subnet.len(),
        1,
        "exactly one link route for {net_addr}/{outer_prefix}"
    );
    assert_eq!(oif(subnet[0]), Some(outer_oif));
    assert_eq!(subnet[0].header.scope, RouteScope::Link);
    assert_eq!(gateway(subnet[0]), None);
}

#[cfg(target_os = "linux")]
fn set_so_mark(sock: &std::net::UdpSocket, mark: u32) {
    use std::os::fd::AsRawFd;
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

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "current_thread")]
#[ignore = "needs a privileged Linux container: cargo run -p priv-runner --locked -- net"]
async fn c_non_eth0_outer_iface_multi_ip_reply_and_live_enforcement() {
    use std::net::{SocketAddr, UdpSocket};
    use vpn_sidecar::env::Ipv4Cidr;
    use vpn_sidecar::firewall::{apply_drop_all, apply_runtime, RuntimeFirewallConfig};

    let nl = Nl::connect().expect("netlink");
    let h = nl.handle();

    // Clean any leftovers up front.
    for stale in ["wan0", "wan0-peer", "wg0"] {
        if let Some(idx) = nl.link_index(stale).await.unwrap() {
            let _ = h.link().del(idx).execute().await;
        }
    }
    cleanup_rules_at(h, WG_RULE_PRIORITY, WG_TABLE).await;
    cleanup_rules_at(h, REPLY_RULE_PRIORITY, REPLY_TABLE).await;
    cleanup_routes_in_table(h, WG_TABLE).await;
    cleanup_routes_in_table(h, REPLY_TABLE).await;

    // Create non-eth0 outer interface `wan0` (prefer dummy; fall back to veth).
    let used_veth = match h.link().add(LinkDummy::new("wan0").build()).execute().await {
        Ok(()) => false,
        Err(_) => {
            h.link()
                .add(LinkVeth::new("wan0", "wan0-peer").build())
                .execute()
                .await
                .expect("create wan0 veth");
            let peer_idx = nl.require_link_index("wan0-peer").await.unwrap();
            h.link()
                .set(LinkUnspec::new_with_index(peer_idx).up().build())
                .execute()
                .await
                .unwrap();
            true
        }
    };
    let wan0_idx = nl.require_link_index("wan0").await.unwrap();
    h.link()
        .set(LinkUnspec::new_with_index(wan0_idx).up().build())
        .execute()
        .await
        .unwrap();

    let wan0_addrs = vec![
        (Ipv4Addr::new(198, 51, 100, 2), 24),
        (Ipv4Addr::new(198, 51, 100, 4), 24),
        (Ipv4Addr::new(198, 51, 101, 2), 25),
        (Ipv4Addr::new(198, 51, 102, 9), 32),
    ];
    let wan0_cidrs: Vec<IpCidr> = wan0_addrs
        .iter()
        .map(|&(addr, prefix)| IpCidr {
            addr: IpAddr::V4(addr),
            prefix,
        })
        .collect();
    net::add_addresses(h, "wan0", &wan0_cidrs).await.unwrap();

    let wan0_gw_ip = Ipv4Addr::new(198, 51, 100, 1);
    let wan0_def_route = RouteMessageBuilder::<Ipv4Addr>::new()
        .gateway(wan0_gw_ip)
        .output_interface(wan0_idx)
        .priority(500)
        .build();
    h.route()
        .add(wan0_def_route.clone())
        .replace()
        .execute()
        .await
        .unwrap();

    // Scoped default gateway lookup must resolve `wan0`'s gateway even while eth0 exists.
    let wan0_gw = net::default_gateway_v4_on(h, Some(wan0_idx))
        .await
        .unwrap()
        .expect("wan0 default gateway");
    assert_eq!(
        wan0_gw,
        Gateway {
            addr: wan0_gw_ip,
            oif: wan0_idx
        }
    );

    let endpoint_ip = Ipv4Addr::new(198, 51, 100, 20);
    let endpoint_port = 51820;
    if used_veth {
        h.neighbours()
            .add(wan0_idx, IpAddr::V4(endpoint_ip))
            .link_layer_address(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x20])
            .state(NeighbourState::Permanent)
            .replace()
            .execute()
            .await
            .unwrap();
    }

    let next_hop = net::add_endpoint_route(h, endpoint_ip, &wan0_gw)
        .await
        .unwrap();
    assert_eq!(next_hop, endpoint_ip);

    // Multi-IP REPLY_TABLE (including /32 secondary IP) + idempotent re-application.
    for _ in 0..2 {
        net::add_reply_rules(h, &wan0_addrs, &wan0_gw, REPLY_TABLE, REPLY_RULE_PRIORITY)
            .await
            .unwrap();
    }
    let reply_routes = routes_in_table(h, REPLY_TABLE).await;
    assert_eq!(
        reply_routes
            .iter()
            .filter(|r| r.header.destination_prefix_length == 0)
            .count(),
        1
    );
    assert_eq!(
        reply_routes
            .iter()
            .filter(|r| {
                r.header.destination_prefix_length == 24
                    && destination(r) == Some(Ipv4Addr::new(198, 51, 100, 0))
            })
            .count(),
        1,
        "198.51.100.0/24 must be deduplicated"
    );
    assert_eq!(
        reply_routes
            .iter()
            .filter(|r| {
                r.header.destination_prefix_length == 25
                    && destination(r) == Some(Ipv4Addr::new(198, 51, 101, 0))
            })
            .count(),
        1,
        "198.51.101.0/25 must be present"
    );
    assert!(
        !reply_routes
            .iter()
            .any(|r| r.header.destination_prefix_length == 32),
        "/32 secondary IP must NOT install a link-scope subnet route: {reply_routes:?}"
    );

    let r_rules = reply_rules_all(h).await;
    assert_eq!(
        r_rules.len(),
        4,
        "all 4 IPv4 addresses must get priority 100 rules"
    );
    for ip in wan0_addrs.iter().map(|&(a, _)| a) {
        let matching: Vec<_> = r_rules
            .iter()
            .filter(|r| rule_source_v4(r) == Some(ip))
            .collect();
        assert_eq!(matching.len(), 1, "one rule for {ip}");
        assert_eq!(matching[0].header.src_len, 32);
        assert_eq!(rule_table(matching[0]), REPLY_TABLE);
        assert_eq!(rule_priority(matching[0]), Some(REPLY_RULE_PRIORITY));
        assert!(!has_l4_selector(matching[0]));
    }

    // Apply hardened firewall on `wan0` + create `wg0` + apply tunnel routing.
    let fw_cfg = RuntimeFirewallConfig {
        outer_iface: "wan0".into(),
        endpoint_ip,
        endpoint_port,
        wg_fwmark: WG_FWMARK,
        rpc_ports: vec![9091],
        rpc_allow_cidrs: vec![Ipv4Cidr {
            addr: Ipv4Addr::new(198, 51, 100, 0),
            prefix: 24,
        }],
        forwarded_port: None,
    };
    apply_runtime(&fw_cfg).expect("apply_runtime on wan0");

    h.link()
        .add(LinkWireguard::new("wg0").build())
        .execute()
        .await
        .unwrap();
    let wg0_idx = nl.require_link_index("wg0").await.unwrap();
    h.link()
        .set(LinkUnspec::new_with_index(wg0_idx).up().build())
        .execute()
        .await
        .unwrap();
    net::add_addresses(
        h,
        "wg0",
        &[IpCidr {
            addr: IpAddr::V4(Ipv4Addr::new(10, 233, 0, 2)),
            prefix: 32,
        }],
    )
    .await
    .unwrap();
    net::apply_tunnel_routing(h, "wg0", WG_FWMARK)
        .await
        .unwrap();

    // 1. Marked UDP to endpoint bypasses WG_TABLE and passes wan0 firewall rule.
    let marked = UdpSocket::bind("0.0.0.0:0").expect("bind marked");
    set_so_mark(&marked, WG_FWMARK);
    let sent = marked
        .send_to(b"wg-marked", SocketAddr::from((endpoint_ip, endpoint_port)))
        .expect("marked UDP to endpoint on wan0 must pass");
    assert_eq!(sent, 9);

    // 2. Unmarked UDP bound to wan0 IP routes via REPLY_TABLE -> wan0 and is blocked by firewall (EPERM).
    let wan_bound = UdpSocket::bind("198.51.100.2:0").expect("bind wan0 ip");
    let wan_err = wan_bound
        .send_to(
            b"unmarked-wan",
            SocketAddr::from((endpoint_ip, endpoint_port)),
        )
        .expect_err("unmarked UDP on wan0 must be dropped");
    assert_eq!(wan_err.raw_os_error(), Some(libc::EPERM), "got {wan_err:?}");

    // 3. Delete `wg0` -> `blackhole default` in WG_TABLE drops unmarked traffic fail-closed.
    h.link().del(wg0_idx).execute().await.unwrap();
    let unmarked = UdpSocket::bind("0.0.0.0:0").expect("bind unmarked");
    for dst in [
        SocketAddr::from((endpoint_ip, endpoint_port)),
        SocketAddr::from((Ipv4Addr::new(8, 8, 8, 8), 53)),
    ] {
        let err = unmarked
            .send_to(b"fail-closed", dst)
            .expect_err("unmarked traffic with wg0 down must fail closed");
        assert!(
            matches!(
                err.raw_os_error(),
                Some(libc::EINVAL | libc::ENETUNREACH | libc::EPERM)
            ),
            "expected blackhole/firewall fail-closed error for {dst}, got {err:?}"
        );
    }

    // Marked UDP to endpoint STILL succeeds even while wg0 is down.
    assert_eq!(
        marked
            .send_to(b"wg-marked", SocketAddr::from((endpoint_ip, endpoint_port)))
            .expect("marked UDP must still pass while wg0 is down"),
        9
    );

    // Clean up `wan0`, routing state, and restore drop_all firewall.
    cleanup_rules_at(h, WG_RULE_PRIORITY, WG_TABLE).await;
    cleanup_rules_at(h, REPLY_RULE_PRIORITY, REPLY_TABLE).await;
    cleanup_routes_in_table(h, WG_TABLE).await;
    cleanup_routes_in_table(h, REPLY_TABLE).await;
    let _ = h.route().del(wan0_def_route).execute().await;
    let _ = h.link().del(wan0_idx).execute().await;
    apply_drop_all().expect("restore drop_all");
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

/// Sorts first so the container's outer gateway neighbour entry is verified
/// before any routing tests run.
#[tokio::test(flavor = "current_thread")]
#[ignore = "needs a privileged Linux container: cargo run -p priv-runner --locked -- net"]
async fn a_gateway_neighbour_is_pinned_permanent_with_same_mac() {
    let (nl, _wg, gw, outer_iface) = setup().await;
    let h = nl.handle();

    // Any datagram to the gateway makes the kernel ARP for it.
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
    sock.send_to(b"arp", (gw.addr, 9)).unwrap();
    std::thread::sleep(Duration::from_secs(1));

    let before = neighbour(h, gw.oif, gw.addr)
        .await
        .expect("gateway neighbour");
    let mac = lladdr(&before).expect("gateway link-layer address");

    assert!(net::refresh_neighbour(h, &outer_iface, gw.addr)
        .await
        .unwrap());
    let after = neighbour(h, gw.oif, gw.addr)
        .await
        .expect("gateway neighbour after refresh");
    assert_eq!(after.header.state, NeighbourState::Reachable);
    assert_eq!(lladdr(&after), Some(mac.clone()));

    // Already reachable: still Ok(true), entry unchanged.
    assert!(net::refresh_neighbour(h, &outer_iface, gw.addr)
        .await
        .unwrap());
    let again = neighbour(h, gw.oif, gw.addr)
        .await
        .expect("gateway neighbour");
    assert_eq!(again.header.state, NeighbourState::Reachable);
    assert_eq!(lladdr(&again), Some(mac));
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "needs a privileged Linux container: cargo run -p priv-runner --locked -- net"]
async fn z_validation_rejects_invalid_inputs() {
    let nl = Nl::connect().expect("netlink");
    let h = nl.handle();
    let gw = Gateway {
        addr: Ipv4Addr::new(10, 241, 0, 1),
        oif: 1,
    };

    let err_mark = net::apply_tunnel_routing(h, "lo", 0).await.unwrap_err();
    assert!(
        matches!(err_mark, net::NetError::InvalidFwmark),
        "{err_mark}"
    );

    let err_empty = net::add_reply_rules(h, &[], &gw, REPLY_TABLE, REPLY_RULE_PRIORITY)
        .await
        .unwrap_err();
    assert!(
        matches!(err_empty, net::NetError::NoOuterAddresses),
        "{err_empty}"
    );

    let err0 = net::add_reply_rules(
        h,
        &[(Ipv4Addr::new(10, 241, 0, 3), 0)],
        &gw,
        REPLY_TABLE,
        REPLY_RULE_PRIORITY,
    )
    .await
    .unwrap_err();
    assert!(matches!(err0, net::NetError::InvalidPrefix(0)), "{err0}");

    let err33 = net::add_reply_rules(
        h,
        &[
            (Ipv4Addr::new(10, 241, 0, 3), 24),
            (Ipv4Addr::new(10, 241, 0, 4), 33),
        ],
        &gw,
        REPLY_TABLE,
        REPLY_RULE_PRIORITY,
    )
    .await
    .unwrap_err();
    assert!(matches!(err33, net::NetError::InvalidPrefix(33)), "{err33}");
}
