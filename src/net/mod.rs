//! wg0 address, routes, policy rules and resolver.
//!
//! All kernel state is changed over netlink (rtnetlink). Every function is
//! idempotent: an existing address, route or rule is treated as success.

use std::collections::{BTreeSet, HashSet};
use std::fmt;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroI32;
use std::path::Path;

use futures::{StreamExt as _, TryStreamExt};
use rtnetlink::packet_core::{
    NetlinkHeader, NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_REQUEST,
};
use rtnetlink::packet_route::address::AddressAttribute;
use rtnetlink::packet_route::link::LinkAttribute;
use rtnetlink::packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourMessage, NeighbourState,
};
use rtnetlink::packet_route::neighbour_table::{
    NeighbourTableAttribute, NeighbourTableHeader, NeighbourTableMessage, NeighbourTableParameter,
};
use rtnetlink::packet_route::route::{
    RouteAddress, RouteAttribute, RouteMessage, RouteScope, RouteType,
};
use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute, RuleFlags, RuleMessage};
use rtnetlink::packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::{Handle, IpVersion, RouteMessageBuilder};

use crate::config::IpCidr;

pub mod resolv;

/// Main routing table id.
const RT_TABLE_MAIN: u32 = 254;

#[derive(Debug)]
pub enum NetError {
    /// A netlink request failed; `op` names the step.
    Netlink { op: &'static str, msg: String },
    /// The named interface does not exist.
    NoInterface(String),
    /// The resolver list had no IPv4 entry.
    NoIpv4Dns,
    /// An IPv4 prefix length was outside 1..=32.
    InvalidPrefix(u8),
    /// A policy routing fwmark was 0.
    InvalidFwmark,
    /// No IPv4 address was present on the outer interface.
    NoOuterAddresses,
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetError::Netlink { op, msg } => write!(f, "{op}: {msg}"),
            NetError::NoInterface(name) => write!(f, "interface {name} not found"),
            NetError::NoIpv4Dns => write!(f, "no IPv4 DNS server given"),
            NetError::InvalidPrefix(p) => {
                write!(f, "invalid IPv4 prefix length {p}: must be 1..=32")
            }
            NetError::InvalidFwmark => write!(f, "fwmark must not be 0"),
            NetError::NoOuterAddresses => write!(f, "no IPv4 address on outer interface"),
        }
    }
}

impl std::error::Error for NetError {}

fn nl<E: fmt::Display>(op: &'static str) -> impl FnOnce(E) -> NetError {
    move |e| NetError::Netlink {
        op,
        msg: e.to_string(),
    }
}

/// Errno of a netlink error reply (the kernel sends it negated).
fn errno_of(e: &rtnetlink::Error) -> Option<i32> {
    match e {
        rtnetlink::Error::NetlinkError(m) => m.code.map(NonZeroI32::get).map(i32::abs),
        _ => None,
    }
}

/// True when a netlink error is EEXIST (object already present).
fn is_exists(e: &rtnetlink::Error) -> bool {
    errno_of(e) == Some(libc::EEXIST)
}

/// Maps an rtnetlink result to `Ok` on success or EEXIST.
fn ok_or_exists(op: &'static str, r: Result<(), rtnetlink::Error>) -> Result<(), NetError> {
    match r {
        Ok(()) => Ok(()),
        Err(e) if is_exists(&e) => Ok(()),
        Err(e) => Err(nl(op)(e)),
    }
}

/// A netlink handle whose connection task is aborted when dropped.
pub struct Nl {
    handle: Handle,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Nl {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Nl {
    /// Opens an rtnetlink connection and spawns its background driver task.
    pub fn connect() -> Result<Self, NetError> {
        let (conn, handle, _) = rtnetlink::new_connection().map_err(nl("netlink connect"))?;
        let task = tokio::spawn(conn);
        Ok(Self { handle, task })
    }

    /// Underlying rtnetlink handle.
    pub fn handle(&self) -> &Handle {
        &self.handle
    }

    /// Returns `true` if the background connection task is still running.
    pub fn is_alive(&self) -> bool {
        !self.task.is_finished()
    }

    /// Index of the named link, or `None` if it does not exist.
    pub async fn link_index(&self, ifname: &str) -> Result<Option<u32>, NetError> {
        link_index_on(&self.handle, ifname).await
    }

    /// Index of the named link, returning [`NetError::NoInterface`] if absent.
    pub async fn require_link_index(&self, ifname: &str) -> Result<u32, NetError> {
        require_link_index_on(&self.handle, ifname).await
    }

    /// Interface name for `index`, or `None` if no such link exists.
    pub async fn link_name_by_index(&self, index: u32) -> Result<Option<String>, NetError> {
        match self
            .handle
            .link()
            .get()
            .match_index(index)
            .execute()
            .try_next()
            .await
        {
            Ok(Some(m)) => Ok(link_name_from_attributes(&m.attributes)),
            Ok(None) => Ok(None),
            Err(e) if errno_of(&e) == Some(libc::ENODEV) => Ok(None),
            Err(e) => Err(nl("link get")(e)),
        }
    }
}

fn link_name_from_attributes(attrs: &[LinkAttribute]) -> Option<String> {
    attrs.iter().find_map(|a| match a {
        LinkAttribute::IfName(name) => Some(name.clone()),
        _ => None,
    })
}

/// Index of a link by name, or `None` if it does not exist (`ENODEV`).
async fn link_index_on(h: &Handle, ifname: &str) -> Result<Option<u32>, NetError> {
    match h
        .link()
        .get()
        .match_name(ifname.to_string())
        .execute()
        .try_next()
        .await
    {
        Ok(Some(m)) => Ok(Some(m.header.index)),
        Ok(None) => Ok(None),
        Err(e) if errno_of(&e) == Some(libc::ENODEV) => Ok(None),
        Err(e) => Err(nl("link get")(e)),
    }
}

/// Index of a link by name, returning [`NetError::NoInterface`] if absent.
async fn require_link_index_on(h: &Handle, ifname: &str) -> Result<u32, NetError> {
    link_index_on(h, ifname)
        .await?
        .ok_or_else(|| NetError::NoInterface(ifname.to_string()))
}

/// Adds the IPv4 addresses to `ifname` and returns the IPv6 ones it skipped
/// (IPv6 is disabled by sysctl).
pub async fn add_addresses(
    h: &Handle,
    ifname: &str,
    addrs: &[IpCidr],
) -> Result<Vec<IpCidr>, NetError> {
    let skipped: Vec<IpCidr> = addrs
        .iter()
        .filter(|a| !a.addr.is_ipv4())
        .cloned()
        .collect();
    let v4: Vec<&IpCidr> = addrs.iter().filter(|a| a.addr.is_ipv4()).collect();
    if v4.is_empty() {
        return Ok(skipped);
    }
    let idx = require_link_index_on(h, ifname).await?;
    for a in v4 {
        let r = h
            .address()
            .add(idx, a.addr, a.prefix)
            .replace()
            .execute()
            .await;
        ok_or_exists("address add", r)?;
    }
    Ok(skipped)
}

/// ARP base reachable time set on the outer interface. Entries confirmed once
/// stay REACHABLE for roughly 0.5-1.5 h, so the kernel sends no ARP probe
/// during a tunnel outage or after the sidecar is killed.
pub const ARP_BASE_REACHABLE_MS: u64 = 3_600_000;

/// The original IPv4 default gateway from the main table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gateway {
    pub addr: Ipv4Addr,
    pub oif: u32,
}

/// Reads the IPv4 default route with a gateway from the main table, optionally
/// scoped to output interface index `oif`.
pub async fn default_gateway_v4_on(
    h: &Handle,
    oif: Option<u32>,
) -> Result<Option<Gateway>, NetError> {
    let routes: Vec<RouteMessage> = h
        .route()
        .get(
            RouteMessageBuilder::<Ipv4Addr>::new()
                .table_id(RT_TABLE_MAIN)
                .build(),
        )
        .execute()
        .try_collect()
        .await
        .map_err(nl("route dump"))?;
    let mut best: Option<(u32, Gateway)> = None;
    for r in routes {
        if r.header.destination_prefix_length != 0
            || r.header.kind != RouteType::Unicast
            || route_table(&r) != RT_TABLE_MAIN
        {
            continue;
        }
        let mut gw = None;
        let mut route_oif = None;
        for a in &r.attributes {
            match a {
                RouteAttribute::Gateway(RouteAddress::Inet(g)) => gw = Some(*g),
                RouteAttribute::Oif(i) => route_oif = Some(*i),
                _ => {}
            }
        }
        if let (Some(addr), Some(found_oif)) = (gw, route_oif) {
            if oif.is_none() || oif == Some(found_oif) {
                let metric = route_metric(&r);
                if best.is_none_or(|(m, _)| metric < m) {
                    best = Some((
                        metric,
                        Gateway {
                            addr,
                            oif: found_oif,
                        },
                    ));
                }
            }
        }
    }
    Ok(best.map(|(_, gw)| gw))
}

/// Reads the IPv4 default route with a gateway from the main table.
pub async fn default_gateway_v4(h: &Handle) -> Result<Option<Gateway>, NetError> {
    default_gateway_v4_on(h, None).await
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

/// Table id of a route (the header byte is 0 for ids above 255).
fn route_table(r: &RouteMessage) -> u32 {
    r.attributes
        .iter()
        .find_map(|a| match a {
            RouteAttribute::Table(t) => Some(*t),
            _ => None,
        })
        .unwrap_or(r.header.table as u32)
}

/// True when `endpoint` lies inside any of the `(address, prefix)` networks,
/// i.e. the endpoint is on-link for that interface and needs no gateway.
pub fn on_link(endpoint: Ipv4Addr, addrs: &[(Ipv4Addr, u8)]) -> bool {
    addrs
        .iter()
        .any(|&(addr, prefix)| network_v4(endpoint, prefix) == network_v4(addr, prefix))
}

/// The network address of `addr/prefix` (host bits cleared). A prefix above 32
/// is treated as 32, and /0 is the whole IPv4 space (0.0.0.0).
pub fn network_v4(addr: Ipv4Addr, prefix: u8) -> Ipv4Addr {
    let p = u32::from(prefix.min(32));
    let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
    Ipv4Addr::from(u32::from(addr) & mask)
}

/// Host route to the VPN endpoint, so WireGuard's own marked UDP keeps
/// leaving by the outer interface while unmarked traffic uses `WG_TABLE`.
///
/// If the endpoint is on-link for the gateway's interface (`gw.oif`), the route
/// is `endpoint/32` dev `<gw.oif>`, scope link, with no gateway, so the kernel
/// never needs the gateway's neighbour entry. Otherwise the route goes via
/// `gw.addr`.
///
/// Returns the next hop used for the endpoint: the endpoint itself when
/// on-link, else `gw.addr`.
pub async fn add_endpoint_route(
    h: &Handle,
    endpoint: Ipv4Addr,
    gw: &Gateway,
) -> Result<Ipv4Addr, NetError> {
    let addrs = ipv4_addresses(h, gw.oif).await?;
    let builder = RouteMessageBuilder::<Ipv4Addr>::new()
        .destination_prefix(endpoint, 32)
        .output_interface(gw.oif);
    let (route, next_hop) = if on_link(endpoint, &addrs) {
        (builder.scope(RouteScope::Link).build(), endpoint)
    } else {
        (builder.gateway(gw.addr).build(), gw.addr)
    };
    h.route()
        .add(route)
        .replace()
        .execute()
        .await
        .map_err(nl("endpoint route"))?;
    Ok(next_hop)
}

/// Sets the IPv4 ARP base reachable time of `ifname` to `ms` milliseconds over
/// RTM_SETNEIGHTBL (table `arp_cache`). Used instead of writing /proc/sys,
/// which is read-only in the container.
pub async fn set_arp_base_reachable_ms(h: &Handle, ifname: &str, ms: u64) -> Result<(), NetError> {
    let idx = require_link_index_on(h, ifname).await?;
    let header = NeighbourTableHeader {
        family: AddressFamily::Inet,
    };
    let mut msg = NeighbourTableMessage::default();
    msg.header = header;
    msg.attributes = vec![
        NeighbourTableAttribute::Name("arp_cache".into()),
        NeighbourTableAttribute::Parms(vec![
            NeighbourTableParameter::Ifindex(idx),
            NeighbourTableParameter::BaseReachableTime(ms),
        ]),
    ];
    let mut nl_header = NetlinkHeader::default();
    nl_header.flags = NLM_F_REQUEST | NLM_F_ACK;
    let mut packet = NetlinkMessage::new(
        nl_header,
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::SetNeighbourTable(msg)),
    );
    packet.finalize();

    let mut handle = h.clone();
    let mut replies = std::pin::pin!(handle.request(packet).map_err(nl("arp table request"))?);
    while let Some(reply) = replies.next().await {
        if let NetlinkPayload::Error(e) = reply.payload {
            if let Some(code) = e.code {
                let err = std::io::Error::from_raw_os_error(code.get().abs());
                return Err(NetError::Netlink {
                    op: "arp table set",
                    msg: err.to_string(),
                });
            }
        }
    }
    Ok(())
}

/// Routing table that holds tunnel default and blackhole fallback routes.
pub const WG_TABLE: u32 = 51820;

/// Priority of the `not fwmark <WG_FWMARK> lookup 51820` policy rule.
/// Above `main` (32766) and below `REPLY_RULE_PRIORITY` (100).
pub const WG_RULE_PRIORITY: u32 = 200;

/// Metric of the fail-closed `blackhole default` fallback route in `WG_TABLE`.
pub const WG_BLACKHOLE_METRIC: u32 = 1000;

/// Routing table that holds replies to connections arriving on the outer interface.
pub const REPLY_TABLE: u32 = 51821;

/// Priority of the reply policy rule. It must be below `WG_RULE_PRIORITY` (200)
/// and `main` (32766), so replies from outer-interface addresses are looked up
/// in `REPLY_TABLE` first.
pub const REPLY_RULE_PRIORITY: u32 = 100;

async fn ipv4_rules(h: &Handle) -> Result<Vec<RuleMessage>, NetError> {
    h.rule()
        .get(IpVersion::V4)
        .execute()
        .try_collect()
        .await
        .map_err(nl("rule dump"))
}

async fn del_rule(h: &Handle, rule: RuleMessage) -> Result<(), NetError> {
    match h.rule().del(rule).execute().await {
        Ok(()) => Ok(()),
        Err(e) if errno_of(&e) == Some(libc::ENOENT) => Ok(()),
        Err(e) => Err(nl("rule delete")(e)),
    }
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
        RuleAttribute::Source(IpAddr::V4(ip)) => Some(*ip),
        _ => None,
    })
}

fn rule_has_disallowed_attrs(r: &RuleMessage, allow_src: bool, allow_fwmark: bool) -> bool {
    r.attributes.iter().any(|a| match a {
        RuleAttribute::Priority(_) | RuleAttribute::Table(_) | RuleAttribute::Protocol(_) => false,
        RuleAttribute::SuppressPrefixLen(v) => *v != u32::MAX,
        RuleAttribute::SuppressIfGroup(v) => *v != u32::MAX,
        RuleAttribute::Source(_) => !allow_src,
        RuleAttribute::FwMark(_) | RuleAttribute::FwMask(_) => !allow_fwmark,
        RuleAttribute::Destination(_)
        | RuleAttribute::Iifname(_)
        | RuleAttribute::Oifname(_)
        | RuleAttribute::Goto(_)
        | RuleAttribute::Realm(_)
        | RuleAttribute::TunId(_)
        | RuleAttribute::L3MDev(_)
        | RuleAttribute::UidRange(_)
        | RuleAttribute::IpProtocol(_)
        | RuleAttribute::SourcePortRange(_)
        | RuleAttribute::DestinationPortRange(_) => true,
        RuleAttribute::Other(_) | _ => false,
    })
}

fn is_desired_wg_rule(r: &RuleMessage, fwmark: u32) -> bool {
    r.header.family == AddressFamily::Inet
        && r.header.action == RuleAction::ToTable
        && r.header.flags == RuleFlags::Invert
        && r.header.dst_len == 0
        && r.header.src_len == 0
        && r.header.tos == 0
        && rule_priority(r) == Some(WG_RULE_PRIORITY)
        && rule_table(r) == WG_TABLE
        && rule_fwmark(r) == Some(fwmark)
        && rule_fwmask(r).unwrap_or(u32::MAX) == u32::MAX
        && !rule_has_disallowed_attrs(r, false, true)
}

fn is_desired_reply_rule(r: &RuleMessage, src: Ipv4Addr, table: u32, priority: u32) -> bool {
    r.header.family == AddressFamily::Inet
        && r.header.action == RuleAction::ToTable
        && r.header.flags.is_empty()
        && r.header.src_len == 32
        && r.header.dst_len == 0
        && r.header.tos == 0
        && rule_priority(r) == Some(priority)
        && rule_table(r) == table
        && rule_source_v4(r) == Some(src)
        && !rule_has_disallowed_attrs(r, true, false)
}

fn is_wg_rule(r: &RuleMessage) -> bool {
    rule_priority(r) == Some(WG_RULE_PRIORITY) || rule_table(r) == WG_TABLE
}

async fn del_route(h: &Handle, route: RouteMessage) -> Result<(), NetError> {
    match h.route().del(route).execute().await {
        Ok(()) => Ok(()),
        Err(e) if matches!(errno_of(&e), Some(libc::ENOENT) | Some(libc::ESRCH)) => Ok(()),
        Err(e) => Err(nl("route delete")(e)),
    }
}

/// Idempotently removes any IPv4 policy rules at `WG_RULE_PRIORITY` (`200`) or
/// referencing `WG_TABLE` (`51820`), and deletes any routes in `WG_TABLE`.
pub async fn clear_tunnel_routing(h: &Handle) -> Result<(), NetError> {
    for r in ipv4_rules(h).await? {
        if is_wg_rule(&r) {
            del_rule(h, r).await?;
        }
    }

    let routes: Vec<RouteMessage> = h
        .route()
        .get(
            RouteMessageBuilder::<Ipv4Addr>::new()
                .table_id(WG_TABLE)
                .build(),
        )
        .execute()
        .try_collect()
        .await
        .map_err(nl("route dump"))?;
    for r in routes {
        if route_table(&r) == WG_TABLE {
            del_route(h, r).await?;
        }
    }
    Ok(())
}

async fn ensure_wg_rule(h: &Handle, fwmark: u32) -> Result<(), NetError> {
    let existing = ipv4_rules(h).await?;
    let had_desired = existing.iter().any(|r| is_desired_wg_rule(r, fwmark));
    if !had_desired {
        let mut req = h
            .rule()
            .add()
            .v4()
            .action(RuleAction::ToTable)
            .table_id(WG_TABLE)
            .priority(WG_RULE_PRIORITY)
            .fw_mark(fwmark);
        let msg = req.message_mut();
        msg.header.table = 0;
        msg.header.flags.insert(RuleFlags::Invert);
        msg.attributes.push(RuleAttribute::FwMask(u32::MAX));
        ok_or_exists("wg policy rule", req.execute().await)?;
    }

    let mut kept_one = !had_desired;
    for r in existing {
        if is_wg_rule(&r) {
            if is_desired_wg_rule(&r, fwmark) && !kept_one {
                kept_one = true;
                continue;
            }
            del_rule(h, r).await?;
        }
    }
    Ok(())
}

/// Installs `fwmark`-based tunnel policy routing without mutating `main`'s
/// default route:
/// - `WG_TABLE` (`51820`): `blackhole default metric 1000` (installed first so
///   disappearance of `ifname` fails closed) and `default dev <ifname> metric 0`.
/// - Priority `200`: `not fwmark <fwmark> lookup 51820` (idempotent, removing
///   stale/duplicate rules at priority `200` or table `51820`).
pub async fn apply_tunnel_routing(h: &Handle, ifname: &str, fwmark: u32) -> Result<(), NetError> {
    if fwmark == 0 {
        return Err(NetError::InvalidFwmark);
    }
    let idx = require_link_index_on(h, ifname).await?;

    let blackhole = RouteMessageBuilder::<Ipv4Addr>::new()
        .table_id(WG_TABLE)
        .kind(RouteType::BlackHole)
        .priority(WG_BLACKHOLE_METRIC)
        .build();
    h.route()
        .add(blackhole)
        .replace()
        .execute()
        .await
        .map_err(nl("wg blackhole route"))?;

    let wg_default = RouteMessageBuilder::<Ipv4Addr>::new()
        .table_id(WG_TABLE)
        .output_interface(idx)
        .priority(0)
        .build();
    h.route()
        .add(wg_default)
        .replace()
        .execute()
        .await
        .map_err(nl("wg default route"))?;

    ensure_wg_rule(h, fwmark).await
}

fn validate_prefix_v4(prefix: u8) -> Result<(), NetError> {
    if !(1..=32).contains(&prefix) {
        return Err(NetError::InvalidPrefix(prefix));
    }
    Ok(())
}

async fn sync_reply_rules(
    h: &Handle,
    srcs: &BTreeSet<Ipv4Addr>,
    table: u32,
    priority: u32,
) -> Result<(), NetError> {
    let existing = ipv4_rules(h).await?;
    for &src in srcs {
        if !existing
            .iter()
            .any(|r| is_desired_reply_rule(r, src, table, priority))
        {
            let mut req = h
                .rule()
                .add()
                .v4()
                .source_prefix(src, 32)
                .action(RuleAction::ToTable)
                .table_id(table)
                .priority(priority);
            if table > 255 {
                req.message_mut().header.table = 0;
            }
            ok_or_exists("reply rule", req.execute().await)?;
        }
    }

    let mut kept: HashSet<Ipv4Addr> = HashSet::with_capacity(srcs.len());
    for r in existing {
        if rule_priority(&r) == Some(priority) || rule_table(&r) == table {
            let matching_src = rule_source_v4(&r).filter(|src| {
                srcs.contains(src) && is_desired_reply_rule(&r, *src, table, priority)
            });
            if let Some(src) = matching_src {
                if kept.insert(src) {
                    continue;
                }
            }
            del_rule(h, r).await?;
        }
    }
    Ok(())
}

/// Replies from outer-interface addresses leave by the outer interface through
/// the original gateway, never `wg0`.
///
/// Validates `!addrs.is_empty()` and every prefix in `1..=32` before mutating
/// kernel state. In `table`, installs each unique connected `<net>/<prefix>`
/// (`prefix < 32`) as a link-scope route on `gw.oif` and `default via gw.addr
/// dev gw.oif`, then idempotently installs `from <ip>/32 lookup <table>` at
/// `priority` for all IPv4 addresses (with no L4 port selectors so Linux
/// `rp_filter` `flowi4` lookups succeed).
pub async fn add_reply_rules(
    h: &Handle,
    addrs: &[(Ipv4Addr, u8)],
    gw: &Gateway,
    table: u32,
    priority: u32,
) -> Result<(), NetError> {
    if addrs.is_empty() {
        return Err(NetError::NoOuterAddresses);
    }
    for &(_, prefix) in addrs {
        validate_prefix_v4(prefix)?;
    }

    let mut subnets = BTreeSet::new();
    let mut srcs = BTreeSet::new();
    for &(ip, prefix) in addrs {
        srcs.insert(ip);
        if prefix < 32 {
            subnets.insert((network_v4(ip, prefix), prefix));
        }
    }

    for (net, prefix) in subnets {
        let subnet = RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(net, prefix)
            .output_interface(gw.oif)
            .scope(RouteScope::Link)
            .table_id(table)
            .build();
        h.route()
            .add(subnet)
            .replace()
            .execute()
            .await
            .map_err(nl("reply table subnet route"))?;
    }

    let default = RouteMessageBuilder::<Ipv4Addr>::new()
        .table_id(table)
        .gateway(gw.addr)
        .output_interface(gw.oif)
        .build();
    h.route()
        .add(default)
        .replace()
        .execute()
        .await
        .map_err(nl("reply table route"))?;

    sync_reply_rules(h, &srcs, table, priority).await
}

/// Convenience wrapper over [`add_reply_rules`] for a single address.
pub async fn add_reply_rule(
    h: &Handle,
    src: Ipv4Addr,
    prefix: u8,
    gw: &Gateway,
    table: u32,
    priority: u32,
) -> Result<(), NetError> {
    add_reply_rules(h, &[(src, prefix)], gw, table, priority).await
}

/// Writes `nameserver <ip>` lines for the IPv4 entries of `dns`, in place:
/// /etc/resolv.conf is a bind mount, so rename is not possible. The file must
/// already exist. The outer nameservers found in the current file (see
/// [`resolv::outer_nameservers`]) are kept as marker comments, so a restarted
/// container can still resolve the PIA server list before the tunnel is up.
pub fn write_resolver(path: &Path, dns: &[IpAddr]) -> std::io::Result<()> {
    use std::io::{Read as _, Seek as _};

    let invalid = |msg: &str| std::io::Error::new(std::io::ErrorKind::InvalidInput, msg.to_owned());
    if !dns.iter().any(IpAddr::is_ipv4) {
        return Err(invalid(&NetError::NoIpv4Dns.to_string()));
    }
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(invalid("resolver path must be a regular file"));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(path)?;
    if !f.metadata()?.file_type().is_file() {
        return Err(invalid("resolver path must be a regular file"));
    }
    let mut current = String::new();
    (&mut f)
        .take(MAX_RESOLV_BYTES)
        .read_to_string(&mut current)?;
    // A file without usable outer nameservers has nothing to keep.
    let outer = resolv::outer_nameservers(&current).unwrap_or_default();
    let body =
        resolv::render(dns, &outer).ok_or_else(|| invalid(&NetError::NoIpv4Dns.to_string()))?;
    f.set_len(0)?;
    f.rewind()?;
    f.write_all(body.as_bytes())?;
    f.sync_all()
}

/// Most bytes of the current resolver file read by [`write_resolver`].
const MAX_RESOLV_BYTES: u64 = 65_536;

/// The IPv4 addresses (with prefix length) on an interface index.
pub async fn ipv4_addresses(h: &Handle, index: u32) -> Result<Vec<(Ipv4Addr, u8)>, NetError> {
    let msgs: Vec<_> = h
        .address()
        .get()
        .execute()
        .try_collect()
        .await
        .map_err(nl("address dump"))?;
    let mut out = Vec::new();
    for m in msgs.into_iter().filter(|m| m.header.index == index) {
        for a in &m.attributes {
            if let AddressAttribute::Address(IpAddr::V4(v4)) = a {
                out.push((*v4, m.header.prefix_len));
            }
        }
    }
    Ok(out)
}

/// Re-adds the IPv4 neighbour entry for `ip` on `ifname` as NUD_REACHABLE with
/// its current link-layer address (replace). The entry stays confirmed, so the
/// kernel sends no ARP probe for the next hop, yet a gratuitous ARP from a
/// restarted endpoint (new MAC) can still update it.
///
/// Returns `Ok(true)` when the entry was refreshed, and `Ok(false)` when there
/// is no usable entry (missing, INCOMPLETE, FAILED or no link-layer address).
/// Never touches the firewall.
pub async fn refresh_neighbour(h: &Handle, ifname: &str, ip: Ipv4Addr) -> Result<bool, NetError> {
    let idx = require_link_index_on(h, ifname).await?;
    let Some(entry) = neighbour_entry(h, idx, ip).await? else {
        return Ok(false);
    };
    match entry.header.state {
        NeighbourState::Permanent
        | NeighbourState::Reachable
        | NeighbourState::Stale
        | NeighbourState::Delay
        | NeighbourState::Probe => {
            let Some(lla) = link_layer_address(&entry) else {
                return Ok(false);
            };
            h.neighbours()
                .add(idx, IpAddr::V4(ip))
                .link_layer_address(&lla)
                .state(NeighbourState::Reachable)
                .replace()
                .execute()
                .await
                .map_err(nl("neighbour refresh"))?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// The IPv4 neighbour entry for `ip` on the interface with index `idx`.
async fn neighbour_entry(
    h: &Handle,
    idx: u32,
    ip: Ipv4Addr,
) -> Result<Option<NeighbourMessage>, NetError> {
    let entries: Vec<NeighbourMessage> = h
        .neighbours()
        .get()
        .set_address_family(AddressFamily::Inet)
        .execute()
        .try_collect()
        .await
        .map_err(nl("neighbour dump"))?;
    Ok(entries.into_iter().find(|m| {
        m.header.ifindex == idx
            && m.attributes
                .iter()
                .any(|a| matches!(a, NeighbourAttribute::Destination(NeighbourAddress::Inet(d)) if *d == ip))
    }))
}

/// The link-layer address attribute of a neighbour entry, if present.
fn link_layer_address(m: &NeighbourMessage) -> Option<Vec<u8>> {
    m.attributes.iter().find_map(|a| match a {
        NeighbourAttribute::LinkLayerAddress(b) => Some(b.clone()),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("net-test-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("resolv.conf")
    }

    #[test]
    fn on_link_inside_prefix() {
        let addrs = [(Ipv4Addr::new(192, 168, 1, 20), 24)];
        assert!(on_link(Ipv4Addr::new(192, 168, 1, 1), &addrs));
        assert!(on_link(Ipv4Addr::new(192, 168, 1, 254), &addrs));
    }

    #[test]
    fn on_link_outside_prefix() {
        let addrs = [(Ipv4Addr::new(192, 168, 1, 20), 24)];
        assert!(!on_link(Ipv4Addr::new(192, 168, 2, 1), &addrs));
        assert!(!on_link(Ipv4Addr::new(10, 241, 0, 2), &addrs));
        assert!(!on_link(Ipv4Addr::new(10, 241, 0, 2), &[]));
    }

    #[test]
    fn network_v4_masks_host_bits() {
        let a = Ipv4Addr::new(172, 18, 0, 5);
        assert_eq!(network_v4(a, 24), Ipv4Addr::new(172, 18, 0, 0));
        assert_eq!(network_v4(a, 16), Ipv4Addr::new(172, 18, 0, 0));
        assert_eq!(
            network_v4(Ipv4Addr::new(172, 18, 99, 5), 16),
            Ipv4Addr::new(172, 18, 0, 0)
        );
    }

    #[test]
    fn network_v4_slash_32_is_the_address() {
        let a = Ipv4Addr::new(10, 0, 0, 5);
        assert_eq!(network_v4(a, 32), a);
    }

    #[test]
    fn network_v4_slash_0_is_everything() {
        assert_eq!(
            network_v4(Ipv4Addr::new(192, 168, 1, 20), 0),
            Ipv4Addr::UNSPECIFIED
        );
    }

    #[test]
    fn on_link_slash_32_matches_only_the_address() {
        let addrs = [(Ipv4Addr::new(10, 0, 0, 5), 32)];
        assert!(on_link(Ipv4Addr::new(10, 0, 0, 5), &addrs));
        assert!(!on_link(Ipv4Addr::new(10, 0, 0, 1), &addrs));
        assert!(!on_link(Ipv4Addr::new(10, 0, 0, 6), &addrs));
    }

    #[test]
    fn write_resolver_in_place() {
        use std::os::unix::fs::MetadataExt;
        let p = tmp("inplace");
        std::fs::write(&p, "search old\nnameserver 1.1.1.1\n").unwrap();
        let ino = std::fs::metadata(&p).unwrap().ino();
        write_resolver(&p, &[IpAddr::V4("10.232.0.10".parse().unwrap())]).unwrap();
        // The outer nameserver survives as a marker comment (PIA_REGION restarts).
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            "nameserver 10.232.0.10\n# vpn-sidecar outer-nameserver 1.1.1.1\n"
        );
        assert_eq!(std::fs::metadata(&p).unwrap().ino(), ino);
    }

    #[test]
    fn write_resolver_filters_ipv6() {
        let p = tmp("v6");
        std::fs::write(&p, "x").unwrap();
        let dns = [
            IpAddr::V6("fd00::53".parse().unwrap()),
            IpAddr::V4("10.0.0.1".parse().unwrap()),
            IpAddr::V4("10.0.0.2".parse().unwrap()),
        ];
        write_resolver(&p, &dns).unwrap();
        assert_eq!(
            std::fs::read_to_string(&p).unwrap(),
            "nameserver 10.0.0.1\nnameserver 10.0.0.2\n"
        );
    }

    #[test]
    fn write_resolver_rejects_no_ipv4() {
        let p = tmp("nov4");
        std::fs::write(&p, "keep").unwrap();
        assert!(write_resolver(&p, &[]).is_err());
        assert!(write_resolver(&p, &[IpAddr::V6("fd00::53".parse().unwrap())]).is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "keep");
    }

    #[test]
    fn write_resolver_missing_file_is_error_and_not_created() {
        let p = tmp("missing");
        std::fs::remove_file(&p).ok();
        assert!(write_resolver(&p, &[IpAddr::V4(Ipv4Addr::LOCALHOST)]).is_err());
        assert!(!p.exists());
    }

    #[test]
    fn write_resolver_rejects_symlink_and_leaves_target_untouched() {
        let dir = std::env::temp_dir().join(format!("net-test-{}-symlink", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target.conf");
        let link = dir.join("resolv.conf");
        std::fs::remove_file(&link).ok();
        std::fs::write(&target, "untouched\n").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = write_resolver(&link, &[IpAddr::V4("10.232.0.10".parse().unwrap())]).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "untouched\n");

        std::fs::remove_file(&link).ok();
        std::fs::remove_file(&target).ok();
    }

    #[test]
    fn write_resolver_rejects_directory() {
        let dir = std::env::temp_dir().join(format!("net-test-{}-dir", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let err = write_resolver(&dir, &[IpAddr::V4("10.232.0.10".parse().unwrap())]).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn validate_prefix_v4_accepts_1_to_32_and_rejects_0_or_33() {
        assert!(validate_prefix_v4(1).is_ok());
        assert!(validate_prefix_v4(24).is_ok());
        assert!(validate_prefix_v4(32).is_ok());
        assert!(matches!(
            validate_prefix_v4(0),
            Err(NetError::InvalidPrefix(0))
        ));
        assert!(matches!(
            validate_prefix_v4(33),
            Err(NetError::InvalidPrefix(33))
        ));
    }

    #[test]
    fn link_name_from_attributes_extracts_ifname() {
        assert_eq!(link_name_from_attributes(&[]), None);
        assert_eq!(
            link_name_from_attributes(&[
                LinkAttribute::Mtu(1500),
                LinkAttribute::IfName("ens5".into())
            ]),
            Some("ens5".to_string())
        );
    }

    fn base_wg_rule(fwmark: u32) -> RuleMessage {
        let mut r = RuleMessage::default();
        r.header.family = AddressFamily::Inet;
        r.header.action = RuleAction::ToTable;
        r.header.flags = RuleFlags::Invert;
        r.attributes = vec![
            RuleAttribute::Priority(WG_RULE_PRIORITY),
            RuleAttribute::Table(WG_TABLE),
            RuleAttribute::FwMark(fwmark),
            RuleAttribute::FwMask(u32::MAX),
        ];
        r
    }

    #[test]
    fn wg_rule_matcher_accepts_omitted_or_full_fwmask_and_rejects_stale_variants() {
        let mark = 0xca6c;
        assert!(is_desired_wg_rule(&base_wg_rule(mark), mark));

        // Kernel omits FRA_FWMASK when mask is 0xffff_ffff.
        let mut omitted_mask = base_wg_rule(mark);
        omitted_mask
            .attributes
            .retain(|a| !matches!(a, RuleAttribute::FwMask(_)));
        assert!(is_desired_wg_rule(&omitted_mask, mark));

        // Wrong mark / partial mask / missing Invert / L4 port selector are all rejected.
        assert!(!is_desired_wg_rule(&base_wg_rule(mark + 1), mark));

        let mut partial_mask = base_wg_rule(mark);
        partial_mask
            .attributes
            .retain(|a| !matches!(a, RuleAttribute::FwMask(_)));
        partial_mask.attributes.push(RuleAttribute::FwMask(0xff));
        assert!(!is_desired_wg_rule(&partial_mask, mark));

        let mut no_invert = base_wg_rule(mark);
        no_invert.header.flags = RuleFlags::empty();
        assert!(!is_desired_wg_rule(&no_invert, mark));

        let mut with_src = base_wg_rule(mark);
        with_src.header.src_len = 32;
        with_src
            .attributes
            .push(RuleAttribute::Source(IpAddr::V4(Ipv4Addr::new(
                10, 0, 0, 2,
            ))));
        assert!(!is_desired_wg_rule(&with_src, mark));
    }

    #[test]
    fn reply_rule_matcher_rejects_l4_selectors_and_wrong_fields() {
        let src = Ipv4Addr::new(192, 168, 1, 10);
        let mut r = RuleMessage::default();
        r.header.family = AddressFamily::Inet;
        r.header.action = RuleAction::ToTable;
        r.header.src_len = 32;
        r.attributes = vec![
            RuleAttribute::Priority(REPLY_RULE_PRIORITY),
            RuleAttribute::Table(REPLY_TABLE),
            RuleAttribute::Source(IpAddr::V4(src)),
        ];
        assert!(is_desired_reply_rule(
            &r,
            src,
            REPLY_TABLE,
            REPLY_RULE_PRIORITY
        ));

        let mut with_dport = r.clone();
        with_dport
            .attributes
            .push(RuleAttribute::DestinationPortRange(
                rtnetlink::packet_route::rule::RulePortRange {
                    start: 9091,
                    end: 9091,
                },
            ));
        assert!(!is_desired_reply_rule(
            &with_dport,
            src,
            REPLY_TABLE,
            REPLY_RULE_PRIORITY
        ));
    }

    #[test]
    fn wg_rule_cleanup_predicate_matches_priority_or_table() {
        let by_both = base_wg_rule(0xca6c);
        assert!(is_wg_rule(&by_both));

        let mut by_prio_only = base_wg_rule(0xca6c);
        by_prio_only.attributes = vec![
            RuleAttribute::Priority(WG_RULE_PRIORITY),
            RuleAttribute::Table(RT_TABLE_MAIN),
        ];
        assert!(is_wg_rule(&by_prio_only));

        let mut by_table_only = RuleMessage::default();
        by_table_only.attributes =
            vec![RuleAttribute::Priority(500), RuleAttribute::Table(WG_TABLE)];
        assert!(is_wg_rule(&by_table_only));

        let mut unrelated = RuleMessage::default();
        unrelated.attributes = vec![
            RuleAttribute::Priority(REPLY_RULE_PRIORITY),
            RuleAttribute::Table(REPLY_TABLE),
        ];
        assert!(!is_wg_rule(&unrelated));
    }
}
