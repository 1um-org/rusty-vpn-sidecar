//! wg0 address, routes, policy rules and resolver.
//!
//! All kernel state is changed over netlink (rtnetlink). Every function is
//! idempotent: an existing address, route or rule is treated as success.

use std::fmt;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroI32;
use std::path::Path;

use futures::TryStreamExt;
use rtnetlink::packet_route::address::AddressAttribute;
use rtnetlink::packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourMessage, NeighbourState,
};
use rtnetlink::packet_route::AddressFamily;
use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute, RouteMessage};
use rtnetlink::packet_route::rule::RuleAction;
use rtnetlink::{Handle, IpVersion, RouteMessageBuilder};

use crate::config::IpCidr;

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
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetError::Netlink { op, msg } => write!(f, "{op}: {msg}"),
            NetError::NoInterface(name) => write!(f, "interface {name} not found"),
            NetError::NoIpv4Dns => write!(f, "no IPv4 DNS server given"),
        }
    }
}

impl std::error::Error for NetError {}

fn nl<E: fmt::Display>(op: &'static str) -> impl FnOnce(E) -> NetError {
    move |e| NetError::Netlink { op, msg: e.to_string() }
}

/// True when a netlink error is EEXIST (object already present).
fn is_exists(e: &rtnetlink::Error) -> bool {
    match e {
        rtnetlink::Error::NetlinkError(m) => {
            m.code.map(NonZeroI32::get).map(i32::abs) == Some(libc::EEXIST)
        }
        _ => false,
    }
}

/// Maps an rtnetlink result to `Ok` on success or EEXIST.
fn ok_or_exists(op: &'static str, r: Result<(), rtnetlink::Error>) -> Result<(), NetError> {
    match r {
        Ok(()) => Ok(()),
        Err(e) if is_exists(&e) => Ok(()),
        Err(e) => Err(nl(op)(e)),
    }
}

/// Index of a link by name.
async fn link_index(h: &Handle, ifname: &str) -> Result<u32, NetError> {
    h.link()
        .get()
        .match_name(ifname.to_string())
        .execute()
        .try_next()
        .await
        .map_err(nl("link get"))?
        .map(|l| l.header.index)
        .ok_or_else(|| NetError::NoInterface(ifname.to_string()))
}

/// Adds the IPv4 addresses to `ifname` and returns the IPv6 ones it skipped
/// (IPv6 is disabled by sysctl).
pub async fn add_addresses(
    h: &Handle,
    ifname: &str,
    addrs: &[IpCidr],
) -> Result<Vec<IpCidr>, NetError> {
    let skipped: Vec<IpCidr> = addrs.iter().filter(|a| !a.addr.is_ipv4()).cloned().collect();
    let v4: Vec<&IpCidr> = addrs.iter().filter(|a| a.addr.is_ipv4()).collect();
    if v4.is_empty() {
        return Ok(skipped);
    }
    let idx = link_index(h, ifname).await?;
    for a in v4 {
        let r = h.address().add(idx, a.addr, a.prefix).replace().execute().await;
        ok_or_exists("address add", r)?;
    }
    Ok(skipped)
}

/// The original IPv4 default gateway from the main table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gateway {
    pub addr: Ipv4Addr,
    pub oif: u32,
}

/// Reads the IPv4 default route with a gateway from the main table.
/// Must run before the default route is replaced.
pub async fn default_gateway_v4(h: &Handle) -> Result<Option<Gateway>, NetError> {
    let routes: Vec<RouteMessage> = h
        .route()
        .get(RouteMessageBuilder::<Ipv4Addr>::new().table_id(RT_TABLE_MAIN).build())
        .execute()
        .try_collect()
        .await
        .map_err(nl("route dump"))?;
    for r in routes {
        if r.header.destination_prefix_length != 0 || route_table(&r) != RT_TABLE_MAIN {
            continue;
        }
        let mut gw = None;
        let mut oif = None;
        for a in &r.attributes {
            match a {
                RouteAttribute::Gateway(RouteAddress::Inet(g)) => gw = Some(*g),
                RouteAttribute::Oif(i) => oif = Some(*i),
                _ => {}
            }
        }
        if let (Some(addr), Some(oif)) = (gw, oif) {
            return Ok(Some(Gateway { addr, oif }));
        }
    }
    Ok(None)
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

/// Host route to the VPN endpoint via the original gateway, so WireGuard's
/// own UDP keeps leaving by eth0 once the default route moves.
pub async fn add_endpoint_route(h: &Handle, endpoint: Ipv4Addr, gw: &Gateway) -> Result<(), NetError> {
    let r = RouteMessageBuilder::<Ipv4Addr>::new()
        .destination_prefix(endpoint, 32)
        .gateway(gw.addr)
        .output_interface(gw.oif)
        .build();
    h.route().add(r).replace().execute().await.map_err(nl("endpoint route"))
}

/// Replaces the main-table default route with one via `ifname`.
pub async fn set_default_route(h: &Handle, ifname: &str) -> Result<(), NetError> {
    let idx = link_index(h, ifname).await?;
    let r = RouteMessageBuilder::<Ipv4Addr>::new().output_interface(idx).build();
    h.route().add(r).replace().execute().await.map_err(nl("default route"))
}

/// Replies from `src` leave by the original gateway: a default route in
/// `table` via gw, and a policy rule `from src/32 lookup table`.
pub async fn add_reply_rule(
    h: &Handle,
    src: Ipv4Addr,
    gw: &Gateway,
    table: u32,
    priority: u32,
) -> Result<(), NetError> {
    let r = RouteMessageBuilder::<Ipv4Addr>::new()
        .table_id(table)
        .gateway(gw.addr)
        .output_interface(gw.oif)
        .build();
    h.route().add(r).replace().execute().await.map_err(nl("reply table route"))?;

    let rule = h
        .rule()
        .add()
        .v4()
        .source_prefix(src, 32)
        .action(RuleAction::ToTable)
        .table_id(table)
        .priority(priority)
        .execute()
        .await;
    ok_or_exists("reply rule", rule)
}

/// Writes `nameserver <ip>` lines for the IPv4 entries of `dns`, in place:
/// /etc/resolv.conf is a bind mount, so rename is not possible. The file must
/// already exist.
pub fn write_resolver(path: &Path, dns: &[IpAddr]) -> std::io::Result<()> {
    let mut body = String::new();
    for ip in dns {
        if let IpAddr::V4(v4) = ip {
            body.push_str(&format!("nameserver {v4}\n"));
        }
    }
    if body.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            NetError::NoIpv4Dns.to_string(),
        ));
    }
    let mut f = std::fs::OpenOptions::new().write(true).truncate(true).open(path)?;
    f.write_all(body.as_bytes())
}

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

/// All IPv4 policy rules.
pub async fn ipv4_rules(
    h: &Handle,
) -> Result<Vec<rtnetlink::packet_route::rule::RuleMessage>, NetError> {
    h.rule()
        .get(IpVersion::V4)
        .execute()
        .try_collect()
        .await
        .map_err(nl("rule dump"))
}

/// Pins the IPv4 neighbour entry for `ip` on `ifname` as NUD_PERMANENT, keeping
/// its link-layer address. Used so the endpoint next hop never needs ARP, which
/// means zero ARP frames in the leak windows while the tunnel comes up.
///
/// Returns `Ok(true)` when the entry is (now) permanent, and `Ok(false)` when
/// there is no usable entry (missing, INCOMPLETE, FAILED or no link-layer
/// address). Never touches the firewall.
pub async fn pin_neighbour(h: &Handle, ifname: &str, ip: Ipv4Addr) -> Result<bool, NetError> {
    let idx = link_index(h, ifname).await?;
    let Some(entry) = neighbour_entry(h, idx, ip).await? else {
        return Ok(false);
    };
    match entry.header.state {
        NeighbourState::Permanent => Ok(true),
        NeighbourState::Reachable
        | NeighbourState::Stale
        | NeighbourState::Delay
        | NeighbourState::Probe => {
            let Some(lla) = link_layer_address(&entry) else {
                return Ok(false);
            };
            h.neighbours()
                .add(idx, IpAddr::V4(ip))
                .link_layer_address(&lla)
                .state(NeighbourState::Permanent)
                .replace()
                .execute()
                .await
                .map_err(nl("neighbour pin"))?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// The IPv4 neighbour entry for `ip` on the interface with index `idx`.
async fn neighbour_entry(h: &Handle, idx: u32, ip: Ipv4Addr) -> Result<Option<NeighbourMessage>, NetError> {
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
    fn write_resolver_in_place() {
        use std::os::unix::fs::MetadataExt;
        let p = tmp("inplace");
        std::fs::write(&p, "search old\nnameserver 1.1.1.1\n").unwrap();
        let ino = std::fs::metadata(&p).unwrap().ino();
        write_resolver(&p, &[IpAddr::V4("10.232.0.10".parse().unwrap())]).unwrap();
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "nameserver 10.232.0.10\n");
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
}
