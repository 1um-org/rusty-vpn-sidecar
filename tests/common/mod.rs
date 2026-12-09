//! Shared test-only helpers for integration tests.

pub mod pki;

use futures::TryStreamExt;
use rtnetlink::packet_route::rule::RuleMessage;
use rtnetlink::{Handle, IpVersion};
use vpn_sidecar::net::NetError;

#[cfg(target_os = "linux")]
const BASELINE_FORWARD: &str = "\tchain forward {\n\
\t\ttype filter hook forward priority filter; policy drop;\n\
\t\tct state invalid drop\n\
\t\tmeta nfproto ipv6 drop\n\
\t}\n";

#[cfg(target_os = "linux")]
const BASELINE_INPUT: &str = "\tchain input {\n\
\t\ttype filter hook input priority filter; policy drop;\n\
\t\tct state invalid drop\n\
\t\tmeta nfproto ipv6 drop\n\
\t\tip saddr 127.0.0.11 drop\n\
\t\tip daddr 127.0.0.11 drop\n\
\t\tiifname \"lo\" accept\n";

#[cfg(target_os = "linux")]
const BASELINE_OUTPUT: &str = "\tchain output {\n\
\t\ttype filter hook output priority filter; policy drop;\n\
\t\tct state invalid drop\n\
\t\tmeta nfproto ipv6 drop\n\
\t\tip daddr 127.0.0.11 drop\n\
\t\tip saddr 127.0.0.11 drop\n\
\t\toifname \"lo\" accept\n";

#[cfg(target_os = "linux")]
fn format_cidr(cidr: vpn_sidecar::env::Ipv4Cidr) -> String {
    let p = u32::from(cidr.prefix.min(32));
    let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
    let net = std::net::Ipv4Addr::from(u32::from(cidr.addr) & mask);
    if cidr.prefix == 32 {
        net.to_string()
    } else {
        format!("{net}/{}", cidr.prefix)
    }
}

/// The ruleset `nft list table inet vpn_sidecar` prints after `apply_drop_all()`.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub fn expected_drop_all_ruleset() -> String {
    let table = vpn_sidecar::firewall::TABLE;
    format!(
        "table inet {table} {{\n\
         {BASELINE_FORWARD}\n\
         {BASELINE_INPUT}\t}}\n\n\
         {BASELINE_OUTPUT}\t}}\n\
         }}\n"
    )
}

/// The ruleset `nft list table inet vpn_sidecar` prints after `apply_bootstrap(...)`.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub fn expected_bootstrap_ruleset(
    outer_iface: &str,
    targets: &[(std::net::Ipv4Addr, u16)],
) -> String {
    let pinned: Vec<_> = targets
        .iter()
        .map(|&(ip, port)| ("tcp", ip, port))
        .collect();
    expected_pinned_ruleset(outer_iface, &pinned)
}

/// The ruleset `nft list table inet vpn_sidecar` prints after
/// `apply_serverlist_bootstrap(...)`: UDP/53 to `dns`, TCP/443 to `https`.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub fn expected_serverlist_bootstrap_ruleset(
    outer_iface: &str,
    dns: &[std::net::Ipv4Addr],
    https: &[std::net::Ipv4Addr],
) -> String {
    let pinned: Vec<_> = dns
        .iter()
        .map(|&ip| ("udp", ip, 53))
        .chain(https.iter().map(|&ip| ("tcp", ip, 443)))
        .collect();
    expected_pinned_ruleset(outer_iface, &pinned)
}

/// Baseline plus, per unique `(proto, ip, port)`, an established/related
/// input rule from `ip` and an output rule to `ip` on `outer_iface`.
#[cfg(target_os = "linux")]
fn expected_pinned_ruleset(
    outer_iface: &str,
    targets: &[(&str, std::net::Ipv4Addr, u16)],
) -> String {
    use std::collections::HashSet;
    use std::fmt::Write as _;

    let table = vpn_sidecar::firewall::TABLE;
    let mut unique = Vec::new();
    let mut seen = HashSet::new();
    for &t in targets {
        if seen.insert(t) {
            unique.push(t);
        }
    }

    let mut input_extra = String::new();
    let mut output_extra = String::new();
    for (proto, ip, port) in unique {
        let _ = writeln!(
            input_extra,
            "\t\tiifname \"{outer_iface}\" ip saddr {ip} {proto} sport {port} ct state established,related accept"
        );
        let _ = writeln!(
            output_extra,
            "\t\toifname \"{outer_iface}\" ip daddr {ip} {proto} dport {port} accept"
        );
    }

    format!(
        "table inet {table} {{\n\
         {BASELINE_FORWARD}\n\
         {BASELINE_INPUT}{input_extra}\t}}\n\n\
         {BASELINE_OUTPUT}{output_extra}\t}}\n\
         }}\n"
    )
}

/// The ruleset `nft list table inet vpn_sidecar` prints after `apply_runtime(...)`.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub fn expected_runtime_ruleset(cfg: &vpn_sidecar::firewall::RuntimeFirewallConfig) -> String {
    use std::collections::HashSet;
    use std::fmt::Write as _;

    let table = vpn_sidecar::firewall::TABLE;
    let outer = &cfg.outer_iface;
    let ep_ip = cfg.endpoint_ip;
    let ep_port = cfg.endpoint_port;
    let mark_hex = format!("0x{:08x}", cfg.wg_fwmark);

    let mut cidrs = Vec::new();
    let mut seen_cidrs = HashSet::new();
    for &c in &cfg.rpc_allow_cidrs {
        let formatted = format_cidr(c);
        if seen_cidrs.insert(formatted.clone()) {
            cidrs.push(formatted);
        }
    }

    let mut input_extra = String::new();
    let _ = writeln!(
        input_extra,
        "\t\tiifname \"{outer}\" ip saddr {ep_ip} udp sport {ep_port} ct state established accept"
    );
    let _ = writeln!(
        input_extra,
        "\t\tiifname \"wg0\" meta nfproto ipv4 ct state established,related accept"
    );
    if let Some(pf) = cfg.forwarded_port {
        let _ = writeln!(
            input_extra,
            "\t\tiifname \"wg0\" meta nfproto ipv4 tcp dport {pf} accept"
        );
        let _ = writeln!(
            input_extra,
            "\t\tiifname \"wg0\" meta nfproto ipv4 udp dport {pf} accept"
        );
    }
    for cidr in &cidrs {
        for &port in &cfg.rpc_ports {
            let _ = writeln!(
                input_extra,
                "\t\tiifname \"{outer}\" ip saddr {cidr} tcp dport {port} accept"
            );
        }
    }

    let mut output_extra = String::new();
    let _ = writeln!(
        output_extra,
        "\t\toifname \"{outer}\" meta mark {mark_hex} ip daddr {ep_ip} udp dport {ep_port} accept"
    );
    let _ = writeln!(output_extra, "\t\toifname \"wg0\" meta nfproto ipv4 accept");
    for cidr in &cidrs {
        for &port in &cfg.rpc_ports {
            let _ = writeln!(
                output_extra,
                "\t\toifname \"{outer}\" ip daddr {cidr} tcp sport {port} ct state established accept"
            );
        }
    }

    format!(
        "table inet {table} {{\n\
         {BASELINE_FORWARD}\n\
         {BASELINE_INPUT}{input_extra}\t}}\n\n\
         {BASELINE_OUTPUT}{output_extra}\t}}\n\
         }}\n"
    )
}

/// All IPv4 policy rules.
#[allow(dead_code)]
pub async fn ipv4_rules(h: &Handle) -> Result<Vec<RuleMessage>, NetError> {
    h.rule()
        .get(IpVersion::V4)
        .execute()
        .try_collect()
        .await
        .map_err(|e| NetError::Netlink {
            op: "rule dump",
            msg: e.to_string(),
        })
}
