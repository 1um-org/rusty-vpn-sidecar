//! Shared test-only helpers for integration tests.

use futures::TryStreamExt;
use rtnetlink::packet_route::rule::RuleMessage;
use rtnetlink::{Handle, IpVersion};
use vpn_sidecar::net::NetError;

#[cfg(target_os = "linux")]
#[allow(dead_code)]
const RPC_PORT: u16 = 9091;

/// The ruleset `nft list ruleset` prints for the table after `apply_drop_all()`.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub fn expected_drop_all_ruleset() -> String {
    let table = vpn_sidecar::firewall::TABLE;
    format!(
        "table inet {table} {{\n\
         \tchain input {{\n\
         \t\ttype filter hook input priority filter; policy drop;\n\
         \t\tiifname \"lo\" accept\n\
         \t}}\n\
         \n\
         \tchain output {{\n\
         \t\ttype filter hook output priority filter; policy drop;\n\
         \t\toifname \"lo\" accept\n\
         \t}}\n\
         }}\n"
    )
}

/// The ruleset `nft list ruleset` prints for the table after `apply(endpoint)`.
#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub fn expected_ruleset(endpoint: std::net::SocketAddr) -> String {
    let table = vpn_sidecar::firewall::TABLE;
    let (kw, ip) = match endpoint.ip() {
        std::net::IpAddr::V4(a) => ("ip", a.to_string()),
        std::net::IpAddr::V6(a) => ("ip6", a.to_string()),
    };
    let port = endpoint.port();
    format!(
        "table inet {table} {{\n\
         \tchain input {{\n\
         \t\ttype filter hook input priority filter; policy drop;\n\
         \t\tiifname \"lo\" accept\n\
         \t\tiifname \"eth0\" {kw} saddr {ip} udp sport {port} ct state established accept\n\
         \t\tiifname \"wg0\" accept\n\
         \t\tiifname \"eth0\" tcp dport {RPC_PORT} accept\n\
         \t}}\n\
         \n\
         \tchain output {{\n\
         \t\ttype filter hook output priority filter; policy drop;\n\
         \t\toifname \"lo\" accept\n\
         \t\toifname \"eth0\" {kw} daddr {ip} udp dport {port} accept\n\
         \t\toifname \"wg0\" accept\n\
         \t\toifname \"eth0\" tcp sport {RPC_PORT} ct state established accept\n\
         \t}}\n\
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
