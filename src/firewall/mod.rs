//! Kill-switch firewall for the torrent network namespace, applied over netlink.
//!
//! One `inet` table (`vpn_sidecar`) with `forward`, `input`, and `output` base
//! chains, all with policy `drop`. The entire table is replaced atomically in a
//! single `nf_tables` netlink batch (`NFNL_MSG_BATCH_BEGIN`..`BATCH_END`), so
//! the kernel swaps the old ruleset for the new one without a gap. There is
//! no removal function.

mod nft;

use std::collections::HashSet;
use std::fmt;
use std::net::Ipv4Addr;

use crate::env::{Ipv4Cidr, MAX_RPC_CIDRS, MAX_RPC_PORTS};
use nft::{
    ChainHook, L4Proto, RuleBuilder, RuleSpec, CT_STATE_ESTABLISHED, CT_STATE_INVALID,
    CT_STATE_RELATED,
};

/// Name of the nftables table that holds the kill-switch rules.
pub const TABLE: &str = "vpn_sidecar";

/// Maximum number of bootstrap HTTPS targets permitted in [`apply_bootstrap`].
pub const MAX_BOOTSTRAP_TARGETS: usize = 32;

/// Docker embedded DNS loopback address, explicitly dropped in all rulesets.
const DOCKER_DNS_IP: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 11);

/// WireGuard tunnel interface name.
const WG_IFACE: &str = "wg0";

/// Loopback interface name.
const LO_IFACE: &str = "lo";

/// Errors from validating, building, or sending the firewall batch.
#[derive(Debug, PartialEq, Eq)]
pub enum FirewallError {
    /// Input validation or rule construction failed (fail-closed before send).
    Build(String),
    /// Netlink transport or reply framing failed.
    Netlink(String),
    /// Kernel rejected the netlink batch with a specific errno.
    NetlinkErrno { seq: u32, errno: i32 },
}

impl fmt::Display for FirewallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FirewallError::Build(e) => write!(f, "firewall rule build failed: {e}"),
            FirewallError::Netlink(e) => write!(f, "firewall netlink batch failed: {e}"),
            FirewallError::NetlinkErrno { seq, errno } => write!(
                f,
                "firewall netlink batch failed at seq {seq}: errno {errno} ({})",
                std::io::Error::from_raw_os_error(*errno)
            ),
        }
    }
}

impl std::error::Error for FirewallError {}

/// Validated parameters for [`apply_runtime`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeFirewallConfig {
    pub outer_iface: String,
    pub endpoint_ip: Ipv4Addr,
    pub endpoint_port: u16,
    pub wg_fwmark: u32,
    pub rpc_ports: Vec<u16>,
    pub rpc_allow_cidrs: Vec<Ipv4Cidr>,
    pub forwarded_port: Option<u16>,
}

fn validate_outer_iface(iface: &str) -> Result<(), FirewallError> {
    if iface.is_empty()
        || iface.len() > 15
        || iface == LO_IFACE
        || iface == WG_IFACE
        || !iface.bytes().all(|b| b.is_ascii_graphic() && b != b'/')
    {
        return Err(FirewallError::Build("outer_iface is invalid".into()));
    }
    Ok(())
}

fn validate_ipv4_peer(ip: Ipv4Addr, what: &str) -> Result<(), FirewallError> {
    if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() {
        return Err(FirewallError::Build(format!(
            "{what} IPv4 address is disallowed"
        )));
    }
    Ok(())
}

/// Baseline fail-closed rules present in `drop_all`, `bootstrap`, and `runtime`:
/// invalid conntrack drop, IPv6 drop, Docker embedded DNS `127.0.0.11` drop,
/// and loopback accept.
fn baseline_rules() -> Result<Vec<RuleSpec>, FirewallError> {
    let mut rules = Vec::with_capacity(12);

    // forward
    rules.push(
        RuleBuilder::new(ChainHook::Forward)
            .ct_state(CT_STATE_INVALID)
            .drop_verdict(),
    );
    rules.push(
        RuleBuilder::new(ChainHook::Forward)
            .nfproto_ipv6()
            .drop_verdict(),
    );

    // input
    rules.push(
        RuleBuilder::new(ChainHook::Input)
            .ct_state(CT_STATE_INVALID)
            .drop_verdict(),
    );
    rules.push(
        RuleBuilder::new(ChainHook::Input)
            .nfproto_ipv6()
            .drop_verdict(),
    );
    rules.push(
        RuleBuilder::new(ChainHook::Input)
            .saddr_v4(DOCKER_DNS_IP)
            .drop_verdict(),
    );
    rules.push(
        RuleBuilder::new(ChainHook::Input)
            .daddr_v4(DOCKER_DNS_IP)
            .drop_verdict(),
    );
    rules.push(
        RuleBuilder::new(ChainHook::Input)
            .iifname(LO_IFACE)?
            .accept(),
    );

    // output
    rules.push(
        RuleBuilder::new(ChainHook::Output)
            .ct_state(CT_STATE_INVALID)
            .drop_verdict(),
    );
    rules.push(
        RuleBuilder::new(ChainHook::Output)
            .nfproto_ipv6()
            .drop_verdict(),
    );
    rules.push(
        RuleBuilder::new(ChainHook::Output)
            .daddr_v4(DOCKER_DNS_IP)
            .drop_verdict(),
    );
    rules.push(
        RuleBuilder::new(ChainHook::Output)
            .saddr_v4(DOCKER_DNS_IP)
            .drop_verdict(),
    );
    rules.push(
        RuleBuilder::new(ChainHook::Output)
            .oifname(LO_IFACE)?
            .accept(),
    );

    Ok(rules)
}

fn build_bootstrap_rules(
    outer_iface: &str,
    targets: &[(Ipv4Addr, u16)],
) -> Result<Vec<RuleSpec>, FirewallError> {
    validate_outer_iface(outer_iface)?;
    if targets.is_empty() || targets.len() > MAX_BOOTSTRAP_TARGETS {
        return Err(FirewallError::Build(format!(
            "bootstrap targets must contain 1..={MAX_BOOTSTRAP_TARGETS} entries"
        )));
    }

    let mut unique = Vec::with_capacity(targets.len());
    let mut seen = HashSet::with_capacity(targets.len());
    for &(ip, port) in targets {
        validate_ipv4_peer(ip, "bootstrap target")?;
        if port == 0 {
            return Err(FirewallError::Build(
                "bootstrap target port must not be 0".into(),
            ));
        }
        if seen.insert((ip, port)) {
            unique.push((ip, port));
        }
    }

    let mut rules = baseline_rules()?;
    for &(ip, port) in &unique {
        rules.push(
            RuleBuilder::new(ChainHook::Input)
                .iifname(outer_iface)?
                .saddr_v4(ip)
                .sport(L4Proto::Tcp, port)
                .ct_state(CT_STATE_ESTABLISHED | CT_STATE_RELATED)
                .accept(),
        );
    }
    for &(ip, port) in &unique {
        rules.push(
            RuleBuilder::new(ChainHook::Output)
                .oifname(outer_iface)?
                .daddr_v4(ip)
                .dport(L4Proto::Tcp, port)
                .accept(),
        );
    }
    Ok(rules)
}

fn build_runtime_rules(cfg: &RuntimeFirewallConfig) -> Result<Vec<RuleSpec>, FirewallError> {
    validate_outer_iface(&cfg.outer_iface)?;
    validate_ipv4_peer(cfg.endpoint_ip, "endpoint")?;
    if cfg.endpoint_port == 0 {
        return Err(FirewallError::Build("endpoint port must not be 0".into()));
    }
    if cfg.wg_fwmark == 0 {
        return Err(FirewallError::Build("wg_fwmark must not be 0".into()));
    }
    if cfg.rpc_ports.is_empty() || cfg.rpc_ports.len() > MAX_RPC_PORTS {
        return Err(FirewallError::Build(format!(
            "rpc_ports must contain 1..={MAX_RPC_PORTS} entries"
        )));
    }
    let mut seen_ports = HashSet::with_capacity(cfg.rpc_ports.len());
    for &p in &cfg.rpc_ports {
        if p == 0 {
            return Err(FirewallError::Build("rpc_ports must not contain 0".into()));
        }
        if !seen_ports.insert(p) {
            return Err(FirewallError::Build(
                "rpc_ports must not contain duplicates".into(),
            ));
        }
    }

    if cfg.rpc_allow_cidrs.is_empty() || cfg.rpc_allow_cidrs.len() > MAX_RPC_CIDRS {
        return Err(FirewallError::Build(format!(
            "rpc_allow_cidrs must contain 1..={MAX_RPC_CIDRS} entries"
        )));
    }
    let mut unique_cidrs = Vec::with_capacity(cfg.rpc_allow_cidrs.len());
    let mut seen_cidrs = HashSet::with_capacity(cfg.rpc_allow_cidrs.len());
    for &c in &cfg.rpc_allow_cidrs {
        let (_, net_u32) = nft::ipv4_cidr_mask_and_net(c)?;
        let normalized = Ipv4Cidr {
            addr: Ipv4Addr::from(net_u32),
            prefix: c.prefix,
        };
        if seen_cidrs.insert((net_u32, c.prefix)) {
            unique_cidrs.push(normalized);
        }
    }

    if let Some(pf) = cfg.forwarded_port {
        if pf == 0 {
            return Err(FirewallError::Build(
                "forwarded_port must not be 0".into(),
            ));
        }
        if seen_ports.contains(&pf) {
            return Err(FirewallError::Build(
                "forwarded_port must not collide with rpc_ports".into(),
            ));
        }
    }

    let mut rules = baseline_rules()?;

    // input
    rules.push(
        RuleBuilder::new(ChainHook::Input)
            .iifname(&cfg.outer_iface)?
            .saddr_v4(cfg.endpoint_ip)
            .sport(L4Proto::Udp, cfg.endpoint_port)
            .ct_state(CT_STATE_ESTABLISHED)
            .accept(),
    );
    rules.push(
        RuleBuilder::new(ChainHook::Input)
            .iifname(WG_IFACE)?
            .nfproto_ipv4()
            .ct_state(CT_STATE_ESTABLISHED | CT_STATE_RELATED)
            .accept(),
    );
    if let Some(pf) = cfg.forwarded_port {
        rules.push(
            RuleBuilder::new(ChainHook::Input)
                .iifname(WG_IFACE)?
                .nfproto_ipv4()
                .dport(L4Proto::Tcp, pf)
                .accept(),
        );
        rules.push(
            RuleBuilder::new(ChainHook::Input)
                .iifname(WG_IFACE)?
                .nfproto_ipv4()
                .dport(L4Proto::Udp, pf)
                .accept(),
        );
    }
    for &cidr in &unique_cidrs {
        for &port in &cfg.rpc_ports {
            rules.push(
                RuleBuilder::new(ChainHook::Input)
                    .iifname(&cfg.outer_iface)?
                    .saddr_cidr_v4(cidr)?
                    .dport(L4Proto::Tcp, port)
                    .accept(),
            );
        }
    }

    // output
    rules.push(
        RuleBuilder::new(ChainHook::Output)
            .oifname(&cfg.outer_iface)?
            .mark(cfg.wg_fwmark)
            .daddr_v4(cfg.endpoint_ip)
            .dport(L4Proto::Udp, cfg.endpoint_port)
            .accept(),
    );
    rules.push(
        RuleBuilder::new(ChainHook::Output)
            .oifname(WG_IFACE)?
            .nfproto_ipv4()
            .accept(),
    );
    for &cidr in &unique_cidrs {
        for &port in &cfg.rpc_ports {
            rules.push(
                RuleBuilder::new(ChainHook::Output)
                    .oifname(&cfg.outer_iface)?
                    .daddr_cidr_v4(cidr)?
                    .sport(L4Proto::Tcp, port)
                    .ct_state(CT_STATE_ESTABLISHED)
                    .accept(),
            );
        }
    }

    Ok(rules)
}

/// Replaces `vpn_sidecar` atomically with a drop-everything baseline ruleset:
/// `forward`, `input`, and `output` drop by default, invalid conntrack and IPv6
/// are dropped, Docker embedded DNS `127.0.0.11` is dropped, and only loopback
/// (`lo`) is accepted.
pub fn apply_drop_all() -> Result<(), FirewallError> {
    let rules = baseline_rules()?;
    nft::apply_table(TABLE, &rules)
}

/// Replaces `vpn_sidecar` atomically with bootstrap rules allowing only
/// HTTPS (TCP) to the pinned `(ip, port)` targets on `outer_iface`, alongside
/// the fail-closed baseline (no DNS, no UDP, no RPC, no `wg0`).
pub fn apply_bootstrap(outer_iface: &str, targets: &[(Ipv4Addr, u16)]) -> Result<(), FirewallError> {
    let rules = build_bootstrap_rules(outer_iface, targets)?;
    nft::apply_table(TABLE, &rules)
}

/// Replaces `vpn_sidecar` atomically with hardened runtime rules: `wg_fwmark`
/// required for endpoint UDP output on `outer_iface`, restricted `wg0` inbound
/// (`established,related` plus optional `forwarded_port`), and CIDR-restricted
/// TCP RPC access on `outer_iface`.
pub fn apply_runtime(cfg: &RuntimeFirewallConfig) -> Result<(), FirewallError> {
    let rules = build_runtime_rules(cfg)?;
    nft::apply_table(TABLE, &rules)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nft::{Expr, CT_STATE_INVALID};

    fn valid_runtime_cfg() -> RuntimeFirewallConfig {
        RuntimeFirewallConfig {
            outer_iface: "ens3".into(),
            endpoint_ip: Ipv4Addr::new(10, 9, 9, 9),
            endpoint_port: 51820,
            wg_fwmark: 0xca6c,
            rpc_ports: vec![9091],
            rpc_allow_cidrs: vec![Ipv4Cidr {
                addr: Ipv4Addr::new(10, 0, 0, 0),
                prefix: 8,
            }],
            forwarded_port: None,
        }
    }

    #[test]
    fn baseline_has_forward_invalid_ipv6_docker_dns_and_lo() {
        let rules = baseline_rules().unwrap();
        assert_eq!(rules.len(), 12);
        assert_eq!(rules[0].chain, ChainHook::Forward);
        assert_eq!(rules[2].chain, ChainHook::Input);
        assert_eq!(rules[7].chain, ChainHook::Output);
        // Every chain starts with ct state invalid drop
        for idx in [0, 2, 7] {
            assert!(matches!(
                rules[idx].exprs.as_slice(),
                [
                    Expr::CtState,
                    Expr::BitwiseMaskXor { mask, .. },
                    Expr::Cmp { .. },
                    Expr::Verdict(0)
                ] if *mask == CT_STATE_INVALID.to_ne_bytes()
            ));
        }
    }

    #[test]
    fn bootstrap_validates_inputs_and_deduplicates_targets() {
        for bad_iface in ["", "lo", "wg0", "too_long_iface_name", "en/0", "en 0"] {
            assert!(matches!(
                build_bootstrap_rules(bad_iface, &[(Ipv4Addr::new(1, 2, 3, 4), 443)]),
                Err(FirewallError::Build(_))
            ));
        }
        assert!(build_bootstrap_rules("ens3", &[]).is_err());
        let too_many: Vec<_> = (1..=33)
            .map(|i| (Ipv4Addr::new(198, 51, 100, i), 443))
            .collect();
        assert!(build_bootstrap_rules("ens3", &too_many).is_err());
        assert!(build_bootstrap_rules("ens3", &[(Ipv4Addr::UNSPECIFIED, 443)]).is_err());
        assert!(build_bootstrap_rules("ens3", &[(Ipv4Addr::new(224, 0, 0, 1), 443)]).is_err());
        assert!(build_bootstrap_rules("ens3", &[(Ipv4Addr::new(198, 51, 100, 1), 0)]).is_err());

        let rules = build_bootstrap_rules(
            "ens3",
            &[
                (Ipv4Addr::new(198, 51, 100, 10), 443),
                (Ipv4Addr::new(198, 51, 100, 10), 443),
                (Ipv4Addr::new(198, 51, 100, 11), 8443),
            ],
        )
        .unwrap();
        // 12 baseline + 2 unique input + 2 unique output = 16
        assert_eq!(rules.len(), 16);
    }

    #[test]
    fn runtime_validation_fails_closed_on_all_invalid_fields() {
        let mut c = valid_runtime_cfg();
        c.outer_iface = "lo".into();
        assert!(build_runtime_rules(&c).is_err());

        let mut c = valid_runtime_cfg();
        c.outer_iface = "wg0".into();
        assert!(build_runtime_rules(&c).is_err());

        let mut c = valid_runtime_cfg();
        c.endpoint_ip = Ipv4Addr::UNSPECIFIED;
        assert!(build_runtime_rules(&c).is_err());

        let mut c = valid_runtime_cfg();
        c.endpoint_ip = Ipv4Addr::new(239, 0, 0, 1);
        assert!(build_runtime_rules(&c).is_err());

        let mut c = valid_runtime_cfg();
        c.endpoint_port = 0;
        assert!(build_runtime_rules(&c).is_err());

        let mut c = valid_runtime_cfg();
        c.wg_fwmark = 0;
        assert!(build_runtime_rules(&c).is_err());

        let mut c = valid_runtime_cfg();
        c.rpc_ports = vec![];
        assert!(build_runtime_rules(&c).is_err());

        let mut c = valid_runtime_cfg();
        c.rpc_ports = vec![9091, 0];
        assert!(build_runtime_rules(&c).is_err());

        let mut c = valid_runtime_cfg();
        c.rpc_ports = vec![9091, 9091];
        assert!(build_runtime_rules(&c).is_err());

        let mut c = valid_runtime_cfg();
        c.rpc_ports = (9001..=9009).collect();
        assert!(build_runtime_rules(&c).is_err());

        let mut c = valid_runtime_cfg();
        c.rpc_allow_cidrs = vec![];
        assert!(build_runtime_rules(&c).is_err());

        let mut c = valid_runtime_cfg();
        c.rpc_allow_cidrs = vec![Ipv4Cidr {
            addr: Ipv4Addr::UNSPECIFIED,
            prefix: 0,
        }];
        assert!(build_runtime_rules(&c).is_err());

        let mut c = valid_runtime_cfg();
        c.rpc_allow_cidrs = (0..17)
            .map(|i| Ipv4Cidr {
                addr: Ipv4Addr::new(10, i, 0, 0),
                prefix: 16,
            })
            .collect();
        assert!(build_runtime_rules(&c).is_err());

        let mut c = valid_runtime_cfg();
        c.forwarded_port = Some(0);
        assert!(build_runtime_rules(&c).is_err());

        let mut c = valid_runtime_cfg();
        c.rpc_ports = vec![9091, 8080];
        c.forwarded_port = Some(8080);
        assert!(build_runtime_rules(&c).is_err());
    }

    #[test]
    fn runtime_rules_require_fwmark_and_never_accept_wg0_unconditionally() {
        let mut cfg = valid_runtime_cfg();
        cfg.forwarded_port = Some(51413);
        let rules = build_runtime_rules(&cfg).unwrap();

        // Output WG UDP rule includes meta mark == cfg.wg_fwmark
        let has_marked_ep_out = rules.iter().any(|r| {
            r.chain == ChainHook::Output
                && r.exprs.iter().any(|e| {
                    matches!(
                        e,
                        Expr::Cmp { data, .. } if data == &cfg.wg_fwmark.to_ne_bytes()
                    )
                })
        });
        assert!(has_marked_ep_out);

        // Input wg0 rule with ct_state must NOT be an unconditional accept (must have CtState or L4Proto dport)
        for r in rules.iter().filter(|r| {
            r.chain == ChainHook::Input
                && r.exprs
                    .iter()
                    .any(|e| matches!(e, Expr::Cmp { data, .. } if data == b"wg0\0"))
        }) {
            let has_ct_or_dport = r
                .exprs
                .iter()
                .any(|e| matches!(e, Expr::CtState | Expr::Payload { offset: 2, len: 2, .. }));
            assert!(has_ct_or_dport, "unrestricted wg0 input rule: {r:?}");
        }
    }
}
