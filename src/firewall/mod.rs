//! Kill-switch firewall for the torrent network namespace, applied over netlink.
//!
//! One `inet` table with `input` and `output` chains, both with a drop policy.
//! The whole table is replaced in a single netlink batch, so the kernel swaps
//! the old ruleset for the new one atomically. There is no removal function.

use std::fmt;
use std::net::SocketAddr;

use rustables::error::BuilderError;
use rustables::{
    Batch, Chain, ChainPolicy, ChainType, Hook, HookClass, MsgType, Protocol, ProtocolFamily,
    Rule, Table,
};

/// Name of the nftables table that holds the kill-switch rules.
pub const TABLE: &str = "vpn_sidecar";

/// Port of the torrent client's web UI / RPC, allowed in on eth0.
const RPC_PORT: u16 = 9091;

/// Errors from building or sending the firewall batch.
#[derive(Debug)]
pub enum FirewallError {
    /// A rule expression could not be built.
    Build(String),
    /// The netlink batch was rejected or could not be sent.
    Netlink(String),
}

impl fmt::Display for FirewallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FirewallError::Build(e) => write!(f, "firewall rule build failed: {e}"),
            FirewallError::Netlink(e) => write!(f, "firewall netlink batch failed: {e}"),
        }
    }
}

impl std::error::Error for FirewallError {}

/// Adds the table and its `input` and `output` drop-policy chains to `batch`.
///
/// Add, delete, add in one batch: the kernel commits it atomically, so the old
/// table is replaced and never absent. The leading add guarantees the table
/// exists for the delete on a fresh host.
fn begin(batch: &mut Batch, table: &Table) -> (Chain, Chain) {
    batch.add(table, MsgType::Add);
    batch.add(table, MsgType::Del);
    batch.add(table, MsgType::Add);

    let input = Chain::new(table)
        .with_name("input")
        .with_hook(Hook::new(HookClass::In, 0))
        .with_policy(ChainPolicy::Drop)
        .with_type(ChainType::Filter)
        .add_to_batch(batch);
    let output = Chain::new(table)
        .with_name("output")
        .with_hook(Hook::new(HookClass::Out, 0))
        .with_policy(ChainPolicy::Drop)
        .with_type(ChainType::Filter)
        .add_to_batch(batch);
    (input, output)
}

/// Replaces the table with a drop-everything ruleset: both chains drop, and
/// only loopback is accepted. Applied before the config is read, so nothing
/// leaves or enters the namespace until `apply(endpoint)` runs. That later call
/// replaces it atomically in one batch.
pub fn apply_drop_all() -> Result<(), FirewallError> {
    let mut batch = Batch::new();
    let table = Table::new(ProtocolFamily::Inet).with_name(TABLE);
    let (input, output) = begin(&mut batch, &table);

    add(&input, &mut batch, |r| r.iiface("lo"))?;
    add(&output, &mut batch, |r| r.oiface("lo"))?;

    batch
        .send()
        .map_err(|e| FirewallError::Netlink(format!("{e:?}")))
}

/// Replace the kill-switch ruleset so that only `endpoint` (the VPN peer, UDP)
/// and the wg0 tunnel carry traffic, plus loopback and RPC on eth0.
pub fn apply(endpoint: SocketAddr) -> Result<(), FirewallError> {
    let mut batch = Batch::new();
    let table = Table::new(ProtocolFamily::Inet).with_name(TABLE);
    let (input, output) = begin(&mut batch, &table);

    let ip = endpoint.ip();
    let port = endpoint.port();

    // input
    add(&input, &mut batch, |r| r.iiface("lo"))?;
    add(&input, &mut batch, |r| {
        r.iiface("eth0")?
            .saddr(ip)
            .sport(port, Protocol::UDP)
            .established()
    })?;
    add(&input, &mut batch, |r| r.iiface("wg0"))?;
    add(&input, &mut batch, |r| {
        Ok(r.iiface("eth0")?.dport(RPC_PORT, Protocol::TCP))
    })?;

    // output
    add(&output, &mut batch, |r| r.oiface("lo"))?;
    add(&output, &mut batch, |r| {
        Ok(r.oiface("eth0")?.daddr(ip).dport(port, Protocol::UDP))
    })?;
    add(&output, &mut batch, |r| r.oiface("wg0"))?;
    add(&output, &mut batch, |r| {
        r.oiface("eth0")?
            .sport(RPC_PORT, Protocol::TCP)
            .established()
    })?;

    batch
        .send()
        .map_err(|e| FirewallError::Netlink(format!("{e:?}")))
}

/// Build one rule on `chain` with `build` (which returns the matches), end it
/// with `accept`, and add it to `batch`.
fn add<F>(chain: &Chain, batch: &mut Batch, build: F) -> Result<(), FirewallError>
where
    F: FnOnce(Rule) -> Result<Rule, BuilderError>,
{
    let rule = Rule::new(chain).map_err(|e| FirewallError::Build(format!("{e:?}")))?;
    let rule = build(rule).map_err(|e| FirewallError::Build(format!("{e:?}")))?;
    rule.accept().add_to_batch(batch);
    Ok(())
}
