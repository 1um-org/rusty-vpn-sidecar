// Spike S1: apply the vpn-sidecar kill-switch ruleset over netlink with rustables 0.9.0.
// Usage: s1-firewall [endpoint-ip] [endpoint-port]   (defaults 10.9.9.9 51820)
use std::net::IpAddr;

use rustables::{Batch, Chain, ChainPolicy,ChainType, Hook, HookClass, ProtocolFamily, Protocol, Rule, Table};

const TABLE: &str = "mediabox";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let endpoint: IpAddr = args
        .get(1)
        .map(|s| s.as_str())
        .unwrap_or("10.9.9.9")
        .parse()
        .expect("endpoint ip");
    let port: u16 = args
        .get(2)
        .map(|s| s.as_str())
        .unwrap_or("51820")
        .parse()
        .expect("endpoint port");

    let mut batch = Batch::new();
    let table = Table::new(ProtocolFamily::Inet).with_name(TABLE);
    table.add_to_batch(&mut batch);

    let input = chain("input", HookClass::In, &mut batch);
    let output = chain("output", HookClass::Out, &mut batch);

    // loopback
    rule(&input).iiface("lo").unwrap().accept().add_to_batch(&mut batch);
    rule(&output).oiface("lo").unwrap().accept().add_to_batch(&mut batch);
    // UDP to the VPN endpoint on eth0, and its replies in
    rule(&output)
        .oiface("eth0").unwrap()
        .daddr(endpoint)
        .dport(port, Protocol::UDP)
        .accept()
        .add_to_batch(&mut batch);
    rule(&input)
        .iiface("eth0").unwrap()
        .saddr(endpoint)
        .sport(port, Protocol::UDP)
        .established().unwrap()
        .accept()
        .add_to_batch(&mut batch);
    // everything on wg0
    rule(&input).iiface("wg0").unwrap().accept().add_to_batch(&mut batch);
    rule(&output).oiface("wg0").unwrap().accept().add_to_batch(&mut batch);
    // inbound TCP 9091 on eth0, and established replies out
    rule(&input)
        .iiface("eth0").unwrap()
        .dport(9091, Protocol::TCP)
        .accept()
        .add_to_batch(&mut batch);
    rule(&output)
        .oiface("eth0").unwrap()
        .established().unwrap()
        .accept()
        .add_to_batch(&mut batch);

    batch.send().expect("netlink batch failed");
    println!("applied table inet {TABLE}: input/output drop policy, endpoint {endpoint}:{port}");
}

fn chain(name: &str, class: HookClass, batch: &mut Batch) -> Chain {
    let table = Table::new(ProtocolFamily::Inet).with_name(TABLE);
    let chain = Chain::new(&table)
        .with_name(name)
        .with_hook(Hook::new(class, 0.into()))
        .with_policy(ChainPolicy::Drop)
        .with_type(ChainType::Filter);
    chain.add_to_batch(batch)
}

fn rule(chain: &Chain) -> Rule {
    Rule::new(chain).expect("rule")
}
