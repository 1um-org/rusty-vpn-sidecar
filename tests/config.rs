use std::net::{IpAddr, SocketAddr};

use vpn_sidecar::config::{parse, ConfigError, Key};

/// Private key: bytes 0x00..=0x1f, a distinctive value to check Debug output.
const PRIV: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

/// Public key: 32 zero bytes.
fn pubk() -> String {
    format!("{}=", "A".repeat(43))
}

/// Minimal valid config. Line numbers (1-based):
/// 1 [Interface], 2 PrivateKey, 3 Address, 4 [Peer], 5 PublicKey,
/// 6 Endpoint, 7 AllowedIPs.
fn minimal() -> Vec<String> {
    vec![
        "[Interface]".into(),
        format!("PrivateKey = {PRIV}"),
        "Address = 10.0.0.2/32".into(),
        "[Peer]".into(),
        format!("PublicKey = {}", pubk()),
        "Endpoint = 10.0.0.1:51820".into(),
        "AllowedIPs = 0.0.0.0/0".into(),
    ]
}

fn text(lines: &[String]) -> String {
    lines.join("\n")
}

fn expect_err(input: &str) -> ConfigError {
    match parse(input) {
        Ok(_) => panic!("expected a config error, parse succeeded"),
        Err(e) => e,
    }
}

fn assert_err(input: &str, line: usize, word: &str) {
    let e = expect_err(input);
    assert_eq!(e.line, line, "line for error: {e}");
    assert!(
        e.message.contains(word),
        "message {:?} should contain {:?}",
        e.message,
        word
    );
}

const PROVIDER: &str = "\
# Example provider WireGuard config
; generated for the torrent tunnel

[interface]
  privatekey=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=
address = 10.2.0.2/32, fd00::2/128
DNS=10.2.0.1, fd00::1
MTU = 1420

[PEER]
# the server
PublicKey =AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
PresharedKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Endpoint = 198.51.100.7:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25 ; inline comment
";

#[test]
fn parses_provider_style_config() {
    let cfg = parse(PROVIDER).expect("provider config parses");
    let i = &cfg.interface;
    assert_eq!(i.private_key, Key(parse_key_bytes()));
    assert_eq!(i.addresses.len(), 2);
    assert_eq!(i.addresses[0].addr, "10.2.0.2".parse::<IpAddr>().unwrap());
    assert_eq!(i.addresses[0].prefix, 32);
    assert_eq!(i.addresses[1].addr, "fd00::2".parse::<IpAddr>().unwrap());
    assert_eq!(i.addresses[1].prefix, 128);
    assert_eq!(
        i.dns,
        vec![
            "10.2.0.1".parse::<IpAddr>().unwrap(),
            "fd00::1".parse::<IpAddr>().unwrap()
        ]
    );
    assert_eq!(i.mtu, Some(1420));

    let p = &cfg.peer;
    assert!(p.preshared_key.is_some());
    assert_eq!(p.endpoint, "198.51.100.7:51820".parse::<SocketAddr>().unwrap());
    assert_eq!(p.allowed_ips.len(), 2);
    assert_eq!(p.allowed_ips[1].prefix, 0);
    assert_eq!(p.persistent_keepalive, Some(25));
}

fn parse_key_bytes() -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = i as u8;
    }
    out
}

#[test]
fn keepalive_off_and_zero_are_none() {
    let off = PROVIDER.replace("PersistentKeepalive = 25", "PersistentKeepalive = off");
    assert_eq!(parse(&off).unwrap().peer.persistent_keepalive, None);
    let zero = PROVIDER.replace("PersistentKeepalive = 25", "PersistentKeepalive = 0");
    assert_eq!(parse(&zero).unwrap().peer.persistent_keepalive, None);
}

#[test]
fn keepalive_out_of_range_is_error() {
    let bad = PROVIDER.replace("PersistentKeepalive = 25", "PersistentKeepalive = 70000");
    assert_err(&bad, 16, "PersistentKeepalive");
}

#[test]
fn bare_ip_means_host_prefix() {
    let mut l = minimal();
    l[2] = "Address = 10.0.0.2, fd00::2".into();
    let cfg = parse(&text(&l)).unwrap();
    assert_eq!(cfg.interface.addresses[0].prefix, 32);
    assert_eq!(cfg.interface.addresses[1].prefix, 128);
}

#[test]
fn harness_wg0_conf_parses() {
    let cfg = parse(include_str!("../../../tests/harness/keys/wg0.conf"))
        .expect("harness wg0.conf parses");
    assert_eq!(
        cfg.peer.endpoint,
        "10.231.0.2:51820".parse::<SocketAddr>().unwrap()
    );
}

#[test]
fn ipv6_endpoint_in_brackets() {
    let mut l = minimal();
    l[5] = "Endpoint = [2001:db8::1]:51820".into();
    let cfg = parse(&text(&l)).unwrap();
    assert_eq!(cfg.peer.endpoint.port(), 51820);
    assert!(cfg.peer.endpoint.is_ipv6());
}

#[test]
fn debug_does_not_leak_private_key() {
    let cfg = parse(&text(&minimal())).unwrap();
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains(PRIV), "Debug output leaked the private key");
    assert!(!dbg.contains(&PRIV[..20]), "Debug output leaked key bytes");
}

#[test]
fn missing_private_key() {
    let mut l = minimal();
    l.remove(1);
    assert_err(&text(&l), 1, "PrivateKey");
}

#[test]
fn missing_address() {
    let mut l = minimal();
    l.remove(2);
    assert_err(&text(&l), 1, "Address");
}

#[test]
fn missing_peer() {
    let l = minimal();
    assert_err(&text(&l[..3]), 0, "Peer");
}

#[test]
fn two_peers() {
    let mut l = minimal();
    l.push("[Peer]".into());
    l.push(format!("PublicKey = {}", pubk()));
    l.push("Endpoint = 10.0.0.3:51820".into());
    l.push("AllowedIPs = 0.0.0.0/0".into());
    assert_err(&text(&l), 8, "Peer");
}

#[test]
fn missing_public_key() {
    let mut l = minimal();
    l.remove(4);
    assert_err(&text(&l), 4, "PublicKey");
}

#[test]
fn missing_endpoint() {
    let mut l = minimal();
    l.remove(5);
    assert_err(&text(&l), 4, "Endpoint");
}

#[test]
fn hostname_endpoint() {
    let mut l = minimal();
    l[5] = "Endpoint = vpn.example.com:51820".into();
    assert_err(&text(&l), 6, "IP address");
}

#[test]
fn bad_port() {
    let mut l = minimal();
    l[5] = "Endpoint = 10.0.0.1:99999".into();
    assert_err(&text(&l), 6, "port");
}

#[test]
fn bad_key_length() {
    let mut l = minimal();
    // 16 bytes of zeros, base64-encoded.
    l[1] = format!("PrivateKey = {}==", "A".repeat(22));
    assert_err(&text(&l), 2, "32");
}

#[test]
fn bad_base64() {
    let mut l = minimal();
    l[1] = "PrivateKey = not base64!!".into();
    assert_err(&text(&l), 2, "base64");
}

#[test]
fn bad_cidr_prefix() {
    let mut l = minimal();
    l[2] = "Address = 10.0.0.2/33".into();
    assert_err(&text(&l), 3, "CIDR");
}

#[test]
fn unknown_key() {
    let mut l = minimal();
    l.insert(3, "ListenPort = 51820".into());
    assert_err(&text(&l), 4, "ListenPort");
}

#[test]
fn unknown_section() {
    let mut l = minimal();
    l.insert(3, "[Hooks]".into());
    assert_err(&text(&l), 4, "Hooks");
}

#[test]
fn duplicate_key() {
    let mut l = minimal();
    l.insert(3, "Address = 10.0.0.3/32".into());
    assert_err(&text(&l), 4, "duplicate");
}

#[test]
fn key_before_section() {
    let mut l = vec!["Address = 10.0.0.9/32".to_string()];
    l.extend(minimal());
    assert_err(&text(&l), 1, "before");
}
