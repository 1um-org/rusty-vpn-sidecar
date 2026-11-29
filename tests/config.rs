use std::net::{IpAddr, SocketAddr};

use vpn_sidecar::config::{parse, ConfigError, Key};

/// Private key: bytes 0x00..=0x1f, a distinctive value to check Debug output.
const PRIV: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
/// Public key: bytes 0x20..=0x3f.
const PUB: &str = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";
/// Preshared key: bytes 0x40..=0x5f.
const PSK: &str = "QEJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2A=";
/// 32 zero bytes, rejected by key validation.
const ZERO_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

/// Minimal valid config. Line numbers (1-based):
/// 1 [Interface], 2 PrivateKey, 3 Address, 4 DNS, 5 [Peer], 6 PublicKey,
/// 7 Endpoint, 8 AllowedIPs.
fn minimal() -> Vec<String> {
    vec![
        "[Interface]".into(),
        format!("PrivateKey = {PRIV}"),
        "Address = 10.0.0.2/32".into(),
        "DNS = 10.0.0.10".into(),
        "[Peer]".into(),
        format!("PublicKey = {PUB}"),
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
PublicKey =ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=
PresharedKey = QEJDREVGR0hJSktMTU5PUFFSU1RVVldYWVpbXF1eX2A=
Endpoint = 198.51.100.7:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25 ; inline comment
";

#[test]
fn parses_provider_style_config() {
    let cfg = parse(PROVIDER).expect("provider config parses");
    cfg.validate().expect("provider config validates");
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
    assert_eq!(
        p.endpoint,
        "198.51.100.7:51820".parse::<SocketAddr>().unwrap()
    );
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
    let fixture = format!(
        "[Interface]\n\
         Address = 10.233.0.2/32\n\
         DNS = 10.232.0.10\n\
         PrivateKey = {PRIV}\n\n\
         [Peer]\n\
         PublicKey = {PUB}\n\
         Endpoint = 10.231.0.2:51820\n\
         AllowedIPs = 0.0.0.0/0\n\
         PersistentKeepalive = 25\n"
    );
    let cfg = parse(&fixture).expect("harness wg0.conf fixture parses");
    cfg.validate().expect("harness wg0.conf fixture validates");
    assert_eq!(
        cfg.peer.endpoint,
        "10.231.0.2:51820".parse::<SocketAddr>().unwrap()
    );
}

#[test]
fn ipv6_endpoint_is_rejected() {
    let mut l = minimal();
    l[6] = "Endpoint = [2001:db8::1]:51820".into();
    assert_err(&text(&l), 7, "IPv4");
}

#[test]
fn debug_redacts_keys_and_never_leaks_key_material() {
    let cfg = parse(PROVIDER).unwrap();
    let dbg = format!("{cfg:?}");
    assert!(
        dbg.contains("[REDACTED]"),
        "Debug output missing [REDACTED]: {dbg}"
    );
    assert!(!dbg.contains(PRIV), "Debug output leaked the private key");
    assert!(
        !dbg.contains(&PRIV[..20]),
        "Debug output leaked private key bytes"
    );
    assert!(!dbg.contains(PSK), "Debug output leaked the preshared key");
    assert!(
        !dbg.contains(&PSK[..20]),
        "Debug output leaked preshared key bytes"
    );
    assert!(!dbg.contains(PUB), "Debug output leaked the public key");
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
fn missing_dns() {
    let mut l = minimal();
    l.remove(3);
    assert_err(&text(&l), 1, "DNS");
}

#[test]
fn missing_peer() {
    let l = minimal();
    assert_err(&text(&l[..4]), 0, "Peer");
}

#[test]
fn two_peers() {
    let mut l = minimal();
    l.push("[Peer]".into());
    l.push(format!("PublicKey = {PUB}"));
    l.push("Endpoint = 10.0.0.3:51820".into());
    l.push("AllowedIPs = 0.0.0.0/0".into());
    assert_err(&text(&l), 9, "Peer");
}

#[test]
fn missing_public_key() {
    let mut l = minimal();
    l.remove(5);
    assert_err(&text(&l), 5, "PublicKey");
}

#[test]
fn missing_endpoint() {
    let mut l = minimal();
    l.remove(6);
    assert_err(&text(&l), 5, "Endpoint");
}

#[test]
fn hostname_endpoint() {
    let mut l = minimal();
    l[6] = "Endpoint = vpn.example.com:51820".into();
    assert_err(&text(&l), 7, "IP address");
}

#[test]
fn bad_port() {
    let mut l = minimal();
    l[6] = "Endpoint = 10.0.0.1:99999".into();
    assert_err(&text(&l), 7, "port");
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
fn zero_keys_are_rejected() {
    let mut l = minimal();
    l[1] = format!("PrivateKey = {ZERO_KEY}");
    assert_err(&text(&l), 2, "PrivateKey");

    let mut l = minimal();
    l[5] = format!("PublicKey = {ZERO_KEY}");
    assert_err(&text(&l), 6, "PublicKey");

    let mut l = minimal();
    l.push(format!("PresharedKey = {ZERO_KEY}"));
    assert_err(&text(&l), 9, "PresharedKey");
}

#[test]
fn invalid_endpoint_addresses_and_zero_port_rejected() {
    for bad in [
        "10.0.0.1:0",
        "0.0.0.0:51820",
        "127.0.0.1:51820",
        "127.1.2.3:51820",
        "224.0.0.1:51820",
        "255.255.255.255:51820",
        "[::1]:51820",
    ] {
        let mut l = minimal();
        l[6] = format!("Endpoint = {bad}");
        let err = expect_err(&text(&l));
        assert_eq!(err.line, 7, "endpoint {bad}");
    }
}

#[test]
fn invalid_addresses_rejected() {
    for bad in [
        "10.0.0.2/0",
        "0.0.0.0/24",
        "fd00::2/128",
        "10.0.0.2/24, 0.0.0.0/32",
        "10.0.0.2/24, 10.0.0.3/0",
    ] {
        let mut l = minimal();
        l[2] = format!("Address = {bad}");
        let err = expect_err(&text(&l));
        assert_eq!(err.line, 3, "address {bad}");
    }
}

#[test]
fn invalid_dns_rejected() {
    for bad in [
        "fd00::53",
        "0.0.0.0",
        "10.0.0.10, 0.0.0.0",
        "224.0.0.251",
        "255.255.255.255",
    ] {
        let mut l = minimal();
        l[3] = format!("DNS = {bad}");
        let err = expect_err(&text(&l));
        assert_eq!(err.line, 4, "dns {bad}");
    }
}

#[test]
fn ipv6_only_allowed_ips_rejected() {
    let mut l = minimal();
    l[7] = "AllowedIPs = ::/0".into();
    assert_err(&text(&l), 8, "AllowedIPs");
}

#[test]
fn mtu_bounds_enforced() {
    for bad in ["0", "1279", "9001", "not_a_number"] {
        let mut l = minimal();
        l.insert(4, format!("MTU = {bad}"));
        assert_err(&text(&l), 5, "MTU");
    }
    for ok in ["1280", "1420", "9000"] {
        let mut l = minimal();
        l.insert(4, format!("MTU = {ok}"));
        assert!(parse(&text(&l)).is_ok(), "MTU = {ok} should parse");
    }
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
    l.insert(4, "ListenPort = 51820".into());
    assert_err(&text(&l), 5, "ListenPort");
}

#[test]
fn unknown_section() {
    let mut l = minimal();
    l.insert(4, "[Hooks]".into());
    assert_err(&text(&l), 5, "Hooks");
}

#[test]
fn duplicate_key() {
    let mut l = minimal();
    l.insert(4, "Address = 10.0.0.3/32".into());
    assert_err(&text(&l), 5, "duplicate");
}

#[test]
fn key_before_section() {
    let mut l = vec!["Address = 10.0.0.9/32".to_string()];
    l.extend(minimal());
    assert_err(&text(&l), 1, "before");
}

#[test]
fn error_messages_never_echo_raw_values() {
    let secret = "SUPER_SECRET_CANARY_VALUE";
    let cases = [
        (3, format!("DNS = {secret}")),
        (4, format!("MTU = {secret}")),
        (2, format!("Address = {secret}/24")),
        (6, format!("Endpoint = [{secret}]:51820")),
        (6, format!("Endpoint = 10.0.0.1:{secret}")),
        (7, format!("AllowedIPs = {secret}/24")),
        (7, format!("PersistentKeepalive = {secret}")),
    ];
    for (idx, line) in cases {
        let mut l = minimal();
        if idx == 4 {
            l.insert(4, line);
        } else if idx == 7 && line.starts_with("PersistentKeepalive") {
            l.push(line);
        } else {
            l[idx] = line;
        }
        let err = expect_err(&text(&l));
        assert!(
            !err.to_string().contains(secret),
            "error echoed secret value: {err}"
        );
    }
}

#[test]
fn wgconfig_validate_catches_invalid_manual_struct() {
    let mut cfg = parse(&text(&minimal())).unwrap();
    cfg.interface.private_key = Key([0u8; 32]);
    assert!(cfg.validate().is_err());

    let mut cfg = parse(&text(&minimal())).unwrap();
    cfg.interface.dns.clear();
    assert!(cfg.validate().is_err());

    let mut cfg = parse(&text(&minimal())).unwrap();
    cfg.interface.mtu = Some(1000);
    assert!(cfg.validate().is_err());

    let mut cfg = parse(&text(&minimal())).unwrap();
    cfg.peer.endpoint = "127.0.0.1:51820".parse().unwrap();
    assert!(cfg.validate().is_err());
}
