//! Pure-Rust Private Internet Access (PIA) NextGen WireGuard client.
//!
//! Performs zero-DNS direct-IP HTTPS bootstrap against a pinned CA and CN,
//! acquires an auth token (unless `PIA_TOKEN` is pre-supplied), generates an
//! ephemeral X25519 WireGuard keypair, and registers it via `/addKey`.

pub mod config;
pub mod dns;
pub mod http;
pub mod pf;
pub mod region;
pub mod serverlist;
pub mod tls;

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rustls_pki_types::TrustAnchor;
use serde::Deserialize;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::config::{ConfigError, Interface, IpCidr, Key, Peer, WgConfig};
use crate::pia::config::{
    is_disallowed_dns_ipv4, is_disallowed_peer_ipv4, PiaAuth, PiaEnv, PiaServers, RedactedString,
    MAX_PIA_DNS,
};

/// Embedded PIA 4096-bit RSA root CA certificate.
pub const EMBEDDED_PIA_CA_PEM: &[u8] = include_bytes!("ca.rsa.4096.crt");

/// WireGuard `PersistentKeepalive` interval used for PIA tunnels.
pub const PIA_WG_KEEPALIVE_SECS: u16 = 25;

/// Errors returned during PIA bootstrap and WireGuard registration.
#[derive(Debug)]
pub enum PiaError {
    Tls(tls::TlsError),
    Http(http::HttpError),
    Rng(String),
    Response(&'static str),
    Config(ConfigError),
}

impl fmt::Display for PiaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PiaError::Tls(e) => write!(f, "PIA TLS error: {e}"),
            PiaError::Http(e) => write!(f, "PIA HTTP error: {e}"),
            PiaError::Rng(e) => write!(f, "PIA RNG error: {e}"),
            PiaError::Response(msg) => write!(f, "PIA API response error: {msg}"),
            PiaError::Config(e) => write!(f, "PIA WireGuard config invalid: {e}"),
        }
    }
}

impl std::error::Error for PiaError {}

impl From<tls::TlsError> for PiaError {
    fn from(e: tls::TlsError) -> Self {
        PiaError::Tls(e)
    }
}

impl From<http::HttpError> for PiaError {
    fn from(e: http::HttpError) -> Self {
        PiaError::Http(e)
    }
}

impl From<ConfigError> for PiaError {
    fn from(e: ConfigError) -> Self {
        PiaError::Config(e)
    }
}

/// Output of a successful PIA WireGuard registration (`WgConfig` + PF context).
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct PiaRegistration {
    pub wg_config: WgConfig,
    #[zeroize(skip)]
    pub server_vip: Ipv4Addr,
    pub token: RedactedString,
}

impl fmt::Debug for PiaRegistration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PiaRegistration")
            .field("wg_config", &self.wg_config)
            .field("server_vip", &self.server_vip)
            .field("token", &self.token)
            .finish()
    }
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
struct GenerateTokenResponse {
    token: String,
}

#[derive(Deserialize)]
struct AddKeyResponse {
    status: String,
    server_key: String,
    server_port: u16,
    peer_ip: String,
    server_vip: String,
    #[serde(default)]
    dns_servers: Vec<String>,
}

/// Loads and validates the pinned PIA CA `TrustAnchor` from `PIA_CA_CERT`
/// (bounded regular-file read) or the embedded `ca.rsa.4096.crt`.
pub fn load_pia_ca_anchor(pia_env: &PiaEnv) -> Result<TrustAnchor<'static>, String> {
    match &pia_env.ca_cert_path {
        Some(path) => {
            let pem = crate::startup::read_bounded_file(
                path,
                crate::startup::MAX_CONFIG_BYTES,
                "CA certificate",
            )?;
            tls::load_trust_anchor_from_pem(&pem).map_err(|e| format!("CA certificate: {e}"))
        }
        None => tls::load_trust_anchor_from_pem(EMBEDDED_PIA_CA_PEM)
            .map_err(|e| format!("embedded CA certificate: {e}")),
    }
}

/// Returns the pinned `(ipv4, tcp_port)` targets required during PIA bootstrap.
/// `(meta_ip, auth_port)` is included only when `PIA_TOKEN` is unset.
pub fn bootstrap_targets(pia_env: &PiaEnv, servers: &PiaServers) -> Vec<(Ipv4Addr, u16)> {
    let mut targets = Vec::with_capacity(2);
    if matches!(pia_env.auth, PiaAuth::UserPass { .. }) {
        targets.push((servers.meta_ip, pia_env.auth_port));
    }
    targets.push((servers.server_ip, pia_env.wg_api_port));
    targets
}

/// Acquires a PIA token via `GET /authv3/generateToken` or returns the configured `PIA_TOKEN`.
pub async fn acquire_token(
    pia_env: &PiaEnv,
    servers: &PiaServers,
    anchor: &TrustAnchor<'static>,
    timeout: Duration,
) -> Result<RedactedString, PiaError> {
    match &pia_env.auth {
        PiaAuth::Token(tok) => Ok(tok.clone()),
        PiaAuth::UserPass { user, pass } => {
            let tls_cfg = tls::build_client_config(anchor.clone(), &servers.meta_cn)?;
            let body = http::get_with_timeout(
                servers.meta_ip,
                pia_env.auth_port,
                &servers.meta_cn,
                tls_cfg,
                "/authv3/generateToken",
                Some((user.as_str(), pass.as_str())),
                timeout,
            )
            .await?;
            parse_generate_token_response(&body)
        }
    }
}

/// Generates an ephemeral X25519 keypair and registers it with PIA `/addKey`.
pub async fn register_wg_key(
    pia_env: &PiaEnv,
    servers: &PiaServers,
    anchor: &TrustAnchor<'static>,
    token: &RedactedString,
    timeout: Duration,
) -> Result<PiaRegistration, PiaError> {
    let (private_key, pubkey_b64) = generate_ephemeral_keypair()?;
    let path_and_query = build_add_key_path(token.as_str(), &pubkey_b64);

    let tls_cfg = tls::build_client_config(anchor.clone(), &servers.server_cn)?;
    let body = http::get_with_timeout(
        servers.server_ip,
        pia_env.wg_api_port,
        &servers.server_cn,
        tls_cfg,
        &path_and_query,
        None,
        timeout,
    )
    .await?;

    let (wg_config, server_vip) = parse_add_key_response(pia_env, servers, private_key, &body)?;
    Ok(PiaRegistration {
        wg_config,
        server_vip,
        token: token.clone(),
    })
}

/// Runs the full PIA bootstrap sequence (token acquisition + ephemeral WG key registration).
pub async fn bootstrap(
    pia_env: &PiaEnv,
    servers: &PiaServers,
    anchor: &TrustAnchor<'static>,
) -> Result<PiaRegistration, PiaError> {
    let token = acquire_token(pia_env, servers, anchor, http::DEFAULT_TIMEOUT).await?;
    register_wg_key(pia_env, servers, anchor, &token, http::DEFAULT_TIMEOUT).await
}

fn build_add_key_path(token: &str, pubkey_b64: &str) -> Zeroizing<String> {
    const ADD_KEY_PREFIX: &str = "/addKey?pt=";
    const ADD_KEY_PUBKEY_PARAM: &str = "&pubkey=";
    let pct_token = http::percent_encode_query(token);
    let pct_pubkey = http::percent_encode_query(pubkey_b64);
    let total =
        ADD_KEY_PREFIX.len() + pct_token.len() + ADD_KEY_PUBKEY_PARAM.len() + pct_pubkey.len();
    let mut path_and_query = Zeroizing::new(String::with_capacity(total));
    path_and_query.push_str(ADD_KEY_PREFIX);
    path_and_query.push_str(&pct_token);
    path_and_query.push_str(ADD_KEY_PUBKEY_PARAM);
    path_and_query.push_str(&pct_pubkey);
    path_and_query
}

fn generate_ephemeral_keypair() -> Result<(Key, String), PiaError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *seed).map_err(|e| PiaError::Rng(e.to_string()))?;
    let secret = x25519_dalek::StaticSecret::from(*seed);
    let public = x25519_dalek::PublicKey::from(&secret);
    let private_key = Key(secret.to_bytes());
    if private_key.0 == [0u8; 32] {
        return Err(PiaError::Rng("generated all-zero X25519 key".into()));
    }
    let pub_b64 = STANDARD.encode(public.as_bytes());
    Ok((private_key, pub_b64))
}

fn parse_generate_token_response(body: &[u8]) -> Result<RedactedString, PiaError> {
    let mut parsed: GenerateTokenResponse = serde_json::from_slice(body)
        .map_err(|_| PiaError::Response("invalid JSON in generateToken response"))?;
    if parsed.token.is_empty()
        || parsed
            .token
            .bytes()
            .any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
    {
        return Err(PiaError::Response("generateToken returned invalid token"));
    }
    Ok(RedactedString::new(std::mem::take(&mut parsed.token)))
}

fn parse_api_ipv4(raw: &str, msg: &'static str) -> Result<Ipv4Addr, PiaError> {
    let ip: Ipv4Addr = raw.parse().map_err(|_| PiaError::Response(msg))?;
    if is_disallowed_peer_ipv4(ip) {
        return Err(PiaError::Response(msg));
    }
    Ok(ip)
}

fn parse_add_key_response(
    pia_env: &PiaEnv,
    servers: &PiaServers,
    private_key: Key,
    body: &[u8],
) -> Result<(WgConfig, Ipv4Addr), PiaError> {
    let parsed: AddKeyResponse = serde_json::from_slice(body)
        .map_err(|_| PiaError::Response("invalid JSON in addKey response"))?;

    if parsed.status != "OK" {
        return Err(PiaError::Response("addKey status is not OK"));
    }
    if parsed.server_port == 0 {
        return Err(PiaError::Response("addKey server_port must not be 0"));
    }

    let server_key = crate::config::parse_key_str("server_key", &parsed.server_key)?;
    let peer_ip = parse_api_ipv4(&parsed.peer_ip, "addKey peer_ip is invalid")?;
    let server_vip = parse_api_ipv4(&parsed.server_vip, "addKey server_vip is invalid")?;

    let dns: Vec<IpAddr> = match &pia_env.dns {
        Some(override_dns) => override_dns.iter().copied().map(IpAddr::V4).collect(),
        None => {
            if parsed.dns_servers.is_empty() || parsed.dns_servers.len() > MAX_PIA_DNS {
                return Err(PiaError::Response("addKey dns_servers is invalid"));
            }
            let mut out = Vec::with_capacity(parsed.dns_servers.len());
            for s in &parsed.dns_servers {
                let ip: Ipv4Addr = s
                    .parse()
                    .map_err(|_| PiaError::Response("addKey dns_servers contains invalid IPv4"))?;
                if is_disallowed_dns_ipv4(ip) {
                    return Err(PiaError::Response(
                        "addKey dns_servers contains disallowed IPv4",
                    ));
                }
                out.push(IpAddr::V4(ip));
            }
            out
        }
    };

    // Always pin WireGuard peer endpoint to configured PIA_SERVER_IP (never trust response server_ip).
    let endpoint = SocketAddr::V4(SocketAddrV4::new(servers.server_ip, parsed.server_port));
    let wg_config = WgConfig {
        interface: Interface {
            private_key,
            addresses: vec![IpCidr {
                addr: IpAddr::V4(peer_ip),
                prefix: 32,
            }],
            dns,
            mtu: None,
        },
        peer: Peer {
            public_key: server_key,
            preshared_key: None,
            endpoint,
            allowed_ips: vec![IpCidr {
                addr: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                prefix: 0,
            }],
            persistent_keepalive: Some(PIA_WG_KEEPALIVE_SECS),
        },
    };
    wg_config.validate()?;
    Ok((wg_config, server_vip))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::pia::tls::test_pki::{
        encode_pem_cert, key_from_seed, make_ca_cert, make_leaf_cert, pkcs8_key_der, SanEntry,
    };

    fn sample_servers() -> PiaServers {
        PiaServers {
            server_ip: Ipv4Addr::new(198, 51, 100, 10),
            server_cn: "lon401.privacy.network".to_string(),
            meta_ip: Ipv4Addr::new(203, 0, 113, 5),
            meta_cn: "www.privateinternetaccess.com".to_string(),
        }
    }

    fn sample_pia_env(auth: PiaAuth, dns: Option<Vec<Ipv4Addr>>) -> PiaEnv {
        PiaEnv {
            servers: crate::pia::config::PiaServerSource::Pinned(sample_servers()),
            auth_port: 443,
            wg_api_port: 1337,
            auth,
            pf_enabled: true,
            pf_port: 19999,
            port_file: PathBuf::from("/run/vpn/forwarded_port"),
            pf_keepalive_secs: 900,
            ca_cert_path: None,
            dns,
        }
    }

    #[test]
    fn bootstrap_targets_include_meta_only_without_token() {
        let up = sample_pia_env(
            PiaAuth::UserPass {
                user: RedactedString::new("u".into()),
                pass: RedactedString::new("p".into()),
            },
            None,
        );
        assert_eq!(
            bootstrap_targets(&up, &sample_servers()),
            vec![
                (Ipv4Addr::new(203, 0, 113, 5), 443),
                (Ipv4Addr::new(198, 51, 100, 10), 1337),
            ]
        );

        let tok = sample_pia_env(PiaAuth::Token(RedactedString::new("t".into())), None);
        assert_eq!(
            bootstrap_targets(&tok, &sample_servers()),
            vec![(Ipv4Addr::new(198, 51, 100, 10), 1337)]
        );
    }

    #[test]
    fn ephemeral_keypair_is_nonzero_and_matches_public() {
        let (priv_key, pub_b64) = generate_ephemeral_keypair().unwrap();
        assert_ne!(priv_key.0, [0u8; 32]);

        let pub_bytes: [u8; 32] = STANDARD.decode(&pub_b64).unwrap().try_into().unwrap();
        assert_ne!(pub_bytes, [0u8; 32]);
        let derived = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(priv_key.0));
        assert_eq!(derived.as_bytes(), &pub_bytes);
    }

    #[test]
    fn parse_generate_token_rejects_bad_payloads_without_echoing_secret() {
        let ok = parse_generate_token_response(br#"{"token":"tok_ok"}"#).unwrap();
        assert_eq!(ok.as_str(), "tok_ok");

        for bad in [
            br#"{}"#.as_slice(),
            br#"{"token":""}"#.as_slice(),
            br#"{"token":"bad\ntok"}"#.as_slice(),
            br#"{"token":123}"#.as_slice(),
            br#"not json SECRET_TOKEN_BODY"#.as_slice(),
        ] {
            let err = parse_generate_token_response(bad).unwrap_err();
            assert!(!err.to_string().contains("SECRET_TOKEN_BODY"));
        }
    }

    #[test]
    fn parse_add_key_pins_endpoint_and_validates_fields() {
        let env = sample_pia_env(PiaAuth::Token(RedactedString::new("t".into())), None);
        let (priv_k, _) = generate_ephemeral_keypair().unwrap();
        let server_pub = STANDARD.encode([7u8; 32]);

        // Even if server returns a rogue server_ip, endpoint stays pinned to pia_env.server_ip!
        let json = format!(
            r#"{{
                "status":"OK",
                "server_ip":"1.2.3.4",
                "server_key":"{server_pub}",
                "server_port":1337,
                "peer_ip":"10.12.34.56",
                "server_vip":"10.12.34.1",
                "dns_servers":["10.0.0.242","10.0.0.243"]
            }}"#
        );
        let (cfg, vip) =
            parse_add_key_response(&env, &sample_servers(), priv_k.clone(), json.as_bytes())
                .unwrap();
        assert_eq!(
            cfg.peer.endpoint,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 1337))
        );
        assert_eq!(vip, Ipv4Addr::new(10, 12, 34, 1));
        assert_eq!(
            cfg.interface.addresses,
            vec![IpCidr {
                addr: IpAddr::V4(Ipv4Addr::new(10, 12, 34, 56)),
                prefix: 32,
            }]
        );
        assert_eq!(
            cfg.interface.dns,
            vec![
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 242)),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 243)),
            ]
        );
        assert_eq!(cfg.peer.persistent_keepalive, Some(25));

        // PIA_DNS overrides dns_servers even if dns_servers is omitted in JSON
        let env_dns = sample_pia_env(
            PiaAuth::Token(RedactedString::new("t".into())),
            Some(vec![Ipv4Addr::new(9, 9, 9, 9)]),
        );
        let json_no_dns = format!(
            r#"{{"status":"OK","server_key":"{server_pub}","server_port":51820,"peer_ip":"10.1.2.3","server_vip":"10.1.2.1"}}"#
        );
        let (cfg_dns, _) = parse_add_key_response(
            &env_dns,
            &sample_servers(),
            priv_k.clone(),
            json_no_dns.as_bytes(),
        )
        .unwrap();
        assert_eq!(
            cfg_dns.interface.dns,
            vec![IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9))]
        );

        // Reject invalid status / port / zero key / bad base64 / wrong key len / disallowed IPs / missing DNS
        let zero_key = STANDARD.encode([0u8; 32]);
        let short_key = STANDARD.encode([7u8; 31]);
        for bad in [
            format!(r#"{{"status":"ERR","server_key":"{server_pub}","server_port":1337,"peer_ip":"10.1.1.2","server_vip":"10.1.1.1","dns_servers":["10.0.0.242"]}}"#),
            format!(r#"{{"status":"OK","server_key":"{server_pub}","server_port":0,"peer_ip":"10.1.1.2","server_vip":"10.1.1.1","dns_servers":["10.0.0.242"]}}"#),
            format!(r#"{{"status":"OK","server_key":"{zero_key}","server_port":1337,"peer_ip":"10.1.1.2","server_vip":"10.1.1.1","dns_servers":["10.0.0.242"]}}"#),
            r#"{"status":"OK","server_key":"!!!bad-b64!!!","server_port":1337,"peer_ip":"10.1.1.2","server_vip":"10.1.1.1","dns_servers":["10.0.0.242"]}"#.to_string(),
            format!(r#"{{"status":"OK","server_key":"{short_key}","server_port":1337,"peer_ip":"10.1.1.2","server_vip":"10.1.1.1","dns_servers":["10.0.0.242"]}}"#),
            format!(r#"{{"status":"OK","server_key":"{server_pub}","server_port":1337,"peer_ip":"127.0.0.1","server_vip":"10.1.1.1","dns_servers":["10.0.0.242"]}}"#),
            format!(r#"{{"status":"OK","server_key":"{server_pub}","server_port":1337,"peer_ip":"10.1.1.2","server_vip":"0.0.0.0","dns_servers":["10.0.0.242"]}}"#),
            format!(r#"{{"status":"OK","server_key":"{server_pub}","server_port":1337,"peer_ip":"10.1.1.2","server_vip":"10.1.1.1","dns_servers":[]}}"#),
            format!(r#"{{"status":"OK","server_key":"{server_pub}","server_port":1337,"peer_ip":"10.1.1.2","server_vip":"10.1.1.1","dns_servers":["0.0.0.0"]}}"#),
        ] {
            assert!(
                parse_add_key_response(&env, &sample_servers(), priv_k.clone(), bad.as_bytes()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn build_add_key_path_exact_capacity_no_reallocation() {
        let (_, pub_b64) = generate_ephemeral_keypair().unwrap();
        for tok in ["", "t", "tok+1/2=", &"a".repeat(256)] {
            let path = build_add_key_path(tok, &pub_b64);
            assert_eq!(path.capacity(), path.len());
            assert!(path.starts_with("/addKey?pt="));
            assert!(path.contains("&pubkey="));
        }
    }

    #[tokio::test]
    async fn end_to_end_loopback_tls_acquire_and_register() {
        let ca_key = key_from_seed(41);
        let ca_der = make_ca_cert("PIA Test CA", &ca_key);
        let leaf_key = key_from_seed(42);
        // Use CN-only cert (no SAN) just like PIA NextGen endpoints
        let leaf_der = make_leaf_cert(
            "PIA Test CA",
            &ca_key,
            &["lon401"],
            &leaf_key,
            None,
            b"400101000000Z",
        );
        let meta_leaf = make_leaf_cert(
            "PIA Test CA",
            &ca_key,
            &["meta.pia.local"],
            &leaf_key,
            Some(&[SanEntry::Dns("meta.pia.local")]),
            b"400101000000Z",
        );

        let anchor = tls::load_trust_anchor_from_pem(&encode_pem_cert(ca_der.as_ref())).unwrap();
        let provider = Arc::new(rustls_rustcrypto::provider());

        let meta_srv_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![meta_leaf], pkcs8_key_der(&leaf_key))
                .unwrap(),
        );
        let wg_srv_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![leaf_der], pkcs8_key_der(&leaf_key))
                .unwrap(),
        );

        let meta_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let meta_port = meta_listener.local_addr().unwrap().port();
        let wg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let wg_port = wg_listener.local_addr().unwrap().port();

        let meta_acc = TlsAcceptor::from(meta_srv_cfg);
        let wg_acc = TlsAcceptor::from(wg_srv_cfg);
        let server_pub_b64 = STANDARD.encode([9u8; 32]);
        let wg_server_pub = server_pub_b64.clone();

        let meta_task = tokio::spawn(async move {
            let (sock, _) = meta_listener.accept().await.unwrap();
            let mut tls = meta_acc.accept(sock).await.unwrap();
            let mut buf = [0u8; 1024];
            let n = tls.read(&mut buf).await.unwrap();
            let req = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(req.contains("GET /authv3/generateToken HTTP/1.1"));
            assert!(req.contains("Authorization: Basic dTE6cDE="));
            let body = br#"{"token":"tok+1/2="}"#;
            let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
            tls.write_all(resp.as_bytes()).await.unwrap();
            tls.write_all(body).await.unwrap();
            tls.shutdown().await.unwrap();
        });

        let wg_task = tokio::spawn(async move {
            let (sock, _) = wg_listener.accept().await.unwrap();
            let mut tls = wg_acc.accept(sock).await.unwrap();
            let mut buf = [0u8; 1024];
            let n = tls.read(&mut buf).await.unwrap();
            let req = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(req.contains("GET /addKey?pt=tok%2B1%2F2%3D&pubkey="));
            let body = format!(
                r#"{{"status":"OK","server_ip":"203.0.113.99","server_key":"{wg_server_pub}","server_port":1337,"peer_ip":"10.20.30.40","server_vip":"10.20.30.1","dns_servers":["10.0.0.242"]}}"#
            );
            let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
            tls.write_all(resp.as_bytes()).await.unwrap();
            tls.write_all(body.as_bytes()).await.unwrap();
            tls.shutdown().await.unwrap();
        });

        let servers = PiaServers {
            server_ip: Ipv4Addr::LOCALHOST,
            server_cn: "lon401".to_string(),
            meta_ip: Ipv4Addr::LOCALHOST,
            meta_cn: "meta.pia.local".to_string(),
        };
        let pia_env = PiaEnv {
            servers: crate::pia::config::PiaServerSource::Pinned(servers.clone()),
            auth_port: meta_port,
            wg_api_port: wg_port,
            auth: PiaAuth::UserPass {
                user: RedactedString::new("u1".into()),
                pass: RedactedString::new("p1".into()),
            },
            pf_enabled: true,
            pf_port: 19999,
            port_file: PathBuf::from("/run/vpn/forwarded_port"),
            pf_keepalive_secs: 900,
            ca_cert_path: None,
            dns: None,
        };

        let token = acquire_token(&pia_env, &servers, &anchor, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(token.as_str(), "tok+1/2=");

        // register_wg_key performs the live TLS /addKey exchange and then enforces
        // WgConfig::validate(), which rejects 127.0.0.1 loopback endpoints.
        let err = register_wg_key(&pia_env, &servers, &anchor, &token, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(matches!(err, PiaError::Config(_)), "{err:?}");

        meta_task.await.unwrap();
        wg_task.await.unwrap();

        // With a routable PIA_SERVER_IP, the exact same /addKey payload yields a pinned WgConfig.
        let routable = PiaServers {
            server_ip: Ipv4Addr::new(198, 51, 100, 10),
            ..servers
        };
        let (priv_key, _) = generate_ephemeral_keypair().unwrap();
        let body = format!(
            r#"{{"status":"OK","server_ip":"203.0.113.99","server_key":"{server_pub_b64}","server_port":1337,"peer_ip":"10.20.30.40","server_vip":"10.20.30.1","dns_servers":["10.0.0.242"]}}"#
        );
        let (wg_config, server_vip) =
            parse_add_key_response(&pia_env, &routable, priv_key, body.as_bytes()).unwrap();
        assert_eq!(server_vip, Ipv4Addr::new(10, 20, 30, 1));
        assert_eq!(
            wg_config.peer.endpoint,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 1337))
        );
        assert_eq!(wg_config.peer.public_key.0, [9u8; 32]);
    }
}
