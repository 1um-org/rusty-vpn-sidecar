//! The outer bootstrap: the HTTPS calls made before the tunnel, over the
//! outer interface, by hostname. PIA's signed server list (`PIA_REGION`) and
//! the token API (`PIA_USER`/`PIA_PASS`) share one firewall phase: UDP/53 to
//! the outer nameservers only, then TCP/443 to the resolved addresses only.
//! TLS verifies against the WebPKI roots (or `PIA_OUTER_CA` in the harness).

use std::fmt;
use std::net::Ipv4Addr;
use std::sync::Arc;

use rustls_pki_types::TrustAnchor;

use crate::pia::config::{PiaRegionSource, PiaServers, RedactedString};
use crate::pia::dns::DnsError;
use crate::pia::http::{self, HttpError, HttpsTarget};
use crate::pia::region::{self, RegionError, ServerListKey};
use crate::pia::tls::{self, TlsError};

/// Resolver file holding the outer (pre-tunnel) nameservers.
pub const RESOLV_CONF: &str = "/etc/resolv.conf";

/// Errors of the outer bootstrap (server list and token).
#[derive(Debug, PartialEq, Eq)]
pub enum OuterError {
    /// Reading a local file (resolver, key or CA override) failed.
    File(String),
    Resolv(crate::net::resolv::ResolvError),
    Tls(TlsError),
    #[cfg(target_os = "linux")]
    Firewall(crate::firewall::FirewallError),
    /// Resolving this host failed.
    Dns(&'static str, DnsError),
    /// The last HTTPS error after trying every server-list address.
    Http(HttpError),
    Region(RegionError),
    /// The token API failed (message holds no secrets).
    Token(String),
}

/// What the outer bootstrap fetched: the region's servers (`PIA_REGION`)
/// and the token (`PIA_USER`/`PIA_PASS`).
#[derive(Debug, Default)]
pub struct OuterResult {
    pub servers: Option<PiaServers>,
    pub token: Option<RedactedString>,
}

impl fmt::Display for OuterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OuterError::File(e) => write!(f, "server list: {e}"),
            OuterError::Resolv(e) => write!(f, "outer bootstrap: {e}"),
            OuterError::Tls(e) => write!(f, "server list TLS: {e}"),
            #[cfg(target_os = "linux")]
            OuterError::Firewall(e) => write!(f, "outer bootstrap: {e}"),
            OuterError::Dns(host, e) => write!(f, "outer bootstrap: resolve {host}: {e}"),
            OuterError::Http(e) => {
                write!(f, "server list: fetch {}: {e}", region::SERVERLIST_HOST)
            }
            OuterError::Region(e) => write!(f, "server list: {e}"),
            OuterError::Token(e) => write!(f, "PIA token: {e}"),
        }
    }
}

impl std::error::Error for OuterError {}

/// Builds a pure-Rust (`rustls_rustcrypto`) client config that verifies the
/// server list host against the WebPKI roots (`webpki_roots`), or only against
/// `override_anchor` when given (`PIA_OUTER_CA`, test harness).
pub fn build_webpki_client_config(
    override_anchor: Option<TrustAnchor<'static>>,
) -> Result<Arc<rustls::ClientConfig>, OuterError> {
    let roots = rustls::RootCertStore {
        roots: match override_anchor {
            Some(anchor) => vec![anchor],
            None => webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        },
    };
    let provider = Arc::new(rustls_rustcrypto::provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| OuterError::Tls(TlsError::Config(e.to_string())))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Reads a local file (bounded, no symlinks).
fn read_local_file(path: &std::path::Path, kind: &str) -> Result<Vec<u8>, OuterError> {
    crate::startup::read_bounded_file(path, crate::startup::MAX_CONFIG_BYTES, kind)
        .map(|raw| raw.to_vec())
        .map_err(OuterError::File)
}

/// The list signing key (embedded, or `PIA_SERVERLIST_PUBKEY`).
fn load_key(src: &PiaRegionSource) -> Result<ServerListKey, OuterError> {
    Ok(match &src.pubkey_path {
        Some(path) => {
            let pem = read_local_file(path, "server-list public key")?;
            let text = std::str::from_utf8(&pem)
                .map_err(|_| OuterError::Region(RegionError::PublicKey))?;
            ServerListKey::from_pem(text).map_err(OuterError::Region)?
        }
        None => ServerListKey::embedded().map_err(OuterError::Region)?,
    })
}

/// The outer TLS config: WebPKI roots, or only the `PIA_OUTER_CA` override.
fn outer_tls_config(
    ca_path: Option<&std::path::Path>,
) -> Result<Arc<rustls::ClientConfig>, OuterError> {
    let anchor = match ca_path {
        Some(path) => {
            let pem = read_local_file(path, "outer CA certificate")?;
            Some(tls::load_trust_anchor_from_pem(&pem).map_err(OuterError::Tls)?)
        }
        None => None,
    };
    build_webpki_client_config(anchor)
}

/// `a` then the addresses of `b` not already in `a`.
fn union_ips(a: &[Ipv4Addr], b: &[Ipv4Addr]) -> Vec<Ipv4Addr> {
    let mut out = a.to_vec();
    out.extend(b.iter().filter(|ip| !a.contains(ip)));
    out
}

/// GETs the signed list from each address in turn; returns the first body or
/// the last error.
async fn download_list(
    ips: &[Ipv4Addr],
    port: u16,
    tls_config: &Arc<rustls::ClientConfig>,
) -> Result<Vec<u8>, OuterError> {
    let mut last = HttpError::InvalidRequest("no server-list address");
    for &ip in ips {
        let target = HttpsTarget {
            ip,
            port,
            host: region::SERVERLIST_HOST,
            tls_config: Arc::clone(tls_config),
        };
        match http::get_limited(
            target,
            region::SERVERLIST_PATH,
            None,
            http::DEFAULT_TIMEOUT,
            region::MAX_SERVERLIST_BYTES,
        )
        .await
        {
            Ok(body) => return Ok(body.to_vec()),
            Err(e) => last = e,
        }
    }
    Err(OuterError::Http(last))
}

/// Verifies `raw` with `key` and picks `src.region`'s servers.
fn pick_region(
    raw: &[u8],
    key: &ServerListKey,
    src: &PiaRegionSource,
    pf_enabled: bool,
) -> Result<PiaServers, OuterError> {
    let json = region::verify_signed_list(raw, key).map_err(OuterError::Region)?;
    region::select_region(json, &src.region, pf_enabled).map_err(OuterError::Region)
}

/// Runs the outer bootstrap for `pia` on `outer_iface`: reads the outer
/// nameservers from [`RESOLV_CONF`] (or the copy saved at the first start),
/// opens UDP/53 to them only, resolves the server-list host (`PIA_REGION`)
/// and the token host (`PIA_USER`/`PIA_PASS`), opens TCP/443 to those
/// addresses only, then downloads and verifies the list and picks the region
/// and POSTs for the token. Does nothing when neither is needed. The caller
/// replaces the firewall afterwards, or restores drop-all on error.
#[cfg(target_os = "linux")]
pub async fn fetch_outer(
    outer_iface: &str,
    pia: &crate::pia::config::PiaEnv,
) -> Result<OuterResult, OuterError> {
    use crate::firewall::{apply_outer_bootstrap, HTTPS_PORT};
    use crate::pia::config::{PiaAuth, PiaServerSource};
    use crate::pia::dns::{resolve_a, DEFAULT_TIMEOUT};
    use crate::pia::token::{fetch_token, TOKEN_HOST};

    let region = match &pia.servers {
        PiaServerSource::Region(src) => Some((src, load_key(src)?)),
        PiaServerSource::Pinned(_) => None,
    };
    let creds = match &pia.auth {
        PiaAuth::UserPass { user, pass } => Some((user, pass)),
        PiaAuth::Token(_) => None,
    };
    if region.is_none() && creds.is_none() {
        return Ok(OuterResult::default());
    }
    let tls_config = outer_tls_config(pia.outer_ca.as_deref())?;
    let nameservers = crate::net::resolv::load_outer_nameservers(
        std::path::Path::new(RESOLV_CONF),
        std::path::Path::new(crate::net::resolv::SAVED_OUTER_NS),
    )
    .map_err(OuterError::Resolv)?;

    apply_outer_bootstrap(outer_iface, &nameservers, &[]).map_err(OuterError::Firewall)?;
    let resolve = |host: &'static str| {
        let ns = nameservers.clone();
        async move {
            resolve_a(&ns, host, DEFAULT_TIMEOUT)
                .await
                .map_err(|e| OuterError::Dns(host, e))
        }
    };
    let list_ips = match region {
        Some(_) => resolve(region::SERVERLIST_HOST).await?,
        None => Vec::new(),
    };
    let token_ips = match creds {
        Some(_) => resolve(TOKEN_HOST).await?,
        None => Vec::new(),
    };

    let https = union_ips(&list_ips, &token_ips);
    apply_outer_bootstrap(outer_iface, &[], &https).map_err(OuterError::Firewall)?;
    let servers = match region {
        Some((src, key)) => {
            let raw = download_list(&list_ips, HTTPS_PORT, &tls_config).await?;
            Some(pick_region(&raw, &key, src, pia.pf_enabled)?)
        }
        None => None,
    };
    let token = match creds {
        Some((user, pass)) => Some(
            fetch_token(
                &token_ips,
                HTTPS_PORT,
                &tls_config,
                user,
                pass,
                http::DEFAULT_TIMEOUT,
            )
            .await
            .map_err(|e| OuterError::Token(e.to_string()))?,
        ),
        None => None,
    };
    Ok(OuterResult { servers, token })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::pia::region::PiaRegionId;
    use crate::pia::tls::test_pki::{
        encode_pem_cert, key_from_seed, make_ca_cert, make_leaf_cert, pkcs8_key_der, SanEntry,
    };

    const SIGNED: &[u8] = include_bytes!("../../tests/fixtures/serverlist/list.signed");
    const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/serverlist");

    fn source(region: &str, pubkey: Option<&str>) -> PiaRegionSource {
        PiaRegionSource {
            region: PiaRegionId::parse(region).unwrap(),
            pubkey_path: pubkey.map(|f| PathBuf::from(FIXTURES).join(f)),
        }
    }

    /// Serves `body` once over TLS with a leaf for `san` signed by a test CA;
    /// returns the CA anchor and the port.
    async fn serve_once(san: &'static str, body: &'static [u8]) -> (TrustAnchor<'static>, u16) {
        let ca_key = key_from_seed(51);
        let ca_der = make_ca_cert("List Test CA", &ca_key);
        let leaf_key = key_from_seed(52);
        let leaf = make_leaf_cert(
            "List Test CA",
            &ca_key,
            &[san],
            &leaf_key,
            Some(&[SanEntry::Dns(san)]),
            b"400101000000Z",
        );
        let cfg =
            rustls::ServerConfig::builder_with_provider(Arc::new(rustls_rustcrypto::provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![leaf], pkcs8_key_der(&leaf_key))
                .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = TlsAcceptor::from(Arc::new(cfg));
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let Ok(mut tls) = acceptor.accept(sock).await else {
                return;
            };
            let mut buf = [0u8; 1024];
            let n = tls.read(&mut buf).await.unwrap();
            let req = std::str::from_utf8(&buf[..n]).unwrap();
            assert!(req.starts_with("GET /vpninfo/servers/v6 HTTP/1.1\r\n"));
            assert!(req.contains("Host: serverlist.piaservers.net\r\n"));
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
            tls.write_all(head.as_bytes()).await.unwrap();
            tls.write_all(body).await.unwrap();
            tls.shutdown().await.unwrap();
        });
        let anchor = tls::load_trust_anchor_from_pem(&encode_pem_cert(ca_der.as_ref())).unwrap();
        (anchor, port)
    }

    #[test]
    fn webpki_config_builds_with_public_roots_or_override() {
        assert!(build_webpki_client_config(None).is_ok());
        let anchor = tls::load_trust_anchor_from_pem(crate::pia::EMBEDDED_PIA_CA_PEM).unwrap();
        assert!(build_webpki_client_config(Some(anchor)).is_ok());
    }

    #[tokio::test]
    async fn override_ca_download_verifies_and_picks_region() {
        let (anchor, port) = serve_once(region::SERVERLIST_HOST, SIGNED).await;
        let tls_config = build_webpki_client_config(Some(anchor)).unwrap();
        let lo = [Ipv4Addr::LOCALHOST];
        let raw = download_list(&lo, port, &tls_config).await.unwrap();
        let src = source("br", Some("test.pub.pem"));
        let key = load_key(&src).unwrap();
        let servers = pick_region(&raw, &key, &src, true).unwrap();
        assert_eq!(servers.server_ip, Ipv4Addr::new(198, 51, 100, 10));
    }

    #[tokio::test]
    async fn wrong_host_certificate_or_public_roots_fail_closed() {
        let (anchor, port) = serve_once("other.example", SIGNED).await;
        let tls_config = build_webpki_client_config(Some(anchor)).unwrap();
        let err = download_list(&[Ipv4Addr::LOCALHOST], port, &tls_config)
            .await
            .unwrap_err();
        assert!(
            matches!(err, OuterError::Http(HttpError::TlsHandshake(_))),
            "{err:?}"
        );

        let (_, port) = serve_once(region::SERVERLIST_HOST, SIGNED).await;
        let public = build_webpki_client_config(None).unwrap();
        let err = download_list(&[Ipv4Addr::LOCALHOST], port, &public)
            .await
            .unwrap_err();
        assert!(
            matches!(err, OuterError::Http(HttpError::TlsHandshake(_))),
            "{err:?}"
        );
        assert!(matches!(
            download_list(&[], port, &public).await,
            Err(OuterError::Http(HttpError::InvalidRequest(_)))
        ));
    }

    #[test]
    fn embedded_key_rejects_test_list_and_bad_key_files_fail() {
        let embedded = source("br", None);
        let key = load_key(&embedded).unwrap();
        assert_eq!(
            pick_region(SIGNED, &key, &embedded, true),
            Err(OuterError::Region(RegionError::BadSignature))
        );
        assert!(matches!(
            load_key(&source("br", Some("missing.pem"))),
            Err(OuterError::File(_))
        ));
        assert_eq!(
            load_key(&source("br", Some("list.signed"))).unwrap_err(),
            OuterError::Region(RegionError::PublicKey)
        );
        let bad_ca = PathBuf::from(FIXTURES).join("test.pub.pem");
        assert!(matches!(
            outer_tls_config(Some(&bad_ca)),
            Err(OuterError::Tls(_))
        ));
    }

    #[test]
    fn union_keeps_order_and_drops_duplicates() {
        let a = [
            Ipv4Addr::new(198, 51, 100, 1),
            Ipv4Addr::new(198, 51, 100, 2),
        ];
        let b = [
            Ipv4Addr::new(198, 51, 100, 2),
            Ipv4Addr::new(198, 51, 100, 3),
        ];
        assert_eq!(
            union_ips(&a, &b),
            vec![
                Ipv4Addr::new(198, 51, 100, 1),
                Ipv4Addr::new(198, 51, 100, 2),
                Ipv4Addr::new(198, 51, 100, 3),
            ]
        );
        assert_eq!(union_ips(&[], &b), b.to_vec());
    }
}
