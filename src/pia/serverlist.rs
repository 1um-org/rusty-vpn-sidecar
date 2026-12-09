//! `PIA_REGION` startup fetch: outer DNS, then PIA's signed server list over WebPKI TLS, each behind its own bootstrap firewall.

use std::fmt;
use std::net::Ipv4Addr;
use std::sync::Arc;

use rustls_pki_types::TrustAnchor;

use crate::pia::config::{PiaRegionSource, PiaServers};
use crate::pia::dns::DnsError;
use crate::pia::http::{self, HttpError, HttpsTarget};
use crate::pia::region::{self, RegionError, ServerListKey};
use crate::pia::tls::{self, TlsError};

/// Resolver file holding the outer (pre-tunnel) nameservers.
pub const RESOLV_CONF: &str = "/etc/resolv.conf";

/// Port of the server-list host.
pub const SERVERLIST_PORT: u16 = 443;

/// Errors while fetching, verifying, or reading PIA's server list.
#[derive(Debug, PartialEq, Eq)]
pub enum ServerListError {
    /// Reading a local file (resolver, key or CA override) failed.
    File(String),
    Resolv(crate::net::resolv::ResolvError),
    Tls(TlsError),
    #[cfg(target_os = "linux")]
    Firewall(crate::firewall::FirewallError),
    Dns(DnsError),
    /// The last HTTPS error after trying every server-list address.
    Http(HttpError),
    Region(RegionError),
}

impl fmt::Display for ServerListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServerListError::File(e) => write!(f, "server list: {e}"),
            ServerListError::Resolv(e) => write!(f, "server list: {e}"),
            ServerListError::Tls(e) => write!(f, "server list TLS: {e}"),
            #[cfg(target_os = "linux")]
            ServerListError::Firewall(e) => write!(f, "server list: {e}"),
            ServerListError::Dns(e) => {
                write!(f, "server list: resolve {}: {e}", region::SERVERLIST_HOST)
            }
            ServerListError::Http(e) => {
                write!(f, "server list: fetch {}: {e}", region::SERVERLIST_HOST)
            }
            ServerListError::Region(e) => write!(f, "server list: {e}"),
        }
    }
}

impl std::error::Error for ServerListError {}

/// Builds a pure-Rust (`rustls_rustcrypto`) client config that verifies the
/// server list host against the WebPKI roots (`webpki_roots`), or only against
/// `override_anchor` when given (`PIA_SERVERLIST_CA`, test harness).
pub fn build_webpki_client_config(
    override_anchor: Option<TrustAnchor<'static>>,
) -> Result<Arc<rustls::ClientConfig>, ServerListError> {
    let roots = rustls::RootCertStore {
        roots: match override_anchor {
            Some(anchor) => vec![anchor],
            None => webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        },
    };
    let provider = Arc::new(rustls_rustcrypto::provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ServerListError::Tls(TlsError::Config(e.to_string())))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Reads a local PEM file (bounded, no symlinks).
fn read_pem(path: &std::path::Path, kind: &str) -> Result<Vec<u8>, ServerListError> {
    crate::startup::read_bounded_file(path, crate::startup::MAX_CONFIG_BYTES, kind)
        .map(|raw| raw.to_vec())
        .map_err(ServerListError::File)
}

/// The list signing key (embedded, or `PIA_SERVERLIST_PUBKEY`) and the TLS
/// config (WebPKI roots, or `PIA_SERVERLIST_CA`), loaded before any traffic.
fn load_trust(
    src: &PiaRegionSource,
) -> Result<(ServerListKey, Arc<rustls::ClientConfig>), ServerListError> {
    let key = match &src.pubkey_path {
        Some(path) => {
            let pem = read_pem(path, "server-list public key")?;
            let text = std::str::from_utf8(&pem)
                .map_err(|_| ServerListError::Region(RegionError::PublicKey))?;
            ServerListKey::from_pem(text).map_err(ServerListError::Region)?
        }
        None => ServerListKey::embedded().map_err(ServerListError::Region)?,
    };
    let anchor = match &src.ca_path {
        Some(path) => {
            let pem = read_pem(path, "server-list CA certificate")?;
            Some(tls::load_trust_anchor_from_pem(&pem).map_err(ServerListError::Tls)?)
        }
        None => None,
    };
    Ok((key, build_webpki_client_config(anchor)?))
}

/// GETs the signed list from each address in turn; returns the first body or
/// the last error.
async fn download_list(
    ips: &[Ipv4Addr],
    port: u16,
    tls_config: &Arc<rustls::ClientConfig>,
) -> Result<Vec<u8>, ServerListError> {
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
    Err(ServerListError::Http(last))
}

/// Verifies `raw` with `key` and picks `src.region`'s servers.
fn pick_region(
    raw: &[u8],
    key: &ServerListKey,
    src: &PiaRegionSource,
    pf_enabled: bool,
) -> Result<PiaServers, ServerListError> {
    let json = region::verify_signed_list(raw, key).map_err(ServerListError::Region)?;
    region::select_region(json, &src.region, pf_enabled).map_err(ServerListError::Region)
}

/// Picks the PIA servers of `src.region`: reads the outer nameservers from
/// [`RESOLV_CONF`], opens UDP/53 to them only, resolves the list host, opens
/// TCP/443 to its addresses only, downloads and verifies the signed list, and
/// selects the region (with port forwarding when `pf_enabled`). The caller
/// replaces the firewall afterwards, or restores drop-all on error.
#[cfg(target_os = "linux")]
pub async fn fetch_region_servers(
    outer_iface: &str,
    src: &PiaRegionSource,
    pf_enabled: bool,
) -> Result<PiaServers, ServerListError> {
    use crate::firewall::apply_serverlist_bootstrap;

    let (key, tls_config) = load_trust(src)?;
    let resolv = read_pem(std::path::Path::new(RESOLV_CONF), "resolver file")?;
    let nameservers = crate::net::resolv::outer_nameservers(&String::from_utf8_lossy(&resolv))
        .map_err(ServerListError::Resolv)?;

    apply_serverlist_bootstrap(outer_iface, &nameservers, &[])
        .map_err(ServerListError::Firewall)?;
    let ips = crate::pia::dns::resolve_a(
        &nameservers,
        region::SERVERLIST_HOST,
        crate::pia::dns::DEFAULT_TIMEOUT,
    )
    .await
    .map_err(ServerListError::Dns)?;

    apply_serverlist_bootstrap(outer_iface, &[], &ips).map_err(ServerListError::Firewall)?;
    let raw = download_list(&ips, SERVERLIST_PORT, &tls_config).await?;
    pick_region(&raw, &key, src, pf_enabled)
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
            ca_path: None,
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
        let (key, _) = load_trust(&src).unwrap();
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
            matches!(err, ServerListError::Http(HttpError::TlsHandshake(_))),
            "{err:?}"
        );

        let (_, port) = serve_once(region::SERVERLIST_HOST, SIGNED).await;
        let public = build_webpki_client_config(None).unwrap();
        let err = download_list(&[Ipv4Addr::LOCALHOST], port, &public)
            .await
            .unwrap_err();
        assert!(
            matches!(err, ServerListError::Http(HttpError::TlsHandshake(_))),
            "{err:?}"
        );
        assert!(matches!(
            download_list(&[], port, &public).await,
            Err(ServerListError::Http(HttpError::InvalidRequest(_)))
        ));
    }

    #[test]
    fn embedded_key_rejects_test_list_and_bad_key_files_fail() {
        let embedded = source("br", None);
        let (key, _) = load_trust(&embedded).unwrap();
        assert_eq!(
            pick_region(SIGNED, &key, &embedded, true),
            Err(ServerListError::Region(RegionError::BadSignature))
        );
        assert!(matches!(
            load_trust(&source("br", Some("missing.pem"))),
            Err(ServerListError::File(_))
        ));
        assert_eq!(
            load_trust(&source("br", Some("list.signed"))).unwrap_err(),
            ServerListError::Region(RegionError::PublicKey)
        );
        let mut bad_ca = source("br", None);
        bad_ca.ca_path = Some(PathBuf::from(FIXTURES).join("test.pub.pem"));
        assert!(matches!(load_trust(&bad_ca), Err(ServerListError::Tls(_))));
    }
}
