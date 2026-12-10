//! PIA token from the web API, as in pia-foss/manual-connections
//! `get_token.sh`: `POST https://www.privateinternetaccess.com/api/client/v2/token`
//! with multipart form fields `username` and `password`, answered by JSON
//! `{"token": "..."}`. Runs before the tunnel, under the outer bootstrap
//! firewall, over TLS verified against WebPKI roots.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::pia::config::RedactedString;
use crate::pia::http::{self, HttpError, HttpsTarget};
use crate::pia::PiaError;

/// Host of PIA's token API.
pub const TOKEN_HOST: &str = "www.privateinternetaccess.com";

/// Path of PIA's token API.
pub const TOKEN_PATH: &str = "/api/client/v2/token";

/// Random bytes in a multipart boundary (hex-encoded).
const BOUNDARY_BYTES: usize = 16;

#[derive(Deserialize)]
struct TokenResponse {
    token: String,
}

/// Parses `{"token": "..."}`; errors never echo the body.
pub fn parse_token_response(body: &[u8]) -> Result<RedactedString, PiaError> {
    let mut parsed: TokenResponse = serde_json::from_slice(body)
        .map_err(|_| PiaError::Response("invalid JSON in token response"))?;
    if parsed.token.is_empty()
        || parsed
            .token
            .bytes()
            .any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
    {
        return Err(PiaError::Response("token response holds an invalid token"));
    }
    Ok(RedactedString::new(std::mem::take(&mut parsed.token)))
}

/// A fresh random multipart boundary: `vpn-sidecar-` plus 32 hex digits.
fn random_boundary() -> Result<String, PiaError> {
    let mut raw = [0u8; BOUNDARY_BYTES];
    getrandom::getrandom(&mut raw).map_err(|e| PiaError::Rng(e.to_string()))?;
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("vpn-sidecar-{hex}"))
}

/// Builds a `multipart/form-data` body in zeroized memory. Values may not
/// hold CR, LF or NUL, nor the boundary itself.
fn multipart_body(boundary: &str, fields: &[(&str, &str)]) -> Result<Zeroizing<Vec<u8>>, PiaError> {
    let mut body = Zeroizing::new(Vec::new());
    for (name, value) in fields {
        if value.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
            return Err(PiaError::Response("credential holds CR, LF or NUL"));
        }
        if value.contains(boundary) {
            return Err(PiaError::Response(
                "credential collides with the multipart boundary",
            ));
        }
        body.extend_from_slice(b"--");
        body.extend_from_slice(boundary.as_bytes());
        body.extend_from_slice(b"\r\nContent-Disposition: form-data; name=\"");
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(b"\"\r\n\r\n");
        body.extend_from_slice(value.as_bytes());
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(b"--");
    body.extend_from_slice(boundary.as_bytes());
    body.extend_from_slice(b"--\r\n");
    Ok(body)
}

/// POSTs the credentials to `port` (443 in production) of each address of
/// [`TOKEN_HOST`] in turn and returns the first token, or the last error.
pub async fn fetch_token(
    ips: &[Ipv4Addr],
    port: u16,
    tls_config: &Arc<rustls::ClientConfig>,
    user: &RedactedString,
    pass: &RedactedString,
    timeout: Duration,
) -> Result<RedactedString, PiaError> {
    let boundary = random_boundary()?;
    let body = multipart_body(
        &boundary,
        &[("username", user.as_str()), ("password", pass.as_str())],
    )?;
    let content_type = format!("multipart/form-data; boundary={boundary}");
    let mut last = PiaError::Http(HttpError::InvalidRequest("no token API address"));
    for &ip in ips {
        let target = HttpsTarget {
            ip,
            port,
            host: TOKEN_HOST,
            tls_config: Arc::clone(tls_config),
        };
        match http::post_limited(
            target,
            TOKEN_PATH,
            &content_type,
            &body,
            timeout,
            http::MAX_RESPONSE_BYTES,
        )
        .await
        {
            Ok(resp) => return parse_token_response(&resp),
            Err(e) => last = PiaError::Http(e),
        }
    }
    Err(last)
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::pia::tls::test_pki::{
        encode_pem_cert, key_from_seed, make_ca_cert, make_leaf_cert, pkcs8_key_der, SanEntry,
    };

    /// Answers one request over TLS (leaf for [`TOKEN_HOST`]) with `status`
    /// and `body`; returns the client config and port, and the request.
    async fn serve_once(
        status: &'static str,
        body: &'static str,
    ) -> (
        Arc<rustls::ClientConfig>,
        u16,
        tokio::task::JoinHandle<String>,
    ) {
        let ca_key = key_from_seed(61);
        let ca_der = make_ca_cert("Token Test CA", &ca_key);
        let leaf_key = key_from_seed(62);
        let leaf = make_leaf_cert(
            "Token Test CA",
            &ca_key,
            &[TOKEN_HOST],
            &leaf_key,
            Some(&[SanEntry::Dns(TOKEN_HOST)]),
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
        let task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(sock).await.unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 1024];
            while !String::from_utf8_lossy(&req).ends_with("--\r\n") {
                let n = tls.read(&mut buf).await.unwrap();
                assert!(n > 0, "request ended early");
                req.extend_from_slice(&buf[..n]);
            }
            let head = format!(
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            tls.write_all(head.as_bytes()).await.unwrap();
            tls.shutdown().await.unwrap();
            String::from_utf8(req).unwrap()
        });
        let anchor =
            crate::pia::tls::load_trust_anchor_from_pem(&encode_pem_cert(ca_der.as_ref())).unwrap();
        let tls_config = crate::pia::outer::build_webpki_client_config(Some(anchor)).unwrap();
        (tls_config, port, task)
    }

    fn creds() -> (RedactedString, RedactedString) {
        (
            RedactedString::new("p1234567".into()),
            RedactedString::new("s3cret pass".into()),
        )
    }

    #[tokio::test]
    async fn token_post_sends_the_form_and_returns_the_token() {
        let (cfg, port, task) = serve_once("200 OK", r#"{"token":"tok_v2"}"#).await;
        let (user, pass) = creds();
        let tok = fetch_token(
            &[Ipv4Addr::LOCALHOST],
            port,
            &cfg,
            &user,
            &pass,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(tok.as_str(), "tok_v2");
        let req = task.await.unwrap();
        assert!(
            req.starts_with("POST /api/client/v2/token HTTP/1.1\r\n"),
            "{req}"
        );
        assert!(req.contains("Host: www.privateinternetaccess.com\r\n"));
        assert!(req.contains("Content-Type: multipart/form-data; boundary=vpn-sidecar-"));
        assert!(req.contains("name=\"username\"\r\n\r\np1234567\r\n"));
        assert!(req.contains("name=\"password\"\r\n\r\ns3cret pass\r\n"));
    }

    #[tokio::test]
    async fn rejected_login_or_redirect_fails_without_secrets() {
        for status in ["401 Unauthorized", "302 Found"] {
            let (cfg, port, _task) = serve_once(status, "SECRET_BODY").await;
            let (user, pass) = creds();
            let err = fetch_token(
                &[Ipv4Addr::LOCALHOST],
                port,
                &cfg,
                &user,
                &pass,
                Duration::from_secs(5),
            )
            .await
            .unwrap_err()
            .to_string();
            assert!(err.contains("unexpected HTTP status"), "{err}");
            assert!(
                !err.contains("SECRET_BODY") && !err.contains("s3cret"),
                "{err}"
            );
        }
    }

    #[test]
    fn token_response_parses_and_never_echoes_the_body() {
        let ok = parse_token_response(br#"{"token":"tok_ok"}"#).unwrap();
        assert_eq!(ok.as_str(), "tok_ok");
        for bad in [
            br#"{}"#.as_slice(),
            br#"{"token":""}"#.as_slice(),
            br#"{"token":"bad\ntok"}"#.as_slice(),
            br#"{"token":123}"#.as_slice(),
            br#"not json SECRET_TOKEN_BODY"#.as_slice(),
        ] {
            let err = parse_token_response(bad).unwrap_err();
            assert!(!err.to_string().contains("SECRET_TOKEN_BODY"));
        }
    }

    #[test]
    fn multipart_body_is_exact() {
        let body = multipart_body("B0", &[("username", "u1"), ("password", "p:1")]).unwrap();
        assert_eq!(
            std::str::from_utf8(&body).unwrap(),
            "--B0\r\nContent-Disposition: form-data; name=\"username\"\r\n\r\nu1\r\n\
             --B0\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\np:1\r\n\
             --B0--\r\n"
        );
    }

    #[test]
    fn multipart_rejects_control_characters_in_credentials() {
        for bad in ["u\r\nX-Evil: 1", "u\nx", "u\rx", "u\0x"] {
            assert!(
                multipart_body("B0", &[("username", bad)]).is_err(),
                "{bad:?}"
            );
            assert!(
                multipart_body("B0", &[("password", bad)]).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn multipart_rejects_a_boundary_collision() {
        let b = random_boundary().unwrap();
        let pass = format!("x{b}y");
        assert!(multipart_body(&b, &[("password", &pass)]).is_err());
    }

    #[test]
    fn boundaries_are_random_and_well_formed() {
        let a = random_boundary().unwrap();
        let b = random_boundary().unwrap();
        assert_ne!(a, b);
        assert_eq!(a.len(), "vpn-sidecar-".len() + 2 * BOUNDARY_BYTES);
        assert!(a.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'));
    }
}
