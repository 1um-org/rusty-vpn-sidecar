//! Minimal zero-DNS direct-IP HTTP/1.1 client over pure-Rust TLS.
//!
//! Connects directly to an explicit `SocketAddrV4`, uses `tokio-rustls` with a
//! caller-supplied `ClientConfig`, enforces strict timeouts and a 64 KiB cap
//! on both raw response bytes and decoded body, never follows redirects, and
//! keeps request/response buffers inside `Zeroizing`.

use std::fmt;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rustls_pki_types::{DnsName, ServerName};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

/// Default end-to-end timeout for direct-IP HTTPS requests.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Maximum total HTTP response bytes and decoded body bytes (64 KiB).
pub const MAX_RESPONSE_BYTES: usize = 65_536;

/// Errors returned by direct-IP HTTP requests (never echoes secrets or bodies).
#[derive(Debug, PartialEq, Eq)]
pub enum HttpError {
    InvalidRequest(&'static str),
    TimedOut,
    Connect(ErrorKind),
    TlsHandshake(String),
    Io(ErrorKind),
    /// The response exceeded this many bytes.
    ResponseTooLarge(usize),
    MalformedResponse(&'static str),
    UnexpectedStatus(u16),
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HttpError::InvalidRequest(msg) => write!(f, "invalid HTTP request: {msg}"),
            HttpError::TimedOut => f.write_str("HTTP request timed out"),
            HttpError::Connect(kind) => write!(f, "TCP connect failed ({kind:?})"),
            HttpError::TlsHandshake(msg) => write!(f, "TLS handshake failed: {msg}"),
            HttpError::Io(kind) => write!(f, "TLS/HTTP I/O failed ({kind:?})"),
            HttpError::ResponseTooLarge(max) => {
                write!(f, "HTTP response exceeded {max} byte limit")
            }
            HttpError::MalformedResponse(msg) => write!(f, "malformed HTTP response: {msg}"),
            HttpError::UnexpectedStatus(code) => write!(f, "unexpected HTTP status {code}"),
        }
    }
}

impl std::error::Error for HttpError {}

/// RFC 3986 percent-encoding for URL query values inside a zeroizing buffer.
pub fn percent_encode_query(input: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(input.len() * 3));
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Performs an HTTP/1.1 `GET` directly to `(ip, port)` with [`DEFAULT_TIMEOUT`].
pub async fn get(
    ip: Ipv4Addr,
    port: u16,
    expected_cn: &str,
    tls_config: Arc<rustls::ClientConfig>,
    path_and_query: &str,
    basic_auth: Option<(&str, &str)>,
) -> Result<Zeroizing<Vec<u8>>, HttpError> {
    get_with_timeout(
        ip,
        port,
        expected_cn,
        tls_config,
        path_and_query,
        basic_auth,
        DEFAULT_TIMEOUT,
    )
    .await
}

/// Performs an HTTP/1.1 `GET` directly to `(ip, port)` bounded by `timeout`.
pub async fn get_with_timeout(
    ip: Ipv4Addr,
    port: u16,
    expected_cn: &str,
    tls_config: Arc<rustls::ClientConfig>,
    path_and_query: &str,
    basic_auth: Option<(&str, &str)>,
    timeout: Duration,
) -> Result<Zeroizing<Vec<u8>>, HttpError> {
    let target = HttpsTarget {
        ip,
        port,
        host: expected_cn,
        tls_config,
    };
    get_limited(
        target,
        path_and_query,
        basic_auth,
        timeout,
        MAX_RESPONSE_BYTES,
    )
    .await
}

/// Where a direct-IP HTTPS request goes: `(ip, port)`, Host/SNI, TLS config.
#[derive(Debug)]
pub struct HttpsTarget<'a> {
    pub ip: Ipv4Addr,
    pub port: u16,
    pub host: &'a str,
    pub tls_config: Arc<rustls::ClientConfig>,
}

/// Performs an HTTP/1.1 `GET` to `target`, bounded by `timeout`, with raw
/// response bytes and decoded body capped at `max_bytes`.
pub async fn get_limited(
    target: HttpsTarget<'_>,
    path_and_query: &str,
    basic_auth: Option<(&str, &str)>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, HttpError> {
    let HttpsTarget {
        ip,
        port,
        host: expected_cn,
        tls_config,
    } = target;
    let req = build_get_request(expected_cn, path_and_query, basic_auth)?;
    exchange(ip, port, expected_cn, tls_config, req, timeout, max_bytes).await
}

/// Performs an HTTP/1.1 `POST` of `body` (sent as `content_type`) to `target`,
/// bounded by `timeout`, with the response capped at `max_bytes`. Only a
/// `200` answer is accepted; redirects are not followed.
pub async fn post_limited(
    target: HttpsTarget<'_>,
    path: &str,
    content_type: &str,
    body: &[u8],
    timeout: Duration,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, HttpError> {
    let HttpsTarget {
        ip,
        port,
        host,
        tls_config,
    } = target;
    let req = build_post_request(host, path, content_type, body)?;
    exchange(ip, port, host, tls_config, req, timeout, max_bytes).await
}

/// Sends `req` over TLS to `ip:port` (SNI and certificate name `host`) and
/// reads the whole response, capped at `max_bytes`.
async fn exchange(
    ip: Ipv4Addr,
    port: u16,
    host: &str,
    tls_config: Arc<rustls::ClientConfig>,
    req: Zeroizing<Vec<u8>>,
    timeout: Duration,
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, HttpError> {
    let dns_name = DnsName::try_from(host.to_owned())
        .map_err(|_| HttpError::InvalidRequest("invalid Host/SNI name"))?;

    let work = async move {
        let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
        let tcp = TcpStream::connect(addr)
            .await
            .map_err(|e| HttpError::Connect(e.kind()))?;

        let connector = TlsConnector::from(tls_config);
        let mut tls = connector
            .connect(ServerName::DnsName(dns_name), tcp)
            .await
            .map_err(|e| HttpError::TlsHandshake(e.to_string()))?;

        tls.write_all(&req)
            .await
            .map_err(|e| HttpError::Io(e.kind()))?;
        tls.flush().await.map_err(|e| HttpError::Io(e.kind()))?;
        drop(req);

        let mut raw = Zeroizing::new(Vec::with_capacity(max_bytes));
        let mut chunk = Zeroizing::new([0u8; 4096]);
        loop {
            let n = tls
                .read(&mut chunk[..])
                .await
                .map_err(|e| HttpError::Io(e.kind()))?;
            if n == 0 {
                break;
            }
            if raw.len().saturating_add(n) > max_bytes {
                return Err(HttpError::ResponseTooLarge(max_bytes));
            }
            raw.extend_from_slice(&chunk[..n]);
        }

        parse_http_response_limited(&raw, max_bytes)
    };

    tokio::time::timeout(timeout, work)
        .await
        .map_err(|_| HttpError::TimedOut)?
}

fn validate_host(host: &str) -> Result<(), HttpError> {
    if host.is_empty()
        || host
            .bytes()
            .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':')))
    {
        return Err(HttpError::InvalidRequest("invalid Host header"));
    }
    Ok(())
}

fn validate_target(path_and_query: &str) -> Result<(), HttpError> {
    if !path_and_query.starts_with('/')
        || path_and_query.bytes().any(|b| !(0x21..=0x7e).contains(&b))
    {
        return Err(HttpError::InvalidRequest("invalid request target"));
    }
    Ok(())
}

fn build_post_request(
    host: &str,
    path: &str,
    content_type: &str,
    body: &[u8],
) -> Result<Zeroizing<Vec<u8>>, HttpError> {
    validate_host(host)?;
    validate_target(path)?;
    if content_type.is_empty() || content_type.bytes().any(|b| !(0x20..=0x7e).contains(&b)) {
        return Err(HttpError::InvalidRequest("invalid Content-Type"));
    }
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: vpn-sidecar\r\n\
         Content-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut req = Zeroizing::new(Vec::with_capacity(head.len() + body.len()));
    req.extend_from_slice(head.as_bytes());
    req.extend_from_slice(body);
    Ok(req)
}

fn build_get_request(
    host: &str,
    path_and_query: &str,
    basic_auth: Option<(&str, &str)>,
) -> Result<Zeroizing<Vec<u8>>, HttpError> {
    const GET_PREFIX: &[u8] = b"GET ";
    const HTTP_HOST_HDR: &[u8] = b" HTTP/1.1\r\nHost: ";
    const STATIC_HDRS: &[u8] = b"\r\nUser-Agent: vpn-sidecar\r\nConnection: close\r\n";
    const AUTH_PREFIX: &[u8] = b"Authorization: Basic ";
    const CRLF: &[u8] = b"\r\n";

    validate_host(host)?;
    validate_target(path_and_query)?;

    let b64_auth: Option<Zeroizing<Vec<u8>>> = match basic_auth {
        Some((user, pass)) => {
            if user.is_empty()
                || pass.is_empty()
                || user.contains(':')
                || user.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
                || pass.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
            {
                return Err(HttpError::InvalidRequest("invalid Basic credentials"));
            }
            let mut pair = Zeroizing::new(Vec::with_capacity(user.len() + 1 + pass.len()));
            pair.extend_from_slice(user.as_bytes());
            pair.push(b':');
            pair.extend_from_slice(pass.as_bytes());
            let b64_len = base64::encoded_len(pair.len(), true)
                .ok_or(HttpError::InvalidRequest("Basic credentials too large"))?;
            let mut b64 = Zeroizing::new(vec![0u8; b64_len]);
            let written = STANDARD
                .encode_slice(&pair, &mut b64)
                .map_err(|_| HttpError::InvalidRequest("Basic credentials too large"))?;
            b64.truncate(written);
            Some(b64)
        }
        None => None,
    };

    let auth_len = b64_auth
        .as_ref()
        .map_or(0, |b64| AUTH_PREFIX.len() + b64.len() + CRLF.len());
    let total_len = GET_PREFIX.len()
        + path_and_query.len()
        + HTTP_HOST_HDR.len()
        + host.len()
        + STATIC_HDRS.len()
        + auth_len
        + CRLF.len();

    let mut req = Zeroizing::new(Vec::with_capacity(total_len));
    req.extend_from_slice(GET_PREFIX);
    req.extend_from_slice(path_and_query.as_bytes());
    req.extend_from_slice(HTTP_HOST_HDR);
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(STATIC_HDRS);
    if let Some(b64) = &b64_auth {
        req.extend_from_slice(AUTH_PREFIX);
        req.extend_from_slice(b64);
        req.extend_from_slice(CRLF);
    }
    req.extend_from_slice(CRLF);
    debug_assert_eq!(req.len(), total_len);
    debug_assert_eq!(req.capacity(), total_len);
    Ok(req)
}

fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

#[cfg(test)]
fn parse_http_response(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>, HttpError> {
    parse_http_response_limited(raw, MAX_RESPONSE_BYTES)
}

fn parse_http_response_limited(
    raw: &[u8],
    max_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, HttpError> {
    if raw.len() > max_bytes {
        return Err(HttpError::ResponseTooLarge(max_bytes));
    }
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(HttpError::MalformedResponse(
            "missing CRLF header terminator",
        ))?;
    let head_bytes = &raw[..sep];
    let body_raw = &raw[sep + 4..];

    let head = std::str::from_utf8(head_bytes)
        .map_err(|_| HttpError::MalformedResponse("headers are not valid UTF-8"))?;

    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or(HttpError::MalformedResponse("missing status line"))?;
    let status = parse_status_line(status_line)?;

    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    for line in lines {
        if line.contains('\n') || line.contains('\r') || line.contains('\0') {
            return Err(HttpError::MalformedResponse("bare CR/LF/NUL in header"));
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(HttpError::MalformedResponse(
                "obsolete header folding rejected",
            ));
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(HttpError::MalformedResponse("header missing ':'"));
        };
        if name.is_empty() || !name.bytes().all(is_http_token_byte) {
            return Err(HttpError::MalformedResponse("invalid header name"));
        }
        let val = val.trim_matches(|c| c == ' ' || c == '\t');
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(HttpError::MalformedResponse("duplicate Content-Length"));
            }
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(HttpError::MalformedResponse("invalid Content-Length"));
            }
            let cl = val
                .parse::<usize>()
                .map_err(|_| HttpError::MalformedResponse("Content-Length overflow"))?;
            if cl > max_bytes {
                return Err(HttpError::ResponseTooLarge(max_bytes));
            }
            content_length = Some(cl);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            if is_chunked {
                return Err(HttpError::MalformedResponse("duplicate Transfer-Encoding"));
            }
            if !val.eq_ignore_ascii_case("chunked") {
                return Err(HttpError::MalformedResponse(
                    "unsupported Transfer-Encoding",
                ));
            }
            is_chunked = true;
        }
    }

    if is_chunked && content_length.is_some() {
        return Err(HttpError::MalformedResponse(
            "conflicting Content-Length and Transfer-Encoding",
        ));
    }

    if status != 200 {
        return Err(HttpError::UnexpectedStatus(status));
    }

    if is_chunked {
        decode_chunked(body_raw, max_bytes)
    } else if let Some(cl) = content_length {
        if body_raw.len() != cl {
            return Err(HttpError::MalformedResponse(
                "body length does not match Content-Length",
            ));
        }
        let mut out = Zeroizing::new(Vec::with_capacity(cl));
        out.extend_from_slice(body_raw);
        Ok(out)
    } else {
        if body_raw.len() > max_bytes {
            return Err(HttpError::ResponseTooLarge(max_bytes));
        }
        let mut out = Zeroizing::new(Vec::with_capacity(body_raw.len()));
        out.extend_from_slice(body_raw);
        Ok(out)
    }
}

fn parse_status_line(line: &str) -> Result<u16, HttpError> {
    if line.contains('\n') || line.contains('\r') || line.contains('\0') {
        return Err(HttpError::MalformedResponse(
            "bare CR/LF/NUL in status line",
        ));
    }
    let rest = line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| line.strip_prefix("HTTP/1.0 "))
        .ok_or(HttpError::MalformedResponse("unsupported HTTP version"))?;
    if rest.len() < 3 {
        return Err(HttpError::MalformedResponse("truncated HTTP status code"));
    }
    let (code_str, tail) = rest.split_at(3);
    if !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HttpError::MalformedResponse("non-numeric HTTP status code"));
    }
    if !tail.is_empty() && !tail.starts_with(' ') {
        return Err(HttpError::MalformedResponse(
            "malformed HTTP status delimiter",
        ));
    }
    code_str
        .parse::<u16>()
        .map_err(|_| HttpError::MalformedResponse("invalid HTTP status code"))
}

fn decode_chunked(mut rest: &[u8], max_bytes: usize) -> Result<Zeroizing<Vec<u8>>, HttpError> {
    let mut out = Zeroizing::new(Vec::new());
    loop {
        let Some(crlf) = rest.windows(2).position(|w| w == b"\r\n") else {
            return Err(HttpError::MalformedResponse("unterminated chunk size"));
        };
        let size_bytes = &rest[..crlf];
        if size_bytes.is_empty()
            || size_bytes.len() > 16
            || !size_bytes.iter().all(|b| b.is_ascii_hexdigit())
        {
            return Err(HttpError::MalformedResponse("invalid chunk size"));
        }
        let size_str = std::str::from_utf8(size_bytes)
            .map_err(|_| HttpError::MalformedResponse("invalid chunk size UTF-8"))?;
        let chunk_len = usize::from_str_radix(size_str, 16)
            .map_err(|_| HttpError::MalformedResponse("chunk size overflow"))?;
        rest = &rest[crlf + 2..];

        if chunk_len == 0 {
            // Drain zero or more trailer header lines ending in an empty CRLF line.
            loop {
                let Some(end) = rest.windows(2).position(|w| w == b"\r\n") else {
                    return Err(HttpError::MalformedResponse("missing final chunk CRLF"));
                };
                if end == 0 {
                    rest = &rest[2..];
                    break;
                }
                let trailer = &rest[..end];
                if trailer.contains(&b'\n') || trailer.contains(&b'\r') || !trailer.contains(&b':')
                {
                    return Err(HttpError::MalformedResponse("malformed chunk trailer"));
                }
                rest = &rest[end + 2..];
            }
            if !rest.is_empty() {
                return Err(HttpError::MalformedResponse(
                    "trailing bytes after final chunk",
                ));
            }
            return Ok(out);
        }

        if chunk_len > max_bytes.saturating_sub(out.len()) {
            return Err(HttpError::ResponseTooLarge(max_bytes));
        }
        if rest.len() < chunk_len + 2 {
            return Err(HttpError::MalformedResponse("truncated chunk payload"));
        }
        out.extend_from_slice(&rest[..chunk_len]);
        if &rest[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err(HttpError::MalformedResponse("missing chunk CRLF"));
        }
        rest = &rest[chunk_len + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn post_request_is_exact_and_validated() {
        let req = build_post_request("h.example", "/p", "text/plain", b"abc").unwrap();
        assert_eq!(
            std::str::from_utf8(&req).unwrap(),
            "POST /p HTTP/1.1\r\nHost: h.example\r\nUser-Agent: vpn-sidecar\r\n\
             Content-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc"
        );
        assert!(build_post_request("h.example", "/p", "a\r\nX: y", b"").is_err());
        assert!(build_post_request("h.example", "p", "text/plain", b"").is_err());
        assert!(build_post_request("h example", "/p", "text/plain", b"").is_err());
    }
    use crate::pia::tls::test_pki::{
        encode_pem_cert, key_from_seed, make_ca_cert, make_leaf_cert, pkcs8_key_der, SanEntry,
    };
    use crate::pia::tls::{build_client_config, load_trust_anchor_from_pem};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn percent_encode_query_encodes_reserved_and_keeps_unreserved() {
        let unreserved = "AZaz09-._~";
        assert_eq!(percent_encode_query(unreserved).as_str(), unreserved);
        assert_eq!(
            percent_encode_query("a+b/c=d&e ").as_str(),
            "a%2Bb%2Fc%3Dd%26e%20"
        );
    }

    #[test]
    fn build_get_request_preallocates_exact_capacity_without_reallocation() {
        let no_auth = build_get_request("pia.local", "/addKey?pt=t&pubkey=p", None).unwrap();
        assert_eq!(no_auth.capacity(), no_auth.len());

        let long_host = format!("{}.privacy.network", "lon".repeat(90));
        let long_path = format!("/addKey?pt={}", "x".repeat(300));
        let long_user = "u".repeat(200);
        let long_pass = "p".repeat(200);
        let with_auth =
            build_get_request(&long_host, &long_path, Some((&long_user, &long_pass))).unwrap();
        assert_eq!(with_auth.capacity(), with_auth.len());

        let expected_b64 = STANDARD.encode(format!("{long_user}:{long_pass}"));
        let expected_wire = format!(
            "GET {long_path} HTTP/1.1\r\nHost: {long_host}\r\nUser-Agent: vpn-sidecar\r\nConnection: close\r\nAuthorization: Basic {expected_b64}\r\n\r\n"
        );
        assert_eq!(&*with_auth, expected_wire.as_bytes());
    }

    #[test]
    fn parse_rejects_redirects_and_non_200_without_echoing_body() {
        for status_line in [
            "HTTP/1.1 301 Moved Permanently",
            "HTTP/1.1 302 Found",
            "HTTP/1.1 401 Unauthorized",
            "HTTP/1.0 500 Server Error",
        ] {
            let resp = format!(
                "{status_line}\r\nLocation: https://evil.example/\r\nContent-Length: 14\r\n\r\nSECRET_ERR_TXT"
            );
            let err = parse_http_response(resp.as_bytes()).unwrap_err();
            assert!(matches!(err, HttpError::UnexpectedStatus(_)));
            assert!(!err.to_string().contains("SECRET_ERR_TXT"));
            assert!(!err.to_string().contains("evil.example"));
        }
    }

    #[test]
    fn parse_handles_content_length_and_rejects_mismatches_and_smuggling() {
        let ok = parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").unwrap();
        assert_eq!(&*ok, b"hello");

        // Mismatch short & long
        assert!(parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nhello").is_err());
        assert!(parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nhello").is_err());
        // Duplicate Content-Length
        assert!(parse_http_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello"
        )
        .is_err());
        // Overflow / non-digit
        assert!(parse_http_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999\r\n\r\n"
        )
        .is_err());
        assert!(
            parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\nhello").is_err()
        );
        // CL + TE smuggling conflict
        assert!(parse_http_response(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
        )
        .is_err());
    }

    #[test]
    fn parse_handles_chunked_and_rejects_trailing_bytes() {
        let ok = parse_http_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n3\r\n!\r\n\r\n0\r\n\r\n",
        )
        .unwrap();
        assert_eq!(&*ok, b"hi!\r\n");

        // Trailing smuggled data after final chunk
        assert!(parse_http_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n\r\nEXTRA"
        )
        .is_err());

        // Unsupported transfer-encoding
        assert!(parse_http_response(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n"
        )
        .is_err());
    }

    #[test]
    fn parse_rejects_oversized_64kib_response() {
        let mut big = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        big.extend(std::iter::repeat_n(b'x', MAX_RESPONSE_BYTES + 1));
        assert_eq!(
            parse_http_response(&big).unwrap_err(),
            HttpError::ResponseTooLarge(MAX_RESPONSE_BYTES)
        );
    }

    #[tokio::test]
    async fn live_loopback_tls_roundtrip_timeout_and_size_cap() {
        let ca_key = key_from_seed(30);
        let ca_der = make_ca_cert("Loopback Test CA", &ca_key);
        let leaf_key = key_from_seed(31);
        let leaf_der = make_leaf_cert(
            "Loopback Test CA",
            &ca_key,
            &["pia.local"],
            &leaf_key,
            Some(&[SanEntry::Dns("pia.local")]),
            b"400101000000Z",
        );
        let anchor = load_trust_anchor_from_pem(&encode_pem_cert(ca_der.as_ref())).unwrap();
        let client_cfg = build_client_config(anchor, "pia.local").unwrap();

        let provider = Arc::new(rustls_rustcrypto::provider());
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![leaf_der], pkcs8_key_der(&leaf_key))
                .unwrap(),
        );
        let acceptor = TlsAcceptor::from(server_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        // 1) Normal roundtrip with Basic auth check
        let acc1 = acceptor.clone();
        let srv1 = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = acc1.accept(sock).await.unwrap();
            let mut req = vec![0u8; 1024];
            let n = tls.read(&mut req).await.unwrap();
            let req_s = std::str::from_utf8(&req[..n]).unwrap();
            assert!(req_s.starts_with("GET /authv3/generateToken HTTP/1.1\r\n"));
            assert!(req_s.contains("Host: pia.local\r\n"));
            assert!(req_s.contains("Authorization: Basic dXNlcjpwYXNz\r\n"));
            let body = br#"{"token":"tok123"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            tls.write_all(resp.as_bytes()).await.unwrap();
            tls.write_all(body).await.unwrap();
            tls.shutdown().await.unwrap();
            listener
        });

        let body = get_with_timeout(
            Ipv4Addr::LOCALHOST,
            port,
            "pia.local",
            client_cfg.clone(),
            "/authv3/generateToken",
            Some(("user", "pass")),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert_eq!(&*body, br#"{"token":"tok123"}"#);
        let listener = srv1.await.unwrap();

        // 2) Oversized (> 64 KiB) response fails closed
        let acc2 = acceptor.clone();
        let srv2 = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut tls = acc2.accept(sock).await.unwrap();
            let mut req = [0u8; 512];
            let _ = tls.read(&mut req).await;
            let _ = tls.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
            let big = vec![b'A'; MAX_RESPONSE_BYTES + 128];
            let _ = tls.write_all(&big).await;
            let _ = tls.shutdown().await;
            listener
        });
        let err = get_with_timeout(
            Ipv4Addr::LOCALHOST,
            port,
            "pia.local",
            client_cfg.clone(),
            "/big",
            None,
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert_eq!(err, HttpError::ResponseTooLarge(MAX_RESPONSE_BYTES));
        let listener = srv2.await.unwrap();

        // 3) Slow server hits timeout
        let srv3 = tokio::spawn(async move {
            let (_sock, _addr) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(250)).await;
        });
        let err_to = get_with_timeout(
            Ipv4Addr::LOCALHOST,
            port,
            "pia.local",
            client_cfg,
            "/slow",
            None,
            Duration::from_millis(50),
        )
        .await
        .unwrap_err();
        assert_eq!(err_to, HttpError::TimedOut);
        let _ = srv3.await;
    }
}
