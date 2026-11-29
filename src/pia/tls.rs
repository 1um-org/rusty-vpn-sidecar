//! Pure-Rust TLS client verification pinned exclusively to a single CA cert.
//!
//! Uses `rustls 0.23` with `rustls_rustcrypto::provider()` explicitly (no default
//! provider, no system roots, no insecure bypass). Verifies leaf identity via
//! SAN when present, falling back to exact single Subject CN ONLY when SAN is absent.

use std::fmt;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::{CertificateError, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use rustls_pki_types::{CertificateDer, DnsName, ServerName, TrustAnchor, UnixTime};
use x509_parser::prelude::{FromDer as _, X509Certificate};

const PEM_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_END: &str = "-----END CERTIFICATE-----";

/// Errors produced when loading CA trust anchors or building TLS configs.
#[derive(Debug, PartialEq, Eq)]
pub enum TlsError {
    InvalidPem(&'static str),
    InvalidCaCert(String),
    InvalidServerName,
    Config(String),
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TlsError::InvalidPem(msg) => write!(f, "invalid CA PEM: {msg}"),
            TlsError::InvalidCaCert(msg) => write!(f, "invalid CA certificate: {msg}"),
            TlsError::InvalidServerName => write!(f, "invalid expected TLS server name"),
            TlsError::Config(msg) => write!(f, "TLS config error: {msg}"),
        }
    }
}

impl std::error::Error for TlsError {}

/// Parses exactly one PEM-encoded X.509 certificate (`-----BEGIN CERTIFICATE-----`
/// .. `-----END CERTIFICATE-----`), failing closed on zero/multiple certificates,
/// trailing garbage inside the block, invalid base64, or trailing DER data.
pub fn parse_single_ca_pem(pem_bytes: &[u8]) -> Result<CertificateDer<'static>, TlsError> {
    let pem = std::str::from_utf8(pem_bytes)
        .map_err(|_| TlsError::InvalidPem("must be valid UTF-8"))?;

    let mut in_block = false;
    let mut found_cert = false;
    let mut b64 = String::new();

    for raw_line in pem.lines() {
        if raw_line.contains('\r') {
            return Err(TlsError::InvalidPem("unexpected CR in PEM line"));
        }
        if !in_block {
            if raw_line.trim().is_empty() {
                continue;
            }
            if raw_line == PEM_BEGIN {
                if found_cert {
                    return Err(TlsError::InvalidPem("expected exactly one certificate, found multiple"));
                }
                in_block = true;
            } else {
                return Err(TlsError::InvalidPem("unexpected content outside certificate block"));
            }
        } else if raw_line == PEM_END {
            in_block = false;
            found_cert = true;
        } else if !raw_line.is_empty()
            && raw_line
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        {
            b64.push_str(raw_line);
        } else {
            return Err(TlsError::InvalidPem("invalid characters inside certificate block"));
        }
    }

    if in_block {
        return Err(TlsError::InvalidPem("unclosed certificate block"));
    }
    if !found_cert {
        return Err(TlsError::InvalidPem("no certificate block found"));
    }

    let der = STANDARD
        .decode(b64.as_bytes())
        .map_err(|_| TlsError::InvalidPem("invalid base64 payload"))?;

    let (rem, _) = X509Certificate::from_der(&der)
        .map_err(|_| TlsError::InvalidCaCert("invalid X.509 DER".into()))?;
    if !rem.is_empty() {
        return Err(TlsError::InvalidCaCert("trailing bytes after DER certificate".into()));
    }

    Ok(CertificateDer::from(der))
}

/// Parses a single PEM CA certificate and converts it into an owned `TrustAnchor`.
pub fn load_trust_anchor_from_pem(pem_bytes: &[u8]) -> Result<TrustAnchor<'static>, TlsError> {
    let ca_der = parse_single_ca_pem(pem_bytes)?;
    let anchor = webpki::anchor_from_trusted_cert(&ca_der)
        .map_err(|e| TlsError::InvalidCaCert(e.to_string()))?;
    Ok(anchor.to_owned())
}

/// Custom `ServerCertVerifier` pinned exclusively to a single CA `TrustAnchor`
/// and a single expected hostname (`expected_cn`).
#[derive(Debug)]
pub struct PiaCertVerifier {
    anchor: TrustAnchor<'static>,
    expected_cn: String,
    expected_dns: DnsName<'static>,
    algs: WebPkiSupportedAlgorithms,
}

impl PiaCertVerifier {
    /// Creates a verifier accepting only certificates chaining to `anchor`
    /// and valid for `expected_cn`.
    pub fn new(anchor: TrustAnchor<'static>, expected_cn: &str) -> Result<Self, TlsError> {
        if expected_cn.is_empty() || expected_cn.contains('*') {
            return Err(TlsError::InvalidServerName);
        }
        let expected_dns = DnsName::try_from(expected_cn.to_string())
            .map_err(|_| TlsError::InvalidServerName)?;
        let algs = rustls_rustcrypto::provider().signature_verification_algorithms;
        Ok(Self {
            anchor,
            expected_cn: expected_cn.to_string(),
            expected_dns,
            algs,
        })
    }
}

impl ServerCertVerifier for PiaCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let ServerName::DnsName(req_name) = server_name else {
            return Err(RustlsError::InvalidCertificate(CertificateError::NotValidForName));
        };
        if !req_name.as_ref().eq_ignore_ascii_case(&self.expected_cn) {
            return Err(RustlsError::InvalidCertificate(CertificateError::NotValidForName));
        }

        let ee = webpki::EndEntityCert::try_from(end_entity).map_err(map_webpki_error)?;
        ee.verify_for_usage(
            self.algs.all,
            std::slice::from_ref(&self.anchor),
            intermediates,
            now,
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(map_webpki_error)?;

        let (rem, parsed) = X509Certificate::from_der(end_entity.as_ref())
            .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        if !rem.is_empty() {
            return Err(RustlsError::InvalidCertificate(CertificateError::BadEncoding));
        }

        match parsed.subject_alternative_name() {
            Ok(Some(_)) => {
                // When SAN is present, enforce SAN matching ONLY (never fall back to Subject CN).
                let expected = ServerName::DnsName(self.expected_dns.clone());
                ee.verify_is_valid_for_subject_name(&expected)
                    .map_err(map_webpki_error)?;
            }
            Ok(None) => {
                // When SAN is absent, require exactly one non-wildcard Subject CN matching expected_cn.
                let cns: Vec<_> = parsed.subject().iter_common_name().collect();
                if cns.len() != 1 {
                    return Err(RustlsError::InvalidCertificate(
                        CertificateError::NotValidForName,
                    ));
                }
                let cn = cns[0]
                    .as_str()
                    .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;
                if cn.contains('*') || !cn.eq_ignore_ascii_case(&self.expected_cn) {
                    return Err(RustlsError::InvalidCertificate(
                        CertificateError::NotValidForName,
                    ));
                }
            }
            Err(_) => {
                return Err(RustlsError::InvalidCertificate(CertificateError::BadEncoding));
            }
        }

        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Builds a pure-Rust `rustls::ClientConfig` using `rustls_rustcrypto::provider()`
/// and [`PiaCertVerifier`].
pub fn build_client_config(
    anchor: TrustAnchor<'static>,
    expected_cn: &str,
) -> Result<Arc<rustls::ClientConfig>, TlsError> {
    let verifier = Arc::new(PiaCertVerifier::new(anchor, expected_cn)?);
    let provider = Arc::new(rustls_rustcrypto::provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsError::Config(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

fn map_webpki_error(err: webpki::Error) -> RustlsError {
    use webpki::Error as E;
    let ce = match err {
        E::CertExpired { .. } => CertificateError::Expired,
        E::CertNotValidYet { .. } => CertificateError::NotValidYet,
        E::UnknownIssuer => CertificateError::UnknownIssuer,
        E::InvalidSignatureForPublicKey
        | E::UnsupportedSignatureAlgorithmContext(_)
        | E::UnsupportedSignatureAlgorithmForPublicKeyContext(_) => CertificateError::BadSignature,
        E::CertNotValidForName(_) => CertificateError::NotValidForName,
        E::CertRevoked => CertificateError::Revoked,
        E::RequiredEkuNotFoundContext(_) => CertificateError::InvalidPurpose,
        _ => CertificateError::BadEncoding,
    };
    RustlsError::InvalidCertificate(ce)
}

#[cfg(test)]
pub(crate) mod test_pki {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{DerSignature, SigningKey};
    use p256::pkcs8::EncodePrivateKey as _;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    pub(crate) enum SanEntry<'a> {
        Dns(&'a str),
        Ipv4([u8; 4]),
    }

    pub(crate) fn encode_pem_cert(der: &[u8]) -> Vec<u8> {
        let b64 = STANDARD.encode(der);
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            pem.push_str(std::str::from_utf8(chunk).unwrap());
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
        pem.into_bytes()
    }

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = body.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        }
        out.extend_from_slice(body);
        out
    }

    fn seq(parts: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        tlv(0x30, &body)
    }

    fn set(parts: &[&[u8]]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        tlv(0x31, &body)
    }

    fn oid(bytes: &[u8]) -> Vec<u8> {
        tlv(0x06, bytes)
    }

    fn bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut body = Vec::with_capacity(bytes.len() + 1);
        body.push(0);
        body.extend_from_slice(bytes);
        tlv(0x03, &body)
    }

    fn rdn_cns(cns: &[&str]) -> Vec<u8> {
        let oid_cn = oid(&[0x55, 0x04, 0x03]);
        let mut rdns = Vec::new();
        for cn in cns {
            let val = tlv(0x0c, cn.as_bytes());
            let atv = seq(&[&oid_cn, &val]);
            rdns.extend_from_slice(&set(&[&atv]));
        }
        tlv(0x30, &rdns)
    }

    fn spki_p256(key: &SigningKey) -> Vec<u8> {
        let alg = seq(&[
            &oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
            &oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
        ]);
        let pt = key.verifying_key().to_sec1_point(false);
        let pk = bit_string(pt.as_bytes());
        seq(&[&alg, &pk])
    }

    fn ext(ext_oid: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
        let id = oid(ext_oid);
        let oct = tlv(0x04, value);
        if critical {
            let b = tlv(0x01, &[0xff]);
            seq(&[&id, &b, &oct])
        } else {
            seq(&[&id, &oct])
        }
    }

    pub(crate) fn key_from_seed(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32].into()).expect("valid P-256 test seed")
    }

    pub(crate) fn pkcs8_key_der(key: &SigningKey) -> PrivateKeyDer<'static> {
        let doc = key.to_pkcs8_der().expect("pkcs8 encode");
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(doc.as_bytes().to_vec()))
    }

    pub(crate) fn make_ca_cert(cn: &str, key: &SigningKey) -> CertificateDer<'static> {
        let sig_alg = seq(&[&oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
        let version = tlv(0xa0, &tlv(0x02, &[0x02]));
        let serial = tlv(0x02, &[0x01]);
        let name = rdn_cns(&[cn]);
        let validity = seq(&[
            &tlv(0x17, b"200101000000Z"),
            &tlv(0x17, b"400101000000Z"),
        ]);
        let spki = spki_p256(key);
        let bc = ext(&[0x55, 0x1d, 0x13], true, &seq(&[&tlv(0x01, &[0xff])]));
        // keyCertSign (bit 5 -> 0x04, unused bits 2)
        let ku = ext(&[0x55, 0x1d, 0x0f], true, &tlv(0x03, &[0x02, 0x04]));
        let exts = tlv(0xa3, &seq(&[&bc, &ku]));
        let tbs = seq(&[&version, &serial, &sig_alg, &name, &validity, &name, &spki, &exts]);
        let sig: DerSignature = key.sign(&tbs);
        let cert = seq(&[&tbs, &sig_alg, &bit_string(sig.to_bytes().as_ref())]);
        CertificateDer::from(cert)
    }

    pub(crate) fn make_leaf_cert(
        issuer_cn: &str,
        issuer_key: &SigningKey,
        subject_cns: &[&str],
        leaf_key: &SigningKey,
        san: Option<&[SanEntry<'_>]>,
        not_after_utc: &[u8],
    ) -> CertificateDer<'static> {
        make_leaf_cert_with_eku(
            issuer_cn,
            issuer_key,
            subject_cns,
            leaf_key,
            san,
            not_after_utc,
            Some(&[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]),
        )
    }

    pub(crate) fn make_leaf_cert_with_eku(
        issuer_cn: &str,
        issuer_key: &SigningKey,
        subject_cns: &[&str],
        leaf_key: &SigningKey,
        san: Option<&[SanEntry<'_>]>,
        not_after_utc: &[u8],
        eku_oid: Option<&[u8]>,
    ) -> CertificateDer<'static> {
        let sig_alg = seq(&[&oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
        let version = tlv(0xa0, &tlv(0x02, &[0x02]));
        let serial = tlv(0x02, &[0x02]);
        let issuer = rdn_cns(&[issuer_cn]);
        let subject = rdn_cns(subject_cns);
        let validity = seq(&[&tlv(0x17, b"200101000000Z"), &tlv(0x17, not_after_utc)]);
        let spki = spki_p256(leaf_key);

        let bc = ext(&[0x55, 0x1d, 0x13], true, &seq(&[]));
        let ku = ext(&[0x55, 0x1d, 0x0f], true, &tlv(0x03, &[0x07, 0x80]));

        let mut ext_list: Vec<Vec<u8>> = vec![bc, ku];
        if let Some(eku_oid_bytes) = eku_oid {
            ext_list.push(ext(&[0x55, 0x1d, 0x25], false, &seq(&[&oid(eku_oid_bytes)])));
        }
        if let Some(entries) = san {
            let mut san_body = Vec::new();
            for entry in entries {
                match entry {
                    SanEntry::Dns(d) => san_body.extend_from_slice(&tlv(0x82, d.as_bytes())),
                    SanEntry::Ipv4(ip) => san_body.extend_from_slice(&tlv(0x87, ip)),
                }
            }
            let san_seq = tlv(0x30, &san_body);
            ext_list.push(ext(&[0x55, 0x1d, 0x11], false, &san_seq));
        }
        let ext_refs: Vec<&[u8]> = ext_list.iter().map(Vec::as_slice).collect();
        let exts = tlv(0xa3, &seq(&ext_refs));

        let tbs = seq(&[
            &version, &serial, &sig_alg, &issuer, &validity, &subject, &spki, &exts,
        ]);
        let sig: DerSignature = issuer_key.sign(&tbs);
        let cert = seq(&[&tbs, &sig_alg, &bit_string(sig.to_bytes().as_ref())]);
        CertificateDer::from(cert)
    }
}

#[cfg(test)]
mod tests {
    use super::test_pki::{
        encode_pem_cert, key_from_seed, make_ca_cert, make_leaf_cert, make_leaf_cert_with_eku,
        SanEntry,
    };
    use super::*;
    use x509_parser::public_key::PublicKey;

    #[test]
    fn embedded_pia_ca_loads_is_rsa4096_and_self_verifies() {
        let pem = crate::pia::EMBEDDED_PIA_CA_PEM;
        let der = parse_single_ca_pem(pem).expect("embedded PIA CA PEM must parse");
        let _anchor = load_trust_anchor_from_pem(pem).expect("embedded PIA CA TrustAnchor");

        let (rem, cert) = X509Certificate::from_der(der.as_ref()).expect("parse x509");
        assert!(rem.is_empty());
        let cns: Vec<_> = cert
            .subject()
            .iter_common_name()
            .map(|c| c.as_str().unwrap())
            .collect();
        assert_eq!(cns, vec!["Private Internet Access"]);

        let PublicKey::RSA(rsa) = cert.public_key().parsed().expect("RSA key") else {
            panic!("expected RSA public key");
        };
        assert_eq!(rsa.key_size(), 4096);

        let algs = rustls_rustcrypto::provider().signature_verification_algorithms;
        let tbs = cert.tbs_certificate.as_ref();
        let pk = cert.subject_pki.subject_public_key.data.as_ref();
        let sig = cert.signature_value.data.as_ref();
        let verified = algs
            .all
            .iter()
            .any(|alg| alg.verify_signature(pk, tbs, sig).is_ok());
        assert!(verified, "embedded PIA CA must self-verify under rustls-rustcrypto");
    }

    #[test]
    fn pem_parser_rejects_empty_multiple_garbage_and_bad_der() {
        assert!(parse_single_ca_pem(b"").is_err());
        assert!(parse_single_ca_pem(b"-----BEGIN CERTIFICATE-----\n").is_err());
        assert!(parse_single_ca_pem(b"garbage\n").is_err());

        let ca_key = key_from_seed(1);
        let ca_der = make_ca_cert("Test CA", &ca_key);
        let pem = encode_pem_cert(ca_der.as_ref());

        // >1 certs
        let mut two = pem.clone();
        two.extend_from_slice(&pem);
        assert!(parse_single_ca_pem(&two).is_err());

        // trailing garbage inside PEM
        let mut bad_end = String::from_utf8(pem.clone()).unwrap();
        bad_end = bad_end.replace(
            "-----END CERTIFICATE-----",
            "-----END CERTIFICATE-----trailing",
        );
        assert!(parse_single_ca_pem(bad_end.as_bytes()).is_err());

        let bad_inner = String::from_utf8(pem.clone())
            .unwrap()
            .replace("-----END CERTIFICATE-----", "not base64!\n-----END CERTIFICATE-----");
        assert!(parse_single_ca_pem(bad_inner.as_bytes()).is_err());

        // trailing DER bytes after valid cert
        let mut der_plus_garbage = ca_der.as_ref().to_vec();
        der_plus_garbage.extend_from_slice(&[0x05, 0x00]);
        let bad_der_pem = encode_pem_cert(&der_plus_garbage);
        assert!(parse_single_ca_pem(&bad_der_pem).is_err());
    }

    fn verifier_for(ca_der: &CertificateDer<'_>, cn: &str) -> PiaCertVerifier {
        let anchor = webpki::anchor_from_trusted_cert(ca_der)
            .unwrap()
            .to_owned();
        PiaCertVerifier::new(anchor, cn).unwrap()
    }

    #[test]
    fn verifier_accepts_valid_san_and_cn_only_and_rejects_mismatches() {
        let ca_key = key_from_seed(10);
        let ca_der = make_ca_cert("Test PIA CA", &ca_key);
        let other_ca_key = key_from_seed(11);
        let other_ca_der = make_ca_cert("Other Untrusted CA", &other_ca_key);
        let leaf_key = key_from_seed(20);

        let now = UnixTime::now();
        let req_name = ServerName::try_from("lon401.privacy.network").unwrap();

        // 2) Valid SAN match
        let san_cert = make_leaf_cert(
            "Test PIA CA",
            &ca_key,
            &["unrelated-cn"],
            &leaf_key,
            Some(&[SanEntry::Dns("lon401.privacy.network")]),
            b"400101000000Z",
        );
        let v = verifier_for(&ca_der, "lon401.privacy.network");
        assert!(v.verify_server_cert(&san_cert, &[], &req_name, &[], now).is_ok());

        // 3) Valid CN-only match (no SAN extension)
        let cn_only_cert = make_leaf_cert(
            "Test PIA CA",
            &ca_key,
            &["lon401.privacy.network"],
            &leaf_key,
            None,
            b"400101000000Z",
        );
        assert!(v
            .verify_server_cert(&cn_only_cert, &[], &req_name, &[], now)
            .is_ok());

        // 4) SAN mismatch even with matching Subject CN (must reject!)
        let san_wrong_dns = make_leaf_cert(
            "Test PIA CA",
            &ca_key,
            &["lon401.privacy.network"],
            &leaf_key,
            Some(&[SanEntry::Dns("evil.example.com")]),
            b"400101000000Z",
        );
        assert!(v
            .verify_server_cert(&san_wrong_dns, &[], &req_name, &[], now)
            .is_err());

        let san_ip_only = make_leaf_cert(
            "Test PIA CA",
            &ca_key,
            &["lon401.privacy.network"],
            &leaf_key,
            Some(&[SanEntry::Ipv4([198, 51, 100, 10])]),
            b"400101000000Z",
        );
        assert!(v
            .verify_server_cert(&san_ip_only, &[], &req_name, &[], now)
            .is_err());

        // 5) CN-only mismatch (must reject!)
        let cn_wrong = make_leaf_cert(
            "Test PIA CA",
            &ca_key,
            &["other402.privacy.network"],
            &leaf_key,
            None,
            b"400101000000Z",
        );
        assert!(v
            .verify_server_cert(&cn_wrong, &[], &req_name, &[], now)
            .is_err());

        let cn_wildcard = make_leaf_cert(
            "Test PIA CA",
            &ca_key,
            &["*.privacy.network"],
            &leaf_key,
            None,
            b"400101000000Z",
        );
        assert!(v
            .verify_server_cert(&cn_wildcard, &[], &req_name, &[], now)
            .is_err());

        // 6) Untrusted CA (must reject!)
        let untrusted_leaf = make_leaf_cert(
            "Other Untrusted CA",
            &other_ca_key,
            &["lon401.privacy.network"],
            &leaf_key,
            Some(&[SanEntry::Dns("lon401.privacy.network")]),
            b"400101000000Z",
        );
        let _ = other_ca_der;
        assert!(v
            .verify_server_cert(&untrusted_leaf, &[], &req_name, &[], now)
            .is_err());

        // 7) Expired cert (must reject!)
        let expired_leaf = make_leaf_cert(
            "Test PIA CA",
            &ca_key,
            &["lon401.privacy.network"],
            &leaf_key,
            Some(&[SanEntry::Dns("lon401.privacy.network")]),
            b"210101000000Z",
        );
        assert!(v
            .verify_server_cert(&expired_leaf, &[], &req_name, &[], now)
            .is_err());

        // 8) Ambiguous multiple Subject CNs without SAN (must reject!)
        for multi_cns in [
            ["lon401.privacy.network", "lon401.privacy.network"],
            ["lon401.privacy.network", "evil.example.com"],
        ] {
            let multi_cn_cert = make_leaf_cert(
                "Test PIA CA",
                &ca_key,
                &multi_cns,
                &leaf_key,
                None,
                b"400101000000Z",
            );
            assert_eq!(
                v.verify_server_cert(&multi_cn_cert, &[], &req_name, &[], now)
                    .unwrap_err(),
                RustlsError::InvalidCertificate(CertificateError::NotValidForName)
            );
        }

        // 9) server_name mismatch vs expected_cn (must reject!)
        let wrong_req_name = ServerName::try_from("other402.privacy.network").unwrap();
        assert_eq!(
            v.verify_server_cert(&san_cert, &[], &wrong_req_name, &[], now)
                .unwrap_err(),
            RustlsError::InvalidCertificate(CertificateError::NotValidForName)
        );
        let ip_req_name = ServerName::IpAddress(std::net::Ipv4Addr::new(198, 51, 100, 10).into());
        assert_eq!(
            v.verify_server_cert(&san_cert, &[], &ip_req_name, &[], now)
                .unwrap_err(),
            RustlsError::InvalidCertificate(CertificateError::NotValidForName)
        );

        // 10) EKU extension present without KeyUsage::server_auth() (clientAuth / codeSigning -> must reject!)
        for eku_oid in [
            &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02][..], // clientAuth
            &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03][..], // codeSigning
        ] {
            let no_server_auth_eku = make_leaf_cert_with_eku(
                "Test PIA CA",
                &ca_key,
                &["lon401.privacy.network"],
                &leaf_key,
                Some(&[SanEntry::Dns("lon401.privacy.network")]),
                b"400101000000Z",
                Some(eku_oid),
            );
            assert_eq!(
                v.verify_server_cert(&no_server_auth_eku, &[], &req_name, &[], now)
                    .unwrap_err(),
                RustlsError::InvalidCertificate(CertificateError::InvalidPurpose)
            );
        }
    }
}
