//! Shared test-only ephemeral P-256 X.509 PKI helpers for TLS verification
//! unit tests and the privileged Fake-PIA E2E test.

#![allow(dead_code)]

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::EncodePrivateKey as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

pub enum SanEntry<'a> {
    Dns(&'a str),
    Ipv4([u8; 4]),
}

pub fn encode_pem_cert(der: &[u8]) -> Vec<u8> {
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

pub fn key_from_seed(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32].into()).expect("valid P-256 test seed")
}

pub fn pkcs8_key_der(key: &SigningKey) -> PrivateKeyDer<'static> {
    let doc = key.to_pkcs8_der().expect("pkcs8 encode");
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(doc.as_bytes().to_vec()))
}

pub fn make_ca_cert(cn: &str, key: &SigningKey) -> CertificateDer<'static> {
    let sig_alg = seq(&[&oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
    let version = tlv(0xa0, &tlv(0x02, &[0x02]));
    let serial = tlv(0x02, &[0x01]);
    let name = rdn_cns(&[cn]);
    let validity = seq(&[&tlv(0x17, b"200101000000Z"), &tlv(0x17, b"400101000000Z")]);
    let spki = spki_p256(key);
    let bc = ext(&[0x55, 0x1d, 0x13], true, &seq(&[&tlv(0x01, &[0xff])]));
    // keyCertSign (bit 5 -> 0x04, unused bits 2)
    let ku = ext(&[0x55, 0x1d, 0x0f], true, &tlv(0x03, &[0x02, 0x04]));
    let exts = tlv(0xa3, &seq(&[&bc, &ku]));
    let tbs = seq(&[
        &version, &serial, &sig_alg, &name, &validity, &name, &spki, &exts,
    ]);
    let sig: DerSignature = key.sign(&tbs);
    let cert = seq(&[&tbs, &sig_alg, &bit_string(sig.to_bytes().as_ref())]);
    CertificateDer::from(cert)
}

pub fn make_leaf_cert(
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

pub fn make_leaf_cert_with_eku(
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
        ext_list.push(ext(
            &[0x55, 0x1d, 0x25],
            false,
            &seq(&[&oid(eku_oid_bytes)]),
        ));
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
