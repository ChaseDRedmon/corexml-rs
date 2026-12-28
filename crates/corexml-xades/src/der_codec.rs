//! Strict canonical ASN.1 DER encoder/decoder helpers, RFC 3339 UTC timestamp utilities,
//! and `aws-lc-rs` CMS/X.509 signature verification helpers (zero `unsafe`).

use corexml_crypto::{
    XmlDigestAlgorithm, XmlDigestSigner, XmlPublicKey, XmlSecurityError, XmlSecurityFailureKind,
    XmlSignatureAlgorithm, XmlSigningInput, ecdsa_der_to_raw_rs,
};
use der::asn1::{
    BitStringRef, GeneralizedTime, ObjectIdentifier, OctetStringRef, UintRef, UtcTime,
};
use der::{Decode, Encode, Reader, SliceReader, Tag};
use x509_cert::Certificate;

use crate::constants::{
    EXT_KEY_USAGE_OID, OID_ECDSA_WITH_SHA256, OID_ECDSA_WITH_SHA384, OID_ECDSA_WITH_SHA512,
    OID_MGF1, OID_RSA_PSS, OID_SHA256_WITH_RSA, OID_SHA384_WITH_RSA, OID_SHA512_WITH_RSA,
    SHA256_OID, SHA384_OID, SHA512_OID, digest_for_signature, digest_oid, parse_digest_oid,
};

pub(crate) const TAG_BOOLEAN: u8 = 0x01;
pub(crate) const TAG_INTEGER: u8 = 0x02;
pub(crate) const TAG_BIT_STRING: u8 = 0x03;
pub(crate) const TAG_OCTET_STRING: u8 = 0x04;
pub(crate) const TAG_NULL: u8 = 0x05;
pub(crate) const TAG_OID: u8 = 0x06;
pub(crate) const TAG_ENUMERATED: u8 = 0x0a;
pub(crate) const TAG_SEQUENCE: u8 = 0x30;
pub(crate) const TAG_SET: u8 = 0x31;
pub(crate) const TAG_UTC_TIME: u8 = 0x17;
pub(crate) const TAG_GENERALIZED_TIME: u8 = 0x18;
pub(crate) const TAG_CTX0_CONSTRUCTED: u8 = 0xa0;
pub(crate) const TAG_CTX1_CONSTRUCTED: u8 = 0xa1;
pub(crate) const TAG_CTX2_CONSTRUCTED: u8 = 0xa2;
pub(crate) const TAG_CTX4_CONSTRUCTED: u8 = 0xa4;
pub(crate) const TAG_CTX0_PRIMITIVE: u8 = 0x80;
pub(crate) const TAG_CTX1_PRIMITIVE: u8 = 0x81;
pub(crate) const TAG_CTX2_PRIMITIVE: u8 = 0x82;

pub(crate) fn der_len(len: usize, out: &mut Vec<u8>) {
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else if len <= 0xff_ffff {
        let b = (len as u32).to_be_bytes();
        out.push(0x83);
        out.extend_from_slice(b.get(1..).unwrap_or(&[]));
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

pub(crate) fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len().saturating_add(6));
    out.push(tag);
    der_len(body.len(), &mut out);
    out.extend_from_slice(body);
    out
}

pub(crate) fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let total = parts
        .iter()
        .map(Vec::len)
        .fold(0usize, usize::saturating_add);
    let mut body = Vec::with_capacity(total);
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(TAG_SEQUENCE, &body)
}

pub(crate) fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    let total = parts
        .iter()
        .map(Vec::len)
        .fold(0usize, usize::saturating_add);
    let mut body = Vec::with_capacity(total);
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(TAG_SET, &body)
}

pub(crate) fn der_ctx_constructed(num: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(0xa0 | (num & 0x1f), inner)
}

pub(crate) fn der_int_unsigned_be(bytes: &[u8]) -> Vec<u8> {
    let trimmed = {
        let mut idx = 0usize;
        while idx + 1 < bytes.len() && bytes.get(idx) == Some(&0) {
            idx += 1;
        }
        bytes.get(idx..).unwrap_or(&[0])
    };
    let needs_pad = trimmed.first().is_some_and(|&b| b & 0x80 != 0);
    let mut body = Vec::with_capacity(trimmed.len().saturating_add(usize::from(needs_pad)));
    if needs_pad {
        body.push(0);
    }
    body.extend_from_slice(trimmed);
    der_tlv(TAG_INTEGER, &body)
}

pub(crate) fn der_int_u64(val: u64) -> Vec<u8> {
    der_int_unsigned_be(&val.to_be_bytes())
}

pub(crate) fn der_octets(bytes: &[u8]) -> Vec<u8> {
    der_tlv(TAG_OCTET_STRING, bytes)
}

pub(crate) fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len().saturating_add(1));
    body.push(0); // unused bits
    body.extend_from_slice(bytes);
    der_tlv(TAG_BIT_STRING, &body)
}

pub(crate) fn der_null() -> Vec<u8> {
    vec![TAG_NULL, 0x00]
}

pub(crate) fn der_enum(v: u8) -> Vec<u8> {
    der_tlv(TAG_ENUMERATED, &[v])
}

pub(crate) fn der_oid_str(oid: &str) -> Result<Vec<u8>, XmlSecurityError> {
    let parsed = ObjectIdentifier::new(oid).map_err(|_| bad_der("CXML_XADES_MALFORMED_DER"))?;
    parsed
        .to_der()
        .map_err(|_| bad_der("CXML_XADES_MALFORMED_DER"))
}

pub(crate) fn der_generalized_time_unix(unix_secs: i64) -> Result<Vec<u8>, XmlSecurityError> {
    let (y, m, d, hh, mm, ss) = civil_from_unix(unix_secs);
    let s = format!("{y:04}{m:02}{d:02}{hh:02}{mm:02}{ss:02}Z");
    Ok(der_tlv(TAG_GENERALIZED_TIME, s.as_bytes()))
}

pub(crate) fn der_alg_id_digest(alg: XmlDigestAlgorithm) -> Result<Vec<u8>, XmlSecurityError> {
    der_alg_id_oid(digest_oid(alg), true)
}

pub(crate) fn der_alg_id_sig(alg: XmlSignatureAlgorithm) -> Result<Vec<u8>, XmlSecurityError> {
    match alg {
        XmlSignatureAlgorithm::RsaSha256 => der_alg_id_oid(OID_SHA256_WITH_RSA, true),
        XmlSignatureAlgorithm::RsaSha384 => der_alg_id_oid(OID_SHA384_WITH_RSA, true),
        XmlSignatureAlgorithm::RsaSha512 => der_alg_id_oid(OID_SHA512_WITH_RSA, true),
        XmlSignatureAlgorithm::EcdsaP256Sha256 => der_alg_id_oid(OID_ECDSA_WITH_SHA256, false),
        XmlSignatureAlgorithm::EcdsaP384Sha384 => der_alg_id_oid(OID_ECDSA_WITH_SHA384, false),
        XmlSignatureAlgorithm::EcdsaP521Sha512 => der_alg_id_oid(OID_ECDSA_WITH_SHA512, false),
        XmlSignatureAlgorithm::RsaPssSha256
        | XmlSignatureAlgorithm::RsaPssSha384
        | XmlSignatureAlgorithm::RsaPssSha512 => {
            let dig = digest_for_signature(alg)?;
            let dig_alg = der_alg_id_digest(dig)?;
            let mgf = der_seq(&[der_oid_str(OID_MGF1)?, dig_alg.clone()]);
            let salt_len = crate::constants::digest_len(dig) as u64;
            let params = der_seq(&[
                der_ctx_constructed(0, &dig_alg),
                der_ctx_constructed(1, &mgf),
                der_ctx_constructed(2, &der_int_u64(salt_len)),
            ]);
            Ok(der_seq(&[der_oid_str(OID_RSA_PSS)?, params]))
        }
        _ => Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_XADES_UNSUPPORTED_SIG_ALG",
        )),
    }
}

pub(crate) fn der_alg_id_oid(oid: &str, with_null: bool) -> Result<Vec<u8>, XmlSecurityError> {
    let o = der_oid_str(oid)?;
    if with_null {
        Ok(der_seq(&[o, der_null()]))
    } else {
        Ok(der_seq(&[o]))
    }
}

/// Borrowed canonical DER TLV element carrying both full encoded bytes (`raw`) and value bytes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Tlv<'a> {
    pub(crate) tag: u8,
    pub(crate) raw: &'a [u8],
    pub(crate) value: &'a [u8],
}

pub(crate) fn read_tlv<'a>(input: &'a [u8]) -> Result<(Tlv<'a>, &'a [u8]), XmlSecurityError> {
    let Some(&tag) = input.first() else {
        return Err(bad_der("CXML_XADES_MALFORMED_DER"));
    };
    let Some(&len0) = input.get(1) else {
        return Err(bad_der("CXML_XADES_MALFORMED_DER"));
    };
    let (hdr_len, val_len) = if len0 & 0x80 == 0 {
        (2usize, usize::from(len0))
    } else {
        let count = usize::from(len0 & 0x7f);
        if count == 0 || count > 4 {
            return Err(bad_der("CXML_XADES_MALFORMED_DER"));
        }
        let Some(len_bytes) = input.get(2..2 + count) else {
            return Err(bad_der("CXML_XADES_MALFORMED_DER"));
        };
        if len_bytes.first() == Some(&0) {
            return Err(bad_der("CXML_XADES_MALFORMED_DER"));
        }
        let mut v = 0usize;
        for &b in len_bytes {
            v = (v << 8) | usize::from(b);
        }
        if v < 128 {
            return Err(bad_der("CXML_XADES_MALFORMED_DER"));
        }
        (2 + count, v)
    };
    let end = hdr_len
        .checked_add(val_len)
        .ok_or_else(|| bad_der("CXML_XADES_MALFORMED_DER"))?;
    let Some(raw) = input.get(..end) else {
        return Err(bad_der("CXML_XADES_MALFORMED_DER"));
    };
    let Some(value) = input.get(hdr_len..end) else {
        return Err(bad_der("CXML_XADES_MALFORMED_DER"));
    };
    let rest = input.get(end..).unwrap_or(&[]);
    Ok((Tlv { tag, raw, value }, rest))
}

pub(crate) fn read_single_tlv<'a>(
    input: &'a [u8],
    expected_tag: u8,
) -> Result<Tlv<'a>, XmlSecurityError> {
    let (tlv, rest) = read_tlv(input)?;
    if tlv.tag != expected_tag || !rest.is_empty() {
        return Err(bad_der("CXML_XADES_MALFORMED_DER"));
    }
    Ok(tlv)
}

pub(crate) fn read_seq_children<'a>(mut body: &'a [u8]) -> Result<Vec<Tlv<'a>>, XmlSecurityError> {
    let mut items = Vec::new();
    while !body.is_empty() {
        let (tlv, rest) = read_tlv(body)?;
        items.push(tlv);
        body = rest;
    }
    Ok(items)
}

pub(crate) fn decode_oid_tlv(tlv: Tlv<'_>) -> Result<ObjectIdentifier, XmlSecurityError> {
    if tlv.tag != TAG_OID {
        return Err(bad_der("CXML_XADES_MALFORMED_DER"));
    }
    ObjectIdentifier::from_der(tlv.raw).map_err(|_| bad_der("CXML_XADES_MALFORMED_DER"))
}

pub(crate) fn decode_int_be(tlv: Tlv<'_>) -> Result<Vec<u8>, XmlSecurityError> {
    if tlv.tag != TAG_INTEGER {
        return Err(bad_der("CXML_XADES_MALFORMED_DER"));
    }
    let u = UintRef::from_der(tlv.raw).map_err(|_| bad_der("CXML_XADES_MALFORMED_DER"))?;
    Ok(u.as_bytes().to_vec())
}

pub(crate) fn decode_octets(tlv: Tlv<'_>) -> Result<&[u8], XmlSecurityError> {
    if tlv.tag != TAG_OCTET_STRING {
        return Err(bad_der("CXML_XADES_MALFORMED_DER"));
    }
    let o = OctetStringRef::from_der(tlv.raw).map_err(|_| bad_der("CXML_XADES_MALFORMED_DER"))?;
    Ok(o.as_bytes())
}

pub(crate) fn decode_bit_string_aligned(tlv: Tlv<'_>) -> Result<&[u8], XmlSecurityError> {
    if tlv.tag != TAG_BIT_STRING {
        return Err(bad_der("CXML_XADES_MALFORMED_DER"));
    }
    let b = BitStringRef::from_der(tlv.raw).map_err(|_| bad_der("CXML_XADES_MALFORMED_DER"))?;
    if b.unused_bits() != 0 {
        return Err(bad_der("CXML_XADES_MALFORMED_DER"));
    }
    Ok(b.raw_bytes())
}

pub(crate) fn decode_time_unix(tlv: Tlv<'_>) -> Result<i64, XmlSecurityError> {
    match tlv.tag {
        TAG_UTC_TIME => {
            let t = UtcTime::from_der(tlv.raw).map_err(|_| bad_der("CXML_XADES_MALFORMED_DER"))?;
            i64::try_from(t.to_unix_duration().as_secs())
                .map_err(|_| bad_der("CXML_XADES_MALFORMED_DER"))
        }
        TAG_GENERALIZED_TIME => {
            let t = GeneralizedTime::from_der(tlv.raw)
                .map_err(|_| bad_der("CXML_XADES_MALFORMED_DER"))?;
            i64::try_from(t.to_unix_duration().as_secs())
                .map_err(|_| bad_der("CXML_XADES_MALFORMED_DER"))
        }
        _ => Err(bad_der("CXML_XADES_MALFORMED_DER")),
    }
}

pub(crate) fn decode_bool(tlv: Tlv<'_>) -> Result<bool, XmlSecurityError> {
    if tlv.tag != TAG_BOOLEAN || tlv.value.len() != 1 {
        return Err(bad_der("CXML_XADES_MALFORMED_DER"));
    }
    match tlv.value.first() {
        Some(&0x00) => Ok(false),
        Some(&0xff) => Ok(true),
        _ => Err(bad_der("CXML_XADES_MALFORMED_DER")),
    }
}

pub(crate) fn parse_digest_alg_id(tlv: Tlv<'_>) -> Result<XmlDigestAlgorithm, XmlSecurityError> {
    if tlv.tag != TAG_SEQUENCE {
        return Err(bad_der("CXML_XADES_MALFORMED_DER"));
    }
    let ch = read_seq_children(tlv.value)?;
    let Some(&oid_tlv) = ch.first() else {
        return Err(bad_der("CXML_XADES_MALFORMED_DER"));
    };
    let oid = decode_oid_tlv(oid_tlv)?;
    parse_digest_oid(&oid)
}

pub(crate) fn parse_sig_alg_id(
    tlv: Tlv<'_>,
    fallback_digest: Option<XmlDigestAlgorithm>,
) -> Result<XmlSignatureAlgorithm, XmlSecurityError> {
    if tlv.tag != TAG_SEQUENCE {
        return Err(bad_der("CXML_XADES_MALFORMED_DER"));
    }
    let ch = read_seq_children(tlv.value)?;
    let Some(&oid_tlv) = ch.first() else {
        return Err(bad_der("CXML_XADES_MALFORMED_DER"));
    };
    let oid_str = decode_oid_tlv(oid_tlv)?.to_string();
    match oid_str.as_str() {
        OID_SHA256_WITH_RSA => Ok(XmlSignatureAlgorithm::RsaSha256),
        OID_SHA384_WITH_RSA => Ok(XmlSignatureAlgorithm::RsaSha384),
        OID_SHA512_WITH_RSA => Ok(XmlSignatureAlgorithm::RsaSha512),
        OID_ECDSA_WITH_SHA256 => Ok(XmlSignatureAlgorithm::EcdsaP256Sha256),
        OID_ECDSA_WITH_SHA384 => Ok(XmlSignatureAlgorithm::EcdsaP384Sha384),
        OID_ECDSA_WITH_SHA512 => Ok(XmlSignatureAlgorithm::EcdsaP521Sha512),
        OID_RSA_PSS => {
            let mut dig = fallback_digest.unwrap_or(XmlDigestAlgorithm::Sha256);
            if let Some(&params_tlv) = ch.get(1)
                && params_tlv.tag == TAG_SEQUENCE
            {
                for p in read_seq_children(params_tlv.value)? {
                    if p.tag == TAG_CTX0_CONSTRUCTED {
                        let inner = read_single_tlv(p.value, TAG_SEQUENCE)?;
                        dig = parse_digest_alg_id(inner)?;
                    }
                }
            }
            match dig {
                XmlDigestAlgorithm::Sha256 => Ok(XmlSignatureAlgorithm::RsaPssSha256),
                XmlDigestAlgorithm::Sha384 => Ok(XmlSignatureAlgorithm::RsaPssSha384),
                XmlDigestAlgorithm::Sha512 => Ok(XmlSignatureAlgorithm::RsaPssSha512),
            }
        }
        "1.2.840.113549.1.1.1" => match fallback_digest {
            Some(XmlDigestAlgorithm::Sha256) => Ok(XmlSignatureAlgorithm::RsaSha256),
            Some(XmlDigestAlgorithm::Sha384) => Ok(XmlSignatureAlgorithm::RsaSha384),
            Some(XmlDigestAlgorithm::Sha512) => Ok(XmlSignatureAlgorithm::RsaSha512),
            None => Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_XADES_UNSUPPORTED_SIG_ALG",
            )),
        },
        _ => Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_XADES_UNSUPPORTED_SIG_ALG",
        )),
    }
}

pub(crate) fn cert_validity_unix(cert: &Certificate) -> Result<(i64, i64), XmlSecurityError> {
    let nb = i64::try_from(
        cert.tbs_certificate
            .validity
            .not_before
            .to_unix_duration()
            .as_secs(),
    )
    .map_err(|_| bad_der("CXML_XADES_INVALID_CERT"))?;
    let na = i64::try_from(
        cert.tbs_certificate
            .validity
            .not_after
            .to_unix_duration()
            .as_secs(),
    )
    .map_err(|_| bad_der("CXML_XADES_INVALID_CERT"))?;
    Ok((nb, na))
}

pub(crate) fn cert_has_eku(cert: &Certificate, target_oid: &str, require_critical: bool) -> bool {
    let Some(exts) = cert.tbs_certificate.extensions.as_ref() else {
        return false;
    };
    let Ok(eku_ext_oid) = ObjectIdentifier::new(EXT_KEY_USAGE_OID) else {
        return false;
    };
    let Ok(want) = ObjectIdentifier::new(target_oid) else {
        return false;
    };
    for ext in exts {
        if ext.extn_id == eku_ext_oid {
            if require_critical && !ext.critical {
                return false;
            }
            let Ok(seq) = read_single_tlv(ext.extn_value.as_bytes(), TAG_SEQUENCE) else {
                return false;
            };
            let Ok(items) = read_seq_children(seq.value) else {
                return false;
            };
            return items
                .iter()
                .filter_map(|t| decode_oid_tlv(*t).ok())
                .any(|o| o == want);
        }
    }
    false
}

pub(crate) fn cert_spki_der(cert: &Certificate) -> Result<Vec<u8>, XmlSecurityError> {
    cert.tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|_| bad_der("CXML_XADES_INVALID_CERT"))
}

pub(crate) fn cert_issuer_der(cert: &Certificate) -> Result<Vec<u8>, XmlSecurityError> {
    cert.tbs_certificate
        .issuer
        .to_der()
        .map_err(|_| bad_der("CXML_XADES_INVALID_CERT"))
}

pub(crate) fn cert_subject_der(cert: &Certificate) -> Result<Vec<u8>, XmlSecurityError> {
    cert.tbs_certificate
        .subject
        .to_der()
        .map_err(|_| bad_der("CXML_XADES_INVALID_CERT"))
}

pub(crate) fn verify_cms_or_x509_sig(
    tbs_bytes: &[u8],
    sig_bytes: &[u8],
    sig_alg: XmlSignatureAlgorithm,
    cert: &Certificate,
    min_rsa_bits: usize,
) -> Result<(), XmlSecurityError> {
    let spki = cert_spki_der(cert)?;
    let pub_key = XmlPublicKey::from_spki_der(&spki)?;
    match (&pub_key, sig_alg) {
        (
            XmlPublicKey::Ecdsa { curve, .. },
            XmlSignatureAlgorithm::EcdsaP256Sha256
            | XmlSignatureAlgorithm::EcdsaP384Sha384
            | XmlSignatureAlgorithm::EcdsaP521Sha512,
        ) => {
            let raw_rs = ecdsa_der_to_raw_rs(sig_bytes, curve.coord_len())?;
            pub_key.verify_signature(sig_alg, min_rsa_bits, tbs_bytes, &raw_rs)
        }
        _ => pub_key.verify_signature(sig_alg, min_rsa_bits, tbs_bytes, sig_bytes),
    }
}

pub(crate) fn sign_cms_der(
    tbs_bytes: &[u8],
    signer: &dyn XmlDigestSigner,
) -> Result<(XmlSignatureAlgorithm, Vec<u8>), XmlSecurityError> {
    let sig_alg = signer.algorithm();
    let dig_alg = digest_for_signature(sig_alg)?;
    let dig = dig_alg.digest_bytes(tbs_bytes);
    let raw_sig = signer.sign_signed_info(XmlSigningInput {
        algorithm: sig_alg,
        canonical_signed_info: tbs_bytes,
        digest: dig.as_ref(),
    })?;
    let cms_sig = match sig_alg {
        XmlSignatureAlgorithm::EcdsaP256Sha256
        | XmlSignatureAlgorithm::EcdsaP384Sha384
        | XmlSignatureAlgorithm::EcdsaP521Sha512 => ecdsa_raw_rs_to_der(&raw_sig)?,
        _ => raw_sig,
    };
    Ok((sig_alg, cms_sig))
}

pub(crate) fn ecdsa_raw_rs_to_der(raw_rs: &[u8]) -> Result<Vec<u8>, XmlSecurityError> {
    if raw_rs.is_empty() || !raw_rs.len().is_multiple_of(2) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_XADES_INVALID_SIG",
        ));
    }
    let half = raw_rs.len() / 2;
    let r = raw_rs
        .get(..half)
        .ok_or_else(|| bad_der("CXML_XADES_INVALID_SIG"))?;
    let s = raw_rs
        .get(half..)
        .ok_or_else(|| bad_der("CXML_XADES_INVALID_SIG"))?;
    Ok(der_seq(&[der_int_unsigned_be(r), der_int_unsigned_be(s)]))
}

pub(crate) fn serial_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    fn trim(s: &[u8]) -> &[u8] {
        let mut i = 0usize;
        while i + 1 < s.len() && s.get(i) == Some(&0) {
            i += 1;
        }
        s.get(i..).unwrap_or(&[])
    }
    ct_eq(trim(a), trim(b))
}

pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= *x ^ *y;
    }
    diff == 0
}

pub(crate) fn load_cert_bounded(
    cert_der: &[u8],
    max_bytes: usize,
) -> Result<Certificate, XmlSecurityError> {
    if cert_der.is_empty() || cert_der.len() > max_bytes {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_XADES_CERT_SIZE_INVALID",
        ));
    }
    let mut reader = SliceReader::new(cert_der).map_err(|_| bad_der("CXML_XADES_INVALID_CERT"))?;
    let cert = Certificate::decode(&mut reader).map_err(|_| bad_der("CXML_XADES_INVALID_CERT"))?;
    reader
        .finish(cert)
        .map_err(|_| bad_der("CXML_XADES_INVALID_CERT"))
}

pub(crate) fn bad_der(code: &'static str) -> XmlSecurityError {
    XmlSecurityError::new(XmlSecurityFailureKind::InvalidInput, code)
}

pub(crate) fn format_rfc3339_utc(unix_secs: i64) -> String {
    let (y, m, d, hh, mm, ss) = civil_from_unix(unix_secs);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Strict parser for `YYYY-MM-DDTHH:MM:SS(.frac)?(Z|±HH:MM)` returning UTC Unix seconds.
pub(crate) fn parse_strict_rfc3339_utc(s: &str) -> Result<i64, XmlSecurityError> {
    let bad = || {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_XADES_INVALID_SIGNING_TIME",
        )
    };
    let b = s.as_bytes();
    if b.len() < 20 {
        return Err(bad());
    }
    let parse_digits = |start: usize, len: usize| -> Result<i64, XmlSecurityError> {
        let sl = b.get(start..start + len).ok_or_else(bad)?;
        let mut val = 0i64;
        for &c in sl {
            if !c.is_ascii_digit() {
                return Err(bad());
            }
            val = val.saturating_mul(10).saturating_add(i64::from(c - b'0'));
        }
        Ok(val)
    };
    if b.get(4) != Some(&b'-')
        || b.get(7) != Some(&b'-')
        || b.get(10) != Some(&b'T')
        || b.get(13) != Some(&b':')
        || b.get(16) != Some(&b':')
    {
        return Err(bad());
    }
    let year = parse_digits(0, 4)?;
    let month = parse_digits(5, 2)?;
    let day = parse_digits(8, 2)?;
    let hour = parse_digits(11, 2)?;
    let minute = parse_digits(14, 2)?;
    let second = parse_digits(17, 2)?;
    if !(1..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return Err(bad());
    }
    let mut pos = 19usize;
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        let frac_start = pos;
        while b.get(pos).is_some_and(u8::is_ascii_digit) {
            pos += 1;
        }
        if pos == frac_start {
            return Err(bad());
        }
    }
    let tz_offset_secs = match b.get(pos) {
        Some(&b'Z') if pos + 1 == b.len() => 0i64,
        Some(&sign @ (b'+' | b'-')) if pos + 6 == b.len() && b.get(pos + 3) == Some(&b':') => {
            let th = parse_digits(pos + 1, 2)?;
            let tm = parse_digits(pos + 4, 2)?;
            if th > 14 || tm > 59 || (th == 14 && tm > 0) {
                return Err(bad());
            }
            let mag = th * 3600 + tm * 60;
            if sign == b'+' { mag } else { -mag }
        }
        _ => return Err(bad()),
    };
    let days = days_from_civil(year, month, day);
    Ok(days * 86_400 + hour * 3600 + minute * 60 + second - tz_offset_secs)
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(y) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Howard Hinnant civil-from-days algorithm returning `(year, month, day, hour, min, sec)`.
pub(crate) fn civil_from_unix(unix_secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400) as u32;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let hh = secs_of_day / 3600;
    let mm = (secs_of_day % 3600) / 60;
    let ss = secs_of_day % 60;
    (year, m as u32, d as u32, hh, mm, ss)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = month;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[allow(dead_code)]
fn _unused_tag_check() -> Tag {
    let _ = (SHA256_OID, SHA384_OID, SHA512_OID);
    Tag::Sequence
}
