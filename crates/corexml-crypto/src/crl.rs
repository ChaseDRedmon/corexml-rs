//! Reusable offline RFC 5280 ASN.1 DER X.509 CRL parser, signature verifier, and certificate
//! extension inspection helpers (zero network calls, zero `unsafe`).

use std::collections::HashSet;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use der::asn1::{
    BitStringRef, GeneralizedTime, ObjectIdentifier, OctetStringRef, UintRef, UtcTime,
};
use der::{Decode, Encode};
use x509_cert::Certificate;

use crate::algorithms::{XmlDigestAlgorithm, XmlSignatureAlgorithm, ecdsa_der_to_raw_rs};
use crate::error::{XmlSecurityError, XmlSecurityFailureKind};
use crate::keys::XmlPublicKey;

pub(crate) const TAG_BOOLEAN: u8 = 0x01;
pub(crate) const TAG_INTEGER: u8 = 0x02;
pub(crate) const TAG_BIT_STRING: u8 = 0x03;
pub(crate) const TAG_OCTET_STRING: u8 = 0x04;
pub(crate) const TAG_NULL: u8 = 0x05;
pub(crate) const TAG_OID: u8 = 0x06;
pub(crate) const TAG_SEQUENCE: u8 = 0x30;
pub(crate) const TAG_UTC_TIME: u8 = 0x17;
pub(crate) const TAG_GENERALIZED_TIME: u8 = 0x18;
pub(crate) const TAG_CTX0_CONSTRUCTED: u8 = 0xa0;
pub(crate) const TAG_CTX1_CONSTRUCTED: u8 = 0xa1;
pub(crate) const TAG_CTX2_CONSTRUCTED: u8 = 0xa2;
pub(crate) const TAG_CTX3_CONSTRUCTED: u8 = 0xa3;
pub(crate) const TAG_CTX0_PRIMITIVE: u8 = 0x80;
pub(crate) const TAG_CTX2_PRIMITIVE: u8 = 0x82;
pub(crate) const TAG_CTX6_PRIMITIVE: u8 = 0x86;

const OID_SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
const OID_SHA384_WITH_RSA: &str = "1.2.840.113549.1.1.12";
const OID_SHA512_WITH_RSA: &str = "1.2.840.113549.1.1.13";
const OID_RSA_PSS: &str = "1.2.840.113549.1.1.10";
const OID_MGF1: &str = "1.2.840.113549.1.1.8";
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_SHA384: &str = "2.16.840.1.101.3.4.2.2";
const OID_SHA512: &str = "2.16.840.1.101.3.4.2.3";
const OID_ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";
const OID_ECDSA_WITH_SHA512: &str = "1.2.840.10045.4.3.4";

pub(crate) const OID_EXT_SKI: &str = "2.5.29.14";
pub(crate) const OID_EXT_KEY_USAGE: &str = "2.5.29.15";
pub(crate) const OID_EXT_SAN: &str = "2.5.29.17";
pub(crate) const OID_EXT_BASIC_CONSTRAINTS: &str = "2.5.29.19";
pub(crate) const OID_EXT_CERT_POLICIES: &str = "2.5.29.32";
pub(crate) const OID_EXT_AKI: &str = "2.5.29.35";
pub(crate) const OID_EXT_EKU: &str = "2.5.29.37";

const MAX_CLOCK_SKEW_SECS: i64 = 86_400;

/// Default maximum DER byte size for an offline CRL (`8 MiB`).
pub const DEFAULT_MAX_CRL_DER_BYTES: usize = 8 * 1024 * 1024;

/// Borrowed canonical DER TLV element carrying both full encoded bytes (`raw`) and value bytes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Tlv<'a> {
    pub(crate) tag: u8,
    pub(crate) raw: &'a [u8],
    pub(crate) value: &'a [u8],
}

/// Compares two byte slices in constant time via `aws_lc_rs::constant_time::verify_slices_are_equal`.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    verify_slices_are_equal(a, b).is_ok()
}

pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    constant_time_eq(a, b)
}

pub(crate) fn normalize_unsigned_serial(bytes: &[u8]) -> &[u8] {
    let mut idx = 0usize;
    while idx + 1 < bytes.len() && bytes.get(idx) == Some(&0) {
        idx += 1;
    }
    bytes.get(idx..).unwrap_or(&[])
}

/// Compares two ASN.1 unsigned big-endian serial numbers in constant time after stripping
/// leading zero sign-padding octets.
#[must_use]
pub fn serial_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    constant_time_eq(normalize_unsigned_serial(a), normalize_unsigned_serial(b))
}

pub(crate) fn read_tlv<'a>(input: &'a [u8]) -> Result<(Tlv<'a>, &'a [u8]), XmlSecurityError> {
    let Some(&tag) = input.first() else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
    };
    let Some(&len0) = input.get(1) else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
    };
    let (hdr_len, val_len) = if len0 & 0x80 == 0 {
        (2usize, usize::from(len0))
    } else {
        let count = usize::from(len0 & 0x7f);
        if count == 0 || count > 4 {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_MALFORMED_DER",
            ));
        }
        let Some(len_bytes) = input.get(2..2 + count) else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_MALFORMED_DER",
            ));
        };
        if len_bytes.first() == Some(&0) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_MALFORMED_DER",
            ));
        }
        let mut v = 0usize;
        for &b in len_bytes {
            v = (v << 8) | usize::from(b);
        }
        if v < 128 {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_MALFORMED_DER",
            ));
        }
        (2 + count, v)
    };
    let end = hdr_len.checked_add(val_len).ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        )
    })?;
    let Some(raw) = input.get(..end) else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
    };
    let Some(value) = input.get(hdr_len..end) else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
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
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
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
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
    }
    ObjectIdentifier::from_der(tlv.raw).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        )
    })
}

pub(crate) fn decode_int_be_unsigned(tlv: Tlv<'_>) -> Result<Vec<u8>, XmlSecurityError> {
    if tlv.tag != TAG_INTEGER || tlv.value.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
    }
    // Reject negative ASN.1 INTEGER values (high bit of first raw value byte set).
    if tlv.value.first().is_some_and(|&b| b & 0x80 != 0) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
    }
    let u = UintRef::from_der(tlv.raw).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        )
    })?;
    Ok(normalize_unsigned_serial(u.as_bytes()).to_vec())
}

pub(crate) fn decode_int_u64(tlv: Tlv<'_>) -> Result<u64, XmlSecurityError> {
    let bytes = decode_int_be_unsigned(tlv)?;
    if bytes.len() > 8 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
    }
    let mut val = 0u64;
    for &b in &bytes {
        val = (val << 8) | u64::from(b);
    }
    Ok(val)
}

pub(crate) fn decode_bit_string_aligned(tlv: Tlv<'_>) -> Result<&[u8], XmlSecurityError> {
    if tlv.tag != TAG_BIT_STRING {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
    }
    let b = BitStringRef::from_der(tlv.raw).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        )
    })?;
    if b.unused_bits() != 0 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
    }
    Ok(b.raw_bytes())
}

pub(crate) fn decode_bit_string_flags(tlv: Tlv<'_>) -> Result<(Vec<u8>, u8), XmlSecurityError> {
    if tlv.tag != TAG_BIT_STRING {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
    }
    let b = BitStringRef::from_der(tlv.raw).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        )
    })?;
    Ok((b.raw_bytes().to_vec(), b.unused_bits()))
}

pub(crate) fn bit_is_set(bytes: &[u8], unused_bits: u8, bit_index: usize) -> bool {
    let total_bits = bytes
        .len()
        .saturating_mul(8)
        .saturating_sub(usize::from(unused_bits));
    if bit_index >= total_bits {
        return false;
    }
    let byte_idx = bit_index / 8;
    let bit_mask = 0x80u8 >> (bit_index % 8);
    bytes.get(byte_idx).is_some_and(|&b| b & bit_mask != 0)
}

pub(crate) fn decode_bool_strict(tlv: Tlv<'_>) -> Result<bool, XmlSecurityError> {
    if tlv.tag != TAG_BOOLEAN || tlv.value.len() != 1 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
    }
    match tlv.value.first() {
        Some(&0x00) => Ok(false),
        Some(&0xff) => Ok(true),
        _ => Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        )),
    }
}

pub(crate) fn decode_time_unix(tlv: Tlv<'_>) -> Result<i64, XmlSecurityError> {
    match tlv.tag {
        TAG_UTC_TIME => {
            let t = UtcTime::from_der(tlv.raw).map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_TRUST_MALFORMED_DER",
                )
            })?;
            i64::try_from(t.to_unix_duration().as_secs()).map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_TRUST_MALFORMED_DER",
                )
            })
        }
        TAG_GENERALIZED_TIME => {
            let t = GeneralizedTime::from_der(tlv.raw).map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_TRUST_MALFORMED_DER",
                )
            })?;
            i64::try_from(t.to_unix_duration().as_secs()).map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_TRUST_MALFORMED_DER",
                )
            })
        }
        _ => Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        )),
    }
}

fn parse_digest_alg_id_strict(tlv: Tlv<'_>) -> Result<XmlDigestAlgorithm, XmlSecurityError> {
    if tlv.tag != TAG_SEQUENCE {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
    }
    let ch = read_seq_children(tlv.value)?;
    let Some(&oid_tlv) = ch.first() else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
    };
    if ch.len() > 2 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
    }
    if let Some(&param) = ch.get(1)
        && (param.tag != TAG_NULL || !param.value.is_empty())
    {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
    }
    let oid = decode_oid_tlv(oid_tlv)?.to_string();
    match oid.as_str() {
        OID_SHA256 => Ok(XmlDigestAlgorithm::Sha256),
        OID_SHA384 => Ok(XmlDigestAlgorithm::Sha384),
        OID_SHA512 => Ok(XmlDigestAlgorithm::Sha512),
        _ => Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_TRUST_ALGORITHM_UNSUPPORTED",
        )),
    }
}

/// Strictly parses an X.509 / CRL `AlgorithmIdentifier`, permanently rejecting SHA-1, MD5, DSA,
/// default-SHA-1 RSASSA-PSS, and unknown OIDs.
pub(crate) fn parse_x509_sig_alg_id(
    tlv: Tlv<'_>,
) -> Result<XmlSignatureAlgorithm, XmlSecurityError> {
    if tlv.tag != TAG_SEQUENCE {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
    }
    let ch = read_seq_children(tlv.value)?;
    let Some(&oid_tlv) = ch.first() else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
    };
    let oid_str = decode_oid_tlv(oid_tlv)?.to_string();
    match oid_str.as_str() {
        OID_SHA256_WITH_RSA => {
            ensure_optional_null(&ch)?;
            Ok(XmlSignatureAlgorithm::RsaSha256)
        }
        OID_SHA384_WITH_RSA => {
            ensure_optional_null(&ch)?;
            Ok(XmlSignatureAlgorithm::RsaSha384)
        }
        OID_SHA512_WITH_RSA => {
            ensure_optional_null(&ch)?;
            Ok(XmlSignatureAlgorithm::RsaSha512)
        }
        OID_ECDSA_WITH_SHA256 => {
            if ch.len() != 1 {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_TRUST_MALFORMED_DER",
                ));
            }
            Ok(XmlSignatureAlgorithm::EcdsaP256Sha256)
        }
        OID_ECDSA_WITH_SHA384 => {
            if ch.len() != 1 {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_TRUST_MALFORMED_DER",
                ));
            }
            Ok(XmlSignatureAlgorithm::EcdsaP384Sha384)
        }
        OID_ECDSA_WITH_SHA512 => {
            if ch.len() != 1 {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_TRUST_MALFORMED_DER",
                ));
            }
            Ok(XmlSignatureAlgorithm::EcdsaP521Sha512)
        }
        OID_RSA_PSS => {
            if ch.len() != 2 {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_TRUST_ALGORITHM_UNSUPPORTED",
                ));
            }
            let Some(&params_tlv) = ch.get(1) else {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_TRUST_ALGORITHM_UNSUPPORTED",
                ));
            };
            if params_tlv.tag != TAG_SEQUENCE {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_TRUST_MALFORMED_DER",
                ));
            }
            let p_ch = read_seq_children(params_tlv.value)?;
            let mut idx = 0usize;
            // Require explicit hashAlgorithm [0] (fail closed on RFC 4055 default SHA-1).
            let Some(&hash_ctx) = p_ch.get(idx) else {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_TRUST_ALGORITHM_UNSUPPORTED",
                ));
            };
            if hash_ctx.tag != TAG_CTX0_CONSTRUCTED {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_TRUST_ALGORITHM_UNSUPPORTED",
                ));
            }
            idx += 1;
            let hash_alg =
                parse_digest_alg_id_strict(read_single_tlv(hash_ctx.value, TAG_SEQUENCE)?)?;

            // Require explicit maskGenAlgorithm [1] with MGF1 matching hashAlgorithm.
            let Some(&mgf_ctx) = p_ch.get(idx) else {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_TRUST_ALGORITHM_UNSUPPORTED",
                ));
            };
            if mgf_ctx.tag != TAG_CTX1_CONSTRUCTED {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_TRUST_ALGORITHM_UNSUPPORTED",
                ));
            }
            idx += 1;
            let mgf_seq = read_single_tlv(mgf_ctx.value, TAG_SEQUENCE)?;
            let mgf_ch = read_seq_children(mgf_seq.value)?;
            if mgf_ch.len() != 2 {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_TRUST_ALGORITHM_UNSUPPORTED",
                ));
            }
            let (Some(&mgf_oid), Some(&mgf_param)) = (mgf_ch.first(), mgf_ch.get(1)) else {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_TRUST_ALGORITHM_UNSUPPORTED",
                ));
            };
            if decode_oid_tlv(mgf_oid)?.to_string() != OID_MGF1 {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_TRUST_ALGORITHM_UNSUPPORTED",
                ));
            }
            let mgf_hash = parse_digest_alg_id_strict(mgf_param)?;
            if mgf_hash != hash_alg {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_TRUST_ALGORITHM_UNSUPPORTED",
                ));
            }

            if let Some(&salt_ctx) = p_ch.get(idx)
                && salt_ctx.tag == TAG_CTX2_CONSTRUCTED
            {
                idx += 1;
                let salt_tlv = read_single_tlv(salt_ctx.value, TAG_INTEGER)?;
                let _salt_len = decode_int_u64(salt_tlv)?;
            }

            if let Some(&trailer_ctx) = p_ch.get(idx)
                && trailer_ctx.tag == TAG_CTX3_CONSTRUCTED
            {
                idx += 1;
                let trailer_tlv = read_single_tlv(trailer_ctx.value, TAG_INTEGER)?;
                if decode_int_u64(trailer_tlv)? != 1 {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::UnsupportedAlgorithm,
                        "CXML_TRUST_ALGORITHM_UNSUPPORTED",
                    ));
                }
            }

            if idx != p_ch.len() {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_TRUST_MALFORMED_DER",
                ));
            }

            match hash_alg {
                XmlDigestAlgorithm::Sha256 => Ok(XmlSignatureAlgorithm::RsaPssSha256),
                XmlDigestAlgorithm::Sha384 => Ok(XmlSignatureAlgorithm::RsaPssSha384),
                XmlDigestAlgorithm::Sha512 => Ok(XmlSignatureAlgorithm::RsaPssSha512),
            }
        }
        _ => Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_TRUST_ALGORITHM_UNSUPPORTED",
        )),
    }
}

fn ensure_optional_null(ch: &[Tlv<'_>]) -> Result<(), XmlSecurityError> {
    if ch.len() == 1 {
        return Ok(());
    }
    if ch.len() == 2
        && let Some(&param) = ch.get(1)
        && param.tag == TAG_NULL
        && param.value.is_empty()
    {
        return Ok(());
    }
    Err(XmlSecurityError::new(
        XmlSecurityFailureKind::InvalidInput,
        "CXML_TRUST_MALFORMED_DER",
    ))
}

/// Raw DER slices extracted directly from an X.509 certificate without re-encoding.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CertSignatureParts<'a> {
    pub(crate) tbs_der: &'a [u8],
    pub(crate) signature_algorithm: XmlSignatureAlgorithm,
    pub(crate) signature_bytes: &'a [u8],
}

pub(crate) fn parse_cert_signature_parts<'a>(
    cert_der: &'a [u8],
) -> Result<CertSignatureParts<'a>, XmlSecurityError> {
    let cert_seq = read_single_tlv(cert_der, TAG_SEQUENCE)?;
    let cert_ch = read_seq_children(cert_seq.value)?;
    if cert_ch.len() != 3 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
    }
    let (Some(&tbs_tlv), Some(&outer_alg_tlv), Some(&sig_bits_tlv)) =
        (cert_ch.first(), cert_ch.get(1), cert_ch.get(2))
    else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
    };
    if tbs_tlv.tag != TAG_SEQUENCE {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
    }
    let tbs_ch = read_seq_children(tbs_tlv.value)?;
    let mut idx = 0usize;
    if let Some(&first) = tbs_ch.first()
        && first.tag == TAG_CTX0_CONSTRUCTED
    {
        idx += 1; // optional [0] EXPLICIT version
    }
    idx += 1; // serialNumber
    let Some(&inner_alg_tlv) = tbs_ch.get(idx) else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_MALFORMED_DER",
        ));
    };
    if !ct_eq(inner_alg_tlv.raw, outer_alg_tlv.raw) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_TRUST_CERT_ALG_MISMATCH",
        ));
    }
    let sig_alg = parse_x509_sig_alg_id(outer_alg_tlv)?;
    let sig_bytes = decode_bit_string_aligned(sig_bits_tlv)?;
    Ok(CertSignatureParts {
        tbs_der: tbs_tlv.raw,
        signature_algorithm: sig_alg,
        signature_bytes: sig_bytes,
    })
}

pub(crate) fn verify_x509_raw_signature(
    issuer_key: &XmlPublicKey,
    sig_alg: XmlSignatureAlgorithm,
    min_rsa_bits: usize,
    tbs_der: &[u8],
    sig_bytes: &[u8],
) -> Result<(), XmlSecurityError> {
    match issuer_key {
        XmlPublicKey::Ecdsa { curve, .. } => {
            let raw_rs = ecdsa_der_to_raw_rs(sig_bytes, curve.coord_len())?;
            issuer_key.verify_signature(sig_alg, min_rsa_bits, tbs_der, &raw_rs)
        }
        _ => issuer_key.verify_signature(sig_alg, min_rsa_bits, tbs_der, sig_bytes),
    }
}

pub(crate) fn extract_key_usage_bits(
    cert: &Certificate,
) -> Result<Option<(Vec<u8>, u8)>, XmlSecurityError> {
    let Some(exts) = cert.tbs_certificate.extensions.as_ref() else {
        return Ok(None);
    };
    let Ok(ku_oid) = ObjectIdentifier::new(OID_EXT_KEY_USAGE) else {
        return Ok(None);
    };
    for ext in exts {
        if ext.extn_id == ku_oid {
            let tlv = read_single_tlv(ext.extn_value.as_bytes(), TAG_BIT_STRING)?;
            return Ok(Some(decode_bit_string_flags(tlv)?));
        }
    }
    Ok(None)
}

pub(crate) fn extract_basic_constraints(
    cert: &Certificate,
) -> Result<Option<(bool, Option<u64>)>, XmlSecurityError> {
    let Some(exts) = cert.tbs_certificate.extensions.as_ref() else {
        return Ok(None);
    };
    let Ok(bc_oid) = ObjectIdentifier::new(OID_EXT_BASIC_CONSTRAINTS) else {
        return Ok(None);
    };
    for ext in exts {
        if ext.extn_id == bc_oid {
            let seq = read_single_tlv(ext.extn_value.as_bytes(), TAG_SEQUENCE)?;
            let ch = read_seq_children(seq.value)?;
            let mut idx = 0usize;
            let mut is_ca = false;
            if let Some(&first) = ch.get(idx)
                && first.tag == TAG_BOOLEAN
            {
                is_ca = decode_bool_strict(first)?;
                idx += 1;
            }
            let path_len = if let Some(&next) = ch.get(idx)
                && next.tag == TAG_INTEGER
            {
                idx += 1;
                Some(decode_int_u64(next)?)
            } else {
                None
            };
            if idx != ch.len() {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_TRUST_MALFORMED_DER",
                ));
            }
            return Ok(Some((is_ca, path_len)));
        }
    }
    Ok(None)
}

pub(crate) fn extract_eku_oids(cert: &Certificate) -> Result<Vec<String>, XmlSecurityError> {
    let Some(exts) = cert.tbs_certificate.extensions.as_ref() else {
        return Ok(Vec::new());
    };
    let Ok(eku_oid) = ObjectIdentifier::new(OID_EXT_EKU) else {
        return Ok(Vec::new());
    };
    let mut oids = Vec::new();
    for ext in exts {
        if ext.extn_id == eku_oid {
            let seq = read_single_tlv(ext.extn_value.as_bytes(), TAG_SEQUENCE)?;
            for item in read_seq_children(seq.value)? {
                oids.push(decode_oid_tlv(item)?.to_string());
            }
        }
    }
    Ok(oids)
}

pub(crate) fn extract_ski(cert: &Certificate) -> Result<Option<Vec<u8>>, XmlSecurityError> {
    let Some(exts) = cert.tbs_certificate.extensions.as_ref() else {
        return Ok(None);
    };
    let Ok(ski_oid) = ObjectIdentifier::new(OID_EXT_SKI) else {
        return Ok(None);
    };
    for ext in exts {
        if ext.extn_id == ski_oid {
            let tlv = read_single_tlv(ext.extn_value.as_bytes(), TAG_OCTET_STRING)?;
            let octets = OctetStringRef::from_der(tlv.raw).map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_TRUST_MALFORMED_DER",
                )
            })?;
            return Ok(Some(octets.as_bytes().to_vec()));
        }
    }
    Ok(None)
}

pub(crate) fn extract_aki_key_id(cert: &Certificate) -> Result<Option<Vec<u8>>, XmlSecurityError> {
    let Some(exts) = cert.tbs_certificate.extensions.as_ref() else {
        return Ok(None);
    };
    let Ok(aki_oid) = ObjectIdentifier::new(OID_EXT_AKI) else {
        return Ok(None);
    };
    for ext in exts {
        if ext.extn_id == aki_oid {
            let seq = read_single_tlv(ext.extn_value.as_bytes(), TAG_SEQUENCE)?;
            for item in read_seq_children(seq.value)? {
                if item.tag == TAG_CTX0_PRIMITIVE {
                    return Ok(Some(item.value.to_vec()));
                }
            }
        }
    }
    Ok(None)
}

pub(crate) fn extract_san_dns_and_uris(
    cert: &Certificate,
) -> Result<(Vec<String>, Vec<String>), XmlSecurityError> {
    let Some(exts) = cert.tbs_certificate.extensions.as_ref() else {
        return Ok((Vec::new(), Vec::new()));
    };
    let Ok(san_oid) = ObjectIdentifier::new(OID_EXT_SAN) else {
        return Ok((Vec::new(), Vec::new()));
    };
    let mut dns = Vec::new();
    let mut uris = Vec::new();
    for ext in exts {
        if ext.extn_id == san_oid {
            let seq = read_single_tlv(ext.extn_value.as_bytes(), TAG_SEQUENCE)?;
            for item in read_seq_children(seq.value)? {
                if item.tag == TAG_CTX2_PRIMITIVE {
                    let s = std::str::from_utf8(item.value).map_err(|_| {
                        XmlSecurityError::new(
                            XmlSecurityFailureKind::InvalidInput,
                            "CXML_TRUST_MALFORMED_DER",
                        )
                    })?;
                    dns.push(s.to_owned());
                } else if item.tag == TAG_CTX6_PRIMITIVE {
                    let s = std::str::from_utf8(item.value).map_err(|_| {
                        XmlSecurityError::new(
                            XmlSecurityFailureKind::InvalidInput,
                            "CXML_TRUST_MALFORMED_DER",
                        )
                    })?;
                    uris.push(s.to_owned());
                }
            }
        }
    }
    Ok((dns, uris))
}

pub(crate) fn cert_validity_unix(cert: &Certificate) -> Result<(i64, i64), XmlSecurityError> {
    let nb = i64::try_from(
        cert.tbs_certificate
            .validity
            .not_before
            .to_unix_duration()
            .as_secs(),
    )
    .map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_INVALID_CERT",
        )
    })?;
    let na = i64::try_from(
        cert.tbs_certificate
            .validity
            .not_after
            .to_unix_duration()
            .as_secs(),
    )
    .map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_TRUST_INVALID_CERT",
        )
    })?;
    Ok((nb, na))
}

fn has_critical_extension(ext_seq_body: &[u8]) -> Result<bool, XmlSecurityError> {
    for ext in read_seq_children(ext_seq_body)? {
        if ext.tag != TAG_SEQUENCE {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_MALFORMED_DER",
            ));
        }
        let e_ch = read_seq_children(ext.value)?;
        if e_ch.len() < 2 || e_ch.len() > 3 {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_MALFORMED_DER",
            ));
        }
        if let Some(&maybe_crit) = e_ch.get(1)
            && maybe_crit.tag == TAG_BOOLEAN
            && decode_bool_strict(maybe_crit)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Parsed offline RFC 5280 X.509 Certificate Revocation List (`CertificateList`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOfflineCrl<'a> {
    /// Exact raw ASN.1 DER bytes of `tbsCertList` (input to signature verification).
    pub tbs_der: &'a [u8],
    /// Verified matching inner/outer strong signature algorithm.
    pub signature_algorithm: XmlSignatureAlgorithm,
    /// Exact raw ASN.1 DER bytes of the CRL `issuer` `Name`.
    pub issuer_der: &'a [u8],
    /// CRL `thisUpdate` timestamp as Unix seconds (UTC).
    pub this_update_unix: i64,
    /// Optional CRL `nextUpdate` timestamp as Unix seconds (UTC).
    pub next_update_unix: Option<i64>,
    /// Normalized unsigned big-endian serial numbers revoked by this CRL.
    pub revoked_serials: Vec<Vec<u8>>,
    /// Raw CRL `signatureValue` bytes (bit-aligned).
    pub signature_bytes: &'a [u8],
}

impl ParsedOfflineCrl<'_> {
    /// Returns `true` if `cert_serial_be` appears in this CRL's `revokedCertificates` list.
    #[must_use]
    pub fn is_serial_revoked(&self, cert_serial_be: &[u8]) -> bool {
        let target = normalize_unsigned_serial(cert_serial_be);
        self.revoked_serials
            .iter()
            .any(|rev| ct_eq(rev.as_slice(), target))
    }

    /// Converts this borrowed parsed CRL into an owned [`OwnedParsedOfflineCrl`] suitable for
    /// long-lived caching inside [`crate::X509ChainTrustPolicy`].
    #[must_use]
    pub fn to_owned_crl(&self) -> OwnedParsedOfflineCrl {
        OwnedParsedOfflineCrl {
            tbs_der: self.tbs_der.to_vec(),
            signature_algorithm: self.signature_algorithm,
            issuer_der: self.issuer_der.to_vec(),
            this_update_unix: self.this_update_unix,
            next_update_unix: self.next_update_unix,
            revoked_serials: self.revoked_serials.clone(),
            signature_bytes: self.signature_bytes.to_vec(),
        }
    }
}

/// Owned pre-parsed offline RFC 5280 X.509 Certificate Revocation List (`CertificateList`),
/// enabling one-time ASN.1 DER parsing at trust-policy construction time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedParsedOfflineCrl {
    /// Exact raw ASN.1 DER bytes of `tbsCertList`.
    pub tbs_der: Vec<u8>,
    /// Verified matching inner/outer strong signature algorithm.
    pub signature_algorithm: XmlSignatureAlgorithm,
    /// Exact raw ASN.1 DER bytes of the CRL `issuer` `Name`.
    pub issuer_der: Vec<u8>,
    /// CRL `thisUpdate` timestamp as Unix seconds (UTC).
    pub this_update_unix: i64,
    /// Optional CRL `nextUpdate` timestamp as Unix seconds (UTC).
    pub next_update_unix: Option<i64>,
    /// Normalized unsigned big-endian serial numbers revoked by this CRL.
    pub revoked_serials: Vec<Vec<u8>>,
    /// Raw CRL `signatureValue` bytes (bit-aligned).
    pub signature_bytes: Vec<u8>,
}

impl OwnedParsedOfflineCrl {
    /// Borrows this owned CRL as a [`ParsedOfflineCrl`].
    #[must_use]
    pub fn as_borrowed(&self) -> ParsedOfflineCrl<'_> {
        ParsedOfflineCrl {
            tbs_der: &self.tbs_der,
            signature_algorithm: self.signature_algorithm,
            issuer_der: &self.issuer_der,
            this_update_unix: self.this_update_unix,
            next_update_unix: self.next_update_unix,
            revoked_serials: self.revoked_serials.clone(),
            signature_bytes: &self.signature_bytes,
        }
    }

    /// Returns `true` if `cert_serial_be` appears in this CRL's `revokedCertificates` list.
    #[must_use]
    pub fn is_serial_revoked(&self, cert_serial_be: &[u8]) -> bool {
        let target = normalize_unsigned_serial(cert_serial_be);
        self.revoked_serials
            .iter()
            .any(|rev| ct_eq(rev.as_slice(), target))
    }
}

#[derive(Debug, Clone)]
pub(crate) enum PreParsedOfflineCrl {
    Valid(OwnedParsedOfflineCrl),
    ParseError(XmlSecurityError),
}

/// Configuration for offline RFC 5280 CRL validation via [`X509OfflineCrlValidator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflineCrlValidationOptions {
    /// Evaluation timestamp in Unix seconds (UTC).
    pub evaluation_time_unix: i64,
    /// Allowed clock skew in seconds (`0..=86_400`, default `0`).
    pub clock_skew_secs: i64,
    /// Permitted digest algorithms for CRL signatures (default SHA-256/384/512).
    pub allowed_digest_algorithms: Vec<XmlDigestAlgorithm>,
    /// Minimum RSA key size in bits for CRL issuer keys (default `2048`).
    pub minimum_rsa_key_size_bits: usize,
    /// When `true` (default), missing `nextUpdate` fails closed (`CXML_TRUST_REVOCATION_STALE`).
    pub require_next_update: bool,
    /// When `true`, rejects issuer certificates that omit the `KeyUsage` extension altogether.
    /// When `false` (default), an absent `KeyUsage` is accepted, while any present `KeyUsage`
    /// extension MUST still include the `cRLSign` bit (bit 6).
    pub require_explicit_crl_sign_key_usage: bool,
    /// Maximum accepted DER length for a single CRL (default `8 MiB`).
    pub max_crl_der_bytes: usize,
    /// Maximum accepted DER length for subject/issuer certificates (default `64 KiB`).
    pub max_certificate_der_bytes: usize,
}

impl Default for OfflineCrlValidationOptions {
    fn default() -> Self {
        Self {
            evaluation_time_unix: 0,
            clock_skew_secs: 0,
            allowed_digest_algorithms: vec![
                XmlDigestAlgorithm::Sha256,
                XmlDigestAlgorithm::Sha384,
                XmlDigestAlgorithm::Sha512,
            ],
            minimum_rsa_key_size_bits: 2048,
            require_next_update: true,
            require_explicit_crl_sign_key_usage: false,
            max_crl_der_bytes: DEFAULT_MAX_CRL_DER_BYTES,
            max_certificate_der_bytes: 65_536,
        }
    }
}

impl OfflineCrlValidationOptions {
    /// Validates option bounds fail-closed.
    pub fn validate(&self) -> Result<(), XmlSecurityError> {
        if self.clock_skew_secs < 0 || self.clock_skew_secs > MAX_CLOCK_SKEW_SECS {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_INVALID_CLOCK_SKEW",
            ));
        }
        if self.minimum_rsa_key_size_bits < 2048 {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_RSA_MIN_TOO_SMALL",
            ));
        }
        if self.allowed_digest_algorithms.is_empty() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_EMPTY_DIGEST_ALLOWLIST",
            ));
        }
        if self.max_crl_der_bytes == 0 || self.max_certificate_der_bytes == 0 {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_INVALID_LIMIT",
            ));
        }
        Ok(())
    }
}

/// Strictly offline RFC 5280 X.509 CRL parser and validator backed by `aws-lc-rs`.
#[derive(Debug, Clone, Copy, Default)]
pub struct X509OfflineCrlValidator;

impl X509OfflineCrlValidator {
    /// Parses a DER-encoded X.509 CRL strictly, rejecting malformed DER, unknown versions,
    /// weak/mismatched signature algorithms, negative revoked serials, and critical extensions.
    pub fn parse_crl_der<'a>(
        crl_der: &'a [u8],
        max_crl_der_bytes: usize,
    ) -> Result<ParsedOfflineCrl<'a>, XmlSecurityError> {
        if crl_der.is_empty() || crl_der.len() > max_crl_der_bytes {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_TRUST_CRL_SIZE_INVALID",
            ));
        }

        let cert_list = read_single_tlv(crl_der, TAG_SEQUENCE)?;
        let cl_ch = read_seq_children(cert_list.value)?;
        if cl_ch.len() != 3 {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_CRL_MALFORMED_DER",
            ));
        }
        let (Some(&tbs_tlv), Some(&outer_alg_tlv), Some(&sig_bits_tlv)) =
            (cl_ch.first(), cl_ch.get(1), cl_ch.get(2))
        else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_CRL_MALFORMED_DER",
            ));
        };
        if tbs_tlv.tag != TAG_SEQUENCE {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_CRL_MALFORMED_DER",
            ));
        }

        let tbs_ch = read_seq_children(tbs_tlv.value)?;
        let mut idx = 0usize;
        if let Some(&first) = tbs_ch.first()
            && first.tag == TAG_INTEGER
        {
            let ver = decode_int_be_unsigned(first)?;
            if !serial_bytes_eq(&ver, &[0]) && !serial_bytes_eq(&ver, &[1]) {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_TRUST_CRL_BAD_VERSION",
                ));
            }
            idx += 1;
        }

        let Some(&inner_alg_tlv) = tbs_ch.get(idx) else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_CRL_MALFORMED_DER",
            ));
        };
        idx += 1;

        if !ct_eq(inner_alg_tlv.raw, outer_alg_tlv.raw) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_TRUST_CRL_ALG_MISMATCH",
            ));
        }
        let sig_alg = parse_x509_sig_alg_id(outer_alg_tlv)?;

        let Some(&issuer_tlv) = tbs_ch.get(idx) else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_CRL_MALFORMED_DER",
            ));
        };
        idx += 1;
        if issuer_tlv.tag != TAG_SEQUENCE {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_CRL_MALFORMED_DER",
            ));
        }

        let Some(&this_upd_tlv) = tbs_ch.get(idx) else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_CRL_MALFORMED_DER",
            ));
        };
        idx += 1;
        let this_update_unix = decode_time_unix(this_upd_tlv)?;

        let next_update_unix = if let Some(&nu_tlv) = tbs_ch.get(idx)
            && (nu_tlv.tag == TAG_UTC_TIME || nu_tlv.tag == TAG_GENERALIZED_TIME)
        {
            idx += 1;
            Some(decode_time_unix(nu_tlv)?)
        } else {
            None
        };

        let mut revoked_serials = Vec::new();
        if let Some(&rev_tlv) = tbs_ch.get(idx)
            && rev_tlv.tag == TAG_SEQUENCE
        {
            idx += 1;
            for entry in read_seq_children(rev_tlv.value)? {
                if entry.tag != TAG_SEQUENCE {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::InvalidInput,
                        "CXML_TRUST_CRL_MALFORMED_DER",
                    ));
                }
                let e_ch = read_seq_children(entry.value)?;
                if e_ch.len() < 2 || e_ch.len() > 3 {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::InvalidInput,
                        "CXML_TRUST_CRL_MALFORMED_DER",
                    ));
                }
                let (Some(&ser_tlv), Some(&rev_date_tlv)) = (e_ch.first(), e_ch.get(1)) else {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::InvalidInput,
                        "CXML_TRUST_CRL_MALFORMED_DER",
                    ));
                };
                let serial = decode_int_be_unsigned(ser_tlv)?;
                let _rev_date = decode_time_unix(rev_date_tlv)?;
                if let Some(&entry_exts) = e_ch.get(2) {
                    if entry_exts.tag != TAG_SEQUENCE {
                        return Err(XmlSecurityError::new(
                            XmlSecurityFailureKind::InvalidInput,
                            "CXML_TRUST_CRL_MALFORMED_DER",
                        ));
                    }
                    if has_critical_extension(entry_exts.value)? {
                        return Err(XmlSecurityError::new(
                            XmlSecurityFailureKind::ProfileMismatch,
                            "CXML_TRUST_CRL_CRITICAL_EXT",
                        ));
                    }
                }
                revoked_serials.push(serial);
            }
        }

        if let Some(&ext_ctx) = tbs_ch.get(idx)
            && ext_ctx.tag == TAG_CTX0_CONSTRUCTED
        {
            idx += 1;
            let ext_seq = read_single_tlv(ext_ctx.value, TAG_SEQUENCE)?;
            if has_critical_extension(ext_seq.value)? {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::ProfileMismatch,
                    "CXML_TRUST_CRL_CRITICAL_EXT",
                ));
            }
        }

        if idx != tbs_ch.len() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_CRL_MALFORMED_DER",
            ));
        }

        let signature_bytes = decode_bit_string_aligned(sig_bits_tlv)?;

        Ok(ParsedOfflineCrl {
            tbs_der: tbs_tlv.raw,
            signature_algorithm: sig_alg,
            issuer_der: issuer_tlv.raw,
            this_update_unix,
            next_update_unix,
            revoked_serials,
            signature_bytes,
        })
    }

    /// Checks whether the issuer certificate is permitted to sign CRLs (`cRLSign` KeyUsage bit 6).
    ///
    /// If the `KeyUsage` (`2.5.29.15`) extension is present, `cRLSign` MUST be set. If absent,
    /// returns `Ok(!require_explicit_extension)`.
    pub fn issuer_can_sign_crl(
        issuer_cert_der: &[u8],
        require_explicit_extension: bool,
    ) -> Result<bool, XmlSecurityError> {
        let cert = Certificate::from_der(issuer_cert_der).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_INVALID_CERT",
            )
        })?;
        match extract_key_usage_bits(&cert)? {
            Some((bytes, unused)) => Ok(bit_is_set(&bytes, unused, 6)),
            None => Ok(!require_explicit_extension),
        }
    }

    /// Verifies the cryptographic signature over `parsed.tbs_der` using `issuer_public_key`.
    pub fn verify_crl_signature(
        parsed: &ParsedOfflineCrl<'_>,
        issuer_public_key: &XmlPublicKey,
        minimum_rsa_key_size_bits: usize,
    ) -> Result<(), XmlSecurityError> {
        verify_x509_raw_signature(
            issuer_public_key,
            parsed.signature_algorithm,
            minimum_rsa_key_size_bits,
            parsed.tbs_der,
            parsed.signature_bytes,
        )
        .map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_TRUST_CRL_SIGNATURE_INVALID",
            )
        })
    }

    /// Validates `subject_cert_der` against caller-supplied offline `crls_der` signed by
    /// `issuer_cert_der`.
    ///
    /// Fails closed when no valid, fresh, covering CRL proves the certificate is not revoked.
    pub fn validate_certificate_against_crls(
        subject_cert_der: &[u8],
        issuer_cert_der: &[u8],
        crls_der: &[Vec<u8>],
        options: &OfflineCrlValidationOptions,
    ) -> Result<(), XmlSecurityError> {
        options.validate()?;
        if subject_cert_der.is_empty()
            || subject_cert_der.len() > options.max_certificate_der_bytes
            || issuer_cert_der.is_empty()
            || issuer_cert_der.len() > options.max_certificate_der_bytes
        {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_TRUST_CERT_SIZE_INVALID",
            ));
        }
        if crls_der.is_empty() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UntrustedSigner,
                "CXML_TRUST_REVOCATION_UNKNOWN",
            ));
        }
        if !Self::issuer_can_sign_crl(issuer_cert_der, options.require_explicit_crl_sign_key_usage)?
        {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UntrustedSigner,
                "CXML_TRUST_CRL_MISSING_CRLSIGN",
            ));
        }

        let subject_cert = Certificate::from_der(subject_cert_der).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_INVALID_CERT",
            )
        })?;
        let issuer_cert = Certificate::from_der(issuer_cert_der).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_INVALID_CERT",
            )
        })?;
        let issuer_subject_der = issuer_cert.tbs_certificate.subject.to_der().map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_TRUST_INVALID_CERT",
            )
        })?;
        let issuer_pub_key = XmlPublicKey::from_x509_der(issuer_cert_der)?;
        let subject_serial = subject_cert.tbs_certificate.serial_number.as_bytes();

        let mut saw_valid_not_revoked = false;
        let mut last_err: Option<XmlSecurityError> = None;

        for crl_der in crls_der {
            let parsed = match Self::parse_crl_der(crl_der, options.max_crl_der_bytes) {
                Ok(p) => p,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };

            if !ct_eq(parsed.issuer_der, &issuer_subject_der) {
                continue;
            }

            let crl_digest = parsed.signature_algorithm.digest_algorithm();
            if !options.allowed_digest_algorithms.contains(&crl_digest) {
                last_err = Some(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_TRUST_CRL_DISALLOWED_ALG",
                ));
                continue;
            }

            // Verify cryptographic signature BEFORE trusting freshness or revocation entries.
            if let Err(e) = Self::verify_crl_signature(
                &parsed,
                &issuer_pub_key,
                options.minimum_rsa_key_size_bits,
            ) {
                last_err = Some(e);
                continue;
            }

            let next_upd = match parsed.next_update_unix {
                Some(nu) => Some(nu),
                None if options.require_next_update => {
                    last_err = Some(XmlSecurityError::new(
                        XmlSecurityFailureKind::UntrustedSigner,
                        "CXML_TRUST_REVOCATION_STALE",
                    ));
                    continue;
                }
                None => None,
            };

            if let Some(nu) = next_upd
                && nu < parsed.this_update_unix
            {
                last_err = Some(XmlSecurityError::new(
                    XmlSecurityFailureKind::UntrustedSigner,
                    "CXML_TRUST_REVOCATION_STALE",
                ));
                continue;
            }

            if parsed
                .this_update_unix
                .saturating_sub(options.evaluation_time_unix)
                > options.clock_skew_secs
            {
                last_err = Some(XmlSecurityError::new(
                    XmlSecurityFailureKind::UntrustedSigner,
                    "CXML_TRUST_REVOCATION_STALE",
                ));
                continue;
            }

            if let Some(nu) = next_upd
                && options.evaluation_time_unix.saturating_sub(nu) > options.clock_skew_secs
            {
                last_err = Some(XmlSecurityError::new(
                    XmlSecurityFailureKind::UntrustedSigner,
                    "CXML_TRUST_REVOCATION_STALE",
                ));
                continue;
            }

            if parsed.is_serial_revoked(subject_serial) {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UntrustedSigner,
                    "CXML_TRUST_CERT_REVOKED",
                ));
            }

            saw_valid_not_revoked = true;
        }

        if saw_valid_not_revoked {
            Ok(())
        } else {
            Err(last_err.unwrap_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::UntrustedSigner,
                    "CXML_TRUST_REVOCATION_UNKNOWN",
                )
            }))
        }
    }

    /// Pre-parses a batch of DER-encoded CRLs once so per-verification calls never repeat ASN.1
    /// decoding while still preserving exact fail-closed error behavior for malformed entries.
    pub(crate) fn preparse_crls(
        crls_der: &[Vec<u8>],
        max_crl_der_bytes: usize,
    ) -> Vec<PreParsedOfflineCrl> {
        crls_der
            .iter()
            .map(|der| match Self::parse_crl_der(der, max_crl_der_bytes) {
                Ok(parsed) => PreParsedOfflineCrl::Valid(parsed.to_owned_crl()),
                Err(err) => PreParsedOfflineCrl::ParseError(err),
            })
            .collect()
    }

    /// Validates a subject serial against pre-parsed CRLs with zero repeat ASN.1 DER parsing,
    /// enforcing issuer matching, algorithm allowlists, cryptographic signatures (using optional
    /// pre-verified static issuer signatures), per-call `thisUpdate`/`nextUpdate` freshness, and
    /// revoked serial membership.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn validate_preparsed_crls_for_entry(
        subject_serial_be: &[u8],
        issuer_subject_der: &[u8],
        issuer_pub_key: &XmlPublicKey,
        issuer_can_sign_crl: bool,
        issuer_fingerprint: &[u8],
        preparsed_crls: &[PreParsedOfflineCrl],
        verified_crl_sigs: Option<&HashSet<(usize, Vec<u8>)>>,
        options: &OfflineCrlValidationOptions,
    ) -> Result<(), XmlSecurityError> {
        options.validate()?;
        if preparsed_crls.is_empty() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UntrustedSigner,
                "CXML_TRUST_REVOCATION_UNKNOWN",
            ));
        }
        if !issuer_can_sign_crl {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UntrustedSigner,
                "CXML_TRUST_CRL_MISSING_CRLSIGN",
            ));
        }

        let mut saw_valid_not_revoked = false;
        let mut last_err: Option<XmlSecurityError> = None;

        for (crl_idx, entry) in preparsed_crls.iter().enumerate() {
            let owned = match entry {
                PreParsedOfflineCrl::Valid(c) => c,
                PreParsedOfflineCrl::ParseError(e) => {
                    last_err = Some(e.clone());
                    continue;
                }
            };

            if !ct_eq(&owned.issuer_der, issuer_subject_der) {
                continue;
            }

            let crl_digest = owned.signature_algorithm.digest_algorithm();
            if !options.allowed_digest_algorithms.contains(&crl_digest) {
                last_err = Some(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_TRUST_CRL_DISALLOWED_ALG",
                ));
                continue;
            }

            let already_sig_verified = verified_crl_sigs
                .is_some_and(|set| set.contains(&(crl_idx, issuer_fingerprint.to_vec())));
            if !already_sig_verified
                && let Err(e) = verify_x509_raw_signature(
                    issuer_pub_key,
                    owned.signature_algorithm,
                    options.minimum_rsa_key_size_bits,
                    &owned.tbs_der,
                    &owned.signature_bytes,
                )
                .map_err(|_| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::AuthenticationFailed,
                        "CXML_TRUST_CRL_SIGNATURE_INVALID",
                    )
                })
            {
                last_err = Some(e);
                continue;
            }

            let next_upd = match owned.next_update_unix {
                Some(nu) => Some(nu),
                None if options.require_next_update => {
                    last_err = Some(XmlSecurityError::new(
                        XmlSecurityFailureKind::UntrustedSigner,
                        "CXML_TRUST_REVOCATION_STALE",
                    ));
                    continue;
                }
                None => None,
            };

            if let Some(nu) = next_upd
                && nu < owned.this_update_unix
            {
                last_err = Some(XmlSecurityError::new(
                    XmlSecurityFailureKind::UntrustedSigner,
                    "CXML_TRUST_REVOCATION_STALE",
                ));
                continue;
            }

            if owned
                .this_update_unix
                .saturating_sub(options.evaluation_time_unix)
                > options.clock_skew_secs
            {
                last_err = Some(XmlSecurityError::new(
                    XmlSecurityFailureKind::UntrustedSigner,
                    "CXML_TRUST_REVOCATION_STALE",
                ));
                continue;
            }

            if let Some(nu) = next_upd
                && options.evaluation_time_unix.saturating_sub(nu) > options.clock_skew_secs
            {
                last_err = Some(XmlSecurityError::new(
                    XmlSecurityFailureKind::UntrustedSigner,
                    "CXML_TRUST_REVOCATION_STALE",
                ));
                continue;
            }

            if owned.is_serial_revoked(subject_serial_be) {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UntrustedSigner,
                    "CXML_TRUST_CERT_REVOKED",
                ));
            }

            saw_valid_not_revoked = true;
        }

        if saw_valid_not_revoked {
            Ok(())
        } else {
            Err(last_err.unwrap_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::UntrustedSigner,
                    "CXML_TRUST_REVOCATION_UNKNOWN",
                )
            }))
        }
    }
}
