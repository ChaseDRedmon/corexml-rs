//! OASIS SAML 2.0 `HTTP-POST` and `HTTP-Redirect` bindings with bomb-safe raw RFC 1951 DEFLATE
//! (`flate2` pure-Rust `miniz_oxide` backend), canonical Base64 padding checks, strict §3.4.4.1
//! query parameter ordering, and IEEE P1363 ECDSA length verification.

use std::io::{Read, Write};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_core::ScrubbedBuf;
use corexml_crypto::{
    XmlDigestSigner, XmlKeyInfo, XmlSignatureAlgorithm, XmlSigningInput, XmlTrustPolicy,
};
use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use zeroize::Zeroizing;

use crate::error::{Saml2Error, Saml2FailureKind};
use crate::limits::Saml2Limits;

const INFLATE_CHUNK_BYTES: usize = 4096;
const MAX_RELAY_STATE_ENCODED: usize = 8192;
const MAX_SIG_ALG_ENCODED: usize = 512;
const MAX_SIGNATURE_ENCODED: usize = 4096;

/// Identifies whether an `HTTP-Redirect` message carries `SAMLRequest` or `SAMLResponse`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Saml2RedirectMessageKind {
    /// `SAMLRequest`.
    Request,
    /// `SAMLResponse`.
    Response,
}

/// Decoded and verified `HTTP-Redirect` message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2HttpRedirectMessage {
    /// Message kind (`Request` or `Response`).
    pub kind: Saml2RedirectMessageKind,
    /// Inflated UTF-8 XML payload in zero-on-drop memory.
    pub xml_payload_utf8: ScrubbedBuf,
    /// Optional decoded `RelayState`.
    pub relay_state: Option<String>,
    /// Verified detached signature algorithm, if signed.
    pub signature_algorithm: Option<XmlSignatureAlgorithm>,
}

/// Validates that a Base64 string (ignoring ASCII whitespace) has canonical trailing padding bits
/// per RFC 4648 §3.5.
#[must_use]
pub fn has_canonical_base64_padding(base64: &str) -> bool {
    let mut non_ws_len = 0usize;
    let mut last1 = b'\0';
    let mut last2 = b'\0';
    let mut last3 = b'\0';
    for b in base64.bytes() {
        if !b.is_ascii_whitespace() {
            non_ws_len = non_ws_len.saturating_add(1);
            last3 = last2;
            last2 = last1;
            last1 = b;
        }
    }
    if non_ws_len == 0 {
        return true;
    }
    if non_ws_len < 4 || (non_ws_len & 3) != 0 {
        return false;
    }
    if last1 != b'=' {
        return true;
    }
    if last2 == b'=' {
        return matches!(last3, b'A' | b'Q' | b'g' | b'w');
    }
    matches!(
        last2,
        b'A' | b'E'
            | b'I'
            | b'M'
            | b'Q'
            | b'U'
            | b'Y'
            | b'c'
            | b'g'
            | b'k'
            | b'o'
            | b's'
            | b'w'
            | b'0'
            | b'4'
            | b'8'
    )
}

pub(crate) fn decode_strict_base64(input: &str, max_len: usize) -> Result<Vec<u8>, Saml2Error> {
    if input.len() > max_len {
        return Err(Saml2Error::new(
            Saml2FailureKind::LimitExceeded,
            "CXML_SAML2_LIMIT_BASE64_BYTES",
        ));
    }
    if !has_canonical_base64_padding(input) {
        return Err(Saml2Error::new(
            Saml2FailureKind::InvalidInput,
            "CXML_SAML2_INVALID_BASE64",
        ));
    }
    let compact: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if compact.is_empty() {
        return Err(Saml2Error::new(
            Saml2FailureKind::InvalidInput,
            "CXML_SAML2_INVALID_BASE64",
        ));
    }
    BASE64_STD
        .decode(compact.as_bytes())
        .map_err(|_| Saml2Error::new(Saml2FailureKind::InvalidInput, "CXML_SAML2_INVALID_BASE64"))
}

/// Encodes UTF-8 SAML XML for the `HTTP-POST` binding (`SAMLRequest` / `SAMLResponse` form field).
pub fn encode_http_post_payload(
    utf8_xml: &[u8],
    limits: &Saml2Limits,
) -> Result<String, Saml2Error> {
    limits.validate()?;
    if utf8_xml.is_empty() {
        return Err(Saml2Error::new(
            Saml2FailureKind::InvalidInput,
            "CXML_SAML2_EMPTY_INPUT",
        ));
    }
    if utf8_xml.len() > limits.max_xml_bytes {
        return Err(Saml2Error::new(
            Saml2FailureKind::LimitExceeded,
            "CXML_SAML2_LIMIT_XML_BYTES",
        ));
    }
    let b64 = BASE64_STD.encode(utf8_xml);
    if b64.len() > limits.max_post_base64_bytes {
        return Err(Saml2Error::new(
            Saml2FailureKind::LimitExceeded,
            "CXML_SAML2_LIMIT_BASE64_BYTES",
        ));
    }
    Ok(b64)
}

/// Decodes a Base64 `HTTP-POST` binding payload enforcing bounded quotas and canonical padding.
pub fn decode_http_post_payload(
    base64_payload: &str,
    limits: &Saml2Limits,
) -> Result<ScrubbedBuf, Saml2Error> {
    limits.validate()?;
    if base64_payload.is_empty() {
        return Err(Saml2Error::new(
            Saml2FailureKind::InvalidInput,
            "CXML_SAML2_EMPTY_INPUT",
        ));
    }
    let decoded = decode_strict_base64(base64_payload, limits.max_post_base64_bytes)?;
    if decoded.len() > limits.max_xml_bytes {
        return Err(Saml2Error::new(
            Saml2FailureKind::LimitExceeded,
            "CXML_SAML2_LIMIT_XML_BYTES",
        ));
    }
    Ok(to_scrubbed(&decoded))
}

/// Compresses UTF-8 XML bytes using raw RFC 1951 DEFLATE (pure-Rust `miniz_oxide`).
pub fn deflate_compress(utf8_xml: &[u8], limits: &Saml2Limits) -> Result<Vec<u8>, Saml2Error> {
    limits.validate()?;
    if utf8_xml.is_empty() {
        return Err(Saml2Error::new(
            Saml2FailureKind::InvalidInput,
            "CXML_SAML2_EMPTY_INPUT",
        ));
    }
    if utf8_xml.len() > limits.max_decompressed_bytes {
        return Err(Saml2Error::new(
            Saml2FailureKind::LimitExceeded,
            "CXML_SAML2_LIMIT_DECOMPRESSED_BYTES",
        ));
    }
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
    enc.write_all(utf8_xml).map_err(|_| {
        Saml2Error::new(Saml2FailureKind::InvalidInput, "CXML_SAML2_DEFLATE_FAILED")
    })?;
    let out = enc.finish().map_err(|_| {
        Saml2Error::new(Saml2FailureKind::InvalidInput, "CXML_SAML2_DEFLATE_FAILED")
    })?;
    if out.len() > limits.max_compressed_bytes {
        return Err(Saml2Error::new(
            Saml2FailureKind::LimitExceeded,
            "CXML_SAML2_LIMIT_COMPRESSED_BYTES",
        ));
    }
    Ok(out)
}

/// Bomb-safe raw RFC 1951 DEFLATE inflation enforcing BOTH `max_decompressed_bytes` AND
/// `max_compression_ratio` incrementally on every 4 KiB chunk, and rejecting trailing garbage
/// after the DEFLATE end-of-block marker.
pub fn deflate_decompress(
    compressed: &[u8],
    limits: &Saml2Limits,
) -> Result<ScrubbedBuf, Saml2Error> {
    limits.validate()?;
    if compressed.is_empty() {
        return Err(Saml2Error::new(
            Saml2FailureKind::InvalidInput,
            "CXML_SAML2_EMPTY_DEFLATE",
        ));
    }
    if compressed.len() > limits.max_compressed_bytes {
        return Err(Saml2Error::new(
            Saml2FailureKind::LimitExceeded,
            "CXML_SAML2_LIMIT_COMPRESSED_BYTES",
        ));
    }
    let max_by_ratio = compressed
        .len()
        .saturating_mul(limits.max_compression_ratio);
    let mut dec = DeflateDecoder::new(compressed);
    let mut chunk = Zeroizing::new([0u8; INFLATE_CHUNK_BYTES]);
    let mut out = ScrubbedBuf::with_capacity(
        compressed
            .len()
            .saturating_mul(4)
            .min(limits.max_decompressed_bytes),
    );
    let mut total = 0usize;

    loop {
        let n = dec.read(&mut chunk[..]).map_err(|_| {
            Saml2Error::new(Saml2FailureKind::InvalidInput, "CXML_SAML2_INVALID_DEFLATE")
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n);
        if total > limits.max_decompressed_bytes {
            return Err(Saml2Error::new(
                Saml2FailureKind::LimitExceeded,
                "CXML_SAML2_DEFLATE_BOMB_SIZE",
            ));
        }
        if total > max_by_ratio {
            return Err(Saml2Error::new(
                Saml2FailureKind::LimitExceeded,
                "CXML_SAML2_DEFLATE_BOMB_RATIO",
            ));
        }
        if let Some(sl) = chunk.get(..n) {
            out.extend_from_slice(sl);
        }
    }

    // Reject trailing garbage appended after a valid raw RFC 1951 DEFLATE stream.
    let consumed = usize::try_from(dec.total_in()).unwrap_or(0);
    if consumed != compressed.len() {
        return Err(Saml2Error::new(
            Saml2FailureKind::InvalidInput,
            "CXML_SAML2_DEFLATE_TRAILING_DATA",
        ));
    }
    Ok(out)
}

/// Encodes and optionally signs an `HTTP-Redirect` `SAMLRequest` query string (no leading `?`).
pub fn encode_redirect_request(
    request_xml_utf8: &[u8],
    relay_state: Option<&str>,
    signer: Option<&dyn XmlDigestSigner>,
    limits: &Saml2Limits,
) -> Result<String, Saml2Error> {
    encode_redirect_core(
        Saml2RedirectMessageKind::Request,
        request_xml_utf8,
        relay_state,
        signer,
        limits,
    )
}

/// Encodes and optionally signs an `HTTP-Redirect` `SAMLResponse` query string (no leading `?`).
pub fn encode_redirect_response(
    response_xml_utf8: &[u8],
    relay_state: Option<&str>,
    signer: Option<&dyn XmlDigestSigner>,
    limits: &Saml2Limits,
) -> Result<String, Saml2Error> {
    encode_redirect_core(
        Saml2RedirectMessageKind::Response,
        response_xml_utf8,
        relay_state,
        signer,
        limits,
    )
}

fn encode_redirect_core(
    kind: Saml2RedirectMessageKind,
    xml_utf8: &[u8],
    relay_state: Option<&str>,
    signer: Option<&dyn XmlDigestSigner>,
    limits: &Saml2Limits,
) -> Result<String, Saml2Error> {
    let deflated = deflate_compress(xml_utf8, limits)?;
    let b64 = BASE64_STD.encode(&deflated);
    let param_name = match kind {
        Saml2RedirectMessageKind::Request => "SAMLRequest",
        Saml2RedirectMessageKind::Response => "SAMLResponse",
    };
    let mut query = format!("{param_name}={}", pct_encode_upper(&b64));
    if let Some(rs) = relay_state {
        if rs.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(Saml2Error::new(
                Saml2FailureKind::InvalidInput,
                "CXML_SAML2_INVALID_RELAY_STATE",
            ));
        }
        let enc_rs = pct_encode_upper(rs);
        if enc_rs.len() > MAX_RELAY_STATE_ENCODED {
            return Err(Saml2Error::new(
                Saml2FailureKind::LimitExceeded,
                "CXML_SAML2_LIMIT_RELAY_STATE",
            ));
        }
        query.push_str("&RelayState=");
        query.push_str(&enc_rs);
    }
    if let Some(s) = signer {
        let alg = s.algorithm();
        query.push_str("&SigAlg=");
        query.push_str(&pct_encode_upper(alg.uri()));
        let dig = alg.digest_algorithm().digest_bytes(query.as_bytes());
        let sig_bytes = s.sign_signed_info(XmlSigningInput {
            algorithm: alg,
            canonical_signed_info: query.as_bytes(),
            digest: &dig,
        })?;
        let sig_b64 = BASE64_STD.encode(&sig_bytes);
        query.push_str("&Signature=");
        query.push_str(&pct_encode_upper(&sig_b64));
    }
    Ok(query)
}

/// Strictly validates parameter ordering (OASIS §3.4.4.1), rejects duplicate/unexpected/empty/weak
/// parameters, enforces canonical Base64 padding and IEEE P1363 ECDSA signature byte lengths,
/// verifies detached query signature BEFORE inflating, and bomb-safe inflates payload.
pub fn decode_and_verify_redirect(
    query_string: &str,
    trust_policy: Option<&dyn XmlTrustPolicy>,
    require_signature: bool,
    allowed_sig_algs: &[XmlSignatureAlgorithm],
    min_rsa_bits: usize,
    limits: &Saml2Limits,
) -> Result<Saml2HttpRedirectMessage, Saml2Error> {
    limits.validate()?;
    if min_rsa_bits < 2048 {
        return Err(Saml2Error::new(
            Saml2FailureKind::InvalidInput,
            "CXML_SAML2_INVALID_MIN_RSA_BITS",
        ));
    }
    let max_len = limits
        .max_post_base64_bytes
        .saturating_add(MAX_RELAY_STATE_ENCODED)
        .saturating_add(MAX_SIG_ALG_ENCODED)
        .saturating_add(MAX_SIGNATURE_ENCODED)
        .saturating_add(128);
    if query_string.len() > max_len {
        return Err(Saml2Error::new(
            Saml2FailureKind::LimitExceeded,
            "CXML_SAML2_LIMIT_QUERY_LENGTH",
        ));
    }
    let query = query_string.strip_prefix('?').unwrap_or(query_string);
    if query.is_empty() {
        return Err(Saml2Error::new(
            Saml2FailureKind::InvalidInput,
            "CXML_SAML2_EMPTY_QUERY",
        ));
    }
    if query.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(Saml2Error::new(
            Saml2FailureKind::InvalidInput,
            "CXML_SAML2_INVALID_QUERY_CHAR",
        ));
    }

    let mut kind: Option<Saml2RedirectMessageKind> = None;
    let mut enc_payload: Option<&str> = None;
    let mut enc_relay_state: Option<&str> = None;
    let mut enc_sig_alg: Option<&str> = None;
    let mut enc_signature: Option<&str> = None;
    let mut signed_prefix_end: Option<usize> = None;
    let mut stage = 0u8;
    let mut offset = 0usize;

    for seg in query.split('&') {
        let seg_start = offset;
        offset = offset.saturating_add(seg.len()).saturating_add(1);
        let Some((name, value)) = seg.split_once('=') else {
            return Err(Saml2Error::new(
                Saml2FailureKind::InvalidInput,
                "CXML_SAML2_INVALID_QUERY_PARAM",
            ));
        };
        if name.is_empty() {
            return Err(Saml2Error::new(
                Saml2FailureKind::InvalidInput,
                "CXML_SAML2_INVALID_QUERY_PARAM",
            ));
        }
        match name {
            "SAMLRequest" | "SAMLResponse" => {
                if kind.is_some() || stage != 0 {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::SecurityViolation,
                        "CXML_SAML2_DUPLICATE_OR_INVALID_PARAM",
                    ));
                }
                if value.is_empty() {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::InvalidInput,
                        "CXML_SAML2_EMPTY_PAYLOAD",
                    ));
                }
                if value.len() > limits.max_post_base64_bytes {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::LimitExceeded,
                        "CXML_SAML2_LIMIT_BASE64_BYTES",
                    ));
                }
                kind = Some(if name == "SAMLRequest" {
                    Saml2RedirectMessageKind::Request
                } else {
                    Saml2RedirectMessageKind::Response
                });
                enc_payload = Some(value);
                stage = 1;
            }
            "RelayState" => {
                if stage != 1 || enc_relay_state.is_some() {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::SecurityViolation,
                        "CXML_SAML2_INVALID_PARAM_ORDER",
                    ));
                }
                if value.len() > MAX_RELAY_STATE_ENCODED {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::LimitExceeded,
                        "CXML_SAML2_LIMIT_RELAY_STATE",
                    ));
                }
                enc_relay_state = Some(value);
                stage = 2;
            }
            "SigAlg" => {
                if !(stage == 1 || stage == 2) || enc_sig_alg.is_some() {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::SecurityViolation,
                        "CXML_SAML2_INVALID_PARAM_ORDER",
                    ));
                }
                if value.is_empty() {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::InvalidInput,
                        "CXML_SAML2_EMPTY_SIG_ALG",
                    ));
                }
                if value.len() > MAX_SIG_ALG_ENCODED {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::LimitExceeded,
                        "CXML_SAML2_LIMIT_SIG_ALG",
                    ));
                }
                enc_sig_alg = Some(value);
                stage = 3;
            }
            "Signature" => {
                if stage != 3 || enc_signature.is_some() {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::SecurityViolation,
                        "CXML_SAML2_INVALID_PARAM_ORDER",
                    ));
                }
                if value.is_empty() {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::InvalidInput,
                        "CXML_SAML2_EMPTY_SIGNATURE",
                    ));
                }
                if value.len() > MAX_SIGNATURE_ENCODED {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::LimitExceeded,
                        "CXML_SAML2_LIMIT_SIGNATURE",
                    ));
                }
                signed_prefix_end = Some(seg_start.saturating_sub(1));
                enc_signature = Some(value);
                stage = 4;
            }
            _ => {
                return Err(Saml2Error::new(
                    Saml2FailureKind::SecurityViolation,
                    "CXML_SAML2_UNEXPECTED_QUERY_PARAM",
                ));
            }
        }
    }

    let (Some(msg_kind), Some(raw_payload)) = (kind, enc_payload) else {
        return Err(Saml2Error::new(
            Saml2FailureKind::InvalidInput,
            "CXML_SAML2_MISSING_PAYLOAD",
        ));
    };
    if enc_sig_alg.is_some() != enc_signature.is_some() {
        return Err(Saml2Error::new(
            Saml2FailureKind::SecurityViolation,
            "CXML_SAML2_INCOMPLETE_SIGNATURE",
        ));
    }

    let verified_alg = if let (Some(raw_alg), Some(raw_sig), Some(prefix_end)) =
        (enc_sig_alg, enc_signature, signed_prefix_end)
    {
        let alg_uri = pct_decode(raw_alg)?;
        if alg_uri.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            return Err(Saml2Error::new(
                Saml2FailureKind::InvalidInput,
                "CXML_SAML2_INVALID_SIG_ALG",
            ));
        }
        let alg = XmlSignatureAlgorithm::from_uri(&alg_uri)?;
        if !allowed_sig_algs.contains(&alg) {
            return Err(Saml2Error::new(
                Saml2FailureKind::UnsupportedAlgorithm,
                "CXML_SAML2_SIG_ALG_NOT_ALLOWED",
            ));
        }
        let Some(trust) = trust_policy else {
            return Err(Saml2Error::new(
                Saml2FailureKind::UntrustedSigner,
                "CXML_SAML2_TRUST_POLICY_REQUIRED",
            ));
        };
        let sig_b64 = pct_decode(raw_sig)?;
        let sig_bytes = decode_strict_base64(&sig_b64, MAX_SIGNATURE_ENCODED)?;
        if let Some(expected_ecdsa_len) = expected_ecdsa_p1363_len(alg)
            && sig_bytes.len() != expected_ecdsa_len
        {
            return Err(Saml2Error::new(
                Saml2FailureKind::SecurityViolation,
                "CXML_SAML2_REDIRECT_SIG_INVALID",
            ));
        }
        let signed_input = query.get(..prefix_end).ok_or_else(|| {
            Saml2Error::new(
                Saml2FailureKind::SecurityViolation,
                "CXML_SAML2_INVALID_PARAM_ORDER",
            )
        })?;
        let candidates = trust.resolve_verification_keys(&XmlKeyInfo::default())?;
        if candidates.is_empty() {
            return Err(Saml2Error::new(
                Saml2FailureKind::UntrustedSigner,
                "CXML_SAML2_UNTRUSTED_SIGNER",
            ));
        }
        let mut ok = false;
        for (i, key) in candidates.iter().enumerate() {
            if i >= limits.max_candidate_verification_attempts {
                return Err(Saml2Error::new(
                    Saml2FailureKind::LimitExceeded,
                    "CXML_SAML2_LIMIT_VERIFY_ATTEMPTS",
                ));
            }
            if key
                .verify_signature(alg, min_rsa_bits, signed_input.as_bytes(), &sig_bytes)
                .is_ok()
            {
                ok = true;
                break;
            }
        }
        if !ok {
            return Err(Saml2Error::new(
                Saml2FailureKind::SecurityViolation,
                "CXML_SAML2_REDIRECT_SIG_INVALID",
            ));
        }
        Some(alg)
    } else if require_signature {
        return Err(Saml2Error::new(
            Saml2FailureKind::SecurityViolation,
            "CXML_SAML2_SIGNATURE_REQUIRED",
        ));
    } else {
        None
    };

    // Inflate strictly AFTER signature verification!
    let payload_b64 = pct_decode(raw_payload)?;
    let deflated = decode_strict_base64(&payload_b64, limits.max_post_base64_bytes)?;
    let xml_payload_utf8 = deflate_decompress(&deflated, limits)?;
    let relay_state = match enc_relay_state {
        Some(rs) => {
            let decoded = pct_decode(rs)?;
            if decoded.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(Saml2Error::new(
                    Saml2FailureKind::InvalidInput,
                    "CXML_SAML2_INVALID_RELAY_STATE",
                ));
            }
            Some(decoded)
        }
        None => None,
    };

    Ok(Saml2HttpRedirectMessage {
        kind: msg_kind,
        xml_payload_utf8,
        relay_state,
        signature_algorithm: verified_alg,
    })
}

fn expected_ecdsa_p1363_len(alg: XmlSignatureAlgorithm) -> Option<usize> {
    match alg {
        XmlSignatureAlgorithm::EcdsaP256Sha256 => Some(64),
        XmlSignatureAlgorithm::EcdsaP384Sha384 => Some(96),
        XmlSignatureAlgorithm::EcdsaP521Sha512 => Some(132),
        _ => None,
    }
}

fn pct_encode_upper(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            let hi = HEX.get(usize::from(b >> 4)).copied().unwrap_or(b'0');
            let lo = HEX.get(usize::from(b & 0x0f)).copied().unwrap_or(b'0');
            out.push(char::from(hi));
            out.push(char::from(lo));
        }
    }
    out
}

fn pct_decode(input: &str) -> Result<String, Saml2Error> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes.get(i) {
            Some(&b'%') => {
                let (Some(&h1), Some(&h2)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::InvalidInput,
                        "CXML_SAML2_INVALID_PERCENT_ENCODING",
                    ));
                };
                let (Some(hi), Some(lo)) = (hex_val(h1), hex_val(h2)) else {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::InvalidInput,
                        "CXML_SAML2_INVALID_PERCENT_ENCODING",
                    ));
                };
                out.push((hi << 4) | lo);
                i += 3;
            }
            Some(&b) => {
                out.push(b);
                i += 1;
            }
            None => break,
        }
    }
    String::from_utf8(out)
        .map_err(|_| Saml2Error::new(Saml2FailureKind::InvalidInput, "CXML_SAML2_INVALID_UTF8"))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'A'..=b'F' => Some(b - b'A' + 10),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn to_scrubbed(bytes: &[u8]) -> ScrubbedBuf {
    let mut out = ScrubbedBuf::with_capacity(bytes.len());
    out.extend_from_slice(bytes);
    out
}
