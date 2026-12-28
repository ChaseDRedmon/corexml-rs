//! Quarantined XML Encryption 1.0 document encrypt/decrypt combining `AES-CBC` (ISO 10126)
//! and `RSA-1.5` / `RSA-OAEP-MGF1P` with uniform `CXML_SEC_DECRYPTION_FAILED` oracle masking
//! across padding failures, key unwrap failures, and decrypted XML well-formedness failures.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_core::{ScrubbedBuf, Utf8XmlWriter, Utf8XmlWriterOptions};
use corexml_crypto::{
    XMLENC_CONTENT_TYPE, XMLENC_ELEMENT_TYPE, XMLENC_NS_URI, XmlAlgorithmSecurityTier,
    XmlSecurityError, XmlSecurityFailureKind, XmlSecurityLimits,
};
use corexml_dom::XmlElementView;

use crate::cbc::{
    LegacyCbcAlgorithm, decrypt_aes_cbc_iso10126, encrypt_aes_cbc_iso10126, uniform_failure,
};
use crate::key_transport::{
    LegacyKeyTransportAlgorithm, LegacyOaepWireParams, unwrap_key_legacy, wrap_key_legacy,
};
use crate::signature::{decode_b64_budgeted, parse_bounded};

const DSIG_NS_URI: &str = "http://www.w3.org/2000/09/xmldsig#";
const XMLENC11_NS_URI: &str = "http://www.w3.org/2009/xmlenc11#";

/// Encryption mode for quarantined legacy XML Encryption 1.0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyXmlEncryptionMode {
    /// Encrypts the full root element (`#Element`).
    Element,
    /// Encrypts only the inner content of the root element (`#Content`).
    Content,
}

/// Explicit opt-in profile for quarantined legacy XML Encryption 1.0.
#[derive(Debug, Clone)]
pub struct LegacyXmlEncryptionProfile {
    /// Allowed unauthenticated AES-CBC content encryption algorithms.
    pub allowed_content_algorithms: Vec<LegacyCbcAlgorithm>,
    /// Allowed legacy RSA key transport algorithms.
    pub allowed_key_transport_algorithms: Vec<LegacyKeyTransportAlgorithm>,
    /// Minimum permitted RSA modulus length in bits (must be `>= 1024`).
    pub minimum_rsa_key_size_bits: usize,
    /// Resource limits.
    pub limits: XmlSecurityLimits,
}

impl LegacyXmlEncryptionProfile {
    /// Explicit opt-in profile permitting `AES-256-CBC`/`AES-128-CBC` with `RSA-1.5` and
    /// `RSA-OAEP-MGF1P` (minimum 2048-bit RSA).
    #[must_use]
    pub fn legacy_interop_v1() -> Self {
        Self {
            allowed_content_algorithms: vec![
                LegacyCbcAlgorithm::Aes256Cbc,
                LegacyCbcAlgorithm::Aes128Cbc,
            ],
            allowed_key_transport_algorithms: vec![
                LegacyKeyTransportAlgorithm::RsaOaepMgf1p,
                LegacyKeyTransportAlgorithm::Rsa15,
            ],
            minimum_rsa_key_size_bits: 2048,
            limits: XmlSecurityLimits::default(),
        }
    }
}

/// Options controlling legacy XML Encryption 1.0 encryption.
#[derive(Debug, Clone)]
pub struct LegacyXmlEncryptionOptions {
    /// Active opt-in legacy profile.
    pub profile: LegacyXmlEncryptionProfile,
    /// Selected CBC content encryption algorithm.
    pub content_algorithm: LegacyCbcAlgorithm,
    /// Selected RSA key transport algorithm.
    pub key_transport_algorithm: LegacyKeyTransportAlgorithm,
}

impl Default for LegacyXmlEncryptionOptions {
    fn default() -> Self {
        Self {
            profile: LegacyXmlEncryptionProfile::legacy_interop_v1(),
            content_algorithm: LegacyCbcAlgorithm::Aes256Cbc,
            key_transport_algorithm: LegacyKeyTransportAlgorithm::RsaOaepMgf1p,
        }
    }
}

/// Decrypted legacy XML result in zero-on-drop memory (always tagged `LegacyCompat`).
#[derive(Debug)]
pub struct LegacyDecryptedXmlResult {
    plaintext: ScrubbedBuf,
    content_algorithm: LegacyCbcAlgorithm,
    key_transport_algorithm: LegacyKeyTransportAlgorithm,
}

impl LegacyDecryptedXmlResult {
    /// Returns the decrypted UTF-8 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.plaintext.as_slice()
    }

    /// Returns the legacy CBC algorithm used.
    #[must_use]
    pub const fn content_algorithm(&self) -> LegacyCbcAlgorithm {
        self.content_algorithm
    }

    /// Returns the legacy key transport algorithm used.
    #[must_use]
    pub const fn key_transport_algorithm(&self) -> LegacyKeyTransportAlgorithm {
        self.key_transport_algorithm
    }

    /// Always returns [`XmlAlgorithmSecurityTier::LegacyCompat`].
    #[must_use]
    pub const fn security_tier(&self) -> XmlAlgorithmSecurityTier {
        XmlAlgorithmSecurityTier::LegacyCompat
    }
}

/// Encrypts `utf8_xml` using legacy AES-CBC (ISO 10126) + RSA-1.5 or RSA-OAEP-MGF1P.
pub fn encrypt_legacy_xml_document(
    utf8_xml: &[u8],
    mode: LegacyXmlEncryptionMode,
    recipient_spki_der: &[u8],
    options: &LegacyXmlEncryptionOptions,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    options.profile.limits.validate()?;
    if !options
        .profile
        .allowed_content_algorithms
        .contains(&options.content_algorithm)
    {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_UNSUPPORTED_ENC_ALG",
        ));
    }
    if !options
        .profile
        .allowed_key_transport_algorithms
        .contains(&options.key_transport_algorithm)
    {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_UNSUPPORTED_KEYMGMT_ALG",
        ));
    }
    let _ = parse_bounded(utf8_xml, &options.profile.limits)?;

    let (target_slice, type_uri) = match mode {
        LegacyXmlEncryptionMode::Element => (utf8_xml, XMLENC_ELEMENT_TYPE),
        LegacyXmlEncryptionMode::Content => {
            let inner = extract_root_inner_slice(utf8_xml)?;
            (inner, XMLENC_CONTENT_TYPE)
        }
    };

    let mut cek = zeroize::Zeroizing::new(vec![0u8; options.content_algorithm.key_len()]);
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), cek.as_mut_slice())
        .map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_ENCRYPTION_FAILED",
            )
        })?;
    let wrapped = wrap_key_legacy(
        cek.as_slice(),
        recipient_spki_der,
        options.key_transport_algorithm,
        options.profile.minimum_rsa_key_size_bits,
    )?;
    let ciphertext =
        encrypt_aes_cbc_iso10126(target_slice, cek.as_slice(), options.content_algorithm)?;

    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    w.write_start_element("xenc:EncryptedData")
        .map_err(XmlSecurityError::from)?;
    w.write_attribute("xmlns:xenc", XMLENC_NS_URI)
        .map_err(XmlSecurityError::from)?;
    w.write_attribute("Type", type_uri)
        .map_err(XmlSecurityError::from)?;
    w.write_start_element("xenc:EncryptionMethod")
        .map_err(XmlSecurityError::from)?;
    w.write_attribute("Algorithm", options.content_algorithm.uri())
        .map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)?;
    w.write_start_element("ds:KeyInfo")
        .map_err(XmlSecurityError::from)?;
    w.write_attribute("xmlns:ds", DSIG_NS_URI)
        .map_err(XmlSecurityError::from)?;
    w.write_start_element("xenc:EncryptedKey")
        .map_err(XmlSecurityError::from)?;
    w.write_start_element("xenc:EncryptionMethod")
        .map_err(XmlSecurityError::from)?;
    w.write_attribute("Algorithm", options.key_transport_algorithm.uri())
        .map_err(XmlSecurityError::from)?;
    if options.key_transport_algorithm == LegacyKeyTransportAlgorithm::RsaOaepMgf1p {
        w.write_start_element("ds:DigestMethod")
            .map_err(XmlSecurityError::from)?;
        w.write_attribute("Algorithm", crate::uris::LEGACY_SHA1_URI)
            .map_err(XmlSecurityError::from)?;
        w.write_end_element().map_err(XmlSecurityError::from)?;
    }
    w.write_end_element().map_err(XmlSecurityError::from)?;
    w.write_start_element("xenc:CipherData")
        .map_err(XmlSecurityError::from)?;
    w.write_start_element("xenc:CipherValue")
        .map_err(XmlSecurityError::from)?;
    w.write_text(BASE64_STD.encode(&wrapped).as_str())
        .map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)?;
    w.write_start_element("xenc:CipherData")
        .map_err(XmlSecurityError::from)?;
    w.write_start_element("xenc:CipherValue")
        .map_err(XmlSecurityError::from)?;
    w.write_text(BASE64_STD.encode(&ciphertext).as_str())
        .map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)?;
    w.write_end_element().map_err(XmlSecurityError::from)?;
    let enc_data = w.finish().map_err(XmlSecurityError::from)?;

    match mode {
        LegacyXmlEncryptionMode::Element => Ok(enc_data),
        LegacyXmlEncryptionMode::Content => {
            let (open_end, close_start) = root_inner_bounds(utf8_xml)?;
            let Some(head) = utf8_xml.get(..open_end) else {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_SEC_INVALID_XML",
                ));
            };
            let Some(tail) = utf8_xml.get(close_start..) else {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_SEC_INVALID_XML",
                ));
            };
            let mut out = ScrubbedBuf::with_capacity(
                head.len()
                    .saturating_add(enc_data.len())
                    .saturating_add(tail.len()),
            );
            out.extend_from_slice(head);
            out.extend_from_slice(enc_data.as_slice());
            out.extend_from_slice(tail);
            Ok(out)
        }
    }
}

/// Decrypts a legacy `<xenc:EncryptedData>` document using `recipient_pkcs8_der`, returning a
/// uniform `AuthenticationFailed` (`CXML_SEC_DECRYPTION_FAILED`) across padding errors,
/// unwrap errors, and decrypted XML well-formedness failures.
pub fn decrypt_legacy_xml_document(
    encrypted_xml: &[u8],
    recipient_pkcs8_der: &[u8],
    profile: &LegacyXmlEncryptionProfile,
) -> Result<LegacyDecryptedXmlResult, XmlSecurityError> {
    profile.limits.validate()?;
    if encrypted_xml.len() > profile.limits.max_input_bytes {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_INPUT_BYTES",
        ));
    }
    let doc = parse_bounded(encrypted_xml, &profile.limits)?;
    let enc_nodes: Vec<XmlElementView<'_>> = doc
        .root()
        .descendants(true)
        .filter(|e| e.local_name() == "EncryptedData" && e.namespace_uri() == XMLENC_NS_URI)
        .collect();
    if enc_nodes.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::TargetNotFound,
            "CXML_SEC_TARGET_NOT_FOUND",
        ));
    }
    if enc_nodes.len() > profile.limits.max_encrypted_nodes {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_ENCRYPTED_NODES",
        ));
    }
    if enc_nodes.len() > 1 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AmbiguousTarget,
            "CXML_SEC_AMBIGUOUS_TARGET",
        ));
    }
    let Some(enc_data) = enc_nodes.first().copied() else {
        return Err(uniform_failure());
    };
    let enc_type = enc_data
        .attribute("Type", "")
        .unwrap_or(XMLENC_ELEMENT_TYPE);
    let is_content = enc_type == XMLENC_CONTENT_TYPE;
    if enc_type != XMLENC_ELEMENT_TYPE && !is_content {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_INVALID_ENC_TYPE",
        ));
    }

    let enc_method = enc_data
        .first_child_element("EncryptionMethod", XMLENC_NS_URI)
        .ok_or_else(uniform_failure)?;
    let content_uri = enc_method.attribute("Algorithm", "").unwrap_or("");
    let content_alg = LegacyCbcAlgorithm::from_uri(content_uri)?;
    if !profile.allowed_content_algorithms.contains(&content_alg) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_UNSUPPORTED_ENC_ALG",
        ));
    }

    let ki = enc_data
        .first_child_element("KeyInfo", DSIG_NS_URI)
        .ok_or_else(uniform_failure)?;
    let enc_key = ki
        .first_child_element("EncryptedKey", XMLENC_NS_URI)
        .ok_or_else(uniform_failure)?;
    let km_method = enc_key
        .first_child_element("EncryptionMethod", XMLENC_NS_URI)
        .ok_or_else(uniform_failure)?;
    let km_uri = km_method.attribute("Algorithm", "").unwrap_or("");
    let km_alg = LegacyKeyTransportAlgorithm::from_uri(km_uri)?;
    if !profile.allowed_key_transport_algorithms.contains(&km_alg) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_UNSUPPORTED_KEYMGMT_ALG",
        ));
    }
    let wire_params = LegacyOaepWireParams {
        oaep_digest_method_uri: km_method
            .first_child_element("DigestMethod", DSIG_NS_URI)
            .and_then(|e| e.attribute("Algorithm", "").map(str::to_owned)),
        mgf_algorithm_uri: km_method
            .first_child_element("MGF", XMLENC11_NS_URI)
            .and_then(|e| e.attribute("Algorithm", "").map(str::to_owned)),
    };

    let mut b64_budget = profile.limits.max_decoded_base64_bytes;
    let wrapped_b64 = enc_key
        .first_child_element("CipherData", XMLENC_NS_URI)
        .and_then(|cd| cd.first_child_element("CipherValue", XMLENC_NS_URI))
        .ok_or_else(uniform_failure)?;
    let wrapped_cek = decode_b64_budgeted(wrapped_b64.inner_text().as_str(), &mut b64_budget)
        .map_err(|_| uniform_failure())?;
    let cipher_b64 = enc_data
        .first_child_element("CipherData", XMLENC_NS_URI)
        .and_then(|cd| cd.first_child_element("CipherValue", XMLENC_NS_URI))
        .ok_or_else(uniform_failure)?;
    let ciphertext = decode_b64_budgeted(cipher_b64.inner_text().as_str(), &mut b64_budget)
        .map_err(|_| uniform_failure())?;

    let cek = unwrap_key_legacy(
        wrapped_cek.as_slice(),
        recipient_pkcs8_der,
        km_alg,
        content_alg.key_len(),
        profile.minimum_rsa_key_size_bits,
        &wire_params,
    )?;
    let plaintext = decrypt_aes_cbc_iso10126(ciphertext.as_slice(), cek.as_slice(), content_alg)?;

    // Mask decrypted XML well-formedness failures with the exact same uniform error to defeat
    // CBC padding / XML syntax oracles.
    let reconstructed = if is_content {
        let (open_end, close_start) =
            root_inner_bounds(encrypted_xml).map_err(|_| uniform_failure())?;
        let head = encrypted_xml.get(..open_end).ok_or_else(uniform_failure)?;
        let tail = encrypted_xml
            .get(close_start..)
            .ok_or_else(uniform_failure)?;
        let mut combined = ScrubbedBuf::with_capacity(
            head.len()
                .saturating_add(plaintext.len())
                .saturating_add(tail.len()),
        );
        combined.extend_from_slice(head);
        combined.extend_from_slice(plaintext.as_slice());
        combined.extend_from_slice(tail);
        combined
    } else {
        plaintext
    };
    let _ =
        parse_bounded(reconstructed.as_slice(), &profile.limits).map_err(|_| uniform_failure())?;

    Ok(LegacyDecryptedXmlResult {
        plaintext: reconstructed,
        content_algorithm: content_alg,
        key_transport_algorithm: km_alg,
    })
}

fn root_inner_bounds(xml: &[u8]) -> Result<(usize, usize), XmlSecurityError> {
    let mut start = 0usize;
    while start < xml.len() && xml.get(start).is_some_and(u8::is_ascii_whitespace) {
        start += 1;
    }
    if xml.get(start..start + 5) == Some(b"<?xml") {
        let mut i = start + 5;
        while i + 1 < xml.len() {
            if xml.get(i) == Some(&b'?') && xml.get(i + 1) == Some(&b'>') {
                start = i + 2;
                break;
            }
            i += 1;
        }
        while start < xml.len() && xml.get(start).is_some_and(u8::is_ascii_whitespace) {
            start += 1;
        }
    }
    if xml.get(start) != Some(&b'<') {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_INVALID_XML",
        ));
    }
    let mut open_end = start;
    let mut quote: Option<u8> = None;
    while open_end < xml.len() {
        let b = xml.get(open_end).copied().unwrap_or(0);
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            if open_end > start && xml.get(open_end - 1) == Some(&b'/') {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_SEC_SELF_CLOSING_ROOT",
                ));
            }
            open_end += 1;
            break;
        }
        open_end += 1;
    }
    let mut close_start = xml.len();
    while close_start > open_end {
        close_start -= 1;
        if xml.get(close_start) == Some(&b'<') && xml.get(close_start + 1) == Some(&b'/') {
            return Ok((open_end, close_start));
        }
    }
    Err(XmlSecurityError::new(
        XmlSecurityFailureKind::InvalidInput,
        "CXML_SEC_INVALID_XML",
    ))
}

fn extract_root_inner_slice(xml: &[u8]) -> Result<&[u8], XmlSecurityError> {
    let (open_end, close_start) = root_inner_bounds(xml)?;
    xml.get(open_end..close_start).ok_or_else(|| {
        XmlSecurityError::new(XmlSecurityFailureKind::InvalidInput, "CXML_SEC_INVALID_XML")
    })
}
