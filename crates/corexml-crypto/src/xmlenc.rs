//! XML Encryption 1.1 engine (AES-GCM, RSA-OAEP-SHA256/384/512, ECDH-ES + HKDF + RFC 3394
//! AES Key Wrap, and detached binary AEAD via `<xenc:CipherReference>`).
//!
//! All cryptographic primitives delegate strictly to `aws-lc-rs`; keys and plaintext buffers
//! are zeroized on drop or immediately after use.

use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::agreement::{self, PrivateKey as EcdhPrivateKey, UnparsedPublicKey};
use aws_lc_rs::hkdf::{KeyType, Salt};
use aws_lc_rs::key_wrap::{AesKek, KeyWrap};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::rsa::{OaepPrivateDecryptingKey, OaepPublicEncryptingKey, PublicEncryptingKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_core::{ScrubbedBuf, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};
use zeroize::Zeroizing;

use crate::audit::XmlSecurityTelemetry;
use crate::error::{XmlSecurityError, XmlSecurityFailureKind};
use crate::keys::EcCurve;
use crate::limits::XmlSecurityLimits;
use crate::xmlenc_profile::{
    DecryptedXmlResult, DetachedDecryptedBinaryResult, DetachedEncryptedBinaryResult,
    RecipientPublicKey, XMLDSIG11_NS_URI, XMLENC_NS_URI, XMLENC11_NS_URI,
    XmlContentEncryptionAlgorithm, XmlDecryptionKeyResolver, XmlDecryptionOptions,
    XmlEncryptedKeyHint, XmlEncryptionMode, XmlEncryptionOptions, XmlEncryptionProfile,
    XmlEncryptionRecipient, XmlKeyManagementAlgorithm, curve_from_oid_uri, curve_oid_uri,
    ecdh_algorithm,
};

const XMLDSIG_NS_URI: &str = "http://www.w3.org/2000/09/xmldsig#";
const GCM_NONCE_LEN: usize = 12;
const GCM_TAG_LEN: usize = 16;

struct KekLen(usize);

impl KeyType for KekLen {
    fn len(&self) -> usize {
        self.0
    }
}

/// Encrypts the root element of `utf8_xml` using `mode`.
pub fn encrypt_xml_document(
    utf8_xml: &[u8],
    mode: XmlEncryptionMode,
    recipient: &XmlEncryptionRecipient,
    options: &XmlEncryptionOptions,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    options.limits.validate()?;
    let _permit = match options.admission_gate.as_ref() {
        Some(g) => Some(g.try_acquire()?),
        None => None,
    };
    let doc = parse_bounded_xml(utf8_xml, &options.limits)?;
    let root = doc.root();
    encrypt_selected_element(utf8_xml, root, mode, recipient, options)
}

/// Encrypts the unique element matching `id_value` (checking `Id`, `wsu:Id`, or `xml:id`).
pub fn encrypt_xml_element_by_id(
    utf8_xml: &[u8],
    id_value: &str,
    mode: XmlEncryptionMode,
    recipient: &XmlEncryptionRecipient,
    options: &XmlEncryptionOptions,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    options.limits.validate()?;
    let _permit = match options.admission_gate.as_ref() {
        Some(g) => Some(g.try_acquire()?),
        None => None,
    };
    let doc = parse_bounded_xml(utf8_xml, &options.limits)?;
    let mut matches = Vec::new();
    for el in doc.root().descendants(true) {
        let hit = el.attribute("Id", "") == Some(id_value)
            || el.attribute("Id", corexml_dom::WSU_NS_URI) == Some(id_value)
            || el.attribute("id", corexml_dom::XML_NS_URI) == Some(id_value);
        if hit {
            matches.push(el);
        }
    }
    if matches.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::TargetNotFound,
            "CXML_SEC_TARGET_NOT_FOUND",
        ));
    }
    if matches.len() > 1 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AmbiguousTarget,
            "CXML_SEC_AMBIGUOUS_TARGET",
        ));
    }
    let Some(target) = matches.first() else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::TargetNotFound,
            "CXML_SEC_TARGET_NOT_FOUND",
        ));
    };
    encrypt_selected_element(utf8_xml, *target, mode, recipient, options)
}

/// Decrypts all inline `<xenc:EncryptedData>` nodes inside `utf8_xml`, validating algorithms,
/// key size / EC curve floors, `max_encrypted_nodes`, Base64 quotas, and post-auth XML safety.
pub fn decrypt_xml_document(
    utf8_xml: &[u8],
    resolver: &dyn XmlDecryptionKeyResolver,
    options: &XmlDecryptionOptions,
) -> Result<DecryptedXmlResult, XmlSecurityError> {
    let sink = options.audit_sink.as_deref();
    let started = XmlSecurityTelemetry::start_timer(sink.is_some());
    let res = decrypt_xml_document_inner(utf8_xml, resolver, options);
    match &res {
        Ok(dec) => XmlSecurityTelemetry::record_success(
            "xmlenc",
            "decrypt",
            Some(options.profile.name.as_str()),
            Some(dec.content_algorithm().uri()),
            Some(dec.security_tier()),
            None,
            None,
            started,
            sink,
            None,
        ),
        Err(err) => XmlSecurityTelemetry::record_failure(
            "xmlenc",
            "decrypt",
            "decrypt",
            err.kind,
            err.code,
            Some(options.profile.name.as_str()),
            started,
            sink,
            None,
        ),
    }
    res
}

fn decrypt_xml_document_inner(
    utf8_xml: &[u8],
    resolver: &dyn XmlDecryptionKeyResolver,
    options: &XmlDecryptionOptions,
) -> Result<DecryptedXmlResult, XmlSecurityError> {
    options.limits.validate()?;
    let _permit = match options.admission_gate.as_ref() {
        Some(g) => Some(g.try_acquire()?),
        None => None,
    };
    let doc = parse_bounded_xml(utf8_xml, &options.limits)?;

    let mut enc_nodes = Vec::new();
    for el in doc.root().descendants(true) {
        if el.namespace_uri() == XMLENC_NS_URI && el.local_name() == "EncryptedData" {
            enc_nodes.push(el);
        }
    }
    if enc_nodes.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::TargetNotFound,
            "CXML_SEC_TARGET_NOT_FOUND",
        ));
    }
    if enc_nodes.len() > options.limits.max_encrypted_nodes {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_ENCRYPTED_NODES",
        ));
    }

    // Decrypt in reverse document order so earlier byte offsets remain valid during splicing.
    enc_nodes.sort_by_key(|el| std::cmp::Reverse(el.raw_utf8_start_offset()));

    let mut working = Zeroizing::new(utf8_xml.to_vec());
    let mut last_key_id = String::new();
    let mut last_mode = XmlEncryptionMode::Element;
    let mut last_content_alg = XmlContentEncryptionAlgorithm::Aes256Gcm;
    let mut last_km_alg = XmlKeyManagementAlgorithm::RsaOaepSha256Mgf1Sha256;
    let mut aggregate_b64 = 0usize;

    for el in enc_nodes {
        let parsed = parse_encrypted_data(
            el,
            false,
            &options.profile,
            &options.limits,
            &mut aggregate_b64,
        )?;
        let Some(ref cipher_val) = parsed.cipher_value else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_SEC_DETACHED_NOT_ALLOWED",
            ));
        };
        let mode = parsed.mode;
        match mode {
            XmlEncryptionMode::Element if !options.profile.allow_element_replacement => {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::ProfileMismatch,
                    "CXML_SEC_MODE_DISALLOWED",
                ));
            }
            XmlEncryptionMode::Content if !options.profile.allow_content_replacement => {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::ProfileMismatch,
                    "CXML_SEC_MODE_DISALLOWED",
                ));
            }
            _ => {}
        }

        let (key_id, cek) = unwrap_cek(&parsed, resolver, &options.profile)?;
        let plaintext = open_aes_gcm(parsed.content_alg, cek.as_slice(), cipher_val)?;

        let depth = element_depth(el);
        let start = el.raw_utf8_start_offset();
        let end = start.saturating_add(el.raw_utf8_length());
        let parent_ns = parent_in_scope_namespaces(el);
        validate_post_auth_plaintext(&plaintext, mode, depth, start, &parent_ns, &options.limits)?;

        let mut spliced = Zeroizing::new(Vec::with_capacity(
            working.len().saturating_add(plaintext.len()),
        ));
        spliced.extend_from_slice(working.get(..start).unwrap_or(&[]));
        spliced.extend_from_slice(&plaintext);
        spliced.extend_from_slice(working.get(end..).unwrap_or(&[]));
        working = spliced;

        last_key_id = key_id;
        last_mode = mode;
        last_content_alg = parsed.content_alg;
        last_km_alg = parsed.km_alg;
    }

    let mut out = ScrubbedBuf::with_capacity(working.len());
    out.extend_from_slice(&working);
    Ok(DecryptedXmlResult::new(
        out,
        options.profile.name.clone(),
        last_key_id,
        last_mode,
        last_content_alg,
        last_km_alg,
    ))
}

/// Encrypts detached binary bytes into raw `IV[12] || Ciphertext || Tag[16]` and emits an
/// `<xenc:EncryptedData>` XML descriptor carrying `<xenc:CipherReference URI="...">`.
///
/// Fails closed unless `options.profile.allow_detached_cipher_reference == true`.
pub fn encrypt_detached_binary(
    plaintext: &[u8],
    cipher_reference_uri: &str,
    recipient: &XmlEncryptionRecipient,
    options: &XmlEncryptionOptions,
) -> Result<DetachedEncryptedBinaryResult, XmlSecurityError> {
    encrypt_detached_binary_with_type(plaintext, cipher_reference_uri, None, recipient, options)
}

/// Encrypts detached binary bytes into raw `IV[12] || Ciphertext || Tag[16]` and emits an
/// `<xenc:EncryptedData>` XML descriptor carrying `<xenc:CipherReference URI="...">` and an
/// optional `Type` URI (for example, OASIS SwA 1.1.1 `#Attachment-Content-Only` or
/// `#Attachment-Complete`).
///
/// Fails closed unless `options.profile.allow_detached_cipher_reference == true`.
pub fn encrypt_detached_binary_with_type(
    plaintext: &[u8],
    cipher_reference_uri: &str,
    type_uri: Option<&str>,
    recipient: &XmlEncryptionRecipient,
    options: &XmlEncryptionOptions,
) -> Result<DetachedEncryptedBinaryResult, XmlSecurityError> {
    options.limits.validate()?;
    if !options.profile.allow_detached_cipher_reference {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_DETACHED_DISABLED",
        ));
    }
    if cipher_reference_uri.trim().is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_INVALID_CIPHER_REF",
        ));
    }
    let _permit = match options.admission_gate.as_ref() {
        Some(g) => Some(g.try_acquire()?),
        None => None,
    };
    validate_encrypt_algorithms(options)?;

    let mut cek = Zeroizing::new(vec![0u8; options.content_algorithm.key_len()]);
    SystemRandom::new().fill(&mut cek).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_SEC_RNG_FAILED",
        )
    })?;
    let cipher_payload = seal_aes_gcm(options.content_algorithm, &cek, plaintext)?;
    let wrapped = wrap_cek(
        &cek,
        options.content_algorithm,
        options.key_management_algorithm,
        recipient,
        &options.profile,
    )?;
    let xml = write_encrypted_data_xml(
        options.content_algorithm,
        options.key_management_algorithm,
        None,
        type_uri,
        recipient,
        options.include_recipient_certificate,
        &wrapped,
        CipherBody::Reference(cipher_reference_uri),
    )?;
    Ok(DetachedEncryptedBinaryResult::new(xml, cipher_payload))
}

/// Decrypts a detached binary AEAD payload (`IV[12] || Ciphertext || Tag[16]`) described by
/// an `<xenc:EncryptedData>` XML descriptor carrying `<xenc:CipherReference>`.
///
/// Fails closed unless `options.profile.allow_detached_cipher_reference == true`.
pub fn decrypt_detached_binary(
    cipher_payload: &[u8],
    encrypted_data_xml_utf8: &[u8],
    resolver: &dyn XmlDecryptionKeyResolver,
    options: &XmlDecryptionOptions,
) -> Result<DetachedDecryptedBinaryResult, XmlSecurityError> {
    let sink = options.audit_sink.as_deref();
    let started = XmlSecurityTelemetry::start_timer(sink.is_some());
    let res =
        decrypt_detached_binary_inner(cipher_payload, encrypted_data_xml_utf8, resolver, options);
    match &res {
        Ok(dec) => XmlSecurityTelemetry::record_success(
            "xmlenc",
            "decrypt-detached",
            Some(options.profile.name.as_str()),
            Some(dec.content_algorithm().uri()),
            Some(dec.security_tier()),
            None,
            None,
            started,
            sink,
            None,
        ),
        Err(err) => XmlSecurityTelemetry::record_failure(
            "xmlenc",
            "decrypt-detached",
            "decrypt",
            err.kind,
            err.code,
            Some(options.profile.name.as_str()),
            started,
            sink,
            None,
        ),
    }
    res
}

fn decrypt_detached_binary_inner(
    cipher_payload: &[u8],
    encrypted_data_xml_utf8: &[u8],
    resolver: &dyn XmlDecryptionKeyResolver,
    options: &XmlDecryptionOptions,
) -> Result<DetachedDecryptedBinaryResult, XmlSecurityError> {
    options.limits.validate()?;
    if !options.profile.allow_detached_cipher_reference {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_DETACHED_DISABLED",
        ));
    }
    let _permit = match options.admission_gate.as_ref() {
        Some(g) => Some(g.try_acquire()?),
        None => None,
    };
    let doc = parse_bounded_xml(encrypted_data_xml_utf8, &options.limits)?;
    let root = doc.root();
    if root.namespace_uri() != XMLENC_NS_URI || root.local_name() != "EncryptedData" {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::TargetNotFound,
            "CXML_SEC_TARGET_NOT_FOUND",
        ));
    }

    let mut aggregate_b64 = 0usize;
    let parsed = parse_encrypted_data(
        root,
        true,
        &options.profile,
        &options.limits,
        &mut aggregate_b64,
    )?;
    if parsed.cipher_value.is_some() || parsed.cipher_reference_uri.is_none() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_EXPECTED_CIPHER_REF",
        ));
    }
    let (key_id, cek) = unwrap_cek(&parsed, resolver, &options.profile)?;
    let plaintext = open_aes_gcm(parsed.content_alg, cek.as_slice(), cipher_payload)?;
    let mut out = ScrubbedBuf::with_capacity(plaintext.len());
    out.extend_from_slice(&plaintext);
    Ok(DetachedDecryptedBinaryResult::new(
        out,
        key_id,
        parsed.content_alg,
        parsed.km_alg,
    ))
}

enum CipherBody<'a> {
    Inline(&'a [u8]),
    Reference(&'a str),
}

struct WrappedKeyMaterial {
    wrapped_key: Zeroizing<Vec<u8>>,
    originator_pub: Option<Vec<u8>>,
    originator_curve: Option<EcCurve>,
}

struct ParsedEncryptedData {
    mode: XmlEncryptionMode,
    content_alg: XmlContentEncryptionAlgorithm,
    km_alg: XmlKeyManagementAlgorithm,
    wrapped_key: Zeroizing<Vec<u8>>,
    originator_pub: Option<Vec<u8>>,
    originator_curve: Option<EcCurve>,
    hint: XmlEncryptedKeyHint,
    cipher_value: Option<Vec<u8>>,
    cipher_reference_uri: Option<String>,
}

fn validate_encrypt_algorithms(options: &XmlEncryptionOptions) -> Result<(), XmlSecurityError> {
    if !options
        .profile
        .is_content_allowed(options.content_algorithm)
    {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_UNSUPPORTED_ENC_ALG",
        ));
    }
    if !options
        .profile
        .is_key_management_allowed(options.key_management_algorithm)
    {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_UNSUPPORTED_KM_ALG",
        ));
    }
    Ok(())
}

fn encrypt_selected_element(
    utf8_xml: &[u8],
    target: XmlElementView<'_>,
    mode: XmlEncryptionMode,
    recipient: &XmlEncryptionRecipient,
    options: &XmlEncryptionOptions,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    validate_encrypt_algorithms(options)?;
    match mode {
        XmlEncryptionMode::Element if !options.profile.allow_element_replacement => {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_SEC_MODE_DISALLOWED",
            ));
        }
        XmlEncryptionMode::Content if !options.profile.allow_content_replacement => {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_SEC_MODE_DISALLOWED",
            ));
        }
        _ => {}
    }

    let elem_start = target.raw_utf8_start_offset();
    let elem_end = elem_start.saturating_add(target.raw_utf8_length());

    let (plaintext, splice_start, splice_end, self_closing_close) = match mode {
        XmlEncryptionMode::Element => {
            let raw = utf8_xml.get(elem_start..elem_end).ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_SEC_MALFORMED_XML",
                )
            })?;
            let with_ns = inject_missing_ancestor_ns(raw, target)?;
            (with_ns, elem_start, elem_end, None)
        }
        XmlEncryptionMode::Content => {
            if target.is_empty_element() {
                let raw_tag = target.raw_utf8_slice();
                let slash_pos = raw_tag
                    .windows(2)
                    .rposition(|w| w == b"/>")
                    .ok_or_else(|| {
                        XmlSecurityError::new(
                            XmlSecurityFailureKind::InvalidInput,
                            "CXML_SEC_MALFORMED_XML",
                        )
                    })?;
                let open_end = elem_start.saturating_add(slash_pos);
                (
                    Zeroizing::new(Vec::new()),
                    open_end,
                    elem_end,
                    Some(target.qname().to_owned()),
                )
            } else {
                let content_start = target.start_tag_end_offset();
                let tail = utf8_xml.get(content_start..elem_end).ok_or_else(|| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::InvalidInput,
                        "CXML_SEC_MALFORMED_XML",
                    )
                })?;
                let close_rel = tail.iter().rposition(|&b| b == b'<').ok_or_else(|| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::InvalidInput,
                        "CXML_SEC_MALFORMED_XML",
                    )
                })?;
                let content_end = content_start.saturating_add(close_rel);
                let slice = utf8_xml.get(content_start..content_end).unwrap_or(&[]);
                (
                    Zeroizing::new(slice.to_vec()),
                    content_start,
                    content_end,
                    None,
                )
            }
        }
    };

    let mut cek = Zeroizing::new(vec![0u8; options.content_algorithm.key_len()]);
    SystemRandom::new().fill(&mut cek).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_SEC_RNG_FAILED",
        )
    })?;
    let wire_cipher = seal_aes_gcm(options.content_algorithm, &cek, &plaintext)?;
    let wrapped = wrap_cek(
        &cek,
        options.content_algorithm,
        options.key_management_algorithm,
        recipient,
        &options.profile,
    )?;
    let enc_xml = write_encrypted_data_xml(
        options.content_algorithm,
        options.key_management_algorithm,
        Some(mode),
        None,
        recipient,
        options.include_recipient_certificate,
        &wrapped,
        CipherBody::Inline(wire_cipher.as_slice()),
    )?;

    let mut out = ScrubbedBuf::with_capacity(utf8_xml.len().saturating_add(enc_xml.len()));
    out.extend_from_slice(utf8_xml.get(..splice_start).unwrap_or(&[]));
    if let Some(qname) = self_closing_close {
        out.extend_from_slice(b">");
        out.extend_from_slice(enc_xml.as_slice());
        out.extend_from_slice(b"</");
        out.extend_from_slice(qname.as_bytes());
        out.extend_from_slice(b">");
    } else {
        out.extend_from_slice(enc_xml.as_slice());
    }
    out.extend_from_slice(utf8_xml.get(splice_end..).unwrap_or(&[]));
    Ok(out)
}

fn inject_missing_ancestor_ns(
    raw_elem: &[u8],
    elem: XmlElementView<'_>,
) -> Result<Zeroizing<Vec<u8>>, XmlSecurityError> {
    let mut local_decls = Vec::new();
    for ns in elem.namespace_decls() {
        local_decls.push(ns.prefix().to_owned());
    }
    let mut missing = Vec::new();
    for (prefix, uri) in elem.in_scope_namespaces() {
        if prefix == "xml" || local_decls.iter().any(|p| p == prefix) {
            continue;
        }
        missing.push((prefix, uri));
    }
    if missing.is_empty() {
        return Ok(Zeroizing::new(raw_elem.to_vec()));
    }
    let name_end = raw_elem
        .iter()
        .enumerate()
        .skip(1)
        .find(|&(_, &b)| matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/'))
        .map_or(raw_elem.len(), |(i, _)| i);

    let mut buf = Zeroizing::new(Vec::with_capacity(raw_elem.len().saturating_add(128)));
    buf.extend_from_slice(raw_elem.get(..name_end).unwrap_or(&[]));
    for (prefix, uri) in missing {
        if prefix.is_empty() {
            buf.extend_from_slice(b" xmlns=\"");
        } else {
            buf.extend_from_slice(b" xmlns:");
            buf.extend_from_slice(prefix.as_bytes());
            buf.extend_from_slice(b"=\"");
        }
        for b in uri.bytes() {
            match b {
                b'&' => buf.extend_from_slice(b"&amp;"),
                b'"' => buf.extend_from_slice(b"&quot;"),
                b'<' => buf.extend_from_slice(b"&lt;"),
                _ => buf.push(b),
            }
        }
        buf.push(b'"');
    }
    buf.extend_from_slice(raw_elem.get(name_end..).unwrap_or(&[]));
    Ok(buf)
}

fn seal_aes_gcm(
    alg: XmlContentEncryptionAlgorithm,
    cek: &[u8],
    plaintext: &[u8],
) -> Result<ScrubbedBuf, XmlSecurityError> {
    let aead_alg = match alg {
        XmlContentEncryptionAlgorithm::Aes256Gcm => &AES_256_GCM,
        XmlContentEncryptionAlgorithm::Aes128Gcm => &AES_128_GCM,
    };
    let unbound = UnboundKey::new(aead_alg, cek).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_SEC_INVALID_CEK",
        )
    })?;
    let key = LessSafeKey::new(unbound);
    let mut nonce_bytes = [0u8; GCM_NONCE_LEN];
    SystemRandom::new().fill(&mut nonce_bytes).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_SEC_RNG_FAILED",
        )
    })?;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let mut in_out = Zeroizing::new(plaintext.to_vec());
    key.seal_in_place_append_tag(nonce, Aad::empty(), &mut *in_out)
        .map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_ENCRYPT_FAILED",
            )
        })?;
    let mut out = ScrubbedBuf::with_capacity(GCM_NONCE_LEN.saturating_add(in_out.len()));
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&in_out);
    Ok(out)
}

fn open_aes_gcm(
    alg: XmlContentEncryptionAlgorithm,
    cek: &[u8],
    wire_payload: &[u8],
) -> Result<Zeroizing<Vec<u8>>, XmlSecurityError> {
    if wire_payload.len() < GCM_NONCE_LEN.saturating_add(GCM_TAG_LEN) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_SEC_DECRYPTION_FAILED",
        ));
    }
    let aead_alg = match alg {
        XmlContentEncryptionAlgorithm::Aes256Gcm => &AES_256_GCM,
        XmlContentEncryptionAlgorithm::Aes128Gcm => &AES_128_GCM,
    };
    let nonce_slice = wire_payload.get(..GCM_NONCE_LEN).unwrap_or(&[]);
    let mut nonce_bytes = [0u8; GCM_NONCE_LEN];
    nonce_bytes.copy_from_slice(nonce_slice);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    let ct_and_tag = wire_payload.get(GCM_NONCE_LEN..).unwrap_or(&[]);

    let unbound = UnboundKey::new(aead_alg, cek).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_SEC_DECRYPTION_FAILED",
        )
    })?;
    let key = LessSafeKey::new(unbound);
    let mut buf = Zeroizing::new(ct_and_tag.to_vec());
    let plain = key
        .open_in_place(nonce, Aad::empty(), &mut buf)
        .map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_DECRYPTION_FAILED",
            )
        })?;
    let plain_len = plain.len();
    buf.truncate(plain_len);
    Ok(buf)
}

fn wrap_cek(
    cek: &[u8],
    content_alg: XmlContentEncryptionAlgorithm,
    km_alg: XmlKeyManagementAlgorithm,
    recipient: &XmlEncryptionRecipient,
    profile: &XmlEncryptionProfile,
) -> Result<WrappedKeyMaterial, XmlSecurityError> {
    match (
        &recipient.key,
        km_alg.is_key_agreement(),
        km_alg.is_key_encapsulation(),
    ) {
        (
            RecipientPublicKey::Rsa {
                spki_der,
                modulus_bits,
            },
            false,
            false,
        ) => {
            if *modulus_bits < profile.minimum_rsa_key_size_bits {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_SEC_RSA_KEY_TOO_SMALL",
                ));
            }
            let Some(oaep_alg) = km_alg.oaep_algorithm() else {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_SEC_UNSUPPORTED_KM_ALG",
                ));
            };
            let pub_key = PublicEncryptingKey::from_der(spki_der).map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_SEC_INVALID_SPKI",
                )
            })?;
            let oaep_pub = OaepPublicEncryptingKey::new(pub_key).map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_SEC_UNSUPPORTED_PROVIDER_KEYMGMT",
                )
            })?;
            let mut out = Zeroizing::new(vec![0u8; oaep_pub.ciphertext_size()]);
            let ct = oaep_pub
                .encrypt(oaep_alg, cek, &mut out, None)
                .map_err(|_| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::AuthenticationFailed,
                        "CXML_SEC_KEY_WRAP_FAILED",
                    )
                })?;
            let len = ct.len();
            out.truncate(len);
            Ok(WrappedKeyMaterial {
                wrapped_key: out,
                originator_pub: None,
                originator_curve: None,
            })
        }
        (
            RecipientPublicKey::Ecdh {
                curve,
                uncompressed_point,
            },
            true,
            false,
        ) => {
            if !profile.is_ec_curve_allowed(*curve) {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_SEC_KEY_CURVE_MISMATCH",
                ));
            }
            let ecdh_alg = ecdh_algorithm(*curve);
            let eph = EcdhPrivateKey::generate(ecdh_alg).map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedProvider,
                    "CXML_SEC_ECDH_GEN_FAILED",
                )
            })?;
            let orig_pub = eph.compute_public_key().map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedProvider,
                    "CXML_SEC_ECDH_PUB_FAILED",
                )
            })?;
            let orig_bytes = orig_pub.as_ref().to_vec();
            let peer = UnparsedPublicKey::new(ecdh_alg, uncompressed_point.as_slice());

            let kek = agreement::agree(
                &eph,
                peer,
                XmlSecurityError::new(
                    XmlSecurityFailureKind::AuthenticationFailed,
                    "CXML_SEC_ECDH_AGREE_FAILED",
                ),
                |shared| derive_kek_hkdf(km_alg, shared),
            )?;
            let wrapped = aes_kw_wrap(km_alg, &kek, cek)?;
            Ok(WrappedKeyMaterial {
                wrapped_key: wrapped,
                originator_pub: Some(orig_bytes),
                originator_curve: Some(*curve),
            })
        }
        (
            RecipientPublicKey::MlKem {
                variant,
                encapsulation_key,
            },
            false,
            true,
        ) => {
            if km_alg.ml_kem_variant() != Some(*variant) {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_SEC_KEY_ALG_MISMATCH",
                ));
            }
            let Some(hkdf_alg) = km_alg.hkdf_algorithm() else {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_SEC_UNSUPPORTED_KM_ALG",
                ));
            };
            let (kem_ct, shared) = crate::pqc::ml_kem_encapsulate(*variant, encapsulation_key)?;
            let kek =
                crate::pqc::derive_ml_kem_kek(hkdf_alg, &shared, km_alg.uri(), content_alg.uri())?;
            let wrapped_cek = aes_kw_wrap(km_alg, &kek, cek)?;
            let mut combined = Zeroizing::new(Vec::with_capacity(
                kem_ct.len().saturating_add(wrapped_cek.len()),
            ));
            combined.extend_from_slice(&kem_ct);
            combined.extend_from_slice(&wrapped_cek);
            Ok(WrappedKeyMaterial {
                wrapped_key: combined,
                originator_pub: None,
                originator_curve: None,
            })
        }
        _ => Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_KEY_ALG_MISMATCH",
        )),
    }
}

fn unwrap_cek(
    parsed: &ParsedEncryptedData,
    resolver: &dyn XmlDecryptionKeyResolver,
    profile: &XmlEncryptionProfile,
) -> Result<(String, Zeroizing<Vec<u8>>), XmlSecurityError> {
    if parsed.km_alg.is_key_encapsulation() {
        if !crate::pqc::pq_backend_supported() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedProvider,
                "CXML_SEC_UNSUPPORTED_PROVIDER_MLKEM",
            ));
        }
        let Some(variant) = parsed.km_alg.ml_kem_variant() else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_KM_ALG",
            ));
        };
        let Some(hkdf_alg) = parsed.km_alg.hkdf_algorithm() else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_KM_ALG",
            ));
        };
        let ct_len = variant.ciphertext_len();
        let expected_wrapped_len = parsed.content_alg.key_len().saturating_add(8);
        if parsed.wrapped_key.len() != ct_len.saturating_add(expected_wrapped_len) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_DECRYPTION_FAILED",
            ));
        }
        let kem_ct = parsed.wrapped_key.get(..ct_len).unwrap_or(&[]);
        let wrapped_cek = parsed.wrapped_key.get(ct_len..).unwrap_or(&[]);
        let Some((key_id, key_pair)) = resolver.resolve_ml_kem_private_key(&parsed.hint) else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_DECRYPTION_FAILED",
            ));
        };
        if key_pair.variant() != variant {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_DECRYPTION_FAILED",
            ));
        }
        let shared = key_pair.decapsulate(kem_ct)?;
        let kek = crate::pqc::derive_ml_kem_kek(
            hkdf_alg,
            &shared,
            parsed.km_alg.uri(),
            parsed.content_alg.uri(),
        )?;
        let cek = aes_kw_unwrap(parsed.km_alg, &kek, wrapped_cek)?;
        if cek.len() != parsed.content_alg.key_len() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_DECRYPTION_FAILED",
            ));
        }
        return Ok((key_id, cek));
    }
    if !parsed.km_alg.is_key_agreement() {
        let Some((key_id, priv_key)) = resolver.resolve_rsa_private_key(&parsed.hint) else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_DECRYPTION_FAILED",
            ));
        };
        if priv_key.key_size_bits() < profile.minimum_rsa_key_size_bits {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_RSA_KEY_TOO_SMALL",
            ));
        }
        let Some(oaep_alg) = parsed.km_alg.oaep_algorithm() else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_KM_ALG",
            ));
        };
        let oaep_priv = OaepPrivateDecryptingKey::new((*priv_key).clone()).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_DECRYPTION_FAILED",
            )
        })?;
        let mut plain = Zeroizing::new(vec![0u8; oaep_priv.min_output_size()]);
        let cek_slice = oaep_priv
            .decrypt(oaep_alg, &parsed.wrapped_key, &mut plain, None)
            .map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::AuthenticationFailed,
                    "CXML_SEC_DECRYPTION_FAILED",
                )
            })?;
        let len = cek_slice.len();
        if len != parsed.content_alg.key_len() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_DECRYPTION_FAILED",
            ));
        }
        plain.truncate(len);
        Ok((key_id, plain))
    } else {
        let Some(orig_curve) = parsed.originator_curve else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_MISSING_ORIGINATOR_KEY",
            ));
        };
        if !profile.is_ec_curve_allowed(orig_curve) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_KEY_CURVE_MISMATCH",
            ));
        }
        let Some(ref orig_pub) = parsed.originator_pub else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_MISSING_ORIGINATOR_KEY",
            ));
        };
        let Some((key_id, rec_curve, rec_priv)) = resolver.resolve_ecdh_private_key(&parsed.hint)
        else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_DECRYPTION_FAILED",
            ));
        };
        if rec_curve != orig_curve {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_DECRYPTION_FAILED",
            ));
        }
        let peer = UnparsedPublicKey::new(ecdh_algorithm(orig_curve), orig_pub.as_slice());
        let kek = agreement::agree(
            &rec_priv,
            peer,
            XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_DECRYPTION_FAILED",
            ),
            |shared| derive_kek_hkdf(parsed.km_alg, shared),
        )?;
        let cek = aes_kw_unwrap(parsed.km_alg, &kek, &parsed.wrapped_key)?;
        if cek.len() != parsed.content_alg.key_len() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_SEC_DECRYPTION_FAILED",
            ));
        }
        Ok((key_id, cek))
    }
}

fn derive_kek_hkdf(
    km_alg: XmlKeyManagementAlgorithm,
    shared_secret: &[u8],
) -> Result<Zeroizing<Vec<u8>>, XmlSecurityError> {
    let (Some(hkdf_alg), Some(kw_uri), Some(kek_len)) = (
        km_alg.hkdf_algorithm(),
        km_alg.key_wrap_uri(),
        km_alg.key_wrap_kek_bytes(),
    ) else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_UNSUPPORTED_KM_ALG",
        ));
    };
    let prk = Salt::new(hkdf_alg, &[]).extract(shared_secret);
    let info = [kw_uri.as_bytes()];
    let okm = prk.expand(&info, KekLen(kek_len)).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_SEC_HKDF_FAILED",
        )
    })?;
    let mut kek = Zeroizing::new(vec![0u8; kek_len]);
    okm.fill(&mut kek).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_SEC_HKDF_FAILED",
        )
    })?;
    Ok(kek)
}

fn aes_kw_wrap(
    km_alg: XmlKeyManagementAlgorithm,
    kek_bytes: &[u8],
    cek: &[u8],
) -> Result<Zeroizing<Vec<u8>>, XmlSecurityError> {
    let Some(cipher) = km_alg.aes_kw_cipher() else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_UNSUPPORTED_KM_ALG",
        ));
    };
    let kek = AesKek::new(cipher, kek_bytes).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_SEC_KEY_WRAP_FAILED",
        )
    })?;
    let mut out = Zeroizing::new(vec![0u8; cek.len().saturating_add(8)]);
    let wrapped = kek.wrap(cek, &mut out).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_SEC_KEY_WRAP_FAILED",
        )
    })?;
    let len = wrapped.len();
    out.truncate(len);
    Ok(out)
}

fn aes_kw_unwrap(
    km_alg: XmlKeyManagementAlgorithm,
    kek_bytes: &[u8],
    wrapped: &[u8],
) -> Result<Zeroizing<Vec<u8>>, XmlSecurityError> {
    let Some(cipher) = km_alg.aes_kw_cipher() else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_UNSUPPORTED_KM_ALG",
        ));
    };
    if wrapped.len() < 24 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_SEC_DECRYPTION_FAILED",
        ));
    }
    let kek = AesKek::new(cipher, kek_bytes).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_SEC_DECRYPTION_FAILED",
        )
    })?;
    let mut out = Zeroizing::new(vec![0u8; wrapped.len().saturating_sub(8)]);
    let plain = kek.unwrap(wrapped, &mut out).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::AuthenticationFailed,
            "CXML_SEC_DECRYPTION_FAILED",
        )
    })?;
    let len = plain.len();
    out.truncate(len);
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn write_encrypted_data_xml(
    content_alg: XmlContentEncryptionAlgorithm,
    km_alg: XmlKeyManagementAlgorithm,
    mode: Option<XmlEncryptionMode>,
    type_uri_override: Option<&str>,
    recipient: &XmlEncryptionRecipient,
    include_cert: bool,
    wrapped: &WrappedKeyMaterial,
    body: CipherBody<'_>,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    w.write_start_element("xenc:EncryptedData")?;
    w.write_namespace_decl(Some("xenc"), XMLENC_NS_URI)?;
    if let Some(m) = mode {
        w.write_attribute("Type", m.type_uri())?;
    } else if let Some(t) = type_uri_override {
        w.write_attribute("Type", t)?;
    }

    w.write_start_element("xenc:EncryptionMethod")?;
    w.write_attribute("Algorithm", content_alg.uri())?;
    w.write_end_element()?;

    w.write_start_element("ds:KeyInfo")?;
    w.write_namespace_decl(Some("ds"), XMLDSIG_NS_URI)?;
    w.write_start_element("xenc:EncryptedKey")?;

    let emit_cert = include_cert && recipient.certificate_der.is_some();
    let emit_name = recipient
        .key_name
        .as_deref()
        .is_some_and(|n| !n.trim().is_empty());

    if km_alg.is_key_encapsulation() {
        let Some(hkdf_digest) = km_alg.hkdf_digest_uri() else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_KM_ALG",
            ));
        };
        w.write_start_element("xenc:EncryptionMethod")?;
        w.write_attribute("Algorithm", km_alg.uri())?;
        w.write_start_element("xenc11:KeyDerivationMethod")?;
        w.write_namespace_decl(Some("xenc11"), XMLENC11_NS_URI)?;
        w.write_attribute("Algorithm", crate::xmlenc_profile::HKDF_URI)?;
        w.write_start_element("ds:DigestMethod")?;
        w.write_attribute("Algorithm", hkdf_digest)?;
        w.write_end_element()?;
        w.write_end_element()?;
        w.write_end_element()?;

        if emit_name || emit_cert {
            w.write_start_element("ds:KeyInfo")?;
            write_key_hint_children(&mut w, recipient, emit_name, emit_cert)?;
            w.write_end_element()?;
        }
    } else if km_alg.is_key_agreement() {
        let (Some(kw_uri), Some(hkdf_digest), Some(curve), Some(orig_pub)) = (
            km_alg.key_wrap_uri(),
            km_alg.hkdf_digest_uri(),
            wrapped.originator_curve,
            wrapped.originator_pub.as_deref(),
        ) else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_KM_ALG",
            ));
        };
        w.write_start_element("xenc:EncryptionMethod")?;
        w.write_attribute("Algorithm", kw_uri)?;
        w.write_end_element()?;

        w.write_start_element("ds:KeyInfo")?;
        w.write_start_element("xenc:AgreementMethod")?;
        w.write_attribute("Algorithm", km_alg.uri())?;

        w.write_start_element("xenc11:KeyDerivationMethod")?;
        w.write_namespace_decl(Some("xenc11"), XMLENC11_NS_URI)?;
        w.write_attribute("Algorithm", crate::xmlenc_profile::HKDF_URI)?;
        w.write_start_element("ds:DigestMethod")?;
        w.write_attribute("Algorithm", hkdf_digest)?;
        w.write_end_element()?;
        w.write_end_element()?;

        w.write_start_element("xenc:OriginatorKeyInfo")?;
        w.write_start_element("ds:KeyValue")?;
        w.write_start_element("dsig11:ECKeyValue")?;
        w.write_namespace_decl(Some("dsig11"), XMLDSIG11_NS_URI)?;
        w.write_start_element("dsig11:NamedCurve")?;
        w.write_attribute("URI", curve_oid_uri(curve))?;
        w.write_end_element()?;
        w.write_start_element("dsig11:PublicKey")?;
        w.write_text(&BASE64_STD.encode(orig_pub))?;
        w.write_end_element()?;
        w.write_end_element()?;
        w.write_end_element()?;
        w.write_end_element()?;

        if emit_name || emit_cert {
            w.write_start_element("xenc:RecipientKeyInfo")?;
            write_key_hint_children(&mut w, recipient, emit_name, emit_cert)?;
            w.write_end_element()?;
        }

        w.write_end_element()?; // AgreementMethod
        w.write_end_element()?; // ds:KeyInfo
    } else {
        let (Some(digest_uri), Some(mgf_uri)) = (km_alg.oaep_digest_uri(), km_alg.oaep_mgf_uri())
        else {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_KM_ALG",
            ));
        };
        w.write_start_element("xenc:EncryptionMethod")?;
        w.write_attribute("Algorithm", km_alg.uri())?;
        w.write_start_element("ds:DigestMethod")?;
        w.write_attribute("Algorithm", digest_uri)?;
        w.write_end_element()?;
        w.write_start_element("xenc11:MGF")?;
        w.write_namespace_decl(Some("xenc11"), XMLENC11_NS_URI)?;
        w.write_attribute("Algorithm", mgf_uri)?;
        w.write_end_element()?;
        w.write_end_element()?;

        if emit_name || emit_cert {
            w.write_start_element("ds:KeyInfo")?;
            write_key_hint_children(&mut w, recipient, emit_name, emit_cert)?;
            w.write_end_element()?;
        }
    }

    w.write_start_element("xenc:CipherData")?;
    w.write_start_element("xenc:CipherValue")?;
    w.write_text(&BASE64_STD.encode(wrapped.wrapped_key.as_slice()))?;
    w.write_end_element()?;
    w.write_end_element()?;

    w.write_end_element()?; // xenc:EncryptedKey
    w.write_end_element()?; // ds:KeyInfo

    w.write_start_element("xenc:CipherData")?;
    match body {
        CipherBody::Inline(ct) => {
            w.write_start_element("xenc:CipherValue")?;
            w.write_text(&BASE64_STD.encode(ct))?;
            w.write_end_element()?;
        }
        CipherBody::Reference(uri) => {
            w.write_start_element("xenc:CipherReference")?;
            w.write_attribute("URI", uri)?;
            w.write_end_element()?;
        }
    }
    w.write_end_element()?; // xenc:CipherData
    w.write_end_element()?; // xenc:EncryptedData
    w.finish().map_err(XmlSecurityError::from)
}

fn write_key_hint_children(
    w: &mut Utf8XmlWriter,
    recipient: &XmlEncryptionRecipient,
    emit_name: bool,
    emit_cert: bool,
) -> Result<(), XmlSecurityError> {
    if emit_name && let Some(ref name) = recipient.key_name {
        w.write_start_element("ds:KeyName")?;
        w.write_text(name)?;
        w.write_end_element()?;
    }
    if emit_cert && let Some(ref cert) = recipient.certificate_der {
        w.write_start_element("ds:X509Data")?;
        w.write_start_element("ds:X509Certificate")?;
        w.write_text(&BASE64_STD.encode(cert))?;
        w.write_end_element()?;
        w.write_end_element()?;
    }
    Ok(())
}

fn parse_encrypted_data(
    el: XmlElementView<'_>,
    expect_detached: bool,
    profile: &XmlEncryptionProfile,
    limits: &XmlSecurityLimits,
    aggregate_b64: &mut usize,
) -> Result<ParsedEncryptedData, XmlSecurityError> {
    let mode = match el.attribute("Type", "") {
        Some(_) if expect_detached => XmlEncryptionMode::Element,
        Some(t) => XmlEncryptionMode::from_type_uri(t)?,
        None => XmlEncryptionMode::Element,
    };

    let enc_method = el
        .first_child_element("EncryptionMethod", XMLENC_NS_URI)
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_MISSING_ENC_METHOD",
            )
        })?;
    let content_uri = enc_method.attribute("Algorithm", "").ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_MISSING_ENC_METHOD",
        )
    })?;
    let content_alg = XmlContentEncryptionAlgorithm::from_uri(content_uri)?;
    if !profile.is_content_allowed(content_alg) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_UNSUPPORTED_ENC_ALG",
        ));
    }

    let key_info = el
        .first_child_element("KeyInfo", XMLDSIG_NS_URI)
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_MISSING_KEY_INFO",
            )
        })?;
    let enc_key = key_info
        .first_child_element("EncryptedKey", XMLENC_NS_URI)
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_MISSING_ENC_KEY",
            )
        })?;
    let km_method = enc_key
        .first_child_element("EncryptionMethod", XMLENC_NS_URI)
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_MISSING_KM_METHOD",
            )
        })?;
    let km_uri = km_method.attribute("Algorithm", "").unwrap_or("");

    let mut hint = XmlEncryptedKeyHint::default();
    let mut originator_pub = None;
    let mut originator_curve = None;

    let km_alg = if let Some(inner_ki) = enc_key.first_child_element("KeyInfo", XMLDSIG_NS_URI)
        && let Some(agree) = inner_ki.first_child_element("AgreementMethod", XMLENC_NS_URI)
    {
        let agree_uri = agree.attribute("Algorithm", "").unwrap_or("");
        let kdm = agree
            .first_child_element("KeyDerivationMethod", XMLENC11_NS_URI)
            .ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_SEC_MISSING_KDF",
                )
            })?;
        let kdf_uri = kdm.attribute("Algorithm", "").unwrap_or("");
        let kdf_digest = kdm
            .first_child_element("DigestMethod", XMLDSIG_NS_URI)
            .and_then(|d| d.attribute("Algorithm", ""))
            .unwrap_or("");
        let alg = XmlKeyManagementAlgorithm::from_key_agreement_uris(
            agree_uri, kdf_uri, kdf_digest, km_uri,
        )?;
        let orig_ki = agree
            .first_child_element("OriginatorKeyInfo", XMLENC_NS_URI)
            .ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_SEC_MISSING_ORIGINATOR_KEY",
                )
            })?;
        let kv = orig_ki
            .first_child_element("KeyValue", XMLDSIG_NS_URI)
            .ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_SEC_MISSING_ORIGINATOR_KEY",
                )
            })?;
        let eckv = kv
            .first_child_element("ECKeyValue", XMLDSIG11_NS_URI)
            .ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_SEC_MISSING_ORIGINATOR_KEY",
                )
            })?;
        let curve_uri = eckv
            .first_child_element("NamedCurve", XMLDSIG11_NS_URI)
            .and_then(|c| c.attribute("URI", ""))
            .unwrap_or("");
        originator_curve = Some(curve_from_oid_uri(curve_uri)?);
        let pub_b64 = eckv
            .first_child_element("PublicKey", XMLDSIG11_NS_URI)
            .ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_SEC_MISSING_ORIGINATOR_KEY",
                )
            })?
            .inner_text();
        originator_pub = Some(decode_b64_bounded(pub_b64.as_str(), limits, aggregate_b64)?);

        if let Some(rec_ki) = agree.first_child_element("RecipientKeyInfo", XMLENC_NS_URI) {
            hint = extract_key_hint(rec_ki, limits, aggregate_b64)?;
        }
        alg
    } else if crate::pqc::MlKemVariant::from_uri(km_uri).is_some() {
        if km_method
            .first_child_element("DigestMethod", XMLDSIG_NS_URI)
            .is_some()
            || km_method
                .first_child_element("MGF", XMLENC11_NS_URI)
                .is_some()
        {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_SEC_INVALID_MLKEM_PARAMS",
            ));
        }
        let kdm = km_method
            .first_child_element("KeyDerivationMethod", XMLENC11_NS_URI)
            .ok_or_else(|| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_SEC_MISSING_KDF",
                )
            })?;
        let kdf_uri = kdm.attribute("Algorithm", "").unwrap_or("");
        let kdf_digest = kdm
            .first_child_element("DigestMethod", XMLDSIG_NS_URI)
            .and_then(|d| d.attribute("Algorithm", ""))
            .unwrap_or("");
        let alg = XmlKeyManagementAlgorithm::from_ml_kem_uris(km_uri, kdf_uri, kdf_digest)?;
        if let Some(inner_ki) = enc_key.first_child_element("KeyInfo", XMLDSIG_NS_URI) {
            hint = extract_key_hint(inner_ki, limits, aggregate_b64)?;
        }
        alg
    } else {
        let digest_uri = km_method
            .first_child_element("DigestMethod", XMLDSIG_NS_URI)
            .and_then(|d| d.attribute("Algorithm", ""))
            .unwrap_or("");
        let mgf_uri = km_method
            .first_child_element("MGF", XMLENC11_NS_URI)
            .and_then(|m| m.attribute("Algorithm", ""))
            .unwrap_or("");
        let alg = XmlKeyManagementAlgorithm::from_rsa_oaep_uris(km_uri, digest_uri, mgf_uri)?;
        if let Some(inner_ki) = enc_key.first_child_element("KeyInfo", XMLDSIG_NS_URI) {
            hint = extract_key_hint(inner_ki, limits, aggregate_b64)?;
        }
        alg
    };

    if !profile.is_key_management_allowed(km_alg) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_SEC_UNSUPPORTED_KM_ALG",
        ));
    }

    let ek_cd = enc_key
        .first_child_element("CipherData", XMLENC_NS_URI)
        .and_then(|c| c.first_child_element("CipherValue", XMLENC_NS_URI))
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_MISSING_CIPHER_VALUE",
            )
        })?;
    let wrapped_key = Zeroizing::new(decode_b64_bounded(
        ek_cd.inner_text().as_str(),
        limits,
        aggregate_b64,
    )?);

    let outer_cd = el
        .first_child_element("CipherData", XMLENC_NS_URI)
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_MISSING_CIPHER_DATA",
            )
        })?;
    let cv_el = outer_cd.first_child_element("CipherValue", XMLENC_NS_URI);
    let cr_el = outer_cd.first_child_element("CipherReference", XMLENC_NS_URI);

    let (cipher_value, cipher_reference_uri) = match (cv_el, cr_el, expect_detached) {
        (Some(cv), None, false) => (
            Some(decode_b64_bounded(
                cv.inner_text().as_str(),
                limits,
                aggregate_b64,
            )?),
            None,
        ),
        (None, Some(cr), true) => {
            let uri = cr.attribute("URI", "").unwrap_or("").trim();
            if uri.is_empty() {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_SEC_INVALID_CIPHER_REF",
                ));
            }
            (None, Some(uri.to_owned()))
        }
        (None, Some(_), false) => {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_SEC_DETACHED_NOT_ALLOWED",
            ));
        }
        _ => {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_SEC_INVALID_CIPHER_DATA",
            ));
        }
    };

    Ok(ParsedEncryptedData {
        mode,
        content_alg,
        km_alg,
        wrapped_key,
        originator_pub,
        originator_curve,
        hint,
        cipher_value,
        cipher_reference_uri,
    })
}

fn extract_key_hint(
    ki: XmlElementView<'_>,
    limits: &XmlSecurityLimits,
    aggregate_b64: &mut usize,
) -> Result<XmlEncryptedKeyHint, XmlSecurityError> {
    let key_name = ki
        .first_child_element("KeyName", XMLDSIG_NS_URI)
        .map(|e| e.inner_text().as_str().trim().to_owned())
        .filter(|s| !s.is_empty());
    let mut cert_count = 0usize;
    let mut raw_cert = None;
    for xdata in ki.child_elements() {
        if xdata.namespace_uri() == XMLDSIG_NS_URI && xdata.local_name() == "X509Data" {
            for cert_el in xdata.child_elements() {
                if cert_el.namespace_uri() == XMLDSIG_NS_URI
                    && cert_el.local_name() == "X509Certificate"
                {
                    cert_count = cert_count.saturating_add(1);
                    if cert_count > limits.max_certificates_in_key_info {
                        return Err(XmlSecurityError::new(
                            XmlSecurityFailureKind::LimitExceeded,
                            "CXML_SEC_LIMIT_CERTS",
                        ));
                    }
                    let der =
                        decode_b64_bounded(cert_el.inner_text().as_str(), limits, aggregate_b64)?;
                    if raw_cert.is_none() {
                        raw_cert = Some(der);
                    }
                }
            }
        }
    }
    Ok(XmlEncryptedKeyHint {
        key_name,
        raw_certificate_der: raw_cert,
    })
}

fn decode_b64_bounded(
    raw: &str,
    limits: &XmlSecurityLimits,
    aggregate_b64: &mut usize,
) -> Result<Vec<u8>, XmlSecurityError> {
    let mut remaining = limits
        .max_decoded_base64_bytes
        .saturating_sub(*aggregate_b64);
    let decoded =
        corexml_core::decode_strict_base64_budgeted(raw, &mut remaining, true).map_err(|err| {
            match err.kind {
                corexml_core::XmlProcessingFailureKind::MaxSizeExceeded => XmlSecurityError::new(
                    XmlSecurityFailureKind::LimitExceeded,
                    "CXML_SEC_LIMIT_BASE64",
                ),
                _ => XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_SEC_INVALID_BASE64",
                ),
            }
        })?;
    *aggregate_b64 = limits.max_decoded_base64_bytes.saturating_sub(remaining);
    Ok(decoded.as_slice().to_vec())
}

fn parse_bounded_xml(
    utf8_xml: &[u8],
    limits: &XmlSecurityLimits,
) -> Result<XmlDocument, XmlSecurityError> {
    if utf8_xml.len() > limits.max_input_bytes {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_INPUT_BYTES",
        ));
    }
    let opts = XmlDocumentOptions {
        reader_options: Utf8XmlReaderOptions {
            max_depth: limits.max_depth,
            max_document_bytes: limits.max_input_bytes,
            max_attributes_per_element: limits.max_attributes_per_element,
            max_namespace_declarations: limits.max_namespace_bindings,
            allow_dtd: false,
            ..Utf8XmlReaderOptions::default()
        },
        max_document_bytes: limits.max_input_bytes,
        ..XmlDocumentOptions::default()
    };
    XmlDocument::parse(utf8_xml, opts).map_err(XmlSecurityError::from)
}

fn validate_post_auth_plaintext(
    plaintext: &[u8],
    mode: XmlEncryptionMode,
    enc_depth: usize,
    enc_start: usize,
    parent_ns: &[(String, String)],
    limits: &XmlSecurityLimits,
) -> Result<(), XmlSecurityError> {
    let base_depth = enc_depth.saturating_sub(1);
    let remaining_depth = limits.max_depth.saturating_sub(base_depth);
    if remaining_depth == 0 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_DEPTH",
        ));
    }
    let inner_opts = XmlDocumentOptions {
        reader_options: Utf8XmlReaderOptions {
            max_depth: remaining_depth,
            max_document_bytes: limits.max_input_bytes,
            max_attributes_per_element: limits.max_attributes_per_element,
            max_namespace_declarations: limits.max_namespace_bindings,
            allow_dtd: false,
            ..Utf8XmlReaderOptions::default()
        },
        max_document_bytes: limits.max_input_bytes,
        ..XmlDocumentOptions::default()
    };
    match mode {
        XmlEncryptionMode::Element => {
            if plaintext.is_empty() {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_SEC_MALFORMED_DECRYPTED_XML",
                ));
            }
            if (enc_depth > 1 || enc_start > 0)
                && let Ok(text) = std::str::from_utf8(plaintext)
                && (text.starts_with('\u{FEFF}') || text.trim_start().starts_with("<?xml"))
            {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_SEC_MALFORMED_DECRYPTED_XML",
                ));
            }
            XmlDocument::parse(plaintext, inner_opts).map_err(XmlSecurityError::from)?;
            Ok(())
        }
        XmlEncryptionMode::Content => {
            let mut wrapped = Vec::with_capacity(plaintext.len().saturating_add(128));
            wrapped.extend_from_slice(b"<__corexml_frag");
            for (prefix, uri) in parent_ns {
                if prefix == "xml" {
                    continue;
                }
                if prefix.is_empty() {
                    wrapped.extend_from_slice(b" xmlns=\"");
                } else {
                    wrapped.extend_from_slice(b" xmlns:");
                    wrapped.extend_from_slice(prefix.as_bytes());
                    wrapped.extend_from_slice(b"=\"");
                }
                wrapped.extend_from_slice(uri.as_bytes());
                wrapped.push(b'"');
            }
            wrapped.push(b'>');
            wrapped.extend_from_slice(plaintext);
            wrapped.extend_from_slice(b"</__corexml_frag>");
            XmlDocument::parse(&wrapped, inner_opts).map_err(XmlSecurityError::from)?;
            Ok(())
        }
    }
}

fn element_depth(el: XmlElementView<'_>) -> usize {
    let mut depth = 1usize;
    let mut cur = el.parent();
    while let Some(p) = cur {
        depth = depth.saturating_add(1);
        cur = p.parent();
    }
    depth
}

fn parent_in_scope_namespaces(el: XmlElementView<'_>) -> Vec<(String, String)> {
    match el.parent() {
        Some(p) => p
            .in_scope_namespaces()
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect(),
        None => Vec::new(),
    }
}
