//! Bounded, fail-closed `<ds:KeyInfo>` parser and constant-time matcher supporting
//! `X509Certificate`, `X509SKI`, `X509IssuerSerial`, `X509SubjectName`, `KeyName`,
//! `RSAKeyValue`, `dsig11:ECKeyValue`, and `dsig11:DEREncodedKeyValue`.
//!
//! Permanently rejects `<ds:RetrievalMethod>` and conflicting key bindings fail-closed.

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest as aws_digest};
use corexml_core::{
    ScrubbedBuf, Utf8XmlReaderOptions, XmlProcessingFailureKind, decode_xsd_base64,
};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView, XmlIdAttributeRule};
use der::asn1::ObjectIdentifier;
use der::{Decode, Encode};
use x509_cert::Certificate;

use crate::algorithms::XmlDigestAlgorithm;
use crate::crl::{
    TAG_BIT_STRING, TAG_INTEGER, TAG_NULL, TAG_SEQUENCE, ct_eq, extract_ski,
    normalize_unsigned_serial, read_seq_children, read_single_tlv, serial_bytes_eq,
};
use crate::error::{XmlSecurityError, XmlSecurityFailureKind};
use crate::keys::{EcCurve, XmlKeyInfo, XmlPublicKey, XmlX509IssuerSerial};
use crate::limits::XmlSecurityLimits;

const DSIG_NS_URI: &str = "http://www.w3.org/2000/09/xmldsig#";
const DSIG11_NS_URI: &str = "http://www.w3.org/2009/xmldsig11#";
const WSSE_NS_URI: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd";
const X509_SKI_VALUE_TYPE: &str = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509SubjectKeyIdentifier";
const THUMBPRINT_SHA1_VALUE_TYPE: &str =
    "http://docs.oasis-open.org/wss/oasis-wss-soap-message-security-1.1#ThumbprintSHA1";
const BASE64_ENCODING_TYPE: &str = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary";

const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_SECP256R1: &str = "1.2.840.10045.3.1.7";
const OID_SECP384R1: &str = "1.3.132.0.34";
const OID_SECP521R1: &str = "1.3.132.0.35";

const OID_ML_DSA_44: &str = "2.16.840.1.101.3.4.3.17";
const OID_ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";
const OID_ML_DSA_87: &str = "2.16.840.1.101.3.4.3.19";

const NIST_P256_URI: &str = "urn:oid:1.2.840.10045.3.1.7";
const NIST_P384_URI: &str = "urn:oid:1.3.132.0.34";
const NIST_P521_URI: &str = "urn:oid:1.3.132.0.35";

/// Controls how [`XmlKeyInfoMatcher`] compares parsed `<ds:KeyInfo>` material against a
/// certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlKeyInfoMatchMode {
    /// Requires an exact constant-time match of the full X.509 certificate DER / SHA-256
    /// thumbprint (`<ds:X509Certificate>`).
    CertificateThumbprint,
    /// Requires a constant-time match of every present cryptographic binding
    /// (`X509Certificate` SPKI, `X509SKI`, `X509IssuerSerial`, `X509SubjectName`, `KeyValue` SPKI).
    PublicKey,
}

/// Immutable, bounded representation of key material parsed from a `<ds:KeyInfo>` element.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XmlParsedKeyInfo {
    /// Embedded DER-encoded X.509 certificates from `<ds:X509Certificate>` in document order.
    pub raw_certificates_der: Vec<Vec<u8>>,
    /// Uppercase hexadecimal SHA-256 thumbprint of the primary `<ds:X509Certificate>`, if present.
    pub certificate_thumbprint_sha256: Option<String>,
    /// ASN.1 DER `SubjectPublicKeyInfo` extracted from `<ds:X509Certificate>` or `<ds:KeyValue>`.
    pub subject_public_key_info_der: Option<Vec<u8>>,
    /// Raw bytes decoded from `<ds:X509SKI>`, if present.
    pub subject_key_identifier: Option<Vec<u8>>,
    /// Parsed `<ds:X509IssuerSerial>`, if present.
    pub issuer_serial: Option<XmlX509IssuerSerial>,
    /// Trimmed `<ds:X509SubjectName>`, if present.
    pub subject_name: Option<String>,
    /// Untrusted `<ds:KeyName>` hint, if present.
    pub key_name: Option<String>,
    /// SPKI DER explicitly decoded from `<ds:KeyValue>` (`RSAKeyValue` / `ECKeyValue` /
    /// `DEREncodedKeyValue`), if present.
    pub key_value_spki_der: Option<Vec<u8>>,
    /// 20-byte SHA-1 certificate thumbprint decoded from WS-Security
    /// `<wsse:KeyIdentifier ValueType="...#ThumbprintSHA1">`, if present.
    pub certificate_thumbprint_sha1: Option<Vec<u8>>,
}

impl XmlParsedKeyInfo {
    /// Returns `true` when at least one cryptographic or X.509 identifier binding was parsed.
    #[must_use]
    pub fn has_key_material(&self) -> bool {
        !self.raw_certificates_der.is_empty()
            || self.subject_public_key_info_der.is_some()
            || self.subject_key_identifier.is_some()
            || self.issuer_serial.is_some()
            || self.subject_name.is_some()
            || self.certificate_thumbprint_sha1.is_some()
    }

    /// Converts this parsed representation into an [`XmlKeyInfo`] for [`crate::XmlTrustPolicy`].
    #[must_use]
    pub fn to_xml_key_info(&self) -> XmlKeyInfo {
        XmlKeyInfo {
            x509_certificates_der: self.raw_certificates_der.clone(),
            key_name: self.key_name.clone(),
            x509_ski: self.subject_key_identifier.clone(),
            x509_issuer_serial: self.issuer_serial.clone(),
            x509_subject_name: self.subject_name.clone(),
            key_value_spki_der: self.key_value_spki_der.clone(),
            x509_thumbprint_sha1: self.certificate_thumbprint_sha1.clone(),
        }
    }
}

/// Bounded, fail-closed parser and constant-time matcher for XMLDSig `<ds:KeyInfo>` elements.
#[derive(Debug, Clone, Copy, Default)]
pub struct XmlKeyInfoMatcher;

impl XmlKeyInfoMatcher {
    /// Parses a standalone UTF-8 `<ds:KeyInfo>` XML element fail-closed under `limits`.
    pub fn parse_key_info(
        key_info_xml_utf8: &[u8],
        limits: &XmlSecurityLimits,
        minimum_rsa_key_size_bits: usize,
    ) -> Result<XmlParsedKeyInfo, XmlSecurityError> {
        limits.validate()?;
        if key_info_xml_utf8.is_empty() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_KEYINFO_EMPTY",
            ));
        }
        if key_info_xml_utf8.len() > limits.max_input_bytes {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_SEC_LIMIT_INPUT_BYTES",
            ));
        }
        let doc_opts = XmlDocumentOptions {
            reader_options: Utf8XmlReaderOptions {
                max_depth: limits.max_depth.min(32),
                max_document_bytes: limits.max_input_bytes,
                max_attributes_per_element: limits.max_attributes_per_element,
                max_namespace_declarations: limits.max_namespace_bindings,
                allow_dtd: false,
                ..Utf8XmlReaderOptions::default()
            },
            max_document_bytes: limits.max_input_bytes,
            ..XmlDocumentOptions::default()
        };
        let doc =
            XmlDocument::parse(key_info_xml_utf8, doc_opts).map_err(XmlSecurityError::from)?;
        let root = doc.root();
        if root.namespace_uri() != DSIG_NS_URI || root.local_name() != "KeyInfo" {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_KEYINFO_INVALID_ROOT",
            ));
        }
        let mut b64_budget = limits.max_decoded_base64_bytes;
        Self::parse_key_info_element(root, limits, minimum_rsa_key_size_bits, &mut b64_budget)
    }

    /// Parses an already-parsed `<ds:KeyInfo>` DOM element under `limits` and shared Base64 budget.
    ///
    /// To resolve WS-Security `<wsse:SecurityTokenReference>` fragment references (`URI="#..."`)
    /// pointing to a `<wsse:BinarySecurityToken>` in the enclosing document, call
    /// [`Self::parse_key_info_element_in_document`].
    pub fn parse_key_info_element(
        ki_elem: XmlElementView<'_>,
        limits: &XmlSecurityLimits,
        minimum_rsa_key_size_bits: usize,
        b64_budget: &mut usize,
    ) -> Result<XmlParsedKeyInfo, XmlSecurityError> {
        Self::parse_key_info_element_in_document(
            None,
            ki_elem,
            limits,
            minimum_rsa_key_size_bits,
            b64_budget,
        )
    }

    /// Parses an already-parsed `<ds:KeyInfo>` DOM element inside optional enclosing `doc`
    /// under `limits` and shared Base64 budget, resolving WS-Security
    /// `<wsse:SecurityTokenReference>` (`#X509v3` BST, `#X509SubjectKeyIdentifier`,
    /// `#ThumbprintSHA1`, and nested `<ds:X509Data>`) while permanently forbidding
    /// `<ds:RetrievalMethod>` and external URIs.
    pub fn parse_key_info_element_in_document(
        doc: Option<&XmlDocument>,
        ki_elem: XmlElementView<'_>,
        limits: &XmlSecurityLimits,
        minimum_rsa_key_size_bits: usize,
        b64_budget: &mut usize,
    ) -> Result<XmlParsedKeyInfo, XmlSecurityError> {
        if ki_elem.namespace_uri() != DSIG_NS_URI || ki_elem.local_name() != "KeyInfo" {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_KEYINFO_INVALID_ROOT",
            ));
        }

        // Permanently reject ds:RetrievalMethod anywhere inside KeyInfo (SSRF / key confusion).
        if ki_elem
            .descendants(false)
            .any(|e| e.local_name() == "RetrievalMethod" && e.namespace_uri() == DSIG_NS_URI)
        {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_SEC_RETRIEVAL_METHOD_FORBIDDEN",
            ));
        }

        let min_rsa = minimum_rsa_key_size_bits.max(2048);
        let mut acc = KeyInfoParseAcc::default();

        for child in ki_elem.child_elements() {
            if child.namespace_uri() == DSIG_NS_URI {
                match child.local_name() {
                    "KeyName" => {
                        let text = child.inner_text();
                        let s = text.as_str().trim();
                        if !s.is_empty() && acc.key_name.is_none() {
                            acc.key_name = Some(s.to_owned());
                        }
                    }
                    "X509Data" => {
                        acc.parse_x509_data(child, limits, b64_budget)?;
                    }
                    "KeyValue" => {
                        for kv_child in child.child_elements() {
                            if kv_child.namespace_uri() == DSIG_NS_URI
                                && kv_child.local_name() == "RSAKeyValue"
                            {
                                let spki = parse_rsa_key_value(kv_child, min_rsa, b64_budget)?;
                                assign_or_verify_consistent_spki(&mut acc.key_value_spki, spki)?;
                            } else if kv_child.namespace_uri() == DSIG11_NS_URI
                                && kv_child.local_name() == "ECKeyValue"
                            {
                                let spki = parse_ec_key_value(kv_child, b64_budget)?;
                                assign_or_verify_consistent_spki(&mut acc.key_value_spki, spki)?;
                            } else if kv_child.namespace_uri() == DSIG11_NS_URI
                                && kv_child.local_name() == "DEREncodedKeyValue"
                            {
                                let decoded =
                                    decode_b64(kv_child.inner_text().as_str(), b64_budget)?;
                                let spki = validate_der_encoded_spki(decoded.as_slice(), min_rsa)?;
                                assign_or_verify_consistent_spki(&mut acc.key_value_spki, spki)?;
                            }
                        }
                    }
                    _ => {}
                }
            } else if child.namespace_uri() == DSIG11_NS_URI
                && child.local_name() == "DEREncodedKeyValue"
            {
                let decoded = decode_b64(child.inner_text().as_str(), b64_budget)?;
                let spki = validate_der_encoded_spki(decoded.as_slice(), min_rsa)?;
                assign_or_verify_consistent_spki(&mut acc.key_value_spki, spki)?;
            } else if child.namespace_uri() == WSSE_NS_URI
                && child.local_name() == "SecurityTokenReference"
            {
                for str_child in child.child_elements() {
                    if str_child.namespace_uri() == WSSE_NS_URI
                        && str_child.local_name() == "Reference"
                    {
                        let uri = str_child.attribute("URI", "").unwrap_or("").trim();
                        let Some(target_id) = uri.strip_prefix('#') else {
                            return Err(XmlSecurityError::new(
                                XmlSecurityFailureKind::ProfileMismatch,
                                "CXML_KEYINFO_STR_EXTERNAL_URI",
                            ));
                        };
                        if target_id.is_empty() {
                            return Err(XmlSecurityError::new(
                                XmlSecurityFailureKind::InvalidInput,
                                "CXML_KEYINFO_STR_UNRESOLVED",
                            ));
                        }
                        let Some(enclosing_doc) = doc else {
                            return Err(XmlSecurityError::new(
                                XmlSecurityFailureKind::TargetNotFound,
                                "CXML_KEYINFO_STR_UNRESOLVED",
                            ));
                        };
                        let id_map = enclosing_doc
                            .validate_unique_ids(
                                XmlIdAttributeRule::ALL_SECURITY_ID_RULES,
                                limits.max_ids_in_document,
                            )
                            .map_err(|err| match err.kind {
                                XmlProcessingFailureKind::DuplicateAttribute => {
                                    XmlSecurityError::new(
                                        XmlSecurityFailureKind::AmbiguousTarget,
                                        "CXML_SEC_DUPLICATE_ID",
                                    )
                                }
                                XmlProcessingFailureKind::MaxSizeExceeded => XmlSecurityError::new(
                                    XmlSecurityFailureKind::LimitExceeded,
                                    "CXML_SEC_LIMIT_IDS",
                                ),
                                _ => XmlSecurityError::from(err),
                            })?;
                        let target_node = id_map.get(target_id).copied().ok_or_else(|| {
                            XmlSecurityError::new(
                                XmlSecurityFailureKind::TargetNotFound,
                                "CXML_KEYINFO_STR_UNRESOLVED",
                            )
                        })?;
                        let target_el = enclosing_doc.element(target_node).ok_or_else(|| {
                            XmlSecurityError::new(
                                XmlSecurityFailureKind::TargetNotFound,
                                "CXML_KEYINFO_STR_UNRESOLVED",
                            )
                        })?;
                        if target_el.namespace_uri() != WSSE_NS_URI
                            || target_el.local_name() != "BinarySecurityToken"
                        {
                            return Err(XmlSecurityError::new(
                                XmlSecurityFailureKind::ProfileMismatch,
                                "CXML_KEYINFO_STR_UNSUPPORTED_TARGET",
                            ));
                        }
                        if let Some(enc) = target_el.attribute("EncodingType", "")
                            && enc != BASE64_ENCODING_TYPE
                        {
                            return Err(XmlSecurityError::new(
                                XmlSecurityFailureKind::ProfileMismatch,
                                "CXML_KEYINFO_STR_INVALID_ENCODING",
                            ));
                        }
                        let decoded = decode_b64(target_el.inner_text().as_str(), b64_budget)?;
                        acc.push_cert_der(decoded.as_slice(), limits)?;
                    } else if str_child.namespace_uri() == WSSE_NS_URI
                        && str_child.local_name() == "KeyIdentifier"
                    {
                        let vt = str_child.attribute("ValueType", "").unwrap_or("").trim();
                        if let Some(enc) = str_child.attribute("EncodingType", "")
                            && enc != BASE64_ENCODING_TYPE
                        {
                            return Err(XmlSecurityError::new(
                                XmlSecurityFailureKind::ProfileMismatch,
                                "CXML_KEYINFO_STR_INVALID_ENCODING",
                            ));
                        }
                        if vt == X509_SKI_VALUE_TYPE {
                            if acc.x509_ski.is_some() {
                                return Err(XmlSecurityError::new(
                                    XmlSecurityFailureKind::ProfileMismatch,
                                    "CXML_KEYINFO_MULTIPLE_SKI",
                                ));
                            }
                            let decoded = decode_b64(str_child.inner_text().as_str(), b64_budget)?;
                            if decoded.is_empty() {
                                return Err(XmlSecurityError::new(
                                    XmlSecurityFailureKind::InvalidInput,
                                    "CXML_KEYINFO_INVALID_SKI",
                                ));
                            }
                            acc.x509_ski = Some(decoded.as_slice().to_vec());
                        } else if vt == THUMBPRINT_SHA1_VALUE_TYPE {
                            if acc.x509_thumbprint_sha1.is_some() {
                                return Err(XmlSecurityError::new(
                                    XmlSecurityFailureKind::ProfileMismatch,
                                    "CXML_KEYINFO_MULTIPLE_THUMBPRINT",
                                ));
                            }
                            let decoded = decode_b64(str_child.inner_text().as_str(), b64_budget)?;
                            if decoded.len() != 20 {
                                return Err(XmlSecurityError::new(
                                    XmlSecurityFailureKind::InvalidInput,
                                    "CXML_KEYINFO_INVALID_THUMBPRINT",
                                ));
                            }
                            acc.x509_thumbprint_sha1 = Some(decoded.as_slice().to_vec());
                        }
                    } else if str_child.namespace_uri() == DSIG_NS_URI
                        && str_child.local_name() == "X509Data"
                    {
                        acc.parse_x509_data(str_child, limits, b64_budget)?;
                    }
                }
            }
        }

        acc.finish()
    }

    /// Compares `parsed` against a DER-encoded X.509 certificate in constant time under `mode`.
    pub fn matches_certificate_der(
        parsed: &XmlParsedKeyInfo,
        cert_der: &[u8],
        mode: XmlKeyInfoMatchMode,
    ) -> Result<bool, XmlSecurityError> {
        if !parsed.has_key_material() {
            return Ok(false);
        }
        let cert = Certificate::from_der(cert_der).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_KEYINFO_INVALID_CERTIFICATE",
            )
        })?;

        if mode == XmlKeyInfoMatchMode::CertificateThumbprint {
            let Some(primary) = parsed.raw_certificates_der.first() else {
                return Ok(false);
            };
            return Ok(ct_eq(primary.as_slice(), cert_der));
        }

        let mut matched_any = false;
        if let Some(ref spki) = parsed.subject_public_key_info_der {
            let cert_spki = cert
                .tbs_certificate
                .subject_public_key_info
                .to_der()
                .map_err(|_| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::InvalidInput,
                        "CXML_KEYINFO_INVALID_CERTIFICATE",
                    )
                })?;
            if !ct_eq(spki.as_slice(), cert_spki.as_slice()) {
                return Ok(false);
            }
            matched_any = true;
        }

        if let Some(ref ski) = parsed.subject_key_identifier {
            let Some(cert_ski) = extract_ski(&cert)? else {
                return Ok(false);
            };
            if !ct_eq(ski.as_slice(), cert_ski.as_slice()) {
                return Ok(false);
            }
            matched_any = true;
        }

        if let Some(ref is_hint) = parsed.issuer_serial {
            if !cert_matches_issuer_serial(&cert, is_hint)? {
                return Ok(false);
            }
            matched_any = true;
        }

        if let Some(ref sub_hint) = parsed.subject_name {
            let cert_sub = cert.tbs_certificate.subject.to_string();
            if !dn_strings_equal(&cert_sub, sub_hint) {
                return Ok(false);
            }
            matched_any = true;
        }

        if let Some(ref thumb_sha1) = parsed.certificate_thumbprint_sha1 {
            let actual_sha1 = aws_digest(&SHA1_FOR_LEGACY_USE_ONLY, cert_der);
            if !ct_eq(thumb_sha1.as_slice(), actual_sha1.as_ref()) {
                return Ok(false);
            }
            matched_any = true;
        }

        Ok(matched_any)
    }

    /// Compares `key_info` (such as from [`crate::VerifiedXmlSelection`]) against `cert_der` in
    /// constant time.
    pub fn matches_key_info_against_cert_der(
        key_info: &XmlKeyInfo,
        cert_der: &[u8],
        mode: XmlKeyInfoMatchMode,
    ) -> Result<bool, XmlSecurityError> {
        let primary_spki = if let Some(first_cert) = key_info.x509_certificates_der.first() {
            let c = Certificate::from_der(first_cert).map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_KEYINFO_INVALID_CERTIFICATE",
                )
            })?;
            Some(
                c.tbs_certificate
                    .subject_public_key_info
                    .to_der()
                    .map_err(|_| {
                        XmlSecurityError::new(
                            XmlSecurityFailureKind::InvalidInput,
                            "CXML_KEYINFO_INVALID_CERTIFICATE",
                        )
                    })?,
            )
        } else {
            key_info.key_value_spki_der.clone()
        };
        let parsed = XmlParsedKeyInfo {
            raw_certificates_der: key_info.x509_certificates_der.clone(),
            certificate_thumbprint_sha256: key_info
                .x509_certificates_der
                .first()
                .map(|c| sha256_hex_upper(c)),
            subject_public_key_info_der: primary_spki,
            subject_key_identifier: key_info.x509_ski.clone(),
            issuer_serial: key_info.x509_issuer_serial.clone(),
            subject_name: key_info.x509_subject_name.clone(),
            key_name: key_info.key_name.clone(),
            key_value_spki_der: key_info.key_value_spki_der.clone(),
            certificate_thumbprint_sha1: key_info.x509_thumbprint_sha1.clone(),
        };
        Self::matches_certificate_der(&parsed, cert_der, mode)
    }

    /// Strict constant-time public-key pinning check comparing `parsed` (`X509Certificate` or
    /// `KeyValue` SPKI) against `public_key`.
    pub fn matches_public_key(
        parsed: &XmlParsedKeyInfo,
        public_key: &XmlPublicKey,
    ) -> Result<bool, XmlSecurityError> {
        let Some(ref parsed_spki) = parsed.subject_public_key_info_der else {
            return Ok(false);
        };
        let expected_spki = public_key.to_spki_der()?;
        Ok(ct_eq(parsed_spki.as_slice(), expected_spki.as_slice()))
    }

    /// Exact constant-time-safe string match for `<ds:KeyName>`.
    #[must_use]
    pub fn matches_key_name(parsed: &XmlParsedKeyInfo, expected_key_name: &str) -> bool {
        parsed
            .key_name
            .as_deref()
            .is_some_and(|actual| ct_eq(actual.as_bytes(), expected_key_name.as_bytes()))
    }
}

#[derive(Default)]
struct KeyInfoParseAcc {
    certs_der: Vec<Vec<u8>>,
    primary_cert_parsed: Option<Certificate>,
    primary_cert_spki: Option<Vec<u8>>,
    primary_cert_ski: Option<Vec<u8>>,
    primary_cert_thumbprint: Option<String>,
    primary_cert_sha1: Option<Vec<u8>>,
    x509_ski: Option<Vec<u8>>,
    issuer_serial: Option<XmlX509IssuerSerial>,
    subject_name: Option<String>,
    key_name: Option<String>,
    key_value_spki: Option<Vec<u8>>,
    x509_thumbprint_sha1: Option<Vec<u8>>,
}

impl KeyInfoParseAcc {
    fn push_cert_der(
        &mut self,
        raw_der: &[u8],
        limits: &XmlSecurityLimits,
    ) -> Result<(), XmlSecurityError> {
        if self.certs_der.len() >= limits.max_certificates_in_key_info {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_SEC_LIMIT_KEYINFO_CERTS",
            ));
        }
        let cert = Certificate::from_der(raw_der).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_KEYINFO_INVALID_CERTIFICATE",
            )
        })?;
        if self.primary_cert_parsed.is_none() {
            let spki = cert
                .tbs_certificate
                .subject_public_key_info
                .to_der()
                .map_err(|_| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::InvalidInput,
                        "CXML_KEYINFO_INVALID_CERTIFICATE",
                    )
                })?;
            self.primary_cert_ski = extract_ski(&cert)?;
            self.primary_cert_spki = Some(spki);
            self.primary_cert_thumbprint = Some(sha256_hex_upper(raw_der));
            self.primary_cert_sha1 = Some(
                aws_digest(&SHA1_FOR_LEGACY_USE_ONLY, raw_der)
                    .as_ref()
                    .to_vec(),
            );
            self.primary_cert_parsed = Some(cert);
        }
        self.certs_der.push(raw_der.to_vec());
        Ok(())
    }

    fn parse_x509_data(
        &mut self,
        x509_data: XmlElementView<'_>,
        limits: &XmlSecurityLimits,
        b64_budget: &mut usize,
    ) -> Result<(), XmlSecurityError> {
        for item in x509_data.child_elements() {
            if item.namespace_uri() != DSIG_NS_URI {
                continue;
            }
            match item.local_name() {
                "X509Certificate" => {
                    let decoded = decode_b64(item.inner_text().as_str(), b64_budget)?;
                    self.push_cert_der(decoded.as_slice(), limits)?;
                }
                "X509SKI" => {
                    if self.x509_ski.is_some() {
                        return Err(XmlSecurityError::new(
                            XmlSecurityFailureKind::ProfileMismatch,
                            "CXML_KEYINFO_MULTIPLE_SKI",
                        ));
                    }
                    let decoded = decode_b64(item.inner_text().as_str(), b64_budget)?;
                    if decoded.is_empty() {
                        return Err(XmlSecurityError::new(
                            XmlSecurityFailureKind::InvalidInput,
                            "CXML_KEYINFO_INVALID_SKI",
                        ));
                    }
                    self.x509_ski = Some(decoded.as_slice().to_vec());
                }
                "X509IssuerSerial" => {
                    if self.issuer_serial.is_some() {
                        return Err(XmlSecurityError::new(
                            XmlSecurityFailureKind::ProfileMismatch,
                            "CXML_KEYINFO_MULTIPLE_ISSUER_SERIAL",
                        ));
                    }
                    let issuer_el = item
                        .first_child_element("X509IssuerName", DSIG_NS_URI)
                        .ok_or_else(|| {
                            XmlSecurityError::new(
                                XmlSecurityFailureKind::InvalidInput,
                                "CXML_KEYINFO_INVALID_ISSUER_SERIAL",
                            )
                        })?;
                    let serial_el = item
                        .first_child_element("X509SerialNumber", DSIG_NS_URI)
                        .ok_or_else(|| {
                            XmlSecurityError::new(
                                XmlSecurityFailureKind::InvalidInput,
                                "CXML_KEYINFO_INVALID_ISSUER_SERIAL",
                            )
                        })?;
                    let issuer_str = issuer_el.inner_text().as_str().trim().to_owned();
                    let serial_str = serial_el.inner_text().as_str().trim().to_owned();
                    if issuer_str.is_empty()
                        || serial_str.is_empty()
                        || parse_serial_string_to_be(&serial_str).is_err()
                    {
                        return Err(XmlSecurityError::new(
                            XmlSecurityFailureKind::InvalidInput,
                            "CXML_KEYINFO_INVALID_ISSUER_SERIAL",
                        ));
                    }
                    self.issuer_serial = Some(XmlX509IssuerSerial {
                        issuer_name: issuer_str,
                        serial_number: serial_str,
                    });
                }
                "X509SubjectName" => {
                    let s = item.inner_text().as_str().trim().to_owned();
                    if !s.is_empty() {
                        if let Some(existing) = self.subject_name.as_deref() {
                            if !dn_strings_equal(existing, &s) {
                                return Err(XmlSecurityError::new(
                                    XmlSecurityFailureKind::AuthenticationFailed,
                                    "CXML_KEYINFO_CONFLICTING_KEYS",
                                ));
                            }
                        } else {
                            self.subject_name = Some(s);
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn finish(self) -> Result<XmlParsedKeyInfo, XmlSecurityError> {
        // Cross-check consistency between primary X509Certificate and companion KeyInfo fields.
        if let (Some(cert_spki), Some(kv_spki)) = (
            self.primary_cert_spki.as_deref(),
            self.key_value_spki.as_deref(),
        ) && !ct_eq(cert_spki, kv_spki)
        {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_KEYINFO_CONFLICTING_KEYS",
            ));
        }

        if let (Some(cert_ski), Some(hint_ski)) =
            (self.primary_cert_ski.as_deref(), self.x509_ski.as_deref())
            && !ct_eq(cert_ski, hint_ski)
        {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_KEYINFO_CONFLICTING_KEYS",
            ));
        }

        if let (Some(cert_sha1), Some(hint_sha1)) = (
            self.primary_cert_sha1.as_deref(),
            self.x509_thumbprint_sha1.as_deref(),
        ) && !ct_eq(cert_sha1, hint_sha1)
        {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_KEYINFO_CONFLICTING_KEYS",
            ));
        }

        if let (Some(cert), Some(is_hint)) = (
            self.primary_cert_parsed.as_ref(),
            self.issuer_serial.as_ref(),
        ) && !cert_matches_issuer_serial(cert, is_hint)?
        {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_KEYINFO_CONFLICTING_KEYS",
            ));
        }

        if let (Some(cert), Some(sub_hint)) = (
            self.primary_cert_parsed.as_ref(),
            self.subject_name.as_deref(),
        ) {
            let cert_sub = cert.tbs_certificate.subject.to_string();
            if !dn_strings_equal(&cert_sub, sub_hint) {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::AuthenticationFailed,
                    "CXML_KEYINFO_CONFLICTING_KEYS",
                ));
            }
        }

        let effective_spki = self
            .primary_cert_spki
            .or_else(|| self.key_value_spki.clone());

        Ok(XmlParsedKeyInfo {
            raw_certificates_der: self.certs_der,
            certificate_thumbprint_sha256: self.primary_cert_thumbprint,
            subject_public_key_info_der: effective_spki,
            subject_key_identifier: self.x509_ski,
            issuer_serial: self.issuer_serial,
            subject_name: self.subject_name,
            key_name: self.key_name,
            key_value_spki_der: self.key_value_spki,
            certificate_thumbprint_sha1: self.x509_thumbprint_sha1,
        })
    }
}

pub(crate) fn sha256_hex_upper(bytes: &[u8]) -> String {
    let digest = XmlDigestAlgorithm::Sha256.digest_bytes(bytes);
    let mut out = String::with_capacity(digest.len().saturating_mul(2));
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02X}");
    }
    out
}

pub(crate) fn encode_der_len(len: usize, out: &mut Vec<u8>) {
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
        if let Some(tail) = b.get(1..) {
            out.extend_from_slice(tail);
        }
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
}

pub(crate) fn encode_der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len().saturating_add(6));
    out.push(tag);
    encode_der_len(body.len(), &mut out);
    out.extend_from_slice(body);
    out
}

pub(crate) fn encode_der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let total = parts
        .iter()
        .map(Vec::len)
        .fold(0usize, usize::saturating_add);
    let mut body = Vec::with_capacity(total);
    for p in parts {
        body.extend_from_slice(p);
    }
    encode_der_tlv(TAG_SEQUENCE, &body)
}

pub(crate) fn encode_der_int_unsigned(bytes: &[u8]) -> Vec<u8> {
    let trimmed = normalize_unsigned_serial(bytes);
    let needs_zero = trimmed.first().is_some_and(|&b| b & 0x80 != 0);
    let mut body = Vec::with_capacity(trimmed.len().saturating_add(usize::from(needs_zero)));
    if needs_zero {
        body.push(0);
    }
    body.extend_from_slice(trimmed);
    encode_der_tlv(TAG_INTEGER, &body)
}

pub(crate) fn encode_der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len().saturating_add(1));
    body.push(0);
    body.extend_from_slice(bytes);
    encode_der_tlv(TAG_BIT_STRING, &body)
}

pub(crate) fn encode_der_oid(oid: &str) -> Result<Vec<u8>, XmlSecurityError> {
    let parsed = ObjectIdentifier::new(oid).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_KEYINFO_INVALID_KEY_VALUE",
        )
    })?;
    parsed.to_der().map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_KEYINFO_INVALID_KEY_VALUE",
        )
    })
}

pub(crate) fn encode_rsa_spki_from_pkcs1(pkcs1_der: &[u8]) -> Result<Vec<u8>, XmlSecurityError> {
    let alg = encode_der_seq(&[encode_der_oid(OID_RSA_ENCRYPTION)?, vec![TAG_NULL, 0x00]]);
    Ok(encode_der_seq(&[alg, encode_der_bit_string(pkcs1_der)]))
}

pub(crate) fn encode_ec_spki(
    curve: EcCurve,
    uncompressed_point: &[u8],
) -> Result<Vec<u8>, XmlSecurityError> {
    let curve_oid = match curve {
        EcCurve::P256 => OID_SECP256R1,
        EcCurve::P384 => OID_SECP384R1,
        EcCurve::P521 => OID_SECP521R1,
    };
    let alg = encode_der_seq(&[
        encode_der_oid(OID_EC_PUBLIC_KEY)?,
        encode_der_oid(curve_oid)?,
    ]);
    Ok(encode_der_seq(&[
        alg,
        encode_der_bit_string(uncompressed_point),
    ]))
}

pub(crate) fn encode_mldsa_spki(
    variant: crate::pqc::MlDsaVariant,
    raw_public_key: &[u8],
) -> Result<Vec<u8>, XmlSecurityError> {
    let oid = match variant {
        crate::pqc::MlDsaVariant::MlDsa44 => OID_ML_DSA_44,
        crate::pqc::MlDsaVariant::MlDsa65 => OID_ML_DSA_65,
        crate::pqc::MlDsaVariant::MlDsa87 => OID_ML_DSA_87,
    };
    let alg = encode_der_seq(&[encode_der_oid(oid)?]);
    Ok(encode_der_seq(&[
        alg,
        encode_der_bit_string(raw_public_key),
    ]))
}

fn parse_rsa_key_value(
    elem: XmlElementView<'_>,
    min_rsa_bits: usize,
    b64_budget: &mut usize,
) -> Result<Vec<u8>, XmlSecurityError> {
    let mod_el = elem
        .first_child_element("Modulus", DSIG_NS_URI)
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_KEYINFO_INVALID_RSA_KEY_VALUE",
            )
        })?;
    let exp_el = elem
        .first_child_element("Exponent", DSIG_NS_URI)
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_KEYINFO_INVALID_RSA_KEY_VALUE",
            )
        })?;
    let modulus = decode_b64(mod_el.inner_text().as_str(), b64_budget)?;
    let exponent = decode_b64(exp_el.inner_text().as_str(), b64_budget)?;
    let mod_trimmed = normalize_unsigned_serial(modulus.as_slice());
    let exp_trimmed = normalize_unsigned_serial(exponent.as_slice());
    if mod_trimmed.is_empty()
        || exp_trimmed.is_empty()
        || (mod_trimmed.len() == 1 && mod_trimmed.first() == Some(&0))
        || (exp_trimmed.len() == 1 && exp_trimmed.first() == Some(&0))
    {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_KEYINFO_INVALID_RSA_KEY_VALUE",
        ));
    }
    let pkcs1_der = encode_der_seq(&[
        encode_der_int_unsigned(mod_trimmed),
        encode_der_int_unsigned(exp_trimmed),
    ]);
    let spki = encode_rsa_spki_from_pkcs1(&pkcs1_der)?;
    let parsed = XmlPublicKey::from_spki_der(&spki)?;
    match parsed {
        XmlPublicKey::Rsa { modulus_bits, .. } if modulus_bits >= min_rsa_bits => Ok(spki),
        XmlPublicKey::Rsa { .. } => Err(XmlSecurityError::new(
            XmlSecurityFailureKind::UnsupportedAlgorithm,
            "CXML_KEYINFO_RSA_KEY_TOO_SMALL",
        )),
        _ => Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_KEYINFO_INVALID_RSA_KEY_VALUE",
        )),
    }
}

fn parse_ec_key_value(
    elem: XmlElementView<'_>,
    b64_budget: &mut usize,
) -> Result<Vec<u8>, XmlSecurityError> {
    let curve_el = elem
        .first_child_element("NamedCurve", DSIG11_NS_URI)
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_KEYINFO_INVALID_EC_KEY_VALUE",
            )
        })?;
    let uri = curve_el.attribute("URI", "").ok_or_else(|| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_KEYINFO_INVALID_EC_KEY_VALUE",
        )
    })?;
    let curve = match uri {
        NIST_P256_URI => EcCurve::P256,
        NIST_P384_URI => EcCurve::P384,
        NIST_P521_URI => EcCurve::P521,
        _ => {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_KEYINFO_UNSUPPORTED_EC_CURVE",
            ));
        }
    };
    let pub_el = elem
        .first_child_element("PublicKey", DSIG11_NS_URI)
        .ok_or_else(|| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_KEYINFO_INVALID_EC_KEY_VALUE",
            )
        })?;
    let pt = decode_b64(pub_el.inner_text().as_str(), b64_budget)?;
    let expected_len = 1usize.saturating_add(curve.coord_len().saturating_mul(2));
    if pt.len() != expected_len || pt.as_slice().first() != Some(&0x04) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_KEYINFO_INVALID_EC_KEY_VALUE",
        ));
    }
    let spki = encode_ec_spki(curve, pt.as_slice())?;
    let _ = XmlPublicKey::from_spki_der(&spki)?;
    Ok(spki)
}

fn validate_der_encoded_spki(
    spki_der: &[u8],
    min_rsa_bits: usize,
) -> Result<Vec<u8>, XmlSecurityError> {
    let seq = read_single_tlv(spki_der, TAG_SEQUENCE).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_KEYINFO_INVALID_DER_SPKI",
        )
    })?;
    let ch = read_seq_children(seq.value).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_KEYINFO_INVALID_DER_SPKI",
        )
    })?;
    if ch.len() != 2 {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_KEYINFO_INVALID_DER_SPKI",
        ));
    }
    let (Some(&alg_tlv), Some(&bits_tlv)) = (ch.first(), ch.get(1)) else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_KEYINFO_INVALID_DER_SPKI",
        ));
    };
    let alg_ch = read_seq_children(alg_tlv.value).map_err(|_| {
        XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_KEYINFO_INVALID_DER_SPKI",
        )
    })?;
    let Some(&oid_tlv) = alg_ch.first() else {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_KEYINFO_INVALID_DER_SPKI",
        ));
    };
    let oid_str = ObjectIdentifier::from_der(oid_tlv.raw)
        .map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_KEYINFO_INVALID_DER_SPKI",
            )
        })?
        .to_string();

    match oid_str.as_str() {
        OID_ML_DSA_44 | OID_ML_DSA_65 | OID_ML_DSA_87 => {
            if alg_ch.len() != 1 {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_KEYINFO_INVALID_DER_SPKI",
                ));
            }
            let raw = crate::crl::decode_bit_string_aligned(bits_tlv).map_err(|_| {
                XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_KEYINFO_INVALID_DER_SPKI",
                )
            })?;
            let expected_len = match oid_str.as_str() {
                OID_ML_DSA_44 => 1312,
                OID_ML_DSA_65 => 1952,
                _ => 2592,
            };
            if raw.len() != expected_len {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_KEYINFO_INVALID_DER_SPKI",
                ));
            }
            Ok(spki_der.to_vec())
        }
        _ => {
            let pk = XmlPublicKey::from_spki_der(spki_der)?;
            if let XmlPublicKey::Rsa { modulus_bits, .. } = pk
                && modulus_bits < min_rsa_bits
            {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::UnsupportedAlgorithm,
                    "CXML_KEYINFO_RSA_KEY_TOO_SMALL",
                ));
            }
            Ok(spki_der.to_vec())
        }
    }
}

fn assign_or_verify_consistent_spki(
    slot: &mut Option<Vec<u8>>,
    candidate: Vec<u8>,
) -> Result<(), XmlSecurityError> {
    if let Some(existing) = slot.as_deref() {
        if !ct_eq(existing, candidate.as_slice()) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::AuthenticationFailed,
                "CXML_KEYINFO_CONFLICTING_KEYS",
            ));
        }
    } else {
        *slot = Some(candidate);
    }
    Ok(())
}

fn decode_b64(encoded: &str, budget: &mut usize) -> Result<ScrubbedBuf, XmlSecurityError> {
    let decoded = decode_xsd_base64(encoded, *budget).map_err(|err| match err.kind {
        XmlProcessingFailureKind::MaxSizeExceeded => XmlSecurityError::new(
            XmlSecurityFailureKind::LimitExceeded,
            "CXML_SEC_LIMIT_BASE64",
        ),
        _ => XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_SEC_INVALID_BASE64",
        ),
    })?;
    *budget = budget.saturating_sub(decoded.len());
    Ok(decoded)
}

fn cert_matches_issuer_serial(
    cert: &Certificate,
    hint: &XmlX509IssuerSerial,
) -> Result<bool, XmlSecurityError> {
    let hint_serial_be = parse_serial_string_to_be(&hint.serial_number)?;
    let cert_serial = cert.tbs_certificate.serial_number.as_bytes();
    if !serial_bytes_eq(&hint_serial_be, cert_serial) {
        return Ok(false);
    }
    let cert_issuer = cert.tbs_certificate.issuer.to_string();
    Ok(dn_strings_equal(&cert_issuer, &hint.issuer_name))
}

fn dn_strings_equal(a: &str, b: &str) -> bool {
    let normalize = |s: &str| -> String {
        s.split(',')
            .map(str::trim)
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(",")
    };
    normalize(a) == normalize(b)
}

/// Parses an XMLDSig `<ds:X509SerialNumber>` (arbitrary-precision non-negative base-10 integer,
/// or optional `0x`/`0X` hex string) into normalized unsigned big-endian bytes.
pub(crate) fn parse_serial_string_to_be(raw: &str) -> Result<Vec<u8>, XmlSecurityError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_KEYINFO_INVALID_ISSUER_SERIAL",
        ));
    }
    if let Some(hex_part) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_KEYINFO_INVALID_ISSUER_SERIAL",
            ));
        }
        let mut out = Vec::with_capacity(hex_part.len().div_ceil(2));
        let mut chars = hex_part.as_bytes();
        if chars.len() % 2 == 1 {
            let Some(&first) = chars.first() else {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::InvalidInput,
                    "CXML_KEYINFO_INVALID_ISSUER_SERIAL",
                ));
            };
            out.push(hex_nibble(first)?);
            chars = chars.get(1..).unwrap_or(&[]);
        }
        for &[hi, lo] in chars.as_chunks::<2>().0 {
            out.push((hex_nibble(hi)? << 4) | hex_nibble(lo)?);
        }
        return Ok(normalize_unsigned_serial(&out).to_vec());
    }

    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_KEYINFO_INVALID_ISSUER_SERIAL",
        ));
    }
    // Arbitrary-precision base-10 -> base-256 conversion (handles full 160-bit RFC 5280 serials).
    let mut be = vec![0u8];
    for &digit_byte in s.as_bytes() {
        let mut carry = u16::from(digit_byte.saturating_sub(b'0'));
        for b in be.iter_mut().rev() {
            let val = u16::from(*b).saturating_mul(10).saturating_add(carry);
            *b = (val & 0xff) as u8;
            carry = val >> 8;
        }
        while carry > 0 {
            be.insert(0, (carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    Ok(normalize_unsigned_serial(&be).to_vec())
}

fn hex_nibble(b: u8) -> Result<u8, XmlSecurityError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(XmlSecurityError::new(
            XmlSecurityFailureKind::InvalidInput,
            "CXML_KEYINFO_INVALID_ISSUER_SERIAL",
        )),
    }
}
