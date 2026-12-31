//! Fail-closed UTF-8 XML wire scanner for OASIS SAML 2.0 (`Saml2XmlScanner` port).
//!
//! Built directly on [`corexml_core::Utf8XmlReader`] with DTDs disabled and comments/PIs
//! preserved:
//! - Strips at most a single leading UTF-8 BOM (rejects double UTF-8 BOMs).
//! - Enforces document-wide `ID` uniqueness, valid NCName syntax, and `max_ids_in_document`.
//! - Rejects `<!-- comment -->` and `<?pi ...?>` inside SAML 2.0 identifier/value elements
//!   (defeating CVE-2017-11427 comment-injection attacks even under Exc-C14N without comments).
//! - Rejects `<ds:RetrievalMethod>` anywhere in the document.
//! - Captures exact structural slot metadata (`Saml2WireInspection`) for XSW 1–8 defenses.

use std::collections::HashSet;

use corexml_core::{Utf8XmlReader, Utf8XmlReaderOptions, XmlEvent};

use crate::constants::{SAML2_ASSERTION_NS_URI, SAML2_METADATA_NS_URI, SAML2_PROTOCOL_NS_URI};
use crate::error::{Saml2Error, Saml2FailureKind};
use crate::limits::Saml2Limits;
use crate::protocol::validate_saml_id;

const XMLDSIG_NS_URI: &str = "http://www.w3.org/2000/09/xmldsig#";
const XMLENC_NS_URI: &str = "http://www.w3.org/2001/04/xmlenc#";
const WSU_NS_URI: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd";
const XML_NS_URI: &str = "http://www.w3.org/XML/1998/namespace";

fn is_security_id_attribute(namespace_uri: Option<&str>, local_name: &str) -> bool {
    matches!(
        (namespace_uri, local_name),
        (None, "ID" | "Id") | (Some(WSU_NS_URI), "Id") | (Some(XML_NS_URI), "id")
    )
}

/// Structural wire inspection metadata returned by [`inspect_wire_safety`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2WireInspection {
    /// Document root element local name.
    pub root_local_name: String,
    /// Document root element namespace URI.
    pub root_namespace_uri: String,
    /// Optional `ID` attribute on the root element.
    pub root_id: Option<String>,
    /// Total `<ds:Signature>` elements anywhere in the document.
    pub signature_count: usize,
    /// `true` when the root element has a direct `<ds:Signature>` child.
    pub root_has_direct_signature: bool,
    /// Direct `<saml:Assertion>` children of a `<samlp:Response>` root.
    pub direct_assertion_count: usize,
    /// Direct `<saml:EncryptedAssertion>` children of a `<samlp:Response>` root.
    pub direct_encrypted_assertion_count: usize,
    /// `true` when a direct `<saml:Assertion>` child of `<samlp:Response>` has a direct
    /// `<ds:Signature>` child.
    pub direct_assertion_has_direct_signature: bool,
    /// Optional `ID` attribute of the direct `<saml:Assertion>` child of `<samlp:Response>`.
    pub direct_assertion_id: Option<String>,
    /// Total `<saml:Assertion>` elements anywhere in the document.
    pub total_assertion_count: usize,
    /// Total `<saml:EncryptedAssertion>` elements anywhere in the document.
    pub total_encrypted_assertion_count: usize,
    /// `true` when a single direct `<saml:EncryptedAssertion>` contains exactly one
    /// `<xenc:EncryptedData>` child.
    pub direct_encrypted_assertion_has_single_encrypted_data: bool,
    /// `true` when any `<xenc:CipherReference>` appears in the document.
    pub any_cipher_reference: bool,
}

#[derive(Clone, Copy)]
struct Frame {
    is_root: bool,
    is_response_root: bool,
    is_direct_assertion_of_response: bool,
    is_direct_encrypted_assertion_of_response: bool,
    forbid_comments_and_pis: bool,
}

/// Strips at most a single leading UTF-8 BOM, rejecting a double UTF-8 BOM fail-closed.
pub(crate) fn strip_single_utf8_bom(utf8: &[u8]) -> Result<&[u8], Saml2Error> {
    if utf8.get(..3) == Some(&[0xEF, 0xBB, 0xBF]) {
        let rest = utf8.get(3..).unwrap_or(&[]);
        if rest.get(..3) == Some(&[0xEF, 0xBB, 0xBF]) {
            return Err(Saml2Error::new(
                Saml2FailureKind::InvalidInput,
                "CXML_SAML2_MALFORMED_XML",
            ));
        }
        Ok(rest)
    } else {
        Ok(utf8)
    }
}

/// Validates raw wire or decrypted SAML 2.0 UTF-8 XML bytes before cryptographic verification or
/// DOM parsing: checks DTD prohibition, bounds, double BOM, duplicate `ID`s, comment/PI
/// injection in identifier/value elements, `<ds:RetrievalMethod>` prohibition, and captures
/// structural slot metadata for XSW 1–8 enforcement.
pub fn inspect_wire_safety(
    utf8_xml: &[u8],
    limits: &Saml2Limits,
) -> Result<Saml2WireInspection, Saml2Error> {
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
    let clean = strip_single_utf8_bom(utf8_xml)?;
    let reader_opts = Utf8XmlReaderOptions {
        max_depth: limits.max_depth,
        max_document_bytes: limits.max_xml_bytes,
        max_attributes_per_element: limits.max_attributes_per_element,
        max_namespace_declarations: limits.max_namespace_bindings,
        allow_dtd: false,
        ..Utf8XmlReaderOptions::default()
    };
    let mut reader = Utf8XmlReader::new(clean, reader_opts).map_err(Saml2Error::from)?;

    let mut seen_ids: HashSet<String> = HashSet::new();
    let mut frames: Vec<Frame> = Vec::with_capacity(16);

    let mut root_local = String::new();
    let mut root_ns = String::new();
    let mut root_id: Option<String> = None;
    let mut signature_count = 0usize;
    let mut root_has_direct_sig = false;
    let mut direct_assertion_count = 0usize;
    let mut direct_encrypted_assertion_count = 0usize;
    let mut direct_assertion_has_direct_sig = false;
    let mut direct_assertion_id: Option<String> = None;
    let mut total_assertion_count = 0usize;
    let mut total_encrypted_assertion_count = 0usize;
    let mut direct_enc_data_count = 0usize;
    let mut any_cipher_ref = false;

    while let Some(ev) = reader.read_event().map_err(Saml2Error::from)? {
        match ev {
            XmlEvent::StartElement {
                local_name,
                namespace_uri,
                attributes,
                ..
            } => {
                let ns = namespace_uri.as_deref().unwrap_or("");
                let parent = frames.last().copied();
                let is_root = parent.is_none();

                let mut elem_id: Option<String> = None;
                for attr in &attributes {
                    let is_saml_id = attr.namespace_uri.is_none() && attr.local_name == "ID";
                    let is_sec_id =
                        is_security_id_attribute(attr.namespace_uri.as_deref(), &attr.local_name);
                    if is_sec_id {
                        let raw_val = attr.value.as_str();
                        let val = if attr.namespace_uri.as_deref() == Some(XML_NS_URI) {
                            raw_val.trim()
                        } else {
                            raw_val
                        };
                        if val.trim().is_empty() {
                            return Err(Saml2Error::new(
                                Saml2FailureKind::InvalidInput,
                                "CXML_SAML2_EMPTY_ID",
                            ));
                        }
                        validate_saml_id(val)?;
                        if seen_ids.len() >= limits.max_ids_in_document {
                            return Err(Saml2Error::new(
                                Saml2FailureKind::LimitExceeded,
                                "CXML_SAML2_LIMIT_IDS",
                            ));
                        }
                        if !seen_ids.insert(val.to_owned()) {
                            return Err(Saml2Error::new(
                                Saml2FailureKind::SecurityViolation,
                                "CXML_SAML2_DUPLICATE_ID",
                            ));
                        }
                        if is_saml_id {
                            elem_id = Some(val.to_owned());
                        }
                    }
                }

                if is_root {
                    root_local = local_name.clone();
                    root_ns = ns.to_owned();
                    root_id = elem_id.clone();
                }

                if ns == XMLDSIG_NS_URI && local_name == "RetrievalMethod" {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::SecurityViolation,
                        "CXML_SAML2_RETRIEVAL_METHOD_FORBIDDEN",
                    ));
                }

                if ns == XMLDSIG_NS_URI && local_name == "Signature" {
                    signature_count = signature_count.saturating_add(1);
                    if let Some(p) = parent {
                        if p.is_root {
                            root_has_direct_sig = true;
                        } else if p.is_direct_assertion_of_response {
                            direct_assertion_has_direct_sig = true;
                        }
                    }
                }

                if ns == XMLENC_NS_URI && local_name == "CipherReference" {
                    any_cipher_ref = true;
                }

                let is_response_root =
                    is_root && ns == SAML2_PROTOCOL_NS_URI && local_name == "Response";
                let mut is_direct_assertion_of_response = false;
                let mut is_direct_encrypted_assertion_of_response = false;

                if ns == SAML2_ASSERTION_NS_URI && local_name == "Assertion" {
                    total_assertion_count = total_assertion_count.saturating_add(1);
                    if parent.is_some_and(|p| p.is_response_root) {
                        direct_assertion_count = direct_assertion_count.saturating_add(1);
                        is_direct_assertion_of_response = true;
                        direct_assertion_id = elem_id;
                    }
                } else if ns == SAML2_ASSERTION_NS_URI && local_name == "EncryptedAssertion" {
                    total_encrypted_assertion_count =
                        total_encrypted_assertion_count.saturating_add(1);
                    if parent.is_some_and(|p| p.is_response_root) {
                        direct_encrypted_assertion_count =
                            direct_encrypted_assertion_count.saturating_add(1);
                        is_direct_encrypted_assertion_of_response = true;
                    }
                } else if ns == XMLENC_NS_URI
                    && local_name == "EncryptedData"
                    && parent.is_some_and(|p| p.is_direct_encrypted_assertion_of_response)
                {
                    direct_enc_data_count = direct_enc_data_count.saturating_add(1);
                }

                let forbid_comments_and_pis = parent.is_some_and(|p| p.forbid_comments_and_pis)
                    || is_comment_forbidden_element(ns, &local_name);

                frames.push(Frame {
                    is_root,
                    is_response_root,
                    is_direct_assertion_of_response,
                    is_direct_encrypted_assertion_of_response,
                    forbid_comments_and_pis,
                });
            }
            XmlEvent::EndElement { .. } => {
                if frames.pop().is_none() {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::InvalidInput,
                        "CXML_SAML2_MALFORMED_XML",
                    ));
                }
            }
            XmlEvent::Comment(_) => {
                if frames.last().is_some_and(|f| f.forbid_comments_and_pis) {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::SecurityViolation,
                        "CXML_SAML2_COMMENT_INJECTION",
                    ));
                }
            }
            XmlEvent::ProcessingInstruction { .. } => {
                if frames.last().is_some_and(|f| f.forbid_comments_and_pis) {
                    return Err(Saml2Error::new(
                        Saml2FailureKind::SecurityViolation,
                        "CXML_SAML2_PI_INJECTION",
                    ));
                }
            }
            XmlEvent::XmlDeclaration(_) | XmlEvent::Text(_) | XmlEvent::CData(_) => {}
        }
    }

    if root_local.is_empty() {
        return Err(Saml2Error::new(
            Saml2FailureKind::InvalidInput,
            "CXML_SAML2_EMPTY_INPUT",
        ));
    }

    Ok(Saml2WireInspection {
        root_local_name: root_local,
        root_namespace_uri: root_ns,
        root_id,
        signature_count,
        root_has_direct_signature: root_has_direct_sig,
        direct_assertion_count,
        direct_encrypted_assertion_count,
        direct_assertion_has_direct_signature: direct_assertion_has_direct_sig,
        direct_assertion_id,
        total_assertion_count,
        total_encrypted_assertion_count,
        direct_encrypted_assertion_has_single_encrypted_data: direct_encrypted_assertion_count == 1
            && direct_enc_data_count == 1,
        any_cipher_reference: any_cipher_ref,
    })
}

fn is_comment_forbidden_element(ns: &str, local: &str) -> bool {
    if ns == SAML2_ASSERTION_NS_URI {
        return matches!(
            local,
            "NameID"
                | "BaseID"
                | "Issuer"
                | "Audience"
                | "AuthnContextClassRef"
                | "AuthnContextDeclRef"
                | "AuthenticatingAuthority"
                | "AttributeValue"
                | "SubjectConfirmationData"
        );
    }
    if ns == SAML2_PROTOCOL_NS_URI {
        return matches!(
            local,
            "StatusMessage" | "SessionIndex" | "Artifact" | "RequesterID"
        );
    }
    if ns == SAML2_METADATA_NS_URI {
        return matches!(
            local,
            "NameIDFormat"
                | "OrganizationName"
                | "OrganizationDisplayName"
                | "OrganizationURL"
                | "ServiceName"
        );
    }
    if ns == XMLDSIG_NS_URI {
        return matches!(
            local,
            "KeyName" | "X509Certificate" | "DigestValue" | "SignatureValue"
        );
    }
    if ns == XMLENC_NS_URI {
        return local == "CipherValue";
    }
    false
}
