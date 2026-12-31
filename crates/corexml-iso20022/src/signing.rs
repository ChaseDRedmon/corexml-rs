//! Dual-reference ISO 20022 XMLDSig signing and XSW-safe verification binding both `<AppHdr>`
//! and `<Document>` by distinct `Id` attributes.

use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_core::{ScrubbedBuf, Utf8XmlWriter, Utf8XmlWriterOptions};
use corexml_crypto::{
    XmlDigestAlgorithm, XmlDigestSigner, XmlKeyInfo, XmlSecurityLimits, XmlSignatureAlgorithm,
    XmlSignatureProfile, XmlTransformAlgorithm, XmlTrustPolicy, sign_multi_reference_enveloped_xml,
    verify_xml_signature,
};
use corexml_dom::{NodeId, XmlDocument, XmlDocumentOptions, XmlIdAttributeRule};

use crate::envelope::{
    Iso20022DocumentMetadata, Iso20022EnvelopeReader, Iso20022EnvelopeValidationOptions,
    Iso20022MessageHeader,
};
use crate::error::{
    APP_HDR_ELEMENT, DOCUMENT_ELEMENT, Iso20022Error, Iso20022ErrorCode, XMLDSIG_NS,
};

/// Immutable ISO 20022 dual-reference XMLDSig profile binding `<AppHdr>` and `<Document>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Iso20022SignatureProfile {
    /// Underlying [`XmlSignatureProfile`] enforced by `corexml-crypto`.
    pub underlying: XmlSignatureProfile,
    /// Default digest algorithm emitted during signing.
    pub default_digest_algorithm: XmlDigestAlgorithm,
    /// Default canonicalization algorithm emitted during signing.
    pub default_c14n_algorithm: XmlCanonicalizationAlgorithm,
}

impl Iso20022SignatureProfile {
    /// Builds a custom dual-reference ISO 20022 profile over allowlisted modern algorithms.
    pub fn custom(
        name: &'static str,
        allowed_signature_algorithms: Vec<XmlSignatureAlgorithm>,
        allowed_digest_algorithms: Vec<XmlDigestAlgorithm>,
        default_digest_algorithm: XmlDigestAlgorithm,
        c14n_algorithm: XmlCanonicalizationAlgorithm,
        minimum_rsa_key_size_bits: usize,
    ) -> Result<Self, Iso20022Error> {
        if minimum_rsa_key_size_bits < 2048 {
            return Err(Iso20022Error::new(
                Iso20022ErrorCode::WeakAlgorithmRejected,
                "Minimum RSA key size must be at least 2048 bits.",
            ));
        }
        if !matches!(
            c14n_algorithm,
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments
                | XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments
        ) {
            return Err(Iso20022Error::new(
                Iso20022ErrorCode::WeakAlgorithmRejected,
                "ISO 20022 dual-reference profile requires Exc-C14N 1.0 or C14N 1.1 without comments.",
            ));
        }
        let transform = match c14n_algorithm {
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments => {
                XmlTransformAlgorithm::ExclusiveC14n10WithoutComments
            }
            XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments => {
                XmlTransformAlgorithm::InclusiveC14n11WithoutComments
            }
            _ => XmlTransformAlgorithm::ExclusiveC14n10WithoutComments,
        };
        let underlying = XmlSignatureProfile {
            name,
            allowed_signature_algorithms,
            allowed_digest_algorithms,
            allowed_c14n_algorithms: vec![c14n_algorithm],
            allowed_transforms: vec![XmlTransformAlgorithm::EnvelopedSignature, transform],
            id_attribute_rules: vec![XmlIdAttributeRule::ID],
            minimum_rsa_key_size_bits,
            allow_whole_document_reference: false,
            allow_same_document_id_reference: true,
            allow_detached_reference: false,
            allow_multiple_references: true,
            limits: XmlSecurityLimits::default(),
        };
        Ok(Self {
            underlying,
            default_digest_algorithm,
            default_c14n_algorithm: c14n_algorithm,
        })
    }

    /// Dual-reference RSA-SHA256 + SHA-256 + Exc-C14N 1.0 profile.
    #[must_use]
    pub fn rsa_sha256_exc_c14n() -> Self {
        Self::preset(
            "cxml-iso20022-rsa-sha256-exc-c14n/v1",
            vec![XmlSignatureAlgorithm::RsaSha256],
            vec![XmlDigestAlgorithm::Sha256],
            XmlDigestAlgorithm::Sha256,
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            2048,
        )
    }

    /// Dual-reference RSA-SHA256 + SHA-256 + C14N 1.1 profile.
    #[must_use]
    pub fn rsa_sha256_c14n11() -> Self {
        Self::preset(
            "cxml-iso20022-rsa-sha256-c14n11/v1",
            vec![XmlSignatureAlgorithm::RsaSha256],
            vec![XmlDigestAlgorithm::Sha256],
            XmlDigestAlgorithm::Sha256,
            XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
            2048,
        )
    }

    /// Dual-reference ECDSA-P256-SHA256 + SHA-256 + Exc-C14N 1.0 profile.
    #[must_use]
    pub fn ecdsa_sha256_exc_c14n() -> Self {
        Self::preset(
            "cxml-iso20022-ecdsa-sha256-exc-c14n/v1",
            vec![XmlSignatureAlgorithm::EcdsaP256Sha256],
            vec![XmlDigestAlgorithm::Sha256],
            XmlDigestAlgorithm::Sha256,
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            2048,
        )
    }

    /// Strict classical dual-reference profile (RSA >= 3072, P-384/P-521, SHA-384/512, Exc-C14N 1.0).
    #[must_use]
    pub fn strict_classical_exc_c14n() -> Self {
        Self::strict_classical(
            "cxml-iso20022-strict-classical-exc-c14n/v1",
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        )
    }

    /// Strict classical dual-reference profile (RSA >= 3072, P-384/P-521, SHA-384/512, C14N 1.1).
    #[must_use]
    pub fn strict_classical_c14n11() -> Self {
        Self::strict_classical(
            "cxml-iso20022-strict-classical-c14n11/v1",
            XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
        )
    }

    /// Strict classical dual-reference RSASSA-PSS-SHA384 + SHA-384 + Exc-C14N 1.0 profile.
    #[must_use]
    pub fn rsa_pss_sha384_exc_c14n() -> Self {
        Self::preset(
            "cxml-iso20022-rsapss-sha384-exc-c14n/v1",
            vec![XmlSignatureAlgorithm::RsaPssSha384],
            vec![XmlDigestAlgorithm::Sha384],
            XmlDigestAlgorithm::Sha384,
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            3072,
        )
    }

    /// Strict classical dual-reference ECDSA-P384-SHA384 + SHA-384 + Exc-C14N 1.0 profile.
    #[must_use]
    pub fn ecdsa_sha384_exc_c14n() -> Self {
        Self::preset(
            "cxml-iso20022-ecdsa-sha384-exc-c14n/v1",
            vec![XmlSignatureAlgorithm::EcdsaP384Sha384],
            vec![XmlDigestAlgorithm::Sha384],
            XmlDigestAlgorithm::Sha384,
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            3072,
        )
    }

    /// Post-quantum dual-reference ISO 20022 profile (`ML-DSA-65`/`ML-DSA-87`, SHA-384/512).
    #[cfg(feature = "post-quantum")]
    #[must_use]
    pub fn post_quantum_v1() -> Self {
        Self::preset(
            "cxml-iso20022-pq-exc-c14n/v1",
            vec![
                XmlSignatureAlgorithm::MlDsa65,
                XmlSignatureAlgorithm::MlDsa87,
            ],
            vec![XmlDigestAlgorithm::Sha384, XmlDigestAlgorithm::Sha512],
            XmlDigestAlgorithm::Sha384,
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            3072,
        )
    }

    /// CNSA 2.0 dual-reference ISO 20022 profile (`ML-DSA-87`, SHA-384/512).
    #[cfg(feature = "post-quantum")]
    #[must_use]
    pub fn cnsa20_v1() -> Self {
        Self::preset(
            "cxml-iso20022-cnsa20-exc-c14n/v1",
            vec![XmlSignatureAlgorithm::MlDsa87],
            vec![XmlDigestAlgorithm::Sha384, XmlDigestAlgorithm::Sha512],
            XmlDigestAlgorithm::Sha384,
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            3072,
        )
    }

    /// Directional transition dual-reference ISO 20022 profile accepting post-quantum
    /// (`ML-DSA-65/87`) and strict classical (`RSA >= 3072`, `P-384/P-521`, `SHA-384/512`).
    #[must_use]
    pub fn transition_pq_strict_classical_exc_c14n() -> Self {
        Self::preset(
            "cxml-iso20022-transition-pq-strict-classical-exc-c14n/v1",
            vec![
                XmlSignatureAlgorithm::MlDsa65,
                XmlSignatureAlgorithm::MlDsa87,
                XmlSignatureAlgorithm::RsaPssSha384,
                XmlSignatureAlgorithm::RsaPssSha512,
                XmlSignatureAlgorithm::EcdsaP384Sha384,
                XmlSignatureAlgorithm::EcdsaP521Sha512,
                XmlSignatureAlgorithm::RsaSha384,
                XmlSignatureAlgorithm::RsaSha512,
            ],
            vec![XmlDigestAlgorithm::Sha384, XmlDigestAlgorithm::Sha512],
            XmlDigestAlgorithm::Sha384,
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            3072,
        )
    }

    fn strict_classical(name: &'static str, c14n: XmlCanonicalizationAlgorithm) -> Self {
        Self::preset(
            name,
            vec![
                XmlSignatureAlgorithm::RsaPssSha384,
                XmlSignatureAlgorithm::RsaPssSha512,
                XmlSignatureAlgorithm::EcdsaP384Sha384,
                XmlSignatureAlgorithm::EcdsaP521Sha512,
                XmlSignatureAlgorithm::RsaSha384,
                XmlSignatureAlgorithm::RsaSha512,
            ],
            vec![XmlDigestAlgorithm::Sha384, XmlDigestAlgorithm::Sha512],
            XmlDigestAlgorithm::Sha384,
            c14n,
            3072,
        )
    }

    fn preset(
        name: &'static str,
        allowed_signature_algorithms: Vec<XmlSignatureAlgorithm>,
        allowed_digest_algorithms: Vec<XmlDigestAlgorithm>,
        default_digest_algorithm: XmlDigestAlgorithm,
        c14n_algorithm: XmlCanonicalizationAlgorithm,
        minimum_rsa_key_size_bits: usize,
    ) -> Self {
        let transform = match c14n_algorithm {
            XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments => {
                XmlTransformAlgorithm::InclusiveC14n11WithoutComments
            }
            _ => XmlTransformAlgorithm::ExclusiveC14n10WithoutComments,
        };
        let underlying = XmlSignatureProfile {
            name,
            allowed_signature_algorithms,
            allowed_digest_algorithms,
            allowed_c14n_algorithms: vec![c14n_algorithm],
            allowed_transforms: vec![XmlTransformAlgorithm::EnvelopedSignature, transform],
            id_attribute_rules: vec![XmlIdAttributeRule::ID],
            minimum_rsa_key_size_bits,
            allow_whole_document_reference: false,
            allow_same_document_id_reference: true,
            allow_detached_reference: false,
            allow_multiple_references: true,
            limits: XmlSecurityLimits::default(),
        };
        Self {
            underlying,
            default_digest_algorithm,
            default_c14n_algorithm: c14n_algorithm,
        }
    }
}

/// Options controlling dual-reference ISO 20022 envelope signing.
#[derive(Debug, Clone)]
pub struct Iso20022SigningOptions {
    /// Immutable ISO 20022 signature profile.
    pub profile: Iso20022SignatureProfile,
    /// Envelope validation options enforced prior to signing.
    pub envelope_options: Iso20022EnvelopeValidationOptions,
}

impl Default for Iso20022SigningOptions {
    fn default() -> Self {
        Self {
            profile: Iso20022SignatureProfile::strict_classical_exc_c14n(),
            envelope_options: Iso20022EnvelopeValidationOptions::default(),
        }
    }
}

/// Options controlling XSW-safe dual-reference ISO 20022 verification.
#[derive(Debug, Clone)]
pub struct Iso20022VerificationOptions {
    /// Immutable ISO 20022 signature profile.
    pub profile: Iso20022SignatureProfile,
    /// Envelope validation options enforced strictly on the verified canonical slices.
    pub envelope_options: Iso20022EnvelopeValidationOptions,
    /// Whether `AppHdr/MsgDefIdr` must match `<Document>` namespace definition ID. Defaults to `true`.
    pub require_msg_def_idr_match: bool,
}

impl Default for Iso20022VerificationOptions {
    fn default() -> Self {
        Self {
            profile: Iso20022SignatureProfile::strict_classical_exc_c14n(),
            envelope_options: Iso20022EnvelopeValidationOptions::default(),
            require_msg_def_idr_match: true,
        }
    }
}

/// Verified canonical `<AppHdr>` and `<Document>` slices extracted only after dual-reference
/// XMLDSig verification and XSW/slot enforcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Iso20022VerifiedEnvelope {
    /// Profile name under which the envelope was authenticated.
    pub profile_name: &'static str,
    /// Verified signer key metadata.
    pub signing_key_info: XmlKeyInfo,
    /// Exact canonical verified `<AppHdr>` bytes in zero-on-drop memory.
    pub app_hdr_xml_utf8: ScrubbedBuf,
    /// Exact canonical verified `<Document>` bytes in zero-on-drop memory.
    pub document_xml_utf8: ScrubbedBuf,
    /// `<AppHdr>` metadata parsed strictly from the verified canonical slice.
    pub header: Iso20022MessageHeader,
    /// `<Document>` metadata parsed strictly from the verified canonical slice.
    pub document_metadata: Iso20022DocumentMetadata,
}

/// Signs ISO 20022 envelopes binding both `<AppHdr>` and `<Document>` via distinct `Id` attributes.
#[derive(Debug, Clone, Copy)]
pub struct Iso20022Signer;

impl Iso20022Signer {
    /// Validates strict UTF-8 without BOM and emits a dual-reference `<ds:Signature>` directly
    /// inside the envelope root referencing both `<AppHdr/@Id>` and `<Document/@Id>`.
    pub fn sign_envelope(
        utf8_envelope: &[u8],
        signer: &dyn XmlDigestSigner,
        options: &Iso20022SigningOptions,
    ) -> Result<ScrubbedBuf, Iso20022Error> {
        let mut pre_opts = options.envelope_options.clone();
        pre_opts.allow_signature_element = false;

        let validated = Iso20022EnvelopeReader::validate_envelope(utf8_envelope, &pre_opts, None);
        if let Some(first) = validated.diagnostics.first() {
            return Err(Iso20022Error::from_diagnostic(first));
        }

        let info =
            Iso20022EnvelopeReader::inspect_envelope_structure(utf8_envelope, &pre_opts, false)
                .map_err(|d| Iso20022Error::from_diagnostic(&d))?;

        if info.signature_count > 0 {
            return Err(Iso20022Error::new(
                Iso20022ErrorCode::DuplicateEnvelopeSection,
                "Envelope already contains a <ds:Signature> element.",
            ));
        }
        let app_hdr_id = info
            .app_hdr_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                Iso20022Error::new(
                    Iso20022ErrorCode::MalformedEnvelope,
                    "<AppHdr> must carry a unique Id attribute for dual-reference signing.",
                )
            })?;
        let doc_id = info
            .document_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                Iso20022Error::new(
                    Iso20022ErrorCode::MalformedEnvelope,
                    "<Document> must carry a unique Id attribute for dual-reference signing.",
                )
            })?;
        if app_hdr_id == doc_id {
            return Err(Iso20022Error::new(
                Iso20022ErrorCode::MalformedEnvelope,
                "<AppHdr> and <Document> must have distinct Id attributes.",
            ));
        }

        let doc =
            XmlDocument::parse(utf8_envelope, XmlDocumentOptions::default()).map_err(|_| {
                Iso20022Error::new(
                    Iso20022ErrorCode::MalformedEnvelope,
                    "Failed to parse ISO 20022 envelope for signing.",
                )
            })?;
        let root_id = doc.root().node_id();

        sign_multi_reference_enveloped_xml(
            utf8_envelope,
            root_id,
            &[app_hdr_id, doc_id],
            options.profile.default_c14n_algorithm,
            &[],
            options.profile.default_digest_algorithm,
            signer,
        )
        .map_err(|e| {
            Iso20022Error::new(
                Iso20022ErrorCode::SignatureVerificationFailed,
                format!("Failed to sign ISO 20022 envelope: {e}"),
            )
        })
    }
}

/// Verifies dual-reference ISO 20022 XMLDSig signatures with strict slot and XSW checks.
#[derive(Debug, Clone, Copy)]
pub struct Iso20022Verifier;

impl Iso20022Verifier {
    /// Verifies `signed_utf8_envelope` fail-closed and returns strictly the verified canonical
    /// `<AppHdr>` and `<Document>` slices.
    pub fn verify_envelope(
        signed_utf8_envelope: &[u8],
        trust_policy: &dyn XmlTrustPolicy,
        options: &Iso20022VerificationOptions,
    ) -> Result<Iso20022VerifiedEnvelope, Iso20022Error> {
        let info = Iso20022EnvelopeReader::inspect_envelope_structure(
            signed_utf8_envelope,
            &options.envelope_options,
            true,
        )
        .map_err(|d| Iso20022Error::from_diagnostic(&d))?;

        if info.signature_count != 1 {
            let code = if info.signature_count == 0 {
                Iso20022ErrorCode::SignatureVerificationFailed
            } else {
                Iso20022ErrorCode::DuplicateEnvelopeSection
            };
            return Err(Iso20022Error::new(
                code,
                "Signed ISO 20022 envelope must contain exactly one <ds:Signature>.",
            ));
        }
        let app_hdr_id = info
            .app_hdr_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                Iso20022Error::new(
                    Iso20022ErrorCode::SignatureVerificationFailed,
                    "Both <AppHdr> and <Document> must carry unique Id attributes.",
                )
            })?;
        let doc_id = info
            .document_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                Iso20022Error::new(
                    Iso20022ErrorCode::SignatureVerificationFailed,
                    "Both <AppHdr> and <Document> must carry unique Id attributes.",
                )
            })?;
        if app_hdr_id == doc_id {
            return Err(Iso20022Error::new(
                Iso20022ErrorCode::EnvelopeSwapDetected,
                "<AppHdr> and <Document> share a duplicate Id attribute.",
            ));
        }

        let dom = XmlDocument::parse(
            signed_utf8_envelope,
            XmlDocumentOptions {
                max_document_bytes: options.envelope_options.max_document_bytes,
                ..XmlDocumentOptions::default()
            },
        )
        .map_err(|_| {
            Iso20022Error::new(
                Iso20022ErrorCode::MalformedEnvelope,
                "Failed to parse signed ISO 20022 envelope.",
            )
        })?;

        let (app_hdr_node, doc_node, sig_node) = find_direct_envelope_slots(&dom, &info)?;

        let verified = verify_xml_signature(
            signed_utf8_envelope,
            &options.profile.underlying,
            trust_policy,
            None,
            None,
        )
        .map_err(|e| {
            Iso20022Error::new(
                Iso20022ErrorCode::SignatureVerificationFailed,
                format!("ISO 20022 XMLDSig verification failed: {e}"),
            )
        })?;

        if verified.signature_node != sig_node {
            return Err(Iso20022Error::new(
                Iso20022ErrorCode::EnvelopeSwapDetected,
                "Verified <ds:Signature> is not the direct envelope root child.",
            ));
        }
        if verified.references.len() != 2 {
            return Err(Iso20022Error::new(
                Iso20022ErrorCode::SignatureVerificationFailed,
                "Expected exactly two verified XMLDSig references (<AppHdr> and <Document>).",
            ));
        }

        let expected_hdr_uri = format!("#{app_hdr_id}");
        let expected_doc_uri = format!("#{doc_id}");
        let mut hdr_bytes: Option<ScrubbedBuf> = None;
        let mut doc_bytes: Option<ScrubbedBuf> = None;

        for vref in &verified.references {
            if vref.uri == expected_hdr_uri && vref.target_node == Some(app_hdr_node) {
                if hdr_bytes.is_some() {
                    return Err(Iso20022Error::new(
                        Iso20022ErrorCode::EnvelopeSwapDetected,
                        "Duplicate <AppHdr> reference detected.",
                    ));
                }
                hdr_bytes = Some(vref.verified_target_xml_utf8.clone());
            } else if vref.uri == expected_doc_uri && vref.target_node == Some(doc_node) {
                if doc_bytes.is_some() {
                    return Err(Iso20022Error::new(
                        Iso20022ErrorCode::EnvelopeSwapDetected,
                        "Duplicate <Document> reference detected.",
                    ));
                }
                doc_bytes = Some(vref.verified_target_xml_utf8.clone());
            } else {
                return Err(Iso20022Error::new(
                    Iso20022ErrorCode::EnvelopeSwapDetected,
                    "Verified XMLDSig reference does not match expected <AppHdr> or <Document> envelope slot.",
                ));
            }
        }

        let verified_hdr = hdr_bytes.ok_or_else(|| {
            Iso20022Error::new(
                Iso20022ErrorCode::EnvelopeSwapDetected,
                "Missing verified <AppHdr> slot reference.",
            )
        })?;
        let verified_doc = doc_bytes.ok_or_else(|| {
            Iso20022Error::new(
                Iso20022ErrorCode::EnvelopeSwapDetected,
                "Missing verified <Document> slot reference.",
            )
        })?;

        let synthetic = build_canonical_envelope(
            &info.root_local_name,
            &info.root_namespace_uri,
            verified_hdr.as_slice(),
            verified_doc.as_slice(),
        )?;

        let mut post_opts = options.envelope_options.clone();
        post_opts.require_msg_def_idr_match = options.require_msg_def_idr_match;
        post_opts.allow_signature_element = false;

        let validated =
            Iso20022EnvelopeReader::validate_envelope(synthetic.as_slice(), &post_opts, None);
        if let Some(first) = validated.diagnostics.first() {
            return Err(Iso20022Error::from_diagnostic(first));
        }

        let header = validated.header.ok_or_else(|| {
            Iso20022Error::new(
                Iso20022ErrorCode::MissingAppHdr,
                "Verified canonical envelope is missing <AppHdr> metadata.",
            )
        })?;
        let document_metadata = validated.document.ok_or_else(|| {
            Iso20022Error::new(
                Iso20022ErrorCode::MissingDocument,
                "Verified canonical envelope is missing <Document> metadata.",
            )
        })?;

        Ok(Iso20022VerifiedEnvelope {
            profile_name: options.profile.underlying.name,
            signing_key_info: verified.signing_key_info,
            app_hdr_xml_utf8: verified_hdr,
            document_xml_utf8: verified_doc,
            header,
            document_metadata,
        })
    }
}

fn find_direct_envelope_slots(
    dom: &XmlDocument,
    info: &crate::envelope::EnvelopeStructureInfo,
) -> Result<(NodeId, NodeId, NodeId), Iso20022Error> {
    let mut app_hdr_node = None;
    let mut doc_node = None;
    let mut sig_node = None;

    for el in dom.root().child_elements() {
        if el.local_name() == APP_HDR_ELEMENT && el.namespace_uri() == info.app_hdr_namespace_uri {
            app_hdr_node = Some(el.node_id());
        } else if el.local_name() == DOCUMENT_ELEMENT
            && el.namespace_uri() == info.document_namespace_uri
        {
            doc_node = Some(el.node_id());
        } else if el.local_name() == "Signature" && el.namespace_uri() == XMLDSIG_NS {
            sig_node = Some(el.node_id());
        }
    }

    match (app_hdr_node, doc_node, sig_node) {
        (Some(h), Some(d), Some(s)) => Ok((h, d, s)),
        _ => Err(Iso20022Error::new(
            Iso20022ErrorCode::EnvelopeSwapDetected,
            "Envelope root is missing direct <AppHdr>, <Document>, or <ds:Signature> child slots.",
        )),
    }
}

fn build_canonical_envelope(
    root_local: &str,
    root_ns: &str,
    verified_hdr: &[u8],
    verified_doc: &[u8],
) -> Result<ScrubbedBuf, Iso20022Error> {
    let hdr_str = std::str::from_utf8(verified_hdr).map_err(|_| {
        Iso20022Error::new(
            Iso20022ErrorCode::InvalidUtf8,
            "Verified <AppHdr> slice is not valid UTF-8.",
        )
    })?;
    let doc_str = std::str::from_utf8(verified_doc).map_err(|_| {
        Iso20022Error::new(
            Iso20022ErrorCode::InvalidUtf8,
            "Verified <Document> slice is not valid UTF-8.",
        )
    })?;

    let mut writer = Utf8XmlWriter::with_capacity(
        verified_hdr
            .len()
            .saturating_add(verified_doc.len())
            .saturating_add(128),
        Utf8XmlWriterOptions::default(),
    );
    writer.write_start_element(root_local).map_err(|_| {
        Iso20022Error::new(
            Iso20022ErrorCode::MalformedEnvelope,
            "Failed to build canonical ISO 20022 envelope wrapper.",
        )
    })?;
    if !root_ns.is_empty() {
        writer.write_namespace_decl(None, root_ns).map_err(|_| {
            Iso20022Error::new(
                Iso20022ErrorCode::MalformedEnvelope,
                "Failed to write canonical envelope namespace.",
            )
        })?;
    }
    // corexml-lint: allow(CXML8020) -- reassembles verified `<AppHdr>` XML slice into canonical envelope
    writer.write_raw_xml(hdr_str).map_err(|_| {
        Iso20022Error::new(
            Iso20022ErrorCode::MalformedEnvelope,
            "Failed to write verified <AppHdr> into canonical envelope.",
        )
    })?;
    // corexml-lint: allow(CXML8020) -- reassembles verified `<Document>` XML slice into canonical envelope
    writer.write_raw_xml(doc_str).map_err(|_| {
        Iso20022Error::new(
            Iso20022ErrorCode::MalformedEnvelope,
            "Failed to write verified <Document> into canonical envelope.",
        )
    })?;
    writer.write_end_element().map_err(|_| {
        Iso20022Error::new(
            Iso20022ErrorCode::MalformedEnvelope,
            "Failed to close canonical ISO 20022 envelope wrapper.",
        )
    })?;
    writer.finish().map_err(|_| {
        Iso20022Error::new(
            Iso20022ErrorCode::MalformedEnvelope,
            "Failed to finalize canonical envelope wrapper.",
        )
    })
}
