//! Fail-closed XMLDSig 1.1 security profile definitions and strict classical presets.

use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_dom::XmlIdAttributeRule;

use crate::algorithms::{XmlDigestAlgorithm, XmlSignatureAlgorithm, XmlTransformAlgorithm};
use crate::limits::XmlSecurityLimits;

/// Immutable allowlist profile governing XMLDSig 1.1 verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlSignatureProfile {
    /// Stable profile identifier.
    pub name: &'static str,
    /// Permitted signature algorithms.
    pub allowed_signature_algorithms: Vec<XmlSignatureAlgorithm>,
    /// Permitted digest algorithms.
    pub allowed_digest_algorithms: Vec<XmlDigestAlgorithm>,
    /// Permitted canonicalization algorithms for `<ds:CanonicalizationMethod>`.
    pub allowed_c14n_algorithms: Vec<XmlCanonicalizationAlgorithm>,
    /// Permitted transform algorithms inside `<ds:Reference>/<ds:Transforms>`.
    pub allowed_transforms: Vec<XmlTransformAlgorithm>,
    /// Exact-match attribute rules recognized as XML IDs when resolving `#id` references.
    pub id_attribute_rules: Vec<XmlIdAttributeRule>,
    /// Minimum RSA modulus size in bits.
    pub minimum_rsa_key_size_bits: usize,
    /// Whether `URI=""` whole-document enveloped references are allowed.
    pub allow_whole_document_reference: bool,
    /// Whether same-document `URI="#id"` references are allowed.
    pub allow_same_document_id_reference: bool,
    /// Whether caller-supplied detached resource references are allowed.
    pub allow_detached_reference: bool,
    /// Whether more than one `<ds:Reference>` element is allowed.
    pub allow_multiple_references: bool,
    /// Bounded resource limits enforced across preflight, C14N, Base64, and verification.
    pub limits: XmlSecurityLimits,
}

impl XmlSignatureProfile {
    /// Strict classical enveloped preset: RSA >= 3072, ECDSA P-384/P-521, SHA-384/512,
    /// Exc-C14N 1.0 / C14N 1.1 without comments, all 6 security ID rules.
    #[must_use]
    pub fn strict_classical_enveloped() -> Self {
        Self {
            name: "cxml-xmldsig-strict-classical-enveloped/v1",
            allowed_signature_algorithms: vec![
                XmlSignatureAlgorithm::RsaSha384,
                XmlSignatureAlgorithm::RsaSha512,
                XmlSignatureAlgorithm::RsaPssSha384,
                XmlSignatureAlgorithm::RsaPssSha512,
                XmlSignatureAlgorithm::EcdsaP384Sha384,
                XmlSignatureAlgorithm::EcdsaP521Sha512,
            ],
            allowed_digest_algorithms: vec![XmlDigestAlgorithm::Sha384, XmlDigestAlgorithm::Sha512],
            allowed_c14n_algorithms: vec![
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
                XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
            ],
            allowed_transforms: vec![
                XmlTransformAlgorithm::EnvelopedSignature,
                XmlTransformAlgorithm::ExclusiveC14n10WithoutComments,
                XmlTransformAlgorithm::InclusiveC14n11WithoutComments,
            ],
            id_attribute_rules: XmlIdAttributeRule::ALL_SECURITY_ID_RULES.to_vec(),
            minimum_rsa_key_size_bits: 3072,
            allow_whole_document_reference: true,
            allow_same_document_id_reference: true,
            allow_detached_reference: false,
            allow_multiple_references: false,
            limits: XmlSecurityLimits::default(),
        }
    }

    /// TEFCA / SAML 2.0 enveloped assertion profile (RSA >= 2048, ECDSA P-256/384/521,
    /// SHA-256/384/512, Exc-C14N 1.0 without comments, `#ID` reference).
    #[must_use]
    pub fn saml2_tefca_enveloped() -> Self {
        Self {
            name: "cxml-xmldsig-saml2-tefca-enveloped/v1",
            allowed_signature_algorithms: vec![
                XmlSignatureAlgorithm::RsaSha256,
                XmlSignatureAlgorithm::RsaSha384,
                XmlSignatureAlgorithm::RsaSha512,
                XmlSignatureAlgorithm::RsaPssSha256,
                XmlSignatureAlgorithm::RsaPssSha384,
                XmlSignatureAlgorithm::RsaPssSha512,
                XmlSignatureAlgorithm::EcdsaP256Sha256,
                XmlSignatureAlgorithm::EcdsaP384Sha384,
                XmlSignatureAlgorithm::EcdsaP521Sha512,
            ],
            allowed_digest_algorithms: vec![
                XmlDigestAlgorithm::Sha256,
                XmlDigestAlgorithm::Sha384,
                XmlDigestAlgorithm::Sha512,
            ],
            allowed_c14n_algorithms: vec![
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            ],
            allowed_transforms: vec![
                XmlTransformAlgorithm::EnvelopedSignature,
                XmlTransformAlgorithm::ExclusiveC14n10WithoutComments,
            ],
            id_attribute_rules: vec![XmlIdAttributeRule::SAML_ID, XmlIdAttributeRule::ID],
            minimum_rsa_key_size_bits: 2048,
            allow_whole_document_reference: false,
            allow_same_document_id_reference: true,
            allow_detached_reference: false,
            allow_multiple_references: false,
            limits: XmlSecurityLimits::default(),
        }
    }

    /// SOAP / WS-Security multi-reference profile (`wsu:Id`, `Id`, `ID`, `id`, `AssertionID`,
    /// `xml:id`, Exc-C14N 1.0 without comments).
    #[must_use]
    pub fn soap_multi_reference() -> Self {
        Self {
            name: "cxml-xmldsig-soap-multi-reference/v1",
            allowed_signature_algorithms: vec![
                XmlSignatureAlgorithm::RsaSha256,
                XmlSignatureAlgorithm::RsaSha384,
                XmlSignatureAlgorithm::RsaSha512,
                XmlSignatureAlgorithm::RsaPssSha256,
                XmlSignatureAlgorithm::RsaPssSha384,
                XmlSignatureAlgorithm::RsaPssSha512,
                XmlSignatureAlgorithm::EcdsaP256Sha256,
                XmlSignatureAlgorithm::EcdsaP384Sha384,
                XmlSignatureAlgorithm::EcdsaP521Sha512,
            ],
            allowed_digest_algorithms: vec![
                XmlDigestAlgorithm::Sha256,
                XmlDigestAlgorithm::Sha384,
                XmlDigestAlgorithm::Sha512,
            ],
            allowed_c14n_algorithms: vec![
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
                XmlCanonicalizationAlgorithm::InclusiveC14n10WithoutComments,
                XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
            ],
            allowed_transforms: vec![
                XmlTransformAlgorithm::EnvelopedSignature,
                XmlTransformAlgorithm::ExclusiveC14n10WithoutComments,
                XmlTransformAlgorithm::InclusiveC14n10WithoutComments,
                XmlTransformAlgorithm::InclusiveC14n11WithoutComments,
            ],
            id_attribute_rules: XmlIdAttributeRule::ALL_SECURITY_ID_RULES.to_vec(),
            minimum_rsa_key_size_bits: 2048,
            allow_whole_document_reference: true,
            allow_same_document_id_reference: true,
            allow_detached_reference: false,
            allow_multiple_references: true,
            limits: XmlSecurityLimits::default(),
        }
    }

    /// Profile allowing enveloping (`<ds:Object Id="...">`), detached (caller-supplied resource
    /// map only — never network/file I/O!), and multi-reference signatures.
    #[must_use]
    pub fn enveloping_and_detached() -> Self {
        Self {
            name: "cxml-xmldsig-enveloping-detached/v1",
            allow_detached_reference: true,
            allow_multiple_references: true,
            ..Self::soap_multi_reference()
        }
    }

    /// Explicitly opts this profile into W3C XML-Signature XPath Filter 2.0 transforms.
    ///
    /// Legacy XMLDSig XPath 1.0 (`http://www.w3.org/TR/1999/REC-xpath-19991116`) and XSLT
    /// remain permanently rejected.
    #[must_use]
    pub fn with_xpath_filter2(mut self) -> Self {
        if !self
            .allowed_transforms
            .contains(&XmlTransformAlgorithm::XPathFilter2)
        {
            self.allowed_transforms
                .push(XmlTransformAlgorithm::XPathFilter2);
        }
        self
    }

    /// Post-quantum enveloped preset allowing ONLY `ML-DSA-65` and `ML-DSA-87` with
    /// `SHA-384`/`SHA-512` (zero downgrade to classical algorithms).
    #[must_use]
    pub fn post_quantum_enveloped() -> Self {
        Self {
            name: "cxml-xmldsig-post-quantum-enveloped/v1",
            allowed_signature_algorithms: vec![
                XmlSignatureAlgorithm::MlDsa65,
                XmlSignatureAlgorithm::MlDsa87,
            ],
            allowed_digest_algorithms: vec![XmlDigestAlgorithm::Sha384, XmlDigestAlgorithm::Sha512],
            allowed_c14n_algorithms: vec![
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
                XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
            ],
            allowed_transforms: vec![
                XmlTransformAlgorithm::EnvelopedSignature,
                XmlTransformAlgorithm::ExclusiveC14n10WithoutComments,
                XmlTransformAlgorithm::InclusiveC14n11WithoutComments,
            ],
            id_attribute_rules: XmlIdAttributeRule::ALL_SECURITY_ID_RULES.to_vec(),
            minimum_rsa_key_size_bits: 3072,
            allow_whole_document_reference: true,
            allow_same_document_id_reference: true,
            allow_detached_reference: false,
            allow_multiple_references: false,
            limits: XmlSecurityLimits::default(),
        }
    }

    /// Post-quantum enveloped preset allowing all three FIPS 204 parameter sets (`ML-DSA-44/65/87`).
    #[must_use]
    pub fn post_quantum_all_enveloped() -> Self {
        Self {
            name: "cxml-xmldsig-post-quantum-all-enveloped/v1",
            allowed_signature_algorithms: vec![
                XmlSignatureAlgorithm::MlDsa44,
                XmlSignatureAlgorithm::MlDsa65,
                XmlSignatureAlgorithm::MlDsa87,
            ],
            ..Self::post_quantum_enveloped()
        }
    }

    /// CNSA 2.0 strict enveloped preset allowing ONLY `ML-DSA-87` with `SHA-384`/`SHA-512`.
    #[must_use]
    pub fn cnsa20_enveloped() -> Self {
        Self {
            name: "cxml-xmldsig-cnsa20-enveloped/v1",
            allowed_signature_algorithms: vec![XmlSignatureAlgorithm::MlDsa87],
            ..Self::post_quantum_enveloped()
        }
    }
}
