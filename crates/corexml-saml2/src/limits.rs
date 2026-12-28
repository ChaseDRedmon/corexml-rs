//! Bounded resource limits across SAML 2.0 protocol messages, HTTP bindings, and metadata.

use corexml_crypto::XmlSecurityLimits;

use crate::error::{Saml2Error, Saml2FailureKind};

/// Immutable resource limits enforced across all `corexml-saml2` entry points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saml2Limits {
    /// Maximum XML input byte length (default 2 MiB).
    pub max_xml_bytes: usize,
    /// Maximum decoded XML character count (default 2 MiB).
    pub max_decoded_characters: usize,
    /// Maximum XML element nesting depth (default 32, range `1..=1024`).
    pub max_depth: usize,
    /// Maximum attributes per element (default 64).
    pub max_attributes_per_element: usize,
    /// Maximum active namespace bindings (default 64, range `1..=1024`).
    pub max_namespace_bindings: usize,
    /// Maximum `ID` attributes in a single document (default 256).
    pub max_ids_in_document: usize,
    /// Maximum `md:EntityDescriptor` entries in an `md:EntitiesDescriptor` bundle (default 1,000).
    pub max_entities_in_bundle: usize,
    /// Maximum `saml:Attribute` entries per assertion (default 256).
    pub max_attributes_per_assertion: usize,
    /// Maximum `saml:AttributeValue` entries per attribute (default 64).
    pub max_attribute_values_per_attribute: usize,
    /// Maximum `md:KeyDescriptor` entries per role descriptor (default 16).
    pub max_key_descriptors_per_role: usize,
    /// Maximum `ds:X509Certificate` entries in XMLDSig preflight (default 16).
    pub max_certificates_in_key_info: usize,
    /// Maximum `ds:X509Certificate` entries per `md:EntityDescriptor` (default 16, range `1..=256`).
    pub max_certificates_per_entity: usize,
    /// Maximum candidate public-key signature verification attempts (default 16, range `1..=256`).
    pub max_candidate_verification_attempts: usize,
    /// Maximum endpoint entries per role descriptor (default 32).
    pub max_endpoints_per_role: usize,
    /// Maximum inflated bytes for HTTP-Redirect raw DEFLATE payloads (default 256 KiB).
    pub max_decompressed_bytes: usize,
    /// Maximum decompressed-to-compressed ratio for HTTP-Redirect DEFLATE (default 100).
    pub max_compression_ratio: usize,
    /// Maximum compressed bytes for HTTP-Redirect raw DEFLATE payloads (default 128 KiB).
    pub max_compressed_bytes: usize,
    /// Maximum Base64 payload bytes for HTTP-POST binding (default 1 MiB).
    pub max_post_base64_bytes: usize,
    /// Maximum aggregate decoded Base64 bytes in crypto preflight (default 768 KiB).
    pub max_decoded_base64_bytes: usize,
    /// Maximum expanded canonical UTF-8 bytes (default 4 MiB).
    pub max_expanded_canonical_bytes: usize,
    /// Maximum aggregate work units (default 1,000,000).
    pub max_aggregate_work_units: u64,
}

impl Default for Saml2Limits {
    fn default() -> Self {
        Self {
            max_xml_bytes: 2 * 1024 * 1024,
            max_decoded_characters: 2 * 1024 * 1024,
            max_depth: 32,
            max_attributes_per_element: 64,
            max_namespace_bindings: 64,
            max_ids_in_document: 256,
            max_entities_in_bundle: 1_000,
            max_attributes_per_assertion: 256,
            max_attribute_values_per_attribute: 64,
            max_key_descriptors_per_role: 16,
            max_certificates_in_key_info: 16,
            max_certificates_per_entity: 16,
            max_candidate_verification_attempts: 16,
            max_endpoints_per_role: 32,
            max_decompressed_bytes: 256 * 1024,
            max_compression_ratio: 100,
            max_compressed_bytes: 128 * 1024,
            max_post_base64_bytes: 1024 * 1024,
            max_decoded_base64_bytes: 768 * 1024,
            max_expanded_canonical_bytes: 4 * 1024 * 1024,
            max_aggregate_work_units: 1_000_000,
        }
    }
}

impl Saml2Limits {
    /// Bounded preset sized for multi-entity federation metadata bundles (up to 10,000 entities).
    #[must_use]
    pub fn federation_metadata() -> Self {
        Self {
            max_xml_bytes: 64 * 1024 * 1024,
            max_decoded_characters: 64 * 1024 * 1024,
            max_ids_in_document: 32_768,
            max_entities_in_bundle: 10_000,
            max_certificates_in_key_info: 20_000,
            max_decoded_base64_bytes: 16 * 1024 * 1024,
            max_expanded_canonical_bytes: 96 * 1024 * 1024,
            max_aggregate_work_units: 100_000_000,
            ..Self::default()
        }
    }

    /// Validates all quotas fall within safe hard bounds.
    pub fn validate(&self) -> Result<(), Saml2Error> {
        let bad = || Saml2Error::new(Saml2FailureKind::InvalidInput, "CXML_SAML2_INVALID_LIMIT");
        if self.max_xml_bytes == 0
            || self.max_decoded_characters == 0
            || self.max_depth == 0
            || self.max_depth > 1024
            || self.max_attributes_per_element == 0
            || self.max_namespace_bindings == 0
            || self.max_namespace_bindings > 1024
            || self.max_ids_in_document == 0
            || self.max_entities_in_bundle == 0
            || self.max_attributes_per_assertion == 0
            || self.max_attribute_values_per_attribute == 0
            || self.max_key_descriptors_per_role == 0
            || self.max_certificates_in_key_info == 0
            || self.max_certificates_per_entity == 0
            || self.max_certificates_per_entity > 256
            || self.max_candidate_verification_attempts == 0
            || self.max_candidate_verification_attempts > 256
            || self.max_endpoints_per_role == 0
            || self.max_decompressed_bytes == 0
            || self.max_compression_ratio == 0
            || self.max_compressed_bytes == 0
            || self.max_post_base64_bytes == 0
            || self.max_decoded_base64_bytes == 0
            || self.max_expanded_canonical_bytes == 0
            || self.max_aggregate_work_units == 0
        {
            return Err(bad());
        }
        Ok(())
    }

    /// Converts these limits into [`XmlSecurityLimits`] for `corexml-crypto`.
    #[must_use]
    pub fn to_xml_security_limits(&self) -> XmlSecurityLimits {
        XmlSecurityLimits {
            max_input_bytes: self.max_xml_bytes,
            max_decoded_characters: self.max_decoded_characters,
            max_depth: self.max_depth,
            max_attributes_per_element: self.max_attributes_per_element,
            max_namespace_bindings: self.max_namespace_bindings,
            max_ids_in_document: self.max_ids_in_document,
            max_references: 8,
            max_transforms_per_reference: 4,
            max_certificates_in_key_info: self.max_certificates_in_key_info,
            max_decoded_base64_bytes: self.max_decoded_base64_bytes,
            max_encrypted_nodes: 8,
            max_expanded_canonical_bytes: self.max_expanded_canonical_bytes,
            max_aggregate_work_units: self.max_aggregate_work_units,
            max_candidate_verification_attempts: self.max_candidate_verification_attempts,
        }
    }
}
