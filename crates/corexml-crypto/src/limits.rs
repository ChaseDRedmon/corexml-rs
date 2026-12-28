//! Bounded resource limits mirroring all 14 limits from C# CoreXml's `XmlSecurityLimits`.

use crate::error::{XmlSecurityError, XmlSecurityFailureKind};

/// Immutable bounded resource limits enforced before large allocations or cryptographic work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlSecurityLimits {
    /// Maximum permitted input byte length (default `1 MiB`).
    pub max_input_bytes: usize,
    /// Maximum permitted decoded XML character count (default `1_048_576`).
    pub max_decoded_characters: usize,
    /// Maximum permitted element nesting depth (`1..=1024`, default `64`).
    pub max_depth: usize,
    /// Maximum permitted attributes per element (default `64`).
    pub max_attributes_per_element: usize,
    /// Maximum permitted active namespace declarations in scope (`1..=1024`, default `64`).
    pub max_namespace_bindings: usize,
    /// Maximum permitted profile-recognized ID attributes in a single document (default `256`).
    pub max_ids_in_document: usize,
    /// Maximum permitted `ds:Reference` elements (default `8`).
    pub max_references: usize,
    /// Maximum permitted `ds:Transform` elements per reference (default `4`).
    pub max_transforms_per_reference: usize,
    /// Maximum permitted `ds:X509Certificate` elements in `ds:KeyInfo` (default `4`).
    pub max_certificates_in_key_info: usize,
    /// Maximum permitted aggregate decoded Base64 bytes (default `256 KiB`).
    pub max_decoded_base64_bytes: usize,
    /// Maximum permitted `xenc:EncryptedData` / `xenc:EncryptedKey` nodes (default `8`).
    pub max_encrypted_nodes: usize,
    /// Maximum permitted expanded canonical UTF-8 byte output (default `2 MiB`).
    pub max_expanded_canonical_bytes: usize,
    /// Maximum aggregate work units across tokens, attrs, namespaces, and crypto nodes (default `500_000`).
    pub max_aggregate_work_units: u64,
    /// Maximum candidate public-key signature verification attempts (`1..=256`, default `16`).
    pub max_candidate_verification_attempts: usize,
}

impl Default for XmlSecurityLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 1024 * 1024,
            max_decoded_characters: 1024 * 1024,
            max_depth: 64,
            max_attributes_per_element: 64,
            max_namespace_bindings: 64,
            max_ids_in_document: 256,
            max_references: 8,
            max_transforms_per_reference: 4,
            max_certificates_in_key_info: 4,
            max_decoded_base64_bytes: 256 * 1024,
            max_encrypted_nodes: 8,
            max_expanded_canonical_bytes: 2 * 1024 * 1024,
            max_aggregate_work_units: 500_000,
            max_candidate_verification_attempts: 16,
        }
    }
}

impl XmlSecurityLimits {
    /// Validates all 14 limit invariants matching CoreXml's range checks.
    pub fn validate(&self) -> Result<(), XmlSecurityError> {
        let positive = [
            self.max_input_bytes,
            self.max_decoded_characters,
            self.max_attributes_per_element,
            self.max_ids_in_document,
            self.max_references,
            self.max_transforms_per_reference,
            self.max_certificates_in_key_info,
            self.max_decoded_base64_bytes,
            self.max_encrypted_nodes,
            self.max_expanded_canonical_bytes,
        ];
        if positive.into_iter().any(|v| v == 0) || self.max_aggregate_work_units == 0 {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_SEC_INVALID_LIMIT",
            ));
        }
        if !(1..=1024).contains(&self.max_depth)
            || !(1..=1024).contains(&self.max_namespace_bindings)
            || !(1..=256).contains(&self.max_candidate_verification_attempts)
        {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_SEC_INVALID_LIMIT_RANGE",
            ));
        }
        Ok(())
    }
}
