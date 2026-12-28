//! Fail-closed XMLDSig 1.1 limits, errors, and algorithm tiers ported from
//! `CoreXml.Cryptography`.

#![forbid(unsafe_code)]

pub mod error;
pub mod limits;

pub use error::{XmlSecurityError, XmlSecurityFailureKind};
pub use limits::XmlSecurityLimits;

/// Security tier telemetry classification matching CoreXml's `XmlAlgorithmSecurityTier`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum XmlAlgorithmSecurityTier {
    /// Post-quantum algorithms (e.g. ML-DSA, ML-KEM).
    PostQuantum,
    /// Hybrid classical + post-quantum compositions.
    Hybrid,
    /// Strong classical algorithms (RSA >= 3072, P-384/P-521, SHA-384/512, AES-256-GCM).
    ClassicalStrong,
    /// Legacy compatibility tier (isolated outside default strict profiles).
    LegacyCompat,
}

#[cfg(test)]
mod tests {
    use corexml_core::{XmlProcessingError, XmlProcessingFailureKind};

    use super::*;

    #[test]
    fn default_limits_match_corexml_and_validate() {
        let limits = XmlSecurityLimits::default();
        assert_eq!(limits.max_input_bytes, 1024 * 1024);
        assert_eq!(limits.max_decoded_characters, 1024 * 1024);
        assert_eq!(limits.max_depth, 64);
        assert_eq!(limits.max_attributes_per_element, 64);
        assert_eq!(limits.max_namespace_bindings, 64);
        assert_eq!(limits.max_ids_in_document, 256);
        assert_eq!(limits.max_references, 8);
        assert_eq!(limits.max_transforms_per_reference, 4);
        assert_eq!(limits.max_certificates_in_key_info, 4);
        assert_eq!(limits.max_decoded_base64_bytes, 256 * 1024);
        assert_eq!(limits.max_encrypted_nodes, 8);
        assert_eq!(limits.max_expanded_canonical_bytes, 2 * 1024 * 1024);
        assert_eq!(limits.max_aggregate_work_units, 500_000);
        assert_eq!(limits.max_candidate_verification_attempts, 16);
        assert!(limits.validate().is_ok());

        let zero_refs = XmlSecurityLimits {
            max_references: 0,
            ..XmlSecurityLimits::default()
        };
        assert!(zero_refs.validate().is_err());

        let bad_depth = XmlSecurityLimits {
            max_depth: 1025,
            ..XmlSecurityLimits::default()
        };
        assert!(bad_depth.validate().is_err());
    }

    #[test]
    fn maps_processing_errors_to_privacy_safe_security_errors() {
        let dtd = XmlSecurityError::from(XmlProcessingError::new(
            XmlProcessingFailureKind::DtdProhibited,
        ));
        assert_eq!(dtd.kind, XmlSecurityFailureKind::InvalidInput);
        assert_eq!(dtd.code, "CXML_SEC_DTD_PROHIBITED");

        let depth = XmlSecurityError::from(XmlProcessingError::new(
            XmlProcessingFailureKind::MaxDepthExceeded,
        ));
        assert_eq!(depth.kind, XmlSecurityFailureKind::LimitExceeded);
        assert_eq!(depth.code, "CXML_SEC_LIMIT_DEPTH");
    }
}
