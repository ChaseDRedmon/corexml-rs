//! Policy helpers for quarantined legacy XML encryption interoperability.

use corexml_crypto::{XmlSecurityError, XmlSecurityFailureKind};

use crate::uris::{LEGACY_AES128_CBC_URI, LEGACY_AES256_CBC_URI};

/// Policy guard enforcing outer XMLDSig / WS-Security signature verification whenever
/// unauthenticated legacy `AES-CBC` (ISO 10126) ciphertexts are processed.
///
/// Mirrors `CoreXml.Cryptography.Legacy.XmlLegacyEncryptionPolicy` and satisfies `CXML9006`
/// when called in the enclosing scope before consuming CBC encryption/decryption APIs.
#[derive(Debug, Clone, Copy, Default)]
pub struct XmlLegacyEncryptionPolicy;

impl XmlLegacyEncryptionPolicy {
    /// Ensures an unauthenticated legacy `AES-256-CBC` / `AES-128-CBC` operation is protected
    /// by a verified outer signature when `require_outer_signature` is `true`.
    ///
    /// Returns `Ok(())` for authenticated AEAD URIs (such as `AES-256-GCM`) or when
    /// `has_verified_outer_signature` is `true`, and fails closed with
    /// `CXML_LEGACY_CBC_REQUIRES_OUTER_SIGNATURE` otherwise.
    pub fn ensure_outer_signature_if_unauthenticated(
        content_encryption_algorithm_uri: &str,
        has_verified_outer_signature: bool,
        require_outer_signature: bool,
    ) -> Result<(), XmlSecurityError> {
        let is_cbc = content_encryption_algorithm_uri == LEGACY_AES256_CBC_URI
            || content_encryption_algorithm_uri == LEGACY_AES128_CBC_URI;
        if is_cbc && require_outer_signature && !has_verified_outer_signature {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_LEGACY_CBC_REQUIRES_OUTER_SIGNATURE",
            ));
        }
        Ok(())
    }
}
