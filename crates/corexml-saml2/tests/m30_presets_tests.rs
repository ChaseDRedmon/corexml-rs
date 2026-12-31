//! M30 (#56) SAML 2.0 encryption transition preset test.

use corexml_crypto::{EcCurve, XmlContentEncryptionAlgorithm, XmlCryptoLifecycleStage};
use corexml_saml2::Saml2EncryptionProfiles;

#[test]
fn saml2_encryption_transition_preset_rejects_p256_and_aes128() {
    let p = Saml2EncryptionProfiles::transition_pq_strict_classical_v1();
    assert_eq!(p.minimum_rsa_key_size_bits, 3072);
    assert_eq!(p.lifecycle().stage, XmlCryptoLifecycleStage::Active);
    assert!(!p.allowed_ec_curves.contains(&EcCurve::P256));
    assert!(!p.is_content_allowed(XmlContentEncryptionAlgorithm::Aes128Gcm));
}
