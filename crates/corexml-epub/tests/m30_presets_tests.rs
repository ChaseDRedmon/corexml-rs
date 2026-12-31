//! M30 (#56) post-quantum & PQ-transition preset tests for `corexml-epub`.

use corexml_crypto::{XmlCryptoLifecycleStage, XmlSignatureAlgorithm};
use corexml_epub::EpubValidator;

#[test]
fn epub_pq_and_transition_signature_profiles_enforce_rolling_policy() {
    let pq = EpubValidator::post_quantum_signature_profile();
    assert_eq!(pq.lifecycle().stage, XmlCryptoLifecycleStage::Preview);
    assert!(
        pq.allowed_signature_algorithms
            .contains(&XmlSignatureAlgorithm::MlDsa87)
    );

    let tr = EpubValidator::transition_pq_strict_classical_signature_profile();
    assert_eq!(tr.minimum_rsa_key_size_bits, 3072);
    assert_eq!(tr.lifecycle().stage, XmlCryptoLifecycleStage::Active);
    assert!(
        tr.allowed_signature_algorithms
            .contains(&XmlSignatureAlgorithm::MlDsa65)
    );
    assert!(
        tr.allowed_signature_algorithms
            .contains(&XmlSignatureAlgorithm::EcdsaP384Sha384)
    );
}
