//! M30 (#56) post-quantum & PQ-transition policy tests for `corexml-imf`.

use std::sync::Arc;

use corexml_crypto::{StaticPublicKeyTrustPolicy, XmlCryptoLifecycleStage, XmlSignatureAlgorithm};
use corexml_imf::SmpteSt4302TrustPolicy;

#[test]
fn imf_pq_and_transition_policies_expose_expected_profiles() {
    let inner = Arc::new(StaticPublicKeyTrustPolicy::new(Vec::new()));
    let pq = SmpteSt4302TrustPolicy::post_quantum(Arc::clone(&inner) as _);
    let pq_prof = pq.effective_signature_profile();
    assert_eq!(pq_prof.lifecycle().stage, XmlCryptoLifecycleStage::Preview);
    assert!(
        pq_prof
            .allowed_signature_algorithms
            .contains(&XmlSignatureAlgorithm::MlDsa65)
    );

    let tr = SmpteSt4302TrustPolicy::transition_pq_strict_classical(inner);
    let tr_prof = tr.effective_signature_profile();
    assert_eq!(tr_prof.minimum_rsa_key_size_bits, 3072);
    assert_eq!(tr_prof.lifecycle().stage, XmlCryptoLifecycleStage::Active);
    assert!(
        tr_prof
            .allowed_signature_algorithms
            .contains(&XmlSignatureAlgorithm::RsaPssSha384)
    );
    assert!(
        tr_prof
            .allowed_signature_algorithms
            .contains(&XmlSignatureAlgorithm::MlDsa87)
    );
}
