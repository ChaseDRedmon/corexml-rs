//! M30 (#56) strict classical & PQ-transition preset tests for `corexml-xades`.

use corexml_crypto::{XmlDigestAlgorithm, XmlSignatureAlgorithm};
use corexml_xades::XadesVerificationOptions;

#[test]
fn xades_strict_classical_and_transition_presets_enforce_floors() {
    let strict = XadesVerificationOptions::strict_classical_v1();
    assert_eq!(strict.minimum_rsa_key_size_bits, 3072);
    assert!(
        !strict
            .allowed_digest_algorithms
            .contains(&XmlDigestAlgorithm::Sha256)
    );
    assert!(
        !strict
            .allowed_signature_algorithms
            .contains(&XmlSignatureAlgorithm::EcdsaP256Sha256)
    );

    let transition = XadesVerificationOptions::transition_pq_strict_classical_v1();
    assert_eq!(transition.minimum_rsa_key_size_bits, 3072);
    assert!(
        transition
            .allowed_signature_algorithms
            .contains(&XmlSignatureAlgorithm::MlDsa65)
    );
    assert!(
        transition
            .allowed_signature_algorithms
            .contains(&XmlSignatureAlgorithm::EcdsaP384Sha384)
    );
}
