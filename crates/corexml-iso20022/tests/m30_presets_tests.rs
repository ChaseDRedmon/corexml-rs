//! M30 (#56) directional PQ/strict-classical transition preset test for `corexml-iso20022`.

use corexml_crypto::{XmlDigestAlgorithm, XmlSignatureAlgorithm};
use corexml_iso20022::Iso20022SignatureProfile;

#[test]
fn iso20022_transition_preset_accepts_pq_and_strict_classical_only() {
    let p = Iso20022SignatureProfile::transition_pq_strict_classical_exc_c14n();
    assert_eq!(p.underlying.minimum_rsa_key_size_bits, 3072);
    assert!(
        p.underlying
            .allowed_signature_algorithms
            .contains(&XmlSignatureAlgorithm::MlDsa65)
    );
    assert!(
        p.underlying
            .allowed_signature_algorithms
            .contains(&XmlSignatureAlgorithm::EcdsaP384Sha384)
    );
    assert!(
        !p.underlying
            .allowed_signature_algorithms
            .contains(&XmlSignatureAlgorithm::EcdsaP256Sha256)
    );
    assert!(
        !p.underlying
            .allowed_digest_algorithms
            .contains(&XmlDigestAlgorithm::Sha256)
    );
}
