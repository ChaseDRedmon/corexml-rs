//! M30 (#56) directional PQ/strict-classical transition & CNSA 2.0 preset tests for
//! `corexml-soap` and `corexml-saml2` parity.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_crypto::{EcCurve, XmlCryptoLifecycleStage, XmlDigestAlgorithm, XmlSignatureAlgorithm};
use corexml_soap::WsSecuritySoapProfile;

#[test]
fn soap_transition_and_cnsa20_presets_enforce_rolling_policy() {
    let transition = WsSecuritySoapProfile::soap12_transition_pq_strict_classical_v1();
    assert!(!transition.allow_soap11);
    assert_eq!(transition.signature_profile.minimum_rsa_key_size_bits, 3072);
    assert_eq!(
        transition.signature_profile.lifecycle().stage,
        XmlCryptoLifecycleStage::Active
    );
    assert!(
        transition
            .signature_profile
            .allowed_signature_algorithms
            .contains(&XmlSignatureAlgorithm::MlDsa65)
    );
    assert!(
        transition
            .signature_profile
            .allowed_signature_algorithms
            .contains(&XmlSignatureAlgorithm::EcdsaP384Sha384)
    );
    assert!(
        !transition
            .signature_profile
            .allowed_digest_algorithms
            .contains(&XmlDigestAlgorithm::Sha256)
    );
    assert!(
        !transition
            .encryption_profile
            .allowed_ec_curves
            .contains(&EcCurve::P256)
    );

    let cnsa20 = WsSecuritySoapProfile::soap12_cnsa20_v1();
    assert!(cnsa20.require_encryption);
    assert_eq!(
        cnsa20.signature_profile.allowed_signature_algorithms,
        vec![XmlSignatureAlgorithm::MlDsa87]
    );
    assert_eq!(
        cnsa20.signature_profile.lifecycle().stage,
        XmlCryptoLifecycleStage::Preview
    );
}
