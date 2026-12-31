//! M30 (#56) strict classical, post-quantum, CNSA 2.0 & directional transition preset tests
//! for `corexml-as4`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_as4::{As4PMode, As4ProfileVersion};
use corexml_crypto::{
    EcCurve, XmlContentEncryptionAlgorithm, XmlCryptoLifecycleStage, XmlDigestAlgorithm,
    XmlKeyManagementAlgorithm, XmlSignatureAlgorithm,
};

#[test]
fn as4_rolling_presets_enforce_strict_classical_pq_cnsa20_and_transition_floors() {
    let strict115 = As4PMode::edelivery_115_strict_classical("pmode-115-strict");
    assert!(strict115.validate().is_ok());
    assert_eq!(strict115.profile_version, As4ProfileVersion::EDelivery115);
    assert_eq!(strict115.signature_profile.minimum_rsa_key_size_bits, 3072);
    assert!(
        !strict115
            .encryption_profile
            .allowed_ec_curves
            .contains(&EcCurve::P256)
    );

    let strict20 = As4PMode::edelivery_20_strict_classical("pmode-20-strict");
    assert!(strict20.validate().is_ok());
    assert_eq!(strict20.profile_version, As4ProfileVersion::EDelivery20);
    assert_eq!(
        strict20.signature_profile.lifecycle().stage,
        XmlCryptoLifecycleStage::Active
    );

    let pq = As4PMode::post_quantum_v1("pmode-pq");
    assert!(pq.validate().is_ok());
    assert_eq!(
        pq.signature_profile.lifecycle().stage,
        XmlCryptoLifecycleStage::Preview
    );
    assert!(
        !pq.signature_profile
            .allowed_signature_algorithms
            .contains(&XmlSignatureAlgorithm::RsaSha384)
    );

    let cnsa = As4PMode::cnsa20_v1("pmode-cnsa20");
    assert!(cnsa.validate().is_ok());
    assert_eq!(
        cnsa.signature_profile.allowed_signature_algorithms,
        vec![XmlSignatureAlgorithm::MlDsa87]
    );

    let transition = As4PMode::transition_pq_strict_classical_v1("pmode-transition");
    assert!(transition.validate().is_ok());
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
            .is_content_allowed(XmlContentEncryptionAlgorithm::Aes128Gcm)
    );
    assert!(
        transition
            .encryption_profile
            .is_key_management_allowed(XmlKeyManagementAlgorithm::MlKem768HkdfSha384Aes256KeyWrap)
    );
}
