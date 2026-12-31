//! M31 (#57) quarantined `corexml-crypto-legacy` parity tests:
//! - Carequality & TEFCA named profiles (`XmlLegacyProfiles`)
//! - All 8 Stage-2 classical signature & encryption mirrors
//! - `XmlLegacyEncryptionPolicy::ensure_outer_signature_if_unauthenticated` (`CXML9006` guard)
//! - Zero global registry / zero core downgrade verification
//! - `with_legacy_rsa_sha1` & `with_legacy_aes_cbc_rsa15` per-profile helpers

#![allow(clippy::unwrap_used, clippy::expect_used)]

use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::RsaKeyPair;
use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_crypto::{
    AES_256_GCM_URI, AwsLcEcdsaSigner, AwsLcRsaSigner, StaticPublicKeyTrustPolicy,
    XmlAlgorithmSecurityTier, XmlDigestAlgorithm, XmlEncryptionProfile, XmlSecurityFailureKind,
    XmlSignatureAlgorithm, XmlSignatureProfile, sign_enveloped_xml, verify_xml_signature,
    verify_xml_signature_with_providers,
};
use corexml_crypto_legacy::{
    LEGACY_AES128_CBC_URI, LEGACY_AES256_CBC_URI, LEGACY_RSA_15_URI, LEGACY_RSA_OAEP_MGF1P_URI,
    LEGACY_RSA_SHA1_URI, LEGACY_SHA1_URI, STAGE2_AES128_GCM_URI, STAGE2_ECDSA_SHA256_URI,
    STAGE2_RSA_SHA256_URI, XmlLegacyEncryptionPolicy, XmlLegacyProfiles, with_legacy_aes_cbc_rsa15,
    with_legacy_rsa_sha1,
};

#[test]
fn carequality_tefca_and_stage2_mirror_profiles_match_rolling_policy() {
    let cq_out = XmlLegacyProfiles::carequality_saml_outbound();
    assert!(cq_out.is_signature_uri_allowed(LEGACY_RSA_SHA1_URI));
    assert!(!cq_out.is_signature_uri_allowed(STAGE2_RSA_SHA256_URI));
    assert_eq!(
        cq_out.outbound_signature_algorithm_uri.as_deref(),
        Some(LEGACY_RSA_SHA1_URI)
    );
    assert_eq!(
        cq_out.outbound_digest_algorithm_uri.as_deref(),
        Some(LEGACY_SHA1_URI)
    );

    let cq_in = XmlLegacyProfiles::carequality_saml_inbound();
    assert!(cq_in.is_signature_uri_allowed(LEGACY_RSA_SHA1_URI));
    assert!(cq_in.is_signature_uri_allowed(STAGE2_RSA_SHA256_URI));

    let cq_basic = XmlLegacyProfiles::carequality_ws_security_basic256();
    assert!(cq_basic.base.allow_multiple_references);
    assert!(cq_basic.is_signature_uri_allowed(LEGACY_RSA_SHA1_URI));

    let tefca_out = XmlLegacyProfiles::tefca_saml_outbound();
    assert!(!tefca_out.is_signature_uri_allowed(LEGACY_RSA_SHA1_URI));
    assert!(tefca_out.is_signature_uri_allowed(STAGE2_RSA_SHA256_URI));

    let tefca_in = XmlLegacyProfiles::tefca_saml_inbound();
    assert!(tefca_in.is_signature_uri_allowed(LEGACY_RSA_SHA1_URI));
    assert!(tefca_in.is_signature_uri_allowed(STAGE2_RSA_SHA256_URI));

    let tefca_ws = XmlLegacyProfiles::tefca_ws_security_basic256_sha256();
    assert!(tefca_ws.base.allow_multiple_references);
    assert!(!tefca_ws.is_signature_uri_allowed(LEGACY_RSA_SHA1_URI));

    let leg_enc = XmlLegacyProfiles::legacy_aes256_cbc_rsa15_encryption();
    assert!(leg_enc.is_content_uri_allowed(LEGACY_AES256_CBC_URI));
    assert!(leg_enc.is_key_management_uri_allowed(LEGACY_RSA_15_URI));
    assert!(leg_enc.is_key_management_uri_allowed(LEGACY_RSA_OAEP_MGF1P_URI));

    #[allow(deprecated)]
    let cq_enc_alias = XmlLegacyProfiles::carequality_aes256_cbc_rsa15_encryption();
    assert_eq!(
        cq_enc_alias.allowed_content_encryption_algorithm_uris,
        leg_enc.allowed_content_encryption_algorithm_uris
    );

    // All 8 pre-mirrored Stage-2 classical presets
    let s2_sig = XmlLegacyProfiles::stage2_classical_mirror_signature();
    assert!(s2_sig.is_signature_uri_allowed(STAGE2_RSA_SHA256_URI));
    assert!(s2_sig.is_signature_uri_allowed(STAGE2_ECDSA_SHA256_URI));

    let s2_c14n11 = XmlLegacyProfiles::stage2_classical_mirror_signature_c14n11();
    assert!(
        s2_c14n11
            .base
            .allowed_c14n_algorithms
            .contains(&XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments)
    );

    let s2_saml2 = XmlLegacyProfiles::stage2_classical_mirror_saml2_signature();
    assert!(s2_saml2.is_signature_uri_allowed(STAGE2_RSA_SHA256_URI));

    let s2_ws = XmlLegacyProfiles::stage2_classical_mirror_ws_security_signature();
    assert!(s2_ws.base.allow_multiple_references);

    let s2_multi = XmlLegacyProfiles::stage2_classical_mirror_multi_reference_signature();
    assert!(s2_multi.base.allow_detached_reference);

    let s2_enc = XmlLegacyProfiles::stage2_classical_mirror_encryption();
    assert!(s2_enc.is_content_uri_allowed(STAGE2_AES128_GCM_URI));
    assert!(s2_enc.is_content_uri_allowed(AES_256_GCM_URI));

    let s2_ecdh = XmlLegacyProfiles::stage2_classical_mirror_ecdh_p256_encryption();
    assert!(s2_ecdh.is_content_uri_allowed(STAGE2_AES128_GCM_URI));

    let s2_det = XmlLegacyProfiles::stage2_classical_mirror_detached_encryption();
    assert!(s2_det.base.allow_detached_cipher_reference);
}

#[test]
fn cbc_outer_signature_policy_guard_enforces_outer_signature() {
    let err256 = XmlLegacyEncryptionPolicy::ensure_outer_signature_if_unauthenticated(
        LEGACY_AES256_CBC_URI,
        false,
        true,
    )
    .unwrap_err();
    assert_eq!(err256.kind, XmlSecurityFailureKind::ProfileMismatch);
    assert_eq!(err256.code, "CXML_LEGACY_CBC_REQUIRES_OUTER_SIGNATURE");

    let err128 = XmlLegacyEncryptionPolicy::ensure_outer_signature_if_unauthenticated(
        LEGACY_AES128_CBC_URI,
        false,
        true,
    )
    .unwrap_err();
    assert_eq!(err128.code, "CXML_LEGACY_CBC_REQUIRES_OUTER_SIGNATURE");

    // Verified outer signature -> OK
    assert!(
        XmlLegacyEncryptionPolicy::ensure_outer_signature_if_unauthenticated(
            LEGACY_AES256_CBC_URI,
            true,
            true,
        )
        .is_ok()
    );
    // Authenticated AES-256-GCM -> OK even without outer signature
    assert!(
        XmlLegacyEncryptionPolicy::ensure_outer_signature_if_unauthenticated(
            AES_256_GCM_URI,
            false,
            true,
        )
        .is_ok()
    );
}

#[test]
fn stage2_mirror_providers_verify_end_to_end_with_zero_core_global_pollution() {
    // Sign with Stage-2 P-256 & RSA-2048 and verify via Stage-2 mirror provider set.
    let xml = br#"<Patient Id="p1"><Name>Jane</Name></Patient>"#;
    let p256 = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP256Sha256, None).unwrap();
    let p256_trust = StaticPublicKeyTrustPolicy::new(vec![p256.public_key()]);
    let signed_p256 = sign_enveloped_xml(
        xml,
        Some("p1"),
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha256,
        &p256,
    )
    .unwrap();

    let mirror = XmlLegacyProfiles::stage2_classical_mirror_signature();
    let verified =
        verify_xml_signature_with_providers(signed_p256.as_slice(), &mirror, &p256_trust).unwrap();
    assert_eq!(verified.signature_algorithm_uri, STAGE2_ECDSA_SHA256_URI);
    assert_eq!(
        verified.security_tier,
        XmlAlgorithmSecurityTier::LegacyCompat
    );

    // Also verify RSA-2048 via Stage-2 mirror.
    let rsa2048 = AwsLcRsaSigner::new(
        RsaKeyPair::generate(KeySize::Rsa2048).unwrap(),
        XmlSignatureAlgorithm::RsaSha256,
        None,
    )
    .unwrap();
    let rsa_trust = StaticPublicKeyTrustPolicy::new(vec![rsa2048.public_key().unwrap()]);
    let signed_rsa = sign_enveloped_xml(
        xml,
        Some("p1"),
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha256,
        &rsa2048,
    )
    .unwrap();
    let verified_rsa =
        verify_xml_signature_with_providers(signed_rsa.as_slice(), &mirror, &rsa_trust).unwrap();
    assert_eq!(verified_rsa.signature_algorithm_uri, STAGE2_RSA_SHA256_URI);

    // Construct legacy RSA-SHA1 & AES-CBC extension profiles in the same process.
    let ext_sig = with_legacy_rsa_sha1(XmlSignatureProfile::strict_classical_enveloped(), 2048);
    assert!(ext_sig.is_signature_uri_allowed(LEGACY_RSA_SHA1_URI));
    let ext_enc = with_legacy_aes_cbc_rsa15(XmlEncryptionProfile::classical_strong_v1());
    assert!(ext_enc.is_content_uri_allowed(LEGACY_AES256_CBC_URI));

    // Verify Stage-2 AES-128-GCM provider encrypt/decrypt round-trip.
    let s2_set = XmlLegacyProfiles::create_stage2_classical_provider_set();
    let aes128_prov = s2_set
        .content_encryption_provider(STAGE2_AES128_GCM_URI)
        .unwrap();
    assert!(aes128_prov.is_authenticated_encryption(STAGE2_AES128_GCM_URI));
    let key = [0x5Au8; 16];
    let ct = aes128_prov
        .encrypt(b"<Secret/>", &key, STAGE2_AES128_GCM_URI)
        .unwrap();
    let pt = aes128_prov
        .decrypt(ct.as_slice(), &key, STAGE2_AES128_GCM_URI)
        .unwrap();
    assert_eq!(pt.as_slice(), b"<Secret/>");

    // Zero global pollution: strict core profile STILL rejects P-256 and RSA-2048!
    assert_eq!(
        verify_xml_signature(
            signed_p256.as_slice(),
            &XmlSignatureProfile::strict_classical_enveloped(),
            &p256_trust,
            None,
            None,
        )
        .unwrap_err()
        .kind,
        XmlSecurityFailureKind::UnsupportedAlgorithm
    );
    assert_eq!(
        verify_xml_signature(
            signed_rsa.as_slice(),
            &XmlSignatureProfile::strict_classical_enveloped(),
            &rsa_trust,
            None,
            None,
        )
        .unwrap_err()
        .kind,
        XmlSecurityFailureKind::UnsupportedAlgorithm
    );
}
