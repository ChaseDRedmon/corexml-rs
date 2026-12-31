//! M30 (#55, #56) rolling cryptography deprecation lifecycle metadata, key-constraint policy,
//! capability probes, directional PQ/strict-classical transition presets, and per-profile
//! `XmlCryptoProviderSet` isolation tests.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_crypto::{
    AwsLcEcdsaSigner, ED25519_URI, EcCurve, StaticPublicKeyTrustPolicy, X25519_URI,
    XmlAlgorithmSecurityTier, XmlAlgorithmUri, XmlContentEncryptionAlgorithm,
    XmlCryptoLifecycleStage, XmlCryptoProviderCapabilities, XmlCryptoProviderSet,
    XmlDigestAlgorithm, XmlDigestAlgorithmProvider, XmlEncryptionProfile, XmlKeyConstraintPolicy,
    XmlKeyManagementAlgorithm, XmlPublicKey, XmlSecurityError, XmlSecurityFailureKind,
    XmlSignatureAlgorithm, XmlSignatureAlgorithmProvider, XmlSignatureProfile,
    pq_backend_supported, sign_enveloped_xml, verify_xml_signature,
    verify_xml_signature_with_providers,
};

#[test]
fn rolling_lifecycle_metadata_classifies_stages_0_to_2_accurately() {
    // Curves
    assert_eq!(
        EcCurve::P256.lifecycle().stage,
        XmlCryptoLifecycleStage::Deprecated
    );
    assert_eq!(
        EcCurve::P256.lifecycle().target_eviction_version,
        Some("2.0")
    );
    assert_eq!(
        EcCurve::P384.lifecycle().stage,
        XmlCryptoLifecycleStage::Active
    );
    assert_eq!(
        EcCurve::P521.lifecycle().stage,
        XmlCryptoLifecycleStage::Active
    );

    // Signature algorithms
    assert_eq!(
        XmlSignatureAlgorithm::EcdsaP256Sha256.lifecycle().stage,
        XmlCryptoLifecycleStage::Deprecated
    );
    assert_eq!(
        XmlSignatureAlgorithm::RsaPssSha384.lifecycle().stage,
        XmlCryptoLifecycleStage::Active
    );
    assert_eq!(
        XmlSignatureAlgorithm::MlDsa65.lifecycle().stage,
        XmlCryptoLifecycleStage::Preview
    );
    assert_eq!(
        XmlSignatureAlgorithm::MlDsa87.lifecycle().security_tier,
        XmlAlgorithmSecurityTier::PostQuantum
    );

    // Encryption & key management algorithms
    assert_eq!(
        XmlContentEncryptionAlgorithm::Aes128Gcm.lifecycle().stage,
        XmlCryptoLifecycleStage::Deprecated
    );
    assert_eq!(
        XmlContentEncryptionAlgorithm::Aes256Gcm.lifecycle().stage,
        XmlCryptoLifecycleStage::Active
    );
    assert_eq!(
        XmlKeyManagementAlgorithm::EcdhEsHkdfSha256Aes128KeyWrap
            .lifecycle()
            .stage,
        XmlCryptoLifecycleStage::Deprecated
    );
    assert_eq!(
        XmlKeyManagementAlgorithm::EcdhEsHkdfSha384Aes256KeyWrap
            .lifecycle()
            .stage,
        XmlCryptoLifecycleStage::Active
    );
    assert_eq!(
        XmlKeyManagementAlgorithm::MlKem1024HkdfSha384Aes256KeyWrap
            .lifecycle()
            .stage,
        XmlCryptoLifecycleStage::Preview
    );

    // Profiles
    assert_eq!(
        XmlSignatureProfile::saml2_tefca_enveloped()
            .lifecycle()
            .stage,
        XmlCryptoLifecycleStage::Deprecated
    );
    assert_eq!(
        XmlSignatureProfile::strict_classical_enveloped()
            .lifecycle()
            .stage,
        XmlCryptoLifecycleStage::Active
    );
    assert_eq!(
        XmlSignatureProfile::transition_pq_strict_classical_enveloped()
            .lifecycle()
            .stage,
        XmlCryptoLifecycleStage::Active
    );
    assert_eq!(
        XmlSignatureProfile::post_quantum_enveloped()
            .lifecycle()
            .stage,
        XmlCryptoLifecycleStage::Preview
    );
    assert_eq!(
        XmlEncryptionProfile::aes256_gcm_rsa_oaep_sha256_v1()
            .lifecycle()
            .stage,
        XmlCryptoLifecycleStage::Deprecated
    );
    assert_eq!(
        XmlEncryptionProfile::classical_strong_v1()
            .lifecycle()
            .stage,
        XmlCryptoLifecycleStage::Active
    );
    assert_eq!(
        XmlEncryptionProfile::transition_pq_strict_classical_v1()
            .lifecycle()
            .stage,
        XmlCryptoLifecycleStage::Active
    );
    assert_eq!(
        XmlEncryptionProfile::cnsa20_v1().lifecycle().stage,
        XmlCryptoLifecycleStage::Preview
    );
}

#[test]
fn key_constraint_policy_and_capability_probes_fail_closed() {
    let stage2 = XmlKeyConstraintPolicy::default_stage2();
    assert_eq!(stage2.minimum_rsa_key_size_bits(), 2048);
    assert!(stage2.is_ec_curve_allowed(EcCurve::P256));
    assert_eq!(stage2.minimum_ec_curve_bits(), 256);

    let strict = XmlKeyConstraintPolicy::strict_classical();
    assert_eq!(strict.minimum_rsa_key_size_bits(), 3072);
    assert!(!strict.is_ec_curve_allowed(EcCurve::P256));
    assert!(strict.is_ec_curve_allowed(EcCurve::P384));
    assert!(strict.is_ec_curve_allowed(EcCurve::P521));
    assert!(!strict.is_rsa_key_size_allowed(2048));
    assert!(strict.is_rsa_key_size_allowed(3072));
    assert_eq!(strict.minimum_ec_curve_bits(), 384);

    assert!(XmlKeyConstraintPolicy::new(1024, vec![EcCurve::P384]).is_err());
    assert!(XmlKeyConstraintPolicy::new(3072, vec![]).is_err());

    // Ed25519/X25519 and evicted legacy URIs fail closed in core capability probes.
    assert!(!XmlCryptoProviderCapabilities::is_uri_supported(
        ED25519_URI
    ));
    assert!(!XmlCryptoProviderCapabilities::is_uri_supported(X25519_URI));
    assert!(!XmlCryptoProviderCapabilities::is_uri_supported(
        "http://www.w3.org/2000/09/xmldsig#rsa-sha1"
    ));
    assert!(!XmlCryptoProviderCapabilities::is_uri_supported(
        "http://www.w3.org/2001/04/xmlenc#aes256-cbc"
    ));
    assert!(XmlCryptoProviderCapabilities::is_uri_supported(
        XmlSignatureAlgorithm::EcdsaP384Sha384.uri()
    ));
    assert_eq!(
        XmlCryptoProviderCapabilities::is_ml_dsa_supported(),
        pq_backend_supported()
    );
    assert_eq!(
        XmlCryptoProviderCapabilities::is_ml_kem_supported(),
        pq_backend_supported()
    );
    assert_eq!(
        XmlCryptoProviderCapabilities::ensure_signature_algorithm_supported(
            XmlSignatureAlgorithm::MlDsa65
        )
        .is_ok(),
        pq_backend_supported()
    );
}

#[test]
fn transition_pq_strict_classical_accepts_p384_and_rejects_p256_and_sha256() {
    let xml = br#"<ClinicalNote Id="n1"><Status>final</Status></ClinicalNote>"#;
    let transition = XmlSignatureProfile::transition_pq_strict_classical_enveloped();

    // P-384 / SHA-384 accepted
    let p384 = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let p384_trust = StaticPublicKeyTrustPolicy::new(vec![p384.public_key()]);
    let signed_p384 = sign_enveloped_xml(
        xml,
        Some("n1"),
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha384,
        &p384,
    )
    .unwrap();
    assert!(
        verify_xml_signature(signed_p384.as_slice(), &transition, &p384_trust, None, None).is_ok()
    );

    // P-256 / SHA-256 rejected fail-closed
    let p256 = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP256Sha256, None).unwrap();
    let p256_trust = StaticPublicKeyTrustPolicy::new(vec![p256.public_key()]);
    let signed_p256 = sign_enveloped_xml(
        xml,
        Some("n1"),
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha256,
        &p256,
    )
    .unwrap();
    let err = verify_xml_signature(signed_p256.as_slice(), &transition, &p256_trust, None, None)
        .unwrap_err();
    assert_eq!(err.kind, XmlSecurityFailureKind::UnsupportedAlgorithm);

    // Encryption transition profile rejects P-256 and AES-128-GCM
    let enc_transition = XmlEncryptionProfile::transition_pq_strict_classical_v1();
    assert!(!enc_transition.allowed_ec_curves.contains(&EcCurve::P256));
    assert!(!enc_transition.is_content_allowed(XmlContentEncryptionAlgorithm::Aes128Gcm));
    assert!(
        enc_transition
            .is_key_management_allowed(XmlKeyManagementAlgorithm::MlKem768HkdfSha384Aes256KeyWrap)
    );
    assert!(
        enc_transition
            .is_key_management_allowed(XmlKeyManagementAlgorithm::EcdhEsHkdfSha384Aes256KeyWrap)
    );
}

#[derive(Debug)]
struct CustomTestSigProvider {
    supported: [XmlAlgorithmUri; 1],
}

impl XmlSignatureAlgorithmProvider for CustomTestSigProvider {
    fn supported_algorithms(&self) -> &[XmlAlgorithmUri] {
        &self.supported
    }

    fn verify(
        &self,
        canonical_signed_info: &[u8],
        signature_bytes: &[u8],
        algorithm_uri: &str,
        key: &XmlPublicKey,
        constraints: &XmlKeyConstraintPolicy,
    ) -> Result<(), XmlSecurityError> {
        if algorithm_uri != self.supported[0].as_str() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_SIG_ALG",
            ));
        }
        key.verify_signature(
            XmlSignatureAlgorithm::EcdsaP384Sha384,
            constraints.minimum_rsa_key_size_bits(),
            canonical_signed_info,
            signature_bytes,
        )
    }
}

#[derive(Debug)]
struct CustomTestDigestProvider {
    supported: [XmlAlgorithmUri; 1],
}

impl XmlDigestAlgorithmProvider for CustomTestDigestProvider {
    fn supported_algorithms(&self) -> &[XmlAlgorithmUri] {
        &self.supported
    }

    fn digest_byte_len(&self, algorithm_uri: &str) -> Option<usize> {
        (algorithm_uri == self.supported[0].as_str()).then_some(48)
    }

    fn digest_bytes(&self, algorithm_uri: &str, data: &[u8]) -> Result<Vec<u8>, XmlSecurityError> {
        if algorithm_uri != self.supported[0].as_str() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::UnsupportedAlgorithm,
                "CXML_SEC_UNSUPPORTED_DIGEST",
            ));
        }
        Ok(XmlDigestAlgorithm::Sha384.digest_bytes(data))
    }
}

#[test]
fn per_profile_provider_set_is_isolated_with_zero_global_state() {
    let custom_sig_uri = "urn:example:corexml:test-custom-sig#v1";
    let custom_dig_uri = "urn:example:corexml:test-custom-dig#v1";

    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let signed = sign_enveloped_xml(
        br#"<Order Id="ord1"><Total>42.00</Total></Order>"#,
        Some("ord1"),
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha384,
        &signer,
    )
    .unwrap();

    // Rewrite Algorithm URIs on the wire to our custom URI, then re-sign SignedInfo?
    // Even cleaner: verify built-in P-384 through custom provider URI override for Sha384 URI!
    let sig_prov = Arc::new(CustomTestSigProvider {
        supported: [XmlAlgorithmUri::new(
            XmlSignatureAlgorithm::EcdsaP384Sha384.uri(),
            XmlAlgorithmSecurityTier::ClassicalStrong,
            XmlCryptoLifecycleStage::Active,
        )
        .unwrap()],
    });
    let dig_prov = Arc::new(CustomTestDigestProvider {
        supported: [XmlAlgorithmUri::new(
            XmlDigestAlgorithm::Sha384.uri(),
            XmlAlgorithmSecurityTier::ClassicalStrong,
            XmlCryptoLifecycleStage::Active,
        )
        .unwrap()],
    });
    let provider_set = XmlCryptoProviderSet::empty()
        .with_signature_provider(sig_prov)
        .with_digest_provider(dig_prov);
    assert!(!provider_set.is_empty());

    // Profile A allows the URI + attaches provider_set -> succeeds
    let profile_a = XmlSignatureProfile::strict_classical_enveloped().with_crypto_providers(
        provider_set,
        vec![XmlSignatureAlgorithm::EcdsaP384Sha384.uri().to_owned()],
        vec![XmlDigestAlgorithm::Sha384.uri().to_owned()],
        Some(XmlSignatureAlgorithm::EcdsaP384Sha384.uri().to_owned()),
        Some(XmlDigestAlgorithm::Sha384.uri().to_owned()),
    );
    let verified =
        verify_xml_signature_with_providers(signed.as_slice(), &profile_a, &trust).unwrap();
    assert_eq!(
        verified.signature_algorithm_uri,
        XmlSignatureAlgorithm::EcdsaP384Sha384.uri()
    );
    assert_eq!(
        verified.security_tier,
        XmlAlgorithmSecurityTier::ClassicalStrong
    );
    assert!(
        std::str::from_utf8(verified.primary_target_xml_utf8().unwrap())
            .unwrap()
            .contains("42.00")
    );

    // Profile B allows only custom_sig_uri / custom_dig_uri without attaching provider -> fails closed!
    let profile_b = XmlSignatureProfile::strict_classical_enveloped().with_crypto_providers(
        XmlCryptoProviderSet::empty(),
        vec![custom_sig_uri.to_owned()],
        vec![custom_dig_uri.to_owned()],
        None,
        None,
    );
    let err =
        verify_xml_signature_with_providers(signed.as_slice(), &profile_b, &trust).unwrap_err();
    assert_eq!(err.kind, XmlSecurityFailureKind::UnsupportedAlgorithm);
}
