//! Post-quantum FIPS 204 (ML-DSA) & FIPS 203 (ML-KEM) tests covering both disabled fail-closed
//! mode and live `post-quantum` feature execution with zero-downgrade profile checks.

#![allow(clippy::unwrap_used, clippy::expect_used)]

#[cfg(not(feature = "post-quantum"))]
#[test]
fn pq_operations_fail_closed_without_post_quantum_feature() {
    use corexml_crypto::{
        AwsLcMlDsaSigner, ML_DSA_87_URI, ML_KEM_1024_URI, MlDsaVariant, MlKemKeyPair, MlKemVariant,
        StaticDecryptionKeyResolver, StaticPublicKeyTrustPolicy, XmlDecryptionOptions,
        XmlEncryptionProfile, XmlPublicKey, XmlSecurityFailureKind, XmlSignatureProfile,
        decrypt_xml_document, pq_backend_supported, verify_ml_dsa, verify_xml_signature,
    };

    assert!(!pq_backend_supported());
    assert_eq!(
        AwsLcMlDsaSigner::generate(MlDsaVariant::MlDsa87, None)
            .unwrap_err()
            .kind,
        XmlSecurityFailureKind::UnsupportedProvider
    );
    assert_eq!(
        MlKemKeyPair::generate(MlKemVariant::MlKem1024)
            .unwrap_err()
            .kind,
        XmlSecurityFailureKind::UnsupportedProvider
    );
    assert_eq!(
        verify_ml_dsa(MlDsaVariant::MlDsa87, &[], b"msg", &[], &[])
            .unwrap_err()
            .kind,
        XmlSecurityFailureKind::UnsupportedProvider
    );

    let fake_key = XmlPublicKey::MlDsa {
        variant: MlDsaVariant::MlDsa87,
        raw_public_key: vec![0u8; MlDsaVariant::MlDsa87.public_key_len()],
    };
    let signed_xml = format!(
        r#"<Doc xmlns="urn:d"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="{ML_DSA_87_URI}"/><ds:Reference URI=""><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha512"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>AAAA</ds:SignatureValue></ds:Signature></Doc>"#
    );
    let trust = StaticPublicKeyTrustPolicy::new(vec![fake_key]);
    assert_eq!(
        verify_xml_signature(
            signed_xml.as_bytes(),
            &XmlSignatureProfile::cnsa20_enveloped(),
            &trust,
            None,
            None,
        )
        .unwrap_err()
        .kind,
        XmlSecurityFailureKind::UnsupportedProvider
    );

    let enc_xml = format!(
        r#"<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Type="http://www.w3.org/2001/04/xmlenc#Element"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="{ML_KEM_1024_URI}"><xenc11:KeyDerivationMethod xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" Algorithm="http://www.w3.org/2021/04/xmldsig-more#hkdf"><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#sha384"/></xenc11:KeyDerivationMethod></xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>"#
    );
    assert_eq!(
        decrypt_xml_document(
            enc_xml.as_bytes(),
            &StaticDecryptionKeyResolver::new(true),
            &XmlDecryptionOptions {
                profile: XmlEncryptionProfile::cnsa20_v1(),
                ..XmlDecryptionOptions::default()
            }
        )
        .unwrap_err()
        .kind,
        XmlSecurityFailureKind::UnsupportedProvider
    );
}

#[cfg(feature = "post-quantum")]
#[test]
fn ml_dsa_44_65_87_xmldsig_context_and_zero_downgrade() {
    use corexml_c14n::XmlCanonicalizationAlgorithm;
    use corexml_crypto::{
        AwsLcEcdsaSigner, AwsLcMlDsaSigner, ML_DSA_MAX_CONTEXT_BYTES, MlDsaVariant,
        StaticPublicKeyTrustPolicy, XmlAlgorithmSecurityTier, XmlDigestAlgorithm, XmlPublicKey,
        XmlSecurityFailureKind, XmlSignatureAlgorithm, XmlSignatureProfile, pq_backend_supported,
        sign_enveloped_xml, verify_ml_dsa, verify_xml_signature,
    };

    assert!(pq_backend_supported());

    for (variant, digest, profile) in [
        (
            MlDsaVariant::MlDsa44,
            XmlDigestAlgorithm::Sha384,
            XmlSignatureProfile::post_quantum_all_enveloped(),
        ),
        (
            MlDsaVariant::MlDsa65,
            XmlDigestAlgorithm::Sha384,
            XmlSignatureProfile::post_quantum_enveloped(),
        ),
        (
            MlDsaVariant::MlDsa87,
            XmlDigestAlgorithm::Sha512,
            XmlSignatureProfile::cnsa20_enveloped(),
        ),
    ] {
        let signer = AwsLcMlDsaSigner::generate(variant, None).unwrap();
        let pub_key = signer.public_key();
        let trust = StaticPublicKeyTrustPolicy::new(vec![pub_key.clone()]);
        let doc = br#"<Record Id="r1"><Value>QuantumSafe</Value></Record>"#;
        let signed = sign_enveloped_xml(
            doc,
            Some("r1"),
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            &[],
            digest,
            &signer,
        )
        .unwrap();
        assert_eq!(
            variant.to_signature_algorithm().security_tier(),
            XmlAlgorithmSecurityTier::PostQuantum
        );

        let verified =
            verify_xml_signature(signed.as_slice(), &profile, &trust, None, None).unwrap();
        assert_eq!(
            verified.signature_algorithm,
            variant.to_signature_algorithm()
        );

        // Tamper fails verification.
        let tampered = String::from_utf8(signed.as_slice().to_vec())
            .unwrap()
            .replace("QuantumSafe", "TamperedVal");
        assert!(verify_xml_signature(tampered.as_bytes(), &profile, &trust, None, None).is_err());

        // Zero-downgrade checks: strict CNSA 2.0 accepts ML-DSA-87 only.
        if variant != MlDsaVariant::MlDsa87 {
            assert_eq!(
                verify_xml_signature(
                    signed.as_slice(),
                    &XmlSignatureProfile::cnsa20_enveloped(),
                    &trust,
                    None,
                    None,
                )
                .unwrap_err()
                .kind,
                XmlSecurityFailureKind::UnsupportedAlgorithm
            );
        }

        // FIPS 204 context-string sign/verify + >255-byte limit.
        let ctx = b"corexml-fips204-ctx";
        let sig = signer.sign_with_context(b"payload", ctx).unwrap();
        assert_eq!(sig.len(), variant.signature_len());
        assert!(matches!(pub_key, XmlPublicKey::MlDsa { .. }));
        if let XmlPublicKey::MlDsa { raw_public_key, .. } = pub_key {
            assert!(verify_ml_dsa(variant, &raw_public_key, b"payload", &sig, ctx).is_ok());
            assert!(verify_ml_dsa(variant, &raw_public_key, b"payload", &sig, b"wrong").is_err());
        }
        assert_eq!(
            signer
                .sign_with_context(b"payload", &vec![0u8; ML_DSA_MAX_CONTEXT_BYTES + 1])
                .unwrap_err()
                .kind,
            XmlSecurityFailureKind::LimitExceeded
        );
    }

    // Classical ECDSA signature rejected by post_quantum_enveloped().
    let ec_signer =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let ec_pub = ec_signer.public_key();
    let ec_signed = sign_enveloped_xml(
        b"<a/>",
        None,
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha384,
        &ec_signer,
    )
    .unwrap();
    assert_eq!(
        verify_xml_signature(
            ec_signed.as_slice(),
            &XmlSignatureProfile::post_quantum_enveloped(),
            &StaticPublicKeyTrustPolicy::new(vec![ec_pub]),
            None,
            None,
        )
        .unwrap_err()
        .kind,
        XmlSecurityFailureKind::UnsupportedAlgorithm
    );
}

#[cfg(feature = "post-quantum")]
#[test]
fn ml_kem_512_768_1024_xmlenc_detached_and_zero_downgrade() {
    use std::sync::Arc;

    use corexml_crypto::{
        MlKemKeyPair, MlKemVariant, StaticDecryptionKeyResolver, XmlAlgorithmSecurityTier,
        XmlDecryptionOptions, XmlEncryptionMode, XmlEncryptionOptions, XmlEncryptionProfile,
        XmlEncryptionRecipient, XmlKeyManagementAlgorithm, XmlSecurityFailureKind,
        decrypt_detached_binary, decrypt_xml_document, encrypt_detached_binary,
        encrypt_xml_document,
    };

    let xml = br#"<Secret xmlns="urn:pq"><Note>PostQuantumPayload</Note></Secret>"#;
    let bin = b"Detached PQ binary artifact";

    for (variant, km_alg, profile) in [
        (
            MlKemVariant::MlKem512,
            XmlKeyManagementAlgorithm::MlKem512HkdfSha384Aes256KeyWrap,
            XmlEncryptionProfile::post_quantum_all_v1(),
        ),
        (
            MlKemVariant::MlKem768,
            XmlKeyManagementAlgorithm::MlKem768HkdfSha512Aes256KeyWrap,
            XmlEncryptionProfile::post_quantum_v1(),
        ),
        (
            MlKemVariant::MlKem1024,
            XmlKeyManagementAlgorithm::MlKem1024HkdfSha384Aes256KeyWrap,
            XmlEncryptionProfile::cnsa20_v1(),
        ),
    ] {
        let pair = Arc::new(MlKemKeyPair::generate(variant).unwrap());
        let ek = pair.encapsulation_key_bytes().unwrap();
        let rec =
            XmlEncryptionRecipient::from_ml_kem_public_key(variant, ek, Some("k-pq".to_owned()))
                .unwrap();
        let resolver = StaticDecryptionKeyResolver::from_ml_kem("k-pq", pair);

        let enc = encrypt_xml_document(
            xml,
            XmlEncryptionMode::Element,
            &rec,
            &XmlEncryptionOptions {
                profile: profile.clone(),
                key_management_algorithm: km_alg,
                ..XmlEncryptionOptions::default()
            },
        )
        .unwrap();
        let dec = decrypt_xml_document(
            enc.as_slice(),
            &resolver,
            &XmlDecryptionOptions {
                profile: profile.clone(),
                ..XmlDecryptionOptions::default()
            },
        )
        .unwrap();
        assert_eq!(dec.as_bytes(), xml);
        assert_eq!(dec.security_tier(), XmlAlgorithmSecurityTier::PostQuantum);

        // Zero-downgrade: CNSA 2.0 rejects ML-KEM-512 and ML-KEM-768.
        if variant != MlKemVariant::MlKem1024 {
            assert_eq!(
                decrypt_xml_document(
                    enc.as_slice(),
                    &resolver,
                    &XmlDecryptionOptions {
                        profile: XmlEncryptionProfile::cnsa20_v1(),
                        ..XmlDecryptionOptions::default()
                    },
                )
                .unwrap_err()
                .kind,
                XmlSecurityFailureKind::UnsupportedAlgorithm
            );
        }

        // Detached round-trip for ML-KEM-768/1024.
        if variant != MlKemVariant::MlKem512 {
            let det_prof = XmlEncryptionProfile::detached_post_quantum_v1();
            let det = encrypt_detached_binary(
                bin,
                "cid:pq-bin",
                &rec,
                &XmlEncryptionOptions {
                    profile: det_prof.clone(),
                    key_management_algorithm: km_alg,
                    ..XmlEncryptionOptions::default()
                },
            )
            .unwrap();
            let det_dec = decrypt_detached_binary(
                det.cipher_payload(),
                det.encrypted_data_xml_utf8(),
                &resolver,
                &XmlDecryptionOptions {
                    profile: det_prof.clone(),
                    ..XmlDecryptionOptions::default()
                },
            )
            .unwrap();
            assert_eq!(det_dec.plaintext(), bin);

            // Tampered payload fails authentication.
            let mut bad = det.cipher_payload().to_vec();
            if let Some(b) = bad.first_mut() {
                *b ^= 0x01;
            }
            assert_eq!(
                decrypt_detached_binary(
                    &bad,
                    det.encrypted_data_xml_utf8(),
                    &resolver,
                    &XmlDecryptionOptions {
                        profile: det_prof,
                        ..XmlDecryptionOptions::default()
                    },
                )
                .unwrap_err()
                .kind,
                XmlSecurityFailureKind::AuthenticationFailed
            );
        }
    }
}
