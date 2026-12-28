//! Integration, curve-floor, detached AEAD, and legacy-rejection tests for XML Encryption 1.1.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use aws_lc_rs::agreement::{ECDH_P256, ECDH_P384, ECDH_P521, PrivateKey as EcdhPrivateKey};
use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};
use corexml_crypto::{
    EcCurve, StaticDecryptionKeyResolver, XmlContentEncryptionAlgorithm, XmlDecryptionOptions,
    XmlEncryptionMode, XmlEncryptionOptions, XmlEncryptionProfile, XmlEncryptionRecipient,
    XmlKeyManagementAlgorithm, XmlSecurityAdmissionGate, XmlSecurityFailureKind, XmlSecurityLimits,
    decrypt_detached_binary, decrypt_xml_document, encrypt_detached_binary, encrypt_xml_document,
    encrypt_xml_element_by_id,
};

#[test]
fn rsa_oaep_aes_gcm_element_and_content_round_trips() {
    let rsa_priv = Arc::new(PrivateDecryptingKey::generate(KeySize::Rsa2048).unwrap());
    let rsa_pub = rsa_priv.public_key();
    let recipient =
        XmlEncryptionRecipient::from_rsa_public_key(&rsa_pub, Some("k-rsa".to_owned()), None)
            .unwrap();
    let resolver = StaticDecryptionKeyResolver::from_rsa("k-rsa", Arc::clone(&rsa_priv));

    // 1. Root #Element encryption.
    let xml = br#"<ClinicalNote xmlns="urn:med"><Ssn>123-45-6789</Ssn></ClinicalNote>"#;
    let enc_opts = XmlEncryptionOptions::default();
    let dec_opts = XmlDecryptionOptions::default();
    let enc = encrypt_xml_document(xml, XmlEncryptionMode::Element, &recipient, &enc_opts).unwrap();
    assert!(
        !std::str::from_utf8(enc.as_slice())
            .unwrap()
            .contains("123-45-6789")
    );
    let dec = decrypt_xml_document(enc.as_slice(), &resolver, &dec_opts).unwrap();
    assert_eq!(dec.as_str().unwrap(), std::str::from_utf8(xml).unwrap());
    assert_eq!(dec.recipient_key_id(), "k-rsa");
    assert!(dec.open_decrypted_document().is_ok());

    // 2. Descendant element by Id with ancestor namespace inheritance.
    let nested = br#"<Envelope xmlns:m="urn:med"><m:Secret Id="s1"><m:Val>PHI</m:Val></m:Secret></Envelope>"#;
    let enc_nested = encrypt_xml_element_by_id(
        nested,
        "s1",
        XmlEncryptionMode::Element,
        &recipient,
        &enc_opts,
    )
    .unwrap();
    let dec_nested = decrypt_xml_document(enc_nested.as_slice(), &resolver, &dec_opts).unwrap();
    let dom = dec_nested.open_decrypted_document().unwrap();
    assert_eq!(
        dom.root()
            .first_child_element("Secret", "urn:med")
            .unwrap()
            .inner_text()
            .as_str(),
        "PHI"
    );

    // 3. #Content replacement including self-closing element.
    let self_close = br#"<Envelope><Secret Id="s2"/></Envelope>"#;
    let enc_sc = encrypt_xml_element_by_id(
        self_close,
        "s2",
        XmlEncryptionMode::Content,
        &recipient,
        &enc_opts,
    )
    .unwrap();
    let dec_sc = decrypt_xml_document(enc_sc.as_slice(), &resolver, &dec_opts).unwrap();
    assert!(dec_sc.open_decrypted_document().is_ok());
    assert_eq!(dec_sc.mode(), XmlEncryptionMode::Content);

    // 3b. #Content replacement on a non-empty element (regression test for start_tag_end_offset).
    let non_empty = br#"<Envelope><Secret Id="s3"><Inner>hello</Inner></Secret></Envelope>"#;
    let enc_ne = encrypt_xml_element_by_id(
        non_empty,
        "s3",
        XmlEncryptionMode::Content,
        &recipient,
        &enc_opts,
    )
    .unwrap();
    assert!(
        !std::str::from_utf8(enc_ne.as_slice())
            .unwrap()
            .contains("<<xenc:")
    );
    let dec_ne = decrypt_xml_document(enc_ne.as_slice(), &resolver, &dec_opts).unwrap();
    assert_eq!(dec_ne.as_bytes(), non_empty);
    assert_eq!(dec_ne.mode(), XmlEncryptionMode::Content);

    // 4. AES-128-GCM profile round-trip.
    let aes128_profile = XmlEncryptionProfile {
        allowed_content_algorithms: vec![XmlContentEncryptionAlgorithm::Aes128Gcm],
        ..XmlEncryptionProfile::aes256_gcm_rsa_oaep_sha256_v1()
    };
    let enc128 = encrypt_xml_document(
        xml,
        XmlEncryptionMode::Element,
        &recipient,
        &XmlEncryptionOptions {
            profile: aes128_profile.clone(),
            content_algorithm: XmlContentEncryptionAlgorithm::Aes128Gcm,
            ..XmlEncryptionOptions::default()
        },
    )
    .unwrap();
    let dec128 = decrypt_xml_document(
        enc128.as_slice(),
        &resolver,
        &XmlDecryptionOptions {
            profile: aes128_profile,
            ..XmlDecryptionOptions::default()
        },
    )
    .unwrap();
    assert_eq!(dec128.as_bytes(), xml);
}

#[test]
fn ecdh_es_hkdf_aes_kw_curves_and_strong_floor_enforcement() {
    let xml = br#"<Payload><Diag>Confidential</Diag></Payload>"#;
    let rsa2048 = Arc::new(PrivateDecryptingKey::generate(KeySize::Rsa2048).unwrap());
    let rsa2048_rec =
        XmlEncryptionRecipient::from_rsa_public_key(&rsa2048.public_key(), None, None).unwrap();

    // Strong profile rejects RSA-2048 (< 3072 bits).
    let strong = XmlEncryptionProfile::classical_strong_v1();
    assert_eq!(
        encrypt_xml_document(
            xml,
            XmlEncryptionMode::Element,
            &rsa2048_rec,
            &XmlEncryptionOptions {
                profile: strong.clone(),
                key_management_algorithm: XmlKeyManagementAlgorithm::RsaOaepSha384Mgf1Sha384,
                ..XmlEncryptionOptions::default()
            }
        )
        .unwrap_err()
        .kind,
        XmlSecurityFailureKind::UnsupportedAlgorithm
    );

    for (curve, alg, km_alg) in [
        (
            EcCurve::P256,
            &ECDH_P256,
            XmlKeyManagementAlgorithm::EcdhEsHkdfSha256Aes128KeyWrap,
        ),
        (
            EcCurve::P384,
            &ECDH_P384,
            XmlKeyManagementAlgorithm::EcdhEsHkdfSha384Aes256KeyWrap,
        ),
        (
            EcCurve::P521,
            &ECDH_P521,
            XmlKeyManagementAlgorithm::EcdhEsHkdfSha512Aes256KeyWrap,
        ),
    ] {
        let priv_key = Arc::new(EcdhPrivateKey::generate(alg).unwrap());
        let pub_bytes = priv_key.compute_public_key().unwrap().as_ref().to_vec();
        let recipient = XmlEncryptionRecipient::from_ecdh_public_key(
            curve,
            pub_bytes,
            Some("k-ec".to_owned()),
            None,
        )
        .unwrap();
        let resolver = StaticDecryptionKeyResolver::from_ecdh("k-ec", curve, priv_key);

        let profile = XmlEncryptionProfile::aes256_gcm_ecdh_es_hkdf_v1();
        let enc = encrypt_xml_document(
            xml,
            XmlEncryptionMode::Element,
            &recipient,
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
                profile,
                ..XmlDecryptionOptions::default()
            },
        )
        .unwrap();
        assert_eq!(dec.as_bytes(), xml);

        // ClassicalStrong accepts P-384 / P-521 and rejects P-256!
        let strong_res = encrypt_xml_document(
            xml,
            XmlEncryptionMode::Element,
            &recipient,
            &XmlEncryptionOptions {
                profile: strong.clone(),
                key_management_algorithm: km_alg,
                ..XmlEncryptionOptions::default()
            },
        );
        if curve == EcCurve::P256 {
            assert_eq!(
                strong_res.unwrap_err().kind,
                XmlSecurityFailureKind::UnsupportedAlgorithm
            );
        } else {
            let strong_enc = strong_res.unwrap();
            let strong_dec = decrypt_xml_document(
                strong_enc.as_slice(),
                &resolver,
                &XmlDecryptionOptions {
                    profile: strong.clone(),
                    ..XmlDecryptionOptions::default()
                },
            )
            .unwrap();
            assert_eq!(strong_dec.as_bytes(), xml);
        }
    }

    // Cross-curve mismatch fails closed.
    let p384_priv = Arc::new(EcdhPrivateKey::generate(&ECDH_P384).unwrap());
    let p384_pub = p384_priv.compute_public_key().unwrap().as_ref().to_vec();
    let p384_rec =
        XmlEncryptionRecipient::from_ecdh_public_key(EcCurve::P384, p384_pub, None, None).unwrap();
    let p256_priv = Arc::new(EcdhPrivateKey::generate(&ECDH_P256).unwrap());
    let wrong_resolver = StaticDecryptionKeyResolver::from_ecdh("wrong", EcCurve::P256, p256_priv);
    let enc = encrypt_xml_document(
        xml,
        XmlEncryptionMode::Element,
        &p384_rec,
        &XmlEncryptionOptions {
            profile: XmlEncryptionProfile::aes256_gcm_ecdh_es_hkdf_v1(),
            key_management_algorithm: XmlKeyManagementAlgorithm::EcdhEsHkdfSha384Aes256KeyWrap,
            ..XmlEncryptionOptions::default()
        },
    )
    .unwrap();
    assert_eq!(
        decrypt_xml_document(
            enc.as_slice(),
            &wrong_resolver,
            &XmlDecryptionOptions {
                profile: XmlEncryptionProfile::aes256_gcm_ecdh_es_hkdf_v1(),
                ..XmlDecryptionOptions::default()
            }
        )
        .unwrap_err()
        .kind,
        XmlSecurityFailureKind::AuthenticationFailed
    );
}

#[test]
fn detached_binary_aead_and_security_guards() {
    let rsa_priv = Arc::new(PrivateDecryptingKey::generate(KeySize::Rsa2048).unwrap());
    let recipient = XmlEncryptionRecipient::from_rsa_public_key(
        &rsa_priv.public_key(),
        Some("det".to_owned()),
        None,
    )
    .unwrap();
    let resolver = StaticDecryptionKeyResolver::from_rsa("det", Arc::clone(&rsa_priv));
    let payload = b"C-CDA binary PDF payload 0123456789";

    // Default profile rejects detached CipherReference.
    assert_eq!(
        encrypt_detached_binary(
            payload,
            "cid:doc-1",
            &recipient,
            &XmlEncryptionOptions::default()
        )
        .unwrap_err()
        .kind,
        XmlSecurityFailureKind::ProfileMismatch
    );

    // Detached RSA-OAEP round-trip.
    let det_rsa = XmlEncryptionProfile::detached_aes256_gcm_rsa_oaep_sha256_v1();
    let res = encrypt_detached_binary(
        payload,
        "cid:doc-1",
        &recipient,
        &XmlEncryptionOptions {
            profile: det_rsa.clone(),
            ..XmlEncryptionOptions::default()
        },
    )
    .unwrap();
    let dec = decrypt_detached_binary(
        res.cipher_payload(),
        res.encrypted_data_xml_utf8(),
        &resolver,
        &XmlDecryptionOptions {
            profile: det_rsa.clone(),
            ..XmlDecryptionOptions::default()
        },
    )
    .unwrap();
    assert_eq!(dec.plaintext(), payload);

    // Tampered ciphertext fails authentication.
    let mut bad_ct = res.cipher_payload().to_vec();
    if let Some(last) = bad_ct.last_mut() {
        *last ^= 0xFF;
    }
    assert_eq!(
        decrypt_detached_binary(
            &bad_ct,
            res.encrypted_data_xml_utf8(),
            &resolver,
            &XmlDecryptionOptions {
                profile: det_rsa,
                ..XmlDecryptionOptions::default()
            }
        )
        .unwrap_err()
        .kind,
        XmlSecurityFailureKind::AuthenticationFailed
    );

    // Legacy CBC / RSA-1.5 / RSA-OAEP-MGF1P / SHA-1 permanently rejected.
    assert_eq!(
        XmlContentEncryptionAlgorithm::from_uri("http://www.w3.org/2001/04/xmlenc#aes256-cbc")
            .unwrap_err()
            .kind,
        XmlSecurityFailureKind::UnsupportedAlgorithm
    );
    assert_eq!(
        XmlKeyManagementAlgorithm::from_rsa_oaep_uris(
            "http://www.w3.org/2001/04/xmlenc#rsa-1_5",
            "http://www.w3.org/2001/04/xmlenc#sha256",
            "http://www.w3.org/2009/xmlenc11#mgf1sha256"
        )
        .unwrap_err()
        .kind,
        XmlSecurityFailureKind::UnsupportedAlgorithm
    );
    assert_eq!(
        XmlKeyManagementAlgorithm::from_rsa_oaep_uris(
            "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p",
            "http://www.w3.org/2000/09/xmldsig#sha1",
            "http://www.w3.org/2009/xmlenc11#mgf1sha1"
        )
        .unwrap_err()
        .kind,
        XmlSecurityFailureKind::UnsupportedAlgorithm
    );

    // max_encrypted_nodes enforced.
    let two_enc = br#"<Root><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/><xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/></Root>"#;
    assert_eq!(
        decrypt_xml_document(
            two_enc,
            &resolver,
            &XmlDecryptionOptions {
                limits: XmlSecurityLimits {
                    max_encrypted_nodes: 1,
                    ..XmlSecurityLimits::default()
                },
                ..XmlDecryptionOptions::default()
            }
        )
        .unwrap_err()
        .kind,
        XmlSecurityFailureKind::LimitExceeded
    );

    // Admission gate saturation enforced.
    let gate = Arc::new(XmlSecurityAdmissionGate::new(1).unwrap());
    let _held = gate.try_acquire().unwrap();
    assert_eq!(
        encrypt_xml_document(
            b"<a/>",
            XmlEncryptionMode::Element,
            &recipient,
            &XmlEncryptionOptions {
                admission_gate: Some(Arc::clone(&gate)),
                ..XmlEncryptionOptions::default()
            }
        )
        .unwrap_err()
        .kind,
        XmlSecurityFailureKind::ConcurrencyLimitExceeded
    );

    // DTD inside decrypted plaintext rejected.
    let dtd_plain = b"<!DOCTYPE a><a/>";
    let enc_dtd = encrypt_xml_document(
        dtd_plain,
        XmlEncryptionMode::Element,
        &recipient,
        &XmlEncryptionOptions::default(),
    );
    assert_eq!(
        enc_dtd.unwrap_err().kind,
        XmlSecurityFailureKind::InvalidInput
    );
}
