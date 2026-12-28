//! Comprehensive tests for quarantined `corexml-crypto-legacy` verifying:
//! - Real RSA-SHA1 + SHA-1 XMLDSig verification, tamper/XSW rejection, and core rejection.
//! - Stage-2 classical mirror sign/verify round-trips (RSA-2048/SHA-256 & ECDSA-P256/SHA-256).
//! - Built-in RSA-SHA1 signing fail-closed (`UnsupportedProvider`).
//! - AES-128/256-CBC ISO 10126 round-trips across block boundaries + uniform oracle errors.
//! - RSA-1.5 & RSA-OAEP-MGF1P key transport and XML Encryption `#Element`/`#Content` round-trips
//!   plus core rejection and uniform well-formedness/padding oracle errors.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_crypto::{
    StaticPublicKeyTrustPolicy, XmlAlgorithmSecurityTier, XmlEncryptionProfile, XmlPublicKey,
    XmlSecurityFailureKind, XmlSignatureProfile, decrypt_xml_document, verify_xml_signature,
};
use corexml_crypto_legacy::{
    LEGACY_RSA_SHA1_URI, LEGACY_SHA1_URI, LegacyCbcAlgorithm, LegacyDigestAlgorithm,
    LegacyEcdsaSigner, LegacyKeyTransportAlgorithm, LegacyOaepWireParams, LegacyRsaSigner,
    LegacySignatureAlgorithm, LegacySignatureProfile, LegacyXmlEncryptionMode,
    LegacyXmlEncryptionOptions, LegacyXmlEncryptionProfile, decrypt_aes_cbc_iso10126,
    decrypt_legacy_xml_document, encrypt_aes_cbc_iso10126, encrypt_legacy_xml_document,
    sign_legacy_enveloped_xml, unwrap_key_legacy, verify_legacy_xml_signature, wrap_key_legacy,
};

// Throwaway public-only RSA-2048 test vector signed once with SHA-1 (private key discarded).
const RSA_SHA1_TEST_SPKI_B64: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAsl5xhIAG091bJvdnc/MSy2yuPY06SIcDziYyX26RABd+ASxFNJJPXdgsRD+OroekYHWnHRIFQbIkc4FzdgEC8kp9BZvjtCQ3Lxag+I5DPMkFZxC3RAFG9BRzwiz2IuYnsvj9XO65eP2pGgYyP4dlIxWoIfeyk7pvI5gFqsDG/XHPxUgRu4M8O/O2JTdMWm9SN+kxE+ej+omDGmqd0/1OMc9iRxkHvsjszOeloXLyb6fwAu/Qy0KMU8Sb6lWhxMdYzosshnklGaXkeRSwk3UJelK+tXdHPiox/IisbdT+BekYYTEefA44hLplpiSD8CzxY200X2a6WafT2SarBy2u/wIDAQAB";
const RSA_SHA1_TEST_DIGEST_B64: &str = "NRn0GErjXW3ftJWYOdRKzTk0Drs=";
const RSA_SHA1_TEST_SIG_B64: &str = "p97LQh+43AVZG/iZU7GNmtpM24ihLltzNPJhJn+aLTz8ZrGnfxjqMJq+hkaxj/Eb7BGoVCSyRS6TAyaE2JmWWGpZpe5lqc+aOvDHjgC8KbwwycvpSgMsq7U31UYxQAdwObEHgjmNWbnSTuqKzfHNW59rhKFTTAcdjDqKUi2NoqdMl/nE5yZAbR9pVJNOtjNYjRW8+kT68mpPcXCd9FIZAXvWZF0LtX+2p7WGzesw9CFPWYuL9diNuRIgHjAWK/Fbbbfn0/FaxYYrRIoW+Np/0dcfOamYZfbRZu1JlyiRWIQk2dOBcIDhAavjiwJAYyCmhdDXNv8HmtSqidNfHTxJmA==";

#[test]
fn rsa_sha1_enveloped_verify_xsw_and_core_rejection() {
    let spki_der = BASE64_STD.decode(RSA_SHA1_TEST_SPKI_B64).unwrap();
    let pub_key = XmlPublicKey::from_spki_der(&spki_der).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![pub_key]);

    let signed_xml = format!(
        r##"<Doc Id="legacy1"><Note>CarequalityFallback</Note><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="{LEGACY_RSA_SHA1_URI}"/><ds:Reference URI="#legacy1"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="{LEGACY_SHA1_URI}"/><ds:DigestValue>{RSA_SHA1_TEST_DIGEST_B64}</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>{RSA_SHA1_TEST_SIG_B64}</ds:SignatureValue></ds:Signature></Doc>"##
    );

    // Legacy fallback profile accepts and tags LegacyCompat.
    let verified = verify_legacy_xml_signature(
        signed_xml.as_bytes(),
        &LegacySignatureProfile::carequality_rsa_sha1_fallback(),
        &trust,
    )
    .unwrap();
    assert_eq!(
        verified.signature_algorithm,
        LegacySignatureAlgorithm::RsaSha1
    );
    assert_eq!(
        verified.security_tier,
        XmlAlgorithmSecurityTier::LegacyCompat
    );

    // Tampered payload rejected.
    let tampered = signed_xml.replace("CarequalityFallback", "TamperedFallbackVal");
    assert_eq!(
        verify_legacy_xml_signature(
            tampered.as_bytes(),
            &LegacySignatureProfile::carequality_rsa_sha1_fallback(),
            &trust,
        )
        .unwrap_err()
        .kind,
        XmlSecurityFailureKind::AuthenticationFailed
    );

    // Duplicate ID XSW rejected.
    let xsw = signed_xml.replace("</Doc>", r#"<Fake Id="legacy1"/></Doc>"#);
    assert_eq!(
        verify_legacy_xml_signature(
            xsw.as_bytes(),
            &LegacySignatureProfile::carequality_rsa_sha1_fallback(),
            &trust,
        )
        .unwrap_err()
        .kind,
        XmlSecurityFailureKind::AmbiguousTarget
    );

    // Stage-2 profile rejects SHA-1 / RSA-SHA1.
    assert_eq!(
        verify_legacy_xml_signature(
            signed_xml.as_bytes(),
            &LegacySignatureProfile::stage2_classical_mirror(),
            &trust,
        )
        .unwrap_err()
        .kind,
        XmlSecurityFailureKind::UnsupportedAlgorithm
    );

    // Core `corexml-crypto` permanently rejects RSA-SHA1 / SHA-1.
    assert_eq!(
        verify_xml_signature(
            signed_xml.as_bytes(),
            &XmlSignatureProfile::strict_classical_enveloped(),
            &trust,
            None,
            None,
        )
        .unwrap_err()
        .kind,
        XmlSecurityFailureKind::UnsupportedAlgorithm
    );

    // Built-in RSA-SHA1 signing fails closed.
    assert_eq!(
        LegacyRsaSigner::reject_sha1_builtin().unwrap_err().kind,
        XmlSecurityFailureKind::UnsupportedProvider
    );
}

#[test]
fn stage2_rsa_2048_and_ecdsa_p256_roundtrip() {
    let rsa_priv = PrivateDecryptingKey::generate(KeySize::Rsa2048).unwrap();
    let pkcs8 = rsa_priv.as_der().unwrap();
    let rsa_signer =
        LegacyRsaSigner::from_pkcs8_der(pkcs8.as_ref(), LegacySignatureAlgorithm::RsaSha256, None)
            .unwrap();
    let rsa_pub = rsa_signer.public_key().unwrap();
    let doc = br#"<Msg Id="m1"><Body>Stage2</Body></Msg>"#;
    let rsa_signed = sign_legacy_enveloped_xml(
        doc,
        Some("m1"),
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        LegacyDigestAlgorithm::Sha256,
        &rsa_signer,
    )
    .unwrap();
    let rsa_res = verify_legacy_xml_signature(
        rsa_signed.as_slice(),
        &LegacySignatureProfile::stage2_classical_mirror(),
        &StaticPublicKeyTrustPolicy::new(vec![rsa_pub]),
    )
    .unwrap();
    assert_eq!(
        rsa_res.signature_algorithm,
        LegacySignatureAlgorithm::RsaSha256
    );
    assert_eq!(
        rsa_res.security_tier,
        XmlAlgorithmSecurityTier::LegacyCompat
    );

    let ec_signer = LegacyEcdsaSigner::generate(None).unwrap();
    let ec_pub = ec_signer.public_key();
    let ec_signed = sign_legacy_enveloped_xml(
        doc,
        Some("m1"),
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        LegacyDigestAlgorithm::Sha256,
        &ec_signer,
    )
    .unwrap();
    let ec_res = verify_legacy_xml_signature(
        ec_signed.as_slice(),
        &LegacySignatureProfile::stage2_classical_mirror(),
        &StaticPublicKeyTrustPolicy::new(vec![ec_pub]),
    )
    .unwrap();
    assert_eq!(
        ec_res.signature_algorithm,
        LegacySignatureAlgorithm::EcdsaP256Sha256
    );
}

#[test]
fn aes_cbc_iso10126_block_boundaries_and_uniform_padding_errors() {
    for (alg, key_len) in [
        (LegacyCbcAlgorithm::Aes128Cbc, 16usize),
        (LegacyCbcAlgorithm::Aes256Cbc, 32usize),
    ] {
        let key: Vec<u8> = (0u8..key_len as u8)
            .map(|i| i.wrapping_mul(17).wrapping_add(3))
            .collect();
        for len in [0usize, 1, 15, 16, 17, 31, 32, 48, 64] {
            let plain: Vec<u8> = (0..len).map(|i| (i & 0xff) as u8).collect();
            let ct = encrypt_aes_cbc_iso10126(&plain, &key, alg).unwrap();
            assert_eq!(ct.len() % 16, 0);
            assert!(ct.len() >= 32);
            let dec = decrypt_aes_cbc_iso10126(&ct, &key, alg).unwrap();
            assert_eq!(dec.as_slice(), plain.as_slice());
        }

        // Deterministic bad pad bytes: plain is 16 bytes so ISO 10126 pad_len is 0x10.
        // Flipping the previous block's last byte (ct.len() - 17) controls decrypted last byte.
        let ct = encrypt_aes_cbc_iso10126(b"0123456789abcdef", &key, alg).unwrap();
        let prev_last_idx = ct.len() - 17;
        let mut pad_zero = ct.clone();
        if let Some(b) = pad_zero.get_mut(prev_last_idx) {
            *b ^= 0x10; // decrypted last byte becomes 0x00
        }
        let mut pad_seventeen = ct.clone();
        if let Some(b) = pad_seventeen.get_mut(prev_last_idx) {
            *b ^= 0x10 ^ 0x11; // decrypted last byte becomes 0x11
        }
        let err_short = decrypt_aes_cbc_iso10126(ct.get(..16).unwrap(), &key, alg).unwrap_err();
        let err_bad_key_len = decrypt_aes_cbc_iso10126(&ct, &[0u8; 7], alg).unwrap_err();
        let err_pad_zero = decrypt_aes_cbc_iso10126(&pad_zero, &key, alg).unwrap_err();
        let err_pad_17 = decrypt_aes_cbc_iso10126(&pad_seventeen, &key, alg).unwrap_err();
        assert_eq!(err_short.kind, XmlSecurityFailureKind::AuthenticationFailed);
        assert_eq!(err_short.code, "CXML_SEC_DECRYPTION_FAILED");
        for err in [err_bad_key_len, err_pad_zero, err_pad_17] {
            assert_eq!(err.kind, err_short.kind);
            assert_eq!(err.code, err_short.code);
        }
    }
}

#[test]
fn rsa_15_oaep_mgf1p_and_legacy_xmlenc_roundtrip_plus_core_rejection() {
    let rsa_priv = PrivateDecryptingKey::generate(KeySize::Rsa2048).unwrap();
    let pkcs8 = rsa_priv.as_der().unwrap();
    let spki = rsa_priv.public_key().as_der().unwrap();

    // Direct key transport checks + wire metadata validation.
    let cek = [0x42u8; 32];
    for kt in [
        LegacyKeyTransportAlgorithm::Rsa15,
        LegacyKeyTransportAlgorithm::RsaOaepMgf1p,
    ] {
        let wrapped = wrap_key_legacy(&cek, spki.as_ref(), kt, 2048).unwrap();
        let unwrapped = unwrap_key_legacy(
            &wrapped,
            pkcs8.as_ref(),
            kt,
            32,
            2048,
            &LegacyOaepWireParams::default(),
        )
        .unwrap();
        assert_eq!(unwrapped.as_slice(), &cek);

        // Mismatched wire DigestMethod fails with uniform error.
        let bad_wire = LegacyOaepWireParams {
            oaep_digest_method_uri: Some("http://www.w3.org/2001/04/xmlenc#sha256".to_owned()),
            mgf_algorithm_uri: None,
        };
        let err = unwrap_key_legacy(&wrapped, pkcs8.as_ref(), kt, 32, 2048, &bad_wire).unwrap_err();
        assert_eq!(err.kind, XmlSecurityFailureKind::AuthenticationFailed);
        assert_eq!(err.code, "CXML_SEC_DECRYPTION_FAILED");
    }

    // Legacy XML Encryption #Element and #Content round-trips.
    let xml = br#"<LegacyDoc><Secret>PartnerInterop</Secret></LegacyDoc>"#;
    let profile = LegacyXmlEncryptionProfile::legacy_interop_v1();
    for (mode, cbc, kt) in [
        (
            LegacyXmlEncryptionMode::Element,
            LegacyCbcAlgorithm::Aes256Cbc,
            LegacyKeyTransportAlgorithm::RsaOaepMgf1p,
        ),
        (
            LegacyXmlEncryptionMode::Content,
            LegacyCbcAlgorithm::Aes128Cbc,
            LegacyKeyTransportAlgorithm::Rsa15,
        ),
    ] {
        let enc = encrypt_legacy_xml_document(
            xml,
            mode,
            spki.as_ref(),
            &LegacyXmlEncryptionOptions {
                profile: profile.clone(),
                content_algorithm: cbc,
                key_transport_algorithm: kt,
            },
        )
        .unwrap();
        let dec = decrypt_legacy_xml_document(enc.as_slice(), pkcs8.as_ref(), &profile).unwrap();
        assert_eq!(dec.as_bytes(), xml);
        assert_eq!(dec.security_tier(), XmlAlgorithmSecurityTier::LegacyCompat);

        // Core `corexml-crypto` permanently rejects legacy CBC / RSA-1.5 / OAEP-MGF1P XML.
        assert_eq!(
            decrypt_xml_document(
                enc.as_slice(),
                &corexml_crypto::StaticDecryptionKeyResolver::new(true),
                &corexml_crypto::XmlDecryptionOptions {
                    profile: XmlEncryptionProfile::classical_strong_v1(),
                    ..corexml_crypto::XmlDecryptionOptions::default()
                },
            )
            .unwrap_err()
            .kind,
            XmlSecurityFailureKind::UnsupportedAlgorithm
        );
    }

    // Uniform error when decrypting non-XML plaintext bytes inside EncryptedData.
    let bad_key = vec![0x11u8; 32];
    let bad_ct =
        encrypt_aes_cbc_iso10126(b"<<<not valid xml", &bad_key, LegacyCbcAlgorithm::Aes256Cbc)
            .unwrap();
    let wrapped_bad_key = wrap_key_legacy(
        &bad_key,
        spki.as_ref(),
        LegacyKeyTransportAlgorithm::RsaOaepMgf1p,
        2048,
    )
    .unwrap();
    let bad_xml_enc = format!(
        r#"<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Type="http://www.w3.org/2001/04/xmlenc#Element"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes256-cbc"/><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/><xenc:CipherData><xenc:CipherValue>{}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>{}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>"#,
        BASE64_STD.encode(&wrapped_bad_key),
        BASE64_STD.encode(&bad_ct),
    );
    let err =
        decrypt_legacy_xml_document(bad_xml_enc.as_bytes(), pkcs8.as_ref(), &profile).unwrap_err();
    assert_eq!(err.kind, XmlSecurityFailureKind::AuthenticationFailed);
    assert_eq!(err.code, "CXML_SEC_DECRYPTION_FAILED");
}
