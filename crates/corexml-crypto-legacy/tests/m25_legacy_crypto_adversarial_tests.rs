//! M25 adversarial and oracle-hardening tests for `corexml-crypto-legacy`.

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};
use corexml_crypto::StaticPublicKeyTrustPolicy;
use corexml_crypto_legacy::{
    LegacyCbcAlgorithm, LegacyKeyTransportAlgorithm, LegacySignatureProfile,
    LegacyXmlEncryptionMode, LegacyXmlEncryptionOptions, LegacyXmlEncryptionProfile,
    decrypt_aes_cbc_iso10126, decrypt_legacy_xml_document, encrypt_aes_cbc_iso10126,
    encrypt_legacy_xml_document, verify_legacy_xml_signature, wrap_key_legacy,
};

#[test]
fn legacy_verify_and_decrypt_refuse_dtd_and_weak_rsa_minimum_key_size() {
    let trust = StaticPublicKeyTrustPolicy::new(Vec::new());
    let dtd_sig = b"<!DOCTYPE Doc><Doc Id='x'/>";
    let sig_err = verify_legacy_xml_signature(
        dtd_sig,
        &LegacySignatureProfile::carequality_rsa_sha1_fallback(),
        &trust,
    );
    assert!(sig_err.is_err());

    let Ok(rsa_priv) = PrivateDecryptingKey::generate(KeySize::Rsa2048) else {
        return;
    };
    let Ok(pkcs8) = rsa_priv.as_der() else { return };
    let Ok(spki) = rsa_priv.public_key().as_der() else {
        return;
    };

    // DTD rejected in legacy decryption path.
    let dtd_enc = b"<!DOCTYPE xenc:EncryptedData><xenc:EncryptedData xmlns:xenc='http://www.w3.org/2001/04/xmlenc#'/>";
    let dec_err = decrypt_legacy_xml_document(
        dtd_enc,
        pkcs8.as_ref(),
        &LegacyXmlEncryptionProfile::legacy_interop_v1(),
    );
    assert!(dec_err.is_err());

    // Minimum RSA key size gate enforced (> 2048 rejects 2048-bit key).
    let cek = [0xAAu8; 32];
    let weak_err = wrap_key_legacy(
        &cek,
        spki.as_ref(),
        LegacyKeyTransportAlgorithm::Rsa15,
        3072,
    );
    assert!(weak_err.is_err());
}

#[test]
fn tampered_iv_or_ciphertext_matches_generic_oracle_error() {
    let key = [0x55u8; 32];
    let Ok(ct) = encrypt_aes_cbc_iso10126(
        b"<Payload>Sensitive</Payload>",
        &key,
        LegacyCbcAlgorithm::Aes256Cbc,
    ) else {
        return;
    };

    // Corrupt penultimate CBC block's final byte so the decrypted ISO 10126 padding length
    // `p in 1..=16` deterministically becomes `p ^ 0xFF in 239..=254` -> uniform error.
    let mut tampered = ct.clone();
    let penult_last = tampered.len().saturating_sub(17);
    if let Some(b) = tampered.get_mut(penult_last) {
        *b ^= 0xFF;
    }
    let err_ct = decrypt_aes_cbc_iso10126(&tampered, &key, LegacyCbcAlgorithm::Aes256Cbc);
    assert_eq!(
        err_ct.as_ref().err().map(|e| e.code),
        Some("CXML_SEC_DECRYPTION_FAILED")
    );

    // Full EncryptedData with tampered CipherValue fails uniformly.
    let Ok(rsa_priv) = PrivateDecryptingKey::generate(KeySize::Rsa2048) else {
        return;
    };
    let Ok(pkcs8) = rsa_priv.as_der() else { return };
    let Ok(spki) = rsa_priv.public_key().as_der() else {
        return;
    };
    let profile = LegacyXmlEncryptionProfile::legacy_interop_v1();
    let Ok(enc) = encrypt_legacy_xml_document(
        b"<Secret><Code>42</Code></Secret>",
        LegacyXmlEncryptionMode::Element,
        spki.as_ref(),
        &LegacyXmlEncryptionOptions {
            profile: profile.clone(),
            content_algorithm: LegacyCbcAlgorithm::Aes256Cbc,
            key_transport_algorithm: LegacyKeyTransportAlgorithm::RsaOaepMgf1p,
        },
    ) else {
        return;
    };
    let enc_str = std::str::from_utf8(enc.as_slice()).unwrap_or("");
    let broken = enc_str.replace("==", "AA==");
    let err_doc = decrypt_legacy_xml_document(broken.as_bytes(), pkcs8.as_ref(), &profile);
    assert_eq!(
        err_doc.err().map(|e| e.code),
        Some("CXML_SEC_DECRYPTION_FAILED")
    );
}
