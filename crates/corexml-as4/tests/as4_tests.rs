//! Integration tests for `corexml-as4`: eDelivery AS4 1.15 & 2.0 `UserMessage` protection,
//! `multipart/related` framing, replay protection, PMode mismatch, GZip bomb guards,
//! NRR receipt build/sign/validate, and optional post-quantum ML-DSA/ML-KEM round-trip.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use aws_lc_rs::agreement::{ECDH_P384, PrivateKey as EcdhPrivateKey};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};
use corexml_as4::{
    As4FailureKind, As4Limits, As4OutboundAttachment, As4SecurityProfile, DEFAULT_ROLE,
    EbMs3CollaborationInfo, EbMs3MessageInfo, EbMs3NonRepudiationReference, EbMs3Party,
    EbMs3PartyId, EbMs3PartyInfo, EbMs3Service, EbMs3UserMessage, InMemoryAs4ReplayCache,
    TEST_ACTION, TEST_SERVICE, build_nrr_receipt_from_verified, format_mime_package, gzip_compress,
    gzip_decompress, parse_mime_package, protect_user_message, validate_nrr_receipt,
    validate_user_message,
};
use corexml_crypto::{
    AwsLcEcdsaSigner, EcCurve, StaticDecryptionKeyResolver, StaticPublicKeyTrustPolicy,
    XmlDigestAlgorithm, XmlEncryptionOptions, XmlEncryptionRecipient, XmlKeyManagementAlgorithm,
    XmlSignatureAlgorithm, XmlSignatureProfile,
};

const NOW: i64 = 1_760_000_000;

fn sample_user_message(msg_id: &str) -> EbMs3UserMessage {
    EbMs3UserMessage {
        message_info: EbMs3MessageInfo {
            timestamp_unix: NOW,
            message_id: msg_id.to_owned(),
            ref_to_message_id: None,
        },
        party_info: EbMs3PartyInfo {
            from: EbMs3Party {
                party_ids: vec![EbMs3PartyId {
                    value: "urn:org:sender".to_owned(),
                    party_type: Some("urn:oasis:names:tc:ebcore:partyid-type:iso6523".to_owned()),
                }],
                role: DEFAULT_ROLE.to_owned(),
            },
            to: EbMs3Party {
                party_ids: vec![EbMs3PartyId {
                    value: "urn:org:receiver".to_owned(),
                    party_type: Some("urn:oasis:names:tc:ebcore:partyid-type:iso6523".to_owned()),
                }],
                role: DEFAULT_ROLE.to_owned(),
            },
        },
        collaboration_info: EbMs3CollaborationInfo {
            service: EbMs3Service {
                value: TEST_SERVICE.to_owned(),
                service_type: None,
            },
            action: TEST_ACTION.to_owned(),
            conversation_id: "conv-1".to_owned(),
            agreement_ref: None,
        },
        message_properties: Vec::new(),
        payload_info: Vec::new(),
        mpc: None,
    }
}

#[test]
fn edelivery_115_signed_compressed_mime_round_trip_and_replay_pmode() {
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let mut pmode = As4SecurityProfile::edelivery_115_classical("pmode-115");
    pmode.expected_service = Some(TEST_SERVICE.to_owned());
    pmode.expected_action = Some(TEST_ACTION.to_owned());
    let um = sample_user_message("msg-115@example.org");
    let att = As4OutboundAttachment {
        content_id: "payload-1@example.org".to_owned(),
        content_type: "application/xml".to_owned(),
        payload: b"<ClinicalDocument>hello-as4-115</ClinicalDocument>".to_vec(),
    };

    let pkg = protect_user_message(
        &um,
        std::slice::from_ref(&att),
        &pmode,
        &signer,
        None,
        None,
        XmlDigestAlgorithm::Sha384,
        "as4-bound-115",
    )
    .unwrap();
    let wire = format_mime_package(&pkg, &pmode.limits).unwrap();
    let reparsed = parse_mime_package(wire.as_slice(), "as4-bound-115", &pmode.limits).unwrap();

    let replay = InMemoryAs4ReplayCache::default();
    let verified =
        validate_user_message(&reparsed, &pmode, &trust, None, Some(&replay), NOW).unwrap();
    assert_eq!(
        verified.user_message.message_info.message_id,
        "msg-115@example.org"
    );
    assert_eq!(verified.attachments.len(), 1);
    assert_eq!(
        verified.attachments.first().unwrap().content_id,
        "payload-1@example.org"
    );
    assert_eq!(
        verified.attachments.first().unwrap().payload.as_slice(),
        att.payload.as_slice()
    );

    let err =
        validate_user_message(&reparsed, &pmode, &trust, None, Some(&replay), NOW).unwrap_err();
    assert_eq!(err.kind, As4FailureKind::ReplayDetected);

    let mut wrong_pmode = pmode.clone();
    wrong_pmode.expected_action = Some("urn:other:action".to_owned());
    let err = validate_user_message(&reparsed, &wrong_pmode, &trust, None, None, NOW).unwrap_err();
    assert_eq!(err.kind, As4FailureKind::PModeMismatch);
}

#[test]
fn edelivery_20_ecdh_and_rsa_detached_aead_round_trip() {
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);

    // ECDH-ES P-384 + AES-256-GCM.
    let ec_priv = Arc::new(EcdhPrivateKey::generate(&ECDH_P384).unwrap());
    let ec_pub = ec_priv.compute_public_key().unwrap();
    let ec_rec = XmlEncryptionRecipient::from_ecdh_public_key(
        EcCurve::P384,
        ec_pub.as_ref().to_vec(),
        Some("ec-k1".to_owned()),
        None,
    )
    .unwrap();
    let mut resolver = StaticDecryptionKeyResolver::new(true);
    resolver.add_ecdh("ec-k1", EcCurve::P384, ec_priv, None);

    let pmode = As4SecurityProfile::edelivery_20_strict_classical("pmode-20");
    let um = sample_user_message("msg-20-ecdh@example.org");
    let att = As4OutboundAttachment {
        content_id: "enc-part-1".to_owned(),
        content_type: "application/octet-stream".to_owned(),
        payload: b"sensitive-clinical-attachment-bytes-2026".to_vec(),
    };
    let ec_opts = XmlEncryptionOptions {
        profile: pmode.encryption_profile.clone(),
        key_management_algorithm: XmlKeyManagementAlgorithm::EcdhEsHkdfSha384Aes256KeyWrap,
        ..XmlEncryptionOptions::default()
    };

    let pkg = protect_user_message(
        &um,
        std::slice::from_ref(&att),
        &pmode,
        &signer,
        Some(&ec_rec),
        Some(&ec_opts),
        XmlDigestAlgorithm::Sha384,
        "as4-bound-20",
    )
    .unwrap();
    let wire = format_mime_package(&pkg, &pmode.limits).unwrap();
    let reparsed = parse_mime_package(wire.as_slice(), "as4-bound-20", &pmode.limits).unwrap();
    let verified =
        validate_user_message(&reparsed, &pmode, &trust, Some(&resolver), None, NOW).unwrap();
    assert_eq!(
        verified.attachments.first().unwrap().payload.as_slice(),
        att.payload.as_slice()
    );

    // RSA-OAEP-SHA256 + AES-256-GCM.
    let rsa_priv = Arc::new(PrivateDecryptingKey::generate(KeySize::Rsa3072).unwrap());
    let rsa_spki = rsa_priv.public_key().as_der().unwrap();
    let rsa_rec = XmlEncryptionRecipient::from_rsa_spki_der(
        rsa_spki.as_ref(),
        Some("rsa-k1".to_owned()),
        None,
    )
    .unwrap();
    let mut rsa_resolver = StaticDecryptionKeyResolver::new(true);
    rsa_resolver.add_rsa("rsa-k1", rsa_priv, None);
    let mut rsa_pmode = As4SecurityProfile::edelivery_115_classical("pmode-115-enc");
    rsa_pmode.require_encryption = true;
    let rsa_pkg = protect_user_message(
        &sample_user_message("msg-115-rsa@example.org"),
        std::slice::from_ref(&att),
        &rsa_pmode,
        &signer,
        Some(&rsa_rec),
        None,
        XmlDigestAlgorithm::Sha384,
        "as4-bound-rsa",
    )
    .unwrap();
    let rsa_verified =
        validate_user_message(&rsa_pkg, &rsa_pmode, &trust, Some(&rsa_resolver), None, NOW)
            .unwrap();
    assert_eq!(
        rsa_verified.attachments.first().unwrap().payload.as_slice(),
        att.payload.as_slice()
    );
}

#[test]
fn gzip_bomb_ratio_and_size_caps_fail_closed() {
    let payload = vec![b'A'; 64 * 1024];
    let default_limits = As4Limits::default();
    let gz = gzip_compress(&payload, &default_limits).unwrap();

    let strict_ratio = As4Limits {
        max_compression_ratio: 5,
        ..As4Limits::default()
    };
    assert_eq!(
        gzip_decompress(&gz, &strict_ratio).unwrap_err().kind,
        As4FailureKind::DecompressionBomb
    );

    let strict_size = As4Limits {
        max_decompressed_bytes: 1024,
        max_compression_ratio: 10_000,
        ..As4Limits::default()
    };
    assert_eq!(
        gzip_decompress(&gz, &strict_size).unwrap_err().kind,
        As4FailureKind::DecompressionBomb
    );
}

#[test]
fn nrr_receipt_build_sign_validate_and_tamper_rejection() {
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let limits = As4Limits::default();
    let refs = vec![EbMs3NonRepudiationReference {
        uri: "cid:payload-1@example.org".to_owned(),
        digest_method_algorithm: "http://www.w3.org/2001/04/xmldsig-more#sha384".to_owned(),
        digest_value_base64: "AQIDBAUGBwg=".to_owned(),
    }];
    let receipt = build_nrr_receipt_from_verified(
        "orig-msg-1",
        "rcpt-msg-1",
        NOW,
        &refs,
        Some(&signer),
        XmlDigestAlgorithm::Sha384,
        &limits,
    )
    .unwrap();
    let profile = XmlSignatureProfile::strict_classical_enveloped();
    let expected = vec![(
        "cid:payload-1@example.org".to_owned(),
        "AQIDBAUGBwg=".to_owned(),
    )];
    let sm = validate_nrr_receipt(
        receipt.as_slice(),
        "orig-msg-1",
        &expected,
        Some(&trust),
        &profile,
        &limits,
    )
    .unwrap();
    assert_eq!(sm.message_info.message_id, "rcpt-msg-1");

    assert_eq!(
        validate_nrr_receipt(
            receipt.as_slice(),
            "wrong-orig",
            &expected,
            Some(&trust),
            &profile,
            &limits,
        )
        .unwrap_err()
        .kind,
        As4FailureKind::ReceiptMismatch
    );

    let bad_expected = vec![(
        "cid:payload-1@example.org".to_owned(),
        "AQIDBAUGBwk=".to_owned(),
    )];
    assert_eq!(
        validate_nrr_receipt(
            receipt.as_slice(),
            "orig-msg-1",
            &bad_expected,
            Some(&trust),
            &profile,
            &limits,
        )
        .unwrap_err()
        .kind,
        As4FailureKind::ReceiptMismatch
    );
}

#[cfg(feature = "post-quantum")]
#[test]
fn edelivery_20_post_quantum_mldsa_mlkem_round_trip() {
    use corexml_crypto::{AwsLcMlDsaSigner, MlDsaVariant, MlKemKeyPair, MlKemVariant};

    let signer = AwsLcMlDsaSigner::generate(MlDsaVariant::MlDsa65, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let kem = Arc::new(MlKemKeyPair::generate(MlKemVariant::MlKem768).unwrap());
    let ek = kem.encapsulation_key_bytes().unwrap();
    let rec = XmlEncryptionRecipient::from_ml_kem_public_key(
        MlKemVariant::MlKem768,
        ek,
        Some("pq-k1".to_owned()),
    )
    .unwrap();
    let resolver = StaticDecryptionKeyResolver::from_ml_kem("pq-k1", kem);

    let pmode = As4SecurityProfile::edelivery_20_post_quantum("pmode-pq");
    let pq_opts = XmlEncryptionOptions {
        profile: pmode.encryption_profile.clone(),
        key_management_algorithm: XmlKeyManagementAlgorithm::MlKem768HkdfSha384Aes256KeyWrap,
        ..XmlEncryptionOptions::default()
    };
    let att = As4OutboundAttachment {
        content_id: "pq-att-1".to_owned(),
        content_type: "application/xml".to_owned(),
        payload: b"<Patient>quantum-safe</Patient>".to_vec(),
    };
    let pkg = protect_user_message(
        &sample_user_message("msg-pq@example.org"),
        std::slice::from_ref(&att),
        &pmode,
        &signer,
        Some(&rec),
        Some(&pq_opts),
        XmlDigestAlgorithm::Sha384,
        "as4-bound-pq",
    )
    .unwrap();
    let verified = validate_user_message(&pkg, &pmode, &trust, Some(&resolver), None, NOW).unwrap();
    assert_eq!(
        verified.attachments.first().unwrap().payload.as_slice(),
        att.payload.as_slice()
    );
}
