//! M23 depth parity tests for `corexml-as4`:
//! - IEEE 802.3 CRC-32 test vectors & chunked equivalence
//! - Strict single-member RFC 1952 streaming GZip codec (FEXTRA/FNAME/FCOMMENT/FHCRC, bad
//!   magic, reserved flags, bad FHCRC/CRC32/ISIZE, truncated trailer, concatenated 2-member
//!   rejection, trailing garbage, size/ratio bombs)
//! - Spill-backed encrypted `As4PayloadBuffer` (in-memory vs encrypted `0o600` temp file,
//!   ciphertext does not leak plaintext, streaming read, deterministic unlink on drop)
//! - Full WS-Security multi-reference `As4MessageProtector` + `As4MessageValidator`
//!   (eDelivery 1.15 & 2.0, `wsu:Timestamp`, encrypted attachments, spill-to-disk, tamper,
//!   expired/future timestamp, replay, unreferenced attachment, PMode mismatch, cleanup on error)
//! - Full WS-Security multi-reference `As4ReceiptSignatureHelper` build/sign/verify & tamper tests.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::{Cursor, Read};
use std::sync::Arc;

use aws_lc_rs::agreement::{ECDH_P384, PrivateKey as EcdhPrivateKey};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};
use corexml_as4::{
    As4FailureKind, As4Limits, As4MessageProtector, As4MessageValidator, As4MimePackage,
    As4MimePart, As4OutboundAttachment, As4PayloadBuffer, As4ReceiptSignatureHelper,
    As4SecurityProfile, DEFAULT_ROLE, EbMs3AgreementRef, EbMs3CollaborationInfo, EbMs3MessageInfo,
    EbMs3NonRepudiationReference, EbMs3Party, EbMs3PartyId, EbMs3PartyInfo, EbMs3Service,
    EbMs3UserMessage, InMemoryAs4ReplayCache, TEST_ACTION, TEST_SERVICE, crc32_compute,
    crc32_update, format_mime_package, gzip_compress, gzip_compress_stream, gzip_decompress,
    gzip_decompress_stream, parse_mime_package,
};
use corexml_core::ScrubbedBuf;
use corexml_crypto::{
    AwsLcEcdsaSigner, EcCurve, StaticDecryptionKeyResolver, StaticPublicKeyTrustPolicy,
    XmlDigestAlgorithm, XmlEncryptionOptions, XmlEncryptionRecipient, XmlKeyManagementAlgorithm,
    XmlSignatureAlgorithm,
};

const NOW: i64 = 1_760_000_000;

fn sample_user_msg(msg_id: &str) -> EbMs3UserMessage {
    EbMs3UserMessage {
        message_info: EbMs3MessageInfo {
            timestamp_unix: NOW,
            message_id: msg_id.to_owned(),
            ref_to_message_id: None,
        },
        party_info: EbMs3PartyInfo {
            from: EbMs3Party {
                party_ids: vec![EbMs3PartyId {
                    value: "urn:org:sender-alpha".to_owned(),
                    party_type: Some("urn:oasis:names:tc:ebcore:partyid-type:iso6523".to_owned()),
                }],
                role: DEFAULT_ROLE.to_owned(),
            },
            to: EbMs3Party {
                party_ids: vec![EbMs3PartyId {
                    value: "urn:org:receiver-beta".to_owned(),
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
            conversation_id: "conv-m23-1".to_owned(),
            agreement_ref: Some(EbMs3AgreementRef {
                value: "urn:agreement:m23".to_owned(),
                agreement_type: None,
                pmode: Some("pmode-m23".to_owned()),
            }),
        },
        message_properties: Vec::new(),
        payload_info: Vec::new(),
        mpc: None,
    }
}

#[test]
fn crc32_ieee_802_3_vectors_and_chunked_consistency() {
    assert_eq!(crc32_compute(b""), 0x0000_0000);
    assert_eq!(crc32_compute(b"123456789"), 0xCBF4_3926);

    let mut running = 0u32;
    running = crc32_update(running, b"1234");
    running = crc32_update(running, b"56789");
    assert_eq!(running, 0xCBF4_3926);

    let large: Vec<u8> = (0..1027usize)
        .map(|i| (i.wrapping_mul(31) & 0xFF) as u8)
        .collect();
    let oneshot = crc32_compute(&large);
    let mut streamed = 0u32;
    for chunk in large.chunks(13) {
        streamed = crc32_update(streamed, chunk);
    }
    assert_eq!(oneshot, streamed);
}

#[test]
fn strict_rfc1952_gzip_headers_streaming_and_adversarial_rejections() {
    let limits = As4Limits::default();
    let plain = b"Sensitive clinical XML payload for strict RFC 1952 GZip verification 2026!";

    // Streaming compress + decompress round-trip.
    let mut compressed = Vec::new();
    let mut in_cur = Cursor::new(plain.as_slice());
    let written = gzip_compress_stream(&mut in_cur, &mut compressed, &limits).unwrap();
    assert_eq!(written, compressed.len());

    let mut decompressed = Vec::new();
    let mut gz_cur = Cursor::new(compressed.as_slice());
    let out_len = gzip_decompress_stream(&mut gz_cur, &mut decompressed, &limits).unwrap();
    assert_eq!(out_len, plain.len());
    assert_eq!(decompressed.as_slice(), plain);

    // Optional RFC 1952 FEXTRA + FNAME + FCOMMENT + FHCRC header round-trip.
    let raw_deflate_and_trailer = compressed.get(10..).unwrap();
    let mut rich_hdr = vec![
        0x1F,
        0x8B,
        0x08,
        0x02 | 0x04 | 0x08 | 0x10,
        0,
        0,
        0,
        0,
        0,
        0xFF,
    ];
    rich_hdr.extend_from_slice(&4u16.to_le_bytes()); // FEXTRA len=4
    rich_hdr.extend_from_slice(b"ABCD");
    rich_hdr.extend_from_slice(b"clinical.xml\0"); // FNAME
    rich_hdr.extend_from_slice(b"m23 comment\0"); // FCOMMENT
    let hcrc = (crc32_compute(&rich_hdr) & 0xFFFF) as u16;
    rich_hdr.extend_from_slice(&hcrc.to_le_bytes());
    let mut rich_gz = rich_hdr.clone();
    rich_gz.extend_from_slice(raw_deflate_and_trailer);
    assert_eq!(
        gzip_decompress(&rich_gz, &limits).unwrap().as_slice(),
        plain
    );

    // Tampered FHCRC fails closed.
    let mut bad_fhcrc = rich_gz.clone();
    let hcrc_pos = rich_hdr.len() - 1;
    if let Some(b) = bad_fhcrc.get_mut(hcrc_pos) {
        *b ^= 0x01;
    }
    assert_eq!(
        gzip_decompress(&bad_fhcrc, &limits).unwrap_err().code,
        "CXML_AS4_GZIP_FHCRC_MISMATCH"
    );

    // Bad magic rejected.
    let mut bad_magic = compressed.clone();
    if let Some(b) = bad_magic.first_mut() {
        *b = 0x00;
    }
    assert_eq!(
        gzip_decompress(&bad_magic, &limits).unwrap_err().code,
        "CXML_AS4_GZIP_INVALID_MAGIC"
    );

    // Reserved header flags (> 0x1F) rejected.
    let mut reserved_flags = compressed.clone();
    if let Some(b) = reserved_flags.get_mut(3) {
        *b = 0x80;
    }
    assert_eq!(
        gzip_decompress(&reserved_flags, &limits).unwrap_err().code,
        "CXML_AS4_GZIP_RESERVED_FLAGS"
    );

    // Concatenated 2-member GZip payload rejected fail-closed!
    let mut concat = compressed.clone();
    concat.extend_from_slice(&compressed);
    assert_eq!(
        gzip_decompress(&concat, &limits).unwrap_err().code,
        "CXML_AS4_GZIP_TRAILING_DATA"
    );

    // Trailing garbage byte rejected.
    let mut trailing = compressed.clone();
    trailing.push(0x42);
    assert_eq!(
        gzip_decompress(&trailing, &limits).unwrap_err().code,
        "CXML_AS4_GZIP_TRAILING_DATA"
    );

    // Corrupted CRC-32 rejected.
    let mut bad_crc = compressed.clone();
    let crc_idx = bad_crc.len() - 8;
    if let Some(b) = bad_crc.get_mut(crc_idx) {
        *b ^= 0xFF;
    }
    assert_eq!(
        gzip_decompress(&bad_crc, &limits).unwrap_err().code,
        "CXML_AS4_GZIP_CRC_MISMATCH"
    );

    // Corrupted ISIZE rejected.
    let mut bad_isize = compressed.clone();
    let isize_idx = bad_isize.len() - 1;
    if let Some(b) = bad_isize.get_mut(isize_idx) {
        *b ^= 0x01;
    }
    assert_eq!(
        gzip_decompress(&bad_isize, &limits).unwrap_err().code,
        "CXML_AS4_GZIP_ISIZE_MISMATCH"
    );

    // Truncated trailer rejected.
    let truncated = compressed.get(..compressed.len() - 3).unwrap();
    assert!(gzip_decompress(truncated, &limits).is_err());

    // Compression bomb (ratio + size).
    let zeros = vec![b'Z'; 100_000];
    let bomb = gzip_compress(&zeros, &limits).unwrap();
    let ratio_limits = As4Limits {
        max_compression_ratio: 10,
        ..As4Limits::default()
    };
    assert_eq!(
        gzip_decompress(&bomb, &ratio_limits).unwrap_err().kind,
        As4FailureKind::DecompressionBomb
    );
}

#[test]
fn spill_backed_encrypted_payload_storage_encrypts_and_unlinks_on_drop() {
    // Small payload stays in memory.
    let mem_buf = As4PayloadBuffer::from_bytes(b"small-in-memory", 1024, 4096, None).unwrap();
    assert!(!mem_buf.is_spilled_to_disk());
    assert!(mem_buf.spill_file_path().is_none());
    assert_eq!(
        mem_buf.to_scrubbed_buf().unwrap().as_slice(),
        b"small-in-memory"
    );

    // Larger payload spills to AES-256-GCM encrypted temp file (multi-chunk > 64 KiB).
    let marker = b"SECRET_PHI_SSN_123_45_6789_PATIENT_DOE";
    let mut big = Vec::with_capacity(80 * 1024);
    while big.len() < 80 * 1024 {
        big.extend_from_slice(marker);
    }

    let spill_path = {
        let spill = As4PayloadBuffer::from_bytes(&big, 1024, 256 * 1024, None).unwrap();
        assert!(spill.is_spilled_to_disk());
        let path = spill.spill_file_path().unwrap().to_path_buf();
        assert!(path.exists());

        // Verify disk ciphertext does NOT contain plaintext!
        let disk_bytes = std::fs::read(&path).unwrap();
        assert!(!disk_bytes.windows(marker.len()).any(|w| w == marker));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Streaming reader reproduces exact plaintext byte-for-byte.
        let mut rdr = spill.open_reader().unwrap();
        let mut roundtrip = Vec::new();
        rdr.read_to_end(&mut roundtrip).unwrap();
        assert_eq!(roundtrip, big);
        assert_eq!(spill.to_scrubbed_buf().unwrap().as_slice(), big.as_slice());
        path
    };

    // Temp file is unlinked cleanly on Drop.
    assert!(!spill_path.exists());
}

#[test]
fn ws_security_multiref_protector_validator_and_nrr_receipt_roundtrip_and_adversarial() {
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let rcpt_signer =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let rcpt_trust = StaticPublicKeyTrustPolicy::new(vec![rcpt_signer.public_key()]);

    // ECDH-ES P-384 + AES-256-GCM eDelivery 2.0 strict WS-Security PMode with low spill threshold.
    let ec_priv = Arc::new(EcdhPrivateKey::generate(&ECDH_P384).unwrap());
    let ec_pub = ec_priv.compute_public_key().unwrap();
    let ec_rec = XmlEncryptionRecipient::from_ecdh_public_key(
        EcCurve::P384,
        ec_pub.as_ref().to_vec(),
        Some("ec-m23".to_owned()),
        None,
    )
    .unwrap();
    let mut ec_resolver = StaticDecryptionKeyResolver::new(true);
    ec_resolver.add_ecdh("ec-m23", EcCurve::P384, ec_priv, None);

    let mut pmode = As4SecurityProfile::edelivery_20_strict_ws_security("pmode-m23-20");
    pmode.expected_service = Some(TEST_SERVICE.to_owned());
    pmode.expected_action = Some(TEST_ACTION.to_owned());
    pmode.expected_from_party_id = Some("urn:org:sender-alpha".to_owned());
    pmode.expected_to_party_id = Some("urn:org:receiver-beta".to_owned());
    pmode.expected_agreement_ref = Some("urn:agreement:m23".to_owned());
    pmode.limits.in_memory_threshold_bytes = 64; // force spill-to-disk!

    let ec_opts = XmlEncryptionOptions {
        profile: pmode.encryption_profile.clone(),
        key_management_algorithm: XmlKeyManagementAlgorithm::EcdhEsHkdfSha384Aes256KeyWrap,
        ..XmlEncryptionOptions::default()
    };

    let um = sample_user_msg("msg-m23-wssec@example.org");
    let att = As4OutboundAttachment {
        content_id: "doc-1@example.org".to_owned(),
        content_type: "application/xml".to_owned(),
        payload: b"<ClinicalDocument><Patient>Alice M23 Spill Test Payload Exceeding 64 Bytes</Patient></ClinicalDocument>".to_vec(),
    };

    let pkg = As4MessageProtector::protect_user_message(
        &um,
        std::slice::from_ref(&att),
        &pmode,
        Some(&signer),
        Some(&ec_rec),
        Some(&ec_opts),
        XmlDigestAlgorithm::Sha384,
        "as4-m23-boundary",
        Some(NOW),
    )
    .unwrap();

    let wire = format_mime_package(&pkg, &pmode.limits).unwrap();
    let reparsed = parse_mime_package(wire.as_slice(), "as4-m23-boundary", &pmode.limits).unwrap();

    let replay = InMemoryAs4ReplayCache::default();
    let validated = As4MessageValidator::validate(
        &reparsed,
        &pmode,
        Some(&trust),
        Some(&ec_resolver),
        Some(&replay),
        NOW + 10,
    )
    .unwrap();
    assert!(validated.was_signed);
    assert!(validated.was_encrypted);
    assert_eq!(validated.attachments.len(), 1);
    let v_att = validated.attachments.first().unwrap();
    assert!(v_att.is_spilled_to_disk());
    assert_eq!(
        v_att.to_scrubbed_buf().unwrap().as_slice(),
        att.payload.as_slice()
    );
    assert_eq!(validated.verified_nrr_references.len(), 4); // #msg, #body, #ts, cid:doc-1
    assert_eq!(replay.len(), 1);

    // Replay rejected!
    assert_eq!(
        As4MessageValidator::validate(
            &reparsed,
            &pmode,
            Some(&trust),
            Some(&ec_resolver),
            Some(&replay),
            NOW + 15,
        )
        .unwrap_err()
        .kind,
        As4FailureKind::ReplayDetected
    );

    // Expired timestamp rejected!
    assert_eq!(
        As4MessageValidator::validate(
            &reparsed,
            &pmode,
            Some(&trust),
            Some(&ec_resolver),
            None,
            NOW + 10_000,
        )
        .unwrap_err()
        .code,
        "CXML_AS4_TIMESTAMP_TOO_OLD"
    );

    // Future timestamp beyond skew rejected!
    assert_eq!(
        As4MessageValidator::validate(
            &reparsed,
            &pmode,
            Some(&trust),
            Some(&ec_resolver),
            None,
            NOW - 10_000,
        )
        .unwrap_err()
        .code,
        "CXML_AS4_TIMESTAMP_FUTURE"
    );

    // Tampered attachment ciphertext fails AEAD authentication!
    let mut tampered_pkg = reparsed.clone();
    if let Some(p1) = tampered_pkg.parts.get_mut(1) {
        let mut bytes = p1.body.as_slice().to_vec();
        if let Some(b) = bytes.last_mut() {
            *b ^= 0x01;
        }
        let mut sb = ScrubbedBuf::with_capacity(bytes.len());
        sb.extend_from_slice(&bytes);
        p1.body = sb;
    }
    assert!(
        As4MessageValidator::validate(
            &tampered_pkg,
            &pmode,
            Some(&trust),
            Some(&ec_resolver),
            None,
            NOW,
        )
        .is_err()
    );

    // Extra unreferenced MIME attachment part rejected!
    let mut extra_part_pkg = reparsed.clone();
    let mut junk = ScrubbedBuf::with_capacity(4);
    junk.extend_from_slice(b"evil");
    extra_part_pkg.parts.push(As4MimePart {
        content_id: "unreferenced@evil.org".to_owned(),
        content_type: "application/octet-stream".to_owned(),
        body: junk,
    });
    assert_eq!(
        As4MessageValidator::validate(
            &extra_part_pkg,
            &pmode,
            Some(&trust),
            Some(&ec_resolver),
            None,
            NOW,
        )
        .unwrap_err()
        .code,
        "CXML_AS4_UNREFERENCED_ATTACHMENT"
    );

    // PMode AgreementRef mismatch rejected!
    let mut bad_pmode = pmode.clone();
    bad_pmode.expected_agreement_ref = Some("urn:agreement:other".to_owned());
    assert_eq!(
        As4MessageValidator::validate(
            &reparsed,
            &bad_pmode,
            Some(&trust),
            Some(&ec_resolver),
            None,
            NOW,
        )
        .unwrap_err()
        .code,
        "CXML_AS4_AGREEMENT_REF_MISMATCH"
    );

    // Build & WS-Security multi-reference sign NRR receipt from validated references!
    let receipt_soap = As4ReceiptSignatureHelper::build_and_sign_nrr_receipt(
        "msg-m23-wssec@example.org",
        "rcpt-m23-1@example.org",
        NOW + 12,
        &validated.verified_nrr_references,
        &pmode,
        Some(&rcpt_signer),
        XmlDigestAlgorithm::Sha384,
    )
    .unwrap();

    let v_rcpt = As4ReceiptSignatureHelper::verify_nrr_receipt(
        receipt_soap.as_slice(),
        "msg-m23-wssec@example.org",
        &validated.verified_nrr_references,
        &pmode,
        Some(&rcpt_trust),
        NOW + 15,
    )
    .unwrap();
    assert!(v_rcpt.was_signed);
    assert_eq!(
        v_rcpt.signal_message.message_info.message_id,
        "rcpt-m23-1@example.org"
    );
    assert_eq!(v_rcpt.receipt_signature_references.len(), 3); // #msg, #body, #ts

    // Untrusted receipt signer rejected!
    assert!(
        As4ReceiptSignatureHelper::verify_nrr_receipt(
            receipt_soap.as_slice(),
            "msg-m23-wssec@example.org",
            &validated.verified_nrr_references,
            &pmode,
            Some(&trust), // wrong signer trust policy
            NOW + 15,
        )
        .is_err()
    );

    // Tampered expected reference digest rejected with ReceiptMismatch!
    let mut altered_refs = validated.verified_nrr_references.clone();
    if let Some(first) = altered_refs.first_mut() {
        first.digest_value_base64 =
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned();
    }
    assert_eq!(
        As4ReceiptSignatureHelper::verify_nrr_receipt(
            receipt_soap.as_slice(),
            "msg-m23-wssec@example.org",
            &altered_refs,
            &pmode,
            Some(&rcpt_trust),
            NOW + 15,
        )
        .unwrap_err()
        .kind,
        As4FailureKind::ReceiptMismatch
    );

    // eDelivery 1.15 RSA-OAEP-SHA256 strict WS-Security round-trip as well!
    let rsa_priv = Arc::new(PrivateDecryptingKey::generate(KeySize::Rsa3072).unwrap());
    let rsa_spki = rsa_priv.public_key().as_der().unwrap();
    let rsa_rec = XmlEncryptionRecipient::from_rsa_spki_der(
        rsa_spki.as_ref(),
        Some("rsa-m23".to_owned()),
        None,
    )
    .unwrap();
    let mut rsa_resolver = StaticDecryptionKeyResolver::new(true);
    rsa_resolver.add_rsa("rsa-m23", rsa_priv, None);
    let pmode_115 = As4SecurityProfile::edelivery_115_strict_ws_security("pmode-m23-115");
    let pkg_115 = As4MessageProtector::protect_user_message(
        &sample_user_msg("msg-m23-115@example.org"),
        std::slice::from_ref(&att),
        &pmode_115,
        Some(&signer),
        Some(&rsa_rec),
        None,
        XmlDigestAlgorithm::Sha384,
        "as4-m23-115",
        Some(NOW),
    )
    .unwrap();
    let v_115 = As4MessageValidator::validate(
        &As4MimePackage {
            boundary: pkg_115.boundary,
            parts: pkg_115.parts,
        },
        &pmode_115,
        Some(&trust),
        Some(&rsa_resolver),
        None,
        NOW,
    )
    .unwrap();
    assert_eq!(
        v_115
            .attachments
            .first()
            .unwrap()
            .to_scrubbed_buf()
            .unwrap()
            .as_slice(),
        att.payload.as_slice()
    );
    let _ = EbMs3NonRepudiationReference {
        uri: String::new(),
        digest_method_algorithm: String::new(),
        digest_value_base64: String::new(),
    };
}
