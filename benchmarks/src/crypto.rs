use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use aws_lc_rs::agreement::{ECDH_P384, PrivateKey as EcdhPrivateKey};
use aws_lc_rs::digest::{Context as DigestContext, SHA256};
use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};
use aws_lc_rs::signature::RsaKeyPair;
use corexml_c14n::{XmlCanonicalizationAlgorithm, XmlCanonicalizationOptions, canonicalize_utf8};
use corexml_core::Utf8XmlReaderOptions;
use corexml_crypto::{
    AwsLcEcdsaSigner, AwsLcMlDsaSigner, AwsLcRsaSigner, EcCurve, MlDsaVariant, MlKemKeyPair,
    MlKemVariant, StaticDecryptionKeyResolver, StaticPublicKeyTrustPolicy, XmlDecryptionOptions,
    XmlDigestAlgorithm, XmlEncryptionMode, XmlEncryptionOptions, XmlEncryptionProfile,
    XmlEncryptionRecipient, XmlKeyManagementAlgorithm, XmlSignatureAlgorithm, XmlSignatureProfile,
    decrypt_xml_document, encrypt_xml_document, pq_backend_supported, sign_enveloped_xml,
    verify_xml_signature,
};

fn build_clinical_xml(target_bytes: usize) -> Vec<u8> {
    let mut xml = String::with_capacity(target_bytes + 512);
    xml.push_str(
        r#"<ClinicalDocument xmlns="urn:hl7-org:v3" xmlns:ext="urn:example:ext" Id="doc-1"><id root="2.16.840.1.113883.19.5" extension="12345"/><body>"#,
    );
    let mut idx = 0usize;
    while xml.len() < target_bytes {
        xml.push_str(&format!(
            r#"<entry ext:seq="{idx}"><observation code="8480-6" displayName="Systolic BP &amp; Pulse"><value unit="mm[Hg]">{}</value></observation></entry>"#,
            110 + (idx % 35)
        ));
        idx += 1;
    }
    xml.push_str("</body></ClinicalDocument>");
    xml.into_bytes()
}

fn measure_us<T>(
    suite: &str,
    op: &str,
    alg: &str,
    payload_bytes: usize,
    warmup: usize,
    iters: usize,
    mut f: impl FnMut() -> T,
) {
    for _ in 0..warmup {
        black_box(f());
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        black_box(f());
        samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
    }
    samples.sort_by(|a, b| a.total_cmp(b));
    let min_us = samples[0];
    let med_us = if iters % 2 == 1 {
        samples[iters / 2]
    } else {
        (samples[iters / 2 - 1] + samples[iters / 2]) * 0.5
    };
    let p95_idx = ((0.95 * iters as f64).ceil() as usize)
        .saturating_sub(1)
        .min(iters - 1);
    let p95_us = samples[p95_idx];
    println!(
        "{{\"lang\":\"rust\",\"engine\":\"corexml-rs\",\"suite\":\"{suite}\",\"op\":\"{op}\",\"alg\":\"{alg}\",\"payload_bytes\":{payload_bytes},\"min_us\":{min_us:.2},\"median_us\":{med_us:.2},\"p95_us\":{p95_us:.2}}}"
    );
}

pub fn run_crypto(verify_only: bool) {
    assert!(pq_backend_supported(), "post-quantum feature must be enabled");

    // 1. Streaming Exc-C14N + SHA-256 across 4 KiB, 64 KiB, 1 MiB
    let mut c14n_opts = XmlCanonicalizationOptions::new(
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
    );
    c14n_opts.max_expanded_canonical_bytes = 32 * 1024 * 1024;
    let reader_opts = Utf8XmlReaderOptions {
        max_document_bytes: 32 * 1024 * 1024,
        ..Utf8XmlReaderOptions::default()
    };
    for (label, bytes, warmup, iters) in [
        ("clinical-4k", 4 * 1024, 10, 50),
        ("clinical-64k", 64 * 1024, 5, 30),
        ("clinical-1mb", 1024 * 1024, 3, 15),
    ] {
        let doc = build_clinical_xml(bytes);
        let run_once = || {
            let mut ctx = DigestContext::new(&SHA256);
            let canon = canonicalize_utf8(&doc, &c14n_opts, reader_opts).expect("exc-c14n");
            ctx.update(canon.as_slice());
            ctx.finish()
        };
        let d = run_once();
        assert_eq!(d.as_ref().len(), 32);
        if !verify_only {
            measure_us("c14n", "exc-c14n-sha256", label, doc.len(), warmup, iters, run_once);
        }
    }

    // Small clinical envelope matching C# CoreXml PQ vs. strict-classical microbenchmarks
    let small_doc = br#"<ClinicalNote xmlns="urn:med" Id="note-1"><PatientId>PAT-9981</PatientId><Summary>BP 118/76 &amp; HR 68</Summary></ClinicalNote>"#;

    // 2. XMLDSig Enveloped Sign & Verify: Classical Strong vs. Post-Quantum ML-DSA
    // RSA-PSS-3072/SHA-384
    let rsa_pair = RsaKeyPair::generate(KeySize::Rsa3072).expect("rsa3072 keygen");
    let rsa_signer = AwsLcRsaSigner::new(rsa_pair, XmlSignatureAlgorithm::RsaPssSha384, None)
        .expect("rsa-pss signer");
    let rsa_trust =
        StaticPublicKeyTrustPolicy::new(vec![rsa_signer.public_key().expect("rsa pub key")]);
    let strict_profile = XmlSignatureProfile::strict_classical_enveloped();
    let rsa_signed = sign_enveloped_xml(
        small_doc,
        Some("note-1"),
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha384,
        &rsa_signer,
    )
    .expect("rsa-pss sign");
    verify_xml_signature(rsa_signed.as_slice(), &strict_profile, &rsa_trust, None, None)
        .expect("rsa-pss verify");

    // ECDSA-P384/SHA-384
    let ec_signer =
        AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).expect("ec384");
    let ec_trust = StaticPublicKeyTrustPolicy::new(vec![ec_signer.public_key()]);
    let ec_signed = sign_enveloped_xml(
        small_doc,
        Some("note-1"),
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha384,
        &ec_signer,
    )
    .expect("ecdsa sign");
    verify_xml_signature(ec_signed.as_slice(), &strict_profile, &ec_trust, None, None)
        .expect("ecdsa verify");

    // ML-DSA-65/SHA-384 & ML-DSA-87/SHA-384
    let mldsa65_signer =
        AwsLcMlDsaSigner::generate(MlDsaVariant::MlDsa65, None).expect("mldsa65 keygen");
    let mldsa65_trust = StaticPublicKeyTrustPolicy::new(vec![mldsa65_signer.public_key()]);
    let pq_sig_profile = XmlSignatureProfile::post_quantum_enveloped();
    let mldsa65_signed = sign_enveloped_xml(
        small_doc,
        Some("note-1"),
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha384,
        &mldsa65_signer,
    )
    .expect("mldsa65 sign");
    verify_xml_signature(mldsa65_signed.as_slice(), &pq_sig_profile, &mldsa65_trust, None, None)
        .expect("mldsa65 verify");

    let mldsa87_signer =
        AwsLcMlDsaSigner::generate(MlDsaVariant::MlDsa87, None).expect("mldsa87 keygen");
    let mldsa87_trust = StaticPublicKeyTrustPolicy::new(vec![mldsa87_signer.public_key()]);
    let cnsa_sig_profile = XmlSignatureProfile::cnsa20_enveloped();
    let mldsa87_signed = sign_enveloped_xml(
        small_doc,
        Some("note-1"),
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha384,
        &mldsa87_signer,
    )
    .expect("mldsa87 sign");
    verify_xml_signature(mldsa87_signed.as_slice(), &cnsa_sig_profile, &mldsa87_trust, None, None)
        .expect("mldsa87 verify");

    if !verify_only {
        measure_us("xmldsig", "sign", "RSA-PSS-3072/SHA-384", small_doc.len(), 5, 30, || {
            sign_enveloped_xml(
                small_doc,
                Some("note-1"),
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
                &[],
                XmlDigestAlgorithm::Sha384,
                &rsa_signer,
            )
            .expect("sign")
        });
        measure_us("xmldsig", "verify", "RSA-PSS-3072/SHA-384", rsa_signed.len(), 10, 50, || {
            verify_xml_signature(rsa_signed.as_slice(), &strict_profile, &rsa_trust, None, None)
                .expect("verify")
        });
        measure_us("xmldsig", "sign", "ECDSA-P384/SHA-384", small_doc.len(), 10, 50, || {
            sign_enveloped_xml(
                small_doc,
                Some("note-1"),
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
                &[],
                XmlDigestAlgorithm::Sha384,
                &ec_signer,
            )
            .expect("sign")
        });
        measure_us("xmldsig", "verify", "ECDSA-P384/SHA-384", ec_signed.len(), 10, 50, || {
            verify_xml_signature(ec_signed.as_slice(), &strict_profile, &ec_trust, None, None)
                .expect("verify")
        });
        measure_us("xmldsig", "sign", "ML-DSA-65/SHA-384", small_doc.len(), 10, 50, || {
            sign_enveloped_xml(
                small_doc,
                Some("note-1"),
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
                &[],
                XmlDigestAlgorithm::Sha384,
                &mldsa65_signer,
            )
            .expect("sign")
        });
        measure_us("xmldsig", "verify", "ML-DSA-65/SHA-384", mldsa65_signed.len(), 10, 50, || {
            verify_xml_signature(
                mldsa65_signed.as_slice(),
                &pq_sig_profile,
                &mldsa65_trust,
                None,
                None,
            )
            .expect("verify")
        });
        measure_us("xmldsig", "sign", "ML-DSA-87/SHA-384", small_doc.len(), 10, 50, || {
            sign_enveloped_xml(
                small_doc,
                Some("note-1"),
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
                &[],
                XmlDigestAlgorithm::Sha384,
                &mldsa87_signer,
            )
            .expect("sign")
        });
        measure_us("xmldsig", "verify", "ML-DSA-87/SHA-384", mldsa87_signed.len(), 10, 50, || {
            verify_xml_signature(
                mldsa87_signed.as_slice(),
                &cnsa_sig_profile,
                &mldsa87_trust,
                None,
                None,
            )
            .expect("verify")
        });
    }

    // 3. XML Encryption 1.1 #Element Encrypt & Decrypt: Classical Strong vs. ML-KEM
    // RSA-OAEP-3072 + AES-256-GCM
    let rsa_dec = Arc::new(PrivateDecryptingKey::generate(KeySize::Rsa3072).expect("rsa3072 dec"));
    let rsa_rec =
        XmlEncryptionRecipient::from_rsa_public_key(&rsa_dec.public_key(), Some("k-rsa".into()), None)
            .expect("rsa recipient");
    let rsa_resolver = StaticDecryptionKeyResolver::from_rsa("k-rsa", Arc::clone(&rsa_dec));
    let rsa_enc_opts = XmlEncryptionOptions {
        profile: XmlEncryptionProfile::classical_strong_v1(),
        key_management_algorithm: XmlKeyManagementAlgorithm::RsaOaepSha384Mgf1Sha384,
        ..XmlEncryptionOptions::default()
    };
    let rsa_dec_opts = XmlDecryptionOptions {
        profile: XmlEncryptionProfile::classical_strong_v1(),
        ..XmlDecryptionOptions::default()
    };
    let rsa_enc = encrypt_xml_document(small_doc, XmlEncryptionMode::Element, &rsa_rec, &rsa_enc_opts)
        .expect("rsa enc");
    assert_eq!(
        decrypt_xml_document(rsa_enc.as_slice(), &rsa_resolver, &rsa_dec_opts)
            .expect("rsa dec")
            .as_bytes(),
        small_doc
    );

    // ECDH-ES-P384/HKDF-SHA384 + AES-256-GCM
    let ecdh_priv = Arc::new(EcdhPrivateKey::generate(&ECDH_P384).expect("ecdh384"));
    let ecdh_pub = ecdh_priv.compute_public_key().expect("ecdh pub").as_ref().to_vec();
    let ecdh_rec =
        XmlEncryptionRecipient::from_ecdh_public_key(EcCurve::P384, ecdh_pub, Some("k-ec".into()), None)
            .expect("ecdh rec");
    let ecdh_resolver = StaticDecryptionKeyResolver::from_ecdh("k-ec", EcCurve::P384, ecdh_priv);
    let ecdh_enc_opts = XmlEncryptionOptions {
        profile: XmlEncryptionProfile::classical_strong_v1(),
        key_management_algorithm: XmlKeyManagementAlgorithm::EcdhEsHkdfSha384Aes256KeyWrap,
        ..XmlEncryptionOptions::default()
    };
    let ecdh_enc =
        encrypt_xml_document(small_doc, XmlEncryptionMode::Element, &ecdh_rec, &ecdh_enc_opts)
            .expect("ecdh enc");
    assert_eq!(
        decrypt_xml_document(ecdh_enc.as_slice(), &ecdh_resolver, &rsa_dec_opts)
            .expect("ecdh dec")
            .as_bytes(),
        small_doc
    );

    // ML-KEM-768/HKDF-SHA384 + AES-256-GCM
    let kem768 = Arc::new(MlKemKeyPair::generate(MlKemVariant::MlKem768).expect("kem768"));
    let kem768_rec = XmlEncryptionRecipient::from_ml_kem_public_key(
        MlKemVariant::MlKem768,
        kem768.encapsulation_key_bytes().expect("ek768"),
        Some("k-pq768".into()),
    )
    .expect("kem768 rec");
    let kem768_resolver = StaticDecryptionKeyResolver::from_ml_kem("k-pq768", kem768);
    let kem768_enc_opts = XmlEncryptionOptions {
        profile: XmlEncryptionProfile::post_quantum_v1(),
        key_management_algorithm: XmlKeyManagementAlgorithm::MlKem768HkdfSha384Aes256KeyWrap,
        ..XmlEncryptionOptions::default()
    };
    let kem768_dec_opts = XmlDecryptionOptions {
        profile: XmlEncryptionProfile::post_quantum_v1(),
        ..XmlDecryptionOptions::default()
    };
    let kem768_enc =
        encrypt_xml_document(small_doc, XmlEncryptionMode::Element, &kem768_rec, &kem768_enc_opts)
            .expect("kem768 enc");
    assert_eq!(
        decrypt_xml_document(kem768_enc.as_slice(), &kem768_resolver, &kem768_dec_opts)
            .expect("kem768 dec")
            .as_bytes(),
        small_doc
    );

    // ML-KEM-1024/HKDF-SHA384 + AES-256-GCM
    let kem1024 = Arc::new(MlKemKeyPair::generate(MlKemVariant::MlKem1024).expect("kem1024"));
    let kem1024_rec = XmlEncryptionRecipient::from_ml_kem_public_key(
        MlKemVariant::MlKem1024,
        kem1024.encapsulation_key_bytes().expect("ek1024"),
        Some("k-pq1024".into()),
    )
    .expect("kem1024 rec");
    let kem1024_resolver = StaticDecryptionKeyResolver::from_ml_kem("k-pq1024", kem1024);
    let kem1024_enc_opts = XmlEncryptionOptions {
        profile: XmlEncryptionProfile::cnsa20_v1(),
        key_management_algorithm: XmlKeyManagementAlgorithm::MlKem1024HkdfSha384Aes256KeyWrap,
        ..XmlEncryptionOptions::default()
    };
    let kem1024_dec_opts = XmlDecryptionOptions {
        profile: XmlEncryptionProfile::cnsa20_v1(),
        ..XmlDecryptionOptions::default()
    };
    let kem1024_enc = encrypt_xml_document(
        small_doc,
        XmlEncryptionMode::Element,
        &kem1024_rec,
        &kem1024_enc_opts,
    )
    .expect("kem1024 enc");
    assert_eq!(
        decrypt_xml_document(kem1024_enc.as_slice(), &kem1024_resolver, &kem1024_dec_opts)
            .expect("kem1024 dec")
            .as_bytes(),
        small_doc
    );

    if !verify_only {
        measure_us("xmlenc", "encrypt", "RSA-OAEP-3072+AES-256-GCM", small_doc.len(), 10, 50, || {
            encrypt_xml_document(small_doc, XmlEncryptionMode::Element, &rsa_rec, &rsa_enc_opts)
                .expect("enc")
        });
        measure_us("xmlenc", "decrypt", "RSA-OAEP-3072+AES-256-GCM", rsa_enc.len(), 5, 30, || {
            decrypt_xml_document(rsa_enc.as_slice(), &rsa_resolver, &rsa_dec_opts).expect("dec")
        });
        measure_us(
            "xmlenc",
            "encrypt",
            "ECDH-ES-P384/HKDF-SHA384+AES-256-GCM",
            small_doc.len(),
            10,
            50,
            || {
                encrypt_xml_document(
                    small_doc,
                    XmlEncryptionMode::Element,
                    &ecdh_rec,
                    &ecdh_enc_opts,
                )
                .expect("enc")
            },
        );
        measure_us(
            "xmlenc",
            "decrypt",
            "ECDH-ES-P384/HKDF-SHA384+AES-256-GCM",
            ecdh_enc.len(),
            10,
            50,
            || {
                decrypt_xml_document(ecdh_enc.as_slice(), &ecdh_resolver, &rsa_dec_opts)
                    .expect("dec")
            },
        );
        measure_us(
            "xmlenc",
            "encrypt",
            "ML-KEM-768/HKDF-SHA384+AES-256-GCM",
            small_doc.len(),
            10,
            50,
            || {
                encrypt_xml_document(
                    small_doc,
                    XmlEncryptionMode::Element,
                    &kem768_rec,
                    &kem768_enc_opts,
                )
                .expect("enc")
            },
        );
        measure_us(
            "xmlenc",
            "decrypt",
            "ML-KEM-768/HKDF-SHA384+AES-256-GCM",
            kem768_enc.len(),
            10,
            50,
            || {
                decrypt_xml_document(kem768_enc.as_slice(), &kem768_resolver, &kem768_dec_opts)
                    .expect("dec")
            },
        );
        measure_us(
            "xmlenc",
            "encrypt",
            "ML-KEM-1024/HKDF-SHA384+AES-256-GCM",
            small_doc.len(),
            10,
            50,
            || {
                encrypt_xml_document(
                    small_doc,
                    XmlEncryptionMode::Element,
                    &kem1024_rec,
                    &kem1024_enc_opts,
                )
                .expect("enc")
            },
        );
        measure_us(
            "xmlenc",
            "decrypt",
            "ML-KEM-1024/HKDF-SHA384+AES-256-GCM",
            kem1024_enc.len(),
            10,
            50,
            || {
                decrypt_xml_document(kem1024_enc.as_slice(), &kem1024_resolver, &kem1024_dec_opts)
                    .expect("dec")
            },
        );
    }
}
