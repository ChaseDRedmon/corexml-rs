#![forbid(unsafe_code)]

use std::error::Error;
use std::sync::Arc;

use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};
use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_crypto::{
    AwsLcEcdsaSigner, StaticDecryptionKeyResolver, StaticPublicKeyTrustPolicy,
    XmlDecryptionOptions, XmlDigestAlgorithm, XmlEncryptionMode, XmlEncryptionOptions,
    XmlEncryptionProfile, XmlEncryptionRecipient, XmlKeyManagementAlgorithm, XmlSignatureAlgorithm,
    XmlSignatureProfile, decrypt_xml_document, encrypt_xml_document, sign_enveloped_xml,
    verify_xml_signature,
};
use corexml_iso20022::{
    Iso20022EnvelopeReader, Iso20022EnvelopeValidationOptions, Iso20022HmacAlgorithm,
    Iso20022LauAuthenticator,
};
use corexml_json::{XmlJsonTranscodeOptions, fhir_json_to_xml, fhir_xml_to_json};
use corexml_saml2::{
    InMemorySaml2ReplayCache, NAME_ID_FORMAT_EMAIL_ADDRESS, SUBJECT_CONFIRMATION_METHOD_BEARER,
    Saml2Assertion, Saml2AudienceRestriction, Saml2Conditions, Saml2Issuer, Saml2Limits,
    Saml2NameId, Saml2SignatureProfiles, Saml2Subject, Saml2SubjectConfirmation,
    Saml2SubjectConfirmationData, Saml2VerificationOptions, sign_assertion,
    verify_signed_assertion,
};

const NOW: i64 = 1_760_000_000;

fn main() -> Result<(), Box<dyn Error>> {
    // 1. Enveloped XMLDSig 1.1 (ECDSA-P384/SHA-384) -> VerifiedXmlSelection
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None)?;
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key()]);
    let doc = br#"<Order xmlns="urn:orders" Id="ord-1"><Item>Stethoscope</Item></Order>"#;
    let signed = sign_enveloped_xml(
        doc,
        Some("ord-1"),
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        &[],
        XmlDigestAlgorithm::Sha384,
        &signer,
    )?;
    let verified = verify_xml_signature(
        signed.as_slice(),
        &XmlSignatureProfile::strict_classical_enveloped(),
        &trust,
        None,
        None,
    )?;
    let verified_str = std::str::from_utf8(
        verified
            .primary_target_xml_utf8()
            .ok_or("missing primary target")?,
    )?;
    assert!(verified_str.contains("Stethoscope"));

    // 2. XML Encryption 1.1 (RSA-OAEP-3072 + AES-256-GCM)
    let rsa_priv = Arc::new(PrivateDecryptingKey::generate(KeySize::Rsa3072)?);
    let recipient = XmlEncryptionRecipient::from_rsa_public_key(
        &rsa_priv.public_key(),
        Some("k-rsa".to_owned()),
        None,
    )?;
    let resolver = StaticDecryptionKeyResolver::from_rsa("k-rsa", rsa_priv);
    let enc = encrypt_xml_document(
        doc,
        XmlEncryptionMode::Element,
        &recipient,
        &XmlEncryptionOptions {
            profile: XmlEncryptionProfile::classical_strong_v1(),
            key_management_algorithm: XmlKeyManagementAlgorithm::RsaOaepSha384Mgf1Sha384,
            ..XmlEncryptionOptions::default()
        },
    )?;
    let dec = decrypt_xml_document(
        enc.as_slice(),
        &resolver,
        &XmlDecryptionOptions {
            profile: XmlEncryptionProfile::classical_strong_v1(),
            ..XmlDecryptionOptions::default()
        },
    )?;
    assert_eq!(dec.as_bytes(), doc);

    // 3. Standalone SAML 2.0 assertion sign, verify & replay rejection
    let assertion = Saml2Assertion {
        id: "_assert-1".to_owned(),
        version: "2.0".to_owned(),
        issue_instant_unix: NOW,
        issuer: Saml2Issuer {
            value: "https://idp.example.org".to_owned(),
            format: None,
        },
        subject: Some(Saml2Subject {
            name_id: Some(Saml2NameId {
                value: "clinician@example.org".to_owned(),
                format: Some(NAME_ID_FORMAT_EMAIL_ADDRESS.to_owned()),
                name_qualifier: None,
                sp_name_qualifier: None,
            }),
            confirmations: vec![Saml2SubjectConfirmation {
                method: SUBJECT_CONFIRMATION_METHOD_BEARER.to_owned(),
                confirmation_data: Some(Saml2SubjectConfirmationData {
                    not_before_unix: Some(NOW - 60),
                    not_on_or_after_unix: Some(NOW + 300),
                    recipient: Some("https://sp.example.org/acs".to_owned()),
                    in_response_to: None,
                    address: None,
                    ..Saml2SubjectConfirmationData::default()
                }),
            }],
        }),
        conditions: Some(Saml2Conditions {
            not_before_unix: Some(NOW - 60),
            not_on_or_after_unix: Some(NOW + 300),
            audience_restrictions: vec![Saml2AudienceRestriction {
                audiences: vec!["https://sp.example.org".to_owned()],
            }],
            ..Saml2Conditions::default()
        }),
        advice_xml: None,
        authn_statements: Vec::new(),
        authz_decision_statements: Vec::new(),
        attribute_statements: Vec::new(),
    };
    let saml_limits = Saml2Limits::default();
    let signed_saml = sign_assertion(
        &assertion,
        &signer,
        XmlDigestAlgorithm::Sha384,
        &saml_limits,
    )?;
    let saml_opts = Saml2VerificationOptions {
        signature_profile: Saml2SignatureProfiles::strict_classical_v1(),
        evaluation_time_unix: NOW,
        expected_issuer: Some("https://idp.example.org".to_owned()),
        expected_audience: Some("https://sp.example.org".to_owned()),
        expected_recipient: Some("https://sp.example.org/acs".to_owned()),
        replay_cache: Some(Box::new(InMemorySaml2ReplayCache::default())),
        limits: saml_limits,
        ..Saml2VerificationOptions::default()
    };
    let _verified_saml = verify_signed_assertion(signed_saml.as_slice(), &trust, &saml_opts)?;
    assert!(verify_signed_assertion(signed_saml.as_slice(), &trust, &saml_opts).is_err());

    // 4. FHIR R4 Directory XML <-> JSON transcoding
    let fhir_xml = br#"<Organization xmlns="http://hl7.org/fhir"><id value="org-42"/><active value="true"/><name value="Sample Regional HIE"/></Organization>"#;
    let json_opts = XmlJsonTranscodeOptions::default();
    let fhir_json = fhir_xml_to_json(fhir_xml, &json_opts)?;
    let fhir_back = fhir_json_to_xml(fhir_json.as_slice(), &json_opts)?;
    assert!(std::str::from_utf8(fhir_back.as_slice())?.contains("Sample Regional HIE"));

    // 5. ISO 20022 Business Message envelope validation + HMAC-SHA256 LAU
    let iso_xml = br#"<Envelope xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.02"><AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.02"><Fr><FIId><FinInstnId><BICFI>BANKUS33XXX</BICFI></FinInstnId></FIId></Fr><To><FIId><FinInstnId><BICFI>BANKGB2LXXX</BICFI></FinInstnId></FIId></To><BizMsgIdr>MSG-SAMPLE-1</BizMsgIdr><MsgDefIdr>pacs.008.001.08</MsgDefIdr><CreDt>2026-12-30T15:00:00Z</CreDt></AppHdr><Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.08"><FIToFICstmrCdtTrf><GrpHdr><MsgId>MSG-SAMPLE-1</MsgId><CreDtTm>2026-12-30T15:00:00Z</CreDtTm><NbOfTxs>1</NbOfTxs><SttlmInf><SttlmMtd>CLRG</SttlmMtd></SttlmInf></GrpHdr><CdtTrfTxInf><PmtId><EndToEndId>E2E-1</EndToEndId></PmtId><IntrBkSttlmAmt Ccy="USD">250.00</IntrBkSttlmAmt></CdtTrfTxInf></FIToFICstmrCdtTrf></Document></Envelope>"#;
    let iso_res = Iso20022EnvelopeReader::validate_envelope(
        iso_xml,
        &Iso20022EnvelopeValidationOptions::default(),
        None,
    );
    assert!(iso_res.is_valid());
    let lau_key = [0x5Au8; 32];
    let mac = Iso20022LauAuthenticator::compute_exact_mac(
        iso_xml,
        &lau_key,
        Iso20022HmacAlgorithm::HmacSha256,
    )?;
    Iso20022LauAuthenticator::verify_exact_mac(
        iso_xml,
        &mac,
        &lau_key,
        Iso20022HmacAlgorithm::HmacSha256,
    )?;

    println!("[crypto-and-verticals] XMLDSig, XMLEnc 1.1, SAML 2.0, FHIR R4 & ISO 20022 OK");
    println!("PASS corexml-crypto-and-verticals");
    Ok(())
}
