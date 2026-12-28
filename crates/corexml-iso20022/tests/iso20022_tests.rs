//! Integration tests for `corexml-iso20022`.

use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_catalogs::{XmlCatalog, XmlCatalogOptions};
use corexml_core::ScrubbedBuf;
use corexml_crypto::{AwsLcEcdsaSigner, StaticPublicKeyTrustPolicy, XmlSignatureAlgorithm};
use corexml_iso20022::{
    EXTERNAL_PURPOSE_1_CODE, HEAD001_V03_NS, Iso20022CatalogSchemaCompiler, Iso20022CharacterSet,
    Iso20022CodeListBuilder, Iso20022DecimalOptions, Iso20022EnvelopeReader,
    Iso20022EnvelopeValidationOptions, Iso20022ErrorCode, Iso20022HmacAlgorithm,
    Iso20022LauAuthenticator, Iso20022MessageFamily, Iso20022SignatureProfile, Iso20022Signer,
    Iso20022SigningOptions, Iso20022VerificationOptions, Iso20022Verifier,
    parse_iso20022_datetime_utc, try_parse_document_namespace, validate_charset_str,
    validate_decimal, validate_preamble,
};

const VALID_PAIN001: &[u8] = br#"<BusinessMessage xmlns="urn:iso:std:iso:20022:tech:xsd:business">
  <AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.03" Id="HDR-1">
    <Fr><FIId><FinInstnId><BICFI>TESTUS33XXX</BICFI></FinInstnId></FIId></Fr>
    <To><FIId><FinInstnId><BICFI>TESTDEFFXXX</BICFI></FinInstnId></FIId></To>
    <BizMsgIdr>MSG-0001</BizMsgIdr>
    <MsgDefIdr>pain.001.001.11</MsgDefIdr>
    <BizSvc>swift.cbprplus.02</BizSvc>
    <CreDt>2026-03-15T10:30:00-04:00</CreDt>
  </AppHdr>
  <Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.11" Id="DOC-1">
    <CstmrCdtTrfInitn>
      <GrpHdr>
        <MsgId>GRP-1</MsgId>
        <CreDtTm>2026-03-15T14:30:00Z</CreDtTm>
        <NbOfTxs>1</NbOfTxs>
      </GrpHdr>
      <PmtInf>
        <CdtTrfTxInf>
          <PmtId><EndToEndId>E2E-123</EndToEndId></PmtId>
          <Amt><InstdAmt Ccy="USD">1250.50</InstdAmt></Amt>
          <Purp><Cd>SALA</Cd></Purp>
        </CdtTrfTxInf>
      </PmtInf>
    </CstmrCdtTrfInitn>
  </Document>
</BusinessMessage>"#;

#[test]
fn validates_preamble_and_rejects_bom_and_utf16() {
    assert!(validate_preamble(VALID_PAIN001).is_none());
    let mut with_bom = vec![0xEF, 0xBB, 0xBF];
    with_bom.extend_from_slice(VALID_PAIN001);
    assert_eq!(
        validate_preamble(&with_bom).map(|d| d.error_code),
        Some(Iso20022ErrorCode::BomNotAllowed)
    );
    assert_eq!(
        validate_preamble(b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a/>")
            .map(|d| d.error_code),
        Some(Iso20022ErrorCode::InvalidEncoding)
    );
    assert_eq!(
        validate_preamble(b"<\0a\0/\0>").map(|d| d.error_code),
        Some(Iso20022ErrorCode::InvalidEncoding)
    );
}

#[test]
fn validates_namespaces_charset_decimals_and_datetimes() {
    let parsed = try_parse_document_namespace("urn:iso:std:iso:20022:tech:xsd:pacs.008.001.10");
    assert_eq!(
        parsed,
        Some((Iso20022MessageFamily::Pacs, "pacs.008.001.10".to_owned()))
    );
    assert!(
        try_parse_document_namespace("urn:iso:std:iso:20022:tech:xsd:bad.001.001.01").is_none()
    );

    assert!(validate_charset_str("Acme Corp/123", Iso20022CharacterSet::FinX, false).is_valid);
    assert!(!validate_charset_str("Acme@Corp", Iso20022CharacterSet::FinX, false).is_valid);
    assert!(
        validate_charset_str("Müller GmbH", Iso20022CharacterSet::ExtendedUtf8, false).is_valid
    );
    let emoji = validate_charset_str("Pay \u{1F600}", Iso20022CharacterSet::ExtendedUtf8, false);
    assert!(!emoji.is_valid);
    assert!(
        emoji
            .error_message
            .as_deref()
            .is_some_and(|m| !m.contains("Pay"))
    );

    let opts = Iso20022DecimalOptions::active_currency_and_amount();
    assert!(validate_decimal("1250.50", Some("USD"), &opts).is_valid);
    assert_eq!(
        validate_decimal("1250.500", Some("USD"), &opts).error_code,
        Iso20022ErrorCode::CurrencyScaleMismatch
    );
    assert_eq!(
        validate_decimal("100.5", Some("JPY"), &opts).error_code,
        Iso20022ErrorCode::CurrencyScaleMismatch
    );
    assert_eq!(
        validate_decimal("1e5", Some("USD"), &opts).error_code,
        Iso20022ErrorCode::DecimalFormatViolation
    );
    assert_eq!(
        validate_decimal("-10.00", Some("USD"), &opts).error_code,
        Iso20022ErrorCode::AmountSignViolation
    );

    let utc = parse_iso20022_datetime_utc("2026-03-15T10:30:00.25-04:00", 9);
    assert!(utc.is_ok());
    if let Ok(dt) = utc {
        assert_eq!(dt.to_string(), "2026-03-15T14:30:00.25Z");
    }
    assert_eq!(
        parse_iso20022_datetime_utc("2026-03-15T10:30:00", 9)
            .err()
            .map(|d| d.error_code),
        Some(Iso20022ErrorCode::TimezoneRequired)
    );
}

#[test]
fn streams_envelope_and_rejects_critical_comments_and_mismatched_msgdef() {
    let mut tx_summaries = Vec::new();
    let opts = Iso20022EnvelopeValidationOptions::default();
    let res = Iso20022EnvelopeReader::validate_envelope(
        VALID_PAIN001,
        &opts,
        Some(&mut |s| tx_summaries.push(s)),
    );
    assert!(res.is_valid(), "{:?}", res.diagnostics);
    assert_eq!(res.transaction_count, 1);
    assert_eq!(
        res.header.as_ref().map(|h| h.namespace_uri.as_str()),
        Some(HEAD001_V03_NS)
    );
    assert_eq!(
        res.header.as_ref().and_then(|h| h.from_bic.as_deref()),
        Some("TESTUS33XXX")
    );
    assert_eq!(
        tx_summaries
            .first()
            .and_then(|t| t.end_to_end_id.as_deref()),
        Some("E2E-123")
    );
    assert_eq!(
        tx_summaries.first().and_then(|t| t.purpose_code.as_deref()),
        Some("SALA")
    );

    let commented =
        String::from_utf8_lossy_free(VALID_PAIN001).replace("1250.50", "12<!--x-->50.50");
    let bad_comment = Iso20022EnvelopeReader::validate_envelope(commented.as_bytes(), &opts, None);
    assert!(
        bad_comment
            .diagnostics
            .iter()
            .any(|d| d.error_code == Iso20022ErrorCode::ForbiddenNodeInCriticalElement)
    );

    let mismatched = String::from_utf8_lossy_free(VALID_PAIN001).replace(
        "<MsgDefIdr>pain.001.001.11</MsgDefIdr>",
        "<MsgDefIdr>pacs.008.001.10</MsgDefIdr>",
    );
    let bad_def = Iso20022EnvelopeReader::validate_envelope(mismatched.as_bytes(), &opts, None);
    assert!(!bad_def.is_valid());

    let mut custom = Iso20022CodeListBuilder::new("custom", "2026-01-01");
    assert!(custom.set_currency("USD", 2).is_ok());
    assert!(
        custom
            .add_external_code(EXTERNAL_PURPOSE_1_CODE, "CUST")
            .is_ok()
    );
    let custom_opts = Iso20022EnvelopeValidationOptions {
        code_list_provider: custom.build(),
        ..Iso20022EnvelopeValidationOptions::default()
    };
    let bad_code = Iso20022EnvelopeReader::validate_envelope(VALID_PAIN001, &custom_opts, None);
    assert!(
        bad_code
            .diagnostics
            .iter()
            .any(|d| d.error_code == Iso20022ErrorCode::UnknownExternalCode)
    );
}

#[test]
fn lau_exact_and_canonical_round_trip_and_weak_alg_rejection() {
    let key = vec![0x42u8; 32];
    let tag_b64 = Iso20022LauAuthenticator::compute_exact_mac_base64(
        VALID_PAIN001,
        &key,
        Iso20022HmacAlgorithm::HmacSha256,
    );
    assert!(tag_b64.is_ok());
    let tag_b64 = tag_b64.unwrap_or_default();
    assert_eq!(
        Iso20022LauAuthenticator::verify_exact_mac_base64(
            VALID_PAIN001,
            &key,
            &tag_b64,
            Iso20022HmacAlgorithm::HmacSha256,
        ),
        Ok(true)
    );

    let can_mac = Iso20022LauAuthenticator::compute_canonical_mac(
        VALID_PAIN001,
        &key,
        Iso20022HmacAlgorithm::HmacSha256,
        XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
    );
    assert!(can_mac.is_ok());
    let can_mac = can_mac.unwrap_or_else(|_| ScrubbedBuf::new());
    assert_eq!(
        Iso20022LauAuthenticator::verify_canonical_mac(
            VALID_PAIN001,
            &key,
            can_mac.as_slice(),
            Iso20022HmacAlgorithm::HmacSha256,
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        ),
        Ok(true)
    );

    assert_eq!(
        Iso20022LauAuthenticator::verify_exact_mac_by_uri(
            VALID_PAIN001,
            &key,
            &[0u8; 20],
            "http://www.w3.org/2000/09/xmldsig#hmac-sha1",
        )
        .err()
        .map(|e| e.error_code),
        Some(Iso20022ErrorCode::WeakAlgorithmRejected)
    );
    assert_eq!(
        Iso20022LauAuthenticator::compute_exact_mac(
            VALID_PAIN001,
            &[1u8; 16],
            Iso20022HmacAlgorithm::HmacSha256,
        )
        .err()
        .map(|e| e.error_code),
        Some(Iso20022ErrorCode::WeakAlgorithmRejected)
    );
}

#[test]
fn signs_and_verifies_dual_reference_envelope_and_rejects_injected_document() {
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None);
    assert!(signer.is_ok());
    let Ok(signer) = signer else { return };
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key().clone()]);

    let sign_opts = Iso20022SigningOptions {
        profile: Iso20022SignatureProfile::ecdsa_sha384_exc_c14n(),
        ..Iso20022SigningOptions::default()
    };
    let signed = Iso20022Signer::sign_envelope(VALID_PAIN001, &signer, &sign_opts);
    assert!(signed.is_ok(), "{signed:?}");
    let Ok(signed) = signed else { return };

    let verify_opts = Iso20022VerificationOptions {
        profile: Iso20022SignatureProfile::ecdsa_sha384_exc_c14n(),
        ..Iso20022VerificationOptions::default()
    };
    let verified = Iso20022Verifier::verify_envelope(signed.as_slice(), &trust, &verify_opts);
    assert!(verified.is_ok(), "{verified:?}");
    if let Ok(v) = verified {
        assert_eq!(v.header.biz_msg_idr, "MSG-0001");
        assert_eq!(v.document_metadata.message_definition_id, "pain.001.001.11");
    }

    // Inject unsigned duplicate <Document> sibling -> must fail with UnsignedDocumentInjection.
    let signed_str = String::from_utf8_lossy_free(signed.as_slice());
    let injected = signed_str.replace(
        "</BusinessMessage>",
        r#"<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.11" Id="DOC-2"><CstmrCdtTrfInitn/></Document></BusinessMessage>"#,
    );
    let rej = Iso20022Verifier::verify_envelope(injected.as_bytes(), &trust, &verify_opts);
    assert_eq!(
        rej.err().map(|e| e.error_code),
        Some(Iso20022ErrorCode::UnsignedDocumentInjection)
    );
}

#[test]
fn compiles_virtual_catalog_schema_offline() {
    let catalog_xml = br#"<catalog xmlns="urn:oasis:names:tc:entity:xmlns:xml:catalog">
      <uri name="urn:iso:test:mini.xsd" uri="mini.xsd"/>
    </catalog>"#;
    let catalog = XmlCatalog::parse(catalog_xml, &XmlCatalogOptions::default(), None);
    assert!(catalog.is_ok(), "{catalog:?}");
    let Ok(catalog) = catalog else { return };

    let xsd = br#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
        targetNamespace="urn:iso:test" elementFormDefault="qualified">
      <xs:element name="Ping" type="xs:string"/>
    </xs:schema>"#;

    let compiled = Iso20022CatalogSchemaCompiler::compile_from_virtual_catalog(
        catalog,
        move |key| {
            if key.ends_with("mini.xsd") {
                let mut b = ScrubbedBuf::with_capacity(xsd.len());
                b.extend_from_slice(xsd);
                Some(b)
            } else {
                None
            }
        },
        "urn:iso:test:mini.xsd",
        None,
        None,
    );
    assert!(compiled.is_ok(), "{compiled:?}");

    let bad_unc = Iso20022CatalogSchemaCompiler::compile_from_virtual_catalog(
        XmlCatalog::empty(),
        |_| None,
        "https://unmapped.invalid/schema.xsd",
        None,
        None,
    );
    assert!(bad_unc.is_err());
}

#[cfg(feature = "post-quantum")]
#[test]
fn signs_and_verifies_dual_reference_ml_dsa_envelope() {
    use corexml_crypto::{AwsLcMlDsaSigner, MlDsaVariant};

    let signer = AwsLcMlDsaSigner::generate(MlDsaVariant::MlDsa65, None);
    assert!(signer.is_ok(), "{signer:?}");
    let Ok(signer) = signer else { return };
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key().clone()]);

    let sign_opts = Iso20022SigningOptions {
        profile: Iso20022SignatureProfile::post_quantum_v1(),
        ..Iso20022SigningOptions::default()
    };
    let signed = Iso20022Signer::sign_envelope(VALID_PAIN001, &signer, &sign_opts);
    assert!(signed.is_ok(), "{signed:?}");
    let Ok(signed) = signed else { return };

    let verify_opts = Iso20022VerificationOptions {
        profile: Iso20022SignatureProfile::post_quantum_v1(),
        ..Iso20022VerificationOptions::default()
    };
    let verified = Iso20022Verifier::verify_envelope(signed.as_slice(), &trust, &verify_opts);
    assert!(verified.is_ok(), "{verified:?}");
}

trait StrLossyFreeExt {
    fn from_utf8_lossy_free(bytes: &[u8]) -> String;
}

impl StrLossyFreeExt for String {
    fn from_utf8_lossy_free(bytes: &[u8]) -> String {
        std::str::from_utf8(bytes).unwrap_or("").to_owned()
    }
}
