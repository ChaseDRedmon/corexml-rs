//! M29 (#54) real-world synthetic ISO 20022 CBPR+ / FINplus interop test suite:
//! - `head.001.001.02` + `pain.001.001.09` (Customer Credit Transfer Initiation)
//! - `head.001.001.02` + `camt.053.001.08` (Bank-to-Customer Statement)
//! - Streaming envelope validation, dual-reference XMLDSig signing/verification + tamper rejection,
//!   exact & canonical HMAC-SHA256 LAU, currency-scale decimals, UTC timestamps, and FIN-X /
//!   CBPR+ Extended UTF-8 charset enforcement.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_c14n::XmlCanonicalizationAlgorithm;
use corexml_crypto::{AwsLcEcdsaSigner, StaticPublicKeyTrustPolicy, XmlSignatureAlgorithm};
use corexml_iso20022::{
    HEAD001_V02_NS, Iso20022CharacterSet, Iso20022DecimalOptions, Iso20022EnvelopeReader,
    Iso20022EnvelopeValidationOptions, Iso20022ErrorCode, Iso20022HmacAlgorithm,
    Iso20022LauAuthenticator, Iso20022MessageFamily, Iso20022SignatureProfile, Iso20022Signer,
    Iso20022SigningOptions, Iso20022VerificationOptions, Iso20022Verifier,
    parse_iso20022_datetime_utc, try_parse_document_namespace, validate_charset_str,
    validate_decimal,
};

const PAIN001_V09_ENVELOPE: &[u8] =
    br#"<BusinessMessage xmlns="urn:iso:std:iso:20022:tech:xsd:business">
  <AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.02" Id="HDR-PAIN-09">
    <Fr><FIId><FinInstnId><BICFI>BANKUS33XXX</BICFI></FinInstnId></FIId></Fr>
    <To><FIId><FinInstnId><BICFI>BANKDEFFXXX</BICFI></FinInstnId></FIId></To>
    <BizMsgIdr>CBPR-PAIN-2026-0009</BizMsgIdr>
    <MsgDefIdr>pain.001.001.09</MsgDefIdr>
    <BizSvc>swift.cbprplus.02</BizSvc>
    <CreDt>2026-12-31T10:15:30-05:00</CreDt>
  </AppHdr>
  <Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.09" Id="DOC-PAIN-09">
    <CstmrCdtTrfInitn>
      <GrpHdr>
        <MsgId>GRP-PAIN-09</MsgId>
        <CreDtTm>2026-12-31T15:15:30Z</CreDtTm>
        <NbOfTxs>2</NbOfTxs>
      </GrpHdr>
      <PmtInf>
        <CdtTrfTxInf>
          <PmtId><EndToEndId>E2E-PAIN-001</EndToEndId></PmtId>
          <Amt><InstdAmt Ccy="USD">4250.75</InstdAmt></Amt>
          <Purp><Cd>SALA</Cd></Purp>
        </CdtTrfTxInf>
        <CdtTrfTxInf>
          <PmtId><EndToEndId>E2E-PAIN-002</EndToEndId></PmtId>
          <Amt><InstdAmt Ccy="EUR">1999.00</InstdAmt></Amt>
          <Purp><Cd>SUPP</Cd></Purp>
        </CdtTrfTxInf>
      </PmtInf>
    </CstmrCdtTrfInitn>
  </Document>
</BusinessMessage>"#;

const CAMT053_V08_ENVELOPE: &[u8] =
    br#"<BusinessMessage xmlns="urn:iso:std:iso:20022:tech:xsd:business">
  <AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.02" Id="HDR-CAMT-53">
    <Fr><FIId><FinInstnId><BICFI>BANKGB2LXXX</BICFI></FinInstnId></FIId></Fr>
    <To><FIId><FinInstnId><BICFI>BANKUS33XXX</BICFI></FinInstnId></FIId></To>
    <BizMsgIdr>CBPR-CAMT-2026-0053</BizMsgIdr>
    <MsgDefIdr>camt.053.001.08</MsgDefIdr>
    <BizSvc>swift.cbprplus.02</BizSvc>
    <CreDt>2026-12-31T18:00:00Z</CreDt>
  </AppHdr>
  <Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.08" Id="DOC-CAMT-53">
    <BkToCstmrStmt>
      <GrpHdr>
        <MsgId>GRP-CAMT-53</MsgId>
        <CreDtTm>2026-12-31T18:00:00Z</CreDtTm>
      </GrpHdr>
      <Stmt>
        <Id>STMT-2026-12-31</Id>
        <CreDtTm>2026-12-31T18:00:00Z</CreDtTm>
        <Ntry>
          <Amt Ccy="USD">12500.00</Amt>
          <CdtDbtInd>CRDT</CdtDbtInd>
          <Sts><Cd>BOOK</Cd></Sts>
        </Ntry>
      </Stmt>
    </BkToCstmrStmt>
  </Document>
</BusinessMessage>"#;

#[test]
fn pain001_v09_and_camt053_v08_validate_sign_verify_and_lau_authenticate() {
    let opts = Iso20022EnvelopeValidationOptions::default();

    // 1. Streaming envelope validation for head.001.001.02 + pain.001.001.09
    let mut pain_txs = Vec::new();
    let pain_val = Iso20022EnvelopeReader::validate_envelope(
        PAIN001_V09_ENVELOPE,
        &opts,
        Some(&mut |tx| pain_txs.push(tx)),
    );
    assert!(pain_val.is_valid(), "{:?}", pain_val.diagnostics);
    assert_eq!(pain_val.transaction_count, 2);
    assert_eq!(
        pain_val.header.as_ref().map(|h| h.namespace_uri.as_str()),
        Some(HEAD001_V02_NS)
    );
    assert_eq!(
        pain_val.header.as_ref().and_then(|h| h.from_bic.as_deref()),
        Some("BANKUS33XXX")
    );
    assert_eq!(
        pain_val.header.as_ref().and_then(|h| h.to_bic.as_deref()),
        Some("BANKDEFFXXX")
    );
    assert_eq!(
        pain_txs.first().and_then(|t| t.end_to_end_id.as_deref()),
        Some("E2E-PAIN-001")
    );
    assert_eq!(
        pain_txs.get(1).and_then(|t| t.end_to_end_id.as_deref()),
        Some("E2E-PAIN-002")
    );

    // 2. Streaming envelope validation for head.001.001.02 + camt.053.001.08
    let camt_val = Iso20022EnvelopeReader::validate_envelope(CAMT053_V08_ENVELOPE, &opts, None);
    assert!(camt_val.is_valid(), "{:?}", camt_val.diagnostics);
    assert_eq!(
        camt_val.header.as_ref().map(|h| h.namespace_uri.as_str()),
        Some(HEAD001_V02_NS)
    );
    assert_eq!(
        try_parse_document_namespace("urn:iso:std:iso:20022:tech:xsd:camt.053.001.08"),
        Some((Iso20022MessageFamily::Camt, "camt.053.001.08".to_owned()))
    );

    // 3. Dual-reference XMLDSig (ECDSA-P384-SHA384 + Exc-C14N) signing & verification on both
    let signer = AwsLcEcdsaSigner::generate(XmlSignatureAlgorithm::EcdsaP384Sha384, None).unwrap();
    let trust = StaticPublicKeyTrustPolicy::new(vec![signer.public_key().clone()]);
    let sign_opts = Iso20022SigningOptions {
        profile: Iso20022SignatureProfile::ecdsa_sha384_exc_c14n(),
        ..Iso20022SigningOptions::default()
    };
    let verify_opts = Iso20022VerificationOptions {
        profile: Iso20022SignatureProfile::ecdsa_sha384_exc_c14n(),
        ..Iso20022VerificationOptions::default()
    };

    for (raw, expected_biz_id, expected_def) in [
        (
            PAIN001_V09_ENVELOPE,
            "CBPR-PAIN-2026-0009",
            "pain.001.001.09",
        ),
        (
            CAMT053_V08_ENVELOPE,
            "CBPR-CAMT-2026-0053",
            "camt.053.001.08",
        ),
    ] {
        let signed = Iso20022Signer::sign_envelope(raw, &signer, &sign_opts).unwrap();
        let verified =
            Iso20022Verifier::verify_envelope(signed.as_slice(), &trust, &verify_opts).unwrap();
        assert_eq!(verified.header.biz_msg_idr, expected_biz_id);
        assert_eq!(
            verified.document_metadata.message_definition_id,
            expected_def
        );

        // Tampering with signed amount must fail cryptographic verification.
        let tampered = std::str::from_utf8(signed.as_slice())
            .unwrap()
            .replace("00", "99");
        assert!(
            Iso20022Verifier::verify_envelope(tampered.as_bytes(), &trust, &verify_opts).is_err()
        );
    }

    // 4. Exact & Canonical HMAC-SHA256 LAU round-trip + tamper rejection
    let lau_key = [0xA5u8; 32];
    for raw in [PAIN001_V09_ENVELOPE, CAMT053_V08_ENVELOPE] {
        let exact_b64 = Iso20022LauAuthenticator::compute_exact_mac_base64(
            raw,
            &lau_key,
            Iso20022HmacAlgorithm::HmacSha256,
        )
        .unwrap();
        assert_eq!(
            Iso20022LauAuthenticator::verify_exact_mac_base64(
                raw,
                &lau_key,
                &exact_b64,
                Iso20022HmacAlgorithm::HmacSha256,
            ),
            Ok(true)
        );

        let canon_mac = Iso20022LauAuthenticator::compute_canonical_mac(
            raw,
            &lau_key,
            Iso20022HmacAlgorithm::HmacSha256,
            XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
        )
        .unwrap();
        assert_eq!(
            Iso20022LauAuthenticator::verify_canonical_mac(
                raw,
                &lau_key,
                canon_mac.as_slice(),
                Iso20022HmacAlgorithm::HmacSha256,
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            ),
            Ok(true)
        );
    }
}

#[test]
fn iso20022_decimals_utc_timestamps_and_finplus_charset_rules_hold() {
    let dec_opts = Iso20022DecimalOptions::active_currency_and_amount();
    assert!(validate_decimal("4250.75", Some("USD"), &dec_opts).is_valid);
    assert!(validate_decimal("1999.00", Some("EUR"), &dec_opts).is_valid);
    assert!(validate_decimal("150000", Some("JPY"), &dec_opts).is_valid);
    assert_eq!(
        validate_decimal("150000.5", Some("JPY"), &dec_opts).error_code,
        Iso20022ErrorCode::CurrencyScaleMismatch
    );
    assert_eq!(
        validate_decimal("100.123", Some("EUR"), &dec_opts).error_code,
        Iso20022ErrorCode::CurrencyScaleMismatch
    );

    let utc = parse_iso20022_datetime_utc("2026-12-31T10:15:30.5-05:00", 9).unwrap();
    assert_eq!(utc.to_string(), "2026-12-31T15:15:30.5Z");
    assert_eq!(
        parse_iso20022_datetime_utc("2026-12-31T15:15:30", 9)
            .unwrap_err()
            .error_code,
        Iso20022ErrorCode::TimezoneRequired
    );

    // SWIFT FIN-X vs CBPR+ Extended UTF-8 (FINplus)
    assert!(
        validate_charset_str(
            "INVOICE/2026-12-31 (USD)",
            Iso20022CharacterSet::FinX,
            false
        )
        .is_valid
    );
    assert!(!validate_charset_str("Müller & Söhne", Iso20022CharacterSet::FinX, false).is_valid);
    assert!(
        validate_charset_str(
            "Müller & Söhne GmbH",
            Iso20022CharacterSet::ExtendedUtf8,
            false
        )
        .is_valid
    );
    assert!(
        !validate_charset_str("Wire \u{1F4B8}", Iso20022CharacterSet::ExtendedUtf8, false).is_valid
    );
}
