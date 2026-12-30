//! M24 depth parity tests for `corexml-iso20022`.

use corexml_iso20022::{
    DEFAULT_ENVELOPE_ROOT, EXTERNAL_CHARGE_TYPE_1_CODE, Iso20022CodeListBuilder,
    Iso20022EnvelopeReader, Iso20022EnvelopeValidationOptions, Iso20022EnvelopeWriter,
    Iso20022ErrorCode,
};

const BASE_HDR: &[u8] = br#"<AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.03" Id="H1">
  <Fr><FIId><FinInstnId><BICFI>TESTUS33XXX</BICFI></FinInstnId></FIId></Fr>
  <To><FIId><FinInstnId><BICFI>TESTDEFFXXX</BICFI></FinInstnId></FIId></To>
  <BizMsgIdr>MSG-1</BizMsgIdr>
  <MsgDefIdr>pain.001.001.11</MsgDefIdr>
  <CreDt>2026-03-15T10:30:00Z</CreDt>
</AppHdr>"#;

const BASE_DOC: &[u8] =
    br#"<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.11" Id="D1">
  <CstmrCdtTrfInitn>
    <GrpHdr><MsgId>G1</MsgId><CreDtTm>2026-03-15T10:30:00Z</CreDtTm><NbOfTxs>1</NbOfTxs></GrpHdr>
    <PmtInf>
      <CdtTrfTxInf>
        <PmtId><EndToEndId>E1</EndToEndId></PmtId>
        <Amt><InstdAmt Ccy="USD">10.00</InstdAmt></Amt>
        <Purp><Cd>SALA</Cd></Purp>
      </CdtTrfTxInf>
    </PmtInf>
  </CstmrCdtTrfInitn>
</Document>"#;

#[test]
fn detects_missing_or_mismatched_msgdefidr_as_envelope_swap_and_rejects_dup_header_fields() {
    let opts = Iso20022EnvelopeValidationOptions::default();

    // Missing <MsgDefIdr> must emit EnvelopeSwapDetected.
    let missing_def = br#"<BusinessMessage xmlns="urn:iso:std:iso:20022:tech:xsd:business">
      <AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.03">
        <BizMsgIdr>MSG-1</BizMsgIdr>
        <CreDt>2026-03-15T10:30:00Z</CreDt>
      </AppHdr>
      <Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.11"><CstmrCdtTrfInitn/></Document>
    </BusinessMessage>"#;
    let res = Iso20022EnvelopeReader::validate_envelope(missing_def, &opts, None);
    assert!(
        res.diagnostics
            .iter()
            .any(|d| d.error_code == Iso20022ErrorCode::EnvelopeSwapDetected),
        "{:?}",
        res.diagnostics
    );

    // Mismatched <MsgDefIdr> must emit EnvelopeSwapDetected.
    let swapped_def = br#"<BusinessMessage xmlns="urn:iso:std:iso:20022:tech:xsd:business">
      <AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.03">
        <BizMsgIdr>MSG-1</BizMsgIdr>
        <MsgDefIdr>pacs.008.001.10</MsgDefIdr>
        <CreDt>2026-03-15T10:30:00Z</CreDt>
      </AppHdr>
      <Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.11"><CstmrCdtTrfInitn/></Document>
    </BusinessMessage>"#;
    let res2 = Iso20022EnvelopeReader::validate_envelope(swapped_def, &opts, None);
    assert!(
        res2.diagnostics
            .iter()
            .any(|d| d.error_code == Iso20022ErrorCode::EnvelopeSwapDetected),
        "{:?}",
        res2.diagnostics
    );

    // Duplicate <BizMsgIdr>, <MsgDefIdr>, <CreDt> rejected.
    let dup_hdr = br#"<BusinessMessage xmlns="urn:iso:std:iso:20022:tech:xsd:business">
      <AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.03">
        <BizMsgIdr>M1</BizMsgIdr><BizMsgIdr>M2</BizMsgIdr>
        <MsgDefIdr>pain.001.001.11</MsgDefIdr><MsgDefIdr>pain.001.001.11</MsgDefIdr>
        <CreDt>2026-03-15T10:30:00Z</CreDt><CreDt>2026-03-15T10:30:00Z</CreDt>
      </AppHdr>
      <Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.11"><CstmrCdtTrfInitn/></Document>
    </BusinessMessage>"#;
    let res3 = Iso20022EnvelopeReader::validate_envelope(dup_hdr, &opts, None);
    let dup_count = res3
        .diagnostics
        .iter()
        .filter(|d| d.error_code == Iso20022ErrorCode::DuplicateEnvelopeSection)
        .count();
    assert_eq!(dup_count, 3, "{:?}", res3.diagnostics);
}

#[test]
fn rejects_leaf_mixed_content_empty_amount_empty_code_nested_cre_dt_tm_charge_type_and_oversized_text()
 {
    let opts = Iso20022EnvelopeValidationOptions::default();

    // Child element inside leaf <BizMsgIdr>
    let mixed_leaf = br#"<BusinessMessage xmlns="urn:iso:std:iso:20022:tech:xsd:business">
      <AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.03">
        <BizMsgIdr>M1<Nested/></BizMsgIdr>
        <MsgDefIdr>pain.001.001.11</MsgDefIdr>
        <CreDt>2026-03-15T10:30:00Z</CreDt>
      </AppHdr>
      <Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.11"><CstmrCdtTrfInitn/></Document>
    </BusinessMessage>"#;
    let r_mixed = Iso20022EnvelopeReader::validate_envelope(mixed_leaf, &opts, None);
    assert!(
        r_mixed
            .diagnostics
            .iter()
            .any(|d| d.error_code == Iso20022ErrorCode::MalformedEnvelope),
        "{:?}",
        r_mixed.diagnostics
    );

    // Empty <InstdAmt Ccy="USD"/>, empty <Purp><Cd/></Purp>, and nested <CreDtTm> missing tz.
    let empty_and_nested = br#"<BusinessMessage xmlns="urn:iso:std:iso:20022:tech:xsd:business">
      <AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.03">
        <BizMsgIdr>M1</BizMsgIdr>
        <MsgDefIdr>pain.001.001.11</MsgDefIdr>
        <CreDt>2026-03-15T10:30:00Z</CreDt>
      </AppHdr>
      <Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.11">
        <CstmrCdtTrfInitn>
          <PmtInf>
            <Ntfctn><CreDtTm>2026-03-15T10:30:00</CreDtTm></Ntfctn>
            <CdtTrfTxInf>
              <Amt><InstdAmt Ccy="USD"/></Amt>
              <Purp><Cd/></Purp>
            </CdtTrfTxInf>
          </PmtInf>
        </CstmrCdtTrfInitn>
      </Document>
    </BusinessMessage>"#;
    let r_en = Iso20022EnvelopeReader::validate_envelope(empty_and_nested, &opts, None);
    let codes: Vec<Iso20022ErrorCode> = r_en.diagnostics.iter().map(|d| d.error_code).collect();
    assert!(
        codes.contains(&Iso20022ErrorCode::DecimalFormatViolation),
        "{codes:?}"
    );
    assert!(
        codes.contains(&Iso20022ErrorCode::UnknownExternalCode),
        "{codes:?}"
    );
    assert!(
        codes.contains(&Iso20022ErrorCode::TimezoneRequired),
        "{codes:?}"
    );

    // ExternalChargeType1Code checked under ChrgsInf/Tp/Cd
    let mut builder = Iso20022CodeListBuilder::new("chg", "2026-01-01");
    assert!(builder.set_currency("USD", 2).is_ok());
    assert!(
        builder
            .add_external_code(EXTERNAL_CHARGE_TYPE_1_CODE, "BRKF")
            .is_ok()
    );
    let chg_opts = Iso20022EnvelopeValidationOptions {
        code_list_provider: builder.build(),
        ..Iso20022EnvelopeValidationOptions::default()
    };
    let bad_chg = br#"<BusinessMessage xmlns="urn:iso:std:iso:20022:tech:xsd:business">
      <AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.03">
        <BizMsgIdr>M1</BizMsgIdr>
        <MsgDefIdr>pacs.008.001.10</MsgDefIdr>
        <CreDt>2026-03-15T10:30:00Z</CreDt>
      </AppHdr>
      <Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.10">
        <FIToFICstmrCdtTrf><ChrgsInf><Tp><Cd>XXXX</Cd></Tp></ChrgsInf></FIToFICstmrCdtTrf>
      </Document>
    </BusinessMessage>"#;
    let r_chg = Iso20022EnvelopeReader::validate_envelope(bad_chg, &chg_opts, None);
    assert!(
        r_chg
            .diagnostics
            .iter()
            .any(|d| d.error_code == Iso20022ErrorCode::UnknownExternalCode),
        "{:?}",
        r_chg.diagnostics
    );

    // Element text > 256 KiB rejected with LimitExceeded.
    let huge = "A".repeat(256 * 1024 + 16);
    let huge_env = format!(
        r#"<BusinessMessage xmlns="urn:iso:std:iso:20022:tech:xsd:business">
          <AppHdr xmlns="urn:iso:std:iso:20022:tech:xsd:head.001.001.03">
            <BizMsgIdr>{huge}</BizMsgIdr>
            <MsgDefIdr>pain.001.001.11</MsgDefIdr>
            <CreDt>2026-03-15T10:30:00Z</CreDt>
          </AppHdr>
          <Document xmlns="urn:iso:std:iso:20022:tech:xsd:pain.001.001.11"><CstmrCdtTrfInitn/></Document>
        </BusinessMessage>"#
    );
    let r_huge = Iso20022EnvelopeReader::validate_envelope(huge_env.as_bytes(), &opts, None);
    assert!(
        r_huge
            .diagnostics
            .iter()
            .any(|d| d.error_code == Iso20022ErrorCode::LimitExceeded),
        "{:?}",
        r_huge.diagnostics
    );
}

#[test]
fn streaming_envelope_writer_emits_no_bom_utf8_and_strips_inner_xml_decls() {
    let mut hdr_with_decl = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>".to_vec();
    hdr_with_decl.extend_from_slice(BASE_HDR);

    let out = Iso20022EnvelopeWriter::write_envelope(
        DEFAULT_ENVELOPE_ROOT,
        Some("urn:iso:std:iso:20022:tech:xsd:business"),
        &hdr_with_decl,
        BASE_DOC,
    );
    assert!(out.is_ok(), "{out:?}");
    let Ok(buf) = out else { return };
    assert!(!buf.as_slice().starts_with(&[0xEF, 0xBB, 0xBF]));

    let opts = Iso20022EnvelopeValidationOptions::default();
    let res = Iso20022EnvelopeReader::validate_envelope(buf.as_slice(), &opts, None);
    assert!(res.is_valid(), "{:?}", res.diagnostics);
    assert_eq!(res.transaction_count, 1);

    // Rejects BOM inside section input.
    let mut bom_hdr = vec![0xEF, 0xBB, 0xBF];
    bom_hdr.extend_from_slice(BASE_HDR);
    assert_eq!(
        Iso20022EnvelopeWriter::write_envelope(DEFAULT_ENVELOPE_ROOT, None, &bom_hdr, BASE_DOC)
            .err()
            .map(|e| e.error_code),
        Some(Iso20022ErrorCode::BomNotAllowed)
    );
}
