//! Depth & adversarial parity tests for `corexml-taxfiling` (Issue #42 Wave B1.1).

use corexml_taxfiling::{
    CbcV2Validator, CrsV3Validator, FatcaV201Validator, IrsMefValidator, SaftV2Validator,
    TaxDecimal, TaxFilingValidationOptions,
};
use corexml_zip::{XmlZipPackageLimits, XmlZipPackageWriter};

#[test]
fn tax_decimal_enforces_strict_lexical_and_28_sig_digit_limits() {
    assert!(TaxDecimal::parse("12.").is_none());
    assert!(TaxDecimal::parse(".").is_none());
    assert!(TaxDecimal::parse("-.5").is_some());
    assert!(TaxDecimal::parse("1234567890123456789012345678").is_some());
    assert!(TaxDecimal::parse("12345678901234567890123456789").is_none());
    assert!(TaxDecimal::parse("0000123.45").is_some());

    let a = TaxDecimal::parse("100.50");
    let b = TaxDecimal::parse("40.25");
    assert_eq!(
        a.and_then(|x| b.and_then(|y| x.checked_sub(y))),
        TaxDecimal::parse("60.25")
    );
    assert!(TaxDecimal::parse("-0.01").is_some_and(TaxDecimal::is_negative));
}

#[test]
fn validates_oecd_messagespec_docspec_strict_mode_and_empty_leaves() {
    let opts = TaxFilingValidationOptions::default();

    let valid_strict = br#"<CRS_OECD xmlns="urn:oecd:ties:crs:v3" version="3.0">
      <MessageSpec>
        <TransmittingCountry>US</TransmittingCountry>
        <ReceivingCountry>GB</ReceivingCountry>
        <MessageType>CRS</MessageType>
        <MessageRefId>US2026-0001</MessageRefId>
        <MessageTypeIndic>CRS701</MessageTypeIndic>
        <ReportingPeriod>2026-12-31</ReportingPeriod>
      </MessageSpec>
      <UnknownExt><MessageType>WRONG</MessageType></UnknownExt>
      <CrsBody>
        <ReportingGroup>
          <AccountReport>
            <DocSpec><DocTypeIndic>OECD1</DocTypeIndic><DocRefId>DOC-1</DocRefId></DocSpec>
            <AccountBalance currCode="USD">250.00</AccountBalance>
          </AccountReport>
        </ReportingGroup>
      </CrsBody>
    </CRS_OECD>"#;
    let ok = CrsV3Validator::validate_strict(valid_strict, &opts);
    assert!(ok.is_valid, "{:?}", ok.diagnostics);
    assert_eq!(ok.record_count, 1);

    // Missing mandatory fields fail strict mode.
    let minimal = br#"<CRS_OECD xmlns="urn:oecd:ties:crs:v3" version="3.0">
      <MessageSpec><MessageType>CRS</MessageType></MessageSpec>
      <CrsBody/>
    </CRS_OECD>"#;
    let strict_fail = CrsV3Validator::validate_strict(minimal, &opts);
    assert!(!strict_fail.is_valid);
    assert!(
        strict_fail
            .diagnostics
            .iter()
            .any(|d| d.code == "CRS-MISSING-FIELD")
    );

    // Bad country, bad date, bad MessageTypeIndic, empty MessageRefId, lowercase currCode, bad DocSpec.
    let bad = br#"<CRS_OECD xmlns="urn:oecd:ties:crs:v3" version="3.0">
      <MessageSpec>
        <TransmittingCountry>usa</TransmittingCountry>
        <ReceivingCountry>GB</ReceivingCountry>
        <ReceivingCountry>FR</ReceivingCountry>
        <MessageType>CRS</MessageType>
        <MessageRefId/>
        <MessageTypeIndic>CRS999</MessageTypeIndic>
        <ReportingPeriod>2026-02-30</ReportingPeriod>
      </MessageSpec>
      <CrsBody>
        <ReportingGroup>
          <AccountReport>
            <DocSpec>
              <DocTypeIndic>OECD99</DocTypeIndic>
              <DocTypeIndic>OECD1</DocTypeIndic>
              <DocRefId/>
            </DocSpec>
            <AccountBalance currCode="usd">10.</AccountBalance>
          </AccountReport>
        </ReportingGroup>
      </CrsBody>
    </CRS_OECD>"#;
    let r = CrsV3Validator::validate(bad, &opts);
    assert!(!r.is_valid);
    let codes: Vec<&str> = r.diagnostics.iter().map(|d| d.code.as_str()).collect();
    for expected in [
        "CRS-COUNTRY",
        "CRS-DUP-FIELD",
        "CRS-MSG-REF-ID",
        "CRS-MSGTYPE-INDIC",
        "CRS-REPORTING-PERIOD",
        "CRS-DOC-TYPE-INDIC",
        "CRS-DOCSPEC-DUP",
        "CRS-DOC-REF-ID",
        "CRS-CURR",
        "CRS-DECIMAL",
    ] {
        assert!(codes.contains(&expected), "missing {expected} in {codes:?}");
    }

    // FATCA DocSpec & CbC reader helpers.
    let fatca_bad_doc = br#"<FATCA_OECD xmlns="urn:oecd:ties:fatca:v2" version="2.0">
      <MessageSpec><MessageType>FATCA</MessageType></MessageSpec>
      <FATCA><ReportingGroup><AccountReport><DocSpec><DocTypeIndic>OECD1</DocTypeIndic></DocSpec></AccountReport></ReportingGroup></FATCA>
    </FATCA_OECD>"#;
    let fr = FatcaV201Validator::validate_reader(&fatca_bad_doc[..], &opts);
    assert!(!fr.is_valid);
    assert!(
        fr.diagnostics
            .iter()
            .any(|d| d.code == "FATCA-DOC-TYPE-INDIC")
    );
    assert!(
        fr.diagnostics
            .iter()
            .any(|d| d.code == "FATCA-DOCSPEC-INCOMPLETE")
    );

    let cbc_str = r#"<CBC_OECD xmlns="urn:oecd:ties:cbc:v2" version="2.0">
      <MessageSpec>
        <TransmittingCountry>DE</TransmittingCountry>
        <ReceivingCountry>FR</ReceivingCountry>
        <MessageType>CBC</MessageType>
        <MessageRefId>CBC-1</MessageRefId>
        <MessageTypeIndic>CBC401</MessageTypeIndic>
        <ReportingPeriod>2026-12-31</ReportingPeriod>
      </MessageSpec>
      <CbcBody><CbcReports><DocSpec><DocTypeIndic>OECD1</DocTypeIndic><DocRefId>R1</DocRefId></DocSpec></CbcReports></CbcBody>
    </CBC_OECD>"#;
    assert!(CbcV2Validator::validate_strict(cbc_str.as_bytes(), &opts).is_valid);
}

#[test]
fn validates_saft20_nested_amounts_entries_count_and_header_guards() {
    let opts = TaxFilingValidationOptions::default();

    let nested_ok = br#"<AuditFile xmlns="urn:OECD:StandardAuditFile-Tax:2.00">
      <Header>
        <AuditFileVersion>2.00</AuditFileVersion>
        <AuditFileCountry>NO</AuditFileCountry>
        <DefaultCurrencyCode>NOK</DefaultCurrencyCode>
      </Header>
      <GeneralLedgerEntries>
        <NumberOfEntries>2</NumberOfEntries>
        <TotalDebit>250.75</TotalDebit>
        <TotalCredit>250.75</TotalCredit>
        <Journal>
          <Transaction>
            <Line><DebitAmount><Amount>100.25</Amount></DebitAmount></Line>
            <Line><CreditAmount><Amount>100.25</Amount></CreditAmount></Line>
          </Transaction>
          <Transaction>
            <Line><DebitAmount><Amount>150.50</Amount></DebitAmount></Line>
            <Line><CreditAmount><Amount>150.50</Amount></CreditAmount></Line>
          </Transaction>
        </Journal>
      </GeneralLedgerEntries>
    </AuditFile>"#;
    let ok = SaftV2Validator::validate_strict(nested_ok, &opts);
    assert!(ok.is_valid, "{:?}", ok.diagnostics);
    assert_eq!(ok.record_count, 2);
    assert_eq!(ok.debit_total, TaxDecimal::parse("250.75"));
    assert_eq!(ok.credit_total, TaxDecimal::parse("250.75"));

    let bad = br#"<AuditFile xmlns="urn:OECD:StandardAuditFile-Tax:2.00">
      <Header>
        <AuditFileVersion>1.00</AuditFileVersion>
        <AuditFileCountry>nor</AuditFileCountry>
        <DefaultCurrencyCode>nok</DefaultCurrencyCode>
      </Header>
      <Header/>
      <GeneralLedgerEntries>
        <NumberOfEntries>5</NumberOfEntries>
        <TotalDebit>10.00</TotalDebit>
        <TotalCredit>10.00</TotalCredit>
        <Journal><Transaction>
          <Line><DebitAmount><Amount>10.00</Amount></DebitAmount></Line>
          <Line><CreditAmount><Amount>10.00</Amount></CreditAmount></Line>
        </Transaction></Journal>
      </GeneralLedgerEntries>
    </AuditFile>"#;
    let br = SaftV2Validator::validate(bad, &opts);
    assert!(!br.is_valid);
    let codes: Vec<&str> = br.diagnostics.iter().map(|d| d.code.as_str()).collect();
    for expected in [
        "SAFT-VERSION",
        "SAFT-COUNTRY",
        "SAFT-CURRENCY",
        "SAFT-DUP-HEADER",
        "SAFT-ENTRIES-MISMATCH",
    ] {
        assert!(codes.contains(&expected), "missing {expected} in {codes:?}");
    }
}

#[test]
fn validates_irs_mef_strict_manifest_fields_and_all_zip_entries() {
    let opts = TaxFilingValidationOptions::default();

    let bad_manifest = br#"<IRSSubmissionManifest xmlns="http://www.irs.gov/efile">
      <SubmissionId>12345620261234567890</SubmissionId>
      <SubmissionId>12345620261234567891</SubmissionId>
      <EFIN>123456</EFIN>
      <TaxYr>0000</TaxYr>
      <GovernmentCd/>
    </IRSSubmissionManifest>"#;
    let mr = IrsMefValidator::validate_manifest(bad_manifest, &opts);
    assert!(!mr.is_valid);
    let mcodes: Vec<&str> = mr.diagnostics.iter().map(|d| d.code.as_str()).collect();
    assert!(mcodes.contains(&"MEF-DUP-FIELD"), "{mcodes:?}");
    assert!(mcodes.contains(&"MEF-TAXYR"), "{mcodes:?}");
    assert!(mcodes.contains(&"MEF-EMPTY-FIELD"), "{mcodes:?}");

    // ZIP with valid manifest + valid return + DTD inside an XML file outside xml/ + binary attachment.
    let valid_manifest = br#"<IRSSubmissionManifest xmlns="http://www.irs.gov/efile">
      <SubmissionId>12345620261234567890</SubmissionId>
      <EFIN>123456</EFIN>
      <TaxYr>2026</TaxYr>
      <GovernmentCd>IRS</GovernmentCd>
    </IRSSubmissionManifest>"#;
    let Ok(mut w) = XmlZipPackageWriter::new(XmlZipPackageLimits::default()) else {
        return;
    };
    assert!(
        w.write_entry("manifest/manifest.xml", valid_manifest, true)
            .is_ok()
    );
    assert!(
        w.write_entry(
            "xml/return.xml",
            b"<Return xmlns=\"http://www.irs.gov/efile\"/>",
            true
        )
        .is_ok()
    );
    assert!(
        w.write_entry("extra/evil.xml", b"<!DOCTYPE x><x/>", true)
            .is_ok()
    );
    assert!(
        w.write_entry("attachment/doc.pdf", b"%PDF-1.7\n", true)
            .is_ok()
    );
    let Ok(zip) = w.finish() else {
        return;
    };

    let zr = IrsMefValidator::validate_zip_reader(zip.as_slice(), &opts);
    assert!(!zr.is_valid);
    assert!(
        zr.diagnostics
            .iter()
            .any(|d| d.code == "XML-DTD-PROHIBITED"),
        "{:?}",
        zr.diagnostics
    );
}
