//! Integration tests for `corexml-taxfiling`.

use corexml_taxfiling::{
    CbcV2Validator, CrsV3Validator, FatcaV201Validator, IrsMefValidator, SaftV2Validator,
    TaxDecimal, TaxFilingValidationOptions,
};
use corexml_zip::{XmlZipPackageLimits, XmlZipPackageWriter};

#[test]
fn validates_crs30_fatca201_cbc20_and_rejects_legacy_versions() {
    let opts = TaxFilingValidationOptions::default();

    let crs3 = br#"<CRS_OECD xmlns="urn:oecd:ties:crs:v3" version="3.0">
      <MessageSpec><MessageType>CRS</MessageType></MessageSpec>
      <CrsBody><ReportingGroup><AccountReport>
        <AccountBalance currCode="USD">1250.50</AccountBalance>
        <Payment><PaymentAmnt currCode="USD">49.50</PaymentAmnt></Payment>
      </AccountReport></ReportingGroup></CrsBody>
    </CRS_OECD>"#;
    let r = CrsV3Validator::validate(crs3, &opts);
    assert!(r.is_valid, "{:?}", r.diagnostics);
    assert_eq!(r.record_count, 1);
    assert_eq!(r.control_total, TaxDecimal::parse("1300.00"));

    let crs2 = br#"<CRS_OECD xmlns="urn:oecd:ties:crs:v2" version="2.0"/>"#;
    let bad_crs = CrsV3Validator::validate(crs2, &opts);
    assert!(!bad_crs.is_valid);
    assert!(
        bad_crs
            .diagnostics
            .iter()
            .any(|d| d.code == "CRS-LEGACY-VERSION")
    );

    let fatca = br#"<FATCA_OECD xmlns="urn:oecd:ties:fatca:v2" version="2.0">
      <MessageSpec><MessageType>FATCA</MessageType></MessageSpec>
      <FATCA><ReportingGroup><AccountReport><AccountBalance currCode="USD">500.00</AccountBalance></AccountReport></ReportingGroup></FATCA>
    </FATCA_OECD>"#;
    let fr = FatcaV201Validator::validate(fatca, &opts);
    assert!(fr.is_valid, "{:?}", fr.diagnostics);

    let cbc = br#"<CBC_OECD xmlns="urn:oecd:ties:cbc:v2" version="2.0">
      <MessageSpec><MessageType>CBC</MessageType></MessageSpec>
      <CbcBody><CbcReports/></CbcBody>
    </CBC_OECD>"#;
    let cr = CbcV2Validator::validate(cbc, &opts);
    assert!(cr.is_valid, "{:?}", cr.diagnostics);

    let cbc1 = br#"<CBC_OECD xmlns="urn:oecd:ties:cbc:v1" version="1.0"/>"#;
    let bad_cbc = CbcV2Validator::validate(cbc1, &opts);
    assert!(!bad_cbc.is_valid);
    assert!(
        bad_cbc
            .diagnostics
            .iter()
            .any(|d| d.code == "CBC-LEGACY-VERSION")
    );
}

#[test]
fn validates_saft20_debit_credit_balance_and_dtd_rejection() {
    let opts = TaxFilingValidationOptions::default();
    let balanced = br#"<AuditFile xmlns="urn:OECD:StandardAuditFile-Tax:2.00">
      <Header><AuditFileVersion>2.00</AuditFileVersion></Header>
      <GeneralLedgerEntries>
        <TotalDebit>100.00</TotalDebit>
        <TotalCredit>100.00</TotalCredit>
        <Journal><Transaction>
          <Line><DebitAmount>100.00</DebitAmount></Line>
          <Line><CreditAmount>100.00</CreditAmount></Line>
        </Transaction></Journal>
      </GeneralLedgerEntries>
    </AuditFile>"#;
    let ok = SaftV2Validator::validate(balanced, &opts);
    assert!(ok.is_valid, "{:?}", ok.diagnostics);
    assert_eq!(ok.record_count, 1);

    let unbal = br#"<AuditFile xmlns="urn:OECD:StandardAuditFile-Tax:2.00">
      <Header><AuditFileVersion>2.00</AuditFileVersion></Header>
      <GeneralLedgerEntries>
        <TotalDebit>100.00</TotalDebit>
        <TotalCredit>50.00</TotalCredit>
        <Journal><Transaction>
          <Line><DebitAmount>100.00</DebitAmount></Line>
          <Line><CreditAmount>50.00</CreditAmount></Line>
        </Transaction></Journal>
      </GeneralLedgerEntries>
    </AuditFile>"#;
    let bad = SaftV2Validator::validate(unbal, &opts);
    assert!(!bad.is_valid);
    assert!(bad.diagnostics.iter().any(|d| d.code == "SAFT-UNBALANCED"));

    let dtd = SaftV2Validator::validate(b"<!DOCTYPE AuditFile><AuditFile/>", &opts);
    assert!(!dtd.is_valid);
    assert!(
        dtd.diagnostics
            .iter()
            .any(|d| d.code == "XML-DTD-PROHIBITED")
    );
}

#[test]
fn validates_irs_mef_manifest_and_zip_submission() {
    let opts = TaxFilingValidationOptions::default();
    let manifest = br#"<IRSSubmissionManifest xmlns="http://www.irs.gov/efile">
      <SubmissionId>12345620261234567890</SubmissionId>
      <EFIN>123456</EFIN>
      <TaxYr>2026</TaxYr>
    </IRSSubmissionManifest>"#;
    let m_ok = IrsMefValidator::validate_manifest(manifest, &opts);
    assert!(m_ok.is_valid, "{:?}", m_ok.diagnostics);
    assert_eq!(m_ok.submission_id.as_deref(), Some("12345620261234567890"));

    let w_res = XmlZipPackageWriter::new(XmlZipPackageLimits::default());
    assert!(w_res.is_ok());
    let Ok(mut w) = w_res else { return };
    assert!(
        w.write_entry("manifest/manifest.xml", manifest, true)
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
    let zip = w.finish();
    assert!(zip.is_ok());
    let Ok(zip) = zip else { return };

    let z_ok = IrsMefValidator::validate_zip_submission(zip.as_slice(), &opts);
    assert!(z_ok.is_valid, "{:?}", z_ok.diagnostics);
    assert_eq!(z_ok.zip_entry_count, 2);
}
