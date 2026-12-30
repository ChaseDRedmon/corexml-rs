//! M25 depth, negative, and path/quota tests for `corexml-niem`.

use corexml_niem::{
    CTAS_60_NAMESPACE, NiemConformanceTargetValidator, NiemIepdOptions, NiemIepdReader, NiemVersion,
};
use corexml_zip::{XmlZipPackageLimits, XmlZipPackageWriter};

#[test]
fn rejects_missing_ctas_invalid_target_uri_and_iepd_zip_limits() {
    // Missing CTAS attribute fails closed.
    let no_ctas =
        br#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:ex"/>"#;
    let r1 = NiemConformanceTargetValidator::validate_schema(
        no_ctas,
        NiemVersion::Niem60,
        64,
        "no_ctas.xsd",
    );
    assert!(!r1.is_valid);

    // Invalid CTAS target URI fails closed.
    let bad_uri = format!(
        r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
            xmlns:ct="{CTAS_60_NAMESPACE}"
            targetNamespace="urn:ex"
            ct:conformanceTargets="http://invalid.example/not-a-niem-target"/>"#
    );
    let r2 = NiemConformanceTargetValidator::validate_schema(
        bad_uri.as_bytes(),
        NiemVersion::Niem60,
        64,
        "bad_uri.xsd",
    );
    assert!(!r2.is_valid);

    // Corrupt / non-ZIP bytes rejected by IEPD ZIP reader.
    assert!(
        NiemIepdReader::read_from_zip(b"not-a-zip-archive", &NiemIepdOptions::default()).is_err()
    );

    // IEPD ZIP with DTD inside xml-catalog.xml rejected fail-closed.
    let Ok(mut writer) = XmlZipPackageWriter::new(XmlZipPackageLimits::default()) else {
        return;
    };
    assert!(
        writer
            .write_entry("xml-catalog.xml", b"<!DOCTYPE catalog><catalog/>", true)
            .is_ok()
    );
    if let Ok(zip_buf) = writer.finish() {
        assert!(
            NiemIepdReader::read_from_zip(zip_buf.as_slice(), &NiemIepdOptions::default()).is_err()
        );
    }
}
