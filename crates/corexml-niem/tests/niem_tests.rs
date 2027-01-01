//! Integration tests for `corexml-niem`.

use corexml_niem::{
    CTAS_30_NAMESPACE, CTAS_60_NAMESPACE, CTAS_TARGET_EXT_52, CTAS_TARGET_EXT_60,
    CTAS_TARGET_REF_60, NiemConformanceTargetValidator, NiemIepdOptions, NiemIepdReader,
    NiemVersion,
};
use corexml_schema::XmlSchemaValidationOptions;
use corexml_zip::{XmlZipPackageLimits, XmlZipPackageWriter};

fn sample_niem60_schema() -> String {
    format!(
        r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
    xmlns:ct="{CTAS_60_NAMESPACE}"
    targetNamespace="urn:example:niem:ext:1.0"
    elementFormDefault="qualified"
    ct:conformanceTargets="{CTAS_TARGET_EXT_60}">
  <xs:complexType name="CaseType">
    <xs:sequence>
      <xs:element name="CaseId" type="xs:string"/>
    </xs:sequence>
  </xs:complexType>
  <xs:element name="Case" type="ext:CaseType" xmlns:ext="urn:example:niem:ext:1.0"/>
</xs:schema>"#
    )
}

#[test]
fn validates_ctas_30_and_60_and_rejects_mixed_and_dtd() {
    let valid60 = sample_niem60_schema();
    let res60 = NiemConformanceTargetValidator::validate_schema(
        valid60.as_bytes(),
        NiemVersion::Niem60,
        64,
        "ext.xsd",
    );
    assert!(res60.is_valid, "{res60:?}");
    assert_eq!(res60.version, NiemVersion::Niem60);
    assert_eq!(res60.conformance_targets, vec![CTAS_TARGET_EXT_60]);

    let valid52 = format!(
        r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
    xmlns:ct="{CTAS_30_NAMESPACE}"
    targetNamespace="urn:example:niem:52:1.0"
    elementFormDefault="qualified"
    ct:conformanceTargets="{CTAS_TARGET_EXT_52}">
  <xs:complexType name="AlertType">
    <xs:sequence>
      <xs:element name="Id" type="xs:string"/>
    </xs:sequence>
  </xs:complexType>
</xs:schema>"#
    );
    let res52 = NiemConformanceTargetValidator::validate_schema(
        valid52.as_bytes(),
        NiemVersion::Unknown,
        64,
        "ext52.xsd",
    );
    assert!(res52.is_valid, "{res52:?}");
    assert_eq!(res52.version, NiemVersion::Niem52);

    // Mixed CTAS 3.0 + 6.0 attributes must fail closed with NIEM-CTAS-MIXED.
    let mixed = format!(
        r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
    xmlns:ct3="{CTAS_30_NAMESPACE}"
    xmlns:ct6="{CTAS_60_NAMESPACE}"
    targetNamespace="urn:example:mixed"
    elementFormDefault="qualified"
    ct3:conformanceTargets="{CTAS_TARGET_EXT_52}"
    ct6:conformanceTargets="{CTAS_TARGET_REF_60}"/>"#
    );
    let res_mixed = NiemConformanceTargetValidator::validate_schema(
        mixed.as_bytes(),
        NiemVersion::Unknown,
        64,
        "mixed.xsd",
    );
    assert!(!res_mixed.is_valid);
    assert!(
        res_mixed
            .diagnostics
            .iter()
            .any(|d| d.code == "NIEM-CTAS-MIXED"),
        "{res_mixed:?}"
    );

    // DTD declarations must be rejected.
    let dtd = b"<!DOCTYPE schema><xs:schema xmlns:xs='http://www.w3.org/2001/XMLSchema'/>";
    let res_dtd =
        NiemConformanceTargetValidator::validate_schema(dtd, NiemVersion::Unknown, 64, "dtd.xsd");
    assert!(!res_dtd.is_valid);
    assert!(
        res_dtd
            .diagnostics
            .iter()
            .any(|d| d.code == "NIEM-DTD-PROHIBITED")
    );
}

#[test]
fn reads_iepd_zip_compiles_offline_schema_and_validates_instance() {
    let mut writer = match XmlZipPackageWriter::new(XmlZipPackageLimits::default()) {
        Ok(w) => w,
        Err(e) => {
            assert!(e.to_string().is_empty(), "writer init failed: {e}");
            return;
        }
    };
    let catalog = br#"<catalog xmlns="urn:oasis:names:tc:entity:xmlns:xml:catalog">
  <uri name="urn:example:niem:base:1.0" uri="xsd/base.xsd"/>
</catalog>"#;
    let base_xsd = format!(
        r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
    xmlns:ct="{CTAS_60_NAMESPACE}"
    targetNamespace="urn:example:niem:base:1.0"
    elementFormDefault="qualified"
    ct:conformanceTargets="{CTAS_TARGET_REF_60}">
  <xs:simpleType name="CodeSimpleType">
    <xs:restriction base="xs:string">
      <xs:enumeration value="OPEN"/>
      <xs:enumeration value="CLOSED"/>
    </xs:restriction>
  </xs:simpleType>
</xs:schema>"#
    );
    let ext_xsd = format!(
        r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
    xmlns:ct="{CTAS_60_NAMESPACE}"
    xmlns:b="urn:example:niem:base:1.0"
    xmlns:e="urn:example:niem:ext:1.0"
    targetNamespace="urn:example:niem:ext:1.0"
    elementFormDefault="qualified"
    ct:conformanceTargets="{CTAS_TARGET_EXT_60}">
  <xs:import namespace="urn:example:niem:base:1.0" schemaLocation="urn:example:niem:base:1.0"/>
  <xs:complexType name="CaseType">
    <xs:sequence>
      <xs:element name="Status" type="b:CodeSimpleType"/>
    </xs:sequence>
  </xs:complexType>
  <xs:element name="Case" type="e:CaseType"/>
</xs:schema>"#
    );
    let good_xml =
        br#"<e:Case xmlns:e="urn:example:niem:ext:1.0"><e:Status>OPEN</e:Status></e:Case>"#;
    let bad_xml =
        br#"<e:Case xmlns:e="urn:example:niem:ext:1.0"><e:Status>BOGUS</e:Status></e:Case>"#;

    assert!(writer.write_entry("xml-catalog.xml", catalog, true).is_ok());
    assert!(
        writer
            .write_entry("xsd/base.xsd", base_xsd.as_bytes(), true)
            .is_ok()
    );
    assert!(
        writer
            .write_entry("xsd/ext.xsd", ext_xsd.as_bytes(), true)
            .is_ok()
    );
    assert!(
        writer
            .write_entry("samples/case.xml", good_xml, true)
            .is_ok()
    );

    let fin = writer.finish();
    assert!(fin.is_ok(), "zip finish failed: {fin:?}");
    let Ok(zip_buf) = fin else { return };

    let loaded = NiemIepdReader::read_from_zip(zip_buf.as_slice(), &NiemIepdOptions::default());
    assert!(loaded.is_ok(), "read_from_zip failed: {loaded:?}");
    let Ok(pkg) = loaded else { return };
    assert_eq!(pkg.version(), NiemVersion::Niem60);
    assert_eq!(pkg.schema_paths(), &["xsd/base.xsd", "xsd/ext.xsd"]);
    assert_eq!(pkg.sample_paths(), &["samples/case.xml"]);
    assert!(pkg.validate_all_schemas(NiemVersion::Niem60).is_valid);

    let ok_val = pkg.validate_instance(
        "xsd/ext.xsd",
        good_xml,
        &XmlSchemaValidationOptions::default(),
    );
    assert!(ok_val.is_ok(), "{ok_val:?}");
    if let Ok(r) = ok_val {
        assert!(r.is_valid(), "{r:?}");
    }

    let bad_val = pkg.validate_instance(
        "xsd/ext.xsd",
        bad_xml,
        &XmlSchemaValidationOptions::default(),
    );
    assert!(bad_val.is_ok());
    if let Ok(r) = bad_val {
        assert!(!r.is_valid());
    }
}

#[cfg(unix)]
#[test]
fn reads_iepd_directory_and_rejects_symlinks() {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use corexml_niem::NiemError;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
    let temp = base.join(format!("corexml_niem_test_{nanos}"));
    let xsd_dir = temp.join("xsd");
    if fs::create_dir_all(&xsd_dir).is_err() {
        return;
    }

    let ext = sample_niem60_schema();
    let _ = fs::write(xsd_dir.join("ext.xsd"), ext.as_bytes());
    let loaded = NiemIepdReader::read_from_directory(&temp, &NiemIepdOptions::default());
    assert!(loaded.is_ok(), "{loaded:?}");
    if let Ok(pkg) = loaded {
        assert_eq!(pkg.version(), NiemVersion::Niem60);
        assert!(pkg.try_read_resource("xsd/ext.xsd").is_some());
    }

    let link_path = xsd_dir.join("evil.xsd");
    if std::os::unix::fs::symlink("/etc/hosts", &link_path).is_ok() {
        let rejected = NiemIepdReader::read_from_directory(&temp, &NiemIepdOptions::default());
        assert!(
            matches!(rejected, Err(NiemError::PathViolation(_))),
            "{rejected:?}"
        );
    }

    let _ = fs::remove_dir_all(&temp);
}
