//! Integration tests for `corexml-geo-metadata`.

use corexml_catalogs::{CatalogRestrictedResolver, XmlCatalog, XmlCatalogOptions};
use corexml_core::ScrubbedBuf;
use corexml_geo_metadata::{
    Iso19115FailureKind, Iso19115MetadataReader, Iso19115MetadataValidator, Iso19115Profile,
    Iso19115ValidationOptions, MDB_2023, MDB_2023_20, MDB_LEGACY_10, detect_profile,
};
use corexml_schema::CatalogSchemaResolver;

const VALID_2023_MDB10: &str = r#"<mdb:MD_Metadata
  xmlns:mdb="https://schemas.isotc211.org/19115/-3/mdb/1.0"
  xmlns:mri="https://schemas.isotc211.org/19115/-3/mri/1.0"
  xmlns:cit="https://schemas.isotc211.org/19115/-3/cit/2.0"
  xmlns:mcc="https://schemas.isotc211.org/19115/-3/mcc/1.0"
  xmlns:gco="https://schemas.isotc211.org/19115/-3/gco/1.0"
  xmlns:gex="https://schemas.isotc211.org/19115/-3/gex/1.0"
  xmlns:mrs="https://schemas.isotc211.org/19115/-3/mrs/1.0">
  <mdb:metadataIdentifier>
    <mcc:MD_Identifier>
      <mcc:code><gco:CharacterString>urn:uuid:12345678-1234-4234-8234-1234567890ab</gco:CharacterString></mcc:code>
    </mcc:MD_Identifier>
  </mdb:metadataIdentifier>
  <mdb:defaultLocale>
    <cit:PT_Locale>
      <cit:language><cit:LanguageCode codeListValue="eng"/></cit:language>
    </cit:PT_Locale>
  </mdb:defaultLocale>
  <mdb:contact>
    <cit:CI_Responsibility>
      <cit:party>
        <cit:CI_Organisation>
          <cit:name><gco:CharacterString>Acme Geospatial Agency</gco:CharacterString></cit:name>
        </cit:CI_Organisation>
      </cit:party>
    </cit:CI_Responsibility>
  </mdb:contact>
  <mdb:dateInfo>
    <cit:CI_Date>
      <cit:date><gco:Date>2026-05-01</gco:Date></cit:date>
    </cit:CI_Date>
  </mdb:dateInfo>
  <mdb:referenceSystemInfo>
    <mrs:MD_ReferenceSystem>
      <mrs:referenceSystemIdentifier>
        <mcc:MD_Identifier>
          <mcc:code><gco:CharacterString>EPSG:4326</gco:CharacterString></mcc:code>
        </mcc:MD_Identifier>
      </mrs:referenceSystemIdentifier>
    </mrs:MD_ReferenceSystem>
  </mdb:referenceSystemInfo>
  <mdb:identificationInfo>
    <mri:MD_DataIdentification>
      <mri:citation>
        <cit:CI_Citation>
          <cit:title><gco:CharacterString>Coastal Elevation DEM</gco:CharacterString></cit:title>
        </cit:CI_Citation>
      </mri:citation>
      <mri:abstract><gco:CharacterString>High-resolution elevation grid.</gco:CharacterString></mri:abstract>
      <mri:descriptiveKeywords>
        <mri:MD_Keywords>
          <mri:keyword><gco:CharacterString>elevation</gco:CharacterString></mri:keyword>
          <mri:keyword><gco:CharacterString>lidar</gco:CharacterString></mri:keyword>
        </mri:MD_Keywords>
      </mri:descriptiveKeywords>
      <mri:extent>
        <gex:EX_Extent>
          <gex:geographicElement>
            <gex:EX_GeographicBoundingBox>
              <gex:westBoundLongitude><gco:Decimal>-123.5</gco:Decimal></gex:westBoundLongitude>
              <gex:eastBoundLongitude><gco:Decimal>-121.0</gco:Decimal></gex:eastBoundLongitude>
              <gex:southBoundLatitude><gco:Decimal>36.5</gco:Decimal></gex:southBoundLatitude>
              <gex:northBoundLatitude><gco:Decimal>38.2</gco:Decimal></gex:northBoundLatitude>
            </gex:EX_GeographicBoundingBox>
          </gex:geographicElement>
        </gex:EX_Extent>
      </mri:extent>
    </mri:MD_DataIdentification>
  </mdb:identificationInfo>
</mdb:MD_Metadata>"#;

const VALID_GMD: &str = r#"<gmd:MD_Metadata
  xmlns:gmd="http://www.isotc211.org/2005/gmd"
  xmlns:gco="http://www.isotc211.org/2005/gco">
  <gmd:fileIdentifier><gco:CharacterString>id-gmd-001</gco:CharacterString></gmd:fileIdentifier>
  <gmd:language><gmd:LanguageCode codeListValue="eng"/></gmd:language>
  <gmd:contact>
    <gmd:CI_ResponsibleParty>
      <gmd:organisationName><gco:CharacterString>Legacy Agency</gco:CharacterString></gmd:organisationName>
    </gmd:CI_ResponsibleParty>
  </gmd:contact>
  <gmd:dateStamp><gco:DateTime>2026-05-01T12:00:00Z</gco:DateTime></gmd:dateStamp>
  <gmd:identificationInfo>
    <gmd:MD_DataIdentification>
      <gmd:citation>
        <gmd:CI_Citation>
          <gmd:title><gco:CharacterString>Legacy Parcels</gco:CharacterString></gmd:title>
        </gmd:CI_Citation>
      </gmd:citation>
      <gmd:abstract><gco:CharacterString>Historical parcel dataset.</gco:CharacterString></gmd:abstract>
      <gmd:extent>
        <gmd:EX_Extent>
          <gmd:geographicElement>
            <gmd:EX_GeographicBoundingBox>
              <gmd:westBoundLongitude><gco:Decimal>-10.0</gco:Decimal></gmd:westBoundLongitude>
              <gmd:eastBoundLongitude><gco:Decimal>10.0</gco:Decimal></gmd:eastBoundLongitude>
              <gmd:southBoundLatitude><gco:Decimal>40.0</gco:Decimal></gmd:southBoundLatitude>
              <gmd:northBoundLatitude><gco:Decimal>50.0</gco:Decimal></gmd:northBoundLatitude>
            </gmd:EX_GeographicBoundingBox>
          </gmd:geographicElement>
        </gmd:EX_Extent>
      </gmd:extent>
    </gmd:MD_DataIdentification>
  </gmd:identificationInfo>
</gmd:MD_Metadata>"#;

#[test]
fn detects_all_iso_profiles_and_validates_2023_mdb10() {
    assert_eq!(
        detect_profile(Some(MDB_2023)),
        Iso19115Profile::Iso19115Part3Edition2023
    );
    assert_eq!(
        detect_profile(Some(MDB_2023_20)),
        Iso19115Profile::Iso19115Part3Edition2023
    );
    assert_eq!(
        detect_profile(Some(MDB_LEGACY_10)),
        Iso19115Profile::Iso19115Part3Legacy
    );
    assert_eq!(detect_profile(Some("urn:other")), Iso19115Profile::Unknown);

    let mut opts = Iso19115ValidationOptions::standard();
    opts.require_reference_system = true;
    let res = Iso19115MetadataValidator::validate_utf8(VALID_2023_MDB10.as_bytes(), &opts);
    assert!(res.is_ok(), "unexpected error: {res:?}");
    let Ok(result) = res else {
        return;
    };
    assert!(
        result.is_valid(),
        "issues={:?} sch={:?}",
        result.issues,
        result.schematron_report
    );
    assert_eq!(result.profile(), Iso19115Profile::Iso19115Part3Edition2023);
    assert_eq!(result.record.language.as_deref(), Some("eng"));
    assert_eq!(result.record.keywords.len(), 2);
    assert_eq!(
        result.record.reference_system_code.as_deref(),
        Some("EPSG:4326")
    );
}

#[test]
fn validates_gmd_and_rejects_inverted_bounding_box_and_missing_crs() {
    let opts = Iso19115ValidationOptions::standard();
    let ok_res = Iso19115MetadataValidator::validate_utf8(VALID_GMD.as_bytes(), &opts);
    assert!(ok_res.is_ok());
    if let Ok(r) = ok_res {
        assert!(
            r.is_valid(),
            "issues={:?} sch={:?}",
            r.issues,
            r.schematron_report
        );
        assert_eq!(r.profile(), Iso19115Profile::Iso19139Gmd);
    }

    let inverted = VALID_GMD.replace(
        "<gmd:southBoundLatitude><gco:Decimal>40.0</gco:Decimal></gmd:southBoundLatitude>\n              <gmd:northBoundLatitude><gco:Decimal>50.0</gco:Decimal></gmd:northBoundLatitude>",
        "<gmd:southBoundLatitude><gco:Decimal>60.0</gco:Decimal></gmd:southBoundLatitude>\n              <gmd:northBoundLatitude><gco:Decimal>50.0</gco:Decimal></gmd:northBoundLatitude>",
    );
    let bad_res = Iso19115MetadataValidator::validate_utf8(inverted.as_bytes(), &opts);
    assert!(bad_res.is_ok());
    if let Ok(r) = bad_res {
        assert!(!r.is_valid());
        assert!(r.issues.iter().any(|i| i.code == "ISO19115_INVALID_BBOX"));
        assert!(
            r.schematron_report
                .as_ref()
                .is_some_and(|rep| !rep.is_valid)
        );
    }

    let require_crs = Iso19115ValidationOptions {
        require_reference_system: true,
        ..Iso19115ValidationOptions::standard()
    };
    let crs_res = Iso19115MetadataValidator::validate_utf8(VALID_GMD.as_bytes(), &require_crs);
    assert!(crs_res.is_ok());
    if let Ok(r) = crs_res {
        assert!(!r.is_valid());
        assert!(r.issues.iter().any(|i| i.code == "ISO19115_MISSING_CRS"));
    }
}

#[test]
fn validates_against_offline_catalog_xsd_and_rejects_dtd() {
    let catalog_xml = br#"<catalog xmlns="urn:oasis:names:tc:entity:xmlns:xml:catalog">
        <uri name="http://example.invalid/common.xsd" uri="common.xsd"/>
    </catalog>"#;
    let common_xsd = br#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
        targetNamespace="http://www.isotc211.org/2005/gco"
        elementFormDefault="qualified">
        <xs:element name="CharacterString" type="xs:string"/>
        <xs:element name="DateTime" type="xs:string"/>
        <xs:element name="Decimal" type="xs:decimal"/>
    </xs:schema>"#;
    let root_xsd = r#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema"
        targetNamespace="http://www.isotc211.org/2005/gmd"
        elementFormDefault="qualified">
        <xs:import namespace="http://www.isotc211.org/2005/gco" schemaLocation="http://example.invalid/common.xsd"/>
        <xs:element name="MD_Metadata">
          <xs:complexType>
            <xs:sequence>
              <xs:any processContents="lax" minOccurs="0" maxOccurs="unbounded"/>
            </xs:sequence>
          </xs:complexType>
        </xs:element>
    </xs:schema>"#;

    let cat_opts = XmlCatalogOptions::default();
    let catalog = XmlCatalog::parse(catalog_xml, &cat_opts, Some("urn:test:catalog.xml"));
    assert!(catalog.is_ok());
    let Ok(catalog) = catalog else {
        return;
    };
    let restricted = CatalogRestrictedResolver::from_provider(
        catalog,
        move |uri| {
            if uri == "common.xsd" {
                let mut buf = ScrubbedBuf::with_capacity(common_xsd.len());
                buf.extend_from_slice(common_xsd);
                Some(buf)
            } else {
                None
            }
        },
        cat_opts,
    );
    let schema_resolver = CatalogSchemaResolver::new(&restricted);
    let opts = Iso19115ValidationOptions {
        root_schema_xml: Some(root_xsd),
        root_schema_target_namespace: Some("http://www.isotc211.org/2005/gmd"),
        catalog_schema_resolver: Some(&schema_resolver),
        run_inspire_schematron: true,
        ..Iso19115ValidationOptions::default()
    };
    let res = Iso19115MetadataValidator::validate_utf8(VALID_GMD.as_bytes(), &opts);
    assert!(res.is_ok(), "unexpected error: {res:?}");
    if let Ok(r) = res {
        assert!(r.is_valid(), "schema={:?}", r.schema_result);
        assert!(r.schema_result.as_ref().is_some_and(|s| s.is_valid()));
    }

    let dtd_xml = br#"<!DOCTYPE mdb:MD_Metadata [<!ENTITY x "y">]><mdb:MD_Metadata xmlns:mdb="https://schemas.isotc211.org/19115/-3/mdb/1.0"/>"#;
    let dtd_err = Iso19115MetadataReader::read_utf8(dtd_xml);
    assert_eq!(
        dtd_err.err().map(|e| e.kind),
        Some(Iso19115FailureKind::InvalidXml)
    );
}
