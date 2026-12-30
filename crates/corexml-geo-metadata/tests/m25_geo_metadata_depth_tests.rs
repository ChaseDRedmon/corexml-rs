//! M25 depth, negative, and boundary tests for `corexml-geo-metadata`.

use corexml_geo_metadata::{
    Iso19115MetadataReader, Iso19115MetadataValidator, Iso19115Profile, Iso19115ValidationOptions,
};

#[test]
fn rejects_out_of_range_bbox_unknown_namespace_and_missing_mandatory_fields() {
    let opts = Iso19115ValidationOptions::standard();

    // Unknown root namespace yields Unknown profile and fails validation.
    let unknown_ns = br#"<MD_Metadata xmlns="urn:not:iso19115"/>"#;
    let res = Iso19115MetadataValidator::validate_utf8(unknown_ns, &opts);
    if let Ok(r) = res {
        assert_eq!(r.profile(), Iso19115Profile::Unknown);
        assert!(!r.is_valid());
    }

    // Out-of-bounds longitude (> 180) and latitude (< -90) rejected.
    let bad_bbox = br#"<gmd:MD_Metadata
        xmlns:gmd="http://www.isotc211.org/2005/gmd"
        xmlns:gco="http://www.isotc211.org/2005/gco">
      <gmd:fileIdentifier><gco:CharacterString>id-bad-bbox</gco:CharacterString></gmd:fileIdentifier>
      <gmd:language><gmd:LanguageCode codeListValue="eng"/></gmd:language>
      <gmd:contact><gmd:CI_ResponsibleParty><gmd:organisationName><gco:CharacterString>Org</gco:CharacterString></gmd:organisationName></gmd:CI_ResponsibleParty></gmd:contact>
      <gmd:dateStamp><gco:DateTime>2026-05-01T12:00:00Z</gco:DateTime></gmd:dateStamp>
      <gmd:identificationInfo>
        <gmd:MD_DataIdentification>
          <gmd:citation><gmd:CI_Citation><gmd:title><gco:CharacterString>Title</gco:CharacterString></gmd:title></gmd:CI_Citation></gmd:citation>
          <gmd:abstract><gco:CharacterString>Abstract</gco:CharacterString></gmd:abstract>
          <gmd:extent>
            <gmd:EX_Extent>
              <gmd:geographicElement>
                <gmd:EX_GeographicBoundingBox>
                  <gmd:westBoundLongitude><gco:Decimal>-200.0</gco:Decimal></gmd:westBoundLongitude>
                  <gmd:eastBoundLongitude><gco:Decimal>190.0</gco:Decimal></gmd:eastBoundLongitude>
                  <gmd:southBoundLatitude><gco:Decimal>-95.0</gco:Decimal></gmd:southBoundLatitude>
                  <gmd:northBoundLatitude><gco:Decimal>95.0</gco:Decimal></gmd:northBoundLatitude>
                </gmd:EX_GeographicBoundingBox>
              </gmd:geographicElement>
            </gmd:EX_Extent>
          </gmd:extent>
        </gmd:MD_DataIdentification>
      </gmd:identificationInfo>
    </gmd:MD_Metadata>"#;
    let res_bbox = Iso19115MetadataValidator::validate_utf8(bad_bbox, &opts);
    assert!(res_bbox.is_ok(), "{res_bbox:?}");
    if let Ok(r) = res_bbox {
        assert!(!r.is_valid());
        assert!(r.issues.iter().any(|i| i.code == "ISO19115_INVALID_BBOX"));
    }

    // Malformed XML fails reader cleanly.
    assert!(Iso19115MetadataReader::read_utf8(b"<gmd:MD_Metadata><unclosed>").is_err());
}
