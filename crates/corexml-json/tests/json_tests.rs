//! Integration and security tests for `corexml-json` (convention, schema, and FHIR R4 Directory).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_json::{
    JsonScalarKind, XmlJsonElementRule, XmlJsonErrorKind, XmlJsonFieldRule, XmlJsonSchema,
    XmlJsonTranscodeOptions, fhir_json_to_xml, fhir_xml_to_json, json_to_xml,
    json_to_xml_with_schema, parse_json, xml_to_json, xml_to_json_with_schema,
};

#[test]
fn convention_xml_json_round_trip_and_custom_markers() {
    let xml =
        br#"<Order id="42" status="open"><Item>apple</Item><Item>pear</Item><Empty/></Order>"#;
    let opts = XmlJsonTranscodeOptions::default();
    let json = xml_to_json(xml, &opts).unwrap();
    let json_str = std::str::from_utf8(json.as_slice()).unwrap();
    assert!(json_str.contains("\"@id\":\"42\""), "{json_str}");
    assert!(
        json_str.contains("\"Item\":[\"apple\",\"pear\"]"),
        "{json_str}"
    );

    let xml2 = json_to_xml(json.as_slice(), &opts).unwrap();
    let json2 = xml_to_json(xml2.as_slice(), &opts).unwrap();
    assert_eq!(json.as_slice(), json2.as_slice());

    let custom = XmlJsonTranscodeOptions {
        attribute_prefix: "$".to_owned(),
        text_key: "#val".to_owned(),
        ..XmlJsonTranscodeOptions::default()
    };
    let cjson = xml_to_json(br#"<Code sys="L">123</Code>"#, &custom).unwrap();
    let cs = std::str::from_utf8(cjson.as_slice()).unwrap();
    assert!(cs.contains("\"$sys\":\"L\""), "{cs}");
    assert!(cs.contains("\"#val\":\"123\""), "{cs}");
}

#[test]
fn schema_profile_emits_typed_scalars_forced_arrays_and_rejects_bad_types() {
    let mut schema = XmlJsonSchema::new();
    schema.add_element(XmlJsonElementRule {
        name: "Metric".to_owned(),
        scalar: None,
        attributes: vec![XmlJsonFieldRule {
            name: "active".to_owned(),
            kind: JsonScalarKind::Boolean,
            repeats: false,
            is_attribute: true,
        }],
        children: vec![
            XmlJsonFieldRule {
                name: "count".to_owned(),
                kind: JsonScalarKind::Integer,
                repeats: false,
                is_attribute: false,
            },
            XmlJsonFieldRule {
                name: "weight".to_owned(),
                kind: JsonScalarKind::Decimal,
                repeats: false,
                is_attribute: false,
            },
            XmlJsonFieldRule {
                name: "tag".to_owned(),
                kind: JsonScalarKind::String,
                repeats: true,
                is_attribute: false,
            },
        ],
    });

    let opts = XmlJsonTranscodeOptions::default();
    let xml = br#"<Metric active="true"><count>7</count><weight>12.500</weight><tag>only-one</tag></Metric>"#;
    let json = xml_to_json_with_schema(xml, &schema, &opts).unwrap();
    let js = std::str::from_utf8(json.as_slice()).unwrap();
    assert!(js.contains("\"@active\":true"), "{js}");
    assert!(js.contains("\"count\":7"), "{js}");
    assert!(js.contains("\"weight\":12.500"), "{js}");
    assert!(js.contains("\"tag\":[\"only-one\"]"), "{js}");

    let round_xml = json_to_xml_with_schema(json.as_slice(), &schema, &opts).unwrap();
    let round_json = xml_to_json_with_schema(round_xml.as_slice(), &schema, &opts).unwrap();
    assert_eq!(json.as_slice(), round_json.as_slice());

    // Invalid boolean rejected.
    let bad_bool = br#"<Metric active="yes"><count>1</count></Metric>"#;
    assert_eq!(
        xml_to_json_with_schema(bad_bool, &schema, &opts)
            .unwrap_err()
            .kind,
        XmlJsonErrorKind::SchemaViolation
    );
}

#[test]
fn fhir_r4_directory_bundle_round_trips_decimals_extensions_narrative_and_shadow() {
    let fhir_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<Bundle xmlns="http://hl7.org/fhir">
  <id value="b-1"/>
  <type value="transaction"/>
  <total value="1"/>
  <entry>
    <fullUrl value="https://dir.test/r4/Organization/org-1"/>
    <resource>
      <Organization>
        <id value="org-1"/>
        <text>
          <status value="generated"/>
          <div xmlns="http://www.w3.org/1999/xhtml"><p>Alpha QHIN</p></div>
        </text>
        <extension url="https://sequoiaproject.org/fhir/sphd/StructureDefinition/PurposesOfUse">
          <valueCoding>
            <system value="https://sequoiaproject.org/fhir/sphd/CodeSystem/RCE-Purpose"/>
            <code value="T-TREAT"/>
          </valueCoding>
        </extension>
        <extension url="https://sequoiaproject.org/fhir/sphd/StructureDefinition/FeinExempt">
          <valueBoolean value="true"/>
        </extension>
        <active id="act-id" value="true">
          <extension url="http://example.org/ext">
            <valueString value="verified"/>
          </extension>
        </active>
        <name value="Alpha QHIN"/>
      </Organization>
    </resource>
    <request>
      <method value="PUT"/>
      <url value="Organization/org-1"/>
    </request>
    <response>
      <status value="200 OK"/>
      <outcome>
        <OperationOutcome>
          <issue>
            <severity value="information"/>
            <code value="informational"/>
            <diagnostics value="ok"/>
          </issue>
        </OperationOutcome>
      </outcome>
    </response>
  </entry>
  <entry>
    <resource>
      <Location>
        <id value="loc-1"/>
        <status value="active"/>
        <position>
          <longitude value="-71.058900"/>
          <latitude value="42.360100"/>
        </position>
      </Location>
    </resource>
  </entry>
  <entry>
    <resource>
      <Endpoint>
        <id value="ep-1"/>
        <status value="active"/>
        <connectionType><code value="ihe-xca"/></connectionType>
        <payloadType><coding><code value="urn:ihe:iti:xca:2009"/></coding></payloadType>
        <address value="https://qhin.example/iti38"/>
      </Endpoint>
    </resource>
  </entry>
  <entry>
    <resource>
      <OrganizationAffiliation>
        <id value="aff-1"/>
        <active value="true"/>
        <organization><reference value="Organization/org-1"/></organization>
        <endpoint><reference value="Endpoint/ep-1"/></endpoint>
      </OrganizationAffiliation>
    </resource>
  </entry>
</Bundle>"#;

    let opts = XmlJsonTranscodeOptions::default();
    let json = fhir_xml_to_json(fhir_xml.as_bytes(), &opts).unwrap();
    let js = std::str::from_utf8(json.as_slice()).unwrap();
    assert!(js.contains("\"resourceType\":\"Bundle\""), "{js}");
    assert!(
        js.contains("\"latitude\":42.360100"),
        "precision lost: {js}"
    );
    assert!(
        js.contains("\"longitude\":-71.058900"),
        "precision lost: {js}"
    );
    assert!(js.contains("\"_active\":{\"id\":\"act-id\""), "{js}");
    assert!(js.contains("<p>Alpha QHIN</p>"), "{js}");

    let xml2 = fhir_json_to_xml(json.as_slice(), &opts).unwrap();
    let json2 = fhir_xml_to_json(xml2.as_slice(), &opts).unwrap();
    assert_eq!(json.as_slice(), json2.as_slice());

    // Parameters resource round-trip.
    let params_xml = br#"<Parameters xmlns="http://hl7.org/fhir"><parameter><name value="n"/><valueInteger value="42"/></parameter></Parameters>"#;
    let pjson = fhir_xml_to_json(params_xml, &opts).unwrap();
    let pxml = fhir_json_to_xml(pjson.as_slice(), &opts).unwrap();
    assert_eq!(
        pjson.as_slice(),
        fhir_xml_to_json(pxml.as_slice(), &opts).unwrap().as_slice()
    );
}

#[test]
fn rejects_dtd_pi_nul_nonfinite_surrogates_duplicates_overlong_ncr_and_quotas() {
    let opts = XmlJsonTranscodeOptions::default();

    // DTD & PI rejected in XML.
    assert_eq!(
        xml_to_json(b"<!DOCTYPE a><a/>", &opts).unwrap_err().kind,
        XmlJsonErrorKind::DtdProhibited
    );
    assert_eq!(
        fhir_xml_to_json(
            br#"<!DOCTYPE Bundle><Bundle xmlns="http://hl7.org/fhir"><type value="searchset"/></Bundle>"#,
            &opts
        )
        .unwrap_err()
        .kind,
        XmlJsonErrorKind::DtdProhibited
    );
    assert_eq!(
        fhir_xml_to_json(
            br#"<?pi x?><Bundle xmlns="http://hl7.org/fhir"><type value="searchset"/></Bundle>"#,
            &opts
        )
        .unwrap_err()
        .kind,
        XmlJsonErrorKind::ProcessingInstructionProhibited
    );

    // Overlong NCR rejected.
    assert!(
        fhir_xml_to_json(
            br#"<Bundle xmlns="http://hl7.org/fhir"><type value="&#00000000000065;"/></Bundle>"#,
            &opts
        )
        .is_err()
    );

    // Wrong FHIR namespace rejected.
    assert_eq!(
        fhir_xml_to_json(
            br#"<Bundle xmlns="urn:evil"><type value="searchset"/></Bundle>"#,
            &opts
        )
        .unwrap_err()
        .kind,
        XmlJsonErrorKind::FhirViolation
    );

    // Empty primitive and invalid extension rejected.
    assert_eq!(
        fhir_xml_to_json(
            br#"<Bundle xmlns="http://hl7.org/fhir"><type/></Bundle>"#,
            &opts
        )
        .unwrap_err()
        .kind,
        XmlJsonErrorKind::FhirViolation
    );
    assert_eq!(
        fhir_xml_to_json(
            br#"<Organization xmlns="http://hl7.org/fhir"><extension url="urn:x"/></Organization>"#,
            &opts
        )
        .unwrap_err()
        .kind,
        XmlJsonErrorKind::FhirViolation
    );

    // NUL smuggling in XML and JSON rejected.
    assert!(xml_to_json(b"<a>\0</a>", &opts).is_err());
    assert_eq!(
        parse_json(br#"{"a":"x\u0000y"}"#, &opts).unwrap_err().kind,
        XmlJsonErrorKind::NulSmuggling
    );

    // NaN / Infinity / -Infinity rejected.
    for bad in [
        br#"{"a":NaN}"#.as_slice(),
        br#"{"a":Infinity}"#,
        br#"{"a":-Infinity}"#,
    ] {
        assert_eq!(
            parse_json(bad, &opts).unwrap_err().kind,
            XmlJsonErrorKind::NonFiniteNumber
        );
    }

    // Lone UTF-16 surrogate rejected.
    assert_eq!(
        parse_json(br#"{"a":"\uD800"}"#, &opts).unwrap_err().kind,
        XmlJsonErrorKind::IllegalCharacter
    );

    // Duplicate JSON object key rejected.
    assert_eq!(
        parse_json(br#"{"a":1,"a":2}"#, &opts).unwrap_err().kind,
        XmlJsonErrorKind::DuplicateKey
    );

    // Depth, element, document, and token quotas enforced.
    let deep = format!("{}{}", "<a>".repeat(8), "</a>".repeat(8));
    let tiny_depth = XmlJsonTranscodeOptions {
        max_depth: 3,
        ..XmlJsonTranscodeOptions::default()
    };
    assert_eq!(
        xml_to_json(deep.as_bytes(), &tiny_depth).unwrap_err().kind,
        XmlJsonErrorKind::LimitExceeded
    );

    let tiny_elems = XmlJsonTranscodeOptions {
        max_elements: 2,
        ..XmlJsonTranscodeOptions::default()
    };
    assert_eq!(
        xml_to_json(b"<a><b/><c/></a>", &tiny_elems)
            .unwrap_err()
            .kind,
        XmlJsonErrorKind::LimitExceeded
    );

    let tiny_tok = XmlJsonTranscodeOptions {
        max_token_bytes: 3,
        ..XmlJsonTranscodeOptions::default()
    };
    assert_eq!(
        parse_json(br#"{"a":"1234"}"#, &tiny_tok).unwrap_err().kind,
        XmlJsonErrorKind::LimitExceeded
    );
}
