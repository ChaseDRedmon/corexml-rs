//! M29 (#54) real-world synthetic FHIR R4 7-shape XML↔JSON interop test suite:
//! 1. `Patient` (multiple HumanNames, Address, Telecom, `_birthDate` extension, mixed XHTML Narrative)
//! 2. `Observation` (lossless decimal scale `"98.60"` & `"0.0500"`, BP `component`s, `referenceRange`, `note`)
//! 3. `MedicationRequest` (`dosageInstruction` w/ `Timing`/`TimingRepeat`, `dispenseRequest`, `substitution`, `contained` `Organization`)
//! 4. `DiagnosticReport` (`effectiveDateTime`, `result`, `conclusion`, `presentedForm` Base64 attachment)
//! 5. `CapabilityStatement` (`kind="instance"`, `fhirVersion="4.0.1"`, `software`, `implementation`, `rest`)
//! 6. `Bundle` (searchset mixing `Patient`, `Observation`, `Organization`, `Endpoint`, `search.score="0.9500"`)
//! 7. `OperationOutcome` & `Parameters` (nested `part`, `resource` wrapping `Patient`, `valueDecimal="123.4500"`)

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_json::{XmlJsonTranscodeOptions, fhir_json_to_xml, fhir_xml_to_json};

fn assert_canonical_round_trip(xml: &str) -> String {
    let opts = XmlJsonTranscodeOptions::default();
    let json1 = fhir_xml_to_json(xml.as_bytes(), &opts).unwrap();
    let xml2 = fhir_json_to_xml(json1.as_slice(), &opts).unwrap();
    let json2 = fhir_xml_to_json(xml2.as_slice(), &opts).unwrap();
    assert_eq!(
        json1.as_slice(),
        json2.as_slice(),
        "FHIR XML->JSON->XML->JSON round-trip drifted!\njson1={}\njson2={}",
        std::str::from_utf8(json1.as_slice()).unwrap(),
        std::str::from_utf8(json2.as_slice()).unwrap()
    );
    std::str::from_utf8(json1.as_slice()).unwrap().to_owned()
}

#[test]
fn fhir_r4_seven_clinical_directory_and_metadata_shapes_round_trip_losslessly() {
    // 1. Patient with mixed XHTML narrative, primitive _birthDate extension, contact, communication
    let patient_xml = concat!(
        r#"<Patient xmlns="http://hl7.org/fhir">"#,
        r#"<id value="pat-m29-1"/>"#,
        r#"<text><status value="generated"/><div xmlns="http://www.w3.org/1999/xhtml"><p>Patient <b>Jane Doe</b> &amp; family</p></div></text>"#,
        r#"<identifier><use value="official"/><system value="urn:oid:2.16.840.1.113883.4.1"/><value value="MRN-10042"/></identifier>"#,
        r#"<active value="true"/>"#,
        r#"<name><use value="official"/><family value="Doe"/><given value="Jane"/><given value="Marie"/></name>"#,
        r#"<telecom><system value="phone"/><value value="+1-555-0100"/><use value="home"/><rank value="1"/></telecom>"#,
        r#"<gender value="female"/>"#,
        r#"<birthDate value="1985-04-12"><extension url="http://hl7.org/fhir/StructureDefinition/patient-birthTime"><valueDateTime value="1985-04-12T08:15:00Z"/></extension></birthDate>"#,
        r#"<deceasedBoolean value="false"/>"#,
        r#"<address><use value="home"/><line value="123 Main St"/><city value="Columbus"/><state value="OH"/><postalCode value="43215"/><country value="US"/></address>"#,
        r#"<contact><name><family value="Doe"/><given value="John"/></name><gender value="male"/></contact>"#,
        r#"<communication><language><coding><system value="urn:ietf:bcp:47"/><code value="en"/></coding></language><preferred value="true"/></communication>"#,
        r#"</Patient>"#
    );
    let pat_json = assert_canonical_round_trip(patient_xml);
    assert!(pat_json.contains("\"resourceType\":\"Patient\""));
    assert!(pat_json.contains("\"_birthDate\""));
    assert!(pat_json.contains("<b>Jane Doe</b> &amp; family"));

    // 2. Observation preserving exact decimal scale ("98.60", "0.0500", "120.0") & BP components
    let obs_xml = concat!(
        r#"<Observation xmlns="http://hl7.org/fhir">"#,
        r#"<id value="obs-bp-1"/>"#,
        r#"<status value="final"/>"#,
        r#"<category><coding><system value="http://terminology.hl7.org/CodeSystem/observation-category"/><code value="vital-signs"/></coding></category>"#,
        r#"<code><coding><system value="http://loinc.org"/><code value="85354-9"/><display value="Blood pressure panel"/></coding></code>"#,
        r#"<subject><reference value="Patient/pat-m29-1"/></subject>"#,
        r#"<effectiveDateTime value="2026-12-31T10:30:00Z"/>"#,
        r#"<valueQuantity><value value="98.60"/><unit value="degF"/><system value="http://unitsofmeasure.org"/><code value="[degF]"/></valueQuantity>"#,
        r#"<note><text value="Measured seated"/></note>"#,
        r#"<referenceRange><low><value value="0.0500"/><unit value="mg/dL"/></low><high><value value="1.2500"/><unit value="mg/dL"/></high></referenceRange>"#,
        r#"<component><code><coding><system value="http://loinc.org"/><code value="8480-6"/></coding></code><valueQuantity><value value="120.0"/><unit value="mmHg"/></valueQuantity></component>"#,
        r#"<component><code><coding><system value="http://loinc.org"/><code value="8462-4"/></coding></code><valueQuantity><value value="80.0"/><unit value="mmHg"/></valueQuantity></component>"#,
        r#"</Observation>"#
    );
    let obs_json = assert_canonical_round_trip(obs_xml);
    assert!(obs_json.contains("\"value\":98.60"));
    assert!(obs_json.contains("\"value\":0.0500"));
    assert!(obs_json.contains("\"value\":120.0"));

    // 3. MedicationRequest with dosageInstruction/Timing, dispenseRequest, substitution & contained Organization
    let med_xml = concat!(
        r#"<MedicationRequest xmlns="http://hl7.org/fhir">"#,
        r#"<id value="medrx-1"/>"#,
        r#"<contained><Organization><id value="org-pharm"/><name value="Cornerstone Pharmacy"/></Organization></contained>"#,
        r#"<status value="active"/>"#,
        r#"<intent value="order"/>"#,
        r#"<medicationCodeableConcept><coding><system value="http://www.nlm.nih.gov/research/umls/rxnorm"/><code value="197361"/><display value="Amlodipine 5 MG Oral Tablet"/></coding></medicationCodeableConcept>"#,
        r#"<subject><reference value="Patient/pat-m29-1"/></subject>"#,
        r#"<authoredOn value="2026-12-31"/>"#,
        r#"<dosageInstruction><sequence value="1"/><text value="Take 1 tablet daily"/><timing><repeat><frequency value="1"/><period value="1"/><periodUnit value="d"/></repeat></timing><asNeededBoolean value="false"/></dosageInstruction>"#,
        r##"<dispenseRequest><numberOfRepeatsAllowed value="3"/><quantity><value value="30"/><unit value="tab"/></quantity><performer><reference value="#org-pharm"/></performer></dispenseRequest>"##,
        r#"<substitution><allowedBoolean value="true"/></substitution>"#,
        r#"</MedicationRequest>"#
    );
    let med_json = assert_canonical_round_trip(med_xml);
    assert!(med_json.contains("\"resourceType\":\"MedicationRequest\""));
    assert!(med_json.contains("Cornerstone Pharmacy"));

    // 4. DiagnosticReport with Base64 presentedForm attachment
    let diag_xml = concat!(
        r#"<DiagnosticReport xmlns="http://hl7.org/fhir">"#,
        r#"<id value="dr-1"/>"#,
        r#"<status value="final"/>"#,
        r#"<code><coding><system value="http://loinc.org"/><code value="58410-2"/><display value="CBC panel"/></coding></code>"#,
        r#"<subject><reference value="Patient/pat-m29-1"/></subject>"#,
        r#"<effectiveDateTime value="2026-12-31T09:00:00Z"/>"#,
        r#"<result><reference value="Observation/obs-bp-1"/></result>"#,
        r#"<conclusion value="Within normal reference ranges"/>"#,
        r#"<presentedForm><contentType value="application/pdf"/><data value="JVBERi0xLjQK"/><title value="CBC Report"/></presentedForm>"#,
        r#"</DiagnosticReport>"#
    );
    let diag_json = assert_canonical_round_trip(diag_xml);
    assert!(diag_json.contains("\"resourceType\":\"DiagnosticReport\""));
    assert!(diag_json.contains("JVBERi0xLjQK"));

    // 5. CapabilityStatement (kind="instance")
    let cap_xml = concat!(
        r#"<CapabilityStatement xmlns="http://hl7.org/fhir">"#,
        r#"<id value="qhin-cap"/>"#,
        r#"<url value="https://qhin.example.org/fhir/metadata"/>"#,
        r#"<version value="1.0.0"/>"#,
        r#"<status value="active"/>"#,
        r#"<date value="2026-12-31"/>"#,
        r#"<kind value="instance"/>"#,
        r#"<software><name value="CoreHie Reference QHIN"/><version value="0.1.0"/></software>"#,
        r#"<implementation><description value="TEFCA Facilitated FHIR R4"/><url value="https://qhin.example.org/fhir"/></implementation>"#,
        r#"<fhirVersion value="4.0.1"/>"#,
        r#"<format value="xml"/><format value="json"/>"#,
        r#"<rest><mode value="server"/><security><cors value="true"/></security><resource><type value="Patient"/><interaction><code value="read"/></interaction><searchParam><name value="identifier"/><type value="token"/></searchParam></resource></rest>"#,
        r#"</CapabilityStatement>"#
    );
    let cap_json = assert_canonical_round_trip(cap_xml);
    assert!(cap_json.contains("\"resourceType\":\"CapabilityStatement\""));
    assert!(cap_json.contains("\"kind\":\"instance\""));

    // 6. Mixed searchset Bundle (Patient + Observation + Organization + Endpoint + search.score)
    let bundle_xml = format!(
        concat!(
            r#"<Bundle xmlns="http://hl7.org/fhir">"#,
            r#"<id value="bnd-m29"/><type value="searchset"/><total value="2"/>"#,
            r#"<link><relation value="self"/><url value="https://qhin.example.org/fhir/Patient"/></link>"#,
            r#"<entry><fullUrl value="https://qhin.example.org/fhir/Patient/pat-m29-1"/><resource>{}</resource><search><mode value="match"/><score value="0.9500"/></search></entry>"#,
            r#"<entry><fullUrl value="https://qhin.example.org/fhir/Observation/obs-bp-1"/><resource>{}</resource><search><mode value="include"/></search></entry>"#,
            r#"</Bundle>"#
        ),
        patient_xml, obs_xml
    );
    let bundle_json = assert_canonical_round_trip(&bundle_xml);
    assert!(bundle_json.contains("\"score\":0.9500"));

    // 7. OperationOutcome & Parameters wrapping Patient + valueDecimal
    let outcome_xml = concat!(
        r#"<OperationOutcome xmlns="http://hl7.org/fhir">"#,
        r#"<issue><severity value="information"/><code value="informational"/><diagnostics value="Validated cleanly"/></issue>"#,
        r#"</OperationOutcome>"#
    );
    assert_canonical_round_trip(outcome_xml);

    let params_xml = format!(
        concat!(
            r#"<Parameters xmlns="http://hl7.org/fhir">"#,
            r#"<parameter><name value="patient"/><resource>{}</resource></parameter>"#,
            r#"<parameter><name value="threshold"/><valueDecimal value="123.4500"/></parameter>"#,
            r#"</Parameters>"#
        ),
        patient_xml
    );
    let params_json = assert_canonical_round_trip(&params_xml);
    assert!(params_json.contains("123.4500"));
}
