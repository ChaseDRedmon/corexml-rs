//! Bounded, schema-driven FHIR R4 XML↔JSON transcoder ported from `CoreXml.Json`.
//!
//! Supports 12 standard HL7 FHIR R4 resources — Directory/Core (`Bundle`, `Organization`,
//! `Endpoint`, `Location`, `OrganizationAffiliation`, `OperationOutcome`, `Parameters`) and
//! Clinical/Metadata (`Patient`, `Observation`, `MedicationRequest`, `DiagnosticReport`,
//! `CapabilityStatement`) — including nested `contained`, `entry.resource`,
//! `entry.response.outcome`, `Extension`, XHTML `Narrative`, lossless decimal scale, and
//! primitive `_field` extensions.

use std::collections::HashMap;

use corexml_core::{
    ScrubbedBuf, ScrubbedString, Utf8XmlReader, Utf8XmlWriter, XmlEvent, is_xml_whitespace,
};

use crate::error::{XmlJsonError, XmlJsonErrorKind};
use crate::json_codec::{
    JsonValue, is_valid_json_number, parse_json, validate_xml10_text, write_json,
};
use crate::options::XmlJsonTranscodeOptions;

/// Normative HL7 FHIR XML namespace URI.
pub const FHIR_NAMESPACE: &str = "http://hl7.org/fhir";

/// Normative XHTML namespace URI used inside FHIR `Narrative.div`.
pub const XHTML_NAMESPACE: &str = "http://www.w3.org/1999/xhtml";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FhirKind {
    String,
    Boolean,
    Decimal,
    Unsigned,
    Integer,
    Attribute,
    Resource,
    Bundle,
    Organization,
    Endpoint,
    Location,
    OrganizationAffiliation,
    OperationOutcome,
    OperationOutcomeIssue,
    Parameters,
    ParametersParameter,
    Entry,
    Request,
    Response,
    Search,
    Link,
    Meta,
    Narrative,
    Xhtml,
    Identifier,
    ContactPoint,
    Address,
    Reference,
    CodeableConcept,
    Coding,
    Position,
    Extension,
    OrganizationContact,
    HumanName,
    Period,
    Patient,
    PatientContact,
    PatientCommunication,
    PatientLink,
    Observation,
    ObservationReferenceRange,
    ObservationComponent,
    MedicationRequest,
    MedicationRequestDispenseRequest,
    MedicationRequestSubstitution,
    DiagnosticReport,
    DiagnosticReportMedia,
    CapabilityStatement,
    CapabilityStatementSoftware,
    CapabilityStatementImplementation,
    CapabilityStatementRest,
    CapabilityStatementRestSecurity,
    CapabilityStatementRestResource,
    CapabilityStatementRestInteraction,
    CapabilityStatementRestSearchParam,
    CapabilityStatementRestOperation,
    Quantity,
    Range,
    Ratio,
    Annotation,
    Attachment,
    ContactDetail,
    Dosage,
    Timing,
    TimingRepeat,
}

impl FhirKind {
    const fn is_primitive(self) -> bool {
        matches!(
            self,
            Self::String | Self::Boolean | Self::Decimal | Self::Unsigned | Self::Integer
        )
    }

    fn from_resource_name(name: &str) -> Result<Self, XmlJsonError> {
        match name {
            "Bundle" => Ok(Self::Bundle),
            "Organization" => Ok(Self::Organization),
            "Endpoint" => Ok(Self::Endpoint),
            "Location" => Ok(Self::Location),
            "OrganizationAffiliation" => Ok(Self::OrganizationAffiliation),
            "OperationOutcome" => Ok(Self::OperationOutcome),
            "Parameters" => Ok(Self::Parameters),
            "Patient" => Ok(Self::Patient),
            "Observation" => Ok(Self::Observation),
            "MedicationRequest" => Ok(Self::MedicationRequest),
            "DiagnosticReport" => Ok(Self::DiagnosticReport),
            "CapabilityStatement" => Ok(Self::CapabilityStatement),
            _ => Err(XmlJsonError::new(
                XmlJsonErrorKind::FhirViolation,
                "Unsupported FHIR R4 resource type.",
            )),
        }
    }

    const fn resource_type_name(self) -> Option<&'static str> {
        match self {
            Self::Bundle => Some("Bundle"),
            Self::Organization => Some("Organization"),
            Self::Endpoint => Some("Endpoint"),
            Self::Location => Some("Location"),
            Self::OrganizationAffiliation => Some("OrganizationAffiliation"),
            Self::OperationOutcome => Some("OperationOutcome"),
            Self::Parameters => Some("Parameters"),
            Self::Patient => Some("Patient"),
            Self::Observation => Some("Observation"),
            Self::MedicationRequest => Some("MedicationRequest"),
            Self::DiagnosticReport => Some("DiagnosticReport"),
            Self::CapabilityStatement => Some("CapabilityStatement"),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct FhirField {
    name: &'static str,
    kind: FhirKind,
    repeats: bool,
}

const fn f(name: &'static str, kind: FhirKind, repeats: bool) -> FhirField {
    FhirField {
        name,
        kind,
        repeats,
    }
}

const ID_ATTR: FhirField = f("id", FhirKind::Attribute, false);
const URL_ATTR: FhirField = f("url", FhirKind::Attribute, false);
const EXT: FhirField = f("extension", FhirKind::Extension, true);
const MOD_EXT: FhirField = f("modifierExtension", FhirKind::Extension, true);

const BUNDLE_FIELDS: &[FhirField] = &[
    f("id", FhirKind::String, false),
    f("meta", FhirKind::Meta, false),
    f("implicitRules", FhirKind::String, false),
    f("language", FhirKind::String, false),
    f("identifier", FhirKind::Identifier, false),
    f("type", FhirKind::String, false),
    f("timestamp", FhirKind::String, false),
    f("total", FhirKind::Unsigned, false),
    f("link", FhirKind::Link, true),
    f("entry", FhirKind::Entry, true),
];

const ENTRY_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("link", FhirKind::Link, true),
    f("fullUrl", FhirKind::String, false),
    f("resource", FhirKind::Resource, false),
    f("search", FhirKind::Search, false),
    f("request", FhirKind::Request, false),
    f("response", FhirKind::Response, false),
];

const REQUEST_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("method", FhirKind::String, false),
    f("url", FhirKind::String, false),
    f("ifNoneMatch", FhirKind::String, false),
    f("ifModifiedSince", FhirKind::String, false),
    f("ifMatch", FhirKind::String, false),
    f("ifNoneExist", FhirKind::String, false),
];

const RESPONSE_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("status", FhirKind::String, false),
    f("location", FhirKind::String, false),
    f("etag", FhirKind::String, false),
    f("lastModified", FhirKind::String, false),
    f("outcome", FhirKind::Resource, false),
];

const SEARCH_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("mode", FhirKind::String, false),
    f("score", FhirKind::Decimal, false),
];

const LINK_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("relation", FhirKind::String, false),
    f("url", FhirKind::String, false),
];

const ORG_FIELDS: &[FhirField] = &[
    f("id", FhirKind::String, false),
    f("meta", FhirKind::Meta, false),
    f("implicitRules", FhirKind::String, false),
    f("language", FhirKind::String, false),
    f("text", FhirKind::Narrative, false),
    f("contained", FhirKind::Resource, true),
    EXT,
    MOD_EXT,
    f("identifier", FhirKind::Identifier, true),
    f("active", FhirKind::Boolean, false),
    f("type", FhirKind::CodeableConcept, true),
    f("name", FhirKind::String, false),
    f("alias", FhirKind::String, true),
    f("telecom", FhirKind::ContactPoint, true),
    f("address", FhirKind::Address, true),
    f("partOf", FhirKind::Reference, false),
    f("contact", FhirKind::OrganizationContact, true),
    f("endpoint", FhirKind::Reference, true),
];

const ORG_CONTACT_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("purpose", FhirKind::CodeableConcept, false),
    f("name", FhirKind::HumanName, false),
    f("telecom", FhirKind::ContactPoint, true),
    f("address", FhirKind::Address, false),
];

const ENDPOINT_FIELDS: &[FhirField] = &[
    f("id", FhirKind::String, false),
    f("meta", FhirKind::Meta, false),
    f("implicitRules", FhirKind::String, false),
    f("language", FhirKind::String, false),
    f("text", FhirKind::Narrative, false),
    f("contained", FhirKind::Resource, true),
    EXT,
    MOD_EXT,
    f("identifier", FhirKind::Identifier, true),
    f("status", FhirKind::String, false),
    f("connectionType", FhirKind::Coding, false),
    f("name", FhirKind::String, false),
    f("managingOrganization", FhirKind::Reference, false),
    f("contact", FhirKind::ContactPoint, true),
    f("period", FhirKind::Period, false),
    f("payloadType", FhirKind::CodeableConcept, true),
    f("payloadMimeType", FhirKind::String, true),
    f("address", FhirKind::String, false),
    f("header", FhirKind::String, true),
];

const LOCATION_FIELDS: &[FhirField] = &[
    f("id", FhirKind::String, false),
    f("meta", FhirKind::Meta, false),
    f("implicitRules", FhirKind::String, false),
    f("language", FhirKind::String, false),
    f("text", FhirKind::Narrative, false),
    f("contained", FhirKind::Resource, true),
    EXT,
    MOD_EXT,
    f("identifier", FhirKind::Identifier, true),
    f("status", FhirKind::String, false),
    f("operationalStatus", FhirKind::Coding, false),
    f("name", FhirKind::String, false),
    f("alias", FhirKind::String, true),
    f("description", FhirKind::String, false),
    f("mode", FhirKind::String, false),
    f("type", FhirKind::CodeableConcept, true),
    f("telecom", FhirKind::ContactPoint, true),
    f("address", FhirKind::Address, false),
    f("physicalType", FhirKind::CodeableConcept, false),
    f("position", FhirKind::Position, false),
    f("managingOrganization", FhirKind::Reference, false),
    f("partOf", FhirKind::Reference, false),
    f("availabilityExceptions", FhirKind::String, false),
    f("endpoint", FhirKind::Reference, true),
];

const AFFILIATION_FIELDS: &[FhirField] = &[
    f("id", FhirKind::String, false),
    f("meta", FhirKind::Meta, false),
    f("implicitRules", FhirKind::String, false),
    f("language", FhirKind::String, false),
    f("text", FhirKind::Narrative, false),
    f("contained", FhirKind::Resource, true),
    EXT,
    MOD_EXT,
    f("identifier", FhirKind::Identifier, true),
    f("active", FhirKind::Boolean, false),
    f("period", FhirKind::Period, false),
    f("organization", FhirKind::Reference, false),
    f("participatingOrganization", FhirKind::Reference, false),
    f("network", FhirKind::Reference, true),
    f("code", FhirKind::CodeableConcept, true),
    f("specialty", FhirKind::CodeableConcept, true),
    f("location", FhirKind::Reference, true),
    f("healthcareService", FhirKind::Reference, true),
    f("telecom", FhirKind::ContactPoint, true),
    f("endpoint", FhirKind::Reference, true),
];

const OUTCOME_FIELDS: &[FhirField] = &[
    f("id", FhirKind::String, false),
    f("meta", FhirKind::Meta, false),
    f("implicitRules", FhirKind::String, false),
    f("language", FhirKind::String, false),
    f("text", FhirKind::Narrative, false),
    f("contained", FhirKind::Resource, true),
    EXT,
    MOD_EXT,
    f("issue", FhirKind::OperationOutcomeIssue, true),
];

const OUTCOME_ISSUE_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("severity", FhirKind::String, false),
    f("code", FhirKind::String, false),
    f("details", FhirKind::CodeableConcept, false),
    f("diagnostics", FhirKind::String, false),
    f("location", FhirKind::String, true),
    f("expression", FhirKind::String, true),
];

const PARAMETERS_FIELDS: &[FhirField] = &[
    f("id", FhirKind::String, false),
    f("meta", FhirKind::Meta, false),
    f("implicitRules", FhirKind::String, false),
    f("language", FhirKind::String, false),
    f("parameter", FhirKind::ParametersParameter, true),
];

const PARAM_ITEM_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("name", FhirKind::String, false),
    f("valueString", FhirKind::String, false),
    f("valueCode", FhirKind::String, false),
    f("valueUri", FhirKind::String, false),
    f("valueUrl", FhirKind::String, false),
    f("valueBoolean", FhirKind::Boolean, false),
    f("valueId", FhirKind::String, false),
    f("valueDate", FhirKind::String, false),
    f("valueDateTime", FhirKind::String, false),
    f("valueInstant", FhirKind::String, false),
    f("valueDecimal", FhirKind::Decimal, false),
    f("valueInteger", FhirKind::Integer, false),
    f("valueUnsignedInt", FhirKind::Unsigned, false),
    f("valueCodeableConcept", FhirKind::CodeableConcept, false),
    f("valueCoding", FhirKind::Coding, false),
    f("valueReference", FhirKind::Reference, false),
    f("valueIdentifier", FhirKind::Identifier, false),
    f("resource", FhirKind::Resource, false),
    f("part", FhirKind::ParametersParameter, true),
];

const META_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    f("versionId", FhirKind::String, false),
    f("lastUpdated", FhirKind::String, false),
    f("source", FhirKind::String, false),
    f("profile", FhirKind::String, true),
    f("security", FhirKind::Coding, true),
    f("tag", FhirKind::Coding, true),
];

const NARRATIVE_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    f("status", FhirKind::String, false),
    f("div", FhirKind::Xhtml, false),
];

const IDENTIFIER_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    f("use", FhirKind::String, false),
    f("type", FhirKind::CodeableConcept, false),
    f("system", FhirKind::String, false),
    f("value", FhirKind::String, false),
    f("period", FhirKind::Period, false),
    f("assigner", FhirKind::Reference, false),
];

const PERIOD_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    f("start", FhirKind::String, false),
    f("end", FhirKind::String, false),
];

const HUMAN_NAME_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    f("use", FhirKind::String, false),
    f("text", FhirKind::String, false),
    f("family", FhirKind::String, false),
    f("given", FhirKind::String, true),
    f("prefix", FhirKind::String, true),
    f("suffix", FhirKind::String, true),
    f("period", FhirKind::Period, false),
];

const CONTACT_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    f("system", FhirKind::String, false),
    f("value", FhirKind::String, false),
    f("use", FhirKind::String, false),
    f("rank", FhirKind::Unsigned, false),
    f("period", FhirKind::Period, false),
];

const ADDRESS_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    f("use", FhirKind::String, false),
    f("type", FhirKind::String, false),
    f("text", FhirKind::String, false),
    f("line", FhirKind::String, true),
    f("city", FhirKind::String, false),
    f("district", FhirKind::String, false),
    f("state", FhirKind::String, false),
    f("postalCode", FhirKind::String, false),
    f("country", FhirKind::String, false),
    f("period", FhirKind::Period, false),
];

const REFERENCE_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    f("reference", FhirKind::String, false),
    f("type", FhirKind::String, false),
    f("identifier", FhirKind::Identifier, false),
    f("display", FhirKind::String, false),
];

const CONCEPT_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    f("coding", FhirKind::Coding, true),
    f("text", FhirKind::String, false),
];

const CODING_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    f("system", FhirKind::String, false),
    f("version", FhirKind::String, false),
    f("code", FhirKind::String, false),
    f("display", FhirKind::String, false),
    f("userSelected", FhirKind::Boolean, false),
];

const POSITION_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    f("longitude", FhirKind::Decimal, false),
    f("latitude", FhirKind::Decimal, false),
    f("altitude", FhirKind::Decimal, false),
];

const EXTENSION_FIELDS: &[FhirField] = &[
    ID_ATTR,
    URL_ATTR,
    EXT,
    f("valueString", FhirKind::String, false),
    f("valueCode", FhirKind::String, false),
    f("valueUri", FhirKind::String, false),
    f("valueUrl", FhirKind::String, false),
    f("valueCanonical", FhirKind::String, false),
    f("valueOid", FhirKind::String, false),
    f("valueId", FhirKind::String, false),
    f("valueMarkdown", FhirKind::String, false),
    f("valueUuid", FhirKind::String, false),
    f("valueBase64Binary", FhirKind::String, false),
    f("valueBoolean", FhirKind::Boolean, false),
    f("valueDate", FhirKind::String, false),
    f("valueDateTime", FhirKind::String, false),
    f("valueInstant", FhirKind::String, false),
    f("valueTime", FhirKind::String, false),
    f("valueDecimal", FhirKind::Decimal, false),
    f("valueInteger", FhirKind::Integer, false),
    f("valueUnsignedInt", FhirKind::Unsigned, false),
    f("valuePositiveInt", FhirKind::Unsigned, false),
    f("valueCodeableConcept", FhirKind::CodeableConcept, false),
    f("valueCoding", FhirKind::Coding, false),
    f("valueReference", FhirKind::Reference, false),
    f("valueIdentifier", FhirKind::Identifier, false),
    f("valuePeriod", FhirKind::Period, false),
    f("valueAddress", FhirKind::Address, false),
    f("valueContactPoint", FhirKind::ContactPoint, false),
    f("valueQuantity", FhirKind::Quantity, false),
];

const QUANTITY_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    f("value", FhirKind::Decimal, false),
    f("comparator", FhirKind::String, false),
    f("unit", FhirKind::String, false),
    f("system", FhirKind::String, false),
    f("code", FhirKind::String, false),
];

const RANGE_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    f("low", FhirKind::Quantity, false),
    f("high", FhirKind::Quantity, false),
];

const RATIO_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    f("numerator", FhirKind::Quantity, false),
    f("denominator", FhirKind::Quantity, false),
];

const ANNOTATION_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    f("authorReference", FhirKind::Reference, false),
    f("authorString", FhirKind::String, false),
    f("time", FhirKind::String, false),
    f("text", FhirKind::String, false),
];

const ATTACHMENT_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    f("contentType", FhirKind::String, false),
    f("language", FhirKind::String, false),
    f("data", FhirKind::String, false),
    f("url", FhirKind::String, false),
    f("size", FhirKind::Unsigned, false),
    f("hash", FhirKind::String, false),
    f("title", FhirKind::String, false),
    f("creation", FhirKind::String, false),
];

const CONTACT_DETAIL_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    f("name", FhirKind::String, false),
    f("telecom", FhirKind::ContactPoint, true),
];

const TIMING_REPEAT_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    f("boundsDuration", FhirKind::Quantity, false),
    f("boundsRange", FhirKind::Range, false),
    f("boundsPeriod", FhirKind::Period, false),
    f("count", FhirKind::Unsigned, false),
    f("countMax", FhirKind::Unsigned, false),
    f("duration", FhirKind::Decimal, false),
    f("durationMax", FhirKind::Decimal, false),
    f("durationUnit", FhirKind::String, false),
    f("frequency", FhirKind::Unsigned, false),
    f("frequencyMax", FhirKind::Unsigned, false),
    f("period", FhirKind::Decimal, false),
    f("periodMax", FhirKind::Decimal, false),
    f("periodUnit", FhirKind::String, false),
    f("dayOfWeek", FhirKind::String, true),
    f("timeOfDay", FhirKind::String, true),
    f("when", FhirKind::String, true),
    f("offset", FhirKind::Unsigned, false),
];

const TIMING_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("event", FhirKind::String, true),
    f("repeat", FhirKind::TimingRepeat, false),
    f("code", FhirKind::CodeableConcept, false),
];

const DOSAGE_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("sequence", FhirKind::Integer, false),
    f("text", FhirKind::String, false),
    f("additionalInstruction", FhirKind::CodeableConcept, true),
    f("patientInstruction", FhirKind::String, false),
    f("timing", FhirKind::Timing, false),
    f("asNeededBoolean", FhirKind::Boolean, false),
    f("asNeededCodeableConcept", FhirKind::CodeableConcept, false),
    f("site", FhirKind::CodeableConcept, false),
    f("route", FhirKind::CodeableConcept, false),
    f("method", FhirKind::CodeableConcept, false),
    f("maxDosePerPeriod", FhirKind::Ratio, false),
    f("maxDosePerAdministration", FhirKind::Quantity, false),
    f("maxDosePerLifetime", FhirKind::Quantity, false),
];

const PATIENT_FIELDS: &[FhirField] = &[
    f("id", FhirKind::String, false),
    f("meta", FhirKind::Meta, false),
    f("implicitRules", FhirKind::String, false),
    f("language", FhirKind::String, false),
    f("text", FhirKind::Narrative, false),
    f("contained", FhirKind::Resource, true),
    EXT,
    MOD_EXT,
    f("identifier", FhirKind::Identifier, true),
    f("active", FhirKind::Boolean, false),
    f("name", FhirKind::HumanName, true),
    f("telecom", FhirKind::ContactPoint, true),
    f("gender", FhirKind::String, false),
    f("birthDate", FhirKind::String, false),
    f("deceasedBoolean", FhirKind::Boolean, false),
    f("deceasedDateTime", FhirKind::String, false),
    f("address", FhirKind::Address, true),
    f("maritalStatus", FhirKind::CodeableConcept, false),
    f("multipleBirthBoolean", FhirKind::Boolean, false),
    f("multipleBirthInteger", FhirKind::Integer, false),
    f("photo", FhirKind::Attachment, true),
    f("contact", FhirKind::PatientContact, true),
    f("communication", FhirKind::PatientCommunication, true),
    f("generalPractitioner", FhirKind::Reference, true),
    f("managingOrganization", FhirKind::Reference, false),
    f("link", FhirKind::PatientLink, true),
];

const PATIENT_CONTACT_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("relationship", FhirKind::CodeableConcept, true),
    f("name", FhirKind::HumanName, false),
    f("telecom", FhirKind::ContactPoint, true),
    f("address", FhirKind::Address, false),
    f("gender", FhirKind::String, false),
    f("organization", FhirKind::Reference, false),
    f("period", FhirKind::Period, false),
];

const PATIENT_COMMUNICATION_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("language", FhirKind::CodeableConcept, false),
    f("preferred", FhirKind::Boolean, false),
];

const PATIENT_LINK_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("other", FhirKind::Reference, false),
    f("type", FhirKind::String, false),
];

const OBSERVATION_FIELDS: &[FhirField] = &[
    f("id", FhirKind::String, false),
    f("meta", FhirKind::Meta, false),
    f("implicitRules", FhirKind::String, false),
    f("language", FhirKind::String, false),
    f("text", FhirKind::Narrative, false),
    f("contained", FhirKind::Resource, true),
    EXT,
    MOD_EXT,
    f("identifier", FhirKind::Identifier, true),
    f("basedOn", FhirKind::Reference, true),
    f("partOf", FhirKind::Reference, true),
    f("status", FhirKind::String, false),
    f("category", FhirKind::CodeableConcept, true),
    f("code", FhirKind::CodeableConcept, false),
    f("subject", FhirKind::Reference, false),
    f("focus", FhirKind::Reference, true),
    f("encounter", FhirKind::Reference, false),
    f("effectiveDateTime", FhirKind::String, false),
    f("effectivePeriod", FhirKind::Period, false),
    f("effectiveTiming", FhirKind::Timing, false),
    f("effectiveInstant", FhirKind::String, false),
    f("issued", FhirKind::String, false),
    f("performer", FhirKind::Reference, true),
    f("valueQuantity", FhirKind::Quantity, false),
    f("valueCodeableConcept", FhirKind::CodeableConcept, false),
    f("valueString", FhirKind::String, false),
    f("valueBoolean", FhirKind::Boolean, false),
    f("valueInteger", FhirKind::Integer, false),
    f("valueRange", FhirKind::Range, false),
    f("valueRatio", FhirKind::Ratio, false),
    f("valueTime", FhirKind::String, false),
    f("valueDateTime", FhirKind::String, false),
    f("valuePeriod", FhirKind::Period, false),
    f("dataAbsentReason", FhirKind::CodeableConcept, false),
    f("interpretation", FhirKind::CodeableConcept, true),
    f("note", FhirKind::Annotation, true),
    f("bodySite", FhirKind::CodeableConcept, false),
    f("method", FhirKind::CodeableConcept, false),
    f("specimen", FhirKind::Reference, false),
    f("device", FhirKind::Reference, false),
    f("referenceRange", FhirKind::ObservationReferenceRange, true),
    f("hasMember", FhirKind::Reference, true),
    f("derivedFrom", FhirKind::Reference, true),
    f("component", FhirKind::ObservationComponent, true),
];

const OBSERVATION_REF_RANGE_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("low", FhirKind::Quantity, false),
    f("high", FhirKind::Quantity, false),
    f("type", FhirKind::CodeableConcept, false),
    f("appliesTo", FhirKind::CodeableConcept, true),
    f("age", FhirKind::Range, false),
    f("text", FhirKind::String, false),
];

const OBSERVATION_COMPONENT_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("code", FhirKind::CodeableConcept, false),
    f("valueQuantity", FhirKind::Quantity, false),
    f("valueCodeableConcept", FhirKind::CodeableConcept, false),
    f("valueString", FhirKind::String, false),
    f("valueBoolean", FhirKind::Boolean, false),
    f("valueInteger", FhirKind::Integer, false),
    f("valueRange", FhirKind::Range, false),
    f("valueRatio", FhirKind::Ratio, false),
    f("valueTime", FhirKind::String, false),
    f("valueDateTime", FhirKind::String, false),
    f("valuePeriod", FhirKind::Period, false),
    f("dataAbsentReason", FhirKind::CodeableConcept, false),
    f("interpretation", FhirKind::CodeableConcept, true),
    f("referenceRange", FhirKind::ObservationReferenceRange, true),
];

const MEDICATION_REQUEST_FIELDS: &[FhirField] = &[
    f("id", FhirKind::String, false),
    f("meta", FhirKind::Meta, false),
    f("implicitRules", FhirKind::String, false),
    f("language", FhirKind::String, false),
    f("text", FhirKind::Narrative, false),
    f("contained", FhirKind::Resource, true),
    EXT,
    MOD_EXT,
    f("identifier", FhirKind::Identifier, true),
    f("status", FhirKind::String, false),
    f("statusReason", FhirKind::CodeableConcept, false),
    f("intent", FhirKind::String, false),
    f("category", FhirKind::CodeableConcept, true),
    f("priority", FhirKind::String, false),
    f("doNotPerform", FhirKind::Boolean, false),
    f("reportedBoolean", FhirKind::Boolean, false),
    f("reportedReference", FhirKind::Reference, false),
    f(
        "medicationCodeableConcept",
        FhirKind::CodeableConcept,
        false,
    ),
    f("medicationReference", FhirKind::Reference, false),
    f("subject", FhirKind::Reference, false),
    f("encounter", FhirKind::Reference, false),
    f("supportingInformation", FhirKind::Reference, true),
    f("authoredOn", FhirKind::String, false),
    f("requester", FhirKind::Reference, false),
    f("performer", FhirKind::Reference, false),
    f("performerType", FhirKind::CodeableConcept, false),
    f("recorder", FhirKind::Reference, false),
    f("reasonCode", FhirKind::CodeableConcept, true),
    f("reasonReference", FhirKind::Reference, true),
    f("instantiatesCanonical", FhirKind::String, true),
    f("instantiatesUri", FhirKind::String, true),
    f("basedOn", FhirKind::Reference, true),
    f("groupIdentifier", FhirKind::Identifier, false),
    f("courseOfTherapyType", FhirKind::CodeableConcept, false),
    f("insurance", FhirKind::Reference, true),
    f("note", FhirKind::Annotation, true),
    f("dosageInstruction", FhirKind::Dosage, true),
    f(
        "dispenseRequest",
        FhirKind::MedicationRequestDispenseRequest,
        false,
    ),
    f(
        "substitution",
        FhirKind::MedicationRequestSubstitution,
        false,
    ),
    f("priorPrescription", FhirKind::Reference, false),
    f("detectedIssue", FhirKind::Reference, true),
    f("eventHistory", FhirKind::Reference, true),
];

const MED_REQ_DISPENSE_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("dispenseInterval", FhirKind::Quantity, false),
    f("validityPeriod", FhirKind::Period, false),
    f("numberOfRepeatsAllowed", FhirKind::Unsigned, false),
    f("quantity", FhirKind::Quantity, false),
    f("expectedSupplyDuration", FhirKind::Quantity, false),
    f("performer", FhirKind::Reference, false),
];

const MED_REQ_SUBSTITUTION_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("allowedBoolean", FhirKind::Boolean, false),
    f("allowedCodeableConcept", FhirKind::CodeableConcept, false),
    f("reason", FhirKind::CodeableConcept, false),
];

const DIAGNOSTIC_REPORT_FIELDS: &[FhirField] = &[
    f("id", FhirKind::String, false),
    f("meta", FhirKind::Meta, false),
    f("implicitRules", FhirKind::String, false),
    f("language", FhirKind::String, false),
    f("text", FhirKind::Narrative, false),
    f("contained", FhirKind::Resource, true),
    EXT,
    MOD_EXT,
    f("identifier", FhirKind::Identifier, true),
    f("basedOn", FhirKind::Reference, true),
    f("status", FhirKind::String, false),
    f("category", FhirKind::CodeableConcept, true),
    f("code", FhirKind::CodeableConcept, false),
    f("subject", FhirKind::Reference, false),
    f("encounter", FhirKind::Reference, false),
    f("effectiveDateTime", FhirKind::String, false),
    f("effectivePeriod", FhirKind::Period, false),
    f("issued", FhirKind::String, false),
    f("performer", FhirKind::Reference, true),
    f("resultsInterpreter", FhirKind::Reference, true),
    f("specimen", FhirKind::Reference, true),
    f("result", FhirKind::Reference, true),
    f("imagingStudy", FhirKind::Reference, true),
    f("media", FhirKind::DiagnosticReportMedia, true),
    f("conclusion", FhirKind::String, false),
    f("conclusionCode", FhirKind::CodeableConcept, true),
    f("presentedForm", FhirKind::Attachment, true),
];

const DIAG_REPORT_MEDIA_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("comment", FhirKind::String, false),
    f("link", FhirKind::Reference, false),
];

const CAPABILITY_STATEMENT_FIELDS: &[FhirField] = &[
    f("id", FhirKind::String, false),
    f("meta", FhirKind::Meta, false),
    f("implicitRules", FhirKind::String, false),
    f("language", FhirKind::String, false),
    f("text", FhirKind::Narrative, false),
    f("contained", FhirKind::Resource, true),
    EXT,
    MOD_EXT,
    f("url", FhirKind::String, false),
    f("version", FhirKind::String, false),
    f("name", FhirKind::String, false),
    f("title", FhirKind::String, false),
    f("status", FhirKind::String, false),
    f("experimental", FhirKind::Boolean, false),
    f("date", FhirKind::String, false),
    f("publisher", FhirKind::String, false),
    f("contact", FhirKind::ContactDetail, true),
    f("description", FhirKind::String, false),
    f("jurisdiction", FhirKind::CodeableConcept, true),
    f("purpose", FhirKind::String, false),
    f("copyright", FhirKind::String, false),
    f("kind", FhirKind::String, false),
    f("instantiates", FhirKind::String, true),
    f("imports", FhirKind::String, true),
    f("software", FhirKind::CapabilityStatementSoftware, false),
    f(
        "implementation",
        FhirKind::CapabilityStatementImplementation,
        false,
    ),
    f("fhirVersion", FhirKind::String, false),
    f("format", FhirKind::String, true),
    f("patchFormat", FhirKind::String, true),
    f("implementationGuide", FhirKind::String, true),
    f("rest", FhirKind::CapabilityStatementRest, true),
];

const CAP_STMT_SOFTWARE_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("name", FhirKind::String, false),
    f("version", FhirKind::String, false),
    f("releaseDate", FhirKind::String, false),
];

const CAP_STMT_IMPL_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("description", FhirKind::String, false),
    f("url", FhirKind::String, false),
    f("custodian", FhirKind::Reference, false),
];

const CAP_STMT_REST_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("mode", FhirKind::String, false),
    f("documentation", FhirKind::String, false),
    f("security", FhirKind::CapabilityStatementRestSecurity, false),
    f("resource", FhirKind::CapabilityStatementRestResource, true),
    f(
        "interaction",
        FhirKind::CapabilityStatementRestInteraction,
        true,
    ),
    f(
        "searchParam",
        FhirKind::CapabilityStatementRestSearchParam,
        true,
    ),
    f(
        "operation",
        FhirKind::CapabilityStatementRestOperation,
        true,
    ),
    f("compartment", FhirKind::String, true),
];

const CAP_STMT_REST_SECURITY_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("cors", FhirKind::Boolean, false),
    f("service", FhirKind::CodeableConcept, true),
    f("description", FhirKind::String, false),
];

const CAP_STMT_REST_RESOURCE_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("type", FhirKind::String, false),
    f("profile", FhirKind::String, false),
    f("supportedProfile", FhirKind::String, true),
    f("documentation", FhirKind::String, false),
    f(
        "interaction",
        FhirKind::CapabilityStatementRestInteraction,
        true,
    ),
    f("versioning", FhirKind::String, false),
    f("readHistory", FhirKind::Boolean, false),
    f("updateCreate", FhirKind::Boolean, false),
    f("conditionalCreate", FhirKind::Boolean, false),
    f("conditionalRead", FhirKind::String, false),
    f("conditionalUpdate", FhirKind::Boolean, false),
    f("conditionalDelete", FhirKind::String, false),
    f("referencePolicy", FhirKind::String, true),
    f("searchInclude", FhirKind::String, true),
    f("searchRevInclude", FhirKind::String, true),
    f(
        "searchParam",
        FhirKind::CapabilityStatementRestSearchParam,
        true,
    ),
    f(
        "operation",
        FhirKind::CapabilityStatementRestOperation,
        true,
    ),
];

const CAP_STMT_REST_INTERACTION_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("code", FhirKind::String, false),
    f("documentation", FhirKind::String, false),
];

const CAP_STMT_REST_SEARCH_PARAM_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("name", FhirKind::String, false),
    f("definition", FhirKind::String, false),
    f("type", FhirKind::String, false),
    f("documentation", FhirKind::String, false),
];

const CAP_STMT_REST_OPERATION_FIELDS: &[FhirField] = &[
    ID_ATTR,
    EXT,
    MOD_EXT,
    f("name", FhirKind::String, false),
    f("definition", FhirKind::String, false),
    f("documentation", FhirKind::String, false),
];

fn members_of(kind: FhirKind) -> Result<&'static [FhirField], XmlJsonError> {
    match kind {
        FhirKind::Bundle => Ok(BUNDLE_FIELDS),
        FhirKind::Organization => Ok(ORG_FIELDS),
        FhirKind::Endpoint => Ok(ENDPOINT_FIELDS),
        FhirKind::Location => Ok(LOCATION_FIELDS),
        FhirKind::OrganizationAffiliation => Ok(AFFILIATION_FIELDS),
        FhirKind::OperationOutcome => Ok(OUTCOME_FIELDS),
        FhirKind::OperationOutcomeIssue => Ok(OUTCOME_ISSUE_FIELDS),
        FhirKind::Parameters => Ok(PARAMETERS_FIELDS),
        FhirKind::ParametersParameter => Ok(PARAM_ITEM_FIELDS),
        FhirKind::Entry => Ok(ENTRY_FIELDS),
        FhirKind::Request => Ok(REQUEST_FIELDS),
        FhirKind::Response => Ok(RESPONSE_FIELDS),
        FhirKind::Search => Ok(SEARCH_FIELDS),
        FhirKind::Link => Ok(LINK_FIELDS),
        FhirKind::Meta => Ok(META_FIELDS),
        FhirKind::Narrative => Ok(NARRATIVE_FIELDS),
        FhirKind::Identifier => Ok(IDENTIFIER_FIELDS),
        FhirKind::ContactPoint => Ok(CONTACT_FIELDS),
        FhirKind::Address => Ok(ADDRESS_FIELDS),
        FhirKind::Reference => Ok(REFERENCE_FIELDS),
        FhirKind::CodeableConcept => Ok(CONCEPT_FIELDS),
        FhirKind::Coding => Ok(CODING_FIELDS),
        FhirKind::Position => Ok(POSITION_FIELDS),
        FhirKind::Extension => Ok(EXTENSION_FIELDS),
        FhirKind::OrganizationContact => Ok(ORG_CONTACT_FIELDS),
        FhirKind::HumanName => Ok(HUMAN_NAME_FIELDS),
        FhirKind::Period => Ok(PERIOD_FIELDS),
        FhirKind::Patient => Ok(PATIENT_FIELDS),
        FhirKind::PatientContact => Ok(PATIENT_CONTACT_FIELDS),
        FhirKind::PatientCommunication => Ok(PATIENT_COMMUNICATION_FIELDS),
        FhirKind::PatientLink => Ok(PATIENT_LINK_FIELDS),
        FhirKind::Observation => Ok(OBSERVATION_FIELDS),
        FhirKind::ObservationReferenceRange => Ok(OBSERVATION_REF_RANGE_FIELDS),
        FhirKind::ObservationComponent => Ok(OBSERVATION_COMPONENT_FIELDS),
        FhirKind::MedicationRequest => Ok(MEDICATION_REQUEST_FIELDS),
        FhirKind::MedicationRequestDispenseRequest => Ok(MED_REQ_DISPENSE_FIELDS),
        FhirKind::MedicationRequestSubstitution => Ok(MED_REQ_SUBSTITUTION_FIELDS),
        FhirKind::DiagnosticReport => Ok(DIAGNOSTIC_REPORT_FIELDS),
        FhirKind::DiagnosticReportMedia => Ok(DIAG_REPORT_MEDIA_FIELDS),
        FhirKind::CapabilityStatement => Ok(CAPABILITY_STATEMENT_FIELDS),
        FhirKind::CapabilityStatementSoftware => Ok(CAP_STMT_SOFTWARE_FIELDS),
        FhirKind::CapabilityStatementImplementation => Ok(CAP_STMT_IMPL_FIELDS),
        FhirKind::CapabilityStatementRest => Ok(CAP_STMT_REST_FIELDS),
        FhirKind::CapabilityStatementRestSecurity => Ok(CAP_STMT_REST_SECURITY_FIELDS),
        FhirKind::CapabilityStatementRestResource => Ok(CAP_STMT_REST_RESOURCE_FIELDS),
        FhirKind::CapabilityStatementRestInteraction => Ok(CAP_STMT_REST_INTERACTION_FIELDS),
        FhirKind::CapabilityStatementRestSearchParam => Ok(CAP_STMT_REST_SEARCH_PARAM_FIELDS),
        FhirKind::CapabilityStatementRestOperation => Ok(CAP_STMT_REST_OPERATION_FIELDS),
        FhirKind::Quantity => Ok(QUANTITY_FIELDS),
        FhirKind::Range => Ok(RANGE_FIELDS),
        FhirKind::Ratio => Ok(RATIO_FIELDS),
        FhirKind::Annotation => Ok(ANNOTATION_FIELDS),
        FhirKind::Attachment => Ok(ATTACHMENT_FIELDS),
        FhirKind::ContactDetail => Ok(CONTACT_DETAIL_FIELDS),
        FhirKind::Dosage => Ok(DOSAGE_FIELDS),
        FhirKind::Timing => Ok(TIMING_FIELDS),
        FhirKind::TimingRepeat => Ok(TIMING_REPEAT_FIELDS),
        _ => Err(XmlJsonError::new(
            XmlJsonErrorKind::FhirViolation,
            "FHIR element type has no structured member table.",
        )),
    }
}

fn check_fhir_primitive(kind: FhirKind, raw: &str) -> Result<JsonValue, XmlJsonError> {
    validate_xml10_text(raw)?;
    if raw.bytes().all(is_xml_whitespace) {
        return Err(XmlJsonError::new(
            XmlJsonErrorKind::FhirViolation,
            "Empty FHIR primitive value is prohibited.",
        ));
    }
    match kind {
        FhirKind::String => Ok(JsonValue::string(raw)),
        FhirKind::Boolean => match raw {
            "true" => Ok(JsonValue::Bool(true)),
            "false" => Ok(JsonValue::Bool(false)),
            _ => Err(XmlJsonError::new(
                XmlJsonErrorKind::FhirViolation,
                "Invalid FHIR boolean value (must be 'true' or 'false').",
            )),
        },
        FhirKind::Decimal => {
            if !is_valid_json_number(raw) {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::FhirViolation,
                    "Invalid FHIR decimal literal.",
                ));
            }
            Ok(JsonValue::Number(raw.to_owned()))
        }
        FhirKind::Integer => {
            if !is_valid_json_number(raw) || raw.parse::<i32>().is_err() {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::FhirViolation,
                    "Invalid FHIR integer literal.",
                ));
            }
            Ok(JsonValue::Number(raw.to_owned()))
        }
        FhirKind::Unsigned => {
            if !is_valid_json_number(raw) || raw.starts_with('-') || raw.parse::<u32>().is_err() {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::FhirViolation,
                    "Invalid FHIR unsignedInt literal.",
                ));
            }
            Ok(JsonValue::Number(raw.to_owned()))
        }
        _ => Err(XmlJsonError::new(
            XmlJsonErrorKind::FhirViolation,
            "Expected FHIR primitive kind.",
        )),
    }
}

fn format_fhir_primitive(kind: FhirKind, val: &JsonValue) -> Result<String, XmlJsonError> {
    match (kind, val) {
        (FhirKind::String, JsonValue::String(s)) => {
            validate_xml10_text(s.as_str())?;
            if s.bytes().all(is_xml_whitespace) {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::FhirViolation,
                    "Empty FHIR string primitive is prohibited.",
                ));
            }
            Ok(s.as_str().to_owned())
        }
        (FhirKind::Boolean, JsonValue::Bool(b)) => Ok(if *b { "true" } else { "false" }.to_owned()),
        (FhirKind::Decimal, JsonValue::Number(n)) => {
            if !is_valid_json_number(n) {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::NonFiniteNumber,
                    "Invalid FHIR decimal literal.",
                ));
            }
            Ok(n.clone())
        }
        (FhirKind::Integer, JsonValue::Number(n)) => {
            if !is_valid_json_number(n) || n.parse::<i32>().is_err() {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::FhirViolation,
                    "Invalid FHIR integer literal.",
                ));
            }
            Ok(n.clone())
        }
        (FhirKind::Unsigned, JsonValue::Number(n)) => {
            if !is_valid_json_number(n) || n.starts_with('-') || n.parse::<u32>().is_err() {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::FhirViolation,
                    "Invalid FHIR unsignedInt literal.",
                ));
            }
            Ok(n.clone())
        }
        _ => Err(XmlJsonError::new(
            XmlJsonErrorKind::FhirViolation,
            "JSON value type does not match FHIR primitive type.",
        )),
    }
}

// ============================================================================
// FHIR R4 XML -> JSON
// ============================================================================

/// Transcodes a bounded FHIR R4 Directory XML resource into canonical RFC 8259 JSON.
pub fn fhir_xml_to_json(
    utf8_xml: &[u8],
    options: &XmlJsonTranscodeOptions,
) -> Result<ScrubbedBuf, XmlJsonError> {
    options.validate()?;
    if utf8_xml.len() > options.max_document_bytes {
        return Err(XmlJsonError::new(
            XmlJsonErrorKind::LimitExceeded,
            "FHIR XML input exceeds max_document_bytes.",
        ));
    }
    let mut reader = Utf8XmlReader::new(utf8_xml, options.reader_options())?;
    let mut state = FhirXmlReaderState {
        reader: &mut reader,
        options,
        elements_seen: 0,
    };
    let root = state.read_root_resource()?;
    state.expect_eof()?;
    write_json(&root, options)
}

struct FhirXmlReaderState<'a, 'b> {
    reader: &'a mut Utf8XmlReader<'b>,
    options: &'a XmlJsonTranscodeOptions,
    elements_seen: usize,
}

impl<'a, 'b> FhirXmlReaderState<'a, 'b> {
    fn charge(&mut self) -> Result<(), XmlJsonError> {
        self.elements_seen = self.elements_seen.saturating_add(1);
        if self.elements_seen > self.options.max_elements {
            return Err(XmlJsonError::new(
                XmlJsonErrorKind::LimitExceeded,
                "FHIR XML element count exceeds max_elements.",
            ));
        }
        Ok(())
    }

    fn next_non_comment(&mut self) -> Result<Option<XmlEvent>, XmlJsonError> {
        loop {
            let Some(ev) = self.reader.read_event()? else {
                return Ok(None);
            };
            match ev {
                XmlEvent::XmlDeclaration(_) | XmlEvent::Comment(_) => {}
                XmlEvent::ProcessingInstruction { .. } => {
                    if self.options.reject_processing_instructions {
                        return Err(XmlJsonError::new(
                            XmlJsonErrorKind::ProcessingInstructionProhibited,
                            "XML processing instructions are prohibited in FHIR XML.",
                        ));
                    }
                }
                other => return Ok(Some(other)),
            }
        }
    }

    fn expect_eof(&mut self) -> Result<(), XmlJsonError> {
        while let Some(ev) = self.next_non_comment()? {
            match ev {
                XmlEvent::Text(t) if t.bytes().all(is_xml_whitespace) => {}
                _ => {
                    return Err(XmlJsonError::new(
                        XmlJsonErrorKind::FhirViolation,
                        "Unexpected trailing content after FHIR root element.",
                    ));
                }
            }
        }
        Ok(())
    }

    fn read_root_resource(&mut self) -> Result<JsonValue, XmlJsonError> {
        loop {
            let Some(ev) = self.next_non_comment()? else {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::FhirViolation,
                    "FHIR XML document has no root element.",
                ));
            };
            match ev {
                XmlEvent::Text(t) if t.bytes().all(is_xml_whitespace) => {}
                XmlEvent::StartElement {
                    local_name,
                    namespace_uri,
                    attributes,
                    ..
                } => {
                    if namespace_uri.as_deref() != Some(FHIR_NAMESPACE) {
                        return Err(XmlJsonError::new(
                            XmlJsonErrorKind::FhirViolation,
                            "FHIR XML root element must use namespace http://hl7.org/fhir.",
                        ));
                    }
                    self.charge()?;
                    let kind = FhirKind::from_resource_name(&local_name)?;
                    return self.read_complex_body(kind, &attributes);
                }
                _ => {
                    return Err(XmlJsonError::new(
                        XmlJsonErrorKind::FhirViolation,
                        "Unexpected event before FHIR root element.",
                    ));
                }
            }
        }
    }

    fn read_wrapped_resource(&mut self) -> Result<JsonValue, XmlJsonError> {
        let mut resource: Option<JsonValue> = None;
        while let Some(ev) = self.next_non_comment()? {
            match ev {
                XmlEvent::Text(t) if t.bytes().all(is_xml_whitespace) => {}
                XmlEvent::StartElement {
                    local_name,
                    namespace_uri,
                    attributes,
                    ..
                } => {
                    if resource.is_some() {
                        return Err(XmlJsonError::new(
                            XmlJsonErrorKind::FhirViolation,
                            "FHIR resource wrapper must contain exactly one resource element.",
                        ));
                    }
                    if namespace_uri.as_deref() != Some(FHIR_NAMESPACE) {
                        return Err(XmlJsonError::new(
                            XmlJsonErrorKind::FhirViolation,
                            "Contained FHIR resource must use namespace http://hl7.org/fhir.",
                        ));
                    }
                    self.charge()?;
                    let kind = FhirKind::from_resource_name(&local_name)?;
                    resource = Some(self.read_complex_body(kind, &attributes)?);
                }
                XmlEvent::EndElement { .. } => {
                    return resource.ok_or_else(|| {
                        XmlJsonError::new(
                            XmlJsonErrorKind::FhirViolation,
                            "Empty FHIR resource wrapper element.",
                        )
                    });
                }
                _ => {
                    return Err(XmlJsonError::new(
                        XmlJsonErrorKind::FhirViolation,
                        "Unexpected content inside FHIR resource wrapper.",
                    ));
                }
            }
        }
        Err(XmlJsonError::new(
            XmlJsonErrorKind::FhirViolation,
            "Unexpected EOF inside FHIR resource wrapper.",
        ))
    }

    fn read_primitive_element(
        &mut self,
        kind: FhirKind,
        attributes: &[corexml_core::XmlAttribute],
    ) -> Result<(Option<JsonValue>, Option<JsonValue>), XmlJsonError> {
        let mut value_str: Option<ScrubbedString> = None;
        let mut id_str: Option<ScrubbedString> = None;
        for attr in attributes {
            if attr.namespace_uri.is_some() {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::FhirViolation,
                    "Unexpected namespaced attribute on FHIR primitive.",
                ));
            }
            match attr.local_name.as_str() {
                "value" => value_str = Some(attr.value.clone()),
                "id" => {
                    validate_xml10_text(attr.value.as_str())?;
                    id_str = Some(attr.value.clone());
                }
                _ => {
                    return Err(XmlJsonError::new(
                        XmlJsonErrorKind::FhirViolation,
                        "Unexpected attribute on FHIR primitive element.",
                    ));
                }
            }
        }
        let mut extensions: Vec<JsonValue> = Vec::new();
        while let Some(ev) = self.next_non_comment()? {
            match ev {
                XmlEvent::Text(t) if t.bytes().all(is_xml_whitespace) => {}
                XmlEvent::StartElement {
                    local_name,
                    namespace_uri,
                    attributes: child_attrs,
                    ..
                } => {
                    if namespace_uri.as_deref() != Some(FHIR_NAMESPACE) || local_name != "extension"
                    {
                        return Err(XmlJsonError::new(
                            XmlJsonErrorKind::FhirViolation,
                            "Only <extension> is permitted inside a FHIR primitive element.",
                        ));
                    }
                    self.charge()?;
                    extensions.push(self.read_complex_body(FhirKind::Extension, &child_attrs)?);
                }
                XmlEvent::EndElement { .. } => break,
                _ => {
                    return Err(XmlJsonError::new(
                        XmlJsonErrorKind::FhirViolation,
                        "Unexpected content inside FHIR primitive element.",
                    ));
                }
            }
        }

        let prim_val = match value_str {
            Some(ref s) => Some(check_fhir_primitive(kind, s.as_str())?),
            None => None,
        };
        let shadow = if id_str.is_some() || !extensions.is_empty() {
            let mut obj = Vec::new();
            if let Some(id) = id_str {
                obj.push(("id".to_owned(), JsonValue::String(id)));
            }
            if !extensions.is_empty() {
                obj.push(("extension".to_owned(), JsonValue::Array(extensions)));
            }
            Some(JsonValue::Object(obj))
        } else {
            None
        };
        if prim_val.is_none() && shadow.is_none() {
            return Err(XmlJsonError::new(
                XmlJsonErrorKind::FhirViolation,
                "Empty FHIR primitive element is prohibited.",
            ));
        }
        Ok((prim_val, shadow))
    }

    fn read_xhtml_div(
        &mut self,
        start_attrs: &[corexml_core::XmlAttribute],
        start_ns: &[corexml_core::XmlNamespaceDecl],
    ) -> Result<JsonValue, XmlJsonError> {
        let mut writer = Utf8XmlWriter::new(self.options.writer_options());
        writer.write_start_element_ns(None, "div", Some(XHTML_NAMESPACE))?;
        for ns in start_ns {
            if let Some(ref p) = ns.prefix {
                writer.write_namespace_decl(Some(p), ns.uri.as_str())?;
            }
        }
        for a in start_attrs {
            validate_xml10_text(a.value.as_str())?;
            writer.write_attribute_ns(
                a.prefix.as_deref(),
                &a.local_name,
                a.namespace_uri.as_deref(),
                a.value.as_str(),
            )?;
        }
        let mut depth = 1usize;
        while depth > 0 {
            let Some(ev) = self.next_non_comment()? else {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::FhirViolation,
                    "Unexpected EOF inside XHTML Narrative.div.",
                ));
            };
            match ev {
                XmlEvent::StartElement {
                    prefix,
                    local_name,
                    namespace_uri,
                    attributes,
                    ..
                } => {
                    self.charge()?;
                    depth = depth.saturating_add(1);
                    if depth > self.options.max_depth {
                        return Err(XmlJsonError::new(
                            XmlJsonErrorKind::LimitExceeded,
                            "XHTML narrative nesting exceeds max_depth.",
                        ));
                    }
                    writer.write_start_element_ns(
                        prefix.as_deref(),
                        &local_name,
                        namespace_uri.as_deref(),
                    )?;
                    for a in attributes {
                        validate_xml10_text(a.value.as_str())?;
                        writer.write_attribute_ns(
                            a.prefix.as_deref(),
                            &a.local_name,
                            a.namespace_uri.as_deref(),
                            a.value.as_str(),
                        )?;
                    }
                }
                XmlEvent::Text(t) | XmlEvent::CData(t) => {
                    validate_xml10_text(t.as_str())?;
                    writer.write_text(t.as_str())?;
                }
                XmlEvent::EndElement { .. } => {
                    writer.write_end_element()?;
                    depth = depth.saturating_sub(1);
                }
                _ => {}
            }
        }
        let bytes = writer.finish()?;
        let s = std::str::from_utf8(bytes.as_slice()).map_err(|_| {
            XmlJsonError::new(
                XmlJsonErrorKind::FhirViolation,
                "Narrative XHTML is not valid UTF-8.",
            )
        })?;
        Ok(JsonValue::string(s))
    }

    fn read_complex_body(
        &mut self,
        kind: FhirKind,
        attributes: &[corexml_core::XmlAttribute],
    ) -> Result<JsonValue, XmlJsonError> {
        let members = members_of(kind)?;
        let mut entries: Vec<(String, JsonValue)> = Vec::new();
        if let Some(rt) = kind.resource_type_name() {
            entries.push(("resourceType".to_owned(), JsonValue::string(rt)));
        }

        let mut seen_bits = 0u128;
        for attr in attributes {
            if attr.namespace_uri.is_some() {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::FhirViolation,
                    "Unexpected namespaced attribute on FHIR complex element.",
                ));
            }
            let Some((idx, field)) = members
                .iter()
                .enumerate()
                .find(|(_, m)| m.kind == FhirKind::Attribute && m.name == attr.local_name)
            else {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::FhirViolation,
                    "Unexpected attribute on FHIR element.",
                ));
            };
            validate_xml10_text(attr.value.as_str())?;
            if attr.value.bytes().all(is_xml_whitespace) {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::FhirViolation,
                    "Empty FHIR attribute value is prohibited.",
                ));
            }
            if idx < 128 {
                seen_bits |= 1u128 << idx;
            }
            entries.push((field.name.to_owned(), JsonValue::String(attr.value.clone())));
        }

        let mut child_groups: HashMap<usize, (Vec<JsonValue>, Vec<JsonValue>, bool)> =
            HashMap::new();
        let mut order: Vec<usize> = Vec::new();

        while let Some(ev) = self.next_non_comment()? {
            match ev {
                XmlEvent::Text(t) if t.bytes().all(is_xml_whitespace) => {}
                XmlEvent::StartElement {
                    local_name,
                    namespace_uri,
                    attributes: child_attrs,
                    namespaces: child_ns,
                    ..
                } => {
                    self.charge()?;
                    let Some((idx, field)) = members
                        .iter()
                        .enumerate()
                        .find(|(_, m)| m.kind != FhirKind::Attribute && m.name == local_name)
                    else {
                        return Err(XmlJsonError::new(
                            XmlJsonErrorKind::FhirViolation,
                            "Unexpected child element in FHIR R4 resource or complex type.",
                        ));
                    };
                    let bit = if idx < 128 { 1u128 << idx } else { 0 };
                    if !field.repeats && (seen_bits & bit) != 0 {
                        return Err(XmlJsonError::new(
                            XmlJsonErrorKind::DuplicateKey,
                            "Duplicate non-repeating FHIR element.",
                        ));
                    }
                    seen_bits |= bit;

                    if field.kind == FhirKind::Xhtml {
                        if namespace_uri.as_deref() != Some(XHTML_NAMESPACE) {
                            return Err(XmlJsonError::new(
                                XmlJsonErrorKind::FhirViolation,
                                "FHIR Narrative.div must use XHTML namespace.",
                            ));
                        }
                        let div = self.read_xhtml_div(&child_attrs, &child_ns)?;
                        entries.push((field.name.to_owned(), div));
                        continue;
                    }

                    if namespace_uri.as_deref() != Some(FHIR_NAMESPACE) {
                        return Err(XmlJsonError::new(
                            XmlJsonErrorKind::FhirViolation,
                            "FHIR child element must use namespace http://hl7.org/fhir.",
                        ));
                    }

                    if field.kind.is_primitive() {
                        let (prim, shadow) =
                            self.read_primitive_element(field.kind, &child_attrs)?;
                        let entry = child_groups.entry(idx).or_insert_with(|| {
                            order.push(idx);
                            (Vec::new(), Vec::new(), false)
                        });
                        entry.0.push(prim.unwrap_or(JsonValue::Null));
                        if let Some(sh) = shadow {
                            entry.2 = true;
                            entry.1.push(sh);
                        } else {
                            entry.1.push(JsonValue::Null);
                        }
                    } else {
                        let val = if field.kind == FhirKind::Resource {
                            self.read_wrapped_resource()?
                        } else {
                            self.read_complex_body(field.kind, &child_attrs)?
                        };
                        let entry = child_groups.entry(idx).or_insert_with(|| {
                            order.push(idx);
                            (Vec::new(), Vec::new(), false)
                        });
                        entry.0.push(val);
                    }
                }
                XmlEvent::EndElement { .. } => break,
                _ => {
                    return Err(XmlJsonError::new(
                        XmlJsonErrorKind::FhirViolation,
                        "Unexpected text or event inside FHIR complex element.",
                    ));
                }
            }
        }

        // Validate FHIR structural invariants matching CoreXml.Json.
        if kind == FhirKind::Extension {
            // Index 1 is `url`; remaining bits represent nested extension or exactly one value[x].
            if (seen_bits & 2) == 0 || (seen_bits >> 2).count_ones() != 1 {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::FhirViolation,
                    "FHIR Extension requires url and either nested extension(s) or exactly one value[x].",
                ));
            }
        }
        if kind == FhirKind::Narrative && (seen_bits & 12) != 12 {
            return Err(XmlJsonError::new(
                XmlJsonErrorKind::FhirViolation,
                "FHIR Narrative requires both status and XHTML div.",
            ));
        }

        for idx in order {
            let Some(field) = members.get(idx) else {
                continue;
            };
            let Some((mut vals, shadows, has_shadow)) = child_groups.remove(&idx) else {
                continue;
            };
            if field.repeats {
                if vals.iter().any(|v| !matches!(v, JsonValue::Null)) {
                    entries.push((field.name.to_owned(), JsonValue::Array(vals)));
                }
                if has_shadow {
                    entries.push((format!("_{}", field.name), JsonValue::Array(shadows)));
                }
            } else {
                if let Some(one) = vals.pop()
                    && !matches!(one, JsonValue::Null)
                {
                    entries.push((field.name.to_owned(), one));
                }
                if has_shadow {
                    let mut sh_iter = shadows.into_iter();
                    if let Some(sh) = sh_iter.next()
                        && !matches!(sh, JsonValue::Null)
                    {
                        entries.push((format!("_{}", field.name), sh));
                    }
                }
            }
        }

        Ok(JsonValue::Object(entries))
    }
}

// ============================================================================
// FHIR R4 JSON -> XML (emits canonical FHIR XSD element sequence order)
// ============================================================================

/// Transcodes a bounded FHIR R4 Directory JSON resource into canonical FHIR XML bytes.
pub fn fhir_json_to_xml(
    utf8_json: &[u8],
    options: &XmlJsonTranscodeOptions,
) -> Result<ScrubbedBuf, XmlJsonError> {
    let root = parse_json(utf8_json, options)?;
    let obj = root.as_object().ok_or_else(|| {
        XmlJsonError::new(
            XmlJsonErrorKind::FhirViolation,
            "FHIR JSON root must be an object.",
        )
    })?;
    let rt = find_field(obj, "resourceType")
        .and_then(JsonValue::as_str)
        .ok_or_else(|| {
            XmlJsonError::new(
                XmlJsonErrorKind::FhirViolation,
                "FHIR JSON resource is missing string property 'resourceType'.",
            )
        })?;
    let kind = FhirKind::from_resource_name(rt)?;
    let mut writer = Utf8XmlWriter::new(options.writer_options());
    writer.write_start_element_ns(None, rt, Some(FHIR_NAMESPACE))?;
    write_fhir_object(&mut writer, kind, obj, options, 1)?;
    writer.write_end_element()?;
    let out = writer.finish()?;
    if out.len() > options.max_document_bytes {
        return Err(XmlJsonError::new(
            XmlJsonErrorKind::LimitExceeded,
            "FHIR XML output exceeds max_document_bytes.",
        ));
    }
    Ok(out)
}

fn find_field<'a>(obj: &'a [(String, JsonValue)], name: &str) -> Option<&'a JsonValue> {
    obj.iter().find(|(k, _)| k == name).map(|(_, v)| v)
}

fn write_fhir_object(
    writer: &mut Utf8XmlWriter,
    kind: FhirKind,
    obj: &[(String, JsonValue)],
    options: &XmlJsonTranscodeOptions,
    depth: usize,
) -> Result<(), XmlJsonError> {
    if depth > options.max_depth {
        return Err(XmlJsonError::new(
            XmlJsonErrorKind::LimitExceeded,
            "FHIR XML nesting depth exceeds max_depth.",
        ));
    }
    let members = members_of(kind)?;

    // Reject unknown JSON properties.
    for (k, _) in obj {
        if k == "resourceType" {
            continue;
        }
        if let Some(base) = k.strip_prefix('_') {
            if !members
                .iter()
                .any(|m| m.name == base && m.kind.is_primitive())
            {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::FhirViolation,
                    "Unexpected FHIR primitive shadow property.",
                ));
            }
            continue;
        }
        if !members.iter().any(|m| m.name == k) {
            return Err(XmlJsonError::new(
                XmlJsonErrorKind::FhirViolation,
                "Unexpected property in FHIR R4 JSON resource.",
            ));
        }
    }

    // Emit attributes first.
    for field in members {
        if field.kind == FhirKind::Attribute
            && let Some(val) = find_field(obj, field.name)
        {
            let s = format_fhir_primitive(FhirKind::String, val)?;
            writer.write_attribute(field.name, &s)?;
        }
    }

    // Emit child elements strictly in canonical FHIR R4 XSD sequence order.
    for field in members {
        if field.kind == FhirKind::Attribute {
            continue;
        }
        let val = find_field(obj, field.name);
        let shadow_name = format!("_{}", field.name);
        let shadow = if field.kind.is_primitive() {
            find_field(obj, &shadow_name)
        } else {
            None
        };
        if val.is_none() && shadow.is_none() {
            continue;
        }

        if field.kind.is_primitive() {
            if field.repeats {
                let vals = match val {
                    Some(JsonValue::Array(a)) => a.as_slice(),
                    Some(_) => {
                        return Err(XmlJsonError::new(
                            XmlJsonErrorKind::FhirViolation,
                            "Repeating FHIR primitive must be a JSON array.",
                        ));
                    }
                    None => &[],
                };
                let shs = match shadow {
                    Some(JsonValue::Array(a)) => a.as_slice(),
                    Some(_) => {
                        return Err(XmlJsonError::new(
                            XmlJsonErrorKind::FhirViolation,
                            "Repeating FHIR _field shadow must be a JSON array.",
                        ));
                    }
                    None => &[],
                };
                let max_len = vals.len().max(shs.len());
                for i in 0..max_len {
                    write_fhir_primitive_elem(
                        writer,
                        field.name,
                        field.kind,
                        vals.get(i),
                        shs.get(i),
                        options,
                        depth.saturating_add(1),
                    )?;
                }
            } else {
                write_fhir_primitive_elem(
                    writer,
                    field.name,
                    field.kind,
                    val,
                    shadow,
                    options,
                    depth.saturating_add(1),
                )?;
            }
            continue;
        }

        let Some(v) = val else {
            continue;
        };
        if field.repeats {
            let JsonValue::Array(items) = v else {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::FhirViolation,
                    "Repeating FHIR element must be a JSON array.",
                ));
            };
            for item in items {
                write_fhir_complex_field(writer, field, item, options, depth.saturating_add(1))?;
            }
        } else {
            write_fhir_complex_field(writer, field, v, options, depth.saturating_add(1))?;
        }
    }
    Ok(())
}

fn write_fhir_primitive_elem(
    writer: &mut Utf8XmlWriter,
    name: &str,
    kind: FhirKind,
    val: Option<&JsonValue>,
    shadow: Option<&JsonValue>,
    options: &XmlJsonTranscodeOptions,
    depth: usize,
) -> Result<(), XmlJsonError> {
    if depth > options.max_depth {
        return Err(XmlJsonError::new(
            XmlJsonErrorKind::LimitExceeded,
            "FHIR XML nesting depth exceeds max_depth.",
        ));
    }
    let real_val = val.filter(|v| !matches!(v, JsonValue::Null));
    let real_shadow = shadow.filter(|s| !matches!(s, JsonValue::Null));
    if real_val.is_none() && real_shadow.is_none() {
        return Ok(());
    }
    writer.write_start_element_ns(None, name, Some(FHIR_NAMESPACE))?;
    if let Some(sh) = real_shadow {
        let sh_obj = sh.as_object().ok_or_else(|| {
            XmlJsonError::new(
                XmlJsonErrorKind::FhirViolation,
                "FHIR primitive _field extension must be a JSON object.",
            )
        })?;
        if let Some(id_val) = find_field(sh_obj, "id") {
            let id_s = format_fhir_primitive(FhirKind::String, id_val)?;
            writer.write_attribute("id", &id_s)?;
        }
        if let Some(v) = real_val {
            let s = format_fhir_primitive(kind, v)?;
            writer.write_attribute("value", &s)?;
        }
        if let Some(exts) = find_field(sh_obj, "extension") {
            let JsonValue::Array(arr) = exts else {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::FhirViolation,
                    "FHIR _field.extension must be a JSON array.",
                ));
            };
            for ext in arr {
                let ext_obj = ext.as_object().ok_or_else(|| {
                    XmlJsonError::new(
                        XmlJsonErrorKind::FhirViolation,
                        "FHIR Extension entry must be a JSON object.",
                    )
                })?;
                writer.write_start_element_ns(None, "extension", Some(FHIR_NAMESPACE))?;
                write_fhir_object(writer, FhirKind::Extension, ext_obj, options, depth + 1)?;
                writer.write_end_element()?;
            }
        }
    } else if let Some(v) = real_val {
        let s = format_fhir_primitive(kind, v)?;
        writer.write_attribute("value", &s)?;
    }
    writer.write_end_element()?;
    Ok(())
}

fn write_fhir_complex_field(
    writer: &mut Utf8XmlWriter,
    field: &FhirField,
    val: &JsonValue,
    options: &XmlJsonTranscodeOptions,
    depth: usize,
) -> Result<(), XmlJsonError> {
    if field.kind == FhirKind::Xhtml {
        let xhtml = val.as_str().ok_or_else(|| {
            XmlJsonError::new(
                XmlJsonErrorKind::FhirViolation,
                "FHIR Narrative.div must be an XHTML string.",
            )
        })?;
        return copy_validated_xhtml(writer, xhtml, options, depth);
    }
    let obj = val.as_object().ok_or_else(|| {
        XmlJsonError::new(
            XmlJsonErrorKind::FhirViolation,
            "FHIR complex element must be a JSON object.",
        )
    })?;
    if field.kind == FhirKind::Resource {
        let rt = find_field(obj, "resourceType")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| {
                XmlJsonError::new(
                    XmlJsonErrorKind::FhirViolation,
                    "Embedded FHIR resource is missing 'resourceType'.",
                )
            })?;
        let rkind = FhirKind::from_resource_name(rt)?;
        writer.write_start_element_ns(None, field.name, Some(FHIR_NAMESPACE))?;
        writer.write_start_element_ns(None, rt, Some(FHIR_NAMESPACE))?;
        write_fhir_object(writer, rkind, obj, options, depth.saturating_add(1))?;
        writer.write_end_element()?;
        writer.write_end_element()?;
        return Ok(());
    }
    writer.write_start_element_ns(None, field.name, Some(FHIR_NAMESPACE))?;
    write_fhir_object(writer, field.kind, obj, options, depth)?;
    writer.write_end_element()?;
    Ok(())
}

fn copy_validated_xhtml(
    writer: &mut Utf8XmlWriter,
    xhtml: &str,
    options: &XmlJsonTranscodeOptions,
    start_depth: usize,
) -> Result<(), XmlJsonError> {
    validate_xml10_text(xhtml)?;
    let mut reader = Utf8XmlReader::new(xhtml.as_bytes(), options.reader_options())?;
    let mut saw_root = false;
    let mut depth = 0usize;
    while let Some(ev) = reader.read_event()? {
        match ev {
            XmlEvent::XmlDeclaration(_) | XmlEvent::Comment(_) => {}
            XmlEvent::ProcessingInstruction { .. } => {
                if options.reject_processing_instructions {
                    return Err(XmlJsonError::new(
                        XmlJsonErrorKind::ProcessingInstructionProhibited,
                        "Processing instructions are prohibited inside XHTML Narrative.div.",
                    ));
                }
            }
            XmlEvent::StartElement {
                prefix,
                local_name,
                namespace_uri,
                attributes,
                ..
            } => {
                if !saw_root {
                    if local_name != "div" || namespace_uri.as_deref() != Some(XHTML_NAMESPACE) {
                        return Err(XmlJsonError::new(
                            XmlJsonErrorKind::FhirViolation,
                            "FHIR Narrative.div root must be <div xmlns=\"http://www.w3.org/1999/xhtml\">.",
                        ));
                    }
                    saw_root = true;
                }
                depth = depth.saturating_add(1);
                if start_depth.saturating_add(depth) > options.max_depth {
                    return Err(XmlJsonError::new(
                        XmlJsonErrorKind::LimitExceeded,
                        "XHTML narrative depth exceeds max_depth.",
                    ));
                }
                writer.write_start_element_ns(
                    prefix.as_deref(),
                    &local_name,
                    namespace_uri.as_deref(),
                )?;
                for a in attributes {
                    validate_xml10_text(a.value.as_str())?;
                    writer.write_attribute_ns(
                        a.prefix.as_deref(),
                        &a.local_name,
                        a.namespace_uri.as_deref(),
                        a.value.as_str(),
                    )?;
                }
            }
            XmlEvent::Text(t) | XmlEvent::CData(t) => {
                validate_xml10_text(t.as_str())?;
                if depth > 0 {
                    writer.write_text(t.as_str())?;
                }
            }
            XmlEvent::EndElement { .. } => {
                writer.write_end_element()?;
                depth = depth.saturating_sub(1);
            }
        }
    }
    if !saw_root {
        return Err(XmlJsonError::new(
            XmlJsonErrorKind::FhirViolation,
            "FHIR Narrative.div is empty.",
        ));
    }
    Ok(())
}
