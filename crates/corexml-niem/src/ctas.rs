//! NIEM 5.2 / 6.0 (NDR 5.0 / 6.0) Conformance Target Attribute Specification (`CTAS`) validator.

use std::collections::HashSet;

use corexml_core::{Utf8XmlReaderOptions, XmlProcessingFailureKind};
use corexml_dom::{XmlDocument, XmlDocumentOptions};

use crate::models::{
    CTAS_30_NAMESPACE, CTAS_60_NAMESPACE, NiemDiagnostic, NiemDiagnosticSeverity,
    NiemValidationResult, NiemVersion, XSD_NAMESPACE,
};

/// Validates XSD schemas against NIEM 5.2 / 6.0 CTAS and core NDR rules.
#[derive(Debug, Clone, Copy, Default)]
pub struct NiemConformanceTargetValidator;

impl NiemConformanceTargetValidator {
    /// Validates UTF-8 XSD schema bytes against NIEM 5.2 / 6.0 CTAS and core NDR rules.
    #[must_use]
    pub fn validate_schema(
        xsd_utf8: &[u8],
        expected_version: NiemVersion,
        max_depth: usize,
        location: &str,
    ) -> NiemValidationResult {
        let mut diagnostics = Vec::new();
        let reader_opts = Utf8XmlReaderOptions {
            max_depth,
            allow_dtd: false,
            ..Utf8XmlReaderOptions::default()
        };
        let doc_opts = XmlDocumentOptions {
            reader_options: reader_opts,
            ..XmlDocumentOptions::default()
        };
        let doc = match XmlDocument::parse(xsd_utf8, doc_opts) {
            Ok(d) => d,
            Err(err) if err.kind == XmlProcessingFailureKind::DtdProhibited => {
                diagnostics.push(NiemDiagnostic::new(
                    "NIEM-DTD-PROHIBITED",
                    NiemDiagnosticSeverity::Error,
                    location,
                    err.to_string(),
                ));
                return NiemValidationResult::new(expected_version, Vec::new(), diagnostics, 1);
            }
            Err(err) => {
                diagnostics.push(NiemDiagnostic::new(
                    "NIEM-XML-SYNTAX",
                    NiemDiagnosticSeverity::Error,
                    location,
                    err.to_string(),
                ));
                return NiemValidationResult::new(expected_version, Vec::new(), diagnostics, 1);
            }
        };

        Self::validate_document(&doc, expected_version, location)
    }

    /// Validates a parsed [`XmlDocument`] XSD schema against NIEM 5.2 / 6.0 CTAS and NDR rules.
    #[must_use]
    pub fn validate_document(
        doc: &XmlDocument,
        expected_version: NiemVersion,
        location: &str,
    ) -> NiemValidationResult {
        let mut diagnostics = Vec::new();
        let mut targets = Vec::new();
        let root = doc.root();

        if root.namespace_uri() != XSD_NAMESPACE || root.local_name() != "schema" {
            diagnostics.push(NiemDiagnostic::new(
                "NIEM-ROOT",
                NiemDiagnosticSeverity::Error,
                location,
                "Document root must be xs:schema.",
            ));
            return NiemValidationResult::new(expected_version, targets, diagnostics, 1);
        }

        let ctas30 = root.attribute("conformanceTargets", CTAS_30_NAMESPACE);
        let ctas60 = root.attribute("conformanceTargets", CTAS_60_NAMESPACE);

        let mut detected = NiemVersion::Unknown;
        let mut raw_targets: Option<&str> = None;
        match (ctas30, ctas60) {
            (Some(_), Some(_)) => {
                diagnostics.push(NiemDiagnostic::new(
                    "NIEM-CTAS-MIXED",
                    NiemDiagnosticSeverity::Error,
                    location,
                    "Schema declares both CTAS 3.0 and CTAS 6.0 conformanceTargets attributes.",
                ));
            }
            (None, Some(t60)) => {
                detected = NiemVersion::Niem60;
                raw_targets = Some(t60);
            }
            (Some(t30), None) => {
                detected = NiemVersion::Niem52;
                raw_targets = Some(t30);
            }
            (None, None) => {
                diagnostics.push(NiemDiagnostic::new(
                    "CTAS-MISSING",
                    NiemDiagnosticSeverity::Error,
                    location,
                    "Schema is missing required ct:conformanceTargets attribute.",
                ));
            }
        }

        if expected_version != NiemVersion::Unknown
            && detected != NiemVersion::Unknown
            && detected != expected_version
        {
            diagnostics.push(NiemDiagnostic::new(
                "CTAS-VERSION-MISMATCH",
                NiemDiagnosticSeverity::Error,
                location,
                format!("Expected {expected_version:?} conformanceTargets, found {detected:?}."),
            ));
        }

        let mut is_ref_or_ext = false;
        if let Some(raw) = raw_targets {
            if raw.trim().is_empty() {
                diagnostics.push(NiemDiagnostic::new(
                    "CTAS-EMPTY",
                    NiemDiagnosticSeverity::Error,
                    location,
                    "ct:conformanceTargets must contain at least one URI.",
                ));
            } else {
                let mut seen = HashSet::new();
                for token in raw.split_whitespace() {
                    if !seen.insert(token) {
                        diagnostics.push(NiemDiagnostic::new(
                            "CTAS-DUP-TARGET",
                            NiemDiagnosticSeverity::Error,
                            location,
                            format!("Duplicate conformance target '{token}'."),
                        ));
                        continue;
                    }
                    targets.push(token.to_owned());
                    if token.contains("#ReferenceSchemaDocument")
                        || token.contains("#ExtensionSchemaDocument")
                    {
                        is_ref_or_ext = true;
                    }
                    if detected == NiemVersion::Niem60
                        && token.starts_with("http://reference.niem.gov/")
                    {
                        diagnostics.push(NiemDiagnostic::new(
                            "NIEM-CTAS-MIXED",
                            NiemDiagnosticSeverity::Error,
                            location,
                            format!(
                                "NIEM 6.0 CTAS attribute references legacy NDR 5.0 target '{token}'."
                            ),
                        ));
                    } else if detected == NiemVersion::Niem52
                        && token.starts_with("https://docs.oasis-open.org/niemopen/")
                    {
                        diagnostics.push(NiemDiagnostic::new(
                            "NIEM-CTAS-MIXED",
                            NiemDiagnosticSeverity::Error,
                            location,
                            format!("NIEM 5.2 CTAS attribute references NDR 6.0 target '{token}'."),
                        ));
                    }
                }
            }
        }

        if root
            .attribute("targetNamespace", "")
            .is_none_or(|v| v.trim().is_empty())
        {
            diagnostics.push(NiemDiagnostic::new(
                "NDR-TARGET-NS",
                NiemDiagnosticSeverity::Error,
                location,
                "NIEM schema must declare a non-empty targetNamespace.",
            ));
        }

        if root.attribute("elementFormDefault", "") != Some("qualified") {
            diagnostics.push(NiemDiagnostic::new(
                "NDR-ELEM-FORM",
                NiemDiagnosticSeverity::Error,
                location,
                "NIEM schema must set elementFormDefault=\"qualified\".",
            ));
        }

        for child in root.child_elements() {
            if child.namespace_uri() != XSD_NAMESPACE {
                continue;
            }
            match child.local_name() {
                "redefine" => {
                    diagnostics.push(NiemDiagnostic::new(
                        "NDR-NO-REDEFINE",
                        NiemDiagnosticSeverity::Error,
                        format!("{location}/xs:redefine"),
                        "xs:redefine is prohibited by NIEM NDR.",
                    ));
                }
                "complexType" => {
                    let name = child.attribute("name", "").unwrap_or("");
                    if is_ref_or_ext && !name.is_empty() && !name.ends_with("Type") {
                        diagnostics.push(NiemDiagnostic::new(
                            "NDR-TYPE-SUFFIX",
                            NiemDiagnosticSeverity::Error,
                            format!("{location}/xs:complexType[@name='{name}']"),
                            format!("NIEM complexType '{name}' must end with 'Type'."),
                        ));
                    }
                    if is_ref_or_ext && child.first_child_element("all", XSD_NAMESPACE).is_some() {
                        diagnostics.push(NiemDiagnostic::new(
                            "NDR-NO-XS-ALL",
                            NiemDiagnosticSeverity::Error,
                            format!("{location}/xs:complexType[@name='{name}']/xs:all"),
                            "xs:all is prohibited in NIEM Reference/Extension schemas.",
                        ));
                    }
                }
                "element" => {
                    let name = child.attribute("name", "").unwrap_or("");
                    if is_ref_or_ext
                        && child
                            .first_child_element("complexType", XSD_NAMESPACE)
                            .is_some()
                    {
                        diagnostics.push(NiemDiagnostic::new(
                            "NDR-NO-ANON-TYPE",
                            NiemDiagnosticSeverity::Error,
                            format!("{location}/xs:element[@name='{name}']"),
                            "Global NIEM elements must not use anonymous complexType definitions.",
                        ));
                    }
                }
                _ => {}
            }
        }

        let effective_version = if detected == NiemVersion::Unknown {
            expected_version
        } else {
            detected
        };
        NiemValidationResult::new(effective_version, targets, diagnostics, 1)
    }
}
