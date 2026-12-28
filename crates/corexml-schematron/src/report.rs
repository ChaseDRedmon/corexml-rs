//! SVRL-aligned Schematron findings, validation reports, and SVRL XML export.

use corexml_core::{ScrubbedBuf, Utf8XmlWriter, Utf8XmlWriterOptions};

use crate::error::{SchematronError, SchematronFailureKind};

/// Normative ISO Schematron XML namespace URI.
pub const SCHEMATRON_NS_URI: &str = "http://purl.oclc.org/dsdl/schematron";

/// Normative ISO SVRL (Schematron Validation Report Language) namespace URI.
pub const SVRL_NS_URI: &str = "http://purl.oclc.org/dsdl/svrl";

/// Kind of ISO Schematron finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SchematronFindingKind {
    /// An `<assert>` test evaluated to `false`.
    FailedAssert,
    /// A `<report>` test evaluated to `true`.
    SuccessfulReport,
}

/// Severity derived from `@role` or `@flag`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SchematronSeverity {
    /// Error causing [`SchematronReport::is_valid`] to be `false`.
    Error,
    /// Warning (does not invalidate report).
    Warning,
    /// Informational finding.
    Information,
}

impl SchematronSeverity {
    /// Maps optional `@role` / `@flag` values to a finding severity.
    #[must_use]
    pub fn from_role_or_flag(
        kind: SchematronFindingKind,
        role: Option<&str>,
        flag: Option<&str>,
    ) -> Self {
        let token = role.or(flag).map(|s| s.trim().to_ascii_lowercase());
        match token.as_deref() {
            Some("error" | "fatal" | "fail") => Self::Error,
            Some("warning" | "warn") => Self::Warning,
            Some("info" | "information" | "note" | "hint") => Self::Information,
            _ => match kind {
                SchematronFindingKind::FailedAssert => Self::Error,
                SchematronFindingKind::SuccessfulReport => Self::Information,
            },
        }
    }
}

/// Structured SVRL-aligned finding emitted during validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchematronFinding {
    /// Failed assert vs. successful report.
    pub kind: SchematronFindingKind,
    /// Resolved finding severity.
    pub severity: SchematronSeverity,
    /// Active phase ID.
    pub phase: String,
    /// Enclosing pattern `@id`, if declared.
    pub pattern_id: Option<String>,
    /// Enclosing rule `@id`, if declared.
    pub rule_id: Option<String>,
    /// Matched rule `@context` pattern.
    pub rule_context: String,
    /// Assertion/report `@id`, if declared.
    pub assertion_id: Option<String>,
    /// Raw `@role` attribute, if declared.
    pub role: Option<String>,
    /// Raw `@flag` attribute, if declared.
    pub flag: Option<String>,
    /// Original `@test` expression.
    pub test: String,
    /// SVRL-style XPath location of the matched node.
    pub location: String,
    /// Rendered message text (including `<name>`, `<value-of>`, and `<diagnostic>` expansions).
    pub message: String,
    /// Referenced `@diagnostics` IDs.
    pub diagnostic_ids: Vec<String>,
    /// 0-indexed UTF-8 byte offset of the matched node, if known.
    pub byte_offset: Option<usize>,
}

/// Aggregated validation report returned by [`crate::SchematronSchema`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchematronReport {
    /// `true` iff zero [`SchematronSeverity::Error`] findings occurred and `truncated == false`.
    pub is_valid: bool,
    /// Resolved phase ID evaluated.
    pub phase: String,
    /// Optional schema `<title>`.
    pub title: Option<String>,
    /// Emitted findings in evaluation order.
    pub findings: Vec<SchematronFinding>,
    /// Total rule firings evaluated.
    pub rules_evaluated: u64,
    /// Total assert/report tests evaluated.
    pub assertions_evaluated: u64,
    /// Total shared XPath steps charged during validation.
    pub xpath_steps_evaluated: u64,
    /// `true` if validation stopped early due to a limit.
    pub truncated: bool,
}

impl SchematronReport {
    /// Constructs a new [`SchematronReport`], computing `is_valid`.
    #[must_use]
    pub fn new(
        phase: String,
        title: Option<String>,
        findings: Vec<SchematronFinding>,
        rules_evaluated: u64,
        assertions_evaluated: u64,
        xpath_steps_evaluated: u64,
        truncated: bool,
    ) -> Self {
        let is_valid = !truncated
            && findings
                .iter()
                .all(|f| f.severity != SchematronSeverity::Error);
        Self {
            is_valid,
            phase,
            title,
            findings,
            rules_evaluated,
            assertions_evaluated,
            xpath_steps_evaluated,
            truncated,
        }
    }

    /// Serializes this report as canonical ISO SVRL XML into a zero-on-drop [`ScrubbedBuf`].
    pub fn to_svrl_xml(&self) -> Result<ScrubbedBuf, SchematronError> {
        let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        let map_err = |e: corexml_core::XmlProcessingError| {
            SchematronError::new(
                SchematronFailureKind::SyntaxError,
                "CXML_SCH_SVRL_WRITE",
                e.message,
            )
        };
        w.write_start_element_ns(Some("svrl"), "schematron-output", Some(SVRL_NS_URI))
            .map_err(map_err)?;
        if let Some(ref title) = self.title {
            w.write_attribute("title", title).map_err(map_err)?;
        }
        w.write_attribute("phase", &self.phase).map_err(map_err)?;

        for finding in &self.findings {
            let elem = match finding.kind {
                SchematronFindingKind::FailedAssert => "failed-assert",
                SchematronFindingKind::SuccessfulReport => "successful-report",
            };
            w.write_start_element_ns(Some("svrl"), elem, Some(SVRL_NS_URI))
                .map_err(map_err)?;
            w.write_attribute("test", &finding.test).map_err(map_err)?;
            w.write_attribute("location", &finding.location)
                .map_err(map_err)?;
            if let Some(ref id) = finding.assertion_id {
                w.write_attribute("id", id).map_err(map_err)?;
            }
            if let Some(ref role) = finding.role {
                w.write_attribute("role", role).map_err(map_err)?;
            }
            if let Some(ref flag) = finding.flag {
                w.write_attribute("flag", flag).map_err(map_err)?;
            }
            w.write_start_element_ns(Some("svrl"), "text", Some(SVRL_NS_URI))
                .map_err(map_err)?;
            w.write_text(&finding.message).map_err(map_err)?;
            w.write_end_element().map_err(map_err)?;
            w.write_end_element().map_err(map_err)?;
        }
        w.write_end_element().map_err(map_err)?;
        w.finish().map_err(map_err)
    }
}
