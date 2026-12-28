//! IMSC 1.1/1.2 Text & Image and EBU-TT-D validators for `corexml-timedtext`.

use crate::document::TtmlDocument;
use crate::error::{TtmlError, TtmlOptions};
use crate::timecode::TtmlTimebase;

/// Normative W3C IMSC 1.1 Text profile URI.
pub const IMSC_11_TEXT_PROFILE_URI: &str = "http://www.w3.org/ns/ttml/profile/imsc1.1/text";
/// Normative W3C IMSC 1.1 Image profile URI.
pub const IMSC_11_IMAGE_PROFILE_URI: &str = "http://www.w3.org/ns/ttml/profile/imsc1.1/image";
/// Normative W3C IMSC 1.2 Text profile URI.
pub const IMSC_12_TEXT_PROFILE_URI: &str = "http://www.w3.org/ns/ttml/profile/imsc1.2/text";
/// Normative W3C IMSC 1.2 Image profile URI.
pub const IMSC_12_IMAGE_PROFILE_URI: &str = "http://www.w3.org/ns/ttml/profile/imsc1.2/image";
/// Normative EBU-TT-D distribution profile identifier.
pub const EBU_TTD_PROFILE_NAME: &str = "urn:ebu:tt:distribution:2018-04";

/// IMSC profile target selected for validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ImscProfile {
    /// IMSC 1.1 Text profile.
    Imsc11Text,
    /// IMSC 1.1 Image profile.
    Imsc11Image,
    /// IMSC 1.2 Text profile.
    Imsc12Text,
    /// IMSC 1.2 Image profile.
    Imsc12Image,
}

impl ImscProfile {
    /// Returns the normative profile URI.
    #[must_use]
    pub const fn uri(self) -> &'static str {
        match self {
            Self::Imsc11Text => IMSC_11_TEXT_PROFILE_URI,
            Self::Imsc11Image => IMSC_11_IMAGE_PROFILE_URI,
            Self::Imsc12Text => IMSC_12_TEXT_PROFILE_URI,
            Self::Imsc12Image => IMSC_12_IMAGE_PROFILE_URI,
        }
    }

    /// Returns `true` for Text profiles.
    #[must_use]
    pub const fn is_text(self) -> bool {
        matches!(self, Self::Imsc11Text | Self::Imsc12Text)
    }
}

/// Severity of a timed-text validation issue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TtmlValidationSeverity {
    /// Non-fatal conformance warning.
    Warning,
    /// Error invalidating the document for the target profile.
    Error,
}

/// Single diagnostic issue emitted by [`ImscProfileValidator`] or [`EbuTtdValidator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtmlValidationIssue {
    /// Stable diagnostic code.
    pub code: String,
    /// Finding severity.
    pub severity: TtmlValidationSeverity,
    /// Human-readable message.
    pub message: String,
    /// Optional cue/style/region location identifier.
    pub location: Option<String>,
}

impl TtmlValidationIssue {
    /// Constructs an error issue.
    #[must_use]
    pub fn error(
        code: impl Into<String>,
        message: impl Into<String>,
        location: Option<String>,
    ) -> Self {
        Self {
            code: code.into(),
            severity: TtmlValidationSeverity::Error,
            message: message.into(),
            location,
        }
    }

    /// Constructs a warning issue.
    #[must_use]
    pub fn warning(
        code: impl Into<String>,
        message: impl Into<String>,
        location: Option<String>,
    ) -> Self {
        Self {
            code: code.into(),
            severity: TtmlValidationSeverity::Warning,
            message: message.into(),
            location,
        }
    }
}

/// Result returned by IMSC and EBU-TT-D validators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtmlValidationResult {
    /// Target profile identifier URI.
    pub profile: String,
    /// All emitted findings.
    pub issues: Vec<TtmlValidationIssue>,
}

impl TtmlValidationResult {
    /// Returns `true` iff no [`TtmlValidationSeverity::Error`] issues were recorded.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.issues
            .iter()
            .all(|i| i.severity != TtmlValidationSeverity::Error)
    }
}

/// Validates TTML documents against W3C IMSC 1.1/1.2 Text and Image profiles with zero external
/// font fetching.
#[derive(Debug, Default, Clone, Copy)]
pub struct ImscProfileValidator;

impl ImscProfileValidator {
    /// Parses and validates UTF-8 TTML bytes against `profile`.
    pub fn validate_utf8(
        utf8_xml: &[u8],
        profile: ImscProfile,
        options: &TtmlOptions,
    ) -> Result<TtmlValidationResult, TtmlError> {
        let doc = TtmlDocument::parse_utf8(utf8_xml, options)?;
        Ok(Self::validate_document(&doc, profile))
    }

    /// Validates a parsed [`TtmlDocument`] against `profile`.
    #[must_use]
    pub fn validate_document(doc: &TtmlDocument, profile: ImscProfile) -> TtmlValidationResult {
        let mut issues = Vec::new();
        for font_ref in &doc.external_font_references {
            issues.push(TtmlValidationIssue::error(
                "IMSC_EXTERNAL_FONT_FORBIDDEN",
                format!(
                    "External font reference '{font_ref}' is forbidden without offline embedding."
                ),
                None,
            ));
        }
        if doc.timecode_context.timebase != TtmlTimebase::Media {
            issues.push(TtmlValidationIssue::error(
                "IMSC_TIMEBASE_MEDIA_REQUIRED",
                "IMSC 1.1/1.2 requires ttp:timeBase=\"media\".",
                None,
            ));
        }
        if doc.language.as_deref().is_none_or(|l| l.trim().is_empty()) {
            issues.push(TtmlValidationIssue::warning(
                "IMSC_MISSING_LANG",
                "IMSC documents should declare xml:lang on <tt>.",
                None,
            ));
        }
        if profile.is_text() && doc.uses_smpte_images {
            issues.push(TtmlValidationIssue::error(
                "IMSC_TEXT_DISALLOWS_IMAGES",
                "IMSC Text profiles disallow <smpte:image> / smpte:backgroundImage payloads.",
                None,
            ));
        }
        if !profile.is_text() {
            let has_text_cue = doc.cues.iter().any(|c| !c.text.trim().is_empty());
            if has_text_cue {
                issues.push(TtmlValidationIssue::error(
                    "IMSC_IMAGE_DISALLOWS_TEXT_CUES",
                    "IMSC Image profiles disallow non-empty text content inside <p> cues.",
                    None,
                ));
            }
        }
        if let Some(ref declared) = doc.profile
            && !declared.is_empty()
            && declared != profile.uri()
        {
            issues.push(TtmlValidationIssue::warning(
                "IMSC_PROFILE_URI_MISMATCH",
                format!(
                    "Declared profile '{declared}' differs from validated profile '{}'.",
                    profile.uri()
                ),
                None,
            ));
        }
        validate_references_and_times(doc, &mut issues);
        TtmlValidationResult {
            profile: profile.uri().to_owned(),
            issues,
        }
    }
}

/// Validates TTML documents against the EBU-TT-D distribution profile.
#[derive(Debug, Default, Clone, Copy)]
pub struct EbuTtdValidator;

impl EbuTtdValidator {
    /// Parses and validates UTF-8 TTML bytes against EBU-TT-D.
    pub fn validate_utf8(
        utf8_xml: &[u8],
        options: &TtmlOptions,
    ) -> Result<TtmlValidationResult, TtmlError> {
        let doc = TtmlDocument::parse_utf8(utf8_xml, options)?;
        Ok(Self::validate_document(&doc))
    }

    /// Validates a parsed [`TtmlDocument`] against EBU-TT-D.
    #[must_use]
    pub fn validate_document(doc: &TtmlDocument) -> TtmlValidationResult {
        let mut issues = Vec::new();
        if doc.timecode_context.timebase != TtmlTimebase::Media {
            issues.push(TtmlValidationIssue::error(
                "EBUTTD_TIMEBASE_MEDIA_REQUIRED",
                "EBU-TT-D requires ttp:timeBase=\"media\".",
                None,
            ));
        }
        if doc.language.as_deref().is_none_or(|l| l.trim().is_empty()) {
            issues.push(TtmlValidationIssue::error(
                "EBUTTD_LANG_REQUIRED",
                "EBU-TT-D requires a non-empty xml:lang attribute on <tt>.",
                None,
            ));
        }
        if let Some(ref cell) = doc.cell_resolution {
            let valid = cell.split_once(' ').is_some_and(|(cols, rows)| {
                cols.parse::<u32>().is_ok_and(|c| c > 0) && rows.parse::<u32>().is_ok_and(|r| r > 0)
            });
            if !valid {
                issues.push(TtmlValidationIssue::error(
                    "EBUTTD_INVALID_CELL_RESOLUTION",
                    format!("Invalid ttp:cellResolution '{cell}'."),
                    None,
                ));
            }
        }
        if doc.uses_smpte_images {
            issues.push(TtmlValidationIssue::error(
                "EBUTTD_DISALLOWS_SMPTE_IMAGES",
                "EBU-TT-D disallows SMPTE image payloads.",
                None,
            ));
        }
        for font_ref in &doc.external_font_references {
            issues.push(TtmlValidationIssue::error(
                "EBUTTD_EXTERNAL_FONT_FORBIDDEN",
                format!("External font reference '{font_ref}' is forbidden in EBU-TT-D."),
                None,
            ));
        }
        validate_references_and_times(doc, &mut issues);
        TtmlValidationResult {
            profile: EBU_TTD_PROFILE_NAME.to_owned(),
            issues,
        }
    }
}

fn validate_references_and_times(doc: &TtmlDocument, issues: &mut Vec<TtmlValidationIssue>) {
    for cue in &doc.cues {
        if let Some(ref rid) = cue.region_id
            && !doc.regions.contains_key(rid)
        {
            issues.push(TtmlValidationIssue::error(
                "TTML_UNKNOWN_REGION",
                format!("Cue references undefined region '{rid}'."),
                cue.id.clone(),
            ));
        }
        if let Some(ref sid) = cue.style_id {
            for part in sid.split_whitespace() {
                if !doc.styles.contains_key(part) {
                    issues.push(TtmlValidationIssue::error(
                        "TTML_UNKNOWN_STYLE",
                        format!("Cue references undefined style '{part}'."),
                        cue.id.clone(),
                    ));
                }
            }
        }
        if cue.end <= cue.begin {
            issues.push(TtmlValidationIssue::error(
                "TTML_INVALID_CUE_INTERVAL",
                "Cue end time must be strictly greater than begin time.",
                cue.id.clone(),
            ));
        }
    }
}
