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

    /// Returns `true` for IMSC 1.1 profiles.
    #[must_use]
    pub const fn is_imsc11(self) -> bool {
        matches!(self, Self::Imsc11Text | Self::Imsc11Image)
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
        if doc.uses_font_element {
            issues.push(TtmlValidationIssue::error(
                "IMSC_FONT_ELEMENT_FORBIDDEN",
                "IMSC 1.1/1.2 disallows embedded/external <font> elements.",
                None,
            ));
        }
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
        if profile.is_imsc11() {
            for feature in &doc.imsc12_features_used {
                issues.push(TtmlValidationIssue::error(
                    "IMSC_12_FEATURE_IN_11",
                    format!("IMSC 1.2 feature '{feature}' is not permitted under IMSC 1.1."),
                    None,
                ));
            }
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
            if !doc.uses_smpte_images {
                issues.push(TtmlValidationIssue::warning(
                    "IMSC_IMAGE_MISSING_MEDIA",
                    "IMSC Image profile document contains no <smpte:image> or smpte:backgroundImage media.",
                    None,
                ));
            }
        }
        if let Some(ref declared) = doc.profile
            && !declared.is_empty()
            && declared != profile.uri()
        {
            issues.push(TtmlValidationIssue::error(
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
        if !doc.has_explicit_timebase || doc.timecode_context.timebase != TtmlTimebase::Media {
            issues.push(TtmlValidationIssue::error(
                "EBUTTD_TIMEBASE_MEDIA_REQUIRED",
                "EBU-TT-D requires explicit ttp:timeBase=\"media\" on <tt>.",
                None,
            ));
        }
        if doc.has_explicit_drop_mode {
            issues.push(TtmlValidationIssue::error(
                "EBUTTD_DROP_MODE_FORBIDDEN",
                "EBU-TT-D disallows ttp:dropMode.",
                None,
            ));
        }
        if doc.has_explicit_tick_rate {
            issues.push(TtmlValidationIssue::error(
                "EBUTTD_TICK_RATE_FORBIDDEN",
                "EBU-TT-D disallows ttp:tickRate.",
                None,
            ));
        }
        if doc.uses_font_element {
            issues.push(TtmlValidationIssue::error(
                "EBUTTD_FONT_ELEMENT_FORBIDDEN",
                "EBU-TT-D disallows <font> elements.",
                None,
            ));
        }
        if doc.max_div_depth > 1 {
            issues.push(TtmlValidationIssue::error(
                "EBUTTD_NESTED_DIV_FORBIDDEN",
                "EBU-TT-D disallows nested <div> elements.",
                None,
            ));
        }
        for loc in &doc.missing_cue_timing_locations {
            issues.push(TtmlValidationIssue::error(
                "EBUTTD_CUE_BEGIN_REQUIRED",
                "EBU-TT-D requires explicit begin attribute on every <p> cue.",
                Some(loc.clone()),
            ));
        }
        for loc in &doc.cues_missing_explicit_end {
            issues.push(TtmlValidationIssue::error(
                "EBUTTD_CUE_END_REQUIRED",
                "EBU-TT-D requires explicit end attribute on every <p> cue.",
                Some(loc.clone()),
            ));
        }
        for loc in &doc.cues_with_dur {
            issues.push(TtmlValidationIssue::error(
                "EBUTTD_DUR_FORBIDDEN",
                "EBU-TT-D disallows dur attribute on <p> cues.",
                Some(loc.clone()),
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
            let parts: Vec<&str> = cell.split_whitespace().collect();
            let valid = match parts.as_slice() {
                [cols, rows] => {
                    cols.parse::<u32>().is_ok_and(|c| c > 0)
                        && rows.parse::<u32>().is_ok_and(|r| r > 0)
                }
                _ => false,
            };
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
    for (rid, loc) in &doc.unresolved_region_references {
        issues.push(TtmlValidationIssue::error(
            "TTML_UNKNOWN_REGION",
            format!("Reference to undefined region '{rid}'."),
            loc.clone(),
        ));
    }
    for (sid, loc) in &doc.unresolved_style_references {
        issues.push(TtmlValidationIssue::error(
            "TTML_UNKNOWN_STYLE",
            format!("Reference to undefined style '{sid}'."),
            loc.clone(),
        ));
    }
    for cue in &doc.cues {
        if cue.end <= cue.begin {
            issues.push(TtmlValidationIssue::error(
                "TTML_INVALID_CUE_INTERVAL",
                "Cue end time must be strictly greater than begin time.",
                cue.id.clone(),
            ));
        }
    }
}
