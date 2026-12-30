//! Options, configuration, findings, and telemetry report for `corexml-svg-sanitizer`.

use std::collections::HashSet;

/// Security and DoS-prevention bounds enforced by [`crate::sanitize_svg`] and [`crate::SvgSanitizer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SvgSanitizerOptions {
    /// Maximum UTF-8 input bytes (default 4 MiB).
    pub max_input_bytes: usize,
    /// Maximum XML element nesting depth (default 64).
    pub max_depth: usize,
    /// Maximum total elements scanned (default 16,384).
    pub max_elements: usize,
    /// Maximum attributes per element (default 64).
    pub max_attributes_per_element: usize,
    /// Maximum `<use>` reference nesting depth (default 8).
    pub max_use_depth: usize,
    /// Maximum expanded `<use>` instances before aborting DAG bombs (default 256).
    pub max_use_expansions: usize,
    /// Allow `data:image/png;base64,...` / `jpeg` / `gif` / `webp` / `bmp` raster URIs on
    /// `<image>` and `<feImage>` (default `false`).
    pub allow_data_raster_images: bool,
}

impl Default for SvgSanitizerOptions {
    fn default() -> Self {
        Self {
            max_input_bytes: 4 * 1024 * 1024,
            max_depth: 64,
            max_elements: 16_384,
            max_attributes_per_element: 64,
            max_use_depth: 8,
            max_use_expansions: 256,
            allow_data_raster_images: false,
        }
    }
}

/// Extended configuration for [`crate::SvgSanitizer`], adding policy flags and custom allowlists
/// while preserving [`SvgSanitizerOptions`] backwards compatibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SvgSanitizerConfig {
    /// Core quota and raster data-URI options.
    pub options: SvgSanitizerOptions,
    /// Strip XML comments (default `true`).
    pub strip_comments: bool,
    /// Strip XML processing instructions (default `true`; `<?xml-stylesheet?>` is always stripped).
    pub strip_processing_instructions: bool,
    /// Allow external `http://` and `https://` hyperlinks on `<a>` elements (default `false`).
    pub allow_external_links: bool,
    /// Allow `<style>` elements after strict CSS stylesheet sanitization (default `true`).
    pub allow_style_element: bool,
    /// Maximum findings retained in [`SvgSanitizationReport::findings`] (default `1024`).
    pub max_findings: usize,
    /// Optional custom element local-name allowlist (case-sensitive).
    pub allowed_elements: Option<HashSet<String>>,
    /// Optional custom unprefixed attribute allowlist (case-sensitive; `on*` always blocked).
    pub allowed_attributes: Option<HashSet<String>>,
    /// Optional custom CSS property allowlist (normalized to ASCII lowercase).
    pub allowed_css_properties: Option<HashSet<String>>,
}

impl Default for SvgSanitizerConfig {
    fn default() -> Self {
        Self {
            options: SvgSanitizerOptions::default(),
            strip_comments: true,
            strip_processing_instructions: true,
            allow_external_links: false,
            allow_style_element: true,
            max_findings: 1_024,
            allowed_elements: None,
            allowed_attributes: None,
            allowed_css_properties: None,
        }
    }
}

impl From<SvgSanitizerOptions> for SvgSanitizerConfig {
    fn from(options: SvgSanitizerOptions) -> Self {
        Self {
            options,
            ..Self::default()
        }
    }
}

/// Categorizes a non-fatal modification recorded during SVG sanitization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SvgSanitizationFindingKind {
    /// An XML comment was stripped.
    CommentStripped,
    /// An XML processing instruction (such as `<?xml-stylesheet?>`) was stripped.
    ProcessingInstructionStripped,
    /// A disallowed or unknown element and its subtree were stripped.
    ElementStripped,
    /// A disallowed, unknown, or event-handler attribute was stripped.
    AttributeStripped,
    /// An unsafe or disallowed URI attribute value was blocked and stripped.
    UriBlocked,
    /// A disallowed or unsafe CSS declaration property was stripped.
    CssPropertyStripped,
    /// A disallowed or malformed CSS rule or at-rule was stripped.
    CssRuleStripped,
    /// A `<style>` element was stripped.
    StyleElementStripped,
    /// An XML declaration was stripped during canonical UTF-8 re-serialization.
    XmlDeclarationStripped,
}

/// Describes a single item stripped or blocked during SVG sanitization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SvgSanitizationFinding {
    /// Sanitization action category.
    pub kind: SvgSanitizationFindingKind,
    /// Element, attribute, PI target, or CSS property/at-rule name.
    pub name: String,
    /// Concise static explanation of why the construct was stripped or blocked.
    pub reason: &'static str,
}

/// Detailed telemetry and counts of stripped constructs recorded during sanitization.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SvgSanitizationReport {
    /// Disallowed element subtrees dropped (without hoisting text).
    pub removed_elements: usize,
    /// Disallowed attributes and blocked URI attributes stripped.
    pub removed_attributes: usize,
    /// Unsafe CSS declarations and rules stripped from `style` attributes and `<style>` elements.
    pub removed_css_declarations: usize,
    /// Total comments and processing instructions dropped.
    pub removed_comments_or_pis: usize,
    /// XML comments stripped.
    pub stripped_comments: usize,
    /// XML processing instructions stripped.
    pub stripped_processing_instructions: usize,
    /// Unsafe or disallowed URI attribute values blocked.
    pub blocked_uris: usize,
    /// UTF-8 byte length of the sanitized SVG output.
    pub sanitized_byte_count: usize,
    /// Expanded `<use>` instance count computed across the document DAG.
    pub expanded_use_instance_count: usize,
    /// Maximum `<use>` nesting depth observed in the document DAG.
    pub max_observed_use_depth: usize,
    /// Bounded list of individual sanitization findings (counts remain exact past `max_findings`).
    pub findings: Vec<SvgSanitizationFinding>,
}

/// Internal bounded finding collector used by the sanitizer and CSS/URI modules.
#[derive(Debug)]
pub struct FindingRecorder {
    max_findings: usize,
    findings: Vec<SvgSanitizationFinding>,
}

impl FindingRecorder {
    /// Creates a recorder retaining at most `max_findings` entries.
    #[must_use]
    pub fn new(max_findings: usize) -> Self {
        Self {
            max_findings,
            findings: Vec::new(),
        }
    }

    /// Records a finding if capacity remains under `max_findings`.
    pub fn record(&mut self, kind: SvgSanitizationFindingKind, name: &str, reason: &'static str) {
        if self.findings.len() < self.max_findings {
            self.findings.push(SvgSanitizationFinding {
                kind,
                name: name.to_owned(),
                reason,
            });
        }
    }

    /// Consumes the recorder and returns collected findings.
    #[must_use]
    pub fn into_vec(self) -> Vec<SvgSanitizationFinding> {
        self.findings
    }
}
