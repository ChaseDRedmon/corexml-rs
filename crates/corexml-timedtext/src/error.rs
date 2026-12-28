//! Namespace constants, error types, and bounded options for `corexml-timedtext`.

use thiserror::Error;

/// W3C TTML 1/2 namespace URI.
pub const TTML_NS: &str = "http://www.w3.org/ns/ttml";
/// Legacy W3C DFXP / TTAF1 namespace URI.
pub const LEGACY_TTML_NS: &str = "http://www.w3.org/2006/10/ttaf1";
/// W3C TTML Parameter namespace URI (`ttp:`).
pub const PARAMETER_NS: &str = "http://www.w3.org/ns/ttml#parameter";
/// W3C TTML Styling namespace URI (`tts:`).
pub const STYLING_NS: &str = "http://www.w3.org/ns/ttml#styling";
/// W3C TTML Metadata namespace URI (`ttm:`).
pub const METADATA_NS: &str = "http://www.w3.org/ns/ttml#metadata";
/// W3C IMSC1 Parameter namespace URI (`ittp:`).
pub const IMSC_PARAMETER_NS: &str = "http://www.w3.org/ns/ttml/profile/imsc1#parameter";
/// W3C IMSC1 Styling namespace URI (`itts:`).
pub const IMSC_STYLING_NS: &str = "http://www.w3.org/ns/ttml/profile/imsc1#styling";
/// EBU-TT Metadata namespace URI (`ebuttm:`).
pub const EBU_TTM_NS: &str = "urn:ebu:tt:metadata";
/// EBU-TT Styling namespace URI (`ebutts:`).
pub const EBU_TTS_NS: &str = "urn:ebu:tt:style";
/// SMPTE ST 2052-1 (2010) namespace URI (`smpte:`).
pub const SMPTE_TT_2010_NS: &str = "http://www.smpte-ra.org/schemas/2052-1/2010/smpte-tt";
/// SMPTE ST 2052-1 (2013) namespace URI (`smpte:`).
pub const SMPTE_TT_2013_NS: &str = "http://www.smpte-ra.org/schemas/2052-1/2013/smpte-tt";

/// Failure categories emitted by `corexml-timedtext`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TtmlFailureKind {
    /// Malformed XML or prohibited DTD.
    InvalidXml,
    /// Invalid or overflowing timecode expression or context.
    InvalidTimecode,
    /// Style-chain cycle detected or invalid TTML structure.
    InvalidStructure,
    /// Invalid Base64 payload inside `<smpte:image>`.
    InvalidBase64,
    /// Configured document, depth, cue, style, region, or Base64 cap exceeded.
    LimitExceeded,
}

/// Error returned by TTML, IMSC, EBU-TT-D, and SMPTE-TT operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{code}] {message}")]
pub struct TtmlError {
    /// Machine-readable error code.
    pub code: String,
    /// Human-readable description.
    pub message: String,
    /// Coarse failure category.
    pub kind: TtmlFailureKind,
}

impl TtmlError {
    /// Constructs a new [`TtmlError`].
    #[must_use]
    pub fn new(kind: TtmlFailureKind, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            kind,
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Bounded limits controlling TTML and SMPTE-TT parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TtmlOptions {
    /// Maximum UTF-8 input document bytes (default 16 MiB).
    pub max_document_bytes: usize,
    /// Maximum XML element nesting depth (default 64).
    pub max_depth: usize,
    /// Maximum attributes per element (default 64).
    pub max_attributes_per_element: usize,
    /// Maximum `<p>` cue elements extracted (default 50,000).
    pub max_cues: usize,
    /// Maximum `<style>` declarations (default 4,096).
    pub max_styles: usize,
    /// Maximum `<region>` declarations (default 1,024).
    pub max_regions: usize,
    /// Maximum chained `style` inheritance depth (default 32).
    pub max_style_chain_depth: usize,
    /// Maximum aggregate decoded `<smpte:image>` bytes (default 8 MiB).
    pub max_base64_bytes: usize,
}

impl Default for TtmlOptions {
    fn default() -> Self {
        Self {
            max_document_bytes: 16 * 1024 * 1024,
            max_depth: 64,
            max_attributes_per_element: 64,
            max_cues: 50_000,
            max_styles: 4_096,
            max_regions: 1_024,
            max_style_chain_depth: 32,
            max_base64_bytes: 8 * 1024 * 1024,
        }
    }
}
