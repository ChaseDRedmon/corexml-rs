//! Namespace constants, errors, and bounded resource limits for `corexml-dash`.

use thiserror::Error;

/// MPEG-DASH MPD namespace URI.
pub const MPD_NAMESPACE: &str = "urn:mpeg:dash:schema:mpd:2011";
/// MPEG-DASH MPD Patch namespace URI.
pub const PATCH_NAMESPACE: &str = "urn:mpeg:dash:schema:mpd-patch:2020";

/// Error returned by DASH MPD parsing, writing, duration, timeline, patching, and XLink APIs.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{code}] {message}")]
pub struct DashError {
    /// Machine-readable error code.
    pub code: String,
    /// Human-readable diagnostic message.
    pub message: String,
}

impl DashError {
    /// Constructs a new [`DashError`].
    #[must_use]
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Bounded limits enforced across MPEG-DASH MPD operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashLimits {
    /// Maximum UTF-8 input document bytes (default 16 MiB).
    pub max_document_bytes: usize,
    /// Maximum XML element nesting depth (default 64).
    pub max_depth: usize,
    /// Maximum attributes per element (default 64).
    pub max_attributes_per_element: usize,
    /// Maximum `<Period>` elements per MPD (default 1,024).
    pub max_periods: usize,
    /// Maximum `<AdaptationSet>` elements per `<Period>` (default 256).
    pub max_adaptation_sets_per_period: usize,
    /// Maximum `<Representation>` elements per `<AdaptationSet>` (default 256).
    pub max_representations_per_set: usize,
    /// Maximum `<S>` entries per `<SegmentTimeline>` (default 100,000).
    pub max_segment_timeline_entries: usize,
    /// Maximum expanded repeat count `r` for a single `<S>` entry (default 100,000).
    pub max_repeat_count_per_entry: i64,
    /// Maximum total expanded segments produced by [`crate::SegmentTimelineExpander`] (default 200,000).
    pub max_expanded_segments: usize,
    /// Maximum operations in an MPD `<Patch>` document (default 1,024).
    pub max_patch_operations: usize,
    /// Maximum recursive `xlink:href` Period expansion depth (default 4).
    pub max_xlink_depth: usize,
    /// Maximum aggregate `xlink:href` Period expansions (default 16).
    pub max_xlink_expansions: usize,
}

impl Default for DashLimits {
    fn default() -> Self {
        Self {
            max_document_bytes: 16 * 1024 * 1024,
            max_depth: 64,
            max_attributes_per_element: 64,
            max_periods: 1_024,
            max_adaptation_sets_per_period: 256,
            max_representations_per_set: 256,
            max_segment_timeline_entries: 100_000,
            max_repeat_count_per_entry: 100_000,
            max_expanded_segments: 200_000,
            max_patch_operations: 1_024,
            max_xlink_depth: 4,
            max_xlink_expansions: 16,
        }
    }
}

impl DashLimits {
    /// Validates that all configured limits are strictly positive.
    pub fn validate(&self) -> Result<(), DashError> {
        if self.max_document_bytes == 0
            || self.max_depth == 0
            || self.max_attributes_per_element == 0
            || self.max_periods == 0
            || self.max_adaptation_sets_per_period == 0
            || self.max_representations_per_set == 0
            || self.max_segment_timeline_entries == 0
            || self.max_repeat_count_per_entry < 0
            || self.max_expanded_segments == 0
            || self.max_patch_operations == 0
        {
            return Err(DashError::new(
                "DASH_INVALID_LIMITS",
                "DashLimits must specify positive caps (and non-negative max_repeat_count_per_entry).",
            ));
        }
        Ok(())
    }
}
