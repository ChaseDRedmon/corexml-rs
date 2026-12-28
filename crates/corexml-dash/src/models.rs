//! Typed models for MPEG-DASH MPD manifests, segment timelines, and MPD patch documents.

use std::collections::BTreeMap;

use crate::duration::DashDuration;
use crate::error::MPD_NAMESPACE;

/// Root MPEG-DASH Media Presentation Description (`<MPD>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashMpd {
    /// MPD namespace URI (defaults to [`MPD_NAMESPACE`]).
    pub namespace_uri: String,
    /// Manifest presentation type (`static` or `dynamic`).
    pub mpd_type: String,
    /// Optional profile list URI(s).
    pub profiles: Option<String>,
    /// Optional `mediaPresentationDuration`.
    pub media_presentation_duration: Option<DashDuration>,
    /// Optional `minBufferTime`.
    pub min_buffer_time: Option<DashDuration>,
    /// Optional `minimumUpdatePeriod`.
    pub minimum_update_period: Option<DashDuration>,
    /// Optional `timeShiftBufferDepth`.
    pub time_shift_buffer_depth: Option<DashDuration>,
    /// Optional `suggestedPresentationDelay`.
    pub suggested_presentation_delay: Option<DashDuration>,
    /// Optional ISO 8601 `availabilityStartTime`.
    pub availability_start_time: Option<String>,
    /// Optional ISO 8601 `publishTime`.
    pub publish_time: Option<String>,
    /// Manifest-level `<BaseURL>` elements.
    pub base_urls: Vec<String>,
    /// `<Period>` entries.
    pub periods: Vec<DashPeriod>,
    /// Preserved extension attributes.
    pub extra_attributes: BTreeMap<String, String>,
}

impl Default for DashMpd {
    fn default() -> Self {
        Self {
            namespace_uri: MPD_NAMESPACE.to_owned(),
            mpd_type: "static".to_owned(),
            profiles: None,
            media_presentation_duration: None,
            min_buffer_time: None,
            minimum_update_period: None,
            time_shift_buffer_depth: None,
            suggested_presentation_delay: None,
            availability_start_time: None,
            publish_time: None,
            base_urls: Vec::new(),
            periods: Vec::new(),
            extra_attributes: BTreeMap::new(),
        }
    }
}

/// DASH `<Period>` entry.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DashPeriod {
    /// Optional `@id`.
    pub id: Option<String>,
    /// Optional `@start`.
    pub start: Option<DashDuration>,
    /// Optional `@duration`.
    pub duration: Option<DashDuration>,
    /// Optional `xlink:href` remote period target.
    pub xlink_href: Option<String>,
    /// Optional `xlink:actuate`.
    pub xlink_actuate: Option<String>,
    /// Period-level `<BaseURL>` entries.
    pub base_urls: Vec<String>,
    /// `<AdaptationSet>` entries.
    pub adaptation_sets: Vec<DashAdaptationSet>,
    /// Preserved extension attributes.
    pub extra_attributes: BTreeMap<String, String>,
}

/// DASH `<AdaptationSet>` entry.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DashAdaptationSet {
    /// Optional `@id`.
    pub id: Option<String>,
    /// Optional `@contentType`.
    pub content_type: Option<String>,
    /// Optional `@mimeType`.
    pub mime_type: Option<String>,
    /// Optional `@codecs`.
    pub codecs: Option<String>,
    /// Optional `@lang`.
    pub lang: Option<String>,
    /// Optional `@segmentAlignment`.
    pub segment_alignment: Option<bool>,
    /// Optional shared `<SegmentTemplate>`.
    pub segment_template: Option<DashSegmentTemplate>,
    /// `<Representation>` entries.
    pub representations: Vec<DashRepresentation>,
    /// Preserved extension attributes.
    pub extra_attributes: BTreeMap<String, String>,
}

/// DASH `<Representation>` entry.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DashRepresentation {
    /// Optional `@id`.
    pub id: Option<String>,
    /// Optional `@bandwidth`.
    pub bandwidth: Option<i64>,
    /// Optional `@width`.
    pub width: Option<i32>,
    /// Optional `@height`.
    pub height: Option<i32>,
    /// Optional `@frameRate`.
    pub frame_rate: Option<String>,
    /// Optional `@mimeType`.
    pub mime_type: Option<String>,
    /// Optional `@codecs`.
    pub codecs: Option<String>,
    /// Representation-level `<BaseURL>` entries.
    pub base_urls: Vec<String>,
    /// Optional `<SegmentTemplate>` override.
    pub segment_template: Option<DashSegmentTemplate>,
    /// Preserved extension attributes.
    pub extra_attributes: BTreeMap<String, String>,
}

/// DASH `<SegmentTemplate>` descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashSegmentTemplate {
    /// `@timescale` (defaults to `1`).
    pub timescale: i64,
    /// `@startNumber` (defaults to `1`).
    pub start_number: i64,
    /// `@presentationTimeOffset`.
    pub presentation_time_offset: i64,
    /// Optional constant `@duration`.
    pub duration: Option<i64>,
    /// Optional `@initialization` URL template.
    pub initialization: Option<String>,
    /// Optional `@media` URL template.
    pub media: Option<String>,
    /// Optional `@availabilityTimeOffset` lexical decimal.
    pub availability_time_offset: Option<String>,
    /// Optional `@availabilityTimeComplete`.
    pub availability_time_complete: Option<bool>,
    /// `<SegmentTimeline>/<S>` entries.
    pub segment_timeline: Vec<DashSegmentTimelineEntry>,
    /// Preserved extension attributes.
    pub extra_attributes: BTreeMap<String, String>,
}

impl Default for DashSegmentTemplate {
    fn default() -> Self {
        Self {
            timescale: 1,
            start_number: 1,
            presentation_time_offset: 0,
            duration: None,
            initialization: None,
            media: None,
            availability_time_offset: None,
            availability_time_complete: None,
            segment_timeline: Vec::new(),
            extra_attributes: BTreeMap::new(),
        }
    }
}

/// Single `<S>` entry within a DASH `<SegmentTimeline>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DashSegmentTimelineEntry {
    /// Optional explicit start time `@t`.
    pub start_time: Option<i64>,
    /// Segment duration `@d` (must be strictly positive).
    pub duration: i64,
    /// Repeat count `@r` (`>= -1`; `-1` repeats until next explicit `@t` or Period end).
    pub repeat_count: i64,
    /// Optional low-latency chunk count `@k`.
    pub k: Option<i64>,
}

/// Single expanded segment emitted by [`crate::SegmentTimelineExpander`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DashExpandedSegment {
    /// Segment sequence number.
    pub number: i64,
    /// Start timestamp in `timescale` units.
    pub start_time: i64,
    /// Segment duration in `timescale` units.
    pub duration: i64,
    /// Timescale ticks per second.
    pub timescale: i64,
}

impl DashExpandedSegment {
    /// Exclusive end time in `timescale` units.
    #[must_use]
    pub const fn end_time(self) -> i64 {
        self.start_time.saturating_add(self.duration)
    }

    /// Exact duration as a [`DashDuration`].
    pub fn to_duration(self) -> Result<DashDuration, crate::error::DashError> {
        DashDuration::from_rational(i128::from(self.duration), i128::from(self.timescale))
    }

    /// Exact start offset as a [`DashDuration`].
    pub fn to_start_duration(self) -> Result<DashDuration, crate::error::DashError> {
        DashDuration::from_rational(i128::from(self.start_time), i128::from(self.timescale))
    }
}

/// DASH MPD Patch operation verb.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DashPatchOperationKind {
    /// `<add>` operation.
    Add,
    /// `<replace>` operation.
    Replace,
    /// `<remove>` operation.
    Remove,
}

/// Single bounded DASH MPD Patch operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashPatchOperation {
    /// Operation verb (`add`, `replace`, or `remove`).
    pub kind: DashPatchOperationKind,
    /// XPath-like selector (e.g. `/MPD/@publishTime`, `/MPD/Period[@id='p1']/...`).
    pub selector: String,
    /// Optional `@pos` (`prepend`, `append`, `before`, `after`).
    pub position: Option<String>,
    /// Optional `@type`.
    pub node_type: Option<String>,
    /// Optional replacement/added scalar value.
    pub value: Option<String>,
    /// Optional `<S>` entry payload for `SegmentTimeline` mutations.
    pub segment_entry: Option<DashSegmentTimelineEntry>,
}

/// Parsed MPEG-DASH `<Patch>` document.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DashPatchDocument {
    /// Optional `@mpdId`.
    pub mpd_id: Option<String>,
    /// Optional `@originalPublishTime`.
    pub original_publish_time: Option<String>,
    /// Ordered patch operations.
    pub operations: Vec<DashPatchOperation>,
}
