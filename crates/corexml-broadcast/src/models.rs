//! Constants, errors, options, and typed models for EBUCore v1.10, SMPTE BXF, and SCTE 224.

use corexml_core::{Utf8XmlReader, Utf8XmlReaderOptions, XmlProcessingFailureKind};
use thiserror::Error;

/// Default EBUCore v1.10 namespace URI.
pub const EBUCORE_DEFAULT_NS: &str = "urn:ebu:metadata-schema:ebucore";
/// Default SMPTE ST 2021-4 BXF namespace URI.
pub const BXF_DEFAULT_NS: &str = "http://smpte-ra.org/schemas/2021/2008/BXF";
/// Default SCTE 224 (ESNI) namespace URI.
pub const SCTE224_DEFAULT_NS: &str = "https://www.scte.org/schemas/224";

/// Error returned by EBUCore, BXF, and SCTE 224 streaming codecs.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{code}] {message}")]
pub struct BroadcastError {
    /// Machine-readable error code.
    pub code: String,
    /// Human-readable message.
    pub message: String,
}

impl BroadcastError {
    /// Constructs a new [`BroadcastError`].
    #[must_use]
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Bounded limits controlling broadcast XML parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BroadcastOptions {
    /// Maximum UTF-8 input bytes (default 16 MiB).
    pub max_document_bytes: usize,
    /// Maximum XML element nesting depth (default 64).
    pub max_depth: usize,
    /// Maximum attributes per element (default 64).
    pub max_attributes_per_element: usize,
    /// Maximum repeated collection items (default 50,000).
    pub max_items: usize,
}

impl Default for BroadcastOptions {
    fn default() -> Self {
        Self {
            max_document_bytes: 16 * 1024 * 1024,
            max_depth: 64,
            max_attributes_per_element: 64,
            max_items: 50_000,
        }
    }
}

pub(crate) fn make_reader<'a>(
    utf8_xml: &'a [u8],
    options: &BroadcastOptions,
) -> Result<Utf8XmlReader<'a>, BroadcastError> {
    if utf8_xml.len() > options.max_document_bytes {
        return Err(BroadcastError::new(
            "BROADCAST_LIMIT_BYTES",
            "Broadcast XML document exceeds max_document_bytes.",
        ));
    }
    Utf8XmlReader::new(
        utf8_xml,
        Utf8XmlReaderOptions {
            max_depth: options.max_depth,
            max_document_bytes: options.max_document_bytes,
            max_attributes_per_element: options.max_attributes_per_element,
            allow_dtd: false,
            zero_buffers_on_drop: true,
            ..Utf8XmlReaderOptions::default()
        },
    )
    .map_err(map_xml_err)
}

pub(crate) fn map_xml_err(err: corexml_core::XmlProcessingError) -> BroadcastError {
    let code = match err.kind {
        XmlProcessingFailureKind::DtdProhibited => "BROADCAST_DTD_PROHIBITED",
        XmlProcessingFailureKind::MaxDepthExceeded
        | XmlProcessingFailureKind::MaxSizeExceeded
        | XmlProcessingFailureKind::MaxAttributesExceeded => "BROADCAST_LIMIT_EXCEEDED",
        _ => "BROADCAST_INVALID_XML",
    };
    BroadcastError::new(code, err.message)
}

/// Localized/labeled EBUCore text value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbuCoreText {
    /// Text value.
    pub value: String,
    /// Optional `xml:lang`.
    pub language: Option<String>,
    /// Optional `@typeLabel`.
    pub type_label: Option<String>,
}

/// EBUCore identifier entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbuCoreIdentifier {
    /// Identifier value.
    pub value: String,
    /// Optional `@typeLabel`.
    pub type_label: Option<String>,
    /// Optional `@formatLabel`.
    pub format_label: Option<String>,
}

/// EBUCore creator/contributor entity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbuCoreEntity {
    /// Person or entity name.
    pub name: String,
    /// Optional role label.
    pub role: Option<String>,
    /// Optional organisation name.
    pub organisation: Option<String>,
}

/// EBUCore technical format description.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EbuCoreFormat {
    /// Optional `@formatId`.
    pub format_id: Option<String>,
    /// Optional duration string.
    pub duration: Option<String>,
    /// Optional MIME type.
    pub mime_type: Option<String>,
    /// Optional video width.
    pub video_width: Option<i32>,
    /// Optional video height.
    pub video_height: Option<i32>,
    /// Optional video frame rate string.
    pub video_frame_rate: Option<String>,
    /// Optional video codec.
    pub video_codec: Option<String>,
    /// Optional audio channel count.
    pub audio_channels: Option<i32>,
    /// Optional audio sample rate (Hz).
    pub audio_sample_rate: Option<i32>,
    /// Optional audio codec.
    pub audio_codec: Option<String>,
}

/// EBUCore `<coreMetadata>` payload.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EbuCoreMetadata {
    /// Titles.
    pub titles: Vec<EbuCoreText>,
    /// Descriptions.
    pub descriptions: Vec<EbuCoreText>,
    /// Identifiers.
    pub identifiers: Vec<EbuCoreIdentifier>,
    /// Creators.
    pub creators: Vec<EbuCoreEntity>,
    /// Technical formats.
    pub formats: Vec<EbuCoreFormat>,
    /// Languages.
    pub languages: Vec<String>,
    /// Rights statements.
    pub rights: Vec<String>,
    /// Creation date string.
    pub date_created: Option<String>,
}

/// Root EBUCore v1.10 document (`<ebuCoreMain>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EbuCoreDocument {
    /// Document namespace URI.
    pub namespace_uri: String,
    /// Optional `@version`.
    pub version: Option<String>,
    /// Optional `@xml:lang`.
    pub language: Option<String>,
    /// Core metadata section.
    pub core_metadata: EbuCoreMetadata,
}

impl Default for EbuCoreDocument {
    fn default() -> Self {
        Self {
            namespace_uri: EBUCORE_DEFAULT_NS.to_owned(),
            version: Some("1.10".to_owned()),
            language: None,
            core_metadata: EbuCoreMetadata::default(),
        }
    }
}

/// Scheduled event entry inside a SMPTE ST 2021-4 BXF schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BxfScheduledEvent {
    /// Unique event identifier.
    pub event_id: String,
    /// Event type.
    pub event_type: String,
    /// Event title.
    pub title: String,
    /// Optional house number.
    pub house_number: Option<String>,
    /// Optional start mode.
    pub start_mode: Option<String>,
    /// Optional start timestamp string.
    pub start_time: Option<String>,
    /// Optional duration string.
    pub duration: Option<String>,
}

/// SMPTE BXF schedule payload.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BxfSchedule {
    /// Optional schedule ID.
    pub schedule_id: Option<String>,
    /// Optional channel name.
    pub channel_name: Option<String>,
    /// Optional start date.
    pub start_date: Option<String>,
    /// Optional end date.
    pub end_date: Option<String>,
    /// Scheduled events.
    pub events: Vec<BxfScheduledEvent>,
}

/// SMPTE BXF as-run event entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BxfAsRunEvent {
    /// Unique event identifier.
    pub event_id: String,
    /// Event title.
    pub title: String,
    /// Execution status.
    pub status: String,
    /// Optional house number.
    pub house_number: Option<String>,
    /// Optional actual start time.
    pub actual_start_time: Option<String>,
    /// Optional actual duration.
    pub actual_duration: Option<String>,
    /// Optional channel name.
    pub channel_name: Option<String>,
}

/// Root SMPTE ST 2021-4 BXF message (`<BxfMessage>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BxfMessage {
    /// Document namespace URI.
    pub namespace_uri: String,
    /// Optional `@id`.
    pub id: Option<String>,
    /// Optional `@dateTime` string.
    pub date_time: Option<String>,
    /// `@messageType` (e.g., `"Information"`).
    pub message_type: String,
    /// Optional `@origin`.
    pub origin: Option<String>,
    /// Optional `@destination`.
    pub destination: Option<String>,
    /// Optional `@userName`.
    pub user_name: Option<String>,
    /// Optional schedule data.
    pub schedule: Option<BxfSchedule>,
    /// As-run events.
    pub as_run_events: Vec<BxfAsRunEvent>,
}

impl Default for BxfMessage {
    fn default() -> Self {
        Self {
            namespace_uri: BXF_DEFAULT_NS.to_owned(),
            id: None,
            date_time: None,
            message_type: "Information".to_owned(),
            origin: None,
            destination: None,
            user_name: None,
            schedule: None,
            as_run_events: Vec::new(),
        }
    }
}

/// SCTE 224 `<MatchSignal>` condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scte224MatchSignal {
    /// `@match` rule (`ALL`, `ANY`, `NONE`).
    pub match_mode: String,
    /// Assertion XPath/signal strings.
    pub assertions: Vec<String>,
    /// Optional `@schema`.
    pub schema: Option<String>,
}

/// SCTE 224 `<MediaPoint>` timeline marker.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Scte224MediaPoint {
    /// `@id`.
    pub id: String,
    /// Optional `@description`.
    pub description: Option<String>,
    /// Optional `@source`.
    pub source: Option<String>,
    /// Optional `@order`.
    pub order: Option<i32>,
    /// Optional `@effective` timestamp.
    pub effective: Option<String>,
    /// Optional `@expires` timestamp.
    pub expires: Option<String>,
    /// Optional `@matchTime` timestamp.
    pub match_time: Option<String>,
    /// `<AltId>` entries.
    pub alt_ids: Vec<String>,
    /// `<Apply/@policy>` references.
    pub apply_policies: Vec<String>,
    /// Optional `<MatchSignal>`.
    pub match_signal: Option<Scte224MatchSignal>,
}

/// SCTE 224 audience selector entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scte224AudienceEntry {
    /// Selector type (e.g., `Zip`, `DMA`).
    pub entry_type: String,
    /// Selector value.
    pub value: String,
}

/// SCTE 224 `<Audience>` definition.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Scte224Audience {
    /// `@id`.
    pub id: String,
    /// Optional `@description`.
    pub description: Option<String>,
    /// Selector entries.
    pub entries: Vec<Scte224AudienceEntry>,
}

/// SCTE 224 `<ViewingPolicy>` directive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scte224ViewingPolicy {
    /// Target `<Audience>` `@id`.
    pub audience_ref: String,
    /// Action name (e.g., `Blackout`, `Content`).
    pub action: String,
    /// Optional replacement content identifier.
    pub content: Option<String>,
}

/// SCTE 224 `<Policy>` definition.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Scte224Policy {
    /// `@id`.
    pub id: String,
    /// Optional `@description`.
    pub description: Option<String>,
    /// Viewing policy rules.
    pub viewing_policies: Vec<Scte224ViewingPolicy>,
}

/// Root SCTE 224 `<Media>` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scte224Media {
    /// Document namespace URI.
    pub namespace_uri: String,
    /// `@id`.
    pub id: String,
    /// Optional `@description`.
    pub description: Option<String>,
    /// Optional `@lastUpdated` timestamp string.
    pub last_updated: Option<String>,
    /// Media points.
    pub media_points: Vec<Scte224MediaPoint>,
    /// Audience definitions.
    pub audiences: Vec<Scte224Audience>,
    /// Policy definitions.
    pub policies: Vec<Scte224Policy>,
}

impl Default for Scte224Media {
    fn default() -> Self {
        Self {
            namespace_uri: SCTE224_DEFAULT_NS.to_owned(),
            id: String::new(),
            description: None,
            last_updated: None,
            media_points: Vec::new(),
            audiences: Vec::new(),
            policies: Vec::new(),
        }
    }
}
