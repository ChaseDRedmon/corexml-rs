//! Zero-`unsafe` UTF-8 MPEG-DASH MPD reader/writer, exact rational `i128` ISO 8601 duration,
//! bounded `SegmentTimeline` expander, MPD patcher, and deny-by-default SSRF XLink policy.

#![forbid(unsafe_code)]

pub mod codec;
pub mod duration;
pub mod error;
pub mod models;
pub mod patcher;
pub mod timeline;
pub mod xlink;

pub use codec::{DashMpdReader, DashMpdWriter};
pub use duration::DashDuration;
pub use error::{DashError, DashLimits, MPD_NAMESPACE, PATCH_NAMESPACE};
pub use models::{
    DashAdaptationSet, DashExpandedSegment, DashMpd, DashPatchDocument, DashPatchOperation,
    DashPatchOperationKind, DashPeriod, DashRepresentation, DashSegmentTemplate,
    DashSegmentTimelineEntry,
};
pub use patcher::DashMpdPatcher;
pub use timeline::SegmentTimelineExpander;
pub use xlink::DashXLinkPolicy;
