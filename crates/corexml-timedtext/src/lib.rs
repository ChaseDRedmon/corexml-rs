//! Zero-`unsafe` streaming TTML parser, exact rational `i128` timecode arithmetic, IMSC 1.1/1.2
//! Text & Image validator, EBU-TT-D validator, and bounded SMPTE-TT `<smpte:image>` reader.

#![forbid(unsafe_code)]

pub mod document;
pub mod error;
pub mod smpte;
pub mod timecode;
pub mod validators;

pub use document::{TtmlCue, TtmlDocument, TtmlRegion, TtmlSpan, TtmlStyle};
pub use error::{
    EBU_TTM_NS, EBU_TTS_NS, IMSC_PARAMETER_NS, IMSC_STYLING_NS, LEGACY_TTML_NS, METADATA_NS,
    PARAMETER_NS, SMPTE_TT_2010_NS, SMPTE_TT_2013_NS, STYLING_NS, TTML_NS, TtmlError,
    TtmlFailureKind, TtmlOptions,
};
pub use smpte::{SmpteImage, SmpteTtDocument, SmpteTtReader};
pub use timecode::{TtmlDropMode, TtmlTimebase, TtmlTimecode, TtmlTimecodeContext};
pub use validators::{
    EBU_TTD_PROFILE_NAME, EbuTtdValidator, IMSC_11_IMAGE_PROFILE_URI, IMSC_11_TEXT_PROFILE_URI,
    IMSC_12_IMAGE_PROFILE_URI, IMSC_12_TEXT_PROFILE_URI, ImscProfile, ImscProfileValidator,
    TtmlValidationIssue, TtmlValidationResult, TtmlValidationSeverity,
};
