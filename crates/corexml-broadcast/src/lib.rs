//! Zero-`unsafe` streaming UTF-8 codecs for EBUCore v1.10, SMPTE ST 2021-4 BXF, and
//! SCTE 224 (ESNI).

#![forbid(unsafe_code)]

pub mod bxf;
pub mod ebucore;
pub mod models;
pub mod scte224;

pub use bxf::BxfCodec;
pub use ebucore::EbuCoreCodec;
pub use models::{
    BXF_DEFAULT_NS, BroadcastError, BroadcastOptions, BxfAsRunEvent, BxfMessage, BxfSchedule,
    BxfScheduledEvent, EBUCORE_DEFAULT_NS, EbuCoreDocument, EbuCoreEntity, EbuCoreFormat,
    EbuCoreIdentifier, EbuCoreMetadata, EbuCoreText, SCTE224_DEFAULT_NS, Scte224Audience,
    Scte224AudienceEntry, Scte224MatchSignal, Scte224Media, Scte224MediaPoint, Scte224Policy,
    Scte224ViewingPolicy,
};
pub use scte224::Scte224Codec;
