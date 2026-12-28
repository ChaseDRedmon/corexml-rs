//! Bounded, zero-`unsafe` typed XML serialization, zero-reflection derive macros, and `serde`
//! bridge backed by `corexml-core`.

#![forbid(unsafe_code)]

pub mod error;
pub mod options;
pub mod serde_bridge;
pub mod session;
pub mod traits;

pub use corexml_core::{ScrubbedBuf, ScrubbedString, XsdDateTime, XsdDuration};
#[cfg(feature = "derive")]
pub use corexml_derive::{XmlDeserialize, XmlSerialize};
pub use error::{XmlSerdeError, XmlSerdeErrorKind};
pub use options::{XmlSerdeOptions, XmlUnmappedMemberHandling};
pub use serde_bridge::{
    serde_from_xml_bytes, serde_from_xml_str, serde_to_xml_bytes, serde_to_xml_string,
};
pub use session::{
    ChildEvent, StartAttr, StartTagInfo, XSI_NS_URI, XmlReadSession, XmlWriteSession,
    is_only_xml_whitespace, scrubbed_string,
};
pub use traits::{
    XmlDeserialize, XmlScalarDeserialize, XmlScalarSerialize, XmlSerialize, from_xml_bytes,
    from_xml_str, to_xml_bytes, to_xml_string,
};
