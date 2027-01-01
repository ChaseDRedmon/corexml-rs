//! Bounded, zero-`unsafe` typed XML serialization, zero-reflection derive macros, and opt-in
//! `serde` bridge (`feature = "serde"`) backed by `corexml-core`.

#![forbid(unsafe_code)]

pub mod error;
pub mod extensions;
pub mod fast_reader;
pub mod fast_writer;
pub mod options;
#[cfg(feature = "serde")]
pub mod serde_bridge;
pub mod session;
pub mod traits;

pub use corexml_core::scan::{
    is_all_xml_whitespace_bytes, parse_i32_str, parse_i64_str, parse_u32_str, parse_u64_str,
};
pub use corexml_core::{
    SCHEMA_PROJECTION_MAX_MEMBERS, SCHEMA_PROJECTION_MAX_NAME_LEN,
    SCHEMA_PROJECTION_MAX_OUTPUT_BYTES, SCHEMA_PROJECTION_XSD_NS, ScrubbedBuf, ScrubbedString,
    XmlSchemaProjection, XmlSchemaProjectionContract, XmlSchemaProjectionMember,
    XmlSchemaProjectionMemberKind, XmlSchemaProjectionOptions, XmlSchemaProjectionType,
    XsdDateTime, XsdDuration,
};
#[cfg(feature = "derive")]
pub use corexml_derive::{XmlDeserialize, XmlSerialize};
pub use error::{XmlSerializerError, XmlSerializerErrorKind};
pub use extensions::{
    CustomXml, RefLookup, SERIALIZATION_NS_URI, XmlAnyAttribute, XmlAnyElement, XmlAnyNode,
    XmlChoiceDeserialize, XmlChoiceSerialize, XmlCustomSerializable, XmlNamespaceBag,
    XmlNamespaceEntry, XmlRef,
};
pub use fast_reader::{FastAttr, FastChildOutcome, FastStartOutcome, FastStartTag, FastXmlReader};
pub use fast_writer::FastXmlWriter;
pub use options::{XmlSerializerOptions, XmlUnmappedMemberHandling};
#[cfg(feature = "serde")]
pub use serde_bridge::{
    serde_from_xml_bytes, serde_from_xml_str, serde_to_xml_bytes, serde_to_xml_string,
};
pub use session::{
    ChildEvent, SessionChildEvent, SessionStartHeader, StartAttr, StartTagInfo, XSI_NS_URI,
    XmlReadSession, XmlWriteSession, is_only_xml_whitespace, scrubbed_string,
};
pub use traits::{
    XmlDeserialize, XmlScalarDeserialize, XmlScalarSerialize, XmlSerialize,
    deserialize_element_from_session, deserialize_from_token_reader, from_xml_bytes, from_xml_str,
    serialize_into_session, to_xml_bytes, to_xml_string, write_element_into_writer,
    write_xml_into_writer,
};
