//! Zero-`unsafe`, zero-on-reuse XML 1.0/1.1 core primitives ported from `CoreXml`.

#![forbid(unsafe_code)]

pub mod buffer;
pub mod chars;
pub mod encoding;
pub mod error;
pub mod options;
pub mod reader;
pub mod retry;
pub mod scalar;
pub mod scan;
pub mod schema_projection;
pub mod token_reader;
pub mod writer;
pub mod xinclude;

pub use buffer::{ScrubbedBuf, ScrubbedString};
pub use chars::{
    is_name_char, is_name_char_4e, is_name_char_5e, is_name_start_char, is_name_start_char_4e,
    is_name_start_char_5e, is_ncname, is_ncname_4e, is_ncname_5e, is_valid_xml_10_char,
    is_valid_xml_11_char_ref, is_valid_xml_11_raw_char, is_xml_whitespace, split_qname,
    validate_strict_utf8_no_bom_conflict,
};
pub use encoding::{
    UNSUPPORTED_ENCODING_MESSAGE, XmlDetectedEncoding, decode_xml_bytes, detect_encoding,
    is_valid_xml_enc_name,
};
#[cfg(feature = "legacy-encodings")]
pub use encoding::{decode_text_with_encoding, decode_xml_bytes_with_legacy};
pub use error::{XmlProcessingError, XmlProcessingFailureKind};
pub use options::{
    DEFAULT_MAX_ATTRIBUTES_PER_ELEMENT, DEFAULT_MAX_DEPTH, DEFAULT_MAX_DOCUMENT_BYTES,
    DEFAULT_MAX_NAME_LENGTH, DEFAULT_MAX_NAMESPACE_DECLARATIONS, Utf8XmlReaderOptions,
    Utf8XmlWriterOptions, Xml10Edition, XmlVersion,
};
pub use reader::{Utf8XmlReader, XmlAttribute, XmlDecl, XmlEvent, XmlNamespaceDecl};
pub use retry::{MIN_BACKOFF_BYTES, XmlIncompleteWaitKind, XmlStreamingRetryState};
pub use scalar::{
    XsdDateTime, XsdDuration, decode_xsd_base64, encode_xsd_base64, parse_xsd_bool,
    parse_xsd_datetime, parse_xsd_duration, parse_xsi_nil,
};
pub use schema_projection::{
    SCHEMA_PROJECTION_MAX_MEMBERS, SCHEMA_PROJECTION_MAX_NAME_LEN,
    SCHEMA_PROJECTION_MAX_OUTPUT_BYTES, SCHEMA_PROJECTION_XSD_NS, XmlSchemaProjection,
    XmlSchemaProjectionContract, XmlSchemaProjectionMember, XmlSchemaProjectionMemberKind,
    XmlSchemaProjectionOptions, XmlSchemaProjectionType,
};
pub use token_reader::{
    Utf8TokenReader, XmlToken, normalize_eol_into, unescape_attr_into, unescape_text_into,
    unescape_text_to_string,
};
pub use writer::Utf8XmlWriter;
pub use xinclude::{
    DenyAllIncludeResolver, InMemoryIncludeResolver, XINCLUDE_CYCLE_MESSAGE,
    XINCLUDE_EXTERNAL_DISABLED_MESSAGE, XINCLUDE_LOCAL_ATTRIBUTES_NAMESPACE, XINCLUDE_NAMESPACE,
    XINCLUDE_UNRESOLVED_MESSAGE, XINCLUDE_URI_POLICY_MESSAGE, XmlIncludeOptions,
    XmlIncludeParseMode, XmlIncludeProcessor, XmlIncludeRequest, XmlIncludeResolver,
    XmlIncludeResource,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubbed_buf_zeroes_bytes_on_scrub_clear() {
        let mut buf = ScrubbedBuf::with_capacity(32);
        buf.extend_from_slice(b"sensitive-phi-payload");
        assert_eq!(buf.len(), 21);
        buf.scrub_clear();
        assert!(buf.is_empty());
        assert!(buf.capacity() >= 21);

        let mut text = ScrubbedString::with_capacity(32);
        text.push_str("ssn-123-45-6789");
        assert_eq!(text.as_str(), "ssn-123-45-6789");
        text.scrub_clear();
        assert!(text.is_empty());
        assert!(text.capacity() >= 15);
    }

    #[test]
    fn reader_and_writer_options_match_corexml_defaults() {
        let reader = Utf8XmlReaderOptions::default();
        assert_eq!(reader.edition, Xml10Edition::Fifth);
        assert_eq!(reader.version, XmlVersion::Xml10);
        assert_eq!(reader.max_depth, 64);
        assert_eq!(reader.max_document_bytes, 16 * 1024 * 1024);
        assert_eq!(reader.max_attributes_per_element, 64);
        assert_eq!(reader.max_namespace_declarations, 64);
        assert_eq!(reader.max_name_length, 4096);
        assert!(!reader.allow_dtd);
        assert!(reader.zero_buffers_on_drop);

        let writer = Utf8XmlWriterOptions::default();
        assert_eq!(writer.edition, Xml10Edition::Fifth);
        assert_eq!(writer.version, XmlVersion::Xml10);
        assert!(writer.zero_buffers_on_drop);
        assert!(writer.validate_names);
        assert!(writer.prevent_breakouts);
    }

    #[test]
    fn xml10_5e_char_ncname_and_utf8_bom_validation() {
        assert!(is_valid_xml_10_char('\t'));
        assert!(is_valid_xml_10_char('\n'));
        assert!(is_valid_xml_10_char('\r'));
        assert!(is_valid_xml_10_char('A'));
        assert!(!is_valid_xml_10_char('\0'));
        assert!(!is_valid_xml_10_char('\x07'));
        assert!(!is_valid_xml_10_char('\u{FFFE}'));
        assert!(!is_valid_xml_10_char('\u{FFFF}'));

        assert!(is_ncname_5e("Patient"));
        assert!(is_ncname_5e("_id-1.2"));
        assert!(!is_ncname_5e(""));
        assert!(!is_ncname_5e("1abc"));
        assert!(!is_ncname_5e("ns:local"));

        assert_eq!(
            validate_strict_utf8_no_bom_conflict(b"\xEF\xBB\xBF<a/>"),
            Ok("<a/>")
        );
        assert_eq!(
            validate_strict_utf8_no_bom_conflict(b"\xFF\xFE<\x00a\x00/\x00>\x00")
                .err()
                .map(|e| e.kind),
            Some(XmlProcessingFailureKind::InvalidEncoding)
        );
        assert_eq!(
            validate_strict_utf8_no_bom_conflict(b"\xEF\xBB\xBF\xEF\xBB\xBF<a/>")
                .err()
                .map(|e| e.kind),
            Some(XmlProcessingFailureKind::InvalidEncoding)
        );
        assert_eq!(
            validate_strict_utf8_no_bom_conflict(b"<a>\x07</a>")
                .err()
                .map(|e| e.kind),
            Some(XmlProcessingFailureKind::IllegalCharacter)
        );
    }
}
