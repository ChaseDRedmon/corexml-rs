//! Zero-`unsafe`, zero-on-reuse XML 1.0/1.1 core primitives ported from `CoreXml`.

#![forbid(unsafe_code)]

pub mod buffer;
pub mod chars;
pub mod error;
pub mod options;

pub use buffer::{ScrubbedBuf, ScrubbedString};
pub use chars::{
    is_name_char_5e, is_name_start_char_5e, is_ncname_5e, is_valid_xml_10_char,
    validate_strict_utf8_no_bom_conflict,
};
pub use error::{XmlProcessingError, XmlProcessingFailureKind};
pub use options::{
    DEFAULT_MAX_ATTRIBUTES_PER_ELEMENT, DEFAULT_MAX_DEPTH, DEFAULT_MAX_DOCUMENT_BYTES,
    DEFAULT_MAX_NAME_LENGTH, DEFAULT_MAX_NAMESPACE_DECLARATIONS, Utf8XmlReaderOptions,
    Utf8XmlWriterOptions, Xml10Edition, XmlVersion,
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
