//! Zero-`unsafe`, zero-on-reuse XML 1.0/1.1 core primitives ported from `CoreXml`.

#![forbid(unsafe_code)]

pub mod buffer;
pub mod chars;
pub mod encoding;
pub mod error;
pub mod options;
pub mod path;
pub mod reader;
pub mod retry;
pub mod scalar;
pub mod scan;
pub mod schema_projection;
pub mod telemetry;
pub mod token_reader;
pub mod writer;
pub mod xinclude;

pub use buffer::{
    DEFAULT_POOL_MAX_BUFFER_CAPACITY, DEFAULT_POOL_MAX_BUFFERS, PooledScrubbedBuf, ScrubBufGuard,
    ScrubSliceGuard, ScrubStringGuard, ScrubbedBuf, ScrubbedBufPool, ScrubbedString,
    scrub_buf_guard, scrub_slice_guard, scrub_string_guard,
};
pub use chars::{
    is_name_char, is_name_char_4e, is_name_char_5e, is_name_start_char, is_name_start_char_4e,
    is_name_start_char_5e, is_ncname, is_ncname_4e, is_ncname_5e, is_valid_xml_10_char,
    is_valid_xml_11_char_ref, is_valid_xml_11_raw_char, is_valid_xml_name, is_xml_whitespace,
    split_qname, validate_strict_utf8_no_bom_conflict,
};
pub use encoding::{
    UNSUPPORTED_ENCODING_MESSAGE, XmlDetectedEncoding, decode_xml_bytes, detect_encoding,
    is_valid_xml_enc_name, trim_leading_bom_and_xml_declaration,
    trim_leading_bom_and_xml_declaration_str, try_extract_xml_declaration_encoding,
};
#[cfg(feature = "legacy-encodings")]
pub use encoding::{decode_text_with_encoding, decode_xml_bytes_with_legacy};
pub use error::{XmlProcessingError, XmlProcessingFailureKind};
pub use options::{
    DEFAULT_MAX_ATTRIBUTES_PER_ELEMENT, DEFAULT_MAX_DEPTH, DEFAULT_MAX_DOCUMENT_BYTES,
    DEFAULT_MAX_NAME_LENGTH, DEFAULT_MAX_NAMESPACE_DECLARATIONS, Utf8XmlReaderOptions,
    Utf8XmlWriterOptions, Xml10Edition, XmlVersion,
};
pub use path::{
    RelativePathPolicy, RelativePathViolation, read_bounded_file, read_bounded_reader,
    validate_relative_path,
};
pub use reader::{
    BufReadXmlReader, Utf8XmlReader, XmlAttribute, XmlDecl, XmlEvent, XmlNamespaceDecl,
    read_xml_prefix_until,
};
pub use retry::{MIN_BACKOFF_BYTES, XmlIncompleteWaitKind, XmlStreamingRetryState};
pub use scalar::{
    XsdDateTime, XsdDuration, civil_from_days, civil_from_unix_secs, days_from_civil,
    days_in_month, decode_strict_base64, decode_strict_base64_budgeted, decode_xsd_base64,
    encode_xsd_base64, format_rfc3339_utc, has_canonical_base64_padding, is_leap_year,
    parse_xsd_bool, parse_xsd_datetime, parse_xsd_duration, parse_xsi_nil,
};
pub use schema_projection::{
    SCHEMA_PROJECTION_MAX_MEMBERS, SCHEMA_PROJECTION_MAX_NAME_LEN,
    SCHEMA_PROJECTION_MAX_OUTPUT_BYTES, SCHEMA_PROJECTION_XSD_NS, XmlSchemaProjection,
    XmlSchemaProjectionContract, XmlSchemaProjectionMember, XmlSchemaProjectionMemberKind,
    XmlSchemaProjectionOptions, XmlSchemaProjectionType,
};
pub use telemetry::{XmlQuotaRejectionKind, XmlTelemetry, XmlTelemetrySnapshot};
pub use token_reader::{
    Utf8TokenReader, XmlToken, normalize_eol_into, replay_xml_fragment, unescape_attr_into,
    unescape_text_into, unescape_text_to_string, validate_xml_fragment,
};
pub use writer::{
    Utf8XmlWriter, escape_xml_attr, escape_xml_attr_into, escape_xml_text, escape_xml_text_into,
    write_attribute_fragment, write_namespace_decl_fragment,
};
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

        assert!(is_valid_xml_name("PropertyName", Xml10Edition::Fifth));
        assert!(is_valid_xml_name("ns:Local", Xml10Edition::Fifth));
        assert!(!is_valid_xml_name("", Xml10Edition::Fifth));
        assert!(!is_valid_xml_name("a b", Xml10Edition::Fifth));
        assert!(!is_valid_xml_name("a><b", Xml10Edition::Fifth));

        assert_eq!(
            escape_xml_text("a & <b > c\r").ok().as_deref(),
            Some("a &amp; &lt;b &gt; c&#xD;")
        );
        assert_eq!(
            escape_xml_attr("a\"b\tc\nd\re").ok().as_deref(),
            Some("a&quot;b&#x9;c&#xA;d&#xD;e")
        );
        assert!(escape_xml_text("nul\0byte").is_err());
        assert!(escape_xml_attr("ctrl\x07bell").is_err());
        assert!(escape_xml_text("nonchar\u{FFFE}").is_err());
        assert!(escape_xml_attr("nonchar\u{FFFF}").is_err());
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

    #[test]
    fn scrubbed_buf_allocator_api_and_growth_scrubbing() {
        use std::alloc::System;

        let mut sys_buf = ScrubbedBuf::with_capacity_in(4, System);
        let _: &System = sys_buf.allocator();
        assert!(sys_buf.try_extend_within_capacity(b"abcd").is_ok());
        assert_eq!(sys_buf.try_push_within_capacity(b'e'), Err(b'e'));
        assert!(sys_buf.try_extend_within_capacity(b"ef").is_err());

        // Growth past initial capacity uses grow_scrubbed and preserves contents.
        sys_buf.extend_from_slice(b"-patient-ssn-123-45-6789");
        assert_eq!(sys_buf.as_slice(), b"abcd-patient-ssn-123-45-6789");

        let mut global_buf = ScrubbedBuf::new();
        global_buf.extend_from_slice(b"abcd-patient-ssn-123-45-6789");
        assert_eq!(sys_buf, global_buf);

        // Debug output is PHI-redacted (never emits raw payload bytes).
        let dbg = format!("{sys_buf:?}");
        assert!(!dbg.contains("patient-ssn"));
        assert!(dbg.contains("ScrubbedBuf"));

        // Verify new_in works cleanly with System allocator.
        let mut sys_empty = ScrubbedBuf::new_in(System);
        sys_empty.push(b'x');
        assert_eq!(sys_empty.as_slice(), b"x");
    }

    #[test]
    fn scrubbed_string_growth_and_truncate() {
        let mut s = ScrubbedString::with_capacity(4);
        s.push_str("prefix:");
        s.push_str("sensitive-phi-token-value");
        assert_eq!(s.as_str(), "prefix:sensitive-phi-token-value");

        s.scrub_truncate(7);
        assert_eq!(s.as_str(), "prefix:");

        s.scrub_truncate(0);
        assert!(s.is_empty());

        let dbg = format!("{s:?}");
        assert!(!dbg.contains("sensitive"));
        assert!(dbg.contains("ScrubbedString"));
    }

    #[test]
    fn drop_guard_helpers_scrub_on_early_exit_and_commit_on_dismiss() {
        use core::mem::DropGuard;

        // Slice guard: scrubs on drop, retains on dismiss.
        let mut secret = *b"phi-token";
        {
            let mut g = scrub_slice_guard(&mut secret);
            if let Some(first) = g.first_mut() {
                *first = b'P';
            }
        }
        assert_eq!(secret, [0u8; 9]);

        let mut kept = *b"keep-this";
        {
            let g = scrub_slice_guard(&mut kept);
            let _ = DropGuard::dismiss(g);
        }
        assert_eq!(&kept, b"keep-this");

        // ScrubbedBuf guard: scrubs on early exit, commits on dismiss.
        let mut buf = ScrubbedBuf::with_capacity(32);
        {
            let mut g = buf.scoped_scrub();
            g.extend_from_slice(b"aborted-payload");
        }
        assert!(buf.is_empty());
        {
            let mut g = scrub_buf_guard(&mut buf);
            g.extend_from_slice(b"committed-payload");
            let _ = DropGuard::dismiss(g);
        }
        assert_eq!(buf.as_slice(), b"committed-payload");

        // ScrubbedString guard: scrubs on early exit, commits on dismiss.
        let mut text = ScrubbedString::with_capacity(32);
        {
            let mut g = text.scoped_scrub();
            g.push_str("aborted-mrn");
        }
        assert!(text.is_empty());
        {
            let mut g = scrub_string_guard(&mut text);
            g.push_str("committed-mrn");
            let _ = DropGuard::dismiss(g);
        }
        assert_eq!(text.as_str(), "committed-mrn");
    }

    #[test]
    fn scrubbed_buf_pool_reuses_and_enforces_bounds() {
        let pool = ScrubbedBufPool::new(2, 128);
        assert_eq!(pool.pooled_count(), 0);

        {
            let mut lease = pool.checkout(32);
            lease.extend_from_slice(b"tenant-a-phi");
            assert_eq!(lease.as_slice(), b"tenant-a-phi");
        }
        assert_eq!(pool.pooled_count(), 1);

        // Next checkout receives a clean, zero-length recycled buffer.
        {
            let lease = pool.checkout(16);
            assert!(lease.is_empty());
            assert!(lease.capacity() >= 32);
        }
        assert_eq!(pool.pooled_count(), 1);

        // Oversized buffer (> max_buffer_capacity) is scrubbed and dropped, not pooled.
        {
            let mut big = pool.checkout(256);
            big.extend_from_slice(&[b'Z'; 200]);
            assert!(big.capacity() >= 200);
        }
        assert_eq!(pool.pooled_count(), 0);

        // Respect max_buffers cap (2).
        let b1 = pool.checkout(16);
        let b2 = pool.checkout(16);
        let b3 = pool.checkout(16);
        drop(b1);
        drop(b2);
        drop(b3);
        assert_eq!(pool.pooled_count(), 2);

        // take_owned detaches without recycling back to the pool.
        let mut owned_lease = pool.checkout(16);
        owned_lease.extend_from_slice(b"detached");
        let owned = owned_lease.take_owned();
        assert_eq!(owned.as_slice(), b"detached");
        assert_eq!(pool.pooled_count(), 1);

        pool.clear();
        assert_eq!(pool.pooled_count(), 0);
    }

    #[test]
    fn unescape_into_rolls_back_and_scrubs_on_error() {
        let mut text_out = ScrubbedString::with_capacity(32);
        text_out.push_str("kept:");
        let err = unescape_text_into("partial-phi-&bogus;", XmlVersion::Xml10, &mut text_out);
        assert!(err.is_err());
        assert_eq!(text_out.as_str(), "kept:");

        let mut attr_out = ScrubbedString::with_capacity(32);
        attr_out.push_str("attr:");
        let err2 = unescape_attr_into("partial-phi-&bogus;", XmlVersion::Xml10, &mut attr_out);
        assert!(err2.is_err());
        assert_eq!(attr_out.as_str(), "attr:");
    }

    #[test]
    fn upstream_primitives_1497_1498_1499_roundtrip_and_negatives() {
        // #1499: UnsupportedXmlVersion vs MalformedXml
        let mut r_v2 = Utf8XmlReader::new(
            br#"<?xml version="2.0"?><a/>"#,
            Utf8XmlReaderOptions::default(),
        )
        .ok();
        assert_eq!(
            r_v2.as_mut()
                .and_then(|r| r.read_event().err())
                .map(|e| e.kind),
            Some(XmlProcessingFailureKind::UnsupportedXmlVersion)
        );
        let mut r_v11_in_10 = Utf8XmlReader::new(
            br#"<?xml version="1.1"?><a/>"#,
            Utf8XmlReaderOptions::default(),
        )
        .ok();
        assert_eq!(
            r_v11_in_10
                .as_mut()
                .and_then(|r| r.read_event().err())
                .map(|e| e.kind),
            Some(XmlProcessingFailureKind::UnsupportedXmlVersion)
        );
        let mut r_bad = Utf8XmlReader::new(
            br#"<?xml version="abc"?><a/>"#,
            Utf8XmlReaderOptions::default(),
        )
        .ok();
        assert_eq!(
            r_bad
                .as_mut()
                .and_then(|r| r.read_event().err())
                .map(|e| e.kind),
            Some(XmlProcessingFailureKind::MalformedXml)
        );

        // #1499: try_extract_xml_declaration_encoding & trim_leading_bom_and_xml_declaration
        assert_eq!(
            try_extract_xml_declaration_encoding(
                b"\xEF\xBB\xBF<?xml version=\"1.0\" encoding=\"UTF-8\"?><a/>"
            ),
            Some("UTF-8")
        );
        assert_eq!(try_extract_xml_declaration_encoding(b"<a/>"), None);
        assert_eq!(
            trim_leading_bom_and_xml_declaration(
                b"\xEF\xBB\xBF  <?xml version=\"1.0\"?> \n<Root/>"
            ),
            b"<Root/>"
        );
        assert_eq!(
            trim_leading_bom_and_xml_declaration_str("\u{FEFF}<?xml version=\"1.0\"?><Root/>"),
            "<Root/>"
        );
        assert_eq!(
            trim_leading_bom_and_xml_declaration(b"<?xml version=\"1.0\" <unclosed/>"),
            b"<?xml version=\"1.0\" <unclosed/>"
        );

        // #1497: Strict Base64 helpers
        assert!(has_canonical_base64_padding("AA=="));
        assert!(!has_canonical_base64_padding("AB=="));
        assert!(decode_strict_base64("AA==", 16, false).is_ok());
        assert!(decode_strict_base64(" AA== ", 16, false).is_err());
        assert!(decode_strict_base64(" AA== ", 16, true).is_ok());
        assert!(decode_strict_base64("AB==", 16, false).is_err());
        assert_eq!(
            decode_strict_base64("AAAA", 2, false).err().map(|e| e.kind),
            Some(XmlProcessingFailureKind::MaxSizeExceeded)
        );

        // #1498: write_attribute_fragment & write_namespace_decl_fragment
        let mut frag = ScrubbedBuf::new();
        assert!(write_attribute_fragment(&mut frag, "k", "a&b\"<c>").is_ok());
        assert!(write_namespace_decl_fragment(&mut frag, None, "urn:def").is_ok());
        assert!(write_namespace_decl_fragment(&mut frag, Some("ds"), "urn:ds").is_ok());
        assert_eq!(
            frag.as_slice(),
            br#" k="a&amp;b&quot;&lt;c&gt;" xmlns="urn:def" xmlns:ds="urn:ds""#
        );
        let len_before = frag.len();
        assert!(write_attribute_fragment(&mut frag, "1bad", "v").is_err());
        assert!(write_namespace_decl_fragment(&mut frag, Some("xmlns"), "urn:x").is_err());
        assert!(write_namespace_decl_fragment(&mut frag, Some("xml"), "urn:wrong").is_err());
        assert!(write_namespace_decl_fragment(&mut frag, Some("p"), "").is_err());
        assert!(write_attribute_fragment(&mut frag, "ok", "bad\0nul").is_err());
        assert_eq!(frag.len(), len_before);
    }

    #[test]
    fn telemetry_1561_records_quota_and_security_rejections() {
        let before = XmlTelemetry::snapshot();

        // Trigger DtdProhibited
        let mut r_dtd =
            Utf8XmlReader::new(b"<!DOCTYPE x><a/>", Utf8XmlReaderOptions::default()).ok();
        let _ = r_dtd.as_mut().map(Utf8XmlReader::read_event);

        // Trigger MaxDepthExceeded
        let mut r_depth = Utf8XmlReader::new(
            b"<a><b><c/></b></a>",
            Utf8XmlReaderOptions {
                max_depth: 1,
                ..Utf8XmlReaderOptions::default()
            },
        )
        .ok();
        if let Some(ref mut r) = r_depth {
            while r.read_event().is_ok_and(|ev| ev.is_some()) {}
        }

        // Trigger UnsupportedXmlVersion
        let mut r_ver = Utf8XmlReader::new(
            br#"<?xml version="2.0"?><a/>"#,
            Utf8XmlReaderOptions::default(),
        )
        .ok();
        let _ = r_ver.as_mut().map(Utf8XmlReader::read_event);

        // Trigger MaxSizeExceeded on reader construction
        let _ = Utf8XmlReader::new(
            b"<LongElementName/>",
            Utf8XmlReaderOptions {
                max_document_bytes: 4,
                ..Utf8XmlReaderOptions::default()
            },
        );

        let after = XmlTelemetry::snapshot();
        assert!(after.dtd_prohibited > before.dtd_prohibited);
        assert!(after.max_depth > before.max_depth);
        assert!(after.unsupported_xml_version > before.unsupported_xml_version);
        assert!(after.max_size > before.max_size);
        assert!(after.total() >= before.total() + 4);
    }

    #[test]
    fn fragment_primitives_validate_and_replay_without_wrapper() {
        let opts = Utf8XmlReaderOptions {
            max_depth: 2,
            ..Utf8XmlReaderOptions::default()
        };
        assert!(validate_xml_fragment("<a/><b xmlns:x=\"urn:x\" x:k=\"1\">hi</b>", opts).is_ok());
        assert!(validate_xml_fragment("<a><b/></a>", opts).is_ok());
        assert_eq!(
            validate_xml_fragment("<a><b><c/></b></a>", opts)
                .err()
                .map(|e| e.kind),
            Some(XmlProcessingFailureKind::MaxDepthExceeded)
        );
        assert_eq!(
            validate_xml_fragment("<!DOCTYPE x><a/>", opts)
                .err()
                .map(|e| e.kind),
            Some(XmlProcessingFailureKind::DtdProhibited)
        );
        assert!(validate_xml_fragment("<?xml version=\"1.0\"?><a/>", opts).is_err());
        assert!(validate_xml_fragment("<a><b></a>", opts).is_err());

        let mut writer = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        assert!(writer.write_start_element("Root").is_ok());
        assert!(
            replay_xml_fragment(
                "<p:Item xmlns:p=\"urn:p\" k=\"a&amp;b\"><!--drop-->hi &lt;1&gt;<![CDATA[x]]></p:Item><Second/>",
                Utf8XmlReaderOptions::default(),
                &mut writer,
            )
            .is_ok()
        );
        assert!(writer.write_end_element().is_ok());
        let bytes = writer.finish();
        assert_eq!(
            bytes.as_ref().map(|b| b.as_slice()),
            Ok(
                br#"<Root><p:Item xmlns:p="urn:p" k="a&amp;b">hi &lt;1&gt;<![CDATA[x]]></p:Item><Second/></Root>"#
                    .as_slice()
            )
        );

        let mut w_pi = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        assert!(w_pi.write_start_element("Root").is_ok());
        assert!(
            replay_xml_fragment(
                "<?pi data?><a/>",
                Utf8XmlReaderOptions::default(),
                &mut w_pi
            )
            .is_err()
        );
    }

    #[test]
    fn decode_strict_base64_budgeted_tracks_quota_and_rejects_invalid() {
        let mut budget = 6usize;
        let first = decode_strict_base64_budgeted("YWJj", &mut budget, false);
        assert!(first.is_ok());
        assert_eq!(first.as_ref().map(|b| b.as_slice()), Ok(b"abc".as_slice()));
        assert_eq!(budget, 3);

        // Exact fit with whitespace allowed
        let second = decode_strict_base64_budgeted(" ZGVm\n", &mut budget, true);
        assert!(second.is_ok());
        assert_eq!(second.as_ref().map(|b| b.as_slice()), Ok(b"def".as_slice()));
        assert_eq!(budget, 0);

        // Budget exhausted leaves budget unchanged
        let over = decode_strict_base64_budgeted("AA==", &mut budget, true);
        assert_eq!(
            over.err().map(|e| e.kind),
            Some(XmlProcessingFailureKind::MaxSizeExceeded)
        );
        assert_eq!(budget, 0);

        // Non-canonical trailing bit and forbidden whitespace leave budget unchanged
        let mut b2 = 16usize;
        assert_eq!(
            decode_strict_base64_budgeted("AB==", &mut b2, true)
                .err()
                .map(|e| e.kind),
            Some(XmlProcessingFailureKind::MalformedXml)
        );
        assert_eq!(b2, 16);
        assert_eq!(
            decode_strict_base64_budgeted(" AA== ", &mut b2, false)
                .err()
                .map(|e| e.kind),
            Some(XmlProcessingFailureKind::MalformedXml)
        );
        assert_eq!(b2, 16);
        let empty = decode_strict_base64_budgeted("", &mut b2, false);
        assert!(empty.is_ok_and(|buf| buf.is_empty()));
        assert_eq!(b2, 16);

        // Non-XML whitespace (\x0B vertical tab, \x0C form feed) must always be rejected
        assert!(!has_canonical_base64_padding("AA==\x0C"));
        assert!(!has_canonical_base64_padding("AA==\x0B"));
        assert!(decode_strict_base64("AA==\x0C", 16, true).is_err());
        assert!(decode_strict_base64("AA==\x0B", 16, true).is_err());
        assert!(decode_strict_base64(" \t\r\nAA== \r\n", 16, true).is_ok());
        assert!(decode_strict_base64("\tAA==", 16, false).is_err());
    }

    #[test]
    fn civil_date_and_rfc3339_helpers_handle_epoch_leap_and_negative_unix() {
        assert!(is_leap_year(2000));
        assert!(is_leap_year(2024));
        assert!(!is_leap_year(1900));
        assert!(!is_leap_year(2100));
        assert_eq!(days_in_month(2024, 2), 29);
        assert_eq!(days_in_month(2023, 2), 28);
        assert_eq!(days_in_month(2024, 13), 0);

        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(-1), "1969-12-31T23:59:59Z");
        assert_eq!(
            format_rfc3339_utc(days_from_civil(2026, 12, 31) * 86_400 + 86_399),
            "2026-12-31T23:59:59Z"
        );
    }

    #[test]
    fn relative_path_policy_and_bounded_reader_enforce_invariants() {
        let pol = RelativePathPolicy::default();
        assert!(validate_relative_path("schemas/niem/core.xsd", &pol).is_ok());
        assert_eq!(
            validate_relative_path("", &pol),
            Err(RelativePathViolation::Empty)
        );
        assert_eq!(
            validate_relative_path("/etc/passwd", &pol),
            Err(RelativePathViolation::AbsoluteOrLeadingSlash)
        );
        assert_eq!(
            validate_relative_path("a/../b", &pol),
            Err(RelativePathViolation::ParentTraversal)
        );
        assert_eq!(
            validate_relative_path("a\\b", &pol),
            Err(RelativePathViolation::Backslash)
        );
        assert_eq!(
            validate_relative_path("C:foo", &pol),
            Err(RelativePathViolation::WindowsDriveOrColon)
        );
        assert_eq!(
            validate_relative_path("a\0b", &pol),
            Err(RelativePathViolation::ControlCharacter)
        );

        let exact = read_bounded_reader(std::io::Cursor::new(b"hello"), 5);
        assert_eq!(exact.as_deref(), Ok(b"hello".as_slice()));
        let over = read_bounded_reader(std::io::Cursor::new(b"hello!"), 5);
        assert_eq!(
            over.err().map(|e| e.kind),
            Some(XmlProcessingFailureKind::MaxSizeExceeded)
        );
    }
}
