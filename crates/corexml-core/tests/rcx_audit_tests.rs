//! Targeted regression tests for RCX-13 (`BufReadXmlReader` & `read_xml_prefix_until`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::io::{self, BufReader, Read};
use std::ops::ControlFlow;

use corexml_core::{
    BufReadXmlReader, Utf8XmlReader, Utf8XmlReaderOptions, XmlEvent, XmlProcessingFailureKind,
    read_xml_prefix_until,
};

struct FixedChunkReader<'a> {
    data: &'a [u8],
    pos: usize,
    chunk_size: usize,
}

impl Read for FixedChunkReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let n = self
            .chunk_size
            .min(buf.len())
            .min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[test]
fn buf_read_xml_reader_matches_contiguous_across_1_and_7_byte_chunks() {
    let xml = concat!(
        "\u{FEFF}<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
        "<ClinicalDocument xmlns=\"urn:hl7-org:v3\">",
        "<title>José 中 🧬 &amp; Care</title>",
        "<component><structuredBody><section>payload</section></structuredBody></component>",
        "</ClinicalDocument>"
    );

    let mut contig = Utf8XmlReader::from_str(xml, Utf8XmlReaderOptions::default()).unwrap();
    let mut expected = Vec::new();
    while let Some(ev) = contig.read_event().unwrap() {
        expected.push(ev);
    }

    for chunk_size in [1usize, 3, 7, 19] {
        let reader = BufReader::with_capacity(
            chunk_size.max(4),
            FixedChunkReader {
                data: xml.as_bytes(),
                pos: 0,
                chunk_size,
            },
        );
        let mut streaming = BufReadXmlReader::new(reader, Utf8XmlReaderOptions::default());
        let mut actual = Vec::new();
        while let Some(ev) = streaming.read_event().unwrap() {
            actual.push(ev);
        }
        assert_eq!(
            actual, expected,
            "event stream mismatch at chunk_size={chunk_size}"
        );
    }
}

#[test]
fn read_xml_prefix_until_stops_early_before_structured_body_and_ignores_trailing_bytes() {
    // Trailing garbage after `<structuredBody>` proves we never read past the stop element!
    let header_and_stop = concat!(
        "<ClinicalDocument xmlns=\"urn:hl7-org:v3\">",
        "<id root=\"2.16.840.1.113883.19\"/>",
        "<title>Discharge Summary</title>",
        "<component><structuredBody>"
    );
    let mut wire = header_and_stop.as_bytes().to_vec();
    wire.extend_from_slice(&[0xFF, 0xFE, 0x00, 0x00]); // invalid UTF-8 in unread trailer
    wire.extend_from_slice(b"<!DOCTYPE forbidden>");

    let mut reader = BufReader::with_capacity(
        8,
        FixedChunkReader {
            data: &wire,
            pos: 0,
            chunk_size: 4,
        },
    );

    let mut title = String::new();
    let mut in_title = false;

    let stopped_early = read_xml_prefix_until(
        &mut reader,
        Utf8XmlReaderOptions::default(),
        |local, ns| local == "structuredBody" && ns == Some("urn:hl7-org:v3"),
        |ev| {
            match ev {
                XmlEvent::StartElement { local_name, .. } if local_name == "title" => {
                    in_title = true;
                }
                XmlEvent::Text(t) if in_title => title.push_str(t.as_str()),
                XmlEvent::EndElement { local_name, .. } if local_name == "title" => {
                    in_title = false;
                }
                _ => {}
            }
            Ok(ControlFlow::Continue(()))
        },
    )
    .unwrap();

    assert!(stopped_early, "expected early stop at <structuredBody>");
    assert_eq!(title, "Discharge Summary");
}

#[test]
fn buf_read_xml_reader_enforces_max_document_bytes_and_rejects_dtd() {
    let huge = b"<Root><Item>0123456789abcdef0123456789abcdef</Item></Root>";
    let opts = Utf8XmlReaderOptions {
        max_document_bytes: 24,
        ..Utf8XmlReaderOptions::default()
    };
    let reader = BufReader::with_capacity(
        8,
        FixedChunkReader {
            data: huge,
            pos: 0,
            chunk_size: 5,
        },
    );
    let mut r = BufReadXmlReader::new(reader, opts);
    let res = (|| -> Result<(), corexml_core::XmlProcessingError> {
        while r.read_event()?.is_some() {}
        Ok(())
    })();
    assert_eq!(
        res.unwrap_err().kind,
        XmlProcessingFailureKind::MaxSizeExceeded
    );

    let dtd = b"<!DOCTYPE x><Root/>";
    let dtd_reader = BufReader::new(&dtd[..]);
    let mut r_dtd = BufReadXmlReader::new(dtd_reader, Utf8XmlReaderOptions::default());
    let dtd_res = (|| -> Result<(), corexml_core::XmlProcessingError> {
        while r_dtd.read_event()?.is_some() {}
        Ok(())
    })();
    assert_eq!(
        dtd_res.unwrap_err().kind,
        XmlProcessingFailureKind::DtdProhibited
    );
}
