//! Targeted regression tests for RCX-13 (`XmlWriteSession` prefix overrides, direct sub-writer
//! serialization, and direct token-reader deserialization).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_core::{Utf8TokenReader, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions};
use corexml_serialization::{
    ChildEvent, StartTagInfo, XmlDeserialize, XmlReadSession, XmlSerialize, XmlSerializerError,
    XmlSerializerErrorKind, XmlSerializerOptions, XmlWriteSession, deserialize_from_token_reader,
    from_xml_bytes, to_xml_bytes, write_element_into_writer, write_xml_into_writer,
};

const HL7_NS: &str = "urn:hl7-org:v3";

#[derive(Debug, Clone, PartialEq, Eq)]
struct PatientHeader {
    id: String,
    name: String,
}

impl XmlSerialize for PatientHeader {
    fn xml_root_name() -> Option<&'static str> {
        Some("patient")
    }

    fn xml_namespace() -> Option<&'static str> {
        Some(HL7_NS)
    }

    fn serialize_xml_content(&self, w: &mut XmlWriteSession) -> Result<(), XmlSerializerError> {
        w.write_start_element_ns(None, "id", Some(HL7_NS))?;
        w.write_attribute("root", &self.id)?;
        w.write_end_element()?;
        w.write_start_element_ns(None, "name", Some(HL7_NS))?;
        w.write_text(&self.name)?;
        w.write_end_element()?;
        Ok(())
    }
}

impl XmlDeserialize for PatientHeader {
    fn deserialize_xml_element(
        r: &mut XmlReadSession<'_>,
        _start: &StartTagInfo,
    ) -> Result<Self, XmlSerializerError> {
        let mut id = None;
        let mut name = None;
        while let Some(ev) = r.next_child_or_text()? {
            match ev {
                ChildEvent::StartElement(child) => match child.local_name.as_str() {
                    "id" => {
                        id = child
                            .attributes
                            .iter()
                            .find(|a| a.local_name == "root")
                            .map(|a| a.value.as_str().to_owned());
                        r.skip_element()?;
                    }
                    "name" => {
                        name = Some(r.read_string_to_end()?);
                    }
                    _ => r.skip_element()?,
                },
                ChildEvent::EndElement => break,
                ChildEvent::Text(_) => {}
            }
        }
        Ok(Self {
            id: id.ok_or_else(|| {
                XmlSerializerError::new(XmlSerializerErrorKind::MissingRequiredMember, "missing id")
            })?,
            name: name.ok_or_else(|| {
                XmlSerializerError::new(
                    XmlSerializerErrorKind::MissingRequiredMember,
                    "missing name",
                )
            })?,
        })
    }
}

#[test]
fn namespace_prefix_overrides_apply_consistently_on_session_and_options() {
    let hdr = PatientHeader {
        id: "2.16.840.1.113883.19.5".to_owned(),
        name: "Jane Doe".to_owned(),
    };
    let opts = XmlSerializerOptions::default().with_namespace_prefix(HL7_NS, "hl7");
    let xml = to_xml_bytes(&hdr, &opts).unwrap();
    let s = std::str::from_utf8(xml.as_slice()).unwrap();
    assert!(s.contains("<hl7:patient"), "expected hl7 prefix: {s}");
    assert!(s.contains("<hl7:id"), "expected hl7:id: {s}");
    assert!(
        s.contains("<hl7:name>Jane Doe</hl7:name>"),
        "expected hl7:name: {s}"
    );

    let roundtrip: PatientHeader = from_xml_bytes(xml.as_slice(), &opts).unwrap();
    assert_eq!(roundtrip, hdr);
}

#[test]
fn write_into_existing_writer_and_deserialize_from_token_reader_avoid_double_parsing() {
    let hdr = PatientHeader {
        id: "1.2.840.114350".to_owned(),
        name: "John Smith".to_owned(),
    };
    let opts = XmlSerializerOptions::default().with_namespace_prefix(HL7_NS, "v3");

    // Write directly into an enclosing SOAP-like wrapper without intermediate buffering.
    let mut writer = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
    writer
        .write_start_element_ns(Some("env"), "Envelope", Some("urn:test:env"))
        .unwrap();
    writer.write_namespace_decl(Some("v3"), HL7_NS).unwrap();
    let writer = write_xml_into_writer(&hdr, writer, &opts).unwrap();
    let mut writer =
        write_element_into_writer(&hdr, writer, "secondary", Some(HL7_NS), Some("v3"), &opts)
            .unwrap();
    writer.write_end_element().unwrap();
    let doc_buf = writer.finish().unwrap();
    let doc_str = std::str::from_utf8(doc_buf.as_slice()).unwrap();
    assert!(doc_str.contains("<v3:patient"));
    assert!(doc_str.contains("<v3:secondary"));

    // Stream-read the enclosing envelope and hand the live token reader directly to
    // `deserialize_from_token_reader` once positioned past `<env:Envelope ...>`.
    let reader = Utf8TokenReader::from_str(doc_str, Utf8XmlReaderOptions::default()).unwrap();
    let mut outer = XmlReadSession::from_token_reader(reader, opts.clone());
    let env_start = outer.read_root_start().unwrap();
    assert_eq!(env_start.local_name, "Envelope");
    let reader = outer.into_token_reader();

    let (p1, reader) = deserialize_from_token_reader::<PatientHeader>(reader, &opts).unwrap();
    assert_eq!(p1, hdr);

    let mut opts_secondary = opts.clone();
    opts_secondary.root_name = Some("secondary".to_owned());
    let (p2, _reader) =
        deserialize_from_token_reader::<PatientHeader>(reader, &opts_secondary).unwrap();
    assert_eq!(p2, hdr);
}
