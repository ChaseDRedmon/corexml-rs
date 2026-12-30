//! Bounded SMPTE-TT `<smpte:image>` Base64 payload reader.

use corexml_core::{ScrubbedBuf, XmlEvent, decode_xsd_base64};

use crate::document::{TtmlDocument, attr_local, make_reader, map_xml_err};
use crate::error::{SMPTE_TT_2010_NS, SMPTE_TT_2013_NS, TtmlError, TtmlFailureKind, TtmlOptions};

/// Decoded `<smpte:image>` binary payload held in zero-on-drop memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmpteImage {
    /// Image `@xml:id` / `@id`.
    pub id: String,
    /// Image `@imagetype` (e.g., `"PNG"`).
    pub image_type: String,
    /// Image `@encoding` (e.g., `"Base64"`).
    pub encoding: String,
    /// Decoded raw image bytes.
    pub decoded_bytes: ScrubbedBuf,
}

/// Parsed SMPTE-TT document bundling the TTML timeline and decoded `<smpte:image>` assets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SmpteTtDocument {
    /// Parsed TTML document.
    pub ttml: TtmlDocument,
    /// Decoded SMPTE images.
    pub images: Vec<SmpteImage>,
    /// Total aggregate decoded bytes across `images`.
    pub total_decoded_image_bytes: usize,
}

/// Streaming reader for SMPTE-TT documents with per-image and aggregate Base64 byte caps.
#[derive(Debug, Default, Clone, Copy)]
pub struct SmpteTtReader;

impl SmpteTtReader {
    /// Parses a SMPTE-TT XML string and decodes bounded `<smpte:image>` Base64 payloads.
    pub fn read_str(xml: &str, options: &TtmlOptions) -> Result<SmpteTtDocument, TtmlError> {
        Self::read_utf8(xml.as_bytes(), options)
    }

    /// Parses a SMPTE-TT UTF-8 XML document and decodes bounded `<smpte:image>` Base64 payloads.
    pub fn read_utf8(utf8_xml: &[u8], options: &TtmlOptions) -> Result<SmpteTtDocument, TtmlError> {
        let ttml = TtmlDocument::parse_utf8(utf8_xml, options)?;
        let mut reader = make_reader(utf8_xml, options)?;
        let mut images = Vec::new();
        let mut total_bytes = 0usize;

        let mut active: Option<(String, String, String, String)> = None;
        while let Some(event) = reader.read_event().map_err(map_xml_err)? {
            match event {
                XmlEvent::StartElement {
                    prefix,
                    local_name,
                    namespace_uri,
                    attributes,
                    ..
                } if local_name == "image"
                    && (namespace_uri.as_deref() == Some(SMPTE_TT_2010_NS)
                        || namespace_uri.as_deref() == Some(SMPTE_TT_2013_NS)
                        || prefix.as_deref() == Some("smpte")) =>
                {
                    let id = attr_local(&attributes, "id").unwrap_or("").to_owned();
                    let image_type = attr_local(&attributes, "imagetype")
                        .unwrap_or("PNG")
                        .to_owned();
                    let encoding = attr_local(&attributes, "encoding")
                        .unwrap_or("Base64")
                        .to_owned();
                    if !encoding.eq_ignore_ascii_case("base64") {
                        return Err(TtmlError::new(
                            TtmlFailureKind::InvalidBase64,
                            "SMPTE_UNSUPPORTED_ENCODING",
                            format!("Unsupported smpte:image encoding '{encoding}'."),
                        ));
                    }
                    active = Some((id, image_type, encoding, String::new()));
                }
                XmlEvent::Text(text) | XmlEvent::CData(text) => {
                    if let Some((_, _, _, ref mut buf)) = active {
                        let remaining = options.max_base64_bytes.saturating_sub(total_bytes);
                        let max_encoded = remaining.saturating_mul(2).saturating_add(16);
                        if buf.len().saturating_add(text.as_str().len()) > max_encoded {
                            return Err(TtmlError::new(
                                TtmlFailureKind::LimitExceeded,
                                "SMPTE_LIMIT_IMAGE_BYTES",
                                "smpte:image Base64 payload exceeded max_base64_bytes.",
                            ));
                        }
                        buf.push_str(text.as_str());
                    }
                }
                XmlEvent::EndElement { local_name, .. } if local_name == "image" => {
                    if let Some((id, image_type, encoding, b64)) = active.take() {
                        let remaining = options.max_base64_bytes.saturating_sub(total_bytes);
                        let decoded = decode_xsd_base64(&b64, remaining).map_err(|_| {
                            TtmlError::new(
                                TtmlFailureKind::InvalidBase64,
                                "SMPTE_INVALID_BASE64",
                                "Invalid or oversized Base64 payload in <smpte:image>.",
                            )
                        })?;
                        total_bytes = total_bytes.checked_add(decoded.len()).ok_or_else(|| {
                            TtmlError::new(
                                TtmlFailureKind::LimitExceeded,
                                "SMPTE_LIMIT_IMAGE_BYTES",
                                "Aggregate smpte:image bytes overflowed.",
                            )
                        })?;
                        if total_bytes > options.max_base64_bytes {
                            return Err(TtmlError::new(
                                TtmlFailureKind::LimitExceeded,
                                "SMPTE_LIMIT_IMAGE_BYTES",
                                "Aggregate smpte:image decoded bytes exceeded max_base64_bytes.",
                            ));
                        }
                        images.push(SmpteImage {
                            id,
                            image_type,
                            encoding,
                            decoded_bytes: decoded,
                        });
                    }
                }
                _ => {}
            }
        }

        Ok(SmpteTtDocument {
            ttml,
            images,
            total_decoded_image_bytes: total_bytes,
        })
    }
}
