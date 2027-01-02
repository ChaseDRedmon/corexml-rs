//! Bounded `<xop:Include>` infoset inlining and Base64-to-XOP extraction helpers for MTOM/XOP.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_core::{
    ScrubbedBuf, ScrubbedString, Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriter,
    Utf8XmlWriterOptions, XmlEvent, decode_xsd_base64,
};
use tokio::io::AsyncReadExt;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::content_type::{format_xop_cid_href, parse_xop_cid_href};
use super::error::{MtomError, QuotaKind};
use super::message::AttachmentHandle;
use super::store::AttachmentStore;

/// W3C XOP Include namespace URI (`http://www.w3.org/2004/08/xop/include`).
pub const XOP_NS_URI: &str = "http://www.w3.org/2004/08/xop/include";

/// Reconstitutes an XOP/MTOM XML infoset by replacing every `<xop:Include href="cid:..."/>`
/// element with the Base64-encoded octets of the referenced attachment loaded from `store`.
///
/// Enforces `allow_dtd: false`, rejects `<xop:Include>` elements containing child nodes or
/// referencing unknown `Content-ID`s, and enforces `max_output_bytes` fail-closed.
pub async fn inline_xop_includes<S: AttachmentStore + ?Sized>(
    xml: &[u8],
    attachments: &[AttachmentHandle],
    store: &S,
    max_output_bytes: usize,
) -> Result<ScrubbedBuf, MtomError> {
    if xml.len() > max_output_bytes {
        return Err(MtomError::QuotaExceeded {
            kind: QuotaKind::RootXmlBytes,
            limit: u64::try_from(max_output_bytes).unwrap_or(u64::MAX),
            actual: u64::try_from(xml.len()).unwrap_or(u64::MAX),
        });
    }
    let reader_opts = Utf8XmlReaderOptions {
        max_document_bytes: max_output_bytes,
        allow_dtd: false,
        ..Utf8XmlReaderOptions::default()
    };
    let mut reader = Utf8XmlReader::new(xml, reader_opts)
        .map_err(|_| MtomError::MalformedMime("invalid UTF-8 XML in XOP root part".to_owned()))?;
    let mut writer = Utf8XmlWriter::with_capacity(
        xml.len().min(max_output_bytes),
        Utf8XmlWriterOptions::default(),
    );

    let mut in_xop_include = false;

    while let Some(ev) = reader
        .read_event()
        .map_err(|_| MtomError::MalformedMime("malformed XML in XOP root part".to_owned()))?
    {
        match ev {
            XmlEvent::XmlDeclaration(decl) => {
                writer
                    .write_xml_declaration(decl.encoding.as_deref(), decl.standalone)
                    .map_err(|_| {
                        MtomError::MalformedMime("failed to write XML declaration".to_owned())
                    })?;
            }
            XmlEvent::StartElement {
                prefix,
                local_name,
                namespace_uri,
                attributes,
                namespaces,
                ..
            } => {
                if in_xop_include {
                    return Err(MtomError::MalformedMime(
                        "xop:Include element must not contain child elements".to_owned(),
                    ));
                }
                if namespace_uri.as_deref() == Some(XOP_NS_URI) && local_name == "Include" {
                    let href = attributes
                        .iter()
                        .find(|a| a.namespace_uri.is_none() && a.local_name == "href")
                        .map(|a| a.value.as_str())
                        .ok_or_else(|| {
                            MtomError::InvalidCidHref("xop:Include missing href attribute".into())
                        })?;
                    let cid = parse_xop_cid_href(href)?;
                    let handle = attachments
                        .iter()
                        .find(|h| h.content_id == cid)
                        .ok_or_else(|| {
                            MtomError::InvalidCidHref(
                                "xop:Include references missing attachment Content-ID".to_owned(),
                            )
                        })?;
                    let b64_est = (handle.byte_len.div_ceil(3)).saturating_mul(4);
                    let est_total = u64::try_from(writer.written_len())
                        .unwrap_or(u64::MAX)
                        .saturating_add(b64_est);
                    if est_total > u64::try_from(max_output_bytes).unwrap_or(u64::MAX) {
                        return Err(MtomError::QuotaExceeded {
                            kind: QuotaKind::RootXmlBytes,
                            limit: u64::try_from(max_output_bytes).unwrap_or(u64::MAX),
                            actual: est_total,
                        });
                    }
                    let mut source = store.open_source(&handle.storage_key).await?;
                    let max_raw = (max_output_bytes / 4).saturating_mul(3).saturating_add(3);
                    let mut raw = ScrubbedBuf::with_capacity(
                        usize::try_from(handle.byte_len)
                            .unwrap_or(max_raw)
                            .min(max_raw),
                    );
                    let mut chunk = Zeroizing::new(vec![0u8; 16 * 1024]);
                    loop {
                        let n = source.read(chunk.as_mut_slice()).await?;
                        if n == 0 {
                            break;
                        }
                        let next_len = raw.len().saturating_add(n);
                        if next_len > max_raw {
                            return Err(MtomError::QuotaExceeded {
                                kind: QuotaKind::RootXmlBytes,
                                limit: u64::try_from(max_output_bytes).unwrap_or(u64::MAX),
                                actual: u64::try_from(next_len).unwrap_or(u64::MAX),
                            });
                        }
                        if let Some(slice) = chunk.get(..n) {
                            raw.extend_from_slice(slice);
                        }
                    }
                    let encoded = Zeroizing::new(BASE64_STD.encode(raw.as_slice()));
                    if writer.written_len().saturating_add(encoded.len()) > max_output_bytes {
                        return Err(MtomError::QuotaExceeded {
                            kind: QuotaKind::RootXmlBytes,
                            limit: u64::try_from(max_output_bytes).unwrap_or(u64::MAX),
                            actual: u64::try_from(
                                writer.written_len().saturating_add(encoded.len()),
                            )
                            .unwrap_or(u64::MAX),
                        });
                    }
                    writer.write_text(encoded.as_str()).map_err(|_| {
                        MtomError::MalformedMime("failed to write inlined base64 text".to_owned())
                    })?;
                    in_xop_include = true;
                    continue;
                }

                let qname = match prefix.as_deref() {
                    Some(p) if !p.is_empty() => format!("{p}:{local_name}"),
                    _ => local_name,
                };
                writer
                    .write_start_element(&qname)
                    .map_err(|_| MtomError::MalformedMime("failed to write element".to_owned()))?;
                for ns in &namespaces {
                    writer
                        .write_namespace_decl(ns.prefix.as_deref(), ns.uri.as_str())
                        .map_err(|_| {
                            MtomError::MalformedMime("failed to write namespace".to_owned())
                        })?;
                }
                for attr in &attributes {
                    let aname = match attr.prefix.as_deref() {
                        Some(p) if !p.is_empty() => format!("{p}:{}", attr.local_name),
                        _ => attr.local_name.clone(),
                    };
                    writer
                        .write_attribute(&aname, attr.value.as_str())
                        .map_err(|_| {
                            MtomError::MalformedMime("failed to write attribute".to_owned())
                        })?;
                }
            }
            XmlEvent::EndElement { .. } => {
                if in_xop_include {
                    in_xop_include = false;
                    continue;
                }
                writer
                    .write_end_element()
                    .map_err(|_| MtomError::MalformedMime("failed to close element".to_owned()))?;
            }
            XmlEvent::Text(text) => {
                if in_xop_include {
                    if !text.as_str().trim().is_empty() {
                        return Err(MtomError::MalformedMime(
                            "xop:Include element must not contain text".to_owned(),
                        ));
                    }
                    continue;
                }
                writer
                    .write_text(text.as_str())
                    .map_err(|_| MtomError::MalformedMime("failed to write text".to_owned()))?;
            }
            XmlEvent::CData(cdata) => {
                if in_xop_include {
                    return Err(MtomError::MalformedMime(
                        "xop:Include element must not contain CDATA".to_owned(),
                    ));
                }
                writer
                    .write_cdata(cdata.as_str())
                    .map_err(|_| MtomError::MalformedMime("failed to write CDATA".to_owned()))?;
            }
            XmlEvent::Comment(comment) => {
                if !in_xop_include {
                    writer.write_comment(comment.as_str()).map_err(|_| {
                        MtomError::MalformedMime("failed to write comment".to_owned())
                    })?;
                }
            }
            XmlEvent::ProcessingInstruction { target, data } => {
                if !in_xop_include {
                    writer
                        .write_processing_instruction(&target, data.as_str())
                        .map_err(|_| MtomError::MalformedMime("failed to write PI".to_owned()))?;
                }
            }
        }
        if writer.written_len() > max_output_bytes {
            return Err(MtomError::QuotaExceeded {
                kind: QuotaKind::RootXmlBytes,
                limit: u64::try_from(max_output_bytes).unwrap_or(u64::MAX),
                actual: u64::try_from(writer.written_len()).unwrap_or(u64::MAX),
            });
        }
    }

    let out = writer
        .finish()
        .map_err(|_| MtomError::MalformedMime("failed to finalize XOP XML".to_owned()))?;
    if out.len() > max_output_bytes {
        return Err(MtomError::QuotaExceeded {
            kind: QuotaKind::RootXmlBytes,
            limit: u64::try_from(max_output_bytes).unwrap_or(u64::MAX),
            actual: u64::try_from(out.len()).unwrap_or(u64::MAX),
        });
    }
    Ok(out)
}

/// Optimizes an XML document into an XOP infoset by extracting Base64-encoded leaf element
/// content matching `should_optimize(local_name, namespace_uri)` (when at least `min_base64_chars`
/// characters long) into separate binary parts and replacing the text with
/// `<xop:Include xmlns:xop="http://www.w3.org/2004/08/xop/include" href="cid:..."/>`.
///
/// Returns `(optimized_xop_xml, extracted_parts)` where each extracted part is
/// `(normalized_content_id, decoded_binary_bytes)`.
pub fn extract_xop_base64_elements<F>(
    xml: &[u8],
    min_base64_chars: usize,
    mut should_optimize: F,
) -> Result<(ScrubbedBuf, Vec<(String, ScrubbedBuf)>), MtomError>
where
    F: FnMut(&str, Option<&str>) -> bool,
{
    let reader_opts = Utf8XmlReaderOptions {
        max_document_bytes: xml.len().max(1024),
        allow_dtd: false,
        ..Utf8XmlReaderOptions::default()
    };
    let mut reader = Utf8XmlReader::new(xml, reader_opts)
        .map_err(|_| MtomError::MalformedMime("invalid UTF-8 XML input".to_owned()))?;
    let mut writer = Utf8XmlWriter::with_capacity(xml.len(), Utf8XmlWriterOptions::default());

    let mut parts: Vec<(String, ScrubbedBuf)> = Vec::new();
    let mut depth = 0usize;
    let mut candidate: Option<(usize, ScrubbedString)> = None;

    while let Some(ev) = reader
        .read_event()
        .map_err(|_| MtomError::MalformedMime("malformed XML input".to_owned()))?
    {
        match ev {
            XmlEvent::XmlDeclaration(decl) => {
                writer
                    .write_xml_declaration(decl.encoding.as_deref(), decl.standalone)
                    .map_err(|_| {
                        MtomError::MalformedMime("failed to write XML declaration".to_owned())
                    })?;
            }
            XmlEvent::StartElement {
                prefix,
                local_name,
                namespace_uri,
                attributes,
                namespaces,
                ..
            } => {
                // If we were buffering text for a candidate parent that turned out to have a child
                // element, flush the buffered text and cancel optimization on that parent.
                if let Some((_, buffered)) = candidate.take()
                    && !buffered.is_empty()
                {
                    writer.write_text(buffered.as_str()).map_err(|_| {
                        MtomError::MalformedMime("failed to flush element text".to_owned())
                    })?;
                }
                depth = depth.saturating_add(1);
                let is_candidate = should_optimize(local_name.as_str(), namespace_uri.as_deref());
                let qname = match prefix.as_deref() {
                    Some(p) if !p.is_empty() => format!("{p}:{local_name}"),
                    _ => local_name,
                };
                writer
                    .write_start_element(&qname)
                    .map_err(|_| MtomError::MalformedMime("failed to write element".to_owned()))?;
                for ns in &namespaces {
                    writer
                        .write_namespace_decl(ns.prefix.as_deref(), ns.uri.as_str())
                        .map_err(|_| {
                            MtomError::MalformedMime("failed to write namespace".to_owned())
                        })?;
                }
                for attr in &attributes {
                    let aname = match attr.prefix.as_deref() {
                        Some(p) if !p.is_empty() => format!("{p}:{}", attr.local_name),
                        _ => attr.local_name.clone(),
                    };
                    writer
                        .write_attribute(&aname, attr.value.as_str())
                        .map_err(|_| {
                            MtomError::MalformedMime("failed to write attribute".to_owned())
                        })?;
                }
                if is_candidate {
                    candidate = Some((depth, ScrubbedString::new()));
                }
            }
            XmlEvent::EndElement { .. } => {
                if let Some((cand_depth, buffered)) = candidate.take() {
                    if cand_depth == depth {
                        let trimmed = buffered.as_str().trim();
                        if trimmed.len() >= min_base64_chars
                            && let Ok(decoded) = decode_xsd_base64(trimmed, xml.len())
                            && !decoded.is_empty()
                        {
                            let cid = format!("part-{}@corexml.invalid", Uuid::new_v4().simple());
                            let href = format_xop_cid_href(&cid)?;
                            writer
                                .write_start_element_ns(Some("xop"), "Include", Some(XOP_NS_URI))
                                .map_err(|_| {
                                    MtomError::MalformedMime(
                                        "failed to write xop:Include".to_owned(),
                                    )
                                })?;
                            writer.write_attribute("href", &href).map_err(|_| {
                                MtomError::MalformedMime("failed to write xop:Include".to_owned())
                            })?;
                            writer.write_end_element().map_err(|_| {
                                MtomError::MalformedMime("failed to write xop:Include".to_owned())
                            })?;
                            parts.push((cid, decoded));
                        } else if !buffered.is_empty() {
                            writer.write_text(buffered.as_str()).map_err(|_| {
                                MtomError::MalformedMime("failed to write text".to_owned())
                            })?;
                        }
                    } else if !buffered.is_empty() {
                        writer.write_text(buffered.as_str()).map_err(|_| {
                            MtomError::MalformedMime("failed to write text".to_owned())
                        })?;
                    }
                }
                writer
                    .write_end_element()
                    .map_err(|_| MtomError::MalformedMime("failed to close element".to_owned()))?;
                depth = depth.saturating_sub(1);
            }
            XmlEvent::Text(text) => {
                if let Some((cand_depth, ref mut buf)) = candidate
                    && cand_depth == depth
                {
                    buf.push_str(text.as_str());
                } else {
                    writer
                        .write_text(text.as_str())
                        .map_err(|_| MtomError::MalformedMime("failed to write text".to_owned()))?;
                }
            }
            XmlEvent::CData(cdata) => {
                if let Some((_, buffered)) = candidate.take()
                    && !buffered.is_empty()
                {
                    writer
                        .write_text(buffered.as_str())
                        .map_err(|_| MtomError::MalformedMime("failed to flush text".to_owned()))?;
                }
                writer
                    .write_cdata(cdata.as_str())
                    .map_err(|_| MtomError::MalformedMime("failed to write CDATA".to_owned()))?;
            }
            XmlEvent::Comment(comment) => {
                if let Some((_, buffered)) = candidate.take()
                    && !buffered.is_empty()
                {
                    writer
                        .write_text(buffered.as_str())
                        .map_err(|_| MtomError::MalformedMime("failed to flush text".to_owned()))?;
                }
                writer
                    .write_comment(comment.as_str())
                    .map_err(|_| MtomError::MalformedMime("failed to write comment".to_owned()))?;
            }
            XmlEvent::ProcessingInstruction { target, data } => {
                if let Some((_, buffered)) = candidate.take()
                    && !buffered.is_empty()
                {
                    writer
                        .write_text(buffered.as_str())
                        .map_err(|_| MtomError::MalformedMime("failed to flush text".to_owned()))?;
                }
                writer
                    .write_processing_instruction(&target, data.as_str())
                    .map_err(|_| MtomError::MalformedMime("failed to write PI".to_owned()))?;
            }
        }
    }

    let out = writer
        .finish()
        .map_err(|_| MtomError::MalformedMime("failed to finalize XOP XML".to_owned()))?;
    Ok((out, parts))
}
