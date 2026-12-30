//! Bounded streaming XML driver built directly over `corexml-core::Utf8XmlReader` (zero DOM).

use std::io::Read;

use corexml_core::{
    Utf8XmlReader, Utf8XmlReaderOptions, XmlAttribute, XmlEvent, XmlProcessingFailureKind,
};

use crate::models::{TaxDiagnosticSeverity, TaxFilingDiagnostic, TaxFilingValidationOptions};

pub(crate) struct DiagCollector {
    pub(crate) items: Vec<TaxFilingDiagnostic>,
    pub(crate) max_items: usize,
    pub(crate) truncated: bool,
}

impl DiagCollector {
    pub(crate) fn new(max_items: usize) -> Self {
        Self {
            items: Vec::new(),
            max_items,
            truncated: false,
        }
    }

    pub(crate) fn add(
        &mut self,
        code: impl Into<String>,
        severity: TaxDiagnosticSeverity,
        depth: usize,
        path: impl Into<String>,
        message: impl Into<String>,
    ) {
        if self.items.len() >= self.max_items {
            self.truncated = true;
            return;
        }
        self.items.push(TaxFilingDiagnostic::new(
            code, severity, depth, path, message,
        ));
    }
}

pub(crate) trait StreamingTaxHandler {
    /// Handles a start element. Returns `true` to skip all descendants of this element until its
    /// matching end element (still counting elements and enforcing XML depth/well-formedness).
    fn on_start(
        &mut self,
        ns: &str,
        local: &str,
        depth: usize,
        attrs: &[XmlAttribute],
        diag: &mut DiagCollector,
    ) -> bool;
    fn on_text(&mut self, text: &str, depth: usize, diag: &mut DiagCollector);
    fn on_end(&mut self, ns: &str, local: &str, depth: usize, diag: &mut DiagCollector);
}

pub(crate) struct ScanStats {
    pub(crate) elements_processed: u64,
    pub(crate) max_depth_observed: usize,
}

fn map_xml_failure_code(kind: XmlProcessingFailureKind) -> &'static str {
    match kind {
        XmlProcessingFailureKind::DtdProhibited => "XML-DTD-PROHIBITED",
        XmlProcessingFailureKind::MaxDepthExceeded => "TAX-DEPTH-LIMIT",
        XmlProcessingFailureKind::MaxSizeExceeded => "TAX-SIZE-LIMIT",
        XmlProcessingFailureKind::MaxAttributesExceeded => "TAX-ATTR-LIMIT",
        _ => "XML-SYNTAX",
    }
}

pub(crate) fn read_bounded_reader<R: Read>(
    mut reader: R,
    max_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|_| "I/O error while reading tax-filing input stream.")?;
        if n == 0 {
            break;
        }
        if buf.len().saturating_add(n) > max_bytes {
            return Err("Input exceeds max_document_bytes.");
        }
        if let Some(slice) = chunk.get(..n) {
            buf.extend_from_slice(slice);
        }
    }
    Ok(buf)
}

pub(crate) fn scan_utf8(
    utf8_xml: &[u8],
    options: &TaxFilingValidationOptions,
    handler: &mut dyn StreamingTaxHandler,
    diag: &mut DiagCollector,
) -> ScanStats {
    let mut stats = ScanStats {
        elements_processed: 0,
        max_depth_observed: 0,
    };
    if utf8_xml.len() > options.max_document_bytes {
        diag.add(
            "TAX-SIZE-LIMIT",
            TaxDiagnosticSeverity::Error,
            0,
            "/",
            "Input exceeds max_document_bytes.",
        );
        return stats;
    }

    let reader_opts = Utf8XmlReaderOptions {
        max_depth: options.max_depth,
        max_document_bytes: options.max_document_bytes,
        max_attributes_per_element: options.max_attributes,
        max_name_length: options.max_name_length,
        allow_dtd: false,
        ..Utf8XmlReaderOptions::default()
    };

    let mut reader = match Utf8XmlReader::new(utf8_xml, reader_opts) {
        Ok(r) => r,
        Err(err) => {
            diag.add(
                map_xml_failure_code(err.kind),
                TaxDiagnosticSeverity::Error,
                0,
                "/",
                err.to_string(),
            );
            return stats;
        }
    };

    let mut depth = 0usize;
    let mut skip_until_depth: Option<usize> = None;
    let mut leaf_text = String::new();
    let mut has_child = Vec::<bool>::new();

    loop {
        match reader.read_event() {
            Ok(Some(XmlEvent::StartElement {
                local_name,
                namespace_uri,
                attributes,
                ..
            })) => {
                depth = depth.saturating_add(1);
                if depth > stats.max_depth_observed {
                    stats.max_depth_observed = depth;
                }
                stats.elements_processed = stats.elements_processed.saturating_add(1);

                if skip_until_depth.is_some() {
                    continue;
                }

                if let Some(last) = has_child.last_mut() {
                    *last = true;
                }
                has_child.push(false);
                leaf_text = String::new();
                let skip = handler.on_start(
                    namespace_uri.as_deref().unwrap_or(""),
                    &local_name,
                    depth,
                    &attributes,
                    diag,
                );
                if skip {
                    skip_until_depth = Some(depth);
                }
            }
            Ok(Some(XmlEvent::Text(t) | XmlEvent::CData(t))) => {
                if skip_until_depth.is_some() {
                    continue;
                }
                if leaf_text.len().saturating_add(t.as_str().len()) > options.max_text_bytes {
                    diag.add(
                        "TAX-TEXT-LIMIT",
                        TaxDiagnosticSeverity::Error,
                        depth,
                        "/",
                        "Leaf text exceeded max_text_bytes.",
                    );
                    break;
                }
                leaf_text.push_str(t.as_str());
            }
            Ok(Some(XmlEvent::EndElement {
                local_name,
                namespace_uri,
                ..
            })) => {
                if let Some(skip_depth) = skip_until_depth {
                    if depth == skip_depth {
                        skip_until_depth = None;
                        let _ = has_child.pop();
                        leaf_text = String::new();
                    }
                    depth = depth.saturating_sub(1);
                    continue;
                }

                let was_leaf = !has_child.pop().unwrap_or(true);
                if was_leaf {
                    handler.on_text(&leaf_text, depth, diag);
                }
                leaf_text = String::new();
                handler.on_end(
                    namespace_uri.as_deref().unwrap_or(""),
                    &local_name,
                    depth,
                    diag,
                );
                depth = depth.saturating_sub(1);
            }
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(err) => {
                diag.add(
                    map_xml_failure_code(err.kind),
                    TaxDiagnosticSeverity::Error,
                    depth,
                    "/",
                    err.to_string(),
                );
                break;
            }
        }
    }

    stats
}

pub(crate) fn find_attr<'a>(attrs: &'a [XmlAttribute], local_name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|a| a.namespace_uri.is_none() && a.local_name == local_name)
        .map(|a| a.value.as_str())
}
