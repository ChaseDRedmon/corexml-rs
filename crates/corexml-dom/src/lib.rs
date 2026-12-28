//! Read-only flat preorder row-arena XML document model (`CoreXml.Dom.XmlDocument` port).

#![forbid(unsafe_code)]

use corexml_core::{DEFAULT_MAX_DOCUMENT_BYTES, Utf8XmlReaderOptions};

/// Default maximum preorder row count matching CoreXml (`1_048_576`).
///
/// Bounds dense empty-element memory amplification inside `16 MiB` XML documents.
pub const DEFAULT_MAX_ROWS: usize = 1_048_576;

/// Opaque index handle identifying a node inside a read-only DOM arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeId(pub u32);

/// Controls how W3C `xml:id` 1.0 attributes are validated and indexed during parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum XmlIdProcessingMode {
    /// Do not index or validate `xml:id` attributes (default).
    #[default]
    None,
    /// Index `xml:id` attributes without rejecting duplicate values.
    Index,
    /// Strictly validate NCName syntax and reject duplicate `xml:id` values.
    Strict,
}

/// Configuration options for parsing a read-only DOM document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlDocumentOptions {
    /// Underlying UTF-8 XML reader options (edition, version, depth, quotas, DTD ban).
    pub reader_options: Utf8XmlReaderOptions,
    /// Maximum permitted document size in UTF-8 bytes (default `16 MiB`).
    pub max_document_bytes: usize,
    /// Maximum permitted flat preorder rows (default `1_048_576`).
    pub max_rows: usize,
    /// How W3C `xml:id` 1.0 attributes are processed (default [`XmlIdProcessingMode::None`]).
    pub xml_id_mode: XmlIdProcessingMode,
}

impl Default for XmlDocumentOptions {
    fn default() -> Self {
        Self {
            reader_options: Utf8XmlReaderOptions::default(),
            max_document_bytes: DEFAULT_MAX_DOCUMENT_BYTES,
            max_rows: DEFAULT_MAX_ROWS,
            xml_id_mode: XmlIdProcessingMode::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dom_options_match_corexml_defaults() {
        let opts = XmlDocumentOptions::default();
        assert_eq!(opts.max_document_bytes, 16 * 1024 * 1024);
        assert_eq!(opts.max_rows, 1_048_576);
        assert_eq!(opts.xml_id_mode, XmlIdProcessingMode::None);
        assert!(!opts.reader_options.allow_dtd);
        assert_eq!(NodeId(0), NodeId(0));
    }
}
