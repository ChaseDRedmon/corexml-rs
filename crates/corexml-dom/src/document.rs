//! Read-only flat 28-byte preorder row-arena `XmlDocument` and `XmlDocumentOptions`.

use std::collections::HashMap;

use corexml_core::scan::is_all_xml_whitespace_bytes;
use corexml_core::{
    DEFAULT_MAX_DOCUMENT_BYTES, ScrubbedString, Utf8TokenReader, Utf8XmlReaderOptions,
    Xml10Edition, XmlDecl, XmlProcessingError, XmlProcessingFailureKind, XmlToken, XmlVersion,
    decode_xml_bytes, normalize_eol_into, unescape_attr_into, unescape_text_into,
};
use zeroize::Zeroizing;

use crate::NodeId;
use crate::row::{
    FLAG_HAS_ORDINARY_ATTRS, FLAG_IS_EMPTY_ELEMENT, FLAG_NAME_IN_RAW_UTF8, FLAG_VALUE_IN_RAW_UTF8,
    NO_NODE, Row, RowKind,
};
use crate::view::{DocumentNodeIter, XmlElementView};
use crate::xml_id::{
    XML_NS_URI, XMLNS_NS_URI, XmlIdAttributeRule, XmlIdErrorKind, XmlIdProcessingMode,
    XmlIdValidationError, XmlIdValidationResult, is_valid_xml_id, normalize_xml_id_post_cdata,
};

/// Default maximum preorder row count matching CoreXml (`1_048_576`).
///
/// Bounds dense empty-element memory amplification inside `16 MiB` XML documents.
pub const DEFAULT_MAX_ROWS: usize = 1_048_576;

const XML_NS_ID: u32 = 1;
const XMLNS_NS_ID: u32 = 2;
const LINEAR_NS_CAP: usize = 16;

/// Configuration options for parsing a read-only [`XmlDocument`].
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
    /// When `true`, eagerly rejects duplicate security IDs across `Id`, `ID`, `id`, `wsu:Id`,
    /// `AssertionID`, and `xml:id` during parsing (default `false`).
    pub reject_duplicate_security_ids: bool,
}

impl Default for XmlDocumentOptions {
    fn default() -> Self {
        Self {
            reader_options: Utf8XmlReaderOptions::default(),
            max_document_bytes: DEFAULT_MAX_DOCUMENT_BYTES,
            max_rows: DEFAULT_MAX_ROWS,
            xml_id_mode: XmlIdProcessingMode::None,
            reject_duplicate_security_ids: false,
        }
    }
}

/// Owns a read-only flat 28-byte preorder row-arena XML document with zero-on-drop backing memory.
#[derive(Debug)]
pub struct XmlDocument {
    raw_utf8: ScrubbedString,
    text_arena: ScrubbedString,
    rows: Zeroizing<Vec<Row>>,
    namespaces: Vec<ScrubbedString>,
    root_index: u32,
    xml_decl: Option<XmlDecl>,
    edition: Xml10Edition,
    version: XmlVersion,
    xml_id_index: Option<HashMap<String, NodeId>>,
    xml_id_errors: Option<Vec<XmlIdValidationError>>,
}

impl XmlDocument {
    /// Parses a complete UTF-8 XML byte slice into a read-only row-arena [`XmlDocument`].
    pub fn parse(utf8_xml: &[u8], options: XmlDocumentOptions) -> Result<Self, XmlProcessingError> {
        if options.max_document_bytes == 0 || utf8_xml.len() > options.max_document_bytes {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxSizeExceeded,
            ));
        }
        let mut reader_opts = options.reader_options;
        reader_opts.max_document_bytes = reader_opts
            .max_document_bytes
            .min(options.max_document_bytes);
        let reader = Utf8TokenReader::new(utf8_xml, reader_opts)?;
        Self::build_from_token_reader(reader, options)
    }

    /// Parses a complete UTF-8 XML string slice into a read-only row-arena [`XmlDocument`].
    pub fn parse_str(xml: &str, options: XmlDocumentOptions) -> Result<Self, XmlProcessingError> {
        if options.max_document_bytes == 0 || xml.len() > options.max_document_bytes {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxSizeExceeded,
            ));
        }
        let mut reader_opts = options.reader_options;
        reader_opts.max_document_bytes = reader_opts
            .max_document_bytes
            .min(options.max_document_bytes);
        let reader = Utf8TokenReader::from_str(xml, reader_opts)?;
        Self::build_from_token_reader(reader, options)
    }

    /// Decodes UTF-8, UTF-16LE/BE, UTF-32LE/BE, US-ASCII, or ISO-8859-1 bytes strictly (zero
    /// replacement, BOM/declaration consistency enforced) and parses into an [`XmlDocument`].
    pub fn parse_auto_encoding(
        xml_bytes: &[u8],
        options: XmlDocumentOptions,
    ) -> Result<Self, XmlProcessingError> {
        if options.max_document_bytes == 0 {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxSizeExceeded,
            ));
        }
        let decoded = decode_xml_bytes(xml_bytes, options.max_document_bytes)?;
        let mut reader_opts = options.reader_options;
        reader_opts.max_document_bytes = reader_opts
            .max_document_bytes
            .min(options.max_document_bytes);
        let reader = Utf8TokenReader::from_decoded_utf8(decoded.as_str(), reader_opts)?;
        Self::build_from_token_reader(reader, options)
    }

    /// Processes opt-in W3C XInclude 1.0 / 1.1 directives via
    /// [`corexml_core::XmlIncludeProcessor`] and parses the resolved UTF-8 output into a
    /// read-only row-arena [`XmlDocument`].
    pub fn parse_with_xinclude(
        utf8_xml: &[u8],
        include_options: &corexml_core::XmlIncludeOptions<'_>,
        doc_options: XmlDocumentOptions,
    ) -> Result<Self, XmlProcessingError> {
        let resolved = corexml_core::XmlIncludeProcessor::process_bytes(utf8_xml, include_options)?;
        Self::parse(resolved.as_slice(), doc_options)
    }

    /// Materializes this read-only [`XmlDocument`] into an owned mutable
    /// [`crate::XmlDocumentNode`] preserving declaration, prolog, root element, and epilog.
    pub fn to_document_node(
        &self,
        max_depth: usize,
    ) -> Result<crate::XmlDocumentNode, XmlProcessingError> {
        crate::XmlDocumentNode::from_document(self, max_depth)
    }

    fn build_from_token_reader(
        mut reader: Utf8TokenReader<'_>,
        options: XmlDocumentOptions,
    ) -> Result<Self, XmlProcessingError> {
        let input_str = reader.input_str();
        let base_ptr = input_str.as_ptr() as usize;
        let version = options.reader_options.version;

        let mut raw_utf8 = ScrubbedString::with_capacity(input_str.len());
        raw_utf8.push_str(input_str);
        let mut text_arena = ScrubbedString::new();

        let est_rows = (input_str.len() / 16).clamp(8, options.max_rows.max(8));
        let mut rows: Zeroizing<Vec<Row>> = Zeroizing::new(Vec::with_capacity(est_rows));

        let mut ns_empty = ScrubbedString::new();
        ns_empty.push_str("");
        let mut ns_xml = ScrubbedString::with_capacity(XML_NS_URI.len());
        ns_xml.push_str(XML_NS_URI);
        let mut ns_xmlns = ScrubbedString::with_capacity(XMLNS_NS_URI.len());
        ns_xmlns.push_str(XMLNS_NS_URI);
        let mut namespaces = vec![ns_empty, ns_xml, ns_xmlns];
        let mut ns_index: Option<HashMap<String, u32>> = None;

        let mut open_stack: Vec<(usize, usize)> = Vec::with_capacity(16);
        let mut pending_prefixed_attrs: Vec<(usize, &str)> = Vec::new();
        let mut root_index: Option<u32> = None;
        let mut xml_decl: Option<XmlDecl> = None;

        while let Some(token) = reader.read_token()? {
            match token {
                XmlToken::XmlDeclaration {
                    version: decl_ver,
                    encoding,
                    standalone,
                } => {
                    xml_decl = Some(XmlDecl {
                        version: decl_ver.to_owned(),
                        encoding: encoding.map(str::to_owned),
                        standalone,
                    });
                }
                XmlToken::StartElement {
                    qname,
                    prefix,
                    local_name: _,
                } => {
                    ensure_row_capacity(rows.len(), options.max_rows)?;
                    let elem_idx = rows.len();
                    let elem_idx_u32 = u32::try_from(elem_idx).map_err(|_| {
                        XmlProcessingError::new(XmlProcessingFailureKind::MaxSizeExceeded)
                    })?;
                    let start_byte = reader.token_start_offset();
                    let start_byte_u32 = u32::try_from(start_byte).map_err(|_| {
                        XmlProcessingError::new(XmlProcessingFailureKind::MaxSizeExceeded)
                    })?;
                    let parent_idx = open_stack
                        .last()
                        .and_then(|(idx, _)| u32::try_from(*idx).ok())
                        .unwrap_or(NO_NODE);
                    if root_index.is_none() && parent_idx == NO_NODE {
                        root_index = Some(elem_idx_u32);
                    }

                    let prefix_len = prefix.map_or(0, str::len);
                    let qname_len_u32 = u32::try_from(qname.len()).map_err(|_| {
                        XmlProcessingError::new(XmlProcessingFailureKind::MaxNameLengthExceeded)
                    })?;
                    let packed = Row::pack_prefix_and_flags(RowKind::Element, 0, prefix_len)?;

                    rows.push(Row {
                        offset: start_byte_u32,
                        length: 0,
                        aux: parent_idx,
                        next: NO_NODE,
                        name_len: qname_len_u32,
                        namespace_id: 0,
                        prefix_and_flags: packed,
                    });

                    let mut has_ordinary_attrs = false;
                    #[allow(clippy::disallowed_methods)]
                    pending_prefixed_attrs.clear();

                    while let Some(sub) = reader.next_start_tag_token()? {
                        match sub {
                            XmlToken::NamespaceDecl {
                                prefix: dp,
                                raw_uri,
                                is_escaped,
                            } => {
                                ensure_row_capacity(rows.len(), options.max_rows)?;
                                let name_off =
                                    u32::try_from(reader.token_start_offset()).map_err(|_| {
                                        XmlProcessingError::new(
                                            XmlProcessingFailureKind::MaxSizeExceeded,
                                        )
                                    })?;
                                let (name_len_u32, decl_prefix_len) = match dp {
                                    None => (5u32, 0usize),
                                    Some(p) => {
                                        let len = u32::try_from(p.len().saturating_add(6))
                                            .map_err(|_| {
                                                XmlProcessingError::new(
                                                    XmlProcessingFailureKind::MaxNameLengthExceeded,
                                                )
                                            })?;
                                        (len, 5usize)
                                    }
                                };
                                let (val_off, val_len, val_flag, decl_ns_id) = if !is_escaped {
                                    let off = raw_slice_offset(base_ptr, raw_uri)?;
                                    let len = u32::try_from(raw_uri.len()).map_err(|_| {
                                        XmlProcessingError::new(
                                            XmlProcessingFailureKind::MaxSizeExceeded,
                                        )
                                    })?;
                                    let id = intern_ns(raw_uri, &mut namespaces, &mut ns_index)?;
                                    (off, len, FLAG_VALUE_IN_RAW_UTF8, id)
                                } else {
                                    let off_usize = text_arena.len();
                                    unescape_attr_into(raw_uri, version, &mut text_arena)?;
                                    let off = u32::try_from(off_usize).map_err(|_| {
                                        XmlProcessingError::new(
                                            XmlProcessingFailureKind::MaxSizeExceeded,
                                        )
                                    })?;
                                    let len =
                                        u32::try_from(text_arena.len().saturating_sub(off_usize))
                                            .map_err(|_| {
                                            XmlProcessingError::new(
                                                XmlProcessingFailureKind::MaxSizeExceeded,
                                            )
                                        })?;
                                    let uri_str = text_arena
                                        .as_str()
                                        .get(off_usize..)
                                        .unwrap_or("")
                                        .to_owned();
                                    let id = intern_ns(&uri_str, &mut namespaces, &mut ns_index)?;
                                    (off, len, 0u8, id)
                                };
                                let decl_packed = Row::pack_prefix_and_flags(
                                    RowKind::NamespaceDecl,
                                    FLAG_NAME_IN_RAW_UTF8 | val_flag,
                                    decl_prefix_len,
                                )?;
                                rows.push(Row {
                                    offset: name_off,
                                    length: val_len,
                                    aux: val_off,
                                    next: elem_idx_u32,
                                    name_len: name_len_u32,
                                    namespace_id: decl_ns_id,
                                    prefix_and_flags: decl_packed,
                                });
                            }
                            XmlToken::Attribute {
                                qname: aq,
                                prefix: ap,
                                local_name: _,
                                raw_value,
                                is_escaped,
                            } => {
                                ensure_row_capacity(rows.len(), options.max_rows)?;
                                has_ordinary_attrs = true;
                                let name_off = raw_slice_offset(base_ptr, aq)?;
                                let name_len_u32 = u32::try_from(aq.len()).map_err(|_| {
                                    XmlProcessingError::new(
                                        XmlProcessingFailureKind::MaxNameLengthExceeded,
                                    )
                                })?;
                                let (val_off, val_len, val_flag) = if !is_escaped {
                                    let off = raw_slice_offset(base_ptr, raw_value)?;
                                    let len = u32::try_from(raw_value.len()).map_err(|_| {
                                        XmlProcessingError::new(
                                            XmlProcessingFailureKind::MaxSizeExceeded,
                                        )
                                    })?;
                                    (off, len, FLAG_VALUE_IN_RAW_UTF8)
                                } else {
                                    let off_usize = text_arena.len();
                                    unescape_attr_into(raw_value, version, &mut text_arena)?;
                                    let off = u32::try_from(off_usize).map_err(|_| {
                                        XmlProcessingError::new(
                                            XmlProcessingFailureKind::MaxSizeExceeded,
                                        )
                                    })?;
                                    let len =
                                        u32::try_from(text_arena.len().saturating_sub(off_usize))
                                            .map_err(|_| {
                                            XmlProcessingError::new(
                                                XmlProcessingFailureKind::MaxSizeExceeded,
                                            )
                                        })?;
                                    (off, len, 0u8)
                                };
                                let attr_row_idx = rows.len();
                                let attr_packed = Row::pack_prefix_and_flags(
                                    RowKind::Attribute,
                                    FLAG_NAME_IN_RAW_UTF8 | val_flag,
                                    ap.map_or(0, str::len),
                                )?;
                                rows.push(Row {
                                    offset: name_off,
                                    length: val_len,
                                    aux: val_off,
                                    next: elem_idx_u32,
                                    name_len: name_len_u32,
                                    namespace_id: 0,
                                    prefix_and_flags: attr_packed,
                                });
                                if let Some(p) = ap {
                                    pending_prefixed_attrs.push((attr_row_idx, p));
                                }
                            }
                            _ => break,
                        }
                    }

                    let elem_ns_id = match prefix {
                        None => match reader.lookup_namespace(None) {
                            Some(uri) => intern_ns(uri, &mut namespaces, &mut ns_index)?,
                            None => 0,
                        },
                        Some("xml") => XML_NS_ID,
                        Some(p) => match reader.lookup_namespace(Some(p)) {
                            Some(uri) => intern_ns(uri, &mut namespaces, &mut ns_index)?,
                            None => 0,
                        },
                    };
                    let mut flags = 0u8;
                    if has_ordinary_attrs {
                        flags |= FLAG_HAS_ORDINARY_ATTRS;
                    }
                    if reader.last_start_was_empty() {
                        flags |= FLAG_IS_EMPTY_ELEMENT;
                    }
                    if let Some(elem_row) = rows.get_mut(elem_idx) {
                        elem_row.namespace_id = elem_ns_id;
                        elem_row.prefix_and_flags |= u32::from(flags) << 24;
                    }
                    for &(attr_row_idx, ap) in &pending_prefixed_attrs {
                        let attr_ns_id = if ap == "xml" {
                            XML_NS_ID
                        } else if let Some(uri) = reader.lookup_namespace(Some(ap)) {
                            intern_ns(uri, &mut namespaces, &mut ns_index)?
                        } else {
                            0
                        };
                        if let Some(attr_row) = rows.get_mut(attr_row_idx) {
                            attr_row.namespace_id = attr_ns_id;
                        }
                    }

                    open_stack.push((elem_idx, start_byte));
                }
                XmlToken::EndElement { .. } => {
                    let Some((elem_idx, start_byte)) = open_stack.pop() else {
                        return Err(XmlProcessingError::new(
                            XmlProcessingFailureKind::MalformedXml,
                        ));
                    };
                    let end_byte = reader.byte_offset();
                    let raw_len = end_byte.checked_sub(start_byte).ok_or_else(|| {
                        XmlProcessingError::new(XmlProcessingFailureKind::MalformedXml)
                    })?;
                    let raw_len_u32 = u32::try_from(raw_len).map_err(|_| {
                        XmlProcessingError::new(XmlProcessingFailureKind::MaxSizeExceeded)
                    })?;
                    let next_row_u32 = u32::try_from(rows.len()).map_err(|_| {
                        XmlProcessingError::new(XmlProcessingFailureKind::MaxSizeExceeded)
                    })?;
                    let row = rows.get_mut(elem_idx).ok_or_else(|| {
                        XmlProcessingError::new(XmlProcessingFailureKind::MalformedXml)
                    })?;
                    row.length = raw_len_u32;
                    row.next = next_row_u32;
                }
                XmlToken::Text { raw, is_escaped } => {
                    ensure_row_capacity(rows.len(), options.max_rows)?;
                    let (off, len, val_flag, is_ws) = if !is_escaped {
                        let off = raw_slice_offset(base_ptr, raw)?;
                        let len = u32::try_from(raw.len()).map_err(|_| {
                            XmlProcessingError::new(XmlProcessingFailureKind::MaxSizeExceeded)
                        })?;
                        (
                            off,
                            len,
                            FLAG_VALUE_IN_RAW_UTF8,
                            is_all_xml_whitespace_bytes(raw.as_bytes()),
                        )
                    } else {
                        let off_usize = text_arena.len();
                        unescape_text_into(raw, version, &mut text_arena)?;
                        let slice = text_arena.as_str().get(off_usize..).unwrap_or("");
                        let off = u32::try_from(off_usize).map_err(|_| {
                            XmlProcessingError::new(XmlProcessingFailureKind::MaxSizeExceeded)
                        })?;
                        let len = u32::try_from(slice.len()).map_err(|_| {
                            XmlProcessingError::new(XmlProcessingFailureKind::MaxSizeExceeded)
                        })?;
                        (off, len, 0u8, is_all_xml_whitespace_bytes(slice.as_bytes()))
                    };
                    let kind = if is_ws {
                        RowKind::Whitespace
                    } else {
                        RowKind::Text
                    };
                    let owner = open_stack
                        .last()
                        .and_then(|(idx, _)| u32::try_from(*idx).ok())
                        .unwrap_or(NO_NODE);
                    let packed = Row::pack_prefix_and_flags(kind, val_flag, 0)?;
                    rows.push(Row {
                        offset: off,
                        length: len,
                        aux: 0,
                        next: owner,
                        name_len: 0,
                        namespace_id: 0,
                        prefix_and_flags: packed,
                    });
                }
                XmlToken::CData { raw, is_escaped } => {
                    ensure_row_capacity(rows.len(), options.max_rows)?;
                    let (off, len, val_flag) =
                        store_eol_slice(base_ptr, raw, is_escaped, version, &mut text_arena)?;
                    let owner = open_stack
                        .last()
                        .and_then(|(idx, _)| u32::try_from(*idx).ok())
                        .unwrap_or(NO_NODE);
                    let packed = Row::pack_prefix_and_flags(RowKind::CData, val_flag, 0)?;
                    rows.push(Row {
                        offset: off,
                        length: len,
                        aux: 0,
                        next: owner,
                        name_len: 0,
                        namespace_id: 0,
                        prefix_and_flags: packed,
                    });
                }
                XmlToken::Comment { raw, is_escaped } => {
                    ensure_row_capacity(rows.len(), options.max_rows)?;
                    let (off, len, val_flag) =
                        store_eol_slice(base_ptr, raw, is_escaped, version, &mut text_arena)?;
                    let owner = open_stack
                        .last()
                        .and_then(|(idx, _)| u32::try_from(*idx).ok())
                        .unwrap_or(NO_NODE);
                    let packed = Row::pack_prefix_and_flags(RowKind::Comment, val_flag, 0)?;
                    rows.push(Row {
                        offset: off,
                        length: len,
                        aux: 0,
                        next: owner,
                        name_len: 0,
                        namespace_id: 0,
                        prefix_and_flags: packed,
                    });
                }
                XmlToken::ProcessingInstruction {
                    target,
                    raw_data,
                    is_escaped,
                } => {
                    ensure_row_capacity(rows.len(), options.max_rows)?;
                    let name_off = raw_slice_offset(base_ptr, target)?;
                    let name_len_u32 = u32::try_from(target.len()).map_err(|_| {
                        XmlProcessingError::new(XmlProcessingFailureKind::MaxNameLengthExceeded)
                    })?;
                    let (val_off, val_len, val_flag) =
                        store_eol_slice(base_ptr, raw_data, is_escaped, version, &mut text_arena)?;
                    let owner = open_stack
                        .last()
                        .and_then(|(idx, _)| u32::try_from(*idx).ok())
                        .unwrap_or(NO_NODE);
                    let packed = Row::pack_prefix_and_flags(
                        RowKind::ProcessingInstruction,
                        FLAG_NAME_IN_RAW_UTF8 | val_flag,
                        0,
                    )?;
                    rows.push(Row {
                        offset: name_off,
                        length: val_len,
                        aux: val_off,
                        next: owner,
                        name_len: name_len_u32,
                        namespace_id: 0,
                        prefix_and_flags: packed,
                    });
                }
                XmlToken::NamespaceDecl { .. } | XmlToken::Attribute { .. } => {}
            }
        }

        if !open_stack.is_empty() {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }
        let Some(root_idx) = root_index else {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        };

        let mut doc = Self {
            raw_utf8,
            text_arena,
            rows,
            namespaces,
            root_index: root_idx,
            xml_decl,
            edition: options.reader_options.edition,
            version: options.reader_options.version,
            xml_id_index: None,
            xml_id_errors: None,
        };

        match options.xml_id_mode {
            XmlIdProcessingMode::None => {}
            XmlIdProcessingMode::Index => {
                let (index, errors) = doc.compute_xml_id_state(false)?;
                doc.xml_id_index = Some(index);
                doc.xml_id_errors = Some(errors);
            }
            XmlIdProcessingMode::Strict => {
                let (index, errors) = doc.compute_xml_id_state(true)?;
                doc.xml_id_index = Some(index);
                doc.xml_id_errors = Some(errors);
            }
        }

        if options.reject_duplicate_security_ids {
            let _ = doc
                .validate_unique_ids(XmlIdAttributeRule::ALL_SECURITY_ID_RULES, options.max_rows)?;
        }

        Ok(doc)
    }

    /// Returns the root element view.
    #[must_use]
    pub fn root(&self) -> XmlElementView<'_> {
        XmlElementView::new(self, self.root_index as usize)
    }

    /// Returns the element view for `id` if it references a valid `RowKind::Element` row.
    #[must_use]
    pub fn element(&self, id: NodeId) -> Option<XmlElementView<'_>> {
        let idx = id.0 as usize;
        let row = self.rows.get(idx)?;
        (row.kind() == Some(RowKind::Element)).then(|| XmlElementView::new(self, idx))
    }

    /// Returns the total number of flat preorder rows stored in the arena.
    #[must_use]
    pub fn row_count(&self) -> usize {
        self.rows.len()
    }

    /// Returns `true` if the document contains any processing instruction node (prolog, nested,
    /// or epilog; excluding the leading XML declaration).
    #[must_use]
    pub fn has_processing_instructions(&self) -> bool {
        self.rows
            .iter()
            .any(|r| r.kind() == Some(RowKind::ProcessingInstruction))
    }

    /// Returns the BOM-stripped validated UTF-8 bytes of the parsed document.
    #[must_use]
    pub fn raw_utf8(&self) -> &[u8] {
        self.raw_utf8.as_str().as_bytes()
    }

    /// Returns the optional leading XML declaration.
    #[must_use]
    pub fn xml_declaration(&self) -> Option<&XmlDecl> {
        self.xml_decl.as_ref()
    }

    /// Returns the XML 1.0 edition used to parse this document.
    #[must_use]
    pub const fn edition(&self) -> Xml10Edition {
        self.edition
    }

    /// Returns the XML specification version used to parse this document.
    #[must_use]
    pub const fn version(&self) -> XmlVersion {
        self.version
    }

    /// Iterates top-level document nodes (prolog comments/PIs, root element, epilog comments/PIs).
    #[must_use]
    pub fn document_nodes(&self) -> DocumentNodeIter<'_> {
        DocumentNodeIter::new(self)
    }

    /// Looks up the first element carrying a matching post-CDATA-normalized `xml:id` attribute.
    #[must_use]
    pub fn element_by_xml_id(&self, id: &str) -> Option<XmlElementView<'_>> {
        if let Some(ref index) = self.xml_id_index {
            return index.get(id).copied().and_then(|nid| self.element(nid));
        }
        let Ok((index, _)) = self.compute_xml_id_state(false) else {
            return None;
        };
        index.get(id).copied().and_then(|nid| self.element(nid))
    }

    /// Validates all `xml:id` attributes across the document per W3C `xml:id` 1.0 §4.
    #[must_use]
    pub fn validate_xml_ids(&self) -> XmlIdValidationResult {
        if let Some(ref errors) = self.xml_id_errors {
            return XmlIdValidationResult {
                errors: errors.clone(),
            };
        }
        let Ok((_, errors)) = self.compute_xml_id_state(false) else {
            return XmlIdValidationResult::default();
        };
        XmlIdValidationResult { errors }
    }

    /// Walks all elements iteratively and validates that every attribute matching `rules` has a
    /// globally unique value across the entire document (preventing cross-prefix XSW collisions).
    pub fn validate_unique_ids(
        &self,
        rules: &[XmlIdAttributeRule],
        max_ids: usize,
    ) -> Result<HashMap<String, NodeId>, XmlProcessingError> {
        let mut map: HashMap<String, NodeId> = HashMap::new();
        for (idx, row) in self.rows.iter().enumerate() {
            if row.kind() != Some(RowKind::Element) {
                continue;
            }
            let Ok(idx_u32) = u32::try_from(idx) else {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MaxSizeExceeded,
                ));
            };
            let elem = XmlElementView::new(self, idx);
            for attr in elem.attributes() {
                let matched = rules
                    .iter()
                    .any(|rule| rule.matches(attr.local_name(), attr.namespace_uri()));
                if !matched {
                    continue;
                }
                let normalized = normalize_xml_id_post_cdata(attr.value());
                if map.len() >= max_ids && !map.contains_key(normalized.as_str()) {
                    return Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::MaxSizeExceeded,
                    ));
                }
                if map
                    .insert(normalized.as_str().to_owned(), NodeId(idx_u32))
                    .is_some()
                {
                    return Err(XmlProcessingError::with_static_message(
                        XmlProcessingFailureKind::DuplicateAttribute,
                        "Duplicate XML ID attribute detected across document.",
                    ));
                }
            }
        }
        Ok(map)
    }

    /// Validates uniqueness across `rules` and resolves `id` to its unique element, if present.
    pub fn resolve_unique_id(
        &self,
        id: &str,
        rules: &[XmlIdAttributeRule],
        max_ids: usize,
    ) -> Result<Option<XmlElementView<'_>>, XmlProcessingError> {
        let index = self.validate_unique_ids(rules, max_ids)?;
        Ok(index.get(id).copied().and_then(|nid| self.element(nid)))
    }

    fn compute_xml_id_state(
        &self,
        strict: bool,
    ) -> Result<(HashMap<String, NodeId>, Vec<XmlIdValidationError>), XmlProcessingError> {
        let mut index: HashMap<String, NodeId> = HashMap::new();
        let mut errors: Vec<XmlIdValidationError> = Vec::new();
        for (idx, row) in self.rows.iter().enumerate() {
            if row.kind() != Some(RowKind::Element) {
                continue;
            }
            let Ok(idx_u32) = u32::try_from(idx) else {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MaxSizeExceeded,
                ));
            };
            let elem = XmlElementView::new(self, idx);
            for attr in elem.attributes() {
                if !XmlIdAttributeRule::XML_ID.matches(attr.local_name(), attr.namespace_uri()) {
                    continue;
                }
                let normalized = normalize_xml_id_post_cdata(attr.value());
                if !is_valid_xml_id(normalized.as_str(), self.edition) {
                    if strict {
                        return Err(XmlProcessingError::with_static_message(
                            XmlProcessingFailureKind::MalformedXml,
                            "Invalid xml:id attribute: value is not a valid XML NCName.",
                        ));
                    }
                    errors.push(XmlIdValidationError {
                        kind: XmlIdErrorKind::InvalidNcName,
                        value: normalized,
                        element_node: NodeId(idx_u32),
                        message: "xml:id value is not a valid XML NCName.",
                    });
                    continue;
                }
                if index.contains_key(normalized.as_str()) {
                    if strict {
                        return Err(XmlProcessingError::with_static_message(
                            XmlProcessingFailureKind::DuplicateAttribute,
                            "Duplicate xml:id attribute detected in document.",
                        ));
                    }
                    errors.push(XmlIdValidationError {
                        kind: XmlIdErrorKind::DuplicateId,
                        value: normalized,
                        element_node: NodeId(idx_u32),
                        message: "Duplicate xml:id value in document.",
                    });
                    continue;
                }
                let _ = index.insert(normalized.as_str().to_owned(), NodeId(idx_u32));
            }
        }
        Ok((index, errors))
    }

    #[inline]
    pub(crate) fn row(&self, index: usize) -> Option<&Row> {
        self.rows.get(index)
    }

    #[inline]
    pub(crate) fn raw_slice(&self, offset: usize, len: usize) -> &[u8] {
        let Some(end) = offset.checked_add(len) else {
            return &[];
        };
        self.raw_utf8
            .as_str()
            .as_bytes()
            .get(offset..end)
            .unwrap_or(&[])
    }

    #[inline]
    pub(crate) fn arena_str(&self, offset: usize, len: usize) -> &str {
        let Some(end) = offset.checked_add(len) else {
            return "";
        };
        self.text_arena.as_str().get(offset..end).unwrap_or("")
    }

    #[inline]
    pub(crate) fn raw_str(&self, offset: usize, len: usize) -> &str {
        let Some(end) = offset.checked_add(len) else {
            return "";
        };
        self.raw_utf8.as_str().get(offset..end).unwrap_or("")
    }

    #[inline]
    pub(crate) fn row_name_str(&self, row: &Row, offset: usize, len: usize) -> &str {
        if row.name_in_raw_utf8() {
            self.raw_str(offset, len)
        } else {
            self.arena_str(offset, len)
        }
    }

    #[inline]
    pub(crate) fn row_value_str(&self, row: &Row, offset: usize, len: usize) -> &str {
        if row.value_in_raw_utf8() {
            self.raw_str(offset, len)
        } else {
            self.arena_str(offset, len)
        }
    }

    #[inline]
    pub(crate) fn namespace_str(&self, namespace_id: u32) -> &str {
        self.namespaces
            .get(namespace_id as usize)
            .map_or("", ScrubbedString::as_str)
    }
}

#[inline]
fn raw_slice_offset(base_ptr: usize, slice: &str) -> Result<u32, XmlProcessingError> {
    let diff = (slice.as_ptr() as usize)
        .checked_sub(base_ptr)
        .ok_or_else(|| XmlProcessingError::new(XmlProcessingFailureKind::MalformedXml))?;
    u32::try_from(diff)
        .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::MaxSizeExceeded))
}

#[inline]
fn store_eol_slice(
    base_ptr: usize,
    raw: &str,
    is_escaped: bool,
    version: XmlVersion,
    text_arena: &mut ScrubbedString,
) -> Result<(u32, u32, u8), XmlProcessingError> {
    if !is_escaped {
        let off = raw_slice_offset(base_ptr, raw)?;
        let len = u32::try_from(raw.len())
            .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::MaxSizeExceeded))?;
        Ok((off, len, FLAG_VALUE_IN_RAW_UTF8))
    } else {
        let off_usize = text_arena.len();
        normalize_eol_into(raw, version, text_arena);
        let off = u32::try_from(off_usize)
            .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::MaxSizeExceeded))?;
        let len = u32::try_from(text_arena.len().saturating_sub(off_usize))
            .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::MaxSizeExceeded))?;
        Ok((off, len, 0u8))
    }
}

#[inline]
fn ensure_row_capacity(current: usize, max_rows: usize) -> Result<(), XmlProcessingError> {
    if current >= max_rows {
        return Err(XmlProcessingError::with_static_message(
            XmlProcessingFailureKind::MaxSizeExceeded,
            "Maximum XML DOM row count exceeded.",
        ));
    }
    Ok(())
}

#[inline]
fn intern_ns(
    uri: &str,
    namespaces: &mut Vec<ScrubbedString>,
    index: &mut Option<HashMap<String, u32>>,
) -> Result<u32, XmlProcessingError> {
    if uri.is_empty() {
        return Ok(0);
    }
    if uri == XML_NS_URI {
        return Ok(XML_NS_ID);
    }
    if uri == XMLNS_NS_URI {
        return Ok(XMLNS_NS_ID);
    }
    if let Some(map) = index {
        if let Some(&id) = map.get(uri) {
            return Ok(id);
        }
        let id = u32::try_from(namespaces.len())
            .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::MaxSizeExceeded))?;
        let mut stored = ScrubbedString::with_capacity(uri.len());
        stored.push_str(uri);
        namespaces.push(stored);
        let _ = map.insert(uri.to_owned(), id);
        return Ok(id);
    }
    for (idx, existing) in namespaces.iter().enumerate() {
        if existing.as_str() == uri {
            return u32::try_from(idx)
                .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::MaxSizeExceeded));
        }
    }
    let id = u32::try_from(namespaces.len())
        .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::MaxSizeExceeded))?;
    let mut stored = ScrubbedString::with_capacity(uri.len());
    stored.push_str(uri);
    namespaces.push(stored);
    if namespaces.len() > LINEAR_NS_CAP {
        let mut map = HashMap::with_capacity(namespaces.len().saturating_mul(2));
        for (i, ns) in namespaces.iter().enumerate() {
            if let Ok(i_u32) = u32::try_from(i) {
                let _ = map.insert(ns.as_str().to_owned(), i_u32);
            }
        }
        *index = Some(map);
    }
    Ok(id)
}
