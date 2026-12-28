//! Lossless UTF-8 XML trivia document capturing exact byte spans for elements and attributes.

use corexml_core::Utf8XmlReaderOptions;
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};

use crate::error::{TriviaError, TriviaFailureKind};
use crate::options::XmlTriviaOptions;

/// Half-open byte span `[start, start + len)` inside the original UTF-8 buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TextSpan {
    /// Inclusive byte start offset.
    pub start: usize,
    /// Span length in bytes.
    pub len: usize,
}

impl TextSpan {
    /// Constructs a new [`TextSpan`].
    #[must_use]
    pub const fn new(start: usize, len: usize) -> Self {
        Self { start, len }
    }

    /// Exclusive byte end offset.
    #[must_use]
    pub const fn end(self) -> usize {
        self.start.saturating_add(self.len)
    }
}

/// Attribute span preserving original quoting character and surrounding leading whitespace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlTriviaAttr {
    /// Qualified attribute name (e.g. `xml:lang`, `Sdk`).
    pub name: String,
    /// Full span covering leading whitespace + `name="value"`.
    pub raw_span: TextSpan,
    /// Span strictly inside the opening and closing quote characters.
    pub value_span: TextSpan,
    /// Opening/closing quote byte (`b'"'` or `b'\''`).
    pub quote_byte: u8,
}

/// Element node capturing exact byte spans for minimal-diff patching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlTriviaElement {
    /// Dense index within [`XmlTriviaDocument`].
    pub index: usize,
    /// Qualified element name.
    pub qname: String,
    /// Element local name.
    pub local_name: String,
    /// Span from opening `<` through closing `>` or `/>`.
    pub full_span: TextSpan,
    /// Span of the opening tag (`<name ...>` or `<name .../>`).
    pub start_tag_span: TextSpan,
    /// Inner content span for non-self-closing elements (`None` for `<Tag/>`).
    pub content_span: Option<TextSpan>,
    /// True when written as a self-closing empty element (`<Tag/>`).
    pub is_empty_element: bool,
    /// Attributes in exact source order.
    pub attributes: Vec<XmlTriviaAttr>,
    /// Direct child element indices in source order.
    pub children: Vec<usize>,
}

/// Lossless trivia-preserving UTF-8 XML document retaining original wire bytes verbatim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlTriviaDocument {
    raw: Vec<u8>,
    elements: Vec<XmlTriviaElement>,
    root_index: usize,
}

impl XmlTriviaDocument {
    /// Parses and validates `utf8_bytes` strictly (DTD prohibited), indexing exact raw spans
    /// without mutating BOM, whitespace, quotes, entity spellings, comments, or PIs.
    pub fn parse(utf8_bytes: &[u8], options: XmlTriviaOptions) -> Result<Self, TriviaError> {
        if utf8_bytes.len() > options.max_input_bytes {
            return Err(TriviaError::new(
                TriviaFailureKind::LimitExceeded,
                "CXML_TRIVIA_LIMIT_BYTES",
            ));
        }
        let reader_options = Utf8XmlReaderOptions {
            max_depth: options.max_depth,
            max_document_bytes: options.max_input_bytes,
            max_attributes_per_element: options.max_attributes,
            max_name_length: options.max_name_length,
            allow_dtd: false,
            zero_buffers_on_drop: true,
            ..Utf8XmlReaderOptions::default()
        };
        let doc = XmlDocument::parse(
            utf8_bytes,
            XmlDocumentOptions {
                reader_options,
                max_document_bytes: options.max_input_bytes,
                max_rows: 131_072,
                ..XmlDocumentOptions::default()
            },
        )?;
        let bom_offset = utf8_bytes.len().saturating_sub(doc.raw_utf8().len());
        let mut elements = Vec::new();
        let root_index = index_element(doc.root(), utf8_bytes, bom_offset, &mut elements)?;
        Ok(Self {
            raw: utf8_bytes.to_vec(),
            elements,
            root_index,
        })
    }

    /// Returns the exact original UTF-8 byte slice (byte-for-byte lossless).
    #[must_use]
    pub fn raw_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// Returns the root element index.
    #[must_use]
    pub const fn root_index(&self) -> usize {
        self.root_index
    }

    /// Returns the root element.
    #[must_use]
    pub fn root(&self) -> Option<&XmlTriviaElement> {
        self.elements.get(self.root_index)
    }

    /// Returns the element at `index`.
    #[must_use]
    pub fn element(&self, index: usize) -> Option<&XmlTriviaElement> {
        self.elements.get(index)
    }

    /// Finds the first direct child element under `parent_index` matching `local_name`.
    #[must_use]
    pub fn find_child(&self, parent_index: usize, local_name: &str) -> Option<&XmlTriviaElement> {
        let parent = self.elements.get(parent_index)?;
        for &cid in &parent.children {
            if let Some(el) = self.elements.get(cid)
                && el.local_name == local_name
            {
                return Some(el);
            }
        }
        None
    }

    /// Slices the original raw bytes covered by `span`.
    #[must_use]
    pub fn slice(&self, span: TextSpan) -> Option<&[u8]> {
        self.raw.get(span.start..span.end())
    }
}

fn index_element(
    view: XmlElementView<'_>,
    raw: &[u8],
    bom_offset: usize,
    out: &mut Vec<XmlTriviaElement>,
) -> Result<usize, TriviaError> {
    let idx = out.len();
    let full_start = view.raw_utf8_start_offset().saturating_add(bom_offset);
    let full_len = view.raw_utf8_length();
    let full_end = full_start.saturating_add(full_len);
    let start_tag_end = view.start_tag_end_offset().saturating_add(bom_offset);
    let is_empty_element = view.is_empty_element();
    let start_tag_slice = raw.get(full_start..start_tag_end).unwrap_or(&[]);
    let attributes = scan_start_tag_attrs(start_tag_slice, full_start)?;

    let content_span = if is_empty_element {
        None
    } else {
        let tail = raw.get(start_tag_end..full_end).unwrap_or(&[]);
        let close_rel = tail.iter().rposition(|&b| b == b'<').ok_or_else(|| {
            TriviaError::new(TriviaFailureKind::InvalidXml, "CXML_TRIVIA_NO_CLOSE_TAG")
        })?;
        Some(TextSpan::new(start_tag_end, close_rel))
    };

    out.push(XmlTriviaElement {
        index: idx,
        qname: view.qname().to_owned(),
        local_name: view.local_name().to_owned(),
        full_span: TextSpan::new(full_start, full_len),
        start_tag_span: TextSpan::new(full_start, start_tag_end.saturating_sub(full_start)),
        content_span,
        is_empty_element,
        attributes,
        children: Vec::new(),
    });

    let mut child_ids = Vec::new();
    for child in view.child_elements() {
        child_ids.push(index_element(child, raw, bom_offset, out)?);
    }
    if let Some(slot) = out.get_mut(idx) {
        slot.children = child_ids;
    }
    Ok(idx)
}

fn scan_start_tag_attrs(tag: &[u8], base_offset: usize) -> Result<Vec<XmlTriviaAttr>, TriviaError> {
    let mut attrs = Vec::new();
    let mut i = 1usize; // skip '<'
    // Skip element name.
    while i < tag.len() {
        let Some(&b) = tag.get(i) else {
            break;
        };
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/') {
            break;
        }
        i = i.saturating_add(1);
    }
    loop {
        let raw_start = i;
        while i < tag.len() {
            let Some(&b) = tag.get(i) else {
                break;
            };
            if !matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                break;
            }
            i = i.saturating_add(1);
        }
        let name_start = i;
        let Some(&first) = tag.get(i) else {
            break;
        };
        if first == b'>' || first == b'/' {
            break;
        }
        while i < tag.len() {
            let Some(&b) = tag.get(i) else {
                break;
            };
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'=') {
                break;
            }
            i = i.saturating_add(1);
        }
        let name_end = i;
        let name_bytes = tag.get(name_start..name_end).unwrap_or(&[]);
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| TriviaError::new(TriviaFailureKind::InvalidXml, "CXML_TRIVIA_BAD_ATTR"))?
            .to_owned();
        while i < tag.len() && tag.get(i).is_some_and(|&b| b != b'=') {
            i = i.saturating_add(1);
        }
        i = i.saturating_add(1); // skip '='
        while i < tag.len()
            && tag
                .get(i)
                .is_some_and(|&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        {
            i = i.saturating_add(1);
        }
        let Some(&quote) = tag.get(i) else {
            return Err(TriviaError::new(
                TriviaFailureKind::InvalidXml,
                "CXML_TRIVIA_BAD_ATTR",
            ));
        };
        if quote != b'"' && quote != b'\'' {
            return Err(TriviaError::new(
                TriviaFailureKind::InvalidXml,
                "CXML_TRIVIA_BAD_ATTR",
            ));
        }
        i = i.saturating_add(1);
        let val_start = i;
        while i < tag.len() && tag.get(i) != Some(&quote) {
            i = i.saturating_add(1);
        }
        let val_end = i;
        i = i.saturating_add(1); // skip closing quote
        attrs.push(XmlTriviaAttr {
            name,
            raw_span: TextSpan::new(
                base_offset.saturating_add(raw_start),
                i.saturating_sub(raw_start),
            ),
            value_span: TextSpan::new(
                base_offset.saturating_add(val_start),
                val_end.saturating_sub(val_start),
            ),
            quote_byte: quote,
        });
    }
    Ok(attrs)
}
