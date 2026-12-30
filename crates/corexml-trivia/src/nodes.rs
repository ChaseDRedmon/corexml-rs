//! Rich lossless syntax tree node definitions ported from `CoreXml.Trivia/XmlTriviaNodes.cs`.

use crate::document::TextSpan;

/// Identifies the concrete kind of an [`XmlTriviaNode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlTriviaNodeKind {
    /// An XML declaration (`<?xml ... ?>`).
    Declaration,
    /// An XML element (`<Name ...>...</Name>` or `<Name .../>`).
    Element,
    /// An XML attribute inside an element start tag.
    Attribute,
    /// Character data inside an element containing non-whitespace bytes or entity references.
    Text,
    /// A CDATA section (`<![CDATA[...]]>`).
    CData,
    /// An XML comment (`<!--...-->`).
    Comment,
    /// A processing instruction (`<?target data?>`).
    ProcessingInstruction,
    /// A run of XML whitespace bytes (`0x20`, `0x09`, `0x0A`, `0x0D`).
    Whitespace,
}

/// Lossless spans for the optional leading `<?xml ... ?>` declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct XmlTriviaDeclaration {
    /// Full span covering `<?xml ... ?>`.
    pub full_span: TextSpan,
    /// Span strictly inside the quotes of the `version` pseudo-attribute.
    pub version_span: TextSpan,
    /// Quote byte (`b'"'` or `b'\''`) used for `version`.
    pub version_quote_byte: u8,
    /// Optional span strictly inside the quotes of `encoding`.
    pub encoding_span: Option<TextSpan>,
    /// Optional quote byte used for `encoding`.
    pub encoding_quote_byte: Option<u8>,
    /// Optional span strictly inside the quotes of `standalone`.
    pub standalone_span: Option<TextSpan>,
    /// Optional quote byte used for `standalone`.
    pub standalone_quote_byte: Option<u8>,
}

/// Lossless span-backed node partitioning raw UTF-8 XML bytes without gaps or mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct XmlTriviaNode {
    /// Concrete node kind.
    pub kind: XmlTriviaNodeKind,
    /// Exact UTF-8 byte span covering this node in [`crate::XmlTriviaDocument::raw_bytes`].
    pub full_span: TextSpan,
    /// Owning parent element index (`None` for document-level nodes and the root element).
    pub parent_element_index: Option<usize>,
    /// Dense element index when `kind == XmlTriviaNodeKind::Element`.
    pub element_index: Option<usize>,
    /// Processing instruction target span when `kind == XmlTriviaNodeKind::ProcessingInstruction`.
    pub target_span: Option<TextSpan>,
    /// Inner payload span (PI data, CDATA body, or comment body) when applicable.
    pub data_span: Option<TextSpan>,
}

/// Detailed lossless attribute spans preserving leading trivia, equals trivia, and quote bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlTriviaAttrDetail {
    /// Qualified attribute name.
    pub name: String,
    /// Whitespace/indentation immediately preceding the attribute name.
    pub leading_trivia_span: TextSpan,
    /// Lexical QName span.
    pub name_span: TextSpan,
    /// Span covering optional whitespace, `=`, and optional whitespace before opening quote.
    pub equals_trivia_span: TextSpan,
    /// Span strictly inside the opening and closing quotes (raw, unescaped).
    pub raw_value_span: TextSpan,
    /// Span covering opening quote, value, and closing quote.
    pub value_with_quotes_span: TextSpan,
    /// Quote delimiter byte (`b'"'` or `b'\''`).
    pub quote_byte: u8,
}
