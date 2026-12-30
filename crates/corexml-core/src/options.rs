//! Fail-closed reader and writer options mirroring C# CoreXml defaults.

/// XML 1.0 edition governing NameStartChar / NameChar rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Xml10Edition {
    /// XML 1.0 Fourth Edition.
    Fourth,
    /// XML 1.0 Fifth Edition (default).
    #[default]
    Fifth,
}

/// XML specification version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum XmlVersion {
    /// XML 1.0 / Namespaces 1.0 (default).
    #[default]
    Xml10,
    /// XML 1.1 / Namespaces 1.1 (opt-in).
    Xml11,
}

/// Default maximum element nesting depth matching CoreXml (`64`).
pub const DEFAULT_MAX_DEPTH: usize = 64;
/// Default maximum document byte size matching CoreXml (`16 MiB`).
pub const DEFAULT_MAX_DOCUMENT_BYTES: usize = 16 * 1024 * 1024;
/// Default maximum attributes per element matching CoreXml (`64`).
pub const DEFAULT_MAX_ATTRIBUTES_PER_ELEMENT: usize = 64;
/// Default maximum active namespace declarations matching CoreXml (`64`).
pub const DEFAULT_MAX_NAMESPACE_DECLARATIONS: usize = 64;
/// Default maximum XML name length in bytes (`4096`).
pub const DEFAULT_MAX_NAME_LENGTH: usize = 4096;

/// Fail-closed options for streaming UTF-8 XML reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Utf8XmlReaderOptions {
    /// XML 1.0 edition (default [`Xml10Edition::Fifth`]).
    pub edition: Xml10Edition,
    /// XML version (default [`XmlVersion::Xml10`]).
    pub version: XmlVersion,
    /// Maximum element nesting depth (default `64`).
    pub max_depth: usize,
    /// Maximum document length in UTF-8 bytes (default `16 MiB`).
    pub max_document_bytes: usize,
    /// Maximum attributes permitted on a single element (default `64`).
    pub max_attributes_per_element: usize,
    /// Maximum active namespace declarations (default `64`).
    pub max_namespace_declarations: usize,
    /// Maximum XML element/attribute/prefix name length in bytes (default `4096`).
    pub max_name_length: usize,
    /// Optional maximum character-reference body length between `&#` and `;` (including
    /// leading `x` for hex references). Defaults to `None` (no cap; W3C 20130923 conformant).
    pub max_char_ref_length: Option<usize>,
    /// Whether DTD processing is permitted (default `false`; fail-closed).
    pub allow_dtd: bool,
    /// Enables XML fragment parsing: permits zero, one, or multiple top-level elements and
    /// top-level character data/CDATA, while rejecting XML declarations and DTDs (default `false`).
    pub fragment_mode: bool,
    /// Whether internal scratch buffers are zeroed on reuse and drop (default `true`).
    pub zero_buffers_on_drop: bool,
}

impl Default for Utf8XmlReaderOptions {
    fn default() -> Self {
        Self {
            edition: Xml10Edition::Fifth,
            version: XmlVersion::Xml10,
            max_depth: DEFAULT_MAX_DEPTH,
            max_document_bytes: DEFAULT_MAX_DOCUMENT_BYTES,
            max_attributes_per_element: DEFAULT_MAX_ATTRIBUTES_PER_ELEMENT,
            max_namespace_declarations: DEFAULT_MAX_NAMESPACE_DECLARATIONS,
            max_name_length: DEFAULT_MAX_NAME_LENGTH,
            max_char_ref_length: None,
            allow_dtd: false,
            fragment_mode: false,
            zero_buffers_on_drop: true,
        }
    }
}

/// Fail-closed options for breakout-safe UTF-8 XML writing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Utf8XmlWriterOptions {
    /// XML 1.0 edition governing name validation (default [`Xml10Edition::Fifth`]).
    pub edition: Xml10Edition,
    /// XML version governing character and namespace validation (default [`XmlVersion::Xml10`]).
    pub version: XmlVersion,
    /// Maximum element nesting depth (default `64`).
    pub max_depth: usize,
    /// Maximum attributes permitted on a single element (default `64`).
    pub max_attributes_per_element: usize,
    /// Maximum active namespace declarations (default `64`).
    pub max_namespace_declarations: usize,
    /// Maximum XML name length in bytes (default `4096`).
    pub max_name_length: usize,
    /// Whether internal scratch buffers are zeroed on reuse and drop (default `true`).
    pub zero_buffers_on_drop: bool,
    /// Whether programmatic element/attribute names and prefixes are validated (default `true`).
    pub validate_names: bool,
    /// Whether CDATA (`]]>`), comment (`--` / trailing `-`), and PI (`?>`) breakouts are
    /// blocked or split automatically (default `true`).
    pub prevent_breakouts: bool,
}

impl Default for Utf8XmlWriterOptions {
    fn default() -> Self {
        Self {
            edition: Xml10Edition::Fifth,
            version: XmlVersion::Xml10,
            max_depth: DEFAULT_MAX_DEPTH,
            max_attributes_per_element: DEFAULT_MAX_ATTRIBUTES_PER_ELEMENT,
            max_namespace_declarations: DEFAULT_MAX_NAMESPACE_DECLARATIONS,
            max_name_length: DEFAULT_MAX_NAME_LENGTH,
            zero_buffers_on_drop: true,
            validate_names: true,
            prevent_breakouts: true,
        }
    }
}
