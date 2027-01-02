//! Opt-in, bounded W3C XInclude 1.0 / 1.1 processor (`http://www.w3.org/2001/XInclude`)
//! ported from C# `CoreXml.XInclude`.
//!
//! External resolution is fail-closed by default (`resolver: None`) and never performs
//! implicit filesystem or network I/O.

use std::collections::{HashMap, HashSet};
use std::fmt;

use crate::buffer::{ScrubbedBuf, ScrubbedString};
use crate::chars::{is_ncname, is_valid_xml_10_char, is_valid_xml_11_raw_char};
use crate::encoding::decode_xml_bytes;
use crate::error::{XmlProcessingError, XmlProcessingFailureKind};
use crate::options::{Utf8XmlReaderOptions, Utf8XmlWriterOptions, Xml10Edition, XmlVersion};
use crate::reader::{Utf8XmlReader, XmlEvent};
use crate::writer::Utf8XmlWriter;

/// W3C XInclude 1.0 / 1.1 namespace URI.
pub const XINCLUDE_NAMESPACE: &str = "http://www.w3.org/2001/XInclude";

/// W3C XInclude 1.1 local-attributes namespace URI.
pub const XINCLUDE_LOCAL_ATTRIBUTES_NAMESPACE: &str =
    "http://www.w3.org/2001/XInclude/local-attributes";

const XML_NS_URI: &str = "http://www.w3.org/XML/1998/namespace";

/// Privacy-safe static error message emitted when a circular XInclude reference is detected.
pub const XINCLUDE_CYCLE_MESSAGE: &str = "Circular XInclude reference detected.";

/// Privacy-safe static error message emitted when an XInclude resource cannot be resolved and
/// no `<xi:fallback>` is present.
pub const XINCLUDE_UNRESOLVED_MESSAGE: &str = "XInclude resource could not be resolved.";

/// Privacy-safe static error message emitted when external XInclude resolution is attempted
/// with `resolver: None`.
pub const XINCLUDE_EXTERNAL_DISABLED_MESSAGE: &str = "External XInclude resolution is disabled.";

/// Privacy-safe static error message emitted when an XInclude URI violates SSRF or path
/// confinement policy.
pub const XINCLUDE_URI_POLICY_MESSAGE: &str =
    "XInclude URI rejected by scheme or path-confinement policy.";

/// Selects how an `<xi:include>` target resource is parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlIncludeParseMode {
    /// Parse the included resource as an XML infoset (`parse="xml"` or XML media type).
    Xml,
    /// Include the decoded resource characters as escaped XML text (`parse="text"` or text media type).
    Text,
}

/// Describes an XInclude resource request passed to [`XmlIncludeResolver::resolve`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlIncludeRequest {
    /// Raw `href` attribute value on `<xi:include>`.
    pub href: String,
    /// Effective `xml:base` URI at the `<xi:include>` element.
    pub base_uri: String,
    /// Normalized URI resolved from `href` against `base_uri`.
    pub resolved_uri: String,
    /// Selected parse mode (`Xml` or `Text`).
    pub parse_mode: XmlIncludeParseMode,
    /// Optional `encoding` hint attribute (used for `parse="text"`).
    pub encoding: Option<String>,
    /// Optional `accept` content-negotiation hint.
    pub accept: Option<String>,
    /// Optional `accept-language` content-negotiation hint.
    pub accept_language: Option<String>,
    /// Optional `xpointer` or XInclude 1.1 `fragid` attribute value.
    pub xpointer: Option<String>,
}

#[derive(Debug, Clone)]
enum ResourcePayload {
    Bytes(ScrubbedBuf),
    Text(ScrubbedString),
}

/// Caller-supplied XInclude resource returned by [`XmlIncludeResolver::resolve`].
///
/// Backing bytes and text are stored in zero-on-drop scrubbed buffers.
#[derive(Debug, Clone)]
pub struct XmlIncludeResource {
    payload: ResourcePayload,
    resolved_uri: String,
    media_type: Option<String>,
    encoding_name: Option<String>,
}

impl XmlIncludeResource {
    /// Creates a resource from raw bytes (zeroed on drop).
    #[must_use]
    pub fn from_bytes(content: &[u8]) -> Self {
        let mut buf = ScrubbedBuf::with_capacity(content.len());
        buf.extend_from_slice(content);
        Self {
            payload: ResourcePayload::Bytes(buf),
            resolved_uri: String::new(),
            media_type: None,
            encoding_name: None,
        }
    }

    /// Creates a resource from a UTF-8 string (zeroed on drop).
    #[must_use]
    pub fn from_text(content: &str) -> Self {
        let mut text = ScrubbedString::with_capacity(content.len());
        text.push_str(content);
        Self {
            payload: ResourcePayload::Text(text),
            resolved_uri: String::new(),
            media_type: None,
            encoding_name: None,
        }
    }

    /// Sets the reported resolved URI (used as the included document's base URI if non-empty).
    #[must_use]
    pub fn with_resolved_uri(mut self, resolved_uri: impl Into<String>) -> Self {
        self.resolved_uri = resolved_uri.into();
        self
    }

    /// Sets the reported media type (e.g. `"application/xml"` or `"text/plain"`).
    #[must_use]
    pub fn with_media_type(mut self, media_type: impl Into<String>) -> Self {
        self.media_type = Some(media_type.into());
        self
    }

    /// Sets the reported transport character encoding name.
    #[must_use]
    pub fn with_encoding_name(mut self, encoding_name: impl Into<String>) -> Self {
        self.encoding_name = Some(encoding_name.into());
        self
    }

    /// Returns the reported resolved URI.
    #[must_use]
    pub fn resolved_uri(&self) -> &str {
        &self.resolved_uri
    }

    /// Returns the reported media type, if any.
    #[must_use]
    pub fn media_type(&self) -> Option<&str> {
        self.media_type.as_deref()
    }

    /// Returns the reported transport encoding name, if any.
    #[must_use]
    pub fn encoding_name(&self) -> Option<&str> {
        self.encoding_name.as_deref()
    }

    fn byte_len(&self) -> usize {
        match &self.payload {
            ResourcePayload::Bytes(b) => b.len(),
            ResourcePayload::Text(t) => t.len(),
        }
    }
}

/// Explicit caller-supplied resolver for external XInclude 1.0 / 1.1 resources.
///
/// Returning `None` signals a resource error, which activates `<xi:fallback>` if present.
pub trait XmlIncludeResolver: fmt::Debug {
    /// Resolves `request`, returning `Some(resource)` or `None` if unavailable.
    fn resolve(&self, request: &XmlIncludeRequest) -> Option<XmlIncludeResource>;
}

/// Fail-closed resolver that denies every external resource request (returns `None`).
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyAllIncludeResolver;

impl XmlIncludeResolver for DenyAllIncludeResolver {
    fn resolve(&self, _request: &XmlIncludeRequest) -> Option<XmlIncludeResource> {
        None
    }
}

/// In-memory map-backed [`XmlIncludeResolver`] keyed by normalized resolved URI.
#[derive(Debug, Clone, Default)]
pub struct InMemoryIncludeResolver {
    resources: HashMap<String, XmlIncludeResource>,
}

impl InMemoryIncludeResolver {
    /// Creates an empty in-memory XInclude resolver.
    #[must_use]
    pub fn new() -> Self {
        Self {
            resources: HashMap::new(),
        }
    }

    /// Inserts a pre-built [`XmlIncludeResource`] at `uri`.
    pub fn insert(&mut self, uri: impl Into<String>, resource: XmlIncludeResource) {
        let key = uri.into();
        let _ = self.resources.insert(key, resource);
    }

    /// Inserts raw bytes at `uri`.
    pub fn insert_bytes(&mut self, uri: impl Into<String>, bytes: &[u8]) {
        let key = uri.into();
        let res = XmlIncludeResource::from_bytes(bytes).with_resolved_uri(key.clone());
        let _ = self.resources.insert(key, res);
    }

    /// Inserts UTF-8 text at `uri`.
    pub fn insert_text(&mut self, uri: impl Into<String>, text: &str) {
        let key = uri.into();
        let res = XmlIncludeResource::from_text(text).with_resolved_uri(key.clone());
        let _ = self.resources.insert(key, res);
    }
}

impl XmlIncludeResolver for InMemoryIncludeResolver {
    fn resolve(&self, request: &XmlIncludeRequest) -> Option<XmlIncludeResource> {
        self.resources.get(&request.resolved_uri).cloned()
    }
}

/// Configures opt-in W3C XInclude 1.0 / 1.1 processing for [`XmlIncludeProcessor`].
///
/// External resolution is fail-closed by default (`resolver: None`) and never performs
/// implicit filesystem or network I/O.
pub struct XmlIncludeOptions<'a> {
    /// Explicit caller-supplied resolver for external resources (`None` = fail closed).
    pub resolver: Option<&'a dyn XmlIncludeResolver>,
    /// Logical base URI of the top-level input document (default `""`).
    pub base_uri: String,
    /// XML version (`Xml10` or `Xml11`, default `Xml10`).
    pub version: XmlVersion,
    /// XML 1.0 edition (`Fourth` or `Fifth`, default `Fifth`).
    pub edition: Xml10Edition,
    /// Maximum recursive inclusion nesting depth (`1..=256`, default `16`).
    pub max_include_depth: usize,
    /// Maximum total number of included resources per run (`1..=4096`, default `64`).
    pub max_included_documents: usize,
    /// Maximum byte size of any single included resource (default `4 MiB`).
    pub max_resource_bytes: usize,
    /// Cumulative byte budget across root and all included resources (default `16 MiB`).
    pub max_total_input_bytes: usize,
    /// Maximum output UTF-8 XML size in bytes (default `16 MiB`).
    pub max_output_bytes: usize,
    /// Maximum element nesting depth in input and output documents (`1..=1024`, default `64`).
    pub max_element_depth: usize,
    /// Perform W3C XInclude §4.5.5 `xml:base` fixup on included top-level elements (default `true`).
    pub fixup_base_uris: bool,
    /// Perform W3C XInclude §4.5.6 `xml:lang` fixup on included top-level elements (default `true`).
    pub fixup_language: bool,
    /// Enable XInclude 1.1 §4.3 attribute copying and `set-xml-id` (default `true`).
    pub allow_attribute_copying: bool,
    /// Permit scheme-prefixed URIs (`http:`, `https:`, `file:`, etc.) to be passed to an explicit
    /// `resolver` (default `false` — SSRF guard).
    pub allow_uri_schemes: bool,
}

impl fmt::Debug for XmlIncludeOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XmlIncludeOptions")
            .field("has_resolver", &self.resolver.is_some())
            .field("base_uri", &self.base_uri)
            .field("version", &self.version)
            .field("edition", &self.edition)
            .field("max_include_depth", &self.max_include_depth)
            .field("max_included_documents", &self.max_included_documents)
            .field("max_resource_bytes", &self.max_resource_bytes)
            .field("max_total_input_bytes", &self.max_total_input_bytes)
            .field("max_output_bytes", &self.max_output_bytes)
            .field("max_element_depth", &self.max_element_depth)
            .field("fixup_base_uris", &self.fixup_base_uris)
            .field("fixup_language", &self.fixup_language)
            .field("allow_attribute_copying", &self.allow_attribute_copying)
            .field("allow_uri_schemes", &self.allow_uri_schemes)
            .finish()
    }
}

impl Default for XmlIncludeOptions<'_> {
    fn default() -> Self {
        Self {
            resolver: None,
            base_uri: String::new(),
            version: XmlVersion::Xml10,
            edition: Xml10Edition::Fifth,
            max_include_depth: 16,
            max_included_documents: 64,
            max_resource_bytes: 4 * 1024 * 1024,
            max_total_input_bytes: 16 * 1024 * 1024,
            max_output_bytes: 16 * 1024 * 1024,
            max_element_depth: 64,
            fixup_base_uris: true,
            fixup_language: true,
            allow_attribute_copying: true,
            allow_uri_schemes: false,
        }
    }
}

impl XmlIncludeOptions<'_> {
    /// Validates option invariants and bounds.
    pub fn validate(&self) -> Result<(), XmlProcessingError> {
        if self.version == XmlVersion::Xml11 && self.edition == Xml10Edition::Fourth {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::Unspecified,
                "XmlVersion::Xml11 cannot be combined with Xml10Edition::Fourth.",
            ));
        }
        if !(1..=256).contains(&self.max_include_depth)
            || !(1..=4096).contains(&self.max_included_documents)
            || self.max_resource_bytes == 0
            || self.max_total_input_bytes == 0
            || self.max_output_bytes == 0
            || !(1..=1024).contains(&self.max_element_depth)
        {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::Unspecified,
                "Invalid XmlIncludeOptions bounds.",
            ));
        }
        Ok(())
    }
}

/// Opt-in W3C XInclude 1.0 / 1.1 processor enforcing fail-closed resolution and resource quotas.
#[derive(Debug, Clone, Copy, Default)]
pub struct XmlIncludeProcessor;

impl XmlIncludeProcessor {
    /// Processes `<xi:include>` directives in `utf8_xml` and returns the resolved UTF-8 XML in a
    /// zero-on-drop [`ScrubbedBuf`].
    pub fn process_bytes(
        utf8_xml: &[u8],
        options: &XmlIncludeOptions<'_>,
    ) -> Result<ScrubbedBuf, XmlProcessingError> {
        options.validate()?;
        if utf8_xml.len() > options.max_total_input_bytes {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxSizeExceeded,
            ));
        }

        let root_doc = parse_xml_document(utf8_xml, options, options.max_total_input_bytes)?;
        let mut state = ProcessorState::new(options, utf8_xml.len());
        if !options.base_uri.is_empty() {
            let _ = state.active_uris.insert(options.base_uri.clone());
        }

        let mut writer = Utf8XmlWriter::with_capacity(
            utf8_xml.len().clamp(256, 64 * 1024),
            Utf8XmlWriterOptions {
                edition: options.edition,
                version: options.version,
                max_depth: options.max_element_depth,
                ..Utf8XmlWriterOptions::default()
            },
        );
        if options.version == XmlVersion::Xml11 {
            writer.write_xml_declaration(None, None)?;
        }

        for item in &root_doc.prolog {
            emit_misc(&mut writer, item)?;
        }

        let mut resolved_root = state.expand_element(
            &root_doc.root,
            &root_doc.root,
            &options.base_uri,
            None,
            0,
            0,
        )?;
        if resolved_root.len() != 1 {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::MalformedXml,
                "XInclude document root must resolve to a single element.",
            ));
        }
        let Some(ParsedNode::Element(root_elem)) = resolved_root.pop() else {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::MalformedXml,
                "XInclude document root must resolve to an element.",
            ));
        };

        emit_element(&mut writer, &root_elem, options.max_element_depth)?;

        for item in &root_doc.epilog {
            emit_misc(&mut writer, item)?;
        }

        let output = writer.finish()?;
        if output.len() > options.max_output_bytes {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxSizeExceeded,
            ));
        }
        Ok(output)
    }

    /// Processes `<xi:include>` directives in `xml` and returns the resolved UTF-8 XML in a
    /// zero-on-drop [`ScrubbedString`].
    pub fn process_str(
        xml: &str,
        options: &XmlIncludeOptions<'_>,
    ) -> Result<ScrubbedString, XmlProcessingError> {
        if xml.starts_with('\u{FEFF}') {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::InvalidEncoding,
            ));
        }
        let buf = Self::process_bytes(xml.as_bytes(), options)?;
        let s = std::str::from_utf8(buf.as_slice())
            .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;
        let mut out = ScrubbedString::with_capacity(s.len());
        out.push_str(s);
        Ok(out)
    }
}

#[derive(Debug, Clone)]
struct ParsedAttr {
    prefix: Option<String>,
    local_name: String,
    namespace_uri: Option<String>,
    value: ScrubbedString,
}

#[derive(Debug, Clone)]
struct ParsedNsDecl {
    prefix: Option<String>,
    uri: ScrubbedString,
}

#[derive(Debug, Clone)]
enum ParsedMisc {
    Comment(ScrubbedString),
    ProcessingInstruction {
        target: String,
        data: ScrubbedString,
    },
}

#[derive(Debug, Clone)]
enum ParsedNode {
    Element(ParsedElem),
    Text(ScrubbedString),
    CData(ScrubbedString),
    Comment(ScrubbedString),
    ProcessingInstruction {
        target: String,
        data: ScrubbedString,
    },
}

#[derive(Debug, Clone)]
struct ParsedElem {
    prefix: Option<String>,
    local_name: String,
    namespace_uri: Option<String>,
    namespaces: Vec<ParsedNsDecl>,
    attributes: Vec<ParsedAttr>,
    children: Vec<ParsedNode>,
}

impl ParsedElem {
    fn attr_unqualified(&self, local_name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|a| a.namespace_uri.is_none() && a.local_name == local_name)
            .map(|a| a.value.as_str())
    }

    fn attr_ns(&self, ns_uri: &str, local_name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|a| a.namespace_uri.as_deref() == Some(ns_uri) && a.local_name == local_name)
            .map(|a| a.value.as_str())
    }

    fn set_or_replace_attr(
        &mut self,
        prefix: Option<String>,
        local_name: String,
        namespace_uri: Option<String>,
        value: &str,
    ) {
        let mut scrubbed = ScrubbedString::with_capacity(value.len());
        scrubbed.push_str(value);
        if let Some(existing) = self
            .attributes
            .iter_mut()
            .find(|a| a.local_name == local_name && a.namespace_uri == namespace_uri)
        {
            existing.prefix = prefix;
            existing.value = scrubbed;
        } else {
            self.attributes.push(ParsedAttr {
                prefix,
                local_name,
                namespace_uri,
                value: scrubbed,
            });
        }
    }

    fn remove_attr_ns(&mut self, ns_uri: &str, local_name: &str) {
        self.attributes.retain(|a| {
            !(a.namespace_uri.as_deref() == Some(ns_uri) && a.local_name == local_name)
        });
    }

    fn ensure_ns_decl(&mut self, prefix: Option<&str>, uri: &str) {
        if prefix == Some("xml") && uri == XML_NS_URI {
            return;
        }
        if self
            .namespaces
            .iter()
            .any(|ns| ns.prefix.as_deref() == prefix && ns.uri.as_str() == uri)
        {
            return;
        }
        let mut scrubbed = ScrubbedString::with_capacity(uri.len());
        scrubbed.push_str(uri);
        self.namespaces.push(ParsedNsDecl {
            prefix: prefix.map(str::to_owned),
            uri: scrubbed,
        });
    }
}

struct ParsedDocument {
    prolog: Vec<ParsedMisc>,
    root: ParsedElem,
    epilog: Vec<ParsedMisc>,
}

fn parse_xml_document(
    bytes: &[u8],
    options: &XmlIncludeOptions<'_>,
    max_bytes: usize,
) -> Result<ParsedDocument, XmlProcessingError> {
    let decoded = decode_xml_bytes(bytes, max_bytes)?;
    let reader_opts = Utf8XmlReaderOptions {
        edition: options.edition,
        version: options.version,
        max_depth: options.max_element_depth,
        max_document_bytes: max_bytes,
        allow_dtd: false,
        ..Utf8XmlReaderOptions::default()
    };
    let mut reader = Utf8XmlReader::from_decoded_utf8(decoded.as_str(), reader_opts)?;
    let mut prolog = Vec::new();
    let mut epilog = Vec::new();
    let mut stack: Vec<ParsedElem> = Vec::new();
    let mut root: Option<ParsedElem> = None;

    while let Some(ev) = reader.read_event()? {
        match ev {
            XmlEvent::XmlDeclaration(_) => {}
            XmlEvent::StartElement {
                prefix,
                local_name,
                namespace_uri,
                attributes,
                namespaces,
                ..
            } => {
                if stack.len() >= options.max_element_depth {
                    return Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::MaxDepthExceeded,
                    ));
                }
                let ns_decls = namespaces
                    .into_iter()
                    .map(|ns| ParsedNsDecl {
                        prefix: ns.prefix,
                        uri: ns.uri,
                    })
                    .collect();
                let attrs = attributes
                    .into_iter()
                    .map(|a| ParsedAttr {
                        prefix: a.prefix,
                        local_name: a.local_name,
                        namespace_uri: a.namespace_uri,
                        value: a.value,
                    })
                    .collect();
                stack.push(ParsedElem {
                    prefix,
                    local_name,
                    namespace_uri,
                    namespaces: ns_decls,
                    attributes: attrs,
                    children: Vec::new(),
                });
            }
            XmlEvent::EndElement { .. } => {
                let Some(done) = stack.pop() else {
                    return Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::MalformedXml,
                    ));
                };
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(ParsedNode::Element(done));
                } else {
                    root = Some(done);
                }
            }
            XmlEvent::Text(t) => {
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(ParsedNode::Text(t));
                }
            }
            XmlEvent::CData(c) => {
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(ParsedNode::CData(c));
                }
            }
            XmlEvent::Comment(c) => {
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(ParsedNode::Comment(c));
                } else if root.is_none() {
                    prolog.push(ParsedMisc::Comment(c));
                } else {
                    epilog.push(ParsedMisc::Comment(c));
                }
            }
            XmlEvent::ProcessingInstruction { target, data } => {
                if let Some(parent) = stack.last_mut() {
                    parent
                        .children
                        .push(ParsedNode::ProcessingInstruction { target, data });
                } else if root.is_none() {
                    prolog.push(ParsedMisc::ProcessingInstruction { target, data });
                } else {
                    epilog.push(ParsedMisc::ProcessingInstruction { target, data });
                }
            }
        }
    }

    let Some(root) = root else {
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::MalformedXml,
        ));
    };
    Ok(ParsedDocument {
        prolog,
        root,
        epilog,
    })
}

struct ProcessorState<'a> {
    options: &'a XmlIncludeOptions<'a>,
    included_documents: usize,
    total_input_bytes: usize,
    active_uris: HashSet<String>,
}

impl<'a> ProcessorState<'a> {
    fn new(options: &'a XmlIncludeOptions<'a>, root_bytes: usize) -> Self {
        Self {
            options,
            included_documents: 0,
            total_input_bytes: root_bytes,
            active_uris: HashSet::new(),
        }
    }

    fn expand_element(
        &mut self,
        elem: &ParsedElem,
        current_doc_root: &ParsedElem,
        parent_base: &str,
        parent_lang: Option<&str>,
        include_depth: usize,
        element_depth: usize,
    ) -> Result<Vec<ParsedNode>, XmlProcessingError> {
        if element_depth >= self.options.max_element_depth {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxDepthExceeded,
            ));
        }

        if elem.namespace_uri.as_deref() == Some(XINCLUDE_NAMESPACE) {
            if elem.local_name == "include" {
                return self.process_include(
                    elem,
                    current_doc_root,
                    parent_base,
                    parent_lang,
                    include_depth,
                    element_depth,
                );
            }
            if elem.local_name == "fallback" {
                return Err(XmlProcessingError::with_static_message(
                    XmlProcessingFailureKind::MalformedXml,
                    "Unexpected <xi:fallback> outside <xi:include>.",
                ));
            }
        }

        let effective_base = match elem.attr_ns(XML_NS_URI, "base") {
            Some(rel) if !rel.is_empty() => {
                resolve_uri_reference(parent_base, rel, self.options.allow_uri_schemes)?
            }
            _ => parent_base.to_owned(),
        };
        let effective_lang = elem
            .attr_ns(XML_NS_URI, "lang")
            .or(parent_lang)
            .map(str::to_owned);

        let mut out_elem = ParsedElem {
            prefix: elem.prefix.clone(),
            local_name: elem.local_name.clone(),
            namespace_uri: elem.namespace_uri.clone(),
            namespaces: elem.namespaces.clone(),
            attributes: elem.attributes.clone(),
            children: Vec::with_capacity(elem.children.len()),
        };

        for child in &elem.children {
            match child {
                ParsedNode::Element(child_el) => {
                    let expanded = self.expand_element(
                        child_el,
                        current_doc_root,
                        &effective_base,
                        effective_lang.as_deref(),
                        include_depth,
                        element_depth.saturating_add(1),
                    )?;
                    out_elem.children.extend(expanded);
                }
                other => out_elem.children.push(other.clone()),
            }
        }

        Ok(vec![ParsedNode::Element(out_elem)])
    }

    fn process_include(
        &mut self,
        inc: &ParsedElem,
        current_doc_root: &ParsedElem,
        parent_base: &str,
        parent_lang: Option<&str>,
        include_depth: usize,
        element_depth: usize,
    ) -> Result<Vec<ParsedNode>, XmlProcessingError> {
        let fallback = validate_and_find_fallback(inc)?;

        let href = inc.attr_unqualified("href").unwrap_or("");
        let xpointer = inc
            .attr_unqualified("xpointer")
            .or_else(|| inc.attr_unqualified("fragid"))
            .filter(|s| !s.is_empty());

        if href.is_empty() && xpointer.is_none() {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::MalformedXml,
                "<xi:include> must specify either href or xpointer/fragid.",
            ));
        }

        let parse_mode = parse_mode_from_attr(inc.attr_unqualified("parse"))?;
        let encoding = inc.attr_unqualified("encoding").map(str::to_owned);
        let accept = inc.attr_unqualified("accept").map(str::to_owned);
        let accept_language = inc.attr_unqualified("accept-language").map(str::to_owned);
        let set_xml_id = inc.attr_unqualified("set-xml-id");

        // Same-document inclusion (href == "" with xpointer/fragid).
        if href.is_empty() {
            if parse_mode != XmlIncludeParseMode::Xml {
                return Err(XmlProcessingError::with_static_message(
                    XmlProcessingFailureKind::MalformedXml,
                    "Same-document XInclude requires parse=\"xml\".",
                ));
            }
            if include_depth >= self.options.max_include_depth {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MaxDepthExceeded,
                ));
            }
            let Some(xp) = xpointer else {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MalformedXml,
                ));
            };
            let Some(target) = resolve_xpointer(current_doc_root, xp)? else {
                return self.handle_fallback(
                    fallback,
                    current_doc_root,
                    parent_base,
                    parent_lang,
                    include_depth,
                    element_depth,
                );
            };
            let mut expanded = self.expand_element(
                target,
                current_doc_root,
                parent_base,
                parent_lang,
                include_depth.saturating_add(1),
                element_depth,
            )?;
            apply_xinclude_fixups(
                &mut expanded,
                inc,
                None,
                None,
                parent_base,
                parent_lang,
                set_xml_id,
                self.options,
            );
            return Ok(expanded);
        }

        // External resource inclusion.
        let Some(resolver) = self.options.resolver else {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::Unspecified,
                XINCLUDE_EXTERNAL_DISABLED_MESSAGE,
            ));
        };

        let resolved_uri =
            resolve_uri_reference(parent_base, href, self.options.allow_uri_schemes)?;

        if include_depth >= self.options.max_include_depth {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxDepthExceeded,
            ));
        }
        self.included_documents = self.included_documents.saturating_add(1);
        if self.included_documents > self.options.max_included_documents {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxSizeExceeded,
            ));
        }

        if parse_mode == XmlIncludeParseMode::Xml && !self.active_uris.insert(resolved_uri.clone())
        {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::MalformedXml,
                XINCLUDE_CYCLE_MESSAGE,
            ));
        }

        let request = XmlIncludeRequest {
            href: href.to_owned(),
            base_uri: parent_base.to_owned(),
            resolved_uri: resolved_uri.clone(),
            parse_mode,
            encoding: encoding.clone(),
            accept,
            accept_language,
            xpointer: xpointer.map(str::to_owned),
        };

        let Some(resource) = resolver.resolve(&request) else {
            if parse_mode == XmlIncludeParseMode::Xml {
                let _ = self.active_uris.remove(&resolved_uri);
            }
            return self.handle_fallback(
                fallback,
                current_doc_root,
                parent_base,
                parent_lang,
                include_depth,
                element_depth,
            );
        };

        let res_len = resource.byte_len();
        if res_len > self.options.max_resource_bytes {
            if parse_mode == XmlIncludeParseMode::Xml {
                let _ = self.active_uris.remove(&resolved_uri);
            }
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxSizeExceeded,
            ));
        }
        self.total_input_bytes = self.total_input_bytes.saturating_add(res_len);
        if self.total_input_bytes > self.options.max_total_input_bytes {
            if parse_mode == XmlIncludeParseMode::Xml {
                let _ = self.active_uris.remove(&resolved_uri);
            }
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MaxSizeExceeded,
            ));
        }

        match parse_mode {
            XmlIncludeParseMode::Text => {
                let text = decode_included_text(
                    &resource,
                    encoding.as_deref(),
                    self.options.version,
                    self.options.max_resource_bytes,
                )?;
                Ok(vec![ParsedNode::Text(text)])
            }
            XmlIncludeParseMode::Xml => {
                let doc_base = if !resource.resolved_uri.is_empty() {
                    resource.resolved_uri.clone()
                } else {
                    resolved_uri.clone()
                };
                let parsed = match &resource.payload {
                    ResourcePayload::Bytes(b) => parse_xml_document(
                        b.as_slice(),
                        self.options,
                        self.options.max_resource_bytes,
                    ),
                    ResourcePayload::Text(t) => parse_xml_document(
                        t.as_str().as_bytes(),
                        self.options,
                        self.options.max_resource_bytes,
                    ),
                };
                let parsed = match parsed {
                    Ok(d) => d,
                    Err(e) => {
                        let _ = self.active_uris.remove(&resolved_uri);
                        return Err(e);
                    }
                };

                let target_elem = if let Some(xp) = xpointer {
                    match resolve_xpointer(&parsed.root, xp) {
                        Ok(Some(found)) => found,
                        Ok(None) => {
                            let _ = self.active_uris.remove(&resolved_uri);
                            return self.handle_fallback(
                                fallback,
                                current_doc_root,
                                parent_base,
                                parent_lang,
                                include_depth,
                                element_depth,
                            );
                        }
                        Err(e) => {
                            let _ = self.active_uris.remove(&resolved_uri);
                            return Err(e);
                        }
                    }
                } else {
                    &parsed.root
                };

                let included_lang = target_elem.attr_ns(XML_NS_URI, "lang").map(str::to_owned);
                let result = self.expand_element(
                    target_elem,
                    &parsed.root,
                    &doc_base,
                    included_lang.as_deref(),
                    include_depth.saturating_add(1),
                    element_depth,
                );
                let _ = self.active_uris.remove(&resolved_uri);
                let mut expanded = result?;
                apply_xinclude_fixups(
                    &mut expanded,
                    inc,
                    Some(&doc_base),
                    included_lang.as_deref(),
                    parent_base,
                    parent_lang,
                    set_xml_id,
                    self.options,
                );
                Ok(expanded)
            }
        }
    }

    fn handle_fallback(
        &mut self,
        fallback: Option<&ParsedElem>,
        current_doc_root: &ParsedElem,
        parent_base: &str,
        parent_lang: Option<&str>,
        include_depth: usize,
        element_depth: usize,
    ) -> Result<Vec<ParsedNode>, XmlProcessingError> {
        let Some(fb) = fallback else {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::Unspecified,
                XINCLUDE_UNRESOLVED_MESSAGE,
            ));
        };
        let mut out = Vec::with_capacity(fb.children.len());
        for child in &fb.children {
            match child {
                ParsedNode::Element(el) => {
                    let expanded = self.expand_element(
                        el,
                        current_doc_root,
                        parent_base,
                        parent_lang,
                        include_depth,
                        element_depth,
                    )?;
                    out.extend(expanded);
                }
                other => out.push(other.clone()),
            }
        }
        Ok(out)
    }
}

fn validate_and_find_fallback(inc: &ParsedElem) -> Result<Option<&ParsedElem>, XmlProcessingError> {
    let mut fallback: Option<&ParsedElem> = None;
    for child in &inc.children {
        if let ParsedNode::Element(el) = child
            && el.namespace_uri.as_deref() == Some(XINCLUDE_NAMESPACE)
        {
            if el.local_name == "fallback" {
                if fallback.is_some() {
                    return Err(XmlProcessingError::with_static_message(
                        XmlProcessingFailureKind::MalformedXml,
                        "<xi:include> may contain at most one <xi:fallback> element.",
                    ));
                }
                fallback = Some(el);
            } else if el.local_name == "include" {
                return Err(XmlProcessingError::with_static_message(
                    XmlProcessingFailureKind::MalformedXml,
                    "<xi:include> cannot directly contain another <xi:include>.",
                ));
            }
        }
    }
    Ok(fallback)
}

fn parse_mode_from_attr(parse: Option<&str>) -> Result<XmlIncludeParseMode, XmlProcessingError> {
    let Some(raw) = parse else {
        return Ok(XmlIncludeParseMode::Xml);
    };
    let trimmed = raw.trim();
    let tb = trimmed.as_bytes();
    if trimmed.eq_ignore_ascii_case("xml")
        || trimmed.eq_ignore_ascii_case("application/xml")
        || trimmed.eq_ignore_ascii_case("text/xml")
        || (tb.len() >= 4
            && tb
                .get(tb.len().saturating_sub(4)..)
                .is_some_and(|s| s.eq_ignore_ascii_case(b"+xml")))
    {
        return Ok(XmlIncludeParseMode::Xml);
    }
    if trimmed.eq_ignore_ascii_case("text")
        || tb
            .get(..5)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"text/"))
    {
        return Ok(XmlIncludeParseMode::Text);
    }
    Err(XmlProcessingError::with_static_message(
        XmlProcessingFailureKind::MalformedXml,
        "Unsupported xi:include parse attribute value.",
    ))
}

#[allow(clippy::too_many_arguments)]
fn apply_xinclude_fixups(
    nodes: &mut [ParsedNode],
    inc: &ParsedElem,
    included_base: Option<&str>,
    included_lang: Option<&str>,
    parent_base: &str,
    parent_lang: Option<&str>,
    set_xml_id: Option<&str>,
    options: &XmlIncludeOptions<'_>,
) {
    for node in nodes.iter_mut() {
        let ParsedNode::Element(el) = node else {
            continue;
        };

        // W3C XInclude §4.5.5 xml:base fixup.
        if options.fixup_base_uris
            && let Some(doc_base) = included_base
            && !doc_base.is_empty()
            && doc_base != parent_base
            && el.attr_ns(XML_NS_URI, "base").is_none()
        {
            el.set_or_replace_attr(
                Some("xml".to_owned()),
                "base".to_owned(),
                Some(XML_NS_URI.to_owned()),
                doc_base,
            );
        }

        // W3C XInclude §4.5.6 xml:lang fixup.
        if options.fixup_language
            && el.attr_ns(XML_NS_URI, "lang").is_none()
            && included_lang != parent_lang
        {
            let lang_val = included_lang.unwrap_or("");
            el.set_or_replace_attr(
                Some("xml".to_owned()),
                "lang".to_owned(),
                Some(XML_NS_URI.to_owned()),
                lang_val,
            );
        }

        // XInclude 1.1 §4.3 attribute copying & set-xml-id.
        if options.allow_attribute_copying {
            if let Some(new_id) = set_xml_id {
                if new_id.is_empty() {
                    el.remove_attr_ns(XML_NS_URI, "id");
                } else {
                    el.set_or_replace_attr(
                        Some("xml".to_owned()),
                        "id".to_owned(),
                        Some(XML_NS_URI.to_owned()),
                        new_id,
                    );
                }
            }
            for attr in &inc.attributes {
                match attr.namespace_uri.as_deref() {
                    None => {}
                    Some(XINCLUDE_NAMESPACE) => {}
                    Some(XINCLUDE_LOCAL_ATTRIBUTES_NAMESPACE) => {
                        el.set_or_replace_attr(
                            None,
                            attr.local_name.clone(),
                            None,
                            attr.value.as_str(),
                        );
                    }
                    Some(other_ns) => {
                        if let Some(pref) = attr.prefix.as_deref() {
                            el.ensure_ns_decl(Some(pref), other_ns);
                        }
                        el.set_or_replace_attr(
                            attr.prefix.clone(),
                            attr.local_name.clone(),
                            Some(other_ns.to_owned()),
                            attr.value.as_str(),
                        );
                    }
                }
            }
        }
    }
}

fn decode_included_text(
    resource: &XmlIncludeResource,
    hint_encoding: Option<&str>,
    version: XmlVersion,
    max_bytes: usize,
) -> Result<ScrubbedString, XmlProcessingError> {
    let raw = match &resource.payload {
        ResourcePayload::Text(t) => t.clone(),
        ResourcePayload::Bytes(b) => {
            let effective_enc = resource.encoding_name.as_deref().or(hint_encoding);
            if let Some(enc) = effective_enc {
                decode_text_explicit(b.as_slice(), enc, max_bytes)?
            } else {
                decode_xml_bytes(b.as_slice(), max_bytes)?
            }
        }
    };

    // Validate XML 1.0/1.1 characters and normalize CRLF / CR -> LF.
    let mut normalized = ScrubbedString::with_capacity(raw.len());
    let mut chars = raw.as_str().chars().peekable();
    while let Some(ch) = chars.next() {
        let valid = match version {
            XmlVersion::Xml10 => is_valid_xml_10_char(ch),
            XmlVersion::Xml11 => is_valid_xml_11_raw_char(ch),
        };
        if !valid {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::IllegalCharacter,
            ));
        }
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                let _ = chars.next();
            }
            normalized.push('\n');
        } else {
            normalized.push(ch);
        }
    }
    Ok(normalized)
}

fn decode_text_explicit(
    bytes: &[u8],
    encoding_name: &str,
    max_bytes: usize,
) -> Result<ScrubbedString, XmlProcessingError> {
    #[cfg(feature = "legacy-encodings")]
    {
        crate::encoding::decode_text_with_encoding(bytes, encoding_name, max_bytes)
    }
    #[cfg(not(feature = "legacy-encodings"))]
    {
        if encoding_name.eq_ignore_ascii_case("utf-8") || encoding_name.eq_ignore_ascii_case("utf8")
        {
            let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
            let text = std::str::from_utf8(body)
                .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;
            if text.len() > max_bytes {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::MaxSizeExceeded,
                ));
            }
            let mut out = ScrubbedString::with_capacity(text.len());
            out.push_str(text);
            Ok(out)
        } else if encoding_name.eq_ignore_ascii_case("us-ascii")
            || encoding_name.eq_ignore_ascii_case("ascii")
        {
            if !bytes.is_ascii() {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::InvalidEncoding,
                ));
            }
            let text = std::str::from_utf8(bytes)
                .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::InvalidEncoding))?;
            let mut out = ScrubbedString::with_capacity(text.len());
            out.push_str(text);
            Ok(out)
        } else if encoding_name.eq_ignore_ascii_case("iso-8859-1")
            || encoding_name.eq_ignore_ascii_case("latin1")
        {
            let mut out = ScrubbedString::with_capacity(bytes.len());
            for &b in bytes {
                let ch = char::from(b);
                if out.len().saturating_add(ch.len_utf8()) > max_bytes {
                    return Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::MaxSizeExceeded,
                    ));
                }
                out.push(ch);
            }
            Ok(out)
        } else {
            decode_xml_bytes(bytes, max_bytes)
        }
    }
}

/// Resolves a shorthand NCName (`xml:id`/`id`) or W3C XPointer `element(...)` child sequence.
fn resolve_xpointer<'a>(
    root: &'a ParsedElem,
    raw_expr: &str,
) -> Result<Option<&'a ParsedElem>, XmlProcessingError> {
    let expr = raw_expr.trim();
    if expr.is_empty() {
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::MalformedXml,
        ));
    }
    if let Some(inner) = expr
        .strip_prefix("element(")
        .and_then(|s| s.strip_suffix(')'))
    {
        return resolve_element_scheme(root, inner);
    }
    if is_ncname(expr, Xml10Edition::Fifth) {
        return Ok(find_element_by_id(root, expr));
    }
    Err(XmlProcessingError::with_static_message(
        XmlProcessingFailureKind::MalformedXml,
        "Unsupported XPointer expression (expected shorthand ID or element() scheme).",
    ))
}

fn resolve_element_scheme<'a>(
    root: &'a ParsedElem,
    inner: &str,
) -> Result<Option<&'a ParsedElem>, XmlProcessingError> {
    if inner.is_empty() {
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::MalformedXml,
        ));
    }

    let (start_elem, path_part) = if let Some(rest) = inner.strip_prefix('/') {
        // `/1` selects the root element; `/1/2/...` descends from root.
        let mut parts = rest.split('/');
        let first_seg = parts.next().unwrap_or("");
        let first_idx: usize = first_seg
            .parse()
            .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::MalformedXml))?;
        if first_idx != 1 {
            return Ok(None);
        }
        (root, parts)
    } else if let Some((id_part, rest)) = inner.split_once('/') {
        if !is_ncname(id_part, Xml10Edition::Fifth) {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }
        let Some(anchor) = find_element_by_id(root, id_part) else {
            return Ok(None);
        };
        (anchor, rest.split('/'))
    } else if is_ncname(inner, Xml10Edition::Fifth) {
        return Ok(find_element_by_id(root, inner));
    } else {
        return Err(XmlProcessingError::new(
            XmlProcessingFailureKind::MalformedXml,
        ));
    };

    let mut current = start_elem;
    for seg in path_part {
        if seg.is_empty() {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::MalformedXml,
            ));
        }
        let idx: usize = seg
            .parse()
            .map_err(|_| XmlProcessingError::new(XmlProcessingFailureKind::MalformedXml))?;
        if idx == 0 {
            return Ok(None);
        }
        let Some(next_el) = current
            .children
            .iter()
            .filter_map(|c| match c {
                ParsedNode::Element(el) => Some(el),
                _ => None,
            })
            .nth(idx.saturating_sub(1))
        else {
            return Ok(None);
        };
        current = next_el;
    }

    Ok(Some(current))
}

fn find_element_by_id<'a>(root: &'a ParsedElem, id: &str) -> Option<&'a ParsedElem> {
    let mut stack = vec![root];
    while let Some(el) = stack.pop() {
        if el.attr_ns(XML_NS_URI, "id") == Some(id) || el.attr_unqualified("id") == Some(id) {
            return Some(el);
        }
        for child in el.children.iter().rev() {
            if let ParsedNode::Element(c) = child {
                stack.push(c);
            }
        }
    }
    None
}

fn has_uri_scheme(uri: &str) -> bool {
    let Some((scheme, _)) = uri.split_once(':') else {
        return false;
    };
    !scheme.is_empty()
        && scheme
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphabetic)
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

fn resolve_uri_reference(
    base_uri: &str,
    href: &str,
    allow_uri_schemes: bool,
) -> Result<String, XmlProcessingError> {
    let href_clean = href.split('#').next().unwrap_or(href);
    if href_clean.contains('\\') || href_clean.contains('\0') {
        return Err(XmlProcessingError::with_static_message(
            XmlProcessingFailureKind::Unspecified,
            XINCLUDE_URI_POLICY_MESSAGE,
        ));
    }

    if has_uri_scheme(href_clean) {
        if !allow_uri_schemes {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::Unspecified,
                XINCLUDE_URI_POLICY_MESSAGE,
            ));
        }
        return Ok(href_clean.to_owned());
    }

    if href_clean.starts_with('/') {
        if !allow_uri_schemes {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::Unspecified,
                XINCLUDE_URI_POLICY_MESSAGE,
            ));
        }
        return Ok(href_clean.to_owned());
    }

    // If base_uri has a scheme (only when caller explicitly set one), combine path portion.
    if has_uri_scheme(base_uri) {
        if !allow_uri_schemes {
            return Err(XmlProcessingError::with_static_message(
                XmlProcessingFailureKind::Unspecified,
                XINCLUDE_URI_POLICY_MESSAGE,
            ));
        }
        let prefix = base_uri
            .rfind('/')
            .and_then(|idx| base_uri.get(..=idx))
            .unwrap_or(base_uri);
        return Ok(format!("{prefix}{href_clean}"));
    }

    let base_dir = base_uri
        .rfind('/')
        .and_then(|idx| base_uri.get(..idx))
        .unwrap_or("");
    let combined = if base_dir.is_empty() {
        href_clean.to_owned()
    } else {
        format!("{base_dir}/{href_clean}")
    };

    let mut segments: Vec<&str> = Vec::new();
    for seg in combined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if segments.pop().is_none() {
                    return Err(XmlProcessingError::with_static_message(
                        XmlProcessingFailureKind::Unspecified,
                        XINCLUDE_URI_POLICY_MESSAGE,
                    ));
                }
            }
            other => segments.push(other),
        }
    }
    if segments.is_empty() {
        return Err(XmlProcessingError::with_static_message(
            XmlProcessingFailureKind::Unspecified,
            XINCLUDE_URI_POLICY_MESSAGE,
        ));
    }
    Ok(segments.join("/"))
}

fn emit_misc(writer: &mut Utf8XmlWriter, misc: &ParsedMisc) -> Result<(), XmlProcessingError> {
    match misc {
        ParsedMisc::Comment(c) => writer.write_comment(c.as_str()),
        ParsedMisc::ProcessingInstruction { target, data } => {
            writer.write_processing_instruction(target, data.as_str())
        }
    }
}

fn emit_element(
    writer: &mut Utf8XmlWriter,
    root: &ParsedElem,
    max_depth: usize,
) -> Result<(), XmlProcessingError> {
    enum Frame<'a> {
        Enter(&'a ParsedElem),
        Exit,
        Child(&'a ParsedNode),
    }

    let mut stack = vec![Frame::Enter(root)];
    let mut depth = 0usize;

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Enter(el) => {
                depth = depth.saturating_add(1);
                if depth > max_depth {
                    return Err(XmlProcessingError::new(
                        XmlProcessingFailureKind::MaxDepthExceeded,
                    ));
                }
                let qname = match el.prefix.as_deref() {
                    Some(p) if !p.is_empty() => format!("{p}:{}", el.local_name),
                    _ => el.local_name.clone(),
                };
                writer.write_start_element(&qname)?;
                for ns in &el.namespaces {
                    writer.write_namespace_decl(ns.prefix.as_deref(), ns.uri.as_str())?;
                }
                for attr in &el.attributes {
                    let aqname = match attr.prefix.as_deref() {
                        Some(p) if !p.is_empty() => format!("{p}:{}", attr.local_name),
                        _ => attr.local_name.clone(),
                    };
                    writer.write_attribute(&aqname, attr.value.as_str())?;
                }
                stack.push(Frame::Exit);
                for child in el.children.iter().rev() {
                    stack.push(Frame::Child(child));
                }
            }
            Frame::Exit => {
                writer.write_end_element()?;
                depth = depth.saturating_sub(1);
            }
            Frame::Child(node) => match node {
                ParsedNode::Element(el) => stack.push(Frame::Enter(el)),
                ParsedNode::Text(t) => writer.write_text(t.as_str())?,
                ParsedNode::CData(c) => writer.write_cdata(c.as_str())?,
                ParsedNode::Comment(c) => writer.write_comment(c.as_str())?,
                ParsedNode::ProcessingInstruction { target, data } => {
                    writer.write_processing_instruction(target, data.as_str())?;
                }
            },
        }
    }

    Ok(())
}
