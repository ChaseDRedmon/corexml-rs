//! Fail-closed quotas and policy options for `corexml-serialization`.

use corexml_core::{Utf8XmlReaderOptions, Utf8XmlWriterOptions};

/// Policy governing unmapped attributes and child elements during deserialization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum XmlUnmappedMemberHandling {
    /// Skip unknown subtrees while still enforcing depth, element, and PI quotas.
    #[default]
    Skip,
    /// Fail closed on any unmapped attribute or child element.
    Disallow,
}

/// Bounded, fail-closed options controlling XML serialization and deserialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlSerializerOptions {
    /// Maximum input or output UTF-8 XML byte length (`16 MiB`).
    pub max_document_bytes: usize,
    /// Maximum element nesting depth (`64`).
    pub max_depth: usize,
    /// Maximum total element count accepted during deserialization (`1_048_576`).
    pub max_elements: usize,
    /// Maximum attributes allowed per start tag (`64`).
    pub max_attributes_per_element: usize,
    /// Maximum elements accepted in a sequence/collection (`65_536`).
    pub max_collection_items: usize,
    /// Maximum accumulated character data bytes per text node/field (`1_048_576`).
    pub max_text_bytes: usize,
    /// Maximum decoded byte count for `xs:base64Binary` fields (`4 MiB`).
    pub max_decoded_binary_bytes: usize,
    /// Reject processing instructions (`<?target data?>`) fail-closed (default `true`).
    pub reject_processing_instructions: bool,
    /// Reject duplicate non-sequence child elements (default `true`).
    pub reject_duplicate_elements: bool,
    /// Enforce strict `xsi:nil="true"` rules (nillable-only & empty body; default `true`).
    pub strict_xsi_nil: bool,
    /// Allow IEEE-754 `NaN`/`INF`/`-INF` floating-point values (default `false`).
    pub allow_non_finite_floats: bool,
    /// Handling of unknown attributes and child elements (default `Skip`).
    pub unmapped_member_handling: XmlUnmappedMemberHandling,
    /// Emit `<?xml version="1.0" encoding="UTF-8"?>` declaration when serializing (default `false`).
    pub emit_xml_declaration: bool,
    /// Emit `<field xsi:nil="true"/>` for non-nillable `Option::None` fields (default `false`).
    pub write_nil_for_none: bool,
    /// Preserve shared [`crate::XmlRef`] object identity using DataContract-style `z:Id` / `z:Ref`
    /// attributes (default `false`).
    pub preserve_references: bool,
    /// Maximum number of tracked object references when `preserve_references` is enabled (`4_096`).
    pub max_references: usize,
    /// Zero internal scratch and output buffers on drop (default `true`).
    pub zero_buffers_on_drop: bool,
    /// Optional explicit root element name override.
    pub root_name: Option<String>,
    /// Optional explicit root namespace URI override.
    pub root_namespace: Option<String>,
    /// Optional `(namespace_uri, preferred_prefix)` bindings applied automatically during
    /// serialization when no explicit prefix is provided on elements or attributes.
    pub namespace_prefixes: Vec<(String, String)>,
}

impl Default for XmlSerializerOptions {
    fn default() -> Self {
        Self {
            max_document_bytes: 16 * 1024 * 1024,
            max_depth: 64,
            max_elements: 1_048_576,
            max_attributes_per_element: 64,
            max_collection_items: 65_536,
            max_text_bytes: 1_048_576,
            max_decoded_binary_bytes: 4 * 1024 * 1024,
            reject_processing_instructions: true,
            reject_duplicate_elements: true,
            strict_xsi_nil: true,
            allow_non_finite_floats: false,
            unmapped_member_handling: XmlUnmappedMemberHandling::Skip,
            emit_xml_declaration: false,
            write_nil_for_none: false,
            preserve_references: false,
            max_references: 4_096,
            zero_buffers_on_drop: true,
            root_name: None,
            root_namespace: None,
            namespace_prefixes: Vec::new(),
        }
    }
}

impl XmlSerializerOptions {
    /// Registers a preferred XML namespace prefix mapping for `namespace_uri` during
    /// serialization.
    #[must_use]
    pub fn with_namespace_prefix(
        mut self,
        namespace_uri: impl Into<String>,
        prefix: impl Into<String>,
    ) -> Self {
        self.namespace_prefixes
            .push((namespace_uri.into(), prefix.into()));
        self
    }
    /// Derives strict fail-closed [`Utf8XmlReaderOptions`] (`allow_dtd` is always `false`).
    #[must_use]
    pub fn reader_options(&self) -> Utf8XmlReaderOptions {
        Utf8XmlReaderOptions {
            max_depth: self.max_depth,
            max_document_bytes: self.max_document_bytes,
            max_attributes_per_element: self.max_attributes_per_element,
            allow_dtd: false,
            zero_buffers_on_drop: self.zero_buffers_on_drop,
            ..Utf8XmlReaderOptions::default()
        }
    }

    /// Derives strict breakout-safe [`Utf8XmlWriterOptions`].
    #[must_use]
    pub fn writer_options(&self) -> Utf8XmlWriterOptions {
        Utf8XmlWriterOptions {
            max_depth: self.max_depth,
            max_attributes_per_element: self.max_attributes_per_element,
            zero_buffers_on_drop: self.zero_buffers_on_drop,
            validate_names: true,
            prevent_breakouts: true,
            ..Utf8XmlWriterOptions::default()
        }
    }
}
