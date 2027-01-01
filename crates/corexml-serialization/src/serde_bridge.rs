//! Zero-`unsafe`, bounded `serde` serializer/deserializer bridge over `corexml-core`.

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt::Write as _;

use corexml_core::scan::{StackFmtBuf, format_i128_stack, format_u128_stack};
use corexml_core::{
    ScrubbedBuf, ScrubbedString, Utf8TokenReader, XmlToken, decode_xsd_base64, encode_xsd_base64,
    normalize_eol_into, parse_xsd_bool, parse_xsi_nil, unescape_attr_into, unescape_text_into,
};
use serde::de::{
    self, DeserializeOwned, Deserializer, MapAccess, SeqAccess, VariantAccess, Visitor,
};
use serde::ser::{self, Serialize};

use crate::error::{XmlSerializerError, XmlSerializerErrorKind};
use crate::options::{XmlSerializerOptions, XmlUnmappedMemberHandling};
use crate::session::{XSI_NS_URI, XmlWriteSession, is_only_xml_whitespace, scrubbed_string};

const XML_NS_URI: &str = "http://www.w3.org/XML/1998/namespace";

/// Serializes any `serde::Serialize` value into a zero-on-drop UTF-8 XML [`ScrubbedBuf`].
pub fn serde_to_xml_bytes<T: Serialize>(
    value: &T,
    options: &XmlSerializerOptions,
) -> Result<ScrubbedBuf, XmlSerializerError> {
    let root = options.root_name.as_deref().unwrap_or("root");
    let mut node = value.serialize(NodeBuilderSerializer {
        options,
        depth: 0,
        field_name: Some(Cow::Owned(root.to_owned())),
    })?;
    if node.name.is_empty() {
        node.name = Cow::Owned(root.to_owned());
    }
    let mut writer = XmlWriteSession::new(options.clone())?;
    emit_node(
        &node,
        &mut writer,
        root,
        options.root_namespace.as_deref(),
        0,
    )?;
    writer.finish()
}

/// Serializes any `serde::Serialize` value into a UTF-8 XML [`ScrubbedString`].
pub fn serde_to_xml_string<T: Serialize>(
    value: &T,
    options: &XmlSerializerOptions,
) -> Result<ScrubbedString, XmlSerializerError> {
    let bytes = serde_to_xml_bytes(value, options)?;
    let s = std::str::from_utf8(bytes.as_slice()).map_err(|_| {
        XmlSerializerError::new(
            XmlSerializerErrorKind::XmlProcessing,
            "Serialized XML is not valid UTF-8.",
        )
    })?;
    Ok(scrubbed_string(s))
}

/// Deserializes any `serde::DeserializeOwned` value from UTF-8 XML bytes using strict bounded rules.
pub fn serde_from_xml_bytes<T: DeserializeOwned>(
    utf8_xml: &[u8],
    options: &XmlSerializerOptions,
) -> Result<T, XmlSerializerError> {
    let arena = SerdeNodeArena::parse(utf8_xml, options)?;
    let root_idx = arena.root_idx.ok_or_else(|| {
        XmlSerializerError::new(
            XmlSerializerErrorKind::MissingRequiredMember,
            "XML document has no root element.",
        )
    })?;
    if let Some(expected_root) = options.root_name.as_deref()
        && let Some(root_node) = arena.nodes.get(root_idx)
        && root_node.name != expected_root
    {
        return Err(XmlSerializerError::new(
            XmlSerializerErrorKind::UnexpectedElement,
            "Root XML element name does not match expected root_name.",
        ));
    }
    T::deserialize(ArenaNodeDeserializer {
        arena: &arena,
        node_idx: root_idx,
        sibling_count: 1,
        options,
    })
}

/// Deserializes any `serde::DeserializeOwned` value from a UTF-8 XML string slice.
pub fn serde_from_xml_str<T: DeserializeOwned>(
    xml: &str,
    options: &XmlSerializerOptions,
) -> Result<T, XmlSerializerError> {
    serde_from_xml_bytes(xml.as_bytes(), options)
}

// ============================================================================
// Serializer (stages attributes before children so field order never breaks XML)
// ============================================================================

#[derive(Debug, Default)]
struct BuildNode {
    name: Cow<'static, str>,
    attrs: Vec<(Cow<'static, str>, ScrubbedString)>,
    text: Option<ScrubbedString>,
    children: Vec<BuildNode>,
    is_nil: bool,
}

impl BuildNode {
    #[inline]
    fn named(name: Cow<'static, str>) -> Self {
        Self {
            name,
            attrs: Vec::new(),
            text: None,
            children: Vec::new(),
            is_nil: false,
        }
    }
}

impl Drop for BuildNode {
    fn drop(&mut self) {
        if let Some(ref mut t) = self.text {
            t.scrub_clear();
        }
        for (_, v) in &mut self.attrs {
            v.scrub_clear();
        }
    }
}

fn emit_node(
    node: &BuildNode,
    writer: &mut XmlWriteSession,
    name: &str,
    namespace: Option<&str>,
    depth: usize,
) -> Result<(), XmlSerializerError> {
    let next_depth = depth.saturating_add(1);
    if next_depth > writer.options().max_depth {
        return Err(XmlSerializerError::new(
            XmlSerializerErrorKind::LimitExceeded,
            "XML nesting depth exceeds max_depth.",
        ));
    }
    if node.is_nil {
        return writer.write_nil_element(None, name, namespace);
    }
    writer.write_start_element_ns(None, name, namespace)?;
    for (k, v) in &node.attrs {
        writer.write_attribute(k.as_ref(), v.as_str())?;
    }
    if let Some(ref t) = node.text {
        writer.write_text(t.as_str())?;
    }
    for child in &node.children {
        emit_node(child, writer, child.name.as_ref(), None, next_depth)?;
    }
    writer.write_end_element()
}

struct NodeBuilderSerializer<'a> {
    options: &'a XmlSerializerOptions,
    depth: usize,
    field_name: Option<Cow<'static, str>>,
}

impl<'a> NodeBuilderSerializer<'a> {
    #[inline]
    fn node_name(&self) -> Cow<'static, str> {
        self.field_name.clone().unwrap_or(Cow::Borrowed("item"))
    }

    #[inline]
    fn scalar(&self, value: &str) -> Result<BuildNode, XmlSerializerError> {
        if value.len() > self.options.max_text_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Text value exceeds max_text_bytes.",
            ));
        }
        let mut node = BuildNode::named(self.node_name());
        node.text = Some(scrubbed_string(value));
        Ok(node)
    }

    #[inline]
    fn scalar_i128(&self, v: i128) -> Result<BuildNode, XmlSerializerError> {
        let mut tmp = [0u8; 40];
        let s = std::str::from_utf8(format_i128_stack(v, &mut tmp)).unwrap_or("0");
        self.scalar(s)
    }

    #[inline]
    fn scalar_u128(&self, v: u128) -> Result<BuildNode, XmlSerializerError> {
        let mut tmp = [0u8; 40];
        let s = std::str::from_utf8(format_u128_stack(v, &mut tmp)).unwrap_or("0");
        self.scalar(s)
    }

    #[inline]
    fn next_depth(&self) -> Result<usize, XmlSerializerError> {
        let d = self.depth.saturating_add(1);
        if d > self.options.max_depth {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "XML nesting depth exceeds max_depth.",
            ));
        }
        Ok(d)
    }
}

impl<'a> ser::Serializer for NodeBuilderSerializer<'a> {
    type Ok = BuildNode;
    type Error = XmlSerializerError;
    type SerializeSeq = SeqBuilder<'a>;
    type SerializeTuple = SeqBuilder<'a>;
    type SerializeTupleStruct = SeqBuilder<'a>;
    type SerializeTupleVariant = VariantSeqBuilder<'a>;
    type SerializeMap = MapBuilder<'a>;
    type SerializeStruct = StructBuilder<'a>;
    type SerializeStructVariant = StructVariantBuilder<'a>;

    fn serialize_bool(self, v: bool) -> Result<Self::Ok, Self::Error> {
        self.scalar(if v { "true" } else { "false" })
    }
    fn serialize_i8(self, v: i8) -> Result<Self::Ok, Self::Error> {
        self.scalar_i128(i128::from(v))
    }
    fn serialize_i16(self, v: i16) -> Result<Self::Ok, Self::Error> {
        self.scalar_i128(i128::from(v))
    }
    fn serialize_i32(self, v: i32) -> Result<Self::Ok, Self::Error> {
        self.scalar_i128(i128::from(v))
    }
    fn serialize_i64(self, v: i64) -> Result<Self::Ok, Self::Error> {
        self.scalar_i128(i128::from(v))
    }
    fn serialize_i128(self, v: i128) -> Result<Self::Ok, Self::Error> {
        self.scalar_i128(v)
    }
    fn serialize_u8(self, v: u8) -> Result<Self::Ok, Self::Error> {
        self.scalar_u128(u128::from(v))
    }
    fn serialize_u16(self, v: u16) -> Result<Self::Ok, Self::Error> {
        self.scalar_u128(u128::from(v))
    }
    fn serialize_u32(self, v: u32) -> Result<Self::Ok, Self::Error> {
        self.scalar_u128(u128::from(v))
    }
    fn serialize_u64(self, v: u64) -> Result<Self::Ok, Self::Error> {
        self.scalar_u128(u128::from(v))
    }
    fn serialize_u128(self, v: u128) -> Result<Self::Ok, Self::Error> {
        self.scalar_u128(v)
    }
    fn serialize_f32(self, v: f32) -> Result<Self::Ok, Self::Error> {
        if !v.is_finite() && !self.options.allow_non_finite_floats {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::NonFiniteFloat,
                "Non-finite floating-point value is disallowed.",
            ));
        }
        let mut tmp = StackFmtBuf::<64>::new();
        let _ = write!(&mut tmp, "{v}");
        self.scalar(tmp.as_str())
    }
    fn serialize_f64(self, v: f64) -> Result<Self::Ok, Self::Error> {
        if !v.is_finite() && !self.options.allow_non_finite_floats {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::NonFiniteFloat,
                "Non-finite floating-point value is disallowed.",
            ));
        }
        let mut tmp = StackFmtBuf::<64>::new();
        let _ = write!(&mut tmp, "{v}");
        self.scalar(tmp.as_str())
    }
    fn serialize_char(self, v: char) -> Result<Self::Ok, Self::Error> {
        let mut buf = [0u8; 4];
        self.scalar(v.encode_utf8(&mut buf))
    }
    fn serialize_str(self, v: &str) -> Result<Self::Ok, Self::Error> {
        self.scalar(v)
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<Self::Ok, Self::Error> {
        if v.len() > self.options.max_decoded_binary_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Binary payload exceeds max_decoded_binary_bytes.",
            ));
        }
        self.scalar(&encode_xsd_base64(v))
    }
    fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
        let mut node = BuildNode::named(self.node_name());
        node.is_nil = true;
        Ok(node)
    }
    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<Self::Ok, Self::Error> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
        Ok(BuildNode::named(self.node_name()))
    }
    fn serialize_unit_struct(self, name: &'static str) -> Result<Self::Ok, Self::Error> {
        Ok(BuildNode::named(
            self.field_name.unwrap_or(Cow::Borrowed(name)),
        ))
    }
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        self.scalar(variant)
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        name: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        value.serialize(NodeBuilderSerializer {
            options: self.options,
            depth: self.depth,
            field_name: Some(self.field_name.unwrap_or(Cow::Borrowed(name))),
        })
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        let next = self.next_depth()?;
        let child = value.serialize(NodeBuilderSerializer {
            options: self.options,
            depth: next,
            field_name: Some(Cow::Borrowed(variant)),
        })?;
        let mut node = BuildNode::named(self.node_name());
        node.children = vec![child];
        Ok(node)
    }
    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        Ok(SeqBuilder {
            options: self.options,
            depth: self.next_depth()?,
            name: self.node_name(),
            items: Vec::with_capacity(len.unwrap_or(0).min(1024)),
        })
    }
    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Self::Error> {
        self.serialize_seq(Some(len))
    }
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        self.serialize_seq(Some(len))
    }
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Ok(VariantSeqBuilder {
            options: self.options,
            depth: self.next_depth()?,
            outer_name: self.node_name(),
            variant_name: Cow::Borrowed(variant),
            items: Vec::with_capacity(len.min(1024)),
        })
    }
    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Ok(MapBuilder {
            options: self.options,
            depth: self.next_depth()?,
            node: BuildNode::named(self.node_name()),
            pending_key: None,
        })
    }
    fn serialize_struct(
        self,
        name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Ok(StructBuilder {
            options: self.options,
            depth: self.next_depth()?,
            node: BuildNode::named(self.field_name.unwrap_or(Cow::Borrowed(name))),
        })
    }
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Ok(StructVariantBuilder {
            options: self.options,
            depth: self.next_depth()?,
            outer_name: self.node_name(),
            inner: BuildNode::named(Cow::Borrowed(variant)),
        })
    }
}

struct SeqBuilder<'a> {
    options: &'a XmlSerializerOptions,
    depth: usize,
    name: Cow<'static, str>,
    items: Vec<BuildNode>,
}

impl<'a> SeqBuilder<'a> {
    fn push<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), XmlSerializerError> {
        let next_len = self.items.len().saturating_add(1);
        if next_len > self.options.max_collection_items {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Serialized sequence exceeds max_collection_items.",
            ));
        }
        let child = value.serialize(NodeBuilderSerializer {
            options: self.options,
            depth: self.depth,
            field_name: Some(self.name.clone()),
        })?;
        self.items.push(child);
        Ok(())
    }

    fn finish(self) -> BuildNode {
        let mut node = BuildNode::named(Cow::Owned(format!("\x01{}", self.name)));
        node.children = self.items;
        node
    }
}

impl ser::SerializeSeq for SeqBuilder<'_> {
    type Ok = BuildNode;
    type Error = XmlSerializerError;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.push(value)
    }
    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(self.finish())
    }
}

impl ser::SerializeTuple for SeqBuilder<'_> {
    type Ok = BuildNode;
    type Error = XmlSerializerError;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.push(value)
    }
    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(self.finish())
    }
}

impl ser::SerializeTupleStruct for SeqBuilder<'_> {
    type Ok = BuildNode;
    type Error = XmlSerializerError;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        self.push(value)
    }
    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(self.finish())
    }
}

struct VariantSeqBuilder<'a> {
    options: &'a XmlSerializerOptions,
    depth: usize,
    outer_name: Cow<'static, str>,
    variant_name: Cow<'static, str>,
    items: Vec<BuildNode>,
}

impl ser::SerializeTupleVariant for VariantSeqBuilder<'_> {
    type Ok = BuildNode;
    type Error = XmlSerializerError;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        let next_len = self.items.len().saturating_add(1);
        if next_len > self.options.max_collection_items {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Serialized tuple variant exceeds max_collection_items.",
            ));
        }
        let child = value.serialize(NodeBuilderSerializer {
            options: self.options,
            depth: self.depth,
            field_name: Some(Cow::Borrowed("item")),
        })?;
        self.items.push(child);
        Ok(())
    }
    fn end(self) -> Result<Self::Ok, Self::Error> {
        let mut inner = BuildNode::named(self.variant_name);
        inner.children = self.items;
        let mut outer = BuildNode::named(self.outer_name);
        outer.children = vec![inner];
        Ok(outer)
    }
}

fn attach_field(
    parent: &mut BuildNode,
    key: &str,
    static_key: Option<&'static str>,
    mut val: BuildNode,
    options: &XmlSerializerOptions,
) -> Result<(), XmlSerializerError> {
    if let Some(attr_name) = key.strip_prefix('@') {
        if val.is_nil {
            return Ok(());
        }
        if !val.children.is_empty() || !val.attrs.is_empty() {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::UnsupportedShape,
                "XML attribute field must serialize as a scalar.",
            ));
        }
        let text = val.text.take().unwrap_or_default();
        let cow_name = match static_key.and_then(|s| s.strip_prefix('@')) {
            Some(s) => Cow::Borrowed(s),
            None => Cow::Owned(attr_name.to_owned()),
        };
        parent.attrs.push((cow_name, text));
        return Ok(());
    }
    if key == "$text" || key == "$value" {
        if val.is_nil {
            return Ok(());
        }
        if let Some(ref t) = val.text {
            parent.text = Some(scrubbed_string(t.as_str()));
        } else if !val.children.is_empty() {
            parent.children.extend(std::mem::take(&mut val.children));
        }
        return Ok(());
    }
    if val.name.starts_with('\x01') {
        for item in std::mem::take(&mut val.children) {
            parent.children.push(item);
        }
        return Ok(());
    }
    if val.is_nil && !options.write_nil_for_none {
        return Ok(());
    }
    let next_len = parent.children.len().saturating_add(1);
    if next_len > options.max_collection_items {
        return Err(XmlSerializerError::new(
            XmlSerializerErrorKind::LimitExceeded,
            "XML child element count exceeds max_collection_items.",
        ));
    }
    parent.children.push(val);
    Ok(())
}

struct MapBuilder<'a> {
    options: &'a XmlSerializerOptions,
    depth: usize,
    node: BuildNode,
    pending_key: Option<String>,
}

impl ser::SerializeMap for MapBuilder<'_> {
    type Ok = BuildNode;
    type Error = XmlSerializerError;
    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), Self::Error> {
        let k = key.serialize(NodeBuilderSerializer {
            options: self.options,
            depth: self.depth,
            field_name: None,
        })?;
        let text = k.text.as_ref().map_or("", ScrubbedString::as_str);
        if text.is_empty() {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::UnsupportedShape,
                "XML map key must serialize as a non-empty scalar string.",
            ));
        }
        self.pending_key = Some(text.to_owned());
        Ok(())
    }
    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        let key = self.pending_key.take().ok_or_else(|| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::UnsupportedShape,
                "serialize_value called without serialize_key.",
            )
        })?;
        let val = value.serialize(NodeBuilderSerializer {
            options: self.options,
            depth: self.depth,
            field_name: Some(Cow::Owned(key.clone())),
        })?;
        attach_field(&mut self.node, &key, None, val, self.options)
    }
    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(self.node)
    }
}

struct StructBuilder<'a> {
    options: &'a XmlSerializerOptions,
    depth: usize,
    node: BuildNode,
}

impl ser::SerializeStruct for StructBuilder<'_> {
    type Ok = BuildNode;
    type Error = XmlSerializerError;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        let val = value.serialize(NodeBuilderSerializer {
            options: self.options,
            depth: self.depth,
            field_name: Some(Cow::Borrowed(key)),
        })?;
        attach_field(&mut self.node, key, Some(key), val, self.options)
    }
    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(self.node)
    }
}

struct StructVariantBuilder<'a> {
    options: &'a XmlSerializerOptions,
    depth: usize,
    outer_name: Cow<'static, str>,
    inner: BuildNode,
}

impl ser::SerializeStructVariant for StructVariantBuilder<'_> {
    type Ok = BuildNode;
    type Error = XmlSerializerError;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        let val = value.serialize(NodeBuilderSerializer {
            options: self.options,
            depth: self.depth,
            field_name: Some(Cow::Borrowed(key)),
        })?;
        attach_field(&mut self.inner, key, Some(key), val, self.options)
    }
    fn end(self) -> Result<Self::Ok, Self::Error> {
        let mut outer = BuildNode::named(self.outer_name);
        outer.children = vec![self.inner];
        Ok(outer)
    }
}

// ============================================================================
// Deserializer (zero-copy borrowed slices over Utf8TokenReader, scrubbed owned)
// ============================================================================

#[derive(Debug)]
enum StrSlice<'a> {
    Borrowed(&'a str),
    Owned(ScrubbedString),
}

impl StrSlice<'_> {
    #[inline]
    fn as_str(&self) -> &str {
        match self {
            Self::Borrowed(s) => s,
            Self::Owned(s) => s.as_str(),
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.as_str().is_empty()
    }
}

#[derive(Debug)]
struct ArenaNode<'a> {
    name: &'a str,
    attrs: Vec<(&'a str, StrSlice<'a>)>,
    text: StrSlice<'a>,
    children: Vec<usize>,
    is_nil: bool,
}

impl Drop for ArenaNode<'_> {
    fn drop(&mut self) {
        if let StrSlice::Owned(ref mut s) = self.text {
            s.scrub_clear();
        }
        for (_, v) in &mut self.attrs {
            if let StrSlice::Owned(ref mut s) = *v {
                s.scrub_clear();
            }
        }
    }
}

#[derive(Debug)]
struct SerdeNodeArena<'a> {
    nodes: Vec<ArenaNode<'a>>,
    root_idx: Option<usize>,
}

impl<'a> SerdeNodeArena<'a> {
    fn parse(
        utf8_xml: &'a [u8],
        options: &XmlSerializerOptions,
    ) -> Result<Self, XmlSerializerError> {
        if utf8_xml.len() > options.max_document_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "XML input exceeds max_document_bytes.",
            ));
        }
        let reader_opts = options.reader_options();
        let version = reader_opts.version;
        let mut reader = Utf8TokenReader::new(utf8_xml, reader_opts)?;
        let est = (utf8_xml.len() / 24).clamp(4, options.max_elements.max(4));
        let mut nodes: Vec<ArenaNode<'a>> = Vec::with_capacity(est);
        let mut stack: Vec<usize> = Vec::with_capacity(16);
        let mut root_idx: Option<usize> = None;

        while let Some(tok) = reader.read_token()? {
            match tok {
                XmlToken::XmlDeclaration { .. } | XmlToken::Comment { .. } => {}
                XmlToken::ProcessingInstruction { .. } => {
                    if options.reject_processing_instructions {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::ProcessingInstructionProhibited,
                            "XML processing instructions are prohibited.",
                        ));
                    }
                }
                XmlToken::StartElement { local_name, .. } => {
                    let next_count = nodes.len().saturating_add(1);
                    if next_count > options.max_elements {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::LimitExceeded,
                            "XML element count exceeds max_elements.",
                        ));
                    }
                    let mut raw_attrs: Vec<(Option<&'a str>, &'a str, StrSlice<'a>)> = Vec::new();
                    while let Some(sub) = reader.next_start_tag_token()? {
                        if let XmlToken::Attribute {
                            prefix: ap,
                            local_name: al,
                            raw_value,
                            is_escaped,
                            ..
                        } = sub
                        {
                            let val = if !is_escaped {
                                StrSlice::Borrowed(raw_value)
                            } else {
                                let mut s = ScrubbedString::with_capacity(raw_value.len());
                                unescape_attr_into(raw_value, version, &mut s)?;
                                StrSlice::Owned(s)
                            };
                            raw_attrs.push((ap, al, val));
                        }
                    }
                    let mut is_nil = false;
                    let mut attrs = Vec::with_capacity(raw_attrs.len());
                    for (ap, al, val) in raw_attrs {
                        let attr_ns = match ap {
                            None => None,
                            Some("xml") => Some(XML_NS_URI),
                            Some(p) => reader.lookup_namespace(Some(p)),
                        };
                        if attr_ns == Some(XSI_NS_URI) && al == "nil" {
                            is_nil = parse_xsi_nil(val.as_str()).map_err(|_| {
                                XmlSerializerError::new(
                                    XmlSerializerErrorKind::NilViolation,
                                    "Invalid xsi:nil lexical value.",
                                )
                            })?;
                            continue;
                        }
                        if attr_ns == Some(XSI_NS_URI) {
                            continue;
                        }
                        attrs.push((al, val));
                    }
                    let idx = nodes.len();
                    nodes.push(ArenaNode {
                        name: local_name,
                        attrs,
                        text: StrSlice::Borrowed(""),
                        children: Vec::new(),
                        is_nil,
                    });
                    if let Some(&parent_idx) = stack.last() {
                        if let Some(parent) = nodes.get_mut(parent_idx) {
                            if parent.is_nil && options.strict_xsi_nil {
                                return Err(XmlSerializerError::new(
                                    XmlSerializerErrorKind::NilViolation,
                                    "Nilled element (xsi:nil='true') cannot contain child elements.",
                                ));
                            }
                            parent.children.push(idx);
                        }
                    } else {
                        root_idx = Some(idx);
                    }
                    stack.push(idx);
                }
                XmlToken::Text { raw, is_escaped } => {
                    if let Some(&cur_idx) = stack.last()
                        && let Some(node) = nodes.get_mut(cur_idx)
                    {
                        if node.is_nil && options.strict_xsi_nil {
                            let ws = if !is_escaped {
                                is_only_xml_whitespace(raw)
                            } else {
                                let mut s = ScrubbedString::with_capacity(raw.len());
                                unescape_text_into(raw, version, &mut s)?;
                                is_only_xml_whitespace(s.as_str())
                            };
                            if !ws {
                                return Err(XmlSerializerError::new(
                                    XmlSerializerErrorKind::NilViolation,
                                    "Nilled element (xsi:nil='true') cannot contain non-whitespace text.",
                                ));
                            }
                            continue;
                        }
                        if node.text.is_empty() && !is_escaped {
                            if raw.len() > options.max_text_bytes {
                                return Err(XmlSerializerError::new(
                                    XmlSerializerErrorKind::LimitExceeded,
                                    "Element text exceeds max_text_bytes.",
                                ));
                            }
                            node.text = StrSlice::Borrowed(raw);
                        } else {
                            let mut combined = ScrubbedString::with_capacity(
                                node.text.as_str().len().saturating_add(raw.len()),
                            );
                            combined.push_str(node.text.as_str());
                            if is_escaped {
                                unescape_text_into(raw, version, &mut combined)?;
                            } else {
                                combined.push_str(raw);
                            }
                            if combined.len() > options.max_text_bytes {
                                return Err(XmlSerializerError::new(
                                    XmlSerializerErrorKind::LimitExceeded,
                                    "Element text exceeds max_text_bytes.",
                                ));
                            }
                            node.text = StrSlice::Owned(combined);
                        }
                    } else if !is_escaped && !is_only_xml_whitespace(raw) {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::XmlProcessing,
                            "Unexpected non-whitespace text outside root element.",
                        ));
                    }
                }
                XmlToken::CData { raw, is_escaped } => {
                    if let Some(&cur_idx) = stack.last()
                        && let Some(node) = nodes.get_mut(cur_idx)
                    {
                        if node.is_nil && options.strict_xsi_nil && !is_only_xml_whitespace(raw) {
                            return Err(XmlSerializerError::new(
                                XmlSerializerErrorKind::NilViolation,
                                "Nilled element (xsi:nil='true') cannot contain non-whitespace text.",
                            ));
                        }
                        if node.text.is_empty() && !is_escaped {
                            if raw.len() > options.max_text_bytes {
                                return Err(XmlSerializerError::new(
                                    XmlSerializerErrorKind::LimitExceeded,
                                    "Element text exceeds max_text_bytes.",
                                ));
                            }
                            node.text = StrSlice::Borrowed(raw);
                        } else {
                            let mut combined = ScrubbedString::with_capacity(
                                node.text.as_str().len().saturating_add(raw.len()),
                            );
                            combined.push_str(node.text.as_str());
                            if is_escaped {
                                normalize_eol_into(raw, version, &mut combined);
                            } else {
                                combined.push_str(raw);
                            }
                            if combined.len() > options.max_text_bytes {
                                return Err(XmlSerializerError::new(
                                    XmlSerializerErrorKind::LimitExceeded,
                                    "Element text exceeds max_text_bytes.",
                                ));
                            }
                            node.text = StrSlice::Owned(combined);
                        }
                    }
                }
                XmlToken::EndElement { .. } => {
                    let _ = stack.pop();
                }
                XmlToken::NamespaceDecl { .. } | XmlToken::Attribute { .. } => {}
            }
        }

        Ok(Self { nodes, root_idx })
    }
}

struct ArenaNodeDeserializer<'a, 'b> {
    arena: &'a SerdeNodeArena<'b>,
    node_idx: usize,
    sibling_count: usize,
    options: &'a XmlSerializerOptions,
}

impl<'a, 'b> ArenaNodeDeserializer<'a, 'b> {
    fn node(&self) -> Result<&'a ArenaNode<'b>, XmlSerializerError> {
        self.arena.nodes.get(self.node_idx).ok_or_else(|| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::XmlProcessing,
                "Internal XML arena index missing.",
            )
        })
    }

    fn reject_duplicate(&self) -> Result<(), XmlSerializerError> {
        if self.sibling_count > 1 && self.options.reject_duplicate_elements {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::DuplicateMember,
                "Duplicate XML element encountered for non-sequence field.",
            ));
        }
        Ok(())
    }

    fn scalar_str(&self) -> Result<&'a str, XmlSerializerError> {
        self.reject_duplicate()?;
        let n = self.node()?;
        if !n.children.is_empty() {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::InvalidScalar,
                "Expected scalar text, found child elements.",
            ));
        }
        Ok(n.text.as_str())
    }
}

impl<'de, 'a, 'b> de::Deserializer<'de> for ArenaNodeDeserializer<'a, 'b> {
    type Error = XmlSerializerError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.reject_duplicate()?;
        let n = self.node()?;
        if n.is_nil {
            return visitor.visit_unit();
        }
        if n.attrs.is_empty() && n.children.is_empty() {
            return visitor.visit_str(n.text.as_str());
        }
        self.deserialize_map(visitor)
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let v = parse_xsd_bool(self.scalar_str()?).map_err(|_| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::InvalidScalar,
                "Invalid xs:boolean lexical value.",
            )
        })?;
        visitor.visit_bool(v)
    }

    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i8(parse_int(self.scalar_str()?)?)
    }
    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i16(parse_int(self.scalar_str()?)?)
    }
    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i32(parse_int(self.scalar_str()?)?)
    }
    fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i64(parse_int(self.scalar_str()?)?)
    }
    fn deserialize_i128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i128(parse_int(self.scalar_str()?)?)
    }
    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u8(parse_int(self.scalar_str()?)?)
    }
    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u16(parse_int(self.scalar_str()?)?)
    }
    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u32(parse_int(self.scalar_str()?)?)
    }
    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u64(parse_int(self.scalar_str()?)?)
    }
    fn deserialize_u128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u128(parse_int(self.scalar_str()?)?)
    }

    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let v: f32 = self.scalar_str()?.parse().map_err(|_| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::InvalidScalar,
                "Invalid f32 lexical value.",
            )
        })?;
        if !v.is_finite() && !self.options.allow_non_finite_floats {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::NonFiniteFloat,
                "Non-finite floating-point value is disallowed.",
            ));
        }
        visitor.visit_f32(v)
    }

    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let v: f64 = self.scalar_str()?.parse().map_err(|_| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::InvalidScalar,
                "Invalid f64 lexical value.",
            )
        })?;
        if !v.is_finite() && !self.options.allow_non_finite_floats {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::NonFiniteFloat,
                "Non-finite floating-point value is disallowed.",
            ));
        }
        visitor.visit_f64(v)
    }

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let s = self.scalar_str()?;
        let mut chars = s.chars();
        let ch = chars.next().ok_or_else(|| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::InvalidScalar,
                "Expected single character.",
            )
        })?;
        if chars.next().is_some() {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::InvalidScalar,
                "Expected single character.",
            ));
        }
        visitor.visit_char(ch)
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_str(self.scalar_str()?)
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_string(self.scalar_str()?.to_owned())
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let decoded = decode_xsd_base64(self.scalar_str()?, self.options.max_decoded_binary_bytes)?;
        visitor.visit_bytes(decoded.as_slice())
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let decoded = decode_xsd_base64(self.scalar_str()?, self.options.max_decoded_binary_bytes)?;
        visitor.visit_byte_buf(decoded.as_slice().to_vec())
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.reject_duplicate()?;
        if self.node()?.is_nil {
            visitor.visit_none()
        } else {
            visitor.visit_some(self)
        }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.reject_duplicate()?;
        visitor.visit_unit()
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_unit(visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.reject_duplicate()?;
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_seq(SingleNodeSeqAccess {
            arena: self.arena,
            indices: vec![self.node_idx],
            pos: 0,
            options: self.options,
        })
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.reject_duplicate()?;
        let n = self.node()?;
        let mut entries: Vec<MapEntry<'a>> = Vec::with_capacity(
            n.attrs
                .len()
                .saturating_add(n.children.len())
                .saturating_add(1),
        );
        for (k, v) in &n.attrs {
            entries.push(MapEntry::Attr(k, v.as_str()));
        }
        if !n.text.is_empty() && !is_only_xml_whitespace(n.text.as_str()) {
            entries.push(MapEntry::Text(n.text.as_str()));
        }
        let mut index_by_name: HashMap<&'a str, usize> = HashMap::new();
        let mut grouped: Vec<(&'a str, Vec<usize>)> = Vec::new();
        for &child_idx in &n.children {
            if let Some(child) = self.arena.nodes.get(child_idx) {
                if let Some(&pos) = index_by_name.get(child.name) {
                    if let Some((_, list)) = grouped.get_mut(pos) {
                        list.push(child_idx);
                    }
                } else {
                    let pos = grouped.len();
                    index_by_name.insert(child.name, pos);
                    grouped.push((child.name, vec![child_idx]));
                }
            }
        }
        for (name, idxs) in grouped {
            if idxs.len() > self.options.max_collection_items {
                return Err(XmlSerializerError::new(
                    XmlSerializerErrorKind::LimitExceeded,
                    "XML sibling collection exceeds max_collection_items.",
                ));
            }
            entries.push(MapEntry::Elements(name, idxs));
        }
        visitor.visit_map(ArenaMapAccess {
            arena: self.arena,
            entries,
            pos: 0,
            current: None,
            options: self.options,
        })
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_map(visitor)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.reject_duplicate()?;
        let n = self.node()?;
        if n.children.is_empty() {
            visitor.visit_enum(UnitEnumAccess {
                variant: n.text.as_str(),
            })
        } else if n.children.len() == 1 {
            let child_idx = *n.children.first().ok_or_else(|| {
                XmlSerializerError::new(
                    XmlSerializerErrorKind::InvalidEnumVariant,
                    "Missing enum child.",
                )
            })?;
            let child_name = self
                .arena
                .nodes
                .get(child_idx)
                .map(|c| c.name)
                .unwrap_or("");
            visitor.visit_enum(ElementEnumAccess {
                arena: self.arena,
                variant: child_name,
                child_idx,
                options: self.options,
            })
        } else {
            Err(XmlSerializerError::new(
                XmlSerializerErrorKind::DuplicateMember,
                "Expected exactly one variant element inside XML enum.",
            ))
        }
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_str(visitor)
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.options.unmapped_member_handling == XmlUnmappedMemberHandling::Disallow {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::UnexpectedElement,
                "Unexpected unmapped XML element.",
            ));
        }
        visitor.visit_unit()
    }
}

enum MapEntry<'a> {
    Attr(&'a str, &'a str),
    Text(&'a str),
    Elements(&'a str, Vec<usize>),
}

struct ArenaMapAccess<'a, 'b> {
    arena: &'a SerdeNodeArena<'b>,
    entries: Vec<MapEntry<'a>>,
    pos: usize,
    current: Option<MapEntry<'a>>,
    options: &'a XmlSerializerOptions,
}

impl<'de, 'a, 'b> MapAccess<'de> for ArenaMapAccess<'a, 'b> {
    type Error = XmlSerializerError;

    fn next_key_seed<K: de::DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        if self.pos >= self.entries.len() {
            return Ok(None);
        }
        let entry = match self.entries.get(self.pos) {
            Some(MapEntry::Attr(k, v)) => MapEntry::Attr(k, v),
            Some(MapEntry::Text(t)) => MapEntry::Text(t),
            Some(MapEntry::Elements(k, list)) => MapEntry::Elements(k, list.clone()),
            None => return Ok(None),
        };
        self.pos = self.pos.saturating_add(1);
        let mut stack_key = StackFmtBuf::<128>::new();
        let owned_key: String;
        let is_attr = matches!(entry, MapEntry::Attr(_, _));
        let key_str: &str = match &entry {
            MapEntry::Attr(k, _) => {
                if k.len() < 127 {
                    let _ = stack_key.push_bytes(b"@");
                    let _ = stack_key.push_bytes(k.as_bytes());
                    stack_key.as_str()
                } else {
                    owned_key = format!("@{k}");
                    owned_key.as_str()
                }
            }
            MapEntry::Text(_) => "$text",
            MapEntry::Elements(k, _) => k,
        };
        self.current = Some(entry);
        seed.deserialize(ScalarStrDeserializer {
            value: key_str,
            is_attr,
            options: self.options,
        })
        .map(Some)
    }

    fn next_value_seed<V: de::DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        let entry = self.current.take().ok_or_else(|| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::XmlProcessing,
                "next_value_seed called without next_key_seed.",
            )
        })?;
        match entry {
            MapEntry::Attr(_, val) => seed.deserialize(ScalarStrDeserializer {
                value: val,
                is_attr: true,
                options: self.options,
            }),
            MapEntry::Text(val) => seed.deserialize(ScalarStrDeserializer {
                value: val,
                is_attr: false,
                options: self.options,
            }),
            MapEntry::Elements(_, idxs) => {
                if idxs.len() == 1 {
                    let node_idx = idxs.first().copied().unwrap_or(0);
                    seed.deserialize(ArenaNodeDeserializer {
                        arena: self.arena,
                        node_idx,
                        sibling_count: 1,
                        options: self.options,
                    })
                } else {
                    seed.deserialize(MultiElementDeserializer {
                        arena: self.arena,
                        indices: idxs,
                        options: self.options,
                    })
                }
            }
        }
    }
}

struct MultiElementDeserializer<'a, 'b> {
    arena: &'a SerdeNodeArena<'b>,
    indices: Vec<usize>,
    options: &'a XmlSerializerOptions,
}

impl<'de, 'a, 'b> de::Deserializer<'de> for MultiElementDeserializer<'a, 'b> {
    type Error = XmlSerializerError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }
    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_seq(SingleNodeSeqAccess {
            arena: self.arena,
            indices: self.indices,
            pos: 0,
            options: self.options,
        })
    }
    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.options.unmapped_member_handling == XmlUnmappedMemberHandling::Disallow {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::UnexpectedElement,
                "Unexpected unmapped XML element.",
            ));
        }
        visitor.visit_unit()
    }
    fn deserialize_bool<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_i8<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_i16<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_i32<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_i64<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_i128<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_u8<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_u16<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_u32<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_u64<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_u128<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_f32<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_f64<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_char<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_str<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_string<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_bytes<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_byte_buf<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_option<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_unit<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: V,
    ) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: V,
    ) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        _: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }
    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        self.deserialize_seq(visitor)
    }
    fn deserialize_map<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        _: V,
    ) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        _: V,
    ) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
    fn deserialize_identifier<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Self::Error> {
        Err(self.dup())
    }
}

impl MultiElementDeserializer<'_, '_> {
    fn dup(&self) -> XmlSerializerError {
        XmlSerializerError::new(
            XmlSerializerErrorKind::DuplicateMember,
            "Duplicate XML element encountered for non-sequence field.",
        )
    }
}

struct SingleNodeSeqAccess<'a, 'b> {
    arena: &'a SerdeNodeArena<'b>,
    indices: Vec<usize>,
    pos: usize,
    options: &'a XmlSerializerOptions,
}

impl<'de, 'a, 'b> SeqAccess<'de> for SingleNodeSeqAccess<'a, 'b> {
    type Error = XmlSerializerError;

    fn next_element_seed<T: de::DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Self::Error> {
        let Some(&idx) = self.indices.get(self.pos) else {
            return Ok(None);
        };
        self.pos = self.pos.saturating_add(1);
        seed.deserialize(ArenaNodeDeserializer {
            arena: self.arena,
            node_idx: idx,
            sibling_count: 1,
            options: self.options,
        })
        .map(Some)
    }
}

struct ScalarStrDeserializer<'a> {
    value: &'a str,
    is_attr: bool,
    options: &'a XmlSerializerOptions,
}

impl<'de, 'a> de::Deserializer<'de> for ScalarStrDeserializer<'a> {
    type Error = XmlSerializerError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_str(self.value)
    }
    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let v = parse_xsd_bool(self.value).map_err(|_| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::InvalidScalar,
                "Invalid xs:boolean lexical value.",
            )
        })?;
        visitor.visit_bool(v)
    }
    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i8(parse_int(self.value)?)
    }
    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i16(parse_int(self.value)?)
    }
    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i32(parse_int(self.value)?)
    }
    fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i64(parse_int(self.value)?)
    }
    fn deserialize_i128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_i128(parse_int(self.value)?)
    }
    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u8(parse_int(self.value)?)
    }
    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u16(parse_int(self.value)?)
    }
    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u32(parse_int(self.value)?)
    }
    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u64(parse_int(self.value)?)
    }
    fn deserialize_u128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_u128(parse_int(self.value)?)
    }
    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let v: f32 = self.value.parse().map_err(|_| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::InvalidScalar,
                "Invalid f32 lexical value.",
            )
        })?;
        if !v.is_finite() && !self.options.allow_non_finite_floats {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::NonFiniteFloat,
                "Non-finite floating-point value is disallowed.",
            ));
        }
        visitor.visit_f32(v)
    }
    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let v: f64 = self.value.parse().map_err(|_| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::InvalidScalar,
                "Invalid f64 lexical value.",
            )
        })?;
        if !v.is_finite() && !self.options.allow_non_finite_floats {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::NonFiniteFloat,
                "Non-finite floating-point value is disallowed.",
            ));
        }
        visitor.visit_f64(v)
    }
    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let mut chars = self.value.chars();
        let ch = chars.next().ok_or_else(|| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::InvalidScalar,
                "Expected single character.",
            )
        })?;
        if chars.next().is_some() {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::InvalidScalar,
                "Expected single character.",
            ));
        }
        visitor.visit_char(ch)
    }
    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let decoded = decode_xsd_base64(self.value, self.options.max_decoded_binary_bytes)?;
        visitor.visit_bytes(decoded.as_slice())
    }
    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        let decoded = decode_xsd_base64(self.value, self.options.max_decoded_binary_bytes)?;
        visitor.visit_byte_buf(decoded.as_slice().to_vec())
    }
    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        visitor.visit_some(self)
    }
    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        visitor.visit_enum(UnitEnumAccess {
            variant: self.value,
        })
    }
    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        if self.options.unmapped_member_handling == XmlUnmappedMemberHandling::Disallow {
            let kind = if self.is_attr {
                XmlSerializerErrorKind::UnexpectedAttribute
            } else {
                XmlSerializerErrorKind::UnexpectedElement
            };
            return Err(XmlSerializerError::new(
                kind,
                "Unexpected unmapped XML attribute or text.",
            ));
        }
        visitor.visit_unit()
    }
    serde::forward_to_deserialize_any! {
        str string unit unit_struct newtype_struct seq tuple tuple_struct map struct identifier
    }
}

struct UnitEnumAccess<'a> {
    variant: &'a str,
}

impl<'de, 'a> de::EnumAccess<'de> for UnitEnumAccess<'a> {
    type Error = XmlSerializerError;
    type Variant = Self;
    fn variant_seed<V: de::DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        let val = seed.deserialize(ScalarStrDeserializer {
            value: self.variant,
            is_attr: false,
            options: &XmlSerializerOptions::default(),
        })?;
        Ok((val, self))
    }
}

impl<'de, 'a> VariantAccess<'de> for UnitEnumAccess<'a> {
    type Error = XmlSerializerError;
    fn unit_variant(self) -> Result<(), Self::Error> {
        Ok(())
    }
    fn newtype_variant_seed<T: de::DeserializeSeed<'de>>(
        self,
        _seed: T,
    ) -> Result<T::Value, Self::Error> {
        Err(XmlSerializerError::new(
            XmlSerializerErrorKind::InvalidEnumVariant,
            "Expected unit enum variant.",
        ))
    }
    fn tuple_variant<V: Visitor<'de>>(
        self,
        _len: usize,
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(XmlSerializerError::new(
            XmlSerializerErrorKind::InvalidEnumVariant,
            "Expected unit enum variant.",
        ))
    }
    fn struct_variant<V: Visitor<'de>>(
        self,
        _fields: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Self::Error> {
        Err(XmlSerializerError::new(
            XmlSerializerErrorKind::InvalidEnumVariant,
            "Expected unit enum variant.",
        ))
    }
}

struct ElementEnumAccess<'a, 'b> {
    arena: &'a SerdeNodeArena<'b>,
    variant: &'a str,
    child_idx: usize,
    options: &'a XmlSerializerOptions,
}

impl<'de, 'a, 'b> de::EnumAccess<'de> for ElementEnumAccess<'a, 'b> {
    type Error = XmlSerializerError;
    type Variant = Self;
    fn variant_seed<V: de::DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), Self::Error> {
        let val = seed.deserialize(ScalarStrDeserializer {
            value: self.variant,
            is_attr: false,
            options: self.options,
        })?;
        Ok((val, self))
    }
}

impl<'de, 'a, 'b> VariantAccess<'de> for ElementEnumAccess<'a, 'b> {
    type Error = XmlSerializerError;
    fn unit_variant(self) -> Result<(), Self::Error> {
        Ok(())
    }
    fn newtype_variant_seed<T: de::DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<T::Value, Self::Error> {
        seed.deserialize(ArenaNodeDeserializer {
            arena: self.arena,
            node_idx: self.child_idx,
            sibling_count: 1,
            options: self.options,
        })
    }
    fn tuple_variant<V: Visitor<'de>>(
        self,
        _len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        let child_ids = self
            .arena
            .nodes
            .get(self.child_idx)
            .map(|c| c.children.clone())
            .unwrap_or_default();
        visitor.visit_seq(SingleNodeSeqAccess {
            arena: self.arena,
            indices: child_ids,
            pos: 0,
            options: self.options,
        })
    }
    fn struct_variant<V: Visitor<'de>>(
        self,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error> {
        ArenaNodeDeserializer {
            arena: self.arena,
            node_idx: self.child_idx,
            sibling_count: 1,
            options: self.options,
        }
        .deserialize_map(visitor)
    }
}

fn parse_int<T: std::str::FromStr>(s: &str) -> Result<T, XmlSerializerError> {
    s.parse::<T>().map_err(|_| {
        XmlSerializerError::new(
            XmlSerializerErrorKind::InvalidScalar,
            "Invalid integer lexical value.",
        )
    })
}
