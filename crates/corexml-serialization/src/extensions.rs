//! Advanced bounded XML serialization contracts: DataContract-style `z:Id`/`z:Ref` object
//! references, choice contracts, wildcard catch-alls (`XmlAnyElement`/`XmlAnyAttribute`),
//! namespace declaration bags (`XmlNamespaceBag`), and custom streaming hooks
//! (`XmlCustomSerializable`).

use std::ops::Deref;
use std::sync::Arc;

use corexml_core::ScrubbedString;

use crate::error::{XmlSerializerError, XmlSerializerErrorKind};
use crate::fast_reader::FastXmlReader;
use crate::fast_writer::FastXmlWriter;
use crate::session::{StartTagInfo, XmlReadSession, XmlWriteSession, scrubbed_string};
use crate::traits::{XmlDeserialize, XmlSerialize};

/// Microsoft DataContract Serialization namespace URI used for `z:Id` and `z:Ref`.
pub const SERIALIZATION_NS_URI: &str = "http://schemas.microsoft.com/2003/10/Serialization/";

/// Outcome of looking up or registering a pointer identity during `preserve_references` writing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefLookup {
    /// First time this object pointer was seen; emit `z:Id="{id}"` and full content.
    FirstVisit(String),
    /// Previously serialized object pointer; emit self-closing `z:Ref="{id}"`.
    AlreadySeen(String),
}

/// Single namespace declaration (`xmlns` or `xmlns:prefix`) captured or emitted in a bag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlNamespaceEntry {
    /// Declared prefix (`None` for the default namespace `xmlns`).
    pub prefix: Option<String>,
    /// Declared namespace URI stored in a zero-on-drop [`ScrubbedString`].
    pub uri: ScrubbedString,
}

impl XmlNamespaceEntry {
    /// Creates a new [`XmlNamespaceEntry`].
    #[must_use]
    pub fn new(prefix: Option<&str>, uri: &str) -> Self {
        Self {
            prefix: prefix.filter(|p| !p.is_empty()).map(str::to_owned),
            uri: scrubbed_string(uri),
        }
    }
}

/// Ordered bag of XML namespace declarations (`XmlNamespaceDeclarations` equivalent).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XmlNamespaceBag {
    declarations: Vec<XmlNamespaceEntry>,
}

impl XmlNamespaceBag {
    /// Creates an empty [`XmlNamespaceBag`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or replaces the namespace URI bound to `prefix` (`None` = default namespace).
    pub fn insert(&mut self, prefix: Option<&str>, uri: &str) {
        let norm_prefix = prefix.filter(|p| !p.is_empty());
        if let Some(existing) = self
            .declarations
            .iter_mut()
            .find(|d| d.prefix.as_deref() == norm_prefix)
        {
            existing.uri = scrubbed_string(uri);
        } else {
            self.declarations
                .push(XmlNamespaceEntry::new(norm_prefix, uri));
        }
    }

    /// Returns the namespace URI bound to `prefix`, if present.
    #[must_use]
    pub fn get(&self, prefix: Option<&str>) -> Option<&str> {
        let norm_prefix = prefix.filter(|p| !p.is_empty());
        self.declarations
            .iter()
            .find(|d| d.prefix.as_deref() == norm_prefix)
            .map(|d| d.uri.as_str())
    }

    /// Iterates over all declarations in insertion order.
    pub fn iter(&self) -> std::slice::Iter<'_, XmlNamespaceEntry> {
        self.declarations.iter()
    }

    /// Returns the number of declarations in this bag.
    #[must_use]
    pub fn len(&self) -> usize {
        self.declarations.len()
    }

    /// Returns `true` if this bag contains no declarations.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.declarations.is_empty()
    }

    /// Consumes the bag and returns its declarations.
    #[must_use]
    pub fn into_vec(self) -> Vec<XmlNamespaceEntry> {
        self.declarations
    }
}

/// Owned wildcard XML attribute captured by `#[xml(any_attr)]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlAnyAttribute {
    /// Optional namespace prefix.
    pub prefix: Option<String>,
    /// Attribute local name.
    pub local_name: String,
    /// Optional resolved namespace URI.
    pub namespace_uri: Option<String>,
    /// Attribute value held in a zero-on-drop [`ScrubbedString`].
    pub value: ScrubbedString,
}

impl XmlAnyAttribute {
    /// Creates a new [`XmlAnyAttribute`].
    #[must_use]
    pub fn new(
        prefix: Option<&str>,
        local_name: impl Into<String>,
        namespace_uri: Option<&str>,
        value: &str,
    ) -> Self {
        Self {
            prefix: prefix.filter(|p| !p.is_empty()).map(str::to_owned),
            local_name: local_name.into(),
            namespace_uri: namespace_uri.filter(|u| !u.is_empty()).map(str::to_owned),
            value: scrubbed_string(value),
        }
    }
}

/// Child node inside a wildcard [`XmlAnyElement`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlAnyNode {
    /// Nested element.
    Element(XmlAnyElement),
    /// Text character data.
    Text(ScrubbedString),
}

/// Owned wildcard XML element captured by `#[xml(any_element)]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlAnyElement {
    /// Optional namespace prefix.
    pub prefix: Option<String>,
    /// Element local name.
    pub local_name: String,
    /// Optional resolved namespace URI.
    pub namespace_uri: Option<String>,
    /// Namespace declarations declared on this element.
    pub namespaces: Vec<XmlNamespaceEntry>,
    /// Non-`xmlns` attributes on this element.
    pub attributes: Vec<XmlAnyAttribute>,
    /// Ordered child elements and text nodes.
    pub children: Vec<XmlAnyNode>,
}

impl XmlAnyElement {
    /// Creates a new empty unqualified [`XmlAnyElement`].
    #[must_use]
    pub fn new(local_name: impl Into<String>) -> Self {
        Self {
            prefix: None,
            local_name: local_name.into(),
            namespace_uri: None,
            namespaces: Vec::new(),
            attributes: Vec::new(),
            children: Vec::new(),
        }
    }
}

/// Reference-counted XML object handle supporting DataContract-style `z:Id` / `z:Ref` object
/// graph preservation when [`crate::XmlSerializerOptions::preserve_references`] is enabled.
#[derive(Debug)]
pub struct XmlRef<T>(Arc<T>);

impl<T> XmlRef<T> {
    /// Wraps `value` in a new [`XmlRef`].
    #[must_use]
    pub fn new(value: T) -> Self {
        Self(Arc::new(value))
    }

    /// Wraps an existing [`Arc<T>`] in an [`XmlRef`].
    #[must_use]
    pub fn from_arc(arc: Arc<T>) -> Self {
        Self(arc)
    }

    /// Unwraps the inner [`Arc<T>`].
    #[must_use]
    pub fn into_arc(self) -> Arc<T> {
        self.0
    }

    /// Returns `true` if `self` and `other` point to the exact same shared allocation.
    #[must_use]
    pub fn ptr_eq(this: &Self, other: &Self) -> bool {
        Arc::ptr_eq(&this.0, &other.0)
    }
}

impl<T> Clone for XmlRef<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T: PartialEq> PartialEq for XmlRef<T> {
    fn eq(&self, other: &Self) -> bool {
        *self.0 == *other.0
    }
}

impl<T: Eq> Eq for XmlRef<T> {}

impl<T> Deref for XmlRef<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> AsRef<T> for XmlRef<T> {
    fn as_ref(&self) -> &T {
        &self.0
    }
}

impl<T> From<T> for XmlRef<T> {
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

impl<T> From<Arc<T>> for XmlRef<T> {
    fn from(arc: Arc<T>) -> Self {
        Self::from_arc(arc)
    }
}

impl<T: XmlSerialize> XmlSerialize for XmlRef<T> {
    fn xml_root_name() -> Option<&'static str> {
        T::xml_root_name()
    }

    fn xml_namespace() -> Option<&'static str> {
        T::xml_namespace()
    }

    fn xml_prefix() -> Option<&'static str> {
        T::xml_prefix()
    }

    fn xml_size_hint(&self) -> usize {
        self.0.xml_size_hint()
    }

    fn serialize_xml_content(
        &self,
        writer: &mut XmlWriteSession,
    ) -> Result<(), XmlSerializerError> {
        self.0.serialize_xml_content(writer)
    }

    fn serialize_xml_element(
        &self,
        writer: &mut XmlWriteSession,
        name: &str,
        namespace: Option<&str>,
        prefix: Option<&str>,
    ) -> Result<(), XmlSerializerError> {
        if !writer.options().preserve_references {
            return self
                .0
                .serialize_xml_element(writer, name, namespace, prefix);
        }
        let ptr_key = Arc::as_ptr(&self.0) as usize;
        match writer.register_or_lookup_ref(ptr_key)? {
            RefLookup::FirstVisit(id) => {
                writer.write_start_element_ns(prefix, name, namespace)?;
                writer.write_attribute_ns(Some("z"), "Id", Some(SERIALIZATION_NS_URI), &id)?;
                self.0.serialize_xml_content(writer)?;
                writer.write_end_element()
            }
            RefLookup::AlreadySeen(id) => {
                writer.write_start_element_ns(prefix, name, namespace)?;
                writer.write_attribute_ns(Some("z"), "Ref", Some(SERIALIZATION_NS_URI), &id)?;
                writer.write_end_element()
            }
        }
    }

    #[inline]
    fn serialize_xml_fast<'a>(
        &self,
        writer: &mut FastXmlWriter<'a>,
        name: &str,
        namespace: Option<&'a str>,
        prefix: Option<&str>,
    ) -> Result<bool, XmlSerializerError> {
        if writer.options().preserve_references {
            return Ok(false);
        }
        self.0.serialize_xml_fast(writer, name, namespace, prefix)
    }
}

impl<T: XmlDeserialize + 'static> XmlDeserialize for XmlRef<T> {
    fn xml_root_name() -> Option<&'static str> {
        T::xml_root_name()
    }

    fn xml_namespace() -> Option<&'static str> {
        T::xml_namespace()
    }

    fn deserialize_xml_element(
        session: &mut XmlReadSession<'_>,
        start: &StartTagInfo,
    ) -> Result<Self, XmlSerializerError> {
        if !session.options().preserve_references {
            return T::deserialize_xml_element(session, start).map(XmlRef::new);
        }

        let mut z_id: Option<&str> = None;
        let mut z_ref: Option<&str> = None;
        for attr in &start.attributes {
            if attr.namespace_uri.as_deref() == Some(SERIALIZATION_NS_URI) {
                if attr.local_name == "Id" {
                    if z_id.is_some() {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::ReferenceError,
                            "Duplicate z:Id attribute on element.",
                        ));
                    }
                    z_id = Some(attr.value.as_str());
                } else if attr.local_name == "Ref" {
                    if z_ref.is_some() {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::ReferenceError,
                            "Duplicate z:Ref attribute on element.",
                        ));
                    }
                    z_ref = Some(attr.value.as_str());
                }
            }
        }

        if z_id.is_some() && z_ref.is_some() {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::ReferenceError,
                "Element cannot specify both z:Id and z:Ref.",
            ));
        }

        if let Some(ref_id) = z_ref {
            session.verify_ref_empty()?;
            let arc = session.resolve_ref::<T>(ref_id)?;
            return Ok(XmlRef::from_arc(arc));
        }

        let val = T::deserialize_xml_element(session, start)?;
        let arc = Arc::new(val);
        if let Some(id) = z_id {
            session.store_ref(id, Arc::clone(&arc))?;
        }
        Ok(XmlRef::from_arc(arc))
    }

    #[inline]
    fn deserialize_xml_fast<'a>(
        reader: &mut FastXmlReader<'a>,
        expected_root: Option<&str>,
        expected_ns: Option<&str>,
    ) -> Result<Option<Self>, XmlSerializerError> {
        if reader.options().preserve_references {
            return Ok(None);
        }
        match T::deserialize_xml_fast(reader, expected_root, expected_ns)? {
            Some(v) => Ok(Some(XmlRef::new(v))),
            None => Ok(None),
        }
    }

    #[inline]
    fn deserialize_xml_fast_body<'a>(
        reader: &mut FastXmlReader<'a>,
        tag_name: &str,
        is_empty: bool,
        is_nil: bool,
        default_ns: Option<&'a str>,
        xsi_bound: bool,
    ) -> Result<Option<Self>, XmlSerializerError> {
        if reader.options().preserve_references {
            return Ok(None);
        }
        match T::deserialize_xml_fast_body(
            reader, tag_name, is_empty, is_nil, default_ns, xsi_bound,
        )? {
            Some(v) => Ok(Some(XmlRef::new(v))),
            None => Ok(None),
        }
    }
}

/// Serializer trait for heterogeneous XML choice enums (`#[xml(choice)]`).
pub trait XmlChoiceSerialize {
    /// Emits this choice variant's element directly into `writer` without an extra wrapper tag.
    fn serialize_xml_choice(&self, writer: &mut XmlWriteSession) -> Result<(), XmlSerializerError>;
}

/// Deserializer trait for heterogeneous XML choice enums (`#[xml(choice)]`).
pub trait XmlChoiceDeserialize: Sized {
    /// Returns `true` if `(local_name, namespace_uri)` matches any variant of this choice enum.
    fn matches_choice_element(local_name: &str, namespace_uri: Option<&str>) -> bool;

    /// Deserializes the matched choice element described by `start` from `session`.
    fn deserialize_xml_choice(
        session: &mut XmlReadSession<'_>,
        start: &StartTagInfo,
    ) -> Result<Self, XmlSerializerError>;
}

/// Custom streaming XML serialization hook (`IXmlSerializable` equivalent) operating directly over
/// quota-enforced [`XmlWriteSession`] and [`XmlReadSession`].
pub trait XmlCustomSerializable: Sized {
    /// Default root element local name when used via [`CustomXml<Self>`].
    fn xml_root_name() -> Option<&'static str> {
        None
    }

    /// Default root element namespace URI when used via [`CustomXml<Self>`].
    fn xml_namespace() -> Option<&'static str> {
        None
    }

    /// Default root element namespace prefix when used via [`CustomXml<Self>`].
    fn xml_prefix() -> Option<&'static str> {
        None
    }

    /// Writes custom attributes and body content inside the already-opened XML element.
    fn write_xml_custom(&self, writer: &mut XmlWriteSession) -> Result<(), XmlSerializerError>;

    /// Reads custom attributes and body content until the matching end element is consumed.
    fn read_xml_custom(
        session: &mut XmlReadSession<'_>,
        start: &StartTagInfo,
    ) -> Result<Self, XmlSerializerError>;
}

/// Adapter exposing any [`XmlCustomSerializable`] type as [`XmlSerialize`] + [`XmlDeserialize`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CustomXml<T>(pub T);

impl<T: XmlCustomSerializable> XmlSerialize for CustomXml<T> {
    fn xml_root_name() -> Option<&'static str> {
        T::xml_root_name()
    }

    fn xml_namespace() -> Option<&'static str> {
        T::xml_namespace()
    }

    fn xml_prefix() -> Option<&'static str> {
        T::xml_prefix()
    }

    fn serialize_xml_content(
        &self,
        writer: &mut XmlWriteSession,
    ) -> Result<(), XmlSerializerError> {
        self.0.write_xml_custom(writer)
    }
}

impl<T: XmlCustomSerializable> XmlDeserialize for CustomXml<T> {
    fn xml_root_name() -> Option<&'static str> {
        T::xml_root_name()
    }

    fn xml_namespace() -> Option<&'static str> {
        T::xml_namespace()
    }

    fn deserialize_xml_element(
        session: &mut XmlReadSession<'_>,
        start: &StartTagInfo,
    ) -> Result<Self, XmlSerializerError> {
        if start.is_nil {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::NilViolation,
                "xsi:nil='true' is not permitted on non-nillable custom XML element.",
            ));
        }
        T::read_xml_custom(session, start).map(CustomXml)
    }
}
