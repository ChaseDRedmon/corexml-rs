//! Zero-reflection XML serialization traits, built-in scalar/container impls, Tier-1 fast paths,
//! and top-level helpers.

use corexml_core::scan::{parse_i32_str, parse_i64_str, parse_u32_str, parse_u64_str};
use corexml_core::{
    ScrubbedBuf, ScrubbedString, Utf8TokenReader, Utf8XmlWriter, XsdDateTime, XsdDuration,
    decode_xsd_base64, encode_xsd_base64, parse_xsd_bool, parse_xsd_datetime, parse_xsd_duration,
};

use crate::error::{XmlSerializerError, XmlSerializerErrorKind};
use crate::fast_reader::FastXmlReader;
use crate::fast_writer::FastXmlWriter;
use crate::options::XmlSerializerOptions;
use crate::session::{StartTagInfo, XmlReadSession, XmlWriteSession, scrubbed_string};

/// Scalar value encodable as an XML attribute value or element text.
pub trait XmlScalarSerialize {
    /// Formats this scalar into a zero-on-drop [`ScrubbedString`].
    fn to_xml_scalar(
        &self,
        options: &XmlSerializerOptions,
    ) -> Result<ScrubbedString, XmlSerializerError>;

    /// Writes this scalar directly as escaped XML element text into a Tier-1 [`FastXmlWriter`].
    #[inline]
    fn write_xml_scalar_text(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        let s = self.to_xml_scalar(writer.options())?;
        writer.write_text_str(s.as_str())
    }

    /// Writes this scalar directly as an escaped XML attribute value into a Tier-1 [`FastXmlWriter`].
    #[inline]
    fn write_xml_scalar_attr(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        let s = self.to_xml_scalar(writer.options())?;
        writer.write_attr_str(s.as_str())
    }
}

/// Scalar value decodable from an XML attribute value or element text.
pub trait XmlScalarDeserialize: Sized {
    /// Parses this scalar from a normalized XML lexical string.
    fn from_xml_scalar(
        value: &str,
        options: &XmlSerializerOptions,
    ) -> Result<Self, XmlSerializerError>;

    /// Reads and decodes a scalar element directly from a Tier-1 [`FastXmlReader`].
    ///
    /// Returns `Ok(None)` when the reader declines to Tier 2.
    #[inline]
    fn read_fast_element(
        reader: &mut FastXmlReader<'_>,
        close_tag: &str,
        is_empty: bool,
    ) -> Result<Option<Self>, XmlSerializerError> {
        let opts = reader.options();
        let Some(text) = reader.read_scalar_text_and_close(close_tag, is_empty)? else {
            return Ok(None);
        };
        Self::from_xml_scalar(text, opts).map(Some)
    }

    /// Reads and decodes a scalar element directly from a Tier-2 [`XmlReadSession`], borrowing
    /// single-chunk unescaped text without heap allocation.
    #[inline]
    fn read_session_element(session: &mut XmlReadSession<'_>) -> Result<Self, XmlSerializerError> {
        session.parse_text_to_end(Self::from_xml_scalar)
    }
}

/// Typed zero-reflection XML serializer.
pub trait XmlSerialize {
    /// Default root element local name when serializing as a top-level document.
    fn xml_root_name() -> Option<&'static str> {
        None
    }

    /// Default element namespace URI when serializing as a top-level document.
    fn xml_namespace() -> Option<&'static str> {
        None
    }

    /// Default element namespace prefix when serializing as a top-level document.
    fn xml_prefix() -> Option<&'static str> {
        None
    }

    /// Estimated UTF-8 byte length for pre-allocating the output buffer.
    fn xml_size_hint(&self) -> usize {
        128
    }

    /// Writes attributes and body content inside an already-opened element.
    fn serialize_xml_content(&self, writer: &mut XmlWriteSession)
    -> Result<(), XmlSerializerError>;

    /// Opens `name`, writes content via [`Self::serialize_xml_content`], and closes the element.
    fn serialize_xml_element(
        &self,
        writer: &mut XmlWriteSession,
        name: &str,
        namespace: Option<&str>,
        prefix: Option<&str>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_start_element_ns(prefix, name, namespace)?;
        self.serialize_xml_content(writer)?;
        writer.write_end_element()
    }

    /// Tier-1 direct fast-path serializer bypassing [`XmlWriteSession`] state tracking.
    ///
    /// Returns `Ok(false)` to fall back cleanly to Tier 2 [`XmlWriteSession`].
    #[inline]
    fn serialize_xml_fast<'a>(
        &self,
        _writer: &mut FastXmlWriter<'a>,
        _name: &str,
        _namespace: Option<&'a str>,
        _prefix: Option<&str>,
    ) -> Result<bool, XmlSerializerError> {
        Ok(false)
    }
}

/// Typed zero-reflection XML deserializer.
pub trait XmlDeserialize: Sized {
    /// Default root element local name expected when deserializing a top-level document.
    fn xml_root_name() -> Option<&'static str> {
        None
    }

    /// Default element namespace URI expected when deserializing a top-level document.
    fn xml_namespace() -> Option<&'static str> {
        None
    }

    /// Decodes `Self` from the already-opened element described by `start`.
    fn deserialize_xml_element(
        session: &mut XmlReadSession<'_>,
        start: &StartTagInfo,
    ) -> Result<Self, XmlSerializerError>;

    /// Tier-1 direct fast-path document deserializer.
    ///
    /// Returns `Ok(None)` to fall back cleanly to Tier 2 [`XmlReadSession`].
    #[inline]
    fn deserialize_xml_fast<'a>(
        _reader: &mut FastXmlReader<'a>,
        _expected_root: Option<&str>,
        _expected_ns: Option<&str>,
    ) -> Result<Option<Self>, XmlSerializerError> {
        Ok(None)
    }

    /// Tier-1 direct fast-path element-body deserializer called after `read_start_tag`.
    ///
    /// Returns `Ok(None)` to fall back cleanly to Tier 2 [`XmlReadSession`].
    #[inline]
    fn deserialize_xml_fast_body<'a>(
        _reader: &mut FastXmlReader<'a>,
        _tag_name: &str,
        _is_empty: bool,
        _is_nil: bool,
        _default_ns: Option<&'a str>,
        _xsi_bound: bool,
    ) -> Result<Option<Self>, XmlSerializerError> {
        Ok(None)
    }

    /// Tier-2 zero-allocation borrowed document deserializer over [`XmlReadSession`].
    ///
    /// Returns `Ok(None)` to fall back to `read_root_start` + `deserialize_xml_element`.
    #[inline]
    fn deserialize_xml_session_root(
        _session: &mut XmlReadSession<'_>,
        _expected_root: Option<&str>,
        _expected_ns: Option<&str>,
    ) -> Result<Option<Self>, XmlSerializerError> {
        Ok(None)
    }

    /// Tier-2 zero-allocation borrowed element-body deserializer called after reading a
    /// [`crate::SessionStartHeader`] onto `session`.
    ///
    /// Returns `Ok(None)` to fall back to `materialize_current_start_tag` +
    /// `deserialize_xml_element`.
    #[inline]
    fn deserialize_xml_session_body(
        _session: &mut XmlReadSession<'_>,
        _is_nil: bool,
    ) -> Result<Option<Self>, XmlSerializerError> {
        Ok(None)
    }
}

/// Serializes `value` into a zero-on-drop UTF-8 XML [`ScrubbedBuf`].
pub fn to_xml_bytes<T: XmlSerialize>(
    value: &T,
    options: &XmlSerializerOptions,
) -> Result<ScrubbedBuf, XmlSerializerError> {
    let root = options
        .root_name
        .as_deref()
        .or_else(|| T::xml_root_name())
        .ok_or_else(|| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::MissingRequiredMember,
                "Root XML element name must be specified on the type or XmlSerializerOptions.",
            )
        })?;
    let ns = options
        .root_namespace
        .as_deref()
        .or_else(|| T::xml_namespace());
    let prefix = if options.root_namespace.is_some() {
        None
    } else {
        T::xml_prefix()
    };

    if prefix.is_none() && !options.preserve_references && options.namespace_prefixes.is_empty() {
        let mut fast = FastXmlWriter::with_capacity(value.xml_size_hint(), options);
        if value.serialize_xml_fast(&mut fast, root, ns, None)? {
            return fast.finish();
        }
    }

    let mut session = XmlWriteSession::new(options.clone())?;
    value.serialize_xml_element(&mut session, root, ns, prefix)?;
    session.finish()
}

/// Serializes `value` directly into an existing [`XmlWriteSession`], using `name`/`namespace`/
/// `prefix` overrides or falling back to `T`'s default metadata and session prefix bindings.
pub fn serialize_into_session<T: XmlSerialize + ?Sized>(
    value: &T,
    session: &mut XmlWriteSession,
    name: Option<&str>,
    namespace: Option<&str>,
    prefix: Option<&str>,
) -> Result<(), XmlSerializerError> {
    let elem_name = name
        .or_else(|| session.options().root_name.as_deref())
        .or_else(|| T::xml_root_name())
        .ok_or_else(|| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::MissingRequiredMember,
                "Element local name must be specified on the type or call site.",
            )
        })?
        .to_owned();
    let elem_ns = namespace
        .or_else(|| session.options().root_namespace.as_deref())
        .or_else(|| T::xml_namespace())
        .map(str::to_owned);
    let elem_prefix = prefix.or_else(|| T::xml_prefix()).map(str::to_owned);
    value.serialize_xml_element(
        session,
        &elem_name,
        elem_ns.as_deref(),
        elem_prefix.as_deref(),
    )
}

/// Serializes `value` directly into an existing [`Utf8XmlWriter`] (preserving its live element
/// and namespace scope without intermediate buffering or re-parsing) and returns the writer.
pub fn write_xml_into_writer<T: XmlSerialize + ?Sized>(
    value: &T,
    writer: Utf8XmlWriter,
    options: &XmlSerializerOptions,
) -> Result<Utf8XmlWriter, XmlSerializerError> {
    let mut session = XmlWriteSession::from_writer(writer, options.clone());
    serialize_into_session(value, &mut session, None, None, None)?;
    Ok(session.into_writer())
}

/// Serializes `value` as a named element directly into an existing [`Utf8XmlWriter`] and returns
/// the writer.
pub fn write_element_into_writer<T: XmlSerialize + ?Sized>(
    value: &T,
    writer: Utf8XmlWriter,
    name: &str,
    namespace: Option<&str>,
    prefix: Option<&str>,
    options: &XmlSerializerOptions,
) -> Result<Utf8XmlWriter, XmlSerializerError> {
    let mut session = XmlWriteSession::from_writer(writer, options.clone());
    value.serialize_xml_element(&mut session, name, namespace, prefix)?;
    Ok(session.into_writer())
}

/// Deserializes `T` from an already-opened element in an existing [`XmlReadSession`].
pub fn deserialize_element_from_session<T: XmlDeserialize>(
    session: &mut XmlReadSession<'_>,
    start: &StartTagInfo,
) -> Result<T, XmlSerializerError> {
    T::deserialize_xml_element(session, start)
}

/// Deserializes `T` directly from an existing [`Utf8TokenReader`] and returns both the decoded
/// value and the advanced reader without re-parsing the enclosing buffer.
pub fn deserialize_from_token_reader<'a, T: XmlDeserialize>(
    reader: Utf8TokenReader<'a>,
    options: &XmlSerializerOptions,
) -> Result<(T, Utf8TokenReader<'a>), XmlSerializerError> {
    let mut session = XmlReadSession::from_token_reader(reader, options.clone());
    let start = session.read_root_start()?;
    let expected_root = options.root_name.as_deref().or_else(|| T::xml_root_name());
    let expected_ns = options
        .root_namespace
        .as_deref()
        .or_else(|| T::xml_namespace());
    if let Some(expected) = expected_root
        && start.local_name != expected
    {
        return Err(XmlSerializerError::new(
            XmlSerializerErrorKind::UnexpectedElement,
            "Root XML element local name does not match expected type.",
        ));
    }
    if let Some(ens) = expected_ns
        && start.namespace_uri.as_deref() != Some(ens)
    {
        return Err(XmlSerializerError::new(
            XmlSerializerErrorKind::UnexpectedElement,
            "Root XML element namespace does not match expected type.",
        ));
    }
    let value = T::deserialize_xml_element(&mut session, &start)?;
    Ok((value, session.into_token_reader()))
}

/// Serializes `value` into a UTF-8 XML [`ScrubbedString`].
pub fn to_xml_string<T: XmlSerialize>(
    value: &T,
    options: &XmlSerializerOptions,
) -> Result<ScrubbedString, XmlSerializerError> {
    let bytes = to_xml_bytes(value, options)?;
    let s = std::str::from_utf8(bytes.as_slice()).map_err(|_| {
        XmlSerializerError::new(
            XmlSerializerErrorKind::XmlProcessing,
            "Serialized XML is not valid UTF-8.",
        )
    })?;
    Ok(scrubbed_string(s))
}

/// Deserializes `T` from UTF-8 XML bytes using strict bounded streaming rules.
pub fn from_xml_bytes<T: XmlDeserialize>(
    utf8_xml: &[u8],
    options: &XmlSerializerOptions,
) -> Result<T, XmlSerializerError> {
    let expected_root = options.root_name.as_deref().or_else(|| T::xml_root_name());
    let expected_ns = options
        .root_namespace
        .as_deref()
        .or_else(|| T::xml_namespace());

    let mut fast = FastXmlReader::new(utf8_xml, options)?;
    if !options.preserve_references
        && let Some(value) = T::deserialize_xml_fast(&mut fast, expected_root, expected_ns)?
    {
        return Ok(value);
    }

    from_xml_bytes_tier2::<T>(fast.validated_str(), options, expected_root, expected_ns)
}

#[cold]
#[inline(never)]
#[optimize(size)]
fn from_xml_bytes_tier2<T: XmlDeserialize>(
    validated: &str,
    options: &XmlSerializerOptions,
    expected_root: Option<&str>,
    expected_ns: Option<&str>,
) -> Result<T, XmlSerializerError> {
    if !options.preserve_references {
        let mut session = XmlReadSession::from_validated_str(validated, options.clone())?;
        if let Some(value) =
            T::deserialize_xml_session_root(&mut session, expected_root, expected_ns)?
        {
            session.finish()?;
            return Ok(value);
        }
    }
    let mut session = XmlReadSession::from_validated_str(validated, options.clone())?;
    let start = session.read_root_start()?;
    if let Some(expected) = expected_root
        && start.local_name != expected
    {
        return Err(XmlSerializerError::new(
            XmlSerializerErrorKind::UnexpectedElement,
            "Root XML element local name does not match expected type.",
        ));
    }
    if let Some(ens) = expected_ns
        && start.namespace_uri.as_deref() != Some(ens)
    {
        return Err(XmlSerializerError::new(
            XmlSerializerErrorKind::UnexpectedElement,
            "Root XML element namespace does not match expected type.",
        ));
    }
    let value = T::deserialize_xml_element(&mut session, &start)?;
    session.finish()?;
    Ok(value)
}

/// Deserializes `T` from a UTF-8 XML string slice using strict bounded streaming rules.
pub fn from_xml_str<T: XmlDeserialize>(
    xml: &str,
    options: &XmlSerializerOptions,
) -> Result<T, XmlSerializerError> {
    from_xml_bytes(xml.as_bytes(), options)
}

// --- Built-in scalar implementations ---

impl XmlScalarSerialize for String {
    fn to_xml_scalar(
        &self,
        options: &XmlSerializerOptions,
    ) -> Result<ScrubbedString, XmlSerializerError> {
        if self.len() > options.max_text_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Text value exceeds max_text_bytes.",
            ));
        }
        Ok(scrubbed_string(self.as_str()))
    }

    #[inline]
    fn write_xml_scalar_text(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_text_str(self.as_str())
    }

    #[inline]
    fn write_xml_scalar_attr(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_attr_str(self.as_str())
    }
}

impl XmlScalarDeserialize for String {
    fn from_xml_scalar(
        value: &str,
        options: &XmlSerializerOptions,
    ) -> Result<Self, XmlSerializerError> {
        if value.len() > options.max_text_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Text value exceeds max_text_bytes.",
            ));
        }
        Ok(value.to_owned())
    }

    #[inline]
    fn read_fast_element(
        reader: &mut FastXmlReader<'_>,
        close_tag: &str,
        is_empty: bool,
    ) -> Result<Option<Self>, XmlSerializerError> {
        reader.read_string_and_close(close_tag, is_empty)
    }

    #[inline]
    fn read_session_element(session: &mut XmlReadSession<'_>) -> Result<Self, XmlSerializerError> {
        session.read_string_to_end()
    }
}

impl XmlScalarSerialize for &str {
    fn to_xml_scalar(
        &self,
        options: &XmlSerializerOptions,
    ) -> Result<ScrubbedString, XmlSerializerError> {
        if self.len() > options.max_text_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Text value exceeds max_text_bytes.",
            ));
        }
        Ok(scrubbed_string(self))
    }

    #[inline]
    fn write_xml_scalar_text(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_text_str(self)
    }

    #[inline]
    fn write_xml_scalar_attr(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_attr_str(self)
    }
}

impl XmlScalarSerialize for ScrubbedString {
    fn to_xml_scalar(
        &self,
        options: &XmlSerializerOptions,
    ) -> Result<ScrubbedString, XmlSerializerError> {
        if self.len() > options.max_text_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Text value exceeds max_text_bytes.",
            ));
        }
        Ok(scrubbed_string(self.as_str()))
    }

    #[inline]
    fn write_xml_scalar_text(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_text_str(self.as_str())
    }

    #[inline]
    fn write_xml_scalar_attr(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_attr_str(self.as_str())
    }
}

impl XmlScalarDeserialize for ScrubbedString {
    fn from_xml_scalar(
        value: &str,
        options: &XmlSerializerOptions,
    ) -> Result<Self, XmlSerializerError> {
        if value.len() > options.max_text_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Text value exceeds max_text_bytes.",
            ));
        }
        Ok(scrubbed_string(value))
    }

    #[inline]
    fn read_fast_element(
        reader: &mut FastXmlReader<'_>,
        close_tag: &str,
        is_empty: bool,
    ) -> Result<Option<Self>, XmlSerializerError> {
        reader.read_scrubbed_string_and_close(close_tag, is_empty)
    }

    #[inline]
    fn read_session_element(session: &mut XmlReadSession<'_>) -> Result<Self, XmlSerializerError> {
        session.read_text_to_end()
    }
}

impl XmlScalarSerialize for ScrubbedBuf {
    fn to_xml_scalar(
        &self,
        options: &XmlSerializerOptions,
    ) -> Result<ScrubbedString, XmlSerializerError> {
        if self.len() > options.max_decoded_binary_bytes {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::LimitExceeded,
                "Binary value exceeds max_decoded_binary_bytes.",
            ));
        }
        Ok(scrubbed_string(&encode_xsd_base64(self.as_slice())))
    }

    #[inline]
    fn write_xml_scalar_text(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_base64_bytes(self.as_slice())
    }

    #[inline]
    fn write_xml_scalar_attr(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_base64_bytes(self.as_slice())
    }
}

impl XmlScalarDeserialize for ScrubbedBuf {
    fn from_xml_scalar(
        value: &str,
        options: &XmlSerializerOptions,
    ) -> Result<Self, XmlSerializerError> {
        decode_xsd_base64(value, options.max_decoded_binary_bytes).map_err(XmlSerializerError::from)
    }
}

impl XmlScalarSerialize for bool {
    fn to_xml_scalar(
        &self,
        _options: &XmlSerializerOptions,
    ) -> Result<ScrubbedString, XmlSerializerError> {
        Ok(scrubbed_string(if *self { "true" } else { "false" }))
    }

    #[inline]
    fn write_xml_scalar_text(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_bool(*self);
        Ok(())
    }

    #[inline]
    fn write_xml_scalar_attr(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_bool(*self);
        Ok(())
    }
}

impl XmlScalarDeserialize for bool {
    fn from_xml_scalar(
        value: &str,
        _options: &XmlSerializerOptions,
    ) -> Result<Self, XmlSerializerError> {
        parse_xsd_bool(value).map_err(|_| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::InvalidScalar,
                "Invalid xs:boolean lexical value.",
            )
        })
    }
}

impl XmlScalarSerialize for char {
    fn to_xml_scalar(
        &self,
        _options: &XmlSerializerOptions,
    ) -> Result<ScrubbedString, XmlSerializerError> {
        let mut buf = [0u8; 4];
        Ok(scrubbed_string(self.encode_utf8(&mut buf)))
    }

    #[inline]
    fn write_xml_scalar_text(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_char(*self, false)
    }

    #[inline]
    fn write_xml_scalar_attr(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_char(*self, true)
    }
}

impl XmlScalarDeserialize for char {
    fn from_xml_scalar(
        value: &str,
        _options: &XmlSerializerOptions,
    ) -> Result<Self, XmlSerializerError> {
        let mut chars = value.chars();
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
        Ok(ch)
    }
}

macro_rules! impl_signed_scalar {
    ($($ty:ty),* $(,)?) => {
        $(
            impl XmlScalarSerialize for $ty {
                fn to_xml_scalar(&self, _options: &XmlSerializerOptions) -> Result<ScrubbedString, XmlSerializerError> {
                    Ok(scrubbed_string(&self.to_string()))
                }

                #[inline]
                fn write_xml_scalar_text(&self, writer: &mut FastXmlWriter<'_>) -> Result<(), XmlSerializerError> {
                    writer.write_i128(i128::from(*self));
                    Ok(())
                }

                #[inline]
                fn write_xml_scalar_attr(&self, writer: &mut FastXmlWriter<'_>) -> Result<(), XmlSerializerError> {
                    writer.write_i128(i128::from(*self));
                    Ok(())
                }
            }
        )*
    };
}

macro_rules! impl_unsigned_scalar {
    ($($ty:ty),* $(,)?) => {
        $(
            impl XmlScalarSerialize for $ty {
                fn to_xml_scalar(&self, _options: &XmlSerializerOptions) -> Result<ScrubbedString, XmlSerializerError> {
                    Ok(scrubbed_string(&self.to_string()))
                }

                #[inline]
                fn write_xml_scalar_text(&self, writer: &mut FastXmlWriter<'_>) -> Result<(), XmlSerializerError> {
                    writer.write_u128(u128::from(*self));
                    Ok(())
                }

                #[inline]
                fn write_xml_scalar_attr(&self, writer: &mut FastXmlWriter<'_>) -> Result<(), XmlSerializerError> {
                    writer.write_u128(u128::from(*self));
                    Ok(())
                }
            }
        )*
    };
}

impl_signed_scalar!(i8, i16, i32, i64, i128);
impl_unsigned_scalar!(u8, u16, u32, u64, u128);

impl XmlScalarSerialize for isize {
    fn to_xml_scalar(
        &self,
        _options: &XmlSerializerOptions,
    ) -> Result<ScrubbedString, XmlSerializerError> {
        Ok(scrubbed_string(&self.to_string()))
    }
    #[inline]
    fn write_xml_scalar_text(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_i128(*self as i128);
        Ok(())
    }
    #[inline]
    fn write_xml_scalar_attr(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_i128(*self as i128);
        Ok(())
    }
}

impl XmlScalarSerialize for usize {
    fn to_xml_scalar(
        &self,
        _options: &XmlSerializerOptions,
    ) -> Result<ScrubbedString, XmlSerializerError> {
        Ok(scrubbed_string(&self.to_string()))
    }
    #[inline]
    fn write_xml_scalar_text(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_u128(*self as u128);
        Ok(())
    }
    #[inline]
    fn write_xml_scalar_attr(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_u128(*self as u128);
        Ok(())
    }
}

macro_rules! impl_int_de_default {
    ($($ty:ty),* $(,)?) => {
        $(
            impl XmlScalarDeserialize for $ty {
                fn from_xml_scalar(value: &str, _options: &XmlSerializerOptions) -> Result<Self, XmlSerializerError> {
                    value.parse::<$ty>().map_err(|_| {
                        XmlSerializerError::new(
                            XmlSerializerErrorKind::InvalidScalar,
                            "Invalid integer lexical value.",
                        )
                    })
                }
            }
        )*
    };
}

impl_int_de_default!(u8, u16, u128, usize, i8, i16, i128, isize);

impl XmlScalarDeserialize for i32 {
    #[inline]
    fn from_xml_scalar(
        value: &str,
        _options: &XmlSerializerOptions,
    ) -> Result<Self, XmlSerializerError> {
        parse_i32_str(value).ok_or_else(|| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::InvalidScalar,
                "Invalid integer lexical value.",
            )
        })
    }
}

impl XmlScalarDeserialize for u32 {
    #[inline]
    fn from_xml_scalar(
        value: &str,
        _options: &XmlSerializerOptions,
    ) -> Result<Self, XmlSerializerError> {
        parse_u32_str(value).ok_or_else(|| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::InvalidScalar,
                "Invalid integer lexical value.",
            )
        })
    }
}

impl XmlScalarDeserialize for i64 {
    #[inline]
    fn from_xml_scalar(
        value: &str,
        _options: &XmlSerializerOptions,
    ) -> Result<Self, XmlSerializerError> {
        parse_i64_str(value).ok_or_else(|| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::InvalidScalar,
                "Invalid integer lexical value.",
            )
        })
    }
}

impl XmlScalarDeserialize for u64 {
    #[inline]
    fn from_xml_scalar(
        value: &str,
        _options: &XmlSerializerOptions,
    ) -> Result<Self, XmlSerializerError> {
        parse_u64_str(value).ok_or_else(|| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::InvalidScalar,
                "Invalid integer lexical value.",
            )
        })
    }
}

impl XmlScalarSerialize for f32 {
    fn to_xml_scalar(
        &self,
        options: &XmlSerializerOptions,
    ) -> Result<ScrubbedString, XmlSerializerError> {
        if !self.is_finite() && !options.allow_non_finite_floats {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::NonFiniteFloat,
                "Non-finite floating-point value is disallowed.",
            ));
        }
        Ok(scrubbed_string(&self.to_string()))
    }

    #[inline]
    fn write_xml_scalar_text(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_f32(*self)
    }

    #[inline]
    fn write_xml_scalar_attr(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_f32(*self)
    }
}

impl XmlScalarDeserialize for f32 {
    fn from_xml_scalar(
        value: &str,
        options: &XmlSerializerOptions,
    ) -> Result<Self, XmlSerializerError> {
        let parsed = value.parse::<Self>().map_err(|_| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::InvalidScalar,
                "Invalid f32 lexical value.",
            )
        })?;
        if !parsed.is_finite() && !options.allow_non_finite_floats {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::NonFiniteFloat,
                "Non-finite floating-point value is disallowed.",
            ));
        }
        Ok(parsed)
    }
}

impl XmlScalarSerialize for f64 {
    fn to_xml_scalar(
        &self,
        options: &XmlSerializerOptions,
    ) -> Result<ScrubbedString, XmlSerializerError> {
        if !self.is_finite() && !options.allow_non_finite_floats {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::NonFiniteFloat,
                "Non-finite floating-point value is disallowed.",
            ));
        }
        Ok(scrubbed_string(&self.to_string()))
    }

    #[inline]
    fn write_xml_scalar_text(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_f64(*self)
    }

    #[inline]
    fn write_xml_scalar_attr(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_f64(*self)
    }
}

impl XmlScalarDeserialize for f64 {
    fn from_xml_scalar(
        value: &str,
        options: &XmlSerializerOptions,
    ) -> Result<Self, XmlSerializerError> {
        let parsed = value.parse::<Self>().map_err(|_| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::InvalidScalar,
                "Invalid f64 lexical value.",
            )
        })?;
        if !parsed.is_finite() && !options.allow_non_finite_floats {
            return Err(XmlSerializerError::new(
                XmlSerializerErrorKind::NonFiniteFloat,
                "Non-finite floating-point value is disallowed.",
            ));
        }
        Ok(parsed)
    }
}

impl XmlScalarSerialize for XsdDateTime {
    fn to_xml_scalar(
        &self,
        _options: &XmlSerializerOptions,
    ) -> Result<ScrubbedString, XmlSerializerError> {
        let mut s = format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        );
        if self.nanoseconds > 0 {
            let frac = format!("{:09}", self.nanoseconds);
            let trimmed = frac.trim_end_matches('0');
            s.push('.');
            s.push_str(trimmed);
        }
        if let Some(off) = self.offset_minutes {
            if off == 0 {
                s.push('Z');
            } else {
                use std::fmt::Write as _;
                let sign = if off < 0 { '-' } else { '+' };
                let abs = off.unsigned_abs();
                let _ = write!(s, "{sign}{:02}:{:02}", abs / 60, abs % 60);
            }
        }
        Ok(scrubbed_string(&s))
    }

    #[inline]
    fn write_xml_scalar_text(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_xsd_datetime(self);
        Ok(())
    }

    #[inline]
    fn write_xml_scalar_attr(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_xsd_datetime(self);
        Ok(())
    }
}

impl XmlScalarDeserialize for XsdDateTime {
    fn from_xml_scalar(
        value: &str,
        _options: &XmlSerializerOptions,
    ) -> Result<Self, XmlSerializerError> {
        parse_xsd_datetime(value).map_err(|_| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::InvalidScalar,
                "Invalid xs:dateTime lexical value.",
            )
        })
    }
}

impl XmlScalarSerialize for XsdDuration {
    fn to_xml_scalar(
        &self,
        _options: &XmlSerializerOptions,
    ) -> Result<ScrubbedString, XmlSerializerError> {
        use std::fmt::Write as _;
        let mut s = String::new();
        if self.negative {
            s.push('-');
        }
        s.push('P');
        if self.years > 0 {
            let _ = write!(s, "{}Y", self.years);
        }
        if self.months > 0 {
            let _ = write!(s, "{}M", self.months);
        }
        if self.days > 0 {
            let _ = write!(s, "{}D", self.days);
        }
        let has_time =
            self.hours > 0 || self.minutes > 0 || self.seconds > 0 || self.nanoseconds > 0;
        if has_time {
            s.push('T');
            if self.hours > 0 {
                let _ = write!(s, "{}H", self.hours);
            }
            if self.minutes > 0 {
                let _ = write!(s, "{}M", self.minutes);
            }
            if self.seconds > 0 || self.nanoseconds > 0 {
                let _ = write!(s, "{}", self.seconds);
                if self.nanoseconds > 0 {
                    let frac = format!("{:09}", self.nanoseconds);
                    s.push('.');
                    s.push_str(frac.trim_end_matches('0'));
                }
                s.push('S');
            }
        } else if self.years == 0 && self.months == 0 && self.days == 0 {
            s.push_str("T0S");
        }
        Ok(scrubbed_string(&s))
    }

    #[inline]
    fn write_xml_scalar_text(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_xsd_duration(self);
        Ok(())
    }

    #[inline]
    fn write_xml_scalar_attr(
        &self,
        writer: &mut FastXmlWriter<'_>,
    ) -> Result<(), XmlSerializerError> {
        writer.write_xsd_duration(self);
        Ok(())
    }
}

impl XmlScalarDeserialize for XsdDuration {
    fn from_xml_scalar(
        value: &str,
        _options: &XmlSerializerOptions,
    ) -> Result<Self, XmlSerializerError> {
        parse_xsd_duration(value).map_err(|_| {
            XmlSerializerError::new(
                XmlSerializerErrorKind::InvalidScalar,
                "Invalid xs:duration lexical value.",
            )
        })
    }
}

// Blanket element-level implementations for scalars so any scalar works as a child element.
macro_rules! impl_scalar_as_element {
    ($($ty:ty),* $(,)?) => {
        $(
            impl XmlSerialize for $ty {
                fn serialize_xml_content(&self, writer: &mut XmlWriteSession) -> Result<(), XmlSerializerError> {
                    let s = self.to_xml_scalar(writer.options())?;
                    writer.write_text(s.as_str())
                }

                #[inline]
                fn serialize_xml_fast<'a>(
                    &self,
                    writer: &mut FastXmlWriter<'a>,
                    name: &str,
                    namespace: Option<&'a str>,
                    prefix: Option<&str>,
                ) -> Result<bool, XmlSerializerError> {
                    if prefix.is_some() {
                        return Ok(false);
                    }
                    let Some(prev_ns) = writer.open_tag_ns(name, namespace)? else {
                        return Ok(false);
                    };
                    writer.write_raw_byte(b'>');
                    self.write_xml_scalar_text(writer)?;
                    writer.write_raw_bytes(b"</");
                    writer.write_raw_bytes(name.as_bytes());
                    writer.write_raw_byte(b'>');
                    writer.set_default_ns(prev_ns);
                    writer.leave_depth();
                    Ok(true)
                }
            }

            impl XmlDeserialize for $ty {
                fn deserialize_xml_element(
                    session: &mut XmlReadSession<'_>,
                    start: &StartTagInfo,
                ) -> Result<Self, XmlSerializerError> {
                    if start.is_nil {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::NilViolation,
                            "xsi:nil='true' is not permitted on non-nillable scalar element.",
                        ));
                    }
                    <Self as XmlScalarDeserialize>::read_session_element(session)
                }

                #[inline]
                fn deserialize_xml_session_body(
                    session: &mut XmlReadSession<'_>,
                    is_nil: bool,
                ) -> Result<Option<Self>, XmlSerializerError> {
                    if is_nil {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::NilViolation,
                            "xsi:nil='true' is not permitted on non-nillable scalar element.",
                        ));
                    }
                    <Self as XmlScalarDeserialize>::read_session_element(session).map(Some)
                }

                #[inline]
                fn deserialize_xml_fast_body<'a>(
                    reader: &mut FastXmlReader<'a>,
                    tag_name: &str,
                    is_empty: bool,
                    is_nil: bool,
                    _default_ns: Option<&'a str>,
                    _xsi_bound: bool,
                ) -> Result<Option<Self>, XmlSerializerError> {
                    if is_nil {
                        return Err(XmlSerializerError::new(
                            XmlSerializerErrorKind::NilViolation,
                            "xsi:nil='true' is not permitted on non-nillable scalar element.",
                        ));
                    }
                    if !reader.attrs().is_empty() {
                        return Ok(None);
                    }
                    <Self as XmlScalarDeserialize>::read_fast_element(reader, tag_name, is_empty)
                }
            }
        )*
    };
}

impl_scalar_as_element!(
    String,
    ScrubbedString,
    ScrubbedBuf,
    bool,
    char,
    u8,
    u16,
    u32,
    u64,
    u128,
    usize,
    i8,
    i16,
    i32,
    i64,
    i128,
    isize,
    f32,
    f64,
    XsdDateTime,
    XsdDuration
);

impl XmlSerialize for &str {
    fn serialize_xml_content(
        &self,
        writer: &mut XmlWriteSession,
    ) -> Result<(), XmlSerializerError> {
        let s = self.to_xml_scalar(writer.options())?;
        writer.write_text(s.as_str())
    }
}

impl<T: XmlSerialize> XmlSerialize for Box<T> {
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
        (**self).xml_size_hint()
    }

    fn serialize_xml_content(
        &self,
        writer: &mut XmlWriteSession,
    ) -> Result<(), XmlSerializerError> {
        (**self).serialize_xml_content(writer)
    }

    fn serialize_xml_fast<'a>(
        &self,
        writer: &mut FastXmlWriter<'a>,
        name: &str,
        namespace: Option<&'a str>,
        prefix: Option<&str>,
    ) -> Result<bool, XmlSerializerError> {
        (**self).serialize_xml_fast(writer, name, namespace, prefix)
    }
}

impl<T: XmlDeserialize> XmlDeserialize for Box<T> {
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
        T::deserialize_xml_element(session, start).map(Self::new)
    }

    fn deserialize_xml_fast<'a>(
        reader: &mut FastXmlReader<'a>,
        expected_root: Option<&str>,
        expected_ns: Option<&str>,
    ) -> Result<Option<Self>, XmlSerializerError> {
        Ok(T::deserialize_xml_fast(reader, expected_root, expected_ns)?.map(Self::new))
    }

    fn deserialize_xml_fast_body<'a>(
        reader: &mut FastXmlReader<'a>,
        tag_name: &str,
        is_empty: bool,
        is_nil: bool,
        default_ns: Option<&'a str>,
        xsi_bound: bool,
    ) -> Result<Option<Self>, XmlSerializerError> {
        Ok(
            T::deserialize_xml_fast_body(
                reader, tag_name, is_empty, is_nil, default_ns, xsi_bound,
            )?
            .map(Self::new),
        )
    }
}
