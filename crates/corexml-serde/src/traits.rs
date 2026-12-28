//! Zero-reflection XML serialization traits, built-in scalar/container impls, and top-level helpers.

use corexml_core::{
    ScrubbedBuf, ScrubbedString, XsdDateTime, XsdDuration, decode_xsd_base64, encode_xsd_base64,
    parse_xsd_bool, parse_xsd_datetime, parse_xsd_duration,
};

use crate::error::{XmlSerdeError, XmlSerdeErrorKind};
use crate::options::XmlSerdeOptions;
use crate::session::{StartTagInfo, XmlReadSession, XmlWriteSession, scrubbed_string};

/// Scalar value encodable as an XML attribute value or element text.
pub trait XmlScalarSerialize {
    /// Formats this scalar into a zero-on-drop [`ScrubbedString`].
    fn to_xml_scalar(&self, options: &XmlSerdeOptions) -> Result<ScrubbedString, XmlSerdeError>;
}

/// Scalar value decodable from an XML attribute value or element text.
pub trait XmlScalarDeserialize: Sized {
    /// Parses this scalar from a normalized XML lexical string.
    fn from_xml_scalar(value: &str, options: &XmlSerdeOptions) -> Result<Self, XmlSerdeError>;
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

    /// Writes attributes and body content inside an already-opened element.
    fn serialize_xml_content(&self, writer: &mut XmlWriteSession) -> Result<(), XmlSerdeError>;

    /// Opens `name`, writes content via [`Self::serialize_xml_content`], and closes the element.
    fn serialize_xml_element(
        &self,
        writer: &mut XmlWriteSession,
        name: &str,
        namespace: Option<&str>,
        prefix: Option<&str>,
    ) -> Result<(), XmlSerdeError> {
        writer.write_start_element_ns(prefix, name, namespace)?;
        self.serialize_xml_content(writer)?;
        writer.write_end_element()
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
    ) -> Result<Self, XmlSerdeError>;
}

/// Serializes `value` into a zero-on-drop UTF-8 XML [`ScrubbedBuf`].
pub fn to_xml_bytes<T: XmlSerialize>(
    value: &T,
    options: &XmlSerdeOptions,
) -> Result<ScrubbedBuf, XmlSerdeError> {
    let root = options
        .root_name
        .as_deref()
        .or_else(|| T::xml_root_name())
        .ok_or_else(|| {
            XmlSerdeError::new(
                XmlSerdeErrorKind::MissingRequiredMember,
                "Root XML element name must be specified on the type or XmlSerdeOptions.",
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
    let mut session = XmlWriteSession::new(options.clone())?;
    value.serialize_xml_element(&mut session, root, ns, prefix)?;
    session.finish()
}

/// Serializes `value` into a UTF-8 XML [`ScrubbedString`].
pub fn to_xml_string<T: XmlSerialize>(
    value: &T,
    options: &XmlSerdeOptions,
) -> Result<ScrubbedString, XmlSerdeError> {
    let bytes = to_xml_bytes(value, options)?;
    let s = std::str::from_utf8(bytes.as_slice()).map_err(|_| {
        XmlSerdeError::new(
            XmlSerdeErrorKind::XmlProcessing,
            "Serialized XML is not valid UTF-8.",
        )
    })?;
    Ok(scrubbed_string(s))
}

/// Deserializes `T` from UTF-8 XML bytes using strict bounded streaming rules.
pub fn from_xml_bytes<T: XmlDeserialize>(
    utf8_xml: &[u8],
    options: &XmlSerdeOptions,
) -> Result<T, XmlSerdeError> {
    let mut session = XmlReadSession::new(utf8_xml, options.clone())?;
    let start = session.read_root_start()?;
    if let Some(expected_root) = options.root_name.as_deref().or_else(|| T::xml_root_name())
        && start.local_name != expected_root
    {
        return Err(XmlSerdeError::new(
            XmlSerdeErrorKind::UnexpectedElement,
            "Root XML element local name does not match expected type.",
        ));
    }
    if let Some(expected_ns) = options
        .root_namespace
        .as_deref()
        .or_else(|| T::xml_namespace())
        && start.namespace_uri.as_deref() != Some(expected_ns)
    {
        return Err(XmlSerdeError::new(
            XmlSerdeErrorKind::UnexpectedElement,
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
    options: &XmlSerdeOptions,
) -> Result<T, XmlSerdeError> {
    from_xml_bytes(xml.as_bytes(), options)
}

// --- Built-in scalar implementations ---

impl XmlScalarSerialize for String {
    fn to_xml_scalar(&self, options: &XmlSerdeOptions) -> Result<ScrubbedString, XmlSerdeError> {
        if self.len() > options.max_text_bytes {
            return Err(XmlSerdeError::new(
                XmlSerdeErrorKind::LimitExceeded,
                "Text value exceeds max_text_bytes.",
            ));
        }
        Ok(scrubbed_string(self.as_str()))
    }
}

impl XmlScalarDeserialize for String {
    fn from_xml_scalar(value: &str, options: &XmlSerdeOptions) -> Result<Self, XmlSerdeError> {
        if value.len() > options.max_text_bytes {
            return Err(XmlSerdeError::new(
                XmlSerdeErrorKind::LimitExceeded,
                "Text value exceeds max_text_bytes.",
            ));
        }
        Ok(value.to_owned())
    }
}

impl XmlScalarSerialize for &str {
    fn to_xml_scalar(&self, options: &XmlSerdeOptions) -> Result<ScrubbedString, XmlSerdeError> {
        if self.len() > options.max_text_bytes {
            return Err(XmlSerdeError::new(
                XmlSerdeErrorKind::LimitExceeded,
                "Text value exceeds max_text_bytes.",
            ));
        }
        Ok(scrubbed_string(self))
    }
}

impl XmlScalarSerialize for ScrubbedString {
    fn to_xml_scalar(&self, options: &XmlSerdeOptions) -> Result<ScrubbedString, XmlSerdeError> {
        if self.len() > options.max_text_bytes {
            return Err(XmlSerdeError::new(
                XmlSerdeErrorKind::LimitExceeded,
                "Text value exceeds max_text_bytes.",
            ));
        }
        Ok(scrubbed_string(self.as_str()))
    }
}

impl XmlScalarDeserialize for ScrubbedString {
    fn from_xml_scalar(value: &str, options: &XmlSerdeOptions) -> Result<Self, XmlSerdeError> {
        if value.len() > options.max_text_bytes {
            return Err(XmlSerdeError::new(
                XmlSerdeErrorKind::LimitExceeded,
                "Text value exceeds max_text_bytes.",
            ));
        }
        Ok(scrubbed_string(value))
    }
}

impl XmlScalarSerialize for ScrubbedBuf {
    fn to_xml_scalar(&self, options: &XmlSerdeOptions) -> Result<ScrubbedString, XmlSerdeError> {
        if self.len() > options.max_decoded_binary_bytes {
            return Err(XmlSerdeError::new(
                XmlSerdeErrorKind::LimitExceeded,
                "Binary value exceeds max_decoded_binary_bytes.",
            ));
        }
        Ok(scrubbed_string(&encode_xsd_base64(self.as_slice())))
    }
}

impl XmlScalarDeserialize for ScrubbedBuf {
    fn from_xml_scalar(value: &str, options: &XmlSerdeOptions) -> Result<Self, XmlSerdeError> {
        decode_xsd_base64(value, options.max_decoded_binary_bytes).map_err(XmlSerdeError::from)
    }
}

impl XmlScalarSerialize for bool {
    fn to_xml_scalar(&self, _options: &XmlSerdeOptions) -> Result<ScrubbedString, XmlSerdeError> {
        Ok(scrubbed_string(if *self { "true" } else { "false" }))
    }
}

impl XmlScalarDeserialize for bool {
    fn from_xml_scalar(value: &str, _options: &XmlSerdeOptions) -> Result<Self, XmlSerdeError> {
        parse_xsd_bool(value).map_err(|_| {
            XmlSerdeError::new(
                XmlSerdeErrorKind::InvalidScalar,
                "Invalid xs:boolean lexical value.",
            )
        })
    }
}

impl XmlScalarSerialize for char {
    fn to_xml_scalar(&self, _options: &XmlSerdeOptions) -> Result<ScrubbedString, XmlSerdeError> {
        let mut buf = [0u8; 4];
        Ok(scrubbed_string(self.encode_utf8(&mut buf)))
    }
}

impl XmlScalarDeserialize for char {
    fn from_xml_scalar(value: &str, _options: &XmlSerdeOptions) -> Result<Self, XmlSerdeError> {
        let mut chars = value.chars();
        let ch = chars.next().ok_or_else(|| {
            XmlSerdeError::new(
                XmlSerdeErrorKind::InvalidScalar,
                "Expected single character.",
            )
        })?;
        if chars.next().is_some() {
            return Err(XmlSerdeError::new(
                XmlSerdeErrorKind::InvalidScalar,
                "Expected single character.",
            ));
        }
        Ok(ch)
    }
}

macro_rules! impl_int_scalar {
    ($($ty:ty),* $(,)?) => {
        $(
            impl XmlScalarSerialize for $ty {
                fn to_xml_scalar(&self, _options: &XmlSerdeOptions) -> Result<ScrubbedString, XmlSerdeError> {
                    Ok(scrubbed_string(&self.to_string()))
                }
            }

            impl XmlScalarDeserialize for $ty {
                fn from_xml_scalar(value: &str, _options: &XmlSerdeOptions) -> Result<Self, XmlSerdeError> {
                    value.parse::<$ty>().map_err(|_| {
                        XmlSerdeError::new(
                            XmlSerdeErrorKind::InvalidScalar,
                            "Invalid integer lexical value.",
                        )
                    })
                }
            }
        )*
    };
}

impl_int_scalar!(
    u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize
);

impl XmlScalarSerialize for f32 {
    fn to_xml_scalar(&self, options: &XmlSerdeOptions) -> Result<ScrubbedString, XmlSerdeError> {
        if !self.is_finite() && !options.allow_non_finite_floats {
            return Err(XmlSerdeError::new(
                XmlSerdeErrorKind::NonFiniteFloat,
                "Non-finite floating-point value is disallowed.",
            ));
        }
        Ok(scrubbed_string(&self.to_string()))
    }
}

impl XmlScalarDeserialize for f32 {
    fn from_xml_scalar(value: &str, options: &XmlSerdeOptions) -> Result<Self, XmlSerdeError> {
        let parsed = value.parse::<Self>().map_err(|_| {
            XmlSerdeError::new(
                XmlSerdeErrorKind::InvalidScalar,
                "Invalid f32 lexical value.",
            )
        })?;
        if !parsed.is_finite() && !options.allow_non_finite_floats {
            return Err(XmlSerdeError::new(
                XmlSerdeErrorKind::NonFiniteFloat,
                "Non-finite floating-point value is disallowed.",
            ));
        }
        Ok(parsed)
    }
}

impl XmlScalarSerialize for f64 {
    fn to_xml_scalar(&self, options: &XmlSerdeOptions) -> Result<ScrubbedString, XmlSerdeError> {
        if !self.is_finite() && !options.allow_non_finite_floats {
            return Err(XmlSerdeError::new(
                XmlSerdeErrorKind::NonFiniteFloat,
                "Non-finite floating-point value is disallowed.",
            ));
        }
        Ok(scrubbed_string(&self.to_string()))
    }
}

impl XmlScalarDeserialize for f64 {
    fn from_xml_scalar(value: &str, options: &XmlSerdeOptions) -> Result<Self, XmlSerdeError> {
        let parsed = value.parse::<Self>().map_err(|_| {
            XmlSerdeError::new(
                XmlSerdeErrorKind::InvalidScalar,
                "Invalid f64 lexical value.",
            )
        })?;
        if !parsed.is_finite() && !options.allow_non_finite_floats {
            return Err(XmlSerdeError::new(
                XmlSerdeErrorKind::NonFiniteFloat,
                "Non-finite floating-point value is disallowed.",
            ));
        }
        Ok(parsed)
    }
}

impl XmlScalarSerialize for XsdDateTime {
    fn to_xml_scalar(&self, _options: &XmlSerdeOptions) -> Result<ScrubbedString, XmlSerdeError> {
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
                let sign = if off < 0 { '-' } else { '+' };
                let abs = off.unsigned_abs();
                s.push(sign);
                s.push_str(&format!("{:02}:{:02}", abs / 60, abs % 60));
            }
        }
        Ok(scrubbed_string(&s))
    }
}

impl XmlScalarDeserialize for XsdDateTime {
    fn from_xml_scalar(value: &str, _options: &XmlSerdeOptions) -> Result<Self, XmlSerdeError> {
        parse_xsd_datetime(value).map_err(|_| {
            XmlSerdeError::new(
                XmlSerdeErrorKind::InvalidScalar,
                "Invalid xs:dateTime lexical value.",
            )
        })
    }
}

impl XmlScalarSerialize for XsdDuration {
    fn to_xml_scalar(&self, _options: &XmlSerdeOptions) -> Result<ScrubbedString, XmlSerdeError> {
        let mut s = String::new();
        if self.negative {
            s.push('-');
        }
        s.push('P');
        if self.years > 0 {
            s.push_str(&format!("{}Y", self.years));
        }
        if self.months > 0 {
            s.push_str(&format!("{}M", self.months));
        }
        if self.days > 0 {
            s.push_str(&format!("{}D", self.days));
        }
        let has_time =
            self.hours > 0 || self.minutes > 0 || self.seconds > 0 || self.nanoseconds > 0;
        if has_time {
            s.push('T');
            if self.hours > 0 {
                s.push_str(&format!("{}H", self.hours));
            }
            if self.minutes > 0 {
                s.push_str(&format!("{}M", self.minutes));
            }
            if self.seconds > 0 || self.nanoseconds > 0 {
                s.push_str(&format!("{}", self.seconds));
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
}

impl XmlScalarDeserialize for XsdDuration {
    fn from_xml_scalar(value: &str, _options: &XmlSerdeOptions) -> Result<Self, XmlSerdeError> {
        parse_xsd_duration(value).map_err(|_| {
            XmlSerdeError::new(
                XmlSerdeErrorKind::InvalidScalar,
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
                fn serialize_xml_content(&self, writer: &mut XmlWriteSession) -> Result<(), XmlSerdeError> {
                    let s = self.to_xml_scalar(writer.options())?;
                    writer.write_text(s.as_str())
                }
            }

            impl XmlDeserialize for $ty {
                fn deserialize_xml_element(
                    session: &mut XmlReadSession<'_>,
                    start: &StartTagInfo,
                ) -> Result<Self, XmlSerdeError> {
                    if start.is_nil {
                        return Err(XmlSerdeError::new(
                            XmlSerdeErrorKind::NilViolation,
                            "xsi:nil='true' is not permitted on non-nillable scalar element.",
                        ));
                    }
                    let text = session.read_text_to_end()?;
                    Self::from_xml_scalar(text.as_str(), session.options())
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
    fn serialize_xml_content(&self, writer: &mut XmlWriteSession) -> Result<(), XmlSerdeError> {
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

    fn serialize_xml_content(&self, writer: &mut XmlWriteSession) -> Result<(), XmlSerdeError> {
        (**self).serialize_xml_content(writer)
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
    ) -> Result<Self, XmlSerdeError> {
        T::deserialize_xml_element(session, start).map(Self::new)
    }
}
