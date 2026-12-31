//! Strict XML 1.0 character validation, entity decoding, escaping, and attribute/namespace
//! validation ported from `CoreXml.Trivia/XmlTriviaTextCodec.cs`.

use corexml_core::{
    ScrubbedString, Xml10Edition, XmlVersion, is_name_char, is_name_start_char, is_ncname,
    is_valid_xml_10_char, unescape_attr_into, unescape_text_into,
};

use crate::error::{TriviaError, TriviaFailureKind};

const XML_NS_URI: &str = "http://www.w3.org/XML/1998/namespace";
const XMLNS_NS_URI: &str = "http://www.w3.org/2000/xmlns/";

/// Decodes raw UTF-8 XML 1.0 element character data (expanding built-in & numeric character
/// references and normalizing `\r\n`/`\r` line endings to `\n`).
pub fn decode_text(raw_utf8: &[u8]) -> Result<String, TriviaError> {
    if raw_utf8.is_empty() {
        return Ok(String::new());
    }
    let raw = std::str::from_utf8(raw_utf8)
        .map_err(|_| TriviaError::new(TriviaFailureKind::InvalidXml, "CXML_TRIVIA_BAD_UTF8"))?;
    if !raw.as_bytes().contains(&b'&') && !raw.as_bytes().contains(&b'\r') {
        return Ok(raw.to_owned());
    }
    let mut out = ScrubbedString::with_capacity(raw.len());
    unescape_text_into(raw, XmlVersion::Xml10, &mut out)?;
    // corexml-lint: allow(CXML1015) -- public API returns owned decoded String
    Ok(out.as_str().to_owned())
}

/// Decodes raw UTF-8 XML 1.0 attribute value text (normalizing raw `\t`/`\r`/`\n` to `' '`
/// while preserving character references such as `&#xA;`).
pub fn decode_attribute_value(raw_utf8: &[u8]) -> Result<String, TriviaError> {
    if raw_utf8.is_empty() {
        return Ok(String::new());
    }
    let raw = std::str::from_utf8(raw_utf8)
        .map_err(|_| TriviaError::new(TriviaFailureKind::InvalidXml, "CXML_TRIVIA_BAD_UTF8"))?;
    if !raw
        .bytes()
        .any(|b| matches!(b, b'&' | b'\t' | b'\r' | b'\n'))
    {
        return Ok(raw.to_owned());
    }
    let mut out = ScrubbedString::with_capacity(raw.len());
    unescape_attr_into(raw, XmlVersion::Xml10, &mut out)?;
    // corexml-lint: allow(CXML1015) -- public API returns owned decoded String
    Ok(out.as_str().to_owned())
}

/// Validates that every character in `text` is a legal XML 1.0 character and escapes `&`, `<`,
/// `>`, and `\r` (`&#xD;`).
pub fn escape_xml_text_strict(text: &str) -> Result<String, TriviaError> {
    validate_xml_10_chars(text)?;
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#xD;"),
            _ => out.push(ch),
        }
    }
    Ok(out)
}

/// Validates that every character in `value` is a legal XML 1.0 character and escapes `&`, `<`,
/// `>`, the active quote delimiter (`"` or `'`), `\r` (`&#xD;`), `\n` (`&#xA;`), and `\t` (`&#x9;`).
pub fn escape_xml_attr_strict(value: &str, quote_byte: u8) -> Result<String, TriviaError> {
    validate_xml_10_chars(value)?;
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' if quote_byte == b'"' => out.push_str("&quot;"),
            '\'' if quote_byte == b'\'' => out.push_str("&apos;"),
            '\r' => out.push_str("&#xD;"),
            '\n' => out.push_str("&#xA;"),
            '\t' => out.push_str("&#x9;"),
            _ => out.push(ch),
        }
    }
    Ok(out)
}

/// Validates that every character in `text` is legal in XML 1.0.
pub fn validate_xml_10_chars(text: &str) -> Result<(), TriviaError> {
    if text.chars().all(is_valid_xml_10_char) {
        Ok(())
    } else {
        Err(TriviaError::new(
            TriviaFailureKind::InvalidFragment,
            "CXML_TRIVIA_INVALID_XML_CHAR",
        ))
    }
}

/// Validates an XML 1.0 attribute QName/Name against syntax rules and `max_name_len`.
pub fn validate_attribute_name(name: &str, max_name_len: usize) -> Result<(), TriviaError> {
    if name.is_empty() {
        return Err(TriviaError::new(
            TriviaFailureKind::InvalidFragment,
            "CXML_TRIVIA_EMPTY_ATTR_NAME",
        ));
    }
    if name.len() > max_name_len {
        return Err(TriviaError::new(
            TriviaFailureKind::LimitExceeded,
            "CXML_TRIVIA_ATTR_NAME_LEN",
        ));
    }
    if let Some((prefix, local)) = name.split_once(':') {
        if !is_ncname(prefix, Xml10Edition::Fifth) || !is_ncname(local, Xml10Edition::Fifth) {
            return Err(TriviaError::new(
                TriviaFailureKind::InvalidFragment,
                "CXML_TRIVIA_BAD_ATTR_NAME",
            ));
        }
    } else {
        let mut chars = name.chars();
        let Some(first) = chars.next() else {
            return Err(TriviaError::new(
                TriviaFailureKind::InvalidFragment,
                "CXML_TRIVIA_BAD_ATTR_NAME",
            ));
        };
        if !is_name_start_char(first, Xml10Edition::Fifth)
            || !chars.all(|c| is_name_char(c, Xml10Edition::Fifth))
        {
            return Err(TriviaError::new(
                TriviaFailureKind::InvalidFragment,
                "CXML_TRIVIA_BAD_ATTR_NAME",
            ));
        }
    }
    Ok(())
}

/// Validates XML Namespaces 1.0 declaration rules when setting `xmlns` or `xmlns:*`.
pub fn validate_namespace_decl(name: &str, value: &str) -> Result<(), TriviaError> {
    if name == "xmlns" {
        if value == XML_NS_URI || value == XMLNS_NS_URI {
            return Err(TriviaError::new(
                TriviaFailureKind::InvalidFragment,
                "CXML_TRIVIA_BAD_NS_DECL",
            ));
        }
        return Ok(());
    }
    if let Some(prefix) = name.strip_prefix("xmlns:") {
        if prefix.is_empty() || !is_ncname(prefix, Xml10Edition::Fifth) {
            return Err(TriviaError::new(
                TriviaFailureKind::InvalidFragment,
                "CXML_TRIVIA_BAD_NS_DECL",
            ));
        }
        if value.is_empty() {
            return Err(TriviaError::new(
                TriviaFailureKind::InvalidFragment,
                "CXML_TRIVIA_EMPTY_PREFIX_NS",
            ));
        }
        if prefix == "xmlns" || value == XMLNS_NS_URI {
            return Err(TriviaError::new(
                TriviaFailureKind::InvalidFragment,
                "CXML_TRIVIA_BAD_NS_DECL",
            ));
        }
        if (prefix == "xml") != (value == XML_NS_URI) {
            return Err(TriviaError::new(
                TriviaFailureKind::InvalidFragment,
                "CXML_TRIVIA_BAD_NS_DECL",
            ));
        }
    }
    Ok(())
}

/// Splits a lexical QName into `(prefix, local_name)`.
#[must_use]
pub fn split_qname(qname: &str) -> (&str, &str) {
    match qname.split_once(':') {
        Some((p, l)) => (p, l),
        None => ("", qname),
    }
}
