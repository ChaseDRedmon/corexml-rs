//! Strict, bounded, precision-preserving RFC 8259 JSON parser and writer backed by
//! zero-on-drop [`ScrubbedBuf`] and [`ScrubbedString`].

use std::collections::HashSet;

use corexml_core::{ScrubbedBuf, ScrubbedString, is_valid_xml_10_char};

use crate::error::{XmlJsonError, XmlJsonErrorKind};
use crate::options::XmlJsonTranscodeOptions;

/// Precision-preserving RFC 8259 JSON value whose string payloads auto-zero on drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonValue {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Raw RFC 8259 numeric lexeme (preserves exact decimal digits and trailing zeros).
    Number(String),
    /// Validated UTF-8 JSON string (no NUL or disallowed XML 1.0 characters).
    String(ScrubbedString),
    /// Ordered JSON array.
    Array(Vec<JsonValue>),
    /// Ordered JSON object preserving wire key order.
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    /// Constructs a [`JsonValue::String`] from `&str` into a zero-on-drop buffer.
    #[must_use]
    pub fn string(value: &str) -> Self {
        let mut s = ScrubbedString::with_capacity(value.len());
        s.push_str(value);
        Self::String(s)
    }

    /// Returns the raw string contents when this value is [`JsonValue::String`].
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Returns the object entries when this value is [`JsonValue::Object`].
    #[must_use]
    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            Self::Object(entries) => Some(entries.as_slice()),
            _ => None,
        }
    }
}

/// Validates an RFC 8259 JSON number lexeme strictly (rejects leading zeros, trailing `.`,
/// incomplete exponents, `NaN`, and `Infinity`).
#[must_use]
pub fn is_valid_json_number(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    if bytes.get(i) == Some(&b'-') {
        i = i.saturating_add(1);
    }
    let Some(&first) = bytes.get(i) else {
        return false;
    };
    if first == b'0' {
        i = i.saturating_add(1);
    } else if first.is_ascii_digit() {
        i = i.saturating_add(1);
        while let Some(&b) = bytes.get(i) {
            if b.is_ascii_digit() {
                i = i.saturating_add(1);
            } else {
                break;
            }
        }
    } else {
        return false;
    }
    if bytes.get(i) == Some(&b'.') {
        i = i.saturating_add(1);
        let frac_start = i;
        while let Some(&b) = bytes.get(i) {
            if b.is_ascii_digit() {
                i = i.saturating_add(1);
            } else {
                break;
            }
        }
        if i == frac_start {
            return false;
        }
    }
    if matches!(bytes.get(i), Some(b'e' | b'E')) {
        i = i.saturating_add(1);
        if matches!(bytes.get(i), Some(b'+' | b'-')) {
            i = i.saturating_add(1);
        }
        let exp_start = i;
        while let Some(&b) = bytes.get(i) {
            if b.is_ascii_digit() {
                i = i.saturating_add(1);
            } else {
                break;
            }
        }
        if i == exp_start {
            return false;
        }
    }
    i == bytes.len()
}

/// Validates that `s` contains no NUL bytes and only XML 1.0 legal scalar values.
pub fn validate_xml10_text(s: &str) -> Result<(), XmlJsonError> {
    for ch in s.chars() {
        if ch == '\0' {
            return Err(XmlJsonError::new(
                XmlJsonErrorKind::NulSmuggling,
                "NUL character (U+0000) is prohibited across XML/JSON boundaries.",
            ));
        }
        if !is_valid_xml_10_char(ch) {
            return Err(XmlJsonError::new(
                XmlJsonErrorKind::IllegalCharacter,
                "Character is not permitted in XML 1.0.",
            ));
        }
    }
    Ok(())
}

/// Parses strict RFC 8259 UTF-8 JSON bytes enforcing all security and resource quotas.
pub fn parse_json(
    utf8_json: &[u8],
    options: &XmlJsonTranscodeOptions,
) -> Result<JsonValue, XmlJsonError> {
    options.validate()?;
    if utf8_json.len() > options.max_document_bytes {
        return Err(XmlJsonError::new(
            XmlJsonErrorKind::LimitExceeded,
            "JSON input exceeds max_document_bytes.",
        ));
    }
    let text = std::str::from_utf8(utf8_json).map_err(|_| {
        XmlJsonError::new(
            XmlJsonErrorKind::JsonSyntax,
            "JSON input is not valid UTF-8.",
        )
    })?;
    let mut parser = JsonParser {
        bytes: text.as_bytes(),
        pos: 0,
        options,
        nodes_seen: 0,
    };
    parser.skip_ws();
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(XmlJsonError::new(
            XmlJsonErrorKind::JsonSyntax,
            "Unexpected trailing bytes after root JSON value.",
        ));
    }
    Ok(value)
}

/// Writes a [`JsonValue`] as strict RFC 8259 UTF-8 JSON into a zero-on-drop [`ScrubbedBuf`].
pub fn write_json(
    value: &JsonValue,
    options: &XmlJsonTranscodeOptions,
) -> Result<ScrubbedBuf, XmlJsonError> {
    options.validate()?;
    let mut out = ScrubbedBuf::with_capacity(256);
    write_value_inner(value, &mut out, options, 0)?;
    Ok(out)
}

fn push_checked(
    out: &mut ScrubbedBuf,
    slice: &[u8],
    options: &XmlJsonTranscodeOptions,
) -> Result<(), XmlJsonError> {
    if out.len().saturating_add(slice.len()) > options.max_document_bytes {
        return Err(XmlJsonError::new(
            XmlJsonErrorKind::LimitExceeded,
            "JSON output exceeds max_document_bytes.",
        ));
    }
    out.extend_from_slice(slice);
    Ok(())
}

pub(crate) fn write_json_string_into(
    out: &mut ScrubbedBuf,
    value: &str,
    options: &XmlJsonTranscodeOptions,
) -> Result<(), XmlJsonError> {
    validate_xml10_text(value)?;
    push_checked(out, b"\"", options)?;
    for ch in value.chars() {
        match ch {
            '"' => push_checked(out, b"\\\"", options)?,
            '\\' => push_checked(out, b"\\\\", options)?,
            '\x08' => push_checked(out, b"\\b", options)?,
            '\x0C' => push_checked(out, b"\\f", options)?,
            '\n' => push_checked(out, b"\\n", options)?,
            '\r' => push_checked(out, b"\\r", options)?,
            '\t' => push_checked(out, b"\\t", options)?,
            c if (c as u32) < 0x20 => {
                let esc = format!("\\u{:04x}", c as u32);
                push_checked(out, esc.as_bytes(), options)?;
            }
            c => {
                let mut tmp = [0u8; 4];
                push_checked(out, c.encode_utf8(&mut tmp).as_bytes(), options)?;
            }
        }
    }
    push_checked(out, b"\"", options)
}

fn write_value_inner(
    value: &JsonValue,
    out: &mut ScrubbedBuf,
    options: &XmlJsonTranscodeOptions,
    depth: usize,
) -> Result<(), XmlJsonError> {
    if depth > options.max_depth.saturating_mul(4).saturating_add(4) {
        return Err(XmlJsonError::new(
            XmlJsonErrorKind::LimitExceeded,
            "JSON nesting depth exceeds limit.",
        ));
    }
    match value {
        JsonValue::Null => push_checked(out, b"null", options),
        JsonValue::Bool(true) => push_checked(out, b"true", options),
        JsonValue::Bool(false) => push_checked(out, b"false", options),
        JsonValue::Number(raw) => {
            if !is_valid_json_number(raw) {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::NonFiniteNumber,
                    "Invalid or non-finite JSON numeric literal.",
                ));
            }
            push_checked(out, raw.as_bytes(), options)
        }
        JsonValue::String(s) => write_json_string_into(out, s.as_str(), options),
        JsonValue::Array(items) => {
            push_checked(out, b"[", options)?;
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    push_checked(out, b",", options)?;
                }
                write_value_inner(item, out, options, depth.saturating_add(1))?;
            }
            push_checked(out, b"]", options)
        }
        JsonValue::Object(entries) => {
            push_checked(out, b"{", options)?;
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    push_checked(out, b",", options)?;
                }
                write_json_string_into(out, k.as_str(), options)?;
                push_checked(out, b":", options)?;
                write_value_inner(v, out, options, depth.saturating_add(1))?;
            }
            push_checked(out, b"}", options)
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    options: &'a XmlJsonTranscodeOptions,
    nodes_seen: usize,
}

impl<'a> JsonParser<'a> {
    fn charge_node(&mut self) -> Result<(), XmlJsonError> {
        let next = self.nodes_seen.saturating_add(1);
        if next > self.options.max_elements {
            return Err(XmlJsonError::new(
                XmlJsonErrorKind::LimitExceeded,
                "JSON node count exceeds max_elements.",
            ));
        }
        self.nodes_seen = next;
        Ok(())
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos = self.pos.saturating_add(1);
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, XmlJsonError> {
        self.charge_node()?;
        if depth > self.options.max_depth.saturating_mul(4).saturating_add(4) {
            return Err(XmlJsonError::new(
                XmlJsonErrorKind::LimitExceeded,
                "JSON nesting depth exceeds max_depth.",
            ));
        }
        match self.peek() {
            Some(b'{') => self.parse_object(depth),
            Some(b'[') => self.parse_array(depth),
            Some(b'"') => self.parse_string().map(JsonValue::String),
            Some(b't') => self.expect_literal(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.expect_literal(b"false", JsonValue::Bool(false)),
            Some(b'n') => self.expect_literal(b"null", JsonValue::Null),
            Some(b'N') | Some(b'I') => Err(XmlJsonError::new(
                XmlJsonErrorKind::NonFiniteNumber,
                "Non-finite JSON numbers (NaN/Infinity) are rejected.",
            )),
            Some(b'-') => {
                if self.bytes.get(self.pos.saturating_add(1)) == Some(&b'I') {
                    return Err(XmlJsonError::new(
                        XmlJsonErrorKind::NonFiniteNumber,
                        "Non-finite JSON numbers (-Infinity) are rejected.",
                    ));
                }
                self.parse_number()
            }
            Some(b) if b.is_ascii_digit() => self.parse_number(),
            Some(_) => Err(XmlJsonError::new(
                XmlJsonErrorKind::JsonSyntax,
                "Unexpected token in JSON input.",
            )),
            None => Err(XmlJsonError::new(
                XmlJsonErrorKind::JsonSyntax,
                "Unexpected EOF in JSON input.",
            )),
        }
    }

    fn expect_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, XmlJsonError> {
        let end = self.pos.saturating_add(lit.len());
        if self.bytes.get(self.pos..end) != Some(lit) {
            return Err(XmlJsonError::new(
                XmlJsonErrorKind::JsonSyntax,
                "Invalid JSON literal.",
            ));
        }
        self.pos = end;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonValue, XmlJsonError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if matches!(b, b'-' | b'+' | b'.' | b'e' | b'E') || b.is_ascii_digit() {
                self.pos = self.pos.saturating_add(1);
                if self.pos.saturating_sub(start) > self.options.max_token_bytes {
                    return Err(XmlJsonError::new(
                        XmlJsonErrorKind::LimitExceeded,
                        "JSON number token exceeds max_token_bytes.",
                    ));
                }
            } else {
                break;
            }
        }
        let slice = self.bytes.get(start..self.pos).unwrap_or(&[]);
        let raw = std::str::from_utf8(slice).map_err(|_| {
            XmlJsonError::new(
                XmlJsonErrorKind::JsonSyntax,
                "Invalid JSON number encoding.",
            )
        })?;
        if !is_valid_json_number(raw) {
            return Err(XmlJsonError::new(
                XmlJsonErrorKind::JsonSyntax,
                "Invalid RFC 8259 JSON number syntax.",
            ));
        }
        Ok(JsonValue::Number(raw.to_owned()))
    }

    fn parse_string(&mut self) -> Result<ScrubbedString, XmlJsonError> {
        self.pos = self.pos.saturating_add(1); // skip opening '"'
        let mut out = ScrubbedString::new();
        while let Some(b) = self.peek() {
            if b == b'"' {
                self.pos = self.pos.saturating_add(1);
                validate_xml10_text(out.as_str())?;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos = self.pos.saturating_add(1);
                let esc = self.peek().ok_or_else(|| {
                    XmlJsonError::new(
                        XmlJsonErrorKind::JsonSyntax,
                        "Unterminated JSON escape sequence.",
                    )
                })?;
                self.pos = self.pos.saturating_add(1);
                let ch = match esc {
                    b'"' => '"',
                    b'\\' => '\\',
                    b'/' => '/',
                    b'b' => '\x08',
                    b'f' => '\x0C',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'u' => self.parse_unicode_escape()?,
                    _ => {
                        return Err(XmlJsonError::new(
                            XmlJsonErrorKind::JsonSyntax,
                            "Invalid JSON escape sequence.",
                        ));
                    }
                };
                if ch == '\0' {
                    return Err(XmlJsonError::new(
                        XmlJsonErrorKind::NulSmuggling,
                        "NUL escape (\\u0000) is prohibited across XML/JSON boundaries.",
                    ));
                }
                let mut tmp = [0u8; 4];
                let enc = ch.encode_utf8(&mut tmp);
                if out.len().saturating_add(enc.len()) > self.options.max_token_bytes {
                    return Err(XmlJsonError::new(
                        XmlJsonErrorKind::LimitExceeded,
                        "JSON string token exceeds max_token_bytes.",
                    ));
                }
                out.push_str(enc);
            } else if b < 0x20 {
                return Err(XmlJsonError::new(
                    if b == 0 {
                        XmlJsonErrorKind::NulSmuggling
                    } else {
                        XmlJsonErrorKind::JsonSyntax
                    },
                    "Unescaped control character in JSON string.",
                ));
            } else {
                let start = self.pos;
                self.pos = self.pos.saturating_add(1);
                while let Some(next_b) = self.peek() {
                    if next_b == b'"' || next_b == b'\\' || next_b < 0x20 {
                        break;
                    }
                    self.pos = self.pos.saturating_add(1);
                    if out.len().saturating_add(self.pos.saturating_sub(start))
                        > self.options.max_token_bytes
                    {
                        return Err(XmlJsonError::new(
                            XmlJsonErrorKind::LimitExceeded,
                            "JSON string token exceeds max_token_bytes.",
                        ));
                    }
                }
                let chunk = self.bytes.get(start..self.pos).unwrap_or(&[]);
                let s = std::str::from_utf8(chunk).map_err(|_| {
                    XmlJsonError::new(
                        XmlJsonErrorKind::JsonSyntax,
                        "Invalid UTF-8 in JSON string.",
                    )
                })?;
                out.push_str(s);
            }
        }
        Err(XmlJsonError::new(
            XmlJsonErrorKind::JsonSyntax,
            "Unterminated JSON string literal.",
        ))
    }

    fn parse_unicode_escape(&mut self) -> Result<char, XmlJsonError> {
        let code = self.parse_hex4()?;
        if (0xD800..=0xDBFF).contains(&code) {
            // High surrogate must be followed by `\uXXXX` low surrogate.
            if self.bytes.get(self.pos..self.pos.saturating_add(2)) != Some(b"\\u") {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::IllegalCharacter,
                    "Unpaired UTF-16 high surrogate in JSON string.",
                ));
            }
            self.pos = self.pos.saturating_add(2);
            let low = self.parse_hex4()?;
            if !(0xDC00..=0xDFFF).contains(&low) {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::IllegalCharacter,
                    "Invalid UTF-16 low surrogate in JSON string.",
                ));
            }
            let scalar = 0x10000u32
                .saturating_add(u32::from(code - 0xD800) << 10)
                .saturating_add(u32::from(low - 0xDC00));
            return char::from_u32(scalar).ok_or_else(|| {
                XmlJsonError::new(
                    XmlJsonErrorKind::IllegalCharacter,
                    "Invalid Unicode scalar value.",
                )
            });
        }
        if (0xDC00..=0xDFFF).contains(&code) {
            return Err(XmlJsonError::new(
                XmlJsonErrorKind::IllegalCharacter,
                "Unpaired UTF-16 low surrogate in JSON string.",
            ));
        }
        char::from_u32(u32::from(code)).ok_or_else(|| {
            XmlJsonError::new(
                XmlJsonErrorKind::IllegalCharacter,
                "Invalid Unicode scalar value.",
            )
        })
    }

    fn parse_hex4(&mut self) -> Result<u16, XmlJsonError> {
        let end = self.pos.saturating_add(4);
        let digits = self.bytes.get(self.pos..end).ok_or_else(|| {
            XmlJsonError::new(
                XmlJsonErrorKind::JsonSyntax,
                "Truncated \\uXXXX escape in JSON string.",
            )
        })?;
        self.pos = end;
        let mut val = 0u16;
        for &b in digits {
            let nibble = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => {
                    return Err(XmlJsonError::new(
                        XmlJsonErrorKind::JsonSyntax,
                        "Invalid hex digit in \\uXXXX escape.",
                    ));
                }
            };
            val = (val << 4) | nibble;
        }
        Ok(val)
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, XmlJsonError> {
        self.pos = self.pos.saturating_add(1); // skip '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos = self.pos.saturating_add(1);
            return Ok(JsonValue::Array(items));
        }
        loop {
            self.skip_ws();
            items.push(self.parse_value(depth.saturating_add(1))?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos = self.pos.saturating_add(1);
                }
                Some(b']') => {
                    self.pos = self.pos.saturating_add(1);
                    return Ok(JsonValue::Array(items));
                }
                _ => {
                    return Err(XmlJsonError::new(
                        XmlJsonErrorKind::JsonSyntax,
                        "Expected ',' or ']' in JSON array.",
                    ));
                }
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, XmlJsonError> {
        self.pos = self.pos.saturating_add(1); // skip '{'
        let mut entries: Vec<(String, JsonValue)> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos = self.pos.saturating_add(1);
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::JsonSyntax,
                    "Expected string key in JSON object.",
                ));
            }
            let key = self.parse_string()?;
            let key_owned = key.as_str().to_owned();
            if self.options.reject_duplicate_json_keys && !seen.insert(key_owned.clone()) {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::DuplicateKey,
                    "Duplicate key in JSON object.",
                ));
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(XmlJsonError::new(
                    XmlJsonErrorKind::JsonSyntax,
                    "Expected ':' after JSON object key.",
                ));
            }
            self.pos = self.pos.saturating_add(1);
            self.skip_ws();
            let val = self.parse_value(depth.saturating_add(1))?;
            entries.push((key_owned, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos = self.pos.saturating_add(1);
                }
                Some(b'}') => {
                    self.pos = self.pos.saturating_add(1);
                    return Ok(JsonValue::Object(entries));
                }
                _ => {
                    return Err(XmlJsonError::new(
                        XmlJsonErrorKind::JsonSyntax,
                        "Expected ',' or '}' in JSON object.",
                    ));
                }
            }
        }
    }
}
