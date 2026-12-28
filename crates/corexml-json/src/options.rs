//! Bounded transcoding options mirroring CoreXml's `XmlJsonTranscodeOptions`.

use corexml_core::{Utf8XmlReaderOptions, Utf8XmlWriterOptions};

use crate::error::{XmlJsonError, XmlJsonErrorKind};

/// Resource limits and wire-name conventions for XML↔JSON transcoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlJsonTranscodeOptions {
    /// Prefix for convention-mode attribute keys (default `"@"`).
    pub attribute_prefix: String,
    /// Key for convention-mode text content (default `"#text"`).
    pub text_key: String,
    /// Maximum XML element / JSON container nesting depth (default `64`).
    pub max_depth: usize,
    /// Maximum total XML elements or JSON nodes processed (default `500_000`).
    pub max_elements: usize,
    /// Maximum attributes per XML start tag (default `256`).
    pub max_attributes: usize,
    /// Maximum UTF-8 bytes in a single token or scalar value (default `1 MiB`).
    pub max_token_bytes: usize,
    /// Maximum buffered bytes per pending convention/attribute stage (default `1 MiB`).
    pub max_buffered_bytes: usize,
    /// Maximum input or output document byte length (default `64 MiB`).
    pub max_document_bytes: usize,
    /// Maximum character-reference body length in XML inputs (default `Some(10)`).
    pub max_char_ref_length: Option<usize>,
    /// Reject processing instructions (`<?...?>`) fail-closed (default `true`).
    pub reject_processing_instructions: bool,
    /// Reject duplicate object keys in JSON input (default `true`).
    pub reject_duplicate_json_keys: bool,
    /// Zero internal scratch and output buffers on drop (default `true`).
    pub zero_buffers_on_drop: bool,
}

impl Default for XmlJsonTranscodeOptions {
    fn default() -> Self {
        Self {
            attribute_prefix: "@".to_owned(),
            text_key: "#text".to_owned(),
            max_depth: 64,
            max_elements: 500_000,
            max_attributes: 256,
            max_token_bytes: 1024 * 1024,
            max_buffered_bytes: 1024 * 1024,
            max_document_bytes: 64 * 1024 * 1024,
            max_char_ref_length: Some(10),
            reject_processing_instructions: true,
            reject_duplicate_json_keys: true,
            zero_buffers_on_drop: true,
        }
    }
}

impl XmlJsonTranscodeOptions {
    /// Validates option bounds and marker-prefix non-collision invariants.
    pub fn validate(&self) -> Result<(), XmlJsonError> {
        let Some(attr_first) = self.attribute_prefix.chars().next() else {
            return Err(XmlJsonError::new(
                XmlJsonErrorKind::InvalidOptions,
                "attribute_prefix must not be empty.",
            ));
        };
        let Some(text_first) = self.text_key.chars().next() else {
            return Err(XmlJsonError::new(
                XmlJsonErrorKind::InvalidOptions,
                "text_key must not be empty.",
            ));
        };
        if is_xml_name_start_like(attr_first)
            || is_xml_name_start_like(text_first)
            || self.text_key.starts_with(self.attribute_prefix.as_str())
        {
            return Err(XmlJsonError::new(
                XmlJsonErrorKind::InvalidOptions,
                "attribute_prefix and text_key must be distinct non-name markers.",
            ));
        }
        if self.max_depth == 0 || self.max_depth > 4096 {
            return Err(XmlJsonError::new(
                XmlJsonErrorKind::InvalidOptions,
                "max_depth must be between 1 and 4096.",
            ));
        }
        if self.max_elements == 0 {
            return Err(XmlJsonError::new(
                XmlJsonErrorKind::InvalidOptions,
                "max_elements must be greater than zero.",
            ));
        }
        if self.max_attributes > 65_535 {
            return Err(XmlJsonError::new(
                XmlJsonErrorKind::InvalidOptions,
                "max_attributes must not exceed 65535.",
            ));
        }
        if self.max_token_bytes == 0 || self.max_token_bytes > 128 * 1024 * 1024 {
            return Err(XmlJsonError::new(
                XmlJsonErrorKind::InvalidOptions,
                "max_token_bytes must be between 1 and 128 MiB.",
            ));
        }
        if self.max_buffered_bytes == 0 || self.max_buffered_bytes > 128 * 1024 * 1024 {
            return Err(XmlJsonError::new(
                XmlJsonErrorKind::InvalidOptions,
                "max_buffered_bytes must be between 1 and 128 MiB.",
            ));
        }
        if self.max_document_bytes == 0 {
            return Err(XmlJsonError::new(
                XmlJsonErrorKind::InvalidOptions,
                "max_document_bytes must be greater than zero.",
            ));
        }
        Ok(())
    }

    /// Derives strict fail-closed [`Utf8XmlReaderOptions`] (`allow_dtd` is always `false`).
    #[must_use]
    pub fn reader_options(&self) -> Utf8XmlReaderOptions {
        Utf8XmlReaderOptions {
            max_depth: self.max_depth,
            max_document_bytes: self.max_document_bytes,
            max_attributes_per_element: self.max_attributes,
            max_char_ref_length: self.max_char_ref_length,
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
            max_attributes_per_element: self.max_attributes,
            zero_buffers_on_drop: self.zero_buffers_on_drop,
            validate_names: true,
            prevent_breakouts: true,
            ..Utf8XmlWriterOptions::default()
        }
    }
}

fn is_xml_name_start_like(c: char) -> bool {
    !c.is_ascii() || c.is_ascii_alphabetic() || matches!(c, '_' | ':')
}
