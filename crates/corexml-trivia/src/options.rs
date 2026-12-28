//! Bounded options for lossless UTF-8 XML trivia parsing.

/// Resource quotas enforced by [`crate::XmlTriviaDocument::parse`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlTriviaOptions {
    /// Maximum UTF-8 input bytes (default 16 MiB).
    pub max_input_bytes: usize,
    /// Maximum XML element nesting depth (default 64).
    pub max_depth: usize,
    /// Maximum attributes per element (default 64).
    pub max_attributes: usize,
    /// Maximum XML name length in bytes (default 1,024).
    pub max_name_length: usize,
}

impl Default for XmlTriviaOptions {
    fn default() -> Self {
        Self {
            max_input_bytes: 16 * 1024 * 1024,
            max_depth: 64,
            max_attributes: 64,
            max_name_length: 1_024,
        }
    }
}
