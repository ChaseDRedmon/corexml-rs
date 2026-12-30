//! Configurable hard limits for inbound SOAP and MTOM/XOP parsing.

/// Hard byte and structural quotas enforced during streaming inbound parsing.
///
/// The parser aborts immediately upon crossing any limit without buffering
/// further bytes from the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MtomQuotas {
    /// Maximum length in bytes of a single MIME part header line (after obs-fold unfolding).
    ///
    /// Default: 8 KiB.
    pub max_header_line_bytes: usize,
    /// Maximum number of header fields permitted on a single MIME part.
    ///
    /// Default: 32.
    pub max_headers_per_part: usize,
    /// Maximum total number of MIME parts (root SOAP envelope plus attachments).
    ///
    /// Default: 64.
    pub max_parts: usize,
    /// Maximum decoded byte length of the root SOAP XML envelope.
    ///
    /// Default: 4 MiB.
    pub max_root_xml_bytes: usize,
    /// Maximum byte length of any single binary attachment part.
    ///
    /// Default: 50 MiB.
    pub max_attachment_bytes: u64,
    /// Maximum total wire bytes read from the inbound HTTP body
    /// (including MIME preamble, boundaries, headers, root XML, attachments, and epilogue).
    ///
    /// Default: 256 MiB.
    pub max_total_bytes: u64,
}

impl Default for MtomQuotas {
    fn default() -> Self {
        Self {
            max_header_line_bytes: 8 * 1024,
            max_headers_per_part: 32,
            max_parts: 64,
            max_root_xml_bytes: 4 * 1024 * 1024,
            max_attachment_bytes: 50 * 1024 * 1024,
            max_total_bytes: 256 * 1024 * 1024,
        }
    }
}
