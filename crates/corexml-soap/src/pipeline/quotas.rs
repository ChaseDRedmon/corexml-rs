//! Configurable structural and byte quotas for SOAP 1.2 envelope parsing.

/// Hard limits enforced during streaming SOAP 1.2 XML parsing.
///
/// The parser aborts immediately with a SOAP 1.2 `Sender` fault as soon as any
/// configured limit is crossed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SoapQuotas {
    /// Maximum XML element nesting depth (root `<s:Envelope>` is depth 1).
    ///
    /// Default: `64`.
    pub max_xml_depth: usize,
    /// Maximum number of attributes (including `xmlns` declarations) per element.
    ///
    /// Default: `64`.
    pub max_attributes_per_element: usize,
    /// Maximum number of direct child blocks allowed inside `<s:Header>`.
    ///
    /// Default: `64`.
    pub max_header_blocks: usize,
    /// Maximum byte length of the serialized root SOAP 1.2 XML envelope.
    ///
    /// Default: 4 MiB (`4 * 1024 * 1024`).
    pub max_envelope_bytes: usize,
}

impl Default for SoapQuotas {
    fn default() -> Self {
        Self {
            max_xml_depth: 64,
            max_attributes_per_element: 64,
            max_header_blocks: 64,
            max_envelope_bytes: 4 * 1024 * 1024,
        }
    }
}
