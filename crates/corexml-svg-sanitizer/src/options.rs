//! Options and sanitization telemetry report for `corexml-svg-sanitizer`.

/// Security and DoS-prevention bounds enforced by [`crate::sanitize_svg`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SvgSanitizerOptions {
    /// Maximum UTF-8 input bytes (default 4 MiB).
    pub max_input_bytes: usize,
    /// Maximum XML element nesting depth (default 64).
    pub max_depth: usize,
    /// Maximum total elements scanned (default 16,384).
    pub max_elements: usize,
    /// Maximum attributes per element (default 64).
    pub max_attributes_per_element: usize,
    /// Maximum `<use>` reference nesting depth (default 8).
    pub max_use_depth: usize,
    /// Maximum expanded `<use>` instances before aborting DAG bombs (default 256).
    pub max_use_expansions: usize,
    /// Allow `data:image/png;base64,...` / `jpeg` / `webp` raster URIs (default `false`).
    pub allow_data_raster_images: bool,
}

impl Default for SvgSanitizerOptions {
    fn default() -> Self {
        Self {
            max_input_bytes: 4 * 1024 * 1024,
            max_depth: 64,
            max_elements: 16_384,
            max_attributes_per_element: 64,
            max_use_depth: 8,
            max_use_expansions: 256,
            allow_data_raster_images: false,
        }
    }
}

/// Counts of stripped constructs recorded during sanitization.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SvgSanitizationReport {
    /// Disallowed element subtrees dropped (without hoisting text).
    pub removed_elements: usize,
    /// Disallowed or unsafe attributes stripped.
    pub removed_attributes: usize,
    /// Unsafe CSS declarations stripped from `style` attributes.
    pub removed_css_declarations: usize,
    /// Comments and processing instructions dropped.
    pub removed_comments_or_pis: usize,
}
