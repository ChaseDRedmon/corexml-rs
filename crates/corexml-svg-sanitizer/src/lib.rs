//! Fail-closed, zero-`unsafe` allowlist SVG 1.1 (2e) / SVG 2 sanitizer with XSS, SSRF, DTD,
//! inline & `<style>` CSS filtering, and `<use>` DAG cycle / expansion-bomb protection ported
//! from `CoreXml.Svg.Sanitizer`.

#![forbid(unsafe_code)]

pub mod allowlist;
pub mod css_uri;
pub mod error;
pub mod options;
pub mod sanitizer;
pub mod use_graph;

pub use error::{SvgSanitizationError, SvgSanitizationFailureKind};
pub use options::{
    SvgSanitizationFinding, SvgSanitizationFindingKind, SvgSanitizationReport, SvgSanitizerConfig,
    SvgSanitizerOptions,
};
pub use sanitizer::{SvgSanitizer, sanitize_svg};
pub use use_graph::SvgUseGraphValidator;
