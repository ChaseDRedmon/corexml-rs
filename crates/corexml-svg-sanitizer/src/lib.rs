//! Fail-closed, zero-`unsafe` allowlist SVG 1.1 / SVG 2 sanitizer with XSS, SSRF, DTD, CSS, and
//! `<use>` DAG cycle / expansion-bomb protection ported from `CoreXml.Svg.Sanitizer`.

#![forbid(unsafe_code)]

pub mod allowlist;
pub mod error;
pub mod options;
pub mod sanitizer;

pub use error::{SvgSanitizationError, SvgSanitizationFailureKind};
pub use options::{SvgSanitizationReport, SvgSanitizerOptions};
pub use sanitizer::sanitize_svg;
