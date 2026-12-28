//! Normative XBRL namespaces, arcroles, bounded limits, exact decimal math (`XbrlDecimal`),
//! path-confinement helpers, and error types.

use std::cmp::Ordering;
use std::fmt;

use thiserror::Error;

/// XBRL 2.1 instance namespace URI.
pub const NS_XBRLI: &str = "http://www.xbrl.org/2003/instance";
/// XBRL 2.1 linkbase namespace URI.
pub const NS_LINK: &str = "http://www.xbrl.org/2003/linkbase";
/// W3C XLink namespace URI.
pub const NS_XLINK: &str = "http://www.w3.org/1999/xlink";
/// XBRL Dimensions 1.0 instance namespace URI.
pub const NS_XBRLDI: &str = "http://xbrl.org/2006/xbrldi";
/// XBRL Dimensions 1.0 taxonomy namespace URI.
pub const NS_XBRLDT: &str = "http://xbrl.org/2005/xbrldt";
/// Inline XBRL 1.1 namespace URI.
pub const NS_IX11: &str = "http://www.xbrl.org/2013/inlineXBRL";
/// Inline XBRL 1.0 namespace URI.
pub const NS_IX10: &str = "http://www.xbrl.org/2008/inlineXBRL";
/// Inline XBRL Transformation Registry 3 namespace URI.
pub const NS_IXT3: &str = "http://www.xbrl.org/inlineXBRL/transformation/2015-02-26";
/// Inline XBRL Transformation Registry 4 namespace URI.
pub const NS_IXT4: &str = "http://www.xbrl.org/inlineXBRL/transformation/2020-02-12";
/// Inline XBRL Transformation Registry 5 namespace URI.
pub const NS_IXT5: &str = "http://www.xbrl.org/inlineXBRL/transformation/2022-02-16";
/// XHTML namespace URI.
pub const NS_XHTML: &str = "http://www.w3.org/1999/xhtml";
/// Taxonomy Package 1.0 metadata namespace URI.
pub const NS_TAXONOMY_PACKAGE: &str = "http://xbrl.org/2016/taxonomy-package";
/// OASIS XML Catalog namespace URI.
pub const NS_CATALOG: &str = "urn:oasis:names:tc:entity:xmlns:xml:catalog";
/// OIM 1.0 xBRL-JSON document type URI.
pub const NS_OIM_JSON_DOCUMENT_TYPE: &str = "https://xbrl.org/2021/xbrl-json";
/// OIM 1.0 xBRL-CSV document type URI.
pub const NS_OIM_CSV_DOCUMENT_TYPE: &str = "https://xbrl.org/2021/xbrl-csv";
/// W3C XML Schema namespace URI.
pub const NS_XSD: &str = "http://www.w3.org/2001/XMLSchema";
/// W3C XML Schema Instance namespace URI.
pub const NS_XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";
/// W3C XML namespace URI.
pub const NS_XML: &str = "http://www.w3.org/XML/1998/namespace";
/// ISO 4217 currency measure namespace URI.
pub const NS_ISO4217: &str = "http://www.xbrl.org/2003/iso4217";
/// XBRL Formula 1.0 value assertion namespace URI.
pub const NS_VALUE_ASSERTION: &str = "http://xbrl.org/2008/assertion/value";
/// XBRL Formula 1.0 existence assertion namespace URI.
pub const NS_EXISTENCE_ASSERTION: &str = "http://xbrl.org/2008/assertion/existence";
/// XBRL Formula 1.0 consistency assertion namespace URI.
pub const NS_CONSISTENCY_ASSERTION: &str = "http://xbrl.org/2008/assertion/consistency";
/// XBRL Variables 1.0 namespace URI.
pub const NS_VARIABLE: &str = "http://xbrl.org/2008/variable";
/// XBRL Concept Filter namespace URI.
pub const NS_CONCEPT_FILTER: &str = "http://xbrl.org/2008/filter/concept";
/// XBRL Table Linkbase 1.0 namespace URI.
pub const NS_TABLE: &str = "http://xbrl.org/2014/table";

/// XDT 1.0 `hypercube-dimension` arcrole URI.
pub const ARCROLE_HYPERCUBE_DIMENSION: &str = "http://xbrl.org/int/dim/arcrole/hypercube-dimension";
/// XDT 1.0 `all` arcrole URI.
pub const ARCROLE_ALL: &str = "http://xbrl.org/int/dim/arcrole/all";
/// XDT 1.0 `notAll` arcrole URI.
pub const ARCROLE_NOT_ALL: &str = "http://xbrl.org/int/dim/arcrole/notAll";
/// XDT 1.0 `dimension-domain` arcrole URI.
pub const ARCROLE_DIMENSION_DOMAIN: &str = "http://xbrl.org/int/dim/arcrole/dimension-domain";
/// XDT 1.0 `domain-member` arcrole URI.
pub const ARCROLE_DOMAIN_MEMBER: &str = "http://xbrl.org/int/dim/arcrole/domain-member";
/// XDT 1.0 `dimension-default` arcrole URI.
pub const ARCROLE_DIMENSION_DEFAULT: &str = "http://xbrl.org/int/dim/arcrole/dimension-default";
/// XBRL 2.1 `fact-footnote` arcrole URI.
pub const ARCROLE_FACT_FOOTNOTE: &str = "http://www.xbrl.org/2003/arcrole/fact-footnote";
/// XBRL 2.1 `parent-child` arcrole URI.
pub const ARCROLE_PARENT_CHILD: &str = "http://www.xbrl.org/2003/arcrole/parent-child";
/// XBRL 2.1 `summation-item` arcrole URI.
pub const ARCROLE_SUMMATION_ITEM: &str = "http://www.xbrl.org/2003/arcrole/summation-item";
/// XBRL 2.1 `concept-label` arcrole URI.
pub const ARCROLE_CONCEPT_LABEL: &str = "http://www.xbrl.org/2003/arcrole/concept-label";
/// XBRL 2.1 `concept-reference` arcrole URI.
pub const ARCROLE_CONCEPT_REFERENCE: &str = "http://www.xbrl.org/2003/arcrole/concept-reference";
/// XBRL Formula 1.0 `variable-set` arcrole URI.
pub const ARCROLE_VARIABLE_SET: &str = "http://xbrl.org/arcrole/2008/variable-set";
/// XBRL Formula 1.0 `variable-filter` arcrole URI.
pub const ARCROLE_VARIABLE_FILTER: &str = "http://xbrl.org/arcrole/2008/variable-filter";

/// Categorizes failures raised by [`XbrlError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XbrlFailureKind {
    /// Unspecified XBRL error.
    None,
    /// Malformed or invalid Taxonomy Package 1.0 archive.
    InvalidPackage,
    /// Path traversal, symlink, absolute, UNC, or control-character path violation.
    PathViolation,
    /// Unmapped remote URI or network fetch attempt prohibited by offline catalog policy.
    RemoteReferenceProhibited,
    /// DTD or entity declaration rejected fail-closed.
    DtdProhibited,
    /// Malformed XML input.
    InvalidXml,
    /// Invalid taxonomy schema or linkbase structure.
    InvalidTaxonomy,
    /// Invalid XBRL or Inline XBRL instance structure.
    InvalidInstance,
    /// Duplicate identifier, context, unit, concept, or policy element.
    DuplicateDefinition,
    /// XBRL Dimensions 1.0 constraint violation.
    DimensionViolation,
    /// Cyclic `continuedAt` chain detected in Inline XBRL.
    ContinuationCycle,
    /// Inline XBRL `continuedAt` chain exceeded configured depth limit.
    ContinuationDepthExceeded,
    /// Missing required `xml:lang` attribute on `ix:nonNumeric`.
    MissingLanguage,
    /// Unknown or invalid Inline XBRL transformation format or numeric lexical value.
    InvalidFormat,
    /// Invalid OIM xBRL-JSON or xBRL-CSV document.
    OimError,
    /// Invalid Formula 1.0 or Table Linkbase 1.0 definition or expression.
    FormulaError,
    /// Configured resource quota exceeded.
    LimitExceeded,
}

/// Error returned when XBRL package, DTS, instance, iXBRL, OIM, or formula processing fails.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("[{code}] {message}")]
pub struct XbrlError {
    /// Failure category.
    pub kind: XbrlFailureKind,
    /// Stable diagnostic code.
    pub code: &'static str,
    /// Non-sensitive message.
    pub message: String,
}

impl XbrlError {
    /// Constructs a new [`XbrlError`].
    #[must_use]
    pub fn new(kind: XbrlFailureKind, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            kind,
            code,
            message: message.into(),
        }
    }
}

/// Bounded resource quotas for XBRL package, DTS, instance, iXBRL, and OIM processing.
#[derive(Debug, Clone, PartialEq)]
pub struct XbrlLimits {
    /// Maximum entries permitted in a Taxonomy Package ZIP archive (`10_000`).
    pub max_entries: usize,
    /// Maximum decompressed bytes per ZIP entry (`64 MiB`).
    pub max_entry_bytes: u64,
    /// Maximum aggregate decompressed bytes across a package (`256 MiB`).
    pub max_total_bytes: u64,
    /// Maximum decompression ratio per ZIP entry (`100.0`).
    pub max_compression_ratio: f64,
    /// Maximum XML document byte size (`64 MiB`).
    pub max_document_bytes: usize,
    /// Maximum element nesting depth (`64`).
    pub max_depth: usize,
    /// Maximum DTS documents loaded transitively (`1_024`).
    pub max_dts_documents: usize,
    /// Maximum facts permitted in an instance (`200_000`).
    pub max_facts: usize,
    /// Maximum contexts permitted in an instance (`100_000`).
    pub max_contexts: usize,
    /// Maximum units permitted in an instance (`10_000`).
    pub max_units: usize,
    /// Maximum `continuedAt` chain depth in Inline XBRL (`64`).
    pub max_continuation_depth: usize,
    /// Maximum rows permitted when reading xBRL-CSV tables (`200_000`).
    pub max_csv_rows: usize,
    /// Maximum byte size permitted for xBRL-CSV tables (`64 MiB`).
    pub max_csv_bytes: usize,
}

impl Default for XbrlLimits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_entry_bytes: 64 * 1024 * 1024,
            max_total_bytes: 256 * 1024 * 1024,
            max_compression_ratio: 100.0,
            max_document_bytes: 64 * 1024 * 1024,
            max_depth: 64,
            max_dts_documents: 1_024,
            max_facts: 200_000,
            max_contexts: 100_000,
            max_units: 10_000,
            max_continuation_depth: 64,
            max_csv_rows: 200_000,
            max_csv_bytes: 64 * 1024 * 1024,
        }
    }
}

impl XbrlLimits {
    /// Validates that every configured quota is strictly positive and finite.
    pub fn validate(&self) -> Result<(), XbrlError> {
        if self.max_entries == 0
            || self.max_entry_bytes == 0
            || self.max_total_bytes == 0
            || !self.max_compression_ratio.is_finite()
            || self.max_compression_ratio <= 0.0
            || self.max_document_bytes == 0
            || self.max_depth == 0
            || self.max_dts_documents == 0
            || self.max_facts == 0
            || self.max_contexts == 0
            || self.max_units == 0
            || self.max_continuation_depth == 0
            || self.max_csv_rows == 0
            || self.max_csv_bytes == 0
        {
            return Err(XbrlError::new(
                XbrlFailureKind::LimitExceeded,
                "CXML_XBRL_INVALID_LIMITS",
                "All XBRL resource quotas must be positive and finite.",
            ));
        }
        Ok(())
    }
}

/// Exact scaled base-10 decimal (`mantissa * 10^(-scale)`) with zero IEEE-754 float rounding.
#[derive(Debug, Clone, Copy)]
pub struct XbrlDecimal {
    /// Signed base-10 mantissa.
    pub mantissa: i128,
    /// Non-negative decimal scale (`0..=28`).
    pub scale: u32,
}

impl XbrlDecimal {
    /// Zero decimal constant.
    pub const ZERO: Self = Self {
        mantissa: 0,
        scale: 0,
    };

    /// Parses a strict lexical decimal (optional `+`/`-`, ASCII digits, optional single `.`,
    /// zero scientific notation / NaN / INF).
    pub fn parse(lexical: &str) -> Result<Self, XbrlError> {
        let s = lexical.trim();
        if s.is_empty() {
            return Err(XbrlError::new(
                XbrlFailureKind::InvalidFormat,
                "CXML_XBRL_BAD_DECIMAL",
                "Decimal value cannot be empty.",
            ));
        }
        let (neg, body) = if let Some(r) = s.strip_prefix('-') {
            (true, r)
        } else if let Some(r) = s.strip_prefix('+') {
            (false, r)
        } else {
            (false, s)
        };
        if body.is_empty() {
            return Err(XbrlError::new(
                XbrlFailureKind::InvalidFormat,
                "CXML_XBRL_BAD_DECIMAL",
                "Decimal value contains sign without digits.",
            ));
        }
        let mut mantissa = 0i128;
        let mut scale = 0u32;
        let mut seen_dot = false;
        let mut saw_digit = false;
        for b in body.bytes() {
            if b.is_ascii_digit() {
                saw_digit = true;
                mantissa = mantissa
                    .checked_mul(10)
                    .and_then(|v| v.checked_add(i128::from(b.saturating_sub(b'0'))))
                    .ok_or_else(|| {
                        XbrlError::new(
                            XbrlFailureKind::InvalidFormat,
                            "CXML_XBRL_DECIMAL_OVERFLOW",
                            "Decimal value exceeded 128-bit exact integer range.",
                        )
                    })?;
                if seen_dot {
                    scale = scale.checked_add(1).ok_or_else(|| {
                        XbrlError::new(
                            XbrlFailureKind::InvalidFormat,
                            "CXML_XBRL_DECIMAL_OVERFLOW",
                            "Decimal scale overflowed.",
                        )
                    })?;
                }
            } else if b == b'.' && !seen_dot {
                seen_dot = true;
            } else {
                return Err(XbrlError::new(
                    XbrlFailureKind::InvalidFormat,
                    "CXML_XBRL_BAD_DECIMAL",
                    "Decimal value contains invalid syntax.",
                ));
            }
        }
        if !saw_digit || scale > 28 {
            return Err(XbrlError::new(
                XbrlFailureKind::InvalidFormat,
                "CXML_XBRL_BAD_DECIMAL",
                "Decimal value must contain digits and scale <= 28.",
            ));
        }
        if neg {
            mantissa = mantissa.checked_neg().ok_or_else(|| {
                XbrlError::new(
                    XbrlFailureKind::InvalidFormat,
                    "CXML_XBRL_DECIMAL_OVERFLOW",
                    "Decimal negation overflowed.",
                )
            })?;
        }
        Ok(Self { mantissa, scale })
    }

    /// Negates this exact decimal.
    pub fn negate(self) -> Result<Self, XbrlError> {
        let mantissa = self.mantissa.checked_neg().ok_or_else(|| {
            XbrlError::new(
                XbrlFailureKind::InvalidFormat,
                "CXML_XBRL_DECIMAL_OVERFLOW",
                "Decimal negation overflowed.",
            )
        })?;
        Ok(Self {
            mantissa,
            scale: self.scale,
        })
    }

    /// Multiplies this exact decimal by `10^power` without floating-point rounding.
    pub fn scale_by_pow10(self, power: i32) -> Result<Self, XbrlError> {
        if power == 0 || self.mantissa == 0 {
            return Ok(self);
        }
        if power > 0 {
            let p = u32::try_from(power).unwrap_or(u32::MAX);
            if p <= self.scale {
                Ok(Self {
                    mantissa: self.mantissa,
                    scale: self.scale.saturating_sub(p),
                })
            } else {
                let extra = p.saturating_sub(self.scale);
                let factor = pow10_i128(extra)?;
                let mantissa = self.mantissa.checked_mul(factor).ok_or_else(|| {
                    XbrlError::new(
                        XbrlFailureKind::InvalidFormat,
                        "CXML_XBRL_DECIMAL_OVERFLOW",
                        "Scaling decimal value overflowed 128-bit range.",
                    )
                })?;
                Ok(Self { mantissa, scale: 0 })
            }
        } else {
            let abs_p = power.unsigned_abs();
            let new_scale = self.scale.checked_add(abs_p).ok_or_else(|| {
                XbrlError::new(
                    XbrlFailureKind::InvalidFormat,
                    "CXML_XBRL_DECIMAL_OVERFLOW",
                    "Negative scale exponent overflowed.",
                )
            })?;
            if new_scale > 28 {
                return Err(XbrlError::new(
                    XbrlFailureKind::InvalidFormat,
                    "CXML_XBRL_DECIMAL_OVERFLOW",
                    "Scaled decimal exceeds maximum precision of 28 fractional digits.",
                ));
            }
            Ok(Self {
                mantissa: self.mantissa,
                scale: new_scale,
            })
        }
    }

    /// Computes `|self - other|` exactly when representable in 128 bits.
    pub fn abs_diff(self, other: Self) -> Result<Self, XbrlError> {
        let target_scale = self.scale.max(other.scale);
        let a = self.align_to(target_scale)?;
        let b = other.align_to(target_scale)?;
        let diff = a.checked_sub(b).ok_or_else(|| {
            XbrlError::new(
                XbrlFailureKind::InvalidFormat,
                "CXML_XBRL_DECIMAL_OVERFLOW",
                "Decimal subtraction overflowed.",
            )
        })?;
        let abs_m = diff.checked_abs().ok_or_else(|| {
            XbrlError::new(
                XbrlFailureKind::InvalidFormat,
                "CXML_XBRL_DECIMAL_OVERFLOW",
                "Decimal absolute value overflowed.",
            )
        })?;
        Ok(Self {
            mantissa: abs_m,
            scale: target_scale,
        })
    }

    /// Normalizes trailing fractional zeros for canonical comparison.
    #[must_use]
    pub fn normalize(mut self) -> Self {
        if self.mantissa == 0 {
            return Self::ZERO;
        }
        while self.scale > 0 && self.mantissa % 10 == 0 {
            self.mantissa /= 10;
            self.scale = self.scale.saturating_sub(1);
        }
        self
    }

    fn align_to(self, target_scale: u32) -> Result<i128, XbrlError> {
        let delta = target_scale.saturating_sub(self.scale);
        let factor = pow10_i128(delta)?;
        self.mantissa.checked_mul(factor).ok_or_else(|| {
            XbrlError::new(
                XbrlFailureKind::InvalidFormat,
                "CXML_XBRL_DECIMAL_OVERFLOW",
                "Decimal alignment overflowed.",
            )
        })
    }
}

impl PartialEq for XbrlDecimal {
    fn eq(&self, other: &Self) -> bool {
        let a = self.normalize();
        let b = other.normalize();
        a.mantissa == b.mantissa && a.scale == b.scale
    }
}

impl Eq for XbrlDecimal {}

impl PartialOrd for XbrlDecimal {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for XbrlDecimal {
    fn cmp(&self, other: &Self) -> Ordering {
        let target_scale = self.scale.max(other.scale);
        match (self.align_to(target_scale), other.align_to(target_scale)) {
            (Ok(a), Ok(b)) => a.cmp(&b),
            _ => self.mantissa.signum().cmp(&other.mantissa.signum()),
        }
    }
}

impl fmt::Display for XbrlDecimal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.mantissa == 0 {
            if self.scale == 0 {
                return f.write_str("0");
            }
            write!(f, "0.")?;
            for _ in 0..self.scale {
                f.write_str("0")?;
            }
            return Ok(());
        }
        let neg = self.mantissa < 0;
        let digits = self.mantissa.unsigned_abs().to_string();
        if neg {
            f.write_str("-")?;
        }
        let scale = self.scale as usize;
        if scale == 0 {
            return f.write_str(&digits);
        }
        if digits.len() <= scale {
            f.write_str("0.")?;
            for _ in 0..scale.saturating_sub(digits.len()) {
                f.write_str("0")?;
            }
            f.write_str(&digits)
        } else {
            let split = digits.len().saturating_sub(scale);
            let int_part = digits.get(..split).unwrap_or("0");
            let frac_part = digits.get(split..).unwrap_or("");
            write!(f, "{int_part}.{frac_part}")
        }
    }
}

fn pow10_i128(exp: u32) -> Result<i128, XbrlError> {
    10i128.checked_pow(exp).ok_or_else(|| {
        XbrlError::new(
            XbrlFailureKind::InvalidFormat,
            "CXML_XBRL_DECIMAL_OVERFLOW",
            "Power of ten overflowed 128-bit range.",
        )
    })
}

/// Validates that `s` is a valid lexical decimal (strictly no scientific notation / NaN / INF).
#[must_use]
pub fn is_valid_lexical_decimal(s: &str) -> bool {
    XbrlDecimal::parse(s).is_ok()
}

/// Returns `true` if `s` contains ASCII control characters.
#[must_use]
pub fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7F)
}

/// Returns `true` if `uri` is a remote or UNC URI (`http:`, `https:`, `ftp:`, `\\`, `//`, remote `file://`).
#[must_use]
pub fn is_remote_or_unc_uri(uri: &str) -> bool {
    let t = uri.trim_start();
    if t.starts_with("\\\\") || t.starts_with("//") {
        return true;
    }
    let Some(colon) = t.find(':') else {
        return false;
    };
    if colon < 2 {
        return false;
    }
    let scheme = t.get(..colon).unwrap_or("");
    if !scheme
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return false;
    }
    if scheme.eq_ignore_ascii_case("urn") {
        return false;
    }
    if scheme.eq_ignore_ascii_case("file") {
        let after = t.get(colon.saturating_add(1)..).unwrap_or("");
        if let Some(rest) = after.strip_prefix("//") {
            return !rest.starts_with('/')
                && !rest
                    .get(..10)
                    .is_some_and(|p| p.eq_ignore_ascii_case("localhost/"));
        }
        return false;
    }
    true
}

/// Returns the parent directory prefix of a POSIX-style package path.
#[must_use]
pub fn package_dir_name(path: &str) -> &str {
    match path.rfind('/') {
        Some(idx) => path.get(..idx).unwrap_or(""),
        None => "",
    }
}

/// Normalizes a relative package reference against `base_dir`, rejecting traversal/backslashes.
pub fn normalize_relative_package_path(raw_uri: &str, base_dir: &str) -> Result<String, XbrlError> {
    if has_control_chars(raw_uri) || raw_uri.contains('\\') || raw_uri.starts_with('/') {
        return Err(XbrlError::new(
            XbrlFailureKind::PathViolation,
            "CXML_XBRL_BAD_PATH",
            "Package reference contains prohibited path characters.",
        ));
    }
    let combined = if base_dir.is_empty() {
        raw_uri.to_owned()
    } else {
        format!("{base_dir}/{raw_uri}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in combined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(XbrlError::new(
                        XbrlFailureKind::PathViolation,
                        "CXML_XBRL_PATH_TRAVERSAL",
                        "Package reference escapes archive root via '..'.",
                    ));
                }
            }
            s => parts.push(s),
        }
    }
    Ok(parts.join("/"))
}

/// Ensures `candidate` stays strictly under `prefix/` without escape.
pub fn ensure_contained_within_prefix(candidate: &str, prefix: &str) -> Result<(), XbrlError> {
    let required = format!("{prefix}/");
    if candidate == prefix || candidate.starts_with(&required) {
        Ok(())
    } else {
        Err(XbrlError::new(
            XbrlFailureKind::PathViolation,
            "CXML_XBRL_PREFIX_ESCAPE",
            "Resolved taxonomy path escaped package root directory.",
        ))
    }
}

/// Parses UTF-8 XML strictly into an [`XmlDocument`] refusing DTDs and enforcing `limits`.
pub(crate) fn parse_doc_strict(
    utf8_xml: &[u8],
    limits: &XbrlLimits,
) -> Result<corexml_dom::XmlDocument, XbrlError> {
    if utf8_xml.len() > limits.max_document_bytes {
        return Err(XbrlError::new(
            XbrlFailureKind::LimitExceeded,
            "CXML_XBRL_DOC_TOO_LARGE",
            "XML document exceeds max_document_bytes.",
        ));
    }
    corexml_dom::XmlDocument::parse(
        utf8_xml,
        corexml_dom::XmlDocumentOptions {
            max_document_bytes: limits.max_document_bytes,
            reader_options: corexml_core::Utf8XmlReaderOptions {
                max_depth: limits.max_depth,
                max_document_bytes: limits.max_document_bytes,
                allow_dtd: false,
                ..corexml_core::Utf8XmlReaderOptions::default()
            },
            ..corexml_dom::XmlDocumentOptions::default()
        },
    )
    .map_err(|err| {
        if err.kind == corexml_core::XmlProcessingFailureKind::DtdProhibited {
            XbrlError::new(
                XbrlFailureKind::DtdProhibited,
                "CXML_XBRL_DTD_PROHIBITED",
                "DTD/DOCTYPE declarations are prohibited in XBRL documents.",
            )
        } else {
            XbrlError::new(
                XbrlFailureKind::InvalidXml,
                "CXML_XBRL_INVALID_XML",
                format!("Failed to parse XBRL XML: {err}"),
            )
        }
    })
}
