//! GML/CityGML/OWS namespace constants, error types, and SRS metadata parsing.

use corexml_dom::XmlElementView;
use thiserror::Error;

/// GML 3.2 namespace URI.
pub const GML_32_NS: &str = "http://www.opengis.net/gml/3.2";
/// GML 3.1.1 namespace URI.
pub const GML_31_NS: &str = "http://www.opengis.net/gml";
/// GML 3.3 compact encoding namespace URI.
pub const GML_33_NS: &str = "http://www.opengis.net/gml/3.3/ce";
/// W3C XLink namespace URI.
pub const XLINK_NS: &str = "http://www.w3.org/1999/xlink";
/// CityGML 2.0 core namespace URI.
pub const CITYGML_20_NS: &str = "http://www.opengis.net/citygml/2.0";
/// CityGML 3.0 core namespace URI.
pub const CITYGML_30_NS: &str = "http://www.opengis.net/citygml/3.0";
/// OWS 1.1 namespace URI.
pub const OWS_11_NS: &str = "http://www.opengis.net/ows/1.1";
/// OWS 2.0 namespace URI.
pub const OWS_20_NS: &str = "http://www.opengis.net/ows/2.0";

/// Returns `true` when `ns` is a supported GML 3.1, 3.2, or 3.3 namespace URI.
#[must_use]
pub fn is_gml_namespace(ns: &str) -> bool {
    ns == GML_32_NS || ns == GML_31_NS || ns == GML_33_NS
}

/// Failure categories emitted by `corexml-gml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GmlFailureKind {
    /// Malformed XML or prohibited DTD.
    InvalidXml,
    /// Invalid GML/CityGML/OWS element structure.
    InvalidStructure,
    /// Invalid coordinate token, dimension mismatch, or non-finite value.
    InvalidCoordinate,
    /// Duplicate `gml:id` or `xml:id` detected.
    DuplicateId,
    /// Cycle detected during `xlink:href` traversal.
    CycleDetected,
    /// Unresolved or forbidden external reference.
    ReferenceResolutionFailed,
    /// Configured coordinate, token, depth, or graph limit exceeded.
    LimitExceeded,
}

/// Error returned by `corexml-gml`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{kind:?}] {message}")]
pub struct GmlError {
    /// Failure category.
    pub kind: GmlFailureKind,
    /// Diagnostic description.
    pub message: String,
    /// Optional target ID, element, or URI.
    pub target: Option<String>,
}

impl GmlError {
    /// Constructs a new [`GmlError`].
    #[must_use]
    pub fn new(kind: GmlFailureKind, message: impl Into<String>, target: Option<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            target,
        }
    }
}

/// Spatial reference system metadata extracted from a GML geometry or `<gml:posList>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GmlSrsMetadata {
    /// Optional `srsName` attribute.
    pub srs_name: Option<String>,
    /// Positive `srsDimension` (`2` by default).
    pub srs_dimension: usize,
    /// Optional `axisLabels` tokens matching `srs_dimension`.
    pub axis_labels: Vec<String>,
    /// Optional `uomLabels` tokens matching `srs_dimension`.
    pub uom_labels: Vec<String>,
    /// Optional declared tuple `count`.
    pub count: Option<u64>,
}

impl Default for GmlSrsMetadata {
    fn default() -> Self {
        Self {
            srs_name: None,
            srs_dimension: 2,
            axis_labels: Vec::new(),
            uom_labels: Vec::new(),
            count: None,
        }
    }
}

impl GmlSrsMetadata {
    /// Extracts and validates SRS metadata from `element`.
    pub fn from_element(element: XmlElementView<'_>, default_dim: usize) -> Result<Self, GmlError> {
        let srs_name = element.attribute("srsName", "").map(str::to_owned);
        let dim = match element.attribute("srsDimension", "") {
            Some(raw) if !raw.trim().is_empty() => raw.trim().parse::<usize>().map_err(|_| {
                GmlError::new(
                    GmlFailureKind::InvalidCoordinate,
                    "Invalid srsDimension integer.",
                    Some(element.local_name().to_owned()),
                )
            })?,
            _ => default_dim,
        };
        Self::validate_parts(
            srs_name,
            dim,
            element.attribute("axisLabels", ""),
            element.attribute("uomLabels", ""),
            element.attribute("count", ""),
            element.local_name(),
        )
    }

    pub(crate) fn validate_parts(
        srs_name: Option<String>,
        dim: usize,
        axis_raw: Option<&str>,
        uom_raw: Option<&str>,
        count_raw: Option<&str>,
        target: &str,
    ) -> Result<Self, GmlError> {
        if dim == 0 {
            return Err(GmlError::new(
                GmlFailureKind::InvalidCoordinate,
                "srsDimension must be positive.",
                Some(target.to_owned()),
            ));
        }
        let count = match count_raw {
            Some(raw) if !raw.trim().is_empty() => {
                Some(raw.trim().parse::<u64>().map_err(|_| {
                    GmlError::new(
                        GmlFailureKind::InvalidCoordinate,
                        "Invalid posList count integer.",
                        Some(target.to_owned()),
                    )
                })?)
            }
            _ => None,
        };
        let axis_labels: Vec<String> = axis_raw
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        let uom_labels: Vec<String> = uom_raw
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        if !axis_labels.is_empty() && axis_labels.len() != dim {
            return Err(GmlError::new(
                GmlFailureKind::InvalidCoordinate,
                "axisLabels count does not match srsDimension.",
                Some(target.to_owned()),
            ));
        }
        if !uom_labels.is_empty() && uom_labels.len() != dim {
            return Err(GmlError::new(
                GmlFailureKind::InvalidCoordinate,
                "uomLabels count does not match srsDimension.",
                Some(target.to_owned()),
            ));
        }
        Ok(Self {
            srs_name,
            srs_dimension: dim,
            axis_labels,
            uom_labels,
            count,
        })
    }
}
