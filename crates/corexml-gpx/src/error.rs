//! Constants, error types, options, and coordinate validation for `corexml-gpx`.

use thiserror::Error;

/// Normative GPX 1.1 XML namespace URI.
pub const GPX_NAMESPACE: &str = "http://www.topografix.com/GPX/1/1";
/// Normative GPX version string.
pub const GPX_VERSION_11: &str = "1.1";
/// Minimum valid WGS84 latitude in degrees.
pub const MIN_LATITUDE: f64 = -90.0;
/// Maximum valid WGS84 latitude in degrees.
pub const MAX_LATITUDE: f64 = 90.0;
/// Minimum valid WGS84 longitude in degrees.
pub const MIN_LONGITUDE: f64 = -180.0;
/// Maximum valid WGS84 longitude in degrees.
pub const MAX_LONGITUDE: f64 = 180.0;

/// Failure categories emitted by `corexml-gpx`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GpxFailureKind {
    /// Malformed XML or prohibited DTD declaration.
    InvalidXml,
    /// Unexpected root element, namespace, or version.
    InvalidStructure,
    /// Non-finite or out-of-range latitude, longitude, or elevation.
    InvalidCoordinate,
    /// Invalid scalar field (e.g., timestamp, DOP, or satellite count).
    InvalidValue,
    /// Configured byte, depth, point, or extension limit exceeded.
    LimitExceeded,
}

/// Error returned by GPX reading or writing operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("[{kind:?}] {message}")]
pub struct GpxError {
    /// Failure category.
    pub kind: GpxFailureKind,
    /// Diagnostic description.
    pub message: String,
}

impl GpxError {
    /// Constructs a new [`GpxError`].
    #[must_use]
    pub fn new(kind: GpxFailureKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

/// Quotas and strictness switches for [`crate::GpxReader`] and [`crate::GpxWriter`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GpxOptions {
    /// Maximum UTF-8 input byte size (default 32 MiB).
    pub max_document_bytes: usize,
    /// Maximum XML element nesting depth (default 64).
    pub max_depth: usize,
    /// Maximum attributes per element (default 64).
    pub max_attributes: usize,
    /// Maximum total waypoints/routepoints/trackpoints (default 1,000,000).
    pub max_points: u64,
    /// Maximum preserved raw XML bytes per `<extensions>` element (default 256 KiB).
    pub max_extension_bytes: usize,
    /// Optional minimum finite elevation bound in meters.
    pub min_elevation: Option<f64>,
    /// Optional maximum finite elevation bound in meters.
    pub max_elevation: Option<f64>,
    /// Preserve `<extensions>` subtrees verbatim across round-trips (default `true`).
    pub preserve_extensions: bool,
    /// Require GPX 1.1 namespace URI on `<gpx>` (default `true`).
    pub require_gpx11_namespace: bool,
    /// Require `version="1.1"` attribute on `<gpx>` (default `true`).
    pub require_version11: bool,
}

impl Default for GpxOptions {
    fn default() -> Self {
        Self {
            max_document_bytes: 32 * 1024 * 1024,
            max_depth: 64,
            max_attributes: 64,
            max_points: 1_000_000,
            max_extension_bytes: 256 * 1024,
            min_elevation: None,
            max_elevation: None,
            preserve_extensions: true,
            require_gpx11_namespace: true,
            require_version11: true,
        }
    }
}

impl GpxOptions {
    /// Validates option quotas and optional elevation bounds.
    pub fn validate(&self) -> Result<(), GpxError> {
        if self.max_document_bytes == 0
            || self.max_depth == 0
            || self.max_attributes == 0
            || self.max_points == 0
            || self.max_extension_bytes == 0
        {
            return Err(GpxError::new(
                GpxFailureKind::InvalidValue,
                "GPX quota options must all be positive.",
            ));
        }
        if let Some(min_e) = self.min_elevation
            && !min_e.is_finite()
        {
            return Err(GpxError::new(
                GpxFailureKind::InvalidValue,
                "min_elevation must be finite.",
            ));
        }
        if let Some(max_e) = self.max_elevation
            && !max_e.is_finite()
        {
            return Err(GpxError::new(
                GpxFailureKind::InvalidValue,
                "max_elevation must be finite.",
            ));
        }
        if let (Some(min_e), Some(max_e)) = (self.min_elevation, self.max_elevation)
            && min_e > max_e
        {
            return Err(GpxError::new(
                GpxFailureKind::InvalidValue,
                "min_elevation cannot exceed max_elevation.",
            ));
        }
        Ok(())
    }
}

/// Validates finite WGS84 latitude (`[-90, 90]`), longitude (`[-180, 180]`), and optional elevation.
pub fn validate_coordinate(
    latitude: f64,
    longitude: f64,
    elevation: Option<f64>,
    options: &GpxOptions,
) -> Result<(), GpxError> {
    if !latitude.is_finite() || !(MIN_LATITUDE..=MAX_LATITUDE).contains(&latitude) {
        return Err(GpxError::new(
            GpxFailureKind::InvalidCoordinate,
            format!("Latitude {latitude} is out of valid range [-90, 90]."),
        ));
    }
    if !longitude.is_finite() || !(MIN_LONGITUDE..=MAX_LONGITUDE).contains(&longitude) {
        return Err(GpxError::new(
            GpxFailureKind::InvalidCoordinate,
            format!("Longitude {longitude} is out of valid range [-180, 180]."),
        ));
    }
    if let Some(ele) = elevation {
        if !ele.is_finite() {
            return Err(GpxError::new(
                GpxFailureKind::InvalidCoordinate,
                "Elevation must be finite.",
            ));
        }
        if let Some(min_e) = options.min_elevation
            && ele < min_e
        {
            return Err(GpxError::new(
                GpxFailureKind::InvalidCoordinate,
                "Elevation is below configured min_elevation.",
            ));
        }
        if let Some(max_e) = options.max_elevation
            && ele > max_e
        {
            return Err(GpxError::new(
                GpxFailureKind::InvalidCoordinate,
                "Elevation exceeds configured max_elevation.",
            ));
        }
    }
    Ok(())
}
