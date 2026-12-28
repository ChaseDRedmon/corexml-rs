//! KML 2.2/2.3 and `gx:` geometry, feature, extended-data, and document models.

use crate::error::{KmlError, KmlFailureKind};

/// WGS84 coordinate tuple (`longitude, latitude[, altitude]`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct KmlCoordinate {
    /// Longitude in degrees (`[-180, 180]`).
    pub longitude: f64,
    /// Latitude in degrees (`[-90, 90]`).
    pub latitude: f64,
    /// Optional finite altitude in meters.
    pub altitude: Option<f64>,
}

impl KmlCoordinate {
    /// Validates finite WGS84 bounds.
    pub fn validate(&self) -> Result<(), KmlError> {
        if !self.longitude.is_finite() || !(-180.0..=180.0).contains(&self.longitude) {
            return Err(KmlError::new(
                KmlFailureKind::InvalidCoordinate,
                "KML longitude must be finite and within [-180, 180].",
                None,
            ));
        }
        if !self.latitude.is_finite() || !(-90.0..=90.0).contains(&self.latitude) {
            return Err(KmlError::new(
                KmlFailureKind::InvalidCoordinate,
                "KML latitude must be finite and within [-90, 90].",
                None,
            ));
        }
        if let Some(alt) = self.altitude
            && !alt.is_finite()
        {
            return Err(KmlError::new(
                KmlFailureKind::InvalidCoordinate,
                "KML altitude must be finite.",
                None,
            ));
        }
        Ok(())
    }
}

/// Key/value entry inside `<ExtendedData>/<Data>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KmlDataItem {
    /// Data item name attribute.
    pub name: String,
    /// Optional display name.
    pub display_name: Option<String>,
    /// Optional value text.
    pub value: Option<String>,
}

/// Supported KML 2.2/2.3 and `gx:` geometries.
#[derive(Debug, Clone, PartialEq)]
pub enum KmlGeometry {
    /// Single `<Point>`.
    Point {
        /// Coordinate.
        coordinate: KmlCoordinate,
        /// Optional `altitudeMode` or `gx:altitudeMode`.
        altitude_mode: Option<String>,
        /// True when emitted as `gx:altitudeMode`.
        is_gx_altitude_mode: bool,
    },
    /// `<LineString>`.
    LineString {
        /// Ordered vertices.
        coordinates: Vec<KmlCoordinate>,
        /// Optional `tessellate` flag.
        tessellate: Option<bool>,
        /// Optional altitude mode.
        altitude_mode: Option<String>,
        /// True when emitted as `gx:altitudeMode`.
        is_gx_altitude_mode: bool,
    },
    /// `<LinearRing>`.
    LinearRing {
        /// Ring coordinates.
        coordinates: Vec<KmlCoordinate>,
        /// Optional altitude mode.
        altitude_mode: Option<String>,
        /// True when emitted as `gx:altitudeMode`.
        is_gx_altitude_mode: bool,
    },
    /// `<Polygon>` with outer and optional inner rings.
    Polygon {
        /// Outer boundary ring.
        outer_boundary: Option<Vec<KmlCoordinate>>,
        /// Inner cutout rings.
        inner_boundaries: Vec<Vec<KmlCoordinate>>,
        /// Optional altitude mode.
        altitude_mode: Option<String>,
        /// True when emitted as `gx:altitudeMode`.
        is_gx_altitude_mode: bool,
    },
    /// `<MultiGeometry>`.
    MultiGeometry {
        /// Child geometries.
        geometries: Vec<KmlGeometry>,
    },
    /// `<gx:Track>`.
    GxTrack {
        /// `<when>` timestamps.
        when: Vec<String>,
        /// `<gx:coord>` coordinates.
        coordinates: Vec<KmlCoordinate>,
        /// Optional altitude mode.
        altitude_mode: Option<String>,
        /// True when emitted as `gx:altitudeMode`.
        is_gx_altitude_mode: bool,
    },
}

/// Variant-specific payload of a [`KmlFeature`].
#[derive(Debug, Clone, PartialEq)]
pub enum KmlFeatureKind {
    /// `<Document>` container.
    Document(Vec<KmlFeature>),
    /// `<Folder>` container.
    Folder(Vec<KmlFeature>),
    /// `<Placemark>` with optional geometry.
    Placemark(Option<KmlGeometry>),
    /// `<NetworkLink>` referencing another KML/KMZ resource.
    NetworkLink {
        /// Target href (checked against [`crate::KmlLinkPolicy`]).
        href: Option<String>,
        /// Optional `refreshMode`.
        refresh_mode: Option<String>,
        /// Optional `refreshInterval`.
        refresh_interval: Option<f64>,
    },
}

/// Common KML feature metadata and variant payload.
#[derive(Debug, Clone, PartialEq)]
pub struct KmlFeature {
    /// Optional `id` attribute.
    pub id: Option<String>,
    /// Optional `<name>`.
    pub name: Option<String>,
    /// Optional `<description>`.
    pub description: Option<String>,
    /// Optional `<visibility>`.
    pub visibility: Option<bool>,
    /// Optional `<styleUrl>`.
    pub style_url: Option<String>,
    /// `<ExtendedData>/<Data>` items.
    pub extended_data: Vec<KmlDataItem>,
    /// Feature variant payload.
    pub kind: KmlFeatureKind,
}

impl KmlFeature {
    /// Creates an empty feature of the given `kind`.
    #[must_use]
    pub fn new(kind: KmlFeatureKind) -> Self {
        Self {
            id: None,
            name: None,
            description: None,
            visibility: None,
            style_url: None,
            extended_data: Vec::new(),
            kind,
        }
    }
}

/// Root KML document.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct KmlDocument {
    /// Optional `hint` attribute on `<kml>`.
    pub hint: Option<String>,
    /// Root feature (`Document`, `Folder`, `Placemark`, or `NetworkLink`).
    pub feature: Option<KmlFeature>,
}
