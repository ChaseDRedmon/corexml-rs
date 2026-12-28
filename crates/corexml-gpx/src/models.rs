//! GPX 1.1 document, metadata, waypoint, route, track, and extension models.

/// Geographic bounding box inside GPX `<metadata>/<bounds>`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GpxBounds {
    /// Minimum latitude.
    pub min_latitude: f64,
    /// Minimum longitude.
    pub min_longitude: f64,
    /// Maximum latitude.
    pub max_latitude: f64,
    /// Maximum longitude.
    pub max_longitude: f64,
}

/// Hyperlink inside GPX metadata, points, routes, or tracks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpxLink {
    /// Target URI (`href`).
    pub href: String,
    /// Optional human-readable link text.
    pub text: Option<String>,
    /// Optional MIME type.
    pub mime_type: Option<String>,
}

/// GPX 1.1 `<metadata>` header.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GpxMetadata {
    /// Name.
    pub name: Option<String>,
    /// Description.
    pub description: Option<String>,
    /// Author name.
    pub author_name: Option<String>,
    /// Links.
    pub links: Vec<GpxLink>,
    /// ISO-8601 timestamp string.
    pub time: Option<String>,
    /// Keywords.
    pub keywords: Option<String>,
    /// Optional bounding box.
    pub bounds: Option<GpxBounds>,
    /// Preserved raw `<extensions>` XML string.
    pub extensions_xml: Option<String>,
}

/// Waypoint, route point, or track point.
#[derive(Debug, Clone, PartialEq)]
pub struct GpxPoint {
    /// Latitude in degrees (`[-90, 90]`).
    pub latitude: f64,
    /// Longitude in degrees (`[-180, 180]`).
    pub longitude: f64,
    /// Optional finite elevation in meters.
    pub elevation: Option<f64>,
    /// Optional ISO-8601 timestamp string.
    pub time: Option<String>,
    /// Point name.
    pub name: Option<String>,
    /// Comment.
    pub comment: Option<String>,
    /// Description.
    pub description: Option<String>,
    /// Source.
    pub source: Option<String>,
    /// Links.
    pub links: Vec<GpxLink>,
    /// Symbol name.
    pub symbol: Option<String>,
    /// Point type.
    pub point_type: Option<String>,
    /// GPS fix string (`none`, `2d`, `3d`, `dgps`, `pps`).
    pub fix: Option<String>,
    /// Satellite count.
    pub satellites: Option<i32>,
    /// Horizontal dilution of precision.
    pub hdop: Option<f64>,
    /// Vertical dilution of precision.
    pub vdop: Option<f64>,
    /// Position dilution of precision.
    pub pdop: Option<f64>,
    /// Preserved raw `<extensions>` XML string.
    pub extensions_xml: Option<String>,
}

impl GpxPoint {
    /// Creates a minimal point with latitude and longitude.
    #[must_use]
    pub fn new(latitude: f64, longitude: f64) -> Self {
        Self {
            latitude,
            longitude,
            elevation: None,
            time: None,
            name: None,
            comment: None,
            description: None,
            source: None,
            links: Vec::new(),
            symbol: None,
            point_type: None,
            fix: None,
            satellites: None,
            hdop: None,
            vdop: None,
            pdop: None,
            extensions_xml: None,
        }
    }
}

/// Ordered sequence of route waypoints (`<rte>`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GpxRoute {
    /// Route name.
    pub name: Option<String>,
    /// Comment.
    pub comment: Option<String>,
    /// Description.
    pub description: Option<String>,
    /// Source.
    pub source: Option<String>,
    /// Links.
    pub links: Vec<GpxLink>,
    /// Optional route number.
    pub number: Option<i32>,
    /// Route type.
    pub route_type: Option<String>,
    /// Ordered route points.
    pub points: Vec<GpxPoint>,
    /// Preserved raw `<extensions>` XML string.
    pub extensions_xml: Option<String>,
}

/// Single contiguous track segment (`<trkseg>`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GpxTrackSegment {
    /// Ordered track points.
    pub points: Vec<GpxPoint>,
    /// Preserved raw `<extensions>` XML string.
    pub extensions_xml: Option<String>,
}

/// Track (`<trk>`) composed of segments.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GpxTrack {
    /// Track name.
    pub name: Option<String>,
    /// Comment.
    pub comment: Option<String>,
    /// Description.
    pub description: Option<String>,
    /// Source.
    pub source: Option<String>,
    /// Links.
    pub links: Vec<GpxLink>,
    /// Optional track number.
    pub number: Option<i32>,
    /// Track type.
    pub track_type: Option<String>,
    /// Track segments.
    pub segments: Vec<GpxTrackSegment>,
    /// Preserved raw `<extensions>` XML string.
    pub extensions_xml: Option<String>,
}

/// Complete GPX 1.1 document model.
#[derive(Debug, Clone, PartialEq)]
pub struct GpxDocument {
    /// GPX version attribute (`"1.1"`).
    pub version: String,
    /// Creator identifier attribute.
    pub creator: String,
    /// Optional metadata header.
    pub metadata: Option<GpxMetadata>,
    /// Top-level waypoints.
    pub waypoints: Vec<GpxPoint>,
    /// Routes.
    pub routes: Vec<GpxRoute>,
    /// Tracks.
    pub tracks: Vec<GpxTrack>,
    /// Preserved raw root `<extensions>` XML string.
    pub extensions_xml: Option<String>,
}

impl Default for GpxDocument {
    fn default() -> Self {
        Self {
            version: crate::error::GPX_VERSION_11.to_owned(),
            creator: "corexml-gpx".to_owned(),
            metadata: None,
            waypoints: Vec::new(),
            routes: Vec::new(),
            tracks: Vec::new(),
            extensions_xml: None,
        }
    }
}
