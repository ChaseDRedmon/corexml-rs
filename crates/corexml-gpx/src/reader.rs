//! Bounded, streaming GPX 1.1 reader built directly over `corexml-core::Utf8XmlReader` with
//! strict coordinate/elevation/timestamp validation and lossless `<extensions>` preservation.

use std::collections::BTreeMap;
use std::io::Read;

use corexml_core::{
    Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions, XmlAttribute,
    XmlEvent, XmlNamespaceDecl, XmlProcessingFailureKind, parse_xsd_datetime,
};

use crate::error::{
    GPX_NAMESPACE, GPX_VERSION_11, GpxError, GpxFailureKind, GpxOptions, validate_coordinate,
};
use crate::models::{
    GpxBounds, GpxDocument, GpxLink, GpxMetadata, GpxPoint, GpxRoute, GpxTrack, GpxTrackSegment,
};

const MAX_SCALAR_TEXT_BYTES: usize = 16 * 1024 * 1024;

/// Identifies the top-level item kind yielded by [`GpxStreamReader::try_read_next`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GpxItemKind {
    /// Document `<metadata>` element.
    Metadata,
    /// Top-level `<wpt>` waypoint element.
    Waypoint,
    /// Top-level `<rte>` route element.
    Route,
    /// Top-level `<trk>` track element.
    Track,
    /// Top-level `<extensions>` element.
    Extensions,
}

/// Top-level GPX 1.1 item returned by [`GpxStreamReader::try_read_next`].
#[derive(Debug, Clone, PartialEq)]
pub enum GpxItem {
    /// `<metadata>` header.
    Metadata(GpxMetadata),
    /// Top-level `<wpt>` waypoint.
    Waypoint(GpxPoint),
    /// Top-level `<rte>` route.
    Route(GpxRoute),
    /// Top-level `<trk>` track.
    Track(GpxTrack),
    /// Top-level `<extensions>` XML subtree.
    Extensions(String),
}

impl GpxItem {
    /// Returns the discriminant [`GpxItemKind`] of this item.
    #[must_use]
    pub const fn kind(&self) -> GpxItemKind {
        match self {
            Self::Metadata(_) => GpxItemKind::Metadata,
            Self::Waypoint(_) => GpxItemKind::Waypoint,
            Self::Route(_) => GpxItemKind::Route,
            Self::Track(_) => GpxItemKind::Track,
            Self::Extensions(_) => GpxItemKind::Extensions,
        }
    }
}

/// Streaming GPX 1.1 reader yielding top-level items incrementally over `Utf8XmlReader`.
#[derive(Debug)]
pub struct GpxStreamReader<'a> {
    reader: Utf8XmlReader<'a>,
    options: GpxOptions,
    ns_scopes: Vec<Vec<(Option<String>, String)>>,
    version: String,
    creator: String,
    point_count: u64,
    finished: bool,
}

impl<'a> GpxStreamReader<'a> {
    /// Creates a streaming GPX 1.1 reader over UTF-8 XML bytes, validating the `<gpx>` root header.
    pub fn new(utf8_xml: &'a [u8], options: GpxOptions) -> Result<Self, GpxError> {
        options.validate()?;
        if utf8_xml.len() > options.max_document_bytes {
            return Err(GpxError::new(
                GpxFailureKind::LimitExceeded,
                "GPX document exceeds max_document_bytes.",
            ));
        }
        let reader_opts = Utf8XmlReaderOptions {
            max_depth: options.max_depth,
            max_attributes_per_element: options.max_attributes,
            max_document_bytes: options.max_document_bytes,
            allow_dtd: false,
            ..Utf8XmlReaderOptions::default()
        };
        let reader = Utf8XmlReader::new(utf8_xml, reader_opts).map_err(map_xml_err)?;
        let mut this = Self {
            reader,
            options,
            ns_scopes: Vec::new(),
            version: String::new(),
            creator: String::new(),
            point_count: 0,
            finished: false,
        };
        this.read_root_header()?;
        Ok(this)
    }

    /// Returns the `<gpx version="...">` attribute.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// Returns the `<gpx creator="...">` attribute.
    #[must_use]
    pub fn creator(&self) -> &str {
        &self.creator
    }

    /// Returns the cumulative number of points (waypoints, route points, track points) read so far.
    #[must_use]
    pub const fn point_count(&self) -> u64 {
        self.point_count
    }

    /// Reads the next top-level GPX 1.1 item, returning `Ok(None)` at `</gpx>`.
    pub fn try_read_next(&mut self) -> Result<Option<GpxItem>, GpxError> {
        while !self.finished {
            let Some(event) = self.reader.read_event().map_err(map_xml_err)? else {
                return Err(GpxError::new(
                    GpxFailureKind::InvalidXml,
                    "Unexpected end of GPX document before closing </gpx>.",
                ));
            };
            match event {
                XmlEvent::EndElement { .. } => {
                    let _ = self.ns_scopes.pop();
                    self.finished = true;
                    while let Some(trailing) = self.reader.read_event().map_err(map_xml_err)? {
                        match trailing {
                            XmlEvent::StartElement { .. } => {
                                return Err(GpxError::new(
                                    GpxFailureKind::InvalidXml,
                                    "Unexpected trailing content after </gpx>.",
                                ));
                            }
                            XmlEvent::Text(t) | XmlEvent::CData(t)
                                if !t.as_str().trim().is_empty() =>
                            {
                                return Err(GpxError::new(
                                    GpxFailureKind::InvalidXml,
                                    "Unexpected trailing character data after </gpx>.",
                                ));
                            }
                            _ => {}
                        }
                    }
                    return Ok(None);
                }
                XmlEvent::StartElement {
                    prefix,
                    local_name,
                    namespace_uri,
                    attributes,
                    namespaces,
                    ..
                } => {
                    self.push_ns_scope(&namespaces);
                    let ns = namespace_uri.as_deref().unwrap_or("");
                    if self.options.require_gpx11_namespace && ns != GPX_NAMESPACE {
                        return Err(GpxError::new(
                            GpxFailureKind::InvalidStructure,
                            format!("Unexpected element namespace '{ns}' for '<{local_name}>'."),
                        ));
                    }
                    match local_name.as_str() {
                        "metadata" => {
                            let meta = self.read_metadata()?;
                            return Ok(Some(GpxItem::Metadata(meta)));
                        }
                        "wpt" => {
                            let pt = self.read_point(&attributes)?;
                            return Ok(Some(GpxItem::Waypoint(pt)));
                        }
                        "rte" => {
                            let rte = self.read_route()?;
                            return Ok(Some(GpxItem::Route(rte)));
                        }
                        "trk" => {
                            let trk = self.read_track()?;
                            return Ok(Some(GpxItem::Track(trk)));
                        }
                        "extensions" => {
                            if self.options.preserve_extensions {
                                let ext = self.capture_extension_xml(
                                    prefix.as_deref(),
                                    &local_name,
                                    namespace_uri.as_deref(),
                                    &attributes,
                                    &namespaces,
                                )?;
                                return Ok(Some(GpxItem::Extensions(ext)));
                            }
                            self.skip_current_element()?;
                        }
                        _ => {
                            self.skip_current_element()?;
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(None)
    }

    /// Consumes all remaining items into a complete [`GpxDocument`].
    pub fn read_document(mut self) -> Result<GpxDocument, GpxError> {
        let mut doc = GpxDocument {
            version: self.version.clone(),
            creator: self.creator.clone(),
            metadata: None,
            waypoints: Vec::new(),
            routes: Vec::new(),
            tracks: Vec::new(),
            extensions_xml: None,
        };
        while let Some(item) = self.try_read_next()? {
            match item {
                GpxItem::Metadata(m) => doc.metadata = Some(m),
                GpxItem::Waypoint(w) => doc.waypoints.push(w),
                GpxItem::Route(r) => doc.routes.push(r),
                GpxItem::Track(t) => doc.tracks.push(t),
                GpxItem::Extensions(e) => doc.extensions_xml = Some(e),
            }
        }
        Ok(doc)
    }

    fn read_root_header(&mut self) -> Result<(), GpxError> {
        while let Some(event) = self.reader.read_event().map_err(map_xml_err)? {
            if let XmlEvent::StartElement {
                local_name,
                namespace_uri,
                attributes,
                namespaces,
                ..
            } = event
            {
                self.push_ns_scope(&namespaces);
                if local_name != "gpx" {
                    return Err(GpxError::new(
                        GpxFailureKind::InvalidStructure,
                        "GPX root element must be <gpx>.",
                    ));
                }
                let ns = namespace_uri.as_deref().unwrap_or("");
                if self.options.require_gpx11_namespace && ns != GPX_NAMESPACE {
                    return Err(GpxError::new(
                        GpxFailureKind::InvalidStructure,
                        "GPX root element must use the GPX 1.1 namespace URI.",
                    ));
                }
                let version = attr_val(&attributes, "version").ok_or_else(|| {
                    GpxError::new(
                        GpxFailureKind::InvalidStructure,
                        "GPX root element is missing required version attribute.",
                    )
                })?;
                if self.options.require_version11 && version != GPX_VERSION_11 {
                    return Err(GpxError::new(
                        GpxFailureKind::InvalidStructure,
                        "GPX root version attribute must be '1.1'.",
                    ));
                }
                let creator = attr_val(&attributes, "creator")
                    .filter(|c| !c.is_empty())
                    .ok_or_else(|| {
                        GpxError::new(
                            GpxFailureKind::InvalidStructure,
                            "GPX root element is missing required creator attribute.",
                        )
                    })?;
                self.version = version.to_owned();
                self.creator = creator.to_owned();
                return Ok(());
            }
        }
        Err(GpxError::new(
            GpxFailureKind::InvalidXml,
            "GPX document contains no root element.",
        ))
    }

    fn read_metadata(&mut self) -> Result<GpxMetadata, GpxError> {
        let mut meta = GpxMetadata::default();
        while let Some(event) = self.reader.read_event().map_err(map_xml_err)? {
            match event {
                XmlEvent::EndElement { .. } => {
                    let _ = self.ns_scopes.pop();
                    return Ok(meta);
                }
                XmlEvent::StartElement {
                    prefix,
                    local_name,
                    namespace_uri,
                    attributes,
                    namespaces,
                    ..
                } => {
                    self.push_ns_scope(&namespaces);
                    match local_name.as_str() {
                        "name" => meta.name = Some(self.read_scalar_text()?),
                        "desc" => meta.description = Some(self.read_scalar_text()?),
                        "keywords" => meta.keywords = Some(self.read_scalar_text()?),
                        "time" => {
                            let t = self.read_scalar_text()?;
                            validate_timestamp(&t)?;
                            meta.time = Some(t);
                        }
                        "author" => meta.author_name = self.read_author_name()?,
                        "bounds" => {
                            meta.bounds = Some(self.read_bounds(&attributes)?);
                        }
                        "link" => meta.links.push(self.read_link(&attributes)?),
                        "extensions" => {
                            if self.options.preserve_extensions {
                                meta.extensions_xml = Some(self.capture_extension_xml(
                                    prefix.as_deref(),
                                    &local_name,
                                    namespace_uri.as_deref(),
                                    &attributes,
                                    &namespaces,
                                )?);
                            } else {
                                self.skip_current_element()?;
                            }
                        }
                        _ => self.skip_current_element()?,
                    }
                }
                _ => {}
            }
        }
        Err(GpxError::new(
            GpxFailureKind::InvalidXml,
            "Unexpected end of GPX inside <metadata>.",
        ))
    }

    fn read_author_name(&mut self) -> Result<Option<String>, GpxError> {
        let mut name = None;
        while let Some(event) = self.reader.read_event().map_err(map_xml_err)? {
            match event {
                XmlEvent::EndElement { .. } => {
                    let _ = self.ns_scopes.pop();
                    return Ok(name);
                }
                XmlEvent::StartElement {
                    local_name,
                    namespaces,
                    ..
                } => {
                    self.push_ns_scope(&namespaces);
                    if local_name == "name" {
                        name = Some(self.read_scalar_text()?);
                    } else {
                        self.skip_current_element()?;
                    }
                }
                _ => {}
            }
        }
        Err(GpxError::new(
            GpxFailureKind::InvalidXml,
            "Unexpected end of GPX inside <author>.",
        ))
    }

    fn read_bounds(&mut self, attributes: &[XmlAttribute]) -> Result<GpxBounds, GpxError> {
        let min_lat = parse_req_f64(attributes, "minlat")?;
        let min_lon = parse_req_f64(attributes, "minlon")?;
        let max_lat = parse_req_f64(attributes, "maxlat")?;
        let max_lon = parse_req_f64(attributes, "maxlon")?;
        validate_coordinate(min_lat, min_lon, None, &self.options)?;
        validate_coordinate(max_lat, max_lon, None, &self.options)?;
        if min_lat > max_lat {
            return Err(GpxError::new(
                GpxFailureKind::InvalidCoordinate,
                "bounds minlat cannot exceed maxlat.",
            ));
        }
        self.skip_current_element()?;
        Ok(GpxBounds {
            min_latitude: min_lat,
            min_longitude: min_lon,
            max_latitude: max_lat,
            max_longitude: max_lon,
        })
    }

    fn read_link(&mut self, attributes: &[XmlAttribute]) -> Result<GpxLink, GpxError> {
        let href = attr_val(attributes, "href")
            .filter(|h| !h.is_empty())
            .ok_or_else(|| {
                GpxError::new(GpxFailureKind::InvalidStructure, "GPX <link> missing href.")
            })?
            .to_owned();
        let mut text = None;
        let mut mime_type = None;
        while let Some(event) = self.reader.read_event().map_err(map_xml_err)? {
            match event {
                XmlEvent::EndElement { .. } => {
                    let _ = self.ns_scopes.pop();
                    return Ok(GpxLink {
                        href,
                        text,
                        mime_type,
                    });
                }
                XmlEvent::StartElement {
                    local_name,
                    namespaces,
                    ..
                } => {
                    self.push_ns_scope(&namespaces);
                    match local_name.as_str() {
                        "text" => text = Some(self.read_scalar_text()?),
                        "type" => mime_type = Some(self.read_scalar_text()?),
                        _ => self.skip_current_element()?,
                    }
                }
                _ => {}
            }
        }
        Err(GpxError::new(
            GpxFailureKind::InvalidXml,
            "Unexpected end of GPX inside <link>.",
        ))
    }

    fn read_point(&mut self, attributes: &[XmlAttribute]) -> Result<GpxPoint, GpxError> {
        self.point_count = self.point_count.saturating_add(1);
        if self.point_count > self.options.max_points {
            return Err(GpxError::new(
                GpxFailureKind::LimitExceeded,
                "GPX point count exceeded max_points.",
            ));
        }
        let lat = parse_req_f64(attributes, "lat")?;
        let lon = parse_req_f64(attributes, "lon")?;
        validate_coordinate(lat, lon, None, &self.options)?;
        let mut pt = GpxPoint::new(lat, lon);

        while let Some(event) = self.reader.read_event().map_err(map_xml_err)? {
            match event {
                XmlEvent::EndElement { .. } => {
                    let _ = self.ns_scopes.pop();
                    return Ok(pt);
                }
                XmlEvent::StartElement {
                    prefix,
                    local_name,
                    namespace_uri,
                    attributes: ch_attrs,
                    namespaces,
                    ..
                } => {
                    self.push_ns_scope(&namespaces);
                    match local_name.as_str() {
                        "ele" => {
                            let ele = parse_f64_str(&self.read_scalar_text()?, "ele")?;
                            validate_coordinate(
                                pt.latitude,
                                pt.longitude,
                                Some(ele),
                                &self.options,
                            )?;
                            pt.elevation = Some(ele);
                        }
                        "time" => {
                            let t = self.read_scalar_text()?;
                            validate_timestamp(&t)?;
                            pt.time = Some(t);
                        }
                        "name" => pt.name = Some(self.read_scalar_text()?),
                        "cmt" => pt.comment = Some(self.read_scalar_text()?),
                        "desc" => pt.description = Some(self.read_scalar_text()?),
                        "src" => pt.source = Some(self.read_scalar_text()?),
                        "sym" => pt.symbol = Some(self.read_scalar_text()?),
                        "type" => pt.point_type = Some(self.read_scalar_text()?),
                        "fix" => pt.fix = Some(self.read_scalar_text()?),
                        "sat" => {
                            let v = self.read_scalar_text()?.parse::<i32>().map_err(|_| {
                                GpxError::new(GpxFailureKind::InvalidValue, "Invalid sat integer.")
                            })?;
                            if v < 0 {
                                return Err(GpxError::new(
                                    GpxFailureKind::InvalidValue,
                                    "sat count cannot be negative.",
                                ));
                            }
                            pt.satellites = Some(v);
                        }
                        "hdop" => pt.hdop = Some(parse_f64_str(&self.read_scalar_text()?, "hdop")?),
                        "vdop" => pt.vdop = Some(parse_f64_str(&self.read_scalar_text()?, "vdop")?),
                        "pdop" => pt.pdop = Some(parse_f64_str(&self.read_scalar_text()?, "pdop")?),
                        "link" => pt.links.push(self.read_link(&ch_attrs)?),
                        "extensions" => {
                            if self.options.preserve_extensions {
                                pt.extensions_xml = Some(self.capture_extension_xml(
                                    prefix.as_deref(),
                                    &local_name,
                                    namespace_uri.as_deref(),
                                    &ch_attrs,
                                    &namespaces,
                                )?);
                            } else {
                                self.skip_current_element()?;
                            }
                        }
                        _ => self.skip_current_element()?,
                    }
                }
                _ => {}
            }
        }
        Err(GpxError::new(
            GpxFailureKind::InvalidXml,
            "Unexpected end of GPX inside point element.",
        ))
    }

    fn read_route(&mut self) -> Result<GpxRoute, GpxError> {
        let mut rte = GpxRoute::default();
        while let Some(event) = self.reader.read_event().map_err(map_xml_err)? {
            match event {
                XmlEvent::EndElement { .. } => {
                    let _ = self.ns_scopes.pop();
                    return Ok(rte);
                }
                XmlEvent::StartElement {
                    prefix,
                    local_name,
                    namespace_uri,
                    attributes,
                    namespaces,
                    ..
                } => {
                    self.push_ns_scope(&namespaces);
                    match local_name.as_str() {
                        "name" => rte.name = Some(self.read_scalar_text()?),
                        "cmt" => rte.comment = Some(self.read_scalar_text()?),
                        "desc" => rte.description = Some(self.read_scalar_text()?),
                        "src" => rte.source = Some(self.read_scalar_text()?),
                        "link" => rte.links.push(self.read_link(&attributes)?),
                        "number" => {
                            let n = self.read_scalar_text()?.parse::<i32>().map_err(|_| {
                                GpxError::new(GpxFailureKind::InvalidValue, "Invalid route number.")
                            })?;
                            rte.number = Some(n);
                        }
                        "type" => rte.route_type = Some(self.read_scalar_text()?),
                        "rtept" => rte.points.push(self.read_point(&attributes)?),
                        "extensions" => {
                            if self.options.preserve_extensions {
                                rte.extensions_xml = Some(self.capture_extension_xml(
                                    prefix.as_deref(),
                                    &local_name,
                                    namespace_uri.as_deref(),
                                    &attributes,
                                    &namespaces,
                                )?);
                            } else {
                                self.skip_current_element()?;
                            }
                        }
                        _ => self.skip_current_element()?,
                    }
                }
                _ => {}
            }
        }
        Err(GpxError::new(
            GpxFailureKind::InvalidXml,
            "Unexpected end of GPX inside <rte>.",
        ))
    }

    fn read_track(&mut self) -> Result<GpxTrack, GpxError> {
        let mut trk = GpxTrack::default();
        while let Some(event) = self.reader.read_event().map_err(map_xml_err)? {
            match event {
                XmlEvent::EndElement { .. } => {
                    let _ = self.ns_scopes.pop();
                    return Ok(trk);
                }
                XmlEvent::StartElement {
                    prefix,
                    local_name,
                    namespace_uri,
                    attributes,
                    namespaces,
                    ..
                } => {
                    self.push_ns_scope(&namespaces);
                    match local_name.as_str() {
                        "name" => trk.name = Some(self.read_scalar_text()?),
                        "cmt" => trk.comment = Some(self.read_scalar_text()?),
                        "desc" => trk.description = Some(self.read_scalar_text()?),
                        "src" => trk.source = Some(self.read_scalar_text()?),
                        "link" => trk.links.push(self.read_link(&attributes)?),
                        "number" => {
                            let n = self.read_scalar_text()?.parse::<i32>().map_err(|_| {
                                GpxError::new(GpxFailureKind::InvalidValue, "Invalid track number.")
                            })?;
                            trk.number = Some(n);
                        }
                        "type" => trk.track_type = Some(self.read_scalar_text()?),
                        "trkseg" => trk.segments.push(self.read_track_segment()?),
                        "extensions" => {
                            if self.options.preserve_extensions {
                                trk.extensions_xml = Some(self.capture_extension_xml(
                                    prefix.as_deref(),
                                    &local_name,
                                    namespace_uri.as_deref(),
                                    &attributes,
                                    &namespaces,
                                )?);
                            } else {
                                self.skip_current_element()?;
                            }
                        }
                        _ => self.skip_current_element()?,
                    }
                }
                _ => {}
            }
        }
        Err(GpxError::new(
            GpxFailureKind::InvalidXml,
            "Unexpected end of GPX inside <trk>.",
        ))
    }

    fn read_track_segment(&mut self) -> Result<GpxTrackSegment, GpxError> {
        let mut seg = GpxTrackSegment::default();
        while let Some(event) = self.reader.read_event().map_err(map_xml_err)? {
            match event {
                XmlEvent::EndElement { .. } => {
                    let _ = self.ns_scopes.pop();
                    return Ok(seg);
                }
                XmlEvent::StartElement {
                    prefix,
                    local_name,
                    namespace_uri,
                    attributes,
                    namespaces,
                    ..
                } => {
                    self.push_ns_scope(&namespaces);
                    match local_name.as_str() {
                        "trkpt" => seg.points.push(self.read_point(&attributes)?),
                        "extensions" => {
                            if self.options.preserve_extensions {
                                seg.extensions_xml = Some(self.capture_extension_xml(
                                    prefix.as_deref(),
                                    &local_name,
                                    namespace_uri.as_deref(),
                                    &attributes,
                                    &namespaces,
                                )?);
                            } else {
                                self.skip_current_element()?;
                            }
                        }
                        _ => self.skip_current_element()?,
                    }
                }
                _ => {}
            }
        }
        Err(GpxError::new(
            GpxFailureKind::InvalidXml,
            "Unexpected end of GPX inside <trkseg>.",
        ))
    }

    fn read_scalar_text(&mut self) -> Result<String, GpxError> {
        let cap = self.options.max_document_bytes.min(MAX_SCALAR_TEXT_BYTES);
        let mut out = String::new();
        while let Some(event) = self.reader.read_event().map_err(map_xml_err)? {
            match event {
                XmlEvent::EndElement { .. } => {
                    let _ = self.ns_scopes.pop();
                    return Ok(out.trim().to_owned());
                }
                XmlEvent::Text(t) | XmlEvent::CData(t) => {
                    let s = t.as_str();
                    if out.len().saturating_add(s.len()) > cap {
                        return Err(GpxError::new(
                            GpxFailureKind::LimitExceeded,
                            "GPX scalar element text exceeded maximum allowed length.",
                        ));
                    }
                    out.push_str(s);
                }
                XmlEvent::StartElement { .. } => {
                    return Err(GpxError::new(
                        GpxFailureKind::InvalidStructure,
                        "Unexpected child element where scalar text was expected.",
                    ));
                }
                _ => {}
            }
        }
        Err(GpxError::new(
            GpxFailureKind::InvalidXml,
            "Unexpected end of GPX while reading scalar element text.",
        ))
    }

    fn skip_current_element(&mut self) -> Result<(), GpxError> {
        let mut depth = 1usize;
        while let Some(event) = self.reader.read_event().map_err(map_xml_err)? {
            match event {
                XmlEvent::StartElement { namespaces, .. } => {
                    self.push_ns_scope(&namespaces);
                    depth = depth.saturating_add(1);
                }
                XmlEvent::EndElement { .. } => {
                    let _ = self.ns_scopes.pop();
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Ok(());
                    }
                }
                _ => {}
            }
        }
        Err(GpxError::new(
            GpxFailureKind::InvalidXml,
            "Unexpected end of GPX while skipping element.",
        ))
    }

    fn capture_extension_xml(
        &mut self,
        root_prefix: Option<&str>,
        root_local: &str,
        root_ns: Option<&str>,
        root_attrs: &[XmlAttribute],
        root_ns_decls: &[XmlNamespaceDecl],
    ) -> Result<String, GpxError> {
        let max_bytes = self.options.max_extension_bytes;
        let mut used_bytes = 0usize;
        let mut hoisted_prefixes: BTreeMap<String, String> = BTreeMap::new();
        let mut root_declared_prefixes: Vec<String> = root_ns_decls
            .iter()
            .filter_map(|d| d.prefix.clone())
            .collect();
        root_declared_prefixes.push("xml".to_owned());

        let mut events: Vec<ExtEvent> = Vec::new();
        let record_prefix = |p: Option<&str>,
                             uri: Option<&str>,
                             scopes: &[Vec<(Option<String>, String)>],
                             declared_on_root: &[String],
                             hoisted: &mut BTreeMap<String, String>| {
            if let Some(pref) = p
                && !pref.is_empty()
                && !declared_on_root.iter().any(|d| d == pref)
                && !hoisted.contains_key(pref)
            {
                let resolved = uri
                    .filter(|u| !u.is_empty())
                    .map(str::to_owned)
                    .or_else(|| lookup_prefix_in_scopes(scopes, pref));
                if let Some(ns_uri) = resolved {
                    hoisted.insert(pref.to_owned(), ns_uri);
                }
            }
        };

        record_prefix(
            root_prefix,
            root_ns,
            &self.ns_scopes,
            &root_declared_prefixes,
            &mut hoisted_prefixes,
        );
        for a in root_attrs {
            record_prefix(
                a.prefix.as_deref(),
                a.namespace_uri.as_deref(),
                &self.ns_scopes,
                &root_declared_prefixes,
                &mut hoisted_prefixes,
            );
        }

        account_ext_bytes(
            &mut used_bytes,
            root_local.len().saturating_add(4),
            max_bytes,
        )?;
        let mut depth = 1usize;
        let mut locally_declared_stack: Vec<Vec<String>> = vec![root_declared_prefixes.clone()];

        while depth > 0 {
            let Some(event) = self.reader.read_event().map_err(map_xml_err)? else {
                return Err(GpxError::new(
                    GpxFailureKind::InvalidXml,
                    "Unexpected end of GPX inside <extensions>.",
                ));
            };
            match event {
                XmlEvent::StartElement {
                    prefix,
                    local_name,
                    namespace_uri,
                    attributes,
                    namespaces,
                    ..
                } => {
                    self.push_ns_scope(&namespaces);
                    depth = depth.saturating_add(1);
                    let local_decls: Vec<String> =
                        namespaces.iter().filter_map(|d| d.prefix.clone()).collect();
                    locally_declared_stack.push(local_decls);

                    let is_declared_inside = |pref: &str, stack: &[Vec<String>]| -> bool {
                        stack.iter().any(|lvl| lvl.iter().any(|p| p == pref))
                    };
                    if let Some(pref) = prefix.as_deref()
                        && !pref.is_empty()
                        && !is_declared_inside(pref, &locally_declared_stack)
                        && !hoisted_prefixes.contains_key(pref)
                        && let Some(uri) = namespace_uri
                            .as_deref()
                            .filter(|u| !u.is_empty())
                            .map(str::to_owned)
                            .or_else(|| lookup_prefix_in_scopes(&self.ns_scopes, pref))
                    {
                        hoisted_prefixes.insert(pref.to_owned(), uri);
                    }
                    for a in &attributes {
                        if let Some(pref) = a.prefix.as_deref()
                            && !pref.is_empty()
                            && !is_declared_inside(pref, &locally_declared_stack)
                            && !hoisted_prefixes.contains_key(pref)
                            && let Some(uri) = a
                                .namespace_uri
                                .as_deref()
                                .filter(|u| !u.is_empty())
                                .map(str::to_owned)
                                .or_else(|| lookup_prefix_in_scopes(&self.ns_scopes, pref))
                        {
                            hoisted_prefixes.insert(pref.to_owned(), uri);
                        }
                    }

                    let mut est = local_name.len().saturating_add(4);
                    for a in &attributes {
                        est = est
                            .saturating_add(a.local_name.len())
                            .saturating_add(a.value.as_str().len())
                            .saturating_add(4);
                    }
                    for d in &namespaces {
                        est = est.saturating_add(d.uri.as_str().len()).saturating_add(8);
                    }
                    account_ext_bytes(&mut used_bytes, est, max_bytes)?;
                    events.push(ExtEvent::Start {
                        prefix,
                        local_name,
                        attributes,
                        namespaces,
                    });
                }
                XmlEvent::Text(t) => {
                    let s = t.as_str().to_owned();
                    account_ext_bytes(&mut used_bytes, s.len(), max_bytes)?;
                    events.push(ExtEvent::Text(s));
                }
                XmlEvent::CData(t) => {
                    let s = t.as_str().to_owned();
                    account_ext_bytes(&mut used_bytes, s.len().saturating_add(12), max_bytes)?;
                    events.push(ExtEvent::CData(s));
                }
                XmlEvent::EndElement { .. } => {
                    let _ = self.ns_scopes.pop();
                    let _ = locally_declared_stack.pop();
                    depth = depth.saturating_sub(1);
                    if depth > 0 {
                        events.push(ExtEvent::End);
                    }
                }
                _ => {}
            }
        }

        let writer_opts = Utf8XmlWriterOptions {
            max_depth: self.options.max_depth,
            max_attributes_per_element: self.options.max_attributes,
            ..Utf8XmlWriterOptions::default()
        };
        let mut w = Utf8XmlWriter::new(writer_opts);
        let root_qname = format_qname(root_prefix, root_local);
        w.write_start_element(&root_qname).map_err(map_xml_err)?;
        for d in root_ns_decls {
            w.write_namespace_decl(d.prefix.as_deref(), d.uri.as_str())
                .map_err(map_xml_err)?;
        }
        for (pref, uri) in &hoisted_prefixes {
            w.write_namespace_decl(Some(pref.as_str()), uri.as_str())
                .map_err(map_xml_err)?;
        }
        for a in root_attrs {
            let aq = format_qname(a.prefix.as_deref(), &a.local_name);
            w.write_attribute(&aq, a.value.as_str())
                .map_err(map_xml_err)?;
        }
        for ev in events {
            match ev {
                ExtEvent::Start {
                    prefix,
                    local_name,
                    attributes,
                    namespaces,
                } => {
                    let qn = format_qname(prefix.as_deref(), &local_name);
                    w.write_start_element(&qn).map_err(map_xml_err)?;
                    for d in namespaces {
                        w.write_namespace_decl(d.prefix.as_deref(), d.uri.as_str())
                            .map_err(map_xml_err)?;
                    }
                    for a in attributes {
                        let aq = format_qname(a.prefix.as_deref(), &a.local_name);
                        w.write_attribute(&aq, a.value.as_str())
                            .map_err(map_xml_err)?;
                    }
                }
                ExtEvent::Text(s) => w.write_text(&s).map_err(map_xml_err)?,
                ExtEvent::CData(s) => w.write_cdata(&s).map_err(map_xml_err)?,
                ExtEvent::End => w.write_end_element().map_err(map_xml_err)?,
            }
        }
        w.write_end_element().map_err(map_xml_err)?;
        let buf = w.finish().map_err(map_xml_err)?;
        if buf.as_slice().len() > max_bytes {
            return Err(GpxError::new(
                GpxFailureKind::LimitExceeded,
                "GPX <extensions> subtree exceeds max_extension_bytes.",
            ));
        }
        let s = std::str::from_utf8(buf.as_slice()).map_err(|_| {
            GpxError::new(GpxFailureKind::InvalidXml, "Extension is not valid UTF-8.")
        })?;
        Ok(s.to_owned())
    }

    fn push_ns_scope(&mut self, decls: &[XmlNamespaceDecl]) {
        let entries = decls
            .iter()
            .map(|d| (d.prefix.clone(), d.uri.as_str().to_owned()))
            .collect();
        self.ns_scopes.push(entries);
    }
}

enum ExtEvent {
    Start {
        prefix: Option<String>,
        local_name: String,
        attributes: Vec<XmlAttribute>,
        namespaces: Vec<XmlNamespaceDecl>,
    },
    Text(String),
    CData(String),
    End,
}

/// Bounded GPX 1.1 parser.
#[derive(Debug, Clone, Copy, Default)]
pub struct GpxReader;

impl GpxReader {
    /// Parses UTF-8 GPX 1.1 XML bytes, refusing DTDs and invalid coordinates.
    pub fn read_utf8(utf8_xml: &[u8], options: &GpxOptions) -> Result<GpxDocument, GpxError> {
        GpxStreamReader::new(utf8_xml, *options)?.read_document()
    }

    /// Parses a GPX 1.1 XML string slice.
    pub fn read_str(xml: &str, options: &GpxOptions) -> Result<GpxDocument, GpxError> {
        Self::read_utf8(xml.as_bytes(), options)
    }

    /// Reads and parses a bounded UTF-8 GPX 1.1 document from any [`Read`] stream.
    pub fn read_reader<R: Read>(
        mut reader: R,
        options: &GpxOptions,
    ) -> Result<GpxDocument, GpxError> {
        options.validate()?;
        let cap = options.max_document_bytes;
        let mut buf = Vec::new();
        reader
            .by_ref()
            .take((cap as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|_| {
                GpxError::new(
                    GpxFailureKind::InvalidXml,
                    "Failed to read GPX input stream.",
                )
            })?;
        if buf.len() > cap {
            return Err(GpxError::new(
                GpxFailureKind::LimitExceeded,
                "GPX document exceeds max_document_bytes.",
            ));
        }
        Self::read_utf8(&buf, options)
    }
}

fn lookup_prefix_in_scopes(
    scopes: &[Vec<(Option<String>, String)>],
    prefix: &str,
) -> Option<String> {
    for scope in scopes.iter().rev() {
        for (p, uri) in scope {
            if p.as_deref() == Some(prefix) {
                return if uri.is_empty() {
                    None
                } else {
                    Some(uri.clone())
                };
            }
        }
    }
    None
}

fn format_qname(prefix: Option<&str>, local: &str) -> String {
    match prefix {
        Some(p) if !p.is_empty() => format!("{p}:{local}"),
        _ => local.to_owned(),
    }
}

fn account_ext_bytes(used: &mut usize, delta: usize, max: usize) -> Result<(), GpxError> {
    let next = used.saturating_add(delta);
    if next > max {
        return Err(GpxError::new(
            GpxFailureKind::LimitExceeded,
            "GPX <extensions> subtree exceeds max_extension_bytes.",
        ));
    }
    *used = next;
    Ok(())
}

fn attr_val<'a>(attrs: &'a [XmlAttribute], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|a| a.prefix.is_none() && a.namespace_uri.is_none() && a.local_name == name)
        .map(|a| a.value.as_str())
}

fn parse_req_f64(attrs: &[XmlAttribute], attr: &str) -> Result<f64, GpxError> {
    let raw = attr_val(attrs, attr).ok_or_else(|| {
        GpxError::new(
            GpxFailureKind::InvalidStructure,
            format!("Missing required attribute '{attr}'."),
        )
    })?;
    parse_f64_str(raw, attr)
}

fn parse_f64_str(raw: &str, field: &str) -> Result<f64, GpxError> {
    let val = raw.trim().parse::<f64>().map_err(|_| {
        GpxError::new(
            GpxFailureKind::InvalidCoordinate,
            format!("Invalid numeric value for '{field}'."),
        )
    })?;
    if !val.is_finite() {
        return Err(GpxError::new(
            GpxFailureKind::InvalidCoordinate,
            format!("Non-finite value rejected for '{field}'."),
        ));
    }
    Ok(val)
}

fn validate_timestamp(raw: &str) -> Result<(), GpxError> {
    parse_xsd_datetime(raw)
        .map(|_| ())
        .map_err(|_| GpxError::new(GpxFailureKind::InvalidValue, "Invalid GPX timestamp."))
}

fn map_xml_err(err: corexml_core::XmlProcessingError) -> GpxError {
    let kind = match err.kind {
        XmlProcessingFailureKind::MaxDepthExceeded | XmlProcessingFailureKind::MaxSizeExceeded => {
            GpxFailureKind::LimitExceeded
        }
        _ => GpxFailureKind::InvalidXml,
    };
    GpxError::new(kind, err.to_string())
}
