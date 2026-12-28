//! Bounded GPX 1.1 reader validating coordinates, timestamps, and preserving `<extensions>`.

use corexml_core::{Utf8XmlReaderOptions, parse_xsd_datetime};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};

use crate::error::{
    GPX_NAMESPACE, GPX_VERSION_11, GpxError, GpxFailureKind, GpxOptions, validate_coordinate,
};
use crate::models::{
    GpxBounds, GpxDocument, GpxLink, GpxMetadata, GpxPoint, GpxRoute, GpxTrack, GpxTrackSegment,
};

/// Bounded GPX 1.1 parser.
#[derive(Debug, Clone, Copy, Default)]
pub struct GpxReader;

impl GpxReader {
    /// Parses UTF-8 GPX 1.1 XML bytes, refusing DTDs and invalid coordinates.
    pub fn read_utf8(utf8_xml: &[u8], options: &GpxOptions) -> Result<GpxDocument, GpxError> {
        if utf8_xml.len() > options.max_document_bytes {
            return Err(GpxError::new(
                GpxFailureKind::LimitExceeded,
                "GPX document exceeds max_document_bytes.",
            ));
        }
        let doc_opts = XmlDocumentOptions {
            reader_options: Utf8XmlReaderOptions {
                max_depth: options.max_depth,
                max_attributes_per_element: options.max_attributes,
                max_document_bytes: options.max_document_bytes,
                allow_dtd: false,
                ..Utf8XmlReaderOptions::default()
            },
            max_document_bytes: options.max_document_bytes,
            ..XmlDocumentOptions::default()
        };
        let doc = XmlDocument::parse(utf8_xml, doc_opts)
            .map_err(|e| GpxError::new(GpxFailureKind::InvalidXml, e.to_string()))?;
        let root = doc.root();
        if root.local_name() != "gpx" {
            return Err(GpxError::new(
                GpxFailureKind::InvalidStructure,
                "GPX root element must be <gpx>.",
            ));
        }
        if options.require_gpx11_namespace && root.namespace_uri() != GPX_NAMESPACE {
            return Err(GpxError::new(
                GpxFailureKind::InvalidStructure,
                "GPX root element must use the GPX 1.1 namespace URI.",
            ));
        }
        let version = root.attribute("version", "").unwrap_or("").to_owned();
        if options.require_version11 && version != GPX_VERSION_11 {
            return Err(GpxError::new(
                GpxFailureKind::InvalidStructure,
                "GPX root version attribute must be '1.1'.",
            ));
        }
        let creator = root
            .attribute("creator", "")
            .filter(|c| !c.is_empty())
            .ok_or_else(|| {
                GpxError::new(
                    GpxFailureKind::InvalidStructure,
                    "GPX root element is missing required creator attribute.",
                )
            })?
            .to_owned();

        let mut points_seen = 0u64;
        let mut metadata = None;
        let mut waypoints = Vec::new();
        let mut routes = Vec::new();
        let mut tracks = Vec::new();
        let mut extensions_xml = None;

        for ch in root.child_elements() {
            match ch.local_name() {
                "metadata" => metadata = Some(parse_metadata(ch, options)?),
                "wpt" => waypoints.push(parse_point(ch, options, &mut points_seen)?),
                "rte" => routes.push(parse_route(ch, options, &mut points_seen)?),
                "trk" => tracks.push(parse_track(ch, options, &mut points_seen)?),
                "extensions" if options.preserve_extensions => {
                    extensions_xml = Some(capture_extension_xml(ch, options)?);
                }
                _ => {}
            }
        }

        Ok(GpxDocument {
            version: if version.is_empty() {
                GPX_VERSION_11.to_owned()
            } else {
                version
            },
            creator,
            metadata,
            waypoints,
            routes,
            tracks,
            extensions_xml,
        })
    }
}

fn parse_metadata(el: XmlElementView<'_>, options: &GpxOptions) -> Result<GpxMetadata, GpxError> {
    let mut meta = GpxMetadata::default();
    for ch in el.child_elements() {
        match ch.local_name() {
            "name" => meta.name = Some(inner_trimmed(ch)),
            "desc" => meta.description = Some(inner_trimmed(ch)),
            "author" => {
                meta.author_name = ch
                    .child_elements()
                    .find(|c| c.local_name() == "name")
                    .map(inner_trimmed);
            }
            "link" => meta.links.push(parse_link(ch)?),
            "time" => {
                let t = inner_trimmed(ch);
                validate_timestamp(&t)?;
                meta.time = Some(t);
            }
            "keywords" => meta.keywords = Some(inner_trimmed(ch)),
            "bounds" => {
                let min_lat = parse_req_f64(ch, "minlat")?;
                let min_lon = parse_req_f64(ch, "minlon")?;
                let max_lat = parse_req_f64(ch, "maxlat")?;
                let max_lon = parse_req_f64(ch, "maxlon")?;
                validate_coordinate(min_lat, min_lon, None, options)?;
                validate_coordinate(max_lat, max_lon, None, options)?;
                if min_lat > max_lat {
                    return Err(GpxError::new(
                        GpxFailureKind::InvalidCoordinate,
                        "bounds minlat cannot exceed maxlat.",
                    ));
                }
                meta.bounds = Some(GpxBounds {
                    min_latitude: min_lat,
                    min_longitude: min_lon,
                    max_latitude: max_lat,
                    max_longitude: max_lon,
                });
            }
            "extensions" if options.preserve_extensions => {
                meta.extensions_xml = Some(capture_extension_xml(ch, options)?);
            }
            _ => {}
        }
    }
    Ok(meta)
}

fn parse_point(
    el: XmlElementView<'_>,
    options: &GpxOptions,
    points_seen: &mut u64,
) -> Result<GpxPoint, GpxError> {
    *points_seen = points_seen.saturating_add(1);
    if *points_seen > options.max_points {
        return Err(GpxError::new(
            GpxFailureKind::LimitExceeded,
            "GPX point count exceeded max_points.",
        ));
    }
    let lat = parse_req_f64(el, "lat")?;
    let lon = parse_req_f64(el, "lon")?;
    let mut pt = GpxPoint::new(lat, lon);
    for ch in el.child_elements() {
        match ch.local_name() {
            "ele" => pt.elevation = Some(parse_f64_str(&inner_trimmed(ch), "ele")?),
            "time" => {
                let t = inner_trimmed(ch);
                validate_timestamp(&t)?;
                pt.time = Some(t);
            }
            "name" => pt.name = Some(inner_trimmed(ch)),
            "cmt" => pt.comment = Some(inner_trimmed(ch)),
            "desc" => pt.description = Some(inner_trimmed(ch)),
            "src" => pt.source = Some(inner_trimmed(ch)),
            "link" => pt.links.push(parse_link(ch)?),
            "sym" => pt.symbol = Some(inner_trimmed(ch)),
            "type" => pt.point_type = Some(inner_trimmed(ch)),
            "fix" => pt.fix = Some(inner_trimmed(ch)),
            "sat" => {
                let v = inner_trimmed(ch).parse::<i32>().map_err(|_| {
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
            "hdop" => pt.hdop = Some(parse_f64_str(&inner_trimmed(ch), "hdop")?),
            "vdop" => pt.vdop = Some(parse_f64_str(&inner_trimmed(ch), "vdop")?),
            "pdop" => pt.pdop = Some(parse_f64_str(&inner_trimmed(ch), "pdop")?),
            "extensions" if options.preserve_extensions => {
                pt.extensions_xml = Some(capture_extension_xml(ch, options)?);
            }
            _ => {}
        }
    }
    validate_coordinate(pt.latitude, pt.longitude, pt.elevation, options)?;
    Ok(pt)
}

fn parse_route(
    el: XmlElementView<'_>,
    options: &GpxOptions,
    points_seen: &mut u64,
) -> Result<GpxRoute, GpxError> {
    let mut rte = GpxRoute::default();
    for ch in el.child_elements() {
        match ch.local_name() {
            "name" => rte.name = Some(inner_trimmed(ch)),
            "cmt" => rte.comment = Some(inner_trimmed(ch)),
            "desc" => rte.description = Some(inner_trimmed(ch)),
            "src" => rte.source = Some(inner_trimmed(ch)),
            "link" => rte.links.push(parse_link(ch)?),
            "number" => {
                rte.number = Some(inner_trimmed(ch).parse::<i32>().map_err(|_| {
                    GpxError::new(GpxFailureKind::InvalidValue, "Invalid route number.")
                })?);
            }
            "type" => rte.route_type = Some(inner_trimmed(ch)),
            "rtept" => rte.points.push(parse_point(ch, options, points_seen)?),
            "extensions" if options.preserve_extensions => {
                rte.extensions_xml = Some(capture_extension_xml(ch, options)?);
            }
            _ => {}
        }
    }
    Ok(rte)
}

fn parse_track(
    el: XmlElementView<'_>,
    options: &GpxOptions,
    points_seen: &mut u64,
) -> Result<GpxTrack, GpxError> {
    let mut trk = GpxTrack::default();
    for ch in el.child_elements() {
        match ch.local_name() {
            "name" => trk.name = Some(inner_trimmed(ch)),
            "cmt" => trk.comment = Some(inner_trimmed(ch)),
            "desc" => trk.description = Some(inner_trimmed(ch)),
            "src" => trk.source = Some(inner_trimmed(ch)),
            "link" => trk.links.push(parse_link(ch)?),
            "number" => {
                trk.number = Some(inner_trimmed(ch).parse::<i32>().map_err(|_| {
                    GpxError::new(GpxFailureKind::InvalidValue, "Invalid track number.")
                })?);
            }
            "type" => trk.track_type = Some(inner_trimmed(ch)),
            "trkseg" => {
                let mut seg = GpxTrackSegment::default();
                for sc in ch.child_elements() {
                    if sc.local_name() == "trkpt" {
                        seg.points.push(parse_point(sc, options, points_seen)?);
                    } else if sc.local_name() == "extensions" && options.preserve_extensions {
                        seg.extensions_xml = Some(capture_extension_xml(sc, options)?);
                    }
                }
                trk.segments.push(seg);
            }
            "extensions" if options.preserve_extensions => {
                trk.extensions_xml = Some(capture_extension_xml(ch, options)?);
            }
            _ => {}
        }
    }
    Ok(trk)
}

fn parse_link(el: XmlElementView<'_>) -> Result<GpxLink, GpxError> {
    let href = el
        .attribute("href", "")
        .filter(|h| !h.is_empty())
        .ok_or_else(|| GpxError::new(GpxFailureKind::InvalidStructure, "GPX <link> missing href."))?
        .to_owned();
    let mut text = None;
    let mut mime_type = None;
    for ch in el.child_elements() {
        match ch.local_name() {
            "text" => text = Some(inner_trimmed(ch)),
            "type" => mime_type = Some(inner_trimmed(ch)),
            _ => {}
        }
    }
    Ok(GpxLink {
        href,
        text,
        mime_type,
    })
}

fn capture_extension_xml(el: XmlElementView<'_>, options: &GpxOptions) -> Result<String, GpxError> {
    let raw = el.raw_utf8_slice();
    if raw.len() > options.max_extension_bytes {
        return Err(GpxError::new(
            GpxFailureKind::LimitExceeded,
            "GPX <extensions> subtree exceeds max_extension_bytes.",
        ));
    }
    let s = std::str::from_utf8(raw)
        .map_err(|_| GpxError::new(GpxFailureKind::InvalidXml, "Extension is not valid UTF-8."))?;
    // Collect any ancestor prefix bindings used inside raw slice that are not already declared on <extensions>.
    let declared_prefixes: Vec<&str> = el.namespace_decls().map(|d| d.prefix()).collect();
    let mut extra_decls = String::new();
    for (prefix, uri) in el.in_scope_namespaces() {
        if !prefix.is_empty()
            && prefix != "xml"
            && !declared_prefixes.contains(&prefix)
            && s.contains(&format!("{prefix}:"))
        {
            extra_decls.push_str(&format!(r#" xmlns:{prefix}="{uri}""#));
        }
    }
    if extra_decls.is_empty() {
        return Ok(s.to_owned());
    }
    if let Some(gt) = s.find('>') {
        let insert_at = if gt > 0 && s.as_bytes().get(gt - 1) == Some(&b'/') {
            gt - 1
        } else {
            gt
        };
        let mut out = String::with_capacity(s.len() + extra_decls.len());
        out.push_str(s.get(..insert_at).unwrap_or(""));
        out.push_str(&extra_decls);
        out.push_str(s.get(insert_at..).unwrap_or(""));
        return Ok(out);
    }
    Ok(s.to_owned())
}

fn parse_req_f64(el: XmlElementView<'_>, attr: &str) -> Result<f64, GpxError> {
    let raw = el.attribute(attr, "").ok_or_else(|| {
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

fn inner_trimmed(el: XmlElementView<'_>) -> String {
    el.inner_text().as_str().trim().to_owned()
}
