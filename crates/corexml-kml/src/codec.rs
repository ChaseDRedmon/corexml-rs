//! KML 2.2/2.3 + `gx:` reader and writer over `corexml-dom` and `corexml-core::Utf8XmlWriter`.

use corexml_core::{ScrubbedBuf, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};

use crate::error::{GX_NAMESPACE, KML_22_NAMESPACE, KmlError, KmlFailureKind, KmlOptions};
use crate::models::{
    KmlCoordinate, KmlDataItem, KmlDocument, KmlFeature, KmlFeatureKind, KmlGeometry,
};

/// Bounded KML 2.2/2.3 reader enforcing coordinate limits and `<NetworkLink>` SSRF checks.
#[derive(Debug, Clone, Copy, Default)]
pub struct KmlReader;

impl KmlReader {
    /// Parses UTF-8 KML 2.2/2.3 XML bytes (DTDs prohibited).
    pub fn read_utf8(utf8_xml: &[u8], options: &KmlOptions) -> Result<KmlDocument, KmlError> {
        if utf8_xml.len() > options.max_document_bytes {
            return Err(KmlError::new(
                KmlFailureKind::LimitExceeded,
                "KML document exceeds max_document_bytes.",
                None,
            ));
        }
        let opts = XmlDocumentOptions {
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
        let doc = XmlDocument::parse(utf8_xml, opts)
            .map_err(|e| KmlError::new(KmlFailureKind::InvalidXml, e.to_string(), None))?;
        let root = doc.root();
        if root.local_name() != "kml" {
            return Err(KmlError::new(
                KmlFailureKind::InvalidStructure,
                "KML root element must be <kml>.",
                None,
            ));
        }
        if options.require_kml_namespace && root.namespace_uri() != KML_22_NAMESPACE {
            return Err(KmlError::new(
                KmlFailureKind::InvalidStructure,
                "KML root element must declare the OGC KML 2.2 namespace.",
                None,
            ));
        }
        let hint = root.attribute("hint", "").map(str::to_owned);
        let mut features_seen = 0u64;
        let mut coords_seen = 0u64;
        let mut feature = None;
        for ch in root.child_elements() {
            if matches!(
                ch.local_name(),
                "Document" | "Folder" | "Placemark" | "NetworkLink"
            ) {
                feature = Some(parse_feature(
                    ch,
                    options,
                    &mut features_seen,
                    &mut coords_seen,
                )?);
                break;
            }
        }
        Ok(KmlDocument { hint, feature })
    }
}

fn parse_feature(
    el: XmlElementView<'_>,
    options: &KmlOptions,
    features_seen: &mut u64,
    coords_seen: &mut u64,
) -> Result<KmlFeature, KmlError> {
    *features_seen = features_seen.saturating_add(1);
    if *features_seen > options.max_features {
        return Err(KmlError::new(
            KmlFailureKind::LimitExceeded,
            "KML feature count exceeded max_features.",
            None,
        ));
    }

    let id = el.attribute("id", "").map(str::to_owned);
    let mut name = None;
    let mut description = None;
    let mut visibility = None;
    let mut style_url = None;
    let mut extended_data = Vec::new();
    let mut children = Vec::new();
    let mut geometry = None;
    let mut link_href = None;
    let mut refresh_mode = None;
    let mut refresh_interval = None;

    for ch in el.child_elements() {
        match ch.local_name() {
            "name" => name = Some(trimmed(ch)),
            "description" => description = Some(trimmed(ch)),
            "visibility" => {
                visibility = Some(matches!(trimmed(ch).as_str(), "1" | "true"));
            }
            "styleUrl" => style_url = Some(trimmed(ch)),
            "ExtendedData" => {
                for d in ch.child_elements() {
                    if d.local_name() == "Data"
                        && let Some(dname) = d.attribute("name", "")
                    {
                        let display_name = d
                            .child_elements()
                            .find(|c| c.local_name() == "displayName")
                            .map(trimmed);
                        let value = d
                            .child_elements()
                            .find(|c| c.local_name() == "value")
                            .map(trimmed);
                        extended_data.push(KmlDataItem {
                            name: dname.to_owned(),
                            display_name,
                            value,
                        });
                    }
                }
            }
            "Document" | "Folder" | "Placemark" | "NetworkLink" => {
                children.push(parse_feature(ch, options, features_seen, coords_seen)?);
            }
            "Point" | "LineString" | "LinearRing" | "Polygon" | "MultiGeometry" | "Track" => {
                geometry = Some(parse_geometry(ch, options, coords_seen)?);
            }
            "Link" | "Url" if el.local_name() == "NetworkLink" => {
                for lc in ch.child_elements() {
                    match lc.local_name() {
                        "href" => {
                            let h = trimmed(lc);
                            options
                                .link_policy
                                .check_href(&h, options.base_uri.as_deref())?;
                            link_href = Some(h);
                        }
                        "refreshMode" => refresh_mode = Some(trimmed(lc)),
                        "refreshInterval" => {
                            refresh_interval = trimmed(lc).parse::<f64>().ok();
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    let kind = match el.local_name() {
        "Document" => KmlFeatureKind::Document(children),
        "Folder" => KmlFeatureKind::Folder(children),
        "NetworkLink" => KmlFeatureKind::NetworkLink {
            href: link_href,
            refresh_mode,
            refresh_interval,
        },
        _ => KmlFeatureKind::Placemark(geometry),
    };
    Ok(KmlFeature {
        id,
        name,
        description,
        visibility,
        style_url,
        extended_data,
        kind,
    })
}

fn parse_geometry(
    el: XmlElementView<'_>,
    options: &KmlOptions,
    coords_seen: &mut u64,
) -> Result<KmlGeometry, KmlError> {
    let mut alt_mode = None;
    let mut is_gx_alt = false;
    for ch in el.child_elements() {
        if ch.local_name() == "altitudeMode" {
            alt_mode = Some(trimmed(ch));
            is_gx_alt = ch.namespace_uri() == GX_NAMESPACE;
            break;
        }
    }
    match el.local_name() {
        "Point" => {
            let raw = el
                .child_elements()
                .find(|c| c.local_name() == "coordinates")
                .map(trimmed)
                .unwrap_or_default();
            let list = parse_coord_tuples(&raw, options, coords_seen)?;
            let coord = list.first().copied().ok_or_else(|| {
                KmlError::new(
                    KmlFailureKind::InvalidCoordinate,
                    "KML Point is missing coordinates.",
                    None,
                )
            })?;
            Ok(KmlGeometry::Point {
                coordinate: coord,
                altitude_mode: alt_mode,
                is_gx_altitude_mode: is_gx_alt,
            })
        }
        "LineString" => {
            let raw = el
                .child_elements()
                .find(|c| c.local_name() == "coordinates")
                .map(trimmed)
                .unwrap_or_default();
            let tessellate = el
                .child_elements()
                .find(|c| c.local_name() == "tessellate")
                .map(|t| matches!(trimmed(t).as_str(), "1" | "true"));
            Ok(KmlGeometry::LineString {
                coordinates: parse_coord_tuples(&raw, options, coords_seen)?,
                tessellate,
                altitude_mode: alt_mode,
                is_gx_altitude_mode: is_gx_alt,
            })
        }
        "LinearRing" => {
            let raw = el
                .child_elements()
                .find(|c| c.local_name() == "coordinates")
                .map(trimmed)
                .unwrap_or_default();
            Ok(KmlGeometry::LinearRing {
                coordinates: parse_coord_tuples(&raw, options, coords_seen)?,
                altitude_mode: alt_mode,
                is_gx_altitude_mode: is_gx_alt,
            })
        }
        "Polygon" => {
            let mut outer = None;
            let mut inners = Vec::new();
            for ch in el.child_elements() {
                if ch.local_name() == "outerBoundaryIs"
                    && let Some(ring) = ch
                        .descendants(false)
                        .find(|d| d.local_name() == "coordinates")
                {
                    outer = Some(parse_coord_tuples(&trimmed(ring), options, coords_seen)?);
                } else if ch.local_name() == "innerBoundaryIs"
                    && let Some(ring) = ch
                        .descendants(false)
                        .find(|d| d.local_name() == "coordinates")
                {
                    inners.push(parse_coord_tuples(&trimmed(ring), options, coords_seen)?);
                }
            }
            Ok(KmlGeometry::Polygon {
                outer_boundary: outer,
                inner_boundaries: inners,
                altitude_mode: alt_mode,
                is_gx_altitude_mode: is_gx_alt,
            })
        }
        "MultiGeometry" => {
            let mut geometries = Vec::new();
            for ch in el.child_elements() {
                if matches!(
                    ch.local_name(),
                    "Point" | "LineString" | "LinearRing" | "Polygon" | "MultiGeometry" | "Track"
                ) {
                    geometries.push(parse_geometry(ch, options, coords_seen)?);
                }
            }
            Ok(KmlGeometry::MultiGeometry { geometries })
        }
        "Track" => {
            let mut when = Vec::new();
            let mut coordinates = Vec::new();
            for ch in el.child_elements() {
                if ch.local_name() == "when" {
                    when.push(trimmed(ch));
                } else if ch.local_name() == "coord" {
                    let s = trimmed(ch);
                    let parts: Vec<&str> = s.split_whitespace().collect();
                    if parts.len() < 2 {
                        return Err(KmlError::new(
                            KmlFailureKind::InvalidCoordinate,
                            "gx:coord requires at least longitude and latitude.",
                            None,
                        ));
                    }
                    let lon = parse_num(parts.first().copied().unwrap_or(""))?;
                    let lat = parse_num(parts.get(1).copied().unwrap_or(""))?;
                    let alt = parts.get(2).map(|v| parse_num(v)).transpose()?;
                    let c = KmlCoordinate {
                        longitude: lon,
                        latitude: lat,
                        altitude: alt,
                    };
                    c.validate()?;
                    *coords_seen = coords_seen.saturating_add(1);
                    if *coords_seen > options.max_coordinates {
                        return Err(KmlError::new(
                            KmlFailureKind::LimitExceeded,
                            "KML coordinate count exceeded max_coordinates.",
                            None,
                        ));
                    }
                    coordinates.push(c);
                }
            }
            Ok(KmlGeometry::GxTrack {
                when,
                coordinates,
                altitude_mode: alt_mode,
                is_gx_altitude_mode: is_gx_alt,
            })
        }
        _ => Err(KmlError::new(
            KmlFailureKind::InvalidStructure,
            "Unsupported KML geometry element.",
            None,
        )),
    }
}

fn parse_coord_tuples(
    raw: &str,
    options: &KmlOptions,
    coords_seen: &mut u64,
) -> Result<Vec<KmlCoordinate>, KmlError> {
    let mut out = Vec::new();
    for tok in raw.split_whitespace() {
        let parts: Vec<&str> = tok.split(',').collect();
        if parts.len() < 2 || parts.len() > 3 {
            return Err(KmlError::new(
                KmlFailureKind::InvalidCoordinate,
                "KML coordinate tuple must have 2 or 3 comma-separated numbers.",
                None,
            ));
        }
        let lon = parse_num(parts.first().copied().unwrap_or(""))?;
        let lat = parse_num(parts.get(1).copied().unwrap_or(""))?;
        let alt = parts.get(2).map(|v| parse_num(v)).transpose()?;
        let c = KmlCoordinate {
            longitude: lon,
            latitude: lat,
            altitude: alt,
        };
        c.validate()?;
        *coords_seen = coords_seen.saturating_add(1);
        if *coords_seen > options.max_coordinates {
            return Err(KmlError::new(
                KmlFailureKind::LimitExceeded,
                "KML coordinate count exceeded max_coordinates.",
                None,
            ));
        }
        out.push(c);
    }
    Ok(out)
}

fn parse_num(s: &str) -> Result<f64, KmlError> {
    let v = s.trim().parse::<f64>().map_err(|_| {
        KmlError::new(
            KmlFailureKind::InvalidCoordinate,
            "Invalid floating-point coordinate.",
            None,
        )
    })?;
    if !v.is_finite() {
        return Err(KmlError::new(
            KmlFailureKind::InvalidCoordinate,
            "Non-finite coordinate rejected.",
            None,
        ));
    }
    Ok(v)
}

fn trimmed(el: XmlElementView<'_>) -> String {
    el.inner_text().as_str().trim().to_owned()
}

/// KML 2.2/2.3 + `gx:` writer backed by `corexml-core::Utf8XmlWriter`.
#[derive(Debug, Clone, Copy, Default)]
pub struct KmlWriter;

impl KmlWriter {
    /// Writes `doc` to UTF-8 KML 2.2 XML bytes.
    pub fn write_utf8(doc: &KmlDocument, options: &KmlOptions) -> Result<ScrubbedBuf, KmlError> {
        let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        let map_e = |e: corexml_core::XmlProcessingError| {
            KmlError::new(KmlFailureKind::InvalidXml, e.to_string(), None)
        };
        w.write_start_element("kml").map_err(map_e)?;
        w.write_namespace_decl(None, KML_22_NAMESPACE)
            .map_err(map_e)?;
        w.write_namespace_decl(Some("gx"), GX_NAMESPACE)
            .map_err(map_e)?;
        if let Some(hint) = &doc.hint {
            w.write_attribute("hint", hint).map_err(map_e)?;
        }
        if let Some(feat) = &doc.feature {
            write_feature(&mut w, feat, options)?;
        }
        w.write_end_element().map_err(map_e)?;
        w.finish().map_err(map_e)
    }
}

fn write_feature(
    w: &mut Utf8XmlWriter,
    feat: &KmlFeature,
    options: &KmlOptions,
) -> Result<(), KmlError> {
    let map_e = |e: corexml_core::XmlProcessingError| {
        KmlError::new(KmlFailureKind::InvalidXml, e.to_string(), None)
    };
    let tag = match &feat.kind {
        KmlFeatureKind::Document(_) => "Document",
        KmlFeatureKind::Folder(_) => "Folder",
        KmlFeatureKind::Placemark(_) => "Placemark",
        KmlFeatureKind::NetworkLink { .. } => "NetworkLink",
    };
    w.write_start_element(tag).map_err(map_e)?;
    if let Some(id) = &feat.id {
        w.write_attribute("id", id).map_err(map_e)?;
    }
    write_opt_elem(w, "name", feat.name.as_deref())?;
    write_opt_elem(w, "description", feat.description.as_deref())?;
    if let Some(vis) = feat.visibility {
        write_elem(w, "visibility", if vis { "1" } else { "0" })?;
    }
    write_opt_elem(w, "styleUrl", feat.style_url.as_deref())?;
    if !feat.extended_data.is_empty() {
        w.write_start_element("ExtendedData").map_err(map_e)?;
        for d in &feat.extended_data {
            w.write_start_element("Data").map_err(map_e)?;
            w.write_attribute("name", &d.name).map_err(map_e)?;
            write_opt_elem(w, "displayName", d.display_name.as_deref())?;
            write_opt_elem(w, "value", d.value.as_deref())?;
            w.write_end_element().map_err(map_e)?;
        }
        w.write_end_element().map_err(map_e)?;
    }
    match &feat.kind {
        KmlFeatureKind::Document(children) | KmlFeatureKind::Folder(children) => {
            for ch in children {
                write_feature(w, ch, options)?;
            }
        }
        KmlFeatureKind::Placemark(Some(geom)) => write_geometry(w, geom)?,
        KmlFeatureKind::Placemark(None) => {}
        KmlFeatureKind::NetworkLink {
            href,
            refresh_mode,
            refresh_interval,
        } => {
            w.write_start_element("Link").map_err(map_e)?;
            if let Some(h) = href {
                options
                    .link_policy
                    .check_href(h, options.base_uri.as_deref())?;
                write_elem(w, "href", h)?;
            }
            write_opt_elem(w, "refreshMode", refresh_mode.as_deref())?;
            if let Some(ri) = refresh_interval {
                write_elem(w, "refreshInterval", &ri.to_string())?;
            }
            w.write_end_element().map_err(map_e)?;
        }
    }
    w.write_end_element().map_err(map_e)
}

fn write_geometry(w: &mut Utf8XmlWriter, geom: &KmlGeometry) -> Result<(), KmlError> {
    let map_e = |e: corexml_core::XmlProcessingError| {
        KmlError::new(KmlFailureKind::InvalidXml, e.to_string(), None)
    };
    match geom {
        KmlGeometry::Point {
            coordinate,
            altitude_mode,
            is_gx_altitude_mode,
        } => {
            coordinate.validate()?;
            w.write_start_element("Point").map_err(map_e)?;
            write_alt_mode(w, altitude_mode.as_deref(), *is_gx_altitude_mode)?;
            write_elem(w, "coordinates", &format_coord(*coordinate))?;
            w.write_end_element().map_err(map_e)
        }
        KmlGeometry::LineString {
            coordinates,
            tessellate,
            altitude_mode,
            is_gx_altitude_mode,
        } => {
            w.write_start_element("LineString").map_err(map_e)?;
            if let Some(t) = tessellate {
                write_elem(w, "tessellate", if *t { "1" } else { "0" })?;
            }
            write_alt_mode(w, altitude_mode.as_deref(), *is_gx_altitude_mode)?;
            write_elem(w, "coordinates", &format_coords(coordinates)?)?;
            w.write_end_element().map_err(map_e)
        }
        KmlGeometry::LinearRing {
            coordinates,
            altitude_mode,
            is_gx_altitude_mode,
        } => {
            w.write_start_element("LinearRing").map_err(map_e)?;
            write_alt_mode(w, altitude_mode.as_deref(), *is_gx_altitude_mode)?;
            write_elem(w, "coordinates", &format_coords(coordinates)?)?;
            w.write_end_element().map_err(map_e)
        }
        KmlGeometry::Polygon {
            outer_boundary,
            inner_boundaries,
            altitude_mode,
            is_gx_altitude_mode,
        } => {
            w.write_start_element("Polygon").map_err(map_e)?;
            write_alt_mode(w, altitude_mode.as_deref(), *is_gx_altitude_mode)?;
            if let Some(outer) = outer_boundary {
                w.write_start_element("outerBoundaryIs").map_err(map_e)?;
                w.write_start_element("LinearRing").map_err(map_e)?;
                write_elem(w, "coordinates", &format_coords(outer)?)?;
                w.write_end_element().map_err(map_e)?;
                w.write_end_element().map_err(map_e)?;
            }
            for inner in inner_boundaries {
                w.write_start_element("innerBoundaryIs").map_err(map_e)?;
                w.write_start_element("LinearRing").map_err(map_e)?;
                write_elem(w, "coordinates", &format_coords(inner)?)?;
                w.write_end_element().map_err(map_e)?;
                w.write_end_element().map_err(map_e)?;
            }
            w.write_end_element().map_err(map_e)
        }
        KmlGeometry::MultiGeometry { geometries } => {
            w.write_start_element("MultiGeometry").map_err(map_e)?;
            for g in geometries {
                write_geometry(w, g)?;
            }
            w.write_end_element().map_err(map_e)
        }
        KmlGeometry::GxTrack {
            when,
            coordinates,
            altitude_mode,
            is_gx_altitude_mode,
        } => {
            w.write_start_element("gx:Track").map_err(map_e)?;
            write_alt_mode(w, altitude_mode.as_deref(), *is_gx_altitude_mode)?;
            for ts in when {
                write_elem(w, "when", ts)?;
            }
            for c in coordinates {
                c.validate()?;
                let s = match c.altitude {
                    Some(a) => format!("{} {} {}", c.longitude, c.latitude, a),
                    None => format!("{} {}", c.longitude, c.latitude),
                };
                write_elem(w, "gx:coord", &s)?;
            }
            w.write_end_element().map_err(map_e)
        }
    }
}

fn write_alt_mode(w: &mut Utf8XmlWriter, mode: Option<&str>, is_gx: bool) -> Result<(), KmlError> {
    if let Some(m) = mode {
        write_elem(
            w,
            if is_gx {
                "gx:altitudeMode"
            } else {
                "altitudeMode"
            },
            m,
        )?;
    }
    Ok(())
}

fn format_coord(c: KmlCoordinate) -> String {
    match c.altitude {
        Some(a) => format!("{},{},{}", c.longitude, c.latitude, a),
        None => format!("{},{}", c.longitude, c.latitude),
    }
}

fn format_coords(coords: &[KmlCoordinate]) -> Result<String, KmlError> {
    let mut parts = Vec::with_capacity(coords.len());
    for c in coords {
        c.validate()?;
        parts.push(format_coord(*c));
    }
    Ok(parts.join(" "))
}

fn write_opt_elem(w: &mut Utf8XmlWriter, name: &str, val: Option<&str>) -> Result<(), KmlError> {
    if let Some(v) = val {
        write_elem(w, name, v)?;
    }
    Ok(())
}

fn write_elem(w: &mut Utf8XmlWriter, name: &str, val: &str) -> Result<(), KmlError> {
    let map_e = |e: corexml_core::XmlProcessingError| {
        KmlError::new(KmlFailureKind::InvalidXml, e.to_string(), None)
    };
    w.write_start_element(name).map_err(map_e)?;
    w.write_text(val).map_err(map_e)?;
    w.write_end_element().map_err(map_e)
}
