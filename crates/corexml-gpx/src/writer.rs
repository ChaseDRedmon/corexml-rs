//! Strict GPX 1.1 writer backed by `corexml-core::Utf8XmlWriter`.

use corexml_core::{ScrubbedBuf, Utf8XmlWriter, Utf8XmlWriterOptions};

use crate::error::{GPX_NAMESPACE, GpxError, GpxFailureKind, GpxOptions, validate_coordinate};
use crate::models::{GpxDocument, GpxLink, GpxPoint};

/// Writes validated [`GpxDocument`] values to GPX 1.1 UTF-8 XML.
#[derive(Debug, Clone, Copy, Default)]
pub struct GpxWriter;

impl GpxWriter {
    /// Serializes `doc` to GPX 1.1 UTF-8 XML bytes, re-validating every coordinate.
    pub fn write_utf8(doc: &GpxDocument, options: &GpxOptions) -> Result<ScrubbedBuf, GpxError> {
        let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        let map_e = |e: corexml_core::XmlProcessingError| {
            GpxError::new(GpxFailureKind::InvalidXml, e.to_string())
        };

        w.write_start_element("gpx").map_err(map_e)?;
        w.write_namespace_decl(None, GPX_NAMESPACE).map_err(map_e)?;
        w.write_attribute("version", &doc.version).map_err(map_e)?;
        w.write_attribute("creator", &doc.creator).map_err(map_e)?;

        if let Some(meta) = &doc.metadata {
            w.write_start_element("metadata").map_err(map_e)?;
            write_opt_elem(&mut w, "name", meta.name.as_deref())?;
            write_opt_elem(&mut w, "desc", meta.description.as_deref())?;
            if let Some(author) = &meta.author_name {
                w.write_start_element("author").map_err(map_e)?;
                write_elem(&mut w, "name", author)?;
                w.write_end_element().map_err(map_e)?;
            }
            for link in &meta.links {
                write_link(&mut w, link)?;
            }
            write_opt_elem(&mut w, "time", meta.time.as_deref())?;
            write_opt_elem(&mut w, "keywords", meta.keywords.as_deref())?;
            if let Some(b) = &meta.bounds {
                validate_coordinate(b.min_latitude, b.min_longitude, None, options)?;
                validate_coordinate(b.max_latitude, b.max_longitude, None, options)?;
                w.write_start_element("bounds").map_err(map_e)?;
                w.write_attribute("minlat", &b.min_latitude.to_string())
                    .map_err(map_e)?;
                w.write_attribute("minlon", &b.min_longitude.to_string())
                    .map_err(map_e)?;
                w.write_attribute("maxlat", &b.max_latitude.to_string())
                    .map_err(map_e)?;
                w.write_attribute("maxlon", &b.max_longitude.to_string())
                    .map_err(map_e)?;
                w.write_end_element().map_err(map_e)?;
            }
            if let Some(ext) = &meta.extensions_xml {
                w.write_raw_xml(ext).map_err(map_e)?;
            }
            w.write_end_element().map_err(map_e)?;
        }

        for wpt in &doc.waypoints {
            write_point(&mut w, "wpt", wpt, options)?;
        }
        for rte in &doc.routes {
            w.write_start_element("rte").map_err(map_e)?;
            write_opt_elem(&mut w, "name", rte.name.as_deref())?;
            write_opt_elem(&mut w, "cmt", rte.comment.as_deref())?;
            write_opt_elem(&mut w, "desc", rte.description.as_deref())?;
            write_opt_elem(&mut w, "src", rte.source.as_deref())?;
            for link in &rte.links {
                write_link(&mut w, link)?;
            }
            if let Some(n) = rte.number {
                write_elem(&mut w, "number", &n.to_string())?;
            }
            write_opt_elem(&mut w, "type", rte.route_type.as_deref())?;
            if let Some(ext) = &rte.extensions_xml {
                w.write_raw_xml(ext).map_err(map_e)?;
            }
            for pt in &rte.points {
                write_point(&mut w, "rtept", pt, options)?;
            }
            w.write_end_element().map_err(map_e)?;
        }
        for trk in &doc.tracks {
            w.write_start_element("trk").map_err(map_e)?;
            write_opt_elem(&mut w, "name", trk.name.as_deref())?;
            write_opt_elem(&mut w, "cmt", trk.comment.as_deref())?;
            write_opt_elem(&mut w, "desc", trk.description.as_deref())?;
            write_opt_elem(&mut w, "src", trk.source.as_deref())?;
            for link in &trk.links {
                write_link(&mut w, link)?;
            }
            if let Some(n) = trk.number {
                write_elem(&mut w, "number", &n.to_string())?;
            }
            write_opt_elem(&mut w, "type", trk.track_type.as_deref())?;
            if let Some(ext) = &trk.extensions_xml {
                w.write_raw_xml(ext).map_err(map_e)?;
            }
            for seg in &trk.segments {
                w.write_start_element("trkseg").map_err(map_e)?;
                for pt in &seg.points {
                    write_point(&mut w, "trkpt", pt, options)?;
                }
                if let Some(ext) = &seg.extensions_xml {
                    w.write_raw_xml(ext).map_err(map_e)?;
                }
                w.write_end_element().map_err(map_e)?;
            }
            w.write_end_element().map_err(map_e)?;
        }
        if let Some(ext) = &doc.extensions_xml {
            w.write_raw_xml(ext).map_err(map_e)?;
        }
        w.write_end_element().map_err(map_e)?;
        w.finish().map_err(map_e)
    }
}

fn write_point(
    w: &mut Utf8XmlWriter,
    tag: &str,
    pt: &GpxPoint,
    options: &GpxOptions,
) -> Result<(), GpxError> {
    validate_coordinate(pt.latitude, pt.longitude, pt.elevation, options)?;
    let map_e = |e: corexml_core::XmlProcessingError| {
        GpxError::new(GpxFailureKind::InvalidXml, e.to_string())
    };
    w.write_start_element(tag).map_err(map_e)?;
    w.write_attribute("lat", &pt.latitude.to_string())
        .map_err(map_e)?;
    w.write_attribute("lon", &pt.longitude.to_string())
        .map_err(map_e)?;
    if let Some(ele) = pt.elevation {
        write_elem(w, "ele", &ele.to_string())?;
    }
    write_opt_elem(w, "time", pt.time.as_deref())?;
    write_opt_elem(w, "name", pt.name.as_deref())?;
    write_opt_elem(w, "cmt", pt.comment.as_deref())?;
    write_opt_elem(w, "desc", pt.description.as_deref())?;
    write_opt_elem(w, "src", pt.source.as_deref())?;
    for link in &pt.links {
        write_link(w, link)?;
    }
    write_opt_elem(w, "sym", pt.symbol.as_deref())?;
    write_opt_elem(w, "type", pt.point_type.as_deref())?;
    write_opt_elem(w, "fix", pt.fix.as_deref())?;
    if let Some(sat) = pt.satellites {
        write_elem(w, "sat", &sat.to_string())?;
    }
    if let Some(h) = pt.hdop {
        write_elem(w, "hdop", &h.to_string())?;
    }
    if let Some(v) = pt.vdop {
        write_elem(w, "vdop", &v.to_string())?;
    }
    if let Some(p) = pt.pdop {
        write_elem(w, "pdop", &p.to_string())?;
    }
    if let Some(ext) = &pt.extensions_xml {
        w.write_raw_xml(ext).map_err(map_e)?;
    }
    w.write_end_element().map_err(map_e)
}

fn write_link(w: &mut Utf8XmlWriter, link: &GpxLink) -> Result<(), GpxError> {
    let map_e = |e: corexml_core::XmlProcessingError| {
        GpxError::new(GpxFailureKind::InvalidXml, e.to_string())
    };
    w.write_start_element("link").map_err(map_e)?;
    w.write_attribute("href", &link.href).map_err(map_e)?;
    write_opt_elem(w, "text", link.text.as_deref())?;
    write_opt_elem(w, "type", link.mime_type.as_deref())?;
    w.write_end_element().map_err(map_e)
}

fn write_opt_elem(w: &mut Utf8XmlWriter, name: &str, val: Option<&str>) -> Result<(), GpxError> {
    if let Some(v) = val {
        write_elem(w, name, v)?;
    }
    Ok(())
}

fn write_elem(w: &mut Utf8XmlWriter, name: &str, val: &str) -> Result<(), GpxError> {
    let map_e = |e: corexml_core::XmlProcessingError| {
        GpxError::new(GpxFailureKind::InvalidXml, e.to_string())
    };
    w.write_start_element(name).map_err(map_e)?;
    w.write_text(val).map_err(map_e)?;
    w.write_end_element().map_err(map_e)
}
