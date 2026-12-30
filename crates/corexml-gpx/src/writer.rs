//! Strict GPX 1.1 writer and incremental [`GpxStreamWriter`] backed by
//! `corexml-core::Utf8XmlWriter`.

use std::io::Write;

use corexml_core::{
    ScrubbedBuf, Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions,
    XmlEvent, XmlProcessingFailureKind,
};

use crate::error::{
    GPX_NAMESPACE, GPX_VERSION_11, GpxError, GpxFailureKind, GpxOptions, validate_coordinate,
};
use crate::models::{GpxDocument, GpxLink, GpxMetadata, GpxPoint, GpxRoute, GpxTrack};

/// Incremental GPX 1.1 writer enforcing coordinate, bounds, finite-DOP, and `<extensions>` safety.
#[derive(Debug)]
pub struct GpxStreamWriter {
    writer: Utf8XmlWriter,
    options: GpxOptions,
    root_started: bool,
    completed: bool,
}

impl GpxStreamWriter {
    /// Creates a new streaming GPX 1.1 writer after validating `options`.
    pub fn new(options: GpxOptions) -> Result<Self, GpxError> {
        options.validate()?;
        let w_opts = Utf8XmlWriterOptions {
            max_depth: options.max_depth,
            max_attributes_per_element: options.max_attributes,
            ..Utf8XmlWriterOptions::default()
        };
        Ok(Self {
            writer: Utf8XmlWriter::new(w_opts),
            options,
            root_started: false,
            completed: false,
        })
    }

    /// Writes the XML declaration and opening `<gpx>` element.
    pub fn write_start_document(&mut self, version: &str, creator: &str) -> Result<(), GpxError> {
        if self.root_started {
            return Err(GpxError::new(
                GpxFailureKind::InvalidStructure,
                "GPX document root has already been written.",
            ));
        }
        if creator.is_empty() {
            return Err(GpxError::new(
                GpxFailureKind::InvalidStructure,
                "GPX creator must not be empty.",
            ));
        }
        if self.options.require_version11 && version != GPX_VERSION_11 {
            return Err(GpxError::new(
                GpxFailureKind::InvalidStructure,
                format!("Unsupported GPX version '{version}'."),
            ));
        }
        self.writer
            .write_xml_declaration(Some("utf-8"), None)
            .map_err(map_xml_err)?;
        self.writer
            .write_start_element("gpx")
            .map_err(map_xml_err)?;
        self.writer
            .write_namespace_decl(None, GPX_NAMESPACE)
            .map_err(map_xml_err)?;
        self.writer
            .write_attribute("version", version)
            .map_err(map_xml_err)?;
        self.writer
            .write_attribute("creator", creator)
            .map_err(map_xml_err)?;
        self.root_started = true;
        Ok(())
    }

    /// Writes a `<metadata>` element.
    pub fn write_metadata(&mut self, meta: &GpxMetadata) -> Result<(), GpxError> {
        self.ensure_root_started()?;
        self.writer
            .write_start_element("metadata")
            .map_err(map_xml_err)?;
        write_opt_elem(&mut self.writer, "name", meta.name.as_deref())?;
        write_opt_elem(&mut self.writer, "desc", meta.description.as_deref())?;
        if let Some(author) = &meta.author_name {
            self.writer
                .write_start_element("author")
                .map_err(map_xml_err)?;
            write_elem(&mut self.writer, "name", author)?;
            self.writer.write_end_element().map_err(map_xml_err)?;
        }
        for link in &meta.links {
            write_link(&mut self.writer, link)?;
        }
        write_opt_elem(&mut self.writer, "time", meta.time.as_deref())?;
        write_opt_elem(&mut self.writer, "keywords", meta.keywords.as_deref())?;
        if let Some(b) = &meta.bounds {
            if b.min_latitude > b.max_latitude {
                return Err(GpxError::new(
                    GpxFailureKind::InvalidCoordinate,
                    "bounds minlat cannot exceed maxlat.",
                ));
            }
            validate_coordinate(b.min_latitude, b.min_longitude, None, &self.options)?;
            validate_coordinate(b.max_latitude, b.max_longitude, None, &self.options)?;
            self.writer
                .write_start_element("bounds")
                .map_err(map_xml_err)?;
            self.writer
                .write_attribute("minlat", &b.min_latitude.to_string())
                .map_err(map_xml_err)?;
            self.writer
                .write_attribute("minlon", &b.min_longitude.to_string())
                .map_err(map_xml_err)?;
            self.writer
                .write_attribute("maxlat", &b.max_latitude.to_string())
                .map_err(map_xml_err)?;
            self.writer
                .write_attribute("maxlon", &b.max_longitude.to_string())
                .map_err(map_xml_err)?;
            self.writer.write_end_element().map_err(map_xml_err)?;
        }
        if let Some(ext) = &meta.extensions_xml {
            write_validated_extensions(&mut self.writer, ext, &self.options)?;
        }
        self.writer.write_end_element().map_err(map_xml_err)
    }

    /// Writes a `<wpt>` waypoint element.
    pub fn write_waypoint(&mut self, wpt: &GpxPoint) -> Result<(), GpxError> {
        self.ensure_root_started()?;
        write_point(&mut self.writer, "wpt", wpt, &self.options)
    }

    /// Writes a `<rte>` route element.
    pub fn write_route(&mut self, rte: &GpxRoute) -> Result<(), GpxError> {
        self.ensure_root_started()?;
        self.writer
            .write_start_element("rte")
            .map_err(map_xml_err)?;
        write_opt_elem(&mut self.writer, "name", rte.name.as_deref())?;
        write_opt_elem(&mut self.writer, "cmt", rte.comment.as_deref())?;
        write_opt_elem(&mut self.writer, "desc", rte.description.as_deref())?;
        write_opt_elem(&mut self.writer, "src", rte.source.as_deref())?;
        for link in &rte.links {
            write_link(&mut self.writer, link)?;
        }
        if let Some(n) = rte.number {
            write_elem(&mut self.writer, "number", &n.to_string())?;
        }
        write_opt_elem(&mut self.writer, "type", rte.route_type.as_deref())?;
        if let Some(ext) = &rte.extensions_xml {
            write_validated_extensions(&mut self.writer, ext, &self.options)?;
        }
        for pt in &rte.points {
            write_point(&mut self.writer, "rtept", pt, &self.options)?;
        }
        self.writer.write_end_element().map_err(map_xml_err)
    }

    /// Writes a `<trk>` track element.
    pub fn write_track(&mut self, trk: &GpxTrack) -> Result<(), GpxError> {
        self.ensure_root_started()?;
        self.writer
            .write_start_element("trk")
            .map_err(map_xml_err)?;
        write_opt_elem(&mut self.writer, "name", trk.name.as_deref())?;
        write_opt_elem(&mut self.writer, "cmt", trk.comment.as_deref())?;
        write_opt_elem(&mut self.writer, "desc", trk.description.as_deref())?;
        write_opt_elem(&mut self.writer, "src", trk.source.as_deref())?;
        for link in &trk.links {
            write_link(&mut self.writer, link)?;
        }
        if let Some(n) = trk.number {
            write_elem(&mut self.writer, "number", &n.to_string())?;
        }
        write_opt_elem(&mut self.writer, "type", trk.track_type.as_deref())?;
        if let Some(ext) = &trk.extensions_xml {
            write_validated_extensions(&mut self.writer, ext, &self.options)?;
        }
        for seg in &trk.segments {
            self.writer
                .write_start_element("trkseg")
                .map_err(map_xml_err)?;
            for pt in &seg.points {
                write_point(&mut self.writer, "trkpt", pt, &self.options)?;
            }
            if let Some(ext) = &seg.extensions_xml {
                write_validated_extensions(&mut self.writer, ext, &self.options)?;
            }
            self.writer.write_end_element().map_err(map_xml_err)?;
        }
        self.writer.write_end_element().map_err(map_xml_err)
    }

    /// Writes a validated top-level `<extensions>` XML fragment.
    pub fn write_extensions(&mut self, extensions_xml: &str) -> Result<(), GpxError> {
        self.ensure_root_started()?;
        write_validated_extensions(&mut self.writer, extensions_xml, &self.options)
    }

    /// Closes the root `<gpx>` element and returns the serialized UTF-8 XML bytes.
    pub fn finish(mut self) -> Result<ScrubbedBuf, GpxError> {
        self.ensure_root_started()?;
        if !self.completed {
            self.writer.write_end_element().map_err(map_xml_err)?;
            self.completed = true;
        }
        let buf = self.writer.finish().map_err(map_xml_err)?;
        if buf.as_slice().len() > self.options.max_document_bytes {
            return Err(GpxError::new(
                GpxFailureKind::LimitExceeded,
                "GPX serialized output exceeds max_document_bytes.",
            ));
        }
        Ok(buf)
    }

    fn ensure_root_started(&mut self) -> Result<(), GpxError> {
        if self.completed {
            return Err(GpxError::new(
                GpxFailureKind::InvalidStructure,
                "GPX document has already been completed.",
            ));
        }
        if !self.root_started {
            self.write_start_document(GPX_VERSION_11, "corexml-gpx")?;
        }
        Ok(())
    }
}

/// Writes validated [`GpxDocument`] values to GPX 1.1 UTF-8 XML.
#[derive(Debug, Clone, Copy, Default)]
pub struct GpxWriter;

impl GpxWriter {
    /// Serializes `doc` to GPX 1.1 UTF-8 XML bytes, re-validating every coordinate, bound, DOP,
    /// and `<extensions>` fragment.
    pub fn write_utf8(doc: &GpxDocument, options: &GpxOptions) -> Result<ScrubbedBuf, GpxError> {
        let mut sw = GpxStreamWriter::new(*options)?;
        sw.write_start_document(&doc.version, &doc.creator)?;
        if let Some(meta) = &doc.metadata {
            sw.write_metadata(meta)?;
        }
        for wpt in &doc.waypoints {
            sw.write_waypoint(wpt)?;
        }
        for rte in &doc.routes {
            sw.write_route(rte)?;
        }
        for trk in &doc.tracks {
            sw.write_track(trk)?;
        }
        if let Some(ext) = &doc.extensions_xml {
            sw.write_extensions(ext)?;
        }
        sw.finish()
    }

    /// Serializes `doc` to any [`Write`] destination.
    pub fn write_to<W: Write>(
        mut dest: W,
        doc: &GpxDocument,
        options: &GpxOptions,
    ) -> Result<(), GpxError> {
        let buf = Self::write_utf8(doc, options)?;
        dest.write_all(buf.as_slice()).map_err(|_| {
            GpxError::new(
                GpxFailureKind::InvalidXml,
                "Failed to write GPX output stream.",
            )
        })
    }
}

fn write_point(
    w: &mut Utf8XmlWriter,
    tag: &str,
    pt: &GpxPoint,
    options: &GpxOptions,
) -> Result<(), GpxError> {
    validate_coordinate(pt.latitude, pt.longitude, pt.elevation, options)?;
    if let Some(sat) = pt.satellites
        && sat < 0
    {
        return Err(GpxError::new(
            GpxFailureKind::InvalidValue,
            "sat count cannot be negative.",
        ));
    }
    if let Some(h) = pt.hdop
        && !h.is_finite()
    {
        return Err(GpxError::new(
            GpxFailureKind::InvalidCoordinate,
            "hdop must be finite.",
        ));
    }
    if let Some(v) = pt.vdop
        && !v.is_finite()
    {
        return Err(GpxError::new(
            GpxFailureKind::InvalidCoordinate,
            "vdop must be finite.",
        ));
    }
    if let Some(p) = pt.pdop
        && !p.is_finite()
    {
        return Err(GpxError::new(
            GpxFailureKind::InvalidCoordinate,
            "pdop must be finite.",
        ));
    }

    w.write_start_element(tag).map_err(map_xml_err)?;
    w.write_attribute("lat", &pt.latitude.to_string())
        .map_err(map_xml_err)?;
    w.write_attribute("lon", &pt.longitude.to_string())
        .map_err(map_xml_err)?;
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
        write_validated_extensions(w, ext, options)?;
    }
    w.write_end_element().map_err(map_xml_err)
}

fn write_validated_extensions(
    w: &mut Utf8XmlWriter,
    ext_xml: &str,
    options: &GpxOptions,
) -> Result<(), GpxError> {
    if ext_xml.len() > options.max_extension_bytes {
        return Err(GpxError::new(
            GpxFailureKind::LimitExceeded,
            "GPX <extensions> subtree exceeds max_extension_bytes.",
        ));
    }
    let reader_opts = Utf8XmlReaderOptions {
        max_depth: options.max_depth,
        max_attributes_per_element: options.max_attributes,
        max_document_bytes: options.max_extension_bytes,
        allow_dtd: false,
        ..Utf8XmlReaderOptions::default()
    };
    let mut r = Utf8XmlReader::from_str(ext_xml, reader_opts).map_err(map_xml_err)?;
    let mut seen_root = false;
    let mut depth = 0usize;
    while let Some(ev) = r.read_event().map_err(map_xml_err)? {
        match ev {
            XmlEvent::StartElement { local_name, .. } => {
                if !seen_root {
                    if local_name != "extensions" {
                        return Err(GpxError::new(
                            GpxFailureKind::InvalidStructure,
                            "extensions_xml root element must be <extensions>.",
                        ));
                    }
                    seen_root = true;
                } else if depth == 0 {
                    return Err(GpxError::new(
                        GpxFailureKind::InvalidXml,
                        "extensions_xml must contain a single <extensions> root element.",
                    ));
                }
                depth = depth.saturating_add(1);
            }
            XmlEvent::EndElement { .. } => {
                depth = depth.saturating_sub(1);
            }
            XmlEvent::Text(t) | XmlEvent::CData(t)
                if depth == 0 && !t.as_str().trim().is_empty() =>
            {
                return Err(GpxError::new(
                    GpxFailureKind::InvalidXml,
                    "Unexpected top-level text outside <extensions>.",
                ));
            }
            XmlEvent::XmlDeclaration(_) => {
                return Err(GpxError::new(
                    GpxFailureKind::InvalidXml,
                    "XML declaration is not permitted inside <extensions> fragment.",
                ));
            }
            _ => {}
        }
    }
    if !seen_root || depth != 0 {
        return Err(GpxError::new(
            GpxFailureKind::InvalidXml,
            "extensions_xml must be a complete well-formed <extensions> element.",
        ));
    }
    // corexml-lint: allow(CXML8020) -- validated well-formed DTD-free `<extensions>` fragment
    w.write_raw_xml(ext_xml).map_err(map_xml_err)
}

fn write_link(w: &mut Utf8XmlWriter, link: &GpxLink) -> Result<(), GpxError> {
    if link.href.is_empty() {
        return Err(GpxError::new(
            GpxFailureKind::InvalidStructure,
            "GPX <link> href must not be empty.",
        ));
    }
    w.write_start_element("link").map_err(map_xml_err)?;
    w.write_attribute("href", &link.href).map_err(map_xml_err)?;
    write_opt_elem(w, "text", link.text.as_deref())?;
    write_opt_elem(w, "type", link.mime_type.as_deref())?;
    w.write_end_element().map_err(map_xml_err)
}

fn write_opt_elem(w: &mut Utf8XmlWriter, name: &str, val: Option<&str>) -> Result<(), GpxError> {
    if let Some(v) = val {
        write_elem(w, name, v)?;
    }
    Ok(())
}

fn write_elem(w: &mut Utf8XmlWriter, name: &str, val: &str) -> Result<(), GpxError> {
    w.write_start_element(name).map_err(map_xml_err)?;
    w.write_text(val).map_err(map_xml_err)?;
    w.write_end_element().map_err(map_xml_err)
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
