//! KML 2.2/2.3 + `gx:` reader and writer over `corexml-dom` and `corexml-core::Utf8XmlWriter`.

use std::io::{Read, Write};

use corexml_core::{ScrubbedBuf, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};
use corexml_linking::AllowlistedLinkResolverPolicy;

use crate::error::{
    GX_NAMESPACE, KML_22_NAMESPACE, KmlError, KmlFailureKind, KmlLinkPolicy, KmlOptions,
};
use crate::models::{
    KmlCoordinate, KmlDataItem, KmlDocument, KmlFeature, KmlFeatureKind, KmlGeometry,
};

/// Bounded KML 2.2/2.3 reader enforcing coordinate limits, OGC `kml:dateTimeType` timestamps,
/// namespace checks, and `<NetworkLink>` SSRF policies.
#[derive(Debug, Clone, Copy, Default)]
pub struct KmlReader;

impl KmlReader {
    /// Parses UTF-8 KML 2.2/2.3 XML bytes (DTDs prohibited).
    pub fn read_utf8(utf8_xml: &[u8], options: &KmlOptions) -> Result<KmlDocument, KmlError> {
        read_utf8_internal(utf8_xml, options, None)
    }

    /// Parses UTF-8 KML 2.2/2.3 XML bytes while evaluating `<NetworkLink>` targets against an
    /// explicit [`AllowlistedLinkResolverPolicy`].
    pub fn read_utf8_with_resolver_policy(
        utf8_xml: &[u8],
        options: &KmlOptions,
        resolver_policy: &AllowlistedLinkResolverPolicy,
    ) -> Result<KmlDocument, KmlError> {
        read_utf8_internal(utf8_xml, options, Some(resolver_policy))
    }

    /// Parses a KML 2.2/2.3 XML string slice.
    pub fn read_str(xml: &str, options: &KmlOptions) -> Result<KmlDocument, KmlError> {
        Self::read_utf8(xml.as_bytes(), options)
    }

    /// Reads and parses a bounded UTF-8 KML document from any [`Read`] stream.
    pub fn read_reader<R: Read>(
        mut reader: R,
        options: &KmlOptions,
    ) -> Result<KmlDocument, KmlError> {
        options.validate()?;
        let cap = options.max_document_bytes;
        let mut buf = Vec::new();
        reader
            .by_ref()
            .take((cap as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|_| {
                KmlError::new(
                    KmlFailureKind::InvalidXml,
                    "Failed to read KML input stream.",
                    None,
                )
            })?;
        if buf.len() > cap {
            return Err(KmlError::new(
                KmlFailureKind::LimitExceeded,
                "KML document exceeds max_document_bytes.",
                None,
            ));
        }
        Self::read_utf8(&buf, options)
    }
}

fn read_utf8_internal(
    utf8_xml: &[u8],
    options: &KmlOptions,
    resolver_policy: Option<&AllowlistedLinkResolverPolicy>,
) -> Result<KmlDocument, KmlError> {
    options.validate()?;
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
        if is_kml_ns(ch.namespace_uri(), options)
            && matches!(
                ch.local_name(),
                "Document" | "Folder" | "Placemark" | "NetworkLink"
            )
        {
            feature = Some(parse_feature(
                ch,
                options,
                resolver_policy,
                &mut features_seen,
                &mut coords_seen,
            )?);
            break;
        }
    }
    Ok(KmlDocument { hint, feature })
}

fn is_kml_ns(ns: &str, options: &KmlOptions) -> bool {
    !options.require_kml_namespace || ns == KML_22_NAMESPACE || ns.is_empty()
}

fn parse_feature(
    el: XmlElementView<'_>,
    options: &KmlOptions,
    resolver_policy: Option<&AllowlistedLinkResolverPolicy>,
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
    let mut seen_link = false;

    for ch in el.child_elements() {
        let ch_ns = ch.namespace_uri();
        if ch_ns == GX_NAMESPACE && ch.local_name() == "Track" && el.local_name() == "Placemark" {
            geometry = Some(parse_geometry(ch, options, coords_seen)?);
            continue;
        }
        if !is_kml_ns(ch_ns, options) {
            continue;
        }
        match ch.local_name() {
            "name" => name = Some(scalar_text(ch)?),
            "description" => description = Some(scalar_text(ch)?),
            "visibility" => {
                visibility = Some(parse_kml_bool(&scalar_trimmed(ch)?)?);
            }
            "styleUrl" => style_url = Some(scalar_trimmed(ch)?),
            "ExtendedData" => {
                for d in ch.child_elements() {
                    if d.local_name() == "Data" {
                        let dname = d.attribute("name", "").unwrap_or("").to_owned();
                        let mut display_name = None;
                        let mut value = None;
                        for sub in d.child_elements() {
                            match sub.local_name() {
                                "displayName" => display_name = Some(scalar_text(sub)?),
                                "value" => value = Some(scalar_text(sub)?),
                                _ => {}
                            }
                        }
                        extended_data.push(KmlDataItem {
                            name: dname,
                            display_name,
                            value,
                        });
                    }
                }
            }
            "Document" | "Folder" | "Placemark" | "NetworkLink"
                if matches!(el.local_name(), "Document" | "Folder") =>
            {
                children.push(parse_feature(
                    ch,
                    options,
                    resolver_policy,
                    features_seen,
                    coords_seen,
                )?);
            }
            "Point" | "LineString" | "LinearRing" | "Polygon" | "MultiGeometry"
                if el.local_name() == "Placemark" =>
            {
                geometry = Some(parse_geometry(ch, options, coords_seen)?);
            }
            "Link" | "Url" if el.local_name() == "NetworkLink" => {
                if seen_link {
                    return Err(KmlError::new(
                        KmlFailureKind::InvalidStructure,
                        "Duplicate <Link>/<Url> element inside <NetworkLink>.",
                        None,
                    ));
                }
                seen_link = true;
                let mut seen_href = false;
                for lc in ch.child_elements() {
                    match lc.local_name() {
                        "href" => {
                            if seen_href {
                                return Err(KmlError::new(
                                    KmlFailureKind::InvalidStructure,
                                    "Duplicate <href> element inside <Link>/<Url>.",
                                    None,
                                ));
                            }
                            seen_href = true;
                            let h = scalar_trimmed(lc)?;
                            if h.is_empty() {
                                return Err(KmlError::new(
                                    KmlFailureKind::InvalidStructure,
                                    "Empty or whitespace-only <href> inside <Link>/<Url>.",
                                    None,
                                ));
                            }
                            enforce_link_policy(&h, options, resolver_policy)?;
                            link_href = Some(h);
                        }
                        "refreshMode" => refresh_mode = Some(scalar_trimmed(lc)?),
                        "refreshInterval" => {
                            let raw = scalar_trimmed(lc)?;
                            let interval = raw.parse::<f64>().map_err(|_| {
                                KmlError::new(
                                    KmlFailureKind::InvalidStructure,
                                    format!("Invalid refreshInterval '{raw}'."),
                                    None,
                                )
                            })?;
                            if !interval.is_finite() || interval < 0.0 {
                                return Err(KmlError::new(
                                    KmlFailureKind::InvalidStructure,
                                    format!("Invalid refreshInterval '{raw}'."),
                                    None,
                                ));
                            }
                            refresh_interval = Some(interval);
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

fn enforce_link_policy(
    href: &str,
    options: &KmlOptions,
    resolver_policy: Option<&AllowlistedLinkResolverPolicy>,
) -> Result<(), KmlError> {
    if let Some(rp) = resolver_policy {
        let decision =
            KmlLinkPolicy::evaluate_with_resolver_policy(rp, href, options.base_uri.as_deref());
        if !decision.is_allowed {
            return Err(KmlError::new(
                KmlFailureKind::NetworkLinkDenied,
                format!("{}: {}", decision.reason_code, decision.reason),
                Some(href.to_owned()),
            ));
        }
        return Ok(());
    }
    options
        .link_policy
        .check_href(href, options.base_uri.as_deref())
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
            if ch.namespace_uri() == GX_NAMESPACE {
                alt_mode = Some(scalar_trimmed(ch)?);
                is_gx_alt = true;
                break;
            } else if is_kml_ns(ch.namespace_uri(), options) {
                alt_mode = Some(scalar_trimmed(ch)?);
                is_gx_alt = false;
                break;
            }
        }
    }

    if el.namespace_uri() == GX_NAMESPACE && el.local_name() == "Track" {
        let mut when = Vec::new();
        let mut coordinates = Vec::new();
        for ch in el.child_elements() {
            if is_kml_ns(ch.namespace_uri(), options) && ch.local_name() == "when" {
                let w = scalar_trimmed(ch)?;
                if !w.is_empty() && !is_valid_kml_datetime(&w) {
                    return Err(KmlError::new(
                        KmlFailureKind::InvalidStructure,
                        format!("Invalid KML <when> dateTime value '{w}'."),
                        None,
                    ));
                }
                when.push(w);
            } else if ch.namespace_uri() == GX_NAMESPACE && ch.local_name() == "coord" {
                let s = scalar_trimmed(ch)?;
                let parts: Vec<&str> = s.split_whitespace().collect();
                if parts.len() < 2 || parts.len() > 3 {
                    return Err(KmlError::new(
                        KmlFailureKind::InvalidCoordinate,
                        "gx:coord requires 2 or 3 whitespace-separated numbers.",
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
        return Ok(KmlGeometry::GxTrack {
            when,
            coordinates,
            altitude_mode: alt_mode,
            is_gx_altitude_mode: is_gx_alt,
        });
    }

    if !is_kml_ns(el.namespace_uri(), options) {
        return Err(KmlError::new(
            KmlFailureKind::InvalidStructure,
            "Unsupported KML geometry namespace.",
            None,
        ));
    }

    match el.local_name() {
        "Point" => {
            let coord_el = el
                .child_elements()
                .find(|c| c.local_name() == "coordinates")
                .ok_or_else(|| {
                    KmlError::new(
                        KmlFailureKind::InvalidCoordinate,
                        "KML Point is missing coordinates.",
                        None,
                    )
                })?;
            let raw = scalar_trimmed(coord_el)?;
            let list = parse_coord_tuples(&raw, options, coords_seen)?;
            if list.len() != 1 {
                return Err(KmlError::new(
                    KmlFailureKind::InvalidCoordinate,
                    format!("<Point> expected exactly 1 coordinate, got {}.", list.len()),
                    None,
                ));
            }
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
            let mut coordinates = Vec::new();
            let mut tessellate = None;
            for ch in el.child_elements() {
                match ch.local_name() {
                    "coordinates" => {
                        let raw = scalar_trimmed(ch)?;
                        coordinates = parse_coord_tuples(&raw, options, coords_seen)?;
                    }
                    "tessellate" => {
                        tessellate = Some(parse_kml_bool(&scalar_trimmed(ch)?)?);
                    }
                    _ => {}
                }
            }
            Ok(KmlGeometry::LineString {
                coordinates,
                tessellate,
                altitude_mode: alt_mode,
                is_gx_altitude_mode: is_gx_alt,
            })
        }
        "LinearRing" => {
            let mut coordinates = Vec::new();
            if let Some(c_el) = el
                .child_elements()
                .find(|c| c.local_name() == "coordinates")
            {
                let raw = scalar_trimmed(c_el)?;
                coordinates = parse_coord_tuples(&raw, options, coords_seen)?;
            }
            Ok(KmlGeometry::LinearRing {
                coordinates,
                altitude_mode: alt_mode,
                is_gx_altitude_mode: is_gx_alt,
            })
        }
        "Polygon" => {
            let mut outer = None;
            let mut inners = Vec::new();
            for ch in el.child_elements() {
                if ch.local_name() == "outerBoundaryIs" {
                    if let Some(ring_el) =
                        ch.child_elements().find(|r| r.local_name() == "LinearRing")
                        && let Some(c_el) = ring_el
                            .child_elements()
                            .find(|c| c.local_name() == "coordinates")
                    {
                        outer = Some(parse_coord_tuples(
                            &scalar_trimmed(c_el)?,
                            options,
                            coords_seen,
                        )?);
                    }
                } else if ch.local_name() == "innerBoundaryIs"
                    && let Some(ring_el) =
                        ch.child_elements().find(|r| r.local_name() == "LinearRing")
                    && let Some(c_el) = ring_el
                        .child_elements()
                        .find(|c| c.local_name() == "coordinates")
                {
                    inners.push(parse_coord_tuples(
                        &scalar_trimmed(c_el)?,
                        options,
                        coords_seen,
                    )?);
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
                if (ch.namespace_uri() == GX_NAMESPACE && ch.local_name() == "Track")
                    || (is_kml_ns(ch.namespace_uri(), options)
                        && matches!(
                            ch.local_name(),
                            "Point" | "LineString" | "LinearRing" | "Polygon" | "MultiGeometry"
                        ))
                {
                    geometries.push(parse_geometry(ch, options, coords_seen)?);
                }
            }
            Ok(KmlGeometry::MultiGeometry { geometries })
        }
        _ => Err(KmlError::new(
            KmlFailureKind::InvalidStructure,
            "Unsupported KML geometry element.",
            None,
        )),
    }
}

fn parse_kml_bool(raw: &str) -> Result<bool, KmlError> {
    match raw {
        "1" | "true" => Ok(true),
        "0" | "false" => Ok(false),
        _ => Err(KmlError::new(
            KmlFailureKind::InvalidStructure,
            format!("Invalid KML boolean '{raw}'."),
            None,
        )),
    }
}

fn scalar_text(el: XmlElementView<'_>) -> Result<String, KmlError> {
    if el.child_elements().next().is_some() {
        return Err(KmlError::new(
            KmlFailureKind::InvalidStructure,
            format!(
                "Unexpected child element inside scalar KML element <{}>.",
                el.local_name()
            ),
            None,
        ));
    }
    Ok(el.inner_text().as_str().to_owned())
}

fn scalar_trimmed(el: XmlElementView<'_>) -> Result<String, KmlError> {
    Ok(scalar_text(el)?.trim().to_owned())
}

/// Validates OGC KML 2.2 `kml:dateTimeType`: `gYear | gYearMonth | date | dateTime`.
pub(crate) fn is_valid_kml_datetime(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() == 4 {
        return parse_fixed_digits(b, 0, 4).is_some_and(|y| y >= 1);
    }
    if b.len() == 7 {
        return b.get(4) == Some(&b'-')
            && parse_fixed_digits(b, 0, 4).is_some_and(|y| y >= 1)
            && parse_fixed_digits(b, 5, 2).is_some_and(|m| (1..=12).contains(&m));
    }
    if b.len() < 10 {
        return false;
    }
    let Some(year) = parse_fixed_digits(b, 0, 4) else {
        return false;
    };
    let Some(month) = parse_fixed_digits(b, 5, 2) else {
        return false;
    };
    let Some(day) = parse_fixed_digits(b, 8, 2) else {
        return false;
    };
    if b.get(4) != Some(&b'-')
        || b.get(7) != Some(&b'-')
        || year < 1
        || !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
    {
        return false;
    }

    let mut pos = 10usize;
    if pos == b.len() {
        return true;
    }

    if b.get(pos) == Some(&b'T') {
        if b.len() < 19 || b.get(13) != Some(&b':') || b.get(16) != Some(&b':') {
            return false;
        }
        let Some(hour) = parse_fixed_digits(b, 11, 2) else {
            return false;
        };
        let Some(minute) = parse_fixed_digits(b, 14, 2) else {
            return false;
        };
        let Some(second) = parse_fixed_digits(b, 17, 2) else {
            return false;
        };
        pos = 19;
        let mut all_frac_zero = true;
        if b.get(pos) == Some(&b'.') {
            pos = pos.saturating_add(1);
            let frac_start = pos;
            while let Some(&ch) = b.get(pos) {
                if ch.is_ascii_digit() {
                    if ch != b'0' {
                        all_frac_zero = false;
                    }
                    pos = pos.saturating_add(1);
                } else {
                    break;
                }
            }
            if pos == frac_start {
                return false;
            }
        }
        let valid_time = (hour <= 23 && minute <= 59 && second <= 59)
            || (hour == 24 && minute == 0 && second == 0 && all_frac_zero);
        if !valid_time {
            return false;
        }
        if pos == b.len() {
            return true;
        }
    }

    match b.get(pos) {
        Some(b'Z') => pos.saturating_add(1) == b.len(),
        Some(b'+' | b'-') => {
            if pos.saturating_add(6) != b.len() || b.get(pos.saturating_add(3)) != Some(&b':') {
                return false;
            }
            let Some(off_h) = parse_fixed_digits(b, pos.saturating_add(1), 2) else {
                return false;
            };
            let Some(off_m) = parse_fixed_digits(b, pos.saturating_add(4), 2) else {
                return false;
            };
            off_h <= 14 && off_m <= 59 && (off_h < 14 || off_m == 0)
        }
        _ => false,
    }
}

fn parse_fixed_digits(bytes: &[u8], start: usize, len: usize) -> Option<u32> {
    let slice = bytes.get(start..start.saturating_add(len))?;
    let mut acc = 0u32;
    for &b in slice {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.saturating_mul(10).saturating_add((b - b'0') as u32);
    }
    Some(acc)
}

const fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
            if leap { 29 } else { 28 }
        }
        _ => 0,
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

/// KML 2.2/2.3 + `gx:` writer backed by `corexml-core::Utf8XmlWriter`.
#[derive(Debug, Clone, Copy, Default)]
pub struct KmlWriter;

impl KmlWriter {
    /// Writes `doc` to UTF-8 KML 2.2 XML bytes (with XML declaration and full validation).
    pub fn write_utf8(doc: &KmlDocument, options: &KmlOptions) -> Result<ScrubbedBuf, KmlError> {
        options.validate()?;
        let w_opts = Utf8XmlWriterOptions {
            max_depth: options.max_depth,
            max_attributes_per_element: options.max_attributes,
            ..Utf8XmlWriterOptions::default()
        };
        let mut w = Utf8XmlWriter::new(w_opts);
        let map_e = |e: corexml_core::XmlProcessingError| {
            KmlError::new(KmlFailureKind::InvalidXml, e.to_string(), None)
        };
        w.write_xml_declaration(Some("utf-8"), None)
            .map_err(map_e)?;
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
        let buf = w.finish().map_err(map_e)?;
        if buf.as_slice().len() > options.max_document_bytes {
            return Err(KmlError::new(
                KmlFailureKind::LimitExceeded,
                "Serialized KML output exceeds max_document_bytes.",
                None,
            ));
        }
        Ok(buf)
    }

    /// Writes `doc` to any [`Write`] destination.
    pub fn write_to<W: Write>(
        mut dest: W,
        doc: &KmlDocument,
        options: &KmlOptions,
    ) -> Result<(), KmlError> {
        let buf = Self::write_utf8(doc, options)?;
        dest.write_all(buf.as_slice()).map_err(|_| {
            KmlError::new(
                KmlFailureKind::InvalidXml,
                "Failed to write KML output stream.",
                None,
            )
        })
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
                if !ri.is_finite() || *ri < 0.0 {
                    return Err(KmlError::new(
                        KmlFailureKind::InvalidStructure,
                        "refreshInterval must be finite and non-negative.",
                        None,
                    ));
                }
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
