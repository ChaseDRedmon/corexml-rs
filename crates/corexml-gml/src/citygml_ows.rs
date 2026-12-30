//! Synthetic CityGML 2.0/3.0 and OWS 1.1/2.0 bindings over `corexml-dom`.

use corexml_dom::{XmlDocument, XmlElementView};

use crate::error::{GML_31_NS, GML_32_NS, GmlError, GmlFailureKind, GmlSrsMetadata};

/// Simplified CityGML `<Building>` summary.
#[derive(Debug, Clone, PartialEq)]
pub struct CityGmlBuilding {
    /// Optional `gml:id`.
    pub gml_id: Option<String>,
    /// Optional name.
    pub name: Option<String>,
    /// Optional measured height.
    pub measured_height: Option<f64>,
    /// Optional storeys above ground.
    pub storeys_above_ground: Option<i32>,
    /// Optional SRS metadata (from `<boundedBy>/<gml:Envelope>` or building attributes).
    pub srs_metadata: Option<GmlSrsMetadata>,
}

/// Simplified CityGML `<CityModel>` summary.
#[derive(Debug, Clone, PartialEq)]
pub struct CityGmlModel {
    /// Root namespace URI.
    pub namespace_uri: String,
    /// Optional model name.
    pub name: Option<String>,
    /// Extracted buildings.
    pub buildings: Vec<CityGmlBuilding>,
}

/// OWS 1.1/2.0 bounding box.
#[derive(Debug, Clone, PartialEq)]
pub struct OwsBoundingBox {
    /// Optional CRS attribute.
    pub crs: Option<String>,
    /// Lower corner coordinate tuple.
    pub lower_corner: Vec<f64>,
    /// Upper corner coordinate tuple.
    pub upper_corner: Vec<f64>,
}

/// Single `<ows:Exception>` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwsExceptionEntry {
    /// `exceptionCode` attribute.
    pub exception_code: String,
    /// Optional `locator` attribute.
    pub locator: Option<String>,
    /// `<ows:ExceptionText>` messages.
    pub exception_texts: Vec<String>,
}

/// OWS 1.1/2.0 `<ExceptionReport>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwsExceptionReport {
    /// `version` attribute.
    pub version: String,
    /// Exception entries.
    pub exceptions: Vec<OwsExceptionEntry>,
}

/// Binding helpers for CityGML 2.0/3.0 and OWS 1.1/2.0.
#[derive(Debug, Clone, Copy, Default)]
pub struct CityGmlOwsBindings;

impl CityGmlOwsBindings {
    /// Reads a CityGML 2.0/3.0 `<CityModel>` from `document`, requiring root `<CityModel>`.
    pub fn read_city_model(document: &XmlDocument) -> Result<CityGmlModel, GmlError> {
        let root = document.root();
        if root.local_name() != "CityModel" {
            return Err(GmlError::new(
                GmlFailureKind::InvalidStructure,
                format!("Expected root <CityModel>, found <{}>.", root.local_name()),
                Some(root.local_name().to_owned()),
            ));
        }

        let mut name = None;
        let mut buildings = Vec::new();
        for child in root.child_elements() {
            match child.local_name() {
                "name" => name = Some(child.inner_text().as_str().trim().to_owned()),
                "cityObjectMember" => {
                    for member in child.child_elements() {
                        if member.local_name() == "Building" {
                            buildings.push(read_building(member)?);
                        }
                    }
                }
                "Building" => {
                    buildings.push(read_building(child)?);
                }
                _ => {}
            }
        }
        Ok(CityGmlModel {
            namespace_uri: root.namespace_uri().to_owned(),
            name,
            buildings,
        })
    }

    /// Reads an `<ows:BoundingBox>` element, requiring non-empty equal-length finite corners.
    pub fn read_ows_bounding_box(el: XmlElementView<'_>) -> Result<OwsBoundingBox, GmlError> {
        let crs = el.attribute("crs", "").map(str::to_owned);
        let lower_raw = el
            .child_elements()
            .find(|c| c.local_name() == "LowerCorner")
            .map(|c| c.inner_text().as_str().trim().to_owned())
            .ok_or_else(|| {
                GmlError::new(
                    GmlFailureKind::InvalidStructure,
                    "OWS BoundingBox missing LowerCorner.",
                    Some(el.local_name().to_owned()),
                )
            })?;
        let upper_raw = el
            .child_elements()
            .find(|c| c.local_name() == "UpperCorner")
            .map(|c| c.inner_text().as_str().trim().to_owned())
            .ok_or_else(|| {
                GmlError::new(
                    GmlFailureKind::InvalidStructure,
                    "OWS BoundingBox missing UpperCorner.",
                    Some(el.local_name().to_owned()),
                )
            })?;
        let lower_corner = parse_corner(&lower_raw)?;
        let upper_corner = parse_corner(&upper_raw)?;
        if lower_corner.is_empty() || lower_corner.len() != upper_corner.len() {
            return Err(GmlError::new(
                GmlFailureKind::InvalidCoordinate,
                "OWS BoundingBox LowerCorner and UpperCorner must be non-empty and equal length.",
                Some(el.local_name().to_owned()),
            ));
        }
        Ok(OwsBoundingBox {
            crs,
            lower_corner,
            upper_corner,
        })
    }

    /// Reads an `<ows:ExceptionReport>` from `document`, requiring root `<ExceptionReport>`.
    pub fn read_ows_exception_report(
        document: &XmlDocument,
    ) -> Result<OwsExceptionReport, GmlError> {
        let root = document.root();
        if root.local_name() != "ExceptionReport" {
            return Err(GmlError::new(
                GmlFailureKind::InvalidStructure,
                format!(
                    "Expected root <ExceptionReport>, found <{}>.",
                    root.local_name()
                ),
                Some(root.local_name().to_owned()),
            ));
        }
        let version = root.attribute("version", "").unwrap_or("").to_owned();
        let mut exceptions = Vec::new();
        for ex in root.child_elements() {
            if ex.local_name() != "Exception" {
                continue;
            }
            let code = ex
                .attribute("exceptionCode", "")
                .unwrap_or("Unknown")
                .to_owned();
            let locator = ex.attribute("locator", "").map(str::to_owned);
            let texts: Vec<String> = ex
                .child_elements()
                .filter(|c| c.local_name() == "ExceptionText")
                .map(|c| c.inner_text().as_str().trim().to_owned())
                .collect();
            exceptions.push(OwsExceptionEntry {
                exception_code: code,
                locator,
                exception_texts: texts,
            });
        }
        Ok(OwsExceptionReport {
            version,
            exceptions,
        })
    }
}

fn read_building(el: XmlElementView<'_>) -> Result<CityGmlBuilding, GmlError> {
    let gml_id = el
        .attribute("id", GML_32_NS)
        .or_else(|| el.attribute("id", GML_31_NS))
        .map(str::to_owned);
    let mut name = None;
    let mut measured_height = None;
    let mut storeys_above_ground = None;
    let mut srs_metadata = None;

    for ch in el.child_elements() {
        match ch.local_name() {
            "name" => name = Some(ch.inner_text().as_str().trim().to_owned()),
            "measuredHeight" => {
                if let Ok(h) = ch.inner_text().as_str().trim().parse::<f64>()
                    && h.is_finite()
                {
                    measured_height = Some(h);
                }
            }
            "storeysAboveGround" => {
                if let Ok(s) = ch.inner_text().as_str().trim().parse::<i32>() {
                    storeys_above_ground = Some(s);
                }
            }
            "boundedBy" => {
                if let Some(env) = ch.child_elements().find(|e| {
                    e.local_name() == "Envelope"
                        && (e.namespace_uri() == GML_32_NS || e.namespace_uri() == GML_31_NS)
                }) {
                    srs_metadata = Some(GmlSrsMetadata::from_element(env, 2)?);
                }
            }
            _ => {}
        }
    }

    if srs_metadata.is_none()
        && (el.attribute("srsName", "").is_some()
            || el.attribute("srsDimension", "").is_some()
            || el.attribute("axisLabels", "").is_some()
            || el.attribute("uomLabels", "").is_some())
    {
        srs_metadata = Some(GmlSrsMetadata::from_element(el, 3)?);
    }

    Ok(CityGmlBuilding {
        gml_id,
        name,
        measured_height,
        storeys_above_ground,
        srs_metadata,
    })
}

fn parse_corner(raw: &str) -> Result<Vec<f64>, GmlError> {
    let mut out = Vec::new();
    for tok in raw.split_whitespace() {
        let v = tok.parse::<f64>().map_err(|_| {
            GmlError::new(
                GmlFailureKind::InvalidCoordinate,
                "Invalid OWS corner coordinate.",
                None,
            )
        })?;
        if !v.is_finite() {
            return Err(GmlError::new(
                GmlFailureKind::InvalidCoordinate,
                "Non-finite OWS corner coordinate rejected.",
                None,
            ));
        }
        out.push(v);
    }
    Ok(out)
}
