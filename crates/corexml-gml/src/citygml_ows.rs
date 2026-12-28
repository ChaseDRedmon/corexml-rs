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
    /// Optional SRS metadata.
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
    /// Reads a CityGML `<CityModel>` from `document`.
    pub fn read_city_model(document: &XmlDocument) -> Result<CityGmlModel, GmlError> {
        let root = document.root();
        let name = root
            .child_elements()
            .find(|c| c.local_name() == "name")
            .map(|c| c.inner_text().as_str().trim().to_owned());
        let mut buildings = Vec::new();
        for el in root.descendants(false) {
            if el.local_name() == "Building" {
                let gml_id = el
                    .attribute("id", GML_32_NS)
                    .or_else(|| el.attribute("id", GML_31_NS))
                    .map(str::to_owned);
                let bname = el
                    .child_elements()
                    .find(|c| c.local_name() == "name")
                    .map(|c| c.inner_text().as_str().trim().to_owned());
                let measured_height = el
                    .child_elements()
                    .find(|c| c.local_name() == "measuredHeight")
                    .and_then(|c| c.inner_text().as_str().trim().parse::<f64>().ok())
                    .filter(|v| v.is_finite());
                let storeys_above_ground = el
                    .child_elements()
                    .find(|c| c.local_name() == "storeysAboveGround")
                    .and_then(|c| c.inner_text().as_str().trim().parse::<i32>().ok());
                let srs_metadata = GmlSrsMetadata::from_element(el, 3).ok();
                buildings.push(CityGmlBuilding {
                    gml_id,
                    name: bname,
                    measured_height,
                    storeys_above_ground,
                    srs_metadata,
                });
            }
        }
        Ok(CityGmlModel {
            namespace_uri: root.namespace_uri().to_owned(),
            name,
            buildings,
        })
    }

    /// Reads an `<ows:BoundingBox>` element.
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
                    None,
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
                    None,
                )
            })?;
        let lower_corner = parse_corner(&lower_raw)?;
        let upper_corner = parse_corner(&upper_raw)?;
        if lower_corner.len() != upper_corner.len() {
            return Err(GmlError::new(
                GmlFailureKind::InvalidCoordinate,
                "OWS LowerCorner and UpperCorner dimensions do not match.",
                None,
            ));
        }
        Ok(OwsBoundingBox {
            crs,
            lower_corner,
            upper_corner,
        })
    }

    /// Reads an `<ows:ExceptionReport>` from `document`.
    pub fn read_ows_exception_report(
        document: &XmlDocument,
    ) -> Result<OwsExceptionReport, GmlError> {
        let root = document.root();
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
