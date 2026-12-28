//! Streaming QIF 3.0 reader enforcing exact 28-digit [`MfgDecimal`] precision (no silent
//! rounding), strict XSD date/time parsing, DTD refusal, and privacy-safe diagnostics.

use corexml_core::{
    Utf8XmlReader, Utf8XmlReaderOptions, XmlAttribute, XmlEvent, XmlProcessingFailureKind,
    parse_xsd_datetime,
};

use crate::error::{ManufacturingError, ManufacturingFailureKind, MfgDecimal};

/// Parsed QIF 3.0 document header metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QifHeader {
    /// Application name.
    pub application: Option<String>,
    /// Author name.
    pub author: Option<String>,
    /// Organization name.
    pub organization: Option<String>,
    /// Description.
    pub description: Option<String>,
    /// Creation date/time string (validated as XSD datetime).
    pub creation_date: Option<String>,
}

/// Parsed QIF 3.0 unit declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QifUnitInfo {
    /// Unit kind (`LinearUnit`, `AngularUnit`, etc.).
    pub kind: String,
    /// Unit name.
    pub unit_name: String,
    /// Optional exact conversion factor.
    pub conversion_factor: Option<MfgDecimal>,
}

/// Streamed QIF 3.0 characteristic nominal/measurement item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QifCharacteristic {
    /// Characteristic ID.
    pub id: String,
    /// Name.
    pub name: String,
    /// Optional exact nominal value.
    pub nominal_value: Option<MfgDecimal>,
    /// Optional exact measured value.
    pub measured_value: Option<MfgDecimal>,
    /// Optional exact plus tolerance.
    pub tolerance_plus: Option<MfgDecimal>,
    /// Optional exact minus tolerance.
    pub tolerance_minus: Option<MfgDecimal>,
    /// Optional status (`PASS` / `FAIL`).
    pub status: Option<String>,
}

/// Quotas for [`QifDocumentReader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QifDocumentOptions {
    /// Maximum XML element nesting depth (default 64).
    pub max_depth: usize,
    /// Maximum UTF-8 input bytes (default 64 MiB).
    pub max_buffer_bytes: usize,
    /// Maximum characteristics allowed (default 1,000,000).
    pub max_characteristics: u64,
}

impl Default for QifDocumentOptions {
    fn default() -> Self {
        Self {
            max_depth: 64,
            max_buffer_bytes: 64 * 1024 * 1024,
            max_characteristics: 1_000_000,
        }
    }
}

/// Summary returned by [`QifDocumentReader::read_utf8`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QifDocumentSummary {
    /// `versionQIF` attribute.
    pub version: String,
    /// Optional `QPId` UUID string.
    pub qp_id: Option<String>,
    /// Optional header metadata.
    pub header: Option<QifHeader>,
    /// Unit declarations.
    pub units: Vec<QifUnitInfo>,
    /// Count of characteristics streamed.
    pub characteristic_count: u64,
    /// Count of passing characteristics.
    pub pass_count: u64,
    /// Count of failing characteristics.
    pub fail_count: u64,
}

/// Streaming QIF 3.0 document reader.
#[derive(Debug, Clone, Copy, Default)]
pub struct QifDocumentReader;

impl QifDocumentReader {
    /// Parses a QIF 3.0 UTF-8 XML document enforcing exact 28-digit decimal precision.
    pub fn read_utf8(
        utf8_xml: &[u8],
        options: &QifDocumentOptions,
    ) -> Result<QifDocumentSummary, ManufacturingError> {
        if options.max_depth == 0
            || options.max_buffer_bytes == 0
            || options.max_characteristics == 0
        {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::InvalidValue,
                "MFG_QIF_INVALID_OPTS",
                "QifDocumentOptions quotas must be positive.",
            ));
        }
        if utf8_xml.len() > options.max_buffer_bytes {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::LimitExceeded,
                "MFG_QIF_INPUT_LIMIT",
                "QIF input exceeds max_buffer_bytes.",
            ));
        }
        let reader_opts = Utf8XmlReaderOptions {
            max_depth: options.max_depth,
            max_document_bytes: options.max_buffer_bytes,
            allow_dtd: false,
            ..Utf8XmlReaderOptions::default()
        };
        let mut reader = Utf8XmlReader::new(utf8_xml, reader_opts).map_err(map_xml_err)?;

        let mut seen_root = false;
        let mut version = String::new();
        let mut qp_id = None;
        let mut header: Option<QifHeader> = None;
        let mut cur_header: Option<QifHeader> = None;
        let mut units = Vec::new();
        let mut cur_unit: Option<(String, Option<String>, Option<MfgDecimal>)> = None;
        let mut char_count = 0u64;
        let mut pass_count = 0u64;
        let mut fail_count = 0u64;
        let mut text_buf = String::new();
        let mut field = None::<String>;

        while let Some(event) = reader.read_event().map_err(map_xml_err)? {
            match event {
                XmlEvent::StartElement {
                    local_name,
                    attributes,
                    ..
                } => {
                    if !seen_root {
                        seen_root = true;
                        if local_name != "QIFDocument" {
                            return Err(ManufacturingError::new(
                                ManufacturingFailureKind::InvalidXml,
                                "MFG_QIF_ROOT",
                                "QIF root element must be <QIFDocument>.",
                            ));
                        }
                        version = attr_val(&attributes, "versionQIF")
                            .unwrap_or("3.0.0")
                            .to_owned();
                        continue;
                    }
                    text_buf = String::new();
                    match local_name.as_str() {
                        "Header" => cur_header = Some(QifHeader::default()),
                        "LinearUnit" | "AngularUnit" => {
                            cur_unit = Some((local_name, None, None));
                        }
                        "CharacteristicNominal" | "CharacteristicMeasurement" => {
                            char_count = char_count.saturating_add(1);
                            if char_count > options.max_characteristics {
                                return Err(ManufacturingError::new(
                                    ManufacturingFailureKind::LimitExceeded,
                                    "MFG_QIF_CHAR_LIMIT",
                                    "QIF characteristic count exceeded max_characteristics.",
                                ));
                            }
                        }
                        other => field = Some(other.to_owned()),
                    }
                }
                XmlEvent::Text(t) | XmlEvent::CData(t) => {
                    if text_buf.len() < 65_536 {
                        let rem = 65_536usize.saturating_sub(text_buf.len());
                        let s = t.as_str();
                        if let Some(part) = s.get(..s.len().min(rem)) {
                            text_buf.push_str(part);
                        }
                    }
                }
                XmlEvent::EndElement { local_name, .. } => {
                    let val = text_buf.trim().to_owned();
                    text_buf = String::new();
                    let _ = field.take();

                    match local_name.as_str() {
                        "QPId" if !val.is_empty() => {
                            if !is_valid_uuid(&val) {
                                return Err(ManufacturingError::new(
                                    ManufacturingFailureKind::InvalidValue,
                                    "MFG_QIF_UUID",
                                    "Invalid QIF QPId UUID format.",
                                ));
                            }
                            qp_id = Some(val);
                        }
                        "Header" => header = cur_header.take(),
                        "Application" | "Name" if cur_header.is_some() => {
                            if let Some(h) = &mut cur_header
                                && !val.is_empty()
                            {
                                h.application = Some(val);
                            }
                        }
                        "Author" if cur_header.is_some() => {
                            if let Some(h) = &mut cur_header
                                && !val.is_empty()
                            {
                                h.author = Some(val);
                            }
                        }
                        "Organization" if cur_header.is_some() => {
                            if let Some(h) = &mut cur_header
                                && !val.is_empty()
                            {
                                h.organization = Some(val);
                            }
                        }
                        "Description" if cur_header.is_some() => {
                            if let Some(h) = &mut cur_header
                                && !val.is_empty()
                            {
                                h.description = Some(val);
                            }
                        }
                        "TimeStamp" if cur_header.is_some() => {
                            if !val.is_empty() {
                                parse_xsd_datetime(&val).map_err(|_| {
                                    ManufacturingError::new(
                                        ManufacturingFailureKind::InvalidValue,
                                        "MFG_QIF_DATE",
                                        "Invalid QIF TimeStamp datetime.",
                                    )
                                })?;
                                if let Some(h) = &mut cur_header {
                                    h.creation_date = Some(val);
                                }
                            }
                        }
                        "UnitName" if cur_unit.is_some() => {
                            if let Some((_, uname, _)) = &mut cur_unit {
                                *uname = Some(val);
                            }
                        }
                        "Factor" if cur_unit.is_some() && !val.is_empty() => {
                            let fac = MfgDecimal::parse_strict(&val)?;
                            if let Some((_, _, f)) = &mut cur_unit {
                                *f = Some(fac);
                            }
                        }
                        "LinearUnit" | "AngularUnit" => {
                            if let Some((kind, Some(unit_name), conversion_factor)) =
                                cur_unit.take()
                            {
                                units.push(QifUnitInfo {
                                    kind,
                                    unit_name,
                                    conversion_factor,
                                });
                            } else {
                                cur_unit = None;
                            }
                        }
                        "Value" | "NominalValue" | "TolerancePlus" | "ToleranceMinus"
                            if !val.is_empty() =>
                        {
                            let _ = MfgDecimal::parse_strict(&val)?;
                        }
                        "Status" => {
                            if val.eq_ignore_ascii_case("PASS") {
                                pass_count = pass_count.saturating_add(1);
                            } else if val.eq_ignore_ascii_case("FAIL") {
                                fail_count = fail_count.saturating_add(1);
                            }
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        if !seen_root {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::InvalidXml,
                "MFG_QIF_EMPTY",
                "QIF document is empty.",
            ));
        }
        Ok(QifDocumentSummary {
            version,
            qp_id,
            header,
            units,
            characteristic_count: char_count,
            pass_count,
            fail_count,
        })
    }
}

fn is_valid_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.get(8) == Some(&b'-')
        && b.get(13) == Some(&b'-')
        && b.get(18) == Some(&b'-')
        && b.get(23) == Some(&b'-')
        && b.iter()
            .enumerate()
            .all(|(i, &c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
}

fn attr_val<'a>(attrs: &'a [XmlAttribute], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|a| a.prefix.is_none() && a.namespace_uri.is_none() && a.local_name == name)
        .map(|a| a.value.as_str())
}

fn map_xml_err(err: corexml_core::XmlProcessingError) -> ManufacturingError {
    let kind = match err.kind {
        XmlProcessingFailureKind::DtdProhibited => ManufacturingFailureKind::DtdProhibited,
        XmlProcessingFailureKind::MaxDepthExceeded | XmlProcessingFailureKind::MaxSizeExceeded => {
            ManufacturingFailureKind::LimitExceeded
        }
        _ => ManufacturingFailureKind::InvalidXml,
    };
    ManufacturingError::new(kind, "MFG_QIF_XML", err.to_string())
}
