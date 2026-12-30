//! Streaming QIF 3.0 reader enforcing exact 28-digit [`MfgDecimal`] precision (no silent
//! rounding), strict XSD date/time parsing, strict version/section checks, DTD refusal, and
//! privacy-safe diagnostics.

use corexml_core::{
    Utf8XmlReader, Utf8XmlReaderOptions, XmlAttribute, XmlEvent, XmlProcessingFailureKind,
    parse_xsd_datetime,
};

use crate::error::{ManufacturingError, ManufacturingFailureKind, MfgDecimal};

const MAX_UNITS: usize = 64;
const MAX_TEXT_LENGTH: usize = 65_536;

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
    /// Unit kind (`PrimaryUnits`, `LinearUnit`, `AngularUnit`, etc.).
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
    /// `versionQIF` (or `version`) attribute (`"3.0"` or `"3.0.0"`).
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
        read_internal(utf8_xml, options, |_| {}, false)
    }

    /// Streams a QIF 3.0 UTF-8 XML document, delivering each [`QifCharacteristic`] to
    /// `on_characteristic`.
    pub fn read_utf8_with_callback<F>(
        utf8_xml: &[u8],
        options: &QifDocumentOptions,
        on_characteristic: F,
    ) -> Result<QifDocumentSummary, ManufacturingError>
    where
        F: FnMut(&QifCharacteristic),
    {
        read_internal(utf8_xml, options, on_characteristic, false)
    }

    /// Streams a QIF 3.0 UTF-8 XML document in strict mode (requiring a non-empty `id` attribute
    /// on every characteristic element).
    pub fn read_utf8_strict<F>(
        utf8_xml: &[u8],
        options: &QifDocumentOptions,
        on_characteristic: F,
    ) -> Result<QifDocumentSummary, ManufacturingError>
    where
        F: FnMut(&QifCharacteristic),
    {
        read_internal(utf8_xml, options, on_characteristic, true)
    }
}

fn read_internal<F>(
    utf8_xml: &[u8],
    options: &QifDocumentOptions,
    mut on_characteristic: F,
    strict_char_id: bool,
) -> Result<QifDocumentSummary, ManufacturingError>
where
    F: FnMut(&QifCharacteristic),
{
    if options.max_depth == 0 || options.max_buffer_bytes == 0 || options.max_characteristics == 0 {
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
    let mut saw_root_end = false;
    let mut depth = 0usize;
    let mut version: Option<String> = None;

    let mut saw_qp_id = false;
    let mut saw_header = false;
    let mut saw_units = false;
    let mut saw_characteristics = false;
    let mut saw_results = false;

    let mut qp_id = None;
    let mut in_qp_id = false;

    let mut header: Option<QifHeader> = None;
    let mut cur_header: Option<QifHeader> = None;
    let mut header_field: Option<String> = None;
    let mut header_field_depth = 0usize;

    let mut units = Vec::new();
    let mut in_unit = false;
    let mut unit_depth = 0usize;
    let mut unit_kind = String::new();
    let mut unit_name: Option<String> = None;
    let mut unit_factor: Option<MfgDecimal> = None;
    let mut unit_field: Option<String> = None;
    let mut unit_field_depth = 0usize;

    let mut in_char = false;
    let mut char_depth = 0usize;
    let mut char_id: Option<String> = None;
    let mut char_name: Option<String> = None;
    let mut char_nominal: Option<MfgDecimal> = None;
    let mut char_value: Option<MfgDecimal> = None;
    let mut char_tol_plus: Option<MfgDecimal> = None;
    let mut char_tol_minus: Option<MfgDecimal> = None;
    let mut char_status: Option<String> = None;
    let mut char_field: Option<String> = None;
    let mut char_field_depth = 0usize;

    let mut standalone_field: Option<String> = None;
    let mut standalone_depth = 0usize;

    let mut char_count = 0u64;
    let mut pass_count = 0u64;
    let mut fail_count = 0u64;
    let mut text_buf = String::new();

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
                    depth = 1;
                    version = attr_val(&attributes, "versionQIF")
                        .or_else(|| attr_val(&attributes, "version"))
                        .map(str::to_owned);
                    continue;
                }
                depth = depth.saturating_add(1);

                if depth == 2 && local_name == "QPId" {
                    ensure_unique(
                        &mut saw_qp_id,
                        "MFG_QIF_DUP_QPID",
                        "Duplicate <QPId> element in QIF document.",
                    )?;
                    in_qp_id = true;
                    text_buf = String::new();
                    continue;
                }
                if depth == 2 && local_name == "Header" {
                    ensure_unique(
                        &mut saw_header,
                        "MFG_QIF_DUP_HEADER",
                        "Duplicate <Header> element in QIF document.",
                    )?;
                    cur_header = Some(QifHeader::default());
                    continue;
                }
                if cur_header.is_some() && depth == 3 {
                    if matches!(
                        local_name.as_str(),
                        "Application"
                            | "Name"
                            | "Author"
                            | "Organization"
                            | "Description"
                            | "Date"
                            | "TimeStamp"
                    ) {
                        header_field = Some(local_name);
                        header_field_depth = depth;
                        text_buf = String::new();
                    }
                    continue;
                }
                if depth == 2 && local_name == "FileUnits" {
                    ensure_unique(
                        &mut saw_units,
                        "MFG_QIF_DUP_UNITS",
                        "Duplicate <FileUnits> element in QIF document.",
                    )?;
                    continue;
                }
                if matches!(
                    local_name.as_str(),
                    "PrimaryUnits" | "LinearUnit" | "AngularUnit"
                ) && (depth == 3 || in_unit)
                {
                    if in_unit {
                        return Err(ManufacturingError::new(
                            ManufacturingFailureKind::InvalidXml,
                            "MFG_QIF_NESTED_UNIT",
                            "Nested unit elements are not allowed in QIF FileUnits.",
                        ));
                    }
                    in_unit = true;
                    unit_depth = depth;
                    unit_kind = local_name;
                    unit_name = None;
                    unit_factor = None;
                    unit_field = None;
                    continue;
                }
                if in_unit
                    && depth == unit_depth.saturating_add(1)
                    && matches!(local_name.as_str(), "UnitName" | "Factor")
                {
                    unit_field = Some(local_name);
                    unit_field_depth = depth;
                    text_buf = String::new();
                    continue;
                }
                if depth == 2 && local_name == "Characteristics" {
                    ensure_unique(
                        &mut saw_characteristics,
                        "MFG_QIF_DUP_CHARS",
                        "Duplicate <Characteristics> element in QIF document.",
                    )?;
                    continue;
                }
                if depth == 2 && local_name == "MeasurementsResults" {
                    ensure_unique(
                        &mut saw_results,
                        "MFG_QIF_DUP_RESULTS",
                        "Duplicate <MeasurementsResults> element in QIF document.",
                    )?;
                    continue;
                }
                if matches!(
                    local_name.as_str(),
                    "CharacteristicNominal" | "CharacteristicItem" | "CharacteristicMeasurement"
                ) {
                    if in_char {
                        return Err(ManufacturingError::new(
                            ManufacturingFailureKind::InvalidXml,
                            "MFG_QIF_NESTED_CHAR",
                            "Nested characteristic elements are not allowed in QIF.",
                        ));
                    }
                    in_char = true;
                    char_depth = depth;
                    char_id = attr_val(&attributes, "id").map(str::to_owned);
                    char_name = None;
                    char_nominal = None;
                    char_value = None;
                    char_tol_plus = None;
                    char_tol_minus = None;
                    char_status = None;
                    char_field = None;
                    continue;
                }
                if in_char && depth == char_depth.saturating_add(1) {
                    if matches!(
                        local_name.as_str(),
                        "Name"
                            | "TargetValue"
                            | "NominalValue"
                            | "Value"
                            | "MaxValue"
                            | "MinValue"
                            | "PlusTolerance"
                            | "MinusTolerance"
                            | "TolerancePlus"
                            | "ToleranceMinus"
                            | "Status"
                    ) {
                        char_field = Some(local_name);
                        char_field_depth = depth;
                        text_buf = String::new();
                    }
                    continue;
                }
                if !in_char
                    && !in_unit
                    && cur_header.is_none()
                    && matches!(
                        local_name.as_str(),
                        "Status" | "Value" | "NominalValue" | "TolerancePlus" | "ToleranceMinus"
                    )
                {
                    standalone_field = Some(local_name);
                    standalone_depth = depth;
                    text_buf = String::new();
                }
            }
            XmlEvent::Text(t) | XmlEvent::CData(t) => {
                if in_qp_id
                    || header_field.is_some()
                    || unit_field.is_some()
                    || char_field.is_some()
                    || standalone_field.is_some()
                {
                    let s = t.as_str();
                    let next_len = text_buf.len().saturating_add(s.len());
                    if next_len > MAX_TEXT_LENGTH {
                        return Err(ManufacturingError::new(
                            ManufacturingFailureKind::LimitExceeded,
                            "MFG_QIF_TEXT_TOO_LONG",
                            "QIF element text exceeded maximum allowed length.",
                        ));
                    }
                    text_buf.push_str(s);
                }
            }
            XmlEvent::EndElement { local_name, .. } => {
                if in_qp_id && depth == 2 {
                    in_qp_id = false;
                    let val = text_buf.trim().to_owned();
                    text_buf = String::new();
                    if !is_valid_uuid(&val) {
                        return Err(ManufacturingError::new(
                            ManufacturingFailureKind::InvalidValue,
                            "MFG_QIF_UUID",
                            "Invalid QIF QPId UUID format.",
                        ));
                    }
                    qp_id = Some(val);
                } else if let Some(hf) = header_field.as_deref()
                    && depth == header_field_depth
                {
                    let hf_owned = hf.to_owned();
                    header_field = None;
                    let val = text_buf.trim().to_owned();
                    text_buf = String::new();
                    if !val.is_empty()
                        && let Some(h) = &mut cur_header
                    {
                        match hf_owned.as_str() {
                            "Application" | "Name" => h.application = Some(val),
                            "Author" => h.author = Some(val),
                            "Organization" => h.organization = Some(val),
                            "Description" => h.description = Some(val),
                            "Date" | "TimeStamp" => {
                                if val.len() > 64 || parse_xsd_datetime(&val).is_err() {
                                    return Err(ManufacturingError::new(
                                        ManufacturingFailureKind::InvalidValue,
                                        "MFG_QIF_DATE",
                                        "Invalid QIF header Date/TimeStamp datetime.",
                                    ));
                                }
                                h.creation_date = Some(val);
                            }
                            _ => {}
                        }
                    }
                } else if cur_header.is_some() && depth == 2 && local_name == "Header" {
                    header = cur_header.take();
                } else if let Some(uf) = unit_field.as_deref()
                    && depth == unit_field_depth
                {
                    let uf_owned = uf.to_owned();
                    unit_field = None;
                    let val = text_buf.trim().to_owned();
                    text_buf = String::new();
                    if uf_owned == "UnitName" {
                        unit_name = Some(val);
                    } else if uf_owned == "Factor" && !val.is_empty() {
                        unit_factor = Some(MfgDecimal::parse_strict(&val)?);
                    }
                } else if in_unit && depth == unit_depth {
                    in_unit = false;
                    let kind = std::mem::take(&mut unit_kind);
                    let factor = unit_factor.take();
                    if let Some(uname) = unit_name.take().filter(|s| !s.is_empty()) {
                        if units.len() >= MAX_UNITS {
                            return Err(ManufacturingError::new(
                                ManufacturingFailureKind::LimitExceeded,
                                "MFG_QIF_MAX_UNITS",
                                "QIF document exceeded maximum allowed unit declarations.",
                            ));
                        }
                        units.push(QifUnitInfo {
                            kind,
                            unit_name: uname,
                            conversion_factor: factor,
                        });
                    }
                } else if let Some(cf) = char_field.as_deref()
                    && depth == char_field_depth
                {
                    let cf_owned = cf.to_owned();
                    char_field = None;
                    let val = text_buf.trim().to_owned();
                    text_buf = String::new();
                    match cf_owned.as_str() {
                        "Name" => char_name = Some(val),
                        "Status" => char_status = Some(val),
                        "TargetValue" | "NominalValue" if !val.is_empty() => {
                            char_nominal = Some(MfgDecimal::parse_strict(&val)?);
                        }
                        "Value" if !val.is_empty() => {
                            char_value = Some(MfgDecimal::parse_strict(&val)?);
                        }
                        "PlusTolerance" | "TolerancePlus" | "MaxValue" if !val.is_empty() => {
                            char_tol_plus = Some(MfgDecimal::parse_strict(&val)?);
                        }
                        "MinusTolerance" | "ToleranceMinus" | "MinValue" if !val.is_empty() => {
                            char_tol_minus = Some(MfgDecimal::parse_strict(&val)?);
                        }
                        _ => {}
                    }
                } else if in_char && depth == char_depth {
                    in_char = false;
                    let id = char_id.take().unwrap_or_default();
                    if strict_char_id && id.is_empty() {
                        return Err(ManufacturingError::new(
                            ManufacturingFailureKind::MissingRequiredContent,
                            "MFG_QIF_CHAR_MISSING_ID",
                            "QIF characteristic element is missing required id attribute.",
                        ));
                    }
                    char_count = char_count.saturating_add(1);
                    if char_count > options.max_characteristics {
                        return Err(ManufacturingError::new(
                            ManufacturingFailureKind::LimitExceeded,
                            "MFG_QIF_CHAR_LIMIT",
                            "QIF characteristic count exceeded max_characteristics.",
                        ));
                    }
                    if let Some(st) = char_status.as_deref() {
                        if st.eq_ignore_ascii_case("PASS") {
                            pass_count = pass_count.saturating_add(1);
                        } else if st.eq_ignore_ascii_case("FAIL") {
                            fail_count = fail_count.saturating_add(1);
                        }
                    }
                    let ch = QifCharacteristic {
                        id,
                        name: char_name.take().unwrap_or_default(),
                        nominal_value: char_nominal.take(),
                        measured_value: char_value.take(),
                        tolerance_plus: char_tol_plus.take(),
                        tolerance_minus: char_tol_minus.take(),
                        status: char_status.take(),
                    };
                    on_characteristic(&ch);
                } else if let Some(sf) = standalone_field.as_deref()
                    && depth == standalone_depth
                {
                    let sf_owned = sf.to_owned();
                    standalone_field = None;
                    let val = text_buf.trim().to_owned();
                    text_buf = String::new();
                    match sf_owned.as_str() {
                        "Status" => {
                            if val.eq_ignore_ascii_case("PASS") {
                                pass_count = pass_count.saturating_add(1);
                            } else if val.eq_ignore_ascii_case("FAIL") {
                                fail_count = fail_count.saturating_add(1);
                            }
                        }
                        "Value" | "NominalValue" | "TolerancePlus" | "ToleranceMinus"
                            if !val.is_empty() =>
                        {
                            let _ = MfgDecimal::parse_strict(&val)?;
                        }
                        _ => {}
                    }
                } else if depth == 1 && local_name == "QIFDocument" {
                    saw_root_end = true;
                }
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }

    if !seen_root || !saw_root_end {
        return Err(ManufacturingError::new(
            ManufacturingFailureKind::InvalidXml,
            "MFG_QIF_EMPTY",
            "QIF document is empty or incomplete.",
        ));
    }
    let version_str = match version.as_deref() {
        Some("3.0") => "3.0".to_owned(),
        Some("3.0.0") => "3.0.0".to_owned(),
        _ => {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::UnsupportedVersion,
                "MFG_QIF_UNSUPPORTED_VERSION",
                "Unsupported or missing QIF document version; expected 3.0 or 3.0.0.",
            ));
        }
    };

    Ok(QifDocumentSummary {
        version: version_str,
        qp_id,
        header,
        units,
        characteristic_count: char_count,
        pass_count,
        fail_count,
    })
}

fn ensure_unique(
    flag: &mut bool,
    code: &'static str,
    msg: &'static str,
) -> Result<(), ManufacturingError> {
    if *flag {
        return Err(ManufacturingError::new(
            ManufacturingFailureKind::DuplicateElement,
            code,
            msg,
        ));
    }
    *flag = true;
    Ok(())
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
