//! Bounded-heap streaming IPC-2581 Rev B / Rev C XML reader covering BOM, stackup, logical nets,
//! and Rev B/C DFX measurements with exact [`MfgDecimal`] quantities.

use std::collections::BTreeMap;

use corexml_core::{
    Utf8XmlReader, Utf8XmlReaderOptions, XmlAttribute, XmlEvent, XmlProcessingFailureKind,
};

use crate::error::{ManufacturingError, ManufacturingFailureKind, MfgDecimal};

/// Supported IPC-2581 revisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ipc2581Revision {
    /// Unknown revision.
    Unknown,
    /// IPC-2581 Revision B.
    RevB,
    /// IPC-2581 Revision C (enhanced DFX metadata).
    RevC,
}

/// Streamed IPC-2581 BOM item summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipc2581BomItem {
    /// OEM design number reference.
    pub oem_design_number_ref: Option<String>,
    /// Optional description.
    pub description: Option<String>,
    /// Exact decimal quantity.
    pub quantity: MfgDecimal,
    /// Optional category.
    pub category: Option<String>,
    /// Count of child `<RefDes>` elements.
    pub ref_des_count: usize,
}

/// Streamed IPC-2581 stackup layer summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipc2581StackupLayer {
    /// Layer name.
    pub name: String,
    /// Layer function.
    pub layer_function: Option<String>,
    /// Board side.
    pub side: Option<String>,
    /// Layer polarity.
    pub polarity: Option<String>,
    /// Optional exact thickness.
    pub thickness: Option<MfgDecimal>,
}

/// Streamed IPC-2581 logical net summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipc2581Net {
    /// Net name.
    pub name: String,
    /// Count of `<PinRef>` connections.
    pub pin_ref_count: usize,
}

/// Streamed IPC-2581 DFX measurement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipc2581DfxMeasurement {
    /// Measurement ID.
    pub id: String,
    /// Optional severity token.
    pub severity: Option<String>,
    /// Optional category token.
    pub category: Option<String>,
    /// Optional measurement mode (Rev C).
    pub measurement_mode: Option<String>,
    /// `true` when enhanced Rev C attributes were present.
    pub is_revc_enhanced: bool,
}

/// Quotas for [`Ipc2581Reader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipc2581ReaderOptions {
    /// Maximum XML element nesting depth (default 64).
    pub max_depth: usize,
    /// Maximum UTF-8 input bytes (default 64 MiB).
    pub max_buffer_bytes: usize,
}

impl Default for Ipc2581ReaderOptions {
    fn default() -> Self {
        Self {
            max_depth: 64,
            max_buffer_bytes: 64 * 1024 * 1024,
        }
    }
}

/// Bounded-heap summary produced by streaming an IPC-2581 Rev B/C document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipc2581Summary {
    /// Detected revision.
    pub revision: Ipc2581Revision,
    /// Total UTF-8 bytes read.
    pub total_bytes_read: usize,
    /// Count of `<BomItem>` records.
    pub bom_item_count: u64,
    /// Exact sum of all `<BomItem>` quantities.
    pub total_bom_quantity: MfgDecimal,
    /// Total `<RefDes>` count across BOM items.
    pub ref_des_count: u64,
    /// Total `<StackupLayer>` count.
    pub stackup_layer_count: u64,
    /// Total `<LogicalNet>` count.
    pub logical_net_count: u64,
    /// Total `<PinRef>` count.
    pub pin_ref_count: u64,
    /// Total `<DfxMeasurement>` count.
    pub dfx_measurement_count: u64,
    /// Count of Rev C enhanced DFX measurements.
    pub revc_dfx_enhanced_count: u64,
    /// Histogram of DFX severities.
    pub dfx_severity_counts: BTreeMap<String, u64>,
}

/// Streaming IPC-2581 Rev B/C reader.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ipc2581Reader;

impl Ipc2581Reader {
    /// Streams an IPC-2581 Rev B/C UTF-8 document into a bounded-heap [`Ipc2581Summary`].
    pub fn read_utf8(
        utf8_xml: &[u8],
        options: &Ipc2581ReaderOptions,
    ) -> Result<Ipc2581Summary, ManufacturingError> {
        if options.max_depth == 0 || options.max_buffer_bytes == 0 {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::InvalidValue,
                "MFG_IPC_INVALID_OPTS",
                "Ipc2581ReaderOptions quotas must be positive.",
            ));
        }
        if utf8_xml.len() > options.max_buffer_bytes {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::LimitExceeded,
                "MFG_IPC_INPUT_LIMIT",
                "IPC-2581 input exceeds max_buffer_bytes.",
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
        let mut revision = Ipc2581Revision::Unknown;
        let mut bom_item_count = 0u64;
        let mut total_bom_qty = MfgDecimal::ZERO;
        let mut ref_des_count = 0u64;
        let mut stackup_layer_count = 0u64;
        let mut logical_net_count = 0u64;
        let mut pin_ref_count = 0u64;
        let mut dfx_count = 0u64;
        let mut revc_count = 0u64;
        let mut severity_counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut saw_bom = false;
        let mut saw_stackup = false;
        let mut in_bom_item = false;

        while let Some(event) = reader.read_event().map_err(map_xml_err)? {
            match event {
                XmlEvent::StartElement {
                    local_name,
                    attributes,
                    ..
                } => {
                    if !seen_root {
                        seen_root = true;
                        if local_name != "IPC-2581" {
                            return Err(ManufacturingError::new(
                                ManufacturingFailureKind::InvalidXml,
                                "MFG_IPC_ROOT",
                                "IPC-2581 root element must be <IPC-2581>.",
                            ));
                        }
                        revision = match attr_val(&attributes, "revision") {
                            Some("B") => Ipc2581Revision::RevB,
                            Some("C") => Ipc2581Revision::RevC,
                            _ => Ipc2581Revision::Unknown,
                        };
                        continue;
                    }
                    match local_name.as_str() {
                        "Bom" => {
                            if saw_bom {
                                return Err(ManufacturingError::new(
                                    ManufacturingFailureKind::DuplicateElement,
                                    "MFG_IPC_DUP_BOM",
                                    "Duplicate <Bom> section in IPC-2581 document.",
                                ));
                            }
                            saw_bom = true;
                        }
                        "Stackup" => {
                            if saw_stackup {
                                return Err(ManufacturingError::new(
                                    ManufacturingFailureKind::DuplicateElement,
                                    "MFG_IPC_DUP_STACKUP",
                                    "Duplicate <Stackup> section in IPC-2581 document.",
                                ));
                            }
                            saw_stackup = true;
                        }
                        "BomItem" => {
                            in_bom_item = true;
                            bom_item_count = bom_item_count.saturating_add(1);
                            if let Some(q_raw) = attr_val(&attributes, "quantity") {
                                let q = MfgDecimal::parse_strict(q_raw)?;
                                total_bom_qty = total_bom_qty.checked_add(q).ok_or_else(|| {
                                    ManufacturingError::new(
                                        ManufacturingFailureKind::NumericPrecisionExceeded,
                                        "MFG_IPC_QTY_OVERFLOW",
                                        "Total BOM quantity overflowed exact decimal.",
                                    )
                                })?;
                            }
                        }
                        "RefDes" if in_bom_item => {
                            ref_des_count = ref_des_count.saturating_add(1);
                        }
                        "StackupLayer" => {
                            stackup_layer_count = stackup_layer_count.saturating_add(1);
                            if let Some(th) = attr_val(&attributes, "thickness") {
                                let _ = MfgDecimal::parse_strict(th)?;
                            }
                        }
                        "LogicalNet" => {
                            logical_net_count = logical_net_count.saturating_add(1);
                        }
                        "PinRef" => {
                            pin_ref_count = pin_ref_count.saturating_add(1);
                        }
                        "DfxMeasurement" => {
                            dfx_count = dfx_count.saturating_add(1);
                            if let Some(sev) = attr_val(&attributes, "severity") {
                                let entry = severity_counts.entry(sev.to_owned()).or_insert(0);
                                *entry = entry.saturating_add(1);
                            }
                            if attr_val(&attributes, "measurementMode").is_some()
                                || attr_val(&attributes, "comment").is_some()
                            {
                                revc_count = revc_count.saturating_add(1);
                            }
                        }
                        _ => {}
                    }
                }
                XmlEvent::EndElement { local_name, .. } if local_name == "BomItem" => {
                    in_bom_item = false;
                }
                _ => {}
            }
        }
        if !seen_root {
            return Err(ManufacturingError::new(
                ManufacturingFailureKind::InvalidXml,
                "MFG_IPC_EMPTY",
                "IPC-2581 document is empty.",
            ));
        }
        Ok(Ipc2581Summary {
            revision,
            total_bytes_read: utf8_xml.len(),
            bom_item_count,
            total_bom_quantity: total_bom_qty,
            ref_des_count,
            stackup_layer_count,
            logical_net_count,
            pin_ref_count,
            dfx_measurement_count: dfx_count,
            revc_dfx_enhanced_count: revc_count,
            dfx_severity_counts: severity_counts,
        })
    }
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
    ManufacturingError::new(kind, "MFG_IPC_XML", err.to_string())
}
