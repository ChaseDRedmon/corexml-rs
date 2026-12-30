//! Bounded-heap streaming IPC-2581 Rev B / Rev C XML reader covering BOM, stackup (`<Layer>` /
//! `<Spec thickness="...">` and legacy `<StackupLayer>`), logical nets, and Rev B/C DFX
//! measurements (`<DfxQuery>`, `measurementMode`) with exact [`MfgDecimal`] quantities.

use std::collections::BTreeMap;
use std::fmt;

use corexml_core::{
    Utf8XmlReader, Utf8XmlReaderOptions, XmlAttribute, XmlEvent, XmlProcessingFailureKind,
};

use crate::error::{ManufacturingError, ManufacturingFailureKind, MfgDecimal};

const MAX_DISTINCT_SEVERITIES: usize = 64;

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
    /// `true` when enhanced Rev C attributes or `<DfxQuery>` were present.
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

/// Optional streaming callbacks delivered by [`Ipc2581Reader::read_utf8_with_callbacks`] and
/// [`Ipc2581Reader::read_utf8_strict`].
#[derive(Default)]
pub struct Ipc2581Callbacks<'a> {
    /// Callback invoked for each parsed `<BomItem>`.
    pub on_bom_item: Option<&'a mut dyn FnMut(&Ipc2581BomItem)>,
    /// Callback invoked for each parsed `<Stackup>` `<Layer>` or `<StackupLayer>`.
    pub on_stackup_layer: Option<&'a mut dyn FnMut(&Ipc2581StackupLayer)>,
    /// Callback invoked for each parsed `<LogicalNet>`.
    pub on_net: Option<&'a mut dyn FnMut(&Ipc2581Net)>,
    /// Callback invoked for each parsed `<DfxMeasurement>`.
    pub on_dfx_measurement: Option<&'a mut dyn FnMut(&Ipc2581DfxMeasurement)>,
}

impl fmt::Debug for Ipc2581Callbacks<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ipc2581Callbacks")
            .field("has_on_bom_item", &self.on_bom_item.is_some())
            .field("has_on_stackup_layer", &self.on_stackup_layer.is_some())
            .field("has_on_net", &self.on_net.is_some())
            .field("has_on_dfx_measurement", &self.on_dfx_measurement.is_some())
            .finish()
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
    /// Total `<Layer>` / `<StackupLayer>` count.
    pub stackup_layer_count: u64,
    /// Total `<LogicalNet>` count.
    pub logical_net_count: u64,
    /// Total `<PinRef>` count.
    pub pin_ref_count: u64,
    /// Total `<DfxMeasurement>` count.
    pub dfx_measurement_count: u64,
    /// Count of Rev C enhanced DFX measurements.
    pub revc_dfx_enhanced_count: u64,
    /// Bounded histogram of DFX severities (capped at 64 distinct keys; overflow collapsed into `"OTHER"`).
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
        let mut cbs = Ipc2581Callbacks::default();
        read_internal(utf8_xml, options, &mut cbs, false)
    }

    /// Streams an IPC-2581 Rev B/C UTF-8 document, delivering each BOM item, stackup layer,
    /// logical net, and DFX measurement to `callbacks`.
    pub fn read_utf8_with_callbacks(
        utf8_xml: &[u8],
        options: &Ipc2581ReaderOptions,
        callbacks: &mut Ipc2581Callbacks<'_>,
    ) -> Result<Ipc2581Summary, ManufacturingError> {
        read_internal(utf8_xml, options, callbacks, false)
    }

    /// Streams an IPC-2581 Rev B/C UTF-8 document in strict attribute mode (requiring non-empty
    /// `name` on `<LogicalNet>` and non-empty `id` on `<DfxMeasurement>` in addition to all
    /// structural and numeric checks).
    pub fn read_utf8_strict(
        utf8_xml: &[u8],
        options: &Ipc2581ReaderOptions,
        callbacks: &mut Ipc2581Callbacks<'_>,
    ) -> Result<Ipc2581Summary, ManufacturingError> {
        read_internal(utf8_xml, options, callbacks, true)
    }
}

fn read_internal(
    utf8_xml: &[u8],
    options: &Ipc2581ReaderOptions,
    callbacks: &mut Ipc2581Callbacks<'_>,
    strict_attributes: bool,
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
    let mut saw_root_end = false;
    let mut revision = Ipc2581Revision::Unknown;
    let mut depth = 0usize;

    let mut saw_content = false;
    let mut saw_ecad = false;
    let mut saw_cad_header = false;
    let mut saw_bom = false;
    let mut saw_stackup = false;
    let mut in_stackup = false;
    let mut stackup_depth = 0usize;

    let mut in_bom_item = false;
    let mut bom_depth = 0usize;
    let mut bom_oem: Option<String> = None;
    let mut bom_desc: Option<String> = None;
    let mut bom_qty_raw: Option<String> = None;
    let mut bom_cat: Option<String> = None;
    let mut bom_ref_des = 0usize;

    let mut in_layer = false;
    let mut layer_depth = 0usize;
    let mut layer_requires_name = false;
    let mut in_layer_spec = false;
    let mut layer_spec_depth = 0usize;
    let mut layer_name: Option<String> = None;
    let mut layer_func: Option<String> = None;
    let mut layer_side: Option<String> = None;
    let mut layer_polarity: Option<String> = None;
    let mut layer_thickness: Option<MfgDecimal> = None;

    let mut in_net = false;
    let mut net_depth = 0usize;
    let mut net_name: Option<String> = None;
    let mut net_pin_refs = 0usize;

    let mut in_dfx = false;
    let mut dfx_depth = 0usize;
    let mut dfx_id: Option<String> = None;
    let mut dfx_severity: Option<String> = None;
    let mut dfx_category: Option<String> = None;
    let mut dfx_mode: Option<String> = None;
    let mut dfx_revc = false;

    let mut bom_item_count = 0u64;
    let mut total_bom_qty = MfgDecimal::ZERO;
    let mut ref_des_count = 0u64;
    let mut stackup_layer_count = 0u64;
    let mut logical_net_count = 0u64;
    let mut pin_ref_count = 0u64;
    let mut dfx_count = 0u64;
    let mut revc_count = 0u64;
    let mut severity_counts: BTreeMap<String, u64> = BTreeMap::new();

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
                    depth = 1;
                    revision = match attr_val(&attributes, "revision") {
                        Some("B") => Ipc2581Revision::RevB,
                        Some("C") => Ipc2581Revision::RevC,
                        Some(_) => {
                            return Err(ManufacturingError::new(
                                ManufacturingFailureKind::UnsupportedVersion,
                                "MFG_IPC_UNSUPPORTED_REV",
                                "Unsupported IPC-2581 revision; expected B or C.",
                            ));
                        }
                        None => {
                            return Err(ManufacturingError::new(
                                ManufacturingFailureKind::UnsupportedVersion,
                                "MFG_IPC_MISSING_REV",
                                "IPC-2581 document is missing required revision attribute.",
                            ));
                        }
                    };
                    continue;
                }
                depth = depth.saturating_add(1);

                match local_name.as_str() {
                    "Content" if depth == 2 => {
                        ensure_unique(
                            &mut saw_content,
                            "MFG_IPC_DUP_CONTENT",
                            "Duplicate <Content> section in IPC-2581 document.",
                        )?;
                    }
                    "Ecad" if depth == 2 => {
                        ensure_unique(
                            &mut saw_ecad,
                            "MFG_IPC_DUP_ECAD",
                            "Duplicate <Ecad> section in IPC-2581 document.",
                        )?;
                    }
                    "CadHeader" if depth == 3 => {
                        ensure_unique(
                            &mut saw_cad_header,
                            "MFG_IPC_DUP_CADHEADER",
                            "Duplicate <CadHeader> section in IPC-2581 document.",
                        )?;
                    }
                    "Bom" => {
                        ensure_unique(
                            &mut saw_bom,
                            "MFG_IPC_DUP_BOM",
                            "Duplicate <Bom> section in IPC-2581 document.",
                        )?;
                    }
                    "Stackup" => {
                        ensure_unique(
                            &mut saw_stackup,
                            "MFG_IPC_DUP_STACKUP",
                            "Duplicate <Stackup> section in IPC-2581 document.",
                        )?;
                        in_stackup = true;
                        stackup_depth = depth;
                    }
                    "BomItem" => {
                        if in_bom_item {
                            return Err(ManufacturingError::new(
                                ManufacturingFailureKind::InvalidXml,
                                "MFG_IPC_NESTED_BOMITEM",
                                "Nested <BomItem> elements are not allowed in IPC-2581.",
                            ));
                        }
                        in_bom_item = true;
                        bom_depth = depth;
                        bom_oem = attr_val(&attributes, "OEMDesignNumberRef").map(str::to_owned);
                        bom_desc = attr_val(&attributes, "description").map(str::to_owned);
                        bom_qty_raw = attr_val(&attributes, "quantity").map(str::to_owned);
                        bom_cat = attr_val(&attributes, "category").map(str::to_owned);
                        bom_ref_des = 0;
                    }
                    "RefDes" if in_bom_item => {
                        bom_ref_des = bom_ref_des.saturating_add(1);
                    }
                    "Layer" if in_stackup && !in_net && !in_bom_item => {
                        if in_layer {
                            return Err(ManufacturingError::new(
                                ManufacturingFailureKind::InvalidXml,
                                "MFG_IPC_NESTED_LAYER",
                                "Nested <Layer> elements are not allowed inside IPC-2581 <Stackup>.",
                            ));
                        }
                        in_layer = true;
                        layer_depth = depth;
                        layer_requires_name = true;
                        layer_name = attr_val(&attributes, "name").map(str::to_owned);
                        layer_func = attr_val(&attributes, "layerFunction").map(str::to_owned);
                        layer_side = attr_val(&attributes, "side").map(str::to_owned);
                        layer_polarity = attr_val(&attributes, "polarity").map(str::to_owned);
                        layer_thickness = None;
                    }
                    "StackupLayer" if in_stackup && !in_net && !in_bom_item => {
                        if in_layer {
                            return Err(ManufacturingError::new(
                                ManufacturingFailureKind::InvalidXml,
                                "MFG_IPC_NESTED_LAYER",
                                "Nested <StackupLayer> elements are not allowed inside IPC-2581 <Stackup>.",
                            ));
                        }
                        in_layer = true;
                        layer_depth = depth;
                        layer_requires_name = false;
                        layer_name = attr_val(&attributes, "name").map(str::to_owned);
                        layer_func = attr_val(&attributes, "layerFunction").map(str::to_owned);
                        layer_side = attr_val(&attributes, "side").map(str::to_owned);
                        layer_polarity = attr_val(&attributes, "polarity").map(str::to_owned);
                        layer_thickness = match attr_val(&attributes, "thickness") {
                            Some(th) => Some(MfgDecimal::parse_strict(th)?),
                            None => None,
                        };
                    }
                    "Spec" if in_layer => {
                        if in_layer_spec {
                            return Err(ManufacturingError::new(
                                ManufacturingFailureKind::InvalidXml,
                                "MFG_IPC_NESTED_SPEC",
                                "Nested <Spec> elements are not allowed inside IPC-2581 <Layer>.",
                            ));
                        }
                        in_layer_spec = true;
                        layer_spec_depth = depth;
                        if let Some(th) = attr_val(&attributes, "thickness") {
                            layer_thickness = Some(MfgDecimal::parse_strict(th)?);
                        }
                    }
                    "LogicalNet" => {
                        if in_net {
                            return Err(ManufacturingError::new(
                                ManufacturingFailureKind::InvalidXml,
                                "MFG_IPC_NESTED_NET",
                                "Nested <LogicalNet> elements are not allowed in IPC-2581.",
                            ));
                        }
                        in_net = true;
                        net_depth = depth;
                        net_name = attr_val(&attributes, "name").map(str::to_owned);
                        net_pin_refs = 0;
                    }
                    "PinRef" if in_net => {
                        net_pin_refs = net_pin_refs.saturating_add(1);
                    }
                    "PinRef" => {
                        pin_ref_count = pin_ref_count.saturating_add(1);
                    }
                    "DfxMeasurement" => {
                        if in_dfx {
                            return Err(ManufacturingError::new(
                                ManufacturingFailureKind::InvalidXml,
                                "MFG_IPC_NESTED_DFX",
                                "Nested <DfxMeasurement> elements are not allowed in IPC-2581.",
                            ));
                        }
                        in_dfx = true;
                        dfx_depth = depth;
                        dfx_id = attr_val(&attributes, "id").map(str::to_owned);
                        dfx_severity = attr_val(&attributes, "severity").map(str::to_owned);
                        dfx_category = attr_val(&attributes, "category").map(str::to_owned);
                        dfx_mode = attr_val(&attributes, "measurementMode").map(str::to_owned);
                        dfx_revc = dfx_mode.is_some() || attr_val(&attributes, "comment").is_some();
                    }
                    "DfxQuery" if in_dfx => {
                        dfx_revc = true;
                    }
                    _ => {}
                }
            }
            XmlEvent::EndElement { local_name, .. } => {
                if in_bom_item && depth == bom_depth {
                    in_bom_item = false;
                    let qty_raw =
                        bom_qty_raw
                            .take()
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| {
                                ManufacturingError::new(
                                    ManufacturingFailureKind::MissingRequiredContent,
                                    "MFG_IPC_BOM_MISSING_QTY",
                                    "IPC-2581 BomItem is missing required quantity attribute.",
                                )
                            })?;
                    let qty = MfgDecimal::parse_strict(&qty_raw)?;
                    total_bom_qty = total_bom_qty.checked_add(qty).ok_or_else(|| {
                        ManufacturingError::new(
                            ManufacturingFailureKind::NumericPrecisionExceeded,
                            "MFG_IPC_QTY_OVERFLOW",
                            "Total BOM quantity overflowed exact decimal.",
                        )
                    })?;
                    bom_item_count = bom_item_count.saturating_add(1);
                    ref_des_count = ref_des_count.saturating_add(bom_ref_des as u64);
                    let item = Ipc2581BomItem {
                        oem_design_number_ref: bom_oem.take(),
                        description: bom_desc.take(),
                        quantity: qty,
                        category: bom_cat.take(),
                        ref_des_count: bom_ref_des,
                    };
                    if let Some(cb) = callbacks.on_bom_item.as_mut() {
                        cb(&item);
                    }
                } else if in_layer_spec && depth == layer_spec_depth {
                    in_layer_spec = false;
                } else if in_layer && depth == layer_depth {
                    in_layer = false;
                    let name = layer_name.take().unwrap_or_default();
                    if layer_requires_name && name.is_empty() {
                        return Err(ManufacturingError::new(
                            ManufacturingFailureKind::MissingRequiredContent,
                            "MFG_IPC_LAYER_MISSING_NAME",
                            "IPC-2581 Stackup Layer is missing required name attribute.",
                        ));
                    }
                    stackup_layer_count = stackup_layer_count.saturating_add(1);
                    let layer = Ipc2581StackupLayer {
                        name,
                        layer_function: layer_func.take(),
                        side: layer_side.take(),
                        polarity: layer_polarity.take(),
                        thickness: layer_thickness.take(),
                    };
                    if let Some(cb) = callbacks.on_stackup_layer.as_mut() {
                        cb(&layer);
                    }
                } else if in_net && depth == net_depth {
                    in_net = false;
                    let name = net_name.take().unwrap_or_default();
                    if strict_attributes && name.is_empty() {
                        return Err(ManufacturingError::new(
                            ManufacturingFailureKind::MissingRequiredContent,
                            "MFG_IPC_NET_MISSING_NAME",
                            "IPC-2581 LogicalNet is missing required name attribute.",
                        ));
                    }
                    logical_net_count = logical_net_count.saturating_add(1);
                    pin_ref_count = pin_ref_count.saturating_add(net_pin_refs as u64);
                    let net = Ipc2581Net {
                        name,
                        pin_ref_count: net_pin_refs,
                    };
                    if let Some(cb) = callbacks.on_net.as_mut() {
                        cb(&net);
                    }
                } else if in_dfx && depth == dfx_depth {
                    in_dfx = false;
                    let id = dfx_id.take().unwrap_or_default();
                    if strict_attributes && id.is_empty() {
                        return Err(ManufacturingError::new(
                            ManufacturingFailureKind::MissingRequiredContent,
                            "MFG_IPC_DFX_MISSING_ID",
                            "IPC-2581 DfxMeasurement is missing required id attribute.",
                        ));
                    }
                    dfx_count = dfx_count.saturating_add(1);
                    if dfx_revc {
                        revc_count = revc_count.saturating_add(1);
                    }
                    let sev_key = match dfx_severity.as_deref() {
                        Some(s) if !s.is_empty() => s,
                        _ => "UNKNOWN",
                    };
                    if severity_counts.len() < MAX_DISTINCT_SEVERITIES
                        || severity_counts.contains_key(sev_key)
                    {
                        let entry = severity_counts.entry(sev_key.to_owned()).or_insert(0);
                        *entry = entry.saturating_add(1);
                    } else {
                        let entry = severity_counts.entry("OTHER".to_owned()).or_insert(0);
                        *entry = entry.saturating_add(1);
                    }
                    let dfx = Ipc2581DfxMeasurement {
                        id,
                        severity: dfx_severity.take(),
                        category: dfx_category.take(),
                        measurement_mode: dfx_mode.take(),
                        is_revc_enhanced: dfx_revc,
                    };
                    if let Some(cb) = callbacks.on_dfx_measurement.as_mut() {
                        cb(&dfx);
                    }
                } else if in_stackup && depth == stackup_depth && local_name == "Stackup" {
                    in_stackup = false;
                } else if depth == 1 && local_name == "IPC-2581" {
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
            "MFG_IPC_EMPTY",
            "IPC-2581 document is empty or incomplete.",
        ));
    }
    if revision == Ipc2581Revision::Unknown {
        return Err(ManufacturingError::new(
            ManufacturingFailureKind::UnsupportedVersion,
            "MFG_IPC_MISSING_REV",
            "IPC-2581 document is missing required revision attribute.",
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
