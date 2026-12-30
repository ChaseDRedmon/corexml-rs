//! Chunked UTF-8 GML 3.1/3.2/3.3 coordinate list decoder, pull-based [`GmlPosListStream`],
//! and streaming `<gml:posList>` / `<gml:pos>` reader with enclosing geometry SRS inheritance.

use corexml_core::{
    Utf8XmlReader, Utf8XmlReaderOptions, XmlAttribute, XmlEvent, XmlProcessingFailureKind,
};

use crate::error::{GmlError, GmlFailureKind, GmlSrsMetadata, is_gml_namespace};

const MIN_TOKEN_BYTES: usize = 16;

/// Quotas and switches for GML coordinate parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GmlCoordinateOptions {
    /// Default `srsDimension` when omitted (default `2`).
    pub default_srs_dimension: usize,
    /// Maximum total coordinate doubles permitted (default 10,000,000).
    pub max_coordinate_count: u64,
    /// Maximum UTF-8 bytes allowed per individual numeric token (default 128, min 16).
    pub max_token_bytes: usize,
    /// Maximum XML nesting depth (default 64).
    pub max_depth: usize,
    /// Maximum attributes per element (default 64).
    pub max_attributes: usize,
    /// Permit `NaN` / `Infinity` values (default `false`).
    pub allow_non_finite: bool,
    /// Require GML 3.1/3.2/3.3 namespace on `<posList>` / `<pos>` (default `true`).
    pub require_gml_namespace: bool,
}

impl Default for GmlCoordinateOptions {
    fn default() -> Self {
        Self {
            default_srs_dimension: 2,
            max_coordinate_count: 10_000_000,
            max_token_bytes: 128,
            max_depth: 64,
            max_attributes: 64,
            allow_non_finite: false,
            require_gml_namespace: true,
        }
    }
}

impl GmlCoordinateOptions {
    /// Validates option quota invariants.
    pub fn validate(&self) -> Result<(), GmlError> {
        if self.default_srs_dimension == 0
            || self.max_coordinate_count == 0
            || self.max_token_bytes < MIN_TOKEN_BYTES
            || self.max_depth == 0
            || self.max_attributes == 0
        {
            return Err(GmlError::new(
                GmlFailureKind::InvalidCoordinate,
                "GmlCoordinateOptions quotas must be positive (max_token_bytes >= 16).",
                None,
            ));
        }
        Ok(())
    }
}

/// Incremental UTF-8 `f64` decoder handling tokens split across arbitrary chunk boundaries.
#[derive(Debug)]
pub struct GmlPosListChunkDecoder {
    carry: Vec<u8>,
    options: GmlCoordinateOptions,
}

impl GmlPosListChunkDecoder {
    /// Creates a new incremental decoder.
    #[must_use]
    pub fn new(options: GmlCoordinateOptions) -> Self {
        Self {
            carry: Vec::new(),
            options,
        }
    }

    /// Current carry-buffer byte length.
    #[must_use]
    pub fn carry_len(&self) -> usize {
        self.carry.len()
    }

    /// Resets any pending carried-over token bytes for a new coordinate list.
    pub fn reset(&mut self) {
        self.carry = Vec::new();
    }

    /// Decodes UTF-8 XML-whitespace-separated doubles from `chunk`, appending parsed values into
    /// `out`.
    pub fn decode(
        &mut self,
        chunk: &[u8],
        is_final: bool,
        out: &mut Vec<f64>,
    ) -> Result<(), GmlError> {
        for &b in chunk {
            if is_xml_whitespace(b) {
                if !self.carry.is_empty() {
                    let v = self.parse_carry_token()?;
                    out.push(v);
                }
                continue;
            }
            if b < 0x20 || b == 0x7F {
                return Err(GmlError::new(
                    GmlFailureKind::InvalidCoordinate,
                    "Disallowed control byte inside GML coordinate list.",
                    None,
                ));
            }
            if self.carry.len() >= self.options.max_token_bytes {
                return Err(GmlError::new(
                    GmlFailureKind::LimitExceeded,
                    "GML coordinate token exceeded max_token_bytes.",
                    None,
                ));
            }
            self.carry.push(b);
        }
        if is_final && !self.carry.is_empty() {
            let v = self.parse_carry_token()?;
            out.push(v);
        }
        Ok(())
    }

    /// Decodes UTF-8 XML-whitespace-separated doubles into a fixed `dest` slice, returning
    /// `(bytes_consumed, doubles_written)`.
    pub fn decode_into_slice(
        &mut self,
        chunk: &[u8],
        is_final: bool,
        dest: &mut [f64],
    ) -> Result<(usize, usize), GmlError> {
        if dest.is_empty() {
            return Ok((0, 0));
        }
        let mut pos = 0usize;
        let mut written = 0usize;

        while pos < chunk.len() && written < dest.len() {
            let b = chunk.get(pos).copied().unwrap_or(b' ');
            if is_xml_whitespace(b) {
                pos = pos.saturating_add(1);
                if !self.carry.is_empty() {
                    let v = self.parse_carry_token()?;
                    if let Some(slot) = dest.get_mut(written) {
                        *slot = v;
                    }
                    written = written.saturating_add(1);
                }
                continue;
            }
            if b < 0x20 || b == 0x7F {
                return Err(GmlError::new(
                    GmlFailureKind::InvalidCoordinate,
                    "Disallowed control byte inside GML coordinate list.",
                    None,
                ));
            }
            if self.carry.len() >= self.options.max_token_bytes {
                return Err(GmlError::new(
                    GmlFailureKind::LimitExceeded,
                    "GML coordinate token exceeded max_token_bytes.",
                    None,
                ));
            }
            self.carry.push(b);
            pos = pos.saturating_add(1);
        }

        if is_final && pos == chunk.len() && written < dest.len() && !self.carry.is_empty() {
            let v = self.parse_carry_token()?;
            if let Some(slot) = dest.get_mut(written) {
                *slot = v;
            }
            written = written.saturating_add(1);
        }

        Ok((pos, written))
    }

    /// Flushes a trailing buffered token at end-of-stream, if any.
    pub fn try_flush_final(&mut self) -> Result<Option<f64>, GmlError> {
        if self.carry.is_empty() {
            return Ok(None);
        }
        self.parse_carry_token().map(Some)
    }

    fn parse_carry_token(&mut self) -> Result<f64, GmlError> {
        let bytes = std::mem::take(&mut self.carry);
        let s = std::str::from_utf8(&bytes).map_err(|_| {
            GmlError::new(
                GmlFailureKind::InvalidCoordinate,
                "GML coordinate token is not valid UTF-8.",
                None,
            )
        })?;
        let val = s.parse::<f64>().map_err(|_| {
            GmlError::new(
                GmlFailureKind::InvalidCoordinate,
                "Invalid floating-point GML coordinate token.",
                None,
            )
        })?;
        if !self.options.allow_non_finite && !val.is_finite() {
            return Err(GmlError::new(
                GmlFailureKind::InvalidCoordinate,
                "Non-finite GML coordinate value rejected.",
                None,
            ));
        }
        Ok(val)
    }
}

/// Pull-based streaming reader over `<gml:posList>` and `<gml:pos>` coordinate sequences with
/// enclosing geometry SRS inheritance and fixed-slice decoding.
#[derive(Debug)]
pub struct GmlPosListStream<'a> {
    reader: Utf8XmlReader<'a>,
    options: GmlCoordinateOptions,
    decoder: GmlPosListChunkDecoder,
    srs_stack: Vec<GmlSrsMetadata>,
    current_srs: GmlSrsMetadata,
    active_tag: Option<String>,
    pending_text: Vec<u8>,
    pending_pos: usize,
    current_pos_list_doubles: u64,
    total_doubles_read: u64,
}

impl<'a> GmlPosListStream<'a> {
    /// Creates a pull-based streaming GML coordinate reader over UTF-8 XML bytes.
    pub fn new(utf8_xml: &'a [u8], options: GmlCoordinateOptions) -> Result<Self, GmlError> {
        options.validate()?;
        let reader_opts = Utf8XmlReaderOptions {
            max_depth: options.max_depth,
            max_attributes_per_element: options.max_attributes,
            allow_dtd: false,
            ..Utf8XmlReaderOptions::default()
        };
        let reader = Utf8XmlReader::new(utf8_xml, reader_opts).map_err(map_xml_err)?;
        let default_srs = GmlSrsMetadata {
            srs_name: None,
            srs_dimension: options.default_srs_dimension,
            axis_labels: Vec::new(),
            uom_labels: Vec::new(),
            count: None,
        };
        Ok(Self {
            reader,
            options,
            decoder: GmlPosListChunkDecoder::new(options),
            srs_stack: vec![default_srs.clone()],
            current_srs: default_srs,
            active_tag: None,
            pending_text: Vec::new(),
            pending_pos: 0,
            current_pos_list_doubles: 0,
            total_doubles_read: 0,
        })
    }

    /// Returns the resolved SRS metadata (including inherited enclosing geometry metadata) for
    /// the active `<gml:posList>` or `<gml:pos>`.
    #[must_use]
    pub const fn current_srs(&self) -> &GmlSrsMetadata {
        &self.current_srs
    }

    /// Returns total coordinate doubles yielded across the entire stream.
    #[must_use]
    pub const fn total_doubles_read(&self) -> u64 {
        self.total_doubles_read
    }

    /// Returns coordinate doubles yielded for the active `<gml:posList>` / `<gml:pos>`.
    #[must_use]
    pub const fn current_pos_list_doubles(&self) -> u64 {
        self.current_pos_list_doubles
    }

    /// Advances to the next `<gml:posList>` or `<gml:pos>` element (draining and validating any
    /// remaining doubles of the previous coordinate list first).
    pub fn move_next_pos_list(&mut self) -> Result<bool, GmlError> {
        if self.active_tag.is_some() {
            let mut discard = [0.0f64; 128];
            while self.read_doubles(&mut discard)? > 0 {}
        }

        while let Some(event) = self.reader.read_event().map_err(map_xml_err)? {
            match event {
                XmlEvent::StartElement {
                    local_name,
                    namespace_uri,
                    attributes,
                    ..
                } => {
                    let parent = self
                        .srs_stack
                        .last()
                        .cloned()
                        .unwrap_or_else(|| GmlSrsMetadata {
                            srs_dimension: self.options.default_srs_dimension,
                            ..GmlSrsMetadata::default()
                        });
                    let inherited = extract_inherited_srs(&parent, &attributes, &local_name)?;
                    self.srs_stack.push(inherited.clone());

                    let ns = namespace_uri.as_deref().unwrap_or("");
                    let ns_ok = !self.options.require_gml_namespace || is_gml_namespace(ns);
                    if ns_ok && (local_name == "posList" || local_name == "pos") {
                        self.current_srs = inherited;
                        self.active_tag = Some(local_name);
                        self.pending_text = Vec::new();
                        self.pending_pos = 0;
                        self.current_pos_list_doubles = 0;
                        self.decoder.reset();
                        return Ok(true);
                    }
                }
                XmlEvent::EndElement { .. } if self.srs_stack.len() > 1 => {
                    let _ = self.srs_stack.pop();
                }
                _ => {}
            }
        }
        Ok(false)
    }

    /// Reads decoded coordinate doubles from the active `<gml:posList>` / `<gml:pos>` into
    /// `dest`, returning `0` once the active element ends and passes divisibility/`count` checks.
    pub fn read_doubles(&mut self, dest: &mut [f64]) -> Result<usize, GmlError> {
        if self.active_tag.is_none() || dest.is_empty() {
            return Ok(0);
        }

        let mut written_total = 0usize;
        while written_total < dest.len() {
            if self.pending_pos < self.pending_text.len() {
                let slice = self.pending_text.get(self.pending_pos..).unwrap_or(&[]);
                let dst = dest.get_mut(written_total..).unwrap_or(&mut []);
                let (consumed, wrote) = self.decoder.decode_into_slice(slice, false, dst)?;
                self.pending_pos = self.pending_pos.saturating_add(consumed);
                if wrote > 0 {
                    self.account_doubles(wrote as u64)?;
                    written_total = written_total.saturating_add(wrote);
                }
                if self.pending_pos >= self.pending_text.len() {
                    self.pending_text = Vec::new();
                    self.pending_pos = 0;
                }
                if written_total == dest.len() {
                    return Ok(written_total);
                }
                continue;
            }

            let Some(event) = self.reader.read_event().map_err(map_xml_err)? else {
                return Err(GmlError::new(
                    GmlFailureKind::InvalidXml,
                    "Unexpected end of GML stream inside <posList>/<pos>.",
                    self.active_tag.clone(),
                ));
            };

            match event {
                XmlEvent::Text(t) | XmlEvent::CData(t) => {
                    let bytes = t.as_str().as_bytes();
                    if !bytes.is_empty() {
                        self.pending_text = bytes.to_vec();
                        self.pending_pos = 0;
                    }
                }
                XmlEvent::EndElement { .. } => {
                    if self.srs_stack.len() > 1 {
                        let _ = self.srs_stack.pop();
                    }
                    if let Some(last) = self.decoder.try_flush_final()? {
                        if let Some(slot) = dest.get_mut(written_total) {
                            *slot = last;
                        }
                        written_total = written_total.saturating_add(1);
                        self.account_doubles(1)?;
                    }
                    let tag = self.active_tag.take();
                    self.validate_completed_pos_list(tag)?;
                    return Ok(written_total);
                }
                XmlEvent::StartElement { .. } => {
                    return Err(GmlError::new(
                        GmlFailureKind::InvalidStructure,
                        "Unexpected child element inside <gml:posList>/<gml:pos>.",
                        self.active_tag.clone(),
                    ));
                }
                _ => {}
            }
        }
        Ok(written_total)
    }

    fn account_doubles(&mut self, count: u64) -> Result<(), GmlError> {
        self.current_pos_list_doubles = self.current_pos_list_doubles.saturating_add(count);
        self.total_doubles_read = self.total_doubles_read.saturating_add(count);
        if self.total_doubles_read > self.options.max_coordinate_count {
            return Err(GmlError::new(
                GmlFailureKind::LimitExceeded,
                "GML coordinate count exceeded max_coordinate_count.",
                None,
            ));
        }
        Ok(())
    }

    fn validate_completed_pos_list(&self, tag: Option<String>) -> Result<(), GmlError> {
        let dim = self.current_srs.srs_dimension as u64;
        if dim == 0 || !self.current_pos_list_doubles.is_multiple_of(dim) {
            return Err(GmlError::new(
                GmlFailureKind::InvalidCoordinate,
                "posList coordinate count is not divisible by srsDimension.",
                tag,
            ));
        }
        if let Some(expected_tuples) = self.current_srs.count {
            let expected_doubles = expected_tuples.checked_mul(dim).ok_or_else(|| {
                GmlError::new(
                    GmlFailureKind::InvalidCoordinate,
                    "posList count * srsDimension overflowed u64.",
                    tag.clone(),
                )
            })?;
            if self.current_pos_list_doubles != expected_doubles {
                return Err(GmlError::new(
                    GmlFailureKind::InvalidCoordinate,
                    "posList coordinate tuple count does not match count attribute.",
                    tag,
                ));
            }
        }
        Ok(())
    }
}

/// Streaming reader extracting `<gml:posList>` and `<gml:pos>` coordinate arrays with SRS
/// inheritance and dimension/count validation.
#[derive(Debug, Clone, Copy, Default)]
pub struct GmlCoordinateStreamReader;

impl GmlCoordinateStreamReader {
    /// Streams all `<gml:posList>` / `<gml:pos>` sequences from UTF-8 XML bytes.
    pub fn read_all(
        utf8_xml: &[u8],
        options: &GmlCoordinateOptions,
    ) -> Result<Vec<(GmlSrsMetadata, Vec<f64>)>, GmlError> {
        let mut stream = GmlPosListStream::new(utf8_xml, *options)?;
        let mut results = Vec::new();
        let mut scratch = [0.0f64; 256];
        while stream.move_next_pos_list()? {
            let meta = stream.current_srs().clone();
            let mut buf = Vec::new();
            loop {
                let n = stream.read_doubles(&mut scratch)?;
                if n == 0 {
                    break;
                }
                if let Some(slice) = scratch.get(..n) {
                    buf.extend_from_slice(slice);
                }
            }
            results.push((meta, buf));
        }
        Ok(results)
    }
}

fn extract_inherited_srs(
    parent: &GmlSrsMetadata,
    attributes: &[XmlAttribute],
    local_name: &str,
) -> Result<GmlSrsMetadata, GmlError> {
    let srs_name_attr = attr_val(attributes, "srsName");
    let dim_attr = attr_val(attributes, "srsDimension");
    let axis_attr = attr_val(attributes, "axisLabels");
    let uom_attr = attr_val(attributes, "uomLabels");
    let count_attr = attr_val(attributes, "count");

    if srs_name_attr.is_none()
        && dim_attr.is_none()
        && axis_attr.is_none()
        && uom_attr.is_none()
        && count_attr.is_none()
    {
        return Ok(GmlSrsMetadata {
            srs_name: parent.srs_name.clone(),
            srs_dimension: parent.srs_dimension,
            axis_labels: parent.axis_labels.clone(),
            uom_labels: parent.uom_labels.clone(),
            count: None,
        });
    }

    let dim = match dim_attr {
        Some(raw) if !raw.trim().is_empty() => raw.trim().parse::<usize>().map_err(|_| {
            GmlError::new(
                GmlFailureKind::InvalidCoordinate,
                "Invalid srsDimension.",
                Some(local_name.to_owned()),
            )
        })?,
        _ => parent.srs_dimension,
    };

    let srs_name = srs_name_attr
        .map(str::to_owned)
        .or_else(|| parent.srs_name.clone());

    let mut meta =
        GmlSrsMetadata::validate_parts(srs_name, dim, axis_attr, uom_attr, count_attr, local_name)?;

    if meta.axis_labels.is_empty() && dim == parent.srs_dimension {
        meta.axis_labels = parent.axis_labels.clone();
    }
    if meta.uom_labels.is_empty() && dim == parent.srs_dimension {
        meta.uom_labels = parent.uom_labels.clone();
    }

    Ok(meta)
}

const fn is_xml_whitespace(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

fn attr_val<'a>(attrs: &'a [XmlAttribute], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|a| a.prefix.is_none() && a.namespace_uri.is_none() && a.local_name == name)
        .map(|a| a.value.as_str())
}

fn map_xml_err(err: corexml_core::XmlProcessingError) -> GmlError {
    let kind = match err.kind {
        XmlProcessingFailureKind::MaxDepthExceeded | XmlProcessingFailureKind::MaxSizeExceeded => {
            GmlFailureKind::LimitExceeded
        }
        _ => GmlFailureKind::InvalidXml,
    };
    GmlError::new(kind, err.to_string(), None)
}
