//! Chunked UTF-8 GML 3.1/3.2/3.3 coordinate list decoder and streaming `<gml:posList>` reader.

use corexml_core::{
    Utf8XmlReader, Utf8XmlReaderOptions, XmlAttribute, XmlEvent, XmlProcessingFailureKind,
};

use crate::error::{GmlError, GmlFailureKind, GmlSrsMetadata, is_gml_namespace};

/// Quotas and switches for GML coordinate parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GmlCoordinateOptions {
    /// Default `srsDimension` when omitted (default `2`).
    pub default_srs_dimension: usize,
    /// Maximum total coordinate doubles permitted (default 10,000,000).
    pub max_coordinate_count: u64,
    /// Maximum UTF-8 bytes allowed per individual numeric token (default 128).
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

    /// Decodes UTF-8 whitespace-separated doubles from `chunk`, appending parsed values into `out`.
    pub fn decode(
        &mut self,
        chunk: &[u8],
        is_final: bool,
        out: &mut Vec<f64>,
    ) -> Result<(), GmlError> {
        let mut idx = 0usize;
        while idx < chunk.len() {
            let b = chunk.get(idx).copied().unwrap_or(b' ');
            if b.is_ascii_whitespace() {
                if !self.carry.is_empty() {
                    let v = self.parse_carry_token()?;
                    out.push(v);
                }
                idx = idx.saturating_add(1);
                continue;
            }
            if self.carry.len() >= self.options.max_token_bytes {
                return Err(GmlError::new(
                    GmlFailureKind::LimitExceeded,
                    "GML coordinate token exceeded max_token_bytes.",
                    None,
                ));
            }
            self.carry.push(b);
            idx = idx.saturating_add(1);
        }
        if is_final && !self.carry.is_empty() {
            let v = self.parse_carry_token()?;
            out.push(v);
        }
        Ok(())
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

/// Streaming reader extracting `<gml:posList>` and `<gml:pos>` coordinate arrays with SRS checks.
#[derive(Debug, Clone, Copy, Default)]
pub struct GmlCoordinateStreamReader;

impl GmlCoordinateStreamReader {
    /// Streams all `<gml:posList>` / `<gml:pos>` sequences from UTF-8 XML bytes.
    pub fn read_all(
        utf8_xml: &[u8],
        options: &GmlCoordinateOptions,
    ) -> Result<Vec<(GmlSrsMetadata, Vec<f64>)>, GmlError> {
        if options.default_srs_dimension == 0 || options.max_token_bytes == 0 {
            return Err(GmlError::new(
                GmlFailureKind::InvalidCoordinate,
                "default_srs_dimension and max_token_bytes must be positive.",
                None,
            ));
        }
        let reader_opts = Utf8XmlReaderOptions {
            max_depth: options.max_depth,
            max_attributes_per_element: options.max_attributes,
            allow_dtd: false,
            ..Utf8XmlReaderOptions::default()
        };
        let mut reader = Utf8XmlReader::new(utf8_xml, reader_opts).map_err(map_xml_err)?;
        let mut total_doubles = 0u64;
        let mut results = Vec::new();
        let mut active: Option<(GmlSrsMetadata, GmlPosListChunkDecoder, Vec<f64>)> = None;

        while let Some(event) = reader.read_event().map_err(map_xml_err)? {
            match event {
                XmlEvent::StartElement {
                    local_name,
                    namespace_uri,
                    attributes,
                    ..
                } => {
                    let ns = namespace_uri.as_deref().unwrap_or("");
                    let ns_ok = !options.require_gml_namespace || is_gml_namespace(ns);
                    if ns_ok && (local_name == "posList" || local_name == "pos") {
                        let meta = GmlSrsMetadata::validate_parts(
                            attr_val(&attributes, "srsName").map(str::to_owned),
                            match attr_val(&attributes, "srsDimension") {
                                Some(raw) if !raw.trim().is_empty() => {
                                    raw.trim().parse::<usize>().map_err(|_| {
                                        GmlError::new(
                                            GmlFailureKind::InvalidCoordinate,
                                            "Invalid srsDimension.",
                                            Some(local_name.clone()),
                                        )
                                    })?
                                }
                                _ => options.default_srs_dimension,
                            },
                            attr_val(&attributes, "axisLabels"),
                            attr_val(&attributes, "uomLabels"),
                            attr_val(&attributes, "count"),
                            &local_name,
                        )?;
                        active = Some((meta, GmlPosListChunkDecoder::new(*options), Vec::new()));
                    }
                }
                XmlEvent::Text(t) | XmlEvent::CData(t) => {
                    if let Some((_, dec, buf)) = &mut active {
                        let prev = buf.len();
                        dec.decode(t.as_str().as_bytes(), false, buf)?;
                        total_doubles =
                            total_doubles.saturating_add(buf.len().saturating_sub(prev) as u64);
                        if total_doubles > options.max_coordinate_count {
                            return Err(GmlError::new(
                                GmlFailureKind::LimitExceeded,
                                "GML coordinate count exceeded max_coordinate_count.",
                                None,
                            ));
                        }
                    }
                }
                XmlEvent::EndElement { local_name, .. }
                    if (local_name == "posList" || local_name == "pos") && active.is_some() =>
                {
                    if let Some((meta, mut dec, mut buf)) = active.take() {
                        if let Some(last) = dec.try_flush_final()? {
                            buf.push(last);
                            total_doubles = total_doubles.saturating_add(1);
                            if total_doubles > options.max_coordinate_count {
                                return Err(GmlError::new(
                                    GmlFailureKind::LimitExceeded,
                                    "GML coordinate count exceeded max_coordinate_count.",
                                    None,
                                ));
                            }
                        }
                        if buf.len() % meta.srs_dimension != 0 {
                            return Err(GmlError::new(
                                GmlFailureKind::InvalidCoordinate,
                                "posList coordinate count is not divisible by srsDimension.",
                                Some(local_name),
                            ));
                        }
                        if let Some(expected_tuples) = meta.count
                            && (buf.len() / meta.srs_dimension) as u64 != expected_tuples
                        {
                            return Err(GmlError::new(
                                GmlFailureKind::InvalidCoordinate,
                                "posList coordinate tuple count does not match count attribute.",
                                Some(local_name),
                            ));
                        }
                        results.push((meta, buf));
                    }
                }
                _ => {}
            }
        }
        Ok(results)
    }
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
