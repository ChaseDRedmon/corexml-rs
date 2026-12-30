//! Bounded-memory streaming ISO 20022 Business Message envelope validator built directly on
//! [`Utf8XmlReader`].

use std::collections::HashSet;
use std::io::Read;

use corexml_core::{
    ScrubbedBuf, Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions,
    XmlEvent, XmlProcessingError, XmlProcessingFailureKind,
};
use corexml_schema::{XmlCompiledSchema, XmlSchemaSeverity, XmlSchemaValidationOptions};

use crate::charset::{Iso20022CharacterSet, validate_charset_str};
use crate::codelist::{
    EXTERNAL_CATEGORY_PURPOSE_1_CODE, EXTERNAL_CHARGE_TYPE_1_CODE,
    EXTERNAL_CLEARING_SYSTEM_ID_1_CODE, EXTERNAL_PURPOSE_1_CODE, EXTERNAL_RETURN_REASON_1_CODE,
    Iso20022CodeListProvider,
};
use crate::datetime::{Iso20022DateTimeUtc, parse_iso20022_datetime_utc};
use crate::decimal::{Iso20022DecimalOptions, validate_decimal};
use crate::error::{
    APP_HDR_ELEMENT, DEFAULT_CRITICAL_ELEMENTS, DOCUMENT_ELEMENT, Iso20022Error, Iso20022ErrorCode,
    Iso20022MessageFamily, Iso20022ValidationDiagnostic, XMLDSIG_NS, try_get_app_hdr_version,
    try_parse_document_namespace,
};
use crate::utf8_guard::validate_preamble;

/// Maximum UTF-8 bytes accumulated for any single ISO 20022 element text node (256 KiB).
const MAX_ELEMENT_TEXT_BYTES: usize = 256 * 1024;

/// Parsed metadata from an ISO 20022 Business Application Header (`head.001`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Iso20022MessageHeader {
    /// BAH namespace URI (`head.001.001.02`, `.03`, or `.04`).
    pub namespace_uri: String,
    /// BAH version suffix (`"02"`, `"03"`, or `"04"`).
    pub version: String,
    /// Business message identifier (`BizMsgIdr`).
    pub biz_msg_idr: String,
    /// Message definition identifier (`MsgDefIdr`), e.g. `pain.001.001.11`.
    pub msg_def_idr: String,
    /// Optional business service identifier (`BizSvc`).
    pub biz_svc: Option<String>,
    /// UTC-normalized creation timestamp (`CreDt`), if present and valid.
    pub creation_date_time_utc: Option<Iso20022DateTimeUtc>,
    /// Raw `CreDt` lexical value, if present.
    pub raw_creation_date_time: Option<String>,
    /// Sending financial institution BICFI (`Fr/FIId/FinInstnId/BICFI`).
    pub from_bic: Option<String>,
    /// Receiving financial institution BICFI (`To/FIId/FinInstnId/BICFI`).
    pub to_bic: Option<String>,
    /// Optional `Id` attribute on `<AppHdr>`.
    pub element_id: Option<String>,
}

/// Parsed metadata from an ISO 20022 `<Document>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Iso20022DocumentMetadata {
    /// Document namespace URI.
    pub namespace_uri: String,
    /// ISO 20022 message family (`pain`, `pacs`, `camt`, `sese`, or `seev`).
    pub family: Iso20022MessageFamily,
    /// Message definition identifier parsed from the namespace (e.g. `pacs.008.001.10`).
    pub message_definition_id: String,
    /// Optional `Id` attribute on `<Document>`.
    pub element_id: Option<String>,
    /// Message identifier (`GrpHdr/MsgId`), if present.
    pub group_message_id: Option<String>,
    /// UTC-normalized group header creation timestamp (`GrpHdr/CreDtTm`), if present.
    pub group_creation_date_time_utc: Option<Iso20022DateTimeUtc>,
}

/// Lightweight summary emitted per streaming transaction or entry without materializing a DOM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Iso20022TransactionSummary {
    /// Zero-based transaction or entry index within the document.
    pub index: u64,
    /// Transaction end-to-end identifier (`EndToEndId`), if present.
    pub end_to_end_id: Option<String>,
    /// Exact lexical amount string (`InstdAmt`, `IntrBkSttlmAmt`, or `Amt`).
    pub amount: Option<String>,
    /// ISO 4217 currency code (`@Ccy`).
    pub currency: Option<String>,
    /// Optional external purpose code (`Purp/Cd`).
    pub purpose_code: Option<String>,
}

/// Options controlling bounded streaming ISO 20022 envelope validation.
#[derive(Debug, Clone)]
pub struct Iso20022EnvelopeValidationOptions {
    /// Character set enforced on text fields. Defaults to [`Iso20022CharacterSet::ExtendedUtf8`].
    pub character_set: Iso20022CharacterSet,
    /// Whether CR/LF newlines are allowed inside `AdrLine` fields. Defaults to `true`.
    pub allow_multiline_address_fields: bool,
    /// Offline immutable code list snapshot used for ISO 4217 and external code checks.
    pub code_list_provider: Iso20022CodeListProvider,
    /// Decimal validation options applied to amount elements.
    pub decimal_options: Iso20022DecimalOptions,
    /// Optional precompiled offline XSD 1.0 schema.
    pub compiled_schema: Option<XmlCompiledSchema>,
    /// Optional XSD 1.0 validation options used when `compiled_schema` is set.
    pub schema_validation_options: Option<XmlSchemaValidationOptions>,
    /// Maximum envelope byte length. Defaults to `64 MiB`.
    pub max_document_bytes: usize,
    /// Maximum XML element nesting depth. Defaults to `64`.
    pub max_depth: usize,
    /// Maximum number of diagnostics collected before early stop. Defaults to `64`.
    pub max_diagnostics: usize,
    /// Whether strict currency/decimal checks run on amount elements. Defaults to `true`.
    pub validate_decimals: bool,
    /// Whether explicit-timezone UTC validation runs on `CreDt`/`CreDtTm`. Defaults to `true`.
    pub validate_datetime_timezone: bool,
    /// Whether character-set validation runs on element text. Defaults to `true`.
    pub validate_character_set: bool,
    /// Whether offline external code list checks run. Defaults to `true`.
    pub validate_code_lists: bool,
    /// Whether `AppHdr/MsgDefIdr` must match `<Document>` namespace definition ID. Defaults to `true`.
    pub require_msg_def_idr_match: bool,
    /// Whether a single direct-child `<ds:Signature>` is permitted inside root. Defaults to `true`.
    pub allow_signature_element: bool,
    /// Optional extra critical element local names where comments and PIs are prohibited.
    pub additional_critical_elements: HashSet<String>,
}

impl Default for Iso20022EnvelopeValidationOptions {
    fn default() -> Self {
        Self {
            character_set: Iso20022CharacterSet::ExtendedUtf8,
            allow_multiline_address_fields: true,
            code_list_provider: Iso20022CodeListProvider::built_in_default(),
            decimal_options: Iso20022DecimalOptions::active_currency_and_amount(),
            compiled_schema: None,
            schema_validation_options: None,
            max_document_bytes: 64 * 1024 * 1024,
            max_depth: 64,
            max_diagnostics: 64,
            validate_decimals: true,
            validate_datetime_timezone: true,
            validate_character_set: true,
            validate_code_lists: true,
            require_msg_def_idr_match: true,
            allow_signature_element: true,
            additional_critical_elements: HashSet::new(),
        }
    }
}

impl Iso20022EnvelopeValidationOptions {
    fn is_critical_element(&self, local_name: &str) -> bool {
        DEFAULT_CRITICAL_ELEMENTS.contains(&local_name)
            || self.additional_critical_elements.contains(local_name)
    }
}

/// Result produced by streaming ISO 20022 envelope validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Iso20022EnvelopeValidationResult {
    /// Parsed `<AppHdr>` metadata, if present.
    pub header: Option<Iso20022MessageHeader>,
    /// Parsed `<Document>` metadata, if present.
    pub document: Option<Iso20022DocumentMetadata>,
    /// Number of streaming transactions/entries observed (`CdtTrfTxInf`, `Ntry`, or `Tx`).
    pub transaction_count: u64,
    /// Total UTF-8 bytes consumed from the input.
    pub bytes_consumed: usize,
    /// Non-sensitive diagnostics recorded during validation.
    pub diagnostics: Vec<Iso20022ValidationDiagnostic>,
}

impl Iso20022EnvelopeValidationResult {
    /// Returns `true` when zero diagnostics were recorded.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.diagnostics.is_empty()
    }
}

#[derive(Debug, Clone)]
pub(crate) struct EnvelopeStructureInfo {
    pub(crate) root_local_name: String,
    pub(crate) root_namespace_uri: String,
    pub(crate) app_hdr_namespace_uri: String,
    pub(crate) app_hdr_id: Option<String>,
    pub(crate) document_namespace_uri: String,
    pub(crate) document_id: Option<String>,
    pub(crate) signature_count: usize,
}

/// Bounded-memory streaming ISO 20022 Business Message envelope validator.
#[derive(Debug, Clone, Copy)]
pub struct Iso20022EnvelopeReader;

impl Iso20022EnvelopeReader {
    /// Validates a UTF-8 ISO 20022 envelope slice without materializing a DOM.
    pub fn validate_envelope(
        utf8_xml: &[u8],
        options: &Iso20022EnvelopeValidationOptions,
        mut on_transaction: Option<&mut dyn FnMut(Iso20022TransactionSummary)>,
    ) -> Iso20022EnvelopeValidationResult {
        if utf8_xml.len() > options.max_document_bytes {
            return Iso20022EnvelopeValidationResult {
                header: None,
                document: None,
                transaction_count: 0,
                bytes_consumed: 0,
                diagnostics: vec![Iso20022ValidationDiagnostic::new(
                    Iso20022ErrorCode::LimitExceeded,
                    "ISO 20022 envelope exceeds max_document_bytes.",
                )],
            };
        }

        if let Some(diag) = validate_preamble(utf8_xml) {
            return Iso20022EnvelopeValidationResult {
                header: None,
                document: None,
                transaction_count: 0,
                bytes_consumed: 0,
                diagnostics: vec![diag],
            };
        }

        let reader_opts = Utf8XmlReaderOptions {
            max_depth: options.max_depth,
            max_document_bytes: options.max_document_bytes,
            allow_dtd: false,
            ..Utf8XmlReaderOptions::default()
        };

        let mut state = ScanState::new(options, false, false);
        match Utf8XmlReader::new(utf8_xml, reader_opts) {
            Ok(mut reader) => {
                while !state.stopped {
                    match reader.read_event() {
                        Ok(Some(event)) => state.consume_event(event, &mut on_transaction),
                        Ok(None) => break,
                        Err(err) => {
                            state.record_reader_error(&err);
                            break;
                        }
                    }
                }
            }
            Err(err) => state.record_reader_error(&err),
        }

        state.finalize_structure();

        if let Some(compiled) = &options.compiled_schema
            && !state.has_fatal_error
            && state.diagnostics.len() < options.max_diagnostics
        {
            let xsd_opts = options.schema_validation_options.unwrap_or_default();
            let xsd_res = compiled.validate_bytes(utf8_xml, &xsd_opts);
            for d in xsd_res.diagnostics {
                if d.severity != XmlSchemaSeverity::Error {
                    continue;
                }
                if state.diagnostics.len() >= options.max_diagnostics {
                    break;
                }
                state.diagnostics.push(
                    Iso20022ValidationDiagnostic::new(
                        Iso20022ErrorCode::SchemaValidationFailed,
                        format!("XSD [{:?}]: {}", d.error_code, d.message),
                    )
                    .with_path(d.path),
                );
            }
        }

        state.into_result(utf8_xml.len())
    }

    /// Reads up to `options.max_document_bytes + 1` bytes from `reader` and validates the envelope.
    pub fn validate_reader<R: Read>(
        reader: R,
        options: &Iso20022EnvelopeValidationOptions,
        on_transaction: Option<&mut dyn FnMut(Iso20022TransactionSummary)>,
    ) -> Iso20022EnvelopeValidationResult {
        let cap = options.max_document_bytes.saturating_add(1);
        let mut buf = Vec::new();
        let read_res = reader.take(cap as u64).read_to_end(&mut buf);
        if read_res.is_err() {
            return Iso20022EnvelopeValidationResult {
                header: None,
                document: None,
                transaction_count: 0,
                bytes_consumed: buf.len(),
                diagnostics: vec![Iso20022ValidationDiagnostic::new(
                    Iso20022ErrorCode::MalformedEnvelope,
                    "Failed to read ISO 20022 XML input stream.",
                )],
            };
        }
        Self::validate_envelope(&buf, options, on_transaction)
    }

    pub(crate) fn inspect_envelope_structure(
        utf8_xml: &[u8],
        options: &Iso20022EnvelopeValidationOptions,
        treat_duplicate_document_as_injection: bool,
    ) -> Result<EnvelopeStructureInfo, Iso20022ValidationDiagnostic> {
        if utf8_xml.len() > options.max_document_bytes {
            return Err(Iso20022ValidationDiagnostic::new(
                Iso20022ErrorCode::LimitExceeded,
                "ISO 20022 envelope exceeds max_document_bytes.",
            ));
        }
        if let Some(diag) = validate_preamble(utf8_xml) {
            return Err(diag);
        }

        let reader_opts = Utf8XmlReaderOptions {
            max_depth: options.max_depth,
            max_document_bytes: options.max_document_bytes,
            allow_dtd: false,
            ..Utf8XmlReaderOptions::default()
        };

        let mut state = ScanState::new(options, treat_duplicate_document_as_injection, true);
        let mut reader = Utf8XmlReader::new(utf8_xml, reader_opts).map_err(|err| {
            state.record_reader_error(&err);
            state.diagnostics.first().cloned().unwrap_or_else(|| {
                Iso20022ValidationDiagnostic::new(
                    Iso20022ErrorCode::MalformedEnvelope,
                    "Malformed ISO 20022 XML envelope.",
                )
            })
        })?;

        let mut no_cb: Option<&mut dyn FnMut(Iso20022TransactionSummary)> = None;
        while !state.stopped {
            match reader.read_event() {
                Ok(Some(event)) => state.consume_event(event, &mut no_cb),
                Ok(None) => break,
                Err(err) => {
                    state.record_reader_error(&err);
                    break;
                }
            }
        }
        state.finalize_structure();

        if let Some(first) = state.diagnostics.first() {
            return Err(first.clone());
        }

        let root_local = state.root_local_name.ok_or_else(|| {
            Iso20022ValidationDiagnostic::new(
                Iso20022ErrorCode::MalformedEnvelope,
                "ISO 20022 envelope is missing a root element.",
            )
        })?;
        let app_hdr_ns = state.app_hdr_ns.ok_or_else(|| {
            Iso20022ValidationDiagnostic::new(
                Iso20022ErrorCode::MissingAppHdr,
                "ISO 20022 envelope is missing <AppHdr>.",
            )
        })?;
        let doc_ns = state.doc_ns.ok_or_else(|| {
            Iso20022ValidationDiagnostic::new(
                Iso20022ErrorCode::MissingDocument,
                "ISO 20022 envelope is missing <Document>.",
            )
        })?;

        Ok(EnvelopeStructureInfo {
            root_local_name: root_local,
            root_namespace_uri: state.root_ns.unwrap_or_default(),
            app_hdr_namespace_uri: app_hdr_ns,
            app_hdr_id: state.app_hdr_id,
            document_namespace_uri: doc_ns,
            document_id: state.doc_id,
            signature_count: state.signature_count,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Outside,
    Root,
    AppHdr,
    Document,
    Signature,
    Unexpected,
}

#[derive(Debug, Clone)]
struct Frame {
    local_name: String,
    currency: Option<String>,
    is_critical: bool,
    has_child_element: bool,
    text: String,
}

struct ScanState<'a> {
    options: &'a Iso20022EnvelopeValidationOptions,
    treat_dup_doc_as_injection: bool,
    track_structure_only: bool,
    diagnostics: Vec<Iso20022ValidationDiagnostic>,
    stopped: bool,
    has_fatal_error: bool,
    stack: Vec<Frame>,
    section: Section,

    root_local_name: Option<String>,
    root_ns: Option<String>,
    app_hdr_count: usize,
    doc_count: usize,
    signature_count: usize,

    app_hdr_ns: Option<String>,
    app_hdr_version: Option<String>,
    app_hdr_id: Option<String>,
    seen_biz_msg_idr: bool,
    seen_msg_def_idr: bool,
    seen_cre_dt: bool,
    biz_msg_idr: String,
    msg_def_idr: String,
    biz_svc: Option<String>,
    raw_cre_dt: Option<String>,
    cre_dt_utc: Option<Iso20022DateTimeUtc>,
    from_bic: Option<String>,
    to_bic: Option<String>,

    doc_ns: Option<String>,
    doc_family: Iso20022MessageFamily,
    doc_msg_def_id: Option<String>,
    doc_id: Option<String>,
    grp_msg_id: Option<String>,
    grp_cre_dt_tm_utc: Option<Iso20022DateTimeUtc>,

    tx_count: u64,
    in_tx: bool,
    tx_end_to_end_id: Option<String>,
    tx_amount: Option<String>,
    tx_currency: Option<String>,
    tx_purpose_code: Option<String>,
}

impl<'a> ScanState<'a> {
    fn new(
        options: &'a Iso20022EnvelopeValidationOptions,
        treat_dup_doc_as_injection: bool,
        track_structure_only: bool,
    ) -> Self {
        Self {
            options,
            treat_dup_doc_as_injection,
            track_structure_only,
            diagnostics: Vec::new(),
            stopped: false,
            has_fatal_error: false,
            stack: Vec::new(),
            section: Section::Outside,
            root_local_name: None,
            root_ns: None,
            app_hdr_count: 0,
            doc_count: 0,
            signature_count: 0,
            app_hdr_ns: None,
            app_hdr_version: None,
            app_hdr_id: None,
            seen_biz_msg_idr: false,
            seen_msg_def_idr: false,
            seen_cre_dt: false,
            biz_msg_idr: String::new(),
            msg_def_idr: String::new(),
            biz_svc: None,
            raw_cre_dt: None,
            cre_dt_utc: None,
            from_bic: None,
            to_bic: None,
            doc_ns: None,
            doc_family: Iso20022MessageFamily::Unknown,
            doc_msg_def_id: None,
            doc_id: None,
            grp_msg_id: None,
            grp_cre_dt_tm_utc: None,
            tx_count: 0,
            in_tx: false,
            tx_end_to_end_id: None,
            tx_amount: None,
            tx_currency: None,
            tx_purpose_code: None,
        }
    }

    fn push_diag(&mut self, diag: Iso20022ValidationDiagnostic) {
        if self.diagnostics.len() < self.options.max_diagnostics {
            self.diagnostics.push(diag);
        }
        if self.diagnostics.len() >= self.options.max_diagnostics {
            self.stopped = true;
        }
    }

    fn record_reader_error(&mut self, err: &XmlProcessingError) {
        self.has_fatal_error = true;
        self.stopped = true;
        let (code, msg) = match err.kind {
            XmlProcessingFailureKind::DtdProhibited => (
                Iso20022ErrorCode::DtdProhibited,
                "DTD/DOCTYPE declarations are prohibited in ISO 20022 envelopes.",
            ),
            XmlProcessingFailureKind::MaxDepthExceeded
            | XmlProcessingFailureKind::MaxAttributesExceeded
            | XmlProcessingFailureKind::MaxNameLengthExceeded
            | XmlProcessingFailureKind::MaxSizeExceeded
            | XmlProcessingFailureKind::MaxNamespaceDeclarationsExceeded => (
                Iso20022ErrorCode::LimitExceeded,
                "ISO 20022 envelope exceeded a configured parser resource bound.",
            ),
            XmlProcessingFailureKind::InvalidEncoding => (
                Iso20022ErrorCode::InvalidEncoding,
                "Invalid UTF-8 or non-UTF-8 encoding detected in ISO 20022 envelope.",
            ),
            _ => (
                Iso20022ErrorCode::MalformedEnvelope,
                "Malformed XML syntax in ISO 20022 envelope.",
            ),
        };
        self.push_diag(Iso20022ValidationDiagnostic::new(code, msg));
    }

    fn current_path(&self) -> String {
        let mut path = String::new();
        for f in &self.stack {
            path.push('/');
            path.push_str(&f.local_name);
        }
        path
    }

    fn parent_local_name(&self) -> Option<&str> {
        let len = self.stack.len();
        if len >= 2 {
            self.stack
                .get(len.saturating_sub(2))
                .map(|f| f.local_name.as_str())
        } else {
            None
        }
    }

    fn grandparent_local_name(&self) -> Option<&str> {
        let len = self.stack.len();
        if len >= 3 {
            self.stack
                .get(len.saturating_sub(3))
                .map(|f| f.local_name.as_str())
        } else {
            None
        }
    }

    fn has_ancestor(&self, name: &str) -> bool {
        self.stack
            .iter()
            .rev()
            .skip(1)
            .any(|f| f.local_name == name)
    }

    fn consume_event(
        &mut self,
        event: XmlEvent,
        on_transaction: &mut Option<&mut dyn FnMut(Iso20022TransactionSummary)>,
    ) {
        match event {
            XmlEvent::XmlDeclaration(decl) => {
                if let Some(enc) = decl.encoding
                    && !enc.eq_ignore_ascii_case("UTF-8")
                {
                    self.has_fatal_error = true;
                    self.stopped = true;
                    self.push_diag(Iso20022ValidationDiagnostic::new(
                        Iso20022ErrorCode::InvalidEncoding,
                        "XML declaration must specify UTF-8 encoding.",
                    ));
                }
            }
            XmlEvent::StartElement {
                local_name,
                namespace_uri,
                attributes,
                ..
            } => {
                let ns = namespace_uri.unwrap_or_default();
                let depth = self.stack.len();
                let id_attr = attributes
                    .iter()
                    .find(|a| a.namespace_uri.is_none() && a.local_name == "Id")
                    .map(|a| a.value.as_str().to_owned());
                let ccy_attr = attributes
                    .iter()
                    .find(|a| a.namespace_uri.is_none() && a.local_name == "Ccy")
                    .map(|a| a.value.as_str().to_owned());

                if depth == 0 {
                    self.root_local_name = Some(local_name.clone());
                    self.root_ns = Some(ns);
                    self.section = Section::Root;
                } else if depth == 1 {
                    if local_name == APP_HDR_ELEMENT {
                        self.app_hdr_count = self.app_hdr_count.saturating_add(1);
                        self.section = Section::AppHdr;
                        if self.app_hdr_count > 1 {
                            self.push_diag(
                                Iso20022ValidationDiagnostic::new(
                                    Iso20022ErrorCode::DuplicateEnvelopeSection,
                                    "Envelope must contain exactly one <AppHdr> element.",
                                )
                                .with_path(format!("/{local_name}")),
                            );
                        } else if let Some(ver) = try_get_app_hdr_version(&ns) {
                            self.app_hdr_ns = Some(ns);
                            self.app_hdr_version = Some(ver.to_owned());
                            self.app_hdr_id = id_attr;
                        } else {
                            self.push_diag(
                                Iso20022ValidationDiagnostic::new(
                                    Iso20022ErrorCode::UnsupportedAppHdrNamespace,
                                    "Unsupported or missing <AppHdr> head.001 namespace URI.",
                                )
                                .with_path(format!("/{local_name}")),
                            );
                        }
                    } else if local_name == DOCUMENT_ELEMENT {
                        self.doc_count = self.doc_count.saturating_add(1);
                        self.section = Section::Document;
                        if self.doc_count > 1 {
                            let code = if self.treat_dup_doc_as_injection {
                                Iso20022ErrorCode::UnsignedDocumentInjection
                            } else {
                                Iso20022ErrorCode::DuplicateEnvelopeSection
                            };
                            self.push_diag(
                                Iso20022ValidationDiagnostic::new(
                                    code,
                                    "Envelope must contain exactly one <Document> element.",
                                )
                                .with_path(format!("/{local_name}")),
                            );
                        } else if let Some((fam, def_id)) = try_parse_document_namespace(&ns) {
                            self.doc_ns = Some(ns);
                            self.doc_family = fam;
                            self.doc_msg_def_id = Some(def_id);
                            self.doc_id = id_attr;
                        } else {
                            self.push_diag(
                                Iso20022ValidationDiagnostic::new(
                                    Iso20022ErrorCode::UnsupportedDocumentNamespace,
                                    "Unsupported or missing ISO 20022 <Document> namespace URI.",
                                )
                                .with_path(format!("/{local_name}")),
                            );
                        }
                    } else if local_name == "Signature" && ns == XMLDSIG_NS {
                        self.signature_count = self.signature_count.saturating_add(1);
                        self.section = Section::Signature;
                        if !self.options.allow_signature_element {
                            self.push_diag(
                                Iso20022ValidationDiagnostic::new(
                                    Iso20022ErrorCode::DuplicateEnvelopeSection,
                                    "Unexpected <ds:Signature> element in unsigned ISO 20022 envelope.",
                                )
                                .with_path(format!("/{local_name}")),
                            );
                        } else if self.signature_count > 1 {
                            self.push_diag(
                                Iso20022ValidationDiagnostic::new(
                                    Iso20022ErrorCode::DuplicateEnvelopeSection,
                                    "Envelope must contain at most one <ds:Signature> element.",
                                )
                                .with_path(format!("/{local_name}")),
                            );
                        }
                    } else {
                        self.section = Section::Unexpected;
                        self.push_diag(
                            Iso20022ValidationDiagnostic::new(
                                Iso20022ErrorCode::UnexpectedEnvelopeElement,
                                "Unexpected sibling element directly inside ISO 20022 envelope root.",
                            )
                            .with_path(format!("/{local_name}")),
                        );
                    }
                } else if self.section == Section::Document
                    && matches!(local_name.as_str(), "CdtTrfTxInf" | "Ntry" | "Tx")
                {
                    self.in_tx = true;
                    self.tx_end_to_end_id = None;
                    self.tx_amount = None;
                    self.tx_currency = None;
                    self.tx_purpose_code = None;
                }

                if let Some(parent) = self.stack.last_mut() {
                    parent.has_child_element = true;
                }
                let is_critical = self.section != Section::Signature
                    && self.options.is_critical_element(&local_name);
                self.stack.push(Frame {
                    local_name,
                    currency: ccy_attr,
                    is_critical,
                    has_child_element: false,
                    text: String::new(),
                });
            }
            XmlEvent::Text(text) | XmlEvent::CData(text) => {
                if !self.track_structure_only
                    && self.section != Section::Signature
                    && let Some(top) = self.stack.last_mut()
                {
                    let new_len = top.text.len().saturating_add(text.as_str().len());
                    if new_len > MAX_ELEMENT_TEXT_BYTES {
                        let path = self.current_path();
                        self.has_fatal_error = true;
                        self.stopped = true;
                        self.push_diag(
                            Iso20022ValidationDiagnostic::new(
                                Iso20022ErrorCode::LimitExceeded,
                                "ISO 20022 element text exceeded maximum permitted size (256 KiB).",
                            )
                            .with_path(path),
                        );
                    } else {
                        top.text.push_str(text.as_str());
                    }
                }
            }
            XmlEvent::Comment(_) | XmlEvent::ProcessingInstruction { .. } => {
                if !self.track_structure_only && self.stack.iter().any(|f| f.is_critical) {
                    let path = self.current_path();
                    self.push_diag(
                        Iso20022ValidationDiagnostic::new(
                            Iso20022ErrorCode::ForbiddenNodeInCriticalElement,
                            "Comments and processing instructions are prohibited inside critical ISO 20022 elements.",
                        )
                        .with_path(path),
                    );
                }
            }
            XmlEvent::EndElement { local_name, .. } => {
                if !self.track_structure_only {
                    self.finish_element(&local_name, on_transaction);
                }
                let _ = self.stack.pop();
                if self.stack.len() == 1 {
                    self.section = Section::Root;
                } else if self.stack.is_empty() {
                    self.section = Section::Outside;
                }
            }
        }
    }

    fn finish_element(
        &mut self,
        local_name: &str,
        on_transaction: &mut Option<&mut dyn FnMut(Iso20022TransactionSummary)>,
    ) {
        let Some(frame) = self.stack.last() else {
            return;
        };
        let value = frame.text.clone();
        let currency = frame.currency.clone();
        let has_child_element = frame.has_child_element;
        let path = self.current_path();
        let section = self.section;

        if section != Section::Signature
            && !has_child_element
            && !value.is_empty()
            && self.options.validate_character_set
        {
            let allow_multiline =
                self.options.allow_multiline_address_fields && local_name == "AdrLine";
            let res = validate_charset_str(&value, self.options.character_set, allow_multiline);
            if !res.is_valid {
                self.push_diag(
                    Iso20022ValidationDiagnostic::new(
                        Iso20022ErrorCode::CharacterSetViolation,
                        res.error_message.unwrap_or_else(|| {
                            "Text violated ISO 20022 character set policy.".to_owned()
                        }),
                    )
                    .with_path(path.clone())
                    .with_position(res.position, res.offending_code_point),
                );
            }
        }

        let is_strict_leaf = match section {
            Section::AppHdr => matches!(
                local_name,
                "BizMsgIdr" | "MsgDefIdr" | "BizSvc" | "CreDt" | "BICFI" | "BIC"
            ),
            Section::Document => {
                matches!(
                    local_name,
                    "InstdAmt"
                        | "IntrBkSttlmAmt"
                        | "CtrlSum"
                        | "CreDtTm"
                        | "MsgId"
                        | "EndToEndId"
                        | "Cd"
                ) || (local_name == "Amt" && currency.is_some())
            }
            _ => false,
        };
        if is_strict_leaf && has_child_element {
            self.push_diag(
                Iso20022ValidationDiagnostic::new(
                    Iso20022ErrorCode::MalformedEnvelope,
                    "Leaf ISO 20022 element must not contain nested child elements.",
                )
                .with_path(path.clone()),
            );
            return;
        }

        match section {
            Section::AppHdr => match local_name {
                "BizMsgIdr" => {
                    if self.seen_biz_msg_idr {
                        self.push_diag(
                            Iso20022ValidationDiagnostic::new(
                                Iso20022ErrorCode::DuplicateEnvelopeSection,
                                "AppHdr contains duplicate <BizMsgIdr> element.",
                            )
                            .with_path(path),
                        );
                    } else {
                        self.seen_biz_msg_idr = true;
                        self.biz_msg_idr = value;
                    }
                }
                "MsgDefIdr" => {
                    if self.seen_msg_def_idr {
                        self.push_diag(
                            Iso20022ValidationDiagnostic::new(
                                Iso20022ErrorCode::DuplicateEnvelopeSection,
                                "AppHdr contains duplicate <MsgDefIdr> element.",
                            )
                            .with_path(path),
                        );
                    } else {
                        self.seen_msg_def_idr = true;
                        self.msg_def_idr = value;
                    }
                }
                "BizSvc" => self.biz_svc = Some(value),
                "CreDt" => {
                    if self.seen_cre_dt {
                        self.push_diag(
                            Iso20022ValidationDiagnostic::new(
                                Iso20022ErrorCode::DuplicateEnvelopeSection,
                                "AppHdr contains duplicate <CreDt> element.",
                            )
                            .with_path(path),
                        );
                    } else {
                        self.seen_cre_dt = true;
                        self.raw_cre_dt = Some(value.clone());
                        if self.options.validate_datetime_timezone {
                            match parse_iso20022_datetime_utc(&value, 9) {
                                Ok(utc) => self.cre_dt_utc = Some(utc),
                                Err(err) => self.push_diag(err.with_path(path)),
                            }
                        }
                    }
                }
                "BICFI" | "BIC" => {
                    if self.has_ancestor("Fr") {
                        self.from_bic = Some(value);
                    } else if self.has_ancestor("To") {
                        self.to_bic = Some(value);
                    }
                }
                _ => {}
            },
            Section::Document => {
                let is_leaf_amount = match local_name {
                    "InstdAmt" | "IntrBkSttlmAmt" | "CtrlSum" => true,
                    "Amt" | "EqvtAmt" => !has_child_element || currency.is_some(),
                    _ => false,
                };
                if self.options.validate_decimals && is_leaf_amount {
                    let dec_opts = if self.options.code_list_provider.version()
                        == self.options.decimal_options.code_list_provider.version()
                    {
                        self.options.decimal_options.clone()
                    } else {
                        Iso20022DecimalOptions {
                            code_list_provider: self.options.code_list_provider.clone(),
                            ..self.options.decimal_options.clone()
                        }
                    };
                    let res = validate_decimal(&value, currency.as_deref(), &dec_opts);
                    if !res.is_valid {
                        self.push_diag(
                            Iso20022ValidationDiagnostic::new(
                                res.error_code,
                                res.error_message.unwrap_or_else(|| {
                                    "Invalid ISO 20022 decimal amount.".to_owned()
                                }),
                            )
                            .with_path(path.clone()),
                        );
                    }
                }

                if self.options.validate_code_lists && local_name == "Cd" {
                    let list = match (self.grandparent_local_name(), self.parent_local_name()) {
                        (_, Some("Purp")) => Some(EXTERNAL_PURPOSE_1_CODE),
                        (_, Some("CtgyPurp")) => Some(EXTERNAL_CATEGORY_PURPOSE_1_CODE),
                        (_, Some("Rsn")) => Some(EXTERNAL_RETURN_REASON_1_CODE),
                        (_, Some("ClrSysId")) => Some(EXTERNAL_CLEARING_SYSTEM_ID_1_CODE),
                        (Some("ChrgsInf" | "Chrg" | "ChrgTp"), Some("Tp")) => {
                            Some(EXTERNAL_CHARGE_TYPE_1_CODE)
                        }
                        _ => None,
                    };
                    if let Some(list_name) = list
                        && !self
                            .options
                            .code_list_provider
                            .is_valid_external_code(list_name, &value)
                    {
                        self.push_diag(
                            Iso20022ValidationDiagnostic::new(
                                Iso20022ErrorCode::UnknownExternalCode,
                                format!(
                                    "Code is not present in offline external code list '{list_name}'."
                                ),
                            )
                            .with_path(path.clone()),
                        );
                    }
                }

                match local_name {
                    "MsgId" if self.parent_local_name() == Some("GrpHdr") => {
                        self.grp_msg_id = Some(value);
                    }
                    "CreDtTm" => {
                        if self.options.validate_datetime_timezone {
                            match parse_iso20022_datetime_utc(&value, 9) {
                                Ok(utc) => {
                                    if self.parent_local_name() == Some("GrpHdr") {
                                        self.grp_cre_dt_tm_utc = Some(utc);
                                    }
                                }
                                Err(err) => self.push_diag(err.with_path(path)),
                            }
                        }
                    }
                    "EndToEndId" if self.in_tx => self.tx_end_to_end_id = Some(value),
                    "InstdAmt" | "IntrBkSttlmAmt" | "Amt" if self.in_tx && !value.is_empty() => {
                        self.tx_amount = Some(value);
                        self.tx_currency = currency;
                    }
                    "Cd" if self.in_tx && self.parent_local_name() == Some("Purp") => {
                        self.tx_purpose_code = Some(value);
                    }
                    "CdtTrfTxInf" | "Ntry" | "Tx" if self.in_tx => {
                        let summary = Iso20022TransactionSummary {
                            index: self.tx_count,
                            end_to_end_id: self.tx_end_to_end_id.take(),
                            amount: self.tx_amount.take(),
                            currency: self.tx_currency.take(),
                            purpose_code: self.tx_purpose_code.take(),
                        };
                        self.tx_count = self.tx_count.saturating_add(1);
                        self.in_tx = false;
                        if let Some(cb) = on_transaction.as_deref_mut() {
                            cb(summary);
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    fn finalize_structure(&mut self) {
        if self.has_fatal_error {
            return;
        }
        if self.app_hdr_count == 0 {
            self.push_diag(Iso20022ValidationDiagnostic::new(
                Iso20022ErrorCode::MissingAppHdr,
                "ISO 20022 envelope is missing required <AppHdr> element.",
            ));
        }
        if self.doc_count == 0 {
            self.push_diag(Iso20022ValidationDiagnostic::new(
                Iso20022ErrorCode::MissingDocument,
                "ISO 20022 envelope is missing required <Document> element.",
            ));
        }
        if !self.track_structure_only
            && self.options.require_msg_def_idr_match
            && let Some(doc_def) = self.doc_msg_def_id.as_deref()
            && (self.msg_def_idr.trim().is_empty() || self.msg_def_idr != doc_def)
        {
            self.push_diag(Iso20022ValidationDiagnostic::new(
                Iso20022ErrorCode::EnvelopeSwapDetected,
                "AppHdr/MsgDefIdr is missing or does not match <Document> namespace message definition ID.",
            ));
        }
    }

    fn into_result(self, bytes_consumed: usize) -> Iso20022EnvelopeValidationResult {
        let header = self.app_hdr_ns.map(|ns| Iso20022MessageHeader {
            namespace_uri: ns,
            version: self.app_hdr_version.unwrap_or_default(),
            biz_msg_idr: self.biz_msg_idr,
            msg_def_idr: self.msg_def_idr,
            biz_svc: self.biz_svc,
            creation_date_time_utc: self.cre_dt_utc,
            raw_creation_date_time: self.raw_cre_dt,
            from_bic: self.from_bic,
            to_bic: self.to_bic,
            element_id: self.app_hdr_id,
        });
        let document = self.doc_ns.map(|ns| Iso20022DocumentMetadata {
            namespace_uri: ns,
            family: self.doc_family,
            message_definition_id: self.doc_msg_def_id.unwrap_or_default(),
            element_id: self.doc_id,
            group_message_id: self.grp_msg_id,
            group_creation_date_time_utc: self.grp_cre_dt_tm_utc,
        });
        Iso20022EnvelopeValidationResult {
            header,
            document,
            transaction_count: self.tx_count,
            bytes_consumed,
            diagnostics: self.diagnostics,
        }
    }
}

/// Streaming UTF-8 (strictly no-BOM) ISO 20022 Business Message envelope writer backed by
/// [`Utf8XmlWriter`].
#[derive(Debug)]
pub struct Iso20022EnvelopeWriter {
    writer: Utf8XmlWriter,
    wrote_app_hdr: bool,
    wrote_document: bool,
}

impl Iso20022EnvelopeWriter {
    /// Starts a new UTF-8 no-BOM ISO 20022 envelope with an explicit `UTF-8` XML declaration and
    /// opening `root_local_name` element.
    pub fn new(
        root_local_name: &str,
        root_namespace_uri: Option<&str>,
    ) -> Result<Self, Iso20022Error> {
        let root_trimmed = root_local_name.trim();
        if root_trimmed.is_empty() {
            return Err(Iso20022Error::new(
                Iso20022ErrorCode::MalformedEnvelope,
                "Envelope root local name must not be empty.",
            ));
        }
        let mut writer = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        writer
            .write_xml_declaration(Some("UTF-8"), None)
            .map_err(|_| {
                Iso20022Error::new(
                    Iso20022ErrorCode::MalformedEnvelope,
                    "Failed to write ISO 20022 XML declaration.",
                )
            })?;
        writer.write_start_element(root_trimmed).map_err(|_| {
            Iso20022Error::new(
                Iso20022ErrorCode::MalformedEnvelope,
                "Failed to write ISO 20022 envelope root element.",
            )
        })?;
        if let Some(ns) = root_namespace_uri
            && !ns.is_empty()
        {
            writer.write_namespace_decl(None, ns).map_err(|_| {
                Iso20022Error::new(
                    Iso20022ErrorCode::MalformedEnvelope,
                    "Failed to write ISO 20022 envelope root namespace.",
                )
            })?;
        }
        Ok(Self {
            writer,
            wrote_app_hdr: false,
            wrote_document: false,
        })
    }

    /// Streams a validated UTF-8 no-BOM `<AppHdr>` section into the envelope (stripping any inner
    /// XML declaration and enforcing DTD refusal and supported `head.001` namespace).
    pub fn write_app_hdr_xml(&mut self, app_hdr_utf8: &[u8]) -> Result<(), Iso20022Error> {
        if self.wrote_app_hdr {
            return Err(Iso20022Error::new(
                Iso20022ErrorCode::DuplicateEnvelopeSection,
                "Envelope writer already emitted <AppHdr>.",
            ));
        }
        stream_envelope_section(&mut self.writer, app_hdr_utf8, SectionKind::AppHdr)?;
        self.wrote_app_hdr = true;
        Ok(())
    }

    /// Streams a validated UTF-8 no-BOM `<Document>` section into the envelope (stripping any inner
    /// XML declaration and enforcing DTD refusal and supported ISO 20022 document namespace).
    pub fn write_document_xml(&mut self, document_utf8: &[u8]) -> Result<(), Iso20022Error> {
        if self.wrote_document {
            return Err(Iso20022Error::new(
                Iso20022ErrorCode::DuplicateEnvelopeSection,
                "Envelope writer already emitted <Document>.",
            ));
        }
        stream_envelope_section(&mut self.writer, document_utf8, SectionKind::Document)?;
        self.wrote_document = true;
        Ok(())
    }

    /// Closes the envelope root element and returns the zero-on-drop UTF-8 no-BOM bytes.
    pub fn finish(mut self) -> Result<ScrubbedBuf, Iso20022Error> {
        if !self.wrote_app_hdr {
            return Err(Iso20022Error::new(
                Iso20022ErrorCode::MissingAppHdr,
                "Cannot finish ISO 20022 envelope without <AppHdr>.",
            ));
        }
        if !self.wrote_document {
            return Err(Iso20022Error::new(
                Iso20022ErrorCode::MissingDocument,
                "Cannot finish ISO 20022 envelope without <Document>.",
            ));
        }
        self.writer.write_end_element().map_err(|_| {
            Iso20022Error::new(
                Iso20022ErrorCode::MalformedEnvelope,
                "Failed to close ISO 20022 envelope root element.",
            )
        })?;
        self.writer.finish().map_err(|_| {
            Iso20022Error::new(
                Iso20022ErrorCode::MalformedEnvelope,
                "Failed to finalize ISO 20022 envelope output.",
            )
        })
    }

    /// Convenience helper assembling a UTF-8 no-BOM ISO 20022 Business Message envelope from
    /// validated `<AppHdr>` and `<Document>` XML slices.
    pub fn write_envelope(
        root_local_name: &str,
        root_namespace_uri: Option<&str>,
        app_hdr_utf8: &[u8],
        document_utf8: &[u8],
    ) -> Result<ScrubbedBuf, Iso20022Error> {
        let mut w = Self::new(root_local_name, root_namespace_uri)?;
        w.write_app_hdr_xml(app_hdr_utf8)?;
        w.write_document_xml(document_utf8)?;
        w.finish()
    }
}

#[derive(Clone, Copy)]
enum SectionKind {
    AppHdr,
    Document,
}

fn stream_envelope_section(
    writer: &mut Utf8XmlWriter,
    utf8_xml: &[u8],
    kind: SectionKind,
) -> Result<(), Iso20022Error> {
    if let Some(diag) = validate_preamble(utf8_xml) {
        return Err(Iso20022Error::from_diagnostic(&diag));
    }
    let reader_opts = Utf8XmlReaderOptions {
        allow_dtd: false,
        ..Utf8XmlReaderOptions::default()
    };
    let mut reader = Utf8XmlReader::new(utf8_xml, reader_opts).map_err(map_section_reader_err)?;
    let mut saw_root = false;
    let map_w = |_| {
        Iso20022Error::new(
            Iso20022ErrorCode::MalformedEnvelope,
            "Failed to stream ISO 20022 envelope section.",
        )
    };

    while let Some(event) = reader.read_event().map_err(map_section_reader_err)? {
        match event {
            XmlEvent::XmlDeclaration(decl) => {
                if let Some(enc) = decl.encoding
                    && !enc.eq_ignore_ascii_case("UTF-8")
                {
                    return Err(Iso20022Error::new(
                        Iso20022ErrorCode::InvalidEncoding,
                        "Section XML declaration must specify UTF-8 encoding.",
                    ));
                }
            }
            XmlEvent::StartElement {
                prefix,
                local_name,
                namespace_uri,
                attributes,
                namespaces,
                ..
            } => {
                if !saw_root {
                    saw_root = true;
                    let ns = namespace_uri.as_deref().unwrap_or("");
                    match kind {
                        SectionKind::AppHdr => {
                            if local_name != APP_HDR_ELEMENT {
                                return Err(Iso20022Error::new(
                                    Iso20022ErrorCode::MissingAppHdr,
                                    "Expected <AppHdr> root element.",
                                ));
                            }
                            if try_get_app_hdr_version(ns).is_none() {
                                return Err(Iso20022Error::new(
                                    Iso20022ErrorCode::UnsupportedAppHdrNamespace,
                                    "Unsupported or missing <AppHdr> head.001 namespace URI.",
                                ));
                            }
                        }
                        SectionKind::Document => {
                            if local_name != DOCUMENT_ELEMENT {
                                return Err(Iso20022Error::new(
                                    Iso20022ErrorCode::MissingDocument,
                                    "Expected <Document> root element.",
                                ));
                            }
                            if try_parse_document_namespace(ns).is_none() {
                                return Err(Iso20022Error::new(
                                    Iso20022ErrorCode::UnsupportedDocumentNamespace,
                                    "Unsupported or missing ISO 20022 <Document> namespace URI.",
                                ));
                            }
                        }
                    }
                }
                let qname = match prefix.as_deref() {
                    Some(p) if !p.is_empty() => format!("{p}:{local_name}"),
                    _ => local_name,
                };
                writer.write_start_element(&qname).map_err(map_w)?;
                for decl in namespaces {
                    writer
                        .write_namespace_decl(decl.prefix.as_deref(), decl.uri.as_str())
                        .map_err(map_w)?;
                }
                for attr in attributes {
                    let aqname = match attr.prefix.as_deref() {
                        Some(p) if !p.is_empty() => format!("{p}:{}", attr.local_name),
                        _ => attr.local_name,
                    };
                    writer
                        .write_attribute(&aqname, attr.value.as_str())
                        .map_err(map_w)?;
                }
            }
            XmlEvent::EndElement { .. } => {
                writer.write_end_element().map_err(map_w)?;
            }
            XmlEvent::Text(text) | XmlEvent::CData(text) => {
                writer.write_text(text.as_str()).map_err(map_w)?;
            }
            XmlEvent::Comment(_) | XmlEvent::ProcessingInstruction { .. } => {}
        }
    }

    if !saw_root {
        return Err(Iso20022Error::new(
            match kind {
                SectionKind::AppHdr => Iso20022ErrorCode::MissingAppHdr,
                SectionKind::Document => Iso20022ErrorCode::MissingDocument,
            },
            "ISO 20022 envelope section is empty.",
        ));
    }
    Ok(())
}

fn map_section_reader_err(err: XmlProcessingError) -> Iso20022Error {
    let code = match err.kind {
        XmlProcessingFailureKind::DtdProhibited => Iso20022ErrorCode::DtdProhibited,
        XmlProcessingFailureKind::InvalidEncoding => Iso20022ErrorCode::InvalidEncoding,
        XmlProcessingFailureKind::MaxDepthExceeded
        | XmlProcessingFailureKind::MaxAttributesExceeded
        | XmlProcessingFailureKind::MaxNameLengthExceeded
        | XmlProcessingFailureKind::MaxSizeExceeded
        | XmlProcessingFailureKind::MaxNamespaceDeclarationsExceeded => {
            Iso20022ErrorCode::LimitExceeded
        }
        _ => Iso20022ErrorCode::MalformedEnvelope,
    };
    Iso20022Error::new(code, "Failed to parse ISO 20022 section XML.")
}
