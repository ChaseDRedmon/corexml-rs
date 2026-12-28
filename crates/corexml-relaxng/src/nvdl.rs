//! ISO/IEC 19757-4 NVDL (Namespace-based Validation Dispatching Language) compiler and dispatcher.

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use corexml_core::{ScrubbedBuf, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlDomNodeKind, XmlElementView};
use corexml_schema::{
    XmlCompiledSchema, XmlSchemaCompilationOptions, XmlSchemaSet, XmlSchemaValidationOptions,
};
use corexml_schematron::{
    SchematronCompilationOptions, SchematronSchema, SchematronValidationOptions,
};

use crate::ast::NVDL_NS_URI;
use crate::compiler::RelaxNgSchema;
use crate::error::{RelaxNgError, RelaxNgErrorCode, RelaxNgSeverity};
use crate::options::{
    RelaxNgCompilationOptions, RelaxNgResourceResolver, RelaxNgSyntax, RelaxNgValidationOptions,
};

/// Validator engine selected for an NVDL `<validate>` action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NvdlValidatorKind {
    /// RELAX NG XML syntax (`.rng`).
    RelaxNgXml,
    /// RELAX NG Compact syntax (`.rnc`).
    RelaxNgCompact,
    /// W3C XML Schema 1.0 (`.xsd`).
    XmlSchema,
    /// ISO Schematron (`.sch`).
    Schematron,
    /// Built-in NVDL `<allow>` / `<reject>` rule.
    Builtin,
}

/// Compilation options for an ISO/IEC 19757-4 NVDL routing script.
#[derive(Debug, Clone)]
pub struct NvdlCompilationOptions {
    /// Optional base URI for resolving external schema references.
    pub base_uri: Option<String>,
    /// Offline resource resolver (default `None`; fail-closed).
    pub resource_resolver: Option<Arc<dyn RelaxNgResourceResolver>>,
    /// Maximum NVDL script size in bytes (default 4 MiB).
    pub max_schema_bytes: usize,
    /// Maximum `<mode>` elements allowed (default 128).
    pub max_modes: usize,
    /// Maximum `<namespace>` / `<anyNamespace>` rules allowed (default 1,024).
    pub max_rules: usize,
    /// Sub-options passed to RELAX NG compilation.
    pub relaxng_options: RelaxNgCompilationOptions,
}

impl Default for NvdlCompilationOptions {
    fn default() -> Self {
        Self {
            base_uri: None,
            resource_resolver: None,
            max_schema_bytes: 4 * 1024 * 1024,
            max_modes: 128,
            max_rules: 1_024,
            relaxng_options: RelaxNgCompilationOptions::default(),
        }
    }
}

/// Runtime validation options for NVDL document dispatching.
#[derive(Debug, Clone)]
pub struct NvdlValidationOptions {
    /// Underlying strict UTF-8 reader options (`allow_dtd` forced `false`).
    pub reader_options: Utf8XmlReaderOptions,
    /// Maximum input document size in bytes (default 16 MiB).
    pub max_document_bytes: usize,
    /// Maximum element nesting depth (default 64).
    pub max_depth: usize,
    /// Maximum dispatched namespace sections (default 4,096).
    pub max_sections: usize,
    /// Maximum emitted diagnostics before truncating (default 100).
    pub max_diagnostics: usize,
}

impl Default for NvdlValidationOptions {
    fn default() -> Self {
        Self {
            reader_options: Utf8XmlReaderOptions::default(),
            max_document_bytes: 16 * 1024 * 1024,
            max_depth: 64,
            max_sections: 4_096,
            max_diagnostics: 100,
        }
    }
}

/// Diagnostic emitted by NVDL dispatching or a delegated validator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NvdlDiagnostic {
    /// Severity level.
    pub severity: RelaxNgSeverity,
    /// Validator kind producing this diagnostic.
    pub validator_kind: NvdlValidatorKind,
    /// Namespace URI of the validated section.
    pub namespace_uri: String,
    /// Diagnostic code.
    pub code: String,
    /// Human-readable message.
    pub message: String,
    /// Element path inside the document.
    pub path: String,
}

impl fmt::Display for NvdlDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} [{:?}] {} at {}: {}",
            self.severity, self.validator_kind, self.code, self.path, self.message
        )
    }
}

/// Aggregated result of validating a compound document via NVDL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NvdlValidationResult {
    /// `true` iff no [`RelaxNgSeverity::Error`] diagnostics were emitted and `!truncated`.
    pub is_valid: bool,
    /// Diagnostics collected across all dispatched validators.
    pub diagnostics: Vec<NvdlDiagnostic>,
    /// Number of namespace sections dispatched.
    pub sections_validated: usize,
    /// `true` when additional diagnostics were suppressed by `max_diagnostics`.
    pub truncated: bool,
}

enum CompiledValidator {
    RelaxNg {
        kind: NvdlValidatorKind,
        schema: RelaxNgSchema,
    },
    XmlSchema(XmlCompiledSchema),
    Schematron(SchematronSchema),
}

impl fmt::Debug for CompiledValidator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RelaxNg { kind, .. } => write!(f, "RelaxNg({kind:?})"),
            Self::XmlSchema(_) => write!(f, "XmlSchema"),
            Self::Schematron(_) => write!(f, "Schematron"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatchKind {
    Elements,
    Attributes,
    Both,
}

#[derive(Debug)]
enum NvdlAction {
    Allow {
        use_mode: Option<String>,
    },
    Reject {
        message: Option<String>,
    },
    Attach {
        use_mode: Option<String>,
    },
    Unwrap {
        use_mode: Option<String>,
    },
    AttachPlaceholder {
        use_mode: Option<String>,
    },
    Validate {
        validator: Box<CompiledValidator>,
        use_mode: Option<String>,
    },
}

#[derive(Debug)]
struct NvdlRule {
    ns: Option<String>, // None => <anyNamespace>
    match_kind: MatchKind,
    actions: Vec<NvdlAction>,
    contexts: Vec<(String, String)>,
}

#[derive(Debug, Default)]
struct NvdlMode {
    rules: Vec<NvdlRule>,
}

/// Immutable, thread-safe compiled ISO/IEC 19757-4 NVDL schema.
#[derive(Debug)]
pub struct NvdlSchema {
    start_mode: String,
    modes: HashMap<String, NvdlMode>,
}

/// Convenience dispatcher wrapper matching `CoreXml.RelaxNg.Nvdl.NvdlDispatcher`.
#[derive(Debug, Clone, Copy)]
pub struct NvdlDispatcher;

impl NvdlDispatcher {
    /// Validates UTF-8 XML bytes using `schema`.
    #[must_use]
    pub fn validate_bytes(
        schema: &NvdlSchema,
        utf8_xml: &[u8],
        options: &NvdlValidationOptions,
    ) -> NvdlValidationResult {
        schema.validate_bytes(utf8_xml, options)
    }

    /// Validates an XML string slice using `schema`.
    #[must_use]
    pub fn validate_str(
        schema: &NvdlSchema,
        xml: &str,
        options: &NvdlValidationOptions,
    ) -> NvdlValidationResult {
        schema.validate_str(xml, options)
    }
}

impl NvdlSchema {
    /// Compiles an NVDL XML script from a string slice.
    pub fn compile_str(
        nvdl_xml: &str,
        options: &NvdlCompilationOptions,
    ) -> Result<Self, RelaxNgError> {
        Self::compile_bytes(nvdl_xml.as_bytes(), options)
    }

    /// Compiles an NVDL XML script from UTF-8 bytes.
    pub fn compile_bytes(
        utf8_nvdl_xml: &[u8],
        options: &NvdlCompilationOptions,
    ) -> Result<Self, RelaxNgError> {
        if utf8_nvdl_xml.len() > options.max_schema_bytes {
            return Err(RelaxNgError::new(
                RelaxNgErrorCode::LimitExceeded,
                "NVDL script exceeds max_schema_bytes.",
            ));
        }
        let doc_opts = XmlDocumentOptions {
            reader_options: Utf8XmlReaderOptions {
                max_document_bytes: options.max_schema_bytes,
                allow_dtd: false,
                ..Utf8XmlReaderOptions::default()
            },
            max_document_bytes: options.max_schema_bytes,
            max_rows: 131_072,
            ..XmlDocumentOptions::default()
        };
        let doc = XmlDocument::parse(utf8_nvdl_xml, doc_opts)
            .map_err(|err| RelaxNgError::new(RelaxNgErrorCode::XmlSyntaxError, err.message))?;
        let root = doc.root();
        if root.namespace_uri() != NVDL_NS_URI || root.local_name() != "rules" {
            return Err(RelaxNgError::new(
                RelaxNgErrorCode::SchemaCompileError,
                format!("NVDL root element must be <rules> in namespace '{NVDL_NS_URI}'."),
            ));
        }

        let start_mode = root
            .attribute("startMode", "")
            .unwrap_or("#default")
            .to_owned();
        let mut modes: HashMap<String, NvdlMode> = HashMap::new();
        let mut rule_count = 0usize;

        for ch in root.child_elements() {
            if ch.namespace_uri() != NVDL_NS_URI {
                continue;
            }
            match ch.local_name() {
                "mode" => {
                    if modes.len() >= options.max_modes {
                        return Err(RelaxNgError::new(
                            RelaxNgErrorCode::LimitExceeded,
                            "NVDL script exceeded max_modes.",
                        ));
                    }
                    let name = ch
                        .attribute("name", "")
                        .ok_or_else(|| {
                            RelaxNgError::new(
                                RelaxNgErrorCode::SchemaCompileError,
                                "NVDL <mode> requires a @name attribute.",
                            )
                        })?
                        .to_owned();
                    let mode = compile_mode(ch, options, &mut rule_count)?;
                    modes.insert(name, mode);
                }
                "namespace" | "anyNamespace" => {
                    let rule = compile_rule(ch, options, &mut rule_count)?;
                    modes
                        .entry(start_mode.clone())
                        .or_default()
                        .rules
                        .push(rule);
                }
                _ => {}
            }
        }

        modes.entry(start_mode.clone()).or_default();

        Ok(Self { start_mode, modes })
    }

    /// Returns the starting mode name.
    #[must_use]
    pub fn start_mode(&self) -> &str {
        &self.start_mode
    }

    /// Returns the number of compiled modes.
    #[must_use]
    pub fn mode_count(&self) -> usize {
        self.modes.len()
    }

    /// Validates a compound XML string slice against this compiled NVDL script.
    #[must_use]
    pub fn validate_str(&self, xml: &str, options: &NvdlValidationOptions) -> NvdlValidationResult {
        self.validate_bytes(xml.as_bytes(), options)
    }

    /// Validates compound UTF-8 XML bytes against this compiled NVDL script.
    #[must_use]
    pub fn validate_bytes(
        &self,
        utf8_xml: &[u8],
        options: &NvdlValidationOptions,
    ) -> NvdlValidationResult {
        let mut state = DispatchState {
            schema: self,
            options,
            diagnostics: Vec::new(),
            sections_validated: 0,
            truncated: false,
        };
        if utf8_xml.len() > options.max_document_bytes {
            state.emit(
                NvdlValidatorKind::Builtin,
                "",
                "CXML_NVDL_LIMIT_BYTES",
                "/",
                "Document exceeds max_document_bytes.",
            );
            return state.finish();
        }
        let mut reader_opts = options.reader_options;
        reader_opts.allow_dtd = false;
        reader_opts.max_document_bytes = options.max_document_bytes;
        reader_opts.max_depth = options.max_depth;
        let doc = match XmlDocument::parse(
            utf8_xml,
            XmlDocumentOptions {
                reader_options: reader_opts,
                max_document_bytes: options.max_document_bytes,
                max_rows: 262_144,
                ..XmlDocumentOptions::default()
            },
        ) {
            Ok(d) => d,
            Err(err) => {
                state.emit(
                    NvdlValidatorKind::Builtin,
                    "",
                    "xml-syntax",
                    "/",
                    err.message,
                );
                return state.finish();
            }
        };

        let root = doc.root();
        let path = format!("/{}", root.local_name());
        state.dispatch_element(root, &self.start_mode, &path, 0);
        state.finish()
    }
}

fn compile_mode(
    elem: XmlElementView<'_>,
    options: &NvdlCompilationOptions,
    rule_count: &mut usize,
) -> Result<NvdlMode, RelaxNgError> {
    let mut mode = NvdlMode::default();
    for ch in elem.child_elements() {
        if ch.namespace_uri() != NVDL_NS_URI {
            continue;
        }
        if matches!(ch.local_name(), "namespace" | "anyNamespace") {
            mode.rules.push(compile_rule(ch, options, rule_count)?);
        }
    }
    Ok(mode)
}

fn compile_rule(
    elem: XmlElementView<'_>,
    options: &NvdlCompilationOptions,
    rule_count: &mut usize,
) -> Result<NvdlRule, RelaxNgError> {
    *rule_count = rule_count.saturating_add(1);
    if *rule_count > options.max_rules {
        return Err(RelaxNgError::new(
            RelaxNgErrorCode::LimitExceeded,
            "NVDL script exceeded max_rules.",
        ));
    }
    let ns = if elem.local_name() == "anyNamespace" {
        None
    } else {
        Some(elem.attribute("ns", "").unwrap_or("").to_owned())
    };
    let match_kind = match elem.attribute("match", "").unwrap_or("elements") {
        "elements" => MatchKind::Elements,
        "attributes" => MatchKind::Attributes,
        "elements attributes" | "attributes elements" => MatchKind::Both,
        other => {
            return Err(RelaxNgError::new(
                RelaxNgErrorCode::SchemaCompileError,
                format!("Unsupported NVDL @match value '{other}'."),
            ));
        }
    };

    let mut actions = Vec::new();
    let mut contexts = Vec::new();
    for ch in elem.child_elements() {
        if ch.namespace_uri() != NVDL_NS_URI {
            continue;
        }
        let use_mode = ch.attribute("useMode", "").map(str::to_owned);
        match ch.local_name() {
            "allow" => actions.push(NvdlAction::Allow { use_mode }),
            "reject" => actions.push(NvdlAction::Reject {
                message: ch.attribute("message", "").map(str::to_owned),
            }),
            "attach" => actions.push(NvdlAction::Attach { use_mode }),
            "unwrap" => actions.push(NvdlAction::Unwrap { use_mode }),
            "attachPlaceholder" => actions.push(NvdlAction::AttachPlaceholder { use_mode }),
            "validate" => {
                let validator = compile_validate_action(ch, options)?;
                actions.push(NvdlAction::Validate {
                    validator: Box::new(validator),
                    use_mode,
                });
            }
            "context" => {
                if let (Some(path), Some(mode)) =
                    (ch.attribute("path", ""), ch.attribute("useMode", ""))
                {
                    contexts.push((path.to_owned(), mode.to_owned()));
                }
            }
            _ => {}
        }
    }

    Ok(NvdlRule {
        ns,
        match_kind,
        actions,
        contexts,
    })
}

fn compile_validate_action(
    elem: XmlElementView<'_>,
    options: &NvdlCompilationOptions,
) -> Result<CompiledValidator, RelaxNgError> {
    let schema_href = elem.attribute("schema", "");
    let schema_type = elem.attribute("schemaType", "").unwrap_or("");

    let (bytes, href_hint) = if let Some(href) = schema_href {
        let Some(resolver) = options
            .resource_resolver
            .as_ref()
            .or(options.relaxng_options.resource_resolver.as_ref())
        else {
            return Err(RelaxNgError::new(
                RelaxNgErrorCode::UnresolvedResource,
                format!("Cannot resolve NVDL schema '{href}': no resource resolver configured."),
            ));
        };
        let Some(buf) = resolver.resolve_resource(href, options.base_uri.as_deref())? else {
            return Err(RelaxNgError::new(
                RelaxNgErrorCode::UnresolvedResource,
                format!("NVDL schema '{href}' could not be found."),
            ));
        };
        (buf.as_slice().to_vec(), href.to_owned())
    } else if let Some(inline_schema) = elem.child_elements().find(|c| c.local_name() == "schema") {
        // Inline schema wrapper (serialize its first child element or text).
        let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions::default());
        if let Some(payload) = inline_schema.child_elements().next() {
            payload.write_to(&mut w).map_err(|err| {
                RelaxNgError::new(RelaxNgErrorCode::SchemaCompileError, err.message)
            })?;
            let buf = w.finish().map_err(|err| {
                RelaxNgError::new(RelaxNgErrorCode::SchemaCompileError, err.message)
            })?;
            (buf.as_slice().to_vec(), String::new())
        } else {
            (
                inline_schema.inner_text().as_str().as_bytes().to_vec(),
                String::new(),
            )
        }
    } else {
        return Err(RelaxNgError::new(
            RelaxNgErrorCode::SchemaCompileError,
            "NVDL <validate> requires @schema or an inline <schema> element.",
        ));
    };

    let kind = classify_validator_kind(schema_type, &href_hint, &bytes);
    match kind {
        NvdlValidatorKind::RelaxNgXml => {
            let mut rng_opts = options.relaxng_options.clone();
            if rng_opts.resource_resolver.is_none() {
                rng_opts.resource_resolver = options.resource_resolver.clone();
            }
            let schema = RelaxNgSchema::compile_bytes(&bytes, RelaxNgSyntax::Xml, &rng_opts)?;
            Ok(CompiledValidator::RelaxNg { kind, schema })
        }
        NvdlValidatorKind::RelaxNgCompact => {
            let mut rng_opts = options.relaxng_options.clone();
            if rng_opts.resource_resolver.is_none() {
                rng_opts.resource_resolver = options.resource_resolver.clone();
            }
            let schema = RelaxNgSchema::compile_bytes(&bytes, RelaxNgSyntax::Compact, &rng_opts)?;
            Ok(CompiledValidator::RelaxNg { kind, schema })
        }
        NvdlValidatorKind::XmlSchema => {
            let mut set = XmlSchemaSet::new();
            set.add_bytes(None, None, &bytes);
            let compiled = set
                .compile(&XmlSchemaCompilationOptions::default())
                .map_err(|err| {
                    RelaxNgError::new(
                        RelaxNgErrorCode::SchemaCompileError,
                        format!("NVDL XSD compilation failed: {err}"),
                    )
                })?;
            Ok(CompiledValidator::XmlSchema(compiled))
        }
        NvdlValidatorKind::Schematron => {
            let compiled =
                SchematronSchema::compile(&bytes, &SchematronCompilationOptions::default())
                    .map_err(|err| {
                        RelaxNgError::new(
                            RelaxNgErrorCode::SchemaCompileError,
                            format!("NVDL Schematron compilation failed: {err}"),
                        )
                    })?;
            Ok(CompiledValidator::Schematron(compiled))
        }
        NvdlValidatorKind::Builtin => Err(RelaxNgError::new(
            RelaxNgErrorCode::SchemaCompileError,
            "Unsupported NVDL schemaType.",
        )),
    }
}

fn classify_validator_kind(schema_type: &str, href: &str, bytes: &[u8]) -> NvdlValidatorKind {
    let ty = schema_type.trim().to_ascii_lowercase();
    if ty.contains("compact") {
        return NvdlValidatorKind::RelaxNgCompact;
    }
    if ty.contains("relaxng") {
        return NvdlValidatorKind::RelaxNgXml;
    }
    if ty.contains("xmlschema") {
        return NvdlValidatorKind::XmlSchema;
    }
    if ty.contains("schematron") {
        return NvdlValidatorKind::Schematron;
    }
    let lower_href = href.to_ascii_lowercase();
    if lower_href.ends_with(".rnc") {
        return NvdlValidatorKind::RelaxNgCompact;
    }
    if lower_href.ends_with(".xsd") {
        return NvdlValidatorKind::XmlSchema;
    }
    if lower_href.ends_with(".sch") {
        return NvdlValidatorKind::Schematron;
    }
    let trimmed = bytes
        .iter()
        .copied()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'));
    if trimmed == Some(b'<') {
        if let Ok(text) = std::str::from_utf8(bytes) {
            if text.contains("http://www.w3.org/2001/XMLSchema") {
                return NvdlValidatorKind::XmlSchema;
            }
            if text.contains("http://purl.oclc.org/dsdl/schematron") {
                return NvdlValidatorKind::Schematron;
            }
        }
        NvdlValidatorKind::RelaxNgXml
    } else {
        NvdlValidatorKind::RelaxNgCompact
    }
}

struct DispatchState<'a> {
    schema: &'a NvdlSchema,
    options: &'a NvdlValidationOptions,
    diagnostics: Vec<NvdlDiagnostic>,
    sections_validated: usize,
    truncated: bool,
}

impl<'a> DispatchState<'a> {
    fn emit(
        &mut self,
        kind: NvdlValidatorKind,
        ns: &str,
        code: impl Into<String>,
        path: &str,
        message: impl Into<String>,
    ) {
        if self.diagnostics.len() >= self.options.max_diagnostics {
            self.truncated = true;
            return;
        }
        self.diagnostics.push(NvdlDiagnostic {
            severity: RelaxNgSeverity::Error,
            validator_kind: kind,
            namespace_uri: ns.to_owned(),
            code: code.into(),
            message: message.into(),
            path: path.to_owned(),
        });
    }
}

fn find_rule<'s>(
    schema: &'s NvdlSchema,
    mode_name: &str,
    ns: &str,
    is_attr: bool,
) -> Option<&'s NvdlRule> {
    let mode = schema.modes.get(mode_name)?;
    let matches_kind = |k: MatchKind| {
        matches!(
            (k, is_attr),
            (MatchKind::Both, _) | (MatchKind::Elements, false) | (MatchKind::Attributes, true)
        )
    };
    mode.rules
        .iter()
        .find(|r| r.ns.as_deref() == Some(ns) && matches_kind(r.match_kind))
        .or_else(|| {
            mode.rules
                .iter()
                .find(|r| r.ns.is_none() && matches_kind(r.match_kind))
        })
}

impl<'a> DispatchState<'a> {
    fn dispatch_element(
        &mut self,
        elem: XmlElementView<'_>,
        mode_name: &str,
        path: &str,
        depth: usize,
    ) {
        let schema = self.schema;
        if depth > self.options.max_depth {
            self.emit(
                NvdlValidatorKind::Builtin,
                elem.namespace_uri(),
                "CXML_NVDL_LIMIT_DEPTH",
                path,
                "Document nesting exceeded max_depth.",
            );
            return;
        }
        if self.sections_validated >= self.options.max_sections {
            self.emit(
                NvdlValidatorKind::Builtin,
                elem.namespace_uri(),
                "CXML_NVDL_LIMIT_SECTIONS",
                path,
                "Document exceeded max_sections.",
            );
            return;
        }
        self.sections_validated = self.sections_validated.saturating_add(1);

        let ns = elem.namespace_uri();
        // Check attribute-level rules on non-empty foreign attribute namespaces.
        for attr in elem.attributes() {
            let ans = attr.namespace_uri();
            if !ans.is_empty()
                && ans != ns
                && let Some(arule) = find_rule(schema, mode_name, ans, true)
            {
                for act in &arule.actions {
                    if let NvdlAction::Reject { message, .. } = act {
                        self.emit(
                            NvdlValidatorKind::Builtin,
                            ans,
                            "CXML_NVDL_REJECT",
                            &format!("{path}@{}", attr.local_name()),
                            message.clone().unwrap_or_else(|| {
                                "Attribute namespace rejected by NVDL.".to_owned()
                            }),
                        );
                    }
                }
            }
        }

        let Some(rule) = find_rule(schema, mode_name, ns, false) else {
            // Default NVDL fallback: allow and recurse into child elements.
            for child in elem.child_elements() {
                let cpath = format!("{path}/{}", child.local_name());
                self.dispatch_element(child, mode_name, &cpath, depth.saturating_add(1));
            }
            return;
        };

        let next_context_mode = rule
            .contexts
            .iter()
            .find(|(ctx_path, _)| ctx_path == elem.local_name() || ctx_path == path)
            .map(|(_, m)| m.as_str());

        for action in &rule.actions {
            match action {
                NvdlAction::Allow { use_mode }
                | NvdlAction::Attach { use_mode }
                | NvdlAction::AttachPlaceholder { use_mode } => {
                    let target_mode = use_mode
                        .as_deref()
                        .or(next_context_mode)
                        .unwrap_or(mode_name);
                    for child in elem.child_elements() {
                        if child.namespace_uri() != ns {
                            let cpath = format!("{path}/{}", child.local_name());
                            self.dispatch_element(
                                child,
                                target_mode,
                                &cpath,
                                depth.saturating_add(1),
                            );
                        }
                    }
                }
                NvdlAction::Unwrap { use_mode } => {
                    let target_mode = use_mode
                        .as_deref()
                        .or(next_context_mode)
                        .unwrap_or(mode_name);
                    for child in elem.child_elements() {
                        let cpath = format!("{path}/{}", child.local_name());
                        self.dispatch_element(child, target_mode, &cpath, depth.saturating_add(1));
                    }
                }
                NvdlAction::Reject { message, .. } => {
                    self.emit(
                        NvdlValidatorKind::Builtin,
                        ns,
                        "CXML_NVDL_REJECT",
                        path,
                        message
                            .clone()
                            .unwrap_or_else(|| format!("Namespace '{ns}' is rejected by NVDL.")),
                    );
                }
                NvdlAction::Validate {
                    validator,
                    use_mode,
                } => {
                    let target_mode = use_mode
                        .as_deref()
                        .or(next_context_mode)
                        .unwrap_or(mode_name);
                    let mut child_sections = Vec::new();
                    match serialize_section(
                        elem,
                        ns,
                        self.schema,
                        target_mode,
                        self.options,
                        &mut child_sections,
                    ) {
                        Ok(buf) => self.run_validator(validator, buf.as_slice(), ns, path),
                        Err(err) => self.emit(
                            NvdlValidatorKind::Builtin,
                            ns,
                            "CXML_NVDL_SERIALIZE",
                            path,
                            err.message,
                        ),
                    }
                    // Dispatch foreign child element sections in target_mode.
                    for (child, child_path) in child_sections {
                        self.dispatch_element(
                            child,
                            target_mode,
                            &child_path,
                            depth.saturating_add(1),
                        );
                    }
                }
            }
        }
    }

    fn run_validator(
        &mut self,
        validator: &CompiledValidator,
        section_bytes: &[u8],
        ns: &str,
        path: &str,
    ) {
        match validator {
            CompiledValidator::RelaxNg { kind, schema } => {
                let res = schema.validate_bytes(
                    section_bytes,
                    &RelaxNgValidationOptions {
                        max_document_bytes: self.options.max_document_bytes,
                        max_depth: self.options.max_depth,
                        max_diagnostics: self.options.max_diagnostics,
                        ..RelaxNgValidationOptions::default()
                    },
                );
                for d in res.diagnostics {
                    self.emit(
                        *kind,
                        ns,
                        format!("{:?}", d.error_code),
                        &format!("{path}{}", d.path),
                        d.message,
                    );
                }
            }
            CompiledValidator::XmlSchema(schema) => {
                let res = schema.validate_bytes(
                    section_bytes,
                    &XmlSchemaValidationOptions {
                        max_document_bytes: self.options.max_document_bytes,
                        max_depth: self.options.max_depth,
                        max_diagnostics: self.options.max_diagnostics,
                        ..XmlSchemaValidationOptions::default()
                    },
                );
                for d in res.diagnostics {
                    self.emit(
                        NvdlValidatorKind::XmlSchema,
                        ns,
                        format!("{:?}", d.error_code),
                        path,
                        d.message,
                    );
                }
            }
            CompiledValidator::Schematron(schema) => {
                let opts = SchematronValidationOptions {
                    max_document_bytes: self.options.max_document_bytes,
                    max_findings: self.options.max_diagnostics,
                    ..SchematronValidationOptions::default()
                };
                match schema.validate_bytes(section_bytes, &opts) {
                    Ok(report) => {
                        for f in report.findings {
                            if f.severity == corexml_schematron::SchematronSeverity::Error {
                                self.emit(
                                    NvdlValidatorKind::Schematron,
                                    ns,
                                    f.assertion_id.unwrap_or_else(|| "SCH".to_owned()),
                                    path,
                                    f.message,
                                );
                            }
                        }
                    }
                    Err(err) => {
                        self.emit(
                            NvdlValidatorKind::Schematron,
                            ns,
                            "SCH_ERR",
                            path,
                            err.message,
                        );
                    }
                }
            }
        }
    }

    fn finish(self) -> NvdlValidationResult {
        let is_valid = !self.truncated
            && !self
                .diagnostics
                .iter()
                .any(|d| d.severity == RelaxNgSeverity::Error);
        NvdlValidationResult {
            is_valid,
            diagnostics: self.diagnostics,
            sections_validated: self.sections_validated,
            truncated: self.truncated,
        }
    }
}

fn serialize_section<'doc>(
    elem: XmlElementView<'doc>,
    section_ns: &str,
    schema: &NvdlSchema,
    mode_name: &str,
    options: &NvdlValidationOptions,
    foreign_children: &mut Vec<(XmlElementView<'doc>, String)>,
) -> Result<ScrubbedBuf, RelaxNgError> {
    let mut writer = Utf8XmlWriter::new(Utf8XmlWriterOptions {
        max_depth: options.max_depth,
        ..Utf8XmlWriterOptions::default()
    });
    write_section_element(
        elem,
        section_ns,
        schema,
        mode_name,
        &format!("/{}", elem.local_name()),
        &mut writer,
        foreign_children,
        0,
        options.max_depth,
    )?;
    writer
        .finish()
        .map_err(|err| RelaxNgError::new(RelaxNgErrorCode::LimitExceeded, err.message))
}

#[allow(clippy::too_many_arguments)]
fn write_section_element<'doc>(
    elem: XmlElementView<'doc>,
    section_ns: &str,
    schema: &NvdlSchema,
    mode_name: &str,
    path: &str,
    writer: &mut Utf8XmlWriter,
    foreign_children: &mut Vec<(XmlElementView<'doc>, String)>,
    depth: usize,
    max_depth: usize,
) -> Result<(), RelaxNgError> {
    if depth > max_depth {
        return Err(RelaxNgError::new(
            RelaxNgErrorCode::LimitExceeded,
            "Section nesting exceeded max_depth.",
        ));
    }
    let prefix = (!elem.prefix().is_empty()).then(|| elem.prefix());
    let ns_uri = (!elem.namespace_uri().is_empty()).then(|| elem.namespace_uri());
    writer
        .write_start_element_ns(prefix, elem.local_name(), ns_uri)
        .map_err(|e| RelaxNgError::new(RelaxNgErrorCode::XmlSyntaxError, e.message))?;

    for attr in elem.attributes() {
        let ap = (!attr.prefix().is_empty()).then(|| attr.prefix());
        let ans = (!attr.namespace_uri().is_empty()).then(|| attr.namespace_uri());
        writer
            .write_attribute_ns(ap, attr.local_name(), ans, attr.value())
            .map_err(|e| RelaxNgError::new(RelaxNgErrorCode::XmlSyntaxError, e.message))?;
    }

    for node in elem.child_nodes() {
        match node.kind() {
            XmlDomNodeKind::Text | XmlDomNodeKind::CData => {
                writer
                    .write_text(node.text())
                    .map_err(|e| RelaxNgError::new(RelaxNgErrorCode::XmlSyntaxError, e.message))?;
            }
            XmlDomNodeKind::Element => {
                let Some(child) = node.as_element() else {
                    continue;
                };
                let cns = child.namespace_uri();
                let cpath = format!("{path}/{}", child.local_name());
                if cns == section_ns {
                    write_section_element(
                        child,
                        section_ns,
                        schema,
                        mode_name,
                        &cpath,
                        writer,
                        foreign_children,
                        depth.saturating_add(1),
                        max_depth,
                    )?;
                } else {
                    let attach = schema
                        .modes
                        .get(mode_name)
                        .and_then(|m| {
                            m.rules
                                .iter()
                                .find(|r| r.ns.as_deref() == Some(cns))
                                .or_else(|| m.rules.iter().find(|r| r.ns.is_none()))
                        })
                        .is_some_and(|r| {
                            r.actions
                                .iter()
                                .any(|a| matches!(a, NvdlAction::Attach { .. }))
                        });
                    if attach {
                        write_section_element(
                            child,
                            cns,
                            schema,
                            mode_name,
                            &cpath,
                            writer,
                            foreign_children,
                            depth.saturating_add(1),
                            max_depth,
                        )?;
                    } else {
                        foreign_children.push((child, cpath));
                    }
                }
            }
            _ => {}
        }
    }

    writer
        .write_end_element()
        .map_err(|e| RelaxNgError::new(RelaxNgErrorCode::XmlSyntaxError, e.message))
}
