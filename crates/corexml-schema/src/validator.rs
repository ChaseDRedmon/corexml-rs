//! Streaming single-pass W3C XSD 1.0 instance validator backed by `corexml-core::Utf8XmlReader`.

use std::collections::{HashMap, HashSet};

use corexml_core::{
    ScrubbedString, Utf8XmlReader, Utf8XmlReaderOptions, XmlAttribute, XmlEvent,
    XmlProcessingFailureKind, is_xml_whitespace, parse_xsi_nil,
};
use corexml_dom::{XML_NS_URI, XMLNS_NS_URI};

use crate::datatypes::XsdBuiltInType;
use crate::error::{
    XmlSchemaErrorCode, XmlSchemaSeverity, XmlSchemaValidationDiagnostic, XmlSchemaValidationResult,
};
use crate::model::{
    ComplexTypeDef, ContentModel, ElementDecl, IdPath, IdPathStep, IdentityConstraint,
    IdentityConstraintKind, ParticleKind, ParticleNode, ProcessContents, QNameKey, SimpleTypeDef,
    TypeDef, TypeRef, XSD_NS_URI, XSI_NS_URI, XmlCompiledSchema,
};
use crate::options::XmlSchemaValidationOptions;

impl XmlCompiledSchema {
    /// Validates an XML instance from UTF-8 bytes against this compiled schema.
    ///
    /// Instance-level `xsi:schemaLocation` and `xsi:noNamespaceSchemaLocation` hints are
    /// ignored (no remote or local file fetching ever occurs).
    #[must_use]
    pub fn validate_bytes(
        &self,
        utf8_xml: &[u8],
        options: &XmlSchemaValidationOptions,
    ) -> XmlSchemaValidationResult {
        let mut runner = Validator::new(self, options);
        if utf8_xml.len() > options.max_document_bytes {
            runner.emit_raw(
                XmlSchemaErrorCode::LimitExceeded,
                "XML document exceeds max_document_bytes.",
                0,
                0,
                0,
                "max_document_bytes",
            );
            return runner.finish();
        }
        let reader_opts = Utf8XmlReaderOptions {
            max_depth: options.max_depth,
            max_document_bytes: options.max_document_bytes,
            allow_dtd: false,
            ..options.reader_options
        };
        let mut reader = match Utf8XmlReader::new(utf8_xml, reader_opts) {
            Ok(r) => r,
            Err(err) => {
                let code = if matches!(
                    err.kind,
                    XmlProcessingFailureKind::MaxSizeExceeded
                        | XmlProcessingFailureKind::MaxDepthExceeded
                ) {
                    XmlSchemaErrorCode::LimitExceeded
                } else {
                    XmlSchemaErrorCode::XmlSyntaxError
                };
                runner.emit_raw(code, err.message, err.line, err.column, 0, "xml-syntax");
                return runner.finish();
            }
        };

        runner.run(&mut reader);
        runner.finish()
    }

    /// Validates an XML instance string slice against this compiled schema.
    #[must_use]
    pub fn validate_str(
        &self,
        xml: &str,
        options: &XmlSchemaValidationOptions,
    ) -> XmlSchemaValidationResult {
        self.validate_bytes(xml.as_bytes(), options)
    }
}

enum CursorState {
    Empty,
    Skip,
    Seq {
        items: Vec<ParticleNode>,
        idx: usize,
        cur_count: u64,
        rep: u64,
        min_rep: u64,
        max_rep: Option<u64>,
    },
    Choice {
        items: Vec<ParticleNode>,
        chosen: Option<usize>,
        rep: u64,
        min_rep: u64,
        max_rep: Option<u64>,
    },
    All {
        items: Vec<ParticleNode>,
        counts: Vec<u64>,
    },
    Single {
        particle: ParticleNode,
        count: u64,
    },
}

impl CursorState {
    fn from_particle(p: Option<&ParticleNode>) -> Self {
        let Some(node) = p else {
            return Self::Empty;
        };
        match &node.kind {
            ParticleKind::Sequence(items) => Self::Seq {
                items: items.clone(),
                idx: 0,
                cur_count: 0,
                rep: 0,
                min_rep: node.occurs.min,
                max_rep: node.occurs.max,
            },
            ParticleKind::Choice(items) => Self::Choice {
                items: items.clone(),
                chosen: None,
                rep: 0,
                min_rep: node.occurs.min,
                max_rep: node.occurs.max,
            },
            ParticleKind::All(items) => Self::All {
                counts: vec![0; items.len()],
                items: items.clone(),
            },
            ParticleKind::Element(_) | ParticleKind::Any(_) => Self::Single {
                particle: node.clone(),
                count: 0,
            },
        }
    }
}

struct PendingIdentityMatch {
    constraint_idx: usize,
    selected_depth: usize,
    field_values: Vec<Option<String>>,
    duplicate_field: bool,
    had_nil: bool,
}

struct IdScope {
    constraints: Vec<IdentityConstraint>,
    keys_seen: HashMap<String, HashSet<Vec<String>>>,
    keyrefs_seen: Vec<(QNameKey, Vec<String>)>,
    pending: Vec<PendingIdentityMatch>,
}

struct OpenFrame {
    qname: QNameKey,
    path: String,
    nilled: bool,
    fixed_value: Option<String>,
    simple_type: Option<SimpleTypeDef>,
    disallow_text: bool,
    saw_child_elem: bool,
    text: ScrubbedString,
    cursor: CursorState,
    id_scope: Option<IdScope>,
}

struct Validator<'a> {
    schema: &'a XmlCompiledSchema,
    options: &'a XmlSchemaValidationOptions,
    diagnostics: Vec<XmlSchemaValidationDiagnostic>,
    truncated: bool,
    stack: Vec<OpenFrame>,
    ids: HashSet<String>,
    idrefs: Vec<String>,
    id_count: usize,
}

impl<'a> Validator<'a> {
    fn new(schema: &'a XmlCompiledSchema, options: &'a XmlSchemaValidationOptions) -> Self {
        Self {
            schema,
            options,
            diagnostics: Vec::new(),
            truncated: false,
            stack: Vec::new(),
            ids: HashSet::new(),
            idrefs: Vec::new(),
            id_count: 0,
        }
    }

    fn finish(self) -> XmlSchemaValidationResult {
        XmlSchemaValidationResult {
            diagnostics: self.diagnostics,
            truncated: self.truncated,
        }
    }

    fn emit_raw(
        &mut self,
        code: XmlSchemaErrorCode,
        message: impl Into<String>,
        line: u32,
        column: u32,
        byte_offset: usize,
        rule: &'static str,
    ) {
        if self.diagnostics.len() >= self.options.max_diagnostics {
            self.truncated = true;
            return;
        }
        let path = self
            .stack
            .last()
            .map_or_else(|| "/".to_owned(), |f| f.path.clone());
        self.diagnostics.push(XmlSchemaValidationDiagnostic {
            severity: XmlSchemaSeverity::Error,
            error_code: code,
            message: message.into(),
            line,
            column,
            byte_offset,
            path,
            schema_rule: rule,
        });
    }

    fn emit(
        &mut self,
        reader: &Utf8XmlReader<'_>,
        code: XmlSchemaErrorCode,
        message: impl Into<String>,
        rule: &'static str,
    ) {
        self.emit_raw(
            code,
            message,
            reader.line(),
            reader.column(),
            reader.byte_offset(),
            rule,
        );
    }

    fn run(&mut self, reader: &mut Utf8XmlReader<'_>) {
        loop {
            let ev = match reader.read_event() {
                Ok(Some(e)) => e,
                Ok(None) => break,
                Err(err) => {
                    let code = if matches!(
                        err.kind,
                        XmlProcessingFailureKind::MaxSizeExceeded
                            | XmlProcessingFailureKind::MaxDepthExceeded
                    ) {
                        XmlSchemaErrorCode::LimitExceeded
                    } else {
                        XmlSchemaErrorCode::XmlSyntaxError
                    };
                    self.emit(reader, code, err.message, "xml-syntax");
                    return;
                }
            };

            match ev {
                XmlEvent::StartElement {
                    local_name,
                    namespace_uri,
                    attributes,
                    ..
                } => {
                    let qname = QNameKey::new(namespace_uri.unwrap_or_default(), local_name);
                    self.on_start_element(reader, qname, &attributes);
                }
                XmlEvent::EndElement { .. } => {
                    self.on_end_element(reader);
                }
                XmlEvent::Text(t) | XmlEvent::CData(t) => {
                    self.on_text(reader, t.as_str());
                }
                XmlEvent::XmlDeclaration(_)
                | XmlEvent::Comment(_)
                | XmlEvent::ProcessingInstruction { .. } => {}
            }
        }

        if self.options.validate_id_constraints {
            let unresolved: Vec<String> = self
                .idrefs
                .iter()
                .filter(|r| !self.ids.contains(r.as_str()))
                .cloned()
                .collect();
            for ref_id in unresolved {
                self.emit_raw(
                    XmlSchemaErrorCode::UnresolvedIdRef,
                    format!("xs:IDREF '{ref_id}' does not match any xs:ID in document."),
                    0,
                    0,
                    0,
                    "cvc-id.1",
                );
            }
        }
    }

    fn on_start_element(
        &mut self,
        reader: &Utf8XmlReader<'_>,
        qname: QNameKey,
        attrs: &[XmlAttribute],
    ) {
        let parent_path = self.stack.last().map_or("", |f| f.path.as_str());
        let path = format!("{parent_path}/{}", qname.local_name);

        let (matched_decl, skip_validation) = if self.stack.is_empty() {
            match self.schema.global_elements.get(&qname).copied() {
                Some(idx) => (self.schema.elements.get(idx).cloned(), false),
                None => {
                    self.emit(
                        reader,
                        XmlSchemaErrorCode::UnknownRootElement,
                        format!(
                            "No global element declaration matches '{}'.",
                            qname.display_name()
                        ),
                        "cvc-elt.1",
                    );
                    (None, true)
                }
            }
        } else {
            let mut parent_nilled = false;
            if let Some(parent) = self.stack.last_mut() {
                parent_nilled = parent.nilled;
                parent.saw_child_elem = true;
            }
            if parent_nilled {
                self.emit(
                    reader,
                    XmlSchemaErrorCode::NilViolation,
                    "Nilled element (xsi:nil='true') cannot contain child elements.",
                    "cvc-elt.3.2.1",
                );
            }
            self.match_child_in_parent(reader, &qname)
        };

        if skip_validation {
            self.stack.push(OpenFrame {
                qname,
                path,
                nilled: false,
                fixed_value: None,
                simple_type: None,
                disallow_text: false,
                saw_child_elem: false,
                text: ScrubbedString::new(),
                cursor: CursorState::Skip,
                id_scope: None,
            });
            return;
        }

        let Some(decl) = matched_decl else {
            // Wildcard lax/skip or already reported error.
            let global = self
                .schema
                .global_elements
                .get(&qname)
                .and_then(|&idx| self.schema.elements.get(idx))
                .cloned();
            if let Some(g) = global {
                self.push_declared_frame(reader, qname, path, &g, attrs);
            } else {
                self.stack.push(OpenFrame {
                    qname,
                    path,
                    nilled: false,
                    fixed_value: None,
                    simple_type: None,
                    disallow_text: false,
                    saw_child_elem: false,
                    text: ScrubbedString::new(),
                    cursor: CursorState::Skip,
                    id_scope: None,
                });
            }
            return;
        };

        if decl.is_abstract {
            self.emit(
                reader,
                XmlSchemaErrorCode::AbstractTypeOrElement,
                format!(
                    "Abstract element '{}' cannot appear directly in instance.",
                    qname.display_name()
                ),
                "cvc-elt.2",
            );
        }

        self.push_declared_frame(reader, qname, path, &decl, attrs);
    }

    fn push_declared_frame(
        &mut self,
        reader: &Utf8XmlReader<'_>,
        qname: QNameKey,
        path: String,
        decl: &ElementDecl,
        attrs: &[XmlAttribute],
    ) {
        // Inspect xsi:nil and xsi:type (explicitly ignoring xsi:schemaLocation hints!).
        let mut nilled = false;
        let mut xsi_type_attr: Option<&str> = None;
        for attr in attrs {
            if attr.value.len() > self.options.max_attribute_value_chars {
                self.emit(
                    reader,
                    XmlSchemaErrorCode::LimitExceeded,
                    "Attribute value exceeds max_attribute_value_chars.",
                    "max-attr-chars",
                );
            }
            if attr.namespace_uri.as_deref() == Some(XSI_NS_URI) {
                match attr.local_name.as_str() {
                    "nil" => match parse_xsi_nil(attr.value.as_str()) {
                        Ok(flag) => nilled = flag,
                        Err(_) => self.emit(
                            reader,
                            XmlSchemaErrorCode::NilViolation,
                            "Invalid xsi:nil lexical value.",
                            "cvc-elt.3.1",
                        ),
                    },
                    "type" => xsi_type_attr = Some(attr.value.as_str()),
                    // Untrusted instance schemaLocation hints are ignored fail-closed.
                    "schemaLocation" | "noNamespaceSchemaLocation" => {}
                    _ => {}
                }
            }
        }

        if nilled && !decl.nillable {
            self.emit(
                reader,
                XmlSchemaErrorCode::NilViolation,
                format!(
                    "Element '{}' is not declared nillable.",
                    qname.display_name()
                ),
                "cvc-elt.3.1",
            );
        }
        if nilled && decl.fixed.is_some() {
            self.emit(
                reader,
                XmlSchemaErrorCode::NilViolation,
                "Nilled element cannot have a fixed value constraint.",
                "cvc-elt.3.2.2",
            );
        }

        // Resolve effective type (declared type or validated xsi:type override).
        let effective_type: Option<TypeDef> = if let Some(xsi_raw) = xsi_type_attr {
            self.resolve_xsi_type(reader, xsi_raw, decl)
        } else {
            self.schema.resolve_type(&decl.type_ref).cloned()
        };

        let (simple_type, disallow_text, cursor) = match effective_type {
            Some(TypeDef::Simple(st)) => {
                self.validate_simple_element_attrs(reader, attrs);
                (Some(st), false, CursorState::Empty)
            }
            Some(TypeDef::Complex(ct)) => {
                if ct.is_abstract {
                    self.emit(
                        reader,
                        XmlSchemaErrorCode::AbstractTypeOrElement,
                        "Abstract complex type cannot be instantiated.",
                        "cvc-type.2",
                    );
                }
                self.validate_complex_attrs(reader, &ct, attrs);
                match ct.content {
                    ContentModel::Empty => (None, true, CursorState::Empty),
                    ContentModel::Simple(st) => (Some(st), false, CursorState::Empty),
                    ContentModel::ElementOnly(ref p) => {
                        (None, true, CursorState::from_particle(p.as_ref()))
                    }
                    ContentModel::Mixed(ref p) => {
                        (None, false, CursorState::from_particle(p.as_ref()))
                    }
                }
            }
            None => (None, false, CursorState::Skip),
        };

        let id_scope =
            if self.options.validate_id_constraints && !decl.identity_constraints.is_empty() {
                Some(IdScope {
                    constraints: decl.identity_constraints.clone(),
                    keys_seen: HashMap::new(),
                    keyrefs_seen: Vec::new(),
                    pending: Vec::new(),
                })
            } else {
                None
            };

        // Check identity constraints registered on ancestor frames.
        if self.options.validate_id_constraints {
            self.record_identity_candidates(reader, &qname, nilled, attrs);
        }

        self.stack.push(OpenFrame {
            qname,
            path,
            nilled,
            fixed_value: decl.fixed.clone(),
            simple_type,
            disallow_text,
            saw_child_elem: false,
            text: ScrubbedString::new(),
            cursor,
            id_scope,
        });
    }

    fn resolve_xsi_type(
        &mut self,
        reader: &Utf8XmlReader<'_>,
        raw_qname: &str,
        decl: &ElementDecl,
    ) -> Option<TypeDef> {
        let declared = &decl.type_ref;
        let key = match raw_qname.split_once(':') {
            Some((prefix, local)) => {
                let Some(ns) = reader.lookup_namespace(Some(prefix)) else {
                    self.emit(
                        reader,
                        XmlSchemaErrorCode::InvalidXsiType,
                        "xsi:type uses an unbound namespace prefix.",
                        "cvc-elt.4.2",
                    );
                    return None;
                };
                QNameKey::new(ns, local)
            }
            None => {
                let ns = reader.lookup_namespace(None).unwrap_or("");
                QNameKey::new(ns, raw_qname)
            }
        };

        if key.namespace_uri == XSD_NS_URI {
            if let Some(bt) = XsdBuiltInType::from_local_name(&key.local_name) {
                if let TypeRef::Named(declared_key) = declared
                    && declared_key != &key
                    && declared_key.namespace_uri != XSD_NS_URI
                {
                    self.emit(
                        reader,
                        XmlSchemaErrorCode::InvalidXsiType,
                        format!(
                            "xsi:type '{}' is not derived from declared type '{}'.",
                            key.display_name(),
                            declared_key.display_name()
                        ),
                        "cvc-elt.4.3",
                    );
                    return None;
                }
                return Some(TypeDef::Simple(SimpleTypeDef::Atomic {
                    base: bt,
                    facets: Default::default(),
                }));
            }
            self.emit(
                reader,
                XmlSchemaErrorCode::InvalidXsiType,
                "xsi:type references an unknown built-in XSD type.",
                "cvc-elt.4.2",
            );
            return None;
        }

        let Some(candidate_def) = self.schema.global_types.get(&key).cloned() else {
            self.emit(
                reader,
                XmlSchemaErrorCode::InvalidXsiType,
                format!("xsi:type '{}' is not declared.", key.display_name()),
                "cvc-elt.4.2",
            );
            return None;
        };

        match declared {
            TypeRef::Named(declared_key) => {
                if !self.schema.check_derivation(
                    &key,
                    declared_key,
                    decl.block_extension,
                    decl.block_restriction,
                ) {
                    self.emit(
                        reader,
                        XmlSchemaErrorCode::InvalidXsiType,
                        format!(
                            "xsi:type '{}' is not validly derived from declared type '{}' (or is blocked).",
                            key.display_name(),
                            declared_key.display_name()
                        ),
                        "cvc-elt.4.3",
                    );
                    return None;
                }
            }
            TypeRef::Inline(_) => {
                self.emit(
                    reader,
                    XmlSchemaErrorCode::InvalidXsiType,
                    format!(
                        "xsi:type '{}' cannot substitute an anonymous inline element type.",
                        key.display_name()
                    ),
                    "cvc-elt.4.3",
                );
                return None;
            }
            TypeRef::AnyType => {}
        }
        Some(candidate_def)
    }

    fn validate_simple_element_attrs(
        &mut self,
        reader: &Utf8XmlReader<'_>,
        attrs: &[XmlAttribute],
    ) {
        for attr in attrs {
            let ns = attr.namespace_uri.as_deref().unwrap_or("");
            if ns == XSI_NS_URI || ns == XMLNS_NS_URI || ns == XML_NS_URI {
                continue;
            }
            self.emit(
                reader,
                XmlSchemaErrorCode::UnexpectedAttribute,
                format!(
                    "Unexpected attribute '{}' on simple-typed element.",
                    attr.local_name
                ),
                "cvc-complex-type.3.2.2",
            );
        }
    }

    fn validate_complex_attrs(
        &mut self,
        reader: &Utf8XmlReader<'_>,
        ct: &ComplexTypeDef,
        attrs: &[XmlAttribute],
    ) {
        let mut seen: HashSet<QNameKey> = HashSet::new();
        for attr in attrs {
            let ns = attr.namespace_uri.as_deref().unwrap_or("");
            if ns == XSI_NS_URI || ns == XMLNS_NS_URI {
                continue;
            }
            let key = QNameKey::new(ns, attr.local_name.as_str());
            seen.insert(key.clone());

            if let Some(use_decl) = ct.attributes.iter().find(|a| a.name == key) {
                if use_decl.prohibited {
                    self.emit(
                        reader,
                        XmlSchemaErrorCode::ProhibitedAttribute,
                        format!("Attribute '{}' is prohibited.", key.display_name()),
                        "cvc-complex-type.3.1",
                    );
                    continue;
                }
                match use_decl.simple_type.validate_value(attr.value.as_str()) {
                    Ok(norm) => {
                        if let Some(ref fixed) = use_decl.fixed
                            && &norm != fixed
                        {
                            self.emit(
                                reader,
                                XmlSchemaErrorCode::FixedValueMismatch,
                                format!(
                                    "Attribute '{}' does not match fixed value.",
                                    key.display_name()
                                ),
                                "cvc-attribute.4",
                            );
                        }
                        if self.options.validate_id_constraints {
                            self.record_id_token(reader, &use_decl.simple_type, &norm);
                        }
                    }
                    Err((code, msg)) => {
                        let mapped = if code == XmlSchemaErrorCode::InvalidSimpleValue {
                            XmlSchemaErrorCode::InvalidAttributeValue
                        } else {
                            code
                        };
                        self.emit(reader, mapped, msg, "cvc-attribute.3");
                    }
                }
            } else if ns == XML_NS_URI {
                continue;
            } else if let Some(ref wc) = ct.any_attribute {
                if !wc.constraint.matches(ns) {
                    self.emit(
                        reader,
                        XmlSchemaErrorCode::UnexpectedAttribute,
                        format!(
                            "Attribute '{}' is not permitted by anyAttribute wildcard.",
                            key.display_name()
                        ),
                        "cvc-complex-type.3.2.2",
                    );
                }
            } else {
                self.emit(
                    reader,
                    XmlSchemaErrorCode::UnexpectedAttribute,
                    format!("Unexpected attribute '{}'.", key.display_name()),
                    "cvc-complex-type.3.2.2",
                );
            }
        }

        for use_decl in &ct.attributes {
            if use_decl.required && !seen.contains(&use_decl.name) {
                self.emit(
                    reader,
                    XmlSchemaErrorCode::MissingRequiredAttribute,
                    format!(
                        "Missing required attribute '{}'.",
                        use_decl.name.display_name()
                    ),
                    "cvc-complex-type.4",
                );
            }
        }
    }

    fn record_id_token(&mut self, reader: &Utf8XmlReader<'_>, st: &SimpleTypeDef, norm: &str) {
        let Some(base) = st.built_in_base() else {
            return;
        };
        match base {
            XsdBuiltInType::Id => {
                if self.id_count >= self.options.max_identity_key_count {
                    self.emit(
                        reader,
                        XmlSchemaErrorCode::LimitExceeded,
                        "xs:ID table exceeded max_identity_key_count.",
                        "max-identity-keys",
                    );
                    return;
                }
                if !self.ids.insert(norm.to_owned()) {
                    self.emit(
                        reader,
                        XmlSchemaErrorCode::DuplicateId,
                        format!("Duplicate xs:ID value '{norm}'."),
                        "cvc-id.2",
                    );
                } else {
                    self.id_count = self.id_count.saturating_add(1);
                }
            }
            XsdBuiltInType::IdRef => {
                self.idrefs.push(norm.to_owned());
            }
            XsdBuiltInType::IdRefs => {
                for tok in norm.split(' ') {
                    if !tok.is_empty() {
                        self.idrefs.push(tok.to_owned());
                    }
                }
            }
            _ => {}
        }
    }

    fn match_child_in_parent(
        &mut self,
        reader: &Utf8XmlReader<'_>,
        child: &QNameKey,
    ) -> (Option<ElementDecl>, bool) {
        let mut pending: Vec<(XmlSchemaErrorCode, String, &'static str)> = Vec::new();
        let result = {
            let Some(parent) = self.stack.last_mut() else {
                return (None, true);
            };
            let schema = self.schema;
            match &mut parent.cursor {
                CursorState::Skip => (None, true),
                CursorState::Empty => {
                    pending.push((
                        XmlSchemaErrorCode::UnexpectedElement,
                        format!(
                            "Element '{}' is not allowed inside empty element.",
                            child.display_name()
                        ),
                        "cvc-complex-type.2.4.a",
                    ));
                    (None, true)
                }
                CursorState::Single { particle, count } => {
                    if let Some(decl_opt) = match_particle(schema, particle, child) {
                        if let Some(max) = particle.occurs.max
                            && *count >= max
                        {
                            pending.push((
                                XmlSchemaErrorCode::TooManyElements,
                                format!(
                                    "Element '{}' exceeded maxOccurs ({max}).",
                                    child.display_name()
                                ),
                                "cvc-complex-type.2.4.a",
                            ));
                        }
                        *count = count.saturating_add(1);
                        decl_opt
                    } else {
                        pending.push((
                            XmlSchemaErrorCode::UnexpectedElement,
                            format!("Unexpected element '{}'.", child.display_name()),
                            "cvc-complex-type.2.4.a",
                        ));
                        (None, true)
                    }
                }
                CursorState::Seq {
                    items,
                    idx,
                    cur_count,
                    rep,
                    min_rep: _,
                    max_rep,
                } => loop {
                    let Some(item) = items.get(*idx) else {
                        // Try starting a new repetition of the sequence if allowed.
                        let next_rep = rep.saturating_add(1);
                        if max_rep.is_none_or(|m| next_rep < m)
                            && let Some(first_item) = items.first()
                            && let Some(hit) = match_particle(schema, first_item, child)
                        {
                            *rep = next_rep;
                            *idx = 0;
                            *cur_count = 1;
                            break hit;
                        }
                        pending.push((
                            XmlSchemaErrorCode::UnexpectedElement,
                            format!("Unexpected element '{}'.", child.display_name()),
                            "cvc-complex-type.2.4.a",
                        ));
                        break (None, true);
                    };

                    if let Some(hit) = match_particle(schema, item, child) {
                        if let Some(max) = item.occurs.max
                            && *cur_count >= max
                        {
                            *idx = idx.saturating_add(1);
                            *cur_count = 0;
                            continue;
                        }
                        *cur_count = cur_count.saturating_add(1);
                        break hit;
                    }

                    if *cur_count < item.occurs.min {
                        // Report missing required element before advancing.
                        let expected = describe_particle(schema, item);
                        pending.push((
                            XmlSchemaErrorCode::MissingRequiredElement,
                            format!("Expected '{expected}' before '{}'.", child.display_name()),
                            "cvc-complex-type.2.4.b",
                        ));
                    }
                    *idx = idx.saturating_add(1);
                    *cur_count = 0;
                },
                CursorState::Choice {
                    items,
                    chosen,
                    rep,
                    min_rep: _,
                    max_rep,
                } => {
                    let mut matched = None;
                    for (i, item) in items.iter().enumerate() {
                        if let Some(hit) = match_particle(schema, item, child) {
                            let same_repeatable =
                                *chosen == Some(i) && item.occurs.max.is_none_or(|m| m > 1);
                            if !same_repeatable && chosen.is_some() {
                                let next_rep = rep.saturating_add(1);
                                if let Some(m) = *max_rep
                                    && next_rep >= m
                                {
                                    pending.push((
                                        XmlSchemaErrorCode::TooManyElements,
                                        format!("xs:choice exceeded maxOccurs ({m})."),
                                        "cvc-complex-type.2.4.a",
                                    ));
                                }
                                *rep = next_rep;
                            }
                            *chosen = Some(i);
                            matched = Some(hit);
                            break;
                        }
                    }
                    if let Some(hit) = matched {
                        hit
                    } else {
                        pending.push((
                            XmlSchemaErrorCode::UnexpectedElement,
                            format!(
                                "Element '{}' did not match any xs:choice branch.",
                                child.display_name()
                            ),
                            "cvc-complex-type.2.4.a",
                        ));
                        (None, true)
                    }
                }
                CursorState::All { items, counts } => {
                    let mut matched = None;
                    for (i, item) in items.iter().enumerate() {
                        if let Some(hit) = match_particle(schema, item, child) {
                            if let Some(slot) = counts.get_mut(i) {
                                if let Some(max) = item.occurs.max
                                    && *slot >= max
                                {
                                    pending.push((
                                        XmlSchemaErrorCode::TooManyElements,
                                        format!(
                                            "Element '{}' exceeded maxOccurs ({max}) in xs:all.",
                                            child.display_name()
                                        ),
                                        "cvc-complex-type.2.4.a",
                                    ));
                                }
                                *slot = slot.saturating_add(1);
                            }
                            matched = Some(hit);
                            break;
                        }
                    }
                    if let Some(hit) = matched {
                        hit
                    } else {
                        pending.push((
                            XmlSchemaErrorCode::UnexpectedElement,
                            format!(
                                "Element '{}' is not allowed inside xs:all.",
                                child.display_name()
                            ),
                            "cvc-complex-type.2.4.a",
                        ));
                        (None, true)
                    }
                }
            }
        };
        for (code, msg, rule) in pending {
            self.emit(reader, code, msg, rule);
        }
        result
    }

    fn on_text(&mut self, reader: &Utf8XmlReader<'_>, text: &str) {
        let Some(frame) = self.stack.last_mut() else {
            return;
        };
        if matches!(frame.cursor, CursorState::Skip) {
            return;
        }
        let is_ws = text.bytes().all(is_xml_whitespace);
        if frame.nilled && !text.is_empty() {
            self.emit(
                reader,
                XmlSchemaErrorCode::NilViolation,
                "Nilled element (xsi:nil='true') cannot contain text.",
                "cvc-elt.3.2.1",
            );
            return;
        }
        if frame.disallow_text && !is_ws {
            self.emit(
                reader,
                XmlSchemaErrorCode::ContentNotAllowed,
                "Non-whitespace text content is not allowed in this element.",
                "cvc-complex-type.2.3",
            );
            return;
        }
        if frame.simple_type.is_some() {
            let next_len = frame.text.len().saturating_add(text.len());
            if next_len > self.options.max_element_text_chars {
                self.emit(
                    reader,
                    XmlSchemaErrorCode::LimitExceeded,
                    "Element text exceeded max_element_text_chars.",
                    "max-text-chars",
                );
                return;
            }
            frame.text.push_str(text);
        }
    }

    fn on_end_element(&mut self, reader: &Utf8XmlReader<'_>) {
        let Some(frame) = self.stack.pop() else {
            return;
        };

        // Check unsatisfied minOccurs on closing parent.
        match frame.cursor {
            CursorState::Empty | CursorState::Skip => {}
            CursorState::Single { particle, count } => {
                if !frame.nilled && count < particle.occurs.min {
                    let expected = describe_particle(self.schema, &particle);
                    self.emit_raw(
                        XmlSchemaErrorCode::MissingRequiredElement,
                        format!("Missing required child element '{expected}'."),
                        reader.line(),
                        reader.column(),
                        reader.byte_offset(),
                        "cvc-complex-type.2.4.b",
                    );
                }
            }
            CursorState::Seq {
                items,
                idx,
                cur_count,
                rep,
                min_rep,
                ..
            } => {
                if !frame.nilled && (rep > 0 || min_rep > 0 || idx > 0 || cur_count > 0) {
                    if let Some(cur) = items.get(idx)
                        && cur_count < cur.occurs.min
                    {
                        let expected = describe_particle(self.schema, cur);
                        self.emit_raw(
                            XmlSchemaErrorCode::MissingRequiredElement,
                            format!("Missing required child element '{expected}'."),
                            reader.line(),
                            reader.column(),
                            reader.byte_offset(),
                            "cvc-complex-type.2.4.b",
                        );
                    }
                    for rem in items.get(idx.saturating_add(1)..).unwrap_or(&[]) {
                        if rem.occurs.min > 0 {
                            let expected = describe_particle(self.schema, rem);
                            self.emit_raw(
                                XmlSchemaErrorCode::MissingRequiredElement,
                                format!("Missing required child element '{expected}'."),
                                reader.line(),
                                reader.column(),
                                reader.byte_offset(),
                                "cvc-complex-type.2.4.b",
                            );
                        }
                    }
                }
            }
            CursorState::Choice {
                chosen, min_rep, ..
            } => {
                if !frame.nilled && min_rep > 0 && chosen.is_none() {
                    self.emit_raw(
                        XmlSchemaErrorCode::MissingRequiredElement,
                        "Missing required xs:choice child element.",
                        reader.line(),
                        reader.column(),
                        reader.byte_offset(),
                        "cvc-complex-type.2.4.b",
                    );
                }
            }
            CursorState::All { items, counts } => {
                if !frame.nilled {
                    for (item, &cnt) in items.iter().zip(counts.iter()) {
                        if cnt < item.occurs.min {
                            let expected = describe_particle(self.schema, item);
                            self.emit_raw(
                                XmlSchemaErrorCode::MissingRequiredElement,
                                format!("Missing required child element '{expected}' in xs:all."),
                                reader.line(),
                                reader.column(),
                                reader.byte_offset(),
                                "cvc-complex-type.2.4.b",
                            );
                        }
                    }
                }
            }
        }

        // Validate simple text content and fixed value.
        if !frame.nilled
            && let Some(ref st) = frame.simple_type
        {
            match st.validate_value(frame.text.as_str()) {
                Ok(norm) => {
                    if let Some(ref fixed) = frame.fixed_value
                        && &norm != fixed
                    {
                        self.emit_raw(
                            XmlSchemaErrorCode::FixedValueMismatch,
                            "Element text does not match fixed value constraint.",
                            reader.line(),
                            reader.column(),
                            reader.byte_offset(),
                            "cvc-elt.5.2.2.2",
                        );
                    }
                    if self.options.validate_id_constraints {
                        self.record_id_token(reader, st, &norm);
                    }
                }
                Err((code, msg)) => {
                    self.emit_raw(
                        code,
                        msg,
                        reader.line(),
                        reader.column(),
                        reader.byte_offset(),
                        "cvc-type.3.1.3",
                    );
                }
            }
        }

        let popped_depth = self.stack.len().saturating_add(1);
        let elem_value_opt: Option<String> = if !frame.nilled && !frame.saw_child_elem {
            Some(frame.text.as_str().trim().to_owned())
        } else {
            None
        };

        // Update element-valued fields and finalize pending matches on ancestor identity scopes.
        if self.options.validate_id_constraints {
            self.on_end_identity_element(
                reader,
                popped_depth,
                &frame.qname,
                frame.nilled,
                elem_value_opt.as_deref(),
            );
        }

        // Verify xs:keyref references when leaving an identity-constraint scope, and bubble
        // key/unique tables to parent identity scopes per XSD 1.0 §3.11.4.
        if let Some(scope) = frame.id_scope {
            for (refer, tuple) in scope.keyrefs_seen {
                let target_key = refer.display_name();
                let found = scope
                    .keys_seen
                    .get(&target_key)
                    .is_some_and(|set| set.contains(&tuple));
                if !found {
                    self.emit_raw(
                        XmlSchemaErrorCode::KeyRefConstraintViolation,
                        format!("xs:keyref tuple does not match any key in '{target_key}'."),
                        reader.line(),
                        reader.column(),
                        reader.byte_offset(),
                        "cvc-identity-constraint.4.3",
                    );
                }
            }
            // Bubble keys upward so ancestor xs:keyref can resolve descendant keys if needed.
            if let Some(parent_scope) = self
                .stack
                .iter_mut()
                .rev()
                .find_map(|f| f.id_scope.as_mut())
            {
                for (kname, set) in scope.keys_seen {
                    let target = parent_scope.keys_seen.entry(kname).or_default();
                    for tuple in set {
                        if target.len() < self.options.max_identity_key_count {
                            target.insert(tuple);
                        }
                    }
                }
            }
        }
    }

    fn record_identity_candidates(
        &mut self,
        reader: &Utf8XmlReader<'_>,
        qname: &QNameKey,
        nilled: bool,
        attrs: &[XmlAttribute],
    ) {
        let new_depth = self.stack.len().saturating_add(1);
        let ancestor_qnames: Vec<QNameKey> = self.stack.iter().map(|f| f.qname.clone()).collect();
        let max_keys = self.options.max_identity_key_count;
        let mut pending_errors: Vec<(XmlSchemaErrorCode, &'static str)> = Vec::new();

        for (frame_idx, frame) in self.stack.iter_mut().enumerate() {
            let Some(ref mut scope) = frame.id_scope else {
                continue;
            };
            // Relative element QName path from scope element (`frame_idx`) down to `qname`.
            let mut rel_from_scope: Vec<&QNameKey> = ancestor_qnames
                .get(frame_idx.saturating_add(1)..)
                .unwrap_or(&[])
                .iter()
                .collect();
            rel_from_scope.push(qname);

            // 1. Update attribute fields on already-active pending matches inside this scope.
            for pm in &mut scope.pending {
                if pm.selected_depth >= new_depth {
                    continue;
                }
                let Some(constraint) = scope.constraints.get(pm.constraint_idx) else {
                    continue;
                };
                let mut rel_from_sel: Vec<&QNameKey> = ancestor_qnames
                    .get(pm.selected_depth..)
                    .unwrap_or(&[])
                    .iter()
                    .collect();
                rel_from_sel.push(qname);
                for (f_idx, field) in constraint.fields.iter().enumerate() {
                    let vals = extract_field_attrs_at_path(field, &rel_from_sel, attrs);
                    if vals.len() > 1 {
                        pm.duplicate_field = true;
                    } else if let Some(v) = vals.into_iter().next()
                        && let Some(slot) = pm.field_values.get_mut(f_idx)
                    {
                        if slot.is_some() {
                            pm.duplicate_field = true;
                        } else {
                            *slot = Some(v);
                        }
                    }
                }
            }

            // 2. Check if this newly opened element matches any selector on this scope.
            for (c_idx, constraint) in scope.constraints.iter().enumerate() {
                if !id_path_matches_elements(&constraint.selector, &rel_from_scope) {
                    continue;
                }
                if scope.pending.len() >= max_keys.saturating_mul(2).max(16) {
                    pending_errors.push((
                        XmlSchemaErrorCode::LimitExceeded,
                        "Active identity constraint matches exceeded limit.",
                    ));
                    continue;
                }
                let mut pm = PendingIdentityMatch {
                    constraint_idx: c_idx,
                    selected_depth: new_depth,
                    field_values: vec![None; constraint.fields.len()],
                    duplicate_field: false,
                    had_nil: nilled,
                };
                for (f_idx, field) in constraint.fields.iter().enumerate() {
                    let vals = extract_field_attrs_at_path(field, &[], attrs);
                    if vals.len() > 1 {
                        pm.duplicate_field = true;
                    } else if let Some(v) = vals.into_iter().next()
                        && let Some(slot) = pm.field_values.get_mut(f_idx)
                    {
                        *slot = Some(v);
                    }
                }
                scope.pending.push(pm);
            }
        }

        for (code, msg) in pending_errors {
            self.emit(reader, code, msg, "cvc-identity-constraint");
        }
    }

    fn on_end_identity_element(
        &mut self,
        reader: &Utf8XmlReader<'_>,
        popped_depth: usize,
        qname: &QNameKey,
        nilled: bool,
        elem_value: Option<&str>,
    ) {
        let ancestor_qnames: Vec<QNameKey> = self.stack.iter().map(|f| f.qname.clone()).collect();
        let max_keys = self.options.max_identity_key_count;
        let mut pending_errors: Vec<(XmlSchemaErrorCode, &'static str, &'static str)> = Vec::new();

        for frame in &mut self.stack {
            let Some(ref mut scope) = frame.id_scope else {
                continue;
            };
            // 1. Match element/self fields for all pending matches whose selected element is at
            //    or above `popped_depth`.
            for pm in &mut scope.pending {
                if pm.selected_depth > popped_depth {
                    continue;
                }
                let Some(constraint) = scope.constraints.get(pm.constraint_idx) else {
                    continue;
                };
                let rel_from_sel: Vec<&QNameKey> = if pm.selected_depth == popped_depth {
                    Vec::new()
                } else {
                    let mut v: Vec<&QNameKey> = ancestor_qnames
                        .get(pm.selected_depth..)
                        .unwrap_or(&[])
                        .iter()
                        .collect();
                    v.push(qname);
                    v
                };
                for (f_idx, field) in constraint.fields.iter().enumerate() {
                    if !field_targets_element(field, &rel_from_sel) {
                        continue;
                    }
                    if nilled {
                        pm.had_nil = true;
                        continue;
                    }
                    if let Some(val) = elem_value
                        && let Some(slot) = pm.field_values.get_mut(f_idx)
                    {
                        if slot.is_some() {
                            pm.duplicate_field = true;
                        } else {
                            *slot = Some(val.to_owned());
                        }
                    }
                }
            }

            // 2. Finalize any pending matches whose selected element is now closing.
            let mut still_active = Vec::with_capacity(scope.pending.len());
            for pm in std::mem::take(&mut scope.pending) {
                if pm.selected_depth != popped_depth {
                    still_active.push(pm);
                    continue;
                }
                let Some(constraint) = scope.constraints.get(pm.constraint_idx) else {
                    continue;
                };
                if pm.duplicate_field {
                    let code = match constraint.kind {
                        IdentityConstraintKind::Key => XmlSchemaErrorCode::KeyConstraintViolation,
                        IdentityConstraintKind::Unique => {
                            XmlSchemaErrorCode::UniqueConstraintViolation
                        }
                        IdentityConstraintKind::KeyRef => {
                            XmlSchemaErrorCode::KeyRefConstraintViolation
                        }
                    };
                    pending_errors.push((
                        code,
                        "Identity constraint xs:field matched more than one node.",
                        "cvc-identity-constraint.3",
                    ));
                    continue;
                }
                let mut tuple = Vec::with_capacity(pm.field_values.len());
                let mut missing = pm.had_nil;
                for v in pm.field_values {
                    match v {
                        Some(s) => tuple.push(s),
                        None => missing = true,
                    }
                }
                if missing {
                    if constraint.kind == IdentityConstraintKind::Key {
                        pending_errors.push((
                            XmlSchemaErrorCode::KeyConstraintViolation,
                            "xs:key element is missing a required field value or is nilled.",
                            "cvc-identity-constraint.4.2.1",
                        ));
                    }
                    continue;
                }
                match constraint.kind {
                    IdentityConstraintKind::Unique | IdentityConstraintKind::Key => {
                        let key_name = constraint.name.display_name();
                        let set = scope.keys_seen.entry(key_name).or_default();
                        if set.len() >= max_keys {
                            pending_errors.push((
                                XmlSchemaErrorCode::LimitExceeded,
                                "Identity constraint key table exceeded max_identity_key_count.",
                                "cvc-identity-constraint",
                            ));
                        } else if !set.insert(tuple) {
                            let code = if constraint.kind == IdentityConstraintKind::Key {
                                XmlSchemaErrorCode::KeyConstraintViolation
                            } else {
                                XmlSchemaErrorCode::UniqueConstraintViolation
                            };
                            pending_errors.push((
                                code,
                                "Duplicate identity constraint key tuple encountered.",
                                "cvc-identity-constraint.4.1",
                            ));
                        }
                    }
                    IdentityConstraintKind::KeyRef => {
                        if let Some(ref refer) = constraint.refer {
                            scope.keyrefs_seen.push((refer.clone(), tuple));
                        }
                    }
                }
            }
            scope.pending = still_active;
        }

        for (code, msg, rule) in pending_errors {
            self.emit_raw(
                code,
                msg,
                reader.line(),
                reader.column(),
                reader.byte_offset(),
                rule,
            );
        }
    }
}

fn match_particle(
    schema: &XmlCompiledSchema,
    particle: &ParticleNode,
    child: &QNameKey,
) -> Option<(Option<ElementDecl>, bool)> {
    match &particle.kind {
        ParticleKind::Element(idx) => {
            let decl = schema.elements.get(*idx)?;
            if &decl.name == child {
                return Some((Some(decl.clone()), false));
            }
            if !decl.block_substitution
                && let Some(members) = schema.substitution_members.get(&decl.name)
            {
                for &m_idx in members {
                    if let Some(member) = schema.elements.get(m_idx)
                        && &member.name == child
                    {
                        return Some((Some(member.clone()), false));
                    }
                }
            }
            None
        }
        ParticleKind::Any(wc) => {
            if wc.constraint.matches(&child.namespace_uri) {
                let skip = wc.process_contents == ProcessContents::Skip;
                Some((None, skip))
            } else {
                None
            }
        }
        ParticleKind::Sequence(items) | ParticleKind::Choice(items) | ParticleKind::All(items) => {
            for item in items {
                if let Some(hit) = match_particle(schema, item, child) {
                    return Some(hit);
                }
            }
            None
        }
    }
}

fn describe_particle(schema: &XmlCompiledSchema, particle: &ParticleNode) -> String {
    match &particle.kind {
        ParticleKind::Element(idx) => schema
            .elements
            .get(*idx)
            .map_or_else(|| "<element>".to_owned(), |d| d.name.display_name()),
        ParticleKind::Sequence(_) => "xs:sequence".to_owned(),
        ParticleKind::Choice(_) => "xs:choice".to_owned(),
        ParticleKind::All(_) => "xs:all".to_owned(),
        ParticleKind::Any(_) => "xs:any".to_owned(),
    }
}

fn id_path_matches_elements(path: &IdPath, rel_elems: &[&QNameKey]) -> bool {
    path.branches
        .iter()
        .any(|steps| !ends_in_attribute(steps) && match_elem_steps(steps, rel_elems))
}

fn field_targets_element(path: &IdPath, rel_elems: &[&QNameKey]) -> bool {
    path.branches
        .iter()
        .any(|steps| !ends_in_attribute(steps) && match_elem_steps(steps, rel_elems))
}

fn ends_in_attribute(steps: &[IdPathStep]) -> bool {
    matches!(steps.last(), Some(IdPathStep::Attribute(_)))
}

fn extract_field_attrs_at_path(
    path: &IdPath,
    rel_elems: &[&QNameKey],
    attrs: &[XmlAttribute],
) -> Vec<String> {
    let mut out = Vec::new();
    for steps in &path.branches {
        let Some(IdPathStep::Attribute(attr_spec)) = steps.last() else {
            continue;
        };
        let prefix = steps.get(..steps.len().saturating_sub(1)).unwrap_or(&[]);
        if !match_elem_steps(prefix, rel_elems) {
            continue;
        }
        for attr in attrs {
            let ns = attr.namespace_uri.as_deref().unwrap_or("");
            if ns == XSI_NS_URI || ns == XMLNS_NS_URI {
                continue;
            }
            let matched = match attr_spec {
                Some(q) => attr.local_name == q.local_name && ns == q.namespace_uri,
                None => true,
            };
            if matched {
                out.push(attr.value.as_str().to_owned());
            }
        }
    }
    out
}

fn match_elem_steps(steps: &[IdPathStep], rel_elems: &[&QNameKey]) -> bool {
    let filtered: Vec<&IdPathStep> = steps
        .iter()
        .filter(|s| !matches!(s, IdPathStep::SelfNode))
        .collect();
    match_steps_rec(&filtered, rel_elems)
}

fn match_steps_rec(steps: &[&IdPathStep], elems: &[&QNameKey]) -> bool {
    let Some((first, rest)) = steps.split_first() else {
        return elems.is_empty();
    };
    match first {
        IdPathStep::SelfNode => match_steps_rec(rest, elems),
        IdPathStep::Descendant => {
            for skip in 0..=elems.len() {
                if match_steps_rec(rest, elems.get(skip..).unwrap_or(&[])) {
                    return true;
                }
            }
            false
        }
        IdPathStep::Child(target) => {
            let Some((elem, elem_rest)) = elems.split_first() else {
                return false;
            };
            let ok = match target {
                Some(q) => q.local_name == elem.local_name && q.namespace_uri == elem.namespace_uri,
                None => true,
            };
            ok && match_steps_rec(rest, elem_rest)
        }
        IdPathStep::Attribute(_) => false,
    }
}
