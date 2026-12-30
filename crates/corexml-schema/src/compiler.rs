//! Bounded W3C XSD 1.0 schema compiler over `corexml-dom::XmlDocument`.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use corexml_core::{Utf8XmlReaderOptions, XmlProcessingFailureKind};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};

use crate::datatypes::{XsdBuiltInType, XsdFacets, XsdWhiteSpace};
use crate::error::{XmlSchemaError, XmlSchemaErrorCode};
use crate::model::{
    AttributeUse, ComplexTypeDef, ContentModel, ElementDecl, IdPath, IdPathStep,
    IdentityConstraint, IdentityConstraintKind, Occurs, ParticleKind, ParticleNode,
    ProcessContents, QNameKey, SimpleTypeDef, TypeDef, TypeRef, Wildcard, WildcardConstraint,
    XSD_NS_URI, XmlCompiledSchema,
};
use crate::options::XmlSchemaCompilationOptions;
use crate::regex_xsd::compile_xsd_regex;

/// Mutable collection of XSD 1.0 documents compiled together into an [`XmlCompiledSchema`].
#[derive(Debug, Default)]
pub struct XmlSchemaSet {
    schemas: Vec<(Option<String>, Option<String>, Vec<u8>)>,
}

impl XmlSchemaSet {
    /// Creates an empty [`XmlSchemaSet`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of explicitly registered schema documents.
    #[must_use]
    pub fn len(&self) -> usize {
        self.schemas.len()
    }

    /// Returns `true` when no schema documents have been registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.schemas.is_empty()
    }

    /// Adds a schema document from UTF-8 bytes.
    pub fn add_bytes(
        &mut self,
        target_namespace: Option<&str>,
        schema_location: Option<&str>,
        utf8_xsd: &[u8],
    ) -> &mut Self {
        self.schemas.push((
            target_namespace.map(str::to_owned),
            schema_location.map(str::to_owned),
            utf8_xsd.to_vec(),
        ));
        self
    }

    /// Adds a schema document from a UTF-8 string slice.
    pub fn add_str(
        &mut self,
        target_namespace: Option<&str>,
        schema_location: Option<&str>,
        xsd_xml: &str,
    ) -> &mut Self {
        self.add_bytes(target_namespace, schema_location, xsd_xml.as_bytes())
    }

    /// Compiles all registered schemas into an immutable [`XmlCompiledSchema`].
    pub fn compile(
        &self,
        options: &XmlSchemaCompilationOptions<'_>,
    ) -> Result<XmlCompiledSchema, XmlSchemaError> {
        options.validate()?;
        let mut state = CompilerState::new(options);

        for (target_ns, loc, bytes) in &self.schemas {
            state.load_schema_doc(bytes.as_slice(), target_ns.as_deref(), loc.as_deref(), 0)?;
        }

        state.finalize()
    }
}

impl XmlCompiledSchema {
    /// Convenience method compiling a single XSD 1.0 schema string.
    pub fn compile(
        xsd_xml: &str,
        options: &XmlSchemaCompilationOptions<'_>,
    ) -> Result<Self, XmlSchemaError> {
        let mut set = XmlSchemaSet::new();
        set.add_str(None, None, xsd_xml);
        set.compile(options)
    }

    /// Convenience method compiling a single XSD 1.0 schema from UTF-8 bytes.
    pub fn compile_bytes(
        utf8_xsd: &[u8],
        options: &XmlSchemaCompilationOptions<'_>,
    ) -> Result<Self, XmlSchemaError> {
        let mut set = XmlSchemaSet::new();
        set.add_bytes(None, None, utf8_xsd);
        set.compile(options)
    }
}

#[derive(Debug, Clone)]
struct ParsedSchemaDoc {
    target_ns: String,
    elem_qualified: bool,
    attr_qualified: bool,
    block_default: BlockFlags,
    final_default: FinalFlags,
    doc: Rc<XmlDocument>,
}

#[derive(Debug, Clone, Copy, Default)]
struct BlockFlags {
    extension: bool,
    restriction: bool,
    substitution: bool,
}

#[derive(Debug, Clone, Copy, Default)]
struct FinalFlags {
    extension: bool,
    restriction: bool,
}

#[derive(Debug, Clone)]
struct GlobalEntry {
    doc_idx: usize,
    elem_id: corexml_dom::NodeId,
}

struct CompilerState<'a> {
    options: &'a XmlSchemaCompilationOptions<'a>,
    docs: Vec<ParsedSchemaDoc>,
    seen_includes: HashSet<(String, String)>,
    component_count: usize,
    particle_count: usize,
    raw_global_elements: HashMap<QNameKey, GlobalEntry>,
    raw_global_attrs: HashMap<QNameKey, GlobalEntry>,
    raw_global_types: HashMap<QNameKey, GlobalEntry>,
    raw_groups: HashMap<QNameKey, GlobalEntry>,
    raw_attr_groups: HashMap<QNameKey, GlobalEntry>,
    elements: Vec<ElementDecl>,
    global_elements: HashMap<QNameKey, usize>,
    global_types: HashMap<QNameKey, TypeDef>,
    simple_type_bases: HashMap<QNameKey, QNameKey>,
    simple_type_finals: HashMap<QNameKey, FinalFlags>,
    substitution_members: HashMap<QNameKey, Vec<usize>>,
    seen_identity_names: HashSet<QNameKey>,
    key_and_unique_names: HashSet<QNameKey>,
    pending_keyrefs: Vec<QNameKey>,
}

impl<'a> CompilerState<'a> {
    fn new(options: &'a XmlSchemaCompilationOptions<'a>) -> Self {
        Self {
            options,
            docs: Vec::new(),
            seen_includes: HashSet::new(),
            component_count: 0,
            particle_count: 0,
            raw_global_elements: HashMap::new(),
            raw_global_attrs: HashMap::new(),
            raw_global_types: HashMap::new(),
            raw_groups: HashMap::new(),
            raw_attr_groups: HashMap::new(),
            elements: Vec::new(),
            global_elements: HashMap::new(),
            global_types: HashMap::new(),
            simple_type_bases: HashMap::new(),
            simple_type_finals: HashMap::new(),
            substitution_members: HashMap::new(),
            seen_identity_names: HashSet::new(),
            key_and_unique_names: HashSet::new(),
            pending_keyrefs: Vec::new(),
        }
    }

    fn charge_component(&mut self) -> Result<(), XmlSchemaError> {
        let next = self.component_count.saturating_add(1);
        if next > self.options.eff_max_components() {
            return Err(XmlSchemaError::new(
                XmlSchemaErrorCode::LimitExceeded,
                "XSD schema exceeded max_components.",
            ));
        }
        self.component_count = next;
        Ok(())
    }

    fn charge_particle(&mut self) -> Result<(), XmlSchemaError> {
        let next = self.particle_count.saturating_add(1);
        if next > self.options.eff_max_particles() {
            return Err(XmlSchemaError::new(
                XmlSchemaErrorCode::LimitExceeded,
                "XSD schema exceeded max_particles.",
            ));
        }
        self.particle_count = next;
        Ok(())
    }

    fn load_schema_doc(
        &mut self,
        bytes: &[u8],
        expected_ns: Option<&str>,
        location: Option<&str>,
        include_depth: usize,
    ) -> Result<(), XmlSchemaError> {
        if include_depth > self.options.eff_max_include_depth() {
            return Err(XmlSchemaError::new(
                XmlSchemaErrorCode::LimitExceeded,
                "XSD schema include/import nesting exceeded max_include_depth.",
            ));
        }
        if self.docs.len() >= self.options.eff_max_schema_documents() {
            return Err(XmlSchemaError::new(
                XmlSchemaErrorCode::LimitExceeded,
                "XSD schema set exceeded max_schema_documents.",
            ));
        }
        if bytes.len() > self.options.eff_max_schema_bytes() {
            return Err(XmlSchemaError::new(
                XmlSchemaErrorCode::LimitExceeded,
                "XSD schema document exceeded max_schema_bytes.",
            ));
        }
        let doc_opts = XmlDocumentOptions {
            reader_options: Utf8XmlReaderOptions {
                max_document_bytes: self.options.eff_max_schema_bytes(),
                allow_dtd: false,
                ..Utf8XmlReaderOptions::default()
            },
            max_document_bytes: self.options.eff_max_schema_bytes(),
            ..XmlDocumentOptions::default()
        };
        let doc = XmlDocument::parse(bytes, doc_opts).map_err(|err| {
            let code = match err.kind {
                XmlProcessingFailureKind::MaxSizeExceeded
                | XmlProcessingFailureKind::MaxDepthExceeded => XmlSchemaErrorCode::LimitExceeded,
                _ => XmlSchemaErrorCode::SchemaCompileError,
            };
            XmlSchemaError::at(code, err.message, err.line, err.column)
        })?;
        if doc.has_processing_instructions() {
            return Err(XmlSchemaError::new(
                XmlSchemaErrorCode::SchemaCompileError,
                "Processing instructions are prohibited inside XSD schema documents.",
            ));
        }

        let root = doc.root();
        if root.local_name() != "schema" || root.namespace_uri() != XSD_NS_URI {
            return Err(XmlSchemaError::new(
                XmlSchemaErrorCode::SchemaCompileError,
                "Expected <xs:schema> root element in W3C XML Schema namespace.",
            ));
        }

        let target_ns = root
            .attribute("targetNamespace", "")
            .or(expected_ns)
            .unwrap_or("")
            .to_owned();
        let elem_qualified = root.attribute("elementFormDefault", "") == Some("qualified");
        let attr_qualified = root.attribute("attributeFormDefault", "") == Some("qualified");
        let block_default = parse_block_flags(root.attribute("blockDefault", ""));
        let final_default = parse_final_flags(root.attribute("finalDefault", ""));

        // Record key to deduplicate include/import cycles.
        if let Some(loc) = location {
            self.seen_includes
                .insert((target_ns.clone(), loc.to_owned()));
        }

        let doc_idx = self.docs.len();
        // Collect include/import/redefine directives before registering globals.
        let mut pending_loads: Vec<(Option<String>, Option<String>, bool)> = Vec::new();
        for child in root.child_elements() {
            if child.namespace_uri() != XSD_NS_URI {
                continue;
            }
            match child.local_name() {
                "redefine" => {
                    return Err(XmlSchemaError::new(
                        XmlSchemaErrorCode::SchemaCompileError,
                        "xs:redefine is permanently prohibited for security.",
                    ));
                }
                "include" => {
                    let loc = child.attribute("schemaLocation", "").ok_or_else(|| {
                        XmlSchemaError::new(
                            XmlSchemaErrorCode::SchemaCompileError,
                            "xs:include requires schemaLocation attribute.",
                        )
                    })?;
                    pending_loads.push((Some(target_ns.clone()), Some(loc.to_owned()), true));
                }
                "import" => {
                    let ns = child.attribute("namespace", "").map(str::to_owned);
                    let loc = child.attribute("schemaLocation", "").map(str::to_owned);
                    if loc.is_some() {
                        pending_loads.push((ns, loc, true));
                    }
                }
                "element" => {
                    if let Some(name) = child.attribute("name", "") {
                        self.charge_component()?;
                        let key = QNameKey::new(target_ns.clone(), name);
                        if self.raw_global_elements.contains_key(&key) {
                            return Err(XmlSchemaError::new(
                                XmlSchemaErrorCode::SchemaCompileError,
                                format!("Duplicate global xs:element '{}'.", key.display_name()),
                            ));
                        }
                        self.raw_global_elements.insert(
                            key,
                            GlobalEntry {
                                doc_idx,
                                elem_id: child.node_id(),
                            },
                        );
                    }
                }
                "attribute" => {
                    if let Some(name) = child.attribute("name", "") {
                        self.charge_component()?;
                        let key = QNameKey::new(target_ns.clone(), name);
                        if self.raw_global_attrs.contains_key(&key) {
                            return Err(XmlSchemaError::new(
                                XmlSchemaErrorCode::SchemaCompileError,
                                format!("Duplicate global xs:attribute '{}'.", key.display_name()),
                            ));
                        }
                        self.raw_global_attrs.insert(
                            key,
                            GlobalEntry {
                                doc_idx,
                                elem_id: child.node_id(),
                            },
                        );
                    }
                }
                "simpleType" | "complexType" => {
                    if let Some(name) = child.attribute("name", "") {
                        self.charge_component()?;
                        let key = QNameKey::new(target_ns.clone(), name);
                        if self.raw_global_types.contains_key(&key) {
                            return Err(XmlSchemaError::new(
                                XmlSchemaErrorCode::SchemaCompileError,
                                format!("Duplicate global XSD type '{}'.", key.display_name()),
                            ));
                        }
                        self.raw_global_types.insert(
                            key,
                            GlobalEntry {
                                doc_idx,
                                elem_id: child.node_id(),
                            },
                        );
                    }
                }
                "group" => {
                    if let Some(name) = child.attribute("name", "") {
                        self.charge_component()?;
                        let key = QNameKey::new(target_ns.clone(), name);
                        self.raw_groups.insert(
                            key,
                            GlobalEntry {
                                doc_idx,
                                elem_id: child.node_id(),
                            },
                        );
                    }
                }
                "attributeGroup" => {
                    if let Some(name) = child.attribute("name", "") {
                        self.charge_component()?;
                        let key = QNameKey::new(target_ns.clone(), name);
                        self.raw_attr_groups.insert(
                            key,
                            GlobalEntry {
                                doc_idx,
                                elem_id: child.node_id(),
                            },
                        );
                    }
                }
                _ => {}
            }
        }

        self.docs.push(ParsedSchemaDoc {
            target_ns,
            elem_qualified,
            attr_qualified,
            block_default,
            final_default,
            doc: Rc::new(doc),
        });

        for (ns, loc, required) in pending_loads {
            let key = (
                ns.clone().unwrap_or_default(),
                loc.clone().unwrap_or_default(),
            );
            if self.seen_includes.contains(&key) {
                continue;
            }
            self.seen_includes.insert(key);
            let resolved = self
                .options
                .resolver
                .and_then(|r| r.resolve_schema(ns.as_deref(), loc.as_deref()));
            match resolved {
                Some(buf) => {
                    self.load_schema_doc(
                        buf.as_slice(),
                        ns.as_deref(),
                        loc.as_deref(),
                        include_depth.saturating_add(1),
                    )?;
                }
                None if required => {
                    return Err(XmlSchemaError::new(
                        XmlSchemaErrorCode::SchemaCompileError,
                        "Unresolved xs:include or xs:import schemaLocation.",
                    ));
                }
                None => {}
            }
        }
        Ok(())
    }

    fn finalize(mut self) -> Result<XmlCompiledSchema, XmlSchemaError> {
        let type_entries: Vec<(QNameKey, GlobalEntry)> = self
            .raw_global_types
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (key, entry) in &type_entries {
            let pdoc = self.get_doc(entry.doc_idx)?.clone();
            if let Some(el) = pdoc.doc.element(entry.elem_id)
                && el.local_name() == "simpleType"
            {
                let ff = el
                    .attribute("final", "")
                    .map(|v| parse_final_flags(Some(v)))
                    .unwrap_or(pdoc.final_default);
                let base_q = if let Some(r_el) = el.first_child_element("restriction", XSD_NS_URI)
                    && let Some(b_attr) = r_el.attribute("base", "")
                {
                    Some(self.resolve_qname(r_el, b_attr)?)
                } else {
                    None
                };
                self.simple_type_finals.insert(key.clone(), ff);
                if let Some(bq) = base_q {
                    self.simple_type_bases.insert(key.clone(), bq);
                }
            }
        }
        for (key, entry) in type_entries {
            let mut active = HashSet::new();
            let def = self.compile_type_entry(&entry, 0, &mut active)?;
            self.global_types.insert(key, def);
        }

        // Enforce `final` constraints on derived global complex and simple types.
        for (key, td) in &self.global_types {
            match td {
                TypeDef::Complex(ct) => {
                    if let Some(ref bq) = ct.base
                        && let Some(TypeDef::Complex(bct)) = self.global_types.get(bq)
                    {
                        if ct.derived_by_extension && bct.final_extension {
                            return Err(XmlSchemaError::new(
                                XmlSchemaErrorCode::SchemaCompileError,
                                format!(
                                    "Type '{}' cannot extend final base type '{}'.",
                                    key.display_name(),
                                    bq.display_name()
                                ),
                            ));
                        }
                        if !ct.derived_by_extension && bct.final_restriction {
                            return Err(XmlSchemaError::new(
                                XmlSchemaErrorCode::SchemaCompileError,
                                format!(
                                    "Type '{}' cannot restrict final base type '{}'.",
                                    key.display_name(),
                                    bq.display_name()
                                ),
                            ));
                        }
                    }
                }
                TypeDef::Simple(_) => {
                    if let Some(bq) = self.simple_type_bases.get(key)
                        && let Some(ff) = self.simple_type_finals.get(bq)
                        && ff.restriction
                    {
                        return Err(XmlSchemaError::new(
                            XmlSchemaErrorCode::SchemaCompileError,
                            format!(
                                "Simple type '{}' cannot restrict final base type '{}'.",
                                key.display_name(),
                                bq.display_name()
                            ),
                        ));
                    }
                }
            }
        }

        let elem_entries: Vec<(QNameKey, GlobalEntry)> = self
            .raw_global_elements
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (key, entry) in elem_entries {
            let mut active = HashSet::new();
            let decl = self.compile_element_entry(&entry, true, 0, &mut active)?;
            let idx = self.elements.len();
            self.elements.push(decl);
            self.global_elements.insert(key, idx);
        }

        // Validate substitutionGroup targets, detect cycles, and build transitive closure
        // respecting `block="substitution"` / `#all`.
        let mut direct_subs: Vec<(usize, QNameKey)> = Vec::new();
        for (&idx, decl) in self
            .global_elements
            .values()
            .filter_map(|idx| self.elements.get(*idx).map(|d| (idx, d)))
        {
            if let Some(ref head) = decl.substitution_group {
                if !self.global_elements.contains_key(head) {
                    return Err(XmlSchemaError::new(
                        XmlSchemaErrorCode::SchemaCompileError,
                        format!(
                            "substitutionGroup head '{}' is not declared.",
                            head.display_name()
                        ),
                    ));
                }
                direct_subs.push((idx, head.clone()));
            }
        }
        for (member_idx, first_head) in direct_subs {
            let mut visited = HashSet::new();
            if let Some(mdecl) = self.elements.get(member_idx) {
                visited.insert(mdecl.name.clone());
            }
            let mut cur_head = first_head;
            for _ in 0..64 {
                if !visited.insert(cur_head.clone()) {
                    return Err(XmlSchemaError::new(
                        XmlSchemaErrorCode::SchemaCompileError,
                        "Cyclic substitutionGroup chain detected.",
                    ));
                }
                let Some(&head_idx) = self.global_elements.get(&cur_head) else {
                    break;
                };
                let Some(head_decl) = self.elements.get(head_idx) else {
                    break;
                };
                if !head_decl.block_substitution {
                    let list = self
                        .substitution_members
                        .entry(cur_head.clone())
                        .or_default();
                    if !list.contains(&member_idx) {
                        list.push(member_idx);
                    }
                } else {
                    break;
                }
                match head_decl.substitution_group {
                    Some(ref next_head) => cur_head = next_head.clone(),
                    None => break,
                }
            }
        }

        // Verify all xs:keyref/@refer targets point to a declared xs:key or xs:unique.
        for refer in &self.pending_keyrefs {
            if !self.key_and_unique_names.contains(refer) {
                return Err(XmlSchemaError::new(
                    XmlSchemaErrorCode::SchemaCompileError,
                    format!(
                        "xs:keyref references unknown xs:key or xs:unique '{}'.",
                        refer.display_name()
                    ),
                ));
            }
        }

        // Enforce UPA across all complex types (global and inline) when requested.
        if self.options.eff_enforce_upa() {
            for td in self.global_types.values() {
                self.check_type_upa(td)?;
            }
            for elem in &self.elements {
                if let TypeRef::Inline(td) = &elem.type_ref {
                    self.check_type_upa(td)?;
                }
            }
        }

        Ok(XmlCompiledSchema {
            elements: self.elements,
            global_elements: self.global_elements,
            global_types: self.global_types,
            simple_type_bases: self.simple_type_bases,
            substitution_members: self.substitution_members,
        })
    }

    fn enter_depth(&self, depth: usize) -> Result<(), XmlSchemaError> {
        if depth > self.options.eff_max_compilation_depth() {
            return Err(XmlSchemaError::new(
                XmlSchemaErrorCode::LimitExceeded,
                "XSD compilation recursion exceeded max_compilation_depth.",
            ));
        }
        Ok(())
    }

    fn get_doc(&self, doc_idx: usize) -> Result<&ParsedSchemaDoc, XmlSchemaError> {
        self.docs.get(doc_idx).ok_or_else(|| {
            XmlSchemaError::new(
                XmlSchemaErrorCode::SchemaCompileError,
                "Internal XSD document index missing.",
            )
        })
    }

    fn resolve_qname(
        &self,
        elem: XmlElementView<'_>,
        raw: &str,
    ) -> Result<QNameKey, XmlSchemaError> {
        match raw.split_once(':') {
            Some((prefix, local)) => {
                let ns = elem
                    .in_scope_namespaces()
                    .into_iter()
                    .find(|(p, _)| *p == prefix)
                    .map(|(_, u)| u)
                    .ok_or_else(|| {
                        XmlSchemaError::new(
                            XmlSchemaErrorCode::SchemaCompileError,
                            "Unbound namespace prefix in XSD QName attribute.",
                        )
                    })?;
                Ok(QNameKey::new(ns, local))
            }
            None => {
                let default_ns = elem
                    .in_scope_namespaces()
                    .into_iter()
                    .find(|(p, _)| p.is_empty())
                    .map_or("", |(_, u)| u);
                Ok(QNameKey::new(default_ns, raw))
            }
        }
    }

    fn compile_type_entry(
        &mut self,
        entry: &GlobalEntry,
        depth: usize,
        active: &mut HashSet<QNameKey>,
    ) -> Result<TypeDef, XmlSchemaError> {
        self.enter_depth(depth)?;
        let pdoc = self.get_doc(entry.doc_idx)?.clone();
        let elem = pdoc.doc.element(entry.elem_id).ok_or_else(|| {
            XmlSchemaError::new(
                XmlSchemaErrorCode::SchemaCompileError,
                "XSD type node missing.",
            )
        })?;
        match elem.local_name() {
            "simpleType" => Ok(TypeDef::Simple(self.compile_simple_type(
                entry.doc_idx,
                elem,
                depth.saturating_add(1),
                active,
            )?)),
            "complexType" => Ok(TypeDef::Complex(self.compile_complex_type(
                entry.doc_idx,
                elem,
                depth.saturating_add(1),
                active,
            )?)),
            _ => Err(XmlSchemaError::new(
                XmlSchemaErrorCode::SchemaCompileError,
                "Unexpected XSD type definition element.",
            )),
        }
    }

    fn compile_named_simple_type(
        &mut self,
        key: &QNameKey,
        depth: usize,
        active: &mut HashSet<QNameKey>,
    ) -> Result<SimpleTypeDef, XmlSchemaError> {
        self.enter_depth(depth)?;
        if key.namespace_uri == XSD_NS_URI {
            let base = XsdBuiltInType::from_local_name(&key.local_name).ok_or_else(|| {
                XmlSchemaError::new(
                    XmlSchemaErrorCode::SchemaCompileError,
                    "Unknown built-in XSD simple type.",
                )
            })?;
            return Ok(SimpleTypeDef::Atomic {
                base,
                facets: XsdFacets::default(),
            });
        }
        if !active.insert(key.clone()) {
            return Err(XmlSchemaError::new(
                XmlSchemaErrorCode::SchemaCompileError,
                "Cyclic XSD simpleType derivation detected.",
            ));
        }
        let entry = self.raw_global_types.get(key).cloned().ok_or_else(|| {
            XmlSchemaError::new(
                XmlSchemaErrorCode::SchemaCompileError,
                "Referenced XSD simpleType not found.",
            )
        })?;
        let def = self.compile_type_entry(&entry, depth.saturating_add(1), active)?;
        active.remove(key);
        match def {
            TypeDef::Simple(st) => Ok(st),
            TypeDef::Complex(_) => Err(XmlSchemaError::new(
                XmlSchemaErrorCode::SchemaCompileError,
                "Expected XSD simpleType, found complexType.",
            )),
        }
    }

    fn compile_simple_type(
        &mut self,
        _doc_idx: usize,
        elem: XmlElementView<'_>,
        depth: usize,
        active: &mut HashSet<QNameKey>,
    ) -> Result<SimpleTypeDef, XmlSchemaError> {
        self.enter_depth(depth)?;
        let Some(child) = elem
            .child_elements()
            .find(|c| c.namespace_uri() == XSD_NS_URI && c.local_name() != "annotation")
        else {
            return Ok(SimpleTypeDef::any_simple());
        };
        match child.local_name() {
            "restriction" => {
                let mut base_type = if let Some(base_attr) = child.attribute("base", "") {
                    let base_q = self.resolve_qname(child, base_attr)?;
                    self.compile_named_simple_type(&base_q, depth.saturating_add(1), active)?
                } else if let Some(inline) = child
                    .child_elements()
                    .find(|c| c.namespace_uri() == XSD_NS_URI && c.local_name() == "simpleType")
                {
                    self.compile_simple_type(_doc_idx, inline, depth.saturating_add(1), active)?
                } else {
                    SimpleTypeDef::any_simple()
                };
                let step_facets = self.parse_facets(child)?;
                merge_facets(&mut base_type, step_facets);
                Ok(base_type)
            }
            "list" => {
                let item = if let Some(item_attr) = child.attribute("itemType", "") {
                    let q = self.resolve_qname(child, item_attr)?;
                    self.compile_named_simple_type(&q, depth.saturating_add(1), active)?
                } else if let Some(inline) = child
                    .child_elements()
                    .find(|c| c.namespace_uri() == XSD_NS_URI && c.local_name() == "simpleType")
                {
                    self.compile_simple_type(_doc_idx, inline, depth.saturating_add(1), active)?
                } else {
                    return Err(XmlSchemaError::new(
                        XmlSchemaErrorCode::SchemaCompileError,
                        "xs:list requires itemType or inline simpleType.",
                    ));
                };
                Ok(SimpleTypeDef::List {
                    item: Box::new(item),
                    facets: XsdFacets::default(),
                })
            }
            "union" => {
                let mut members = Vec::new();
                if let Some(member_types) = child.attribute("memberTypes", "") {
                    for tok in member_types.split([' ', '\t', '\r', '\n']) {
                        if !tok.is_empty() {
                            let q = self.resolve_qname(child, tok)?;
                            members.push(self.compile_named_simple_type(
                                &q,
                                depth.saturating_add(1),
                                active,
                            )?);
                        }
                    }
                }
                for inline in child
                    .child_elements()
                    .filter(|c| c.namespace_uri() == XSD_NS_URI && c.local_name() == "simpleType")
                {
                    members.push(self.compile_simple_type(
                        _doc_idx,
                        inline,
                        depth.saturating_add(1),
                        active,
                    )?);
                }
                Ok(SimpleTypeDef::Union {
                    members,
                    facets: XsdFacets::default(),
                })
            }
            _ => Err(XmlSchemaError::new(
                XmlSchemaErrorCode::SchemaCompileError,
                "Unsupported xs:simpleType derivation element.",
            )),
        }
    }

    fn parse_facets(&self, restriction: XmlElementView<'_>) -> Result<XsdFacets, XmlSchemaError> {
        let mut facets = XsdFacets::default();
        let mut patterns = Vec::new();
        for child in restriction.child_elements() {
            if child.namespace_uri() != XSD_NS_URI {
                continue;
            }
            let val = child.attribute("value", "");
            match child.local_name() {
                "whiteSpace" => {
                    facets.white_space = match val {
                        Some("preserve") => Some(XsdWhiteSpace::Preserve),
                        Some("replace") => Some(XsdWhiteSpace::Replace),
                        Some("collapse") => Some(XsdWhiteSpace::Collapse),
                        _ => None,
                    };
                }
                "length" => facets.length = parse_opt_usize(val)?,
                "minLength" => facets.min_length = parse_opt_usize(val)?,
                "maxLength" => facets.max_length = parse_opt_usize(val)?,
                "totalDigits" => facets.total_digits = parse_opt_usize(val)?,
                "fractionDigits" => facets.fraction_digits = parse_opt_usize(val)?,
                "minInclusive" => facets.min_inclusive = val.map(str::to_owned),
                "maxInclusive" => facets.max_inclusive = val.map(str::to_owned),
                "minExclusive" => facets.min_exclusive = val.map(str::to_owned),
                "maxExclusive" => facets.max_exclusive = val.map(str::to_owned),
                "enumeration" => {
                    if let Some(v) = val {
                        facets.enumerations.push(v.to_owned());
                    }
                }
                "pattern" => {
                    if let Some(v) = val {
                        let re = compile_xsd_regex(
                            v,
                            self.options.eff_max_pattern_length(),
                            self.options.eff_max_quantifier_bound(),
                        )?;
                        patterns.push(re);
                    }
                }
                _ => {}
            }
        }
        if !patterns.is_empty() {
            facets.pattern_groups.push(patterns);
        }
        Ok(facets)
    }

    fn compile_complex_type(
        &mut self,
        doc_idx: usize,
        elem: XmlElementView<'_>,
        depth: usize,
        active: &mut HashSet<QNameKey>,
    ) -> Result<ComplexTypeDef, XmlSchemaError> {
        self.enter_depth(depth)?;
        let (doc_block_default, doc_final_default) = {
            let pdoc = self.get_doc(doc_idx)?;
            (pdoc.block_default, pdoc.final_default)
        };
        let is_abstract = elem.attribute("abstract", "") == Some("true");
        let is_mixed_attr = elem.attribute("mixed", "") == Some("true");
        let bf = elem
            .attribute("block", "")
            .map(|v| parse_block_flags(Some(v)))
            .unwrap_or(doc_block_default);
        let ff = elem
            .attribute("final", "")
            .map(|v| parse_final_flags(Some(v)))
            .unwrap_or(doc_final_default);
        let mut base = None;
        let mut derived_by_extension = false;
        let mut content = ContentModel::Empty;
        let mut attributes = Vec::new();
        let mut any_attribute = None;

        for child in elem.child_elements() {
            if child.namespace_uri() != XSD_NS_URI {
                continue;
            }
            match child.local_name() {
                "sequence" | "choice" | "all" | "group" | "any" => {
                    let particle =
                        self.compile_particle(doc_idx, child, depth.saturating_add(1), active)?;
                    content = if is_mixed_attr {
                        ContentModel::Mixed(Some(particle))
                    } else {
                        ContentModel::ElementOnly(Some(particle))
                    };
                }
                "attribute" => {
                    attributes.push(self.compile_attribute_use(
                        doc_idx,
                        child,
                        depth.saturating_add(1),
                        active,
                    )?);
                }
                "attributeGroup" => {
                    let (grp_attrs, grp_any) =
                        self.compile_attribute_group_ref(child, depth.saturating_add(1), active)?;
                    attributes.extend(grp_attrs);
                    if grp_any.is_some() {
                        any_attribute = grp_any;
                    }
                }
                "anyAttribute" => {
                    any_attribute = Some(self.parse_wildcard(doc_idx, child)?);
                }
                "simpleContent" => {
                    if let Some(deriv) = child.child_elements().find(|c| {
                        c.namespace_uri() == XSD_NS_URI
                            && matches!(c.local_name(), "extension" | "restriction")
                    }) {
                        derived_by_extension = deriv.local_name() == "extension";
                        let base_q = deriv
                            .attribute("base", "")
                            .map(|b| self.resolve_qname(deriv, b))
                            .transpose()?;
                        if let Some(ref bq) = base_q {
                            base = Some(bq.clone());
                            let st = self.compile_named_simple_type(
                                bq,
                                depth.saturating_add(1),
                                active,
                            )?;
                            let mut simple = st;
                            if deriv.local_name() == "restriction" {
                                let facets = self.parse_facets(deriv)?;
                                merge_facets(&mut simple, facets);
                            }
                            content = ContentModel::Simple(simple);
                        }
                        self.collect_attributes(
                            doc_idx,
                            deriv,
                            depth.saturating_add(1),
                            active,
                            &mut attributes,
                            &mut any_attribute,
                        )?;
                    }
                }
                "complexContent" => {
                    let cc_mixed = child
                        .attribute("mixed", "")
                        .map_or(is_mixed_attr, |v| v == "true");
                    if let Some(deriv) = child.child_elements().find(|c| {
                        c.namespace_uri() == XSD_NS_URI
                            && matches!(c.local_name(), "extension" | "restriction")
                    }) {
                        derived_by_extension = deriv.local_name() == "extension";
                        let mut base_particle = None;
                        if let Some(base_attr) = deriv.attribute("base", "") {
                            let bq = self.resolve_qname(deriv, base_attr)?;
                            base = Some(bq.clone());
                            if deriv.local_name() == "extension"
                                && bq.namespace_uri != XSD_NS_URI
                                && let Some(entry) = self.raw_global_types.get(&bq).cloned()
                                && active.insert(bq.clone())
                            {
                                let bdef = self.compile_type_entry(
                                    &entry,
                                    depth.saturating_add(1),
                                    active,
                                )?;
                                active.remove(&bq);
                                if let TypeDef::Complex(bct) = bdef {
                                    attributes.extend(bct.attributes);
                                    if any_attribute.is_none() {
                                        any_attribute = bct.any_attribute;
                                    }
                                    base_particle = match bct.content {
                                        ContentModel::ElementOnly(p) | ContentModel::Mixed(p) => p,
                                        _ => None,
                                    };
                                }
                            }
                        }
                        let mut own_particle = None;
                        for dchild in deriv.child_elements() {
                            if dchild.namespace_uri() != XSD_NS_URI {
                                continue;
                            }
                            match dchild.local_name() {
                                "sequence" | "choice" | "all" | "group" => {
                                    own_particle = Some(self.compile_particle(
                                        doc_idx,
                                        dchild,
                                        depth.saturating_add(1),
                                        active,
                                    )?);
                                }
                                _ => {}
                            }
                        }
                        self.collect_attributes(
                            doc_idx,
                            deriv,
                            depth.saturating_add(1),
                            active,
                            &mut attributes,
                            &mut any_attribute,
                        )?;
                        let merged = match (base_particle, own_particle) {
                            (Some(b), Some(o)) => Some(ParticleNode {
                                kind: ParticleKind::Sequence(vec![b, o]),
                                occurs: Occurs::default(),
                            }),
                            (Some(b), None) => Some(b),
                            (None, Some(o)) => Some(o),
                            (None, None) => None,
                        };
                        content = if merged.is_none() && !cc_mixed {
                            ContentModel::Empty
                        } else if cc_mixed {
                            ContentModel::Mixed(merged)
                        } else {
                            ContentModel::ElementOnly(merged)
                        };
                    }
                }
                _ => {}
            }
        }

        if matches!(content, ContentModel::Empty) && is_mixed_attr {
            content = ContentModel::Mixed(None);
        }

        Ok(ComplexTypeDef {
            base,
            derived_by_extension,
            is_abstract,
            block_extension: bf.extension,
            block_restriction: bf.restriction,
            final_extension: ff.extension,
            final_restriction: ff.restriction,
            content,
            attributes,
            any_attribute,
        })
    }

    fn collect_attributes(
        &mut self,
        doc_idx: usize,
        parent: XmlElementView<'_>,
        depth: usize,
        active: &mut HashSet<QNameKey>,
        out: &mut Vec<AttributeUse>,
        any_attr: &mut Option<Wildcard>,
    ) -> Result<(), XmlSchemaError> {
        for child in parent.child_elements() {
            if child.namespace_uri() != XSD_NS_URI {
                continue;
            }
            match child.local_name() {
                "attribute" => {
                    out.push(self.compile_attribute_use(
                        doc_idx,
                        child,
                        depth.saturating_add(1),
                        active,
                    )?);
                }
                "attributeGroup" => {
                    let (grp_attrs, grp_any) =
                        self.compile_attribute_group_ref(child, depth.saturating_add(1), active)?;
                    out.extend(grp_attrs);
                    if grp_any.is_some() {
                        *any_attr = grp_any;
                    }
                }
                "anyAttribute" => {
                    *any_attr = Some(self.parse_wildcard(doc_idx, child)?);
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn compile_attribute_group_ref(
        &mut self,
        elem: XmlElementView<'_>,
        depth: usize,
        active: &mut HashSet<QNameKey>,
    ) -> Result<(Vec<AttributeUse>, Option<Wildcard>), XmlSchemaError> {
        self.enter_depth(depth)?;
        let Some(ref_attr) = elem.attribute("ref", "") else {
            return Ok((Vec::new(), None));
        };
        let key = self.resolve_qname(elem, ref_attr)?;
        let entry = self.raw_attr_groups.get(&key).cloned().ok_or_else(|| {
            XmlSchemaError::new(
                XmlSchemaErrorCode::SchemaCompileError,
                "Referenced xs:attributeGroup not found.",
            )
        })?;
        let pdoc = self.get_doc(entry.doc_idx)?.clone();
        let grp_el = pdoc.doc.element(entry.elem_id).ok_or_else(|| {
            XmlSchemaError::new(
                XmlSchemaErrorCode::SchemaCompileError,
                "xs:attributeGroup node missing.",
            )
        })?;
        let mut attrs = Vec::new();
        let mut any_attr = None;
        self.collect_attributes(
            entry.doc_idx,
            grp_el,
            depth.saturating_add(1),
            active,
            &mut attrs,
            &mut any_attr,
        )?;
        Ok((attrs, any_attr))
    }

    fn compile_attribute_use(
        &mut self,
        doc_idx: usize,
        elem: XmlElementView<'_>,
        depth: usize,
        active: &mut HashSet<QNameKey>,
    ) -> Result<AttributeUse, XmlSchemaError> {
        self.enter_depth(depth)?;
        let required = elem.attribute("use", "") == Some("required");
        let prohibited = elem.attribute("use", "") == Some("prohibited");
        let default = elem.attribute("default", "").map(str::to_owned);
        let fixed = elem.attribute("fixed", "").map(str::to_owned);

        if let Some(ref_attr) = elem.attribute("ref", "") {
            let key = self.resolve_qname(elem, ref_attr)?;
            let entry = self.raw_global_attrs.get(&key).cloned().ok_or_else(|| {
                XmlSchemaError::new(
                    XmlSchemaErrorCode::SchemaCompileError,
                    "Referenced global xs:attribute not found.",
                )
            })?;
            let pdoc = self.get_doc(entry.doc_idx)?.clone();
            let target = pdoc.doc.element(entry.elem_id).ok_or_else(|| {
                XmlSchemaError::new(
                    XmlSchemaErrorCode::SchemaCompileError,
                    "Global xs:attribute node missing.",
                )
            })?;
            let st =
                self.resolve_attr_type(entry.doc_idx, target, depth.saturating_add(1), active)?;
            return Ok(AttributeUse {
                name: key,
                required,
                prohibited,
                default: default.or_else(|| target.attribute("default", "").map(str::to_owned)),
                fixed: fixed.or_else(|| target.attribute("fixed", "").map(str::to_owned)),
                simple_type: st,
            });
        }

        let name = elem.attribute("name", "").ok_or_else(|| {
            XmlSchemaError::new(
                XmlSchemaErrorCode::SchemaCompileError,
                "xs:attribute requires name or ref.",
            )
        })?;
        let pdoc = self.get_doc(doc_idx)?;
        let qualified = match elem.attribute("form", "") {
            Some("qualified") => true,
            Some("unqualified") => false,
            _ => pdoc.attr_qualified,
        };
        let ns = if qualified {
            pdoc.target_ns.clone()
        } else {
            String::new()
        };
        let simple_type = self.resolve_attr_type(doc_idx, elem, depth.saturating_add(1), active)?;
        Ok(AttributeUse {
            name: QNameKey::new(ns, name),
            required,
            prohibited,
            default,
            fixed,
            simple_type,
        })
    }

    fn resolve_attr_type(
        &mut self,
        doc_idx: usize,
        elem: XmlElementView<'_>,
        depth: usize,
        active: &mut HashSet<QNameKey>,
    ) -> Result<SimpleTypeDef, XmlSchemaError> {
        if let Some(t_attr) = elem.attribute("type", "") {
            let q = self.resolve_qname(elem, t_attr)?;
            return self.compile_named_simple_type(&q, depth, active);
        }
        if let Some(inline) = elem
            .child_elements()
            .find(|c| c.namespace_uri() == XSD_NS_URI && c.local_name() == "simpleType")
        {
            return self.compile_simple_type(doc_idx, inline, depth, active);
        }
        Ok(SimpleTypeDef::any_simple())
    }

    fn compile_particle(
        &mut self,
        doc_idx: usize,
        elem: XmlElementView<'_>,
        depth: usize,
        active: &mut HashSet<QNameKey>,
    ) -> Result<ParticleNode, XmlSchemaError> {
        self.enter_depth(depth)?;
        self.charge_particle()?;
        let occurs = self.parse_occurs(elem)?;
        let kind = match elem.local_name() {
            "element" => {
                let decl_idx = if let Some(ref_attr) = elem.attribute("ref", "") {
                    let key = self.resolve_qname(elem, ref_attr)?;
                    let entry = self.raw_global_elements.get(&key).cloned().ok_or_else(|| {
                        XmlSchemaError::new(
                            XmlSchemaErrorCode::SchemaCompileError,
                            "Referenced global xs:element not found.",
                        )
                    })?;
                    let decl =
                        self.compile_element_entry(&entry, true, depth.saturating_add(1), active)?;
                    let idx = self.elements.len();
                    self.elements.push(decl);
                    idx
                } else {
                    let decl = self.compile_element_node(
                        doc_idx,
                        elem,
                        false,
                        depth.saturating_add(1),
                        active,
                    )?;
                    let idx = self.elements.len();
                    self.elements.push(decl);
                    idx
                };
                ParticleKind::Element(decl_idx)
            }
            "sequence" => {
                let mut children = Vec::new();
                for c in elem.child_elements() {
                    if c.namespace_uri() == XSD_NS_URI
                        && matches!(
                            c.local_name(),
                            "element" | "sequence" | "choice" | "group" | "any"
                        )
                    {
                        children.push(self.compile_particle(
                            doc_idx,
                            c,
                            depth.saturating_add(1),
                            active,
                        )?);
                    }
                }
                ParticleKind::Sequence(children)
            }
            "choice" => {
                let mut children = Vec::new();
                for c in elem.child_elements() {
                    if c.namespace_uri() == XSD_NS_URI
                        && matches!(
                            c.local_name(),
                            "element" | "sequence" | "choice" | "group" | "any"
                        )
                    {
                        children.push(self.compile_particle(
                            doc_idx,
                            c,
                            depth.saturating_add(1),
                            active,
                        )?);
                    }
                }
                ParticleKind::Choice(children)
            }
            "all" => {
                let mut children = Vec::new();
                for c in elem.child_elements() {
                    if c.namespace_uri() == XSD_NS_URI && c.local_name() == "element" {
                        children.push(self.compile_particle(
                            doc_idx,
                            c,
                            depth.saturating_add(1),
                            active,
                        )?);
                    }
                }
                ParticleKind::All(children)
            }
            "group" => {
                let ref_attr = elem.attribute("ref", "").ok_or_else(|| {
                    XmlSchemaError::new(
                        XmlSchemaErrorCode::SchemaCompileError,
                        "Local xs:group requires ref attribute.",
                    )
                })?;
                let key = self.resolve_qname(elem, ref_attr)?;
                let entry = self.raw_groups.get(&key).cloned().ok_or_else(|| {
                    XmlSchemaError::new(
                        XmlSchemaErrorCode::SchemaCompileError,
                        "Referenced xs:group not found.",
                    )
                })?;
                let pdoc = self.get_doc(entry.doc_idx)?.clone();
                let grp_el = pdoc.doc.element(entry.elem_id).ok_or_else(|| {
                    XmlSchemaError::new(
                        XmlSchemaErrorCode::SchemaCompileError,
                        "xs:group node missing.",
                    )
                })?;
                let inner_el = grp_el
                    .child_elements()
                    .find(|c| {
                        c.namespace_uri() == XSD_NS_URI
                            && matches!(c.local_name(), "sequence" | "choice" | "all")
                    })
                    .ok_or_else(|| {
                        XmlSchemaError::new(
                            XmlSchemaErrorCode::SchemaCompileError,
                            "xs:group must contain sequence, choice, or all.",
                        )
                    })?;
                self.compile_particle(entry.doc_idx, inner_el, depth.saturating_add(1), active)?
                    .kind
            }
            "any" => ParticleKind::Any(self.parse_wildcard(doc_idx, elem)?),
            _ => {
                return Err(XmlSchemaError::new(
                    XmlSchemaErrorCode::SchemaCompileError,
                    "Unsupported XSD content-model particle.",
                ));
            }
        };
        Ok(ParticleNode { kind, occurs })
    }

    fn compile_element_entry(
        &mut self,
        entry: &GlobalEntry,
        is_global: bool,
        depth: usize,
        active: &mut HashSet<QNameKey>,
    ) -> Result<ElementDecl, XmlSchemaError> {
        let pdoc = self.get_doc(entry.doc_idx)?.clone();
        let elem = pdoc.doc.element(entry.elem_id).ok_or_else(|| {
            XmlSchemaError::new(
                XmlSchemaErrorCode::SchemaCompileError,
                "XSD element node missing.",
            )
        })?;
        self.compile_element_node(entry.doc_idx, elem, is_global, depth, active)
    }

    fn compile_element_node(
        &mut self,
        doc_idx: usize,
        elem: XmlElementView<'_>,
        is_global: bool,
        depth: usize,
        active: &mut HashSet<QNameKey>,
    ) -> Result<ElementDecl, XmlSchemaError> {
        self.enter_depth(depth)?;
        let name = elem.attribute("name", "").ok_or_else(|| {
            XmlSchemaError::new(
                XmlSchemaErrorCode::SchemaCompileError,
                "xs:element requires name attribute.",
            )
        })?;
        let pdoc = self.get_doc(doc_idx)?;
        let qualified = if is_global {
            true
        } else {
            match elem.attribute("form", "") {
                Some("qualified") => true,
                Some("unqualified") => false,
                _ => pdoc.elem_qualified,
            }
        };
        let ns = if qualified {
            pdoc.target_ns.clone()
        } else {
            String::new()
        };
        let target_ns = pdoc.target_ns.clone();

        let type_ref = if let Some(t_attr) = elem.attribute("type", "") {
            let q = self.resolve_qname(elem, t_attr)?;
            if q.namespace_uri == XSD_NS_URI {
                if q.local_name == "anyType" {
                    TypeRef::AnyType
                } else {
                    let st = self.compile_named_simple_type(&q, depth.saturating_add(1), active)?;
                    TypeRef::Inline(Box::new(TypeDef::Simple(st)))
                }
            } else {
                TypeRef::Named(q)
            }
        } else if let Some(inline_st) = elem
            .child_elements()
            .find(|c| c.namespace_uri() == XSD_NS_URI && c.local_name() == "simpleType")
        {
            TypeRef::Inline(Box::new(TypeDef::Simple(self.compile_simple_type(
                doc_idx,
                inline_st,
                depth.saturating_add(1),
                active,
            )?)))
        } else if let Some(inline_ct) = elem
            .child_elements()
            .find(|c| c.namespace_uri() == XSD_NS_URI && c.local_name() == "complexType")
        {
            TypeRef::Inline(Box::new(TypeDef::Complex(self.compile_complex_type(
                doc_idx,
                inline_ct,
                depth.saturating_add(1),
                active,
            )?)))
        } else {
            TypeRef::AnyType
        };

        let substitution_group = elem
            .attribute("substitutionGroup", "")
            .map(|sg| self.resolve_qname(elem, sg))
            .transpose()?;

        let mut identity_constraints = Vec::new();
        for child in elem.child_elements() {
            if child.namespace_uri() != XSD_NS_URI {
                continue;
            }
            let kind = match child.local_name() {
                "unique" => IdentityConstraintKind::Unique,
                "key" => IdentityConstraintKind::Key,
                "keyref" => IdentityConstraintKind::KeyRef,
                _ => continue,
            };
            let c_name = child.attribute("name", "").ok_or_else(|| {
                XmlSchemaError::new(
                    XmlSchemaErrorCode::SchemaCompileError,
                    "Identity constraint requires name attribute.",
                )
            })?;
            let refer = child
                .attribute("refer", "")
                .map(|r| self.resolve_qname(child, r))
                .transpose()?;
            let selector_el = child
                .first_child_element("selector", XSD_NS_URI)
                .ok_or_else(|| {
                    XmlSchemaError::new(
                        XmlSchemaErrorCode::SchemaCompileError,
                        "Identity constraint requires xs:selector.",
                    )
                })?;
            let selector = self.parse_id_path(
                selector_el,
                selector_el.attribute("xpath", "").unwrap_or(""),
            )?;
            let mut fields = Vec::new();
            for f_el in child
                .child_elements()
                .filter(|f| f.namespace_uri() == XSD_NS_URI && f.local_name() == "field")
            {
                fields.push(self.parse_id_path(f_el, f_el.attribute("xpath", "").unwrap_or(""))?);
            }
            let c_qname = QNameKey::new(target_ns.clone(), c_name);
            if !self.seen_identity_names.insert(c_qname.clone()) {
                return Err(XmlSchemaError::new(
                    XmlSchemaErrorCode::SchemaCompileError,
                    format!(
                        "Duplicate identity constraint name '{}'.",
                        c_qname.display_name()
                    ),
                ));
            }
            match kind {
                IdentityConstraintKind::Key | IdentityConstraintKind::Unique => {
                    self.key_and_unique_names.insert(c_qname.clone());
                }
                IdentityConstraintKind::KeyRef => {
                    let Some(ref r) = refer else {
                        return Err(XmlSchemaError::new(
                            XmlSchemaErrorCode::SchemaCompileError,
                            "xs:keyref requires a refer attribute.",
                        ));
                    };
                    self.pending_keyrefs.push(r.clone());
                }
            }
            identity_constraints.push(IdentityConstraint {
                kind,
                name: c_qname,
                refer,
                selector,
                fields,
            });
        }

        let doc_block_default = self.get_doc(doc_idx)?.block_default;
        let elem_block = elem
            .attribute("block", "")
            .map(|v| parse_block_flags(Some(v)))
            .unwrap_or(doc_block_default);

        Ok(ElementDecl {
            name: QNameKey::new(ns, name),
            type_ref,
            nillable: elem.attribute("nillable", "") == Some("true"),
            is_abstract: elem.attribute("abstract", "") == Some("true"),
            block_extension: elem_block.extension,
            block_restriction: elem_block.restriction,
            block_substitution: elem_block.substitution,
            fixed: elem.attribute("fixed", "").map(str::to_owned),
            default: elem.attribute("default", "").map(str::to_owned),
            substitution_group,
            identity_constraints,
        })
    }

    fn parse_id_path(&self, elem: XmlElementView<'_>, raw: &str) -> Result<IdPath, XmlSchemaError> {
        let mut branches = Vec::new();
        for branch in raw.split('|') {
            let mut steps = Vec::new();
            let trimmed = branch.trim();
            if trimmed.is_empty() {
                continue;
            }
            let normalized = trimmed.replace("//", "/\0/");
            for part in normalized.split('/') {
                let seg = part.trim();
                if seg.is_empty() || seg == "." {
                    steps.push(IdPathStep::SelfNode);
                } else if seg == "\0" {
                    steps.push(IdPathStep::Descendant);
                } else if let Some(attr) = seg.strip_prefix('@') {
                    if attr == "*" {
                        steps.push(IdPathStep::Attribute(None));
                    } else {
                        let q = match attr.split_once(':') {
                            Some(_) => self.resolve_qname(elem, attr)?,
                            None => QNameKey::new("", attr),
                        };
                        steps.push(IdPathStep::Attribute(Some(q)));
                    }
                } else if seg == "*" {
                    steps.push(IdPathStep::Child(None));
                } else {
                    let q = match seg.split_once(':') {
                        Some(_) => self.resolve_qname(elem, seg)?,
                        None => QNameKey::new("", seg),
                    };
                    steps.push(IdPathStep::Child(Some(q)));
                }
            }
            branches.push(steps);
        }
        Ok(IdPath { branches })
    }

    fn parse_occurs(&self, elem: XmlElementView<'_>) -> Result<Occurs, XmlSchemaError> {
        let bound = self.options.eff_max_quantifier_bound();
        let min = match elem.attribute("minOccurs", "") {
            None => 1,
            Some(s) => s.parse::<u64>().map_err(|_| {
                XmlSchemaError::new(
                    XmlSchemaErrorCode::SchemaCompileError,
                    "Invalid minOccurs value.",
                )
            })?,
        };
        if min > bound {
            return Err(XmlSchemaError::new(
                XmlSchemaErrorCode::LimitExceeded,
                "minOccurs exceeds max_quantifier_bound.",
            ));
        }
        let max = match elem.attribute("maxOccurs", "") {
            None => Some(1),
            Some("unbounded") => None,
            Some(s) => {
                let v = s.parse::<u64>().map_err(|_| {
                    XmlSchemaError::new(
                        XmlSchemaErrorCode::SchemaCompileError,
                        "Invalid maxOccurs value.",
                    )
                })?;
                if v > bound {
                    return Err(XmlSchemaError::new(
                        XmlSchemaErrorCode::LimitExceeded,
                        "maxOccurs exceeds max_quantifier_bound.",
                    ));
                }
                Some(v)
            }
        };
        if let Some(m) = max
            && m < min
        {
            return Err(XmlSchemaError::new(
                XmlSchemaErrorCode::SchemaCompileError,
                "maxOccurs cannot be less than minOccurs.",
            ));
        }
        Ok(Occurs { min, max })
    }

    fn parse_wildcard(
        &self,
        doc_idx: usize,
        elem: XmlElementView<'_>,
    ) -> Result<Wildcard, XmlSchemaError> {
        let target_ns = self.get_doc(doc_idx)?.target_ns.clone();
        let ns_attr = elem.attribute("namespace", "").unwrap_or("##any");
        let constraint = match ns_attr {
            "##any" => WildcardConstraint::Any,
            "##other" => WildcardConstraint::Other(target_ns),
            other => {
                let mut list = Vec::new();
                for tok in other.split([' ', '\t', '\r', '\n']) {
                    match tok {
                        "" => {}
                        "##local" => list.push(String::new()),
                        "##targetNamespace" => list.push(target_ns.clone()),
                        uri => list.push(uri.to_owned()),
                    }
                }
                WildcardConstraint::List(list)
            }
        };
        let process_contents = match elem.attribute("processContents", "") {
            Some("lax") => ProcessContents::Lax,
            Some("skip") => ProcessContents::Skip,
            _ => ProcessContents::Strict,
        };
        Ok(Wildcard {
            constraint,
            process_contents,
        })
    }

    fn check_type_upa(&self, td: &TypeDef) -> Result<(), XmlSchemaError> {
        if let TypeDef::Complex(ct) = td
            && let ContentModel::ElementOnly(Some(ref p)) | ContentModel::Mixed(Some(ref p)) =
                ct.content
        {
            self.check_particle_upa(p)?;
        }
        Ok(())
    }

    fn check_particle_upa(&self, p: &ParticleNode) -> Result<(), XmlSchemaError> {
        match &p.kind {
            ParticleKind::Choice(items) => {
                let mut seen: HashSet<QNameKey> = HashSet::new();
                for item in items {
                    let mut first = HashSet::new();
                    self.collect_first_elements(item, &mut first);
                    for q in first {
                        if !seen.insert(q) {
                            return Err(XmlSchemaError::new(
                                XmlSchemaErrorCode::SchemaCompileError,
                                "Unique Particle Attribution (UPA) violation in xs:choice.",
                            ));
                        }
                    }
                    self.check_particle_upa(item)?;
                }
            }
            ParticleKind::Sequence(items) => {
                for pair in items.windows(2) {
                    if let (Some(a), Some(b)) = (pair.first(), pair.get(1))
                        && a.occurs.min == 0
                    {
                        let mut fa = HashSet::new();
                        let mut fb = HashSet::new();
                        self.collect_first_elements(a, &mut fa);
                        self.collect_first_elements(b, &mut fb);
                        if fa.intersection(&fb).next().is_some() {
                            return Err(XmlSchemaError::new(
                                XmlSchemaErrorCode::SchemaCompileError,
                                "Unique Particle Attribution (UPA) violation in optional xs:sequence.",
                            ));
                        }
                    }
                }
                for item in items {
                    self.check_particle_upa(item)?;
                }
            }
            ParticleKind::All(items) => {
                let mut seen = HashSet::new();
                for item in items {
                    let mut first = HashSet::new();
                    self.collect_first_elements(item, &mut first);
                    for q in first {
                        if !seen.insert(q) {
                            return Err(XmlSchemaError::new(
                                XmlSchemaErrorCode::SchemaCompileError,
                                "Unique Particle Attribution (UPA) violation in xs:all.",
                            ));
                        }
                    }
                }
            }
            ParticleKind::Element(_) | ParticleKind::Any(_) => {}
        }
        Ok(())
    }

    fn collect_first_elements(&self, p: &ParticleNode, out: &mut HashSet<QNameKey>) {
        match &p.kind {
            ParticleKind::Element(idx) => {
                if let Some(decl) = self.elements.get(*idx) {
                    out.insert(decl.name.clone());
                    if let Some(members) = self.substitution_members.get(&decl.name) {
                        for &member_idx in members {
                            if let Some(member_decl) = self.elements.get(member_idx) {
                                out.insert(member_decl.name.clone());
                            }
                        }
                    }
                }
            }
            ParticleKind::Sequence(items) => {
                for item in items {
                    self.collect_first_elements(item, out);
                    if item.occurs.min > 0 {
                        break;
                    }
                }
            }
            ParticleKind::Choice(items) | ParticleKind::All(items) => {
                for item in items {
                    self.collect_first_elements(item, out);
                }
            }
            ParticleKind::Any(_) => {}
        }
    }
}

fn merge_facets(target: &mut SimpleTypeDef, incoming: XsdFacets) {
    let dst = match target {
        SimpleTypeDef::Atomic { facets, .. }
        | SimpleTypeDef::List { facets, .. }
        | SimpleTypeDef::Union { facets, .. } => facets,
    };
    if incoming.white_space.is_some() {
        dst.white_space = incoming.white_space;
    }
    if incoming.length.is_some() {
        dst.length = incoming.length;
    }
    if incoming.min_length.is_some() {
        dst.min_length = incoming.min_length;
    }
    if incoming.max_length.is_some() {
        dst.max_length = incoming.max_length;
    }
    if incoming.total_digits.is_some() {
        dst.total_digits = incoming.total_digits;
    }
    if incoming.fraction_digits.is_some() {
        dst.fraction_digits = incoming.fraction_digits;
    }
    if incoming.min_inclusive.is_some() {
        dst.min_inclusive = incoming.min_inclusive;
    }
    if incoming.max_inclusive.is_some() {
        dst.max_inclusive = incoming.max_inclusive;
    }
    if incoming.min_exclusive.is_some() {
        dst.min_exclusive = incoming.min_exclusive;
    }
    if incoming.max_exclusive.is_some() {
        dst.max_exclusive = incoming.max_exclusive;
    }
    if !incoming.enumerations.is_empty() {
        dst.enumerations = incoming.enumerations;
    }
    dst.pattern_groups.extend(incoming.pattern_groups);
}

fn parse_block_flags(attr: Option<&str>) -> BlockFlags {
    let mut flags = BlockFlags::default();
    let Some(raw) = attr else {
        return flags;
    };
    for tok in raw.split([' ', '\t', '\r', '\n']) {
        match tok {
            "#all" => {
                flags.extension = true;
                flags.restriction = true;
                flags.substitution = true;
            }
            "extension" => flags.extension = true,
            "restriction" => flags.restriction = true,
            "substitution" => flags.substitution = true,
            _ => {}
        }
    }
    flags
}

fn parse_final_flags(attr: Option<&str>) -> FinalFlags {
    let mut flags = FinalFlags::default();
    let Some(raw) = attr else {
        return flags;
    };
    for tok in raw.split([' ', '\t', '\r', '\n']) {
        match tok {
            "#all" => {
                flags.extension = true;
                flags.restriction = true;
            }
            "extension" => flags.extension = true,
            "restriction" => flags.restriction = true,
            _ => {}
        }
    }
    flags
}

fn parse_opt_usize(val: Option<&str>) -> Result<Option<usize>, XmlSchemaError> {
    val.map(|s| {
        s.parse::<usize>().map_err(|_| {
            XmlSchemaError::new(
                XmlSchemaErrorCode::SchemaCompileError,
                "Invalid integer facet value.",
            )
        })
    })
    .transpose()
}
