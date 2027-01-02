//! Bounded, offline-only WSDL 1.1 and WSDL 2.0 parsers with catalog-jailed import/include
//! resolution, cycle detection, fail-closed RPC/Encoded rejection, and `XmlSchemaSet` compilation.

use std::collections::HashSet;

use corexml_catalogs::{CatalogResolutionStatus, CatalogRestrictedResolver};
use corexml_core::{ScrubbedBuf, Utf8XmlReaderOptions, XmlProcessingFailureKind};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};
use corexml_schema::{
    CatalogSchemaResolver, XmlCompiledSchema, XmlSchemaCompilationOptions, XmlSchemaSet,
};

use crate::models::{
    SOAP11_ENCODING_NS, WSDL11_NS, WSDL11_SOAP11_NS, WSDL11_SOAP12_NS, WSDL20_NS, WSDL20_RPC_STYLE,
    WSDL20_SOAP_NS, Wsdl11Binding, Wsdl11BindingFault, Wsdl11BindingOperation, Wsdl11Document,
    Wsdl11FaultRef, Wsdl11HeaderBinding, Wsdl11Import, Wsdl11Message, Wsdl11MessagePart,
    Wsdl11Operation, Wsdl11Port, Wsdl11PortType, Wsdl11Service, Wsdl20Binding, Wsdl20BindingFault,
    Wsdl20BindingOperation, Wsdl20Document, Wsdl20Endpoint, Wsdl20Fault, Wsdl20Import,
    Wsdl20Interface, Wsdl20Operation, Wsdl20Service, WsdlBindingStyle, WsdlBodyUse, WsdlError,
    WsdlFailureKind, WsdlParseOptions, WsdlQName, WsdlSchemaDocument, WsdlSoapVersion,
    XML_SCHEMA_NS,
};

struct ParseBudget<'a> {
    options: &'a WsdlParseOptions<'a>,
    total_bytes: usize,
    documents: usize,
    operations: usize,
    active_stack: HashSet<String>,
    visited: HashSet<String>,
}

impl<'a> ParseBudget<'a> {
    fn new(options: &'a WsdlParseOptions<'a>) -> Self {
        Self {
            options,
            total_bytes: 0,
            documents: 0,
            operations: 0,
            active_stack: HashSet::new(),
            visited: HashSet::new(),
        }
    }

    fn charge_document(&mut self, len: usize) -> Result<(), WsdlError> {
        if len > self.options.max_document_bytes {
            return Err(WsdlError::new(
                WsdlFailureKind::LimitExceeded,
                "CXML_WSDL_LIMIT_DOC_BYTES",
            ));
        }
        self.total_bytes = self.total_bytes.checked_add(len).ok_or_else(|| {
            WsdlError::new(WsdlFailureKind::LimitExceeded, "CXML_WSDL_LIMIT_TOTAL")
        })?;
        if self.total_bytes > self.options.max_total_bytes {
            return Err(WsdlError::new(
                WsdlFailureKind::LimitExceeded,
                "CXML_WSDL_LIMIT_TOTAL",
            ));
        }
        self.documents = self.documents.saturating_add(1);
        if self.documents > self.options.max_documents {
            return Err(WsdlError::new(
                WsdlFailureKind::LimitExceeded,
                "CXML_WSDL_LIMIT_DOC_COUNT",
            ));
        }
        Ok(())
    }

    fn charge_operation(&mut self) -> Result<(), WsdlError> {
        self.operations = self.operations.saturating_add(1);
        if self.operations > self.options.max_operations {
            return Err(WsdlError::new(
                WsdlFailureKind::LimitExceeded,
                "CXML_WSDL_LIMIT_OPERATIONS",
            ));
        }
        Ok(())
    }

    fn resolve_external(
        &self,
        location: &str,
        source_uri: Option<&str>,
    ) -> Result<(String, ScrubbedBuf), WsdlError> {
        let Some(resolver) = self.options.resolver else {
            return Err(WsdlError::new(
                WsdlFailureKind::ExternalResolutionFailed,
                "CXML_WSDL_NO_CATALOG",
            ));
        };
        if let Ok((CatalogResolutionStatus::Resolved, _, Some(buf))) =
            resolver.resolve_uri_or_system_bytes(location)
        {
            return Ok((location.to_owned(), buf));
        }
        if let Ok(buf) = resolver.resolve_resource(location) {
            return Ok((location.to_owned(), buf));
        }
        if let Some(rel) = resolve_relative_uri(source_uri, location) {
            if let Ok((CatalogResolutionStatus::Resolved, _, Some(buf))) =
                resolver.resolve_uri_or_system_bytes(&rel)
            {
                return Ok((rel, buf));
            }
            if let Ok(buf) = resolver.resolve_resource(&rel) {
                return Ok((rel, buf));
            }
        }
        Err(WsdlError::new(
            WsdlFailureKind::ExternalResolutionFailed,
            "CXML_WSDL_IMPORT_FAILED",
        ))
    }
}

/// Parses a WSDL 1.1 document from UTF-8 bytes under offline-only catalog confinement.
pub fn parse_wsdl11(
    utf8_wsdl: &[u8],
    options: &WsdlParseOptions<'_>,
    document_uri: Option<&str>,
) -> Result<Wsdl11Document, WsdlError> {
    options.validate()?;
    let mut budget = ParseBudget::new(options);
    let mut imports = Vec::new();
    let mut schemas = Vec::new();
    let mut messages = Vec::new();
    let mut port_types = Vec::new();
    let mut bindings = Vec::new();
    let mut services = Vec::new();
    let mut root_name = None;
    let mut root_tns = String::new();

    if let Some(uri) = document_uri {
        budget.active_stack.insert(uri.to_owned());
        budget.visited.insert(uri.to_owned());
    }
    parse_wsdl11_into(
        utf8_wsdl,
        document_uri,
        0,
        &mut budget,
        &mut root_name,
        &mut root_tns,
        &mut imports,
        &mut schemas,
        &mut messages,
        &mut port_types,
        &mut bindings,
        &mut services,
    )?;
    let compiled_schema = compile_collected_schemas(&schemas, options)?;
    Ok(Wsdl11Document {
        name: root_name,
        target_namespace: root_tns,
        document_uri: document_uri.map(str::to_owned),
        imports,
        schemas,
        compiled_schema,
        messages,
        port_types,
        bindings,
        services,
    })
}

/// Loads and parses a WSDL 1.1 document directly from a confined [`CatalogRestrictedResolver`].
pub fn parse_wsdl11_from_catalog(
    wsdl_uri: &str,
    resolver: &CatalogRestrictedResolver,
    options: &WsdlParseOptions<'_>,
) -> Result<Wsdl11Document, WsdlError> {
    let bytes = load_root_from_catalog(wsdl_uri, resolver)?;
    let mut opts = options.clone();
    opts.resolver = Some(resolver);
    parse_wsdl11(bytes.as_slice(), &opts, Some(wsdl_uri))
}

/// Parses a WSDL 2.0 document from UTF-8 bytes under offline-only catalog confinement.
pub fn parse_wsdl20(
    utf8_wsdl: &[u8],
    options: &WsdlParseOptions<'_>,
    document_uri: Option<&str>,
) -> Result<Wsdl20Document, WsdlError> {
    options.validate()?;
    let mut budget = ParseBudget::new(options);
    let mut imports = Vec::new();
    let mut includes = Vec::new();
    let mut schemas = Vec::new();
    let mut interfaces = Vec::new();
    let mut bindings = Vec::new();
    let mut services = Vec::new();
    let mut root_tns = String::new();

    if let Some(uri) = document_uri {
        budget.active_stack.insert(uri.to_owned());
        budget.visited.insert(uri.to_owned());
    }
    parse_wsdl20_into(
        utf8_wsdl,
        document_uri,
        0,
        &mut budget,
        &mut root_tns,
        &mut imports,
        &mut includes,
        &mut schemas,
        &mut interfaces,
        &mut bindings,
        &mut services,
    )?;
    let compiled_schema = compile_collected_schemas(&schemas, options)?;
    Ok(Wsdl20Document {
        target_namespace: root_tns,
        document_uri: document_uri.map(str::to_owned),
        imports,
        includes,
        schemas,
        compiled_schema,
        interfaces,
        bindings,
        services,
    })
}

/// Loads and parses a WSDL 2.0 document directly from a confined [`CatalogRestrictedResolver`].
pub fn parse_wsdl20_from_catalog(
    wsdl_uri: &str,
    resolver: &CatalogRestrictedResolver,
    options: &WsdlParseOptions<'_>,
) -> Result<Wsdl20Document, WsdlError> {
    let bytes = load_root_from_catalog(wsdl_uri, resolver)?;
    let mut opts = options.clone();
    opts.resolver = Some(resolver);
    parse_wsdl20(bytes.as_slice(), &opts, Some(wsdl_uri))
}

fn load_root_from_catalog(
    uri: &str,
    resolver: &CatalogRestrictedResolver,
) -> Result<ScrubbedBuf, WsdlError> {
    if let Ok((CatalogResolutionStatus::Resolved, _, Some(buf))) =
        resolver.resolve_uri_or_system_bytes(uri)
    {
        return Ok(buf);
    }
    resolver.resolve_resource(uri).map_err(|_| {
        WsdlError::new(
            WsdlFailureKind::ExternalResolutionFailed,
            "CXML_WSDL_IMPORT_FAILED",
        )
    })
}

fn parse_dom(bytes: &[u8], options: &WsdlParseOptions<'_>) -> Result<XmlDocument, WsdlError> {
    let reader_options = Utf8XmlReaderOptions {
        max_depth: options.max_depth,
        max_document_bytes: options.max_document_bytes,
        max_attributes_per_element: 64,
        max_namespace_declarations: 64,
        max_name_length: 2048,
        allow_dtd: false,
        zero_buffers_on_drop: true,
        ..Utf8XmlReaderOptions::default()
    };
    let doc_opts = XmlDocumentOptions {
        reader_options,
        max_document_bytes: options.max_document_bytes,
        max_rows: 131_072,
        ..XmlDocumentOptions::default()
    };
    XmlDocument::parse(bytes, doc_opts).map_err(|err| {
        if err.kind == XmlProcessingFailureKind::DtdProhibited {
            WsdlError::new(WsdlFailureKind::DtdProhibited, "CXML_WSDL_DTD_PROHIBITED")
        } else if matches!(
            err.kind,
            XmlProcessingFailureKind::MaxDepthExceeded
                | XmlProcessingFailureKind::MaxAttributesExceeded
                | XmlProcessingFailureKind::MaxNameLengthExceeded
                | XmlProcessingFailureKind::MaxSizeExceeded
                | XmlProcessingFailureKind::MaxNamespaceDeclarationsExceeded
        ) {
            WsdlError::new(WsdlFailureKind::LimitExceeded, "CXML_WSDL_LIMIT_XML")
        } else {
            WsdlError::new(WsdlFailureKind::SyntaxError, "CXML_WSDL_INVALID_XML")
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_wsdl11_into(
    bytes: &[u8],
    source_uri: Option<&str>,
    depth: usize,
    budget: &mut ParseBudget<'_>,
    root_name: &mut Option<String>,
    root_tns: &mut String,
    imports: &mut Vec<Wsdl11Import>,
    schemas: &mut Vec<WsdlSchemaDocument>,
    messages: &mut Vec<Wsdl11Message>,
    port_types: &mut Vec<Wsdl11PortType>,
    bindings: &mut Vec<Wsdl11Binding>,
    services: &mut Vec<Wsdl11Service>,
) -> Result<(), WsdlError> {
    if depth > budget.options.max_import_depth {
        return Err(WsdlError::new(
            WsdlFailureKind::LimitExceeded,
            "CXML_WSDL_LIMIT_IMPORT_DEPTH",
        ));
    }
    budget.charge_document(bytes.len())?;
    let doc = parse_dom(bytes, budget.options)?;
    let root = doc.root();
    if root.namespace_uri() != WSDL11_NS || root.local_name() != "definitions" {
        return Err(WsdlError::new(
            WsdlFailureKind::InvalidDocument,
            "CXML_WSDL11_INVALID_ROOT",
        ));
    }
    let tns = unprefixed_attr(root, "targetNamespace")
        .unwrap_or("")
        .to_owned();
    if depth == 0 {
        *root_name = unprefixed_attr(root, "name").map(str::to_owned);
        *root_tns = tns.clone();
    }

    for child in root.child_elements() {
        if child.namespace_uri() != WSDL11_NS {
            continue;
        }
        match child.local_name() {
            "import" => {
                let ns = unprefixed_attr(child, "namespace").map(str::to_owned);
                let loc = unprefixed_attr(child, "location").ok_or_else(|| {
                    WsdlError::new(
                        WsdlFailureKind::InvalidDocument,
                        "CXML_WSDL_MISSING_LOCATION",
                    )
                })?;
                imports.push(Wsdl11Import {
                    namespace: ns,
                    location: loc.to_owned(),
                });
                let visit_key =
                    resolve_relative_uri(source_uri, loc).unwrap_or_else(|| loc.to_owned());
                if budget.active_stack.contains(loc) || budget.active_stack.contains(&visit_key) {
                    return Err(WsdlError::new(
                        WsdlFailureKind::CyclicImport,
                        "CXML_WSDL_CYCLIC_IMPORT",
                    ));
                }
                if budget.visited.insert(visit_key.clone()) {
                    let (resolved_key, imported_bytes) =
                        budget.resolve_external(loc, source_uri)?;
                    budget.active_stack.insert(resolved_key.clone());
                    let res = parse_wsdl11_into(
                        imported_bytes.as_slice(),
                        Some(&resolved_key),
                        depth.saturating_add(1),
                        budget,
                        root_name,
                        root_tns,
                        imports,
                        schemas,
                        messages,
                        port_types,
                        bindings,
                        services,
                    );
                    budget.active_stack.remove(&resolved_key);
                    res?;
                }
            }
            "types" => extract_inline_schemas(child, root, source_uri, schemas)?,
            "message" => messages.push(parse_wsdl11_message(child, &tns)?),
            "portType" => port_types.push(parse_wsdl11_port_type(child, &tns, budget)?),
            "binding" => bindings.push(parse_wsdl11_binding(child, &tns, budget)?),
            "service" => services.push(parse_wsdl11_service(child, &tns)?),
            _ => {}
        }
    }
    Ok(())
}

fn parse_wsdl11_message(el: XmlElementView<'_>, tns: &str) -> Result<Wsdl11Message, WsdlError> {
    let name = required_attr(el, "name")?;
    let mut parts = Vec::new();
    for child in el.child_elements() {
        if child.namespace_uri() == WSDL11_NS && child.local_name() == "part" {
            let pname = required_attr(child, "name")?;
            let element = unprefixed_attr(child, "element").map(|q| resolve_qname(child, q, tns));
            let part_type = unprefixed_attr(child, "type").map(|q| resolve_qname(child, q, tns));
            parts.push(Wsdl11MessagePart {
                name: pname,
                element,
                part_type,
            });
        }
    }
    Ok(Wsdl11Message {
        name,
        namespace_uri: tns.to_owned(),
        parts,
    })
}

fn parse_wsdl11_port_type(
    el: XmlElementView<'_>,
    tns: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<Wsdl11PortType, WsdlError> {
    let name = required_attr(el, "name")?;
    let mut operations = Vec::new();
    for child in el.child_elements() {
        if child.namespace_uri() == WSDL11_NS && child.local_name() == "operation" {
            budget.charge_operation()?;
            let op_name = required_attr(child, "name")?;
            let mut input_msg = None;
            let mut output_msg = None;
            let mut faults = Vec::new();
            for oc in child.child_elements() {
                if oc.namespace_uri() != WSDL11_NS {
                    continue;
                }
                match oc.local_name() {
                    "input" => {
                        input_msg =
                            unprefixed_attr(oc, "message").map(|q| resolve_qname(oc, q, tns));
                    }
                    "output" => {
                        output_msg =
                            unprefixed_attr(oc, "message").map(|q| resolve_qname(oc, q, tns));
                    }
                    "fault" => {
                        let fname = required_attr(oc, "name")?;
                        let fmsg = unprefixed_attr(oc, "message")
                            .map(|q| resolve_qname(oc, q, tns))
                            .unwrap_or_default();
                        faults.push(Wsdl11FaultRef {
                            name: fname,
                            message: fmsg,
                        });
                    }
                    _ => {}
                }
            }
            operations.push(Wsdl11Operation {
                name: op_name,
                input_message: input_msg,
                output_message: output_msg,
                faults,
            });
        }
    }
    Ok(Wsdl11PortType {
        name,
        namespace_uri: tns.to_owned(),
        operations,
    })
}

fn parse_wsdl11_binding(
    el: XmlElementView<'_>,
    tns: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<Wsdl11Binding, WsdlError> {
    let name = required_attr(el, "name")?;
    let port_type = unprefixed_attr(el, "type")
        .map(|q| resolve_qname(el, q, tns))
        .ok_or_else(|| {
            WsdlError::new(WsdlFailureKind::InvalidDocument, "CXML_WSDL_MISSING_TYPE")
        })?;
    let mut soap_version = WsdlSoapVersion::Soap11;
    let mut default_style = WsdlBindingStyle::Document;
    let mut transport = None;
    let mut operations = Vec::new();

    for child in el.child_elements() {
        if child.local_name() == "binding"
            && (child.namespace_uri() == WSDL11_SOAP11_NS
                || child.namespace_uri() == WSDL11_SOAP12_NS)
        {
            soap_version = if child.namespace_uri() == WSDL11_SOAP12_NS {
                WsdlSoapVersion::Soap12
            } else {
                WsdlSoapVersion::Soap11
            };
            default_style = parse_style(unprefixed_attr(child, "style"))?;
            transport = unprefixed_attr(child, "transport").map(str::to_owned);
        } else if child.namespace_uri() == WSDL11_NS && child.local_name() == "operation" {
            let op_name = required_attr(child, "name")?;
            let mut soap_action = None;
            let mut soap_action_required = None;
            let mut op_style = default_style;
            let mut input_use = WsdlBodyUse::Literal;
            let mut output_use = WsdlBodyUse::Literal;
            let mut input_enc = None;
            let mut output_enc = None;
            let mut input_headers = Vec::new();
            let mut output_headers = Vec::new();
            let mut fault_names = Vec::new();
            let mut bound_faults = Vec::new();

            for oc in child.child_elements() {
                if oc.local_name() == "operation"
                    && (oc.namespace_uri() == WSDL11_SOAP11_NS
                        || oc.namespace_uri() == WSDL11_SOAP12_NS)
                {
                    if let Some(sa) = unprefixed_attr(oc, "soapAction") {
                        if sa.contains('\r') || sa.contains('\n') {
                            return Err(WsdlError::new(
                                WsdlFailureKind::InvalidDocument,
                                "CXML_WSDL_INVALID_SOAP_ACTION",
                            ));
                        }
                        soap_action = Some(sa.to_owned());
                    }
                    if let Some(req) = unprefixed_attr(oc, "soapActionRequired") {
                        soap_action_required = Some(req == "true" || req == "1");
                    }
                    if let Some(s) = unprefixed_attr(oc, "style") {
                        op_style = parse_style(Some(s))?;
                    }
                } else if oc.namespace_uri() == WSDL11_NS && oc.local_name() == "input" {
                    let (u, enc) = parse_soap_body(oc)?;
                    input_use = u;
                    input_enc = enc;
                    input_headers = parse_soap_headers(oc, tns)?;
                } else if oc.namespace_uri() == WSDL11_NS && oc.local_name() == "output" {
                    let (u, enc) = parse_soap_body(oc)?;
                    output_use = u;
                    output_enc = enc;
                    output_headers = parse_soap_headers(oc, tns)?;
                } else if oc.namespace_uri() == WSDL11_NS && oc.local_name() == "fault" {
                    if let Some(fnm) = unprefixed_attr(oc, "name") {
                        fault_names.push(fnm.to_owned());
                    }
                    if let Some(bf) = parse_soap_fault(oc)? {
                        bound_faults.push(bf);
                    }
                }
            }
            let header_encoded = input_headers.iter().chain(output_headers.iter()).any(|h| {
                h.use_kind == WsdlBodyUse::Encoded
                    || h.encoding_style
                        .as_deref()
                        .is_some_and(|e| e.contains(SOAP11_ENCODING_NS))
            });
            let fault_encoded = bound_faults.iter().any(|f| {
                f.use_kind == WsdlBodyUse::Encoded
                    || f.encoding_style
                        .as_deref()
                        .is_some_and(|e| e.contains(SOAP11_ENCODING_NS))
            });
            let is_encoded = input_use == WsdlBodyUse::Encoded
                || output_use == WsdlBodyUse::Encoded
                || input_enc
                    .as_deref()
                    .is_some_and(|e| e.contains(SOAP11_ENCODING_NS))
                || output_enc
                    .as_deref()
                    .is_some_and(|e| e.contains(SOAP11_ENCODING_NS))
                || header_encoded
                || fault_encoded;
            if is_encoded && !budget.options.allow_rpc_encoded {
                return Err(WsdlError::new(
                    WsdlFailureKind::RpcEncodedProhibited,
                    "CXML_WSDL_RPC_ENCODED_PROHIBITED",
                ));
            }
            if op_style == WsdlBindingStyle::Rpc && !is_encoded && !budget.options.allow_rpc_literal
            {
                return Err(WsdlError::new(
                    WsdlFailureKind::UnsupportedBindingStyle,
                    "CXML_WSDL_RPC_LITERAL_PROHIBITED",
                ));
            }
            operations.push(Wsdl11BindingOperation {
                name: op_name,
                soap_action,
                soap_action_required,
                style: op_style,
                input_use,
                output_use,
                input_encoding_style: input_enc,
                output_encoding_style: output_enc,
                input_headers,
                output_headers,
                fault_names,
                bound_faults,
            });
        }
    }
    if default_style == WsdlBindingStyle::Rpc
        && !budget.options.allow_rpc_literal
        && !budget.options.allow_rpc_encoded
    {
        return Err(WsdlError::new(
            WsdlFailureKind::UnsupportedBindingStyle,
            "CXML_WSDL_RPC_LITERAL_PROHIBITED",
        ));
    }
    Ok(Wsdl11Binding {
        name,
        namespace_uri: tns.to_owned(),
        port_type,
        soap_version,
        style: default_style,
        transport,
        operations,
    })
}

fn parse_soap_headers(
    el: XmlElementView<'_>,
    tns: &str,
) -> Result<Vec<Wsdl11HeaderBinding>, WsdlError> {
    let mut out = Vec::new();
    for child in el.child_elements() {
        if child.local_name() == "header"
            && (child.namespace_uri() == WSDL11_SOAP11_NS
                || child.namespace_uri() == WSDL11_SOAP12_NS)
        {
            let msg = unprefixed_attr(child, "message")
                .map(|q| resolve_qname(child, q, tns))
                .unwrap_or_default();
            let part = required_attr(child, "part")?;
            let use_kind = match unprefixed_attr(child, "use").unwrap_or("literal") {
                "literal" => WsdlBodyUse::Literal,
                "encoded" => WsdlBodyUse::Encoded,
                _ => {
                    return Err(WsdlError::new(
                        WsdlFailureKind::UnsupportedBindingStyle,
                        "CXML_WSDL_UNKNOWN_USE",
                    ));
                }
            };
            let encoding_style = unprefixed_attr(child, "encodingStyle").map(str::to_owned);
            out.push(Wsdl11HeaderBinding {
                message: msg,
                part,
                use_kind,
                encoding_style,
            });
        }
    }
    Ok(out)
}

fn parse_soap_fault(el: XmlElementView<'_>) -> Result<Option<Wsdl11BindingFault>, WsdlError> {
    for child in el.child_elements() {
        if child.local_name() == "fault"
            && (child.namespace_uri() == WSDL11_SOAP11_NS
                || child.namespace_uri() == WSDL11_SOAP12_NS)
        {
            let name = unprefixed_attr(child, "name")
                .or_else(|| unprefixed_attr(el, "name"))
                .unwrap_or("")
                .to_owned();
            let use_kind = match unprefixed_attr(child, "use").unwrap_or("literal") {
                "literal" => WsdlBodyUse::Literal,
                "encoded" => WsdlBodyUse::Encoded,
                _ => {
                    return Err(WsdlError::new(
                        WsdlFailureKind::UnsupportedBindingStyle,
                        "CXML_WSDL_UNKNOWN_USE",
                    ));
                }
            };
            let encoding_style = unprefixed_attr(child, "encodingStyle").map(str::to_owned);
            return Ok(Some(Wsdl11BindingFault {
                name,
                use_kind,
                encoding_style,
            }));
        }
    }
    Ok(None)
}

fn parse_soap_body(el: XmlElementView<'_>) -> Result<(WsdlBodyUse, Option<String>), WsdlError> {
    for child in el.child_elements() {
        if child.local_name() == "body"
            && (child.namespace_uri() == WSDL11_SOAP11_NS
                || child.namespace_uri() == WSDL11_SOAP12_NS)
        {
            let use_val = match unprefixed_attr(child, "use").unwrap_or("literal") {
                "literal" => WsdlBodyUse::Literal,
                "encoded" => WsdlBodyUse::Encoded,
                _ => {
                    return Err(WsdlError::new(
                        WsdlFailureKind::UnsupportedBindingStyle,
                        "CXML_WSDL_UNKNOWN_USE",
                    ));
                }
            };
            let enc = unprefixed_attr(child, "encodingStyle").map(str::to_owned);
            return Ok((use_val, enc));
        }
    }
    Ok((WsdlBodyUse::Literal, None))
}

fn parse_style(val: Option<&str>) -> Result<WsdlBindingStyle, WsdlError> {
    match val.unwrap_or("document") {
        "document" => Ok(WsdlBindingStyle::Document),
        "rpc" => Ok(WsdlBindingStyle::Rpc),
        _ => Err(WsdlError::new(
            WsdlFailureKind::UnsupportedBindingStyle,
            "CXML_WSDL_UNKNOWN_STYLE",
        )),
    }
}

fn parse_wsdl11_service(el: XmlElementView<'_>, tns: &str) -> Result<Wsdl11Service, WsdlError> {
    let name = required_attr(el, "name")?;
    let mut ports = Vec::new();
    for child in el.child_elements() {
        if child.namespace_uri() == WSDL11_NS && child.local_name() == "port" {
            let pname = required_attr(child, "name")?;
            let binding = unprefixed_attr(child, "binding")
                .map(|q| resolve_qname(child, q, tns))
                .unwrap_or_default();
            let mut soap_version = WsdlSoapVersion::Soap11;
            let mut address = None;
            for pc in child.child_elements() {
                if pc.local_name() == "address"
                    && (pc.namespace_uri() == WSDL11_SOAP11_NS
                        || pc.namespace_uri() == WSDL11_SOAP12_NS)
                {
                    soap_version = if pc.namespace_uri() == WSDL11_SOAP12_NS {
                        WsdlSoapVersion::Soap12
                    } else {
                        WsdlSoapVersion::Soap11
                    };
                    address = unprefixed_attr(pc, "location").map(str::to_owned);
                }
            }
            ports.push(Wsdl11Port {
                name: pname,
                binding,
                soap_version,
                address,
            });
        }
    }
    Ok(Wsdl11Service {
        name,
        namespace_uri: tns.to_owned(),
        ports,
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_wsdl20_into(
    bytes: &[u8],
    source_uri: Option<&str>,
    depth: usize,
    budget: &mut ParseBudget<'_>,
    root_tns: &mut String,
    imports: &mut Vec<Wsdl20Import>,
    includes: &mut Vec<String>,
    schemas: &mut Vec<WsdlSchemaDocument>,
    interfaces: &mut Vec<Wsdl20Interface>,
    bindings: &mut Vec<Wsdl20Binding>,
    services: &mut Vec<Wsdl20Service>,
) -> Result<(), WsdlError> {
    if depth > budget.options.max_import_depth {
        return Err(WsdlError::new(
            WsdlFailureKind::LimitExceeded,
            "CXML_WSDL_LIMIT_IMPORT_DEPTH",
        ));
    }
    budget.charge_document(bytes.len())?;
    let doc = parse_dom(bytes, budget.options)?;
    let root = doc.root();
    if root.namespace_uri() != WSDL20_NS || root.local_name() != "description" {
        return Err(WsdlError::new(
            WsdlFailureKind::InvalidDocument,
            "CXML_WSDL20_INVALID_ROOT",
        ));
    }
    let tns = unprefixed_attr(root, "targetNamespace")
        .unwrap_or("")
        .to_owned();
    if depth == 0 {
        *root_tns = tns.clone();
    }

    for child in root.child_elements() {
        if child.namespace_uri() != WSDL20_NS {
            continue;
        }
        match child.local_name() {
            "include" | "import" => {
                let loc_opt = unprefixed_attr(child, "location");
                if child.local_name() == "import" {
                    let ns = required_attr(child, "namespace")?;
                    imports.push(Wsdl20Import {
                        namespace: ns,
                        location: loc_opt.map(str::to_owned),
                    });
                } else {
                    let loc = required_attr(child, "location")?;
                    includes.push(loc);
                }
                if let Some(loc) = loc_opt {
                    let visit_key =
                        resolve_relative_uri(source_uri, loc).unwrap_or_else(|| loc.to_owned());
                    if budget.active_stack.contains(loc) || budget.active_stack.contains(&visit_key)
                    {
                        return Err(WsdlError::new(
                            WsdlFailureKind::CyclicImport,
                            "CXML_WSDL_CYCLIC_IMPORT",
                        ));
                    }
                    if budget.visited.insert(visit_key) {
                        let (resolved_key, imported_bytes) =
                            budget.resolve_external(loc, source_uri)?;
                        budget.active_stack.insert(resolved_key.clone());
                        let res = parse_wsdl20_into(
                            imported_bytes.as_slice(),
                            Some(&resolved_key),
                            depth.saturating_add(1),
                            budget,
                            root_tns,
                            imports,
                            includes,
                            schemas,
                            interfaces,
                            bindings,
                            services,
                        );
                        budget.active_stack.remove(&resolved_key);
                        res?;
                    }
                }
            }
            "types" => extract_inline_schemas(child, root, source_uri, schemas)?,
            "interface" => interfaces.push(parse_wsdl20_interface(child, &tns, budget)?),
            "binding" => bindings.push(parse_wsdl20_binding(child, &tns)?),
            "service" => services.push(parse_wsdl20_service(child, &tns)?),
            _ => {}
        }
    }
    Ok(())
}

fn parse_wsdl20_interface(
    el: XmlElementView<'_>,
    tns: &str,
    budget: &mut ParseBudget<'_>,
) -> Result<Wsdl20Interface, WsdlError> {
    let name = required_attr(el, "name")?;
    let extends = unprefixed_attr(el, "extends")
        .map(|s| {
            s.split_whitespace()
                .map(|q| resolve_qname(el, q, tns))
                .collect()
        })
        .unwrap_or_default();
    let mut faults = Vec::new();
    let mut operations = Vec::new();
    for child in el.child_elements() {
        if child.namespace_uri() != WSDL20_NS {
            continue;
        }
        match child.local_name() {
            "fault" => {
                faults.push(Wsdl20Fault {
                    name: required_attr(child, "name")?,
                    element: unprefixed_attr(child, "element")
                        .map(|q| resolve_qname(child, q, tns)),
                });
            }
            "operation" => {
                budget.charge_operation()?;
                let style = unprefixed_attr(child, "style").map(str::to_owned);
                if style
                    .as_deref()
                    .is_some_and(|s| s.contains(WSDL20_RPC_STYLE))
                    && !budget.options.allow_rpc_literal
                {
                    return Err(WsdlError::new(
                        WsdlFailureKind::UnsupportedBindingStyle,
                        "CXML_WSDL_RPC_LITERAL_PROHIBITED",
                    ));
                }
                let safe = child
                    .attributes()
                    .find(|a| a.local_name() == "safe")
                    .map(|a| a.value() == "true" || a.value() == "1");
                let mut input_el = None;
                let mut output_el = None;
                let mut in_faults = Vec::new();
                let mut out_faults = Vec::new();
                for oc in child.child_elements() {
                    if oc.namespace_uri() != WSDL20_NS {
                        continue;
                    }
                    match oc.local_name() {
                        "input" => {
                            input_el = unprefixed_attr(oc, "element")
                                .and_then(|q| resolve_wsdl20_element_token(oc, q, tns));
                        }
                        "output" => {
                            output_el = unprefixed_attr(oc, "element")
                                .and_then(|q| resolve_wsdl20_element_token(oc, q, tns));
                        }
                        "infault" => {
                            if let Some(r) = unprefixed_attr(oc, "ref") {
                                in_faults.push(resolve_qname(oc, r, tns));
                            }
                        }
                        "outfault" => {
                            if let Some(r) = unprefixed_attr(oc, "ref") {
                                out_faults.push(resolve_qname(oc, r, tns));
                            }
                        }
                        _ => {}
                    }
                }
                operations.push(Wsdl20Operation {
                    name: required_attr(child, "name")?,
                    pattern: unprefixed_attr(child, "pattern").map(str::to_owned),
                    style,
                    safe,
                    input_element: input_el,
                    output_element: output_el,
                    in_fault_refs: in_faults,
                    out_fault_refs: out_faults,
                });
            }
            _ => {}
        }
    }
    Ok(Wsdl20Interface {
        name,
        namespace_uri: tns.to_owned(),
        extends,
        faults,
        operations,
    })
}

fn parse_wsdl20_binding(el: XmlElementView<'_>, tns: &str) -> Result<Wsdl20Binding, WsdlError> {
    let name = required_attr(el, "name")?;
    let interface_ref = unprefixed_attr(el, "interface")
        .map(|q| resolve_qname(el, q, tns))
        .unwrap_or_default();
    let binding_type = unprefixed_attr(el, "type").map(str::to_owned);
    let soap_version = el
        .attributes()
        .find(|a| a.namespace_uri() == WSDL20_SOAP_NS && a.local_name() == "version")
        .map(|a| {
            if a.value().trim() == "1.1" {
                WsdlSoapVersion::Soap11
            } else {
                WsdlSoapVersion::Soap12
            }
        })
        .unwrap_or(WsdlSoapVersion::Soap12);
    let soap_protocol = el
        .attributes()
        .find(|a| a.namespace_uri() == WSDL20_SOAP_NS && a.local_name() == "protocol")
        .map(|a| a.value().to_owned());
    let soap_mep_default = el
        .attributes()
        .find(|a| a.namespace_uri() == WSDL20_SOAP_NS && a.local_name() == "mepDefault")
        .map(|a| a.value().to_owned());
    let mut faults = Vec::new();
    let mut operations = Vec::new();
    for child in el.child_elements() {
        if child.namespace_uri() != WSDL20_NS {
            continue;
        }
        match child.local_name() {
            "fault" => {
                let fault_ref = unprefixed_attr(child, "ref")
                    .map(|q| resolve_qname(child, q, tns))
                    .unwrap_or_default();
                let soap_code = child
                    .attributes()
                    .find(|a| a.namespace_uri() == WSDL20_SOAP_NS && a.local_name() == "code")
                    .map(|a| a.value().to_owned());
                let soap_subcodes = child
                    .attributes()
                    .find(|a| a.namespace_uri() == WSDL20_SOAP_NS && a.local_name() == "subcodes")
                    .map(|a| {
                        a.value()
                            .split_whitespace()
                            .map(str::to_owned)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                faults.push(Wsdl20BindingFault {
                    fault_ref,
                    soap_code,
                    soap_subcodes,
                });
            }
            "operation" => {
                let op_ref = unprefixed_attr(child, "ref")
                    .map(|q| resolve_qname(child, q, tns))
                    .unwrap_or_default();
                let soap_action = child
                    .attributes()
                    .find(|a| a.namespace_uri() == WSDL20_SOAP_NS && a.local_name() == "action")
                    .map(|a| a.value().to_owned());
                if let Some(ref sa) = soap_action
                    && (sa.contains('\r') || sa.contains('\n'))
                {
                    return Err(WsdlError::new(
                        WsdlFailureKind::InvalidDocument,
                        "CXML_WSDL_INVALID_SOAP_ACTION",
                    ));
                }
                let soap_mep = child
                    .attributes()
                    .find(|a| a.namespace_uri() == WSDL20_SOAP_NS && a.local_name() == "mep")
                    .map(|a| a.value().to_owned())
                    .or_else(|| soap_mep_default.clone());
                operations.push(Wsdl20BindingOperation {
                    operation_ref: op_ref,
                    soap_action,
                    soap_mep,
                });
            }
            _ => {}
        }
    }
    Ok(Wsdl20Binding {
        name,
        namespace_uri: tns.to_owned(),
        interface_ref,
        binding_type,
        soap_version,
        soap_protocol,
        soap_mep_default,
        faults,
        operations,
    })
}

fn parse_wsdl20_service(el: XmlElementView<'_>, tns: &str) -> Result<Wsdl20Service, WsdlError> {
    let name = required_attr(el, "name")?;
    let interface_ref = unprefixed_attr(el, "interface")
        .map(|q| resolve_qname(el, q, tns))
        .unwrap_or_default();
    let mut endpoints = Vec::new();
    for child in el.child_elements() {
        if child.namespace_uri() == WSDL20_NS && child.local_name() == "endpoint" {
            endpoints.push(Wsdl20Endpoint {
                name: required_attr(child, "name")?,
                binding_ref: unprefixed_attr(child, "binding")
                    .map(|q| resolve_qname(child, q, tns))
                    .unwrap_or_default(),
                address: unprefixed_attr(child, "address").map(str::to_owned),
            });
        }
    }
    Ok(Wsdl20Service {
        name,
        namespace_uri: tns.to_owned(),
        interface_ref,
        endpoints,
    })
}

fn extract_inline_schemas(
    types_el: XmlElementView<'_>,
    root: XmlElementView<'_>,
    source_uri: Option<&str>,
    out: &mut Vec<WsdlSchemaDocument>,
) -> Result<(), WsdlError> {
    for child in types_el.child_elements() {
        if child.namespace_uri() == XML_SCHEMA_NS && child.local_name() == "schema" {
            let tns = unprefixed_attr(child, "targetNamespace").map(str::to_owned);
            let raw = child.raw_utf8_slice();
            let hoisted = hoist_missing_namespaces(raw, root, types_el, child)?;
            out.push(WsdlSchemaDocument {
                target_namespace: tns,
                source_uri: source_uri.map(str::to_owned),
                utf8_xml: hoisted,
            });
        }
    }
    Ok(())
}

fn hoist_missing_namespaces(
    schema_bytes: &[u8],
    root: XmlElementView<'_>,
    types_el: XmlElementView<'_>,
    schema_el: XmlElementView<'_>,
) -> Result<ScrubbedBuf, WsdlError> {
    let mut declared: HashSet<&str> = schema_el.namespace_decls().map(|d| d.prefix()).collect();
    let mut additions = String::new();
    // Hoist from inner `<wsdl:types>` first, then `<wsdl:definitions>` / `<description>`.
    for ancestor in [types_el, root] {
        for decl in ancestor.namespace_decls() {
            let p = decl.prefix();
            if !declared.insert(p) {
                continue;
            }
            use std::fmt::Write as _;
            let escaped = escape_xml_attr(decl.uri());
            if p.is_empty() {
                let _ = write!(additions, " xmlns=\"{escaped}\"");
            } else {
                let _ = write!(additions, " xmlns:{p}=\"{escaped}\"");
            }
        }
    }
    if additions.is_empty() {
        let mut buf = ScrubbedBuf::with_capacity(schema_bytes.len());
        buf.extend_from_slice(schema_bytes);
        return Ok(buf);
    }
    let Some(gt_pos) = schema_bytes.iter().position(|&b| b == b'>') else {
        return Err(WsdlError::new(
            WsdlFailureKind::SyntaxError,
            "CXML_WSDL_SCHEMA_SLICE",
        ));
    };
    let insert_at = if gt_pos > 0 && schema_bytes.get(gt_pos - 1) == Some(&b'/') {
        gt_pos - 1
    } else {
        gt_pos
    };
    let mut buf = ScrubbedBuf::with_capacity(schema_bytes.len().saturating_add(additions.len()));
    buf.extend_from_slice(schema_bytes.get(..insert_at).unwrap_or(&[]));
    buf.extend_from_slice(additions.as_bytes());
    buf.extend_from_slice(schema_bytes.get(insert_at..).unwrap_or(&[]));
    Ok(buf)
}

fn compile_collected_schemas(
    schemas: &[WsdlSchemaDocument],
    options: &WsdlParseOptions<'_>,
) -> Result<Option<XmlCompiledSchema>, WsdlError> {
    if !options.compile_schemas || schemas.is_empty() {
        return Ok(None);
    }
    let mut set = XmlSchemaSet::new();
    for s in schemas {
        set.add_bytes(
            s.target_namespace.as_deref(),
            s.source_uri.as_deref(),
            s.utf8_xml.as_slice(),
        );
    }
    let cat_resolver = options.resolver.map(CatalogSchemaResolver::new);
    let comp_opts = XmlSchemaCompilationOptions {
        max_schema_bytes: Some(options.max_document_bytes),
        max_schema_documents: Some(options.max_documents),
        max_include_depth: Some(options.max_import_depth),
        resolver: cat_resolver
            .as_ref()
            .map(|r| r as &dyn corexml_schema::XmlSchemaResolver),
        ..XmlSchemaCompilationOptions::default()
    };
    let compiled = set.compile(&comp_opts).map_err(|_| {
        WsdlError::new(
            WsdlFailureKind::SchemaCompilationFailed,
            "CXML_WSDL_SCHEMA_COMPILE_FAILED",
        )
    })?;
    Ok(Some(compiled))
}

fn required_attr(el: XmlElementView<'_>, local: &str) -> Result<String, WsdlError> {
    unprefixed_attr(el, local)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| WsdlError::new(WsdlFailureKind::InvalidDocument, "CXML_WSDL_MISSING_ATTR"))
}

fn unprefixed_attr<'a>(el: XmlElementView<'a>, local: &str) -> Option<&'a str> {
    el.attributes()
        .find(|a| a.namespace_uri().is_empty() && a.local_name() == local)
        .map(|a| a.value())
}

fn resolve_qname(el: XmlElementView<'_>, raw: &str, default_ns: &str) -> WsdlQName {
    if let Some((prefix, local)) = raw.split_once(':') {
        let ns = el
            .in_scope_namespaces()
            .into_iter()
            .find(|(p, _)| *p == prefix)
            .map(|(_, uri)| uri.to_owned())
            .unwrap_or_default();
        WsdlQName {
            namespace_uri: ns,
            local_name: local.to_owned(),
        }
    } else {
        WsdlQName {
            namespace_uri: default_ns.to_owned(),
            local_name: raw.to_owned(),
        }
    }
}

fn resolve_wsdl20_element_token(
    el: XmlElementView<'_>,
    raw: &str,
    default_ns: &str,
) -> Option<WsdlQName> {
    let trimmed = raw.trim();
    if matches!(trimmed, "#none" | "#any" | "#other" | "") {
        return None;
    }
    Some(resolve_qname(el, trimmed, default_ns))
}

fn resolve_relative_uri(base: Option<&str>, location: &str) -> Option<String> {
    let base = base?;
    if location.contains("://") || location.starts_with('/') {
        return None;
    }
    let slash = base.rfind('/')?;
    let prefix = base.get(..=slash)?;
    Some(format!("{prefix}{location}"))
}

fn escape_xml_attr(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}
