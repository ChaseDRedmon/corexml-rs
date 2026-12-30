//! Injection-safe, keyword-escaping idiomatic Rust DTO, enum, client trait, server trait,
//! SOAP transport adapter, and action dispatcher generator for parsed WSDL 1.1 and WSDL 2.0
//! graphs (ported from `WsdlCodeGenerator.cs`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;

use corexml_core::Utf8XmlReaderOptions;
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};

use crate::models::{
    SOAP11_ENVELOPE_NS, SOAP12_ENVELOPE_NS, WSDL20_RPC_STYLE, Wsdl11Binding, Wsdl11Document,
    Wsdl20Document, WsdlBindingStyle, WsdlBodyUse, WsdlError, WsdlFailureKind, WsdlQName,
    WsdlSchemaDocument, WsdlSoapVersion, XML_SCHEMA_NS,
};
use crate::sanitizer::sanitize_doc_comment;
pub use crate::sanitizer::{
    WsdlIdentifierSanitizer, escape_rust_string_literal, make_unique_ident,
    sanitize_rust_field_name, sanitize_rust_fn_name, sanitize_rust_module_name,
    sanitize_rust_type_name,
};

/// Options controlling generated Rust stub code.
#[derive(Debug, Clone)]
pub struct WsdlCodegenOptions {
    /// Emit doc/header comments (sanitized against newline injection).
    pub emit_doc_comments: bool,
    /// Optional module wrapper name (sanitized before emission).
    pub module_name: Option<String>,
    /// Emit typed Rust enums and DTO structs extracted from embedded/imported XSD schemas
    /// (default `true`).
    pub emit_schema_types: bool,
    /// Emit server-side trait stubs and SOAP action dispatchers alongside client traits
    /// (default `true`).
    pub emit_server_stubs: bool,
    /// Emit a transport-agnostic `SoapTransport` trait and `<Service>SoapClient<T>` adapter
    /// (default `true`).
    pub emit_soap_client_adapter: bool,
}

impl Default for WsdlCodegenOptions {
    fn default() -> Self {
        Self {
            emit_doc_comments: true,
            module_name: None,
            emit_schema_types: true,
            emit_server_stubs: true,
            emit_soap_client_adapter: true,
        }
    }
}

/// Structured generated Rust source artifact returned by [`generate_wsdl11_rust_module`] and
/// [`generate_wsdl20_rust_module`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsdlGeneratedRust {
    /// Complete generated Rust source code.
    pub source_code: String,
    /// Optional sanitized module wrapper name.
    pub module_name: Option<String>,
    /// Generated Rust DTO struct names.
    pub generated_types: Vec<String>,
    /// Generated Rust enum names.
    pub generated_enums: Vec<String>,
    /// Non-fatal generation warnings.
    pub warnings: Vec<String>,
}

/// Generates safe Rust DTO structs, XSD schema types/enums, SOAP action constants, client &
/// server traits, and transport-agnostic SOAP adapters for a WSDL 1.1 document.
pub fn generate_wsdl11_rust_stubs(
    doc: &Wsdl11Document,
    options: &WsdlCodegenOptions,
) -> Result<String, WsdlError> {
    generate_wsdl11_rust_module(doc, options).map(|m| m.source_code)
}

/// Generates a structured [`WsdlGeneratedRust`] artifact for a Document/Literal WSDL 1.1 document.
pub fn generate_wsdl11_rust_module(
    doc: &Wsdl11Document,
    options: &WsdlCodegenOptions,
) -> Result<WsdlGeneratedRust, WsdlError> {
    // Fail closed if any binding/operation violates Document/Literal or has CR/LF in soapAction.
    for binding in &doc.bindings {
        if binding.style != WsdlBindingStyle::Document {
            return Err(WsdlError::new(
                WsdlFailureKind::UnsupportedBindingStyle,
                "CXML_WSDL_CODEGEN_DOC_LIT_ONLY",
            ));
        }
        for op in &binding.operations {
            if op.style != WsdlBindingStyle::Document {
                return Err(WsdlError::new(
                    WsdlFailureKind::UnsupportedBindingStyle,
                    "CXML_WSDL_CODEGEN_DOC_LIT_ONLY",
                ));
            }
            if op.input_use == WsdlBodyUse::Encoded
                || op.output_use == WsdlBodyUse::Encoded
                || op.input_encoding_style.is_some()
                || op.output_encoding_style.is_some()
            {
                return Err(WsdlError::new(
                    WsdlFailureKind::RpcEncodedProhibited,
                    "CXML_WSDL_RPC_ENCODED_PROHIBITED",
                ));
            }
            if let Some(ref sa) = op.soap_action
                && (sa.contains('\r') || sa.contains('\n'))
            {
                return Err(WsdlError::new(
                    WsdlFailureKind::InvalidDocument,
                    "CXML_WSDL_INVALID_SOAP_ACTION",
                ));
            }
        }
    }

    let mut out = String::new();
    let fmt_err = |_| WsdlError::new(WsdlFailureKind::InvalidDocument, "CXML_WSDL_CODEGEN");
    let mut used_types: HashSet<String> = HashSet::new();
    let mut generated_types = Vec::new();
    let mut generated_enums = Vec::new();
    let mut warnings = Vec::new();

    let safe_mod = options
        .module_name
        .as_deref()
        .map(|m| sanitize_rust_module_name(m, "wsdl_service"));
    if let Some(ref mod_name) = safe_mod {
        writeln!(out, "pub mod {mod_name} {{").map_err(fmt_err)?;
    }
    if options.emit_doc_comments {
        writeln!(
            out,
            "// Generated offline by corexml-wsdl for targetNamespace: {}",
            sanitize_doc_comment(&doc.target_namespace)
        )
        .map_err(fmt_err)?;
    }

    // Reserve WSDL 1.1 message struct names first so they stay deterministic for callers.
    let mut msg_struct_names: HashMap<(&str, &str), String> = HashMap::new();
    for msg in &doc.messages {
        let ty = make_unique_ident(&sanitize_rust_type_name(&msg.name), &mut used_types);
        msg_struct_names.insert((msg.namespace_uri.as_str(), msg.name.as_str()), ty.clone());
        generated_types.push(ty.clone());
        writeln!(out, "#[derive(Debug, Clone, PartialEq, Eq)]").map_err(fmt_err)?;
        writeln!(out, "pub struct {ty} {{").map_err(fmt_err)?;
        let mut used_fields = HashSet::new();
        for part in &msg.parts {
            let field = make_unique_ident(&sanitize_rust_field_name(&part.name), &mut used_fields);
            writeln!(out, "    pub {field}: Vec<u8>,").map_err(fmt_err)?;
        }
        writeln!(out, "}}").map_err(fmt_err)?;
    }

    // Extract & emit XSD enums and complex types from inline/imported schemas.
    if options.emit_schema_types && !doc.schemas.is_empty() {
        emit_schema_types(
            &doc.schemas,
            &mut out,
            &mut used_types,
            &mut generated_types,
            &mut generated_enums,
            &mut warnings,
        )?;
    }

    // SOAP metadata & endpoint constants.
    let soap_ver = doc
        .bindings
        .first()
        .map(|b| b.soap_version)
        .unwrap_or(WsdlSoapVersion::Soap11);
    let env_ns = match soap_ver {
        WsdlSoapVersion::Soap11 => SOAP11_ENVELOPE_NS,
        WsdlSoapVersion::Soap12 => SOAP12_ENVELOPE_NS,
    };
    let media_type = match soap_ver {
        WsdlSoapVersion::Soap11 => "text/xml; charset=utf-8",
        WsdlSoapVersion::Soap12 => "application/soap+xml; charset=utf-8",
    };
    writeln!(
        out,
        "pub const SOAP_ENVELOPE_NS: &str = {};",
        escape_rust_string_literal(env_ns)
    )
    .map_err(fmt_err)?;
    writeln!(
        out,
        "pub const SOAP_MEDIA_TYPE: &str = {};",
        escape_rust_string_literal(media_type)
    )
    .map_err(fmt_err)?;

    let mut used_consts = HashSet::new();
    for svc in &doc.services {
        for port in &svc.ports {
            if let Some(ref addr) = port.address {
                if addr.contains('\r') || addr.contains('\n') {
                    return Err(WsdlError::new(
                        WsdlFailureKind::InvalidDocument,
                        "CXML_WSDL_INVALID_ENDPOINT",
                    ));
                }
                let raw_const =
                    sanitize_rust_fn_name(&format!("{}_{}_endpoint", svc.name, port.name))
                        .replace("r#", "")
                        .to_ascii_uppercase();
                let const_name = make_unique_ident(&raw_const, &mut used_consts);
                writeln!(
                    out,
                    "pub const {const_name}: &str = {};",
                    escape_rust_string_literal(addr)
                )
                .map_err(fmt_err)?;
            }
        }
    }

    for binding in &doc.bindings {
        for op in &binding.operations {
            if let Some(ref action) = op.soap_action {
                let raw_const =
                    sanitize_rust_fn_name(&format!("{}_{}_action", binding.name, op.name))
                        .replace("r#", "")
                        .to_ascii_uppercase();
                let const_name = make_unique_ident(&raw_const, &mut used_consts);
                writeln!(
                    out,
                    "pub const {const_name}: &str = {};",
                    escape_rust_string_literal(action)
                )
                .map_err(fmt_err)?;
            }
        }
    }

    // Emit transport trait if requested and there is at least one portType.
    if options.emit_soap_client_adapter && !doc.port_types.is_empty() {
        emit_soap_transport_trait(&mut out)?;
    }

    for pt in &doc.port_types {
        let base_pt = sanitize_rust_type_name(&pt.name);
        let client_trait = make_unique_ident(&format!("{base_pt}Client"), &mut used_types);
        let matched_binding = find_wsdl11_binding(&doc.bindings, &pt.name, &pt.namespace_uri);

        // Emit optional fault enum when any operation declares faults.
        let mut all_faults: Vec<(String, String)> = Vec::new();
        for op in &pt.operations {
            for f in &op.faults {
                all_faults.push((op.name.clone(), f.name.clone()));
            }
        }
        if !all_faults.is_empty() {
            let fault_enum = make_unique_ident(&format!("{base_pt}Fault"), &mut used_types);
            generated_enums.push(fault_enum.clone());
            writeln!(out, "#[derive(Debug, Clone, PartialEq, Eq)]").map_err(fmt_err)?;
            writeln!(out, "pub enum {fault_enum} {{").map_err(fmt_err)?;
            let mut used_variants = HashSet::new();
            for (_op_name, fname) in &all_faults {
                let v = make_unique_ident(&sanitize_rust_type_name(fname), &mut used_variants);
                writeln!(out, "    {v}(Vec<u8>),").map_err(fmt_err)?;
            }
            writeln!(out, "}}").map_err(fmt_err)?;
        }

        // Client trait.
        writeln!(out, "pub trait {client_trait} {{").map_err(fmt_err)?;
        writeln!(out, "    type Error;").map_err(fmt_err)?;
        let mut used_methods = HashSet::new();
        let mut op_specs = Vec::with_capacity(pt.operations.len());
        for op in &pt.operations {
            let fn_name = make_unique_ident(&sanitize_rust_fn_name(&op.name), &mut used_methods);
            let req = op
                .input_message
                .as_ref()
                .map(|q| {
                    msg_struct_names
                        .get(&(q.namespace_uri.as_str(), q.local_name.as_str()))
                        .cloned()
                        .unwrap_or_else(|| sanitize_rust_type_name(&q.local_name))
                })
                .unwrap_or_else(|| "()".to_owned());
            let resp = op
                .output_message
                .as_ref()
                .map(|q| {
                    msg_struct_names
                        .get(&(q.namespace_uri.as_str(), q.local_name.as_str()))
                        .cloned()
                        .unwrap_or_else(|| sanitize_rust_type_name(&q.local_name))
                })
                .unwrap_or_else(|| "()".to_owned());
            let action = matched_binding
                .and_then(|b| b.operations.iter().find(|bo| bo.name == op.name))
                .and_then(|bo| bo.soap_action.clone())
                .unwrap_or_default();
            writeln!(
                out,
                "    fn {fn_name}(&self, req: &{req}) -> Result<{resp}, Self::Error>;"
            )
            .map_err(fmt_err)?;
            op_specs.push((fn_name, op.name.clone(), action, req, resp));
        }
        writeln!(out, "}}").map_err(fmt_err)?;

        // Server trait + SOAP action dispatcher.
        if options.emit_server_stubs {
            let server_trait = make_unique_ident(&format!("{base_pt}Server"), &mut used_types);
            writeln!(out, "pub trait {server_trait} {{").map_err(fmt_err)?;
            writeln!(out, "    type Error;").map_err(fmt_err)?;
            for (fn_name, _, _, _, _) in &op_specs {
                writeln!(
                    out,
                    "    fn {fn_name}(&self, request_body_utf8: &[u8]) -> Result<Vec<u8>, Self::Error>;"
                )
                .map_err(fmt_err)?;
            }
            writeln!(out, "}}").map_err(fmt_err)?;

            let disp_fn =
                sanitize_rust_fn_name(&format!("dispatch_{}_action", pt.name)).replace("r#", "");
            writeln!(
                out,
                "pub fn {disp_fn}<S: {server_trait}>(server: &S, soap_action: &str, request_body_utf8: &[u8]) -> Option<Result<Vec<u8>, S::Error>> {{"
            )
            .map_err(fmt_err)?;
            writeln!(out, "    match soap_action {{").map_err(fmt_err)?;
            let mut seen_actions = HashSet::new();
            for (fn_name, op_raw_name, action, _, _) in &op_specs {
                let key = if action.is_empty() {
                    op_raw_name.as_str()
                } else {
                    action.as_str()
                };
                if seen_actions.insert(key.to_owned()) {
                    writeln!(
                        out,
                        "        {} => Some(server.{fn_name}(request_body_utf8)),",
                        escape_rust_string_literal(key)
                    )
                    .map_err(fmt_err)?;
                }
            }
            writeln!(out, "        _ => None,").map_err(fmt_err)?;
            writeln!(out, "    }}").map_err(fmt_err)?;
            writeln!(out, "}}").map_err(fmt_err)?;
        }

        // Transport-agnostic SOAP client adapter.
        if options.emit_soap_client_adapter {
            let adapter_ty = make_unique_ident(&format!("{base_pt}SoapClient"), &mut used_types);
            writeln!(out, "#[derive(Debug, Clone)]").map_err(fmt_err)?;
            writeln!(out, "pub struct {adapter_ty}<T> {{").map_err(fmt_err)?;
            writeln!(out, "    pub transport: T,").map_err(fmt_err)?;
            writeln!(out, "    pub endpoint: String,").map_err(fmt_err)?;
            writeln!(out, "}}").map_err(fmt_err)?;
            writeln!(out, "impl<T: SoapTransport> {adapter_ty}<T> {{").map_err(fmt_err)?;
            writeln!(
                out,
                "    pub fn new(transport: T, endpoint: impl Into<String>) -> Self {{ Self {{ transport, endpoint: endpoint.into() }} }}"
            )
            .map_err(fmt_err)?;
            for (fn_name, _, action, _, _) in &op_specs {
                writeln!(
                    out,
                    "    pub fn {fn_name}_raw(&self, body_utf8: &[u8]) -> Result<Vec<u8>, T::Error> {{"
                )
                .map_err(fmt_err)?;
                writeln!(
                    out,
                    "        self.transport.invoke(&self.endpoint, {}, SOAP_MEDIA_TYPE, body_utf8)",
                    escape_rust_string_literal(action)
                )
                .map_err(fmt_err)?;
                writeln!(out, "    }}").map_err(fmt_err)?;
            }
            writeln!(out, "}}").map_err(fmt_err)?;
        }
    }

    if safe_mod.is_some() {
        writeln!(out, "}}").map_err(fmt_err)?;
    }

    Ok(WsdlGeneratedRust {
        source_code: out,
        module_name: safe_mod,
        generated_types,
        generated_enums,
        warnings,
    })
}

/// Generates safe Rust action constants, XSD schema types/enums, client & server traits, and
/// SOAP transport adapters for a WSDL 2.0 document.
pub fn generate_wsdl20_rust_stubs(
    doc: &Wsdl20Document,
    options: &WsdlCodegenOptions,
) -> Result<String, WsdlError> {
    generate_wsdl20_rust_module(doc, options).map(|m| m.source_code)
}

/// Generates a structured [`WsdlGeneratedRust`] artifact for a Document/Literal WSDL 2.0 document.
pub fn generate_wsdl20_rust_module(
    doc: &Wsdl20Document,
    options: &WsdlCodegenOptions,
) -> Result<WsdlGeneratedRust, WsdlError> {
    for iface in &doc.interfaces {
        for op in &iface.operations {
            if op
                .style
                .as_deref()
                .is_some_and(|s| s.contains(WSDL20_RPC_STYLE))
            {
                return Err(WsdlError::new(
                    WsdlFailureKind::UnsupportedBindingStyle,
                    "CXML_WSDL_CODEGEN_DOC_LIT_ONLY",
                ));
            }
        }
    }
    for b in &doc.bindings {
        for op in &b.operations {
            if let Some(ref sa) = op.soap_action
                && (sa.contains('\r') || sa.contains('\n'))
            {
                return Err(WsdlError::new(
                    WsdlFailureKind::InvalidDocument,
                    "CXML_WSDL_INVALID_SOAP_ACTION",
                ));
            }
        }
    }

    let mut out = String::new();
    let fmt_err = |_| WsdlError::new(WsdlFailureKind::InvalidDocument, "CXML_WSDL_CODEGEN");
    let mut used_types: HashSet<String> = HashSet::new();
    let mut generated_types = Vec::new();
    let mut generated_enums = Vec::new();
    let mut warnings = Vec::new();

    let safe_mod = options
        .module_name
        .as_deref()
        .map(|m| sanitize_rust_module_name(m, "wsdl20_service"));
    if let Some(ref mod_name) = safe_mod {
        writeln!(out, "pub mod {mod_name} {{").map_err(fmt_err)?;
    }
    if options.emit_doc_comments {
        writeln!(
            out,
            "// Generated offline by corexml-wsdl for targetNamespace: {}",
            sanitize_doc_comment(&doc.target_namespace)
        )
        .map_err(fmt_err)?;
    }

    if options.emit_schema_types && !doc.schemas.is_empty() {
        emit_schema_types(
            &doc.schemas,
            &mut out,
            &mut used_types,
            &mut generated_types,
            &mut generated_enums,
            &mut warnings,
        )?;
    }

    let soap_ver = doc
        .bindings
        .first()
        .map(|b| b.soap_version)
        .unwrap_or(WsdlSoapVersion::Soap12);
    let env_ns = match soap_ver {
        WsdlSoapVersion::Soap11 => SOAP11_ENVELOPE_NS,
        WsdlSoapVersion::Soap12 => SOAP12_ENVELOPE_NS,
    };
    let media_type = match soap_ver {
        WsdlSoapVersion::Soap11 => "text/xml; charset=utf-8",
        WsdlSoapVersion::Soap12 => "application/soap+xml; charset=utf-8",
    };
    writeln!(
        out,
        "pub const SOAP_ENVELOPE_NS: &str = {};",
        escape_rust_string_literal(env_ns)
    )
    .map_err(fmt_err)?;
    writeln!(
        out,
        "pub const SOAP_MEDIA_TYPE: &str = {};",
        escape_rust_string_literal(media_type)
    )
    .map_err(fmt_err)?;

    let mut used_consts = HashSet::new();
    for binding in &doc.bindings {
        for op in &binding.operations {
            if let Some(ref action) = op.soap_action {
                let raw_const = sanitize_rust_fn_name(&format!(
                    "{}_{}_action",
                    binding.name, op.operation_ref.local_name
                ))
                .replace("r#", "")
                .to_ascii_uppercase();
                let const_name = make_unique_ident(&raw_const, &mut used_consts);
                writeln!(
                    out,
                    "pub const {const_name}: &str = {};",
                    escape_rust_string_literal(action)
                )
                .map_err(fmt_err)?;
            }
        }
    }

    if options.emit_soap_client_adapter && !doc.interfaces.is_empty() {
        emit_soap_transport_trait(&mut out)?;
    }

    for iface in &doc.interfaces {
        let base_if = sanitize_rust_type_name(&iface.name);
        let ops = doc.resolved_interface_operations(iface);

        if !iface.faults.is_empty() {
            let fault_enum = make_unique_ident(&format!("{base_if}Fault"), &mut used_types);
            generated_enums.push(fault_enum.clone());
            writeln!(out, "#[derive(Debug, Clone, PartialEq, Eq)]").map_err(fmt_err)?;
            writeln!(out, "pub enum {fault_enum} {{").map_err(fmt_err)?;
            let mut used_variants = HashSet::new();
            for f in &iface.faults {
                let v = make_unique_ident(&sanitize_rust_type_name(&f.name), &mut used_variants);
                writeln!(out, "    {v}(Vec<u8>),").map_err(fmt_err)?;
            }
            writeln!(out, "}}").map_err(fmt_err)?;
        }

        let trait_name = make_unique_ident(&format!("{base_if}Client"), &mut used_types);
        writeln!(out, "pub trait {trait_name} {{").map_err(fmt_err)?;
        writeln!(out, "    type Error;").map_err(fmt_err)?;
        let mut used_methods = HashSet::new();
        let mut op_specs = Vec::with_capacity(ops.len());
        for op in &ops {
            let fn_name = make_unique_ident(&sanitize_rust_fn_name(&op.name), &mut used_methods);
            let action = find_wsdl20_action(doc, iface, &op.name);
            writeln!(
                out,
                "    fn {fn_name}(&self, req: &[u8]) -> Result<Vec<u8>, Self::Error>;"
            )
            .map_err(fmt_err)?;
            op_specs.push((fn_name, op.name.clone(), action));
        }
        writeln!(out, "}}").map_err(fmt_err)?;

        if options.emit_server_stubs {
            let server_trait = make_unique_ident(&format!("{base_if}Server"), &mut used_types);
            writeln!(out, "pub trait {server_trait} {{").map_err(fmt_err)?;
            writeln!(out, "    type Error;").map_err(fmt_err)?;
            for (fn_name, _, _) in &op_specs {
                writeln!(
                    out,
                    "    fn {fn_name}(&self, req: &[u8]) -> Result<Vec<u8>, Self::Error>;"
                )
                .map_err(fmt_err)?;
            }
            writeln!(out, "}}").map_err(fmt_err)?;

            let disp_fn =
                sanitize_rust_fn_name(&format!("dispatch_{}_action", iface.name)).replace("r#", "");
            writeln!(
                out,
                "pub fn {disp_fn}<S: {server_trait}>(server: &S, soap_action: &str, req: &[u8]) -> Option<Result<Vec<u8>, S::Error>> {{"
            )
            .map_err(fmt_err)?;
            writeln!(out, "    match soap_action {{").map_err(fmt_err)?;
            let mut seen_actions = HashSet::new();
            for (fn_name, raw_name, action) in &op_specs {
                let key = if action.is_empty() {
                    raw_name.as_str()
                } else {
                    action.as_str()
                };
                if seen_actions.insert(key.to_owned()) {
                    writeln!(
                        out,
                        "        {} => Some(server.{fn_name}(req)),",
                        escape_rust_string_literal(key)
                    )
                    .map_err(fmt_err)?;
                }
            }
            writeln!(out, "        _ => None,").map_err(fmt_err)?;
            writeln!(out, "    }}").map_err(fmt_err)?;
            writeln!(out, "}}").map_err(fmt_err)?;
        }

        if options.emit_soap_client_adapter {
            let adapter_ty = make_unique_ident(&format!("{base_if}SoapClient"), &mut used_types);
            writeln!(out, "#[derive(Debug, Clone)]").map_err(fmt_err)?;
            writeln!(out, "pub struct {adapter_ty}<T> {{").map_err(fmt_err)?;
            writeln!(out, "    pub transport: T,").map_err(fmt_err)?;
            writeln!(out, "    pub endpoint: String,").map_err(fmt_err)?;
            writeln!(out, "}}").map_err(fmt_err)?;
            writeln!(out, "impl<T: SoapTransport> {adapter_ty}<T> {{").map_err(fmt_err)?;
            writeln!(
                out,
                "    pub fn new(transport: T, endpoint: impl Into<String>) -> Self {{ Self {{ transport, endpoint: endpoint.into() }} }}"
            )
            .map_err(fmt_err)?;
            for (fn_name, _, action) in &op_specs {
                writeln!(
                    out,
                    "    pub fn {fn_name}_raw(&self, req: &[u8]) -> Result<Vec<u8>, T::Error> {{"
                )
                .map_err(fmt_err)?;
                writeln!(
                    out,
                    "        self.transport.invoke(&self.endpoint, {}, SOAP_MEDIA_TYPE, req)",
                    escape_rust_string_literal(action)
                )
                .map_err(fmt_err)?;
                writeln!(out, "    }}").map_err(fmt_err)?;
            }
            writeln!(out, "}}").map_err(fmt_err)?;
        }
    }

    if safe_mod.is_some() {
        writeln!(out, "}}").map_err(fmt_err)?;
    }

    Ok(WsdlGeneratedRust {
        source_code: out,
        module_name: safe_mod,
        generated_types,
        generated_enums,
        warnings,
    })
}

fn emit_soap_transport_trait(out: &mut String) -> Result<(), WsdlError> {
    let fmt_err = |_| WsdlError::new(WsdlFailureKind::InvalidDocument, "CXML_WSDL_CODEGEN");
    writeln!(out, "pub trait SoapTransport {{").map_err(fmt_err)?;
    writeln!(out, "    type Error;").map_err(fmt_err)?;
    writeln!(
        out,
        "    fn invoke(&self, endpoint: &str, soap_action: &str, media_type: &str, body_utf8: &[u8]) -> Result<Vec<u8>, Self::Error>;"
    )
    .map_err(fmt_err)?;
    writeln!(out, "}}").map_err(fmt_err)?;
    Ok(())
}

fn find_wsdl11_binding<'a>(
    bindings: &'a [Wsdl11Binding],
    pt_name: &str,
    pt_ns: &str,
) -> Option<&'a Wsdl11Binding> {
    bindings
        .iter()
        .find(|b| b.port_type.local_name == pt_name && b.port_type.namespace_uri == pt_ns)
        .or_else(|| bindings.first())
}

fn find_wsdl20_action(
    doc: &Wsdl20Document,
    iface: &crate::models::Wsdl20Interface,
    op_name: &str,
) -> String {
    for b in &doc.bindings {
        if b.interface_ref.local_name != iface.name {
            continue;
        }
        if let Some(op) = b
            .operations
            .iter()
            .find(|o| o.operation_ref.local_name == op_name)
            && let Some(ref sa) = op.soap_action
        {
            return sa.clone();
        }
    }
    String::new()
}

struct XsdField {
    raw_name: String,
    type_qname: WsdlQName,
    is_collection: bool,
    is_optional: bool,
}

struct XsdComplex {
    qname: WsdlQName,
    base_type: Option<WsdlQName>,
    fields: Vec<XsdField>,
}

struct XsdEnum {
    qname: WsdlQName,
    values: Vec<String>,
}

fn emit_schema_types(
    schemas: &[WsdlSchemaDocument],
    out: &mut String,
    used_types: &mut HashSet<String>,
    generated_types: &mut Vec<String>,
    generated_enums: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Result<(), WsdlError> {
    let fmt_err = |_| WsdlError::new(WsdlFailureKind::InvalidDocument, "CXML_WSDL_CODEGEN");
    let mut enums: BTreeMap<(String, String), XsdEnum> = BTreeMap::new();
    let mut complexes: BTreeMap<(String, String), XsdComplex> = BTreeMap::new();

    for schema in schemas {
        let doc = match XmlDocument::parse(
            schema.utf8_xml.as_slice(),
            XmlDocumentOptions {
                reader_options: Utf8XmlReaderOptions {
                    allow_dtd: false,
                    ..Utf8XmlReaderOptions::default()
                },
                ..XmlDocumentOptions::default()
            },
        ) {
            Ok(d) => d,
            Err(_) => {
                warnings.push("Skipped unparseable inline XSD schema during codegen.".to_owned());
                continue;
            }
        };
        let root = doc.root();
        let tns = root
            .attribute("targetNamespace", "")
            .map(str::to_owned)
            .or_else(|| schema.target_namespace.clone())
            .unwrap_or_default();

        for ch in root.child_elements() {
            if ch.namespace_uri() != XML_SCHEMA_NS {
                continue;
            }
            match ch.local_name() {
                "simpleType" => {
                    if let Some(name) = ch.attribute("name", "") {
                        let vals = extract_enum_values(ch);
                        if !vals.is_empty() {
                            let qn = WsdlQName {
                                namespace_uri: tns.clone(),
                                local_name: name.to_owned(),
                            };
                            enums.insert(
                                (tns.clone(), name.to_owned()),
                                XsdEnum {
                                    qname: qn,
                                    values: vals,
                                },
                            );
                        }
                    }
                }
                "complexType" => {
                    if let Some(name) = ch.attribute("name", "") {
                        let qn = WsdlQName {
                            namespace_uri: tns.clone(),
                            local_name: name.to_owned(),
                        };
                        let ct = extract_complex_type(ch, qn, &tns);
                        complexes.insert((tns.clone(), name.to_owned()), ct);
                    }
                }
                "element" => {
                    if let Some(name) = ch.attribute("name", "")
                        && ch.attribute("type", "").is_none()
                        && let Some(inline_ct) =
                            ch.first_child_element("complexType", XML_SCHEMA_NS)
                    {
                        let qn = WsdlQName {
                            namespace_uri: tns.clone(),
                            local_name: name.to_owned(),
                        };
                        let ct = extract_complex_type(inline_ct, qn, &tns);
                        complexes.insert((tns.clone(), name.to_owned()), ct);
                    }
                }
                _ => {}
            }
        }
    }

    let mut enum_name_map: HashMap<(String, String), String> = HashMap::new();
    for (k, en) in &enums {
        let rust_name =
            make_unique_ident(&sanitize_rust_type_name(&en.qname.local_name), used_types);
        enum_name_map.insert(k.clone(), rust_name.clone());
        generated_enums.push(rust_name);
    }

    let mut complex_name_map: HashMap<(String, String), String> = HashMap::new();
    for (k, ct) in &complexes {
        let rust_name =
            make_unique_ident(&sanitize_rust_type_name(&ct.qname.local_name), used_types);
        complex_name_map.insert(k.clone(), rust_name.clone());
        generated_types.push(rust_name);
    }

    // Emit XSD enums with XML string conversions.
    for (k, en) in &enums {
        let Some(rust_name) = enum_name_map.get(k) else {
            continue;
        };
        writeln!(out, "#[derive(Debug, Clone, Copy, PartialEq, Eq)]").map_err(fmt_err)?;
        writeln!(out, "pub enum {rust_name} {{").map_err(fmt_err)?;
        let mut used_vars = HashSet::new();
        let mut pairs = Vec::with_capacity(en.values.len());
        for raw_v in &en.values {
            let v_name = make_unique_ident(&sanitize_rust_type_name(raw_v), &mut used_vars);
            writeln!(out, "    {v_name},").map_err(fmt_err)?;
            pairs.push((v_name, raw_v.clone()));
        }
        writeln!(out, "}}").map_err(fmt_err)?;
        writeln!(out, "impl {rust_name} {{").map_err(fmt_err)?;
        writeln!(out, "    pub const fn as_xml_str(self) -> &'static str {{").map_err(fmt_err)?;
        writeln!(out, "        match self {{").map_err(fmt_err)?;
        for (v_name, raw_v) in &pairs {
            writeln!(
                out,
                "            Self::{v_name} => {},",
                escape_rust_string_literal(raw_v)
            )
            .map_err(fmt_err)?;
        }
        writeln!(out, "        }}").map_err(fmt_err)?;
        writeln!(out, "    }}").map_err(fmt_err)?;
        writeln!(out, "    pub fn from_xml_str(s: &str) -> Option<Self> {{").map_err(fmt_err)?;
        writeln!(out, "        match s {{").map_err(fmt_err)?;
        for (v_name, raw_v) in &pairs {
            writeln!(
                out,
                "            {} => Some(Self::{v_name}),",
                escape_rust_string_literal(raw_v)
            )
            .map_err(fmt_err)?;
        }
        writeln!(out, "            _ => None,").map_err(fmt_err)?;
        writeln!(out, "        }}").map_err(fmt_err)?;
        writeln!(out, "    }}").map_err(fmt_err)?;
        writeln!(out, "}}").map_err(fmt_err)?;
    }

    // Emit XSD complex types (flattening base <xs:extension> fields cycle-safely).
    for (k, ct) in &complexes {
        let Some(rust_name) = complex_name_map.get(k) else {
            continue;
        };
        let mut all_fields: Vec<&XsdField> = Vec::new();
        let mut seen_bases = HashSet::new();
        collect_inherited_fields(ct, &complexes, &mut seen_bases, &mut all_fields);
        let has_float = all_fields.iter().any(|f| {
            f.type_qname.namespace_uri == XML_SCHEMA_NS
                && matches!(f.type_qname.local_name.as_str(), "float" | "double")
        });
        if has_float {
            writeln!(out, "#[derive(Debug, Clone, PartialEq)]").map_err(fmt_err)?;
        } else {
            writeln!(out, "#[derive(Debug, Clone, PartialEq, Eq)]").map_err(fmt_err)?;
        }
        writeln!(out, "pub struct {rust_name} {{").map_err(fmt_err)?;
        let mut used_fields = HashSet::new();
        for field in all_fields {
            let fname =
                make_unique_ident(&sanitize_rust_field_name(&field.raw_name), &mut used_fields);
            let ty = map_xsd_rust_type(
                &field.type_qname,
                field.is_collection,
                field.is_optional,
                &complex_name_map,
                &enum_name_map,
            );
            writeln!(out, "    pub {fname}: {ty},").map_err(fmt_err)?;
        }
        writeln!(out, "}}").map_err(fmt_err)?;
    }

    Ok(())
}

fn collect_inherited_fields<'a>(
    ct: &'a XsdComplex,
    all: &'a BTreeMap<(String, String), XsdComplex>,
    visited: &mut HashSet<(String, String)>,
    out: &mut Vec<&'a XsdField>,
) {
    let key = (ct.qname.namespace_uri.clone(), ct.qname.local_name.clone());
    if !visited.insert(key) {
        return;
    }
    if let Some(ref base) = ct.base_type
        && let Some(base_ct) = all.get(&(base.namespace_uri.clone(), base.local_name.clone()))
    {
        collect_inherited_fields(base_ct, all, visited, out);
    }
    for f in &ct.fields {
        out.push(f);
    }
}

fn extract_enum_values(simple_type_el: XmlElementView<'_>) -> Vec<String> {
    let mut vals = Vec::new();
    if let Some(restr) = simple_type_el.first_child_element("restriction", XML_SCHEMA_NS) {
        for ch in restr.child_elements() {
            if ch.namespace_uri() == XML_SCHEMA_NS
                && ch.local_name() == "enumeration"
                && let Some(v) = ch.attribute("value", "")
            {
                vals.push(v.to_owned());
            }
        }
    }
    vals
}

fn extract_complex_type(el: XmlElementView<'_>, qname: WsdlQName, tns: &str) -> XsdComplex {
    let mut base_type = None;
    let mut fields = Vec::new();
    collect_complex_members(el, tns, &mut base_type, &mut fields);
    XsdComplex {
        qname,
        base_type,
        fields,
    }
}

fn collect_complex_members(
    el: XmlElementView<'_>,
    tns: &str,
    base_type: &mut Option<WsdlQName>,
    fields: &mut Vec<XsdField>,
) {
    for ch in el.child_elements() {
        if ch.namespace_uri() != XML_SCHEMA_NS {
            continue;
        }
        match ch.local_name() {
            "sequence" | "all" | "choice" | "complexContent" => {
                collect_complex_members(ch, tns, base_type, fields);
            }
            "extension" => {
                if let Some(b) = ch.attribute("base", "") {
                    *base_type = Some(resolve_schema_qname(ch, b, tns));
                }
                collect_complex_members(ch, tns, base_type, fields);
            }
            "element" => {
                if let Some(name) = ch.attribute("name", "") {
                    let type_qname = ch
                        .attribute("type", "")
                        .map(|t| resolve_schema_qname(ch, t, tns))
                        .unwrap_or_else(|| WsdlQName {
                            namespace_uri: XML_SCHEMA_NS.to_owned(),
                            local_name: "string".to_owned(),
                        });
                    let max_occ = ch.attribute("maxOccurs", "");
                    let is_collection = max_occ
                        .is_some_and(|m| m == "unbounded" || m.parse::<u32>().is_ok_and(|n| n > 1));
                    let is_optional = ch.attribute("minOccurs", "") == Some("0")
                        || ch.attribute("nillable", "") == Some("true");
                    fields.push(XsdField {
                        raw_name: name.to_owned(),
                        type_qname,
                        is_collection,
                        is_optional,
                    });
                }
            }
            "attribute" => {
                if let Some(name) = ch.attribute("name", "") {
                    let type_qname = ch
                        .attribute("type", "")
                        .map(|t| resolve_schema_qname(ch, t, tns))
                        .unwrap_or_else(|| WsdlQName {
                            namespace_uri: XML_SCHEMA_NS.to_owned(),
                            local_name: "string".to_owned(),
                        });
                    let is_optional = ch.attribute("use", "") != Some("required");
                    fields.push(XsdField {
                        raw_name: name.to_owned(),
                        type_qname,
                        is_collection: false,
                        is_optional,
                    });
                }
            }
            _ => {}
        }
    }
}

fn resolve_schema_qname(el: XmlElementView<'_>, raw: &str, default_ns: &str) -> WsdlQName {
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

fn map_xsd_rust_type(
    qname: &WsdlQName,
    is_collection: bool,
    is_optional: bool,
    complexes: &HashMap<(String, String), String>,
    enums: &HashMap<(String, String), String>,
) -> String {
    let core = if qname.namespace_uri == XML_SCHEMA_NS {
        match qname.local_name.as_str() {
            "int" => "i32".to_owned(),
            "long" | "integer" => "i64".to_owned(),
            "short" => "i16".to_owned(),
            "byte" => "i8".to_owned(),
            "unsignedInt" => "u32".to_owned(),
            "unsignedLong" => "u64".to_owned(),
            "unsignedShort" => "u16".to_owned(),
            "unsignedByte" => "u8".to_owned(),
            "boolean" => "bool".to_owned(),
            "double" => "f64".to_owned(),
            "float" => "f32".to_owned(),
            "base64Binary" => "Vec<u8>".to_owned(),
            _ => "String".to_owned(),
        }
    } else if let Some(ct_name) =
        complexes.get(&(qname.namespace_uri.clone(), qname.local_name.clone()))
    {
        ct_name.clone()
    } else if let Some(en_name) =
        enums.get(&(qname.namespace_uri.clone(), qname.local_name.clone()))
    {
        en_name.clone()
    } else {
        "String".to_owned()
    };

    if is_collection {
        format!("Vec<{core}>")
    } else if is_optional {
        format!("Option<{core}>")
    } else {
        core
    }
}
