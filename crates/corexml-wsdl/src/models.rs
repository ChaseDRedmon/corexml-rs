//! Protocol constants, error types, options, and AST models for WSDL 1.1 and WSDL 2.0.

use corexml_catalogs::CatalogRestrictedResolver;
use corexml_core::ScrubbedBuf;
use corexml_schema::XmlCompiledSchema;
use thiserror::Error;

/// WSDL 1.1 XML namespace URI.
pub const WSDL11_NS: &str = "http://schemas.xmlsoap.org/wsdl/";
/// WSDL 1.1 SOAP 1.1 binding namespace URI.
pub const WSDL11_SOAP11_NS: &str = "http://schemas.xmlsoap.org/wsdl/soap/";
/// WSDL 1.1 SOAP 1.2 binding namespace URI.
pub const WSDL11_SOAP12_NS: &str = "http://schemas.xmlsoap.org/wsdl/soap12/";
/// SOAP 1.1 Section 5 encoding namespace URI (rejected by default).
pub const SOAP11_ENCODING_NS: &str = "http://schemas.xmlsoap.org/soap/encoding/";
/// SOAP HTTP transport URI.
pub const SOAP_HTTP_TRANSPORT: &str = "http://schemas.xmlsoap.org/soap/http";
/// SOAP 1.1 envelope namespace URI.
pub const SOAP11_ENVELOPE_NS: &str = "http://schemas.xmlsoap.org/soap/envelope/";
/// SOAP 1.2 envelope namespace URI.
pub const SOAP12_ENVELOPE_NS: &str = "http://www.w3.org/2003/05/soap-envelope";
/// WSDL 2.0 core namespace URI.
pub const WSDL20_NS: &str = "http://www.w3.org/ns/wsdl";
/// WSDL 2.0 SOAP binding namespace URI.
pub const WSDL20_SOAP_NS: &str = "http://www.w3.org/ns/wsdl/soap";
/// WSDL 2.0 RPC operation style URI.
pub const WSDL20_RPC_STYLE: &str = "http://www.w3.org/ns/wsdl/style/rpc";
/// W3C XML Schema namespace URI.
pub const XML_SCHEMA_NS: &str = "http://www.w3.org/2001/XMLSchema";

/// Failure category for offline WSDL parsing and stub generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WsdlFailureKind {
    /// Malformed XML or invalid WSDL syntax.
    SyntaxError,
    /// DTD declaration or entity expansion rejected.
    DtdProhibited,
    /// Configured byte, depth, import, document, or operation limit exceeded.
    LimitExceeded,
    /// External import/include failed or was blocked because no catalog resolver was provided.
    ExternalResolutionFailed,
    /// RPC/Encoded binding or SOAP encoding style was rejected fail-closed.
    RpcEncodedProhibited,
    /// Non-Document/Literal binding style was rejected.
    UnsupportedBindingStyle,
    /// Cyclic WSDL import/include detected.
    CyclicImport,
    /// Embedded or catalog-resolved XSD 1.0 compilation failed.
    SchemaCompilationFailed,
    /// Document violated required WSDL structure rules.
    InvalidDocument,
}

/// Privacy-safe WSDL error (never echoes raw XML payload contents).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("WSDL error ({kind:?}): {code}")]
pub struct WsdlError {
    /// Structured failure category.
    pub kind: WsdlFailureKind,
    /// Stable diagnostic code.
    pub code: &'static str,
}

impl WsdlError {
    /// Constructs a new [`WsdlError`].
    #[must_use]
    pub const fn new(kind: WsdlFailureKind, code: &'static str) -> Self {
        Self { kind, code }
    }
}

/// Qualified XML name referenced inside a WSDL document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct WsdlQName {
    /// Namespace URI (empty for unqualified).
    pub namespace_uri: String,
    /// Local name.
    pub local_name: String,
}

impl WsdlQName {
    /// Returns `true` when `local_name` is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.local_name.is_empty()
    }
}

/// SOAP version detected on a WSDL binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WsdlSoapVersion {
    /// SOAP 1.1.
    Soap11,
    /// SOAP 1.2.
    Soap12,
}

/// WSDL 1.1 binding style.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WsdlBindingStyle {
    /// Document style (default).
    Document,
    /// RPC style.
    Rpc,
}

/// WSDL 1.1 SOAP body encoding use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WsdlBodyUse {
    /// Literal XML Schema use (default).
    Literal,
    /// SOAP Section 5 encoded use (rejected by default).
    Encoded,
}

/// Security and resource bounds for offline WSDL 1.1 and WSDL 2.0 parsing.
#[derive(Debug, Clone)]
pub struct WsdlParseOptions<'a> {
    /// Optional catalog-restricted resolver used for all imports, includes, and external schemas.
    pub resolver: Option<&'a CatalogRestrictedResolver>,
    /// Allow RPC/Encoded bindings (default `false`; fail-closed).
    pub allow_rpc_encoded: bool,
    /// Allow RPC/Literal bindings (default `false`; fail-closed).
    pub allow_rpc_literal: bool,
    /// Compile embedded and catalog-resolved XSD 1.0 schemas via `XmlSchemaSet` (default `true`).
    pub compile_schemas: bool,
    /// Maximum byte length of any single WSDL or schema document (default 16 MiB).
    pub max_document_bytes: usize,
    /// Maximum cumulative byte length across imported documents (default 64 MiB).
    pub max_total_bytes: usize,
    /// Maximum XML element nesting depth (default 64).
    pub max_depth: usize,
    /// Maximum import/include recursion depth (default 16).
    pub max_import_depth: usize,
    /// Maximum WSDL documents parsed per root call (default 64).
    pub max_documents: usize,
    /// Maximum operations allowed across a WSDL graph (default 1,024).
    pub max_operations: usize,
}

impl Default for WsdlParseOptions<'_> {
    fn default() -> Self {
        Self {
            resolver: None,
            allow_rpc_encoded: false,
            allow_rpc_literal: false,
            compile_schemas: true,
            max_document_bytes: 16 * 1024 * 1024,
            max_total_bytes: 64 * 1024 * 1024,
            max_depth: 64,
            max_import_depth: 16,
            max_documents: 64,
            max_operations: 1_024,
        }
    }
}

impl WsdlParseOptions<'_> {
    /// Validates that all configured limits are positive.
    pub fn validate(&self) -> Result<(), WsdlError> {
        if self.max_document_bytes == 0
            || self.max_total_bytes == 0
            || self.max_depth == 0
            || self.max_import_depth == 0
            || self.max_documents == 0
            || self.max_operations == 0
        {
            return Err(WsdlError::new(
                WsdlFailureKind::LimitExceeded,
                "CXML_WSDL_INVALID_LIMIT",
            ));
        }
        Ok(())
    }
}

/// Embedded XML Schema extracted from a WSDL `<types>` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsdlSchemaDocument {
    /// Declared `targetNamespace`, if any.
    pub target_namespace: Option<String>,
    /// Owning document URI or virtual key, if supplied.
    pub source_uri: Option<String>,
    /// Standalone UTF-8 XML bytes in zero-on-drop memory.
    pub utf8_xml: ScrubbedBuf,
}

/// WSDL 1.1 `<import>` declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wsdl11Import {
    /// Optional imported namespace URI.
    pub namespace: Option<String>,
    /// Import location URI.
    pub location: String,
}

/// WSDL 1.1 message `<part>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wsdl11MessagePart {
    /// Part name.
    pub name: String,
    /// Optional element QName reference.
    pub element: Option<WsdlQName>,
    /// Optional type QName reference.
    pub part_type: Option<WsdlQName>,
}

/// WSDL 1.1 `<message>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wsdl11Message {
    /// Message local name.
    pub name: String,
    /// Owning target namespace.
    pub namespace_uri: String,
    /// Message parts.
    pub parts: Vec<Wsdl11MessagePart>,
}

/// WSDL 1.1 operation fault reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wsdl11FaultRef {
    /// Fault name.
    pub name: String,
    /// Referenced message QName.
    pub message: WsdlQName,
}

/// WSDL 1.1 `<portType>/<operation>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wsdl11Operation {
    /// Operation name.
    pub name: String,
    /// Optional input message QName.
    pub input_message: Option<WsdlQName>,
    /// Optional output message QName.
    pub output_message: Option<WsdlQName>,
    /// Declared fault references.
    pub faults: Vec<Wsdl11FaultRef>,
}

/// WSDL 1.1 `<portType>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wsdl11PortType {
    /// PortType name.
    pub name: String,
    /// Owning target namespace.
    pub namespace_uri: String,
    /// Declared operations.
    pub operations: Vec<Wsdl11Operation>,
}

/// WSDL 1.1 SOAP header binding (`<soap:header>` or `<soap12:header>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wsdl11HeaderBinding {
    /// Referenced message QName.
    pub message: WsdlQName,
    /// Part name inside the referenced message.
    pub part: String,
    /// Body use (`Literal` or `Encoded`).
    pub use_kind: WsdlBodyUse,
    /// Optional `encodingStyle`.
    pub encoding_style: Option<String>,
}

/// WSDL 1.1 SOAP fault binding (`<soap:fault>` or `<soap12:fault>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wsdl11BindingFault {
    /// Fault name.
    pub name: String,
    /// Fault body use (`Literal` or `Encoded`).
    pub use_kind: WsdlBodyUse,
    /// Optional `encodingStyle`.
    pub encoding_style: Option<String>,
}

/// WSDL 1.1 bound SOAP operation metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wsdl11BindingOperation {
    /// Operation name.
    pub name: String,
    /// Optional `soapAction` URI.
    pub soap_action: Option<String>,
    /// Optional SOAP 1.2 `soapActionRequired` flag.
    pub soap_action_required: Option<bool>,
    /// Effective binding style.
    pub style: WsdlBindingStyle,
    /// Input body use.
    pub input_use: WsdlBodyUse,
    /// Output body use.
    pub output_use: WsdlBodyUse,
    /// Optional input `encodingStyle`.
    pub input_encoding_style: Option<String>,
    /// Optional output `encodingStyle`.
    pub output_encoding_style: Option<String>,
    /// SOAP input headers bound on this operation.
    pub input_headers: Vec<Wsdl11HeaderBinding>,
    /// SOAP output headers bound on this operation.
    pub output_headers: Vec<Wsdl11HeaderBinding>,
    /// Fault names bound on this operation.
    pub fault_names: Vec<String>,
    /// Detailed SOAP fault bindings on this operation.
    pub bound_faults: Vec<Wsdl11BindingFault>,
}

/// WSDL 1.1 `<binding>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wsdl11Binding {
    /// Binding name.
    pub name: String,
    /// Owning target namespace.
    pub namespace_uri: String,
    /// Referenced `portType` QName.
    pub port_type: WsdlQName,
    /// Detected SOAP version.
    pub soap_version: WsdlSoapVersion,
    /// Default binding style.
    pub style: WsdlBindingStyle,
    /// Optional transport URI.
    pub transport: Option<String>,
    /// Bound operations.
    pub operations: Vec<Wsdl11BindingOperation>,
}

/// WSDL 1.1 `<service>/<port>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wsdl11Port {
    /// Port name.
    pub name: String,
    /// Referenced binding QName.
    pub binding: WsdlQName,
    /// SOAP version detected on `<soap:address>` / `<soap12:address>`.
    pub soap_version: WsdlSoapVersion,
    /// Optional endpoint address URI.
    pub address: Option<String>,
}

/// WSDL 1.1 `<service>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wsdl11Service {
    /// Service name.
    pub name: String,
    /// Owning target namespace.
    pub namespace_uri: String,
    /// Service ports.
    pub ports: Vec<Wsdl11Port>,
}

/// Parsed WSDL 1.1 document graph with optional compiled XSD 1.0 schema.
#[derive(Debug)]
pub struct Wsdl11Document {
    /// Optional definitions `name`.
    pub name: Option<String>,
    /// Root `targetNamespace`.
    pub target_namespace: String,
    /// Root document URI or virtual key, if supplied.
    pub document_uri: Option<String>,
    /// Declared WSDL 1.1 imports.
    pub imports: Vec<Wsdl11Import>,
    /// Embedded and imported XML Schema documents.
    pub schemas: Vec<WsdlSchemaDocument>,
    /// Compiled XSD 1.0 schema when `compile_schemas` is enabled and schemas are present.
    pub compiled_schema: Option<XmlCompiledSchema>,
    /// Parsed messages.
    pub messages: Vec<Wsdl11Message>,
    /// Parsed portTypes.
    pub port_types: Vec<Wsdl11PortType>,
    /// Parsed SOAP bindings.
    pub bindings: Vec<Wsdl11Binding>,
    /// Parsed services.
    pub services: Vec<Wsdl11Service>,
}

/// WSDL 2.0 interface fault definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wsdl20Fault {
    /// Fault name.
    pub name: String,
    /// Optional element QName.
    pub element: Option<WsdlQName>,
}

/// WSDL 2.0 `<import>` declaration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wsdl20Import {
    /// Imported target namespace URI (required by WSDL 2.0 §4.2).
    pub namespace: String,
    /// Optional location URI.
    pub location: Option<String>,
}

/// WSDL 2.0 `<binding>/<fault>` SOAP fault binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wsdl20BindingFault {
    /// Referenced interface fault QName.
    pub fault_ref: WsdlQName,
    /// Optional `wsoap:code` QName/token.
    pub soap_code: Option<String>,
    /// Optional `wsoap:subcodes` list.
    pub soap_subcodes: Vec<String>,
}

/// WSDL 2.0 interface operation definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wsdl20Operation {
    /// Operation name.
    pub name: String,
    /// Optional MEP URI (`pattern`).
    pub pattern: Option<String>,
    /// Optional operation style URI (`style`).
    pub style: Option<String>,
    /// Optional WSDL 2.0 `wsdlx:safe` / `safe` flag.
    pub safe: Option<bool>,
    /// Optional input element QName.
    pub input_element: Option<WsdlQName>,
    /// Optional output element QName.
    pub output_element: Option<WsdlQName>,
    /// Optional `infault` references.
    pub in_fault_refs: Vec<WsdlQName>,
    /// Optional `outfault` references.
    pub out_fault_refs: Vec<WsdlQName>,
}

/// WSDL 2.0 `<interface>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wsdl20Interface {
    /// Interface name.
    pub name: String,
    /// Owning target namespace.
    pub namespace_uri: String,
    /// Extended base interface QNames.
    pub extends: Vec<WsdlQName>,
    /// Interface faults.
    pub faults: Vec<Wsdl20Fault>,
    /// Interface operations.
    pub operations: Vec<Wsdl20Operation>,
}

/// WSDL 2.0 bound operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wsdl20BindingOperation {
    /// Referenced interface operation QName.
    pub operation_ref: WsdlQName,
    /// Optional SOAP action URI.
    pub soap_action: Option<String>,
    /// Optional SOAP MEP URI.
    pub soap_mep: Option<String>,
}

/// WSDL 2.0 `<binding>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wsdl20Binding {
    /// Binding name.
    pub name: String,
    /// Owning target namespace.
    pub namespace_uri: String,
    /// Referenced interface QName.
    pub interface_ref: WsdlQName,
    /// Optional binding `type` URI.
    pub binding_type: Option<String>,
    /// SOAP version.
    pub soap_version: WsdlSoapVersion,
    /// Optional SOAP protocol URI.
    pub soap_protocol: Option<String>,
    /// Optional default SOAP MEP URI (`wsoap:mepDefault`).
    pub soap_mep_default: Option<String>,
    /// Bound SOAP faults.
    pub faults: Vec<Wsdl20BindingFault>,
    /// Bound operations.
    pub operations: Vec<Wsdl20BindingOperation>,
}

/// WSDL 2.0 `<service>/<endpoint>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wsdl20Endpoint {
    /// Endpoint name.
    pub name: String,
    /// Referenced binding QName.
    pub binding_ref: WsdlQName,
    /// Optional endpoint address URI.
    pub address: Option<String>,
}

/// WSDL 2.0 `<service>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wsdl20Service {
    /// Service name.
    pub name: String,
    /// Owning target namespace.
    pub namespace_uri: String,
    /// Referenced interface QName.
    pub interface_ref: WsdlQName,
    /// Service endpoints.
    pub endpoints: Vec<Wsdl20Endpoint>,
}

/// Parsed WSDL 2.0 document graph with optional compiled XSD 1.0 schema.
#[derive(Debug)]
pub struct Wsdl20Document {
    /// Root `targetNamespace`.
    pub target_namespace: String,
    /// Root document URI or virtual key, if supplied.
    pub document_uri: Option<String>,
    /// Declared WSDL 2.0 imports.
    pub imports: Vec<Wsdl20Import>,
    /// Declared WSDL 2.0 include locations.
    pub includes: Vec<String>,
    /// Embedded and imported XML Schema documents.
    pub schemas: Vec<WsdlSchemaDocument>,
    /// Compiled XSD 1.0 schema when `compile_schemas` is enabled and schemas are present.
    pub compiled_schema: Option<XmlCompiledSchema>,
    /// Parsed interfaces.
    pub interfaces: Vec<Wsdl20Interface>,
    /// Parsed bindings.
    pub bindings: Vec<Wsdl20Binding>,
    /// Parsed services.
    pub services: Vec<Wsdl20Service>,
}

impl Wsdl20Document {
    /// Resolves all operations for `iface`, including operations transitively inherited via
    /// `<interface extends="...">` (cycle-safe, preserving declaration order and deduplicating
    /// by operation name).
    #[must_use]
    pub fn resolved_interface_operations(&self, iface: &Wsdl20Interface) -> Vec<Wsdl20Operation> {
        let mut visited = std::collections::HashSet::new();
        let mut seen_ops = std::collections::HashSet::new();
        let mut out = Vec::new();
        self.collect_iface_ops(iface, &mut visited, &mut seen_ops, &mut out);
        out
    }

    fn collect_iface_ops(
        &self,
        iface: &Wsdl20Interface,
        visited: &mut std::collections::HashSet<(String, String)>,
        seen_ops: &mut std::collections::HashSet<String>,
        out: &mut Vec<Wsdl20Operation>,
    ) {
        let key = (iface.namespace_uri.clone(), iface.name.clone());
        if !visited.insert(key) {
            return;
        }
        for base_qname in &iface.extends {
            if let Some(base) = self.interfaces.iter().find(|i| {
                i.name == base_qname.local_name
                    && (base_qname.namespace_uri.is_empty()
                        || i.namespace_uri == base_qname.namespace_uri)
            }) {
                self.collect_iface_ops(base, visited, seen_ops, out);
            }
        }
        for op in &iface.operations {
            if seen_ops.insert(op.name.clone()) {
                out.push(op.clone());
            }
        }
    }
}
