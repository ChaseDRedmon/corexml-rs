//! Bounded, zero-`unsafe`, offline-only WSDL 1.1 (Document/Literal SOAP 1.1 & 1.2) and
//! WSDL 2.0 parser with catalog-jailed imports, inline XSD 1.0 compilation via `XmlSchemaSet`,
//! [`WsdlIdentifierSanitizer`], and idiomatic Rust client/server stub generation ported from
//! `CoreXml.Wsdl`.

#![forbid(unsafe_code)]

pub mod codegen;
pub mod models;
pub mod parser;
pub mod sanitizer;

pub use codegen::{
    WsdlCodegenOptions, WsdlGeneratedRust, generate_wsdl11_rust_module, generate_wsdl11_rust_stubs,
    generate_wsdl20_rust_module, generate_wsdl20_rust_stubs,
};
pub use models::{
    SOAP_HTTP_TRANSPORT, SOAP11_ENCODING_NS, SOAP11_ENVELOPE_NS, SOAP12_ENVELOPE_NS, WSDL11_NS,
    WSDL11_SOAP11_NS, WSDL11_SOAP12_NS, WSDL20_NS, WSDL20_RPC_STYLE, WSDL20_SOAP_NS, Wsdl11Binding,
    Wsdl11BindingFault, Wsdl11BindingOperation, Wsdl11Document, Wsdl11FaultRef,
    Wsdl11HeaderBinding, Wsdl11Import, Wsdl11Message, Wsdl11MessagePart, Wsdl11Operation,
    Wsdl11Port, Wsdl11PortType, Wsdl11Service, Wsdl20Binding, Wsdl20BindingFault,
    Wsdl20BindingOperation, Wsdl20Document, Wsdl20Endpoint, Wsdl20Fault, Wsdl20Import,
    Wsdl20Interface, Wsdl20Operation, Wsdl20Service, WsdlBindingStyle, WsdlBodyUse, WsdlError,
    WsdlFailureKind, WsdlParseOptions, WsdlQName, WsdlSchemaDocument, WsdlSoapVersion,
    XML_SCHEMA_NS,
};
pub use parser::{
    parse_wsdl11, parse_wsdl11_from_catalog, parse_wsdl20, parse_wsdl20_from_catalog,
};
pub use sanitizer::{
    WsdlIdentifierSanitizer, escape_rust_string_literal, make_unique_ident,
    sanitize_rust_field_name, sanitize_rust_fn_name, sanitize_rust_module_name,
    sanitize_rust_type_name,
};
