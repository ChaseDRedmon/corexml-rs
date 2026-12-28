//! Integration tests for `corexml-wsdl`: WSDL 1.1 & 2.0 parsing, inline XSD compilation,
//! catalog-jailed imports, cycle rejection, fail-closed RPC rejection, DTD rejection, and
//! safe Rust stub codegen.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_catalogs::{CatalogRestrictedResolver, XmlCatalog, XmlCatalogOptions};
use corexml_core::ScrubbedBuf;
use corexml_wsdl::{
    WsdlCodegenOptions, WsdlFailureKind, WsdlParseOptions, WsdlSoapVersion,
    generate_wsdl11_rust_stubs, generate_wsdl20_rust_stubs, parse_wsdl11,
    parse_wsdl11_from_catalog, parse_wsdl20, sanitize_rust_field_name, sanitize_rust_fn_name,
    sanitize_rust_type_name,
};

const WSDL11_DOC_LITERAL: &str = r#"
<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"
                  xmlns:soap12="http://schemas.xmlsoap.org/wsdl/soap12/"
                  xmlns:xs="http://www.w3.org/2001/XMLSchema"
                  xmlns:tns="urn:example:patient"
                  targetNamespace="urn:example:patient"
                  name="PatientService">
  <wsdl:types>
    <xs:schema targetNamespace="urn:example:patient" elementFormDefault="qualified">
      <xs:element name="LookupReq" type="xs:string"/>
      <xs:element name="LookupResp" type="xs:string"/>
    </xs:schema>
  </wsdl:types>
  <wsdl:message name="LookupRequest">
    <wsdl:part name="type" element="tns:LookupReq"/>
  </wsdl:message>
  <wsdl:message name="LookupResponse">
    <wsdl:part name="parameters" element="tns:LookupResp"/>
  </wsdl:message>
  <wsdl:portType name="PatientPort">
    <wsdl:operation name="match">
      <wsdl:input message="tns:LookupRequest"/>
      <wsdl:output message="tns:LookupResponse"/>
    </wsdl:operation>
  </wsdl:portType>
  <wsdl:binding name="PatientSoap12Binding" type="tns:PatientPort">
    <soap12:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <wsdl:operation name="match">
      <soap12:operation soapAction="urn:example:patient:match"/>
      <wsdl:input><soap12:body use="literal"/></wsdl:input>
      <wsdl:output><soap12:body use="literal"/></wsdl:output>
    </wsdl:operation>
  </wsdl:binding>
  <wsdl:service name="PatientService">
    <wsdl:port name="PatientSoap12Port" binding="tns:PatientSoap12Binding">
      <soap12:address location="https://example.org/patient"/>
    </wsdl:port>
  </wsdl:service>
</wsdl:definitions>"#;

#[test]
fn parses_wsdl11_compiles_inline_xsd_and_generates_safe_rust_stubs() {
    let opts = WsdlParseOptions::default();
    let doc = parse_wsdl11(WSDL11_DOC_LITERAL.as_bytes(), &opts, Some("root.wsdl")).unwrap();
    assert_eq!(doc.name.as_deref(), Some("PatientService"));
    assert!(doc.compiled_schema.is_some());
    assert_eq!(
        doc.bindings.first().unwrap().soap_version,
        WsdlSoapVersion::Soap12
    );
    assert_eq!(
        doc.bindings
            .first()
            .unwrap()
            .operations
            .first()
            .unwrap()
            .soap_action
            .as_deref(),
        Some("urn:example:patient:match")
    );

    let code = generate_wsdl11_rust_stubs(&doc, &WsdlCodegenOptions::default()).unwrap();
    assert!(code.contains("pub struct LookupRequest"));
    assert!(code.contains("pub r#type: Vec<u8>"));
    assert!(code.contains("fn r#match(&self, req: &LookupRequest) -> Result<LookupResponse"));
    assert!(code.contains("pub const PATIENT_SOAP12_BINDING_MATCH_ACTION: &str"));
}

#[test]
fn parses_wsdl20_and_generates_rust_client_trait() {
    let xml = r#"
<description xmlns="http://www.w3.org/ns/wsdl"
             xmlns:wsoap="http://www.w3.org/ns/wsdl/soap"
             xmlns:tns="urn:example:v2"
             targetNamespace="urn:example:v2">
  <interface name="EchoInterface">
    <operation name="Ping" pattern="http://www.w3.org/ns/wsdl/in-out"/>
  </interface>
  <binding name="EchoBinding" interface="tns:EchoInterface" wsoap:version="1.2">
    <operation ref="tns:Ping" wsoap:action="urn:ping"/>
  </binding>
  <service name="EchoService" interface="tns:EchoInterface">
    <endpoint name="EchoEp" binding="tns:EchoBinding" address="https://example.org/echo"/>
  </service>
</description>"#;
    let doc = parse_wsdl20(xml.as_bytes(), &WsdlParseOptions::default(), None).unwrap();
    assert_eq!(doc.interfaces.len(), 1);
    assert_eq!(
        doc.bindings.first().unwrap().soap_version,
        WsdlSoapVersion::Soap12
    );
    let stubs = generate_wsdl20_rust_stubs(&doc, &WsdlCodegenOptions::default()).unwrap();
    assert!(stubs.contains("pub trait EchoInterfaceClient"));
    assert!(stubs.contains("fn ping(&self, req: &[u8]) -> Result<Vec<u8>, Self::Error>;"));
}

#[test]
fn catalog_jailed_import_and_cycle_and_missing_resolver_fail_closed() {
    let root_wsdl = br#"<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" targetNamespace="urn:a"><wsdl:import namespace="urn:b" location="sub.wsdl"/></wsdl:definitions>"#;
    let sub_wsdl = br#"<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" targetNamespace="urn:b"><wsdl:portType name="SubPort"><wsdl:operation name="Op"/></wsdl:portType></wsdl:definitions>"#;
    let cycle_wsdl = br#"<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" targetNamespace="urn:b"><wsdl:import namespace="urn:a" location="root.wsdl"/></wsdl:definitions>"#;

    // No resolver -> ExternalResolutionFailed.
    assert_eq!(
        parse_wsdl11(root_wsdl, &WsdlParseOptions::default(), Some("root.wsdl"))
            .unwrap_err()
            .kind,
        WsdlFailureKind::ExternalResolutionFailed
    );

    let catalog = XmlCatalog::parse(
        br#"<catalog xmlns="urn:oasis:names:tc:entity:xmlns:xml:catalog"/>"#,
        &XmlCatalogOptions::default(),
        None,
    )
    .unwrap();
    let resolver = CatalogRestrictedResolver::from_provider(
        catalog.clone(),
        move |uri| {
            let bytes: &[u8] = match uri {
                "root.wsdl" => root_wsdl,
                "sub.wsdl" => sub_wsdl,
                _ => return None,
            };
            let mut b = ScrubbedBuf::with_capacity(bytes.len());
            b.extend_from_slice(bytes);
            Some(b)
        },
        XmlCatalogOptions::default(),
    );
    let doc =
        parse_wsdl11_from_catalog("root.wsdl", &resolver, &WsdlParseOptions::default()).unwrap();
    assert_eq!(doc.port_types.len(), 1);
    assert_eq!(doc.port_types.first().unwrap().name, "SubPort");

    let cycle_resolver = CatalogRestrictedResolver::from_provider(
        catalog,
        move |uri| {
            let bytes: &[u8] = match uri {
                "root.wsdl" => root_wsdl,
                "sub.wsdl" => cycle_wsdl,
                _ => return None,
            };
            let mut b = ScrubbedBuf::with_capacity(bytes.len());
            b.extend_from_slice(bytes);
            Some(b)
        },
        XmlCatalogOptions::default(),
    );
    assert_eq!(
        parse_wsdl11_from_catalog("root.wsdl", &cycle_resolver, &WsdlParseOptions::default())
            .unwrap_err()
            .kind,
        WsdlFailureKind::CyclicImport
    );
}

#[test]
fn rejects_rpc_encoded_rpc_literal_and_dtd() {
    let opts = WsdlParseOptions::default();
    let rpc_enc = br#"<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" xmlns:tns="urn:x" targetNamespace="urn:x"><wsdl:binding name="B" type="tns:P"><soap:binding style="rpc"/><wsdl:operation name="O"><wsdl:input><soap:body use="encoded" encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"/></wsdl:input></wsdl:operation></wsdl:binding></wsdl:definitions>"#;
    assert_eq!(
        parse_wsdl11(rpc_enc, &opts, None).unwrap_err().kind,
        WsdlFailureKind::RpcEncodedProhibited
    );

    let rpc_lit = br#"<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" xmlns:tns="urn:x" targetNamespace="urn:x"><wsdl:binding name="B" type="tns:P"><soap:binding style="rpc"/><wsdl:operation name="O"><wsdl:input><soap:body use="literal"/></wsdl:input></wsdl:operation></wsdl:binding></wsdl:definitions>"#;
    assert_eq!(
        parse_wsdl11(rpc_lit, &opts, None).unwrap_err().kind,
        WsdlFailureKind::UnsupportedBindingStyle
    );

    let dtd = br#"<!DOCTYPE wsdl:definitions><wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"/>"#;
    assert_eq!(
        parse_wsdl11(dtd, &opts, None).unwrap_err().kind,
        WsdlFailureKind::DtdProhibited
    );
}

#[test]
fn sanitizer_escapes_keywords_digits_and_injection() {
    assert_eq!(sanitize_rust_type_name("123-foo\nbar"), "T123FooBar");
    assert_eq!(sanitize_rust_type_name("fn"), "Fn");
    assert_eq!(sanitize_rust_fn_name("match"), "r#match");
    assert_eq!(sanitize_rust_field_name("99-value; drop"), "_99_value_drop");
}
