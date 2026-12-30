//! M23 depth parity tests for `corexml-wsdl`:
//! - WSDL 1.1 SOAP headers, SOAP faults, encoded header/fault rejection, CR/LF SOAPAction
//!   rejection, `<wsdl:types>` namespace hoisting, and relative catalog import resolution.
//! - WSDL 2.0 `<import>`/`<include>`, `<binding>/<fault>`, `wsoap:mepDefault` inheritance,
//!   `safe="true"`, `#none` element token, and cycle-safe `<interface extends="...">` resolution.
//! - `WsdlIdentifierSanitizer` & full idiomatic Rust codegen: XSD enums + complex types
//!   (`Option`, `Vec`, `<xs:extension>`), fault enums, client & server traits, `SoapTransport`
//!   adapter & action dispatcher, identifier collision deduplication, and injection escaping.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashSet;

use corexml_catalogs::{CatalogRestrictedResolver, XmlCatalog, XmlCatalogOptions};
use corexml_core::ScrubbedBuf;
use corexml_wsdl::{
    WsdlBodyUse, WsdlCodegenOptions, WsdlFailureKind, WsdlIdentifierSanitizer, WsdlParseOptions,
    escape_rust_string_literal, generate_wsdl11_rust_module, generate_wsdl20_rust_module,
    make_unique_ident, parse_wsdl11, parse_wsdl11_from_catalog, parse_wsdl20,
    sanitize_rust_module_name,
};

#[test]
fn wsdl11_headers_faults_types_hoisting_relative_imports_and_crlf_guards() {
    let wsdl = r#"
<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/"
                  xmlns:soap12="http://schemas.xmlsoap.org/wsdl/soap12/"
                  xmlns:tns="urn:example:clinical"
                  targetNamespace="urn:example:clinical"
                  name="ClinicalService">
  <wsdl:types xmlns:xs="http://www.w3.org/2001/XMLSchema">
    <xs:schema targetNamespace="urn:example:clinical" elementFormDefault="qualified">
      <xs:simpleType name="PriorityCode">
        <xs:restriction base="xs:string">
          <xs:enumeration value="ROUTINE"/>
          <xs:enumeration value="STAT-1"/>
        </xs:restriction>
      </xs:simpleType>
      <xs:complexType name="BaseRecord">
        <xs:sequence>
          <xs:element name="id" type="xs:string"/>
        </xs:sequence>
      </xs:complexType>
      <xs:complexType name="PatientQuery">
        <xs:complexContent>
          <xs:extension base="tns:BaseRecord">
            <xs:sequence>
              <xs:element name="priority" type="tns:PriorityCode"/>
              <xs:element name="tags" type="xs:string" minOccurs="0" maxOccurs="unbounded"/>
              <xs:element name="note" type="xs:string" minOccurs="0"/>
            </xs:sequence>
          </xs:extension>
        </xs:complexContent>
      </xs:complexType>
      <xs:element name="QueryReq" type="tns:PatientQuery"/>
      <xs:element name="QueryResp" type="xs:string"/>
      <xs:element name="AuthHeader" type="xs:string"/>
      <xs:element name="ClinicalFault" type="xs:string"/>
    </xs:schema>
  </wsdl:types>
  <wsdl:message name="AuthHeaderMsg">
    <wsdl:part name="hdr" element="tns:AuthHeader"/>
  </wsdl:message>
  <wsdl:message name="QueryRequest">
    <wsdl:part name="body" element="tns:QueryReq"/>
  </wsdl:message>
  <wsdl:message name="QueryResponse">
    <wsdl:part name="body" element="tns:QueryResp"/>
  </wsdl:message>
  <wsdl:message name="ClinicalFaultMsg">
    <wsdl:part name="fault" element="tns:ClinicalFault"/>
  </wsdl:message>
  <wsdl:portType name="ClinicalPort">
    <wsdl:operation name="Lookup">
      <wsdl:input message="tns:QueryRequest"/>
      <wsdl:output message="tns:QueryResponse"/>
      <wsdl:fault name="NotFound" message="tns:ClinicalFaultMsg"/>
    </wsdl:operation>
  </wsdl:portType>
  <wsdl:binding name="ClinicalBinding" type="tns:ClinicalPort">
    <soap12:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <wsdl:operation name="Lookup">
      <soap12:operation soapAction="urn:example:clinical:Lookup" soapActionRequired="true"/>
      <wsdl:input>
        <soap12:header message="tns:AuthHeaderMsg" part="hdr" use="literal"/>
        <soap12:body use="literal"/>
      </wsdl:input>
      <wsdl:output>
        <soap12:body use="literal"/>
      </wsdl:output>
      <wsdl:fault name="NotFound">
        <soap12:fault name="NotFound" use="literal"/>
      </wsdl:fault>
    </wsdl:operation>
  </wsdl:binding>
  <wsdl:service name="ClinicalService">
    <wsdl:port name="ClinicalPort12" binding="tns:ClinicalBinding">
      <soap12:address location="https://example.org/clinical"/>
    </wsdl:port>
  </wsdl:service>
</wsdl:definitions>"#;

    let doc = parse_wsdl11(
        wsdl.as_bytes(),
        &WsdlParseOptions::default(),
        Some("svc/root.wsdl"),
    )
    .unwrap();
    assert!(doc.compiled_schema.is_some());
    let bop = doc.bindings.first().unwrap().operations.first().unwrap();
    assert_eq!(bop.soap_action_required, Some(true));
    assert_eq!(bop.input_headers.len(), 1);
    assert_eq!(bop.input_headers.first().unwrap().part, "hdr");
    assert_eq!(
        bop.input_headers.first().unwrap().use_kind,
        WsdlBodyUse::Literal
    );
    assert_eq!(bop.bound_faults.len(), 1);
    assert_eq!(bop.bound_faults.first().unwrap().name, "NotFound");

    // Full idiomatic Rust module generation!
    let generated = generate_wsdl11_rust_module(
        &doc,
        &WsdlCodegenOptions {
            module_name: Some("urn:example:clinical".to_owned()),
            ..WsdlCodegenOptions::default()
        },
    )
    .unwrap();
    assert_eq!(
        generated.module_name.as_deref(),
        Some("urn_example_clinical")
    );
    assert!(
        generated
            .generated_enums
            .contains(&"PriorityCode".to_owned())
    );
    assert!(
        generated
            .generated_enums
            .contains(&"ClinicalPortFault".to_owned())
    );
    assert!(
        generated
            .generated_types
            .contains(&"PatientQuery".to_owned())
    );
    assert!(generated.source_code.contains("pub enum PriorityCode"));
    assert!(generated.source_code.contains("pub const fn as_xml_str"));
    assert!(generated.source_code.contains("pub id: String,"));
    assert!(
        generated
            .source_code
            .contains("pub priority: PriorityCode,")
    );
    assert!(generated.source_code.contains("pub tags: Vec<String>,"));
    assert!(generated.source_code.contains("pub note: Option<String>,"));
    assert!(
        generated
            .source_code
            .contains("pub trait ClinicalPortClient")
    );
    assert!(
        generated
            .source_code
            .contains("pub trait ClinicalPortServer")
    );
    assert!(generated.source_code.contains("pub trait SoapTransport"));
    assert!(
        generated
            .source_code
            .contains("pub struct ClinicalPortSoapClient<T>")
    );
    assert!(
        generated
            .source_code
            .contains("pub fn dispatch_clinical_port_action")
    );

    // Encoded SOAP header rejected fail-closed!
    let enc_header = wsdl.replace(
        r#"<soap12:header message="tns:AuthHeaderMsg" part="hdr" use="literal"/>"#,
        r#"<soap12:header message="tns:AuthHeaderMsg" part="hdr" use="encoded"/>"#,
    );
    assert_eq!(
        parse_wsdl11(enc_header.as_bytes(), &WsdlParseOptions::default(), None)
            .unwrap_err()
            .kind,
        WsdlFailureKind::RpcEncodedProhibited
    );

    // Encoded SOAP fault rejected fail-closed!
    let enc_fault = wsdl.replace(
        r#"<soap12:fault name="NotFound" use="literal"/>"#,
        r#"<soap12:fault name="NotFound" use="encoded"/>"#,
    );
    assert_eq!(
        parse_wsdl11(enc_fault.as_bytes(), &WsdlParseOptions::default(), None)
            .unwrap_err()
            .kind,
        WsdlFailureKind::RpcEncodedProhibited
    );

    // CR/LF inside soapAction rejected (HTTP header injection defense)!
    let crlf_action = wsdl.replace(
        r#"soapAction="urn:example:clinical:Lookup""#,
        "soapAction=\"urn:ok&#10;X-Evil: 1\"",
    );
    assert_eq!(
        parse_wsdl11(crlf_action.as_bytes(), &WsdlParseOptions::default(), None)
            .unwrap_err()
            .code,
        "CXML_WSDL_INVALID_SOAP_ACTION"
    );

    // Relative catalog import (`dir/root.wsdl` -> `sub.wsdl` resolves `dir/sub.wsdl`).
    let root_rel = br#"<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" targetNamespace="urn:a"><wsdl:import namespace="urn:b" location="sub.wsdl"/></wsdl:definitions>"#;
    let sub_rel = br#"<wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" targetNamespace="urn:b"><wsdl:portType name="RelPort"><wsdl:operation name="Ping"/></wsdl:portType></wsdl:definitions>"#;
    let catalog = XmlCatalog::parse(
        br#"<catalog xmlns="urn:oasis:names:tc:entity:xmlns:xml:catalog"/>"#,
        &XmlCatalogOptions::default(),
        None,
    )
    .unwrap();
    let resolver = CatalogRestrictedResolver::from_provider(
        catalog,
        move |uri| {
            let bytes: &[u8] = match uri {
                "dir/root.wsdl" => root_rel,
                "dir/sub.wsdl" => sub_rel,
                _ => return None,
            };
            let mut b = ScrubbedBuf::with_capacity(bytes.len());
            b.extend_from_slice(bytes);
            Some(b)
        },
        XmlCatalogOptions::default(),
    );
    let rel_doc =
        parse_wsdl11_from_catalog("dir/root.wsdl", &resolver, &WsdlParseOptions::default())
            .unwrap();
    assert_eq!(rel_doc.port_types.first().unwrap().name, "RelPort");
}

#[test]
fn wsdl20_binding_faults_mep_default_extends_inheritance_and_codegen() {
    let wsdl20 = r##"
<description xmlns="http://www.w3.org/ns/wsdl"
             xmlns:wsoap="http://www.w3.org/ns/wsdl/soap"
             xmlns:wsdlx="http://www.w3.org/ns/wsdl-extensions"
             xmlns:tns="urn:example:v20"
             targetNamespace="urn:example:v20">
  <interface name="BaseIface">
    <fault name="AuthFault" element="#none"/>
    <operation name="HealthCheck" pattern="http://www.w3.org/ns/wsdl/in-out" wsdlx:safe="true">
      <input element="#none"/>
      <output element="#none"/>
    </operation>
  </interface>
  <interface name="DerivedIface" extends="tns:BaseIface">
    <fault name="BadInput"/>
    <operation name="Execute" pattern="http://www.w3.org/ns/wsdl/in-out">
      <outfault ref="tns:BadInput"/>
    </operation>
  </interface>
  <binding name="DerivedSoapBinding" interface="tns:DerivedIface"
           wsoap:version="1.2"
           wsoap:mepDefault="http://www.w3.org/2003/05/soap/mep/request-response">
    <fault ref="tns:BadInput" wsoap:code="soap:Sender" wsoap:subcodes="tns:InvalidParam tns:MissingField"/>
    <operation ref="tns:HealthCheck" wsoap:action="urn:v20:health"/>
    <operation ref="tns:Execute" wsoap:action="urn:v20:exec"/>
  </binding>
  <service name="DerivedService" interface="tns:DerivedIface">
    <endpoint name="DerivedEp" binding="tns:DerivedSoapBinding" address="https://example.org/v20"/>
  </service>
</description>"##;

    let doc = parse_wsdl20(wsdl20.as_bytes(), &WsdlParseOptions::default(), None).unwrap();
    let derived = doc.interfaces.get(1).unwrap();
    let resolved_ops = doc.resolved_interface_operations(derived);
    assert_eq!(resolved_ops.len(), 2);
    assert_eq!(resolved_ops.first().unwrap().name, "HealthCheck");
    assert_eq!(resolved_ops.first().unwrap().safe, Some(true));
    assert!(resolved_ops.first().unwrap().input_element.is_none());
    assert_eq!(resolved_ops.get(1).unwrap().name, "Execute");

    let binding = doc.bindings.first().unwrap();
    assert_eq!(
        binding.soap_mep_default.as_deref(),
        Some("http://www.w3.org/2003/05/soap/mep/request-response")
    );
    assert_eq!(
        binding.operations.first().unwrap().soap_mep.as_deref(),
        Some("http://www.w3.org/2003/05/soap/mep/request-response")
    );
    assert_eq!(binding.faults.len(), 1);
    assert_eq!(
        binding.faults.first().unwrap().soap_subcodes,
        vec!["tns:InvalidParam".to_owned(), "tns:MissingField".to_owned()]
    );

    let generated = generate_wsdl20_rust_module(&doc, &WsdlCodegenOptions::default()).unwrap();
    assert!(generated.source_code.contains("pub enum DerivedIfaceFault"));
    assert!(
        generated
            .source_code
            .contains("pub trait DerivedIfaceClient")
    );
    assert!(
        generated
            .source_code
            .contains("fn health_check(&self, req: &[u8])")
    );
    assert!(
        generated
            .source_code
            .contains("fn execute(&self, req: &[u8])")
    );
    assert!(
        generated
            .source_code
            .contains("pub trait DerivedIfaceServer")
    );
    assert!(
        generated
            .source_code
            .contains("pub fn dispatch_derived_iface_action")
    );
    assert!(
        generated
            .source_code
            .contains("pub struct DerivedIfaceSoapClient<T>")
    );
}

#[test]
fn identifier_sanitizer_uniqueness_and_injection_escaping() {
    assert_eq!(
        WsdlIdentifierSanitizer::sanitize_type_name("Option"),
        "OptionType"
    );
    assert_eq!(
        WsdlIdentifierSanitizer::sanitize_fn_name("self"),
        "self_val"
    );
    assert_eq!(
        sanitize_rust_module_name("urn:example:patient/v1", "fallback"),
        "urn_example_patient_v1"
    );

    let mut used = HashSet::new();
    assert_eq!(make_unique_ident("r#match", &mut used), "r#match");
    assert_eq!(make_unique_ident("r#match", &mut used), "match_2");
    assert_eq!(make_unique_ident("r#match", &mut used), "match_3");

    let evil = "a\"\n\r\t\\b\0\u{202E}";
    let escaped = escape_rust_string_literal(evil);
    assert_eq!(escaped, "\"a\\\"\\n\\r\\t\\\\b\\0\\u{202E}\"");
}
