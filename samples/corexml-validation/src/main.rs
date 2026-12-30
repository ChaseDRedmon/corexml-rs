#![forbid(unsafe_code)]

use std::error::Error;

use corexml_dom::{XmlDocument, XmlDocumentOptions};
use corexml_relaxng::{
    RelaxNgCompilationOptions, RelaxNgSchema, RelaxNgSyntax, RelaxNgValidationOptions,
};
use corexml_schema::{XmlCompiledSchema, XmlSchemaCompilationOptions, XmlSchemaValidationOptions};
use corexml_schematron::{
    SchematronCompilationOptions, SchematronSchema, SchematronValidationOptions,
};
use corexml_svg_sanitizer::SvgSanitizer;
use corexml_trivia::{XmlSpanPatcher, XmlTriviaDocument, XmlTriviaOptions};
use corexml_xpath::{XmlXPathDocument, XmlXPathExecutionBudget};
use corexml_xpath2::{XmlXPath2Context, XmlXPath2Expression, XmlXPath2Options};

fn main() -> Result<(), Box<dyn Error>> {
    let xml = br#"<Invoice id="INV-1"><Line><Qty>2</Qty><Price>15</Price></Line><Line><Qty>3</Qty><Price>10</Price></Line></Invoice>"#;

    // 1. W3C XSD 1.0 streaming validation
    let xsd = br#"<xs:schema xmlns:xs="http://www.w3.org/2001/XMLSchema">
      <xs:element name="Invoice">
        <xs:complexType>
          <xs:sequence>
            <xs:element name="Line" maxOccurs="unbounded">
              <xs:complexType>
                <xs:sequence>
                  <xs:element name="Qty" type="xs:integer"/>
                  <xs:element name="Price" type="xs:integer"/>
                </xs:sequence>
              </xs:complexType>
            </xs:element>
          </xs:sequence>
          <xs:attribute name="id" type="xs:string" use="required"/>
        </xs:complexType>
      </xs:element>
    </xs:schema>"#;
    let schema = XmlCompiledSchema::compile_bytes(xsd, &XmlSchemaCompilationOptions::default())?;
    assert!(
        schema
            .validate_bytes(xml, &XmlSchemaValidationOptions::default())
            .is_valid()
    );

    // 2. XPath 2.0 evaluation over row-arena XmlDocument
    let dom = XmlDocument::parse(xml, XmlDocumentOptions::default())?;
    let xdoc = XmlXPathDocument::from_document(&dom);
    let expr = XmlXPath2Expression::compile("count(/Invoice/Line)", None, None)?;
    let xp_opts = XmlXPath2Options::default();
    let budget =
        XmlXPathExecutionBudget::new(xp_opts.max_evaluation_steps, xp_opts.max_total_string_chars);
    let line_count = expr
        .evaluate(&xdoc, xdoc.root_node(), &XmlXPath2Context::new())?
        .to_string_value(&xdoc, &budget, xp_opts.max_string_length)?;
    assert_eq!(line_count, "2");

    // 3. ISO Schematron SVRL check
    let sch = br#"<schema xmlns="http://purl.oclc.org/dsdl/schematron">
      <pattern id="inv">
        <rule context="Line">
          <assert test="number(Qty) &gt; 0 and number(Price) &gt; 0">Positive qty &amp; price</assert>
        </rule>
      </pattern>
    </schema>"#;
    let sch_schema = SchematronSchema::compile(sch, &SchematronCompilationOptions::default())?;
    assert!(
        sch_schema
            .validate_bytes(xml, &SchematronValidationOptions::default())?
            .is_valid
    );

    // 4. RELAX NG Compact validation
    let rnc = br#"
      start = element Invoice {
        attribute id { text },
        element Line { element Qty { text }, element Price { text } }+
      }
    "#;
    let rng = RelaxNgSchema::compile_bytes(
        rnc,
        RelaxNgSyntax::Compact,
        &RelaxNgCompilationOptions::default(),
    )?;
    assert!(
        rng.validate_bytes(xml, &RelaxNgValidationOptions::default())
            .is_valid
    );

    // 5. Fail-closed SVG 1.1/2 allowlist sanitization
    let dirty_svg = br#"<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><script>x()</script><circle cx="20" cy="20" r="10"/></svg>"#;
    let (clean_svg, _) = SvgSanitizer::default().sanitize(dirty_svg)?;
    let clean_str = std::str::from_utf8(clean_svg.as_slice())?;
    assert!(!clean_str.contains("script") && !clean_str.contains("onload"));

    // 6. Lossless trivia minimal-diff span patch
    let config = b"<Config>\n  <!-- preserve me -->\n  <Mode>dev</Mode>\n</Config>\n";
    let tdoc = XmlTriviaDocument::parse(config, XmlTriviaOptions::default())?;
    let mode_idx = (0usize..)
        .map_while(|i| tdoc.element(i).map(|e| (i, e)))
        .find(|(_, e)| e.local_name == "Mode")
        .map(|(i, _)| i)
        .ok_or("Mode element not found")?;
    let mut patcher = XmlSpanPatcher::new(&tdoc);
    patcher.replace_element_text(mode_idx, "prod")?;
    let patched = patcher.apply()?;
    let patched_str = std::str::from_utf8(patched.as_slice())?;
    assert!(patched_str.contains("<!-- preserve me -->"));
    assert!(patched_str.contains("<Mode>prod</Mode>"));

    println!(
        "[validation] XSD 1.0, XPath 2.0 (lines={line_count}), Schematron, RELAX NG, SVG & Trivia OK"
    );
    println!("PASS corexml-validation");
    Ok(())
}
