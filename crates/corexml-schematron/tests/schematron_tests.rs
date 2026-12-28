//! Integration, extensibility, and security tests for `corexml-schematron`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::Arc;

use corexml_catalogs::{CatalogRestrictedResolver, XmlCatalog, XmlCatalogOptions};
use corexml_core::ScrubbedBuf;
use corexml_dom::{XmlDocument, XmlDocumentOptions};
use corexml_schematron::{
    CatalogSchematronIncludeResolver, InMemorySchematronIncludeResolver, SCHEMATRON_NS_URI,
    SchematronCompilationOptions, SchematronCompiledExpression, SchematronError,
    SchematronFailureKind, SchematronFindingKind, SchematronQueryBinding, SchematronQueryScope,
    SchematronSchema, SchematronSeverity, SchematronValidationOptions, SchematronVariableValue,
};
use corexml_xpath::{
    XmlNamespaceContext, XmlXPathDocument, XmlXPathExecutionBudget, XmlXPathNodeRef,
    XmlXPathOptions, XmlXPathValue,
};

#[test]
fn validates_ns_assert_report_diagnostics_templates_severity_and_svrl() {
    let sch = format!(
        r#"<schema xmlns="{SCHEMATRON_NS_URI}" defaultPhase="full">
          <title>Clinical Check</title>
          <ns prefix="h" uri="urn:hl7-org:v3"/>
          <phase id="full">
            <active pattern="p1"/>
          </phase>
          <pattern id="p1">
            <rule id="r1" context="h:doc">
              <assert id="a1" role="error" test="h:code" diagnostics="d1">
                Missing code inside <name/> (title=<value-of select="@title"/>)
              </assert>
              <report id="rep1" role="warn" test="@draft = 'true'">
                Document <value-of select="@title"/> is a draft
              </report>
            </rule>
          </pattern>
          <diagnostics>
            <diagnostic id="d1">Add a valid code element.</diagnostic>
          </diagnostics>
        </schema>"#
    );

    let schema =
        SchematronSchema::compile_str(&sch, &SchematronCompilationOptions::default()).unwrap();
    let bad_doc = r#"<doc xmlns="urn:hl7-org:v3" title="CCD" draft="true"/>"#;
    let report = schema
        .validate_str(bad_doc, &SchematronValidationOptions::default())
        .unwrap();

    assert!(!report.is_valid);
    assert_eq!(report.phase, "full");
    assert_eq!(report.title.as_deref(), Some("Clinical Check"));
    assert_eq!(report.findings.len(), 2);

    let f0 = report.findings.first().unwrap();
    assert_eq!(f0.kind, SchematronFindingKind::FailedAssert);
    assert_eq!(f0.severity, SchematronSeverity::Error);
    assert_eq!(f0.assertion_id.as_deref(), Some("a1"));
    assert_eq!(f0.location, "/*:doc[1]");
    assert!(
        f0.message.contains("Missing code inside doc (title=CCD)"),
        "{}",
        f0.message
    );
    assert!(
        f0.message.contains("Add a valid code element."),
        "{}",
        f0.message
    );

    let f1 = report.findings.get(1).unwrap();
    assert_eq!(f1.kind, SchematronFindingKind::SuccessfulReport);
    assert_eq!(f1.severity, SchematronSeverity::Warning);

    let svrl = report.to_svrl_xml().unwrap();
    let parsed_svrl = XmlDocument::parse(svrl.as_slice(), XmlDocumentOptions::default()).unwrap();
    assert_eq!(parsed_svrl.root().local_name(), "schematron-output");
}

#[test]
fn enforces_phases_scoped_lets_current_and_first_matching_rule_wins() {
    let sch = format!(
        r#"<schema xmlns="{SCHEMATRON_NS_URI}">
          <let name="minCode" value="10"/>
          <phase id="quick">
            <let name="minCode" value="5"/>
            <active pattern="p_rules"/>
          </phase>
          <pattern id="p_rules">
            <let name="reqPrefix" value="'OK'"/>
            <rule context="item[@kind='special']">
              <let name="myRef" value="@ref"/>
              <assert id="spec_ok" test="starts-with(@code, $reqPrefix) and //lookup[@id = current()/@ref]">
                special check failed
              </assert>
            </rule>
            <rule context="item">
              <assert id="fallback_should_not_fire" test="false()">
                fallback must not fire for special item
              </assert>
            </rule>
          </pattern>
          <pattern id="p_second">
            <rule context="item">
              <assert id="min_check" test="number(@score) >= $minCode">
                score too low
              </assert>
            </rule>
          </pattern>
        </schema>"#
    );

    let schema =
        SchematronSchema::compile_str(&sch, &SchematronCompilationOptions::default()).unwrap();
    let xml = r#"<root>
      <lookup id="L1"/>
      <item kind="special" code="OK-1" ref="L1" score="7"/>
    </root>"#;

    // #ALL uses minCode=10 -> second pattern fails score check, fallback in p_rules does NOT fire.
    let all_rep = schema
        .validate_str(xml, &SchematronValidationOptions::default())
        .unwrap();
    assert_eq!(all_rep.findings.len(), 1);
    assert_eq!(
        all_rep
            .findings
            .first()
            .and_then(|f| f.assertion_id.as_deref()),
        Some("min_check")
    );

    // Phase `quick` overrides minCode=5 and disables p_second -> completely valid!
    let quick_opts = SchematronValidationOptions {
        phase: Some("quick".to_owned()),
        ..SchematronValidationOptions::default()
    };
    let quick_rep = schema.validate_str(xml, &quick_opts).unwrap();
    assert!(quick_rep.is_valid, "{:?}", quick_rep.findings);
    assert!(quick_rep.findings.is_empty());
}

#[test]
fn supports_abstract_rules_abstract_patterns_and_offline_includes() {
    let inc_xml = format!(
        r#"<schema xmlns="{SCHEMATRON_NS_URI}">
          <pattern id="abs_pat" abstract="true">
            <rule context="$ctx">
              <assert id="has_id" test="@id">Missing @id on $ctx</assert>
            </rule>
          </pattern>
        </schema>"#
    );
    let main_sch = format!(
        r#"<schema xmlns="{SCHEMATRON_NS_URI}">
          <include href="common.sch"/>
          <pattern id="concrete_pat" is-a="abs_pat">
            <param name="ctx" value="entry"/>
          </pattern>
          <pattern id="abs_rule_pat">
            <rule id="r_base" abstract="true">
              <assert id="has_name" test="name">Missing name</assert>
            </rule>
            <rule context="person">
              <extends rule="r_base"/>
            </rule>
          </pattern>
        </schema>"#
    );

    // 1. InMemorySchematronIncludeResolver
    let mut mem = InMemorySchematronIncludeResolver::new();
    mem.add("common.sch", inc_xml.as_bytes());
    let mem_opts = SchematronCompilationOptions {
        include_resolver: Some(&mem),
        ..SchematronCompilationOptions::default()
    };
    let schema = SchematronSchema::compile_str(&main_sch, &mem_opts).unwrap();
    let rep = schema
        .validate_str(
            "<root><entry/><person/></root>",
            &SchematronValidationOptions::default(),
        )
        .unwrap();
    assert!(!rep.is_valid);
    assert_eq!(rep.findings.len(), 2);

    // 2. CatalogSchematronIncludeResolver
    let cat_xml = br#"<catalog xmlns="urn:oasis:names:tc:entity:xmlns:xml:catalog">
      <uri name="common.sch" uri="rules/common.sch"/>
    </catalog>"#;
    let catalog = XmlCatalog::parse(cat_xml, &XmlCatalogOptions::default(), None).unwrap();
    let inc_bytes = inc_xml.as_bytes().to_vec();
    let restricted = CatalogRestrictedResolver::from_provider(
        catalog,
        move |rel| {
            if rel == "rules/common.sch" {
                let mut b = ScrubbedBuf::with_capacity(inc_bytes.len());
                b.extend_from_slice(&inc_bytes);
                Some(b)
            } else {
                None
            }
        },
        XmlCatalogOptions::default(),
    );
    let cat_inc = CatalogSchematronIncludeResolver::new(&restricted);
    let cat_opts = SchematronCompilationOptions {
        include_resolver: Some(&cat_inc),
        ..SchematronCompilationOptions::default()
    };
    assert!(SchematronSchema::compile_str(&main_sch, &cat_opts).is_ok());

    // 3. Unresolved include & include cycle fail closed.
    assert_eq!(
        SchematronSchema::compile_str(&main_sch, &SchematronCompilationOptions::default())
            .unwrap_err()
            .kind,
        SchematronFailureKind::UnresolvedInclude
    );
    let cyc = format!(r#"<schema xmlns="{SCHEMATRON_NS_URI}"><include href="self.sch"/></schema>"#);
    let mut cyc_res = InMemorySchematronIncludeResolver::new();
    cyc_res.add("self.sch", cyc.as_bytes());
    assert_eq!(
        SchematronSchema::compile_str(
            &cyc,
            &SchematronCompilationOptions {
                include_resolver: Some(&cyc_res),
                ..SchematronCompilationOptions::default()
            }
        )
        .unwrap_err()
        .kind,
        SchematronFailureKind::CycleDetected
    );
}

#[derive(Debug)]
struct MockXPath2Binding;

#[derive(Debug)]
struct MockXPath2Expr(String);

impl SchematronCompiledExpression for MockXPath2Expr {
    fn evaluate_node_set(
        &self,
        doc: &XmlXPathDocument<'_>,
        _context_node: XmlXPathNodeRef,
        _scope: &dyn SchematronQueryScope,
    ) -> Result<Vec<XmlXPathNodeRef>, SchematronError> {
        Ok(doc.root_element_node().into_iter().collect())
    }
    fn evaluate_boolean(
        &self,
        _doc: &XmlXPathDocument<'_>,
        _context_node: XmlXPathNodeRef,
        _scope: &dyn SchematronQueryScope,
    ) -> Result<bool, SchematronError> {
        Ok(self.0 == "ok")
    }
    fn evaluate_string(
        &self,
        _doc: &XmlXPathDocument<'_>,
        _context_node: XmlXPathNodeRef,
        _scope: &dyn SchematronQueryScope,
    ) -> Result<String, SchematronError> {
        Ok(self.0.clone())
    }
    fn evaluate_variable(
        &self,
        _doc: &XmlXPathDocument<'_>,
        _context_node: XmlXPathNodeRef,
        _scope: &dyn SchematronQueryScope,
    ) -> Result<SchematronVariableValue, SchematronError> {
        Ok(SchematronVariableValue::XPath1(XmlXPathValue::from_string(
            &self.0,
        )))
    }
}

#[derive(Debug)]
struct MockScope {
    budget: Arc<XmlXPathExecutionBudget>,
    current: Option<XmlXPathNodeRef>,
    vars: HashMap<(String, String), SchematronVariableValue>,
}

impl SchematronQueryScope for MockScope {
    fn current_node(&self) -> Option<XmlXPathNodeRef> {
        self.current
    }
    fn budget(&self) -> &Arc<XmlXPathExecutionBudget> {
        &self.budget
    }
    fn create_child_scope(
        &self,
        current_node: Option<XmlXPathNodeRef>,
    ) -> Box<dyn SchematronQueryScope> {
        Box::new(Self {
            budget: Arc::clone(&self.budget),
            current: current_node.or(self.current),
            vars: self.vars.clone(),
        })
    }
    fn set_variable(&mut self, ns: &str, name: &str, val: SchematronVariableValue) {
        self.vars.insert((ns.to_owned(), name.to_owned()), val);
    }
    fn get_variable(&self, ns: &str, name: &str) -> Option<&SchematronVariableValue> {
        self.vars.get(&(ns.to_owned(), name.to_owned()))
    }
}

impl SchematronQueryBinding for MockXPath2Binding {
    fn supports_query_binding(&self, qb: &str) -> bool {
        qb.eq_ignore_ascii_case("xpath2")
    }
    fn compile(
        &self,
        expression: &str,
        _namespaces: &XmlNamespaceContext,
        _options: &XmlXPathOptions,
        _site: &str,
    ) -> Result<Arc<dyn SchematronCompiledExpression>, SchematronError> {
        Ok(Arc::new(MockXPath2Expr(expression.to_owned())))
    }
    fn compile_context_pattern(
        &self,
        context_pattern: &str,
        _namespaces: &XmlNamespaceContext,
        _options: &XmlXPathOptions,
    ) -> Result<Arc<dyn SchematronCompiledExpression>, SchematronError> {
        Ok(Arc::new(MockXPath2Expr(context_pattern.to_owned())))
    }
    fn create_root_scope(
        &self,
        _options: &SchematronValidationOptions,
        budget: Arc<XmlXPathExecutionBudget>,
    ) -> Box<dyn SchematronQueryScope> {
        Box::new(MockScope {
            budget,
            current: None,
            vars: HashMap::new(),
        })
    }
}

#[test]
fn rejects_xslt_bindings_supports_pluggable_xpath2_and_enforces_quotas() {
    for bad_qb in ["xslt", "xslt2", "xslt3"] {
        let sch = format!(r#"<schema xmlns="{SCHEMATRON_NS_URI}" queryBinding="{bad_qb}"/>"#);
        let err = SchematronSchema::compile_str(&sch, &SchematronCompilationOptions::default())
            .unwrap_err();
        assert_eq!(err.kind, SchematronFailureKind::UnsupportedQueryBinding);
        assert_eq!(err.failure_code, "CXML_SCH_UNSUPPORTED_QUERY_BINDING");
    }

    // Unregistered xpath2 fails closed; plugged-in MockXPath2Binding succeeds.
    let xp2_sch = format!(
        r#"<schema xmlns="{SCHEMATRON_NS_URI}" queryBinding="xpath2">
          <pattern><rule context="root"><assert test="fail">nope</assert></rule></pattern>
        </schema>"#
    );
    assert_eq!(
        SchematronSchema::compile_str(&xp2_sch, &SchematronCompilationOptions::default())
            .unwrap_err()
            .kind,
        SchematronFailureKind::UnsupportedQueryBinding
    );
    let custom_opts = SchematronCompilationOptions {
        query_binding: Some(Arc::new(MockXPath2Binding)),
        ..SchematronCompilationOptions::default()
    };
    let compiled = SchematronSchema::compile_str(&xp2_sch, &custom_opts).unwrap();
    let rep = compiled
        .validate_str("<root/>", &SchematronValidationOptions::default())
        .unwrap();
    assert!(!rep.is_valid);
    assert_eq!(rep.findings.len(), 1);

    // DTD rejected in schema & instance.
    let dtd_sch = format!(r#"<!DOCTYPE schema><schema xmlns="{SCHEMATRON_NS_URI}"/>"#);
    assert_eq!(
        SchematronSchema::compile_str(&dtd_sch, &SchematronCompilationOptions::default())
            .unwrap_err()
            .kind,
        SchematronFailureKind::SyntaxError
    );

    // Abstract rule cycle rejected.
    let cyc_rule = format!(
        r#"<schema xmlns="{SCHEMATRON_NS_URI}">
          <pattern>
            <rule id="a" abstract="true"><extends rule="b"/></rule>
            <rule id="b" abstract="true"><extends rule="a"/></rule>
            <rule context="r"><extends rule="a"/></rule>
          </pattern>
        </schema>"#
    );
    assert_eq!(
        SchematronSchema::compile_str(&cyc_rule, &SchematronCompilationOptions::default())
            .unwrap_err()
            .kind,
        SchematronFailureKind::CycleDetected
    );

    // Truncation limits set truncated=true and is_valid=false.
    let multi = format!(
        r#"<schema xmlns="{SCHEMATRON_NS_URI}">
          <pattern>
            <rule context="x">
              <assert test="false()">fail1</assert>
              <assert test="false()">fail2</assert>
            </rule>
          </pattern>
        </schema>"#
    );
    let ms =
        SchematronSchema::compile_str(&multi, &SchematronCompilationOptions::default()).unwrap();
    let trunc_opts = SchematronValidationOptions {
        max_findings: 1,
        ..SchematronValidationOptions::default()
    };
    let trep = ms.validate_str("<r><x/><x/></r>", &trunc_opts).unwrap();
    assert!(trep.truncated);
    assert!(!trep.is_valid);
    assert_eq!(trep.findings.len(), 1);
}
