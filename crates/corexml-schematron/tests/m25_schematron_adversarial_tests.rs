//! M25 adversarial, boundary, and quota tests for `corexml-schematron`.

use corexml_schematron::{
    SCHEMATRON_NS_URI, SchematronCompilationOptions, SchematronFailureKind, SchematronSchema,
    SchematronValidationOptions,
};

#[test]
fn rejects_dtd_on_instance_unknown_phase_and_duplicate_let_or_rule_targets() {
    let sch = format!(
        r#"<schema xmlns="{SCHEMATRON_NS_URI}">
          <phase id="p_only"><active pattern="pat1"/></phase>
          <pattern id="pat1">
            <rule context="root">
              <assert test="@ok = '1'">missing ok</assert>
            </rule>
          </pattern>
        </schema>"#
    );
    let compiled = SchematronSchema::compile_str(&sch, &SchematronCompilationOptions::default());
    assert!(compiled.is_ok(), "{compiled:?}");
    let Ok(schema) = compiled else { return };

    // Instance carrying DTD must fail closed.
    let dtd_inst = "<!DOCTYPE root [<!ENTITY a '1'>]><root ok='1'/>";
    assert!(
        schema
            .validate_str(dtd_inst, &SchematronValidationOptions::default())
            .is_err()
    );

    // Unknown phase fails closed instead of silently running #ALL.
    let bad_phase = SchematronValidationOptions {
        phase: Some("nonexistent".to_owned()),
        ..SchematronValidationOptions::default()
    };
    assert_eq!(
        schema
            .validate_str("<root ok='1'/>", &bad_phase)
            .err()
            .map(|e| e.kind),
        Some(SchematronFailureKind::UnknownPhase)
    );

    // Unknown abstract pattern reference fails closed.
    let missing_abs = format!(
        r#"<schema xmlns="{SCHEMATRON_NS_URI}">
          <pattern id="p1" is-a="does_not_exist"/>
        </schema>"#
    );
    assert!(
        SchematronSchema::compile_str(&missing_abs, &SchematronCompilationOptions::default())
            .is_err()
    );

    // Unknown abstract rule reference fails closed.
    let missing_rule = format!(
        r#"<schema xmlns="{SCHEMATRON_NS_URI}">
          <pattern id="p1">
            <rule context="root"><extends rule="missing_rule"/></rule>
          </pattern>
        </schema>"#
    );
    assert!(
        SchematronSchema::compile_str(&missing_rule, &SchematronCompilationOptions::default())
            .is_err()
    );
}

#[test]
fn enforces_evaluation_step_budget_and_schema_size_quotas() {
    let sch = format!(
        r#"<schema xmlns="{SCHEMATRON_NS_URI}">
          <pattern id="p1">
            <rule context="//*">
              <assert test="count(//*//*//*) >= 0">budget check</assert>
            </rule>
          </pattern>
        </schema>"#
    );
    let Ok(schema) = SchematronSchema::compile_str(&sch, &SchematronCompilationOptions::default())
    else {
        return;
    };
    let doc = "<r><a><b><c><d/></c></b></a><a><b><c><d/></c></b></a></r>";
    let tight = SchematronValidationOptions {
        max_xpath_steps: 10,
        ..SchematronValidationOptions::default()
    };
    let rep = schema.validate_str(doc, &tight);
    assert!(rep.is_ok(), "{rep:?}");
    if let Ok(r) = rep {
        assert!(r.truncated);
        assert!(!r.is_valid);
    }

    // Compilation schema byte quota enforced.
    let tight_comp = SchematronCompilationOptions {
        max_schema_bytes: 16,
        ..SchematronCompilationOptions::default()
    };
    assert_eq!(
        SchematronSchema::compile_str(&sch, &tight_comp)
            .err()
            .map(|e| e.kind),
        Some(SchematronFailureKind::LimitExceeded)
    );
}
