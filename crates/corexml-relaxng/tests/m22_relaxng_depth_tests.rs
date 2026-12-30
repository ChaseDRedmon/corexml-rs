//! Comprehensive positive, adversarial, and DoS verification tests for Issue #39 (`[M22]`)
//! in `corexml-relaxng`:
//! - Full W3C XSD datatype library facets & params inside `.rng` / `.rnc`:
//!   multi-pattern intersection (`AND`), `length`/`minLength`/`maxLength` on string/hexBinary/
//!   base64Binary/NMTOKENS, `totalDigits`/`fractionDigits`, temporal & numeric bounds,
//!   and compile-time facet applicability & consistency rejections.
//! - Full XSD value-space equality in `<value>` (`01.50` == `+1.5`, `hexBinary` case-insensitivity,
//!   `base64Binary` decoded equality, `dateTime` cross-timezone instant equality, `NaN == NaN`).
//! - Derivative engine edge cases: `<list>` with `<interleave>`, empty element `<elem/>` matching
//!   `xsd:string` inside `<group>`/`<interleave>`, ISO/IEC 19757-2 §7.3 name-class `<except>`
//!   restrictions, and bounded derivative-step/state DoS limits.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use corexml_relaxng::{
    RelaxNgCompilationOptions, RelaxNgErrorCode, RelaxNgSchema, RelaxNgSyntax,
    RelaxNgValidationOptions,
};

#[test]
fn relaxng_xsd_facets_multi_pattern_intersection_and_compile_time_applicability() {
    // 1. Multiple <param name="pattern"> are AND'd (intersection), plus hexBinary/base64Binary/NMTOKENS length
    let rng = r#"<element xmlns="http://relaxng.org/ns/structure/1.0"
        datatypeLibrary="http://www.w3.org/2001/XMLSchema-datatypes" name="doc">
      <element name="code">
        <data type="string">
          <param name="pattern">[A-Z]{2}[0-9]{2}</param>
          <param name="pattern">A.*</param>
        </data>
      </element>
      <element name="hex">
        <data type="hexBinary">
          <param name="length">2</param>
        </data>
      </element>
      <element name="b64">
        <data type="base64Binary">
          <param name="length">3</param>
        </data>
      </element>
      <element name="toks">
        <data type="NMTOKENS">
          <param name="minLength">2</param>
          <param name="maxLength">3</param>
        </data>
      </element>
      <element name="when">
        <data type="dateTime">
          <param name="minInclusive">2025-01-01T00:00:00Z</param>
          <param name="maxExclusive">2026-01-01T00:00:00Z</param>
        </data>
      </element>
    </element>"#;

    let schema = RelaxNgSchema::compile_str(
        rng,
        RelaxNgSyntax::Xml,
        &RelaxNgCompilationOptions::default(),
    )
    .unwrap();
    let vopts = RelaxNgValidationOptions::default();

    let valid = "<doc><code>AB12</code><hex>0aFF</hex><b64>YWJj</b64><toks>one two</toks><when>2025-06-01T12:00:00+02:00</when></doc>";
    let r_ok = schema.validate_str(valid, &vopts);
    assert!(r_ok.is_valid, "{:?}", r_ok.diagnostics);

    // Fails second <param name="pattern"> (`A.*`) even though first matches (`[A-Z]{2}[0-9]{2}`)!
    let bad_pat = "<doc><code>ZB12</code><hex>0aFF</hex><b64>YWJj</b64><toks>one two</toks><when>2025-06-01T12:00:00Z</when></doc>";
    assert!(!schema.validate_str(bad_pat, &vopts).is_valid);

    // Fails hexBinary length (3 bytes != 2 bytes)
    let bad_hex = "<doc><code>AB12</code><hex>0aFF01</hex><b64>YWJj</b64><toks>one two</toks><when>2025-06-01T12:00:00Z</when></doc>";
    assert!(!schema.validate_str(bad_hex, &vopts).is_valid);

    // Fails NMTOKENS minLength (1 < 2)
    let bad_toks = "<doc><code>AB12</code><hex>0aFF</hex><b64>YWJj</b64><toks>onlyone</toks><when>2025-06-01T12:00:00Z</when></doc>";
    assert!(!schema.validate_str(bad_toks, &vopts).is_valid);

    // Fails temporal maxExclusive (equal to exclusive upper bound)
    let bad_when = "<doc><code>AB12</code><hex>0aFF</hex><b64>YWJj</b64><toks>one two</toks><when>2026-01-01T00:00:00Z</when></doc>";
    assert!(!schema.validate_str(bad_when, &vopts).is_valid);

    // 2. Compile-time rejections for inapplicable or contradictory facets
    let invalid_facets = [
        // length on integer
        r#"<element xmlns="http://relaxng.org/ns/structure/1.0" datatypeLibrary="http://www.w3.org/2001/XMLSchema-datatypes" name="a"><data type="integer"><param name="length">3</param></data></element>"#,
        // fractionDigits > 0 on integer
        r#"<element xmlns="http://relaxng.org/ns/structure/1.0" datatypeLibrary="http://www.w3.org/2001/XMLSchema-datatypes" name="a"><data type="integer"><param name="fractionDigits">2</param></data></element>"#,
        // minInclusive on boolean (unordered)
        r#"<element xmlns="http://relaxng.org/ns/structure/1.0" datatypeLibrary="http://www.w3.org/2001/XMLSchema-datatypes" name="a"><data type="boolean"><param name="minInclusive">false</param></data></element>"#,
        // minLength > maxLength
        r#"<element xmlns="http://relaxng.org/ns/structure/1.0" datatypeLibrary="http://www.w3.org/2001/XMLSchema-datatypes" name="a"><data type="string"><param name="minLength">5</param><param name="maxLength">2</param></data></element>"#,
        // both minInclusive and minExclusive
        r#"<element xmlns="http://relaxng.org/ns/structure/1.0" datatypeLibrary="http://www.w3.org/2001/XMLSchema-datatypes" name="a"><data type="decimal"><param name="minInclusive">1</param><param name="minExclusive">0</param></data></element>"#,
        // invalid lexical bound value
        r#"<element xmlns="http://relaxng.org/ns/structure/1.0" datatypeLibrary="http://www.w3.org/2001/XMLSchema-datatypes" name="a"><data type="integer"><param name="minInclusive">not-an-int</param></data></element>"#,
    ];
    for bad in invalid_facets {
        assert_eq!(
            RelaxNgSchema::compile_str(
                bad,
                RelaxNgSyntax::Xml,
                &RelaxNgCompilationOptions::default()
            )
            .unwrap_err()
            .code,
            RelaxNgErrorCode::SchemaCompileError
        );
    }
}

#[test]
fn relaxng_xsd_value_space_equality_across_types() {
    let rng = r#"<element xmlns="http://relaxng.org/ns/structure/1.0"
        datatypeLibrary="http://www.w3.org/2001/XMLSchema-datatypes" name="v">
      <element name="dec"><value type="decimal">+1.500</value></element>
      <element name="flt"><value type="double">NaN</value></element>
      <element name="hex"><value type="hexBinary">0AFF</value></element>
      <element name="b64"><value type="base64Binary">YWJj</value></element>
      <element name="dt"><value type="dateTime">2025-10-09T12:00:00Z</value></element>
    </element>"#;

    let schema = RelaxNgSchema::compile_str(
        rng,
        RelaxNgSyntax::Xml,
        &RelaxNgCompilationOptions::default(),
    )
    .unwrap();
    let vopts = RelaxNgValidationOptions::default();

    let equivalent_xml = "<v><dec>01.5</dec><flt>NaN</flt><hex>0aff</hex><b64>YW Jj</b64><dt>2025-10-09T14:00:00+02:00</dt></v>";
    let res = schema.validate_str(equivalent_xml, &vopts);
    assert!(res.is_valid, "{:?}", res.diagnostics);

    // Different timezone instant must fail
    let wrong_dt = "<v><dec>01.5</dec><flt>NaN</flt><hex>0aff</hex><b64>YWJj</b64><dt>2025-10-09T15:00:00+02:00</dt></v>";
    assert!(!schema.validate_str(wrong_dt, &vopts).is_valid);
}

#[test]
fn relaxng_derivative_list_interleave_empty_group_nameclass_except_and_dos() {
    // 1. <list> containing <interleave> is prohibited by ISO/IEC 19757-2 §7.1.5
    let illegal_list_interleave = r#"<element xmlns="http://relaxng.org/ns/structure/1.0"
        datatypeLibrary="http://www.w3.org/2001/XMLSchema-datatypes" name="pair">
      <list>
        <interleave>
          <data type="integer"/>
          <data type="NCName"/>
        </interleave>
      </list>
    </element>"#;
    assert_eq!(
        RelaxNgSchema::compile_str(
            illegal_list_interleave,
            RelaxNgSyntax::Xml,
            &RelaxNgCompilationOptions::default(),
        )
        .unwrap_err()
        .code,
        RelaxNgErrorCode::InvalidGrammarRestriction
    );

    // 2. Element-level <interleave> + <list><choice><group>... + empty element matching <group><data type="string"/><empty/></group>
    let rng = r#"<element xmlns="http://relaxng.org/ns/structure/1.0"
        datatypeLibrary="http://www.w3.org/2001/XMLSchema-datatypes" name="doc">
      <interleave>
        <element name="pair">
          <list>
            <choice>
              <group><data type="integer"/><data type="NCName"/></group>
              <group><data type="NCName"/><data type="integer"/></group>
            </choice>
          </list>
        </element>
        <element name="opt">
          <group>
            <data type="string"/>
            <empty/>
          </group>
        </element>
      </interleave>
    </element>"#;

    let schema = RelaxNgSchema::compile_str(
        rng,
        RelaxNgSyntax::Xml,
        &RelaxNgCompilationOptions::default(),
    )
    .unwrap();
    let vopts = RelaxNgValidationOptions::default();

    assert!(
        schema
            .validate_str("<doc><pair>42 alpha</pair><opt/></doc>", &vopts)
            .is_valid
    );
    assert!(
        schema
            .validate_str("<doc><opt></opt><pair>alpha 42</pair></doc>", &vopts)
            .is_valid
    );
    assert!(
        !schema
            .validate_str("<doc><pair>42 99</pair><opt/></doc>", &vopts)
            .is_valid
    );
    assert!(
        !schema
            .validate_str("<doc><pair>42 alpha extra</pair><opt/></doc>", &vopts)
            .is_valid
    );

    // 2. ISO/IEC 19757-2 §7.3 name-class <except> restrictions enforced fail-closed
    let any_in_any_except = r#"<element xmlns="http://relaxng.org/ns/structure/1.0">
      <anyName><except><anyName/></except></anyName>
      <empty/>
    </element>"#;
    assert_eq!(
        RelaxNgSchema::compile_str(
            any_in_any_except,
            RelaxNgSyntax::Xml,
            &RelaxNgCompilationOptions::default(),
        )
        .unwrap_err()
        .code,
        RelaxNgErrorCode::SchemaCompileError
    );

    let ns_in_ns_except = r#"<element xmlns="http://relaxng.org/ns/structure/1.0">
      <nsName ns="urn:a"><except><nsName ns="urn:a"/></except></nsName>
      <empty/>
    </element>"#;
    assert_eq!(
        RelaxNgSchema::compile_str(
            ns_in_ns_except,
            RelaxNgSyntax::Xml,
            &RelaxNgCompilationOptions::default(),
        )
        .unwrap_err()
        .code,
        RelaxNgErrorCode::SchemaCompileError
    );

    // 3. Valid <anyName><except><nsName ns="urn:blocked"/></except></anyName> works at runtime
    let valid_except = r#"<element xmlns="http://relaxng.org/ns/structure/1.0" name="r">
      <zeroOrMore>
        <element>
          <anyName><except><nsName ns="urn:blocked"/></except></anyName>
          <empty/>
        </element>
      </zeroOrMore>
    </element>"#;
    let ex_schema = RelaxNgSchema::compile_str(
        valid_except,
        RelaxNgSyntax::Xml,
        &RelaxNgCompilationOptions::default(),
    )
    .unwrap();
    assert!(
        ex_schema
            .validate_str(r#"<r><a xmlns="urn:ok"/><b/></r>"#, &vopts)
            .is_valid
    );
    assert!(
        !ex_schema
            .validate_str(r#"<r><a xmlns="urn:blocked"/></r>"#, &vopts)
            .is_valid
    );

    // 4. Bounded derivative-step DoS guard triggers cleanly
    let tight_opts = RelaxNgValidationOptions {
        max_derivative_steps: 5,
        ..RelaxNgValidationOptions::default()
    };
    let res_dos = ex_schema.validate_str("<r><a/><b/><c/><d/><e/></r>", &tight_opts);
    assert!(!res_dos.is_valid);
    assert!(
        res_dos
            .diagnostics
            .iter()
            .any(|d| d.error_code == RelaxNgErrorCode::LimitExceeded)
    );
}
