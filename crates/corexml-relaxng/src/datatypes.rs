//! RELAX NG built-in and W3C XML Schema datatype validation backed by `corexml-schema`.

use corexml_core::is_xml_whitespace;
use corexml_schema::compile_xsd_regex;
use corexml_schema::datatypes::{
    XsdBuiltInType, XsdFacets, XsdWhiteSpace, apply_whitespace, validate_facets,
};

use crate::ast::{DatatypeSpec, XSD_DATATYPES_NS_URI};
use crate::error::{RelaxNgError, RelaxNgErrorCode};

/// Compiled datatype validator for `<data>` patterns.
#[derive(Debug, Clone)]
pub(crate) struct CompiledDatatype {
    kind: DatatypeKind,
}

#[derive(Debug, Clone)]
enum DatatypeKind {
    BuiltinString,
    BuiltinToken,
    Xsd {
        base: XsdBuiltInType,
        facets: Box<XsdFacets>,
    },
}

impl CompiledDatatype {
    /// Compiles a `<data>` specification and validates library, type, parameters, and regexes.
    pub(crate) fn compile(
        spec: &DatatypeSpec,
        max_regex_pattern_length: usize,
    ) -> Result<Self, RelaxNgError> {
        let kind = match spec.library_uri.as_str() {
            "" => {
                if !spec.params.is_empty() {
                    return Err(RelaxNgError::new(
                        RelaxNgErrorCode::SchemaCompileError,
                        "Built-in RELAX NG datatype library does not accept facet parameters.",
                    ));
                }
                match spec.type_name.as_str() {
                    "string" => DatatypeKind::BuiltinString,
                    "token" => DatatypeKind::BuiltinToken,
                    other => {
                        return Err(RelaxNgError::new(
                            RelaxNgErrorCode::SchemaCompileError,
                            format!("Unknown built-in RELAX NG datatype '{other}'."),
                        ));
                    }
                }
            }
            XSD_DATATYPES_NS_URI => {
                let Some(base) = XsdBuiltInType::from_local_name(&spec.type_name) else {
                    return Err(RelaxNgError::new(
                        RelaxNgErrorCode::SchemaCompileError,
                        format!("Unknown W3C XSD datatype '{}'.", spec.type_name),
                    ));
                };
                let mut facets = XsdFacets::default();
                let mut patterns = Vec::new();
                for (name, value) in &spec.params {
                    match name.as_str() {
                        "length" => {
                            facets.length = Some(parse_usize_param(name, value)?);
                        }
                        "minLength" => {
                            facets.min_length = Some(parse_usize_param(name, value)?);
                        }
                        "maxLength" => {
                            facets.max_length = Some(parse_usize_param(name, value)?);
                        }
                        "totalDigits" => {
                            let v = parse_usize_param(name, value)?;
                            if v == 0 {
                                return Err(RelaxNgError::new(
                                    RelaxNgErrorCode::SchemaCompileError,
                                    "totalDigits must be positive.",
                                ));
                            }
                            facets.total_digits = Some(v);
                        }
                        "fractionDigits" => {
                            facets.fraction_digits = Some(parse_usize_param(name, value)?);
                        }
                        "minInclusive" => {
                            facets.min_inclusive = Some(value.clone());
                        }
                        "maxInclusive" => {
                            facets.max_inclusive = Some(value.clone());
                        }
                        "minExclusive" => {
                            facets.min_exclusive = Some(value.clone());
                        }
                        "maxExclusive" => {
                            facets.max_exclusive = Some(value.clone());
                        }
                        "whiteSpace" => {
                            facets.white_space = Some(match value.as_str() {
                                "preserve" => XsdWhiteSpace::Preserve,
                                "replace" => XsdWhiteSpace::Replace,
                                "collapse" => XsdWhiteSpace::Collapse,
                                _ => {
                                    return Err(RelaxNgError::new(
                                        RelaxNgErrorCode::SchemaCompileError,
                                        "Invalid whiteSpace facet value.",
                                    ));
                                }
                            });
                        }
                        "pattern" => {
                            if value.len() > max_regex_pattern_length {
                                return Err(RelaxNgError::new(
                                    RelaxNgErrorCode::LimitExceeded,
                                    "RELAX NG regex pattern exceeds max_regex_pattern_length.",
                                ));
                            }
                            let re = compile_xsd_regex(value, max_regex_pattern_length, 1_024)
                                .map_err(|err| {
                                    RelaxNgError::new(
                                        RelaxNgErrorCode::SchemaCompileError,
                                        format!("Invalid XSD regex pattern: {err}"),
                                    )
                                })?;
                            patterns.push(re);
                        }
                        other => {
                            return Err(RelaxNgError::new(
                                RelaxNgErrorCode::SchemaCompileError,
                                format!("Unsupported XSD datatype facet parameter '{other}'."),
                            ));
                        }
                    }
                }
                if !patterns.is_empty() {
                    facets.pattern_groups.push(patterns);
                }
                DatatypeKind::Xsd {
                    base,
                    facets: Box::new(facets),
                }
            }
            other => {
                return Err(RelaxNgError::new(
                    RelaxNgErrorCode::SchemaCompileError,
                    format!("Unsupported RELAX NG datatypeLibrary '{other}'."),
                ));
            }
        };

        Ok(Self { kind })
    }

    /// Returns `true` when `raw` belongs to this datatype's lexical and facet value space.
    pub(crate) fn is_valid(&self, raw: &str) -> bool {
        match &self.kind {
            DatatypeKind::BuiltinString => true,
            DatatypeKind::BuiltinToken => true,
            DatatypeKind::Xsd { base, facets } => {
                let ws = facets
                    .white_space
                    .unwrap_or_else(|| base.default_whitespace());
                let normalized = apply_whitespace(raw, ws);
                base.validate_lexical(&normalized).is_ok()
                    && validate_facets(*base, &normalized, facets).is_ok()
            }
        }
    }
}

/// Validates a `<value>` library/type pair at compile time.
pub(crate) fn validate_value_datatype(
    library_uri: &str,
    type_name: &str,
) -> Result<(), RelaxNgError> {
    match library_uri {
        "" => match type_name {
            "string" | "token" => Ok(()),
            other => Err(RelaxNgError::new(
                RelaxNgErrorCode::SchemaCompileError,
                format!("Unknown built-in RELAX NG value datatype '{other}'."),
            )),
        },
        XSD_DATATYPES_NS_URI => {
            if XsdBuiltInType::from_local_name(type_name).is_some() {
                Ok(())
            } else {
                Err(RelaxNgError::new(
                    RelaxNgErrorCode::SchemaCompileError,
                    format!("Unknown W3C XSD value datatype '{type_name}'."),
                ))
            }
        }
        other => Err(RelaxNgError::new(
            RelaxNgErrorCode::SchemaCompileError,
            format!("Unsupported RELAX NG datatypeLibrary '{other}'."),
        )),
    }
}

/// Compares two values for equality according to the specified RELAX NG datatype.
pub(crate) fn values_equal(
    library_uri: &str,
    type_name: &str,
    expected: &str,
    actual: &str,
) -> bool {
    match library_uri {
        "" => {
            if type_name == "string" {
                expected == actual
            } else {
                collapse_xml_ws(expected) == collapse_xml_ws(actual)
            }
        }
        XSD_DATATYPES_NS_URI => {
            let Some(base) = XsdBuiltInType::from_local_name(type_name) else {
                return false;
            };
            let ws = base.default_whitespace();
            let e = apply_whitespace(expected, ws);
            let a = apply_whitespace(actual, ws);
            if base.validate_lexical(&a).is_err() || base.validate_lexical(&e).is_err() {
                return false;
            }
            if e == a {
                return true;
            }
            match base {
                XsdBuiltInType::Boolean => matches!(
                    (e.as_str(), a.as_str()),
                    ("true" | "1", "true" | "1") | ("false" | "0", "false" | "0")
                ),
                b if b.is_numeric() => {
                    if let (Ok(ev), Ok(av)) = (e.parse::<f64>(), a.parse::<f64>()) {
                        ev == av
                    } else {
                        false
                    }
                }
                _ => false,
            }
        }
        _ => false,
    }
}

/// Splits text into XML-whitespace-delimited tokens (used by `<list>`).
pub(crate) fn split_xml_tokens(text: &str) -> Vec<&str> {
    text.split(|c: char| c.is_ascii() && is_xml_whitespace(c as u8))
        .filter(|tok| !tok.is_empty())
        .collect()
}

/// Returns `true` when `text` contains only XML whitespace characters.
pub(crate) fn is_only_xml_whitespace(text: &str) -> bool {
    text.bytes().all(is_xml_whitespace)
}

fn collapse_xml_ws(raw: &str) -> String {
    apply_whitespace(raw, XsdWhiteSpace::Collapse)
}

fn parse_usize_param(name: &str, value: &str) -> Result<usize, RelaxNgError> {
    value.trim().parse::<usize>().map_err(|_| {
        RelaxNgError::new(
            RelaxNgErrorCode::SchemaCompileError,
            format!("Invalid non-negative integer for facet '{name}'."),
        )
    })
}
