//! Cross-language differential oracle binary evaluating `tools/diff-oracle/corpus.tsv`
//! against `corexml-rs` for head-to-head parity checks with C# `CoreXml`.

#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::io::{self, Write as _};
use std::process::ExitCode;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_c14n::{XmlCanonicalizationAlgorithm, XmlCanonicalizationOptions, canonicalize_utf8};
use corexml_core::Utf8XmlReaderOptions;
use corexml_dom::{XmlDocument, XmlDocumentOptions};
use corexml_gpx::{GpxOptions, GpxReader};
use corexml_iso20022::{Iso20022EnvelopeReader, Iso20022EnvelopeValidationOptions};
use corexml_json::{XmlJsonTranscodeOptions, xml_to_json};
use corexml_relaxng::{
    RelaxNgCompilationOptions, RelaxNgSchema, RelaxNgSyntax, RelaxNgValidationOptions,
};
use corexml_schema::{XmlCompiledSchema, XmlSchemaCompilationOptions, XmlSchemaValidationOptions};
use corexml_schematron::{
    SchematronCompilationOptions, SchematronSchema, SchematronValidationOptions,
};
use corexml_svg_sanitizer::SvgSanitizer;
use corexml_timedtext::{TtmlDocument, TtmlOptions};
use corexml_xbrl::{InlineXbrlExtractor, XbrlInstanceReader, XbrlLimits};
use corexml_xpath::{
    XmlNamespaceContext, XmlXPathContext, XmlXPathDocument, XmlXPathExecutionBudget,
    XmlXPathExpression,
};
use corexml_xpath2::{XmlXPath2Context, XmlXPath2Expression, XmlXPath2Options};

fn main() -> ExitCode {
    let mut args = env::args();
    let _bin = args.next();
    let Some(corpus_path) = args.next() else {
        let _ = writeln!(io::stderr(), "Usage: corexml_diff_oracle <corpus.tsv>");
        return ExitCode::from(2);
    };

    let Ok(text) = fs::read_to_string(&corpus_path) else {
        let _ = writeln!(io::stderr(), "Failed to read corpus file: {corpus_path}");
        return ExitCode::from(2);
    };

    let mut stdout = io::stdout().lock();
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split('\t');
        let (Some(id), Some(kind), Some(arg_b64), Some(input_b64)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            let _ = writeln!(io::stderr(), "Malformed corpus line: {line}");
            return ExitCode::from(2);
        };
        let Ok(arg_bytes) = decode_opt_b64(arg_b64) else {
            let _ = writeln!(io::stderr(), "Invalid arg base64 on case {id}");
            return ExitCode::from(2);
        };
        let Ok(input_bytes) = decode_opt_b64(input_b64) else {
            let _ = writeln!(io::stderr(), "Invalid input base64 on case {id}");
            return ExitCode::from(2);
        };

        let (ok, payload) = evaluate_case(kind, &arg_bytes, &input_bytes);
        let status = if ok { "OK" } else { "ERR" };
        let payload_b64 = if payload.is_empty() {
            String::new()
        } else {
            BASE64_STD.encode(&payload)
        };
        if writeln!(stdout, "{id}\t{status}\t{payload_b64}").is_err() {
            return ExitCode::from(1);
        }
    }

    ExitCode::SUCCESS
}

fn decode_opt_b64(s: &str) -> Result<Vec<u8>, base64::DecodeError> {
    if s.is_empty() {
        Ok(Vec::new())
    } else {
        BASE64_STD.decode(s)
    }
}

fn build_ns_context() -> XmlNamespaceContext {
    let mut ns = XmlNamespaceContext::new();
    let _ = ns.add_namespace("p", "urn:p");
    let _ = ns.add_namespace("d", "urn:d");
    ns
}

fn evaluate_case(kind: &str, arg_bytes: &[u8], input_bytes: &[u8]) -> (bool, Vec<u8>) {
    match kind {
        "xml_dom" => (
            XmlDocument::parse(input_bytes, XmlDocumentOptions::default()).is_ok(),
            Vec::new(),
        ),
        "exc_c14n" => {
            let Ok(prefix_spec) = std::str::from_utf8(arg_bytes) else {
                return (false, Vec::new());
            };
            let prefixes: Vec<&str> = prefix_spec.split_whitespace().collect();
            let base = XmlCanonicalizationOptions::new(
                XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            );
            let opts = if prefixes.is_empty() {
                base
            } else {
                match base.with_inclusive_namespace_prefixes(prefixes) {
                    Ok(o) => o,
                    Err(_) => return (false, Vec::new()),
                }
            };
            match canonicalize_utf8(input_bytes, &opts, Utf8XmlReaderOptions::default()) {
                Ok(buf) => (true, buf.as_slice().to_vec()),
                Err(_) => (false, Vec::new()),
            }
        }
        "c14n11" => {
            let opts = XmlCanonicalizationOptions::new(
                XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
            );
            match canonicalize_utf8(input_bytes, &opts, Utf8XmlReaderOptions::default()) {
                Ok(buf) => (true, buf.as_slice().to_vec()),
                Err(_) => (false, Vec::new()),
            }
        }
        "xpath1" => {
            let Ok(expr_str) = std::str::from_utf8(arg_bytes) else {
                return (false, Vec::new());
            };
            let Ok(dom) = XmlDocument::parse(input_bytes, XmlDocumentOptions::default()) else {
                return (false, Vec::new());
            };
            let doc = XmlXPathDocument::from_document(&dom);
            let ns = build_ns_context();
            let Ok(expr) = XmlXPathExpression::compile(expr_str, Some(&ns), None) else {
                return (false, Vec::new());
            };
            match expr.evaluate_string(&doc, doc.root_node(), &XmlXPathContext::new()) {
                Ok(val) => (true, val.as_str().as_bytes().to_vec()),
                Err(_) => (false, Vec::new()),
            }
        }
        "xpath2" => {
            let Ok(expr_str) = std::str::from_utf8(arg_bytes) else {
                return (false, Vec::new());
            };
            let Ok(dom) = XmlDocument::parse(input_bytes, XmlDocumentOptions::default()) else {
                return (false, Vec::new());
            };
            let doc = XmlXPathDocument::from_document(&dom);
            let ns = build_ns_context();
            let Ok(expr) = XmlXPath2Expression::compile(expr_str, Some(&ns), None) else {
                return (false, Vec::new());
            };
            let opts = XmlXPath2Options::default();
            let budget = XmlXPathExecutionBudget::new(
                opts.max_evaluation_steps,
                opts.max_total_string_chars,
            );
            match expr
                .evaluate(&doc, doc.root_node(), &XmlXPath2Context::new())
                .and_then(|seq| seq.to_string_value(&doc, &budget, opts.max_string_length))
            {
                Ok(val) => (true, val.into_bytes()),
                Err(_) => (false, Vec::new()),
            }
        }
        "xsd" => {
            let Ok(schema) = XmlCompiledSchema::compile_bytes(
                arg_bytes,
                &XmlSchemaCompilationOptions::default(),
            ) else {
                return (false, Vec::new());
            };
            let res = schema.validate_bytes(input_bytes, &XmlSchemaValidationOptions::default());
            (res.is_valid(), Vec::new())
        }
        "schematron" => {
            let Ok(schema) =
                SchematronSchema::compile(arg_bytes, &SchematronCompilationOptions::default())
            else {
                return (false, Vec::new());
            };
            match schema.validate_bytes(input_bytes, &SchematronValidationOptions::default()) {
                Ok(rep) => (rep.is_valid, Vec::new()),
                Err(_) => (false, Vec::new()),
            }
        }
        "relaxng" => {
            let Ok(schema) = RelaxNgSchema::compile_bytes(
                arg_bytes,
                RelaxNgSyntax::Auto,
                &RelaxNgCompilationOptions::default(),
            ) else {
                return (false, Vec::new());
            };
            let res = schema.validate_bytes(input_bytes, &RelaxNgValidationOptions::default());
            (res.is_valid, Vec::new())
        }
        "xml_to_json" => match xml_to_json(input_bytes, &XmlJsonTranscodeOptions::default()) {
            Ok(buf) => (!buf.is_empty(), Vec::new()),
            Err(_) => (false, Vec::new()),
        },
        "svg_sanitize" => {
            let sanitizer = SvgSanitizer::default();
            match sanitizer.sanitize(input_bytes) {
                Ok((sanitized_svg, _report)) => {
                    let text = std::str::from_utf8(sanitized_svg.as_slice()).unwrap_or("");
                    let lower = text.to_ascii_lowercase();
                    let safe = !lower.contains("<script")
                        && !lower.contains("javascript:")
                        && !lower.contains("onload=");
                    (safe, if safe { b"safe".to_vec() } else { Vec::new() })
                }
                Err(_) => (false, Vec::new()),
            }
        }
        "iso20022" => {
            let res = Iso20022EnvelopeReader::validate_envelope(
                input_bytes,
                &Iso20022EnvelopeValidationOptions::default(),
                None,
            );
            (res.is_valid(), Vec::new())
        }
        "gpx" => (
            GpxReader::read_utf8(input_bytes, &GpxOptions::default()).is_ok(),
            Vec::new(),
        ),
        "ttml" => (
            TtmlDocument::parse_utf8(input_bytes, &TtmlOptions::default()).is_ok(),
            Vec::new(),
        ),
        "xbrl" => (
            XbrlInstanceReader::parse_utf8(input_bytes, &XbrlLimits::default()).is_ok(),
            Vec::new(),
        ),
        "ixbrl" => (
            InlineXbrlExtractor::extract(input_bytes, &XbrlLimits::default(), true).is_ok(),
            Vec::new(),
        ),
        _ => (false, Vec::new()),
    }
}
