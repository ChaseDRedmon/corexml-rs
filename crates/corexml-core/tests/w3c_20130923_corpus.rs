//! W3C 20130923 XML 1.0 Fifth Edition namespace-aware conformance harness for `Utf8XmlReader`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use corexml_core::{
    UNSUPPORTED_ENCODING_MESSAGE, Utf8XmlReader, Utf8XmlReaderOptions, Xml10Edition,
    XmlProcessingFailureKind, XmlVersion, decode_xml_bytes,
};

const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
const LOCAL_CORPUS_FALLBACK: &str = "corpus/w3c-20130923/xmlconf";

#[derive(Debug)]
struct CorpusCase {
    id: String,
    kind: String,
    path: PathBuf,
    recommendation: String,
    version: String,
    edition: String,
    namespace: String,
    entities: String,
}

fn skip_reason(case: &CorpusCase) -> Option<&'static str> {
    if case.recommendation.contains("1.1") {
        return Some("xml-1.1");
    }
    if !case.version.is_empty() && !case.version.split_whitespace().any(|t| t == "1.0") {
        return Some("non-1.0");
    }
    if !case.edition.is_empty() && !case.edition.split_whitespace().any(|t| t == "5") {
        return Some("non-5e");
    }
    if case.namespace == "no" {
        return Some("namespace-no");
    }
    if !case.entities.is_empty() && case.entities != "none" {
        return Some("entities");
    }
    if case.kind == "error" || !matches!(case.kind.as_str(), "valid" | "invalid" | "not-wf") {
        return Some("non-scored-type");
    }
    None
}

fn apply_base_overlay(base: &str) -> String {
    if base == "eduni/namespaces/misc/" {
        "eduni/misc/".to_owned()
    } else if let Some(rest) = base.strip_prefix("eduni/namespaces/misc/") {
        format!("eduni/misc/{rest}")
    } else {
        base.to_owned()
    }
}

fn join_base(parent: &str, child: &str) -> String {
    if child.is_empty() {
        return parent.to_owned();
    }
    let combined = if parent.is_empty() || child.starts_with('/') {
        child.trim_start_matches('/').to_owned()
    } else if parent.ends_with('/') {
        format!("{parent}{child}")
    } else {
        match parent.rsplit_once('/') {
            Some((dir, _)) => format!("{dir}/{child}"),
            None => child.to_owned(),
        }
    };
    let normalized = normalize_rel_path(&combined);
    apply_base_overlay(&normalized)
}

fn normalize_rel_path(path: &str) -> String {
    let trailing_slash = path.ends_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = parts.pop();
            }
            other => parts.push(other),
        }
    }
    let mut out = parts.join("/");
    if trailing_slash && !out.is_empty() {
        out.push('/');
    }
    out
}

fn parse_entities(manifest_xml: &str) -> HashMap<String, String> {
    let mut entities = HashMap::new();
    let mut rest = manifest_xml;
    while let Some(pos) = rest.find("<!ENTITY") {
        let Some(after) = rest.get(pos + 8..) else {
            break;
        };
        let Some(end) = after.find('>') else {
            break;
        };
        let decl = after.get(..end).unwrap_or("").trim();
        let mut tokens = decl.split_whitespace();
        if let (Some(name), Some(sys), Some(path_quoted)) =
            (tokens.next(), tokens.next(), tokens.next())
            && sys == "SYSTEM"
        {
            let unquoted = path_quoted.trim_matches(|c| c == '"' || c == '\'');
            let _ = entities.insert(name.to_owned(), unquoted.to_owned());
        }
        rest = after.get(end + 1..).unwrap_or("");
    }
    entities
}

fn parse_attrs(tag_body: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut pos = 0usize;
    let bytes = tag_body.as_bytes();
    while pos < bytes.len() {
        while bytes.get(pos).is_some_and(|b| b.is_ascii_whitespace()) {
            pos += 1;
        }
        let name_start = pos;
        while bytes
            .get(pos)
            .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(*b, b':' | b'_' | b'-'))
        {
            pos += 1;
        }
        let name = tag_body.get(name_start..pos).unwrap_or("");
        if name.is_empty() {
            break;
        }
        while bytes.get(pos).is_some_and(|b| b.is_ascii_whitespace()) {
            pos += 1;
        }
        if bytes.get(pos) != Some(&b'=') {
            break;
        }
        pos += 1;
        while bytes.get(pos).is_some_and(|b| b.is_ascii_whitespace()) {
            pos += 1;
        }
        let quote = match bytes.get(pos) {
            Some(&q @ (b'"' | b'\'')) => q,
            _ => break,
        };
        pos += 1;
        let val_start = pos;
        while bytes.get(pos).is_some_and(|&b| b != quote) {
            pos += 1;
        }
        let val = tag_body.get(val_start..pos).unwrap_or("");
        let _ = map.insert(name.to_owned(), val.to_owned());
        pos += 1;
    }
    map
}

fn collect_cases_from_xml(root: &Path, xml: &str, initial_base: &str, out: &mut Vec<CorpusCase>) {
    let mut base_stack: Vec<String> = vec![initial_base.to_owned()];
    let mut cursor = 0usize;
    while let Some(rel) = xml.get(cursor..).and_then(|s| s.find('<')) {
        let start = cursor + rel;
        let slice = xml.get(start..).unwrap_or("");
        if slice.starts_with("<!--") {
            let Some(end) = slice.find("-->") else {
                break;
            };
            cursor = start + end + 3;
            continue;
        }
        if slice.starts_with("<?") {
            let Some(end) = slice.find("?>") else {
                break;
            };
            cursor = start + end + 2;
            continue;
        }
        if slice.starts_with("<!") {
            let Some(end) = slice.find('>') else {
                break;
            };
            cursor = start + end + 1;
            continue;
        }
        let Some(end) = slice.find('>') else {
            break;
        };
        let raw_tag = slice.get(1..end).unwrap_or("").trim();
        cursor = start + end + 1;

        if let Some(close_name) = raw_tag.strip_prefix('/') {
            if close_name.trim() == "TESTCASES" && base_stack.len() > 1 {
                let _ = base_stack.pop();
            }
            continue;
        }
        let is_empty = raw_tag.ends_with('/');
        let inner = raw_tag.strip_suffix('/').unwrap_or(raw_tag).trim();
        let name_end = inner
            .find(|c: char| c.is_ascii_whitespace())
            .unwrap_or(inner.len());
        let name = inner.get(..name_end).unwrap_or("");
        let attr_str = inner.get(name_end..).unwrap_or("");
        let attrs = parse_attrs(attr_str);

        if name == "TESTCASES" {
            let current = base_stack.last().map(String::as_str).unwrap_or("");
            let next_base = attrs
                .get("xml:base")
                .map(|b| join_base(current, b))
                .unwrap_or_else(|| current.to_owned());
            if !is_empty {
                base_stack.push(next_base);
            }
        } else if name == "TEST" {
            let Some(id) = attrs.get("ID").cloned() else {
                continue;
            };
            let Some(kind) = attrs.get("TYPE").cloned() else {
                continue;
            };
            let Some(uri) = attrs.get("URI").cloned() else {
                continue;
            };
            let current = base_stack.last().map(String::as_str).unwrap_or("");
            let rel_path = join_base(current, &uri);
            let full_path = root.join(rel_path);
            out.push(CorpusCase {
                id,
                kind,
                path: full_path,
                recommendation: attrs.get("RECOMMENDATION").cloned().unwrap_or_default(),
                version: attrs.get("VERSION").cloned().unwrap_or_default(),
                edition: attrs.get("EDITION").cloned().unwrap_or_default(),
                namespace: attrs.get("NAMESPACE").cloned().unwrap_or_default(),
                entities: attrs.get("ENTITIES").cloned().unwrap_or_default(),
            });
        }
    }
}

fn load_catalog(root: &Path) -> Result<Vec<CorpusCase>, String> {
    let manifest_path = root.join("xmlconf.xml");
    let manifest = std::fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed to read {}: {e}", manifest_path.display()))?;
    let entities = parse_entities(&manifest);

    // Locate the root <TESTSUITE element so entity expansion only runs in body markup.
    let body_start = manifest.find("<TESTSUITE").unwrap_or(0);
    let body = manifest.get(body_start..).unwrap_or("");

    let mut cases = Vec::new();
    let mut base_stack: Vec<String> = vec![String::new()];
    let mut cursor = 0usize;
    while cursor < body.len() {
        let slice = body.get(cursor..).unwrap_or("");
        let next_lt = slice.find('<');
        let next_amp = slice.find('&');
        match (next_lt, next_amp) {
            (Some(lt), Some(amp)) if amp < lt => {
                let after = slice.get(amp + 1..).unwrap_or("");
                if let Some(semi) = after.find(';') {
                    let ent = after.get(..semi).unwrap_or("");
                    if let Some(rel) = entities.get(ent) {
                        let sub_path = root.join(rel);
                        let sub_xml = std::fs::read_to_string(&sub_path).map_err(|e| {
                            format!("failed to read sub-catalog {}: {e}", sub_path.display())
                        })?;
                        let sub_base = match rel.rsplit_once('/') {
                            Some((dir, _)) => format!("{dir}/"),
                            None => base_stack.last().cloned().unwrap_or_default(),
                        };
                        let sub_base = apply_base_overlay(&sub_base);
                        collect_cases_from_xml(root, &sub_xml, &sub_base, &mut cases);
                    }
                    cursor += amp + 1 + semi + 1;
                } else {
                    cursor += amp + 1;
                }
            }
            (None, Some(amp)) => {
                let after = slice.get(amp + 1..).unwrap_or("");
                if let Some(semi) = after.find(';') {
                    let ent = after.get(..semi).unwrap_or("");
                    if let Some(rel) = entities.get(ent) {
                        let sub_path = root.join(rel);
                        let sub_xml = std::fs::read_to_string(&sub_path).map_err(|e| {
                            format!("failed to read sub-catalog {}: {e}", sub_path.display())
                        })?;
                        let sub_base = match rel.rsplit_once('/') {
                            Some((dir, _)) => format!("{dir}/"),
                            None => base_stack.last().cloned().unwrap_or_default(),
                        };
                        let sub_base = apply_base_overlay(&sub_base);
                        collect_cases_from_xml(root, &sub_xml, &sub_base, &mut cases);
                    }
                    cursor += amp + 1 + semi + 1;
                } else {
                    break;
                }
            }
            (Some(lt), _) => {
                let tag_slice = slice.get(lt..).unwrap_or("");
                if tag_slice.starts_with("<!--") {
                    let Some(end) = tag_slice.find("-->") else {
                        break;
                    };
                    cursor += lt + end + 3;
                } else if tag_slice.starts_with("<?") {
                    let Some(end) = tag_slice.find("?>") else {
                        break;
                    };
                    cursor += lt + end + 2;
                } else {
                    let Some(end) = tag_slice.find('>') else {
                        break;
                    };
                    let raw_tag = tag_slice.get(1..end).unwrap_or("").trim();
                    if let Some(close_name) = raw_tag.strip_prefix('/') {
                        if close_name.trim() == "TESTCASES" && base_stack.len() > 1 {
                            let _ = base_stack.pop();
                        }
                    } else {
                        let is_empty = raw_tag.ends_with('/');
                        let inner = raw_tag.strip_suffix('/').unwrap_or(raw_tag).trim();
                        let name_end = inner
                            .find(|c: char| c.is_ascii_whitespace())
                            .unwrap_or(inner.len());
                        let name = inner.get(..name_end).unwrap_or("");
                        let attrs = parse_attrs(inner.get(name_end..).unwrap_or(""));
                        if name == "TESTCASES" {
                            let current = base_stack.last().map(String::as_str).unwrap_or("");
                            let next_base = attrs
                                .get("xml:base")
                                .map(|b| join_base(current, b))
                                .unwrap_or_else(|| current.to_owned());
                            if !is_empty {
                                base_stack.push(next_base);
                            }
                        } else if name == "TEST"
                            && let (Some(id), Some(kind), Some(uri)) = (
                                attrs.get("ID").cloned(),
                                attrs.get("TYPE").cloned(),
                                attrs.get("URI").cloned(),
                            )
                        {
                            let current = base_stack.last().map(String::as_str).unwrap_or("");
                            let full_path = root.join(join_base(current, &uri));
                            cases.push(CorpusCase {
                                id,
                                kind,
                                path: full_path,
                                recommendation: attrs
                                    .get("RECOMMENDATION")
                                    .cloned()
                                    .unwrap_or_default(),
                                version: attrs.get("VERSION").cloned().unwrap_or_default(),
                                edition: attrs.get("EDITION").cloned().unwrap_or_default(),
                                namespace: attrs.get("NAMESPACE").cloned().unwrap_or_default(),
                                entities: attrs.get("ENTITIES").cloned().unwrap_or_default(),
                            });
                        }
                    }
                    cursor += lt + end + 1;
                }
            }
            (None, None) => break,
        }
    }
    Ok(cases)
}

#[test]
fn w3c_20130923_xml10_5e_namespace_conformance() {
    let root_path = match std::env::var_os("COREXML_W3C_CORPUS_ROOT") {
        Some(val) if !val.is_empty() => PathBuf::from(val),
        _ => PathBuf::from(LOCAL_CORPUS_FALLBACK),
    };
    let root = root_path.as_path();
    if !root.join("xmlconf.xml").is_file() {
        eprintln!(
            "Skipping W3C corpus test: set COREXML_W3C_CORPUS_ROOT to a local w3c-20130923/xmlconf directory ({} not present)",
            root.display()
        );
        return;
    }

    let cases = load_catalog(root);
    assert!(
        cases.is_ok(),
        "failed to load W3C catalog: {:?}",
        cases.err()
    );
    let cases = cases.unwrap_or_default();

    let opts = Utf8XmlReaderOptions {
        edition: Xml10Edition::Fifth,
        version: XmlVersion::Xml10,
        max_depth: 1024,
        max_attributes_per_element: 1024,
        max_namespace_declarations: 1024,
        max_name_length: 65_536,
        max_document_bytes: MAX_INPUT_BYTES,
        max_char_ref_length: None,
        allow_dtd: false,
        zero_buffers_on_drop: true,
    };

    let mut accepted = 0usize;
    let mut rejected = 0usize;
    let mut skipped_profile = 0usize;
    let mut dtd_prohibited = 0usize;
    let mut unsupported_encoding = 0usize;
    let mut divergences: Vec<String> = Vec::new();

    for case in &cases {
        if skip_reason(case).is_some() {
            skipped_profile += 1;
            continue;
        }
        let bytes = match std::fs::read(&case.path) {
            Ok(b) => b,
            Err(e) => {
                divergences.push(format!(
                    "{} ({}): read error at {}: {e}",
                    case.id,
                    case.kind,
                    case.path.display()
                ));
                continue;
            }
        };

        let parse_res = decode_xml_bytes(&bytes, MAX_INPUT_BYTES).and_then(|decoded| {
            let mut reader = Utf8XmlReader::from_decoded_utf8(decoded.as_str(), opts)?;
            while reader.read_event()?.is_some() {}
            Ok(())
        });

        match parse_res {
            Ok(()) => {
                if case.kind == "not-wf" {
                    divergences.push(format!("{} (not-wf): ACCEPTED malformed case", case.id));
                } else {
                    accepted += 1;
                }
            }
            Err(err) => {
                if err.kind == XmlProcessingFailureKind::DtdProhibited {
                    dtd_prohibited += 1;
                } else if err.kind == XmlProcessingFailureKind::InvalidEncoding
                    && err.message == UNSUPPORTED_ENCODING_MESSAGE
                {
                    unsupported_encoding += 1;
                } else if case.kind == "not-wf" {
                    rejected += 1;
                } else {
                    divergences.push(format!(
                        "{} ({}): REJECTED valid/invalid case with {:?}: {} ({})",
                        case.id,
                        case.kind,
                        err.kind,
                        err.message,
                        case.path.display()
                    ));
                }
            }
        }
    }

    eprintln!(
        "W3C 20130923 summary: total={} accepted={} rejected={} dtd_prohibited={} unsupported_encoding={} skipped_profile={} divergences={}",
        cases.len(),
        accepted,
        rejected,
        dtd_prohibited,
        unsupported_encoding,
        skipped_profile,
        divergences.len()
    );
    for d in divergences.iter().take(40) {
        eprintln!("  DIVERGENCE: {d}");
    }

    // With DTDs fail-closed (`allow_dtd = false`), ~1,345 corpus cases classify as `dtd_prohibited`.
    assert!(
        accepted >= 50,
        "expected >=50 accepted non-DTD cases, got {accepted}"
    );
    assert!(
        rejected >= 250,
        "expected >=250 rejected cases, got {rejected}"
    );
    assert!(
        dtd_prohibited >= 1000,
        "expected >=1000 dtd_prohibited cases, got {dtd_prohibited}"
    );
    assert_eq!(
        accepted
            + rejected
            + dtd_prohibited
            + unsupported_encoding
            + skipped_profile
            + divergences.len(),
        cases.len(),
        "corpus accounting mismatch"
    );
    assert!(
        divergences.is_empty(),
        "found {} W3C 20130923 conformance divergences",
        divergences.len()
    );
}
