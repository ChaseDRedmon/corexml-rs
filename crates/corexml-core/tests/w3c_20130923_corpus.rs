//! W3C 20130923 XML 1.0 (4th & 5th Edition), XML 1.1 / NS 1.1, and streaming/round-trip
//! conformance harness for `Utf8XmlReader`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use corexml_core::{
    ScrubbedBuf, UNSUPPORTED_ENCODING_MESSAGE, Utf8XmlReader, Utf8XmlReaderOptions, Utf8XmlWriter,
    Utf8XmlWriterOptions, Xml10Edition, XmlEvent, XmlProcessingFailureKind, XmlStreamingRetryState,
    XmlVersion, decode_xml_bytes,
};

const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
const LOCAL_CORPUS_FALLBACK: &str = "corpus/w3c-20130923/xmlconf";

#[derive(Debug)]
struct CorpusCase {
    id: String,
    kind: String,
    path: PathBuf,
    output_path: Option<PathBuf>,
    recommendation: String,
    version: String,
    edition: String,
    namespace: String,
    entities: String,
}

fn corpus_root() -> Option<PathBuf> {
    let root_path = match std::env::var_os("COREXML_W3C_CORPUS_ROOT") {
        Some(val) if !val.is_empty() => PathBuf::from(val),
        _ => PathBuf::from(LOCAL_CORPUS_FALLBACK),
    };
    if !root_path.join("xmlconf.xml").is_file() {
        eprintln!(
            "Skipping W3C corpus test: set COREXML_W3C_CORPUS_ROOT to a local w3c-20130923/xmlconf directory ({} not present)",
            root_path.display()
        );
        return None;
    }
    Some(root_path)
}

fn skip_reason_5e(case: &CorpusCase) -> Option<&'static str> {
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

fn skip_reason_4e(case: &CorpusCase) -> Option<&'static str> {
    if case.recommendation == "NS1.1" {
        return Some("ns-1.1");
    }
    if case.recommendation == "XML1.1" && !case.version.split_whitespace().any(|t| t == "1.0") {
        return Some("xml-1.1");
    }
    if !case.version.is_empty() && !case.version.split_whitespace().any(|t| t == "1.0") {
        return Some("non-1.0");
    }
    if !case.edition.is_empty() && !case.edition.split_whitespace().any(|t| t == "4") {
        return Some("non-4e");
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

fn skip_reason_xml11(case: &CorpusCase) -> Option<&'static str> {
    if !case.version.split_whitespace().any(|t| t == "1.1") {
        return Some("non-1.1");
    }
    if !matches!(
        case.recommendation.as_str(),
        "XML1.1" | "NS1.1" | "XML1.0-errata2e"
    ) {
        return Some("non-1.1-rec");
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

fn build_case(
    root: &Path,
    current_base: &str,
    attrs: &HashMap<String, String>,
) -> Option<CorpusCase> {
    let id = attrs.get("ID").cloned()?;
    let kind = attrs.get("TYPE").cloned()?;
    let uri = attrs.get("URI").cloned()?;
    let path = root.join(join_base(current_base, &uri));
    let output_path = attrs
        .get("OUTPUT")
        .map(|o| root.join(join_base(current_base, o)));
    Some(CorpusCase {
        id,
        kind,
        path,
        output_path,
        recommendation: attrs.get("RECOMMENDATION").cloned().unwrap_or_default(),
        version: attrs.get("VERSION").cloned().unwrap_or_default(),
        edition: attrs.get("EDITION").cloned().unwrap_or_default(),
        namespace: attrs.get("NAMESPACE").cloned().unwrap_or_default(),
        entities: attrs.get("ENTITIES").cloned().unwrap_or_default(),
    })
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
            let current = base_stack.last().map(String::as_str).unwrap_or("");
            if let Some(case) = build_case(root, current, &attrs) {
                out.push(case);
            }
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
                        } else if name == "TEST" {
                            let current = base_stack.last().map(String::as_str).unwrap_or("");
                            if let Some(case) = build_case(root, current, &attrs) {
                                cases.push(case);
                            }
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

fn reader_options(edition: Xml10Edition, version: XmlVersion) -> Utf8XmlReaderOptions {
    Utf8XmlReaderOptions {
        edition,
        version,
        max_depth: 1024,
        max_attributes_per_element: 1024,
        max_namespace_declarations: 1024,
        max_name_length: 65_536,
        max_document_bytes: MAX_INPUT_BYTES,
        max_char_ref_length: None,
        allow_dtd: false,
        fragment_mode: false,
        zero_buffers_on_drop: true,
    }
}

fn parse_case_events(
    bytes: &[u8],
    opts: Utf8XmlReaderOptions,
) -> Result<Vec<XmlEvent>, corexml_core::XmlProcessingError> {
    let decoded = decode_xml_bytes(bytes, MAX_INPUT_BYTES)?;
    let mut reader = Utf8XmlReader::from_decoded_utf8(decoded.as_str(), opts)?;
    let mut events = Vec::new();
    while let Some(ev) = reader.read_event()? {
        events.push(ev);
    }
    Ok(events)
}

fn has_xml10_decl(bytes: &[u8]) -> bool {
    let Ok(decoded) = decode_xml_bytes(bytes, MAX_INPUT_BYTES) else {
        return false;
    };
    let s = decoded.as_str();
    let Some(rest) = s.strip_prefix("<?xml") else {
        return false;
    };
    let Some(end) = rest.find("?>") else {
        return false;
    };
    let body = rest.get(..end).unwrap_or("");
    body.contains("version=\"1.0\"") || body.contains("version='1.0'")
}

fn run_matrix(
    label: &str,
    cases: &[CorpusCase],
    skip_fn: fn(&CorpusCase) -> Option<&'static str>,
    opts: Utf8XmlReaderOptions,
) -> (usize, usize, usize, usize, usize, Vec<String>) {
    let mut accepted = 0usize;
    let mut rejected = 0usize;
    let mut skipped_profile = 0usize;
    let mut dtd_prohibited = 0usize;
    let mut unsupported_encoding = 0usize;
    let mut xml10_baseline_in_11 = 0usize;
    let mut divergences: Vec<String> = Vec::new();

    for case in cases {
        if skip_fn(case).is_some() {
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

        // W3C `eduni/xml-1.1/xml11.xml` tags 16 `<?xml version="1.0"?>` baseline comparison files
        // with VERSION="1.1"; XML 1.1 mode requires an explicit `version="1.1"` declaration.
        if opts.version == XmlVersion::Xml11 && case.kind != "not-wf" && has_xml10_decl(&bytes) {
            skipped_profile += 1;
            xml10_baseline_in_11 += 1;
            continue;
        }

        let parse_res = parse_case_events(&bytes, opts).map(|_| ());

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
        "{label}: total={} accepted={} rejected={} dtd_prohibited={} unsupported_encoding={} skipped_profile={} xml10_baseline_in_11={} divergences={}",
        cases.len(),
        accepted,
        rejected,
        dtd_prohibited,
        unsupported_encoding,
        skipped_profile,
        xml10_baseline_in_11,
        divergences.len()
    );
    for d in divergences.iter().take(40) {
        eprintln!("  DIVERGENCE: {d}");
    }

    (
        accepted,
        rejected,
        dtd_prohibited,
        unsupported_encoding,
        skipped_profile,
        divergences,
    )
}

fn format_qname(prefix: Option<&str>, local: &str) -> String {
    match prefix {
        Some(p) => format!("{p}:{local}"),
        None => local.to_owned(),
    }
}

fn push_escaped_canon(out: &mut String, text: &str) {
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("&quot;"),
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\t' => out.push_str("&#9;"),
            '\n' => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            other => out.push(other),
        }
    }
}

fn render_second_canonical_form(events: &[XmlEvent], version: XmlVersion) -> String {
    let mut out = String::new();
    if version == XmlVersion::Xml11 {
        out.push_str("<?xml version=\"1.1\"?>");
    }
    for ev in events {
        match ev {
            XmlEvent::XmlDeclaration(_) | XmlEvent::Comment(_) => {}
            XmlEvent::ProcessingInstruction { target, data } => {
                out.push_str("<?");
                out.push_str(target);
                out.push(' ');
                out.push_str(data.as_str());
                out.push_str("?>");
            }
            XmlEvent::StartElement {
                prefix,
                local_name,
                attributes,
                namespaces,
                ..
            } => {
                out.push('<');
                out.push_str(&format_qname(prefix.as_deref(), local_name));
                let mut entries: Vec<(String, &str)> =
                    Vec::with_capacity(namespaces.len().saturating_add(attributes.len()));
                for ns in namespaces {
                    let key = match ns.prefix.as_deref() {
                        Some(p) => format!("xmlns:{p}"),
                        None => "xmlns".to_owned(),
                    };
                    entries.push((key, ns.uri.as_str()));
                }
                for attr in attributes {
                    let key = format_qname(attr.prefix.as_deref(), &attr.local_name);
                    entries.push((key, attr.value.as_str()));
                }
                entries.sort_by(|a, b| a.0.cmp(&b.0));
                for (name, val) in entries {
                    out.push(' ');
                    out.push_str(&name);
                    out.push_str("=\"");
                    push_escaped_canon(&mut out, val);
                    out.push('"');
                }
                out.push('>');
            }
            XmlEvent::EndElement {
                prefix, local_name, ..
            } => {
                out.push_str("</");
                out.push_str(&format_qname(prefix.as_deref(), local_name));
                out.push('>');
            }
            XmlEvent::Text(t) | XmlEvent::CData(t) => {
                push_escaped_canon(&mut out, t.as_str());
            }
        }
    }
    out
}

#[derive(Debug, PartialEq, Eq)]
enum NormEvent {
    Start {
        prefix: Option<String>,
        local_name: String,
        namespace_uri: Option<String>,
        attrs: Vec<(Option<String>, String, Option<String>, String)>,
        ns_decls: Vec<(Option<String>, String)>,
    },
    End {
        prefix: Option<String>,
        local_name: String,
        namespace_uri: Option<String>,
    },
    Text(String),
    Comment(String),
    Pi(String, String),
}

fn normalize_events(events: &[XmlEvent]) -> Vec<NormEvent> {
    let mut out: Vec<NormEvent> = Vec::with_capacity(events.len());
    for ev in events {
        match ev {
            XmlEvent::XmlDeclaration(_) => {}
            XmlEvent::StartElement {
                prefix,
                local_name,
                namespace_uri,
                attributes,
                namespaces,
                ..
            } => {
                let mut attrs: Vec<_> = attributes
                    .iter()
                    .map(|a| {
                        (
                            a.prefix.clone(),
                            a.local_name.clone(),
                            a.namespace_uri.clone(),
                            a.value.as_str().to_owned(),
                        )
                    })
                    .collect();
                attrs.sort();
                let mut ns_decls: Vec<_> = namespaces
                    .iter()
                    .map(|n| (n.prefix.clone(), n.uri.as_str().to_owned()))
                    .collect();
                ns_decls.sort();
                out.push(NormEvent::Start {
                    prefix: prefix.clone(),
                    local_name: local_name.clone(),
                    namespace_uri: namespace_uri.clone(),
                    attrs,
                    ns_decls,
                });
            }
            XmlEvent::EndElement {
                prefix,
                local_name,
                namespace_uri,
            } => out.push(NormEvent::End {
                prefix: prefix.clone(),
                local_name: local_name.clone(),
                namespace_uri: namespace_uri.clone(),
            }),
            XmlEvent::Text(t) | XmlEvent::CData(t) => {
                if let Some(NormEvent::Text(prev)) = out.last_mut() {
                    prev.push_str(t.as_str());
                } else if !t.is_empty() {
                    out.push(NormEvent::Text(t.as_str().to_owned()));
                }
            }
            XmlEvent::Comment(c) => out.push(NormEvent::Comment(c.as_str().to_owned())),
            XmlEvent::ProcessingInstruction { target, data } => {
                out.push(NormEvent::Pi(target.clone(), data.as_str().to_owned()));
            }
        }
    }
    out
}

fn roundtrip_through_writer(
    events: &[XmlEvent],
    edition: Xml10Edition,
    version: XmlVersion,
) -> Result<ScrubbedBuf, corexml_core::XmlProcessingError> {
    let mut writer = Utf8XmlWriter::new(Utf8XmlWriterOptions {
        edition,
        version,
        max_depth: 1024,
        max_attributes_per_element: 1024,
        max_namespace_declarations: 1024,
        max_name_length: 65_536,
        ..Utf8XmlWriterOptions::default()
    });
    if version == XmlVersion::Xml11 {
        writer.write_xml_declaration(None, None)?;
    }
    for ev in events {
        match ev {
            XmlEvent::XmlDeclaration(decl) if version != XmlVersion::Xml11 => {
                // `Utf8XmlWriter` always emits UTF-8 bytes, so normalize wide-encoding declarations.
                let enc = decl.encoding.as_deref().map(|_| "UTF-8");
                writer.write_xml_declaration(enc, decl.standalone)?;
            }
            XmlEvent::XmlDeclaration(_) => {}
            XmlEvent::StartElement {
                prefix,
                local_name,
                attributes,
                namespaces,
                ..
            } => {
                let qname = format_qname(prefix.as_deref(), local_name);
                writer.write_start_element(&qname)?;
                for ns in namespaces {
                    writer.write_namespace_decl(ns.prefix.as_deref(), ns.uri.as_str())?;
                }
                for attr in attributes {
                    let aq = format_qname(attr.prefix.as_deref(), &attr.local_name);
                    writer.write_attribute(&aq, attr.value.as_str())?;
                }
            }
            XmlEvent::EndElement { .. } => {
                writer.write_end_element()?;
            }
            XmlEvent::Text(t) => writer.write_text(t.as_str())?,
            XmlEvent::CData(c) => writer.write_cdata(c.as_str())?,
            XmlEvent::Comment(c) => writer.write_comment(c.as_str())?,
            XmlEvent::ProcessingInstruction { target, data } => {
                writer.write_processing_instruction(target, data.as_str())?;
            }
        }
    }
    writer.finish()
}

#[test]
fn w3c_20130923_xml10_5e_namespace_conformance() {
    let Some(root) = corpus_root() else {
        return;
    };
    let cases = load_catalog(root.as_path());
    assert!(
        cases.is_ok(),
        "failed to load W3C catalog: {:?}",
        cases.err()
    );
    let cases = cases.unwrap_or_default();

    let (accepted, rejected, dtd_prohibited, unsupported_encoding, skipped_profile, divergences) =
        run_matrix(
            "W3C 20130923 5e",
            &cases,
            skip_reason_5e,
            reader_options(Xml10Edition::Fifth, XmlVersion::Xml10),
        );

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
        "5e corpus accounting mismatch"
    );
    assert!(
        divergences.is_empty(),
        "found {} W3C 20130923 5e conformance divergences",
        divergences.len()
    );
}

#[test]
fn w3c_20130923_xml10_4e_namespace_conformance() {
    let Some(root) = corpus_root() else {
        return;
    };
    let cases = load_catalog(root.as_path());
    assert!(
        cases.is_ok(),
        "failed to load W3C catalog: {:?}",
        cases.err()
    );
    let cases = cases.unwrap_or_default();

    let opts_4e = reader_options(Xml10Edition::Fourth, XmlVersion::Xml10);
    let opts_5e = reader_options(Xml10Edition::Fifth, XmlVersion::Xml10);
    let (accepted, rejected, dtd_prohibited, unsupported_encoding, skipped_profile, divergences) =
        run_matrix("W3C 20130923 4e", &cases, skip_reason_4e, opts_4e);

    assert_eq!(
        accepted
            + rejected
            + dtd_prohibited
            + unsupported_encoding
            + skipped_profile
            + divergences.len(),
        cases.len(),
        "4e corpus accounting mismatch"
    );
    assert!(
        divergences.is_empty(),
        "found {} W3C 20130923 4e conformance divergences",
        divergences.len()
    );

    // Explicit 4e vs 5e differential on DTD-free cases.
    for id in ["rmt-014", "rmt-016", "rmt-019"] {
        let Some(case) = cases.iter().find(|c| c.id == id) else {
            assert_eq!(id, "", "missing expected W3C case {id}");
            continue;
        };
        let bytes = std::fs::read(&case.path).unwrap_or_default();
        assert!(
            parse_case_events(&bytes, opts_4e).is_err(),
            "expected 4e rejection for {id}"
        );
    }
    for id in ["x-rmt5-014", "x-rmt5-016"] {
        let Some(case) = cases.iter().find(|c| c.id == id) else {
            assert_eq!(id, "", "missing expected W3C case {id}");
            continue;
        };
        let bytes = std::fs::read(&case.path).unwrap_or_default();
        assert!(
            parse_case_events(&bytes, opts_4e).is_err(),
            "expected 4e rejection for {id}"
        );
        assert!(
            parse_case_events(&bytes, opts_5e).is_ok(),
            "expected 5e acceptance for {id}"
        );
    }
}

#[test]
fn w3c_20130923_xml11_namespace_conformance() {
    let Some(root) = corpus_root() else {
        return;
    };
    let cases = load_catalog(root.as_path());
    assert!(
        cases.is_ok(),
        "failed to load W3C catalog: {:?}",
        cases.err()
    );
    let cases = cases.unwrap_or_default();

    let opts_11 = reader_options(Xml10Edition::Fifth, XmlVersion::Xml11);
    let (accepted, rejected, dtd_prohibited, unsupported_encoding, skipped_profile, divergences) =
        run_matrix("W3C 20130923 XML 1.1", &cases, skip_reason_xml11, opts_11);

    assert_eq!(
        accepted, 3,
        "expected 3 accepted DTD-free XML 1.1 cases (rmt-015/017/018), got {accepted}"
    );
    assert!(
        rejected >= 70,
        "expected >=70 rejected DTD-free XML 1.1 cases, got {rejected}"
    );
    assert!(
        dtd_prohibited >= 100,
        "expected >=100 dtd_prohibited XML 1.1 cases, got {dtd_prohibited}"
    );
    assert_eq!(
        accepted
            + rejected
            + dtd_prohibited
            + unsupported_encoding
            + skipped_profile
            + divergences.len(),
        cases.len(),
        "xml11 corpus accounting mismatch"
    );
    assert!(
        divergences.is_empty(),
        "found {} W3C 20130923 XML 1.1 conformance divergences",
        divergences.len()
    );

    // Byte-for-byte Second Canonical Form OUTPUT check on accepted DTD-free XML 1.1 cases.
    let mut output_checked = 0usize;
    for id in ["rmt-015", "rmt-017", "rmt-018"] {
        let Some(case) = cases.iter().find(|c| c.id == id) else {
            assert_eq!(id, "", "missing expected XML 1.1 case {id}");
            continue;
        };
        let Some(out_path) = case.output_path.as_ref() else {
            assert_eq!(id, "", "missing expected OUTPUT path for {id}");
            continue;
        };
        let bytes = std::fs::read(&case.path).unwrap_or_default();
        let expected = std::fs::read(out_path).unwrap_or_default();
        let events = parse_case_events(&bytes, opts_11);
        assert!(events.is_ok(), "failed to parse {id}: {:?}", events.err());
        let actual = render_second_canonical_form(&events.unwrap_or_default(), XmlVersion::Xml11);
        assert_eq!(
            actual.as_bytes(),
            expected.as_slice(),
            "Second Canonical Form OUTPUT mismatch on XML 1.1 case {id}"
        );
        output_checked += 1;
    }
    eprintln!("W3C 20130923 XML 1.1 canonical OUTPUT: exact_matches={output_checked}/3");
}

#[test]
fn w3c_20130923_chunked_streaming_and_roundtrip_parity() {
    let Some(root) = corpus_root() else {
        return;
    };
    let cases = load_catalog(root.as_path());
    assert!(
        cases.is_ok(),
        "failed to load W3C catalog: {:?}",
        cases.err()
    );
    let cases = cases.unwrap_or_default();

    type ProfileSpec = (
        &'static str,
        fn(&CorpusCase) -> Option<&'static str>,
        Xml10Edition,
        XmlVersion,
    );
    let profiles: [ProfileSpec; 2] = [
        ("5e", skip_reason_5e, Xml10Edition::Fifth, XmlVersion::Xml10),
        (
            "1.1",
            skip_reason_xml11,
            Xml10Edition::Fifth,
            XmlVersion::Xml11,
        ),
    ];

    let mut checked_cases = 0usize;
    let mut streaming_failures: Vec<String> = Vec::new();
    let mut roundtrip_failures: Vec<String> = Vec::new();

    for (label, skip_fn, edition, version) in profiles {
        let opts = reader_options(edition, version);
        for case in &cases {
            if skip_fn(case).is_some() || case.kind == "not-wf" {
                continue;
            }
            let Ok(bytes) = std::fs::read(&case.path) else {
                continue;
            };
            let Ok(expected_events) = parse_case_events(&bytes, opts) else {
                continue;
            };
            checked_cases += 1;

            // 1. Incremental chunked streaming parity (chunk sizes 1 and 7) driving XmlStreamingRetryState.
            for chunk_size in [1usize, 7usize] {
                let mut retry = XmlStreamingRetryState::new();
                let mut buf = ScrubbedBuf::with_capacity(bytes.len());
                let mut final_events: Option<Vec<XmlEvent>> = None;

                let mut offset = 0usize;
                while offset < bytes.len() {
                    let end = offset.saturating_add(chunk_size).min(bytes.len());
                    let Some(chunk) = bytes.get(offset..end) else {
                        break;
                    };
                    buf.extend_from_slice(chunk);
                    offset = end;
                    let is_final = offset == bytes.len();

                    if !is_final && retry.should_defer(buf.as_slice(), false) {
                        continue;
                    }
                    match parse_case_events(buf.as_slice(), opts) {
                        Ok(evs) if is_final => {
                            retry.update_after_pass(buf.as_slice(), true, true, MAX_INPUT_BYTES);
                            final_events = Some(evs);
                        }
                        Ok(_) => {
                            retry.update_after_pass(buf.as_slice(), true, false, MAX_INPUT_BYTES);
                        }
                        Err(_) if !is_final => {
                            retry.update_after_pass(buf.as_slice(), false, false, MAX_INPUT_BYTES);
                        }
                        Err(err) => {
                            streaming_failures.push(format!(
                                "{label} {} (chunk={chunk_size}): final parse failed with {:?}: {}",
                                case.id, err.kind, err.message
                            ));
                        }
                    }
                }

                match final_events {
                    Some(evs) if evs == expected_events => {}
                    Some(_) => streaming_failures.push(format!(
                        "{label} {} (chunk={chunk_size}): event stream diverged from whole-buffer parse",
                        case.id
                    )),
                    None => streaming_failures.push(format!(
                        "{label} {} (chunk={chunk_size}): never completed final parse (possible livelock)",
                        case.id
                    )),
                }
            }

            // 2. Reader -> Writer -> Reader event-stream round-trip parity.
            match roundtrip_through_writer(&expected_events, edition, version) {
                Ok(written) => match parse_case_events(written.as_slice(), opts) {
                    Ok(reparsed) => {
                        if normalize_events(&reparsed) != normalize_events(&expected_events) {
                            roundtrip_failures.push(format!(
                                "{label} {}: normalized event stream diverged after writer round-trip",
                                case.id
                            ));
                        }
                    }
                    Err(err) => roundtrip_failures.push(format!(
                        "{label} {}: failed to re-parse writer output with {:?}: {}",
                        case.id, err.kind, err.message
                    )),
                },
                Err(err) => roundtrip_failures.push(format!(
                    "{label} {}: writer failed with {:?}: {}",
                    case.id, err.kind, err.message
                )),
            }
        }
    }

    eprintln!(
        "W3C 20130923 streaming+roundtrip parity: checked={} streaming_failures={} roundtrip_failures={}",
        checked_cases,
        streaming_failures.len(),
        roundtrip_failures.len()
    );
    for f in streaming_failures.iter().take(20) {
        eprintln!("  STREAM_FAIL: {f}");
    }
    for f in roundtrip_failures.iter().take(20) {
        eprintln!("  ROUNDTRIP_FAIL: {f}");
    }
    assert!(
        checked_cases >= 70,
        "expected >=70 accepted DTD-free cases for streaming/roundtrip parity, got {checked_cases}"
    );
    assert!(
        streaming_failures.is_empty(),
        "chunked streaming failures: {}",
        streaming_failures.len()
    );
    assert!(
        roundtrip_failures.is_empty(),
        "writer round-trip failures: {}",
        roundtrip_failures.len()
    );
}
