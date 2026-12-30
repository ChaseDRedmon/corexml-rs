//! W3C 20130923 internal-DTD conformance (XML 1.0 4e/5e, XML 1.1 / NS 1.1) and Second Canonical
//! Form (`OUTPUT`) byte-comparison harness for opt-in `corexml-dtd-infoset`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use corexml_core::{
    UNSUPPORTED_ENCODING_MESSAGE, Utf8XmlReader, Utf8XmlReaderOptions, Xml10Edition, XmlEvent,
    XmlVersion, decode_xml_bytes,
};
use corexml_dtd_infoset::{
    DtdInfosetDocument, DtdInfosetFailureKind, DtdInfosetOptions, DtdInfosetReader,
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
            "Skipping W3C DTD corpus test: set COREXML_W3C_CORPUS_ROOT to a local w3c-20130923/xmlconf directory ({} not present)",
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

fn dtd_options(edition: Xml10Edition, version: XmlVersion) -> DtdInfosetOptions {
    DtdInfosetOptions {
        edition,
        version,
        allow_internal_subset: true,
        external_dtd_resolver: None,
        max_depth: 1024,
        max_attributes_per_element: 1024,
        max_namespace_declarations: 1024,
        max_name_length: 65_536,
        max_characters_in_document: MAX_INPUT_BYTES,
        max_output_bytes: MAX_INPUT_BYTES,
        ..DtdInfosetOptions::default()
    }
}

struct MatrixCounts {
    accepted: usize,
    rejected: usize,
    policy_external_rejected: usize,
    policy_predefined_shadowing: usize,
    policy_unresolved_entity: usize,
    unsupported_encoding: usize,
    skipped_profile: usize,
    xml10_baseline_in_11: usize,
    divergences: Vec<String>,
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

fn run_dtd_matrix(
    label: &str,
    cases: &[CorpusCase],
    skip_fn: fn(&CorpusCase) -> Option<&'static str>,
    opts: &DtdInfosetOptions,
) -> MatrixCounts {
    let mut c = MatrixCounts {
        accepted: 0,
        rejected: 0,
        policy_external_rejected: 0,
        policy_predefined_shadowing: 0,
        policy_unresolved_entity: 0,
        unsupported_encoding: 0,
        skipped_profile: 0,
        xml10_baseline_in_11: 0,
        divergences: Vec::new(),
    };

    for case in cases {
        if skip_fn(case).is_some() {
            c.skipped_profile += 1;
            continue;
        }
        let bytes = match std::fs::read(&case.path) {
            Ok(b) => b,
            Err(e) => {
                c.divergences.push(format!(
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
            c.skipped_profile += 1;
            c.xml10_baseline_in_11 += 1;
            continue;
        }

        match DtdInfosetReader::parse_bytes(&bytes, opts) {
            Ok(_) => {
                if case.kind == "not-wf" {
                    c.divergences
                        .push(format!("{} (not-wf): ACCEPTED malformed case", case.id));
                } else {
                    c.accepted += 1;
                }
            }
            Err(err) => {
                if err.kind == DtdInfosetFailureKind::ExternalResourceRejected {
                    c.policy_external_rejected += 1;
                } else if err.kind == DtdInfosetFailureKind::PredefinedEntityShadowing
                    && case.kind != "not-wf"
                {
                    c.policy_predefined_shadowing += 1;
                } else if err.kind == DtdInfosetFailureKind::UnknownEntityReference
                    && case.id == "rmt-e3e-13"
                    && case.kind == "invalid"
                {
                    // Errata 3e E13 allows undeclared entity refs after an internal PE ref as a
                    // validity error; CoreXml keeps unresolved entities fail-closed by policy.
                    c.policy_unresolved_entity += 1;
                } else if err.kind == DtdInfosetFailureKind::MalformedXml
                    && err.message == UNSUPPORTED_ENCODING_MESSAGE
                {
                    c.unsupported_encoding += 1;
                } else if case.kind == "not-wf" {
                    c.rejected += 1;
                } else {
                    c.divergences.push(format!(
                        "{} ({}): REJECTED valid/invalid case with {:?} ({}): {} ({})",
                        case.id,
                        case.kind,
                        err.kind,
                        err.code,
                        err.message,
                        case.path.display()
                    ));
                }
            }
        }
    }

    eprintln!(
        "{label}: total={} accepted={} rejected={} ext_policy={} predef_shadow={} unresolved_policy={} unsupported_enc={} skipped={} xml10_baseline_in_11={} divergences={}",
        cases.len(),
        c.accepted,
        c.rejected,
        c.policy_external_rejected,
        c.policy_predefined_shadowing,
        c.policy_unresolved_entity,
        c.unsupported_encoding,
        c.skipped_profile,
        c.xml10_baseline_in_11,
        c.divergences.len()
    );
    for d in c.divergences.iter().take(40) {
        eprintln!("  DIVERGENCE: {d}");
    }
    c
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

fn normalize_pubid(pubid: &str) -> String {
    let mut out = String::with_capacity(pubid.len());
    let mut first = true;
    for tok in pubid.split([' ', '\t', '\r', '\n']) {
        if tok.is_empty() {
            continue;
        }
        if !first {
            out.push(' ');
        }
        out.push_str(tok);
        first = false;
    }
    out
}

fn render_second_canonical_form(
    doc: &DtdInfosetDocument,
    edition: Xml10Edition,
    version: XmlVersion,
) -> Result<String, String> {
    let mut out = String::new();
    if version == XmlVersion::Xml11 {
        out.push_str("<?xml version=\"1.1\"?>");
    }

    let utf8 = std::str::from_utf8(doc.utf8_bytes())
        .map_err(|e| format!("invalid UTF-8 from DtdInfosetReader: {e}"))?;
    let mut reader = Utf8XmlReader::from_decoded_utf8(
        utf8,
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
        },
    )
    .map_err(|e| format!("reader init error: {}", e.message))?;

    let mut emitted_prolog_tail = false;
    while let Some(ev) = reader
        .read_event()
        .map_err(|e| format!("reader event error: {}", e.message))?
    {
        match ev {
            XmlEvent::XmlDeclaration(_) | XmlEvent::Comment(_) => {}
            XmlEvent::ProcessingInstruction { target, data } => {
                out.push_str("<?");
                out.push_str(&target);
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
                if !emitted_prolog_tail {
                    emitted_prolog_tail = true;
                    // Second Canonical Form (`C2 ::= (PI)* DTD? element (PI)*`): emit internal
                    // DTD subset PIs after any prolog PIs and immediately before the notation DTD.
                    for pi in doc.internal_subset_pis() {
                        out.push_str("<?");
                        out.push_str(&pi.target);
                        out.push(' ');
                        out.push_str(&pi.data);
                        out.push_str("?>");
                    }
                    if !doc.notations().is_empty()
                        && let Some(meta) = doc.dtd_metadata()
                    {
                        out.push_str("<!DOCTYPE ");
                        out.push_str(&meta.root_name);
                        out.push_str(" [\n");
                        let mut notations: Vec<_> = doc.notations().values().collect();
                        notations.sort_by(|a, b| a.name.cmp(&b.name));
                        for n in notations {
                            out.push_str("<!NOTATION ");
                            out.push_str(&n.name);
                            if let Some(pub_id) = n.public_id.as_deref() {
                                out.push_str(" PUBLIC '");
                                out.push_str(&normalize_pubid(pub_id));
                                out.push('\'');
                            }
                            if let Some(sys_id) = n.system_id.as_deref() {
                                if n.public_id.is_none() {
                                    out.push_str(" SYSTEM '");
                                } else {
                                    out.push_str(" '");
                                }
                                out.push_str(sys_id);
                                out.push('\'');
                            }
                            out.push_str(">\n");
                        }
                        out.push_str("]>\n");
                    }
                }
                out.push('<');
                out.push_str(&format_qname(prefix.as_deref(), &local_name));
                let mut entries: Vec<(String, &str)> =
                    Vec::with_capacity(namespaces.len().saturating_add(attributes.len()));
                for ns in &namespaces {
                    let key = match ns.prefix.as_deref() {
                        Some(p) => format!("xmlns:{p}"),
                        None => "xmlns".to_owned(),
                    };
                    entries.push((key, ns.uri.as_str()));
                }
                for attr in &attributes {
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
                out.push_str(&format_qname(prefix.as_deref(), &local_name));
                out.push('>');
            }
            XmlEvent::Text(t) | XmlEvent::CData(t) => {
                push_escaped_canon(&mut out, t.as_str());
            }
        }
    }
    Ok(out)
}

#[test]
fn w3c_20130923_internal_dtd_5e_conformance() {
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

    let opts = dtd_options(Xml10Edition::Fifth, XmlVersion::Xml10);
    let c = run_dtd_matrix("W3C 20130923 DTD 5e", &cases, skip_reason_5e, &opts);

    assert_eq!(
        c.accepted
            + c.rejected
            + c.policy_external_rejected
            + c.policy_predefined_shadowing
            + c.policy_unresolved_entity
            + c.unsupported_encoding
            + c.skipped_profile
            + c.divergences.len(),
        cases.len(),
        "5e DTD corpus accounting mismatch"
    );
    assert!(
        c.accepted >= 600,
        "expected >=600 accepted 5e DTD cases, got {}",
        c.accepted
    );
    assert!(
        c.rejected >= 900,
        "expected >=900 rejected 5e DTD cases, got {}",
        c.rejected
    );
    assert!(
        c.divergences.is_empty(),
        "found {} W3C 20130923 5e internal-DTD divergences",
        c.divergences.len()
    );
}

#[test]
fn w3c_20130923_internal_dtd_4e_conformance() {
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

    let opts = dtd_options(Xml10Edition::Fourth, XmlVersion::Xml10);
    let c = run_dtd_matrix("W3C 20130923 DTD 4e", &cases, skip_reason_4e, &opts);

    assert_eq!(
        c.accepted
            + c.rejected
            + c.policy_external_rejected
            + c.policy_predefined_shadowing
            + c.policy_unresolved_entity
            + c.unsupported_encoding
            + c.skipped_profile
            + c.divergences.len(),
        cases.len(),
        "4e DTD corpus accounting mismatch"
    );
    assert!(
        c.divergences.is_empty(),
        "found {} W3C 20130923 4e internal-DTD divergences",
        c.divergences.len()
    );

    // Explicitly verify all 4e-only cases (EDITION="1 2 3 4" excluding 5) fail on 4e rules.
    let mut checked_4e_only = 0usize;
    for case in &cases {
        if skip_reason_4e(case).is_some() {
            continue;
        }
        let tokens: Vec<&str> = case.edition.split_whitespace().collect();
        if !tokens.is_empty() && tokens.contains(&"4") && !tokens.contains(&"5") {
            let bytes = std::fs::read(&case.path).unwrap_or_default();
            let res = DtdInfosetReader::parse_bytes(&bytes, &opts);
            assert!(
                res.is_err(),
                "expected 4e-only case {} ({}) to be rejected under XML 1.0 4e",
                case.id,
                case.kind
            );
            checked_4e_only += 1;
        }
    }
    eprintln!("W3C 20130923 4e-only verified rejected: {checked_4e_only}");
    assert!(
        checked_4e_only >= 300,
        "expected >=300 4e-only cases, got {checked_4e_only}"
    );
}

#[test]
fn w3c_20130923_internal_dtd_xml11_conformance() {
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

    let opts = dtd_options(Xml10Edition::Fifth, XmlVersion::Xml11);
    let c = run_dtd_matrix("W3C 20130923 DTD XML 1.1", &cases, skip_reason_xml11, &opts);

    assert_eq!(
        c.accepted
            + c.rejected
            + c.policy_external_rejected
            + c.policy_predefined_shadowing
            + c.policy_unresolved_entity
            + c.unsupported_encoding
            + c.skipped_profile
            + c.divergences.len(),
        cases.len(),
        "XML 1.1 DTD corpus accounting mismatch"
    );
    assert!(
        c.accepted >= 39,
        "expected >=39 accepted XML 1.1 / NS 1.1 cases, got {}",
        c.accepted
    );
    assert!(
        c.rejected >= 135,
        "expected >=135 rejected XML 1.1 / NS 1.1 cases, got {}",
        c.rejected
    );
    assert!(
        c.divergences.is_empty(),
        "found {} W3C 20130923 XML 1.1 internal-DTD divergences",
        c.divergences.len()
    );
}

#[test]
fn w3c_20130923_second_canonical_form_output_comparison() {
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

    let opts_5e = dtd_options(Xml10Edition::Fifth, XmlVersion::Xml10);
    let mut evaluated = 0usize;
    let mut exact_matches = 0usize;
    let known_mismatches: Vec<String> = Vec::new();
    let mut unexpected_mismatches: Vec<String> = Vec::new();

    for case in &cases {
        if skip_reason_5e(case).is_some() || case.kind != "valid" {
            continue;
        }
        let Some(out_path) = case.output_path.as_ref() else {
            continue;
        };
        let bytes = match std::fs::read(&case.path) {
            Ok(b) => b,
            Err(e) => {
                unexpected_mismatches.push(format!("{}: read input failed: {e}", case.id));
                continue;
            }
        };
        let expected = match std::fs::read(out_path) {
            Ok(b) => b,
            Err(e) => {
                unexpected_mismatches.push(format!("{}: read OUTPUT failed: {e}", case.id));
                continue;
            }
        };
        evaluated += 1;

        let doc = match DtdInfosetReader::parse_bytes(&bytes, &opts_5e) {
            Ok(d) => d,
            Err(err) => {
                unexpected_mismatches.push(format!(
                    "{}: parse failed with {:?}: {}",
                    case.id, err.kind, err.message
                ));
                continue;
            }
        };
        let actual =
            match render_second_canonical_form(&doc, Xml10Edition::Fifth, XmlVersion::Xml10) {
                Ok(s) => s,
                Err(e) => {
                    unexpected_mismatches.push(format!("{}: render failed: {e}", case.id));
                    continue;
                }
            };

        if actual.as_bytes() == expected.as_slice() {
            exact_matches += 1;
        } else {
            let exp_s = String::from_utf8(expected).unwrap_or_default();
            unexpected_mismatches.push(format!(
                "{}: mismatch\n  actual:   {actual:?}\n  expected: {exp_s:?}",
                case.id
            ));
        }
    }

    // Also check the 3 XML 1.1 valid/invalid OUTPUT cases (rmt-015/017/018).
    let opts_11 = dtd_options(Xml10Edition::Fifth, XmlVersion::Xml11);
    let mut xml11_exact = 0usize;
    for id in ["rmt-015", "rmt-017", "rmt-018"] {
        let Some(case) = cases.iter().find(|c| c.id == id) else {
            unexpected_mismatches.push(format!("{id}: missing XML 1.1 case"));
            continue;
        };
        let Some(out_path) = case.output_path.as_ref() else {
            unexpected_mismatches.push(format!("{id}: missing XML 1.1 OUTPUT path"));
            continue;
        };
        let bytes = std::fs::read(&case.path).unwrap_or_default();
        let expected = std::fs::read(out_path).unwrap_or_default();
        match DtdInfosetReader::parse_bytes(&bytes, &opts_11)
            .map_err(|e| e.message)
            .and_then(|d| render_second_canonical_form(&d, Xml10Edition::Fifth, XmlVersion::Xml11))
        {
            Ok(actual) if actual.as_bytes() == expected.as_slice() => xml11_exact += 1,
            Ok(actual) => {
                unexpected_mismatches.push(format!("{id}: XML 1.1 OUTPUT mismatch: {actual:?}"));
            }
            Err(e) => unexpected_mismatches.push(format!("{id}: XML 1.1 error: {e}")),
        }
    }

    eprintln!(
        "W3C 20130923 Second Canonical Form OUTPUT: evaluated={evaluated} exact_matches={exact_matches} known_mismatches={known_mismatches:?} xml11_exact={xml11_exact}/3 unexpected={}",
        unexpected_mismatches.len()
    );
    for m in unexpected_mismatches.iter().take(20) {
        eprintln!("  OUTPUT_MISMATCH: {m}");
    }

    assert!(
        evaluated >= 227,
        "expected >=227 evaluated 5e valid OUTPUT cases, got {evaluated}"
    );
    assert!(
        known_mismatches.is_empty(),
        "expected zero known OUTPUT mismatches, got {known_mismatches:?}"
    );
    assert_eq!(
        exact_matches, evaluated,
        "expected 100% exact matches on 5e valid OUTPUT cases ({exact_matches}/{evaluated})"
    );
    assert_eq!(xml11_exact, 3, "expected 3/3 XML 1.1 OUTPUT exact matches");
    assert!(
        unexpected_mismatches.is_empty(),
        "found {} unexpected Second Canonical Form OUTPUT mismatches",
        unexpected_mismatches.len()
    );
}
