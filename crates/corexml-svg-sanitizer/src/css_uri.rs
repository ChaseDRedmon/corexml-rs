//! Hardened URI, inline CSS `style`, and `<style>` stylesheet sanitizer ported from
//! `CoreXml.Svg.Sanitizer/SvgUriAndCssSanitizer.cs`.

use std::collections::HashSet;

use crate::allowlist::{ALLOWED_CSS_FUNCTIONS, SAFE_RASTER_DATA_MIME_TYPES};
use crate::options::{FindingRecorder, SvgSanitizationFindingKind};

/// Validates and normalizes an SVG URI (`href`, `xlink:href`, `xlink:role`, `xlink:arcrole`).
///
/// On success, returns `(sanitized_uri, optional_fragment_id)`.
/// Defeats whitespace/control-character scheme obfuscation (`java\nscript:`, `\x01data:`),
/// protocol-relative URLs (`//evil.example`, `/ \t /evil.example`), backslashes, non-raster
/// `data:` URIs, and unauthorized external links.
pub fn sanitize_uri(
    raw: &str,
    element_local: &str,
    allow_data_raster: bool,
    allow_external_links: bool,
) -> Result<(String, Option<String>), &'static str> {
    let trimmed = trim_ascii_ws_and_controls(raw);
    if trimmed.is_empty() {
        return Err("Empty or blank URI is not allowed.");
    }
    if trimmed.contains('\\') {
        return Err("URI contains forbidden backslash characters.");
    }

    // Fast path: local fragment reference (#id).
    if let Some(id_part) = trimmed.strip_prefix('#') {
        if is_safe_fragment_id(id_part) {
            return Ok((trimmed.to_owned(), Some(id_part.to_owned())));
        }
        return Err("Invalid or unsafe fragment URI reference.");
    }

    // Inspect scheme prefix with ALL ASCII whitespace and control characters stripped so
    // obfuscations like "java\nscript:", "j\tava\rscript:", or "\x01data:" are caught.
    let mut scheme = String::with_capacity(16);
    let mut found_colon = false;
    let mut found_protocol_relative = false;
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if is_ascii_ws_or_control_byte(b) {
            i = i.saturating_add(1);
            continue;
        }
        if b == b':' {
            found_colon = true;
            break;
        }
        if b == b'/' {
            if scheme.is_empty() {
                let mut j = i.saturating_add(1);
                while j < bytes.len()
                    && bytes
                        .get(j)
                        .is_some_and(|&c| is_ascii_ws_or_control_byte(c))
                {
                    j = j.saturating_add(1);
                }
                if bytes.get(j) == Some(&b'/') {
                    found_protocol_relative = true;
                }
            }
            break;
        }
        if b == b'?' || b == b'#' {
            break;
        }
        if scheme.len() < 32 {
            scheme.push((b as char).to_ascii_lowercase());
            i = i.saturating_add(1);
        } else {
            break;
        }
    }

    if found_protocol_relative {
        return Err("Protocol-relative URIs are blocked.");
    }
    if !found_colon {
        return Err("Relative non-fragment URIs are blocked.");
    }

    match scheme.as_str() {
        "data" => {
            if !allow_data_raster || (element_local != "image" && element_local != "feImage") {
                return Err("data: URIs are blocked.");
            }
            if has_any_ascii_control(trimmed) {
                return Err("data: URI contains control characters.");
            }
            if is_safe_raster_data_uri(trimmed) {
                return Ok((trimmed.to_owned(), None));
            }
            Err("Only safe base64 raster data:image/* URIs are allowed.")
        }
        "http" | "https" => {
            if !allow_external_links || element_local != "a" {
                return Err("External http/https URIs are blocked.");
            }
            if has_any_ascii_control(trimmed) || contains_ascii_whitespace(trimmed) {
                return Err("External URI contains whitespace or control characters.");
            }
            let after_scheme = if let Some(rest) = strip_ascii_prefix_ci(trimmed, "https://") {
                rest
            } else if let Some(rest) = strip_ascii_prefix_ci(trimmed, "http://") {
                rest
            } else {
                return Err("External URI is malformed.");
            };
            let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
            if authority.is_empty() || authority.contains('@') {
                return Err("External URI is malformed or contains userinfo.");
            }
            let host = if let Some(rest) = authority.strip_prefix('[') {
                rest.split(']').next().unwrap_or("")
            } else {
                authority.split(':').next().unwrap_or("")
            };
            if host.is_empty() {
                return Err("External URI is missing a host.");
            }
            Ok((trimmed.to_owned(), None))
        }
        _ => Err("URI scheme is blocked."),
    }
}

/// Returns `true` when `value` (after ASCII whitespace trimming) is a safe `#id` reference.
#[must_use]
pub fn is_safe_fragment_reference(value: &str) -> bool {
    let trimmed = trim_ascii_whitespace(value);
    trimmed.strip_prefix('#').is_some_and(is_safe_fragment_id)
}

/// Returns `true` when `id` is a safe local fragment identifier free of control/delimiter chars.
#[must_use]
pub fn is_safe_fragment_id(id: &str) -> bool {
    if id.is_empty() {
        return false;
    }
    for ch in id.chars() {
        if (ch as u32) <= 0x20 || ch == '\x7F' {
            return false;
        }
        if matches!(
            ch,
            '\\' | ':' | '/' | '?' | '#' | '"' | '\'' | '<' | '>' | '(' | ')' | ';' | '{' | '}'
        ) {
            return false;
        }
    }
    true
}

/// Validates `data:<safe-raster-mime>;base64,<base64-payload>`.
#[must_use]
pub fn is_safe_raster_data_uri(uri: &str) -> bool {
    let Some(rest) = strip_ascii_prefix_ci(uri, "data:") else {
        return false;
    };
    let Some((header, payload)) = rest.split_once(',') else {
        return false;
    };
    let Some(mime) = strip_ascii_suffix_ci(header, ";base64") else {
        return false;
    };
    if !mime.is_ascii() || mime.contains(';') {
        return false;
    }
    if !SAFE_RASTER_DATA_MIME_TYPES
        .iter()
        .any(|m| m.eq_ignore_ascii_case(mime))
    {
        return false;
    }
    if payload.is_empty() {
        return false;
    }
    let mut non_ws = 0usize;
    for b in payload.bytes() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=') {
            non_ws = non_ws.saturating_add(1);
            continue;
        }
        return false;
    }
    non_ws > 0
}

/// Validates a URL-bearing SVG presentation attribute (`fill`, `stroke`, `clip-path`, `mask`,
/// `filter`, `marker*`).
pub fn validate_url_bearing_attribute_value(value: &str) -> Result<(), &'static str> {
    if value.contains('\\') {
        return Err("Attribute value contains forbidden backslash escape.");
    }
    if has_forbidden_control_char(value) {
        return Err("Attribute value contains forbidden control characters.");
    }
    validate_css_value(value)
}

/// Strips CSS `/* ... */` comments outside quoted strings, replacing each comment with a single
/// space so adjacent tokens cannot splice (`u/*x*/rl(...)` becomes `u rl(...)`).
///
/// Returns `Err` on unclosed `/*` comments.
pub fn strip_css_comments(css: &str) -> Result<String, &'static str> {
    if !css.contains("/*") {
        return Ok(css.to_owned());
    }
    let mut out = String::with_capacity(css.len());
    let bytes = css.as_bytes();
    let mut i = 0usize;
    let mut in_quote: Option<u8> = None;

    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if let Some(q) = in_quote {
            if let Some(ch) = css.get(i..).and_then(|s| s.chars().next()) {
                out.push(ch);
                if b == q {
                    in_quote = None;
                }
                i = i.saturating_add(ch.len_utf8());
            } else {
                break;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_quote = Some(b);
            out.push(b as char);
            i = i.saturating_add(1);
            continue;
        }
        if b == b'/' && bytes.get(i.saturating_add(1)) == Some(&b'*') {
            let search_start = i.saturating_add(2);
            let Some(tail) = css.get(search_start..) else {
                return Err("Unclosed CSS comment.");
            };
            let Some(rel_end) = tail.find("*/") else {
                return Err("Unclosed CSS comment.");
            };
            out.push(' ');
            i = search_start.saturating_add(rel_end).saturating_add(2);
            continue;
        }
        if let Some(ch) = css.get(i..).and_then(|s| s.chars().next()) {
            out.push(ch);
            i = i.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    Ok(out)
}

/// Validates a single CSS property value against forbidden tokens, functions, and external URLs.
pub fn validate_css_value(value: &str) -> Result<(), &'static str> {
    if value.contains('@') {
        return Err("CSS '@' tokens are not allowed inside property values.");
    }
    if value.contains('\\') {
        return Err("CSS backslash escapes are forbidden.");
    }
    let bytes = value.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b == b'"' || b == b'\'' {
            let search_start = i.saturating_add(1);
            let Some(tail) = value.get(search_start..) else {
                return Err("Unclosed string quote in CSS value.");
            };
            let Some(rel_close) = tail.find(b as char) else {
                return Err("Unclosed string quote in CSS value.");
            };
            i = search_start.saturating_add(rel_close).saturating_add(1);
            continue;
        }
        if is_css_ident_start_byte(b) {
            let ident_start = i;
            i = i.saturating_add(1);
            while i < bytes.len() && bytes.get(i).is_some_and(|&c| is_css_ident_byte(c)) {
                i = i.saturating_add(1);
            }
            let ident = value.get(ident_start..i).unwrap_or("");
            let mut next = i;
            while next < bytes.len() && bytes.get(next).is_some_and(|&c| is_ascii_ws_byte(c)) {
                next = next.saturating_add(1);
            }
            if bytes.get(next) == Some(&b'(') {
                if ident.eq_ignore_ascii_case("url") {
                    let arg_start = next.saturating_add(1);
                    let Some(close_paren) = find_closing_paren(value, arg_start) else {
                        return Err("Unclosed or nested url() function in CSS value.");
                    };
                    let mut arg =
                        trim_ascii_whitespace(value.get(arg_start..close_paren).unwrap_or(""));
                    if arg.len() >= 2
                        && ((arg.starts_with('"') && arg.ends_with('"'))
                            || (arg.starts_with('\'') && arg.ends_with('\'')))
                    {
                        arg = arg.get(1..arg.len().saturating_sub(1)).unwrap_or("");
                    }
                    if !is_safe_fragment_reference(arg) {
                        return Err("Only fragment-only url(#id) references are allowed in CSS.");
                    }
                    i = close_paren.saturating_add(1);
                    continue;
                }
                if !ALLOWED_CSS_FUNCTIONS
                    .iter()
                    .any(|f| f.eq_ignore_ascii_case(ident))
                {
                    return Err("Disallowed CSS function in value.");
                }
                continue;
            }
            if bytes.get(next) == Some(&b':')
                && (ident.eq_ignore_ascii_case("javascript")
                    || ident.eq_ignore_ascii_case("vbscript")
                    || ident.eq_ignore_ascii_case("data")
                    || ident.eq_ignore_ascii_case("file")
                    || ident.eq_ignore_ascii_case("http")
                    || ident.eq_ignore_ascii_case("https")
                    || ident.eq_ignore_ascii_case("behavior")
                    || ident.eq_ignore_ascii_case("-moz-binding"))
            {
                return Err("Forbidden CSS scheme or behavior token.");
            }
            if ident.eq_ignore_ascii_case("-moz-binding") || ident.eq_ignore_ascii_case("behavior")
            {
                return Err("Forbidden CSS token.");
            }
            continue;
        }
        if b == b';' {
            return Err("Unexpected semicolon in CSS value.");
        }
        if let Some(ch) = value.get(i..).and_then(|s| s.chars().next()) {
            i = i.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    Ok(())
}

/// Sanitizes an inline `style` attribute declaration list against `allowed_props` (lowercased).
pub fn sanitize_css_declarations(
    css: &str,
    allowed_props: &HashSet<String>,
    findings: &mut FindingRecorder,
    stripped_css_count: &mut usize,
) -> String {
    if css.is_empty() {
        return String::new();
    }
    let stripped = match strip_css_comments(css) {
        Ok(s) => s,
        Err(reason) => {
            *stripped_css_count = stripped_css_count.saturating_add(1);
            findings.record(SvgSanitizationFindingKind::CssRuleStripped, "style", reason);
            return String::new();
        }
    };
    if stripped.contains('<') || stripped.contains('>') || has_forbidden_control_char(&stripped) {
        *stripped_css_count = stripped_css_count.saturating_add(1);
        findings.record(
            SvgSanitizationFindingKind::CssPropertyStripped,
            "style",
            "CSS contains forbidden markup or control characters.",
        );
        return String::new();
    }
    let mut out = String::new();
    append_sanitized_declarations(
        &stripped,
        allowed_props,
        findings,
        stripped_css_count,
        &mut out,
    );
    out
}

/// Sanitizes a `<style>` CSS stylesheet: strips comments, all `@rule` blocks (`@import`,
/// `@charset`, `@namespace`, `@font-face`, `@keyframes`, `@media`), unsafe selectors, nested `{`,
/// and disallowed declarations; omits rules with zero surviving declarations.
pub fn sanitize_css_stylesheet(
    css: &str,
    allowed_props: &HashSet<String>,
    findings: &mut FindingRecorder,
    stripped_css_count: &mut usize,
) -> String {
    if css.is_empty() {
        return String::new();
    }
    let stripped = match strip_css_comments(css) {
        Ok(s) => s,
        Err(reason) => {
            *stripped_css_count = stripped_css_count.saturating_add(1);
            findings.record(SvgSanitizationFindingKind::CssRuleStripped, "style", reason);
            return String::new();
        }
    };
    if stripped.contains('<') || stripped.contains('>') || has_forbidden_control_char(&stripped) {
        *stripped_css_count = stripped_css_count.saturating_add(1);
        findings.record(
            SvgSanitizationFindingKind::CssRuleStripped,
            "style",
            "CSS stylesheet contains forbidden markup or control characters.",
        );
        return String::new();
    }

    let mut out = String::new();
    let bytes = stripped.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;

    while pos < len {
        while pos < len && bytes.get(pos).is_some_and(|&b| is_ascii_ws_byte(b)) {
            pos = pos.saturating_add(1);
        }
        if pos >= len {
            break;
        }
        if bytes.get(pos) == Some(&b'@') {
            let rule_start = pos;
            let (semi, unclosed_at_quote) = find_byte_outside_quotes(&stripped, pos, len, b';');
            let (brace, _) = find_byte_outside_quotes(&stripped, pos, len, b'{');
            if unclosed_at_quote {
                *stripped_css_count = stripped_css_count.saturating_add(1);
                findings.record(
                    SvgSanitizationFindingKind::CssRuleStripped,
                    "@rule",
                    "Unclosed quote in CSS at-rule.",
                );
                break;
            }
            if let Some(brace_idx) = brace
                && semi.is_none_or(|s| brace_idx < s)
            {
                let close_brace = find_matching_close_brace(&stripped, brace_idx, len);
                let at_name =
                    read_at_rule_name(stripped.get(rule_start..brace_idx).unwrap_or("@rule"));
                *stripped_css_count = stripped_css_count.saturating_add(1);
                findings.record(
                    SvgSanitizationFindingKind::CssRuleStripped,
                    &at_name,
                    "CSS at-rules are blocked.",
                );
                let Some(cb) = close_brace else {
                    break;
                };
                pos = cb.saturating_add(1);
            } else if let Some(semi_idx) = semi {
                let at_name =
                    read_at_rule_name(stripped.get(rule_start..semi_idx).unwrap_or("@rule"));
                *stripped_css_count = stripped_css_count.saturating_add(1);
                findings.record(
                    SvgSanitizationFindingKind::CssRuleStripped,
                    &at_name,
                    "CSS at-rules are blocked.",
                );
                pos = semi_idx.saturating_add(1);
            } else {
                *stripped_css_count = stripped_css_count.saturating_add(1);
                findings.record(
                    SvgSanitizationFindingKind::CssRuleStripped,
                    "@rule",
                    "Unterminated CSS at-rule.",
                );
                break;
            }
            continue;
        }

        let (open_brace, unclosed_sel_quote) = find_byte_outside_quotes(&stripped, pos, len, b'{');
        let Some(open_idx) = open_brace else {
            *stripped_css_count = stripped_css_count.saturating_add(1);
            findings.record(
                SvgSanitizationFindingKind::CssRuleStripped,
                "style",
                "Malformed or unterminated CSS rule.",
            );
            break;
        };
        if unclosed_sel_quote {
            *stripped_css_count = stripped_css_count.saturating_add(1);
            findings.record(
                SvgSanitizationFindingKind::CssRuleStripped,
                "style",
                "Unclosed quote in CSS selector.",
            );
            break;
        }

        let selector = trim_ascii_whitespace(stripped.get(pos..open_idx).unwrap_or(""));
        let Some(close_idx) = find_matching_close_brace(&stripped, open_idx, len) else {
            *stripped_css_count = stripped_css_count.saturating_add(1);
            findings.record(
                SvgSanitizationFindingKind::CssRuleStripped,
                "style",
                "Unbalanced CSS rule braces.",
            );
            break;
        };
        let body = stripped
            .get(open_idx.saturating_add(1)..close_idx)
            .unwrap_or("");
        pos = close_idx.saturating_add(1);

        if selector.is_empty() || !is_safe_css_selector(selector) {
            *stripped_css_count = stripped_css_count.saturating_add(1);
            findings.record(
                SvgSanitizationFindingKind::CssRuleStripped,
                if selector.is_empty() {
                    "<empty>"
                } else {
                    selector
                },
                "Unsafe CSS selector.",
            );
            continue;
        }
        if selector.contains('\\') || body.contains('\\') {
            *stripped_css_count = stripped_css_count.saturating_add(1);
            findings.record(
                SvgSanitizationFindingKind::CssRuleStripped,
                selector,
                "CSS backslash escapes are forbidden.",
            );
            continue;
        }
        if body.contains('{') {
            *stripped_css_count = stripped_css_count.saturating_add(1);
            findings.record(
                SvgSanitizationFindingKind::CssRuleStripped,
                selector,
                "Nested CSS rule blocks are not allowed.",
            );
            continue;
        }
        if body.is_empty() {
            continue;
        }

        let mut decls = String::new();
        let emitted = append_sanitized_declarations(
            body,
            allowed_props,
            findings,
            stripped_css_count,
            &mut decls,
        );
        if emitted > 0 {
            out.push_str(selector);
            out.push('{');
            out.push_str(&decls);
            out.push('}');
        }
    }

    out
}

fn append_sanitized_declarations(
    body: &str,
    allowed_props: &HashSet<String>,
    findings: &mut FindingRecorder,
    stripped_css_count: &mut usize,
    output: &mut String,
) -> usize {
    let mut emitted = 0usize;
    let len = body.len();
    let mut pos = 0usize;

    while pos < len {
        let (semi, unclosed_quote) = find_byte_outside_quotes(body, pos, len, b';');
        if unclosed_quote {
            *stripped_css_count = stripped_css_count.saturating_add(1);
            findings.record(
                SvgSanitizationFindingKind::CssRuleStripped,
                "style",
                "Unclosed string quote in CSS declaration.",
            );
            break;
        }
        let decl_end = semi.unwrap_or(len);
        let decl = trim_ascii_whitespace(body.get(pos..decl_end).unwrap_or(""));
        pos = decl_end.saturating_add(1);

        if decl.is_empty() {
            continue;
        }
        if decl.contains('\\') {
            *stripped_css_count = stripped_css_count.saturating_add(1);
            findings.record(
                SvgSanitizationFindingKind::CssPropertyStripped,
                "style",
                "CSS backslash escapes are forbidden.",
            );
            continue;
        }
        let Some((raw_prop, raw_val)) = decl.split_once(':') else {
            *stripped_css_count = stripped_css_count.saturating_add(1);
            findings.record(
                SvgSanitizationFindingKind::CssPropertyStripped,
                decl,
                "Malformed CSS declaration.",
            );
            continue;
        };
        let prop = trim_ascii_whitespace(raw_prop);
        let val = trim_ascii_whitespace(raw_val);
        if !is_valid_css_property_name(prop) {
            *stripped_css_count = stripped_css_count.saturating_add(1);
            findings.record(
                SvgSanitizationFindingKind::CssPropertyStripped,
                prop,
                "Invalid CSS property name.",
            );
            continue;
        }
        let prop_lower = prop.to_ascii_lowercase();
        if !allowed_props.contains(&prop_lower) {
            *stripped_css_count = stripped_css_count.saturating_add(1);
            findings.record(
                SvgSanitizationFindingKind::CssPropertyStripped,
                prop,
                "CSS property is not in the allowlist.",
            );
            continue;
        }
        if val.is_empty() {
            *stripped_css_count = stripped_css_count.saturating_add(1);
            findings.record(
                SvgSanitizationFindingKind::CssPropertyStripped,
                prop,
                "Empty CSS property value.",
            );
            continue;
        }
        if let Err(reason) = validate_css_value(val) {
            *stripped_css_count = stripped_css_count.saturating_add(1);
            findings.record(
                SvgSanitizationFindingKind::CssPropertyStripped,
                prop,
                reason,
            );
            continue;
        }
        if emitted > 0 {
            output.push(';');
        }
        output.push_str(&prop_lower);
        output.push(':');
        output.push_str(val);
        emitted = emitted.saturating_add(1);
    }

    emitted
}

fn is_safe_css_selector(selector: &str) -> bool {
    if selector.contains('@') || selector.contains(';') || selector.contains('}') {
        return false;
    }
    let lower = selector.to_ascii_lowercase();
    !(lower.contains("url(") || lower.contains("expression(") || lower.contains("javascript:"))
}

fn find_byte_outside_quotes(
    text: &str,
    start: usize,
    end: usize,
    target: u8,
) -> (Option<usize>, bool) {
    let bytes = text.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut i = start;
    while i < end {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
            i = i.saturating_add(1);
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_quote = Some(b);
            i = i.saturating_add(1);
            continue;
        }
        if b == target {
            return (Some(i), false);
        }
        i = i.saturating_add(1);
    }
    (None, in_quote.is_some())
}

fn find_matching_close_brace(text: &str, open_brace_idx: usize, end: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    let mut in_quote: Option<u8> = None;
    let mut i = open_brace_idx;
    while i < end {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
            i = i.saturating_add(1);
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_quote = Some(b);
            i = i.saturating_add(1);
            continue;
        }
        if b == b'{' {
            depth = depth.saturating_add(1);
        } else if b == b'}' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(i);
            }
        }
        i = i.saturating_add(1);
    }
    None
}

fn find_closing_paren(text: &str, start_after_open: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut i = start_after_open;
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if let Some(q) = in_quote {
            if b == q {
                in_quote = None;
            }
            i = i.saturating_add(1);
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_quote = Some(b);
            i = i.saturating_add(1);
            continue;
        }
        if b == b'(' {
            return None; // Reject nested parentheses inside url(...)
        }
        if b == b')' {
            return Some(i);
        }
        i = i.saturating_add(1);
    }
    None
}

fn read_at_rule_name(rule_prefix: &str) -> String {
    let bytes = rule_prefix.as_bytes();
    let mut end = 1usize;
    while end < bytes.len() && bytes.get(end).is_some_and(|&b| is_css_ident_byte(b)) {
        end = end.saturating_add(1);
    }
    if end > 1 {
        rule_prefix.get(..end).unwrap_or("@rule").to_owned()
    } else {
        "@rule".to_owned()
    }
}

fn is_valid_css_property_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    if !is_css_ident_start_byte(first) {
        return false;
    }
    bytes.iter().skip(1).all(|&b| is_css_ident_byte(b))
}

const fn is_css_ident_start_byte(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'-'
}

const fn is_css_ident_byte(b: u8) -> bool {
    is_css_ident_start_byte(b) || b.is_ascii_digit()
}

const fn is_ascii_ws_byte(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0C)
}

const fn is_ascii_ws_or_control_byte(b: u8) -> bool {
    b <= 0x20 || b == 0x7F
}

fn has_any_ascii_control(text: &str) -> bool {
    text.bytes().any(|b| b < 0x20 || b == 0x7F)
}

fn contains_ascii_whitespace(text: &str) -> bool {
    text.bytes().any(is_ascii_ws_byte)
}

fn has_forbidden_control_char(text: &str) -> bool {
    text.bytes()
        .any(|b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | b'\r')) || b == 0x7F)
}

fn trim_ascii_whitespace(text: &str) -> &str {
    let bytes = text.as_bytes();
    let mut start = 0usize;
    while start < bytes.len() && bytes.get(start).is_some_and(|&b| is_ascii_ws_byte(b)) {
        start = start.saturating_add(1);
    }
    let mut end = bytes.len();
    while end > start
        && bytes
            .get(end.saturating_sub(1))
            .is_some_and(|&b| is_ascii_ws_byte(b))
    {
        end = end.saturating_sub(1);
    }
    text.get(start..end).unwrap_or("")
}

fn trim_ascii_ws_and_controls(text: &str) -> &str {
    let bytes = text.as_bytes();
    let mut start = 0usize;
    while start < bytes.len()
        && bytes
            .get(start)
            .is_some_and(|&b| is_ascii_ws_or_control_byte(b))
    {
        start = start.saturating_add(1);
    }
    let mut end = bytes.len();
    while end > start
        && bytes
            .get(end.saturating_sub(1))
            .is_some_and(|&b| is_ascii_ws_or_control_byte(b))
    {
        end = end.saturating_sub(1);
    }
    text.get(start..end).unwrap_or("")
}

fn strip_ascii_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        s.get(prefix.len()..)
    } else {
        None
    }
}

fn strip_ascii_suffix_ci<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    let start = s.len().checked_sub(suffix.len())?;
    let tail = s.get(start..)?;
    if tail.eq_ignore_ascii_case(suffix) {
        s.get(..start)
    } else {
        None
    }
}
