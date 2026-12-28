//! RFC 3986 §5.2.2 URI reference resolution and W3C Canonical XML 1.1 §2.4 / Appendix A
//! `xml:base` URI joining ported from CoreXml's `XmlBaseUri` and `C14n11XmlBaseResolver`.

use corexml_core::{ScrubbedBuf, ScrubbedString};

/// Removes `.` and `..` dot segments from a URI path.
///
/// Set `preserve_leading_dot_dot` to `false` for standard RFC 3986 §5.2.4, or `true` for
/// W3C Canonical XML 1.1 Appendix A.
#[must_use]
pub fn remove_dot_segments(input_path: &str, preserve_leading_dot_dot: bool) -> ScrubbedString {
    if input_path.is_empty() {
        return ScrubbedString::new();
    }

    let mut work = ScrubbedBuf::with_capacity(input_path.len().saturating_add(2));
    // Keep 1 byte of headroom so replacing a prefix with '/' never underflows.
    work.extend_from_slice(b" ");
    work.extend_from_slice(input_path.as_bytes());
    let mut in_start = 1usize;
    let in_end = work.len();
    let mut out = ScrubbedBuf::with_capacity(input_path.len().saturating_add(1));

    while in_start < in_end {
        let Some(rem) = work.as_slice().get(in_start..in_end) else {
            break;
        };

        // Rule 2A: "./" or "../" prefix.
        if rem.starts_with(b"./") {
            in_start = in_start.saturating_add(2);
        } else if rem.starts_with(b"../") {
            if preserve_leading_dot_dot {
                out.extend_from_slice(b"../");
            }
            in_start = in_start.saturating_add(3);
        }
        // Rule 2B: "/./" or "/." prefix.
        else if rem.starts_with(b"/./") {
            in_start = in_start.saturating_add(2);
            if let Some(slot) = work.as_mut_slice().get_mut(in_start) {
                *slot = b'/';
            }
        } else if rem == b"/." {
            in_start = in_start.saturating_add(1);
            if let Some(slot) = work.as_mut_slice().get_mut(in_start) {
                *slot = b'/';
            }
        }
        // Rule 2C: "/../" or "/.." prefix.
        else if rem.starts_with(b"/../") || rem == b"/.." {
            let had_trailing_slash = rem.len() >= 4;
            let cur_out = out.as_slice();

            if cur_out.is_empty() {
                in_start = in_start.saturating_add(if had_trailing_slash { 3 } else { 2 });
                if let Some(slot) = work.as_mut_slice().get_mut(in_start) {
                    *slot = b'/';
                }
            } else if preserve_leading_dot_dot && (cur_out == b".." || cur_out.ends_with(b"/..")) {
                // C14N 1.1 Appendix A: cannot pop a preserved ".." segment.
                out.extend_from_slice(b"/..");
                in_start = in_start.saturating_add(if had_trailing_slash { 3 } else { 2 });
                if let Some(slot) = work.as_mut_slice().get_mut(in_start) {
                    *slot = b'/';
                }
            } else if let Some(last_slash) = cur_out.iter().rposition(|&b| b == b'/') {
                truncate_buf(&mut out, last_slash);
                in_start = in_start.saturating_add(if had_trailing_slash { 3 } else { 2 });
                if let Some(slot) = work.as_mut_slice().get_mut(in_start) {
                    *slot = b'/';
                }
            } else if preserve_leading_dot_dot {
                // C14N 1.1 Appendix A: relative first segment cancels completely without injecting '/'.
                out.scrub_clear();
                in_start = in_start.saturating_add(if had_trailing_slash { 4 } else { 3 });
            } else {
                // RFC 3986 §5.2.4: clear single segment and replace prefix with '/'.
                out.scrub_clear();
                in_start = in_start.saturating_add(if had_trailing_slash { 3 } else { 2 });
                if let Some(slot) = work.as_mut_slice().get_mut(in_start) {
                    *slot = b'/';
                }
            }
        }
        // Rule 2D: "." or ".." exact match.
        else if rem == b"." {
            in_start = in_end;
        } else if rem == b".." {
            if preserve_leading_dot_dot {
                out.extend_from_slice(b"../");
            }
            in_start = in_end;
        }
        // Rule 2E: Move first path segment (including optional initial '/') up to next '/'.
        else {
            let search_from = usize::from(rem.first() == Some(&b'/'));
            let next_slash = rem
                .get(search_from..)
                .and_then(|s| s.iter().position(|&b| b == b'/'));
            let seg_len = match next_slash {
                Some(rel) => search_from.saturating_add(rel),
                None => rem.len(),
            };
            if let Some(seg) = rem.get(..seg_len) {
                out.extend_from_slice(seg);
            }
            in_start = in_start.saturating_add(seg_len);
        }
    }

    let mut result = ScrubbedString::with_capacity(out.len());
    if let Ok(s) = std::str::from_utf8(out.as_slice()) {
        result.push_str(s);
    }
    result
}

/// Joins `base_uri` and `relative_uri` per W3C Canonical XML 1.1 §2.4 and Appendix A
/// (stripping fragments, normalizing trailing `..` on base path, preserving leading `../`).
#[must_use]
pub fn join_c14n11_uri(base_uri: &str, relative_uri: &str) -> ScrubbedString {
    resolve_core(base_uri, relative_uri, true)
}

/// Resolves `relative_uri` against `base_uri` per standard RFC 3986 §5.2.2.
#[must_use]
pub fn resolve_uri(base_uri: &str, relative_uri: &str) -> ScrubbedString {
    resolve_core(base_uri, relative_uri, false)
}

fn truncate_buf(buf: &mut ScrubbedBuf, new_len: usize) {
    let mut copy = ScrubbedBuf::with_capacity(new_len);
    if let Some(prefix) = buf.as_slice().get(..new_len) {
        copy.extend_from_slice(prefix);
    }
    buf.scrub_clear();
    buf.extend_from_slice(copy.as_slice());
}

struct UriParts<'a> {
    scheme: Option<&'a str>,
    authority: Option<&'a str>,
    path: &'a str,
    query: Option<&'a str>,
    fragment: Option<&'a str>,
}

fn parse_uri(uri: &str, strip_fragment: bool) -> UriParts<'_> {
    let (without_frag, fragment) = match uri.split_once('#') {
        Some((before, frag)) => (before, (!strip_fragment).then_some(frag)),
        None => (uri, None),
    };
    let (without_query, query) = match without_frag.split_once('?') {
        Some((before, q)) => (before, Some(q)),
        None => (without_query_or_empty(without_frag), None),
    };

    let (scheme, after_scheme) = match parse_scheme(without_query) {
        Some((s, rest)) => (Some(s), rest),
        None => (None, without_query),
    };

    let (authority, path) = if let Some(rest) = after_scheme.strip_prefix("//") {
        match rest.split_once('/') {
            Some((auth, p)) => {
                // Keep leading '/' in path.
                let path_start = rest.len().saturating_sub(p.len().saturating_add(1));
                (Some(auth), rest.get(path_start..).unwrap_or(""))
            }
            None => (Some(rest), ""),
        }
    } else {
        (None, after_scheme)
    };

    UriParts {
        scheme,
        authority,
        path,
        query,
        fragment,
    }
}

const fn without_query_or_empty(s: &str) -> &str {
    s
}

fn parse_scheme(input: &str) -> Option<(&str, &str)> {
    let colon_pos = input.find(':')?;
    let candidate = input.get(..colon_pos)?;
    let mut bytes = candidate.bytes();
    let first = bytes.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if !bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
        return None;
    }
    let rest = input.get(colon_pos.saturating_add(1)..)?;
    Some((candidate, rest))
}

fn ends_with_dot_dot(path: &str) -> bool {
    path == ".." || path.ends_with("/..")
}

fn merge_paths(
    base_has_authority: bool,
    base_path: &str,
    rel_path: &str,
    c14n11_mode: bool,
) -> ScrubbedString {
    let mut merged = ScrubbedString::with_capacity(
        base_path
            .len()
            .saturating_add(rel_path.len())
            .saturating_add(1),
    );
    if base_has_authority && base_path.is_empty() {
        merged.push('/');
        merged.push_str(rel_path);
        return merged;
    }
    if c14n11_mode && ends_with_dot_dot(base_path) {
        merged.push_str(base_path);
        merged.push('/');
    } else if let Some(last_slash) = base_path.rfind('/')
        && let Some(prefix) = base_path.get(..last_slash.saturating_add(1))
    {
        merged.push_str(prefix);
    }
    merged.push_str(rel_path);
    merged
}

fn resolve_core(base_uri: &str, relative_uri: &str, c14n11_mode: bool) -> ScrubbedString {
    let b = parse_uri(base_uri, true);
    let r = parse_uri(relative_uri, c14n11_mode);

    let target_scheme: Option<&str>;
    let target_authority: Option<&str>;
    let target_path: ScrubbedString;
    let target_query: Option<&str>;
    let target_fragment = if c14n11_mode { None } else { r.fragment };

    if r.scheme.is_some() {
        target_scheme = r.scheme;
        target_authority = r.authority;
        target_path = remove_dot_segments(r.path, c14n11_mode);
        target_query = r.query;
    } else {
        target_scheme = b.scheme;
        if r.authority.is_some() {
            target_authority = r.authority;
            target_path = remove_dot_segments(r.path, c14n11_mode);
            target_query = r.query;
        } else {
            target_authority = b.authority;
            if r.path.is_empty() {
                if c14n11_mode {
                    let mut prepared =
                        ScrubbedString::with_capacity(b.path.len().saturating_add(1));
                    prepared.push_str(b.path);
                    if ends_with_dot_dot(b.path) {
                        prepared.push('/');
                    }
                    target_path = remove_dot_segments(prepared.as_str(), true);
                } else {
                    let mut copied = ScrubbedString::with_capacity(b.path.len());
                    copied.push_str(b.path);
                    target_path = copied;
                }
                target_query = r.query.or(b.query);
            } else {
                if r.path.starts_with('/') {
                    target_path = remove_dot_segments(r.path, c14n11_mode);
                } else {
                    let merged = merge_paths(b.authority.is_some(), b.path, r.path, c14n11_mode);
                    target_path = remove_dot_segments(merged.as_str(), c14n11_mode);
                }
                target_query = r.query;
            }
        }
    }

    let mut out = ScrubbedString::with_capacity(
        base_uri
            .len()
            .saturating_add(relative_uri.len())
            .saturating_add(4),
    );
    if let Some(s) = target_scheme {
        out.push_str(s);
        out.push(':');
    }
    if let Some(a) = target_authority {
        out.push_str("//");
        out.push_str(a);
    }
    out.push_str(target_path.as_str());
    if let Some(q) = target_query {
        out.push('?');
        out.push_str(q);
    }
    if let Some(f) = target_fragment {
        out.push('#');
        out.push_str(f);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c14n11_appendix_a_remove_dot_segments() {
        assert_eq!(remove_dot_segments("../a", true).as_str(), "../a");
        assert_eq!(remove_dot_segments("a/../b", true).as_str(), "b");
        assert_eq!(remove_dot_segments("a/..", true).as_str(), "");
        assert_eq!(remove_dot_segments("a/b/..", true).as_str(), "a/");
        assert_eq!(remove_dot_segments("../a/..", true).as_str(), "../");
        assert_eq!(
            remove_dot_segments("/a/b/c/./../../g", false).as_str(),
            "/a/g"
        );
    }

    #[test]
    fn c14n11_join_uris_handles_trailing_dot_dot_and_fragments() {
        assert_eq!(
            join_c14n11_uri("http://example.org/a/b/c/", "../d/e.xml#frag").as_str(),
            "http://example.org/a/b/d/e.xml"
        );
        assert_eq!(
            join_c14n11_uri("http://example.org/a/b/..", "../c").as_str(),
            "http://example.org/c"
        );
        assert_eq!(
            join_c14n11_uri("http://example.org/a/b/..", "c").as_str(),
            "http://example.org/a/c"
        );
        assert_eq!(join_c14n11_uri("a/b", "../../c").as_str(), "../c");
        assert_eq!(join_c14n11_uri("a/..", "").as_str(), "");
        assert_eq!(
            resolve_uri("http://example.org/a/b", "c#f").as_str(),
            "http://example.org/a/c#f"
        );
    }
}
