//! Strict allowlists for SVG 1.1/2 elements, attributes, URIs, and inline CSS properties.

/// Safe SVG 1.1 / SVG 2 element allowlist (excludes `script`, `foreignObject`, `animate*`, `set`).
pub const ALLOWED_ELEMENTS: &[&str] = &[
    "svg",
    "g",
    "defs",
    "symbol",
    "use",
    "title",
    "desc",
    "path",
    "rect",
    "circle",
    "ellipse",
    "line",
    "polyline",
    "polygon",
    "text",
    "tspan",
    "linearGradient",
    "radialGradient",
    "stop",
    "clipPath",
    "mask",
    "pattern",
    "filter",
    "feGaussianBlur",
    "feOffset",
    "feBlend",
    "feMerge",
    "feMergeNode",
    "image",
    "a",
];

/// Safe attribute allowlist (never includes `on*` event handlers).
pub const ALLOWED_ATTRIBUTES: &[&str] = &[
    "id",
    "class",
    "style",
    "width",
    "height",
    "viewBox",
    "preserveAspectRatio",
    "x",
    "y",
    "x1",
    "y1",
    "x2",
    "y2",
    "cx",
    "cy",
    "r",
    "rx",
    "ry",
    "d",
    "points",
    "transform",
    "fill",
    "fill-opacity",
    "fill-rule",
    "stroke",
    "stroke-width",
    "stroke-opacity",
    "stroke-linecap",
    "stroke-linejoin",
    "stroke-dasharray",
    "opacity",
    "offset",
    "stop-color",
    "stop-opacity",
    "gradientUnits",
    "gradientTransform",
    "clip-path",
    "mask",
    "filter",
    "font-family",
    "font-size",
    "font-weight",
    "text-anchor",
    "stdDeviation",
    "dx",
    "dy",
    "in",
    "in2",
    "result",
    "mode",
    "href",
    "version",
];

const ALLOWED_CSS_PROPS: &[&str] = &[
    "fill",
    "fill-opacity",
    "fill-rule",
    "stroke",
    "stroke-width",
    "stroke-opacity",
    "stroke-linecap",
    "stroke-linejoin",
    "stroke-dasharray",
    "opacity",
    "stop-color",
    "stop-opacity",
    "font-family",
    "font-size",
    "font-weight",
    "text-anchor",
    "display",
    "visibility",
    "clip-path",
    "mask",
    "filter",
];

/// Returns `true` when `local_name` is in the strict SVG element allowlist.
#[must_use]
pub fn is_allowed_element(local_name: &str) -> bool {
    ALLOWED_ELEMENTS.contains(&local_name)
}

/// Returns `true` when `local_name` is an allowed safe SVG attribute.
#[must_use]
pub fn is_allowed_attribute(local_name: &str) -> bool {
    let lower = local_name.to_ascii_lowercase();
    if lower.starts_with("on") {
        return false;
    }
    ALLOWED_ATTRIBUTES.contains(&local_name)
}

/// Validates an SVG `href` / `xlink:href` URI: allows `#local-id` fragments and optional
/// safe raster `data:image/{png,jpeg,webp};base64,...` URIs; rejects scripts, SVGs, external
/// schemes, protocol-relative URLs, and backslash smuggling.
#[must_use]
pub fn is_safe_svg_uri(raw: &str, allow_data_raster: bool) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F)
    {
        return false;
    }
    if let Some(id) = trimmed.strip_prefix('#') {
        return !id.is_empty()
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    }
    if allow_data_raster {
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("data:image/png;base64,")
            || lower.starts_with("data:image/jpeg;base64,")
            || lower.starts_with("data:image/webp;base64,")
        {
            return true;
        }
    }
    false
}

/// Sanitizes an inline CSS `style` attribute, rejecting `@import`, `expression(`, `behavior`,
/// `-moz-binding`, and external `url(...)` references (allowing only `url(#local-id)`).
#[must_use]
pub fn sanitize_style_attr(raw: &str) -> (String, usize) {
    let mut kept = Vec::new();
    let mut removed = 0usize;
    for decl in raw.split(';') {
        let trimmed = decl.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("@import")
            || lower.contains("expression(")
            || lower.contains("behavior")
            || lower.contains("-moz-binding")
            || lower.contains("javascript:")
            || lower.contains("vbscript:")
            || lower.contains('\\')
        {
            removed = removed.saturating_add(1);
            continue;
        }
        let Some((prop, val)) = trimmed.split_once(':') else {
            removed = removed.saturating_add(1);
            continue;
        };
        let prop_l = prop.trim().to_ascii_lowercase();
        let val_t = val.trim();
        if !ALLOWED_CSS_PROPS.contains(&prop_l.as_str()) {
            removed = removed.saturating_add(1);
            continue;
        }
        if let Some(url_start) = val_t.to_ascii_lowercase().find("url(") {
            let after = val_t.get(url_start + 4..).unwrap_or("");
            let Some(end_paren) = after.find(')') else {
                removed = removed.saturating_add(1);
                continue;
            };
            let inner = after
                .get(..end_paren)
                .unwrap_or("")
                .trim()
                .trim_matches(|c| c == '"' || c == '\'');
            if !is_safe_svg_uri(inner, false) {
                removed = removed.saturating_add(1);
                continue;
            }
        }
        kept.push(format!("{prop_l}:{val_t}"));
    }
    (kept.join(";"), removed)
}
