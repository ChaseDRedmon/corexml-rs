//! Strict allowlists for SVG 1.1 (2e) / SVG 2 elements, attributes, URIs, and CSS properties.

use std::collections::HashSet;

use crate::css_uri::{sanitize_css_declarations, sanitize_uri};
use crate::options::FindingRecorder;

/// Safe SVG 1.1 (2e) / SVG 2 graphical element allowlist.
///
/// Explicitly excludes `script`, `foreignObject`, SMIL animation elements (`animate`,
/// `animateTransform`, `animateColor`, `animateMotion`, `set`, `discard`, `mpath`),
/// `handler`, `listener`, HTML/media elements (`iframe`, `embed`, `object`), and font/glyph defs.
pub const ALLOWED_ELEMENTS: &[&str] = &[
    // Structure & containers
    "svg",
    "g",
    "defs",
    "symbol",
    "use",
    "title",
    "desc",
    "switch",
    "a",
    // Shapes
    "circle",
    "ellipse",
    "line",
    "path",
    "polygon",
    "polyline",
    "rect",
    // Text
    "text",
    "tspan",
    "textPath",
    // Gradients & paint servers
    "linearGradient",
    "radialGradient",
    "stop",
    "pattern",
    "solidcolor",
    // Clipping, masking, markers, images, views
    "clipPath",
    "mask",
    "marker",
    "image",
    "view",
    // Style (further gated by allow_style_element and strict CSS stylesheet sanitizer)
    "style",
    // Filter primitives
    "filter",
    "feBlend",
    "feColorMatrix",
    "feComponentTransfer",
    "feComposite",
    "feConvolveMatrix",
    "feDiffuseLighting",
    "feDisplacementMap",
    "feDistantLight",
    "feDropShadow",
    "feFlood",
    "feFuncA",
    "feFuncB",
    "feFuncG",
    "feFuncR",
    "feGaussianBlur",
    "feImage",
    "feMerge",
    "feMergeNode",
    "feMorphology",
    "feOffset",
    "fePointLight",
    "feSpecularLighting",
    "feSpotLight",
    "feTile",
    "feTurbulence",
];

/// Safe unprefixed SVG 1.1 (2e) / SVG 2 attribute allowlist (never includes `on*` event handlers).
pub const ALLOWED_ATTRIBUTES: &[&str] = &[
    // Core & accessibility
    "id",
    "class",
    "style",
    "lang",
    "role",
    "aria-label",
    "aria-labelledby",
    "aria-describedby",
    "aria-hidden",
    // Geometry, layout & viewport
    "version",
    "baseProfile",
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
    "width",
    "height",
    "dx",
    "dy",
    "d",
    "points",
    "pathLength",
    "transform",
    "transform-origin",
    "transform-box",
    "rotate",
    "lengthAdjust",
    "textLength",
    "startOffset",
    "method",
    "spacing",
    "side",
    "refX",
    "refY",
    "markerWidth",
    "markerHeight",
    "markerUnits",
    "orient",
    "patternUnits",
    "patternContentUnits",
    "patternTransform",
    "gradientUnits",
    "gradientTransform",
    "spreadMethod",
    "fx",
    "fy",
    "fr",
    "offset",
    "clipPathUnits",
    "maskUnits",
    "maskContentUnits",
    "filterUnits",
    "primitiveUnits",
    "systemLanguage",
    "requiredFeatures",
    "requiredExtensions",
    // Paint & presentation
    "fill",
    "fill-opacity",
    "fill-rule",
    "stroke",
    "stroke-width",
    "stroke-linecap",
    "stroke-linejoin",
    "stroke-miterlimit",
    "stroke-dasharray",
    "stroke-dashoffset",
    "stroke-opacity",
    "opacity",
    "color",
    "color-interpolation",
    "color-interpolation-filters",
    "color-rendering",
    "stop-color",
    "stop-opacity",
    "flood-color",
    "flood-opacity",
    "lighting-color",
    "solid-color",
    "solid-opacity",
    "paint-order",
    "vector-effect",
    "clip-path",
    "clip-rule",
    "mask",
    "mask-type",
    "filter",
    "marker",
    "marker-start",
    "marker-mid",
    "marker-end",
    "display",
    "visibility",
    "overflow",
    "shape-rendering",
    "image-rendering",
    "text-rendering",
    "pointer-events",
    "mix-blend-mode",
    "isolation",
    "enable-background",
    // Typography
    "font",
    "font-family",
    "font-size",
    "font-size-adjust",
    "font-stretch",
    "font-style",
    "font-variant",
    "font-weight",
    "letter-spacing",
    "word-spacing",
    "line-height",
    "text-anchor",
    "text-decoration",
    "dominant-baseline",
    "alignment-baseline",
    "baseline-shift",
    "direction",
    "unicode-bidi",
    "writing-mode",
    "kerning",
    "white-space",
    // Filter primitive attributes
    "in",
    "in2",
    "result",
    "mode",
    "type",
    "values",
    "tableValues",
    "slope",
    "intercept",
    "amplitude",
    "exponent",
    "operator",
    "k1",
    "k2",
    "k3",
    "k4",
    "order",
    "kernelMatrix",
    "divisor",
    "bias",
    "targetX",
    "targetY",
    "edgeMode",
    "kernelUnitLength",
    "preserveAlpha",
    "surfaceScale",
    "diffuseConstant",
    "specularConstant",
    "specularExponent",
    "scale",
    "xChannelSelector",
    "yChannelSelector",
    "stdDeviation",
    "radius",
    "azimuth",
    "elevation",
    "z",
    "pointsAtX",
    "pointsAtY",
    "pointsAtZ",
    "limitingConeAngle",
    "baseFrequency",
    "numOctaves",
    "seed",
    "stitchTiles",
    // Links & <style>
    "href",
    "media",
    "title",
];

/// Allowed XLink namespace attribute local names.
pub const ALLOWED_XLINK_ATTRIBUTES: &[&str] = &[
    "href", "title", "role", "arcrole", "show", "type", "actuate",
];

/// Allowed XML namespace attribute local names (`xml:lang`, `xml:space`).
pub const ALLOWED_XML_ATTRIBUTES: &[&str] = &["lang", "space"];

/// Presentation attributes whose values may carry CSS `url(...)` references (fragment-only `#id`).
pub const URL_BEARING_ATTRIBUTES: &[&str] = &[
    "fill",
    "stroke",
    "clip-path",
    "mask",
    "filter",
    "marker",
    "marker-start",
    "marker-mid",
    "marker-end",
];

/// Strict CSS property allowlist (lowercase; matched ASCII case-insensitively).
pub const ALLOWED_CSS_PROPERTIES: &[&str] = &[
    // Colors & paint
    "fill",
    "fill-opacity",
    "fill-rule",
    "stroke",
    "stroke-width",
    "stroke-linecap",
    "stroke-linejoin",
    "stroke-miterlimit",
    "stroke-dasharray",
    "stroke-dashoffset",
    "stroke-opacity",
    "color",
    "color-interpolation",
    "color-interpolation-filters",
    "color-rendering",
    "stop-color",
    "stop-opacity",
    "flood-color",
    "flood-opacity",
    "lighting-color",
    "solid-color",
    "solid-opacity",
    "opacity",
    "paint-order",
    "vector-effect",
    "isolation",
    "mix-blend-mode",
    // Clipping, masking, markers, filters
    "clip-path",
    "clip-rule",
    "mask",
    "mask-type",
    "marker",
    "marker-start",
    "marker-mid",
    "marker-end",
    "filter",
    // Visibility & rendering
    "display",
    "visibility",
    "overflow",
    "enable-background",
    "shape-rendering",
    "image-rendering",
    "text-rendering",
    "pointer-events",
    // Typography
    "font",
    "font-family",
    "font-size",
    "font-size-adjust",
    "font-stretch",
    "font-style",
    "font-variant",
    "font-weight",
    "letter-spacing",
    "word-spacing",
    "line-height",
    "text-anchor",
    "text-decoration",
    "dominant-baseline",
    "alignment-baseline",
    "baseline-shift",
    "direction",
    "unicode-bidi",
    "writing-mode",
    "kerning",
    "white-space",
    // Safe geometry / transforms
    "transform",
    "transform-origin",
    "transform-box",
    "width",
    "height",
    "x",
    "y",
    "cx",
    "cy",
    "r",
    "rx",
    "ry",
    "d",
];

/// Safe base64 raster MIME types permitted when `allow_data_raster_images` is enabled.
pub const SAFE_RASTER_DATA_MIME_TYPES: &[&str] = &[
    "image/png",
    "image/jpeg",
    "image/jpg",
    "image/gif",
    "image/webp",
    "image/bmp",
];

/// Safe SVG/CSS value functions (lowercase; matched ASCII case-insensitively).
pub const ALLOWED_CSS_FUNCTIONS: &[&str] = &[
    "rgb",
    "rgba",
    "hsl",
    "hsla",
    "hwb",
    "lab",
    "lch",
    "oklab",
    "oklch",
    "color",
    "color-mix",
    "calc",
    "min",
    "max",
    "clamp",
    "var",
    "matrix",
    "matrix3d",
    "translate",
    "translatex",
    "translatey",
    "translatez",
    "translate3d",
    "scale",
    "scalex",
    "scaley",
    "scalez",
    "scale3d",
    "rotate",
    "rotatex",
    "rotatey",
    "rotatez",
    "rotate3d",
    "skew",
    "skewx",
    "skewy",
    "perspective",
    "blur",
    "brightness",
    "contrast",
    "drop-shadow",
    "grayscale",
    "hue-rotate",
    "invert",
    "opacity",
    "saturate",
    "sepia",
    "path",
    "circle",
    "ellipse",
    "inset",
    "polygon",
    "rect",
    "xywh",
];

/// Elements explicitly forbidden for security reasons (used for descriptive finding messages).
pub const EXPLICITLY_FORBIDDEN_ELEMENTS: &[&str] = &[
    "script",
    "foreignObject",
    "animate",
    "animateTransform",
    "animateColor",
    "animateMotion",
    "set",
    "discard",
    "mpath",
    "handler",
    "listener",
    "iframe",
    "embed",
    "object",
];

/// Returns `true` when `local_name` is in the strict SVG element allowlist.
#[must_use]
pub fn is_allowed_element(local_name: &str) -> bool {
    ALLOWED_ELEMENTS.contains(&local_name)
}

/// Returns `true` when `local_name` is an allowed safe SVG attribute.
#[must_use]
pub fn is_allowed_attribute(local_name: &str) -> bool {
    if is_event_handler_attribute(local_name) {
        return false;
    }
    ALLOWED_ATTRIBUTES.contains(&local_name)
}

/// Returns `true` when `local_name` begins with `on` (ASCII case-insensitive event handler).
#[must_use]
pub fn is_event_handler_attribute(local_name: &str) -> bool {
    let bytes = local_name.as_bytes();
    bytes.len() >= 2
        && bytes.first().is_some_and(|b| b.eq_ignore_ascii_case(&b'o'))
        && bytes.get(1).is_some_and(|b| b.eq_ignore_ascii_case(&b'n'))
}

/// Returns `true` when `local_name` is explicitly forbidden (case-insensitive).
#[must_use]
pub fn is_explicitly_forbidden_element(local_name: &str) -> bool {
    EXPLICITLY_FORBIDDEN_ELEMENTS
        .iter()
        .any(|f| f.eq_ignore_ascii_case(local_name))
}

/// Returns `true` when `local_name` may carry a CSS `url(...)` reference.
#[must_use]
pub fn is_url_bearing_attribute(local_name: &str) -> bool {
    URL_BEARING_ATTRIBUTES.contains(&local_name)
}

/// Creates a mutable copy of the default allowed SVG element local names.
#[must_use]
pub fn default_allowed_elements_set() -> HashSet<String> {
    ALLOWED_ELEMENTS.iter().map(|s| (*s).to_owned()).collect()
}

/// Creates a mutable copy of the default allowed SVG attribute local names.
#[must_use]
pub fn default_allowed_attributes_set() -> HashSet<String> {
    ALLOWED_ATTRIBUTES.iter().map(|s| (*s).to_owned()).collect()
}

/// Creates a mutable copy of the default allowed CSS property names (lowercased).
#[must_use]
pub fn default_allowed_css_properties_set() -> HashSet<String> {
    ALLOWED_CSS_PROPERTIES
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

/// Validates an SVG `href` / `xlink:href` URI: allows `#local-id` fragments and optional
/// safe raster `data:image/{png,jpeg,jpg,gif,webp,bmp};base64,...` URIs; rejects scripts, SVGs,
/// external schemes, protocol-relative URLs, whitespace-obfuscated schemes, and backslash smuggling.
#[must_use]
pub fn is_safe_svg_uri(raw: &str, allow_data_raster: bool) -> bool {
    sanitize_uri(raw, "image", allow_data_raster, false).is_ok()
}

/// Sanitizes an inline CSS `style` attribute, rejecting CSS comments smuggling, `@import`,
/// `expression(`, disallowed CSS functions, `behavior`, `-moz-binding`, and external `url(...)`
/// references (allowing only `url(#local-id)`).
#[must_use]
pub fn sanitize_style_attr(raw: &str) -> (String, usize) {
    let allowed = default_allowed_css_properties_set();
    let mut findings = FindingRecorder::new(0);
    let mut removed = 0usize;
    let clean = sanitize_css_declarations(raw, &allowed, &mut findings, &mut removed);
    (clean, removed)
}
