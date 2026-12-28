//! Immutable, validated named character entity tables compiled strictly to Unicode text.

use std::collections::HashMap;
use std::sync::OnceLock;

use corexml_core::{is_ncname_5e, is_valid_xml_10_char};

use crate::error::{DtdInfosetError, DtdInfosetFailureKind};

const DEFAULT_MAX_ENTRIES: usize = 4_096;
const MAX_REPLACEMENT_CHARS: usize = 64;

/// Immutable allowlist of named character entities (e.g., MathML & JATS publishing entities).
#[derive(Debug, Clone)]
pub struct DtdNamedEntityTable {
    entities: HashMap<String, String>,
}

impl DtdNamedEntityTable {
    /// Returns an empty named entity table.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            entities: HashMap::new(),
        }
    }

    /// Returns the pre-compiled MathML/JATS publishing named character entity table
    /// (~190 standard typography, Greek, operator, logic, set, relation, arrow, and symbol entities).
    #[must_use]
    pub fn mathml_and_jats() -> &'static Self {
        static TABLE: OnceLock<DtdNamedEntityTable> = OnceLock::new();
        TABLE.get_or_init(build_mathml_and_jats)
    }

    /// Constructs a validated named entity table enforcing strict safety checks:
    /// - Rejects predefined XML entities (`lt`, `gt`, `amp`, `apos`, `quot`).
    /// - Requires valid XML 1.0 5e NCNames.
    /// - Caps replacement values at 64 Unicode scalar values and rejects illegal XML 1.0 chars.
    /// - Rejects duplicate entity names and tables exceeding `max_entries`.
    pub fn create<I, K, V>(entities: I, max_entries: usize) -> Result<Self, DtdInfosetError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        if max_entries == 0 {
            return Err(DtdInfosetError::new(
                DtdInfosetFailureKind::InvalidEntityTable,
                "CXML_DTD_ENT_MAX",
                "max_entries must be greater than zero.",
            ));
        }
        let mut map = HashMap::new();
        for (k, v) in entities {
            if map.len() >= max_entries {
                return Err(DtdInfosetError::new(
                    DtdInfosetFailureKind::InvalidEntityTable,
                    "CXML_DTD_ENT_LIMIT",
                    format!("Named entity table exceeds max_entries ({max_entries})."),
                ));
            }
            let name = k.as_ref();
            let val = v.as_ref();
            if name.is_empty() {
                return Err(DtdInfosetError::new(
                    DtdInfosetFailureKind::InvalidEntityTable,
                    "CXML_DTD_ENT_EMPTY_NAME",
                    "Named entity name cannot be empty.",
                ));
            }
            if is_predefined_xml_entity(name) {
                return Err(DtdInfosetError::new(
                    DtdInfosetFailureKind::PredefinedEntityShadowing,
                    "CXML_DTD_PREDEFINED_SHADOW",
                    format!("Predefined XML entity '{name}' cannot be overridden."),
                ));
            }
            if !is_ncname_5e(name) {
                return Err(DtdInfosetError::new(
                    DtdInfosetFailureKind::InvalidEntityTable,
                    "CXML_DTD_ENT_BAD_NAME",
                    format!("Entity name '{name}' is not a valid XML 1.0 NCName."),
                ));
            }
            if val.chars().count() > MAX_REPLACEMENT_CHARS {
                return Err(DtdInfosetError::new(
                    DtdInfosetFailureKind::InvalidEntityTable,
                    "CXML_DTD_ENT_VALUE_LEN",
                    format!(
                        "Replacement value for '{name}' exceeds {MAX_REPLACEMENT_CHARS} characters."
                    ),
                ));
            }
            if !val.chars().all(is_valid_xml_10_char) {
                return Err(DtdInfosetError::new(
                    DtdInfosetFailureKind::InvalidEntityTable,
                    "CXML_DTD_ENT_BAD_CHAR",
                    format!("Replacement value for '{name}' contains illegal XML 1.0 characters."),
                ));
            }
            if map.insert(name.to_owned(), val.to_owned()).is_some() {
                return Err(DtdInfosetError::new(
                    DtdInfosetFailureKind::InvalidEntityTable,
                    "CXML_DTD_ENT_DUP",
                    format!("Duplicate entity name '{name}' in named entity table."),
                ));
            }
        }
        Ok(Self { entities: map })
    }

    /// Convenience helper using default `max_entries` (4,096).
    pub fn create_default<I, K, V>(entities: I) -> Result<Self, DtdInfosetError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        Self::create(entities, DEFAULT_MAX_ENTRIES)
    }

    /// Returns the number of entries in this table.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entities.len()
    }

    /// Returns `true` when the table has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entities.is_empty()
    }

    /// Looks up a named entity by ordinal name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.entities.get(name).map(String::as_str)
    }

    /// Iterates over all `(name, replacement)` entries.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entities.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }
}

/// Returns `true` for the five predefined XML 1.0 entities (`lt`, `gt`, `amp`, `apos`, `quot`).
#[must_use]
pub fn is_predefined_xml_entity(name: &str) -> bool {
    matches!(name, "lt" | "gt" | "amp" | "apos" | "quot")
}

/// Returns the replacement character for a predefined XML 1.0 entity.
#[must_use]
pub fn resolve_predefined_xml_entity(name: &str) -> Option<&'static str> {
    match name {
        "lt" => Some("<"),
        "gt" => Some(">"),
        "amp" => Some("&"),
        "apos" => Some("'"),
        "quot" => Some("\""),
        _ => None,
    }
}

fn build_mathml_and_jats() -> DtdNamedEntityTable {
    const ENTRIES: &[(&str, &str)] = &[
        // Spaces, punctuation, Latin-1 & publishing typography
        ("nbsp", "\u{00A0}"),
        ("iexcl", "\u{00A1}"),
        ("cent", "\u{00A2}"),
        ("pound", "\u{00A3}"),
        ("curren", "\u{00A4}"),
        ("yen", "\u{00A5}"),
        ("brvbar", "\u{00A6}"),
        ("sect", "\u{00A7}"),
        ("uml", "\u{00A8}"),
        ("copy", "\u{00A9}"),
        ("ordf", "\u{00AA}"),
        ("laquo", "\u{00AB}"),
        ("not", "\u{00AC}"),
        ("shy", "\u{00AD}"),
        ("reg", "\u{00AE}"),
        ("macr", "\u{00AF}"),
        ("deg", "\u{00B0}"),
        ("plusmn", "\u{00B1}"),
        ("sup2", "\u{00B2}"),
        ("sup3", "\u{00B3}"),
        ("acute", "\u{00B4}"),
        ("micro", "\u{00B5}"),
        ("para", "\u{00B6}"),
        ("middot", "\u{00B7}"),
        ("cedil", "\u{00B8}"),
        ("sup1", "\u{00B9}"),
        ("ordm", "\u{00BA}"),
        ("raquo", "\u{00BB}"),
        ("frac14", "\u{00BC}"),
        ("frac12", "\u{00BD}"),
        ("frac34", "\u{00BE}"),
        ("iquest", "\u{00BF}"),
        ("ensp", "\u{2002}"),
        ("emsp", "\u{2003}"),
        ("thinsp", "\u{2009}"),
        ("ThinSpace", "\u{2009}"),
        ("ZeroWidthSpace", "\u{200B}"),
        ("zwnj", "\u{200C}"),
        ("zwj", "\u{200D}"),
        ("lrm", "\u{200E}"),
        ("rlm", "\u{200F}"),
        ("ndash", "\u{2013}"),
        ("mdash", "\u{2014}"),
        ("lsquo", "\u{2018}"),
        ("rsquo", "\u{2019}"),
        ("sbquo", "\u{201A}"),
        ("ldquo", "\u{201C}"),
        ("rdquo", "\u{201D}"),
        ("bdquo", "\u{201E}"),
        ("dagger", "\u{2020}"),
        ("Dagger", "\u{2021}"),
        ("bull", "\u{2022}"),
        ("hellip", "\u{2026}"),
        ("permil", "\u{2030}"),
        ("prime", "\u{2032}"),
        ("Prime", "\u{2033}"),
        ("lsaquo", "\u{2039}"),
        ("rsaquo", "\u{203A}"),
        ("oline", "\u{203E}"),
        ("frasl", "\u{2044}"),
        ("NoBreak", "\u{2060}"),
        ("ApplyFunction", "\u{2061}"),
        ("InvisibleTimes", "\u{2062}"),
        ("euro", "\u{20AC}"),
        ("trade", "\u{2122}"),
        ("fnof", "\u{0192}"),
        ("circ", "\u{02C6}"),
        ("tilde", "\u{02DC}"),
        // Greek uppercase
        ("Alpha", "\u{0391}"),
        ("Beta", "\u{0392}"),
        ("Gamma", "\u{0393}"),
        ("Delta", "\u{0394}"),
        ("Epsilon", "\u{0395}"),
        ("Zeta", "\u{0396}"),
        ("Eta", "\u{0397}"),
        ("Theta", "\u{0398}"),
        ("Iota", "\u{0399}"),
        ("Kappa", "\u{039A}"),
        ("Lambda", "\u{039B}"),
        ("Mu", "\u{039C}"),
        ("Nu", "\u{039D}"),
        ("Xi", "\u{039E}"),
        ("Omicron", "\u{039F}"),
        ("Pi", "\u{03A0}"),
        ("Rho", "\u{03A1}"),
        ("Sigma", "\u{03A3}"),
        ("Tau", "\u{03A4}"),
        ("Upsilon", "\u{03A5}"),
        ("Phi", "\u{03A6}"),
        ("Chi", "\u{03A7}"),
        ("Psi", "\u{03A8}"),
        ("Omega", "\u{03A9}"),
        // Greek lowercase & variants
        ("alpha", "\u{03B1}"),
        ("beta", "\u{03B2}"),
        ("gamma", "\u{03B3}"),
        ("delta", "\u{03B4}"),
        ("epsilon", "\u{03B5}"),
        ("zeta", "\u{03B6}"),
        ("eta", "\u{03B7}"),
        ("theta", "\u{03B8}"),
        ("iota", "\u{03B9}"),
        ("kappa", "\u{03BA}"),
        ("lambda", "\u{03BB}"),
        ("mu", "\u{03BC}"),
        ("nu", "\u{03BD}"),
        ("xi", "\u{03BE}"),
        ("omicron", "\u{03BF}"),
        ("pi", "\u{03C0}"),
        ("rho", "\u{03C1}"),
        ("sigmaf", "\u{03C2}"),
        ("varsigma", "\u{03C2}"),
        ("sigma", "\u{03C3}"),
        ("tau", "\u{03C4}"),
        ("upsilon", "\u{03C5}"),
        ("phi", "\u{03D5}"),
        ("varphi", "\u{03C6}"),
        ("chi", "\u{03C7}"),
        ("psi", "\u{03C8}"),
        ("omega", "\u{03C9}"),
        ("thetasym", "\u{03D1}"),
        ("vartheta", "\u{03D1}"),
        ("upsih", "\u{03D2}"),
        ("straightphi", "\u{03D5}"),
        ("piv", "\u{03D6}"),
        ("varpi", "\u{03D6}"),
        ("varkappa", "\u{03F0}"),
        ("varrho", "\u{03F1}"),
        ("straightepsilon", "\u{03F5}"),
        // Math operators & calculus
        ("times", "\u{00D7}"),
        ("divide", "\u{00F7}"),
        ("pm", "\u{00B1}"),
        ("mp", "\u{2213}"),
        ("minus", "\u{2212}"),
        ("lowast", "\u{2217}"),
        ("radic", "\u{221A}"),
        ("prop", "\u{221D}"),
        ("infin", "\u{221E}"),
        ("infty", "\u{221E}"),
        ("part", "\u{2202}"),
        ("partial", "\u{2202}"),
        ("nabla", "\u{2207}"),
        ("prod", "\u{220F}"),
        ("sum", "\u{2211}"),
        ("int", "\u{222B}"),
        ("sdot", "\u{22C5}"),
        ("cdot", "\u{22C5}"),
        ("oplus", "\u{2295}"),
        ("otimes", "\u{2297}"),
        ("odot", "\u{2299}"),
        ("plusb", "\u{229E}"),
        ("minusb", "\u{229F}"),
        ("timesb", "\u{22A0}"),
        ("perp", "\u{22A5}"),
        ("ang", "\u{2220}"),
        ("setminus", "\u{2216}"),
        // Logic & sets
        ("forall", "\u{2200}"),
        ("exist", "\u{2203}"),
        ("exists", "\u{2203}"),
        ("nexists", "\u{2204}"),
        ("empty", "\u{2205}"),
        ("emptyset", "\u{2205}"),
        ("isin", "\u{2208}"),
        ("notin", "\u{2209}"),
        ("ni", "\u{220B}"),
        ("and", "\u{2227}"),
        ("wedge", "\u{2227}"),
        ("or", "\u{2228}"),
        ("vee", "\u{2228}"),
        ("neg", "\u{00AC}"),
        ("cap", "\u{2229}"),
        ("cup", "\u{222A}"),
        ("sub", "\u{2282}"),
        ("subset", "\u{2282}"),
        ("sup", "\u{2283}"),
        ("supset", "\u{2283}"),
        ("nsub", "\u{2284}"),
        ("sube", "\u{2286}"),
        ("subseteq", "\u{2286}"),
        ("supe", "\u{2287}"),
        ("supseteq", "\u{2287}"),
        ("there4", "\u{2234}"),
        ("therefore", "\u{2234}"),
        ("because", "\u{2235}"),
        // Relations
        ("sim", "\u{223C}"),
        ("cong", "\u{2245}"),
        ("asymp", "\u{2248}"),
        ("approx", "\u{2248}"),
        ("ne", "\u{2260}"),
        ("neq", "\u{2260}"),
        ("equiv", "\u{2261}"),
        ("le", "\u{2264}"),
        ("leq", "\u{2264}"),
        ("ge", "\u{2265}"),
        ("geq", "\u{2265}"),
        ("ll", "\u{226A}"),
        ("gg", "\u{226B}"),
        // Arrows
        ("larr", "\u{2190}"),
        ("leftarrow", "\u{2190}"),
        ("uarr", "\u{2191}"),
        ("uparrow", "\u{2191}"),
        ("rarr", "\u{2192}"),
        ("rightarrow", "\u{2192}"),
        ("darr", "\u{2193}"),
        ("downarrow", "\u{2193}"),
        ("harr", "\u{2194}"),
        ("leftrightarrow", "\u{2194}"),
        ("mapsto", "\u{21A6}"),
        ("crarr", "\u{21B5}"),
        ("lArr", "\u{21D0}"),
        ("Leftarrow", "\u{21D0}"),
        ("DoubleLeftArrow", "\u{21D0}"),
        ("uArr", "\u{21D1}"),
        ("rArr", "\u{21D2}"),
        ("Rightarrow", "\u{21D2}"),
        ("DoubleRightArrow", "\u{21D2}"),
        ("dArr", "\u{21D3}"),
        ("hArr", "\u{21D4}"),
        ("Leftrightarrow", "\u{21D4}"),
        ("DoubleLeftRightArrow", "\u{21D4}"),
        // Letterlike, brackets & symbols
        ("hbar", "\u{210F}"),
        ("image", "\u{2111}"),
        ("Im", "\u{2111}"),
        ("ell", "\u{2113}"),
        ("weierp", "\u{2118}"),
        ("wp", "\u{2118}"),
        ("real", "\u{211C}"),
        ("Re", "\u{211C}"),
        ("alefsym", "\u{2135}"),
        ("aleph", "\u{2135}"),
        ("lceil", "\u{2308}"),
        ("rceil", "\u{2309}"),
        ("lfloor", "\u{230A}"),
        ("rfloor", "\u{230B}"),
        ("lang", "\u{27E8}"),
        ("rang", "\u{27E9}"),
        ("loz", "\u{25CA}"),
        ("spades", "\u{2660}"),
        ("clubs", "\u{2663}"),
        ("hearts", "\u{2665}"),
        ("diams", "\u{2666}"),
    ];
    let mut entities = HashMap::with_capacity(ENTRIES.len());
    for &(k, v) in ENTRIES {
        entities.insert(k.to_owned(), v.to_owned());
    }
    DtdNamedEntityTable { entities }
}
