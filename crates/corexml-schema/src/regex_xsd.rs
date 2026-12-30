//! Bounded, linear-time (ReDoS-free) W3C XSD 1.0 Appendix F pattern regex compiler
//! backed by `regex`, with character class subtraction, full Unicode General Categories
//! and Unicode Blocks (`\p{Is...}`), XML 1.0 `\i`/`\c`/`\w`/`\d`/`\s` classes, and
//! nested quantifier multiplication DoS budgets.

use regex::{Regex, RegexBuilder};

use crate::error::{XmlSchemaError, XmlSchemaErrorCode};

const MAX_REGEX_COMPILED_BYTES: usize = 2 * 1024 * 1024;

/// XML 1.0 `NameStartChar` (`\i`) character class body.
const INITIAL_NAME_CHAR_CLASS: &str = concat!(
    r":A-Z_a-z",
    r"\u{00C0}-\u{00D6}\u{00D8}-\u{00F6}\u{00F8}-\u{02FF}",
    r"\u{0370}-\u{037D}\u{037F}-\u{1FFF}\u{200C}-\u{200D}",
    r"\u{2070}-\u{218F}\u{2C00}-\u{2FEF}\u{3001}-\u{D7FF}",
    r"\u{F900}-\u{FDCF}\u{FDF0}-\u{FFFD}",
);

/// XML 1.0 `NameChar` (`\c`) character class body.
const NAME_CHAR_CLASS: &str = concat!(
    r":A-Z_a-z",
    r"\u{00C0}-\u{00D6}\u{00D8}-\u{00F6}\u{00F8}-\u{02FF}",
    r"\u{0370}-\u{037D}\u{037F}-\u{1FFF}\u{200C}-\u{200D}",
    r"\u{2070}-\u{218F}\u{2C00}-\u{2FEF}\u{3001}-\u{D7FF}",
    r"\u{F900}-\u{FDCF}\u{FDF0}-\u{FFFD}",
    r"\-\.0-9\u{00B7}\u{0300}-\u{036F}\u{203F}-\u{2040}",
);

const XML_SPACE_CLASS: &str = " \t\r\n";

/// Compiles an XSD 1.0 `xs:pattern` into an implicitly anchored linear-time [`Regex`].
///
/// Enforces `max_pattern_length`, nested quantifier multiplication bounds
/// (`max_quantifier_bound`), and strict W3C XSD 1.0 regex grammar checks before compiling.
pub fn compile_xsd_regex(
    xsd_pattern: &str,
    max_pattern_length: usize,
    max_quantifier_bound: u64,
) -> Result<Regex, XmlSchemaError> {
    if xsd_pattern.len() > max_pattern_length {
        return Err(XmlSchemaError::new(
            XmlSchemaErrorCode::LimitExceeded,
            "XSD pattern exceeds max_pattern_length.",
        ));
    }
    validate_xsd_regex_bounds(xsd_pattern, max_quantifier_bound)?;
    let translated = translate_xsd_pattern_checked(xsd_pattern)?;
    let anchored = format!(r"\A(?:{translated})\z");
    RegexBuilder::new(&anchored)
        .size_limit(MAX_REGEX_COMPILED_BYTES)
        .dfa_size_limit(MAX_REGEX_COMPILED_BYTES)
        .build()
        .map_err(|_| {
            XmlSchemaError::new(
                XmlSchemaErrorCode::SchemaCompileError,
                "Invalid or overly complex XSD pattern regex.",
            )
        })
}

/// Validates structural constructs and nested quantifier repetition budgets on an XSD 1.0
/// or XPath 2.0/3.1 regex pattern without compiling it.
pub fn validate_xsd_regex_bounds(pattern: &str, max_bound: u64) -> Result<(), XmlSchemaError> {
    validate_constructs_and_quantifiers(pattern, max_bound)
}

/// Strictly translates a W3C XSD 1.0 Appendix F regex pattern into an equivalent unanchored
/// Rust `regex` pattern string, rejecting unsupported constructs, malformed character classes,
/// backreferences, and unknown Unicode categories/blocks fail-closed.
pub fn translate_xsd_pattern_checked(pattern: &str) -> Result<String, XmlSchemaError> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut out = String::with_capacity(pattern.len().saturating_add(32));
    let mut char_class_depth: usize = 0;
    let mut has_element = false;
    let mut prev_was_atom = false;
    let mut in_range = false;
    let mut expecting_closing_bracket = false;
    let mut i = 0usize;

    while let Some(&ch) = chars.get(i) {
        let in_char_class = char_class_depth > 0;

        if in_char_class && expecting_closing_bracket {
            if ch != ']' {
                return Err(XmlSchemaError::new(
                    XmlSchemaErrorCode::SchemaCompileError,
                    "Invalid character class subtraction in XSD pattern.",
                ));
            }
            char_class_depth = char_class_depth.saturating_sub(1);
            if char_class_depth == 0 {
                expecting_closing_bracket = false;
            }
            out.push(']');
            i = i.saturating_add(1);
            continue;
        }

        if ch == '\\' {
            let Some(&next) = chars.get(i.saturating_add(1)) else {
                return Err(XmlSchemaError::new(
                    XmlSchemaErrorCode::SchemaCompileError,
                    "Trailing escape in XSD pattern.",
                ));
            };
            if !in_char_class && next.is_ascii_digit() && next != '0' {
                return Err(XmlSchemaError::new(
                    XmlSchemaErrorCode::SchemaCompileError,
                    "Backreferences are not supported in XSD patterns.",
                ));
            }
            let mut is_multi_char_escape = false;
            match next {
                'i' => {
                    append_class(&mut out, INITIAL_NAME_CHAR_CLASS, in_char_class, false);
                    is_multi_char_escape = true;
                }
                'I' => {
                    append_class(&mut out, INITIAL_NAME_CHAR_CLASS, in_char_class, true);
                    is_multi_char_escape = true;
                }
                'c' => {
                    append_class(&mut out, NAME_CHAR_CLASS, in_char_class, false);
                    is_multi_char_escape = true;
                }
                'C' => {
                    append_class(&mut out, NAME_CHAR_CLASS, in_char_class, true);
                    is_multi_char_escape = true;
                }
                's' => {
                    append_class(&mut out, XML_SPACE_CLASS, in_char_class, false);
                    is_multi_char_escape = true;
                }
                'S' => {
                    append_class(&mut out, XML_SPACE_CLASS, in_char_class, true);
                    is_multi_char_escape = true;
                }
                'd' => {
                    out.push_str(r"\p{Nd}");
                    is_multi_char_escape = true;
                }
                'D' => {
                    out.push_str(r"\P{Nd}");
                    is_multi_char_escape = true;
                }
                'w' => {
                    out.push_str(r"[^\p{P}\p{Z}\p{C}]");
                    is_multi_char_escape = true;
                }
                'W' => {
                    if in_char_class {
                        out.push_str(r"\p{P}\p{Z}\p{C}");
                    } else {
                        out.push_str(r"[\p{P}\p{Z}\p{C}]");
                    }
                    is_multi_char_escape = true;
                }
                'p' | 'P' => {
                    let negated = next == 'P';
                    if chars.get(i.saturating_add(2)) != Some(&'{') {
                        return Err(XmlSchemaError::new(
                            XmlSchemaErrorCode::SchemaCompileError,
                            "Expected '{' after \\p or \\P in XSD pattern.",
                        ));
                    }
                    let mut end = i.saturating_add(3);
                    while end < chars.len() && chars.get(end) != Some(&'}') {
                        end = end.saturating_add(1);
                    }
                    if end >= chars.len() {
                        return Err(XmlSchemaError::new(
                            XmlSchemaErrorCode::SchemaCompileError,
                            "Unterminated Unicode property escape in XSD pattern.",
                        ));
                    }
                    let prop: String = chars
                        .get(i.saturating_add(3)..end)
                        .unwrap_or(&[])
                        .iter()
                        .collect();
                    emit_unicode_property(&mut out, &prop, negated, in_char_class)?;
                    i = end.saturating_add(1);
                    if in_char_class {
                        if in_range {
                            return Err(XmlSchemaError::new(
                                XmlSchemaErrorCode::SchemaCompileError,
                                "Multi-character escape cannot be used as character range endpoint.",
                            ));
                        }
                        has_element = true;
                        prev_was_atom = false;
                    }
                    continue;
                }
                'n' | 'r' | 't' | '\\' | '|' | '.' | '-' | '^' | '?' | '*' | '+' | '{' | '}'
                | '(' | ')' | '[' | ']' => {
                    out.push('\\');
                    out.push(next);
                }
                _ => {
                    return Err(XmlSchemaError::new(
                        XmlSchemaErrorCode::SchemaCompileError,
                        "Unsupported escape sequence in XSD pattern.",
                    ));
                }
            }

            if in_char_class {
                if in_range && is_multi_char_escape {
                    return Err(XmlSchemaError::new(
                        XmlSchemaErrorCode::SchemaCompileError,
                        "Multi-character escape cannot be used as character range endpoint.",
                    ));
                }
                has_element = true;
                if in_range {
                    in_range = false;
                    prev_was_atom = false;
                } else {
                    prev_was_atom = !is_multi_char_escape;
                }
            }
            i = i.saturating_add(2);
            continue;
        }

        if in_char_class {
            if ch == '[' {
                return Err(XmlSchemaError::new(
                    XmlSchemaErrorCode::SchemaCompileError,
                    "Unescaped '[' inside character class in XSD pattern.",
                ));
            }
            if ch == ']' {
                if !has_element || in_range {
                    return Err(XmlSchemaError::new(
                        XmlSchemaErrorCode::SchemaCompileError,
                        "Invalid empty or incomplete character class in XSD pattern.",
                    ));
                }
                char_class_depth = char_class_depth.saturating_sub(1);
                if char_class_depth > 0 {
                    expecting_closing_bracket = true;
                } else {
                    has_element = false;
                    prev_was_atom = false;
                    in_range = false;
                }
                out.push(']');
                i = i.saturating_add(1);
                continue;
            }
            if ch == '-' && !in_range {
                if has_element && chars.get(i.saturating_add(1)) == Some(&'[') {
                    // XSD character class subtraction `-[...]` -> Rust regex `--[...]`
                    char_class_depth = char_class_depth.saturating_add(1);
                    has_element = false;
                    prev_was_atom = false;
                    in_range = false;
                    out.push_str("--[");
                    i = i.saturating_add(2);
                    if chars.get(i) == Some(&'^') {
                        out.push('^');
                        i = i.saturating_add(1);
                    }
                    continue;
                }
                if prev_was_atom && chars.get(i.saturating_add(1)).is_some_and(|&n| n != ']') {
                    in_range = true;
                    prev_was_atom = false;
                    out.push('-');
                    i = i.saturating_add(1);
                    continue;
                }
                // Literal hyphen inside class: escape so it never forms `--` set difference.
                has_element = true;
                prev_was_atom = true;
                out.push_str(r"\-");
                i = i.saturating_add(1);
                continue;
            }

            has_element = true;
            if in_range {
                in_range = false;
                prev_was_atom = false;
            } else {
                prev_was_atom = true;
            }
            // Escape `&` and `~` inside `[...]` so Rust regex never parses `&&` / `~~` operators.
            if matches!(ch, '&' | '~') {
                out.push('\\');
            }
            out.push(ch);
            i = i.saturating_add(1);
            continue;
        }

        if ch == '[' {
            char_class_depth = 1;
            has_element = false;
            prev_was_atom = false;
            in_range = false;
            expecting_closing_bracket = false;
            out.push('[');
            i = i.saturating_add(1);
            if chars.get(i) == Some(&'^') {
                out.push('^');
                i = i.saturating_add(1);
            }
            continue;
        }

        if ch == '(' && chars.get(i.saturating_add(1)) == Some(&'?') {
            return Err(XmlSchemaError::new(
                XmlSchemaErrorCode::SchemaCompileError,
                "Unsupported '(?' group construct in XSD pattern.",
            ));
        }

        if ch == '.' {
            // XSD '.' matches any character except CR and LF.
            out.push_str(r"[^\r\n]");
            i = i.saturating_add(1);
            continue;
        }

        if matches!(ch, '^' | '$') {
            // In XSD 1.0 regex, `^` and `$` outside `[...]` are literal characters.
            out.push('\\');
            out.push(ch);
            i = i.saturating_add(1);
            continue;
        }

        out.push(ch);
        i = i.saturating_add(1);
    }

    if char_class_depth != 0 {
        return Err(XmlSchemaError::new(
            XmlSchemaErrorCode::SchemaCompileError,
            "Unterminated character class in XSD pattern.",
        ));
    }

    Ok(out)
}

/// Translates XSD 1.0 regex syntax into Rust `regex` syntax.
///
/// Kept for backward compatibility; prefer [`translate_xsd_pattern_checked`] when
/// structured compile errors are needed.
#[must_use]
pub fn translate_xsd_pattern(pattern: &str) -> String {
    translate_xsd_pattern_checked(pattern).unwrap_or_else(|_| pattern.to_owned())
}

fn append_class(out: &mut String, chars: &str, in_char_class: bool, negate: bool) {
    if in_char_class {
        if negate {
            out.push_str("[^");
            out.push_str(chars);
            out.push(']');
        } else {
            out.push_str(chars);
        }
    } else {
        out.push_str(if negate { "[^" } else { "[" });
        out.push_str(chars);
        out.push(']');
    }
}

fn emit_unicode_property(
    out: &mut String,
    prop: &str,
    negated: bool,
    in_char_class: bool,
) -> Result<(), XmlSchemaError> {
    if is_valid_unicode_general_category(prop) {
        out.push('\\');
        out.push(if negated { 'P' } else { 'p' });
        out.push('{');
        out.push_str(prop);
        out.push('}');
        return Ok(());
    }
    if let Some(range) = unicode_block_range(prop) {
        if negated {
            out.push_str("[^");
            out.push_str(range);
            out.push(']');
        } else if in_char_class {
            out.push_str(range);
        } else {
            out.push('[');
            out.push_str(range);
            out.push(']');
        }
        return Ok(());
    }
    Err(XmlSchemaError::new(
        XmlSchemaErrorCode::SchemaCompileError,
        format!("Unknown Unicode category or block '{prop}' in XSD pattern."),
    ))
}

fn is_valid_unicode_general_category(cat: &str) -> bool {
    matches!(
        cat,
        "L" | "Lu"
            | "Ll"
            | "Lt"
            | "Lm"
            | "Lo"
            | "M"
            | "Mn"
            | "Mc"
            | "Me"
            | "N"
            | "Nd"
            | "Nl"
            | "No"
            | "P"
            | "Pc"
            | "Pd"
            | "Ps"
            | "Pe"
            | "Pi"
            | "Pf"
            | "Po"
            | "Z"
            | "Zs"
            | "Zl"
            | "Zp"
            | "S"
            | "Sm"
            | "Sc"
            | "Sk"
            | "So"
            | "C"
            | "Cc"
            | "Cf"
            | "Co"
            | "Cn"
    )
}

/// Maps W3C XSD 1.0 Appendix F Unicode Block escapes (`Is...`) to Rust `regex` codepoint ranges.
fn unicode_block_range(name: &str) -> Option<&'static str> {
    Some(match name {
        "IsBasicLatin" => r"\u{0000}-\u{007F}",
        "IsLatin-1Supplement" => r"\u{0080}-\u{00FF}",
        "IsLatinExtended-A" => r"\u{0100}-\u{017F}",
        "IsLatinExtended-B" => r"\u{0180}-\u{024F}",
        "IsIPAExtensions" => r"\u{0250}-\u{02AF}",
        "IsSpacingModifierLetters" => r"\u{02B0}-\u{02FF}",
        "IsCombiningDiacriticalMarks" => r"\u{0300}-\u{036F}",
        "IsGreek" | "IsGreekandCoptic" => r"\u{0370}-\u{03FF}",
        "IsCyrillic" => r"\u{0400}-\u{04FF}",
        "IsArmenian" => r"\u{0530}-\u{058F}",
        "IsHebrew" => r"\u{0590}-\u{05FF}",
        "IsArabic" => r"\u{0600}-\u{06FF}",
        "IsSyriac" => r"\u{0700}-\u{074F}",
        "IsThaana" => r"\u{0780}-\u{07BF}",
        "IsDevanagari" => r"\u{0900}-\u{097F}",
        "IsBengali" => r"\u{0980}-\u{09FF}",
        "IsGurmukhi" => r"\u{0A00}-\u{0A7F}",
        "IsGujarati" => r"\u{0A80}-\u{0AFF}",
        "IsOriya" => r"\u{0B00}-\u{0B7F}",
        "IsTamil" => r"\u{0B80}-\u{0BFF}",
        "IsTelugu" => r"\u{0C00}-\u{0C7F}",
        "IsKannada" => r"\u{0C80}-\u{0CFF}",
        "IsMalayalam" => r"\u{0D00}-\u{0D7F}",
        "IsSinhala" => r"\u{0D80}-\u{0DFF}",
        "IsThai" => r"\u{0E00}-\u{0E7F}",
        "IsLao" => r"\u{0E80}-\u{0EFF}",
        "IsTibetan" => r"\u{0F00}-\u{0FFF}",
        "IsMyanmar" => r"\u{1000}-\u{109F}",
        "IsGeorgian" => r"\u{10A0}-\u{10FF}",
        "IsHangulJamo" => r"\u{1100}-\u{11FF}",
        "IsEthiopic" => r"\u{1200}-\u{137F}",
        "IsCherokee" => r"\u{13A0}-\u{13FF}",
        "IsUnifiedCanadianAboriginalSyllabics" => r"\u{1400}-\u{167F}",
        "IsOgham" => r"\u{1680}-\u{169F}",
        "IsRunic" => r"\u{16A0}-\u{16FF}",
        "IsKhmer" => r"\u{1780}-\u{17FF}",
        "IsMongolian" => r"\u{1800}-\u{18AF}",
        "IsLatinExtendedAdditional" => r"\u{1E00}-\u{1EFF}",
        "IsGreekExtended" => r"\u{1F00}-\u{1FFF}",
        "IsGeneralPunctuation" => r"\u{2000}-\u{206F}",
        "IsSuperscriptsandSubscripts" => r"\u{2070}-\u{209F}",
        "IsCurrencySymbols" => r"\u{20A0}-\u{20CF}",
        "IsCombiningMarksforSymbols" | "IsCombiningDiacriticalMarksforSymbols" => {
            r"\u{20D0}-\u{20FF}"
        }
        "IsLetterlikeSymbols" => r"\u{2100}-\u{214F}",
        "IsNumberForms" => r"\u{2150}-\u{218F}",
        "IsArrows" => r"\u{2190}-\u{21FF}",
        "IsMathematicalOperators" => r"\u{2200}-\u{22FF}",
        "IsMiscellaneousTechnical" => r"\u{2300}-\u{23FF}",
        "IsControlPictures" => r"\u{2400}-\u{243F}",
        "IsOpticalCharacterRecognition" => r"\u{2440}-\u{245F}",
        "IsEnclosedAlphanumerics" => r"\u{2460}-\u{24FF}",
        "IsBoxDrawing" => r"\u{2500}-\u{257F}",
        "IsBlockElements" => r"\u{2580}-\u{259F}",
        "IsGeometricShapes" => r"\u{25A0}-\u{25FF}",
        "IsMiscellaneousSymbols" => r"\u{2600}-\u{26FF}",
        "IsDingbats" => r"\u{2700}-\u{27BF}",
        "IsBraillePatterns" => r"\u{2800}-\u{28FF}",
        "IsCJKRadicalsSupplement" => r"\u{2E80}-\u{2EFF}",
        "IsKangxiRadicals" => r"\u{2F00}-\u{2FDF}",
        "IsIdeographicDescriptionCharacters" => r"\u{2FF0}-\u{2FFF}",
        "IsCJKSymbolsandPunctuation" => r"\u{3000}-\u{303F}",
        "IsHiragana" => r"\u{3040}-\u{309F}",
        "IsKatakana" => r"\u{30A0}-\u{30FF}",
        "IsBopomofo" => r"\u{3100}-\u{312F}",
        "IsHangulCompatibilityJamo" => r"\u{3130}-\u{318F}",
        "IsKanbun" => r"\u{3190}-\u{319F}",
        "IsBopomofoExtended" => r"\u{31A0}-\u{31BF}",
        "IsEnclosedCJKLettersandMonths" => r"\u{3200}-\u{32FF}",
        "IsCJKCompatibility" => r"\u{3300}-\u{33FF}",
        "IsCJKUnifiedIdeographsExtensionA" => r"\u{3400}-\u{4DBF}",
        "IsCJKUnifiedIdeographs" => r"\u{4E00}-\u{9FFF}",
        "IsYiSyllables" => r"\u{A000}-\u{A48F}",
        "IsYiRadicals" => r"\u{A490}-\u{A4CF}",
        "IsHangulSyllables" => r"\u{AC00}-\u{D7A3}",
        "IsPrivateUse" | "IsPrivateUseArea" => r"\u{E000}-\u{F8FF}",
        "IsCJKCompatibilityIdeographs" => r"\u{F900}-\u{FAFF}",
        "IsAlphabeticPresentationForms" => r"\u{FB00}-\u{FB4F}",
        "IsArabicPresentationForms-A" => r"\u{FB50}-\u{FDFF}",
        "IsCombiningHalfMarks" => r"\u{FE20}-\u{FE2F}",
        "IsCJKCompatibilityForms" => r"\u{FE30}-\u{FE4F}",
        "IsSmallFormVariants" => r"\u{FE50}-\u{FE6F}",
        "IsArabicPresentationForms-B" => r"\u{FE70}-\u{FEFE}",
        "IsSpecials" => r"\u{FEFF}-\u{FEFF}\u{FFF0}-\u{FFFD}",
        "IsHalfwidthandFullwidthForms" => r"\u{FF00}-\u{FFEF}",
        _ => return None,
    })
}

#[derive(Debug, Default, Clone, Copy)]
struct RegexGroupFrame {
    branch_sum: u64,
    max_branch: u64,
    last_atom: u64,
}

fn validate_constructs_and_quantifiers(
    pattern: &str,
    max_bound: u64,
) -> Result<(), XmlSchemaError> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut char_class_depth: usize = 0;
    let mut has_element = false;
    let mut prev_was_atom = false;
    let mut in_range = false;
    let mut expecting_closing_bracket = false;
    let mut group_stack: Vec<RegexGroupFrame> = vec![RegexGroupFrame::default()];
    let mut i = 0usize;

    while let Some(&c) = chars.get(i) {
        let in_char_class = char_class_depth > 0;

        if in_char_class && expecting_closing_bracket {
            if c != ']' {
                return Err(XmlSchemaError::new(
                    XmlSchemaErrorCode::SchemaCompileError,
                    "Invalid character class subtraction in XSD pattern.",
                ));
            }
            char_class_depth = char_class_depth.saturating_sub(1);
            if char_class_depth == 0 {
                expecting_closing_bracket = false;
                record_atom(&mut group_stack, 1, max_bound)?;
            }
            i = i.saturating_add(1);
            continue;
        }

        if c == '\\' {
            let Some(&next) = chars.get(i.saturating_add(1)) else {
                return Err(XmlSchemaError::new(
                    XmlSchemaErrorCode::SchemaCompileError,
                    "Trailing escape in XSD pattern.",
                ));
            };
            if !in_char_class && next.is_ascii_digit() && next != '0' {
                return Err(XmlSchemaError::new(
                    XmlSchemaErrorCode::SchemaCompileError,
                    "Backreferences are not supported in XSD patterns.",
                ));
            }
            let is_multi = matches!(
                next,
                'i' | 'I' | 'c' | 'C' | 's' | 'S' | 'd' | 'D' | 'w' | 'W' | 'p' | 'P'
            );
            if matches!(next, 'p' | 'P') {
                if chars.get(i.saturating_add(2)) != Some(&'{') {
                    return Err(XmlSchemaError::new(
                        XmlSchemaErrorCode::SchemaCompileError,
                        "Expected '{' after \\p or \\P in XSD pattern.",
                    ));
                }
                let mut end = i.saturating_add(3);
                while end < chars.len() && chars.get(end) != Some(&'}') {
                    end = end.saturating_add(1);
                }
                if end >= chars.len() {
                    return Err(XmlSchemaError::new(
                        XmlSchemaErrorCode::SchemaCompileError,
                        "Unterminated Unicode property escape in XSD pattern.",
                    ));
                }
                i = end.saturating_add(1);
            } else {
                i = i.saturating_add(2);
            }

            if in_char_class {
                has_element = true;
                if in_range {
                    in_range = false;
                    prev_was_atom = false;
                } else {
                    prev_was_atom = !is_multi;
                }
            } else {
                record_atom(&mut group_stack, 1, max_bound)?;
            }
            continue;
        }

        if in_char_class {
            if c == '[' {
                return Err(XmlSchemaError::new(
                    XmlSchemaErrorCode::SchemaCompileError,
                    "Unescaped '[' inside character class in XSD pattern.",
                ));
            }
            if c == ']' {
                if !has_element || in_range {
                    return Err(XmlSchemaError::new(
                        XmlSchemaErrorCode::SchemaCompileError,
                        "Invalid empty or incomplete character class in XSD pattern.",
                    ));
                }
                char_class_depth = char_class_depth.saturating_sub(1);
                if char_class_depth > 0 {
                    expecting_closing_bracket = true;
                } else {
                    has_element = false;
                    prev_was_atom = false;
                    in_range = false;
                    record_atom(&mut group_stack, 1, max_bound)?;
                }
                i = i.saturating_add(1);
                continue;
            }
            if c == '-' && !in_range {
                if has_element && chars.get(i.saturating_add(1)) == Some(&'[') {
                    char_class_depth = char_class_depth.saturating_add(1);
                    has_element = false;
                    prev_was_atom = false;
                    in_range = false;
                    i = i.saturating_add(2);
                    if chars.get(i) == Some(&'^') {
                        i = i.saturating_add(1);
                    }
                    continue;
                }
                if prev_was_atom && chars.get(i.saturating_add(1)).is_some_and(|&n| n != ']') {
                    in_range = true;
                    prev_was_atom = false;
                    i = i.saturating_add(1);
                    continue;
                }
                has_element = true;
                prev_was_atom = true;
                i = i.saturating_add(1);
                continue;
            }
            has_element = true;
            if in_range {
                in_range = false;
                prev_was_atom = false;
            } else {
                prev_was_atom = true;
            }
            i = i.saturating_add(1);
            continue;
        }

        if c == '[' {
            char_class_depth = 1;
            has_element = false;
            prev_was_atom = false;
            in_range = false;
            expecting_closing_bracket = false;
            i = i.saturating_add(1);
            if chars.get(i) == Some(&'^') {
                i = i.saturating_add(1);
            }
            continue;
        }

        if c == '(' {
            if chars.get(i.saturating_add(1)) == Some(&'?') {
                return Err(XmlSchemaError::new(
                    XmlSchemaErrorCode::SchemaCompileError,
                    "Unsupported '(?' group construct in XSD pattern.",
                ));
            }
            group_stack.push(RegexGroupFrame::default());
            i = i.saturating_add(1);
            continue;
        }

        if c == ')' {
            if group_stack.len() <= 1 {
                return Err(XmlSchemaError::new(
                    XmlSchemaErrorCode::SchemaCompileError,
                    "Unbalanced ')' in XSD pattern.",
                ));
            }
            let closed = group_stack.pop().unwrap_or_default();
            let group_cost = closed.max_branch.max(closed.branch_sum).max(1);
            record_atom(&mut group_stack, group_cost, max_bound)?;
            i = i.saturating_add(1);
            continue;
        }

        if c == '|' {
            if let Some(current) = group_stack.last_mut() {
                if current.branch_sum > current.max_branch {
                    current.max_branch = current.branch_sum;
                }
                current.branch_sum = 0;
                current.last_atom = 0;
            }
            i = i.saturating_add(1);
            continue;
        }

        if matches!(c, '?' | '*' | '+') {
            i = i.saturating_add(1);
            continue;
        }

        if c == '{' {
            let mut pos = i.saturating_add(1);
            if let Some(min_bound) = parse_quantifier_bound(&chars, &mut pos, max_bound) {
                let mut exceeded = min_bound > max_bound;
                let mut effective_bound = min_bound;
                if chars.get(pos) == Some(&',') {
                    pos = pos.saturating_add(1);
                    if chars.get(pos).is_some_and(|&ch| ch != '}') {
                        let Some(max_b) = parse_quantifier_bound(&chars, &mut pos, max_bound)
                        else {
                            return Err(XmlSchemaError::new(
                                XmlSchemaErrorCode::SchemaCompileError,
                                "Malformed quantifier range in XSD pattern.",
                            ));
                        };
                        if max_b < min_bound {
                            return Err(XmlSchemaError::new(
                                XmlSchemaErrorCode::SchemaCompileError,
                                "XSD pattern quantifier min exceeds max.",
                            ));
                        }
                        if max_b > max_bound {
                            exceeded = true;
                        }
                        if max_b > effective_bound {
                            effective_bound = max_b;
                        }
                    }
                }
                if chars.get(pos) == Some(&'}') {
                    if exceeded {
                        return Err(XmlSchemaError::new(
                            XmlSchemaErrorCode::LimitExceeded,
                            "XSD pattern quantifier exceeds max_quantifier_bound.",
                        ));
                    }
                    apply_quantifier(&mut group_stack, effective_bound.max(1), max_bound)?;
                    i = pos.saturating_add(1);
                    continue;
                }
            }
        }

        record_atom(&mut group_stack, 1, max_bound)?;
        i = i.saturating_add(1);
    }

    if char_class_depth != 0 || group_stack.len() != 1 {
        return Err(XmlSchemaError::new(
            XmlSchemaErrorCode::SchemaCompileError,
            "Unterminated character class or group in XSD pattern.",
        ));
    }
    Ok(())
}

fn record_atom(
    group_stack: &mut [RegexGroupFrame],
    atom_cost: u64,
    max_bound: u64,
) -> Result<(), XmlSchemaError> {
    if let Some(frame) = group_stack.last_mut() {
        frame.last_atom = atom_cost;
        frame.branch_sum = frame.branch_sum.saturating_add(atom_cost);
        if frame.branch_sum > max_bound {
            return Err(XmlSchemaError::new(
                XmlSchemaErrorCode::LimitExceeded,
                "XSD pattern effective repetition count exceeds max_quantifier_bound.",
            ));
        }
    }
    Ok(())
}

fn apply_quantifier(
    group_stack: &mut [RegexGroupFrame],
    bound: u64,
    max_bound: u64,
) -> Result<(), XmlSchemaError> {
    if let Some(frame) = group_stack.last_mut() {
        let prev_atom = frame.last_atom.max(1);
        let multiplied = prev_atom.saturating_mul(bound);
        let base_without_prev = frame.branch_sum.saturating_sub(frame.last_atom);
        let new_branch_sum = base_without_prev.saturating_add(multiplied);
        if multiplied > max_bound || new_branch_sum > max_bound {
            return Err(XmlSchemaError::new(
                XmlSchemaErrorCode::LimitExceeded,
                "XSD pattern nested quantifier repetition count exceeds max_quantifier_bound.",
            ));
        }
        frame.last_atom = multiplied;
        frame.branch_sum = new_branch_sum;
    }
    Ok(())
}

fn parse_quantifier_bound(chars: &[char], pos: &mut usize, max_bound: u64) -> Option<u64> {
    let start = *pos;
    let mut val = 0u64;
    let cap = max_bound.saturating_add(1);
    while let Some(&c) = chars.get(*pos) {
        if !c.is_ascii_digit() {
            break;
        }
        let digit = u64::from((c as u8).saturating_sub(b'0'));
        if val < cap {
            val = val.saturating_mul(10).saturating_add(digit);
        }
        *pos = pos.saturating_add(1);
    }
    (*pos > start).then_some(val)
}
