//! Strict Akoma Ntoso 1.0/3.0 FRBR URI parser and validator (zero network resolution).

use std::fmt;

/// OASIS LegalDocML Akoma Ntoso 3.0 XML namespace URI.
pub const AKOMA_NTOSO_NS: &str = "http://docs.oasis-open.org/legaldocml/ns/akn/3.0";

/// Root element local name.
pub const AKOMA_NTOSO_ROOT: &str = "akomaNtoso";

/// FRBR bibliographic abstraction level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrbrLevel {
    /// FRBR Work level (`/akn/{country}/{docType}/.../{date}/{number}`).
    Work,
    /// FRBR Expression level (adds `/{lang}@{version}`).
    Expression,
    /// FRBR Manifestation level (adds `.{format}`).
    Manifestation,
}

/// Parsed and validated Akoma Ntoso FRBR URI (zero network or filesystem I/O).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FrbrUri {
    /// Jurisdiction / ISO country segment.
    pub country: String,
    /// Document type segment (e.g. `act`, `bill`, `judgment`).
    pub doc_type: String,
    /// Optional document subtype segment.
    pub subtype: Option<String>,
    /// Optional issuing actor segment.
    pub actor: Option<String>,
    /// Work creation year or date (`YYYY` or `YYYY-MM-DD`).
    pub date: String,
    /// Document number or `nn`.
    pub number: String,
    /// 3-letter lowercase ISO 639-2 language code (Expression/Manifestation).
    pub language: Option<String>,
    /// Optional expression version token after `@`.
    pub version: Option<String>,
    /// Optional manifestation format extension (without leading dot).
    pub format: Option<String>,
    /// Optional fragment selector after `~`.
    pub fragment: Option<String>,
    /// FRBR level.
    pub level: FrbrLevel,
}

impl FrbrUri {
    /// Parses a strict Akoma Ntoso FRBR URI, refusing URLs, `..`, backslashes, and controls.
    pub fn parse(input: &str) -> Result<Self, String> {
        if input.is_empty() {
            return Err("FRBR URI cannot be empty.".to_owned());
        }
        if input
            .chars()
            .any(|c| (c as u32) < 0x20 || c == '\x7F' || c == '\\' || c.is_whitespace())
        {
            return Err(
                "FRBR URI contains prohibited whitespace or control characters.".to_owned(),
            );
        }
        if !input.starts_with("/akn/") || input.contains("://") || input.contains("..") {
            return Err("FRBR URI must start with /akn/ without scheme or '..'.".to_owned());
        }

        let (base, fragment) = match input.split_once('~') {
            Some((b, f)) => {
                if !is_valid_fragment(f) {
                    return Err("FRBR URI fragment selector is invalid.".to_owned());
                }
                (b, Some(f.to_owned()))
            }
            None => (input, None),
        };

        let parts: Vec<&str> = base.split('/').collect();
        if !(6..=9).contains(&parts.len()) {
            return Err("FRBR URI segment count must be between 6 and 9.".to_owned());
        }
        let country = parts.get(2).copied().unwrap_or("");
        let doc_type = parts.get(3).copied().unwrap_or("");
        if !is_slug(country) || !is_slug(doc_type) {
            return Err("FRBR country or docType segment is invalid.".to_owned());
        }

        let mut tail_end = parts.len().saturating_sub(1);
        let tail = parts.get(tail_end).copied().unwrap_or("");
        let mut language = None;
        let mut version = None;
        let mut format = None;
        let mut level = FrbrLevel::Work;

        if let Some((lang_part, after_at)) = tail.split_once('@') {
            if lang_part.len() != 3
                || !lang_part.bytes().all(|b| b.is_ascii_lowercase())
                || after_at.contains('@')
            {
                return Err("FRBR expression language/version segment is invalid.".to_owned());
            }
            tail_end = tail_end.saturating_sub(1);
            language = Some(lang_part.to_owned());
            if let Some((v_part, fmt_part)) = after_at.rsplit_once('.') {
                if !is_format_ext(fmt_part) {
                    return Err("FRBR manifestation format extension is invalid.".to_owned());
                }
                format = Some(fmt_part.to_owned());
                if !v_part.is_empty() {
                    if !is_version_token(v_part) {
                        return Err("FRBR expression version token is invalid.".to_owned());
                    }
                    version = Some(v_part.to_owned());
                }
                level = FrbrLevel::Manifestation;
            } else {
                if !after_at.is_empty() {
                    if !is_version_token(after_at) {
                        return Err("FRBR expression version token is invalid.".to_owned());
                    }
                    version = Some(after_at.to_owned());
                }
                level = FrbrLevel::Expression;
            }
        }

        let remaining = tail_end.saturating_sub(3);
        if !(2..=4).contains(&remaining) {
            return Err("FRBR work segment count must be between 2 and 4.".to_owned());
        }
        let number = parts.get(tail_end).copied().unwrap_or("");
        let date = parts.get(tail_end.saturating_sub(1)).copied().unwrap_or("");
        if !is_date_or_year(date) || !is_slug(number) {
            return Err("FRBR work date or number segment is invalid.".to_owned());
        }
        let subtype = if remaining >= 3 {
            let s = parts.get(4).copied().unwrap_or("");
            if !is_slug(s) {
                return Err("FRBR subtype segment is invalid.".to_owned());
            }
            Some(s.to_owned())
        } else {
            None
        };
        let actor = if remaining == 4 {
            let a = parts.get(5).copied().unwrap_or("");
            if !is_slug(a) {
                return Err("FRBR actor segment is invalid.".to_owned());
            }
            Some(a.to_owned())
        } else {
            None
        };

        Ok(Self {
            country: country.to_owned(),
            doc_type: doc_type.to_owned(),
            subtype,
            actor,
            date: date.to_owned(),
            number: number.to_owned(),
            language,
            version,
            format,
            fragment,
            level,
        })
    }

    /// Returns the canonical FRBR Work-level URI corresponding to this identifier.
    #[must_use]
    pub fn to_work_uri(&self) -> Self {
        Self {
            country: self.country.clone(),
            doc_type: self.doc_type.clone(),
            subtype: self.subtype.clone(),
            actor: self.actor.clone(),
            date: self.date.clone(),
            number: self.number.clone(),
            language: None,
            version: None,
            format: None,
            fragment: None,
            level: FrbrLevel::Work,
        }
    }

    /// Formats this FRBR URI canonically.
    #[must_use]
    pub fn format_uri(&self) -> String {
        let mut s = format!("/akn/{}/{}", self.country, self.doc_type);
        if let Some(st) = &self.subtype {
            s.push('/');
            s.push_str(st);
        }
        if let Some(a) = &self.actor {
            s.push('/');
            s.push_str(a);
        }
        s.push('/');
        s.push_str(&self.date);
        s.push('/');
        s.push_str(&self.number);
        if let Some(lang) = &self.language {
            s.push('/');
            s.push_str(lang);
            s.push('@');
            if let Some(v) = &self.version {
                s.push_str(v);
            }
            if let Some(fmt) = &self.format {
                s.push('.');
                s.push_str(fmt);
            }
        }
        if let Some(frag) = &self.fragment {
            s.push('~');
            s.push_str(frag);
        }
        s
    }
}

impl fmt::Display for FrbrUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_uri())
    }
}

fn is_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn is_date_or_year(s: &str) -> bool {
    if s.len() == 4 {
        return s.bytes().all(|b| b.is_ascii_digit()) && s != "0000";
    }
    if s.len() == 10 {
        return is_iso_date(s);
    }
    false
}

pub(crate) fn is_iso_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') {
        return false;
    }
    let parse_num = |start: usize, len: usize| -> Option<u32> {
        let sl = b.get(start..start.saturating_add(len))?;
        let mut acc = 0u32;
        for &c in sl {
            if !c.is_ascii_digit() {
                return None;
            }
            acc = acc
                .checked_mul(10)?
                .checked_add(u32::from(c.saturating_sub(b'0')))?;
        }
        Some(acc)
    };
    let (Some(y), Some(m), Some(d)) = (parse_num(0, 4), parse_num(5, 2), parse_num(8, 2)) else {
        return false;
    };
    if !(1..=9999).contains(&y) || !(1..=12).contains(&m) {
        return false;
    }
    let leap = (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);
    let max_d = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=max_d).contains(&d)
}

fn is_version_token(s: &str) -> bool {
    if s.is_empty() || s.len() > 64 || s == "0000" {
        return false;
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return false;
    }
    if s.len() == 10 && s.as_bytes().get(4) == Some(&b'-') && s.as_bytes().get(7) == Some(&b'-') {
        return is_iso_date(s);
    }
    true
}

fn is_format_ext(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 16
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

fn is_valid_fragment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}
