//! S1000D Issues 4.1–6.0 DMC, PMC, and ICN identifier parsers (including 3-digit and 5-digit
//! issue numbers, learn/event codes, CAGE-based and SNS-based ICNs).

use corexml_dom::XmlElementView;

use crate::error::{S1000DError, S1000DFailureKind};

const MAX_IDENTIFIER_LEN: usize = 128;

/// S1000D specification issue classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum S1000DIssue {
    /// Unknown or unspecified issue.
    Unknown,
    /// S1000D Issue 4.1.
    Issue41,
    /// S1000D Issue 4.2.
    Issue42,
    /// S1000D Issue 5.0 (supports 5-digit issue numbers).
    Issue50,
    /// S1000D Issue 6.0 (supports 5-digit issue numbers).
    Issue60,
}

/// Parsed S1000D Data Module Code (`DMC`), Issues 4.1–6.0.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DmcCode {
    /// Model identification code.
    pub model_ident_code: String,
    /// System difference code.
    pub system_diff_code: String,
    /// System code.
    pub system_code: String,
    /// Sub-system code (1 char).
    pub sub_system_code: String,
    /// Sub-sub-system code (1 char).
    pub sub_sub_system_code: String,
    /// Assembly code (2 or 4 chars).
    pub assy_code: String,
    /// Disassembly code (2 digits).
    pub disassy_code: String,
    /// Disassembly code variant (1–3 chars).
    pub disassy_code_variant: String,
    /// Information code (3 chars).
    pub info_code: String,
    /// Information code variant (1 char).
    pub info_code_variant: String,
    /// Item location code (`A`–`D`).
    pub item_location_code: String,
    /// Optional learn code (3 chars).
    pub learn_code: Option<String>,
    /// Optional learn event code (`A`–`Z`).
    pub learn_event_code: Option<String>,
    /// Optional issue number (3 digits for 4.x, 5 digits for 5.0/6.0).
    pub issue_number: Option<String>,
    /// Optional in-work number (2 digits).
    pub in_work: Option<String>,
    /// Optional ISO 639 language code.
    pub language_iso_code: Option<String>,
    /// Optional ISO 3166 country code.
    pub country_iso_code: Option<String>,
}

impl DmcCode {
    /// Returns `true` when using a 5-digit Issue 5.0/6.0 issue number.
    #[must_use]
    pub fn has_extended_issue_number(&self) -> bool {
        self.issue_number.as_deref().is_some_and(|i| i.len() == 5)
    }

    /// Returns the minimum S1000D issue implied by this identifier form.
    #[must_use]
    pub fn inferred_minimum_issue(&self) -> S1000DIssue {
        if self.has_extended_issue_number() {
            S1000DIssue::Issue50
        } else {
            S1000DIssue::Issue41
        }
    }

    /// Formats the canonical base DMC without issue/inWork/language suffixes.
    #[must_use]
    pub fn to_canonical_base_code(&self) -> String {
        let mut s = format!(
            "DMC-{}-{}-{}-{}{}-{}-{}{}-{}{}-{}",
            self.model_ident_code,
            self.system_diff_code,
            self.system_code,
            self.sub_system_code,
            self.sub_sub_system_code,
            self.assy_code,
            self.disassy_code,
            self.disassy_code_variant,
            self.info_code,
            self.info_code_variant,
            self.item_location_code,
        );
        if let (Some(lc), Some(lec)) = (&self.learn_code, &self.learn_event_code) {
            s.push('-');
            s.push_str(lc);
            s.push_str(lec);
        }
        s
    }

    /// Formats the canonical DMC including optional issue and language suffixes.
    #[must_use]
    pub fn to_canonical_code(&self) -> String {
        let mut s = self.to_canonical_base_code();
        if let (Some(iss), Some(iw)) = (&self.issue_number, &self.in_work) {
            s.push('_');
            s.push_str(iss);
            s.push('-');
            s.push_str(iw);
        }
        if let (Some(lang), Some(country)) = (&self.language_iso_code, &self.country_iso_code) {
            s.push('_');
            s.push_str(lang);
            s.push('-');
            s.push_str(country);
        }
        s
    }
}

/// Parsed S1000D Publication Module Code (`PMC`), Issues 4.1–6.0.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PmcCode {
    /// Model identification code.
    pub model_ident_code: String,
    /// PM issuer code.
    pub pm_issuer: String,
    /// PM number (5 digits).
    pub pm_number: String,
    /// PM volume (2 digits).
    pub pm_volume: String,
    /// Optional issue number (3 or 5 digits).
    pub issue_number: Option<String>,
    /// Optional in-work number (2 digits).
    pub in_work: Option<String>,
    /// Optional ISO language code.
    pub language_iso_code: Option<String>,
    /// Optional ISO country code.
    pub country_iso_code: Option<String>,
}

impl PmcCode {
    /// Returns `true` when using a 5-digit Issue 5.0/6.0 issue number.
    #[must_use]
    pub fn has_extended_issue_number(&self) -> bool {
        self.issue_number.as_deref().is_some_and(|i| i.len() == 5)
    }

    /// Returns the minimum S1000D issue implied by this identifier form.
    #[must_use]
    pub fn inferred_minimum_issue(&self) -> S1000DIssue {
        if self.has_extended_issue_number() {
            S1000DIssue::Issue50
        } else {
            S1000DIssue::Issue41
        }
    }

    /// Formats the canonical base PMC without suffixes.
    #[must_use]
    pub fn to_canonical_base_code(&self) -> String {
        format!(
            "PMC-{}-{}-{}-{}",
            self.model_ident_code, self.pm_issuer, self.pm_number, self.pm_volume
        )
    }

    /// Formats the canonical PMC including optional issue and language suffixes.
    #[must_use]
    pub fn to_canonical_code(&self) -> String {
        let mut s = self.to_canonical_base_code();
        if let (Some(iss), Some(iw)) = (&self.issue_number, &self.in_work) {
            s.push('_');
            s.push_str(iss);
            s.push('-');
            s.push_str(iw);
        }
        if let (Some(lang), Some(country)) = (&self.language_iso_code, &self.country_iso_code) {
            s.push('_');
            s.push_str(lang);
            s.push('-');
            s.push_str(country);
        }
        s
    }
}

/// Parsed S1000D Information Control Number (`ICN`), Issues 4.1–6.0.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IcnCode {
    /// `true` for CAGE-based ICNs, `false` for SNS-based ICNs.
    pub is_cage_based: bool,
    /// Optional model ident code (SNS-based).
    pub model_ident_code: Option<String>,
    /// Optional system diff code (SNS-based).
    pub system_diff_code: Option<String>,
    /// Optional SNS code (SNS-based).
    pub sns_code: Option<String>,
    /// Optional originator code.
    pub orig_code: Option<String>,
    /// CAGE code.
    pub cage_code: String,
    /// Unique identifier.
    pub unique_identifier: String,
    /// Optional variant code.
    pub variant_code: Option<String>,
    /// Issue number (3 or 5 digits).
    pub issue_number: String,
    /// Security classification (2 digits).
    pub security_classification: String,
    /// Optional graphic file extension (e.g., `SVG`, `CGM`, `PNG`).
    pub file_extension: Option<String>,
}

impl IcnCode {
    /// Returns `true` when using a 5-digit Issue 5.0/6.0 issue number.
    #[must_use]
    pub fn has_extended_issue_number(&self) -> bool {
        self.issue_number.len() == 5
    }

    /// Returns the minimum S1000D issue implied by this identifier form.
    #[must_use]
    pub fn inferred_minimum_issue(&self) -> S1000DIssue {
        if self.has_extended_issue_number() {
            S1000DIssue::Issue50
        } else {
            S1000DIssue::Issue41
        }
    }

    /// Formats the canonical base ICN without file extension.
    #[must_use]
    pub fn to_canonical_base_code(&self) -> String {
        if self.is_cage_based {
            if let (Some(orig), Some(var)) = (&self.orig_code, &self.variant_code) {
                format!(
                    "ICN-{}-{}-{}-{}-{}-{}",
                    self.cage_code,
                    orig,
                    self.unique_identifier,
                    var,
                    self.issue_number,
                    self.security_classification
                )
            } else {
                format!(
                    "ICN-{}-{}-{}-{}",
                    self.cage_code,
                    self.unique_identifier,
                    self.issue_number,
                    self.security_classification
                )
            }
        } else {
            format!(
                "ICN-{}-{}-{}-{}-{}-{}-{}-{}-{}",
                self.model_ident_code.as_deref().unwrap_or(""),
                self.system_diff_code.as_deref().unwrap_or(""),
                self.sns_code.as_deref().unwrap_or(""),
                self.orig_code.as_deref().unwrap_or(""),
                self.cage_code,
                self.unique_identifier,
                self.variant_code.as_deref().unwrap_or(""),
                self.issue_number,
                self.security_classification
            )
        }
    }

    /// Formats the canonical ICN including optional file extension.
    #[must_use]
    pub fn to_canonical_code(&self) -> String {
        match &self.file_extension {
            Some(ext) => format!("{}.{ext}", self.to_canonical_base_code()),
            None => self.to_canonical_base_code(),
        }
    }
}

/// Parser for S1000D Data Module Codes (`DMC`).
#[derive(Debug, Clone, Copy, Default)]
pub struct DmcParser;

impl DmcParser {
    /// Parses a DMC string or filename, returning [`S1000DError`] on invalid syntax.
    pub fn parse(value: &str, allow_file_extension: bool) -> Result<DmcCode, S1000DError> {
        Self::try_parse(value, allow_file_extension).ok_or_else(|| {
            S1000DError::new(
                S1000DFailureKind::InvalidIdentifier,
                "S1000D_INVALID_DMC",
                "Invalid S1000D Data Module Code syntax.",
            )
        })
    }

    /// Attempts to parse a DMC string or filename.
    #[must_use]
    pub fn try_parse(value: &str, allow_file_extension: bool) -> Option<DmcCode> {
        if value.is_empty() || value.len() > MAX_IDENTIFIER_LEN {
            return None;
        }
        let raw = strip_xml_ext(value, allow_file_extension);
        if raw.len() < 20 || has_forbidden_chars(raw) || !raw.starts_with("DMC-") {
            return None;
        }
        let (main_part, suffix_part) = match raw.split_once('_') {
            Some((m, s)) => (m, s),
            None => (raw, ""),
        };
        let toks: Vec<&str> = main_part.split('-').collect();
        if toks.len() != 9 && toks.len() != 10 {
            return None;
        }
        let mic = *toks.get(1)?;
        let sdc = *toks.get(2)?;
        let sc = *toks.get(3)?;
        let sub = *toks.get(4)?;
        let assy = *toks.get(5)?;
        let disassy = *toks.get(6)?;
        let info = *toks.get(7)?;
        let ilc = *toks.get(8)?;

        if !is_upper_alnum(mic, 2, 14)
            || !is_upper_alnum(sdc, 1, 4)
            || !is_upper_alnum(sc, 2, 3)
            || !is_upper_alnum(sub, 2, 2)
            || (assy.len() != 2 && assy.len() != 4)
            || !is_upper_alnum(assy, 2, 4)
            || !(3..=5).contains(&disassy.len())
            || !is_digits(disassy.get(..2)?, 2, 2)
            || !is_upper_alnum(disassy.get(2..)?, 1, 3)
            || !is_upper_alnum(info, 4, 4)
            || ilc.len() != 1
            || !matches!(ilc.as_bytes().first(), Some(b'A'..=b'D'))
        {
            return None;
        }

        let (learn_code, learn_event_code) = if let Some(&learn) = toks.get(9) {
            if learn.len() != 4
                || !is_upper_alnum(learn.get(..3)?, 3, 3)
                || !matches!(learn.as_bytes().get(3), Some(b'A'..=b'Z'))
            {
                return None;
            }
            (
                Some(learn.get(..3)?.to_owned()),
                Some(learn.get(3..)?.to_owned()),
            )
        } else {
            (None, None)
        };

        let (issue_number, in_work, language_iso_code, country_iso_code) =
            parse_suffixes(suffix_part)?;

        Some(DmcCode {
            model_ident_code: mic.to_owned(),
            system_diff_code: sdc.to_owned(),
            system_code: sc.to_owned(),
            sub_system_code: sub.get(..1)?.to_owned(),
            sub_sub_system_code: sub.get(1..)?.to_owned(),
            assy_code: assy.to_owned(),
            disassy_code: disassy.get(..2)?.to_owned(),
            disassy_code_variant: disassy.get(2..)?.to_owned(),
            info_code: info.get(..3)?.to_owned(),
            info_code_variant: info.get(3..)?.to_owned(),
            item_location_code: ilc.to_owned(),
            learn_code,
            learn_event_code,
            issue_number,
            in_work,
            language_iso_code,
            country_iso_code,
        })
    }

    /// Parses a `<dmCode>` XML element (with optional sibling `<issueInfo>` and `<language>`).
    pub fn parse_element(
        dm_code_el: XmlElementView<'_>,
        issue_info_el: Option<XmlElementView<'_>>,
        language_el: Option<XmlElementView<'_>>,
    ) -> Result<DmcCode, S1000DError> {
        if dm_code_el.local_name() != "dmCode" {
            return Err(S1000DError::new(
                S1000DFailureKind::InvalidIdentifier,
                "S1000D_INVALID_DMC_ELEMENT",
                "Expected a dmCode element.",
            ));
        }
        let a = |n: &str| dm_code_el.attribute(n, "").unwrap_or("");
        let mut assembled = format!(
            "DMC-{}-{}-{}-{}{}-{}-{}{}-{}{}-{}",
            a("modelIdentCode"),
            a("systemDiffCode"),
            a("systemCode"),
            a("subSystemCode"),
            a("subSubSystemCode"),
            a("assyCode"),
            a("disassyCode"),
            a("disassyCodeVariant"),
            a("infoCode"),
            a("infoCodeVariant"),
            a("itemLocationCode")
        );
        let learn = dm_code_el.attribute("learnCode", "");
        let learn_event = dm_code_el.attribute("learnEventCode", "");
        if learn.is_some_and(|s| !s.is_empty()) || learn_event.is_some_and(|s| !s.is_empty()) {
            assembled.push('-');
            assembled.push_str(learn.unwrap_or(""));
            assembled.push_str(learn_event.unwrap_or(""));
        }
        if let Some(iss_el) = issue_info_el {
            let iss = iss_el.attribute("issueNumber", "");
            let iw = iss_el.attribute("inWork", "");
            if iss.is_some() || iw.is_some() {
                assembled.push('_');
                assembled.push_str(iss.unwrap_or(""));
                assembled.push('-');
                assembled.push_str(iw.unwrap_or(""));
            }
        }
        if let Some(lang_el) = language_el {
            let l = lang_el.attribute("languageIsoCode", "");
            let c = lang_el.attribute("countryIsoCode", "");
            if l.is_some() || c.is_some() {
                assembled.push('_');
                assembled.push_str(l.unwrap_or(""));
                assembled.push('-');
                assembled.push_str(c.unwrap_or(""));
            }
        }
        Self::parse(&assembled, false)
    }
}

/// Parser for S1000D Publication Module Codes (`PMC`).
#[derive(Debug, Clone, Copy, Default)]
pub struct PmcParser;

impl PmcParser {
    /// Parses a PMC string or filename.
    pub fn parse(value: &str, allow_file_extension: bool) -> Result<PmcCode, S1000DError> {
        Self::try_parse(value, allow_file_extension).ok_or_else(|| {
            S1000DError::new(
                S1000DFailureKind::InvalidIdentifier,
                "S1000D_INVALID_PMC",
                "Invalid S1000D Publication Module Code syntax.",
            )
        })
    }

    /// Attempts to parse a PMC string or filename.
    #[must_use]
    pub fn try_parse(value: &str, allow_file_extension: bool) -> Option<PmcCode> {
        if value.is_empty() || value.len() > MAX_IDENTIFIER_LEN {
            return None;
        }
        let raw = strip_xml_ext(value, allow_file_extension);
        if raw.len() < 16 || has_forbidden_chars(raw) || !raw.starts_with("PMC-") {
            return None;
        }
        let (main_part, suffix_part) = match raw.split_once('_') {
            Some((m, s)) => (m, s),
            None => (raw, ""),
        };
        let toks: Vec<&str> = main_part.split('-').collect();
        if toks.len() != 5 {
            return None;
        }
        let mic = *toks.get(1)?;
        let issuer = *toks.get(2)?;
        let num = *toks.get(3)?;
        let vol = *toks.get(4)?;
        if !is_upper_alnum(mic, 2, 14)
            || !is_upper_alnum(issuer, 5, 5)
            || !is_upper_alnum(num, 5, 5)
            || !is_digits(vol, 2, 2)
        {
            return None;
        }
        let (issue_number, in_work, language_iso_code, country_iso_code) =
            parse_suffixes(suffix_part)?;
        Some(PmcCode {
            model_ident_code: mic.to_owned(),
            pm_issuer: issuer.to_owned(),
            pm_number: num.to_owned(),
            pm_volume: vol.to_owned(),
            issue_number,
            in_work,
            language_iso_code,
            country_iso_code,
        })
    }

    /// Parses a `<pmCode>` XML element (with optional sibling `<issueInfo>` and `<language>`).
    pub fn parse_element(
        pm_code_el: XmlElementView<'_>,
        issue_info_el: Option<XmlElementView<'_>>,
        language_el: Option<XmlElementView<'_>>,
    ) -> Result<PmcCode, S1000DError> {
        if pm_code_el.local_name() != "pmCode" {
            return Err(S1000DError::new(
                S1000DFailureKind::InvalidIdentifier,
                "S1000D_INVALID_PMC_ELEMENT",
                "Expected a pmCode element.",
            ));
        }
        let a = |n: &str| pm_code_el.attribute(n, "").unwrap_or("");
        let mut assembled = format!(
            "PMC-{}-{}-{}-{}",
            a("modelIdentCode"),
            a("pmIssuer"),
            a("pmNumber"),
            a("pmVolume")
        );
        if let Some(iss_el) = issue_info_el {
            let iss = iss_el.attribute("issueNumber", "");
            let iw = iss_el.attribute("inWork", "");
            if iss.is_some() || iw.is_some() {
                assembled.push('_');
                assembled.push_str(iss.unwrap_or(""));
                assembled.push('-');
                assembled.push_str(iw.unwrap_or(""));
            }
        }
        if let Some(lang_el) = language_el {
            let l = lang_el.attribute("languageIsoCode", "");
            let c = lang_el.attribute("countryIsoCode", "");
            if l.is_some() || c.is_some() {
                assembled.push('_');
                assembled.push_str(l.unwrap_or(""));
                assembled.push('-');
                assembled.push_str(c.unwrap_or(""));
            }
        }
        Self::parse(&assembled, false)
    }
}

/// Parser for S1000D Information Control Numbers (`ICN`).
#[derive(Debug, Clone, Copy, Default)]
pub struct IcnParser;

impl IcnParser {
    /// Parses an ICN string or filename.
    pub fn parse(value: &str, allow_file_extension: bool) -> Result<IcnCode, S1000DError> {
        Self::try_parse(value, allow_file_extension).ok_or_else(|| {
            S1000DError::new(
                S1000DFailureKind::InvalidIdentifier,
                "S1000D_INVALID_ICN",
                "Invalid S1000D Information Control Number syntax.",
            )
        })
    }

    /// Attempts to parse a CAGE-based or SNS-based ICN string or filename.
    #[must_use]
    pub fn try_parse(value: &str, allow_file_extension: bool) -> Option<IcnCode> {
        if value.is_empty() || value.len() > MAX_IDENTIFIER_LEN {
            return None;
        }
        if has_forbidden_chars(value) || !value.starts_with("ICN-") {
            return None;
        }
        let (base, ext) = if let Some((b, e)) = value.rsplit_once('.') {
            if !allow_file_extension {
                return None;
            }
            if !is_alnum_ext(e, 1, 8) {
                return None;
            }
            (b, Some(e.to_ascii_uppercase()))
        } else {
            (value, None)
        };
        let toks: Vec<&str> = base.split('-').collect();
        match toks.len() {
            // ICN-<CAGE>-<UID>-<ISSUE>-<SEC>
            5 => {
                let cage = *toks.get(1)?;
                let uid = *toks.get(2)?;
                let iss = *toks.get(3)?;
                let sec = *toks.get(4)?;
                if !is_upper_alnum(cage, 5, 5)
                    || !is_upper_alnum(uid, 1, 20)
                    || !is_issue_number(iss)
                    || !is_valid_security_code(sec)
                {
                    return None;
                }
                Some(IcnCode {
                    is_cage_based: true,
                    model_ident_code: None,
                    system_diff_code: None,
                    sns_code: None,
                    orig_code: None,
                    cage_code: cage.to_owned(),
                    unique_identifier: uid.to_owned(),
                    variant_code: None,
                    issue_number: iss.to_owned(),
                    security_classification: sec.to_owned(),
                    file_extension: ext,
                })
            }
            // ICN-<CAGE>-<ORIG>-<UID>-<VAR>-<ISSUE>-<SEC>
            7 => {
                let cage = *toks.get(1)?;
                let orig = *toks.get(2)?;
                let uid = *toks.get(3)?;
                let var = *toks.get(4)?;
                let iss = *toks.get(5)?;
                let sec = *toks.get(6)?;
                if !is_upper_alnum(cage, 5, 5)
                    || !is_upper_alnum(orig, 1, 4)
                    || !is_upper_alnum(uid, 1, 20)
                    || !is_upper_alnum(var, 1, 4)
                    || !is_issue_number(iss)
                    || !is_valid_security_code(sec)
                {
                    return None;
                }
                Some(IcnCode {
                    is_cage_based: true,
                    model_ident_code: None,
                    system_diff_code: None,
                    sns_code: None,
                    orig_code: Some(orig.to_owned()),
                    cage_code: cage.to_owned(),
                    unique_identifier: uid.to_owned(),
                    variant_code: Some(var.to_owned()),
                    issue_number: iss.to_owned(),
                    security_classification: sec.to_owned(),
                    file_extension: ext,
                })
            }
            // ICN-<MIC>-<SDC>-<SNS>-<ORIG>-<CAGE>-<UID>-<VAR>-<ISSUE>-<SEC>
            10 => {
                let mic = *toks.get(1)?;
                let sdc = *toks.get(2)?;
                let sns = *toks.get(3)?;
                let orig = *toks.get(4)?;
                let cage = *toks.get(5)?;
                let uid = *toks.get(6)?;
                let var = *toks.get(7)?;
                let iss = *toks.get(8)?;
                let sec = *toks.get(9)?;
                if !is_upper_alnum(mic, 2, 14)
                    || !is_upper_alnum(sdc, 1, 4)
                    || !is_upper_alnum(sns, 4, 12)
                    || !is_upper_alnum(orig, 1, 4)
                    || !is_upper_alnum(cage, 5, 5)
                    || !is_upper_alnum(uid, 1, 20)
                    || !is_upper_alnum(var, 1, 4)
                    || !is_issue_number(iss)
                    || !is_valid_security_code(sec)
                {
                    return None;
                }
                Some(IcnCode {
                    is_cage_based: false,
                    model_ident_code: Some(mic.to_owned()),
                    system_diff_code: Some(sdc.to_owned()),
                    sns_code: Some(sns.to_owned()),
                    orig_code: Some(orig.to_owned()),
                    cage_code: cage.to_owned(),
                    unique_identifier: uid.to_owned(),
                    variant_code: Some(var.to_owned()),
                    issue_number: iss.to_owned(),
                    security_classification: sec.to_owned(),
                    file_extension: ext,
                })
            }
            _ => None,
        }
    }
}

fn strip_xml_ext(input: &str, allow: bool) -> &str {
    if allow
        && input.len() >= 4
        && input
            .get(input.len().saturating_sub(4)..)
            .is_some_and(|s| s.eq_ignore_ascii_case(".xml"))
    {
        input.get(..input.len().saturating_sub(4)).unwrap_or(input)
    } else {
        input
    }
}

fn has_forbidden_chars(s: &str) -> bool {
    s.contains("..")
        || s.bytes().any(|b| {
            !(0x21..0x7F).contains(&b)
                || matches!(b, b'/' | b'\\' | b':' | b'?' | b'#' | b'%' | b'"')
        })
}

fn is_upper_alnum(s: &str, min_len: usize, max_len: usize) -> bool {
    (min_len..=max_len).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn is_digits(s: &str, min_len: usize, max_len: usize) -> bool {
    (min_len..=max_len).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_alpha(s: &str, min_len: usize, max_len: usize) -> bool {
    (min_len..=max_len).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphabetic())
}

fn is_issue_number(s: &str) -> bool {
    (s.len() == 3 || s.len() == 5) && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_valid_security_code(s: &str) -> bool {
    is_digits(s, 2, 2) && s != "00"
}

fn is_alnum_ext(s: &str, min_len: usize, max_len: usize) -> bool {
    (min_len..=max_len).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

type SuffixTuple = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn parse_suffixes(suffix: &str) -> Option<SuffixTuple> {
    if suffix.is_empty() {
        return Some((None, None, None, None));
    }
    let groups: Vec<&str> = suffix.split('_').collect();
    if groups.len() > 2 {
        return None;
    }
    let mut iss = None;
    let mut iw = None;
    let mut lang = None;
    let mut country = None;
    let mut idx = 0usize;

    if let Some(&g0) = groups.get(idx) {
        let (p0, p1) = g0.split_once('-')?;
        if p1.contains('-') {
            return None;
        }
        if is_issue_number(p0) && is_digits(p1, 2, 2) {
            iss = Some(p0.to_owned());
            iw = Some(p1.to_owned());
            idx = idx.saturating_add(1);
        } else if is_alpha(p0, 2, 3) && is_alpha(p1, 2, 2) {
            if groups.len() != 1 {
                return None;
            }
            return Some((
                None,
                None,
                Some(p0.to_ascii_uppercase()),
                Some(p1.to_ascii_uppercase()),
            ));
        } else {
            return None;
        }
    }

    if let Some(&g1) = groups.get(idx) {
        let (p0, p1) = g1.split_once('-')?;
        if p1.contains('-') || !is_alpha(p0, 2, 3) || !is_alpha(p1, 2, 2) {
            return None;
        }
        lang = Some(p0.to_ascii_uppercase());
        country = Some(p1.to_ascii_uppercase());
    }
    Some((iss, iw, lang, country))
}
