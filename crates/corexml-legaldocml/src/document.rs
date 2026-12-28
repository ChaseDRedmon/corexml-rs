//! Akoma Ntoso 3.0 document parser, provision tree, mixed content, and temporal consolidation.

use std::collections::{BTreeMap, HashSet};

use corexml_core::{Utf8XmlReaderOptions, XmlProcessingFailureKind};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlDomNodeKind, XmlElementView};
use thiserror::Error;

use crate::frbr::{AKOMA_NTOSO_NS, AKOMA_NTOSO_ROOT, FrbrUri, is_iso_date};

const PROVISION_NAMES: &[&str] = &[
    "book",
    "part",
    "title",
    "chapter",
    "section",
    "subsection",
    "article",
    "paragraph",
    "subparagraph",
    "clause",
    "point",
    "division",
];

/// Error returned by LegalDocML parsing or redlining operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("[{code}] {message}")]
pub struct LegalDocMlError {
    /// Stable diagnostic code.
    pub code: &'static str,
    /// Non-sensitive message.
    pub message: String,
}

impl LegalDocMlError {
    /// Constructs a new [`LegalDocMlError`].
    #[must_use]
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Kind of temporal amendment applied to an Akoma Ntoso provision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TemporalAmendmentKind {
    /// Text inserted (`ins`).
    Insertion,
    /// Text deleted (`del`).
    Deletion,
    /// Text substituted (`del` + `ins`).
    Substitution,
    /// Provision repealed.
    Repeal,
    /// Provision renumbered.
    Renumbering,
}

/// Diagnostic emitted while parsing or validating an Akoma Ntoso document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AkomaNtosoDiagnostic {
    /// Machine-readable code.
    pub code: &'static str,
    /// Logical element path.
    pub location: String,
    /// Description.
    pub message: String,
}

/// Quotas and validation switches for Akoma Ntoso parsing and redlining.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AkomaNtosoOptions {
    /// Maximum UTF-8 input size in bytes (`16 MiB`).
    pub max_input_bytes: usize,
    /// Maximum XML element nesting depth (`64`).
    pub max_depth: usize,
    /// Maximum provisions extracted (`50_000`).
    pub max_provisions: usize,
    /// Maximum amendments extracted (`50_000`).
    pub max_amendments: usize,
    /// Require Akoma Ntoso 3.0 namespace (`true`).
    pub require_namespace: bool,
    /// Validate `FRBRuri/@value` syntax (`true`).
    pub validate_frbr_uris: bool,
}

impl Default for AkomaNtosoOptions {
    fn default() -> Self {
        Self {
            max_input_bytes: 16 * 1024 * 1024,
            max_depth: 64,
            max_provisions: 50_000,
            max_amendments: 50_000,
            require_namespace: true,
            validate_frbr_uris: true,
        }
    }
}

impl AkomaNtosoOptions {
    pub(crate) fn validate(&self) -> Result<(), LegalDocMlError> {
        if self.max_input_bytes == 0
            || self.max_depth == 0
            || self.max_provisions == 0
            || self.max_amendments == 0
        {
            return Err(LegalDocMlError::new(
                "AKN-INVALID-OPTIONS",
                "All AkomaNtosoOptions quotas must be strictly positive.",
            ));
        }
        Ok(())
    }
}

/// Single inline text or element segment preserving mixed-content order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AkomaNtosoInlineSpan {
    /// Text content.
    pub text: String,
    /// `true` for inline XML elements (`ins`, `del`, `ref`, etc.).
    pub is_element: bool,
    /// Inline element local name, if `is_element`.
    pub element_name: Option<String>,
    /// Inline `eId` attribute, if present.
    pub element_id: Option<String>,
    /// Temporal `period` attribute (e.g. `#t1`), if present.
    pub period: Option<String>,
    /// `href` FRBR reference, if present.
    pub href: Option<String>,
}

/// Temporal amendment attached to a provision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AkomaNtosoTemporalAmendment {
    /// Amendment identifier.
    pub id: String,
    /// Operation kind.
    pub kind: TemporalAmendmentKind,
    /// Target provision `eId`.
    pub target_eid: Option<String>,
    /// Effective date (`YYYY-MM-DD`).
    pub effective_date: Option<String>,
    /// Inserted or deleted text.
    pub text: Option<String>,
    /// Optional source FRBR URI.
    pub source_uri: Option<FrbrUri>,
}

/// Hierarchical legal provision (`chapter`, `section`, `article`, `paragraph`, etc.).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AkomaNtosoProvision {
    /// Element local name.
    pub element_name: String,
    /// Optional `eId`.
    pub e_id: Option<String>,
    /// Optional `num` text.
    pub num: Option<String>,
    /// Optional `heading` text.
    pub heading: Option<String>,
    /// Ordered inline mixed-content spans.
    pub mixed_content: Vec<AkomaNtosoInlineSpan>,
    /// Child provisions.
    pub children: Vec<AkomaNtosoProvision>,
    /// Temporal amendments contained in this provision.
    pub amendments: Vec<AkomaNtosoTemporalAmendment>,
}

impl AkomaNtosoProvision {
    /// Projects effective inline text as of ISO date `as_of_date` (`YYYY-MM-DD`).
    #[must_use]
    pub fn render_as_of(
        &self,
        as_of_date: &str,
        period_dates: &BTreeMap<String, String>,
    ) -> String {
        let mut out = String::new();
        for span in &self.mixed_content {
            if !span.is_element {
                out.push_str(&span.text);
                continue;
            }
            let eff = span.period.as_deref().and_then(|p| {
                let key = p.strip_prefix('#').unwrap_or(p);
                period_dates.get(key).map(String::as_str)
            });
            let active = eff.is_none_or(|d| d <= as_of_date);
            match span.element_name.as_deref() {
                Some("ins") if active => out.push_str(&span.text),
                Some("ins") => {}
                Some("del") if !active => out.push_str(&span.text),
                Some("del") => {}
                _ => out.push_str(&span.text),
            }
        }
        out
    }
}

/// Parsed Akoma Ntoso 3.0 legal document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AkomaNtosoDocument {
    /// Document kind element name (e.g. `act`, `bill`, `judgment`).
    pub document_kind: String,
    /// FRBR URIs declared under `meta/identification`.
    pub frbr_uris: Vec<FrbrUri>,
    /// Period ID -> ISO date (`YYYY-MM-DD`) map extracted from `meta/temporalData`/`lifecycle`.
    pub period_dates: BTreeMap<String, String>,
    /// Top-level structural provisions.
    pub provisions: Vec<AkomaNtosoProvision>,
    /// Non-fatal diagnostics recorded during parsing.
    pub diagnostics: Vec<AkomaNtosoDiagnostic>,
}

impl AkomaNtosoDocument {
    /// Parses a UTF-8 Akoma Ntoso 3.0 document, rejecting DTDs and duplicate `eId` values.
    pub fn parse(utf8_xml: &[u8], options: &AkomaNtosoOptions) -> Result<Self, LegalDocMlError> {
        options.validate()?;
        if utf8_xml.len() > options.max_input_bytes {
            return Err(LegalDocMlError::new(
                "AKN-LIMIT-BYTES",
                "Input exceeds max_input_bytes.",
            ));
        }
        let doc = XmlDocument::parse(
            utf8_xml,
            XmlDocumentOptions {
                max_document_bytes: options.max_input_bytes,
                reader_options: Utf8XmlReaderOptions {
                    max_depth: options.max_depth,
                    max_document_bytes: options.max_input_bytes,
                    allow_dtd: false,
                    ..Utf8XmlReaderOptions::default()
                },
                ..XmlDocumentOptions::default()
            },
        )
        .map_err(|err| {
            let code = if err.kind == XmlProcessingFailureKind::DtdProhibited {
                "AKN-DTD-PROHIBITED"
            } else {
                "AKN-SYNTAX"
            };
            LegalDocMlError::new(code, err.to_string())
        })?;

        let root = doc.root();
        if root.local_name() != AKOMA_NTOSO_ROOT {
            return Err(LegalDocMlError::new(
                "AKN-ROOT",
                "Expected <akomaNtoso> root element.",
            ));
        }
        if options.require_namespace && root.namespace_uri() != AKOMA_NTOSO_NS {
            return Err(LegalDocMlError::new(
                "AKN-NAMESPACE",
                "Expected OASIS Akoma Ntoso 3.0 namespace URI.",
            ));
        }

        let mut seen_eids = HashSet::new();
        for el in root.descendants(true) {
            if let Some(eid) = el.attribute("eId", "")
                && !eid.is_empty()
                && !seen_eids.insert(eid.to_owned())
            {
                return Err(LegalDocMlError::new(
                    "AKN-DUP-EID",
                    "Duplicate eId attribute in Akoma Ntoso document.",
                ));
            }
        }

        let mut diagnostics = Vec::new();
        let mut frbr_uris = Vec::new();
        let mut period_dates = BTreeMap::new();
        let mut provisions = Vec::new();
        let mut prov_count = 0usize;
        let mut amend_count = 0usize;

        let Some(kind_el) = root.child_elements().next() else {
            return Err(LegalDocMlError::new(
                "AKN-EMPTY",
                "akomaNtoso root is missing its document element (e.g. <act>).",
            ));
        };
        let document_kind = kind_el.local_name().to_owned();

        for el in kind_el.descendants(false) {
            if options.validate_frbr_uris
                && matches!(el.local_name(), "FRBRuri" | "FRBRthis")
                && let Some(val) = el.attribute("value", "")
            {
                match FrbrUri::parse(val) {
                    Ok(uri) => frbr_uris.push(uri),
                    Err(msg) => diagnostics.push(AkomaNtosoDiagnostic {
                        code: "AKN-FRBR-URI",
                        location: format!("/{}/@value", el.local_name()),
                        message: msg,
                    }),
                }
            }
            if matches!(el.local_name(), "eventRef" | "temporalGroup")
                && let (Some(eid), Some(date)) = (el.attribute("eId", ""), el.attribute("date", ""))
                && is_iso_date(date)
            {
                period_dates.insert(eid.to_owned(), date.to_owned());
            }
            if el.local_name() == "timeInterval"
                && let (Some(eid), Some(start)) =
                    (el.attribute("eId", ""), el.attribute("start", ""))
            {
                let start_key = start.strip_prefix('#').unwrap_or(start);
                if let Some(d) = period_dates.get(start_key).cloned() {
                    period_dates.insert(eid.to_owned(), d);
                } else if is_iso_date(start_key) {
                    period_dates.insert(eid.to_owned(), start_key.to_owned());
                }
            }
        }

        if let Some(body) = kind_el
            .child_elements()
            .find(|c| matches!(c.local_name(), "body" | "mainBody" | "judgmentBody"))
        {
            for ch in body.child_elements() {
                if PROVISION_NAMES.contains(&ch.local_name()) {
                    provisions.push(parse_provision(
                        ch,
                        &period_dates,
                        options,
                        &mut prov_count,
                        &mut amend_count,
                    )?);
                }
            }
        }

        Ok(Self {
            document_kind,
            frbr_uris,
            period_dates,
            provisions,
            diagnostics,
        })
    }
}

fn parse_provision(
    el: XmlElementView<'_>,
    period_dates: &BTreeMap<String, String>,
    options: &AkomaNtosoOptions,
    prov_count: &mut usize,
    amend_count: &mut usize,
) -> Result<AkomaNtosoProvision, LegalDocMlError> {
    *prov_count = prov_count.saturating_add(1);
    if *prov_count > options.max_provisions {
        return Err(LegalDocMlError::new(
            "AKN-LIMIT-PROVISIONS",
            "Document exceeded max_provisions.",
        ));
    }
    let e_id = el.attribute("eId", "").map(str::to_owned);
    let num = el
        .child_elements()
        .find(|c| c.local_name() == "num")
        .map(|c| c.inner_text().as_str().trim().to_owned());
    let heading = el
        .child_elements()
        .find(|c| c.local_name() == "heading")
        .map(|c| c.inner_text().as_str().trim().to_owned());

    let mut mixed_content = Vec::new();
    let mut children = Vec::new();
    let mut amendments = Vec::new();

    for ch in el.child_elements() {
        if PROVISION_NAMES.contains(&ch.local_name()) {
            children.push(parse_provision(
                ch,
                period_dates,
                options,
                prov_count,
                amend_count,
            )?);
        } else if ch.local_name() == "content" {
            for p in ch.child_elements() {
                for node in p.child_nodes() {
                    match node.kind() {
                        XmlDomNodeKind::Text
                        | XmlDomNodeKind::CData
                        | XmlDomNodeKind::Whitespace => {
                            mixed_content.push(AkomaNtosoInlineSpan {
                                text: node.text().to_owned(),
                                is_element: false,
                                element_name: None,
                                element_id: None,
                                period: None,
                                href: None,
                            });
                        }
                        XmlDomNodeKind::Element => {
                            let Some(inl) = node.as_element() else {
                                continue;
                            };
                            let text = inl.inner_text().as_str().to_owned();
                            let period = inl.attribute("period", "").map(str::to_owned);
                            let inl_eid = inl.attribute("eId", "").map(str::to_owned);
                            let href = inl.attribute("href", "").map(str::to_owned);
                            if matches!(inl.local_name(), "ins" | "del") {
                                *amend_count = amend_count.saturating_add(1);
                                if *amend_count > options.max_amendments {
                                    return Err(LegalDocMlError::new(
                                        "AKN-LIMIT-AMENDMENTS",
                                        "Document exceeded max_amendments.",
                                    ));
                                }
                                let eff = period.as_deref().and_then(|pr| {
                                    let k = pr.strip_prefix('#').unwrap_or(pr);
                                    period_dates.get(k).cloned()
                                });
                                amendments.push(AkomaNtosoTemporalAmendment {
                                    id: inl_eid.clone().unwrap_or_default(),
                                    kind: if inl.local_name() == "ins" {
                                        TemporalAmendmentKind::Insertion
                                    } else {
                                        TemporalAmendmentKind::Deletion
                                    },
                                    target_eid: e_id.clone(),
                                    effective_date: eff,
                                    text: Some(text.clone()),
                                    source_uri: href
                                        .as_deref()
                                        .and_then(|h| FrbrUri::parse(h).ok()),
                                });
                            }
                            mixed_content.push(AkomaNtosoInlineSpan {
                                text,
                                is_element: true,
                                element_name: Some(inl.local_name().to_owned()),
                                element_id: inl_eid,
                                period,
                                href,
                            });
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    Ok(AkomaNtosoProvision {
        element_name: el.local_name().to_owned(),
        e_id,
        num,
        heading,
        mixed_content,
        children,
        amendments,
    })
}
