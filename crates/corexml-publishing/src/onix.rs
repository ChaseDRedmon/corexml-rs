//! Streaming ONIX 3.0 / 3.1 XML feed reader (reference tags & core short tags) with EDItEUR
//! Codelist 196 (EAA / accessibility) evaluation.

use corexml_core::{
    Utf8XmlReader, Utf8XmlReaderOptions, XmlAttribute, XmlEvent, XmlProcessingFailureKind,
};

use crate::error::{PublishingError, PublishingFailureKind};

const KNOWN_LIST196: &[&str] = &[
    "00", "01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "11", "12", "13", "14", "15",
    "16", "17", "18", "19", "20", "21", "22", "24", "25", "26", "29", "30", "31", "32", "34", "36",
    "37", "38", "39", "40", "51", "52", "75", "76", "77", "80", "81", "82", "84", "85", "86", "90",
    "91", "92", "93", "94", "95", "96", "97", "98", "99",
];

const CONFORMANCE_LIST196: &[&str] = &[
    "01", "02", "03", "04", "05", "06", "07", "08", "75", "76", "77", "80", "81", "82",
];

const CERTIFIER_LIST196: &[&str] = &["93", "94", "95", "96", "97", "98", "99"];

/// Options controlling [`OnixFeedReader`] quotas and Codelist 196 validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnixFeedReaderOptions {
    /// Maximum UTF-8 feed bytes accepted (default 64 MiB).
    pub max_bytes: usize,
    /// Maximum XML element nesting depth (default 64).
    pub max_depth: usize,
    /// Maximum `<Product>` records permitted (`0` = unlimited).
    pub max_products: u64,
    /// Maximum text bytes retained per field (default 4,096).
    pub max_field_length: usize,
    /// Maximum identifiers or features retained per `<Product>` (default 128).
    pub max_items_per_product: usize,
    /// Evaluate EDItEUR Codelist 196 EAA baseline accessibility checks per product.
    pub validate_accessibility_list196: bool,
}

impl Default for OnixFeedReaderOptions {
    fn default() -> Self {
        Self {
            max_bytes: 64 * 1024 * 1024,
            max_depth: 64,
            max_products: 0,
            max_field_length: 4_096,
            max_items_per_product: 128,
            validate_accessibility_list196: true,
        }
    }
}

/// Parsed ONIX 3.0/3.1 `<Header>` metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OnixHeader {
    /// Sender name (`SenderName` / `x298`).
    pub sender_name: Option<String>,
    /// Contact name (`ContactName` / `x299`).
    pub contact_name: Option<String>,
    /// Email address (`EmailAddress` / `j272`).
    pub email_address: Option<String>,
    /// Sent date/time (`SentDateTime` / `x307`).
    pub sent_date_time: Option<String>,
    /// Default language of text (`DefaultLanguageOfText` / `m184`).
    pub default_language_of_text: Option<String>,
    /// Default currency code (`DefaultCurrencyCode` / `m186`).
    pub default_currency_code: Option<String>,
}

/// Single `<ProductIdentifier>` (e.g., ISBN-13 type `15`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnixProductIdentifier {
    /// Identifier type code (`ProductIDType` / `b221`).
    pub id_type: String,
    /// Identifier value (`IDValue` / `b244`).
    pub id_value: String,
}

/// Single `<ProductFormFeature>` (e.g., Codelist 196 type `09`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnixProductFormFeature {
    /// Feature type code (`ProductFormFeatureType` / `b333`).
    pub feature_type: String,
    /// Feature value (`ProductFormFeatureValue` / `b334`).
    pub feature_value: Option<String>,
    /// Feature description (`ProductFormFeatureDescription` / `b335`).
    pub feature_description: Option<String>,
}

/// Evaluated EDItEUR ONIX Codelist 196 (EAA / Accessibility) summary for a product.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnixAccessibilitySummary {
    /// Whether any List 196 (`09`) features were declared.
    pub has_list196_features: bool,
    /// Observed List 196 codes.
    pub list196_codes: Vec<String>,
    /// Whether an accessibility summary text (`00` or description) was present.
    pub has_accessibility_summary: bool,
    /// Whether the product is marked inaccessible (`09` with value `09` or `00` with exemption).
    pub is_marked_inaccessible: bool,
    /// Whether a conformance claim code (`01..=08`, `75..=82`) was declared.
    pub has_conformance_claim: bool,
    /// Whether certification or testing metadata (`93..=99`) was declared.
    pub has_certification_or_testing: bool,
    /// `true` when the product meets baseline EU EAA expectations.
    pub meets_eaa_baseline: bool,
    /// Human-readable accessibility issues.
    pub issues: Vec<String>,
}

/// Single parsed ONIX 3.0/3.1 `<Product>` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnixProductRecord {
    /// Record reference (`RecordReference` / `a001`).
    pub record_reference: String,
    /// Notification type (`NotificationType` / `a002`).
    pub notification_type: Option<String>,
    /// Product composition (`ProductComposition` / `x314`).
    pub product_composition: Option<String>,
    /// Product form (`ProductForm` / `b012`).
    pub product_form: Option<String>,
    /// Primary title text (`TitleText` / `b203`).
    pub title: Option<String>,
    /// Publishing status (`PublishingStatus` / `b394`).
    pub publishing_status: Option<String>,
    /// Parsed product identifiers.
    pub identifiers: Vec<OnixProductIdentifier>,
    /// Parsed product form features.
    pub form_features: Vec<OnixProductFormFeature>,
    /// Evaluated Codelist 196 summary when enabled.
    pub accessibility: Option<OnixAccessibilitySummary>,
}

/// Summary returned by [`OnixFeedReader::read_all`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnixFeedSummary {
    /// Optional ONIX `release` attribute (e.g., `"3.0"` or `"3.1"`).
    pub release: Option<String>,
    /// Parsed `<Header>`, if present.
    pub header: Option<OnixHeader>,
    /// Parsed `<Product>` records.
    pub products: Vec<OnixProductRecord>,
}

/// Streaming ONIX 3.0 / 3.1 reader built on `corexml-core::Utf8XmlReader`.
#[derive(Debug, Clone, Copy, Default)]
pub struct OnixFeedReader;

impl OnixFeedReader {
    /// Returns `true` when `code` is a known EDItEUR ONIX Codelist 196 code.
    #[must_use]
    pub fn is_known_list196_code(code: &str) -> bool {
        KNOWN_LIST196.contains(&code)
    }

    /// Parses an ONIX 3.0/3.1 UTF-8 XML feed in streaming fashion, enforcing DTD refusal,
    /// duplicate `<Header>` rejection, and bounded per-record quotas.
    pub fn read_all(
        utf8_xml: &[u8],
        options: &OnixFeedReaderOptions,
    ) -> Result<OnixFeedSummary, PublishingError> {
        let mut products = Vec::new();
        let (release, header) = Self::read_streaming(utf8_xml, options, |rec| {
            products.push(rec);
            Ok(())
        })?;
        Ok(OnixFeedSummary {
            release,
            header,
            products,
        })
    }

    /// Streams `<Product>` records from UTF-8 ONIX XML invoking `on_product` for each record.
    pub fn read_streaming<F>(
        utf8_xml: &[u8],
        options: &OnixFeedReaderOptions,
        mut on_product: F,
    ) -> Result<(Option<String>, Option<OnixHeader>), PublishingError>
    where
        F: FnMut(OnixProductRecord) -> Result<(), PublishingError>,
    {
        if options.max_bytes == 0
            || options.max_depth == 0
            || options.max_field_length == 0
            || options.max_items_per_product == 0
        {
            return Err(PublishingError::new(
                PublishingFailureKind::InvalidProfile,
                "OnixFeedReaderOptions quotas must be positive.",
                None,
            ));
        }
        if utf8_xml.len() > options.max_bytes {
            return Err(PublishingError::new(
                PublishingFailureKind::LimitExceeded,
                "ONIX feed exceeds max_bytes.",
                None,
            ));
        }
        let reader_opts = Utf8XmlReaderOptions {
            max_depth: options.max_depth,
            max_document_bytes: options.max_bytes,
            allow_dtd: false,
            ..Utf8XmlReaderOptions::default()
        };
        let mut reader = Utf8XmlReader::new(utf8_xml, reader_opts).map_err(map_xml_err)?;

        let mut seen_root = false;
        let mut release: Option<String> = None;
        let mut saw_header = false;
        let mut header: Option<OnixHeader> = None;
        let mut cur_header: Option<OnixHeader> = None;
        let mut cur_product: Option<PendingProduct> = None;
        let mut cur_id: Option<(Option<String>, Option<String>)> = None;
        let mut cur_feat: Option<(Option<String>, Option<String>, Option<String>)> = None;
        let mut path: Vec<String> = Vec::new();
        let mut text_buf = String::new();
        let mut product_count = 0u64;

        while let Some(event) = reader.read_event().map_err(map_xml_err)? {
            match event {
                XmlEvent::StartElement {
                    local_name,
                    attributes,
                    ..
                } => {
                    if !seen_root {
                        seen_root = true;
                        if local_name != "ONIXMessage" && local_name != "ONIXmessage" {
                            return Err(PublishingError::new(
                                PublishingFailureKind::InvalidXml,
                                "ONIX root element must be ONIXMessage.",
                                Some(local_name),
                            ));
                        }
                        release = unprefixed_attr(&attributes, "release").map(str::to_owned);
                        path.push(local_name);
                        continue;
                    }
                    text_buf = String::new();
                    match (path.len(), local_name.as_str()) {
                        (1, "Header" | "header") => {
                            if saw_header {
                                return Err(PublishingError::new(
                                    PublishingFailureKind::DuplicateDefinition,
                                    "ONIX feed contains duplicate <Header> elements.",
                                    Some(local_name),
                                ));
                            }
                            saw_header = true;
                            cur_header = Some(OnixHeader::default());
                        }
                        (1, "Product" | "product") => {
                            product_count = product_count.saturating_add(1);
                            if options.max_products > 0 && product_count > options.max_products {
                                return Err(PublishingError::new(
                                    PublishingFailureKind::LimitExceeded,
                                    "ONIX feed exceeded max_products.",
                                    None,
                                ));
                            }
                            cur_product = Some(PendingProduct::default());
                        }
                        (_, "ProductIdentifier" | "productidentifier") if cur_product.is_some() => {
                            cur_id = Some((None, None));
                        }
                        (_, "ProductFormFeature" | "productformfeature")
                            if cur_product.is_some() =>
                        {
                            cur_feat = Some((None, None, None));
                        }
                        _ => {}
                    }
                    path.push(local_name);
                }
                XmlEvent::Text(t) | XmlEvent::CData(t) => {
                    if text_buf.len() < options.max_field_length {
                        let rem = options.max_field_length.saturating_sub(text_buf.len());
                        let s = t.as_str();
                        let take = s.len().min(rem);
                        if let Some(slice) = s.get(..take) {
                            text_buf.push_str(slice);
                        }
                    }
                }
                XmlEvent::EndElement { local_name, .. } => {
                    let val = text_buf.trim().to_owned();
                    text_buf = String::new();
                    let _ = path.pop();

                    if let Some(hdr) = &mut cur_header {
                        match local_name.as_str() {
                            "SenderName" | "x298" if !val.is_empty() => hdr.sender_name = Some(val),
                            "ContactName" | "x299" if !val.is_empty() => {
                                hdr.contact_name = Some(val)
                            }
                            "EmailAddress" | "j272" if !val.is_empty() => {
                                hdr.email_address = Some(val)
                            }
                            "SentDateTime" | "x307" if !val.is_empty() => {
                                hdr.sent_date_time = Some(val)
                            }
                            "DefaultLanguageOfText" | "m184" if !val.is_empty() => {
                                hdr.default_language_of_text = Some(val)
                            }
                            "DefaultCurrencyCode" | "m186" if !val.is_empty() => {
                                hdr.default_currency_code = Some(val)
                            }
                            "Header" | "header" => header = cur_header.take(),
                            _ => {}
                        }
                        continue;
                    }

                    if let Some((t_opt, v_opt)) = &mut cur_id {
                        match local_name.as_str() {
                            "ProductIDType" | "b221" => *t_opt = Some(val),
                            "IDValue" | "b244" => *v_opt = Some(val),
                            "ProductIdentifier" | "productidentifier" => {
                                if let Some((Some(t), Some(v))) = cur_id.take()
                                    && let Some(p) = &mut cur_product
                                    && p.identifiers.len() < options.max_items_per_product
                                {
                                    p.identifiers.push(OnixProductIdentifier {
                                        id_type: t,
                                        id_value: v,
                                    });
                                } else {
                                    cur_id = None;
                                }
                            }
                            _ => {}
                        }
                        continue;
                    }

                    if let Some((t_opt, v_opt, d_opt)) = &mut cur_feat {
                        match local_name.as_str() {
                            "ProductFormFeatureType" | "b333" => *t_opt = Some(val),
                            "ProductFormFeatureValue" | "b334" => *v_opt = Some(val),
                            "ProductFormFeatureDescription" | "b335" | "b336" => *d_opt = Some(val),
                            "ProductFormFeature" | "productformfeature" => {
                                if let Some((Some(t), v, d)) = cur_feat.take()
                                    && let Some(p) = &mut cur_product
                                    && p.form_features.len() < options.max_items_per_product
                                {
                                    p.form_features.push(OnixProductFormFeature {
                                        feature_type: t,
                                        feature_value: v,
                                        feature_description: d,
                                    });
                                } else {
                                    cur_feat = None;
                                }
                            }
                            _ => {}
                        }
                        continue;
                    }

                    if let Some(p) = &mut cur_product {
                        match local_name.as_str() {
                            "RecordReference" | "a001" => p.record_reference = val,
                            "NotificationType" | "a002" if !val.is_empty() => {
                                p.notification_type = Some(val)
                            }
                            "ProductComposition" | "x314" if !val.is_empty() => {
                                p.product_composition = Some(val)
                            }
                            "ProductForm" | "b012" if !val.is_empty() => p.product_form = Some(val),
                            "TitleText" | "b203" if p.title.is_none() && !val.is_empty() => {
                                p.title = Some(val)
                            }
                            "PublishingStatus" | "b394" if !val.is_empty() => {
                                p.publishing_status = Some(val)
                            }
                            "Product" | "product" => {
                                if let Some(done) = cur_product.take() {
                                    let accessibility = options
                                        .validate_accessibility_list196
                                        .then(|| evaluate_list196(&done.form_features));
                                    on_product(OnixProductRecord {
                                        record_reference: done.record_reference,
                                        notification_type: done.notification_type,
                                        product_composition: done.product_composition,
                                        product_form: done.product_form,
                                        title: done.title,
                                        publishing_status: done.publishing_status,
                                        identifiers: done.identifiers,
                                        form_features: done.form_features,
                                        accessibility,
                                    })?;
                                }
                            }
                            _ => {}
                        }
                    }
                }
                XmlEvent::XmlDeclaration(_)
                | XmlEvent::Comment(_)
                | XmlEvent::ProcessingInstruction { .. } => {}
            }
        }

        if !seen_root {
            return Err(PublishingError::new(
                PublishingFailureKind::InvalidXml,
                "ONIX feed is empty.",
                None,
            ));
        }
        Ok((release, header))
    }
}

#[derive(Default)]
struct PendingProduct {
    record_reference: String,
    notification_type: Option<String>,
    product_composition: Option<String>,
    product_form: Option<String>,
    title: Option<String>,
    publishing_status: Option<String>,
    identifiers: Vec<OnixProductIdentifier>,
    form_features: Vec<OnixProductFormFeature>,
}

fn evaluate_list196(features: &[OnixProductFormFeature]) -> OnixAccessibilitySummary {
    let mut codes = Vec::new();
    let mut has_summary = false;
    let mut marked_inaccessible = false;
    let mut has_conformance = false;
    let mut has_cert = false;
    let mut issues = Vec::new();

    for feat in features {
        if feat.feature_type != "09" {
            continue;
        }
        if let Some(code) = feat.feature_value.as_deref() {
            if !KNOWN_LIST196.contains(&code) {
                issues.push(format!("Unknown EDItEUR Codelist 196 code '{code}'."));
            }
            codes.push(code.to_owned());
            if code == "00"
                && feat
                    .feature_description
                    .as_deref()
                    .is_some_and(|d| !d.trim().is_empty())
            {
                has_summary = true;
            }
            if code == "09" {
                marked_inaccessible = true;
            }
            if CONFORMANCE_LIST196.contains(&code) {
                has_conformance = true;
            }
            if CERTIFIER_LIST196.contains(&code) {
                has_cert = true;
            }
        }
    }

    let has_list196 = !codes.is_empty();
    if !has_list196 {
        issues.push("Missing ONIX Codelist 196 accessibility metadata.".to_owned());
    } else if !has_conformance && !marked_inaccessible {
        issues.push("Missing Codelist 196 conformance claim.".to_owned());
    }
    let meets = has_list196 && (has_conformance || marked_inaccessible) && issues.is_empty();
    OnixAccessibilitySummary {
        has_list196_features: has_list196,
        list196_codes: codes,
        has_accessibility_summary: has_summary,
        is_marked_inaccessible: marked_inaccessible,
        has_conformance_claim: has_conformance,
        has_certification_or_testing: has_cert,
        meets_eaa_baseline: meets,
        issues,
    }
}

fn unprefixed_attr<'a>(attrs: &'a [XmlAttribute], local_name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|a| a.prefix.is_none() && a.namespace_uri.is_none() && a.local_name == local_name)
        .map(|a| a.value.as_str())
}

fn map_xml_err(err: corexml_core::XmlProcessingError) -> PublishingError {
    let kind = match err.kind {
        XmlProcessingFailureKind::DtdProhibited => PublishingFailureKind::DtdProhibited,
        XmlProcessingFailureKind::MaxDepthExceeded | XmlProcessingFailureKind::MaxSizeExceeded => {
            PublishingFailureKind::LimitExceeded
        }
        _ => PublishingFailureKind::InvalidXml,
    };
    PublishingError::new(kind, err.to_string(), None)
}
