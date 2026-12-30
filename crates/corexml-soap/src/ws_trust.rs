//! Bounded, DTD-prohibiting OASIS WS-Trust 1.3 & 1.4 (`RST`, `RSTR`, `RSTRC`) serializer,
//! parser, and whitespace-preserving SAML 2.0 assertion extractor.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use corexml_core::{ScrubbedBuf, Utf8XmlReaderOptions, Utf8XmlWriter, Utf8XmlWriterOptions};
use corexml_dom::{XmlDocument, XmlDocumentOptions, XmlElementView};

use crate::constants::{
    IDENTITY_CLAIMS_DIALECT, SAML2_ASSERTION_NS, WS_POLICY_NS, WSA_NS, WSTRUST13_NS, WSTRUST14_NS,
    WSU_NS, XMLDSIG_NS,
};
use crate::envelope::{SoapEnvelopeLimits, WsAddressingEndpointReference};
use crate::error::{SoapSecurityError, SoapSecurityFailureKind, map_dom_err};
use crate::ws_security::format_rfc3339_utc;

/// OASIS WS-Trust protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WsTrustVersion {
    /// WS-Trust 1.3.
    WsTrust13,
    /// WS-Trust 1.4 (adds `wst14:ActAs` delegation atop WS-Trust 1.3).
    WsTrust14,
}

/// `<wst:Lifetime>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsTrustLifetime {
    /// Optional `<wsu:Created>` UTC Unix seconds.
    pub created_unix: Option<i64>,
    /// Optional `<wsu:Expires>` UTC Unix seconds.
    pub expires_unix: Option<i64>,
}

/// `<i:ClaimType>` entry inside `<wst:Claims>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsTrustClaimType {
    /// Claim URI.
    pub uri: String,
    /// Optional attribute flag.
    pub is_optional: bool,
}

/// `<wst:RequestSecurityToken>` (RST).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsTrustRequestSecurityToken {
    /// Protocol version.
    pub version: WsTrustVersion,
    /// Optional `Context` correlation attribute.
    pub context: Option<String>,
    /// `wst:RequestType` URI.
    pub request_type: String,
    /// Optional `wst:TokenType` URI.
    pub token_type: Option<String>,
    /// Optional `wsp:AppliesTo/wsa:EndpointReference`.
    pub applies_to: Option<WsAddressingEndpointReference>,
    /// Optional `wst:KeyType` URI.
    pub key_type: Option<String>,
    /// Optional `wst:KeySize` in bits.
    pub key_size: Option<u32>,
    /// Optional `wst:Lifetime`.
    pub lifetime: Option<WsTrustLifetime>,
    /// Optional DER X.509 certificate emitted inside `wst:UseKey`.
    pub use_key_cert_der: Option<Vec<u8>>,
    /// Optional raw XML placed inside WS-Trust 1.4 `wst14:ActAs`.
    pub act_as_raw_xml: Option<ScrubbedBuf>,
    /// Optional `wst:Claims/@Dialect`.
    pub claims_dialect: Option<String>,
    /// Requested claims.
    pub claims: Vec<WsTrustClaimType>,
}

/// `<wst:RequestSecurityTokenResponse>` (RSTR).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsTrustRequestSecurityTokenResponse {
    /// Protocol version.
    pub version: WsTrustVersion,
    /// Optional `Context` attribute.
    pub context: Option<String>,
    /// Optional `wst:TokenType`.
    pub token_type: Option<String>,
    /// Optional `wsp:AppliesTo`.
    pub applies_to: Option<WsAddressingEndpointReference>,
    /// Optional `wst:Lifetime`.
    pub lifetime: Option<WsTrustLifetime>,
    /// Optional `wst:KeySize`.
    pub key_size: Option<u32>,
    /// Exact unmodified UTF-8 XML bytes inside `<wst:RequestedSecurityToken>`.
    pub requested_security_token_utf8: ScrubbedBuf,
}

/// `<wst:RequestSecurityTokenResponseCollection>` (RSTRC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsTrustRequestSecurityTokenResponseCollection {
    /// Contained RSTR entries.
    pub responses: Vec<WsTrustRequestSecurityTokenResponse>,
}

/// Serializes a WS-Trust 1.3 / 1.4 `RequestSecurityToken`.
pub fn write_rst(
    rst: &WsTrustRequestSecurityToken,
    limits: &SoapEnvelopeLimits,
) -> Result<ScrubbedBuf, SoapSecurityError> {
    limits.validate()?;
    let map_err = |_| {
        SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_WSTRUST_WRITE",
        )
    };
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions {
        max_depth: limits.max_depth,
        zero_buffers_on_drop: true,
        validate_names: true,
        prevent_breakouts: true,
        ..Utf8XmlWriterOptions::default()
    });
    w.write_start_element("wst:RequestSecurityToken")
        .map_err(map_err)?;
    w.write_attribute("xmlns:wst", WSTRUST13_NS)
        .map_err(map_err)?;
    w.write_attribute("xmlns:wsp", WS_POLICY_NS)
        .map_err(map_err)?;
    w.write_attribute("xmlns:wsa", WSA_NS).map_err(map_err)?;
    w.write_attribute("xmlns:wsu", WSU_NS).map_err(map_err)?;
    if rst.version == WsTrustVersion::WsTrust14 || rst.act_as_raw_xml.is_some() {
        w.write_attribute("xmlns:wst14", WSTRUST14_NS)
            .map_err(map_err)?;
    }
    if let Some(ref ctx) = rst.context {
        w.write_attribute("Context", ctx).map_err(map_err)?;
    }
    w.write_start_element("wst:RequestType").map_err(map_err)?;
    w.write_text(&rst.request_type).map_err(map_err)?;
    w.write_end_element().map_err(map_err)?;
    if let Some(ref tt) = rst.token_type {
        w.write_start_element("wst:TokenType").map_err(map_err)?;
        w.write_text(tt).map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
    }
    if let Some(ref epr) = rst.applies_to {
        w.write_start_element("wsp:AppliesTo").map_err(map_err)?;
        w.write_start_element("wsa:EndpointReference")
            .map_err(map_err)?;
        w.write_start_element("wsa:Address").map_err(map_err)?;
        w.write_text(&epr.address).map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
    }
    if let Some(ref kt) = rst.key_type {
        w.write_start_element("wst:KeyType").map_err(map_err)?;
        w.write_text(kt).map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
    }
    if let Some(ks) = rst.key_size {
        w.write_start_element("wst:KeySize").map_err(map_err)?;
        w.write_text(&ks.to_string()).map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
    }
    if let Some(ref lt) = rst.lifetime {
        write_lifetime(&mut w, lt)?;
    }
    if let Some(ref cert_der) = rst.use_key_cert_der {
        w.write_start_element("wst:UseKey").map_err(map_err)?;
        w.write_start_element("ds:KeyInfo").map_err(map_err)?;
        w.write_attribute("xmlns:ds", XMLDSIG_NS).map_err(map_err)?;
        w.write_start_element("ds:X509Data").map_err(map_err)?;
        w.write_start_element("ds:X509Certificate")
            .map_err(map_err)?;
        w.write_text(&BASE64_STD.encode(cert_der))
            .map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
    }
    if let Some(ref act_as) = rst.act_as_raw_xml {
        let s = std::str::from_utf8(act_as.as_slice()).map_err(|_| {
            SoapSecurityError::new(
                SoapSecurityFailureKind::InvalidMessage,
                "CXML_WSTRUST_BAD_UTF8",
            )
        })?;
        w.write_start_element("wst14:ActAs").map_err(map_err)?;
        // corexml-lint: allow(CXML8020) -- embeds raw WS-Trust 1.4 ActAs security token XML verbatim
        w.write_raw_xml(s).map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
    }
    if !rst.claims.is_empty() {
        let dialect = rst
            .claims_dialect
            .as_deref()
            .unwrap_or(IDENTITY_CLAIMS_DIALECT);
        w.write_start_element("wst:Claims").map_err(map_err)?;
        w.write_attribute("Dialect", dialect).map_err(map_err)?;
        for c in &rst.claims {
            w.write_start_element("i:ClaimType").map_err(map_err)?;
            w.write_attribute("xmlns:i", IDENTITY_CLAIMS_DIALECT)
                .map_err(map_err)?;
            w.write_attribute("Uri", &c.uri).map_err(map_err)?;
            if c.is_optional {
                w.write_attribute("Optional", "true").map_err(map_err)?;
            }
            w.write_end_element().map_err(map_err)?;
        }
        w.write_end_element().map_err(map_err)?;
    }
    w.write_end_element().map_err(map_err)?;
    w.finish().map_err(map_err)
}

/// Parses a WS-Trust 1.3 / 1.4 `RequestSecurityToken`.
pub fn parse_rst(
    utf8_xml: &[u8],
    limits: &SoapEnvelopeLimits,
) -> Result<WsTrustRequestSecurityToken, SoapSecurityError> {
    let doc = parse_bounded(utf8_xml, limits)?;
    let root = doc.root();
    if root.namespace_uri() != WSTRUST13_NS || root.local_name() != "RequestSecurityToken" {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_WSTRUST_NOT_RST",
        ));
    }
    let context = unprefixed_attr(root, "Context").map(str::to_owned);
    let mut version = if root.namespace_decls().any(|d| d.uri() == WSTRUST14_NS) {
        WsTrustVersion::WsTrust14
    } else {
        WsTrustVersion::WsTrust13
    };
    let mut request_type = None;
    let mut token_type = None;
    let mut applies_to = None;
    let mut key_type = None;
    let mut key_size = None;
    let mut lifetime = None;
    let mut use_key_cert_der = None;
    let mut act_as_raw_xml = None;
    let mut claims_dialect = None;
    let mut claims = Vec::new();

    for c in root.child_elements() {
        match (c.namespace_uri(), c.local_name()) {
            (WSTRUST13_NS, "RequestType") => request_type = Some(c.inner_text().trim().to_owned()),
            (WSTRUST13_NS, "TokenType") => token_type = Some(c.inner_text().trim().to_owned()),
            (WSTRUST13_NS, "KeyType") => key_type = Some(c.inner_text().trim().to_owned()),
            (WSTRUST13_NS, "KeySize") => {
                key_size = c.inner_text().trim().parse::<u32>().ok();
            }
            (WS_POLICY_NS, "AppliesTo") => applies_to = parse_applies_to(c),
            (WSTRUST13_NS, "Lifetime") => lifetime = parse_lifetime(c),
            (WSTRUST13_NS, "UseKey") => {
                for ki in c.descendants(false) {
                    if ki.namespace_uri() == XMLDSIG_NS && ki.local_name() == "X509Certificate" {
                        let cleaned: String = ki
                            .inner_text()
                            .chars()
                            .filter(|ch| !ch.is_whitespace())
                            .collect();
                        if let Ok(der) = BASE64_STD.decode(cleaned.as_bytes()) {
                            use_key_cert_der = Some(der);
                        }
                    }
                }
            }
            (WSTRUST14_NS, "ActAs") => {
                version = WsTrustVersion::WsTrust14;
                if let Some(first_child) = c.child_elements().next() {
                    let raw = first_child.raw_utf8_slice();
                    let mut b = ScrubbedBuf::with_capacity(raw.len());
                    b.extend_from_slice(raw);
                    act_as_raw_xml = Some(b);
                }
            }
            (WSTRUST13_NS, "Claims") => {
                claims_dialect = unprefixed_attr(c, "Dialect").map(str::to_owned);
                for cl in c.child_elements() {
                    if cl.local_name() == "ClaimType"
                        && let Some(uri) = unprefixed_attr(cl, "Uri")
                    {
                        let is_optional = unprefixed_attr(cl, "Optional") == Some("true");
                        claims.push(WsTrustClaimType {
                            uri: uri.to_owned(),
                            is_optional,
                        });
                    }
                }
            }
            _ => {}
        }
    }
    let request_type = request_type.ok_or_else(|| {
        SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_WSTRUST_MISSING_REQUEST_TYPE",
        )
    })?;
    Ok(WsTrustRequestSecurityToken {
        version,
        context,
        request_type,
        token_type,
        applies_to,
        key_type,
        key_size,
        lifetime,
        use_key_cert_der,
        act_as_raw_xml,
        claims_dialect,
        claims,
    })
}

/// Serializes a WS-Trust 1.3 / 1.4 `RequestSecurityTokenResponse`.
pub fn write_rstr(
    rstr: &WsTrustRequestSecurityTokenResponse,
    limits: &SoapEnvelopeLimits,
) -> Result<ScrubbedBuf, SoapSecurityError> {
    limits.validate()?;
    let map_err = |_| {
        SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_WSTRUST_WRITE",
        )
    };
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions {
        max_depth: limits.max_depth,
        zero_buffers_on_drop: true,
        validate_names: true,
        prevent_breakouts: true,
        ..Utf8XmlWriterOptions::default()
    });
    write_rstr_into(&mut w, rstr, true)?;
    w.finish().map_err(map_err)
}

/// Serializes a WS-Trust 1.3 / 1.4 `RequestSecurityTokenResponseCollection`.
pub fn write_rstrc(
    rstrc: &WsTrustRequestSecurityTokenResponseCollection,
    limits: &SoapEnvelopeLimits,
) -> Result<ScrubbedBuf, SoapSecurityError> {
    limits.validate()?;
    let map_err = |_| {
        SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_WSTRUST_WRITE",
        )
    };
    let mut w = Utf8XmlWriter::new(Utf8XmlWriterOptions {
        max_depth: limits.max_depth,
        zero_buffers_on_drop: true,
        validate_names: true,
        prevent_breakouts: true,
        ..Utf8XmlWriterOptions::default()
    });
    w.write_start_element("wst:RequestSecurityTokenResponseCollection")
        .map_err(map_err)?;
    w.write_attribute("xmlns:wst", WSTRUST13_NS)
        .map_err(map_err)?;
    w.write_attribute("xmlns:wsp", WS_POLICY_NS)
        .map_err(map_err)?;
    w.write_attribute("xmlns:wsa", WSA_NS).map_err(map_err)?;
    w.write_attribute("xmlns:wsu", WSU_NS).map_err(map_err)?;
    for r in &rstrc.responses {
        write_rstr_into(&mut w, r, false)?;
    }
    w.write_end_element().map_err(map_err)?;
    w.finish().map_err(map_err)
}

fn write_rstr_into(
    w: &mut Utf8XmlWriter,
    rstr: &WsTrustRequestSecurityTokenResponse,
    declare_ns: bool,
) -> Result<(), SoapSecurityError> {
    let map_err = |_| {
        SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_WSTRUST_WRITE",
        )
    };
    w.write_start_element("wst:RequestSecurityTokenResponse")
        .map_err(map_err)?;
    if declare_ns {
        w.write_attribute("xmlns:wst", WSTRUST13_NS)
            .map_err(map_err)?;
        w.write_attribute("xmlns:wsp", WS_POLICY_NS)
            .map_err(map_err)?;
        w.write_attribute("xmlns:wsa", WSA_NS).map_err(map_err)?;
        w.write_attribute("xmlns:wsu", WSU_NS).map_err(map_err)?;
    }
    if let Some(ref ctx) = rstr.context {
        w.write_attribute("Context", ctx).map_err(map_err)?;
    }
    if let Some(ref tt) = rstr.token_type {
        w.write_start_element("wst:TokenType").map_err(map_err)?;
        w.write_text(tt).map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
    }
    if let Some(ref epr) = rstr.applies_to {
        w.write_start_element("wsp:AppliesTo").map_err(map_err)?;
        w.write_start_element("wsa:EndpointReference")
            .map_err(map_err)?;
        w.write_start_element("wsa:Address").map_err(map_err)?;
        w.write_text(&epr.address).map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
    }
    if let Some(ref lt) = rstr.lifetime {
        write_lifetime(w, lt)?;
    }
    if let Some(ks) = rstr.key_size {
        w.write_start_element("wst:KeySize").map_err(map_err)?;
        w.write_text(&ks.to_string()).map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
    }
    if !rstr.requested_security_token_utf8.is_empty() {
        let s =
            std::str::from_utf8(rstr.requested_security_token_utf8.as_slice()).map_err(|_| {
                SoapSecurityError::new(
                    SoapSecurityFailureKind::InvalidMessage,
                    "CXML_WSTRUST_BAD_UTF8",
                )
            })?;
        w.write_start_element("wst:RequestedSecurityToken")
            .map_err(map_err)?;
        // corexml-lint: allow(CXML8020) -- embeds issued security token XML verbatim to preserve signature bytes
        w.write_raw_xml(s).map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
    }
    w.write_end_element().map_err(map_err)?;
    Ok(())
}

/// Parses a WS-Trust `RequestSecurityTokenResponse` preserving exact inner token bytes.
pub fn parse_rstr(
    utf8_xml: &[u8],
    limits: &SoapEnvelopeLimits,
) -> Result<WsTrustRequestSecurityTokenResponse, SoapSecurityError> {
    let doc = parse_bounded(utf8_xml, limits)?;
    let root = doc.root();
    if root.namespace_uri() != WSTRUST13_NS || root.local_name() != "RequestSecurityTokenResponse" {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_WSTRUST_NOT_RSTR",
        ));
    }
    Ok(parse_rstr_elem(root))
}

/// Parses a WS-Trust `RequestSecurityTokenResponseCollection` preserving exact inner token bytes.
pub fn parse_rstrc(
    utf8_xml: &[u8],
    limits: &SoapEnvelopeLimits,
) -> Result<WsTrustRequestSecurityTokenResponseCollection, SoapSecurityError> {
    let doc = parse_bounded(utf8_xml, limits)?;
    let root = doc.root();
    if root.namespace_uri() != WSTRUST13_NS
        || root.local_name() != "RequestSecurityTokenResponseCollection"
    {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_WSTRUST_NOT_RSTRC",
        ));
    }
    let mut responses = Vec::new();
    for c in root.child_elements() {
        if c.namespace_uri() == WSTRUST13_NS && c.local_name() == "RequestSecurityTokenResponse" {
            responses.push(parse_rstr_elem(c));
        }
    }
    Ok(WsTrustRequestSecurityTokenResponseCollection { responses })
}

/// Extracts the exact unmodified UTF-8 bytes of `<saml:Assertion ...>...</saml:Assertion>` from
/// inside `<wst:RequestedSecurityToken>` of an RSTR or RSTRC so XMLDSig signatures verify intact.
pub fn extract_issued_saml2_assertion_utf8(
    rstr_or_rstrc_xml: &[u8],
    limits: &SoapEnvelopeLimits,
) -> Result<ScrubbedBuf, SoapSecurityError> {
    let doc = parse_bounded(rstr_or_rstrc_xml, limits)?;
    for el in doc.root().descendants(true) {
        if el.namespace_uri() == WSTRUST13_NS && el.local_name() == "RequestedSecurityToken" {
            for child in el.child_elements() {
                if child.namespace_uri() == SAML2_ASSERTION_NS && child.local_name() == "Assertion"
                {
                    let raw = child.raw_utf8_slice();
                    let mut buf = ScrubbedBuf::with_capacity(raw.len());
                    buf.extend_from_slice(raw);
                    return Ok(buf);
                }
            }
        }
    }
    Err(SoapSecurityError::new(
        SoapSecurityFailureKind::InvalidMessage,
        "CXML_WSTRUST_NO_SAML_ASSERTION",
    ))
}

fn parse_rstr_elem(el: XmlElementView<'_>) -> WsTrustRequestSecurityTokenResponse {
    let context = unprefixed_attr(el, "Context").map(str::to_owned);
    let mut token_type = None;
    let mut applies_to = None;
    let mut lifetime = None;
    let mut key_size = None;
    let mut tok_buf = ScrubbedBuf::new();

    for c in el.child_elements() {
        match (c.namespace_uri(), c.local_name()) {
            (WSTRUST13_NS, "TokenType") => token_type = Some(c.inner_text().trim().to_owned()),
            (WS_POLICY_NS, "AppliesTo") => applies_to = parse_applies_to(c),
            (WSTRUST13_NS, "Lifetime") => lifetime = parse_lifetime(c),
            (WSTRUST13_NS, "KeySize") => key_size = c.inner_text().trim().parse::<u32>().ok(),
            (WSTRUST13_NS, "RequestedSecurityToken") => {
                if let Some(inner) = c.child_elements().next() {
                    let raw = inner.raw_utf8_slice();
                    tok_buf = ScrubbedBuf::with_capacity(raw.len());
                    tok_buf.extend_from_slice(raw);
                }
            }
            _ => {}
        }
    }
    WsTrustRequestSecurityTokenResponse {
        version: WsTrustVersion::WsTrust13,
        context,
        token_type,
        applies_to,
        lifetime,
        key_size,
        requested_security_token_utf8: tok_buf,
    }
}

fn write_lifetime(w: &mut Utf8XmlWriter, lt: &WsTrustLifetime) -> Result<(), SoapSecurityError> {
    let map_err = |_| {
        SoapSecurityError::new(
            SoapSecurityFailureKind::InvalidMessage,
            "CXML_WSTRUST_WRITE",
        )
    };
    w.write_start_element("wst:Lifetime").map_err(map_err)?;
    if let Some(c) = lt.created_unix {
        w.write_start_element("wsu:Created").map_err(map_err)?;
        w.write_text(&format_rfc3339_utc(c)).map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
    }
    if let Some(e) = lt.expires_unix {
        w.write_start_element("wsu:Expires").map_err(map_err)?;
        w.write_text(&format_rfc3339_utc(e)).map_err(map_err)?;
        w.write_end_element().map_err(map_err)?;
    }
    w.write_end_element().map_err(map_err)?;
    Ok(())
}

fn parse_lifetime(el: XmlElementView<'_>) -> Option<WsTrustLifetime> {
    let mut created = None;
    let mut expires = None;
    for c in el.child_elements() {
        if c.namespace_uri() == WSU_NS
            && c.local_name() == "Created"
            && let Ok(dt) = corexml_core::parse_xsd_datetime(c.inner_text().trim())
        {
            created = Some(dt_to_unix(dt));
        } else if c.namespace_uri() == WSU_NS
            && c.local_name() == "Expires"
            && let Ok(dt) = corexml_core::parse_xsd_datetime(c.inner_text().trim())
        {
            expires = Some(dt_to_unix(dt));
        }
    }
    if created.is_some() || expires.is_some() {
        Some(WsTrustLifetime {
            created_unix: created,
            expires_unix: expires,
        })
    } else {
        None
    }
}

fn dt_to_unix(dt: corexml_core::XsdDateTime) -> i64 {
    let y = if dt.month <= 2 {
        i64::from(dt.year) - 1
    } else {
        i64::from(dt.year)
    };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if dt.month > 2 {
        u32::from(dt.month) - 3
    } else {
        u32::from(dt.month) + 9
    };
    let doy = (153 * i64::from(mp) + 2) / 5 + i64::from(dt.day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days.saturating_mul(86_400)
        .saturating_add(i64::from(dt.hour) * 3_600)
        .saturating_add(i64::from(dt.minute) * 60)
        .saturating_add(i64::from(dt.second))
        .saturating_sub(i64::from(dt.offset_minutes.unwrap_or(0)) * 60)
}

fn parse_applies_to(el: XmlElementView<'_>) -> Option<WsAddressingEndpointReference> {
    for c in el.child_elements() {
        if c.namespace_uri() == WSA_NS && c.local_name() == "EndpointReference" {
            for addr in c.child_elements() {
                if addr.namespace_uri() == WSA_NS && addr.local_name() == "Address" {
                    return Some(WsAddressingEndpointReference {
                        address: addr.inner_text().trim().to_owned(),
                    });
                }
            }
        }
    }
    None
}

fn parse_bounded(
    utf8_xml: &[u8],
    limits: &SoapEnvelopeLimits,
) -> Result<XmlDocument, SoapSecurityError> {
    limits.validate()?;
    if utf8_xml.len() > limits.max_envelope_bytes {
        return Err(SoapSecurityError::new(
            SoapSecurityFailureKind::LimitExceeded,
            "CXML_WSTRUST_LIMIT_BYTES",
        ));
    }
    let reader_options = Utf8XmlReaderOptions {
        max_depth: limits.max_depth,
        max_document_bytes: limits.max_envelope_bytes,
        max_attributes_per_element: limits.max_attributes,
        allow_dtd: false,
        zero_buffers_on_drop: true,
        ..Utf8XmlReaderOptions::default()
    };
    XmlDocument::parse(
        utf8_xml,
        XmlDocumentOptions {
            reader_options,
            max_document_bytes: limits.max_envelope_bytes,
            max_rows: 65_536,
            ..XmlDocumentOptions::default()
        },
    )
    .map_err(|e| map_dom_err(e.kind))
}

fn unprefixed_attr<'a>(el: XmlElementView<'a>, local: &str) -> Option<&'a str> {
    el.attributes()
        .find(|a| a.namespace_uri().is_empty() && a.local_name() == local)
        .map(|a| a.value())
}
