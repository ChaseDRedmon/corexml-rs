//! Deny-by-default SSRF-safe external link policies (`DenyAllLinkPolicy`,
//! `AllowlistedLinkPolicy`, and full `AllowlistedLinkResolverPolicy`) blocking loopback,
//! `localhost`/`*.localhost`, RFC 1918, CGNAT, link-local, benchmark, reserved, NAT64, ULA,
//! multicast, unspecified, and IPv4-mapped IPv6 bypasses.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::{LinkingError, LinkingFailureKind};
use crate::xlink::resolve_relative_href;

/// Decision produced by [`AllowlistedLinkResolverPolicy::evaluate_uri`] or
/// [`AllowlistedLinkResolverPolicy::evaluate_ip`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlLinkUriDecision {
    /// Whether the URI or IP is permitted by the policy.
    pub is_allowed: bool,
    /// Stable diagnostic reason code (e.g. `"CXML_LINK_ALLOWED"`, `"CXML_LINK_LOOPBACK_DENIED"`).
    pub reason_code: &'static str,
    /// Privacy-safe explanation of the decision.
    pub reason: &'static str,
}

impl XmlLinkUriDecision {
    const fn allow(reason: &'static str) -> Self {
        Self {
            is_allowed: true,
            reason_code: "CXML_LINK_ALLOWED",
            reason,
        }
    }

    const fn deny(reason_code: &'static str, reason: &'static str) -> Self {
        Self {
            is_allowed: false,
            reason_code,
            reason,
        }
    }
}

/// IPv4 or IPv6 CIDR prefix used by [`AllowlistedLinkPolicy`] and [`AllowlistedLinkResolverPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpCidr {
    network: IpAddr,
    prefix_len: u8,
}

/// Alias matching C# `CoreXml.Linking.XmlIpNetwork`.
pub type XmlIpNetwork = IpCidr;

impl IpCidr {
    /// Creates a new CIDR range (clamping prefix length to 32 for IPv4 or 128 for IPv6 and
    /// normalizing masked host bits to zero).
    #[must_use]
    pub const fn new(network: IpAddr, prefix_len: u8) -> Self {
        match network {
            IpAddr::V4(v4) => {
                let clamped = if prefix_len > 32 { 32 } else { prefix_len };
                let mask = if clamped == 0 {
                    0u32
                } else {
                    u32::MAX << (32 - clamped)
                };
                let masked = Ipv4Addr::from_bits(v4.to_bits() & mask);
                Self {
                    network: IpAddr::V4(masked),
                    prefix_len: clamped,
                }
            }
            IpAddr::V6(v6) => {
                let clamped = if prefix_len > 128 { 128 } else { prefix_len };
                let mask = if clamped == 0 {
                    0u128
                } else {
                    u128::MAX << (128 - clamped)
                };
                let masked = Ipv6Addr::from_bits(v6.to_bits() & mask);
                Self {
                    network: IpAddr::V6(masked),
                    prefix_len: clamped,
                }
            }
        }
    }

    /// Parses a CIDR specification string such as `"10.0.0.0/8"` or `"2001:db8::/32"`.
    pub fn parse(cidr: &str) -> Result<Self, LinkingError> {
        Self::try_parse(cidr).ok_or_else(|| {
            LinkingError::new(LinkingFailureKind::ExternalLinkDenied, "CXML_LINK_BAD_CIDR")
        })
    }

    /// Attempts to parse a CIDR specification string.
    #[must_use]
    pub fn try_parse(cidr: &str) -> Option<Self> {
        let trimmed = cidr.trim();
        let (addr_str, prefix_str) = trimmed.split_once('/')?;
        let addr: IpAddr = addr_str.parse().ok()?;
        if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let prefix: u8 = prefix_str.parse().ok()?;
        let max_bits = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_bits {
            return None;
        }
        Some(Self::new(addr, prefix))
    }

    /// Returns the normalized base network address.
    #[must_use]
    pub const fn network(&self) -> IpAddr {
        self.network
    }

    /// Returns the CIDR prefix length in bits.
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Returns `true` when `ip` falls inside this CIDR range (unmapping IPv4-mapped IPv6).
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let norm = unmap_ipv4_mapped(ip);
        match (self.network, norm) {
            (IpAddr::V4(net), IpAddr::V4(cand)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - self.prefix_len);
                (u32::from(net) & mask) == (u32::from(cand) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(cand)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - self.prefix_len);
                (u128::from(net) & mask) == (u128::from(cand) & mask)
            }
            _ => false,
        }
    }
}

/// Policy deciding whether an external link URI (and optional resolved IP) may be followed.
pub trait ExternalLinkPolicy: std::fmt::Debug + Send + Sync {
    /// Validates `uri` and optional DNS-resolved `resolved_ip`.
    fn check_link(&self, uri: &str, resolved_ip: Option<IpAddr>) -> Result<(), LinkingError>;
}

/// Default fail-closed policy rejecting all external links.
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyAllLinkPolicy;

impl ExternalLinkPolicy for DenyAllLinkPolicy {
    fn check_link(&self, _uri: &str, _resolved_ip: Option<IpAddr>) -> Result<(), LinkingError> {
        Err(LinkingError::new(
            LinkingFailureKind::ExternalLinkDenied,
            "CXML_LINK_DENY_ALL",
        ))
    }
}

/// Explicit allowlist policy blocking loopback, `localhost`/`*.localhost`, RFC 1918, CGNAT,
/// link-local (cloud metadata), benchmark, reserved, NAT64, IPv6 ULA, multicast, unspecified,
/// and IPv4-mapped IPv6 bypasses by default.
#[derive(Debug, Clone)]
pub struct AllowlistedLinkPolicy {
    allowed_schemes: HashSet<String>,
    allowed_hosts: HashSet<String>,
    allowed_cidrs: Vec<IpCidr>,
    block_private_ips: bool,
}

impl Default for AllowlistedLinkPolicy {
    fn default() -> Self {
        let mut allowed_schemes = HashSet::new();
        allowed_schemes.insert("https".to_owned());
        Self {
            allowed_schemes,
            allowed_hosts: HashSet::new(),
            allowed_cidrs: Vec::new(),
            block_private_ips: true,
        }
    }
}

impl AllowlistedLinkPolicy {
    /// Allows an explicit lowercase hostname (strips brackets and trailing dot).
    #[must_use]
    pub fn allow_host(mut self, host: &str) -> Self {
        let norm = normalize_host(host);
        if !norm.is_empty() {
            self.allowed_hosts.insert(norm);
        }
        self
    }

    /// Allows an explicit scheme (e.g. `"https"`).
    #[must_use]
    pub fn allow_scheme(mut self, scheme: &str) -> Self {
        let trimmed = scheme.trim().to_ascii_lowercase();
        if !trimmed.is_empty() {
            self.allowed_schemes.insert(trimmed);
        }
        self
    }

    /// Allows an explicit CIDR range (still checked against private-IP blocks unless disabled).
    #[must_use]
    pub fn allow_cidr(mut self, cidr: IpCidr) -> Self {
        self.allowed_cidrs.push(cidr);
        self
    }
}

impl ExternalLinkPolicy for AllowlistedLinkPolicy {
    fn check_link(&self, uri: &str, resolved_ip: Option<IpAddr>) -> Result<(), LinkingError> {
        let allow_all_ips = !self.block_private_ips;
        let resolver_policy = AllowlistedLinkResolverPolicy {
            allowed_schemes: self.allowed_schemes.clone(),
            allowed_hosts: self.allowed_hosts.clone(),
            allowed_networks: self.allowed_cidrs.clone(),
            allow_loopback: allow_all_ips,
            allow_private_networks: allow_all_ips,
            allow_link_local: allow_all_ips,
            allow_multicast: allow_all_ips,
            allow_unspecified: allow_all_ips,
            ..AllowlistedLinkResolverPolicy::default()
        };
        resolver_policy.check_link(uri, resolved_ip)
    }
}

/// Full SSRF-hardened allowlist resolver policy matching `CoreXml.Linking.AllowlistedLinkResolverPolicy`.
#[derive(Debug, Clone)]
pub struct AllowlistedLinkResolverPolicy {
    allowed_schemes: HashSet<String>,
    allowed_hosts: HashSet<String>,
    allowed_networks: Vec<XmlIpNetwork>,
    allow_loopback: bool,
    allow_private_networks: bool,
    allow_link_local: bool,
    allow_multicast: bool,
    allow_unspecified: bool,
    max_redirects: usize,
    max_response_bytes: usize,
}

impl Default for AllowlistedLinkResolverPolicy {
    fn default() -> Self {
        let mut allowed_schemes = HashSet::new();
        allowed_schemes.insert("https".to_owned());
        Self {
            allowed_schemes,
            allowed_hosts: HashSet::new(),
            allowed_networks: Vec::new(),
            allow_loopback: false,
            allow_private_networks: false,
            allow_link_local: false,
            allow_multicast: false,
            allow_unspecified: false,
            max_redirects: 3,
            max_response_bytes: 4 * 1024 * 1024,
        }
    }
}

impl AllowlistedLinkResolverPolicy {
    /// Creates a new strict policy allowing only `"https"` with all private/local ranges blocked.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Permits an explicit URI scheme (lowercased).
    #[must_use]
    pub fn allow_scheme(mut self, scheme: &str) -> Self {
        let s = scheme.trim().to_ascii_lowercase();
        if !s.is_empty() {
            self.allowed_schemes.insert(s);
        }
        self
    }

    /// Permits an explicit hostname or IP literal.
    #[must_use]
    pub fn allow_host(mut self, host: &str) -> Self {
        let norm = normalize_host(host);
        if !norm.is_empty() {
            self.allowed_hosts.insert(norm);
        }
        self
    }

    /// Permits an explicit CIDR IP network.
    #[must_use]
    pub fn allow_network(mut self, network: XmlIpNetwork) -> Self {
        self.allowed_networks.push(network);
        self
    }

    /// Configures whether loopback (`127.0.0.0/8`, `::1`, `localhost`, `*.localhost`) is permitted.
    #[must_use]
    pub const fn allow_loopback(mut self, allow: bool) -> Self {
        self.allow_loopback = allow;
        self
    }

    /// Configures whether private/reserved/CGNAT/NAT64/ULA ranges are permitted.
    #[must_use]
    pub const fn allow_private_networks(mut self, allow: bool) -> Self {
        self.allow_private_networks = allow;
        self
    }

    /// Configures whether link-local (`169.254.0.0/16`, `fe80::/10`) ranges are permitted.
    #[must_use]
    pub const fn allow_link_local(mut self, allow: bool) -> Self {
        self.allow_link_local = allow;
        self
    }

    /// Configures whether multicast (`224.0.0.0/4`, `ff00::/8`) ranges are permitted.
    #[must_use]
    pub const fn allow_multicast(mut self, allow: bool) -> Self {
        self.allow_multicast = allow;
        self
    }

    /// Configures whether unspecified (`0.0.0.0/8`, `::/128`) ranges are permitted.
    #[must_use]
    pub const fn allow_unspecified(mut self, allow: bool) -> Self {
        self.allow_unspecified = allow;
        self
    }

    /// Configures maximum permitted redirects (default `3`).
    #[must_use]
    pub const fn with_max_redirects(mut self, max_redirects: usize) -> Self {
        self.max_redirects = max_redirects;
        self
    }

    /// Configures maximum permitted response payload bytes (default `4 MiB`).
    #[must_use]
    pub const fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    /// Returns maximum configured redirect hops.
    #[must_use]
    pub const fn max_redirects(&self) -> usize {
        self.max_redirects
    }

    /// Returns maximum configured response bytes.
    #[must_use]
    pub const fn max_response_bytes(&self) -> usize {
        self.max_response_bytes
    }

    /// Evaluates whether `uri` is permitted by this policy without opening any network connection.
    #[must_use]
    pub fn evaluate_uri(&self, uri: &str) -> XmlLinkUriDecision {
        let trimmed = uri.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return XmlLinkUriDecision::deny(
                "CXML_LINK_INVALID_URI",
                "URI must be non-empty and free of control characters.",
            );
        }
        let Some((raw_scheme, rest)) = trimmed.split_once(':') else {
            return XmlLinkUriDecision::deny(
                "CXML_LINK_INVALID_URI",
                "URI must be absolute with a valid scheme.",
            );
        };
        let scheme = raw_scheme.to_ascii_lowercase();
        if !self.allowed_schemes.contains(&scheme) {
            return XmlLinkUriDecision::deny(
                "CXML_LINK_SCHEME_DENIED",
                "URI scheme is not allowlisted.",
            );
        }
        let Some(after_slashes) = rest.strip_prefix("//") else {
            return XmlLinkUriDecision::deny(
                "CXML_LINK_NO_AUTHORITY",
                "URI must specify a valid authority.",
            );
        };
        let authority = after_slashes.split(['/', '?', '#']).next().unwrap_or("");
        if authority.is_empty() || authority.contains('\\') {
            return XmlLinkUriDecision::deny(
                "CXML_LINK_EMPTY_HOST",
                "URI authority is missing or contains forbidden characters.",
            );
        }
        if authority.contains('@') {
            return XmlLinkUriDecision::deny(
                "CXML_LINK_USERINFO_DENIED",
                "URIs containing userinfo credentials are denied.",
            );
        }

        let host = normalize_host(extract_host(authority));
        if host.is_empty() {
            return XmlLinkUriDecision::deny("CXML_LINK_EMPTY_HOST", "URI must specify a host.");
        }

        if let Some(ip) = try_parse_ip_host(&host) {
            let ip_dec = self.evaluate_ip(ip);
            if !ip_dec.is_allowed {
                return ip_dec;
            }
            let allowed = self.allowed_hosts.contains(&host)
                || self.allowed_networks.iter().any(|n| n.contains(ip));
            return if allowed {
                XmlLinkUriDecision::allow("IP literal permitted by policy.")
            } else {
                XmlLinkUriDecision::deny(
                    "CXML_LINK_HOST_DENIED",
                    "IP address is not in the allowlist.",
                )
            };
        }

        if !self.allow_loopback && is_localhost_name(&host) {
            return XmlLinkUriDecision::deny(
                "CXML_LINK_LOOPBACK_DENIED",
                "Loopback hostname is denied.",
            );
        }

        if self.allowed_hosts.contains(&host) {
            XmlLinkUriDecision::allow("Hostname permitted by policy.")
        } else {
            XmlLinkUriDecision::deny("CXML_LINK_HOST_DENIED", "Hostname is not in the allowlist.")
        }
    }

    /// Evaluates an IP address (unmapping IPv4-mapped IPv6) against all SSRF range guards.
    #[must_use]
    pub fn evaluate_ip(&self, address: IpAddr) -> XmlLinkUriDecision {
        let normalized = unmap_ipv4_mapped(address);

        if !self.allow_unspecified && matches_unspecified(normalized) {
            return XmlLinkUriDecision::deny(
                "CXML_LINK_UNSPECIFIED_DENIED",
                "Unspecified IP address is denied.",
            );
        }
        if !self.allow_loopback && matches_loopback(normalized) {
            return XmlLinkUriDecision::deny(
                "CXML_LINK_LOOPBACK_DENIED",
                "Loopback IP address is denied.",
            );
        }
        if !self.allow_link_local && matches_link_local(normalized) {
            return XmlLinkUriDecision::deny(
                "CXML_LINK_LINKLOCAL_DENIED",
                "Link-local IP address is denied.",
            );
        }
        if !self.allow_private_networks && matches_private_or_reserved(normalized) {
            return XmlLinkUriDecision::deny(
                "CXML_LINK_PRIVATE_DENIED",
                "Private or reserved IP address is denied.",
            );
        }
        if !self.allow_multicast && matches_multicast(normalized) {
            return XmlLinkUriDecision::deny(
                "CXML_LINK_MULTICAST_DENIED",
                "Multicast IP address is denied.",
            );
        }
        XmlLinkUriDecision::allow("IP address passed SSRF range checks.")
    }

    /// Evaluates an initial URI plus a sequence of HTTP redirect hops `(location, resolved_ip)`,
    /// enforcing `max_redirects` and re-validating every hop against both URI and SSRF IP policy.
    pub fn evaluate_redirect_chain(
        &self,
        initial_uri: &str,
        initial_ip: Option<IpAddr>,
        redirects: &[(&str, Option<IpAddr>)],
    ) -> Result<String, LinkingError> {
        self.check_link(initial_uri, initial_ip)?;
        if redirects.len() > self.max_redirects {
            return Err(LinkingError::new(
                LinkingFailureKind::LimitExceeded,
                "CXML_LINK_MAX_REDIRECTS",
            ));
        }
        let mut current = initial_uri.trim().to_owned();
        for &(loc, hop_ip) in redirects {
            let next = resolve_relative_href(&current, loc.trim());
            self.check_link(&next, hop_ip)?;
            current = next;
        }
        Ok(current)
    }
}

impl ExternalLinkPolicy for AllowlistedLinkResolverPolicy {
    fn check_link(&self, uri: &str, resolved_ip: Option<IpAddr>) -> Result<(), LinkingError> {
        let decision = self.evaluate_uri(uri);
        if !decision.is_allowed {
            let kind = if is_ssrf_code(decision.reason_code) {
                LinkingFailureKind::SsrfBlocked
            } else {
                LinkingFailureKind::ExternalLinkDenied
            };
            return Err(LinkingError::new(kind, decision.reason_code));
        }
        if let Some(ip) = resolved_ip {
            let ip_dec = self.evaluate_ip(ip);
            if !ip_dec.is_allowed {
                return Err(LinkingError::new(
                    LinkingFailureKind::SsrfBlocked,
                    ip_dec.reason_code,
                ));
            }
        }
        Ok(())
    }
}

fn is_ssrf_code(code: &str) -> bool {
    matches!(
        code,
        "CXML_LINK_UNSPECIFIED_DENIED"
            | "CXML_LINK_LOOPBACK_DENIED"
            | "CXML_LINK_LINKLOCAL_DENIED"
            | "CXML_LINK_PRIVATE_DENIED"
            | "CXML_LINK_MULTICAST_DENIED"
    )
}

fn extract_host(authority: &str) -> &str {
    if let Some(after_open) = authority.strip_prefix('[') {
        after_open.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    }
}

fn normalize_host(host: &str) -> String {
    let mut trimmed = host.trim();
    if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed.len() >= 2 {
        trimmed = trimmed
            .get(1..trimmed.len().saturating_sub(1))
            .unwrap_or("");
    }
    trimmed.trim_end_matches('.').to_ascii_lowercase()
}

fn try_parse_ip_host(host: &str) -> Option<IpAddr> {
    let without_zone = match host.find('%') {
        Some(idx) => host.get(..idx).unwrap_or(host),
        None => host,
    };
    without_zone.parse::<IpAddr>().ok()
}

fn is_localhost_name(host: &str) -> bool {
    host == "localhost" || host.ends_with(".localhost")
}

fn unmap_ipv4_mapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

fn matches_unspecified(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            IpCidr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 8).contains(IpAddr::V4(v4))
        }
        IpAddr::V6(v6) => v6.is_unspecified(),
    }
}

fn matches_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.is_loopback(),
    }
}

fn matches_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => IpCidr::new(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10)
            .contains(IpAddr::V6(v6)),
    }
}

fn matches_private_or_reserved(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_broadcast()
                || IpCidr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)), 10)
                    .contains(IpAddr::V4(v4))
                || IpCidr::new(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 0)), 15)
                    .contains(IpAddr::V4(v4))
                || IpCidr::new(IpAddr::V4(Ipv4Addr::new(240, 0, 0, 0)), 4).contains(IpAddr::V4(v4))
        }
        IpAddr::V6(v6) => {
            IpCidr::new(IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7)
                .contains(IpAddr::V6(v6))
                || IpCidr::new(IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0)), 96)
                    .contains(IpAddr::V6(v6))
                || IpCidr::new(
                    IpAddr::V6(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0)),
                    96,
                )
                .contains(IpAddr::V6(v6))
        }
    }
}

fn matches_multicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_multicast(),
        IpAddr::V6(v6) => v6.is_multicast(),
    }
}
