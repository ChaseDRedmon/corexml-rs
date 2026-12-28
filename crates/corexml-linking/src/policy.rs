//! Deny-by-default SSRF-safe external link policy with private/loopback/link-local/ULA blocking
//! and IPv4-mapped IPv6 unmapping.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::error::{LinkingError, LinkingFailureKind};

/// IPv4 or IPv6 CIDR prefix used by [`AllowlistedLinkPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpCidr {
    network: IpAddr,
    prefix_len: u8,
}

impl IpCidr {
    /// Creates a new CIDR range (clamping prefix length to 32 for IPv4 or 128 for IPv6).
    #[must_use]
    pub const fn new(network: IpAddr, prefix_len: u8) -> Self {
        let clamped = match network {
            IpAddr::V4(_) if prefix_len > 32 => 32,
            IpAddr::V6(_) if prefix_len > 128 => 128,
            _ => prefix_len,
        };
        Self {
            network,
            prefix_len: clamped,
        }
    }

    /// Returns `true` when `ip` falls inside this CIDR range.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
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

/// Explicit allowlist policy blocking loopback, RFC 1918, CGNAT, link-local (cloud metadata),
/// IPv6 ULA, multicast, unspecified, and IPv4-mapped IPv6 bypasses by default.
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
    /// Allows an explicit lowercase hostname.
    #[must_use]
    pub fn allow_host(mut self, host: &str) -> Self {
        self.allowed_hosts.insert(host.trim().to_ascii_lowercase());
        self
    }

    /// Allows an explicit scheme (e.g. `"https"`).
    #[must_use]
    pub fn allow_scheme(mut self, scheme: &str) -> Self {
        self.allowed_schemes
            .insert(scheme.trim().to_ascii_lowercase());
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
        let trimmed = uri.trim();
        let Some((raw_scheme, rest)) = trimmed.split_once(':') else {
            return Err(LinkingError::new(
                LinkingFailureKind::ExternalLinkDenied,
                "CXML_LINK_BAD_URI",
            ));
        };
        let scheme = raw_scheme.to_ascii_lowercase();
        if !self.allowed_schemes.contains(&scheme) {
            return Err(LinkingError::new(
                LinkingFailureKind::ExternalLinkDenied,
                "CXML_LINK_SCHEME_DENIED",
            ));
        }
        let Some(after_slashes) = rest.strip_prefix("//") else {
            return Err(LinkingError::new(
                LinkingFailureKind::ExternalLinkDenied,
                "CXML_LINK_NO_AUTHORITY",
            ));
        };
        let authority = after_slashes.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('@') || authority.contains('\\') || authority.is_empty() {
            return Err(LinkingError::new(
                LinkingFailureKind::ExternalLinkDenied,
                "CXML_LINK_BAD_AUTHORITY",
            ));
        }
        let host = extract_host(authority);
        if host.is_empty() {
            return Err(LinkingError::new(
                LinkingFailureKind::ExternalLinkDenied,
                "CXML_LINK_BAD_HOST",
            ));
        }
        let host_lower = host.to_ascii_lowercase();
        if let Ok(literal_ip) = host.parse::<IpAddr>() {
            let unmapped = unmap_ipv4_mapped(literal_ip);
            if self.block_private_ips && is_blocked_ssrf_ip(unmapped) {
                return Err(LinkingError::new(
                    LinkingFailureKind::SsrfBlocked,
                    "CXML_LINK_SSRF_IP",
                ));
            }
            if !self.allowed_hosts.contains(&host_lower)
                && !self.allowed_cidrs.iter().any(|c| c.contains(unmapped))
            {
                return Err(LinkingError::new(
                    LinkingFailureKind::ExternalLinkDenied,
                    "CXML_LINK_HOST_DENIED",
                ));
            }
        } else if !self.allowed_hosts.contains(&host_lower) {
            return Err(LinkingError::new(
                LinkingFailureKind::ExternalLinkDenied,
                "CXML_LINK_HOST_DENIED",
            ));
        }

        if let Some(ip) = resolved_ip {
            let unmapped = unmap_ipv4_mapped(ip);
            if self.block_private_ips && is_blocked_ssrf_ip(unmapped) {
                return Err(LinkingError::new(
                    LinkingFailureKind::SsrfBlocked,
                    "CXML_LINK_SSRF_IP",
                ));
            }
        }
        Ok(())
    }
}

fn extract_host(authority: &str) -> &str {
    if let Some(after_open) = authority.strip_prefix('[') {
        after_open.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    }
}

fn unmap_ipv4_mapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

fn is_blocked_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || IpCidr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)), 10)
                    .contains(IpAddr::V4(v4))
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || IpCidr::new(IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7)
                    .contains(IpAddr::V6(v6))
                || IpCidr::new(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10)
                    .contains(IpAddr::V6(v6))
        }
    }
}
