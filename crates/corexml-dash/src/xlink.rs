//! Deny-by-default SSRF and cycle-guarded `xlink:href` remote Period policy for DASH MPDs.

use std::collections::HashSet;
use std::sync::Arc;

use corexml_linking::{AllowlistedLinkPolicy, ExternalLinkPolicy};

use crate::codec::DashMpdReader;
use crate::error::{DashError, DashLimits};
use crate::models::DashMpd;

type VirtualLinkProvider = Arc<dyn Fn(&str) -> Option<Vec<u8>> + Send + Sync>;

/// Deny-by-default SSRF-safe policy governing `xlink:href` resolution on DASH `<Period>` elements.
#[derive(Clone)]
pub struct DashXLinkPolicy {
    allow_external_links: bool,
    allowlist: Option<AllowlistedLinkPolicy>,
    provider: Option<VirtualLinkProvider>,
    max_depth: usize,
    max_expansions: usize,
}

impl std::fmt::Debug for DashXLinkPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DashXLinkPolicy")
            .field("allow_external_links", &self.allow_external_links)
            .field("has_allowlist", &self.allowlist.is_some())
            .field("has_provider", &self.provider.is_some())
            .field("max_depth", &self.max_depth)
            .field("max_expansions", &self.max_expansions)
            .finish()
    }
}

impl Default for DashXLinkPolicy {
    fn default() -> Self {
        Self::deny_all()
    }
}

impl DashXLinkPolicy {
    /// Returns a fail-closed policy denying all external `xlink:href` targets.
    #[must_use]
    pub fn deny_all() -> Self {
        Self {
            allow_external_links: false,
            allowlist: None,
            provider: None,
            max_depth: 4,
            max_expansions: 16,
        }
    }

    /// Configures an allowlisted offline provider policy with bounded recursion and expansions.
    #[must_use]
    pub fn with_allowlist_and_provider<F>(
        allowlist: AllowlistedLinkPolicy,
        provider: F,
        max_depth: usize,
        max_expansions: usize,
    ) -> Self
    where
        F: Fn(&str) -> Option<Vec<u8>> + Send + Sync + 'static,
    {
        Self {
            allow_external_links: true,
            allowlist: Some(allowlist),
            provider: Some(Arc::new(provider)),
            max_depth,
            max_expansions,
        }
    }

    /// Validates whether `href` is permitted by this policy.
    pub fn check_href(&self, href: &str) -> Result<(), DashError> {
        let lower = href.trim().to_ascii_lowercase();
        if lower.is_empty() {
            return Err(DashError::new(
                "DASH_XLINK_EMPTY",
                "Empty xlink:href target rejected.",
            ));
        }
        if lower.starts_with("file:")
            || lower.starts_with("javascript:")
            || lower.starts_with("data:")
            || href.contains("..")
            || href.contains('\\')
        {
            return Err(DashError::new(
                "DASH_XLINK_DENIED",
                "Unsafe xlink:href target denied by SSRF policy.",
            ));
        }
        if !self.allow_external_links {
            return Err(DashError::new(
                "DASH_XLINK_DENIED",
                "External xlink:href resolution is disabled by default.",
            ));
        }
        let Some(ref allowlist) = self.allowlist else {
            return Err(DashError::new(
                "DASH_XLINK_DENIED",
                "No link allowlist is configured for xlink:href resolution.",
            ));
        };
        allowlist.check_link(href, None).map_err(|_| {
            DashError::new(
                "DASH_XLINK_DENIED",
                "External xlink:href target rejected by allowlist policy.",
            )
        })
    }

    /// Resolves `xlink:href` references across `mpd.periods` with depth, expansion, and cycle caps.
    pub fn resolve_period_xlinks(
        &self,
        mpd: &DashMpd,
        limits: &DashLimits,
    ) -> Result<DashMpd, DashError> {
        limits.validate()?;
        let max_depth = self.max_depth.min(limits.max_xlink_depth);
        let max_expansions = self.max_expansions.min(limits.max_xlink_expansions);
        let mut expansions = 0usize;
        let mut out = mpd.clone();
        let mut resolved_periods = Vec::with_capacity(mpd.periods.len());
        for period in &mpd.periods {
            if let Some(ref href) = period.xlink_href {
                let mut stack = HashSet::new();
                self.expand_period(
                    href,
                    0,
                    max_depth,
                    max_expansions,
                    &mut expansions,
                    &mut stack,
                    limits,
                    &mut resolved_periods,
                )?;
            } else {
                resolved_periods.push(period.clone());
            }
        }
        if resolved_periods.len() > limits.max_periods {
            return Err(DashError::new(
                "DASH_LIMIT_PERIODS",
                "Resolved Period count exceeds max_periods.",
            ));
        }
        out.periods = resolved_periods;
        Ok(out)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "internal recursive helper tracking depth, budget, and cycle stack"
    )]
    fn expand_period(
        &self,
        href: &str,
        depth: usize,
        max_depth: usize,
        max_expansions: usize,
        expansions: &mut usize,
        stack: &mut HashSet<String>,
        limits: &DashLimits,
        out: &mut Vec<crate::models::DashPeriod>,
    ) -> Result<(), DashError> {
        self.check_href(href)?;
        if depth >= max_depth {
            return Err(DashError::new(
                "DASH_XLINK_MAX_DEPTH",
                "Remote Period xlink:href recursion exceeded max_xlink_depth.",
            ));
        }
        if !stack.insert(href.to_owned()) {
            return Err(DashError::new(
                "DASH_XLINK_CYCLE",
                "Cyclic remote Period xlink:href reference detected.",
            ));
        }
        *expansions = expansions.saturating_add(1);
        if *expansions > max_expansions {
            let _ = stack.remove(href);
            return Err(DashError::new(
                "DASH_XLINK_MAX_EXPANSIONS",
                "Remote Period xlink:href expansions exceeded max_xlink_expansions.",
            ));
        }
        let Some(ref provider) = self.provider else {
            let _ = stack.remove(href);
            return Err(DashError::new(
                "DASH_XLINK_NO_PROVIDER",
                "No offline provider configured to fetch remote Period.",
            ));
        };
        let Some(bytes) = provider(href) else {
            let _ = stack.remove(href);
            return Err(DashError::new(
                "DASH_XLINK_NOT_FOUND",
                "Remote Period target was not found by offline provider.",
            ));
        };
        let remote_mpd = DashMpdReader::read_utf8(&bytes, limits)?;
        for rp in remote_mpd.periods {
            if let Some(ref nested) = rp.xlink_href {
                self.expand_period(
                    nested,
                    depth.saturating_add(1),
                    max_depth,
                    max_expansions,
                    expansions,
                    stack,
                    limits,
                    out,
                )?;
            } else {
                out.push(rp);
            }
        }
        let _ = stack.remove(href);
        Ok(())
    }
}
