//! OASIS XML Catalogs 1.1 parser, identifier normalization, and precedence resolver.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use corexml_core::{
    ScrubbedBuf, Utf8XmlReaderOptions, XmlProcessingFailureKind, is_xml_whitespace,
};
use corexml_dom::{XML_NS_URI, XmlDocument, XmlDocumentOptions, XmlElementView};

use crate::error::{XmlCatalogError, XmlCatalogFailureKind};
use crate::options::{XmlCatalogOptions, XmlCatalogPrefer};
use crate::path_guard::{confine_filesystem_path, read_bounded_file, resolve_relative_uri};

/// Normative OASIS XML Catalogs 1.1 XML namespace URI.
pub const CATALOG_NAMESPACE: &str = "urn:oasis:names:tc:entity:xmlns:xml:catalog";

/// Compiled, immutable, thread-safe OASIS XML Catalogs 1.1 lookup graph.
#[derive(Debug, Clone)]
pub struct XmlCatalog {
    base_uri: String,
    default_prefer: XmlCatalogPrefer,
    entry_count: usize,
    public_exact: HashMap<String, String>,
    system_exact: HashMap<String, String>,
    system_rewrites: Vec<(String, String)>,
    system_suffixes: Vec<(String, String)>,
    delegate_public: Vec<(String, XmlCatalog)>,
    delegate_system: Vec<(String, XmlCatalog)>,
    uri_exact: HashMap<String, String>,
    uri_rewrites: Vec<(String, String)>,
    uri_suffixes: Vec<(String, String)>,
    delegate_uri: Vec<(String, XmlCatalog)>,
    next_catalogs: Vec<XmlCatalog>,
    /// Public entries tagged with `prefer="public"` vs `prefer="system"` (for external lookups).
    public_exact_prefer_public: HashMap<String, String>,
    delegate_public_prefer_public: Vec<(String, XmlCatalog)>,
}

impl XmlCatalog {
    /// Returns an empty catalog with default options.
    #[must_use]
    pub fn empty() -> Self {
        Self::empty_with_options(XmlCatalogOptions::default(), String::new())
    }

    fn empty_with_options(options: XmlCatalogOptions, base_uri: String) -> Self {
        Self {
            default_prefer: options.default_prefer,
            base_uri,
            entry_count: 0,
            public_exact: HashMap::new(),
            system_exact: HashMap::new(),
            system_rewrites: Vec::new(),
            system_suffixes: Vec::new(),
            delegate_public: Vec::new(),
            delegate_system: Vec::new(),
            uri_exact: HashMap::new(),
            uri_rewrites: Vec::new(),
            uri_suffixes: Vec::new(),
            delegate_uri: Vec::new(),
            next_catalogs: Vec::new(),
            public_exact_prefer_public: HashMap::new(),
            delegate_public_prefer_public: Vec::new(),
        }
    }

    /// Returns the logical base URI of this catalog.
    #[must_use]
    pub fn base_uri(&self) -> &str {
        &self.base_uri
    }

    /// Returns the effective default `prefer` mode for this catalog.
    #[must_use]
    pub const fn default_prefer(&self) -> XmlCatalogPrefer {
        self.default_prefer
    }

    /// Returns the total entry count compiled into this catalog graph.
    #[must_use]
    pub const fn entry_count(&self) -> usize {
        self.entry_count
    }

    /// Parses an OASIS XML Catalogs 1.1 document from UTF-8 bytes without external loading.
    pub fn parse(
        utf8_xml: &[u8],
        options: &XmlCatalogOptions,
        base_uri: Option<&str>,
    ) -> Result<Self, XmlCatalogError> {
        Self::parse_with_loader(utf8_xml, options, base_uri, &|_| None)
    }

    /// Parses an OASIS XML Catalogs 1.1 document using a caller-supplied offline catalog loader
    /// for `<delegate*>` and `<nextCatalog>` entries (enforcing depth and cycle guards).
    pub fn parse_with_loader(
        utf8_xml: &[u8],
        options: &XmlCatalogOptions,
        base_uri: Option<&str>,
        loader: &dyn Fn(&str) -> Option<ScrubbedBuf>,
    ) -> Result<Self, XmlCatalogError> {
        let mut active = HashSet::new();
        let root_id = base_uri.unwrap_or("<root>").to_owned();
        active.insert(root_id);
        let mut total_entries = 0usize;
        Self::parse_inner(
            utf8_xml,
            options,
            base_uri,
            loader,
            &mut active,
            0,
            0,
            &mut total_entries,
        )
    }

    /// Loads and compiles an OASIS XML Catalogs 1.1 graph strictly jailed inside `root_directory`.
    pub fn load_from_directory(
        root_directory: &Path,
        catalog_relative_path: &str,
        options: &XmlCatalogOptions,
    ) -> Result<Self, XmlCatalogError> {
        let canonical_root = fs::canonicalize(root_directory).map_err(|_| {
            XmlCatalogError::new(
                XmlCatalogFailureKind::IoError,
                "CXML_CAT_ROOT_OPEN",
                "Failed to open catalog root directory.",
            )
        })?;
        let Some(entry_path) = confine_filesystem_path(&canonical_root, catalog_relative_path)?
        else {
            return Err(XmlCatalogError::with_uri(
                XmlCatalogFailureKind::ResourceNotFound,
                "CXML_CAT_NOT_FOUND",
                "Catalog entry file was not found inside confined root.",
                options.sanitize_uri(Some(catalog_relative_path)),
            ));
        };
        let bytes = read_bounded_file(&entry_path, options.max_catalog_bytes)?;
        let loader = |target: &str| -> Option<ScrubbedBuf> {
            let path = confine_filesystem_path(&canonical_root, target).ok()??;
            read_bounded_file(&path, options.max_catalog_bytes).ok()
        };
        Self::parse_with_loader(
            bytes.as_slice(),
            options,
            Some(catalog_relative_path),
            &loader,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_inner(
        utf8_xml: &[u8],
        options: &XmlCatalogOptions,
        base_uri: Option<&str>,
        loader: &dyn Fn(&str) -> Option<ScrubbedBuf>,
        active_chain: &mut HashSet<String>,
        delegation_depth: usize,
        next_depth: usize,
        total_entries: &mut usize,
    ) -> Result<Self, XmlCatalogError> {
        if utf8_xml.len() > options.max_catalog_bytes {
            return Err(XmlCatalogError::with_uri(
                XmlCatalogFailureKind::LimitExceeded,
                "CXML_CAT_LIMIT_BYTES",
                "Catalog document exceeds max_catalog_bytes.",
                options.sanitize_uri(base_uri),
            ));
        }
        let doc_opts = XmlDocumentOptions {
            reader_options: Utf8XmlReaderOptions {
                max_document_bytes: options.max_catalog_bytes,
                allow_dtd: false,
                ..Utf8XmlReaderOptions::default()
            },
            max_document_bytes: options.max_catalog_bytes,
            ..XmlDocumentOptions::default()
        };
        let doc = XmlDocument::parse(utf8_xml, doc_opts).map_err(|err| {
            let kind = match err.kind {
                XmlProcessingFailureKind::DtdProhibited => XmlCatalogFailureKind::DtdProhibited,
                XmlProcessingFailureKind::MaxSizeExceeded
                | XmlProcessingFailureKind::MaxDepthExceeded => {
                    XmlCatalogFailureKind::LimitExceeded
                }
                _ => XmlCatalogFailureKind::SyntaxError,
            };
            XmlCatalogError::with_uri(
                kind,
                "CXML_CAT_PARSE_ERROR",
                err.message,
                options.sanitize_uri(base_uri),
            )
        })?;

        let root = doc.root();
        if root.local_name() != "catalog" || root.namespace_uri() != CATALOG_NAMESPACE {
            return Err(XmlCatalogError::with_uri(
                XmlCatalogFailureKind::InvalidEntry,
                "CXML_CAT_INVALID_ROOT",
                "Expected <catalog> root element in OASIS XML Catalogs 1.1 namespace.",
                options.sanitize_uri(base_uri),
            ));
        }

        let catalog_base = match root.attribute("base", XML_NS_URI) {
            Some(b) => resolve_relative_uri(base_uri, b)?,
            None => base_uri.unwrap_or("").to_owned(),
        };
        let root_prefer = parse_prefer(root.attribute("prefer", ""), options.default_prefer)?;

        let mut catalog = Self::empty_with_options(*options, catalog_base.clone());
        catalog.default_prefer = root_prefer;

        let mut stack: Vec<(XmlElementView<'_>, XmlCatalogPrefer, String)> =
            vec![(root, root_prefer, catalog_base)];
        while let Some((container, prefer, cur_base)) = stack.pop() {
            for child in container.child_elements() {
                if child.namespace_uri() != CATALOG_NAMESPACE {
                    continue;
                }
                let entry_base = match child.attribute("base", XML_NS_URI) {
                    Some(b) => resolve_relative_uri(Some(cur_base.as_str()), b)?,
                    None => cur_base.clone(),
                };
                match child.local_name() {
                    "group" => {
                        let g_prefer = parse_prefer(child.attribute("prefer", ""), prefer)?;
                        stack.push((child, g_prefer, entry_base));
                    }
                    "public" => {
                        charge_entry(total_entries, options.max_entries)?;
                        let pub_id = normalize_public_id(req_attr(child, "publicId")?);
                        let target = resolve_relative_uri(
                            Some(entry_base.as_str()),
                            req_attr(child, "uri")?,
                        )?;
                        catalog
                            .public_exact
                            .entry(pub_id.clone())
                            .or_insert_with(|| target.clone());
                        if prefer == XmlCatalogPrefer::Public {
                            catalog
                                .public_exact_prefer_public
                                .entry(pub_id)
                                .or_insert(target);
                        }
                    }
                    "system" => {
                        charge_entry(total_entries, options.max_entries)?;
                        let sys_id = normalize_uri(req_attr(child, "systemId")?);
                        let target = resolve_relative_uri(
                            Some(entry_base.as_str()),
                            req_attr(child, "uri")?,
                        )?;
                        catalog.system_exact.entry(sys_id).or_insert(target);
                    }
                    "rewriteSystem" => {
                        charge_entry(total_entries, options.max_entries)?;
                        let prefix = normalize_uri(req_attr(child, "systemIdStartString")?);
                        let rewrite = resolve_relative_uri(
                            Some(entry_base.as_str()),
                            req_attr(child, "rewritePrefix")?,
                        )?;
                        catalog.system_rewrites.push((prefix, rewrite));
                    }
                    "systemSuffix" => {
                        charge_entry(total_entries, options.max_entries)?;
                        let suffix = normalize_uri(req_attr(child, "systemIdSuffix")?);
                        let target = resolve_relative_uri(
                            Some(entry_base.as_str()),
                            req_attr(child, "uri")?,
                        )?;
                        catalog.system_suffixes.push((suffix, target));
                    }
                    "uri" => {
                        charge_entry(total_entries, options.max_entries)?;
                        let name = normalize_uri(req_attr(child, "name")?);
                        let target = resolve_relative_uri(
                            Some(entry_base.as_str()),
                            req_attr(child, "uri")?,
                        )?;
                        catalog.uri_exact.entry(name).or_insert(target);
                    }
                    "rewriteURI" => {
                        charge_entry(total_entries, options.max_entries)?;
                        let prefix = normalize_uri(req_attr(child, "uriStartString")?);
                        let rewrite = resolve_relative_uri(
                            Some(entry_base.as_str()),
                            req_attr(child, "rewritePrefix")?,
                        )?;
                        catalog.uri_rewrites.push((prefix, rewrite));
                    }
                    "uriSuffix" => {
                        charge_entry(total_entries, options.max_entries)?;
                        let suffix = normalize_uri(req_attr(child, "uriSuffix")?);
                        let target = resolve_relative_uri(
                            Some(entry_base.as_str()),
                            req_attr(child, "uri")?,
                        )?;
                        catalog.uri_suffixes.push((suffix, target));
                    }
                    "delegatePublic" | "delegateSystem" | "delegateURI" => {
                        charge_entry(total_entries, options.max_entries)?;
                        let next_del = delegation_depth.saturating_add(1);
                        if next_del > options.max_delegation_depth {
                            return Err(XmlCatalogError::new(
                                XmlCatalogFailureKind::MaxDelegationDepthExceeded,
                                "CXML_CAT_LIMIT_DELEGATION",
                                "Maximum catalog delegation depth exceeded.",
                            ));
                        }
                        let start_attr = match child.local_name() {
                            "delegatePublic" => "publicIdStartString",
                            "delegateSystem" => "systemIdStartString",
                            _ => "uriStartString",
                        };
                        let raw_prefix = req_attr(child, start_attr)?;
                        let prefix = if child.local_name() == "delegatePublic" {
                            normalize_public_id(raw_prefix)
                        } else {
                            normalize_uri(raw_prefix)
                        };
                        let target = resolve_relative_uri(
                            Some(entry_base.as_str()),
                            req_attr(child, "catalog")?,
                        )?;
                        let sub = load_child_catalog(
                            &target,
                            options,
                            loader,
                            active_chain,
                            next_del,
                            next_depth,
                            total_entries,
                        )?;
                        match child.local_name() {
                            "delegatePublic" => {
                                catalog.delegate_public.push((prefix.clone(), sub.clone()));
                                if prefer == XmlCatalogPrefer::Public {
                                    catalog.delegate_public_prefer_public.push((prefix, sub));
                                }
                            }
                            "delegateSystem" => catalog.delegate_system.push((prefix, sub)),
                            _ => catalog.delegate_uri.push((prefix, sub)),
                        }
                    }
                    "nextCatalog" => {
                        charge_entry(total_entries, options.max_entries)?;
                        let next_n = next_depth.saturating_add(1);
                        if next_n > options.max_next_catalog_depth {
                            return Err(XmlCatalogError::new(
                                XmlCatalogFailureKind::MaxNextCatalogDepthExceeded,
                                "CXML_CAT_LIMIT_NEXT_CATALOG",
                                "Maximum nextCatalog depth exceeded.",
                            ));
                        }
                        let target = resolve_relative_uri(
                            Some(entry_base.as_str()),
                            req_attr(child, "catalog")?,
                        )?;
                        let sub = load_child_catalog(
                            &target,
                            options,
                            loader,
                            active_chain,
                            delegation_depth,
                            next_n,
                            total_entries,
                        )?;
                        catalog.next_catalogs.push(sub);
                    }
                    _ => {}
                }
            }
        }

        // Longest prefix/suffix wins per OASIS XML Catalogs 1.1 §7.1–§7.2.
        catalog
            .system_rewrites
            .sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        catalog
            .system_suffixes
            .sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        catalog
            .delegate_system
            .sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        catalog
            .delegate_public
            .sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        catalog
            .delegate_public_prefer_public
            .sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        catalog
            .uri_rewrites
            .sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        catalog
            .uri_suffixes
            .sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        catalog
            .delegate_uri
            .sort_by_key(|a| std::cmp::Reverse(a.0.len()));

        catalog.entry_count = *total_entries;
        Ok(catalog)
    }

    /// Resolves an external identifier pair `(public_id, system_id)` per OASIS §7.1.
    #[must_use]
    pub fn resolve_external(
        &self,
        public_id: Option<&str>,
        system_id: Option<&str>,
    ) -> Option<String> {
        let norm_sys = system_id.map(normalize_uri);
        let norm_pub = public_id.map(normalize_public_id);

        if let Some(sys) = norm_sys.as_deref()
            && let Some(hit) = self.resolve_system_local(sys)
        {
            return Some(hit);
        }
        if let Some(pub_id) = norm_pub.as_deref() {
            let hit = if norm_sys.is_some() {
                self.resolve_public_local_with_system(pub_id)
            } else {
                self.resolve_public_local(pub_id)
            };
            if hit.is_some() {
                return hit;
            }
        }
        for next in &self.next_catalogs {
            if let Some(hit) = next.resolve_external(public_id, system_id) {
                return Some(hit);
            }
        }
        None
    }

    /// Resolves a `systemId` per OASIS §7.1.
    #[must_use]
    pub fn resolve_system(&self, system_id: &str) -> Option<String> {
        let norm = normalize_uri(system_id);
        if let Some(hit) = self.resolve_system_local(&norm) {
            return Some(hit);
        }
        for next in &self.next_catalogs {
            if let Some(hit) = next.resolve_system(system_id) {
                return Some(hit);
            }
        }
        None
    }

    /// Resolves a `publicId` per OASIS §7.1.
    #[must_use]
    pub fn resolve_public(&self, public_id: &str) -> Option<String> {
        let norm = normalize_public_id(public_id);
        if let Some(hit) = self.resolve_public_local(&norm) {
            return Some(hit);
        }
        for next in &self.next_catalogs {
            if let Some(hit) = next.resolve_public(public_id) {
                return Some(hit);
            }
        }
        None
    }

    /// Resolves a URI reference per OASIS §7.2.
    #[must_use]
    pub fn resolve_uri(&self, uri: &str) -> Option<String> {
        let norm = normalize_uri(uri);
        if let Some(hit) = self.resolve_uri_local(&norm) {
            return Some(hit);
        }
        for next in &self.next_catalogs {
            if let Some(hit) = next.resolve_uri(uri) {
                return Some(hit);
            }
        }
        None
    }

    fn resolve_system_local(&self, sys: &str) -> Option<String> {
        if let Some(target) = self.system_exact.get(sys) {
            return Some(target.clone());
        }
        if let Some((prefix, rewrite)) = self
            .system_rewrites
            .iter()
            .find(|(p, _)| sys.starts_with(p.as_str()))
        {
            let rest = sys.get(prefix.len()..).unwrap_or("");
            return Some(format!("{rewrite}{rest}"));
        }
        if let Some((_, target)) = self
            .system_suffixes
            .iter()
            .find(|(s, _)| sys.ends_with(s.as_str()))
        {
            return Some(target.clone());
        }
        // Per OASIS §7.1.2, matching delegates stop fallback to sibling entries.
        for (prefix, sub) in &self.delegate_system {
            if sys.starts_with(prefix.as_str()) {
                return sub.resolve_system(sys);
            }
        }
        None
    }

    fn resolve_public_local(&self, pub_id: &str) -> Option<String> {
        if let Some(target) = self.public_exact.get(pub_id) {
            return Some(target.clone());
        }
        for (prefix, sub) in &self.delegate_public {
            if pub_id.starts_with(prefix.as_str()) {
                return sub.resolve_public(pub_id);
            }
        }
        None
    }

    fn resolve_public_local_with_system(&self, pub_id: &str) -> Option<String> {
        if let Some(target) = self.public_exact_prefer_public.get(pub_id) {
            return Some(target.clone());
        }
        for (prefix, sub) in &self.delegate_public_prefer_public {
            if pub_id.starts_with(prefix.as_str()) {
                return sub.resolve_public(pub_id);
            }
        }
        None
    }

    fn resolve_uri_local(&self, uri: &str) -> Option<String> {
        if let Some(target) = self.uri_exact.get(uri) {
            return Some(target.clone());
        }
        if let Some((prefix, rewrite)) = self
            .uri_rewrites
            .iter()
            .find(|(p, _)| uri.starts_with(p.as_str()))
        {
            let rest = uri.get(prefix.len()..).unwrap_or("");
            return Some(format!("{rewrite}{rest}"));
        }
        if let Some((_, target)) = self
            .uri_suffixes
            .iter()
            .find(|(s, _)| uri.ends_with(s.as_str()))
        {
            return Some(target.clone());
        }
        for (prefix, sub) in &self.delegate_uri {
            if uri.starts_with(prefix.as_str()) {
                return sub.resolve_uri(uri);
            }
        }
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn load_child_catalog(
    target: &str,
    options: &XmlCatalogOptions,
    loader: &dyn Fn(&str) -> Option<ScrubbedBuf>,
    active_chain: &mut HashSet<String>,
    delegation_depth: usize,
    next_depth: usize,
    total_entries: &mut usize,
) -> Result<XmlCatalog, XmlCatalogError> {
    if !active_chain.insert(target.to_owned()) {
        return Err(XmlCatalogError::with_uri(
            XmlCatalogFailureKind::CyclicReference,
            "CXML_CAT_CYCLE",
            "Cyclic reference detected across catalog documents.",
            options.sanitize_uri(Some(target)),
        ));
    }
    let res = match loader(target) {
        Some(bytes) => XmlCatalog::parse_inner(
            bytes.as_slice(),
            options,
            Some(target),
            loader,
            active_chain,
            delegation_depth,
            next_depth,
            total_entries,
        ),
        None => Err(XmlCatalogError::with_uri(
            XmlCatalogFailureKind::ResourceNotFound,
            "CXML_CAT_CHILD_NOT_FOUND",
            "Referenced delegate or nextCatalog document was not found.",
            options.sanitize_uri(Some(target)),
        )),
    };
    active_chain.remove(target);
    res
}

fn req_attr<'a>(elem: XmlElementView<'a>, name: &str) -> Result<&'a str, XmlCatalogError> {
    elem.attribute(name, "").ok_or_else(|| {
        XmlCatalogError::new(
            XmlCatalogFailureKind::InvalidEntry,
            "CXML_CAT_MISSING_ATTR",
            "Catalog entry is missing a required attribute.",
        )
    })
}

fn parse_prefer(
    value: Option<&str>,
    inherited: XmlCatalogPrefer,
) -> Result<XmlCatalogPrefer, XmlCatalogError> {
    match value {
        None => Ok(inherited),
        Some("public") => Ok(XmlCatalogPrefer::Public),
        Some("system") => Ok(XmlCatalogPrefer::System),
        Some(_) => Err(XmlCatalogError::new(
            XmlCatalogFailureKind::InvalidEntry,
            "CXML_CAT_INVALID_PREFER",
            "Catalog prefer attribute must be 'public' or 'system'.",
        )),
    }
}

fn charge_entry(count: &mut usize, max: usize) -> Result<(), XmlCatalogError> {
    let next = count.saturating_add(1);
    if next > max {
        return Err(XmlCatalogError::new(
            XmlCatalogFailureKind::LimitExceeded,
            "CXML_CAT_LIMIT_ENTRIES",
            "Catalog entry count exceeds max_entries.",
        ));
    }
    *count = next;
    Ok(())
}

/// Normalizes an OASIS public identifier (collapsing XML whitespace and unwrapping `urn:publicid:`).
#[must_use]
pub fn normalize_public_id(raw: &str) -> String {
    let unwrapped = if let Some(rest) = raw.strip_prefix("urn:publicid:") {
        unwrap_urn_publicid(rest)
    } else {
        raw.to_owned()
    };
    let mut out = String::with_capacity(unwrapped.len());
    let mut pending_space = false;
    let mut started = false;
    for ch in unwrapped.chars() {
        let is_ws = ch.is_ascii() && is_xml_whitespace(ch as u8);
        if is_ws {
            if started {
                pending_space = true;
            }
        } else {
            if pending_space {
                out.push(' ');
                pending_space = false;
            }
            out.push(ch);
            started = true;
        }
    }
    out
}

fn unwrap_urn_publicid(body: &str) -> String {
    body.replace('+', " ")
        .replace(':', "//")
        .replace(';', "::")
        .replace("%2B", "+")
        .replace("%3A", ":")
        .replace("%2F", "/")
        .replace("%3B", ";")
        .replace("%27", "'")
        .replace("%3F", "?")
        .replace("%23", "#")
        .replace("%25", "%")
}

/// Normalizes a URI identifier by trimming surrounding XML whitespace.
#[must_use]
pub fn normalize_uri(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut start = 0usize;
    while start < bytes.len() && bytes.get(start).is_some_and(|&b| is_xml_whitespace(b)) {
        start = start.saturating_add(1);
    }
    let mut end = bytes.len();
    while end > start
        && bytes
            .get(end.saturating_sub(1))
            .is_some_and(|&b| is_xml_whitespace(b))
    {
        end = end.saturating_sub(1);
    }
    raw.get(start..end).unwrap_or("").to_owned()
}
