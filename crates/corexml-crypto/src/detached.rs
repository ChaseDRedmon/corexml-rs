//! Explicitly caller-bound and directory-jailed detached resources for XMLDSig 1.1 signing and
//! verification (zero network I/O, zero arbitrary path traversal, zero `unsafe`).

use std::collections::HashMap;
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use aws_lc_rs::digest::Context;
use corexml_c14n::{
    XmlCanonicalizationAlgorithm, XmlCanonicalizationOptions, canonicalize_utf8_to_sink,
};
use corexml_core::{
    ScrubbedBuf, Utf8XmlReaderOptions, XmlProcessingFailureKind, decode_xsd_base64,
};

use crate::algorithms::{DigestSink, XmlDigestAlgorithm};
use crate::error::{XmlSecurityError, XmlSecurityFailureKind};
use crate::limits::XmlSecurityLimits;

/// XMLDSig Base64 decoding transform URI (`http://www.w3.org/2000/09/xmldsig#base64`).
pub const XMLDSIG_BASE64_TRANSFORM_URI: &str = "http://www.w3.org/2000/09/xmldsig#base64";

const STREAM_CHUNK_BYTES: usize = 16 * 1024;

/// Describes how a caller-bound detached resource is digested under XMLDSig.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum XmlDetachedContentKind {
    /// Raw binary octets hashed directly into `aws-lc-rs` with zero transforms.
    BinaryOctets,
    /// Base64 text decoded via the XMLDSig Base64 transform (`#base64`) before digesting.
    Base64Text,
    /// UTF-8 XML canonicalized via Exclusive/Inclusive C14N directly into a streaming digest sink.
    CanonicalizedXml,
}

/// Result of computing the XMLDSig digest for an [`XmlDetachedResource`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlDetachedDigestResult {
    /// Computed cryptographic digest bytes.
    pub digest: Vec<u8>,
    /// Number of source bytes consumed.
    pub consumed_bytes: u64,
}

/// Explicitly caller-bound detached resource for XMLDSig signing or verification.
///
/// Network and arbitrary filesystem resolution are never performed; every detached reference URI
/// must match an explicit caller binding or a directory-jailed offline catalog resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlDetachedResource {
    reference_uri: String,
    content_kind: XmlDetachedContentKind,
    payload: ScrubbedBuf,
    inclusive_namespace_prefixes: Vec<String>,
    is_content_id: bool,
}

impl XmlDetachedResource {
    /// Binds an in-memory binary MIME attachment payload to a message-local `cid:` URI
    /// (zero transforms). Requires `allow_content_id_references: true` during verification.
    pub fn for_attachment_content_id(
        content_id_uri: &str,
        octets: &[u8],
    ) -> Result<Self, XmlSecurityError> {
        validate_content_id_uri(content_id_uri)?;
        let mut payload = ScrubbedBuf::with_capacity(octets.len());
        payload.extend_from_slice(octets);
        Ok(Self {
            reference_uri: content_id_uri.to_owned(),
            content_kind: XmlDetachedContentKind::BinaryOctets,
            payload,
            inclusive_namespace_prefixes: Vec::new(),
            is_content_id: true,
        })
    }

    /// Binds raw binary octets to `reference_uri` (zero transforms).
    pub fn from_binary(reference_uri: &str, octets: &[u8]) -> Result<Self, XmlSecurityError> {
        validate_detached_reference_uri(reference_uri)?;
        let mut payload = ScrubbedBuf::with_capacity(octets.len());
        payload.extend_from_slice(octets);
        Ok(Self {
            reference_uri: reference_uri.to_owned(),
            content_kind: XmlDetachedContentKind::BinaryOctets,
            payload,
            inclusive_namespace_prefixes: Vec::new(),
            is_content_id: false,
        })
    }

    /// Binds UTF-8 Base64 text to `reference_uri` using the XMLDSig Base64 transform.
    pub fn from_base64(reference_uri: &str, base64_utf8: &[u8]) -> Result<Self, XmlSecurityError> {
        validate_detached_reference_uri(reference_uri)?;
        let mut payload = ScrubbedBuf::with_capacity(base64_utf8.len());
        payload.extend_from_slice(base64_utf8);
        Ok(Self {
            reference_uri: reference_uri.to_owned(),
            content_kind: XmlDetachedContentKind::Base64Text,
            payload,
            inclusive_namespace_prefixes: Vec::new(),
            is_content_id: false,
        })
    }

    /// Binds UTF-8 XML to `reference_uri` canonicalized via XML Canonicalization.
    pub fn from_xml(
        reference_uri: &str,
        utf8_xml: &[u8],
        inclusive_namespace_prefixes: &[&str],
    ) -> Result<Self, XmlSecurityError> {
        validate_detached_reference_uri(reference_uri)?;
        let mut payload = ScrubbedBuf::with_capacity(utf8_xml.len());
        payload.extend_from_slice(utf8_xml);
        Ok(Self {
            reference_uri: reference_uri.to_owned(),
            content_kind: XmlDetachedContentKind::CanonicalizedXml,
            payload,
            inclusive_namespace_prefixes: inclusive_namespace_prefixes
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            is_content_id: false,
        })
    }

    /// Returns the declared `<ds:Reference/@URI>` string bound to this resource.
    #[must_use]
    pub fn reference_uri(&self) -> &str {
        &self.reference_uri
    }

    /// Returns the XMLDSig processing semantics for this resource.
    #[must_use]
    pub const fn content_kind(&self) -> XmlDetachedContentKind {
        self.content_kind
    }

    /// Returns the raw resource payload bytes in zero-on-drop memory.
    #[must_use]
    pub fn payload_bytes(&self) -> &[u8] {
        self.payload.as_slice()
    }

    /// Returns optional Exclusive C14N `InclusiveNamespaces PrefixList` tokens.
    #[must_use]
    pub fn inclusive_namespace_prefixes(&self) -> &[String] {
        &self.inclusive_namespace_prefixes
    }

    /// Returns `true` if this resource was explicitly bound as a `cid:` MIME attachment.
    #[must_use]
    pub const fn is_content_id(&self) -> bool {
        self.is_content_id
    }

    /// Computes the XMLDSig digest for this resource under `limits`.
    pub fn compute_digest(
        &self,
        digest_alg: XmlDigestAlgorithm,
        c14n_alg: XmlCanonicalizationAlgorithm,
        limits: &XmlSecurityLimits,
    ) -> Result<XmlDetachedDigestResult, XmlSecurityError> {
        limits.validate()?;
        if self.payload.len() > limits.max_input_bytes {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_SEC_LIMIT_INPUT_BYTES",
            ));
        }
        let consumed = self.payload.len() as u64;
        match self.content_kind {
            XmlDetachedContentKind::BinaryOctets => Ok(XmlDetachedDigestResult {
                digest: digest_alg.digest_bytes(self.payload.as_slice()),
                consumed_bytes: consumed,
            }),
            XmlDetachedContentKind::Base64Text => {
                let text = std::str::from_utf8(self.payload.as_slice()).map_err(|_| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::InvalidInput,
                        "CXML_SEC_INVALID_BASE64",
                    )
                })?;
                let decoded =
                    decode_xsd_base64(text, limits.max_decoded_base64_bytes).map_err(|err| {
                        match err.kind {
                            XmlProcessingFailureKind::MaxSizeExceeded => XmlSecurityError::new(
                                XmlSecurityFailureKind::LimitExceeded,
                                "CXML_SEC_LIMIT_BASE64",
                            ),
                            _ => XmlSecurityError::new(
                                XmlSecurityFailureKind::InvalidInput,
                                "CXML_SEC_INVALID_BASE64",
                            ),
                        }
                    })?;
                Ok(XmlDetachedDigestResult {
                    digest: digest_alg.digest_bytes(decoded.as_slice()),
                    consumed_bytes: consumed,
                })
            }
            XmlDetachedContentKind::CanonicalizedXml => {
                let mut opts = XmlCanonicalizationOptions::new(c14n_alg)
                    .with_max_expanded_canonical_bytes(limits.max_expanded_canonical_bytes);
                if c14n_alg.is_exclusive() && !self.inclusive_namespace_prefixes.is_empty() {
                    opts = opts
                        .with_inclusive_namespace_prefixes(
                            self.inclusive_namespace_prefixes.iter().map(String::as_str),
                        )
                        .map_err(XmlSecurityError::from)?;
                }
                let mut sink = DigestSink::new(digest_alg);
                let _ = canonicalize_utf8_to_sink(
                    self.payload.as_slice(),
                    &opts,
                    Utf8XmlReaderOptions {
                        max_depth: limits.max_depth,
                        max_document_bytes: limits.max_input_bytes,
                        max_attributes_per_element: limits.max_attributes_per_element,
                        max_namespace_declarations: limits.max_namespace_bindings,
                        allow_dtd: false,
                        ..Utf8XmlReaderOptions::default()
                    },
                    &mut sink,
                )
                .map_err(XmlSecurityError::from)?;
                Ok(XmlDetachedDigestResult {
                    digest: sink.finish().as_ref().to_vec(),
                    consumed_bytes: consumed,
                })
            }
        }
    }

    /// Computes a bounded single-pass streaming digest directly from `reader`.
    ///
    /// For [`XmlDetachedContentKind::BinaryOctets`], streams in fixed 16 KiB zero-on-drop chunks
    /// with O(1) memory; for `Base64Text` and `CanonicalizedXml`, reads bounded by
    /// `limits.max_input_bytes` into a zero-on-drop buffer before decoding/canonicalizing into a
    /// streaming digest sink.
    pub fn compute_digest_from_reader<R: Read>(
        reference_uri: &str,
        content_kind: XmlDetachedContentKind,
        mut reader: R,
        digest_alg: XmlDigestAlgorithm,
        c14n_alg: XmlCanonicalizationAlgorithm,
        inclusive_prefixes: &[&str],
        limits: &XmlSecurityLimits,
    ) -> Result<XmlDetachedDigestResult, XmlSecurityError> {
        limits.validate()?;
        if starts_with_ignore_ascii_case(reference_uri, b"cid:") {
            validate_content_id_uri(reference_uri)?;
        } else {
            validate_detached_reference_uri(reference_uri)?;
        }

        if content_kind == XmlDetachedContentKind::BinaryOctets {
            let mut ctx = Context::new(digest_alg.aws_lc_algorithm());
            let mut chunk = ScrubbedBuf::with_capacity(STREAM_CHUNK_BYTES);
            chunk.extend_from_slice(&[0u8; STREAM_CHUNK_BYTES]);
            let mut consumed: u64 = 0;
            let max_bytes = limits.max_input_bytes as u64;
            loop {
                let n = reader.read(chunk.as_mut_slice()).map_err(|_| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::InvalidInput,
                        "CXML_SEC_DETACHED_IO_ERROR",
                    )
                })?;
                if n == 0 {
                    break;
                }
                consumed = consumed.saturating_add(n as u64);
                if consumed > max_bytes {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::LimitExceeded,
                        "CXML_SEC_LIMIT_INPUT_BYTES",
                    ));
                }
                if let Some(slice) = chunk.as_slice().get(..n) {
                    ctx.update(slice);
                }
            }
            return Ok(XmlDetachedDigestResult {
                digest: ctx.finish().as_ref().to_vec(),
                consumed_bytes: consumed,
            });
        }

        let buf = read_bounded_scrubbed(&mut reader, limits.max_input_bytes)?;
        let res = match content_kind {
            XmlDetachedContentKind::Base64Text => Self::from_base64(reference_uri, buf.as_slice())?,
            XmlDetachedContentKind::CanonicalizedXml => {
                Self::from_xml(reference_uri, buf.as_slice(), inclusive_prefixes)?
            }
            XmlDetachedContentKind::BinaryOctets => unreachable!(),
        };
        res.compute_digest(digest_alg, c14n_alg, limits)
    }

    /// Returns the digested/transformed bytes in zero-on-drop memory for verification selection.
    pub(crate) fn materialize_transformed_bytes(
        &self,
        c14n_alg: XmlCanonicalizationAlgorithm,
        limits: &XmlSecurityLimits,
    ) -> Result<ScrubbedBuf, XmlSecurityError> {
        limits.validate()?;
        if self.payload.len() > limits.max_input_bytes {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_SEC_LIMIT_INPUT_BYTES",
            ));
        }
        match self.content_kind {
            XmlDetachedContentKind::BinaryOctets => {
                if self.payload.len() > limits.max_expanded_canonical_bytes {
                    return Err(XmlSecurityError::new(
                        XmlSecurityFailureKind::LimitExceeded,
                        "CXML_SEC_LIMIT_CANONICAL_BYTES",
                    ));
                }
                let mut out = ScrubbedBuf::with_capacity(self.payload.len());
                out.extend_from_slice(self.payload.as_slice());
                Ok(out)
            }
            XmlDetachedContentKind::Base64Text => {
                let text = std::str::from_utf8(self.payload.as_slice()).map_err(|_| {
                    XmlSecurityError::new(
                        XmlSecurityFailureKind::InvalidInput,
                        "CXML_SEC_INVALID_BASE64",
                    )
                })?;
                decode_xsd_base64(text, limits.max_decoded_base64_bytes).map_err(|err| {
                    match err.kind {
                        XmlProcessingFailureKind::MaxSizeExceeded => XmlSecurityError::new(
                            XmlSecurityFailureKind::LimitExceeded,
                            "CXML_SEC_LIMIT_BASE64",
                        ),
                        _ => XmlSecurityError::new(
                            XmlSecurityFailureKind::InvalidInput,
                            "CXML_SEC_INVALID_BASE64",
                        ),
                    }
                })
            }
            XmlDetachedContentKind::CanonicalizedXml => {
                let mut opts = XmlCanonicalizationOptions::new(c14n_alg)
                    .with_max_expanded_canonical_bytes(limits.max_expanded_canonical_bytes);
                if c14n_alg.is_exclusive() && !self.inclusive_namespace_prefixes.is_empty() {
                    opts = opts
                        .with_inclusive_namespace_prefixes(
                            self.inclusive_namespace_prefixes.iter().map(String::as_str),
                        )
                        .map_err(XmlSecurityError::from)?;
                }
                let mut out = ScrubbedBuf::with_capacity(self.payload.len().min(65_536));
                let _ = canonicalize_utf8_to_sink(
                    self.payload.as_slice(),
                    &opts,
                    Utf8XmlReaderOptions {
                        max_depth: limits.max_depth,
                        max_document_bytes: limits.max_input_bytes,
                        max_attributes_per_element: limits.max_attributes_per_element,
                        max_namespace_declarations: limits.max_namespace_bindings,
                        allow_dtd: false,
                        ..Utf8XmlReaderOptions::default()
                    },
                    &mut out,
                )
                .map_err(XmlSecurityError::from)?;
                Ok(out)
            }
        }
    }
}

/// Offline resolver mapping declared `<ds:Reference/@URI>` values to bounded
/// [`XmlDetachedResource`] instances (never performs network I/O).
pub trait DetachedResourceResolver: fmt::Debug + Send + Sync {
    /// Resolves `reference_uri` to an explicit caller-bound or catalog-jailed resource.
    fn resolve(&self, reference_uri: &str)
    -> Result<Option<XmlDetachedResource>, XmlSecurityError>;
}

/// Explicit caller-bound in-memory [`DetachedResourceResolver`].
#[derive(Debug, Clone, Default)]
pub struct InMemoryDetachedResourceResolver {
    resources: HashMap<String, XmlDetachedResource>,
}

impl InMemoryDetachedResourceResolver {
    /// Creates an empty in-memory resolver.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts an [`XmlDetachedResource`] keyed by its validated `reference_uri`.
    pub fn insert(&mut self, resource: XmlDetachedResource) {
        self.resources
            .insert(resource.reference_uri.clone(), resource);
    }

    /// Builder-style insertion returning `self`.
    #[must_use]
    pub fn with_resource(mut self, resource: XmlDetachedResource) -> Self {
        self.insert(resource);
        self
    }
}

impl DetachedResourceResolver for InMemoryDetachedResourceResolver {
    fn resolve(
        &self,
        reference_uri: &str,
    ) -> Result<Option<XmlDetachedResource>, XmlSecurityError> {
        Ok(self.resources.get(reference_uri).cloned())
    }
}

#[derive(Debug, Clone)]
struct CatalogEntry {
    relative_path: String,
    content_kind: XmlDetachedContentKind,
}

/// Offline directory-jailed and catalog-mapped [`DetachedResourceResolver`].
///
/// Confines all file lookups strictly inside a canonicalized root directory, permanently blocking
/// URI schemes (`http:`, `https:`, `file:`, `ftp:`, `data:`, `cid:`), `..` traversal, absolute
/// paths, NUL bytes, symlink escapes, and oversized files.
#[derive(Debug, Clone)]
pub struct DirectoryJailedDetachedResourceResolver {
    canonical_root: PathBuf,
    max_resource_bytes: usize,
    default_content_kind: XmlDetachedContentKind,
    catalog_mappings: HashMap<String, CatalogEntry>,
    strict_catalog_only: bool,
}

impl DirectoryJailedDetachedResourceResolver {
    /// Creates a new directory-jailed resolver rooted at `root_dir` with a hard byte cap.
    pub fn new(
        root_dir: impl AsRef<Path>,
        max_resource_bytes: usize,
    ) -> Result<Self, XmlSecurityError> {
        if max_resource_bytes == 0 {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_LIMIT",
            ));
        }
        let canonical_root = fs::canonicalize(root_dir.as_ref()).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_JAIL_ROOT",
            )
        })?;
        if !canonical_root.is_dir() {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_INVALID_JAIL_ROOT",
            ));
        }
        Ok(Self {
            canonical_root,
            max_resource_bytes,
            default_content_kind: XmlDetachedContentKind::BinaryOctets,
            catalog_mappings: HashMap::new(),
            strict_catalog_only: false,
        })
    }

    /// Sets the default [`XmlDetachedContentKind`] used for direct jailed relative paths.
    #[must_use]
    pub const fn with_default_content_kind(mut self, kind: XmlDetachedContentKind) -> Self {
        self.default_content_kind = kind;
        self
    }

    /// Adds an explicit offline catalog mapping from logical `reference_uri` to a jailed
    /// `relative_path` inside the root directory.
    pub fn with_catalog_mapping(
        mut self,
        reference_uri: impl Into<String>,
        relative_path: impl Into<String>,
        content_kind: XmlDetachedContentKind,
    ) -> Result<Self, XmlSecurityError> {
        let uri = reference_uri.into();
        let rel = relative_path.into();
        validate_detached_reference_uri(&uri)?;
        validate_relative_jailed_path(&rel)?;
        self.catalog_mappings.insert(
            uri,
            CatalogEntry {
                relative_path: rel,
                content_kind,
            },
        );
        Ok(self)
    }

    /// When `true`, resolves ONLY explicitly registered catalog mappings (rejecting unmapped
    /// relative paths fail-closed).
    #[must_use]
    pub const fn with_strict_catalog_only(mut self, strict: bool) -> Self {
        self.strict_catalog_only = strict;
        self
    }
}

impl DetachedResourceResolver for DirectoryJailedDetachedResourceResolver {
    fn resolve(
        &self,
        reference_uri: &str,
    ) -> Result<Option<XmlDetachedResource>, XmlSecurityError> {
        validate_detached_reference_uri(reference_uri)?;

        let (rel_path, kind) = if let Some(entry) = self.catalog_mappings.get(reference_uri) {
            (entry.relative_path.as_str(), entry.content_kind)
        } else if self.strict_catalog_only {
            return Ok(None);
        } else {
            validate_relative_jailed_path(reference_uri)?;
            (reference_uri, self.default_content_kind)
        };

        let candidate = self.canonical_root.join(rel_path);
        let Ok(canonical_target) = fs::canonicalize(&candidate) else {
            return Ok(None);
        };
        if !canonical_target.starts_with(&self.canonical_root) {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::ProfileMismatch,
                "CXML_SEC_PATH_TRAVERSAL",
            ));
        }
        if !canonical_target.is_file() {
            return Ok(None);
        }

        let mut file = File::open(&canonical_target).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_DETACHED_IO_ERROR",
            )
        })?;
        let data = read_bounded_scrubbed(&mut file, self.max_resource_bytes)?;
        let resource = match kind {
            XmlDetachedContentKind::BinaryOctets => {
                XmlDetachedResource::from_binary(reference_uri, data.as_slice())?
            }
            XmlDetachedContentKind::Base64Text => {
                XmlDetachedResource::from_base64(reference_uri, data.as_slice())?
            }
            XmlDetachedContentKind::CanonicalizedXml => {
                XmlDetachedResource::from_xml(reference_uri, data.as_slice(), &[])?
            }
        };
        Ok(Some(resource))
    }
}

fn read_bounded_scrubbed<R: Read>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<ScrubbedBuf, XmlSecurityError> {
    let limit_plus_one = (max_bytes as u64).saturating_add(1);
    let mut limited = reader.take(limit_plus_one);
    let mut out = ScrubbedBuf::with_capacity(max_bytes.min(STREAM_CHUNK_BYTES));
    let mut chunk = ScrubbedBuf::with_capacity(STREAM_CHUNK_BYTES);
    chunk.extend_from_slice(&[0u8; STREAM_CHUNK_BYTES]);
    loop {
        let n = limited.read(chunk.as_mut_slice()).map_err(|_| {
            XmlSecurityError::new(
                XmlSecurityFailureKind::InvalidInput,
                "CXML_SEC_DETACHED_IO_ERROR",
            )
        })?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_bytes {
            return Err(XmlSecurityError::new(
                XmlSecurityFailureKind::LimitExceeded,
                "CXML_SEC_LIMIT_INPUT_BYTES",
            ));
        }
        if let Some(slice) = chunk.as_slice().get(..n) {
            out.extend_from_slice(slice);
        }
    }
    Ok(out)
}

#[inline]
pub(crate) fn starts_with_ignore_ascii_case(s: &str, prefix: &[u8]) -> bool {
    s.as_bytes()
        .get(..prefix.len())
        .is_some_and(|p| p.eq_ignore_ascii_case(prefix))
}

pub(crate) fn validate_content_id_uri(uri: &str) -> Result<(), XmlSecurityError> {
    if !starts_with_ignore_ascii_case(uri, b"cid:") {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_INVALID_CID_URI",
        ));
    }
    let rest = uri.get(4..).unwrap_or("");
    if rest.is_empty()
        || uri.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || uri.contains('#')
        || uri.contains("..")
    {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_INVALID_CID_URI",
        ));
    }
    Ok(())
}

pub(crate) fn validate_detached_reference_uri(uri: &str) -> Result<(), XmlSecurityError> {
    if uri.is_empty()
        || uri.starts_with('#')
        || uri.bytes().any(|b| b <= 0x1f || b == 0x7f || b == 0)
    {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_INVALID_DETACHED_URI",
        ));
    }
    if starts_with_ignore_ascii_case(uri, b"http://")
        || starts_with_ignore_ascii_case(uri, b"https://")
        || starts_with_ignore_ascii_case(uri, b"file://")
        || starts_with_ignore_ascii_case(uri, b"ftp://")
        || starts_with_ignore_ascii_case(uri, b"data:")
        || starts_with_ignore_ascii_case(uri, b"cid:")
    {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_EXTERNAL_URI_FORBIDDEN",
        ));
    }
    if uri.starts_with('/')
        || uri.starts_with('\\')
        || uri.contains('\\')
        || has_windows_drive_prefix(uri)
        || uri.split('/').any(|seg| seg == "..")
    {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_PATH_TRAVERSAL",
        ));
    }
    Ok(())
}

fn validate_relative_jailed_path(rel: &str) -> Result<(), XmlSecurityError> {
    if rel.is_empty()
        || rel.contains('\0')
        || rel.contains('\\')
        || rel.contains(':')
        || rel.starts_with('/')
    {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_PATH_TRAVERSAL",
        ));
    }
    let path = Path::new(rel);
    if path.is_absolute() {
        return Err(XmlSecurityError::new(
            XmlSecurityFailureKind::ProfileMismatch,
            "CXML_SEC_PATH_TRAVERSAL",
        ));
    }
    for comp in path.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(XmlSecurityError::new(
                    XmlSecurityFailureKind::ProfileMismatch,
                    "CXML_SEC_PATH_TRAVERSAL",
                ));
            }
        }
    }
    Ok(())
}

fn has_windows_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2
        && bytes.first().is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(1) == Some(&b':')
}
