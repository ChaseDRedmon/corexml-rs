//! Streaming UTF-8 Exclusive and Inclusive XML Canonicalization (`CoreXml.Cryptography` port).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

use corexml_core::{XmlProcessingError, XmlProcessingFailureKind, is_ncname_5e};

pub mod engine;
pub mod sink;
pub mod xml_base;

pub use engine::{
    canonicalization_algorithm_uri, canonicalize_document, canonicalize_document_to_sink,
    canonicalize_element, canonicalize_element_excluding_to_sink, canonicalize_element_to_sink,
    canonicalize_filtered_document, canonicalize_filtered_document_to_sink, canonicalize_utf8,
    canonicalize_utf8_to_sink,
};
pub use sink::CanonicalSink;
pub use xml_base::{join_c14n11_uri, remove_dot_segments, resolve_uri};

/// Default maximum expanded canonical UTF-8 byte output matching CoreXml (`2 MiB`).
pub const DEFAULT_MAX_EXPANDED_CANONICAL_BYTES: usize = 2 * 1024 * 1024;

/// Supported W3C XML Canonicalization profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum XmlCanonicalizationAlgorithm {
    /// Exclusive XML Canonicalization 1.0 without comments (default).
    #[default]
    ExclusiveC14n10WithoutComments,
    /// Exclusive XML Canonicalization 1.0 with comments.
    ExclusiveC14n10WithComments,
    /// Inclusive XML Canonicalization 1.0 without comments.
    InclusiveC14n10WithoutComments,
    /// Inclusive XML Canonicalization 1.0 with comments.
    InclusiveC14n10WithComments,
    /// Inclusive XML Canonicalization 1.1 without comments.
    InclusiveC14n11WithoutComments,
    /// Inclusive XML Canonicalization 1.1 with comments.
    InclusiveC14n11WithComments,
}

impl XmlCanonicalizationAlgorithm {
    /// Returns `true` for Exclusive C14N 1.0 variants.
    #[must_use]
    pub const fn is_exclusive(self) -> bool {
        matches!(
            self,
            Self::ExclusiveC14n10WithoutComments | Self::ExclusiveC14n10WithComments
        )
    }

    /// Returns `true` for Inclusive C14N 1.1 variants.
    #[must_use]
    pub const fn is_c14n_11(self) -> bool {
        matches!(
            self,
            Self::InclusiveC14n11WithoutComments | Self::InclusiveC14n11WithComments
        )
    }

    /// Returns `true` if XML comments are included in the canonicalized byte stream.
    #[must_use]
    pub const fn includes_comments(self) -> bool {
        matches!(
            self,
            Self::ExclusiveC14n10WithComments
                | Self::InclusiveC14n10WithComments
                | Self::InclusiveC14n11WithComments
        )
    }
}

/// Bounded options controlling XML canonicalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlCanonicalizationOptions {
    /// Canonicalization algorithm (default Exclusive C14N 1.0 without comments).
    pub algorithm: XmlCanonicalizationAlgorithm,
    /// Validated deduplicated `InclusiveNamespaces PrefixList` tokens (`NCName` or `#default`).
    inclusive_namespace_prefixes: Vec<String>,
    /// Maximum expanded canonical UTF-8 byte output (default `2 MiB`).
    pub max_expanded_canonical_bytes: usize,
    /// Whether to omit direct-child enveloped `ds:Signature` subtrees of the target element.
    pub exclude_enveloped_signature: bool,
}

impl Default for XmlCanonicalizationOptions {
    fn default() -> Self {
        Self {
            algorithm: XmlCanonicalizationAlgorithm::ExclusiveC14n10WithoutComments,
            inclusive_namespace_prefixes: Vec::new(),
            max_expanded_canonical_bytes: DEFAULT_MAX_EXPANDED_CANONICAL_BYTES,
            exclude_enveloped_signature: false,
        }
    }
}

impl XmlCanonicalizationOptions {
    /// Creates options for `algorithm` using default security limits.
    #[must_use]
    pub fn new(algorithm: XmlCanonicalizationAlgorithm) -> Self {
        Self {
            algorithm,
            ..Self::default()
        }
    }

    /// Sets the maximum expanded canonical UTF-8 byte output.
    #[must_use]
    pub fn with_max_expanded_canonical_bytes(mut self, max_bytes: usize) -> Self {
        self.max_expanded_canonical_bytes = max_bytes;
        self
    }

    /// Controls omission of direct-child enveloped `ds:Signature` subtrees.
    #[must_use]
    pub fn with_exclude_enveloped_signature(mut self, exclude: bool) -> Self {
        self.exclude_enveloped_signature = exclude;
        self
    }

    /// Sets and validates Exclusive C14N 1.0 `InclusiveNamespaces PrefixList` tokens.
    ///
    /// Rejects non-exclusive algorithms, empty tokens, and tokens that are neither `#default`
    /// nor valid XML 1.0 Fifth Edition NCNames. Duplicates are collapsed while preserving sorted
    /// order.
    pub fn with_inclusive_namespace_prefixes<I, S>(
        mut self,
        tokens: I,
    ) -> Result<Self, XmlProcessingError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        if !self.algorithm.is_exclusive() {
            return Err(XmlProcessingError::new(
                XmlProcessingFailureKind::Unspecified,
            ));
        }

        let mut unique = BTreeSet::new();
        for token in tokens {
            let s = token.as_ref();
            if s.trim().is_empty() || (s != "#default" && !is_ncname_5e(s)) {
                return Err(XmlProcessingError::new(
                    XmlProcessingFailureKind::IllegalCharacter,
                ));
            }
            unique.insert(s.to_owned());
        }
        self.inclusive_namespace_prefixes = unique.into_iter().collect();
        Ok(self)
    }

    /// Returns the validated `InclusiveNamespaces PrefixList` tokens.
    #[must_use]
    pub fn inclusive_namespace_prefixes(&self) -> &[String] {
        &self.inclusive_namespace_prefixes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_deduplicates_inclusive_prefix_list() {
        let opts = XmlCanonicalizationOptions::default()
            .with_inclusive_namespace_prefixes(["saml", "#default", "saml", "wsse"])
            .ok();
        assert_eq!(
            opts.as_ref()
                .map(XmlCanonicalizationOptions::inclusive_namespace_prefixes),
            Some(["#default".to_owned(), "saml".to_owned(), "wsse".to_owned(),].as_slice())
        );

        assert!(
            XmlCanonicalizationOptions::default()
                .with_inclusive_namespace_prefixes(["bad:prefix"])
                .is_err()
        );
        assert!(
            XmlCanonicalizationOptions::default()
                .with_inclusive_namespace_prefixes([""])
                .is_err()
        );
        let inc_opts = XmlCanonicalizationOptions {
            algorithm: XmlCanonicalizationAlgorithm::InclusiveC14n11WithoutComments,
            ..XmlCanonicalizationOptions::default()
        };
        assert!(
            inc_opts
                .with_inclusive_namespace_prefixes(["saml"])
                .is_err()
        );
    }
}
