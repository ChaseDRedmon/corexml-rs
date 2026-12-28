//! Offline ISO 20022 XSD 1.0 schema compilation via OASIS XML Catalogs.

use std::path::Path;

use corexml_catalogs::{
    CatalogResolutionStatus, CatalogRestrictedResolver, XmlCatalog, XmlCatalogOptions,
};
use corexml_core::ScrubbedBuf;
use corexml_schema::{
    CatalogSchemaResolver, XmlCompiledSchema, XmlSchemaCompilationOptions, XmlSchemaSet,
};

use crate::error::{Iso20022Error, Iso20022ErrorCode};

/// Compiles offline ISO 20022 W3C XSD 1.0 schema graphs strictly through
/// [`CatalogSchemaResolver`] with zero network I/O.
#[derive(Debug, Clone, Copy)]
pub struct Iso20022CatalogSchemaCompiler;

impl Iso20022CatalogSchemaCompiler {
    /// Loads an OASIS XML catalog from `root_dir`, resolves `root_schema_uri` strictly through the
    /// catalog, and compiles the resulting XSD 1.0 schema graph.
    pub fn compile_from_catalog_dir(
        root_dir: &Path,
        root_schema_uri: &str,
        catalog_rel_path: &str,
        catalog_options: Option<XmlCatalogOptions>,
        schema_options: Option<XmlSchemaCompilationOptions<'_>>,
    ) -> Result<XmlCompiledSchema, Iso20022Error> {
        let cat_opts = catalog_options.unwrap_or_default();
        let catalog = XmlCatalog::load_from_directory(root_dir, catalog_rel_path, &cat_opts)
            .map_err(|e| {
                Iso20022Error::new(
                    Iso20022ErrorCode::SchemaValidationFailed,
                    format!("Failed to load OASIS catalog: {e}"),
                )
            })?;
        Self::compile_from_catalog(
            catalog,
            root_dir,
            root_schema_uri,
            Some(cat_opts),
            schema_options,
        )
    }

    /// Resolves `root_schema_uri` strictly through `catalog` confined to `root_dir` and compiles
    /// the resulting XSD 1.0 schema graph.
    pub fn compile_from_catalog(
        catalog: XmlCatalog,
        root_dir: &Path,
        root_schema_uri: &str,
        catalog_options: Option<XmlCatalogOptions>,
        schema_options: Option<XmlSchemaCompilationOptions<'_>>,
    ) -> Result<XmlCompiledSchema, Iso20022Error> {
        let cat_opts = catalog_options.unwrap_or_default();
        let restricted = CatalogRestrictedResolver::from_directory(catalog, root_dir, cat_opts)
            .map_err(|e| {
                Iso20022Error::new(
                    Iso20022ErrorCode::SchemaValidationFailed,
                    format!("Failed to initialize catalog resolver: {e}"),
                )
            })?;
        compile_core(&restricted, root_schema_uri, schema_options)
    }

    /// Resolves `root_schema_uri` strictly through `catalog` backed by an in-memory `provider`
    /// (zero filesystem and zero network access) and compiles the XSD 1.0 schema graph.
    pub fn compile_from_virtual_catalog<F>(
        catalog: XmlCatalog,
        provider: F,
        root_schema_uri: &str,
        catalog_options: Option<XmlCatalogOptions>,
        schema_options: Option<XmlSchemaCompilationOptions<'_>>,
    ) -> Result<XmlCompiledSchema, Iso20022Error>
    where
        F: Fn(&str) -> Option<ScrubbedBuf> + Send + Sync + 'static,
    {
        let cat_opts = catalog_options.unwrap_or_default();
        let restricted = CatalogRestrictedResolver::from_provider(catalog, provider, cat_opts);
        compile_core(&restricted, root_schema_uri, schema_options)
    }
}

fn compile_core(
    restricted: &CatalogRestrictedResolver,
    root_schema_uri: &str,
    schema_options: Option<XmlSchemaCompilationOptions<'_>>,
) -> Result<XmlCompiledSchema, Iso20022Error> {
    if root_schema_uri.trim().is_empty() {
        return Err(Iso20022Error::new(
            Iso20022ErrorCode::SchemaValidationFailed,
            "Root schema URI cannot be empty.",
        ));
    }

    let (status, _, maybe_bytes) = restricted
        .resolve_uri_or_system_bytes(root_schema_uri)
        .map_err(|e| {
            Iso20022Error::new(
                Iso20022ErrorCode::SchemaValidationFailed,
                format!("Catalog policy rejected root schema URI: {e}"),
            )
        })?;

    let bytes = match (status, maybe_bytes) {
        (CatalogResolutionStatus::Resolved, Some(b)) => b,
        _ => {
            if is_unc_or_remote_file_uri(root_schema_uri) {
                return Err(Iso20022Error::new(
                    Iso20022ErrorCode::SchemaValidationFailed,
                    "UNC paths and remote file:// authorities are prohibited by offline catalog policy.",
                ));
            }
            if let Some(scheme) = unmapped_non_local_scheme(root_schema_uri) {
                return Err(Iso20022Error::new(
                    Iso20022ErrorCode::SchemaValidationFailed,
                    format!(
                        "Unmapped URI scheme '{scheme}' is prohibited by offline catalog policy."
                    ),
                ));
            }
            return Err(Iso20022Error::new(
                Iso20022ErrorCode::SchemaValidationFailed,
                "Root schema URI could not be resolved from the offline catalog.",
            ));
        }
    };

    let resolver = CatalogSchemaResolver::new(restricted);
    let mut set = XmlSchemaSet::new();
    set.add_bytes(None, Some(root_schema_uri), bytes.as_slice());

    let mut opts = schema_options.unwrap_or_default();
    opts.resolver = Some(&resolver);
    set.compile(&opts).map_err(|e| {
        Iso20022Error::new(
            Iso20022ErrorCode::SchemaValidationFailed,
            format!("Failed to compile ISO 20022 XSD schema graph: {e}"),
        )
    })
}

fn is_unc_or_remote_file_uri(uri: &str) -> bool {
    let trimmed = uri.trim_start();
    if trimmed.starts_with("\\\\") || trimmed.starts_with("//") {
        return true;
    }
    if trimmed.len() >= 7
        && trimmed
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("file://"))
        && let Some(after) = trimmed.get(7..)
    {
        return !after.starts_with('/')
            && !after
                .get(..10)
                .is_some_and(|p| p.eq_ignore_ascii_case("localhost/"));
    }
    false
}

fn unmapped_non_local_scheme(uri: &str) -> Option<&str> {
    let trimmed = uri.trim_start();
    let first = trimmed.bytes().next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    let colon = trimmed.find(':')?;
    if colon < 2 {
        return None;
    }
    let candidate = trimmed.get(..colon)?;
    if !candidate
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    if candidate.eq_ignore_ascii_case("file") || candidate.eq_ignore_ascii_case("urn") {
        return None;
    }
    Some(candidate)
}
