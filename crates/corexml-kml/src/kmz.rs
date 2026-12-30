//! Hardened KMZ ZIP archive reader and writer backed by `corexml-zip`.

use corexml_core::ScrubbedBuf;
use corexml_zip::{XmlZipPackageLimits, XmlZipPackageReader, XmlZipPackageWriter, ZipFailureKind};

use crate::codec::{KmlReader, KmlWriter};
use crate::error::{KmlError, KmlFailureKind, KmlOptions, MAIN_KML_ENTRY_PATH};
use crate::models::KmlDocument;

/// Options for opening or writing KMZ archives.
#[derive(Debug, Clone)]
pub struct KmzPackageOptions {
    /// Underlying ZIP bomb/traversal/symlink limits.
    pub zip_limits: XmlZipPackageLimits,
    /// KML reader/writer options.
    pub kml_options: KmlOptions,
    /// Fallback to a unique root-level `.kml` entry when `doc.kml` is absent.
    pub allow_fallback_root_kml: bool,
}

impl Default for KmzPackageOptions {
    fn default() -> Self {
        Self {
            zip_limits: XmlZipPackageLimits {
                max_entries: 1_024,
                max_entry_bytes: 32 * 1024 * 1024,
                max_total_bytes: 128 * 1024 * 1024,
                max_compression_ratio: 100.0,
                allow_nested_archives: false,
                allow_directory_entries: true,
                ..XmlZipPackageLimits::default()
            },
            kml_options: KmlOptions::default(),
            allow_fallback_root_kml: true,
        }
    }
}

/// Hardened KMZ ZIP reader selecting `doc.kml` (or a unique root fallback `.kml`).
#[derive(Debug)]
pub struct KmzPackageReader<'a> {
    zip: XmlZipPackageReader<'a>,
    main_kml_entry_path: String,
    options: KmzPackageOptions,
}

impl<'a> KmzPackageReader<'a> {
    /// Opens a KMZ archive from bytes, failing closed on ambiguous multiple root `.kml` entries.
    pub fn open(zip_bytes: &'a [u8], options: KmzPackageOptions) -> Result<Self, KmlError> {
        let zip =
            XmlZipPackageReader::open(zip_bytes, options.zip_limits.clone()).map_err(|e| {
                let kind = match e.kind {
                    ZipFailureKind::LimitExceeded | ZipFailureKind::ZipBomb => {
                        KmlFailureKind::LimitExceeded
                    }
                    _ => KmlFailureKind::InvalidArchive,
                };
                KmlError::new(kind, e.to_string(), None)
            })?;
        let mut main_path = None;
        for info in zip.entries() {
            if info.name.eq_ignore_ascii_case(MAIN_KML_ENTRY_PATH) {
                main_path = Some(info.name.clone());
                break;
            }
        }
        if main_path.is_none() && options.allow_fallback_root_kml {
            for info in zip.entries() {
                if !info.name.contains('/') && info.name.to_ascii_lowercase().ends_with(".kml") {
                    if main_path.is_some() {
                        return Err(KmlError::new(
                            KmlFailureKind::InvalidArchive,
                            "KMZ archive contains multiple root-level '.kml' entries and no 'doc.kml'.",
                            Some(info.name.clone()),
                        ));
                    }
                    main_path = Some(info.name.clone());
                }
            }
        }
        let Some(main_kml_entry_path) = main_path else {
            return Err(KmlError::new(
                KmlFailureKind::InvalidArchive,
                "KMZ archive contains no doc.kml or root .kml entry.",
                None,
            ));
        };
        Ok(Self {
            zip,
            main_kml_entry_path,
            options,
        })
    }

    /// Returns the resolved main KML entry path (`doc.kml` or unique root fallback).
    #[must_use]
    pub fn main_kml_entry_path(&self) -> &str {
        &self.main_kml_entry_path
    }

    /// Returns all normalized entry paths inside this KMZ archive.
    #[must_use]
    pub fn entry_paths(&self) -> Vec<&str> {
        self.zip.entries().iter().map(|e| e.name.as_str()).collect()
    }

    /// Returns `true` when `normalized_path` exists inside this KMZ archive.
    #[must_use]
    pub fn entry_exists(&self, normalized_path: &str) -> bool {
        self.zip.entries().iter().any(|e| e.name == normalized_path)
    }

    /// Reads and parses the main KML entry using the configured [`KmlOptions`].
    pub fn read_main_kml(&mut self) -> Result<KmlDocument, KmlError> {
        let opts = self.options.kml_options.clone();
        self.read_main_kml_with_options(&opts)
    }

    /// Reads and parses the main KML entry using explicit override [`KmlOptions`].
    pub fn read_main_kml_with_options(
        &mut self,
        kml_options: &KmlOptions,
    ) -> Result<KmlDocument, KmlError> {
        let bytes = self
            .zip
            .read_entry_bytes(&self.main_kml_entry_path)
            .map_err(|e| {
                KmlError::new(
                    KmlFailureKind::InvalidArchive,
                    e.to_string(),
                    Some(self.main_kml_entry_path.clone()),
                )
            })?;
        KmlReader::read_utf8(bytes.as_slice(), kml_options)
    }

    /// Attempts to read an auxiliary resource from the KMZ archive.
    pub fn try_read_resource_bytes(
        &mut self,
        normalized_path: &str,
    ) -> Result<Option<ScrubbedBuf>, KmlError> {
        if !self.entry_exists(normalized_path) {
            return Ok(None);
        }
        self.zip
            .read_entry_bytes(normalized_path)
            .map(Some)
            .map_err(|e| {
                KmlError::new(
                    KmlFailureKind::InvalidArchive,
                    e.to_string(),
                    Some(normalized_path.to_owned()),
                )
            })
    }
}

/// Hardened KMZ ZIP writer backed by `corexml-zip`.
#[derive(Debug)]
pub struct KmzPackageWriter {
    zip: XmlZipPackageWriter,
    options: KmzPackageOptions,
    main_written: bool,
}

impl KmzPackageWriter {
    /// Creates a new KMZ writer.
    pub fn new(options: KmzPackageOptions) -> Result<Self, KmlError> {
        let zip = XmlZipPackageWriter::new(options.zip_limits.clone())
            .map_err(|e| KmlError::new(KmlFailureKind::InvalidArchive, e.to_string(), None))?;
        Ok(Self {
            zip,
            options,
            main_written: false,
        })
    }

    /// Serializes `doc` and writes it as `doc.kml` (rejects duplicate main KML writes).
    pub fn write_main_kml(&mut self, doc: &KmlDocument) -> Result<(), KmlError> {
        let buf = KmlWriter::write_utf8(doc, &self.options.kml_options)?;
        self.write_main_kml_bytes(buf.as_slice())
    }

    /// Writes raw UTF-8 KML bytes as `doc.kml` (rejects duplicate main KML writes).
    pub fn write_main_kml_bytes(&mut self, utf8_kml: &[u8]) -> Result<(), KmlError> {
        if self.main_written {
            return Err(KmlError::new(
                KmlFailureKind::InvalidArchive,
                "doc.kml has already been written to this KMZ archive.",
                Some(MAIN_KML_ENTRY_PATH.to_owned()),
            ));
        }
        self.zip
            .write_entry(MAIN_KML_ENTRY_PATH, utf8_kml, true)
            .map_err(|e| {
                KmlError::new(
                    KmlFailureKind::InvalidArchive,
                    e.to_string(),
                    Some(MAIN_KML_ENTRY_PATH.to_owned()),
                )
            })?;
        self.main_written = true;
        Ok(())
    }

    /// Adds an auxiliary resource entry inside the KMZ archive.
    pub fn add_resource(&mut self, entry_path: &str, content: &[u8]) -> Result<(), KmlError> {
        self.zip
            .write_entry(entry_path, content, true)
            .map_err(|e| {
                KmlError::new(
                    KmlFailureKind::InvalidArchive,
                    e.to_string(),
                    Some(entry_path.to_owned()),
                )
            })
    }

    /// Finalizes the KMZ ZIP archive into a zero-on-drop buffer.
    pub fn finish(self) -> Result<ScrubbedBuf, KmlError> {
        self.zip
            .finish()
            .map_err(|e| KmlError::new(KmlFailureKind::InvalidArchive, e.to_string(), None))
    }
}
