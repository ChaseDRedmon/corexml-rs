//! Zero-`unsafe`, fail-closed, minimal-diff localization XML editors for `.resx`, OASIS XLIFF
//! 1.2 / 2.x, and Android resource XML backed by `corexml-trivia`.

#![forbid(unsafe_code)]

pub mod android;
mod containment;
pub mod resx;
pub mod xliff;

pub use android::{
    ANDROID_NS, AXML_MAGIC_HEADER, AndroidBinaryXmlError, AndroidResourceXmlEditor,
    AndroidStringEntry, AndroidXliffPlaceholder, RES_AUTO_NS, TOOLS_NS, XLIFF_NS,
};
pub use resx::{
    ResxEntry, ResxEntryKind, ResxFileRef, ResxReaderOptions, ResxSafeReader, ResxSafeWriter,
    ResxSecurityError, ResxSecurityFailureKind,
};
pub use xliff::{
    XLIFF_12_NS, XLIFF_20_NS, Xliff2Document, Xliff2File, Xliff2Segment, Xliff2Unit,
    Xliff12Document, Xliff12File, Xliff12TransUnit, XliffError, XliffInlineCode,
    XliffSegmentContent, is_valid_bcp47_tag,
};
