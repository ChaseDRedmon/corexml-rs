//! Zero-`unsafe`, minimal-diff, fail-closed static editors for MSBuild, `.slnx`, NuSpec, and
//! Maven POM files backed by `corexml-trivia` with repository-root path containment.

#![forbid(unsafe_code)]

pub mod containment;
pub mod maven;
pub mod msbuild;
pub mod nuspec;
pub mod slnx;

pub use containment::{
    BuildPathContainmentError, BuildPathContainmentPolicy, BuildPathValidationResult,
    BuildPathViolationKind,
};
pub use maven::{
    MavenDependency, MavenInterpolationError, MavenInterpolationFailureKind,
    MavenInterpolationOptions, MavenParentReference, MavenPomEditor, MavenPropertyInterpolator,
    POM_400_NS, POM_410_NS,
};
pub use msbuild::{
    MsBuildImportEntry, MsBuildItemEntry, MsBuildProjectEditor, MsBuildPropertyEntry,
};
pub use nuspec::{NUSPEC_201305_NS, NuspecDocument, NuspecFileEntry};
pub use slnx::{SlnxDocument, SlnxFolderEntry, SlnxProjectEntry};
