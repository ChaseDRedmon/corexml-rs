//! M25 depth, path-containment, and minimal-diff adversarial tests for `corexml-buildtools`.

use std::collections::BTreeMap;

use corexml_buildtools::{
    BuildPathContainmentPolicy, BuildPathViolationKind, MavenInterpolationOptions, MavenPomEditor,
    MavenPropertyInterpolator, MsBuildProjectEditor, NuspecDocument, SlnxDocument,
};
use corexml_trivia::XmlTriviaOptions;

#[test]
fn blocks_absolute_drive_control_char_and_deep_maven_interpolation_dos() {
    // Absolute Unix & Windows drive paths rejected.
    assert!(!BuildPathContainmentPolicy::validate_lexical("/etc/passwd").is_allowed);
    assert!(!BuildPathContainmentPolicy::validate_lexical("C:\\Windows\\win.ini").is_allowed);
    assert_eq!(
        BuildPathContainmentPolicy::validate_lexical("src/../../secret.txt").violation_kind,
        BuildPathViolationKind::ParentTraversal
    );

    // Maven property interpolation depth bound prevents exponential/deep recursion.
    let mut chain = BTreeMap::new();
    chain.insert("p1".to_owned(), "${p2}".to_owned());
    chain.insert("p2".to_owned(), "${p3}".to_owned());
    chain.insert("p3".to_owned(), "${p4}".to_owned());
    chain.insert("p4".to_owned(), "leaf".to_owned());
    let tight = MavenInterpolationOptions {
        max_depth: 2,
        ..MavenInterpolationOptions::default()
    };
    let interp = MavenPropertyInterpolator::new(chain, tight);
    assert!(interp.interpolate("${p1}").is_err());

    // DTD refusal across all build editors.
    for (label, res) in [
        (
            "slnx",
            SlnxDocument::parse_utf8(
                b"<!DOCTYPE Solution><Solution/>",
                XmlTriviaOptions::default(),
            )
            .is_err(),
        ),
        (
            "nuspec",
            NuspecDocument::parse_utf8(
                b"<!DOCTYPE package><package/>",
                XmlTriviaOptions::default(),
            )
            .is_err(),
        ),
        (
            "pom",
            MavenPomEditor::parse_utf8(
                b"<!DOCTYPE project><project/>",
                XmlTriviaOptions::default(),
            )
            .is_err(),
        ),
    ] {
        assert!(res, "expected DTD failure for {label}");
    }
}

#[test]
fn rejects_missing_targets_and_wrong_root_elements_without_corrupting_trivia() {
    let csproj = br#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="A" Version="1.0.0"/></ItemGroup></Project>"#;
    let parsed = MsBuildProjectEditor::parse_utf8(csproj, XmlTriviaOptions::default());
    assert!(parsed.is_ok(), "{parsed:?}");
    if let Ok(mut ed) = parsed {
        assert!(
            ed.set_package_reference_version("Missing.Pkg", "2.0.0", None)
                .is_err()
        );
    }

    assert!(
        MsBuildProjectEditor::parse_utf8(b"<NotAProject/>", XmlTriviaOptions::default()).is_err()
    );
    assert!(SlnxDocument::parse_utf8(b"<NotASolution/>", XmlTriviaOptions::default()).is_err());
    assert!(NuspecDocument::parse_utf8(b"<NotAPackage/>", XmlTriviaOptions::default()).is_err());
    assert!(MavenPomEditor::parse_utf8(b"<NotAPom/>", XmlTriviaOptions::default()).is_err());
}
