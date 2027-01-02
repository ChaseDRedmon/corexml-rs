//! Integration tests for `corexml-buildtools`.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use corexml_buildtools::{
    BuildPathContainmentPolicy, BuildPathViolationKind, MavenInterpolationFailureKind,
    MavenInterpolationOptions, MavenPomEditor, MavenPropertyInterpolator, MsBuildProjectEditor,
    NuspecDocument, SlnxDocument,
};
use corexml_trivia::XmlTriviaOptions;

#[test]
fn preserves_trivia_across_msbuild_slnx_nuspec_and_maven_edits() {
    let csproj = br#"<Project Sdk="Microsoft.NET.Sdk">
  <!-- keep this comment -->
  <PropertyGroup Condition="'$(CI)' == 'true'">
    <TargetFramework>net10.0</TargetFramework>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include='Example.Lib' Version='1.0.0' />
  </ItemGroup>
</Project>"#;

    let parsed_ms = MsBuildProjectEditor::parse_utf8(csproj, XmlTriviaOptions::default());
    assert!(parsed_ms.is_ok(), "{parsed_ms:?}");
    let Ok(mut ms) = parsed_ms else {
        return;
    };
    assert!(
        ms.set_package_reference_version("Example.Lib", "2.0.0", None)
            .is_ok()
    );
    let patched = ms.to_utf8_bytes();
    assert!(patched.is_ok(), "{patched:?}");
    if let Ok(b) = patched {
        let s = std::str::from_utf8(b.as_slice()).unwrap_or("");
        assert!(s.contains("<!-- keep this comment -->"));
        assert!(s.contains("Version='2.0.0'"));
    }

    let slnx =
        br#"<Solution><Folder Name="/src/"><Project Path="src/App.csproj" /></Folder></Solution>"#;
    if let Ok(mut sln) = SlnxDocument::parse_utf8(slnx, XmlTriviaOptions::default()) {
        assert!(
            sln.replace_project_path("src/App.csproj", "src/NewApp.csproj", None)
                .is_ok()
        );
        assert!(sln.to_utf8_bytes().is_ok_and(|b| {
            std::str::from_utf8(b.as_slice())
                .unwrap_or("")
                .contains("src/NewApp.csproj")
        }));
    }

    let nuspec = br#"<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata><id>Foo</id><version>0.1.0</version><authors>Me</authors><description>Desc</description></metadata></package>"#;
    if let Ok(mut ns) = NuspecDocument::parse_utf8(nuspec, XmlTriviaOptions::default()) {
        assert!(ns.set_version("0.2.0").is_ok());
        assert!(ns.to_utf8_bytes().is_ok_and(|b| {
            std::str::from_utf8(b.as_slice())
                .unwrap_or("")
                .contains("<version>0.2.0</version>")
        }));
    }

    let pom = br#"<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>com.acme</groupId><artifactId>app</artifactId><version>1.0</version><properties><a.ver>2.0</a.ver></properties><dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>${a.ver}</version></dependency></dependencies></project>"#;
    if let Ok(mut p) = MavenPomEditor::parse_utf8(pom, XmlTriviaOptions::default()) {
        let interp = MavenPropertyInterpolator::from_pom(&p, MavenInterpolationOptions::default());
        assert_eq!(interp.interpolate("${a.ver}").ok().as_deref(), Some("2.0"));
        assert!(p.set_version("1.1").is_ok());
        assert!(p.to_utf8_bytes().is_ok_and(|b| {
            std::str::from_utf8(b.as_slice())
                .unwrap_or("")
                .contains("<version>1.1</version>")
        }));
    }
}

#[test]
fn enforces_path_containment_maven_cycles_and_dtd_refusal() {
    let dir: PathBuf = std::env::temp_dir().join(format!("corexml_bt_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::create_dir_all(&dir);
    let Ok(policy) = BuildPathContainmentPolicy::new(&dir, true) else {
        assert!(BuildPathContainmentPolicy::new(&dir, true).is_ok());
        return;
    };

    assert_eq!(
        BuildPathContainmentPolicy::validate_lexical("../escape.props").violation_kind,
        BuildPathViolationKind::ParentTraversal
    );
    assert_eq!(
        BuildPathContainmentPolicy::validate_lexical("$(MSBuildThisFileDirectory)a.props")
            .violation_kind,
        BuildPathViolationKind::UnresolvedPropertyExpression
    );
    assert_eq!(
        BuildPathContainmentPolicy::validate_lexical("file:///etc/passwd").violation_kind,
        BuildPathViolationKind::UriScheme
    );
    assert_eq!(
        BuildPathContainmentPolicy::validate_lexical("\\\\server\\share\\x").violation_kind,
        BuildPathViolationKind::UncPath
    );
    assert!(
        policy
            .evaluate_glob_pattern("lib/**/*.dll", None)
            .is_allowed
    );

    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink("/etc/hosts", dir.join("sym.txt"));
        assert_eq!(
            policy.evaluate("sym.txt", None).violation_kind,
            BuildPathViolationKind::SymlinkDetected
        );
    }

    let mut props = BTreeMap::new();
    props.insert("a".to_owned(), "${b}".to_owned());
    props.insert("b".to_owned(), "${a}".to_owned());
    let cyc = MavenPropertyInterpolator::new(props, MavenInterpolationOptions::default());
    assert_eq!(
        cyc.interpolate("${a}").err().map(|e| e.kind),
        Some(MavenInterpolationFailureKind::CycleDetected)
    );

    assert!(
        MsBuildProjectEditor::parse_utf8(
            b"<!DOCTYPE Project><Project/>",
            XmlTriviaOptions::default()
        )
        .is_err()
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn rejects_invalid_xml_names_and_illegal_control_chars_in_buildtools_mutations() {
    let csproj = br#"<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><Foo>1</Foo></PropertyGroup></Project>"#;
    let Ok(mut ms) = MsBuildProjectEditor::parse_utf8(csproj, XmlTriviaOptions::default()) else {
        assert!(MsBuildProjectEditor::parse_utf8(csproj, XmlTriviaOptions::default()).is_ok());
        return;
    };
    for bad in ["", "a b", "a><b", "1bad", "bad\x01name"] {
        assert!(
            ms.set_property(bad, "ok", None).is_err(),
            "MsBuild set_property must reject invalid XML name {bad:?}"
        );
    }
    assert!(ms.set_property("ValidProp", "bad\x01val", None).is_err());
    assert!(ms.set_property("ValidProp", "a & <b\"'>", None).is_ok());
    assert!(ms.to_utf8_bytes().is_ok_and(|b| {
        std::str::from_utf8(b.as_slice())
            .unwrap_or("")
            .contains("<ValidProp>a &amp; &lt;b\"'&gt;</ValidProp>")
    }));

    let pom = br#"<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><properties/></project>"#;
    let Ok(mut maven) = MavenPomEditor::parse_utf8(pom, XmlTriviaOptions::default()) else {
        assert!(MavenPomEditor::parse_utf8(pom, XmlTriviaOptions::default()).is_ok());
        return;
    };
    for bad in ["", "a b", "a><b", "1bad"] {
        assert!(
            maven.set_property(bad, "ok").is_err(),
            "Maven set_property must reject invalid XML name {bad:?}"
        );
    }
    assert!(maven.set_property("valid.prop", "bad\x01val").is_err());
    assert!(maven.set_property("valid.prop", "1 < 2 & 3 > 0").is_ok());
    assert!(maven.to_utf8_bytes().is_ok_and(|b| {
        std::str::from_utf8(b.as_slice())
            .unwrap_or("")
            .contains("<valid.prop>1 &lt; 2 &amp; 3 &gt; 0</valid.prop>")
    }));

    let nuspec = br#"<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata><id>Foo</id></metadata></package>"#;
    let Ok(mut ns) = NuspecDocument::parse_utf8(nuspec, XmlTriviaOptions::default()) else {
        assert!(NuspecDocument::parse_utf8(nuspec, XmlTriviaOptions::default()).is_ok());
        return;
    };
    for bad in ["", "a b", "a><b", "1bad"] {
        assert!(
            ns.set_metadata_value(bad, "ok").is_err(),
            "Nuspec set_metadata_value must reject invalid XML name {bad:?}"
        );
    }
    assert!(ns.set_metadata_value("description", "bad\x01val").is_err());
    assert!(ns.set_metadata_value("description", "A & <B>").is_ok());
    assert!(ns.to_utf8_bytes().is_ok_and(|b| {
        std::str::from_utf8(b.as_slice())
            .unwrap_or("")
            .contains("<description>A &amp; &lt;B&gt;</description>")
    }));
}
