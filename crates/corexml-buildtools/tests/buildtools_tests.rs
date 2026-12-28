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
