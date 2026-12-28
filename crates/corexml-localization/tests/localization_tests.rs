//! Integration tests for `corexml-localization`.

use std::fs;
use std::path::PathBuf;

use corexml_localization::{
    AXML_MAGIC_HEADER, AndroidResourceXmlEditor, ResxReaderOptions, ResxSafeReader, ResxSafeWriter,
    ResxSecurityFailureKind, Xliff2Document, Xliff12Document, is_valid_bcp47_tag,
};
use corexml_trivia::XmlTriviaOptions;

#[test]
fn resx_blocks_unsafe_mimetypes_types_paths_symlinks_and_dtd() {
    let dir: PathBuf =
        std::env::temp_dir().join(format!("corexml_loc_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::create_dir_all(&dir);
    let opts = ResxReaderOptions {
        repository_root: Some(dir.clone()),
        check_filesystem_symlinks: true,
        ..ResxReaderOptions::default()
    };

    let good = br#"<root>
      <!-- keep comment -->
      <resheader name="resmimetype"><value>text/microsoft-resx</value></resheader>
      <data name="Greeting" xml:space="preserve"><value>Hello</value></data>
      <data name="Count" type="System.Int32, mscorlib"><value>42</value></data>
    </root>"#;
    let parsed = ResxSafeReader::read_utf8(good, &opts);
    assert!(parsed.is_ok(), "{parsed:?}");
    assert!(parsed.is_ok_and(|e| e.len() == 2));

    let updated = ResxSafeWriter::update_entry_minimal_diff(good, "Greeting", "Hi", None, &opts);
    assert!(updated.is_ok(), "{updated:?}");
    if let Ok(b) = updated {
        let s = std::str::from_utf8(b.as_slice()).unwrap_or("");
        assert!(s.contains("<!-- keep comment -->"));
        assert!(s.contains("<value>Hi</value>"));
    }

    for bad_mime in [
        "application/x-microsoft.net.object.binary.base64",
        "application/x-microsoft.net.object.soap.base64",
        "application/x-microsoft.net.object.bytearray.base64",
        "application/x-evil",
    ] {
        let xml = format!(
            r#"<root><data name="x" mimetype="{bad_mime}"><value>AA==</value></data></root>"#
        );
        assert_eq!(
            ResxSafeReader::read_utf8(xml.as_bytes(), &opts)
                .err()
                .map(|e| e.failure_kind),
            Some(ResxSecurityFailureKind::UnsafeMimeType)
        );
    }

    let bad_type =
        br#"<root><data name="x" type="System.Diagnostics.Process, System"><value/></data></root>"#;
    assert_eq!(
        ResxSafeReader::read_utf8(bad_type, &opts)
            .err()
            .map(|e| e.failure_kind),
        Some(ResxSecurityFailureKind::UnsafeType)
    );

    let traversal = br#"<root><data name="f" type="System.Resources.ResXFileRef, System.Windows.Forms"><value>../etc/passwd;System.String, mscorlib</value></data></root>"#;
    assert_eq!(
        ResxSafeReader::read_utf8(traversal, &opts)
            .err()
            .map(|e| e.failure_kind),
        Some(ResxSecurityFailureKind::UnsafeFileRefPath)
    );

    #[cfg(unix)]
    {
        let _ = std::os::unix::fs::symlink("/etc/hosts", dir.join("sym.txt"));
        let sym_xml = br#"<root><data name="f" type="System.Resources.ResXFileRef, System.Windows.Forms"><value>sym.txt;System.String, mscorlib</value></data></root>"#;
        assert_eq!(
            ResxSafeReader::read_utf8(sym_xml, &opts)
                .err()
                .map(|e| e.failure_kind),
            Some(ResxSecurityFailureKind::UnsafeFileRefPath)
        );
    }

    assert_eq!(
        ResxSafeReader::read_utf8(b"<!DOCTYPE root><root/>", &opts)
            .err()
            .map(|e| e.failure_kind),
        Some(ResxSecurityFailureKind::DtdProhibited)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn xliff12_xliff2_and_android_minimal_diff_and_binary_axml_rejection() {
    assert!(is_valid_bcp47_tag("en-US"));
    assert!(!is_valid_bcp47_tag("123-bad"));

    let x12 = br#"<xliff xmlns="urn:oasis:names:tc:xliff:document:1.2" version="1.2">
      <file original="app.resx" source-language="en-US" target-language="fr-FR">
        <body>
          <trans-unit id="u1"><source>Hello <ph id="1">%s</ph></source><target>Bonjour <ph id="1">%s</ph></target></trans-unit>
        </body>
      </file>
    </xliff>"#;
    let parsed12 = Xliff12Document::parse_utf8(x12, XmlTriviaOptions::default());
    assert!(parsed12.is_ok(), "{parsed12:?}");
    if let Ok(mut doc) = parsed12 {
        assert_eq!(
            doc.files()
                .first()
                .and_then(|f| f.units.first())
                .map(|u| u.source.inline_codes.len()),
            Some(1)
        );
        assert!(
            doc.set_target_raw_xml("u1", "Salut <ph id=\"1\">%s</ph>", true)
                .is_ok()
        );
        assert!(doc.to_utf8_bytes().is_ok_and(|b| {
            std::str::from_utf8(b.as_slice())
                .unwrap_or("")
                .contains("Salut <ph id=\"1\">%s</ph>")
        }));
    }

    let x2 = br#"<xliff xmlns="urn:oasis:names:tc:xliff:document:2.0" version="2.1" srcLang="en" trgLang="de">
      <file id="f1"><unit id="u1"><segment id="s1"><source>Hi <pc id="1">there</pc></source></segment></unit></file>
    </xliff>"#;
    let parsed2 = Xliff2Document::parse_utf8(x2, XmlTriviaOptions::default());
    assert!(parsed2.is_ok(), "{parsed2:?}");
    if let Ok(mut doc) = parsed2 {
        assert!(
            doc.set_target_text("u1", Some("s1"), "Hallo", Some("translated"), false)
                .is_ok()
        );
        assert!(doc.to_utf8_bytes().is_ok_and(|b| {
            std::str::from_utf8(b.as_slice())
                .unwrap_or("")
                .contains("state=\"translated\"")
        }));
    }

    let bad_bcp = br#"<xliff xmlns="urn:oasis:names:tc:xliff:document:2.0" srcLang="1bad"><file id="f1"/></xliff>"#;
    assert!(Xliff2Document::parse_utf8(bad_bcp, XmlTriviaOptions::default()).is_err());

    let android = br#"<resources xmlns:xliff="urn:oasis:names:tc:xliff:document:1.2">
      <string name="welcome">Hello <xliff:g id="name" example="Ada">%1$s</xliff:g></string>
    </resources>"#;
    let a = AndroidResourceXmlEditor::parse_utf8(android, XmlTriviaOptions::default());
    assert!(a.is_ok(), "{a:?}");
    if let Ok(mut ed) = a {
        assert_eq!(
            AndroidResourceXmlEditor::escape_android_string("@it's"),
            "\\@it\\'s"
        );
        assert_eq!(ed.strings().first().map(|s| s.placeholders.len()), Some(1));
        assert!(
            ed.set_string("welcome", "It's ready", true, Some(true))
                .is_ok()
        );
        assert!(ed.to_utf8_bytes().is_ok_and(|b| {
            std::str::from_utf8(b.as_slice())
                .unwrap_or("")
                .contains("It\\'s ready")
        }));
    }

    let axml = [0x03u8, 0x00, 0x08, 0x00, 0x10, 0x00, 0x00, 0x00];
    let axml_err = AndroidResourceXmlEditor::parse_utf8(&axml, XmlTriviaOptions::default());
    assert_eq!(
        axml_err.err().and_then(|e| e.magic_header),
        Some(AXML_MAGIC_HEADER)
    );
}
