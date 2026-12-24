use super::*;
use std::{
    fs,
    io::Write,
    sync::atomic::{AtomicU64, Ordering},
};
use zip::{ZipWriter, write::SimpleFileOptions};

static TEST_ID: AtomicU64 = AtomicU64::new(1);

struct TestRoot(PathBuf);

impl TestRoot {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-office-preview-{}-{}",
            std::process::id(),
            TEST_ID.fetch_add(1, Ordering::Relaxed),
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn package(files: &[(&str, &str)]) -> Vec<u8> {
    let mut bytes = std::io::Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut bytes);
        for (name, value) in files {
            zip.start_file(*name, SimpleFileOptions::default()).unwrap();
            zip.write_all(value.as_bytes()).unwrap();
        }
        zip.finish().unwrap();
    }
    bytes.into_inner()
}

#[test]
fn declared_operation_schema_uses_the_supported_bounded_schema_subset() {
    let plugin = OfficePreviewPlugin::new("unused-managed-root");
    let schema = plugin.operation_input_schema("preview").unwrap();
    homekhelper_plugin_api::validate_operation_input_schema(&schema).unwrap();
    homekhelper_plugin_api::validate_operation_input(&schema, &json!({"path":"report.docx"}))
        .unwrap();
}

fn write_fixture(files: &[(&str, &str)], extension: &str) -> (TestRoot, PathBuf) {
    let root = TestRoot::new();
    let path = root.0.join(format!("fixture.{extension}"));
    fs::write(&path, package(files)).unwrap();
    (root, path)
}

#[test]
fn docx_text_is_returned_as_shell_component_tree() {
    let (_root, path) = write_fixture(
        &[(
            "word/document.xml",
            "<document><body><p><r><t>Hello &amp; welcome &#x1F600;</t></r></p></body></document>",
        )],
        "docx",
    );
    let tree = preview_document(&path, "docx").unwrap();
    assert_eq!(tree["type"], "card");
    assert_eq!(tree["children"][0]["text"], "Hello & welcome 😀");
}

#[test]
fn rejects_unknown_xml_entity_references() {
    let (_root, path) = write_fixture(
        &[(
            "word/document.xml",
            "<document><body><p>text &unknown;</p></body></document>",
        )],
        "docx",
    );
    assert!(preview_document(&path, "docx").is_err());
}

#[test]
fn xlsx_shared_strings_render_bounded_table() {
    let (_root, path) = write_fixture(
        &[
            (
                "xl/sharedStrings.xml",
                "<sst><si><t>Name</t></si><si><t>Ada&#x2B;</t></si></sst>",
            ),
            (
                "xl/worksheets/sheet1.xml",
                "<worksheet><sheetData><row><c r=\"A1\" t=\"s\"><v>0</v></c></row><row><c r=\"A2\" t=\"s\"><v>1</v></c><c r=\"B2\"><v>42</v></c></row></sheetData></worksheet>",
            ),
        ],
        "xlsx",
    );
    let tree = preview_document(&path, "xlsx").unwrap();
    assert_eq!(tree["children"][0]["rows"][0][0], "Name");
    assert_eq!(tree["children"][0]["rows"][1][0], "Ada+");
    assert_eq!(tree["children"][0]["rows"][1][1], "42");
}

#[test]
fn ods_text_resolves_predefined_and_numeric_references() {
    let (_root, path) = write_fixture(
        &[(
            "content.xml",
            "<document><table><table-row><table-cell><p>fish &amp; chips &#33;</p></table-cell></table-row></table></document>",
        )],
        "ods",
    );
    let tree = preview_document(&path, "ods").unwrap();
    assert_eq!(tree["children"][0]["rows"][0][0], "fish & chips !");
}

#[test]
fn rejects_entities_external_relationships_and_macro_payloads() {
    let (_root, entity_path) = write_fixture(
        &[(
            "word/document.xml",
            "<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/passwd'>]><x>&e;</x>",
        )],
        "docx",
    );
    assert!(preview_document(&entity_path, "docx").is_err());
    let (_root, link_path) = write_fixture(
        &[
            ("word/document.xml", "<document><p>safe</p></document>"),
            (
                "word/_rels/document.xml.rels",
                "<Relationships><Relationship TargetMode=\"External\" Target=\"https://example.invalid\"/></Relationships>",
            ),
        ],
        "docx",
    );
    assert!(preview_document(&link_path, "docx").is_err());
    let (_root, macro_path) = write_fixture(&[("word/vbaProject.bin", "macro")], "docx");
    assert!(preview_document(&macro_path, "docx").is_err());
}

#[test]
fn rejects_uri_targets_even_when_relationship_mode_is_omitted() {
    let parts = vec![(
        "word/_rels/document.xml.rels".into(),
        br#"<Relationships><Relationship Target="file:///etc/passwd"/></Relationships>"#.to_vec(),
    )];
    assert!(validate_relationships(&parts).is_err());
    assert!(looks_like_external_target("https://example.invalid/file"));
    assert!(looks_like_external_target("//example.invalid/file"));
    assert!(!looks_like_external_target("../slides/slide1.xml"));
}

#[test]
fn preview_worker_admission_is_bounded_and_reusable() {
    let plugin = OfficePreviewPlugin::new("unused-root");
    let permits = (0..MAX_CONCURRENT_PREVIEWS)
        .map(|_| plugin.preview_slots.clone().try_acquire_owned().unwrap())
        .collect::<Vec<_>>();
    assert!(plugin.preview_slots.clone().try_acquire_owned().is_err());
    drop(permits);
    assert!(plugin.preview_slots.clone().try_acquire_owned().is_ok());
}

#[test]
fn rejects_oversized_xml_and_excessive_nesting() {
    let oversized = "x".repeat(MAX_XML_PART_BYTES as usize + 1);
    let (_root, size_path) = write_fixture(&[("word/document.xml", &oversized)], "docx");
    assert!(preview_document(&size_path, "docx").is_err());
    let deep = format!(
        "{}x{}",
        "<p>".repeat(MAX_XML_DEPTH + 1),
        "</p>".repeat(MAX_XML_DEPTH + 1)
    );
    let (_root, depth_path) = write_fixture(&[("word/document.xml", &deep)], "docx");
    assert!(preview_document(&depth_path, "docx").is_err());
}

#[test]
fn managed_path_rejects_traversal_and_symlink_escape() {
    assert!(OfficePreviewPlugin::resource("../secret.docx").is_err());
    let root = TestRoot::new();
    let outside = root.0.join("outside.docx");
    fs::write(&outside, b"x").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside, root.0.join("link.docx")).unwrap();
        assert!(
            OfficePreviewPlugin::new(&root.0)
                .checked_file("link.docx")
                .is_err()
        );
    }
}
