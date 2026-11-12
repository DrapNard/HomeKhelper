//! On-demand, read-only previews for modern Office Open XML and OpenDocument files.
//!
//! The module parses a small allowlist of XML parts and returns the shell's safe component tree.
//! It never executes macros, follows external relationships, renders embedded HTML, or starts a
//! persistent converter service. Legacy binary Office formats intentionally remain download-only.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    FileOpenAccess, FileOpenTarget, InvocationContext, OperationKind, Plugin, PluginMetadata,
    PluginOperation, PluginTier, UiContribution,
};
use quick_xml::{
    Reader, XmlVersion,
    events::{BytesRef, BytesText, Event},
};
use serde_json::{Value, json};
use std::{
    cmp::Ordering,
    collections::HashSet,
    fs::{self, OpenOptions},
    io::Read,
    path::{Component, Path, PathBuf},
    time::{Duration, Instant},
};
use zip::ZipArchive;

const MAX_COMPRESSED_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EXPANDED_BYTES: u64 = 32 * 1024 * 1024;
const MAX_XML_PART_BYTES: u64 = 2 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 256;
const MAX_XML_DEPTH: usize = 48;
const MAX_OUTPUT_TEXT_BYTES: usize = 96 * 1024;
const MAX_PARAGRAPHS: usize = 400;
const MAX_ROWS: usize = 100;
const MAX_COLUMNS: usize = 12;
const MAX_SLIDES: usize = 32;
const MAX_CONCURRENT_PREVIEWS: usize = 2;
const WORKER_DEADLINE: Duration = Duration::from_secs(4);
const PREVIEWABLE: &[&str] = &["docx", "xlsx", "pptx", "odt", "ods", "odp"];

pub struct OfficePreviewPlugin {
    root: PathBuf,
    preview_slots: std::sync::Arc<tokio::sync::Semaphore>,
}

impl OfficePreviewPlugin {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            preview_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(
                MAX_CONCURRENT_PREVIEWS,
            )),
        }
    }

    fn resource(path: &str) -> Result<String> {
        let relative = Path::new(path);
        if path.is_empty()
            || path.len() > 4096
            || path.contains('\\')
            || path.chars().any(char::is_control)
            || relative.is_absolute()
            || path
                .split('/')
                .any(|part| part.is_empty() || matches!(part, "." | ".."))
            || relative
                .components()
                .any(|part| !matches!(part, Component::Normal(_)))
        {
            bail!("invalid managed file path");
        }
        Ok(format!("file:/{path}"))
    }

    fn checked_file(&self, path: &str) -> Result<PathBuf> {
        Self::resource(path)?;
        let root = fs::canonicalize(&self.root).context("managed file root is unavailable")?;
        let mut current = root.clone();
        let parts = Path::new(path).components().collect::<Vec<_>>();
        for (index, part) in parts.iter().enumerate() {
            let Component::Normal(name) = part else {
                bail!("invalid managed file path");
            };
            current.push(name);
            let metadata = fs::symlink_metadata(&current)?;
            if metadata.file_type().is_symlink() || (index + 1 != parts.len() && !metadata.is_dir())
            {
                bail!("managed file path is not browseable");
            }
        }
        let resolved = fs::canonicalize(&current)?;
        if !resolved.starts_with(root) || !fs::metadata(&resolved)?.is_file() {
            bail!("managed Office document is not a regular file");
        }
        Ok(resolved)
    }
}

#[async_trait]
impl Plugin for OfficePreviewPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "office.preview".into(),
            name: "Office document preview".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into()],
        }
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::FileOpener {
            id: "office.preview".into(),
            title: "Document preview".into(),
            description: "Read-only preview for bounded modern Office and OpenDocument files."
                .into(),
            targets: vec![FileOpenTarget::Managed],
            access: FileOpenAccess::ReadOnly,
            extensions: PREVIEWABLE
                .iter()
                .map(|extension| (*extension).into())
                .collect(),
            operation: "preview".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "preview".into(),
            title: "Preview document".into(),
            description:
                "Extract bounded, safe text and table content from a managed Office document."
                    .into(),
            kind: OperationKind::Query,
            capability: "files.read".into(),
            input_example: json!({"path":"documents/report.docx"}),
        }]
    }

    fn operation_input_schema(&self, operation: &str) -> Option<Value> {
        (operation == "preview").then(|| {
            json!({
                "type":"object",
                "required":["path"],
                "additionalProperties":false,
                "properties":{"path":{"type":"string"}}
            })
        })
    }

    fn operation_resource(&self, operation: &str, input: &Value) -> Result<String> {
        if operation != "preview" {
            bail!("unknown Office preview operation");
        }
        let path = input
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("path is required"))?;
        Self::resource(path)
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: Value,
        context: InvocationContext,
    ) -> Result<Value> {
        if operation != "preview" {
            bail!("unknown Office preview operation");
        }
        let path = input
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("path is required"))?;
        let resource = Self::resource(path)?;
        if !context.can(&resource, "file.read").await? {
            bail!("file read permission is required for this document");
        }
        let file_path = self.checked_file(path)?;
        let extension = Path::new(path)
            .extension()
            .and_then(|value| value.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !PREVIEWABLE.contains(&extension.as_str()) {
            bail!("this Office format is download-only");
        }
        let permit = self
            .preview_slots
            .clone()
            .try_acquire_owned()
            .context("Office preview workers are busy; retry shortly")?;
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            preview_document(&file_path, &extension)
        })
        .await
        .context("Office preview worker failed")??;
        Ok(json!({"component_tree":result}))
    }
}

fn preview_document(path: &Path, extension: &str) -> Result<Value> {
    let started = Instant::now();
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() || file.metadata()?.len() > MAX_COMPRESSED_BYTES {
        bail!("Office document exceeds the compressed source limit");
    }
    let mut archive = ZipArchive::new(file).context("invalid Office document package")?;
    if archive.is_empty() || archive.len() > MAX_ARCHIVE_ENTRIES {
        bail!("Office package contains an invalid number of entries");
    }
    let mut expanded = 0u64;
    let mut xml_parts = Vec::new();
    let mut names = HashSet::with_capacity(archive.len());
    for index in 0..archive.len() {
        check_deadline(started)?;
        let (name, size, compressed, is_symlink) = {
            let entry = archive.by_index(index)?;
            (
                entry.name()?.into_owned(),
                entry.size(),
                entry.compressed_size(),
                entry.is_symlink(),
            )
        };
        if is_symlink
            || unsafe_package_name(&name)
            || is_active_content(&name)
            || !names.insert(name.clone())
        {
            bail!("Office package contains a forbidden item");
        }
        expanded = expanded
            .checked_add(size)
            .ok_or_else(|| anyhow!("expanded size overflow"))?;
        if expanded > MAX_EXPANDED_BYTES || compressed > MAX_COMPRESSED_BYTES {
            bail!("Office package exceeds expanded-size limits");
        }
        let selected = name.ends_with(".xml") || name.ends_with(".rels");
        if selected {
            if size > MAX_XML_PART_BYTES {
                bail!("Office XML part exceeds the per-part limit");
            }
            let mut entry = archive.by_index(index)?;
            let mut bytes = Vec::with_capacity(size as usize);
            let mut limited = (&mut entry).take(MAX_XML_PART_BYTES + 1);
            limited.read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_XML_PART_BYTES || bytes.len() as u64 != size {
                bail!("Office XML part has an invalid expanded size");
            }
            validate_xml(&bytes, started)?;
            xml_parts.push((name, bytes));
        }
    }
    validate_relationships(&xml_parts)?;
    let preview = match extension {
        "docx" => document_preview(find_part(&xml_parts, "word/document.xml")?)?,
        "odt" => document_preview(find_part(&xml_parts, "content.xml")?)?,
        "pptx" => slide_preview(&xml_parts)?,
        "odp" => document_preview(find_part(&xml_parts, "content.xml")?)?,
        "xlsx" => spreadsheet_preview(&xml_parts)?,
        "ods" => spreadsheet_preview(&xml_parts)?,
        _ => bail!("this Office format is download-only"),
    };
    check_deadline(started)?;
    Ok(preview)
}

fn unsafe_package_name(name: &str) -> bool {
    name.is_empty()
        || name.starts_with('/')
        || name.contains('\\')
        || name.chars().any(char::is_control)
        || name.split('/').any(|part| matches!(part, "." | ".."))
}

fn is_active_content(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("vbaproject")
        || lower.contains("macrosheets/")
        || lower.contains("activex/")
        || lower.contains("externallinks/")
}

fn check_deadline(started: Instant) -> Result<()> {
    if started.elapsed() > WORKER_DEADLINE {
        bail!("Office preview exceeded its processing time limit");
    }
    Ok(())
}

fn validate_xml(bytes: &[u8], started: Instant) -> Result<()> {
    let mut reader = Reader::from_reader(bytes);
    reader.config_mut().trim_text(false);
    let mut depth = 0usize;
    loop {
        check_deadline(started)?;
        match reader.read_event()? {
            Event::Start(_) => {
                depth += 1;
                if depth > MAX_XML_DEPTH {
                    bail!("Office XML nesting exceeds the limit");
                }
            }
            Event::Empty(_) => {}
            Event::End(_) => depth = depth.saturating_sub(1),
            Event::DocType(_) => bail!("XML document type declarations are forbidden"),
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(())
}

fn validate_relationships(parts: &[(String, Vec<u8>)]) -> Result<()> {
    for (name, xml) in parts.iter().filter(|(name, _)| name.ends_with(".rels")) {
        let mut reader = Reader::from_reader(xml.as_slice());
        loop {
            match reader.read_event()? {
                Event::Start(event) | Event::Empty(event) => {
                    for attribute in event.attributes().with_checks(true) {
                        let attribute = attribute?;
                        let name = attribute.key.local_name();
                        let value = attribute.normalized_value(XmlVersion::Implicit1_0)?;
                        if (name.as_ref().eq_ignore_ascii_case("TargetMode")
                            && value.eq_ignore_ascii_case("external"))
                            || (name.as_ref().eq_ignore_ascii_case("Target")
                                && looks_like_external_target(&value))
                        {
                            bail!("external Office document relationships are not previewed");
                        }
                    }
                }
                Event::DocType(_) => bail!("XML document type declarations are forbidden"),
                Event::Eof => break,
                _ => {}
            }
        }
        if !name.starts_with("_rels/") && !name.contains("/_rels/") {
            bail!("invalid Office relationship part");
        }
    }
    Ok(())
}

fn looks_like_external_target(target: &str) -> bool {
    if target.starts_with("//") {
        return true;
    }
    target.split_once(':').is_some_and(|(scheme, _)| {
        !scheme.is_empty()
            && scheme
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
    })
}

fn find_part<'a>(parts: &'a [(String, Vec<u8>)], suffix: &str) -> Result<&'a [u8]> {
    parts
        .iter()
        .find(|(name, _)| name == suffix)
        .map(|(_, bytes)| bytes.as_slice())
        .ok_or_else(|| anyhow!("required Office document part is missing"))
}

fn decoded_text(event: &BytesText<'_>) -> Result<String> {
    let content = event.xml_content(XmlVersion::Implicit1_0);
    Ok(quick_xml::escape::unescape(content.as_ref())?.into_owned())
}

fn decoded_reference(reference: &BytesRef<'_>) -> Result<String> {
    if let Some(character) = reference.resolve_char_ref()? {
        if !matches!(character, '\t' | '\n' | '\r')
            && !('\u{20}'..='\u{D7FF}').contains(&character)
            && !('\u{E000}'..='\u{FFFD}').contains(&character)
            && !('\u{10000}'..='\u{10FFFF}').contains(&character)
        {
            bail!("XML character reference is invalid for XML 1.0");
        }
        return Ok(character.to_string());
    }
    quick_xml::escape::resolve_predefined_entity(reference.as_ref())
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("unknown XML entity references are forbidden"))
}

fn document_preview(xml: &[u8]) -> Result<Value> {
    let mut reader = Reader::from_reader(xml);
    let mut blocks = Vec::new();
    let mut depth = 0usize;
    let mut in_block = false;
    let mut current = String::new();
    let mut total = 0usize;
    loop {
        match reader.read_event()? {
            Event::Start(event) => {
                depth += 1;
                if depth > MAX_XML_DEPTH {
                    bail!("Office XML nesting exceeds the limit");
                }
                if matches!(event.local_name().as_ref(), "p" | "h") && !in_block {
                    in_block = true;
                    current.clear();
                }
            }
            Event::Empty(event) => {
                if in_block && event.local_name().as_ref() == "tab" {
                    current.push('\t');
                }
            }
            Event::Text(event) if in_block => current.push_str(&decoded_text(&event)?),
            Event::GeneralRef(event) if in_block => current.push_str(&decoded_reference(&event)?),
            Event::CData(event) if in_block => {
                current.push_str(event.xml_content(XmlVersion::Implicit1_0).as_ref())
            }
            Event::End(event) => {
                if matches!(event.local_name().as_ref(), "p" | "h") && in_block {
                    let text = current.trim().to_owned();
                    if !text.is_empty() {
                        total += text.len();
                        if total > MAX_OUTPUT_TEXT_BYTES || blocks.len() >= MAX_PARAGRAPHS {
                            bail!("Office text preview exceeds output limits");
                        }
                        blocks.push(json!({"type":"text","text":text}));
                    }
                    in_block = false;
                }
                depth = depth.saturating_sub(1);
            }
            Event::DocType(_) => bail!("XML document type declarations are forbidden"),
            Event::Eof => break,
            _ => {}
        }
    }
    if blocks.is_empty() {
        blocks.push(json!({"type":"text","text":"This document contains no readable text."}));
    }
    Ok(json!({"type":"card","title":"Document preview","children":blocks}))
}

fn slide_preview(parts: &[(String, Vec<u8>)]) -> Result<Value> {
    let mut slides = parts
        .iter()
        .filter(|(name, _)| name.starts_with("ppt/slides/slide") && name.ends_with(".xml"))
        .collect::<Vec<_>>();
    slides.sort_by(|(left, _), (right, _)| natural_slide_order(left, right));
    if slides.is_empty() || slides.len() > MAX_SLIDES {
        bail!("presentation has no slides or exceeds the slide limit");
    }
    let items = slides
        .iter()
        .enumerate()
        .map(|(index, (_, xml))| {
            let tree = document_preview(xml)?;
            Ok(json!({"label":format!("Slide {}", index + 1),"children":[tree]}))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(json!({"type":"tabs","items":items}))
}

fn natural_slide_order(left: &str, right: &str) -> Ordering {
    let number = |name: &str| {
        let start = name
            .rfind("slide")
            .map(|index| index + 5)
            .unwrap_or(name.len());
        name[start..]
            .split('.')
            .next()
            .and_then(|part| part.parse::<u32>().ok())
            .unwrap_or(u32::MAX)
    };
    number(left).cmp(&number(right))
}

fn spreadsheet_preview(parts: &[(String, Vec<u8>)]) -> Result<Value> {
    let sheet = parts
        .iter()
        .find(|(name, _)| (name == "xl/worksheets/sheet1.xml") || (name == "content.xml"))
        .ok_or_else(|| anyhow!("spreadsheet worksheet is missing"))?;
    let rows = if sheet.0 == "content.xml" {
        odf_rows(&sheet.1)?
    } else {
        xlsx_rows(&sheet.1, parts)?
    };
    let columns = rows
        .iter()
        .map(Vec::len)
        .max()
        .unwrap_or(1)
        .clamp(1, MAX_COLUMNS);
    let mut normalized = rows
        .into_iter()
        .take(MAX_ROWS)
        .map(|mut row| {
            row.resize(columns, String::new());
            row.truncate(columns);
            row.into_iter()
                .map(|cell| Value::String(cell.chars().take(512).collect()))
                .collect::<Vec<_>>()
        })
        .collect::<Vec<_>>();
    let tree_rows = std::mem::take(&mut normalized);
    Ok(
        json!({"type":"card","title":"Spreadsheet preview","children":[
            {"type":"table","columns":(1..=columns).map(|index| format!("Column {index}")).collect::<Vec<_>>(),"rows":tree_rows}
        ]}),
    )
}

fn xlsx_rows(xml: &[u8], parts: &[(String, Vec<u8>)]) -> Result<Vec<Vec<String>>> {
    let shared = parts
        .iter()
        .find(|(name, _)| name == "xl/sharedStrings.xml")
        .map(|(_, xml)| shared_strings(xml))
        .transpose()?
        .unwrap_or_default();
    let mut reader = Reader::from_reader(xml);
    let mut rows = Vec::new();
    let mut row: Option<Vec<String>> = None;
    let mut cell: Option<(usize, String, String)> = None;
    loop {
        match reader.read_event()? {
            Event::Start(event) if event.local_name().as_ref() == "row" => row = Some(Vec::new()),
            Event::Start(event) if event.local_name().as_ref() == "c" => {
                let mut column = 0;
                let mut kind = String::new();
                for attribute in event.attributes().with_checks(true) {
                    let attribute = attribute?;
                    match attribute.key.local_name().as_ref() {
                        "r" => {
                            column =
                                cell_column(&attribute.normalized_value(XmlVersion::Implicit1_0)?)
                        }
                        "t" => {
                            kind = attribute
                                .normalized_value(XmlVersion::Implicit1_0)?
                                .into_owned()
                        }
                        _ => {}
                    }
                }
                cell = Some((column, kind, String::new()));
            }
            Event::Text(event) if cell.is_some() => {
                cell.as_mut().unwrap().2.push_str(&decoded_text(&event)?)
            }
            Event::GeneralRef(event) if cell.is_some() => cell
                .as_mut()
                .unwrap()
                .2
                .push_str(&decoded_reference(&event)?),
            Event::End(event) if event.local_name().as_ref() == "c" => {
                if let (Some(row), Some((column, kind, value))) = (row.as_mut(), cell.take())
                    && column < MAX_COLUMNS
                {
                    let value = if kind == "s" {
                        value
                            .parse::<usize>()
                            .ok()
                            .and_then(|index| shared.get(index))
                            .cloned()
                            .unwrap_or_default()
                    } else {
                        value
                    };
                    if row.len() <= column {
                        row.resize(column + 1, String::new());
                    }
                    row[column] = value;
                }
            }
            Event::End(event) if event.local_name().as_ref() == "row" => {
                if let Some(row) = row.take() {
                    rows.push(row);
                    if rows.len() >= MAX_ROWS {
                        break;
                    }
                }
            }
            Event::DocType(_) => bail!("XML document type declarations are forbidden"),
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(rows)
}

fn cell_column(reference: &str) -> usize {
    reference
        .bytes()
        .take_while(u8::is_ascii_alphabetic)
        .fold(0usize, |value, byte| {
            value
                .saturating_mul(26)
                .saturating_add((byte.to_ascii_uppercase() - b'A' + 1) as usize)
        })
        .saturating_sub(1)
}

fn shared_strings(xml: &[u8]) -> Result<Vec<String>> {
    let mut reader = Reader::from_reader(xml);
    let mut values = Vec::new();
    let mut in_string = false;
    let mut current = String::new();
    loop {
        match reader.read_event()? {
            Event::Start(event) if event.local_name().as_ref() == "si" => {
                in_string = true;
                current.clear();
            }
            Event::Text(event) if in_string => current.push_str(&decoded_text(&event)?),
            Event::GeneralRef(event) if in_string => current.push_str(&decoded_reference(&event)?),
            Event::End(event) if event.local_name().as_ref() == "si" => {
                values.push(std::mem::take(&mut current));
                in_string = false;
            }
            Event::DocType(_) => bail!("XML document type declarations are forbidden"),
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(values)
}

fn odf_rows(xml: &[u8]) -> Result<Vec<Vec<String>>> {
    let mut reader = Reader::from_reader(xml);
    let mut rows = Vec::new();
    let mut row: Option<Vec<String>> = None;
    let mut cell: Option<String> = None;
    let mut paragraph = false;
    loop {
        match reader.read_event()? {
            Event::Start(event) if event.local_name().as_ref() == "table-row" => {
                row = Some(Vec::new())
            }
            Event::Start(event)
                if event.local_name().as_ref() == "table-cell"
                    || event.local_name().as_ref() == "covered-table-cell" =>
            {
                cell = Some(String::new())
            }
            Event::Start(event) if event.local_name().as_ref() == "p" => paragraph = true,
            Event::Text(event) if paragraph && cell.is_some() => {
                cell.as_mut().unwrap().push_str(&decoded_text(&event)?)
            }
            Event::GeneralRef(event) if paragraph && cell.is_some() => {
                cell.as_mut().unwrap().push_str(&decoded_reference(&event)?)
            }
            Event::End(event) if event.local_name().as_ref() == "p" => paragraph = false,
            Event::End(event)
                if event.local_name().as_ref() == "table-cell"
                    || event.local_name().as_ref() == "covered-table-cell" =>
            {
                if let (Some(row), Some(cell)) = (row.as_mut(), cell.take()) {
                    row.push(cell);
                }
            }
            Event::End(event) if event.local_name().as_ref() == "table-row" => {
                if let Some(row) = row.take() {
                    rows.push(row);
                    if rows.len() >= MAX_ROWS {
                        break;
                    }
                }
            }
            Event::DocType(_) => bail!("XML document type declarations are forbidden"),
            Event::Eof => break,
            _ => {}
        }
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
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
            br#"<Relationships><Relationship Target="file:///etc/passwd"/></Relationships>"#
                .to_vec(),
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
}
