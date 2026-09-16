//! Read-only archive inspection for managed files. This deliberately parses only ZIP metadata:
//! extracting archives is a separate privileged, bounded operation and is not part of V0.

use anyhow::{Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    FileOpenTarget, OperationKind, Plugin, PluginMetadata, PluginOperation, PluginTier,
    UiContribution,
};
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    path::{Component, Path, PathBuf},
};

const MAX_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_CENTRAL_DIRECTORY_BYTES: usize = 4 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 10_000;
const ZIP_END_OF_CENTRAL_DIRECTORY: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
const ZIP_CENTRAL_DIRECTORY: [u8; 4] = [0x50, 0x4b, 0x01, 0x02];

pub struct ArchivePlugin {
    root: PathBuf,
}

impl ArchivePlugin {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn path(&self, value: &str) -> Result<PathBuf> {
        let relative = Path::new(value);
        if relative.is_absolute()
            || relative.components().any(|component| {
                matches!(
                    component,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            bail!("path escapes managed data root");
        }
        let root = fs::canonicalize(&self.root)?;
        let candidate = fs::canonicalize(root.join(relative))?;
        if !candidate.starts_with(&root) || !candidate.is_file() {
            bail!("archive must be a regular managed file");
        }
        Ok(candidate)
    }

    fn resource(value: &str) -> Result<String> {
        let relative = Path::new(value);
        if relative.is_absolute()
            || relative.components().any(|component| {
                matches!(
                    component,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            bail!("path escapes managed data root");
        }
        let parts = relative
            .components()
            .filter_map(|component| match component {
                Component::Normal(part) => part.to_str(),
                Component::CurDir => None,
                _ => None,
            })
            .collect::<Vec<_>>();
        if parts.is_empty() {
            bail!("archive path is required");
        }
        Ok(format!("file:/{}", parts.join("/")))
    }
}

fn le_u16(bytes: &[u8], offset: usize) -> Result<u16> {
    let end = offset
        .checked_add(2)
        .ok_or_else(|| anyhow!("ZIP field overflows"))?;
    Ok(u16::from_le_bytes(
        bytes
            .get(offset..end)
            .ok_or_else(|| anyhow!("truncated ZIP metadata"))?
            .try_into()?,
    ))
}

fn le_u32(bytes: &[u8], offset: usize) -> Result<u32> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| anyhow!("ZIP field overflows"))?;
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..end)
            .ok_or_else(|| anyhow!("truncated ZIP metadata"))?
            .try_into()?,
    ))
}

fn zip_entries(path: &Path) -> Result<Vec<serde_json::Value>> {
    let metadata = fs::metadata(path)?;
    if metadata.len() > MAX_ARCHIVE_BYTES {
        bail!("archive exceeds the inspection limit");
    }
    let mut file = fs::File::open(path)?;
    let tail_length = metadata.len().min(65_557) as usize;
    file.seek(SeekFrom::End(-(tail_length as i64)))?;
    let mut tail = vec![0; tail_length];
    file.read_exact(&mut tail)?;
    let eocd = tail
        .windows(4)
        .rposition(|window| window == ZIP_END_OF_CENTRAL_DIRECTORY)
        .ok_or_else(|| anyhow!("ZIP end-of-directory record is missing"))?;
    let records = le_u16(&tail, eocd + 10)? as usize;
    let directory_size = le_u32(&tail, eocd + 12)? as usize;
    let directory_offset = le_u32(&tail, eocd + 16)? as u64;
    if records > MAX_ARCHIVE_ENTRIES || directory_size > MAX_CENTRAL_DIRECTORY_BYTES {
        bail!("archive metadata exceeds inspection limits");
    }
    file.seek(SeekFrom::Start(directory_offset))?;
    let mut directory = vec![0; directory_size];
    file.read_exact(&mut directory)?;
    let mut cursor = 0usize;
    let mut entries = Vec::with_capacity(records);
    for _ in 0..records {
        if directory.get(cursor..cursor + 4) != Some(&ZIP_CENTRAL_DIRECTORY) {
            bail!("invalid ZIP central-directory record");
        }
        let compressed = le_u32(&directory, cursor + 20)?;
        let bytes = le_u32(&directory, cursor + 24)?;
        let name_length = le_u16(&directory, cursor + 28)? as usize;
        let extra_length = le_u16(&directory, cursor + 30)? as usize;
        let comment_length = le_u16(&directory, cursor + 32)? as usize;
        let name_start = cursor
            .checked_add(46)
            .ok_or_else(|| anyhow!("ZIP entry overflows"))?;
        let name_end = name_start
            .checked_add(name_length)
            .ok_or_else(|| anyhow!("ZIP entry overflows"))?;
        let name = std::str::from_utf8(
            directory
                .get(name_start..name_end)
                .ok_or_else(|| anyhow!("truncated ZIP filename"))?,
        )?;
        if name.contains('\0') || name.len() > 4_096 {
            bail!("ZIP filename is invalid");
        }
        entries.push(serde_json::json!({"name": name, "bytes": bytes, "compressed_bytes": compressed, "directory": name.ends_with('/')}));
        cursor = name_end
            .checked_add(extra_length)
            .and_then(|value| value.checked_add(comment_length))
            .ok_or_else(|| anyhow!("ZIP entry overflows"))?;
    }
    Ok(entries)
}

#[async_trait]
impl Plugin for ArchivePlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "archive.core".into(),
            name: "Archive inspector".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into()],
        }
    }

    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::FileOpener {
            id: "zip.inspect".into(),
            title: "Archive inspector".into(),
            description: "List ZIP entries without extracting the archive.".into(),
            targets: vec![FileOpenTarget::Managed],
            extensions: vec!["zip".into()],
            operation: "list_entries".into(),
        }]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![PluginOperation {
            id: "list_entries".into(),
            title: "Inspect ZIP archive".into(),
            description: "Read bounded ZIP metadata without extracting files.".into(),
            kind: OperationKind::Query,
            capability: "archive.read".into(),
            input_example: serde_json::json!({"path":"downloads/archive.zip"}),
        }]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if operation != "list_entries" {
            bail!("unknown archive operation");
        }
        Self::resource(
            input
                .get("path")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| anyhow!("path is required"))?,
        )
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        let path = input
            .get("path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow!("path is required"))?;
        if operation != "list_entries" {
            bail!("unknown archive operation");
        }
        Self::resource(path)?;
        Ok(serde_json::json!({"entries": zip_entries(&self.path(path)?)?}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn archive_resource_is_confined_to_managed_files() {
        assert_eq!(
            ArchivePlugin::resource("backups/data.zip").unwrap(),
            "file:/backups/data.zip"
        );
        assert!(ArchivePlugin::resource("../etc/passwd").is_err());
        assert!(ArchivePlugin::resource("/etc/passwd").is_err());
    }
}
