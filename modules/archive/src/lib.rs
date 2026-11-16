//! Bounded ZIP inspection, creation and extraction for managed files. All extraction is staged
//! beside its destination, refuses links and special files, and is atomically published without
//! replacing an existing path.

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use homekhelper_plugin_api::{
    FileOpenTarget, InvocationContext, OperationKind, Plugin, PluginMetadata, PluginOperation,
    PluginTier, UiContribution,
};
use std::{
    collections::BTreeSet,
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};
use zip::{CompressionMethod, ZipArchive, ZipWriter, write::SimpleFileOptions};

const MAX_ARCHIVE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_CENTRAL_DIRECTORY_BYTES: usize = 4 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 10_000;
const COPY_BUFFER_BYTES: usize = 64 * 1024;
static TEMPORARY_ID: AtomicU64 = AtomicU64::new(1);
const ZIP_END_OF_CENTRAL_DIRECTORY: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
const ZIP_CENTRAL_DIRECTORY: [u8; 4] = [0x50, 0x4b, 0x01, 0x02];

pub struct ArchivePlugin {
    root: PathBuf,
}

impl ArchivePlugin {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn resource(value: &str) -> Result<String> {
        let relative = Path::new(value);
        if value.is_empty()
            || value.contains('\\')
            || value.chars().any(char::is_control)
            || value
                .split('/')
                .any(|part| part.is_empty() || matches!(part, "." | ".."))
            || relative.is_absolute()
            || relative.components().any(|component| {
                matches!(
                    component,
                    Component::CurDir
                        | Component::ParentDir
                        | Component::RootDir
                        | Component::Prefix(_)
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

    fn archive_destination(value: &str) -> Result<String> {
        Self::resource(&format!("{value}.zip"))
    }

    fn extract_destination(value: &str, destination: Option<&str>) -> Result<String> {
        if let Some(destination) = destination {
            return Self::resource(destination);
        }
        let archive = Path::new(value);
        let parent = archive.parent().unwrap_or_else(|| Path::new(""));
        let stem = archive
            .file_stem()
            .and_then(|stem| stem.to_str())
            .filter(|stem| !stem.is_empty())
            .ok_or_else(|| anyhow!("archive filename has no usable stem"))?;
        Self::resource(&parent.join(stem).to_string_lossy())
    }

    fn destination(&self, relative: &str) -> Result<PathBuf> {
        Self::resource(relative)?;
        let root = fs::canonicalize(&self.root)?;
        let relative = Path::new(relative);
        let name = relative
            .file_name()
            .ok_or_else(|| anyhow!("destination must include a filename"))?;
        let parent = relative.parent().unwrap_or_else(|| Path::new(""));
        let parent = checked_managed_directory(&root, parent)?;
        let destination = parent.join(name);
        match fs::symlink_metadata(&destination) {
            Ok(_) => {
                bail!("destination already exists; HomeKhelper never overwrites files or folders")
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(destination)
    }
}

struct TemporaryPath {
    path: PathBuf,
    directory: bool,
    published: bool,
}

impl Drop for TemporaryPath {
    fn drop(&mut self) {
        if self.published {
            return;
        }
        if self.directory {
            let _ = fs::remove_dir_all(&self.path);
        } else {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn unique_temporary_path(parent: &Path, label: &str) -> PathBuf {
    let id = TEMPORARY_ID.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(".homekhelper-{label}-{}-{id}", std::process::id()))
}

fn create_private_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700).create(path)?;
    }
    #[cfg(not(unix))]
    fs::create_dir(path)?;
    Ok(())
}

fn publish_no_replace(source: &Path, destination: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let source = CString::new(source.as_os_str().as_bytes())?;
        let destination = CString::new(destination.as_os_str().as_bytes())?;
        #[cfg(target_os = "linux")]
        let result = {
            // SAFETY: both C strings are NUL terminated and stay alive across the call. The
            // kernel atomically refuses to replace an existing destination.
            unsafe {
                libc::renameat2(
                    libc::AT_FDCWD,
                    source.as_ptr(),
                    libc::AT_FDCWD,
                    destination.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            }
        };
        #[cfg(target_os = "macos")]
        let result = {
            // SAFETY: both C strings are NUL terminated and stay alive across the call. RENAME_EXCL
            // gives the same atomic no-replace guarantee on APFS.
            unsafe { libc::renamex_np(source.as_ptr(), destination.as_ptr(), libc::RENAME_EXCL) }
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let result = {
            let _ = (source, destination);
            bail!("atomic archive publication is unsupported on this platform")
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error())
                .context("atomically publish archive output without replacement");
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (source, destination);
        bail!("atomic archive publication is unsupported on this platform")
    }
}

fn sync_parent_directory(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .context("published archive has no parent directory")?;
    File::open(parent)
        .with_context(|| format!("open archive parent directory {}", parent.display()))?
        .sync_all()
        .with_context(|| format!("sync archive parent directory {}", parent.display()))
}

fn checked_archive_path(root: &Path, value: &str, must_be_directory: bool) -> Result<PathBuf> {
    ArchivePlugin::resource(value)?;
    let root = fs::canonicalize(root)?;
    let components = Path::new(value)
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name),
            Component::CurDir => None,
            _ => None,
        })
        .collect::<Vec<_>>();
    let mut path = root.clone();
    for (index, component) in components.iter().enumerate() {
        path.push(component);
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            bail!("archive operations refuse symbolic links in managed paths");
        }
        if index + 1 < components.len() && !metadata.is_dir() {
            bail!("archive source parent is not a directory");
        }
    }
    let path = fs::canonicalize(path)?;
    let metadata = fs::metadata(&path)?;
    if !path.starts_with(&root)
        || (must_be_directory && !metadata.is_dir())
        || (!must_be_directory && !metadata.is_file())
    {
        bail!(
            "archive source must be a managed {}",
            if must_be_directory { "folder" } else { "file" }
        );
    }
    Ok(path)
}

fn checked_managed_directory(root: &Path, relative: &Path) -> Result<PathBuf> {
    let mut path = root.to_path_buf();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            if matches!(component, Component::CurDir) {
                continue;
            }
            bail!("managed directory path is unsafe");
        };
        path.push(name);
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("destination parent contains a symbolic link or non-directory");
        }
    }
    let canonical = fs::canonicalize(path)?;
    if !canonical.starts_with(root) {
        bail!("destination parent is outside managed files");
    }
    Ok(canonical)
}

fn copy_bounded<R: Read, W: Write>(mut source: R, mut destination: W, limit: u64) -> Result<u64> {
    let mut buffer = vec![0; COPY_BUFFER_BYTES];
    let mut copied = 0_u64;
    loop {
        let count = source.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        copied = copied
            .checked_add(count as u64)
            .filter(|total| *total <= limit)
            .ok_or_else(|| anyhow!("archive data exceeds the configured size limit"))?;
        destination.write_all(&buffer[..count])?;
    }
    Ok(copied)
}

fn create_zip(root: &Path, source_relative: &str) -> Result<serde_json::Value> {
    let source = checked_archive_path(root, source_relative, true)?;
    let destination_relative = format!("{source_relative}.zip");
    let destination = ArchivePlugin::new(root).destination(&destination_relative)?;
    let parent = destination
        .parent()
        .context("archive destination has no parent")?;
    let temporary = unique_temporary_path(parent, "archive");
    let mut cleanup = TemporaryPath {
        path: temporary.clone(),
        directory: false,
        published: false,
    };
    let mut output_options = OpenOptions::new();
    output_options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        output_options.mode(0o600);
    }
    let output = output_options.open(&temporary)?;
    let file_options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .unix_permissions(0o600);
    let directory_options = file_options.unix_permissions(0o700);
    let mut writer = ZipWriter::new(output);
    let mut total_bytes = 0_u64;
    let mut entries = 0_usize;
    append_directory(
        &mut writer,
        &source,
        Path::new(""),
        file_options,
        directory_options,
        &mut total_bytes,
        &mut entries,
    )?;
    let output = writer.finish()?;
    output.sync_all()?;
    if output.metadata()?.len() > MAX_ARCHIVE_BYTES {
        bail!("created archive exceeds the configured size limit");
    }
    publish_no_replace(&temporary, &destination)?;
    cleanup.published = true;
    sync_parent_directory(&destination)?;
    Ok(
        serde_json::json!({"created": destination_relative, "entries": entries, "source_bytes": total_bytes}),
    )
}

fn append_directory(
    writer: &mut ZipWriter<File>,
    directory: &Path,
    relative: &Path,
    file_options: SimpleFileOptions,
    directory_options: SimpleFileOptions,
    total_bytes: &mut u64,
    entries: &mut usize,
) -> Result<()> {
    let mut children = fs::read_dir(directory)?.collect::<std::io::Result<Vec<_>>>()?;
    children.sort_by_key(|entry| entry.file_name());
    for child in children {
        let name = child
            .file_name()
            .into_string()
            .map_err(|_| anyhow!("archive creation does not support non-UTF-8 filenames"))?;
        if name.is_empty() || name.contains(['/', '\\', '\0']) || name.chars().any(char::is_control)
        {
            bail!("source filename cannot be represented safely in ZIP format");
        }
        let child_path = child.path();
        let metadata = fs::symlink_metadata(&child_path)?;
        if metadata.file_type().is_symlink() {
            bail!("archive creation refuses symbolic links");
        }
        *entries += 1;
        if *entries > MAX_ARCHIVE_ENTRIES {
            bail!("archive contains too many entries");
        }
        let relative_path = relative.join(&name);
        let archive_name = relative_path
            .to_str()
            .ok_or_else(|| anyhow!("archive entry path is not UTF-8"))?
            .replace('\\', "/");
        if metadata.is_dir() {
            writer.add_directory(format!("{archive_name}/"), directory_options)?;
            append_directory(
                writer,
                &child_path,
                &relative_path,
                file_options,
                directory_options,
                total_bytes,
                entries,
            )?;
        } else if metadata.is_file() {
            let planned_total = total_bytes
                .checked_add(metadata.len())
                .filter(|total| *total <= MAX_ARCHIVE_BYTES)
                .ok_or_else(|| anyhow!("source data exceeds the archive size limit"))?;
            writer.start_file(archive_name, file_options)?;
            let copied = copy_bounded(
                File::open(child_path)?,
                &mut *writer,
                MAX_ARCHIVE_BYTES.saturating_sub(*total_bytes),
            )?;
            if copied != metadata.len() {
                bail!("source file changed while its archive was being created");
            }
            *total_bytes = planned_total;
        } else {
            bail!("archive creation refuses special files");
        }
    }
    Ok(())
}

fn archive_read_resources(root: &Path, source_relative: &str) -> Result<Vec<String>> {
    let source = checked_archive_path(root, source_relative, true)?;
    let mut resources = vec![ArchivePlugin::resource(source_relative)?];
    let mut pending = vec![(source, source_relative.to_owned())];
    let mut total_bytes = 0_u64;

    while let Some((directory, relative)) = pending.pop() {
        let mut children = fs::read_dir(directory)?.collect::<std::io::Result<Vec<_>>>()?;
        children.sort_by_key(|entry| entry.file_name());
        for child in children {
            let name = child
                .file_name()
                .into_string()
                .map_err(|_| anyhow!("archive creation does not support non-UTF-8 filenames"))?;
            if name.is_empty()
                || name.contains(['/', '\\', '\0'])
                || name.chars().any(char::is_control)
            {
                bail!("source filename cannot be represented safely in ZIP format");
            }
            let metadata = fs::symlink_metadata(child.path())?;
            if metadata.file_type().is_symlink() {
                bail!("archive creation refuses symbolic links");
            }
            let child_relative = Path::new(&relative).join(name);
            resources.push(ArchivePlugin::resource(&child_relative.to_string_lossy())?);
            if metadata.is_dir() {
                pending.push((child.path(), child_relative.to_string_lossy().into_owned()));
            } else if metadata.is_file() {
                total_bytes = total_bytes
                    .checked_add(metadata.len())
                    .filter(|total| *total <= MAX_ARCHIVE_BYTES)
                    .ok_or_else(|| anyhow!("source data exceeds the archive size limit"))?;
            } else {
                bail!("archive creation refuses special files");
            }
            if resources.len() > MAX_ARCHIVE_ENTRIES {
                bail!("archive contains too many entries");
            }
        }
    }

    Ok(resources)
}

fn extract_zip(
    root: &Path,
    source_relative: &str,
    destination_relative: &str,
) -> Result<serde_json::Value> {
    let source = checked_archive_path(root, source_relative, false)?;
    let destination = ArchivePlugin::new(root).destination(destination_relative)?;
    let parent = destination
        .parent()
        .context("extraction destination has no parent")?;
    let compressed_size = fs::metadata(&source)?.len();
    if compressed_size > MAX_ARCHIVE_BYTES {
        bail!("archive exceeds the extraction limit");
    }
    let mut archive = ZipArchive::new(File::open(source)?)?;
    if archive.len() > MAX_ARCHIVE_ENTRIES {
        bail!("archive contains too many entries");
    }
    let mut plans = Vec::with_capacity(archive.len());
    let mut names = BTreeSet::new();
    let mut total_bytes = 0_u64;
    for index in 0..archive.len() {
        let entry = archive.by_index(index)?;
        let relative = entry
            .enclosed_name()
            .ok_or_else(|| anyhow!("archive contains an unsafe path"))?
            .to_path_buf();
        if relative.as_os_str().is_empty()
            || relative.to_string_lossy().len() > 4_096
            || relative.to_string_lossy().contains(['\\', '\0'])
            || relative
                .components()
                .any(|part| !matches!(part, Component::Normal(_)))
            || !names.insert(relative.clone())
        {
            bail!("archive contains an invalid or duplicate entry path");
        }
        if let Some(mode) = entry.unix_mode() {
            let kind = mode & 0o170000;
            if kind == 0o120000 || (kind != 0 && kind != 0o100000 && kind != 0o040000) {
                bail!("archive contains a symbolic link or special file");
            }
            if (kind == 0o040000) != entry.is_dir() {
                bail!("archive entry type is inconsistent");
            }
        }
        if !entry.is_dir() {
            total_bytes = total_bytes
                .checked_add(entry.size())
                .filter(|total| *total <= MAX_ARCHIVE_BYTES)
                .ok_or_else(|| anyhow!("archive expands beyond the extraction limit"))?;
        }
        plans.push((relative, entry.is_dir(), entry.size()));
    }

    let staging = unique_temporary_path(parent, "extract");
    create_private_directory(&staging)?;
    let mut cleanup = TemporaryPath {
        path: staging.clone(),
        directory: true,
        published: false,
    };
    let mut extracted_bytes = 0_u64;
    for (index, (relative, is_directory, declared_size)) in plans.iter().enumerate() {
        let output = staging.join(relative);
        if *is_directory {
            create_private_directory_tree(&staging, relative)?;
            continue;
        }
        create_private_directory_tree(
            &staging,
            relative.parent().unwrap_or_else(|| Path::new("")),
        )?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut output_file = options.open(output)?;
        let mut input = archive.by_index(index)?;
        let remaining = MAX_ARCHIVE_BYTES.saturating_sub(extracted_bytes);
        let copied = copy_bounded(&mut input, &mut output_file, remaining)?;
        if copied != *declared_size {
            bail!("archive entry size did not match its declared size");
        }
        extracted_bytes += copied;
        output_file.sync_all()?;
    }
    publish_no_replace(&staging, &destination)?;
    cleanup.published = true;
    sync_parent_directory(&destination)?;
    Ok(
        serde_json::json!({"extracted_to": destination_relative, "entries": plans.len(), "bytes": extracted_bytes}),
    )
}

fn create_private_directory_tree(staging: &Path, relative: &Path) -> Result<()> {
    let mut current = staging.to_path_buf();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            bail!("archive path is unsafe");
        };
        current.push(name);
        match create_private_directory(&current) {
            Ok(()) => {}
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|io| io.kind() == std::io::ErrorKind::AlreadyExists)
                    && current.is_dir() => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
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
        vec![
            UiContribution::FileOpener {
                id: "zip.inspect".into(),
                title: "Archive inspector".into(),
                description: "List ZIP entries without extracting the archive.".into(),
                targets: vec![FileOpenTarget::Managed],
                access: homekhelper_plugin_api::FileOpenAccess::ReadOnly,
                extensions: vec!["zip".into()],
                operation: "list_entries".into(),
            },
            UiContribution::FileAction {
                id: "zip.create".into(),
                title: "Create and download ZIP".into(),
                description: "Create a new sibling ZIP archive and download it.".into(),
                targets: vec![FileOpenTarget::Managed],
                extensions: vec![],
                directories: true,
                download_result_field: Some("created".into()),
                operation: "create_zip".into(),
            },
            UiContribution::FileAction {
                id: "zip.extract".into(),
                title: "Extract archive".into(),
                description: "Extract this ZIP into a new sibling folder without overwriting."
                    .into(),
                targets: vec![FileOpenTarget::Managed],
                extensions: vec!["zip".into()],
                directories: false,
                download_result_field: None,
                operation: "extract_zip".into(),
            },
        ]
    }

    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "list_entries".into(),
                title: "Inspect ZIP archive".into(),
                description: "Read bounded ZIP metadata without extracting files.".into(),
                kind: OperationKind::Query,
                capability: "archive.read".into(),
                input_example: serde_json::json!({"path":"downloads/archive.zip"}),
            },
            PluginOperation {
                id: "create_zip".into(),
                title: "Create ZIP archive".into(),
                description: "Create a bounded, deflated ZIP beside a managed folder.".into(),
                kind: OperationKind::Command,
                capability: "archive.create".into(),
                input_example: serde_json::json!({"path":"photos"}),
            },
            PluginOperation {
                id: "extract_zip".into(),
                title: "Extract ZIP archive".into(),
                description: "Extract a bounded ZIP to a new managed folder without overwriting."
                    .into(),
                kind: OperationKind::Command,
                capability: "archive.extract".into(),
                input_example: serde_json::json!({"path":"downloads/photos.zip","destination":"downloads/photos"}),
            },
        ]
    }

    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        let path = input
            .get("path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow!("path is required"))?;
        match operation {
            "list_entries" => Self::resource(path),
            "create_zip" => Self::archive_destination(path),
            "extract_zip" => Self::extract_destination(
                path,
                input.get("destination").and_then(serde_json::Value::as_str),
            ),
            _ => bail!("unknown archive operation"),
        }
    }

    async fn invoke_with_context(
        &self,
        operation: &str,
        input: serde_json::Value,
        context: InvocationContext,
    ) -> Result<serde_json::Value> {
        let path = input
            .get("path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow!("path is required"))?;
        let read_resource = Self::resource(path)?;
        let read_required = matches!(operation, "list_entries" | "create_zip" | "extract_zip");
        if read_required && !context.can(&read_resource, "file.read").await? {
            bail!("file read permission is required for this archive operation");
        }
        if operation == "create_zip" {
            let root = self.root.clone();
            let path = path.to_owned();
            let resources =
                tokio::task::spawn_blocking(move || archive_read_resources(&root, &path))
                    .await
                    .context("archive ACL preflight worker failed")??;
            for resource in resources {
                if !context.can(&resource, "file.read").await? {
                    bail!("file read permission is required for every archived item");
                }
            }
        }
        let write_resource = match operation {
            "create_zip" => Some(Self::archive_destination(path)?),
            "extract_zip" => Some(Self::extract_destination(
                path,
                input.get("destination").and_then(serde_json::Value::as_str),
            )?),
            _ => None,
        };
        if let Some(resource) = write_resource
            && !context.can(&resource, "file.write").await?
        {
            bail!("file write permission is required for the archive destination");
        }
        self.invoke(operation, input).await
    }

    async fn invoke(&self, operation: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        let path = input
            .get("path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow!("path is required"))?;
        let destination = input
            .get("destination")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned);
        let root = self.root.clone();
        let path = path.to_owned();
        let operation = operation.to_owned();
        tokio::task::spawn_blocking(move || match operation.as_str() {
            "list_entries" => {
                ArchivePlugin::resource(&path)?;
                let archive = checked_archive_path(&root, &path, false)?;
                Ok(serde_json::json!({"entries": zip_entries(&archive)?}))
            }
            "create_zip" => create_zip(&root, &path),
            "extract_zip" => {
                let destination =
                    ArchivePlugin::extract_destination(&path, destination.as_deref())?;
                let destination = destination
                    .strip_prefix("file:/")
                    .ok_or_else(|| anyhow!("invalid extraction destination"))?;
                extract_zip(&root, &path, destination)
            }
            _ => bail!("unknown archive operation"),
        })
        .await
        .context("archive worker failed")?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temporary_root(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("homekhelper-archive-{label}-{nonce}"));
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn archive_resource_is_confined_to_managed_files() {
        assert_eq!(
            ArchivePlugin::resource("backups/data.zip").unwrap(),
            "file:/backups/data.zip"
        );
        assert!(ArchivePlugin::resource("../etc/passwd").is_err());
        assert!(ArchivePlugin::resource("/etc/passwd").is_err());
        assert!(ArchivePlugin::resource("photos/./secret.zip").is_err());
    }

    #[test]
    fn archive_acl_preflight_enumerates_nested_resources() {
        let root = temporary_root("acl-preflight");
        fs::create_dir_all(root.join("photos/nested")).unwrap();
        fs::write(root.join("photos/nested/image.txt"), b"image").unwrap();

        let resources = archive_read_resources(&root, "photos").unwrap();
        assert_eq!(
            resources,
            vec![
                "file:/photos",
                "file:/photos/nested",
                "file:/photos/nested/image.txt"
            ]
        );
    }

    #[test]
    fn archive_create_and_extract_round_trip_without_overwrite() {
        let root = temporary_root("roundtrip");
        fs::create_dir(root.join("photos")).unwrap();
        fs::create_dir(root.join("photos/nested")).unwrap();
        fs::write(root.join("photos/nested/image.txt"), b"safe archive data").unwrap();

        let created = create_zip(&root, "photos").unwrap();
        assert_eq!(created["created"], "photos.zip");
        assert_eq!(created["entries"], 2);
        let inspected = zip_entries(&root.join("photos.zip")).unwrap();
        assert_eq!(inspected.len(), 2);

        let extracted = extract_zip(&root, "photos.zip", "restored").unwrap();
        assert_eq!(extracted["extracted_to"], "restored");
        assert_eq!(
            fs::read(root.join("restored/nested/image.txt")).unwrap(),
            b"safe archive data"
        );

        fs::write(root.join("existing"), b"preserve me").unwrap();
        assert!(extract_zip(&root, "photos.zip", "existing").is_err());
        assert_eq!(fs::read(root.join("existing")).unwrap(), b"preserve me");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn extraction_rejects_traversal_and_does_not_publish_partial_output() {
        let root = temporary_root("traversal");
        let archive_path = root.join("malicious.zip");
        let mut writer = ZipWriter::new(File::create(&archive_path).unwrap());
        writer
            .start_file("../escape.txt", SimpleFileOptions::default())
            .unwrap();
        writer.write_all(b"must not escape").unwrap();
        writer.finish().unwrap();

        assert!(extract_zip(&root, "malicious.zip", "output").is_err());
        assert!(!root.parent().unwrap().join("escape.txt").exists());
        assert!(!root.join("output").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn extraction_rejects_zip_symlinks() {
        let root = temporary_root("zip-symlink");
        let archive_path = root.join("symlink.zip");
        let mut writer = ZipWriter::new(File::create(&archive_path).unwrap());
        writer
            .add_symlink("link", "../../outside", SimpleFileOptions::default())
            .unwrap();
        writer.finish().unwrap();

        assert!(extract_zip(&root, "symlink.zip", "output").is_err());
        assert!(!root.join("output").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn archive_creation_refuses_symlink_sources() {
        use std::os::unix::fs::symlink;
        let root = temporary_root("symlink");
        fs::create_dir(root.join("source")).unwrap();
        fs::write(root.join("secret.txt"), b"secret").unwrap();
        symlink(root.join("secret.txt"), root.join("source/link.txt")).unwrap();
        assert!(create_zip(&root, "source").is_err());
        assert!(!root.join("source.zip").exists());
        fs::remove_dir_all(root).unwrap();
    }
}
