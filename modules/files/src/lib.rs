use anyhow::{Result, anyhow};
use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use homekhelper_plugin_api::{
    InvocationAuthorizationRequest, OperationKind, Plugin, PluginMetadata, PluginOperation,
    PluginTier, UiContribution,
};
#[cfg(unix)]
use std::{ffi::CString, os::unix::ffi::OsStrExt};
use std::{
    fs,
    io::{Read, Seek, SeekFrom},
    path::{Component, Path, PathBuf},
    time::UNIX_EPOCH,
};

const MAX_BINARY_TRANSFER_BYTES: usize = 12 * 1024 * 1024;
const MAX_BINARY_CHUNK_BYTES: usize = 1024 * 1024;

/// Move a managed path without replacing an entry that appeared after the caller's preflight.
fn rename_no_replace(source: &Path, destination: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let source = CString::new(source.as_os_str().as_bytes())
            .map_err(|_| anyhow!("source path contains a NUL byte"))?;
        let destination = CString::new(destination.as_os_str().as_bytes())
            .map_err(|_| anyhow!("destination path contains a NUL byte"))?;
        #[cfg(target_os = "linux")]
        let result = {
            // SAFETY: both C strings are NUL-terminated and live across the syscall. The kernel
            // atomically refuses replacement, including a target created after our preflight.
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
            // SAFETY: both C strings are NUL-terminated and live across the call. RENAME_EXCL
            // gives the same no-replace guarantee on APFS.
            unsafe { libc::renamex_np(source.as_ptr(), destination.as_ptr(), libc::RENAME_EXCL) }
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let result = {
            let _ = (source, destination);
            anyhow::bail!("atomic managed-file rename is unsupported on this platform")
        };
        if result != 0 {
            return Err(anyhow!(
                "rename managed entry without replacement failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        // On the only supported non-Unix target, std uses the platform rename primitive, which
        // fails rather than replacing an existing destination.
        fs::rename(source, destination).map_err(Into::into)
    }
}

pub struct FilesPlugin {
    root: PathBuf,
}
impl FilesPlugin {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }
    fn path(&self, value: &str, allow_missing: bool) -> Result<PathBuf> {
        let relative = Path::new(value);
        if value.contains('\\')
            || value.chars().any(char::is_control)
            || (!value.is_empty()
                && value
                    .split('/')
                    .any(|part| part.is_empty() || matches!(part, "." | "..")))
            || relative.is_absolute()
            || relative.components().any(|c| {
                matches!(
                    c,
                    Component::CurDir
                        | Component::ParentDir
                        | Component::RootDir
                        | Component::Prefix(_)
                )
            })
        {
            return Err(anyhow!("path is ambiguous or escapes managed data root"));
        }
        fs::create_dir_all(&self.root)?;
        let root = fs::canonicalize(&self.root)?;
        let components = relative
            .components()
            .filter_map(|component| match component {
                Component::Normal(part) => Some(part),
                _ => None,
            })
            .collect::<Vec<_>>();
        let mut current = root;
        for (index, component) in components.iter().enumerate() {
            current.push(component);
            let is_leaf = index + 1 == components.len();
            let metadata = match fs::symlink_metadata(&current) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound && allow_missing => {
                    if is_leaf {
                        return Ok(current);
                    }
                    match fs::create_dir(&current) {
                        Ok(()) => fs::symlink_metadata(&current)?,
                        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                            fs::symlink_metadata(&current)?
                        }
                        Err(error) => return Err(error.into()),
                    }
                }
                Err(error) => return Err(error.into()),
            };
            if metadata.file_type().is_symlink() {
                return Err(anyhow!("symbolic links are not valid managed file paths"));
            }
            if !is_leaf && !metadata.is_dir() {
                return Err(anyhow!("managed file path parent is not a directory"));
            }
        }
        Ok(current)
    }

    fn resource_path(value: &str) -> Result<String> {
        let relative = Path::new(value);
        if value.contains('\\')
            || value.chars().any(char::is_control)
            || (!value.is_empty()
                && value
                    .split('/')
                    .any(|part| part.is_empty() || matches!(part, "." | "..")))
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
            return Err(anyhow!("path escapes managed data root"));
        }
        let parts: Vec<_> = relative
            .components()
            .filter_map(|component| match component {
                Component::Normal(part) => part.to_str(),
                _ => None,
            })
            .collect();
        Ok(if parts.is_empty() {
            "file:/".into()
        } else {
            format!("file:/{}", parts.join("/"))
        })
    }
}
#[async_trait]
impl Plugin for FilesPlugin {
    fn metadata(&self) -> PluginMetadata {
        PluginMetadata {
            id: "files.core".into(),
            name: "Files".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            plugin_api_version: homekhelper_plugin_api::PLUGIN_API_VERSION,
            tier: PluginTier::CompileTime,
            platforms: vec!["linux".into(), "macos".into(), "windows".into()],
        }
    }
    fn ui(&self) -> Vec<UiContribution> {
        vec![UiContribution::Page {
            route: "/files".into(),
            title: "Files".into(),
            icon: "folder".into(),
        }]
    }
    fn operations(&self) -> Vec<PluginOperation> {
        vec![
            PluginOperation {
                id: "list".into(),
                title: "List directory".into(),
                description: "List a directory inside the managed data root.".into(),
                kind: OperationKind::Query,
                capability: "files.read".into(),
                input_example: serde_json::json!({"path":""}),
            },
            PluginOperation {
                id: "read_text".into(),
                title: "Read text".into(),
                description: "Read a UTF-8 text file.".into(),
                kind: OperationKind::Query,
                capability: "files.read".into(),
                input_example: serde_json::json!({"path":"notes/hello.txt"}),
            },
            PluginOperation {
                id: "read_binary".into(),
                title: "Download file".into(),
                description: "Read a bounded binary file for a browser download.".into(),
                kind: OperationKind::Query,
                capability: "files.read".into(),
                input_example: serde_json::json!({"path":"photos/image.jpg"}),
            },
            PluginOperation {
                id: "read_chunk".into(),
                title: "Read file chunk".into(),
                description: "Read a bounded chunk for large browser downloads.".into(),
                kind: OperationKind::Query,
                capability: "files.read".into(),
                input_example: serde_json::json!({"path":"photos/archive.zip","offset":0,"limit":1048576}),
            },
            PluginOperation {
                id: "write_text".into(),
                title: "Write text".into(),
                description: "Write a UTF-8 text file.".into(),
                kind: OperationKind::Command,
                capability: "files.write".into(),
                input_example: serde_json::json!({"path":"notes/hello.txt","content":"Hello from HomeKhelper!"}),
            },
            PluginOperation {
                id: "write_binary".into(),
                title: "Upload file".into(),
                description: "Write a bounded base64-encoded binary file.".into(),
                kind: OperationKind::Command,
                capability: "files.write".into(),
                input_example: serde_json::json!({"path":"uploads/photo.jpg","base64":"..."}),
            },
            PluginOperation {
                id: "mkdir".into(),
                title: "Create directory".into(),
                description: "Create a directory.".into(),
                kind: OperationKind::Command,
                capability: "files.write".into(),
                input_example: serde_json::json!({"path":"documents"}),
            },
            PluginOperation {
                id: "rename".into(),
                title: "Rename or move".into(),
                description: "Rename or move a managed file or directory without overwriting an existing destination.".into(),
                kind: OperationKind::Command,
                capability: "files.write".into(),
                input_example: serde_json::json!({"path":"notes/hello.txt","destination":"notes/welcome.txt"}),
            },
            PluginOperation {
                id: "remove".into(),
                title: "Remove".into(),
                description: "Remove a file or empty directory.".into(),
                kind: OperationKind::Command,
                capability: "files.write".into(),
                input_example: serde_json::json!({"path":"notes/hello.txt"}),
            },
        ]
    }
    fn operation_resource(&self, operation: &str, input: &serde_json::Value) -> Result<String> {
        if !self
            .operations()
            .iter()
            .any(|candidate| candidate.id == operation)
        {
            return Err(anyhow!("unknown operation {operation}"));
        }
        Self::resource_path(
            input
                .get("path")
                .and_then(|value| value.as_str())
                .unwrap_or(""),
        )
    }
    async fn authorization_requirements(
        &self,
        operation: &str,
        input: &serde_json::Value,
    ) -> Result<Vec<InvocationAuthorizationRequest>> {
        if operation != "rename" {
            return Ok(Vec::new());
        }
        let destination = input
            .get("destination")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow!("destination required"))?;
        Ok(vec![InvocationAuthorizationRequest {
            resource: Self::resource_path(destination)?,
            action: "files.write".into(),
        }])
    }
    async fn invoke(&self, op: &str, input: serde_json::Value) -> Result<serde_json::Value> {
        let rel = input.get("path").and_then(|x| x.as_str()).unwrap_or("");
        match op {
            "list" => {
                let p = self.path(rel, false)?;
                let mut out = Vec::new();
                for e in fs::read_dir(p)? {
                    let e = e?;
                    // DirectoryEntry::metadata follows symlinks. Listing should never disclose
                    // metadata from outside the managed root through an alias, even though later
                    // file operations independently reject symlink traversal.
                    let m = fs::symlink_metadata(e.path())?;
                    if m.file_type().is_symlink() || !(m.is_dir() || m.is_file()) {
                        continue;
                    }
                    let modified_unix = m
                        .modified()
                        .ok()
                        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                        .map_or(0, |duration| duration.as_secs());
                    out.push(serde_json::json!({
                        "name": e.file_name().to_string_lossy(),
                        "directory": m.is_dir(),
                        "bytes": m.len(),
                        "modified_unix": modified_unix,
                        "readonly": m.permissions().readonly(),
                    }));
                }
                Ok(serde_json::Value::Array(out))
            }
            "read_text" => {
                Ok(serde_json::json!({"content":fs::read_to_string(self.path(rel,false)?)?}))
            }
            "read_binary" => {
                let bytes = fs::read(self.path(rel, false)?)?;
                if bytes.len() > MAX_BINARY_TRANSFER_BYTES {
                    return Err(anyhow!("file exceeds the 12 MiB browser transfer limit"));
                }
                Ok(serde_json::json!({"base64": STANDARD.encode(bytes)}))
            }
            "read_chunk" => {
                let path = self.path(rel, false)?;
                let offset = input
                    .get("offset")
                    .and_then(serde_json::Value::as_u64)
                    .ok_or_else(|| anyhow!("read offset is required"))?;
                let limit = input
                    .get("limit")
                    .and_then(serde_json::Value::as_u64)
                    .and_then(|limit| usize::try_from(limit).ok())
                    .filter(|limit| (1..=MAX_BINARY_CHUNK_BYTES).contains(limit))
                    .ok_or_else(|| anyhow!("chunk limit must be between 1 byte and 1 MiB"))?;
                let mut file = fs::File::open(path)?;
                let size = file.metadata()?.len();
                if offset > size {
                    return Err(anyhow!("read offset is beyond end of file"));
                }
                file.seek(SeekFrom::Start(offset))?;
                let available = usize::try_from((size - offset).min(limit as u64))?;
                let mut bytes = vec![0; available];
                let count = file.read(&mut bytes)?;
                bytes.truncate(count);
                Ok(serde_json::json!({
                    "base64": STANDARD.encode(bytes),
                    "size": size,
                    "next_offset": offset + count as u64
                }))
            }
            "write_text" => {
                let p = self.path(rel, true)?;
                let content = input
                    .get("content")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| anyhow!("content required"))?;
                fs::write(&p, content)?;
                Ok(serde_json::json!({"written":rel,"bytes":content.len()}))
            }
            "write_binary" => {
                let encoded = input
                    .get("base64")
                    .and_then(|value| value.as_str())
                    .ok_or_else(|| anyhow!("base64 required"))?;
                let bytes = STANDARD
                    .decode(encoded)
                    .map_err(|_| anyhow!("invalid base64 upload"))?;
                if bytes.len() > MAX_BINARY_TRANSFER_BYTES {
                    return Err(anyhow!("upload exceeds the 12 MiB browser transfer limit"));
                }
                let path = self.path(rel, true)?;
                fs::write(path, &bytes)?;
                Ok(serde_json::json!({"written":rel,"bytes":bytes.len()}))
            }
            "mkdir" => {
                fs::create_dir_all(self.path(rel, true)?)?;
                Ok(serde_json::json!({"created":rel}))
            }
            "rename" => {
                let destination = input
                    .get("destination")
                    .and_then(|value| value.as_str())
                    .ok_or_else(|| anyhow!("destination required"))?;
                let source = self.path(rel, false)?;
                let target = self.path(destination, true)?;
                if target.exists() {
                    return Err(anyhow!("destination already exists"));
                }
                rename_no_replace(&source, &target)?;
                Ok(serde_json::json!({"renamed":rel,"destination":destination}))
            }
            "remove" => {
                let p = self.path(rel, false)?;
                if p.is_dir() {
                    fs::remove_dir(p)?
                } else {
                    fs::remove_file(p)?
                };
                Ok(serde_json::json!({"removed":rel}))
            }
            _ => Err(anyhow!("unknown operation {op}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    static TEMP_SEQUENCE: AtomicUsize = AtomicUsize::new(0);

    fn plugin() -> (FilesPlugin, PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-files-{}-{}-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed),
        ));
        (FilesPlugin::new(&root), root)
    }

    #[tokio::test]
    async fn rejects_path_traversal_and_absolute_paths() {
        let (plugin, root) = plugin();
        for path in ["../escape", "/etc/passwd", "nested/../../escape"] {
            assert!(
                plugin
                    .invoke("write_text", serde_json::json!({"path":path,"content":"x"}))
                    .await
                    .is_err()
            );
        }
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn write_read_and_remove_stay_under_the_managed_root() {
        let (plugin, root) = plugin();
        plugin
            .invoke(
                "write_text",
                serde_json::json!({"path":"notes/hello.txt","content":"hello"}),
            )
            .await
            .unwrap();
        assert_eq!(
            plugin
                .invoke("read_text", serde_json::json!({"path":"notes/hello.txt"}))
                .await
                .unwrap()["content"],
            "hello"
        );
        plugin
            .invoke("remove", serde_json::json!({"path":"notes/hello.txt"}))
            .await
            .unwrap();
        assert!(!root.join("notes/hello.txt").exists());
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn binary_transfer_is_bounded_and_stays_under_managed_root() {
        let (plugin, root) = plugin();
        plugin
            .invoke(
                "write_binary",
                serde_json::json!({"path":"uploads/data.bin", "base64":"AAEC/w=="}),
            )
            .await
            .unwrap();
        assert_eq!(
            plugin
                .invoke(
                    "read_binary",
                    serde_json::json!({"path":"uploads/data.bin"})
                )
                .await
                .unwrap()["base64"],
            "AAEC/w=="
        );
        let chunk = plugin
            .invoke(
                "read_chunk",
                serde_json::json!({"path":"uploads/data.bin","offset":2,"limit":2}),
            )
            .await
            .unwrap();
        assert_eq!(chunk["base64"], "Av8=");
        assert_eq!(chunk["size"], 4);
        assert_eq!(chunk["next_offset"], 4);
        assert!(
            plugin
                .invoke(
                    "read_chunk",
                    serde_json::json!({"path":"uploads/data.bin","offset":5,"limit":2}),
                )
                .await
                .is_err()
        );
        assert!(
            plugin
                .invoke(
                    "write_binary",
                    serde_json::json!({"path":"../outside.bin", "base64":"AA=="}),
                )
                .await
                .is_err()
        );
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn rejects_unknown_operations_and_missing_content() {
        let (plugin, root) = plugin();
        assert!(
            plugin
                .invoke("unknown", serde_json::json!({}))
                .await
                .is_err()
        );
        assert!(
            plugin
                .invoke("write_text", serde_json::json!({"path":"a"}))
                .await
                .is_err()
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn authorization_resource_cannot_escape_the_managed_root() {
        assert_eq!(FilesPlugin::resource_path("").unwrap(), "file:/");
        assert!(FilesPlugin::resource_path("notes/./hello.txt").is_err());
        assert!(FilesPlugin::resource_path("notes//hello.txt").is_err());
        assert!(FilesPlugin::resource_path("../outside").is_err());
        assert!(FilesPlugin::resource_path("/etc/passwd").is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn managed_paths_refuse_internal_symlink_aliases() {
        use std::os::unix::fs::symlink;
        let (plugin, root) = plugin();
        fs::create_dir_all(root.join("private")).unwrap();
        fs::write(root.join("private/secret.txt"), b"secret").unwrap();
        symlink(root.join("private"), root.join("shortcut")).unwrap();

        assert!(
            plugin
                .invoke(
                    "read_text",
                    serde_json::json!({"path":"shortcut/secret.txt"})
                )
                .await
                .is_err()
        );
        assert!(
            plugin
                .invoke(
                    "write_text",
                    serde_json::json!({"path":"shortcut/other.txt","content":"x"})
                )
                .await
                .is_err()
        );
        let _ = fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn directory_listing_does_not_follow_symlinks_or_list_special_files() {
        use std::os::unix::fs::symlink;

        let (plugin, root) = plugin();
        let external = root.with_extension("outside");
        fs::create_dir_all(&root).unwrap();
        fs::write(&external, vec![b'x'; 4096]).unwrap();
        symlink(&external, root.join("outside-link")).unwrap();
        fs::write(root.join("visible.txt"), b"visible").unwrap();

        #[cfg(target_os = "linux")]
        {
            use std::os::unix::{ffi::OsStrExt, fs::FileTypeExt};
            let fifo = root.join("outside-fifo");
            let fifo_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
            // SAFETY: `fifo_path` is a valid NUL-terminated path and mkfifo does not retain it.
            assert_eq!(unsafe { libc::mkfifo(fifo_path.as_ptr(), 0o600) }, 0);
            assert!(fs::symlink_metadata(&fifo).unwrap().file_type().is_fifo());
        }

        let entries = plugin
            .invoke("list", serde_json::json!({"path":""}))
            .await
            .unwrap();
        let entries = entries.as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["name"], "visible.txt");
        assert_eq!(entries[0]["bytes"], 7);

        fs::remove_file(external).unwrap();
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn rename_stays_managed_and_never_overwrites_an_existing_file() {
        let (plugin, root) = plugin();
        plugin
            .invoke(
                "write_text",
                serde_json::json!({"path":"notes/first.txt","content":"first"}),
            )
            .await
            .unwrap();
        plugin
            .invoke(
                "rename",
                serde_json::json!({"path":"notes/first.txt","destination":"notes/second.txt"}),
            )
            .await
            .unwrap();
        assert_eq!(
            plugin
                .invoke("read_text", serde_json::json!({"path":"notes/second.txt"}))
                .await
                .unwrap()["content"],
            "first"
        );
        plugin
            .invoke(
                "write_text",
                serde_json::json!({"path":"notes/existing.txt","content":"existing"}),
            )
            .await
            .unwrap();
        assert!(plugin
            .invoke(
                "rename",
                serde_json::json!({"path":"notes/second.txt","destination":"notes/existing.txt"}),
            )
            .await
            .is_err());
        assert!(
            rename_no_replace(
                &root.join("notes/second.txt"),
                &root.join("notes/existing.txt")
            )
            .is_err()
        );
        assert_eq!(fs::read(root.join("notes/second.txt")).unwrap(), b"first");
        assert_eq!(
            fs::read(root.join("notes/existing.txt")).unwrap(),
            b"existing"
        );
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn rename_requires_write_authority_for_its_destination() {
        let (plugin, root) = plugin();
        fs::create_dir_all(root.join("private")).unwrap();
        fs::write(root.join("private/existing.txt"), b"existing destination").unwrap();

        for destination in ["private/new.txt", "private/existing.txt"] {
            let requirements = plugin
                .authorization_requirements(
                    "rename",
                    &serde_json::json!({"path":"public/report.txt","destination":destination}),
                )
                .await
                .unwrap();

            assert_eq!(requirements.len(), 1);
            assert_eq!(requirements[0].resource, format!("file:/{destination}"));
            assert_eq!(requirements[0].action, "files.write");
        }
        assert!(
            plugin
                .authorization_requirements(
                    "rename",
                    &serde_json::json!({"path":"public/report.txt"})
                )
                .await
                .is_err()
        );
        assert!(plugin
            .authorization_requirements(
                "rename",
                &serde_json::json!({"path":"public/report.txt","destination":"../private/report.txt"}),
            )
            .await
            .is_err());

        let _ = fs::remove_dir_all(root);
    }
}
