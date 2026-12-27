use super::*;
use axum::extract::{Path as AxumPath, Query};
use axum::http::header;
use homekhelper_auth::Subject;
use homekhelper_core::{AclEffect, AclRule, AclSubject, PolicyRequest};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

const QUOTA_NAMESPACE: &str = "storage.quotas";
const MAX_SHARED_TEXT_BYTES: usize = 1024 * 1024;
const MAX_SHARED_CHUNK_BYTES: usize = 1024 * 1024;
const MAX_SHARED_BINARY_BYTES: usize = 12 * 1024 * 1024;
const MAX_SHARED_DOWNLOAD_BYTES: u64 = 32 * 1024 * 1024;
const MAX_DIR_SIZE_ENTRIES: usize = 20_000;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum QuotaSubject {
    User(String),
    Group(String),
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct StorageQuota {
    pub id: String,
    pub subject: QuotaSubject,
    pub path: String,
    pub quota_bytes: u64,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpsertQuotaRequest {
    pub id: Option<String>,
    pub subject_kind: String,
    pub subject_value: String,
    pub path: String,
    pub quota_bytes: u64,
}

#[derive(Debug, Serialize)]
pub(crate) struct SharedFolderEntry {
    pub path: String,
    pub name: String,
    pub read_only: bool,
    pub quota_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
}

#[derive(Debug, Serialize)]
pub(crate) struct FileSpacesResponse {
    pub is_admin: bool,
    pub devices: Vec<serde_json::Value>,
    pub filesystems: Vec<serde_json::Value>,
    pub folders: Vec<SharedFolderEntry>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SharedPathRequest {
    pub path: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SharedWriteTextRequest {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Serialize)]
pub(crate) struct SharedFileEntry {
    pub name: String,
    pub path: String,
    pub directory: bool,
    pub bytes: u64,
    pub modified_unix: u64,
    pub folder_color: Option<String>,
    pub folder_icon: Option<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SharedReadChunkRequest {
    pub path: String,
    pub offset: u64,
    pub limit: usize,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SharedWriteBinaryRequest {
    pub path: String,
    pub base64: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SharedFolderAppearanceRequest {
    pub path: String,
    #[serde(default)]
    pub color: String,
    #[serde(default)]
    pub icon: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SharedRenameRequest {
    pub path: String,
    #[serde(alias = "new_path")]
    pub destination: String,
}

fn normalize_host_path(raw: &str) -> Result<String, ApiErrorResponse> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') || trimmed.contains('\\') {
        return Err(ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "invalid host path",
        ));
    }
    let path = Path::new(trimmed);
    if !path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::CurDir | Component::Prefix(_)
            )
        })
    {
        return Err(ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "path must be a normalized absolute path",
        ));
    }
    let normalized = if trimmed.len() > 1 {
        trimmed.trim_end_matches('/').to_string()
    } else {
        "/".to_string()
    };
    if is_kernel_pseudo_path(&normalized) {
        return Err(ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "kernel pseudo-filesystems are unavailable",
        ));
    }
    Ok(normalized)
}

fn is_kernel_pseudo_path(path: &str) -> bool {
    matches!(path, "/proc" | "/sys" | "/dev" | "/run")
        || path.starts_with("/proc/")
        || path.starts_with("/sys/")
        || path.starts_with("/dev/")
        || path.starts_with("/run/")
}

fn is_pseudo_fs_type(fstype: &str) -> bool {
    matches!(
        fstype,
        "proc"
            | "sysfs"
            | "devtmpfs"
            | "devpts"
            | "tmpfs"
            | "cgroup"
            | "cgroup2"
            | "pstore"
            | "bpf"
            | "tracefs"
            | "debugfs"
            | "securityfs"
            | "configfs"
            | "fusectl"
            | "mqueue"
            | "hugetlbfs"
            | "efivarfs"
            | "autofs"
            | "ramfs"
            | "rpc_pipefs"
            | "nsfs"
            | "overlay"
    )
}

fn load_quotas(state: &ApiState) -> Vec<StorageQuota> {
    state
        .core
        .state
        .list(QUOTA_NAMESPACE)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(_, raw)| serde_json::from_str::<StorageQuota>(&raw).ok())
        .collect()
}

fn effective_quota_for_path(quotas: &[StorageQuota], subject: &Subject, path: &str) -> Option<u64> {
    let user_quota = quotas
        .iter()
        .filter(|q| q.path == path)
        .find_map(|q| match &q.subject {
            QuotaSubject::User(u) if u == &subject.username => Some(q.quota_bytes),
            _ => None,
        });
    if user_quota.is_some() {
        return user_quota;
    }
    quotas
        .iter()
        .filter(|q| q.path == path)
        .filter_map(|q| match &q.subject {
            QuotaSubject::Group(g) if subject.groups.contains(g) => Some(q.quota_bytes),
            _ => None,
        })
        .max()
}

fn bounded_dir_usage(path: &Path) -> u64 {
    let mut total: u64 = 0;
    let mut stack = vec![path.to_path_buf()];
    let mut visited = 0usize;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > MAX_DIR_SIZE_ENTRIES {
                return total;
            }
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

fn rule_applies_to_subject(rule: &AclRule, subject: &Subject) -> bool {
    match &rule.subject {
        AclSubject::Everyone => true,
        AclSubject::User(u) => u == &subject.username,
        AclSubject::Group(g) => subject.groups.contains(g),
        AclSubject::Role(r) => subject.roles.contains(r),
        _ => false,
    }
}

fn extract_file_acl_path(resource: &str) -> Option<String> {
    let raw = resource.strip_prefix("file:")?;
    let stripped = raw.strip_suffix("/*").unwrap_or(raw);
    if !stripped.starts_with('/') || stripped.contains('*') {
        return None;
    }
    normalize_host_path(stripped).ok()
}

pub(crate) async fn list_storage_quotas(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = authorize(&state, &headers, "policy", "policy.manage").await {
        return err.into_response();
    }
    let mut quotas = load_quotas(&state);
    quotas.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.id.cmp(&b.id)));
    Json(quotas).into_response()
}

pub(crate) async fn upsert_storage_quota(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<UpsertQuotaRequest>,
) -> Response {
    if let Err(err) = authorize_mutating(&state, &headers, "policy", "policy.manage").await {
        return err.into_response();
    }
    if req.quota_bytes == 0 {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "quota_bytes must be greater than zero",
        )
        .into_response();
    }
    let path = match normalize_host_path(&req.path) {
        Ok(p) => p,
        Err(err) => return err.into_response(),
    };
    let subject_val = req.subject_value.trim().to_string();
    if subject_val.is_empty() {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "subject_value is required")
            .into_response();
    }
    let subject = match req.subject_kind.as_str() {
        "user" => QuotaSubject::User(subject_val),
        "group" => QuotaSubject::Group(subject_val),
        _ => {
            return ApiErrorResponse::new(
                StatusCode::BAD_REQUEST,
                "subject_kind must be user or group",
            )
            .into_response();
        }
    };
    let id = req
        .id
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| format!("quota-{}", uuid::Uuid::new_v4()));
    let quota = StorageQuota {
        id: id.clone(),
        subject,
        path,
        quota_bytes: req.quota_bytes,
    };
    let Ok(serialized) = serde_json::to_string(&quota) else {
        return ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to serialize quota",
        )
        .into_response();
    };
    if state
        .core
        .state
        .put(QUOTA_NAMESPACE, &id, &serialized)
        .is_err()
    {
        return ApiErrorResponse::new(StatusCode::INTERNAL_SERVER_ERROR, "failed to store quota")
            .into_response();
    }
    Json(quota).into_response()
}

pub(crate) async fn delete_storage_quota(
    State(state): State<ApiState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(err) = authorize_mutating(&state, &headers, "policy", "policy.manage").await {
        return err.into_response();
    }
    if state.core.state.delete(QUOTA_NAMESPACE, &id).is_err() {
        return ApiErrorResponse::new(StatusCode::INTERNAL_SERVER_ERROR, "failed to delete quota")
            .into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}

pub(crate) async fn file_spaces(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let subject = match authorize(&state, &headers, "plugins.ui", "plugin.view").await {
        Ok(subject) => subject,
        Err(err) => return err.into_response(),
    };
    let is_admin = subject.roles.contains("administrator");
    let context = trusted_policy_context(&headers);

    let (all_devices, all_filesystems) = match state.core.plugins.get("storage.core") {
        Some(plugin) => {
            let devs = plugin
                .invoke("list", serde_json::json!({}))
                .await
                .ok()
                .and_then(|v| v.as_array().cloned())
                .unwrap_or_default();
            let fss = plugin
                .invoke("list_filesystems", serde_json::json!({}))
                .await
                .ok()
                .and_then(|v| v.as_array().cloned())
                .unwrap_or_default();
            (devs, fss)
        }
        None => (Vec::new(), Vec::new()),
    };

    let real_filesystems: Vec<serde_json::Value> = all_filesystems
        .into_iter()
        .filter(|fs| {
            let mp = fs
                .get("mount_path")
                .or_else(|| fs.get("mountpoint"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let fstype = fs
                .get("filesystem_type")
                .or_else(|| fs.get("filesystem"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            !mp.is_empty() && !is_kernel_pseudo_path(mp) && !is_pseudo_fs_type(fstype)
        })
        .collect();

    if is_admin {
        return Json(FileSpacesResponse {
            is_admin: true,
            devices: all_devices,
            filesystems: real_filesystems,
            folders: Vec::new(),
        })
        .into_response();
    }

    let rules = state.core.policy.rules().unwrap_or_default();
    let mut candidate_paths = BTreeSet::new();
    for rule in &rules {
        if rule.effect != AclEffect::Allow || !rule_applies_to_subject(rule, &subject) {
            continue;
        }
        if rule.action != "*" && rule.action != "files.read" && rule.action != "files.write" {
            continue;
        }
        if let Some(path) = extract_file_acl_path(&rule.resource) {
            candidate_paths.insert(path);
        }
    }

    let quotas = load_quotas(&state);
    let mut fs_by_mount: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    for fs in real_filesystems {
        if let Some(mp) = fs
            .get("mount_path")
            .or_else(|| fs.get("mountpoint"))
            .and_then(serde_json::Value::as_str)
        {
            fs_by_mount.insert(mp.to_string(), fs);
        }
    }

    let mut visible_filesystems = Vec::new();
    let mut visible_device_ids = BTreeSet::new();
    let mut visible_folders = Vec::new();

    for path in candidate_paths {
        let can_read = state
            .core
            .policy
            .evaluate(
                &subject,
                &PolicyRequest {
                    resource: format!("file:{path}"),
                    action: "files.read".into(),
                    context: context.clone(),
                },
            )
            .await
            .allowed;
        if !can_read {
            continue;
        }
        let can_write = state
            .core
            .policy
            .evaluate(
                &subject,
                &PolicyRequest {
                    resource: format!("file:{path}"),
                    action: "files.write".into(),
                    context: context.clone(),
                },
            )
            .await
            .allowed;

        let quota = effective_quota_for_path(&quotas, &subject, &path);

        if let Some(mut fs) = fs_by_mount.get(&path).cloned() {
            if let Some(obj) = fs.as_object_mut() {
                obj.insert("acl_read_only".into(), serde_json::json!(!can_write));
                if let Some(quota_bytes) = quota {
                    let current_used = obj
                        .get("used_bytes")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(0);
                    let used = current_used.min(quota_bytes);
                    let free = quota_bytes.saturating_sub(used);
                    obj.insert("quota_bytes".into(), serde_json::json!(quota_bytes));
                    obj.insert("total_bytes".into(), serde_json::json!(quota_bytes));
                    obj.insert("used_bytes".into(), serde_json::json!(used));
                    obj.insert("free_bytes".into(), serde_json::json!(free));
                }
                if let Some(src) = obj.get("source").and_then(serde_json::Value::as_str) {
                    for dev in &all_devices {
                        if let Some(dev_id) = dev.get("id").and_then(serde_json::Value::as_str)
                            && !dev_id.is_empty()
                            && src.contains(dev_id)
                        {
                            visible_device_ids.insert(dev_id.to_string());
                        }
                    }
                }
            }
            visible_filesystems.push(fs);
        } else {
            let name = Path::new(&path)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .filter(|n| !n.is_empty())
                .unwrap_or_else(|| path.clone());
            let (total_bytes, used_bytes, free_bytes) = if let Some(quota_bytes) = quota {
                let raw_used = bounded_dir_usage(Path::new(&path));
                let used = raw_used.min(quota_bytes);
                let free = quota_bytes.saturating_sub(used);
                (Some(quota_bytes), Some(used), Some(free))
            } else {
                (None, None, None)
            };
            visible_folders.push(SharedFolderEntry {
                path,
                name,
                read_only: !can_write,
                quota_bytes: quota,
                total_bytes,
                used_bytes,
                free_bytes,
            });
        }
    }

    let visible_devices = all_devices
        .into_iter()
        .filter(|dev| {
            dev.get("id")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|id| visible_device_ids.contains(id))
        })
        .collect();

    Json(FileSpacesResponse {
        is_admin: false,
        devices: visible_devices,
        filesystems: visible_filesystems,
        folders: visible_folders,
    })
    .into_response()
}

async fn authorize_file_path(
    state: &ApiState,
    headers: &HeaderMap,
    raw_path: &str,
    action: &str,
    mutating: bool,
) -> Result<(Subject, String), Response> {
    let norm = normalize_host_path(raw_path).map_err(|e| e.into_response())?;
    let resource = format!("file:{norm}");
    let subject = if mutating {
        authorize_mutating(state, headers, &resource, action).await
    } else {
        authorize(state, headers, &resource, action).await
    }
    .map_err(|e| e.into_response())?;
    Ok((subject, norm))
}

fn ensure_not_symlink_escape(path: &Path) -> Result<(), ApiErrorResponse> {
    let mut cur = PathBuf::from("/");
    for comp in path.components() {
        if let Component::Normal(part) = comp {
            cur.push(part);
            if let Ok(meta) = std::fs::symlink_metadata(&cur)
                && meta.file_type().is_symlink()
            {
                return Err(ApiErrorResponse::new(
                    StatusCode::FORBIDDEN,
                    "symbolic links cannot be traversed",
                ));
            }
        }
    }
    Ok(())
}

fn read_folder_appearance(dir: &Path) -> (Option<String>, Option<String>) {
    let sidecar = dir.join(".homekhelper-folder.json");
    if let Ok(raw) = std::fs::read_to_string(&sidecar)
        && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&raw)
    {
        let color = parsed
            .get("color")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let icon = parsed
            .get("icon")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        return (color, icon);
    }
    (None, None)
}

fn kde_folder_icon_for_color(color: &str, icon_name: &str) -> String {
    if !icon_name.is_empty() && icon_name != "folder" {
        return format!("folder-{icon_name}");
    }
    match color.to_ascii_lowercase().as_str() {
        "#3b82f6" => "folder-blue".into(),
        "#10b981" => "folder-green".into(),
        "#f59e0b" => "folder-yellow".into(),
        "#ef4444" | "#f43f5e" => "folder-red".into(),
        "#7c6bff" | "#8b5cf6" => "folder-violet".into(),
        "#06b6d4" => "folder-cyan".into(),
        _ => "folder".into(),
    }
}

fn write_folder_appearance(dir: &Path, color: &str, icon_name: &str) -> std::io::Result<()> {
    let sidecar = dir.join(".homekhelper-folder.json");
    let kde_file = dir.join(".directory");
    let win_file = dir.join("desktop.ini");
    if color.is_empty() && icon_name.is_empty() {
        let _ = std::fs::remove_file(&sidecar);
        let _ = std::fs::remove_file(&kde_file);
        let _ = std::fs::remove_file(&win_file);
        return Ok(());
    }
    let json_payload = serde_json::json!({ "color": color, "icon": icon_name });
    std::fs::write(
        &sidecar,
        serde_json::to_string_pretty(&json_payload).unwrap_or_default(),
    )?;
    let kde_icon = kde_folder_icon_for_color(color, icon_name);
    let kde_content = format!(
        "[Desktop Entry]\nIcon={kde_icon}\nX-HomeKhelper-Color={color}\nX-HomeKhelper-Icon={icon_name}\n"
    );
    std::fs::write(&kde_file, kde_content)?;
    let win_content = format!(
        "[.ShellClassInfo]\nIconResource=%SystemRoot%\\System32\\shell32.dll,4\nInfoTip=HomeKhelper customized folder\n[HomeKhelper]\nColor={color}\nIcon={icon_name}\n"
    );
    std::fs::write(&win_file, win_content)?;
    Ok(())
}

pub(crate) async fn shared_files_list(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<SharedPathRequest>,
) -> Response {
    let (_subject, norm) =
        match authorize_file_path(&state, &headers, &req.path, "files.read", false).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let path = Path::new(&norm);
    if let Err(err) = ensure_not_symlink_escape(path) {
        return err.into_response();
    }
    let Ok(read_dir) = std::fs::read_dir(path) else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "directory is unavailable")
            .into_response();
    };
    let mut entries = Vec::new();
    for entry in read_dir.flatten() {
        let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        let entry_path = if norm == "/" {
            format!("/{name}")
        } else {
            format!("{norm}/{name}")
        };
        let (folder_color, folder_icon) = if meta.is_dir() {
            read_folder_appearance(&entry.path())
        } else {
            (None, None)
        };
        let modified_unix = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        entries.push(SharedFileEntry {
            name,
            path: entry_path,
            directory: meta.is_dir(),
            bytes: if meta.is_dir() { 0 } else { meta.len() },
            modified_unix,
            folder_color,
            folder_icon,
        });
    }
    entries.sort_by(|a, b| {
        b.directory
            .cmp(&a.directory)
            .then_with(|| a.name.cmp(&b.name))
    });
    Json(entries).into_response()
}

pub(crate) async fn shared_files_read_text(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<SharedPathRequest>,
) -> Response {
    let (_subject, norm) =
        match authorize_file_path(&state, &headers, &req.path, "files.read", false).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let path = Path::new(&norm);
    if let Err(err) = ensure_not_symlink_escape(path) {
        return err.into_response();
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "file not found").into_response();
    };
    if !meta.is_file() || meta.len() as usize > MAX_SHARED_TEXT_BYTES {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "file is missing or exceeds the 1 MiB text preview limit",
        )
        .into_response();
    }
    match std::fs::read_to_string(path) {
        Ok(content) => {
            Json(serde_json::json!({ "path": norm, "content": content })).into_response()
        }
        Err(_) => ApiErrorResponse::new(StatusCode::BAD_REQUEST, "file is not valid UTF-8 text")
            .into_response(),
    }
}

pub(crate) async fn shared_files_write_text(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<SharedWriteTextRequest>,
) -> Response {
    let (subject, norm) =
        match authorize_file_path(&state, &headers, &req.path, "files.write", true).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    if req.content.len() > MAX_SHARED_TEXT_BYTES {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "content exceeds 1 MiB limit")
            .into_response();
    }
    let path = Path::new(&norm);
    if let Some(parent) = path.parent()
        && let Err(err) = ensure_not_symlink_escape(parent)
    {
        return err.into_response();
    }
    let quotas = load_quotas(&state);
    for ancestor in path.ancestors() {
        let anc_str = ancestor.to_string_lossy();
        if let Some(quota_bytes) = effective_quota_for_path(&quotas, &subject, &anc_str) {
            let used = bounded_dir_usage(ancestor);
            let existing_len = std::fs::symlink_metadata(path)
                .map(|m| m.len())
                .unwrap_or(0);
            let projected = used
                .saturating_sub(existing_len)
                .saturating_add(req.content.len() as u64);
            if projected > quota_bytes {
                return ApiErrorResponse::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "storage quota exceeded for this path",
                )
                .into_response();
            }
        }
    }
    match std::fs::write(path, req.content.as_bytes()) {
        Ok(()) => {
            Json(serde_json::json!({ "path": norm, "bytes": req.content.len() })).into_response()
        }
        Err(_) => ApiErrorResponse::new(StatusCode::INTERNAL_SERVER_ERROR, "failed to write file")
            .into_response(),
    }
}

pub(crate) async fn shared_files_mkdir(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<SharedPathRequest>,
) -> Response {
    let (_subject, norm) =
        match authorize_file_path(&state, &headers, &req.path, "files.write", true).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let path = Path::new(&norm);
    if let Some(parent) = path.parent()
        && let Err(err) = ensure_not_symlink_escape(parent)
    {
        return err.into_response();
    }
    match std::fs::create_dir_all(path) {
        Ok(()) => Json(serde_json::json!({ "path": norm })).into_response(),
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to create directory",
        )
        .into_response(),
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct SharedDownloadQuery {
    pub path: String,
}

pub(crate) async fn shared_files_download(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(query): Query<SharedDownloadQuery>,
) -> Response {
    let (_subject, norm) =
        match authorize_file_path(&state, &headers, &query.path, "files.read", false).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let path = Path::new(&norm);
    if let Err(err) = ensure_not_symlink_escape(path) {
        return err.into_response();
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "file not found").into_response();
    };
    if !meta.is_file() || meta.len() > MAX_SHARED_DOWNLOAD_BYTES {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "file is missing or exceeds 32 MiB download limit",
        )
        .into_response();
    }
    let Ok(bytes) = std::fs::read(path) else {
        return ApiErrorResponse::new(StatusCode::INTERNAL_SERVER_ERROR, "failed to read file")
            .into_response();
    };
    let filename = path
        .file_name()
        .map(|n| n.to_string_lossy().replace('"', "_"))
        .unwrap_or_else(|| "download".into());
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{filename}\""),
        )
        .body(axum::body::Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

pub(crate) async fn shared_files_set_folder_appearance(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<SharedFolderAppearanceRequest>,
) -> Response {
    let (_subject, norm) =
        match authorize_file_path(&state, &headers, &req.path, "files.write", true).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let path = Path::new(&norm);
    if let Err(err) = ensure_not_symlink_escape(path) {
        return err.into_response();
    }
    if !path.is_dir() {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "target must be a directory")
            .into_response();
    }
    let color = req.color.trim();
    let icon = req.icon.trim();
    if color.len() > 32
        || icon.len() > 32
        || color.contains('\n')
        || icon.contains('\n')
        || color.contains('\r')
        || icon.contains('\r')
    {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid folder appearance value")
            .into_response();
    }
    match write_folder_appearance(path, color, icon) {
        Ok(()) => {
            Json(serde_json::json!({ "path": norm, "color": color, "icon": icon })).into_response()
        }
        Err(_) => ApiErrorResponse::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to update folder appearance",
        )
        .into_response(),
    }
}

pub(crate) async fn shared_files_rename(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<SharedRenameRequest>,
) -> Response {
    let (_subject, src) =
        match authorize_file_path(&state, &headers, &req.path, "files.write", true).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let (_subject, dst) =
        match authorize_file_path(&state, &headers, &req.destination, "files.write", true).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let src_path = Path::new(&src);
    let dst_path = Path::new(&dst);
    if let Err(err) = ensure_not_symlink_escape(src_path) {
        return err.into_response();
    }
    if let Some(parent) = dst_path.parent()
        && let Err(err) = ensure_not_symlink_escape(parent)
    {
        return err.into_response();
    }
    if dst_path.exists() {
        return ApiErrorResponse::new(StatusCode::CONFLICT, "destination already exists")
            .into_response();
    }
    match std::fs::rename(src_path, dst_path) {
        Ok(()) => Json(serde_json::json!({ "path": dst })).into_response(),
        Err(_) => ApiErrorResponse::new(StatusCode::INTERNAL_SERVER_ERROR, "failed to rename")
            .into_response(),
    }
}

pub(crate) async fn shared_files_delete(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<SharedPathRequest>,
) -> Response {
    let (_subject, norm) =
        match authorize_file_path(&state, &headers, &req.path, "files.write", true).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    if norm == "/" {
        return ApiErrorResponse::new(StatusCode::FORBIDDEN, "cannot delete root").into_response();
    }
    let path = Path::new(&norm);
    if let Err(err) = ensure_not_symlink_escape(path) {
        return err.into_response();
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "path not found").into_response();
    };
    let res = if meta.is_dir() {
        std::fs::remove_dir_all(path)
    } else {
        std::fs::remove_file(path)
    };
    match res {
        Ok(()) => Json(serde_json::json!({ "deleted": norm })).into_response(),
        Err(_) => ApiErrorResponse::new(StatusCode::INTERNAL_SERVER_ERROR, "failed to delete")
            .into_response(),
    }
}

pub(crate) async fn shared_files_read_chunk(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<SharedReadChunkRequest>,
) -> Response {
    use std::io::{Read, Seek, SeekFrom};
    let (_subject, norm) =
        match authorize_file_path(&state, &headers, &req.path, "files.read", false).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    if req.limit == 0 || req.limit > MAX_SHARED_CHUNK_BYTES {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "chunk limit must be between 1 byte and 1 MiB",
        )
        .into_response();
    }
    let path = Path::new(&norm);
    if let Err(err) = ensure_not_symlink_escape(path) {
        return err.into_response();
    }
    let Ok(mut file) = std::fs::File::open(path) else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "file not found").into_response();
    };
    let Ok(meta) = file.metadata() else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "file not found").into_response();
    };
    let size = meta.len();
    if req.offset > size {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "read offset is beyond end of file")
            .into_response();
    }
    if file.seek(SeekFrom::Start(req.offset)).is_err() {
        return ApiErrorResponse::new(StatusCode::INTERNAL_SERVER_ERROR, "failed to seek file")
            .into_response();
    }
    let available = ((size - req.offset).min(req.limit as u64)) as usize;
    let mut buf = vec![0u8; available];
    let Ok(count) = file.read(&mut buf) else {
        return ApiErrorResponse::new(StatusCode::INTERNAL_SERVER_ERROR, "failed to read file")
            .into_response();
    };
    buf.truncate(count);
    Json(serde_json::json!({
        "base64": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, buf),
        "size": size,
        "next_offset": req.offset + count as u64,
    }))
    .into_response()
}

pub(crate) async fn shared_files_write_binary(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<SharedWriteBinaryRequest>,
) -> Response {
    let (subject, norm) =
        match authorize_file_path(&state, &headers, &req.path, "files.write", true).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
    let Ok(bytes) = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &req.base64)
    else {
        return ApiErrorResponse::new(StatusCode::BAD_REQUEST, "invalid base64 upload")
            .into_response();
    };
    if bytes.len() > MAX_SHARED_BINARY_BYTES {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "upload exceeds the 12 MiB browser transfer limit",
        )
        .into_response();
    }
    let path = Path::new(&norm);
    if let Some(parent) = path.parent()
        && let Err(err) = ensure_not_symlink_escape(parent)
    {
        return err.into_response();
    }
    let quotas = load_quotas(&state);
    for ancestor in path.ancestors() {
        let anc_str = ancestor.to_string_lossy();
        if let Some(quota_bytes) = effective_quota_for_path(&quotas, &subject, &anc_str) {
            let used = bounded_dir_usage(ancestor);
            let existing_len = std::fs::symlink_metadata(path)
                .map(|m| m.len())
                .unwrap_or(0);
            let projected = used
                .saturating_sub(existing_len)
                .saturating_add(bytes.len() as u64);
            if projected > quota_bytes {
                return ApiErrorResponse::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "storage quota exceeded for this path",
                )
                .into_response();
            }
        }
    }
    match std::fs::write(path, &bytes) {
        Ok(()) => Json(serde_json::json!({ "path": norm, "bytes": bytes.len() })).into_response(),
        Err(_) => ApiErrorResponse::new(StatusCode::INTERNAL_SERVER_ERROR, "failed to write file")
            .into_response(),
    }
}
