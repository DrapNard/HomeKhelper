use anyhow::{Context, Result, bail};
use homekhelper_privileged::ContainerRuntime;
use std::collections::BTreeSet;
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FileChange {
    pub(super) path: PathBuf,
    pub(super) content: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StopAction {
    Systemd,
    Runtime,
    Noop,
}

/// Select the stop mechanism from the observed systemd state and live runtime state. In
/// particular, an inactive unit cannot stop a workload that was started outside that unit.
pub(super) fn choose_stop_action(unit_active: bool, container_running: bool) -> StopAction {
    if unit_active {
        StopAction::Systemd
    } else if container_running {
        StopAction::Runtime
    } else {
        StopAction::Noop
    }
}

pub(super) trait FileStore {
    fn read(&mut self, path: &std::path::Path) -> Result<Option<Vec<u8>>>;
    fn write(&mut self, path: &std::path::Path, bytes: &[u8]) -> Result<()>;
    fn remove(&mut self, path: &std::path::Path) -> Result<()>;
}

pub(super) fn apply_file_changes(
    store: &mut impl FileStore,
    changes: &[FileChange],
) -> Result<Vec<FileChange>> {
    let mut snapshots = Vec::with_capacity(changes.len());
    for change in changes {
        if snapshots
            .iter()
            .any(|snapshot: &FileChange| snapshot.path == change.path)
        {
            bail!("container supervision file transaction contains a duplicate path")
        }
        snapshots.push(FileChange {
            path: change.path.clone(),
            content: store.read(&change.path)?,
        });
    }
    for change in changes {
        let result = match &change.content {
            Some(bytes) => store.write(&change.path, bytes),
            None => store.remove(&change.path),
        };
        if let Err(error) = result {
            return match restore_file_changes(store, &snapshots) {
                Ok(()) => Err(error).context("container supervision file update was rolled back"),
                Err(rollback_error) => Err(error).context(format!(
                    "container supervision update failed and file rollback also failed: {rollback_error:#}"
                )),
            };
        }
    }
    Ok(snapshots)
}

/// Suspend only known HomeKhelper mount consumers. Every matching drop-in must be a regular
/// managed file with the exact expected `Wants` content; malformed or replaced files fail closed
/// before any mutation. Callers restore the exact snapshot after the mount passes validation;
/// failures keep the dependencies disarmed so systemd cannot start an unvalidated workload.
pub(super) fn suspend_mount_consumer_dropins(
    store: &mut impl FileStore,
    entries: impl IntoIterator<Item = (PathBuf, String)>,
) -> Result<Vec<FileChange>> {
    let mut changes = Vec::new();
    for (path, filename) in entries {
        let Some(container_id) = mount_dropin_container_id(&filename)? else {
            continue;
        };
        let expected = render_mount_wants(&unit_name(container_id)?)?;
        let contents = store
            .read(&path)?
            .context("HomeKhelper mount dependency disappeared during inspection")?;
        if contents != expected.as_bytes() {
            bail!("HomeKhelper mount dependency content does not match its managed service")
        }
        changes.push(FileChange {
            path,
            content: None,
        });
    }
    if changes.is_empty() {
        return Ok(Vec::new());
    }
    apply_file_changes(store, &changes)
}

pub(super) fn snapshot_files(
    store: &mut impl FileStore,
    paths: &[PathBuf],
) -> Result<Vec<FileChange>> {
    let mut snapshots = Vec::with_capacity(paths.len());
    for path in paths {
        if snapshots
            .iter()
            .any(|snapshot: &FileChange| snapshot.path == *path)
        {
            bail!("container supervision snapshot contains a duplicate path")
        }
        snapshots.push(FileChange {
            path: path.clone(),
            content: store.read(path)?,
        });
    }
    Ok(snapshots)
}

pub(super) fn restore_file_changes(
    store: &mut impl FileStore,
    snapshots: &[FileChange],
) -> Result<()> {
    let mut failures = Vec::new();
    for snapshot in snapshots.iter().rev() {
        let result = match &snapshot.content {
            Some(bytes) => store.write(&snapshot.path, bytes),
            None => store.remove(&snapshot.path),
        };
        if let Err(error) = result {
            failures.push(format!("{}: {error:#}", snapshot.path.display()));
        }
    }
    if !failures.is_empty() {
        bail!(
            "container supervision rollback failed for {}",
            failures.join(", ")
        )
    }
    Ok(())
}

pub(super) fn unit_name(id: &str) -> Result<String> {
    if !valid_id(id) {
        bail!("container supervision id is invalid")
    }
    Ok(format!("homekhelper-container-{id}.service"))
}

pub(super) fn mount_dropin_name(id: &str) -> Result<String> {
    if !valid_id(id) {
        bail!("container supervision id is invalid")
    }
    Ok(format!("homekhelper-container-{id}.conf"))
}

/// Recognize only the exact HomeKhelper-owned workload drop-in filename. The caller still reads
/// each matching file through the secure FileStore and validates its complete managed content
/// before suspending it; unrelated systemd drop-ins are never changed.
pub(super) fn mount_dropin_container_id(name: &str) -> Result<Option<&str>> {
    let Some(id) = name
        .strip_prefix("homekhelper-container-")
        .and_then(|name| name.strip_suffix(".conf"))
    else {
        return Ok(None);
    };
    if !valid_id(id) {
        bail!("HomeKhelper container mount drop-in name is invalid")
    }
    Ok(Some(id))
}

pub(super) fn render_unit(
    id: &str,
    runtime: &ContainerRuntime,
    runtime_id: &str,
    mount_units: &BTreeSet<String>,
) -> Result<String> {
    let unit_name = unit_name(id)?;
    if runtime_id.len() != 64 || !runtime_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("container supervision runtime ID is invalid")
    }
    for mount in mount_units {
        if !valid_mount_unit(mount) {
            bail!("container supervision mount unit is invalid")
        }
    }

    let runtime_binary = match runtime {
        ContainerRuntime::Docker => "/usr/bin/docker",
        ContainerRuntime::Podman => "/usr/bin/podman",
    };
    let dependencies = mount_units.iter().cloned().collect::<Vec<_>>().join(" ");
    let mut unit = format!(
        "# Managed by HomeKhelper. Do not edit.\n[Unit]\nDescription=HomeKhelper supervised container {id}\n"
    );
    if !dependencies.is_empty() {
        unit.push_str(&format!("BindsTo={dependencies}\nAfter={dependencies}\n"));
    }
    unit.push_str(&format!(
        "\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart={runtime_binary} start {runtime_id}\nExecStop={runtime_binary} stop --time 10 {runtime_id}\nTimeoutStartSec=60s\nTimeoutStopSec=30s\n"
    ));
    debug_assert!(unit_name.ends_with(".service"));
    Ok(unit)
}

pub(super) fn render_mount_wants(service: &str) -> Result<String> {
    if !service.starts_with("homekhelper-container-")
        || !service.ends_with(".service")
        || !service
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'@'))
    {
        bail!("container supervision service name is invalid")
    }
    Ok(format!(
        "# Managed by HomeKhelper. Do not edit.\n[Unit]\nWants={service}\n"
    ))
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

pub(super) fn valid_mount_unit(unit: &str) -> bool {
    if unit.len() > 256 {
        return false;
    }
    let Some(name) = unit.strip_suffix(".mount") else {
        return false;
    };
    if name.is_empty() {
        return false;
    }

    let bytes = name.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.') {
            index += 1;
        } else if byte == b'\\'
            && bytes.get(index + 1) == Some(&b'x')
            && bytes.get(index + 2).is_some_and(u8::is_ascii_hexdigit)
            && bytes.get(index + 3).is_some_and(u8::is_ascii_hexdigit)
        {
            // `systemd-escape --path` represents reserved path bytes as `\xHH`.
            index += 4;
        } else {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests;
