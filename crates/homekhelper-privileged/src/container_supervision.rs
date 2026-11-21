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
mod tests {
    use super::{
        FileChange, FileStore, StopAction, apply_file_changes, choose_stop_action,
        mount_dropin_container_id, mount_dropin_name, render_mount_wants, render_unit,
        restore_file_changes, suspend_mount_consumer_dropins, unit_name,
    };
    use anyhow::{Result, anyhow};
    use homekhelper_privileged::ContainerRuntime;
    use std::{
        collections::{BTreeMap, BTreeSet},
        path::{Path, PathBuf},
    };

    #[test]
    fn supervised_unit_has_fixed_runtime_argv_and_all_mount_dependencies() {
        let units = BTreeSet::from([
            "mnt-homekhelper-storage-archive.mount".to_owned(),
            "mnt-homekhelper-storage-fast.mount".to_owned(),
        ]);
        let runtime_id = "a".repeat(64);
        let unit =
            render_unit("media-app", &ContainerRuntime::Docker, &runtime_id, &units).unwrap();
        assert!(unit.contains(
            "BindsTo=mnt-homekhelper-storage-archive.mount mnt-homekhelper-storage-fast.mount\n"
        ));
        assert!(unit.contains(
            "After=mnt-homekhelper-storage-archive.mount mnt-homekhelper-storage-fast.mount\n"
        ));
        assert!(unit.contains(&format!("ExecStart=/usr/bin/docker start {runtime_id}\n")));
        assert!(unit.contains(&format!(
            "ExecStop=/usr/bin/docker stop --time 10 {runtime_id}\n"
        )));
        assert!(!unit.contains("/bin/sh"));
        for mount in &units {
            assert_eq!(
                render_mount_wants(&unit_name("media-app").unwrap()).unwrap(),
                format!(
                    "# Managed by HomeKhelper. Do not edit.\n[Unit]\nWants={}\n",
                    unit_name("media-app").unwrap()
                )
            );
            assert!(unit.contains(mount));
        }

        let podman =
            render_unit("media-app", &ContainerRuntime::Podman, &runtime_id, &units).unwrap();
        assert!(podman.contains(&format!("ExecStart=/usr/bin/podman start {runtime_id}\n")));
    }

    #[test]
    fn mount_wants_and_unit_names_are_validated_from_the_container_id() {
        let unit = unit_name("app_1").unwrap();
        assert_eq!(unit, "homekhelper-container-app_1.service");
        assert_eq!(
            mount_dropin_name("app_1").unwrap(),
            "homekhelper-container-app_1.conf"
        );
        assert_eq!(
            render_mount_wants(&unit).unwrap(),
            format!("# Managed by HomeKhelper. Do not edit.\n[Unit]\nWants={unit}\n")
        );

        for bad_id in ["", "../app", "app space", "app/name"] {
            assert!(unit_name(bad_id).is_err());
            assert!(mount_dropin_name(bad_id).is_err());
        }
        assert!(
            render_unit(
                "app",
                &ContainerRuntime::Docker,
                &"b".repeat(64),
                &BTreeSet::from(["x.service".into()])
            )
            .is_err()
        );
        assert!(render_mount_wants("systemd-user-sessions.service").is_err());
    }

    #[test]
    fn mount_dropin_scan_selects_only_valid_homekhelper_consumers() {
        assert_eq!(
            mount_dropin_container_id("homekhelper-container-media-app.conf").unwrap(),
            Some("media-app")
        );
        assert_eq!(
            mount_dropin_container_id("other-service.conf").unwrap(),
            None
        );
        assert!(mount_dropin_container_id("homekhelper-container-../bad.conf").is_err());
        assert!(mount_dropin_container_id("homekhelper-container-.conf").is_err());
    }

    #[test]
    fn mount_recovery_suspends_only_exact_homekhelper_consumer_edges() {
        let mount_dir = PathBuf::from("/etc/systemd/system/mnt-data.mount.d");
        let managed = mount_dir.join("homekhelper-container-media-app.conf");
        let unrelated = mount_dir.join("site-policy.conf");
        let mut store = MemoryStore::default();
        store.files.insert(
            managed.clone(),
            render_mount_wants(&unit_name("media-app").unwrap())
                .unwrap()
                .into_bytes(),
        );
        store
            .files
            .insert(unrelated.clone(), b"# local policy\n[Unit]\n".to_vec());

        let snapshot = suspend_mount_consumer_dropins(
            &mut store,
            [
                (
                    managed.clone(),
                    "homekhelper-container-media-app.conf".into(),
                ),
                (unrelated.clone(), "site-policy.conf".into()),
            ],
        )
        .unwrap();

        assert_eq!(snapshot.len(), 1);
        assert!(!store.files.contains_key(&managed));
        assert_eq!(
            store.files.get(&unrelated).unwrap(),
            b"# local policy\n[Unit]\n"
        );

        store.files.insert(
            managed.clone(),
            b"# replaced by an administrator\n[Unit]\nWants=unreviewed.service\n".to_vec(),
        );
        assert!(
            suspend_mount_consumer_dropins(
                &mut store,
                [(
                    managed.clone(),
                    "homekhelper-container-media-app.conf".into()
                )],
            )
            .is_err(),
            "a replaced or malformed drop-in is never removed based on its filename alone"
        );
        assert!(store.files.contains_key(&managed));
    }

    #[test]
    fn validated_mount_restores_exact_consumer_dropin_snapshot() {
        let path = PathBuf::from(
            "/etc/systemd/system/mnt-data.mount.d/homekhelper-container-media-app.conf",
        );
        let original = render_mount_wants(&unit_name("media-app").unwrap())
            .unwrap()
            .into_bytes();
        let mut store = MemoryStore::default();
        store.files.insert(path.clone(), original.clone());

        let snapshot = suspend_mount_consumer_dropins(
            &mut store,
            [(path.clone(), "homekhelper-container-media-app.conf".into())],
        )
        .unwrap();
        assert!(!store.files.contains_key(&path));

        restore_file_changes(&mut store, &snapshot).unwrap();
        assert_eq!(store.files.get(&path), Some(&original));
    }

    #[derive(Default)]
    struct MemoryStore {
        files: BTreeMap<PathBuf, Vec<u8>>,
        writes_until_failure: Option<usize>,
    }

    impl FileStore for MemoryStore {
        fn read(&mut self, path: &Path) -> Result<Option<Vec<u8>>> {
            Ok(self.files.get(path).cloned())
        }

        fn write(&mut self, path: &Path, bytes: &[u8]) -> Result<()> {
            if self.writes_until_failure == Some(0) {
                self.writes_until_failure = None;
                return Err(anyhow!("injected unit write failure"));
            }
            if let Some(remaining) = &mut self.writes_until_failure {
                *remaining -= 1;
            }
            self.files.insert(path.to_path_buf(), bytes.to_vec());
            Ok(())
        }

        fn remove(&mut self, path: &Path) -> Result<()> {
            self.files.remove(path);
            Ok(())
        }
    }

    #[test]
    fn unit_file_batch_rolls_back_partial_writes_and_explicit_stop_removal() {
        let service = PathBuf::from("/etc/systemd/system/homekhelper-container-media.service");
        let mount_dropin = PathBuf::from(
            "/etc/systemd/system/mnt-homekhelper-storage-archive.mount.d/homekhelper-container-media.conf",
        );
        let mut store = MemoryStore {
            files: BTreeMap::from([
                (service.clone(), b"old service".to_vec()),
                (mount_dropin.clone(), b"old Wants".to_vec()),
            ]),
            writes_until_failure: Some(1),
        };
        let update = [
            FileChange {
                path: service.clone(),
                content: Some(b"new service".to_vec()),
            },
            FileChange {
                path: mount_dropin.clone(),
                content: Some(b"new Wants".to_vec()),
            },
        ];
        assert!(apply_file_changes(&mut store, &update).is_err());
        assert_eq!(store.files[&service], b"old service");
        assert_eq!(store.files[&mount_dropin], b"old Wants");

        store.writes_until_failure = None;
        let stop = [FileChange {
            path: mount_dropin.clone(),
            content: None,
        }];
        let snapshot = apply_file_changes(&mut store, &stop).unwrap();
        assert!(!store.files.contains_key(&mount_dropin));
        restore_file_changes(&mut store, &snapshot).unwrap();
        assert_eq!(store.files[&mount_dropin], b"old Wants");
    }

    #[test]
    fn inactive_supervisor_falls_back_to_runtime_for_a_running_container() {
        assert_eq!(
            choose_stop_action(false, true),
            StopAction::Runtime,
            "an inactive unit has no ExecStop to stop the live container"
        );
        assert_eq!(choose_stop_action(true, true), StopAction::Systemd);
        assert_eq!(choose_stop_action(false, false), StopAction::Noop);
    }
}
