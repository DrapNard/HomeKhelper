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
    let unit = render_unit("media-app", &ContainerRuntime::Docker, &runtime_id, &units).unwrap();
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

    let podman = render_unit("media-app", &ContainerRuntime::Podman, &runtime_id, &units).unwrap();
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
    let path =
        PathBuf::from("/etc/systemd/system/mnt-data.mount.d/homekhelper-container-media-app.conf");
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
