use super::*;
use std::{
    path::Component,
    time::{SystemTime, UNIX_EPOCH},
};

fn temporary_directory(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("homekhelper-buildd-{label}-{nonce}"))
}

#[test]
fn corec_activation_arguments_use_positional_generation_id_on_linux_and_macos() {
    let id = Uuid::parse_str("8b9f9671-8a92-4b39-b3e2-76a2e8206c30").unwrap();
    let cli = Cli::try_parse_from([
        "homekhelper-buildd",
        "00000000-0000-4000-8000-000000000000",
        "--generation-root",
        "/opt/homekhelper/generations",
        "--state-subvolume",
        "/var/lib/homekhelper",
        "--managed-parent",
        "/var/lib",
        "--snapshot-dir",
        "homekhelper-snapshots",
        "--unit",
        "homekhelperd.service",
        "--health-url",
        "http://127.0.0.1:9080/api/v1/health",
    ])
    .unwrap();
    let strings = |manager| {
        activation_args(&cli, id, manager)
            .into_iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
    };

    let linux = strings(ActivationManager::Systemd);
    assert_eq!(linux[0], "activate-systemd");
    assert_eq!(linux[1], id.to_string());
    assert!(!linux.contains(&"--id".to_owned()));
    assert!(
        linux
            .windows(2)
            .any(|pair| pair == ["--state-subvolume", "/var/lib/homekhelper"])
    );
    assert!(
        linux
            .windows(2)
            .any(|pair| pair == ["--managed-parent", "/var/lib"])
    );

    let macos = strings(ActivationManager::Launchd);
    assert_eq!(macos[0], "activate-launchd");
    assert_eq!(macos[1], id.to_string());
    assert!(!macos.contains(&"--id".to_owned()));
    assert!(
        macos
            .windows(2)
            .any(|pair| pair == ["--state-db", "/var/lib/homekhelper/homekhelper.db"])
    );
    assert!(
        macos
            .windows(2)
            .any(|pair| pair == ["--state-directory", "/var/lib/homekhelper"])
    );
    assert!(
        macos
            .windows(2)
            .any(|pair| pair == ["--label", "homekhelperd.service"])
    );
}

#[cfg(unix)]
#[test]
fn generation_deployments_are_serialized_across_worker_processes() {
    use std::{process::Stdio, time::Duration};

    let root = temporary_directory("generation-lock");
    fs::create_dir_all(&root).unwrap();
    let first_lock = acquire_generation_lock(&root).unwrap();
    let marker = root.join("second-worker-acquired");
    let mut worker = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::generation_lock_child_process",
            "--nocapture",
        ])
        .env("HOMEKHELPER_GENERATION_LOCK_TEST_ROOT", &root)
        .env("HOMEKHELPER_GENERATION_LOCK_TEST_MARKER", &marker)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    std::thread::sleep(Duration::from_millis(100));
    assert!(worker.try_wait().unwrap().is_none());
    assert!(!marker.exists());
    drop(first_lock);
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while worker.try_wait().unwrap().is_none() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    if worker.try_wait().unwrap().is_none() {
        let _ = worker.kill();
        let _ = worker.wait();
        panic!("second build worker did not acquire the released lock");
    }
    assert!(worker.wait().unwrap().success());
    assert!(marker.is_file());
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn generation_lock_child_process() {
    let (Some(root), Some(marker)) = (
        std::env::var_os("HOMEKHELPER_GENERATION_LOCK_TEST_ROOT"),
        std::env::var_os("HOMEKHELPER_GENERATION_LOCK_TEST_MARKER"),
    ) else {
        return;
    };
    let _lock = acquire_generation_lock(Path::new(&root)).unwrap();
    fs::write(marker, b"acquired").unwrap();
}

#[cfg(unix)]
#[test]
fn generation_lock_refuses_symlink_files_and_roots() {
    use std::os::unix::fs::symlink;

    let root = temporary_directory("generation-lock-symlink");
    fs::create_dir_all(&root).unwrap();
    let target = root.join("target");
    fs::write(&target, "protected").unwrap();
    symlink(&target, root.join(".homekhelper-build.lock")).unwrap();
    assert!(acquire_generation_lock(&root).is_err());

    let linked_root = temporary_directory("generation-root-symlink");
    symlink(&root, &linked_root).unwrap();
    assert!(acquire_generation_lock(&linked_root).is_err());
    assert_eq!(fs::read_to_string(target).unwrap(), "protected");
    fs::remove_file(linked_root).unwrap();
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn job_format_and_identity_are_strict() {
    let job: BuildJob = serde_json::from_str(r#"{"format_version":1,"activate":false}"#).unwrap();
    assert!(!job.activate);
    assert_eq!(job.builder_base_generation_id, None);
    assert!(!job.builder_base_generation_pinned);
    let pinned_generation = Uuid::new_v4();
    let pinned_job: BuildJob = serde_json::from_value(serde_json::json!({
        "format_version": 1,
        "activate": false,
        "builder_base_generation_id": pinned_generation,
        "builder_base_generation_pinned": true
    }))
    .unwrap();
    assert_eq!(
        pinned_job.builder_base_generation_id,
        Some(pinned_generation)
    );
    assert!(pinned_job.builder_base_generation_pinned);
    assert!(serde_json::from_str::<BuildJob>(r#"{"format_version":2,"activate":false}"#).is_ok());
    assert!(
        serde_json::from_str::<BuildJob>(
            r#"{"format_version":1,"activate":false,"command":"bad"}"#
        )
        .is_err()
    );
    let removal_job: BuildJob = serde_json::from_str(
        r#"{"format_version":1,"activate":true,"plugin_id":"example.notify","plugin_operation":"remove"}"#,
    )
    .unwrap();
    assert_eq!(removal_job.plugin_operation.as_deref(), Some("remove"));
    let invalid_operation_inbox = temporary_directory("invalid-plugin-operation");
    fs::create_dir_all(&invalid_operation_inbox).unwrap();
    fs::set_permissions(&invalid_operation_inbox, fs::Permissions::from_mode(0o700)).unwrap();
    let invalid_operation_id = Uuid::new_v4();
    let invalid_operation_job =
        invalid_operation_inbox.join(format!("{invalid_operation_id}.json"));
    fs::write(
        &invalid_operation_job,
        r#"{"format_version":1,"activate":true,"plugin_operation":"shell"}"#,
    )
    .unwrap();
    fs::set_permissions(&invalid_operation_job, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(read_job(&invalid_operation_inbox, invalid_operation_id).is_err());
    fs::remove_dir_all(invalid_operation_inbox).unwrap();

    let inbox = temporary_directory("job-metadata");
    fs::create_dir_all(&inbox).unwrap();
    fs::set_permissions(&inbox, fs::Permissions::from_mode(0o700)).unwrap();
    let id = Uuid::new_v4();
    let job_path = inbox.join(format!("{id}.json"));
    fs::write(
        &job_path,
        serde_json::to_vec(&serde_json::json!({
            "format_version": 1,
            "activate": true,
            "plugin_id": "example.notify",
            "version_requirement": "^1.2.0",
            "state": "staging",
            "generation_id": Uuid::new_v4(),
            "message": null
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&job_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        read_job(&inbox, id).unwrap().state.as_deref(),
        Some("staging")
    );
    fs::remove_dir_all(inbox).unwrap();
}

#[cfg(unix)]
#[test]
fn build_job_reader_rejects_symlinks_and_oversized_files_before_parsing() {
    use std::os::unix::fs::symlink;

    let inbox = temporary_directory("bounded-job");
    fs::create_dir_all(&inbox).unwrap();
    fs::set_permissions(&inbox, fs::Permissions::from_mode(0o700)).unwrap();

    let linked_id = Uuid::new_v4();
    let outside = inbox.join("outside.json");
    fs::write(&outside, r#"{"format_version":1,"activate":false}"#).unwrap();
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&outside, inbox.join(format!("{linked_id}.json"))).unwrap();
    assert!(read_job(&inbox, linked_id).is_err());

    let oversized_id = Uuid::new_v4();
    fs::write(
        inbox.join(format!("{oversized_id}.json")),
        vec![b' '; MAX_BUILD_JOB_BYTES as usize + 1],
    )
    .unwrap();
    assert!(read_job(&inbox, oversized_id).is_err());
    fs::remove_dir_all(inbox).unwrap();
}

#[cfg(unix)]
#[test]
fn build_job_reader_requires_private_inbox_and_job_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let inbox = temporary_directory("private-job");
    fs::create_dir_all(&inbox).unwrap();
    let id = Uuid::new_v4();
    let job_path = inbox.join(format!("{id}.json"));
    fs::write(&job_path, r#"{"format_version":1,"activate":false}"#).unwrap();
    fs::set_permissions(&job_path, fs::Permissions::from_mode(0o600)).unwrap();

    // The daemon writes jobs beneath an exact 0700 inbox. A broader directory mode would let
    // other local accounts inject deployment requests into the root worker's input queue.
    assert!(read_job(&inbox, id).is_err());
    fs::set_permissions(&inbox, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(read_job(&inbox, id).is_ok());

    fs::set_permissions(&job_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(read_job(&inbox, id).is_err());
    fs::remove_dir_all(inbox).unwrap();
}

#[test]
fn artifact_name_is_fixed() {
    assert_eq!(ARTIFACT_DIRECTORY, "generation");
    assert!(
        Path::new(ARTIFACT_DIRECTORY)
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
    );
}

#[test]
fn staging_copies_regular_payloads_without_retaining_source_mutability() {
    let root = temporary_directory("copy");
    let source = root.join("source");
    let destination = root.join("destination");
    fs::create_dir_all(source.join("nested")).unwrap();
    fs::write(source.join("nested/payload.txt"), "before").unwrap();
    copy_tree_without_links(&source, &destination).unwrap();
    fs::write(source.join("nested/payload.txt"), "after").unwrap();
    assert_eq!(
        fs::read_to_string(destination.join("nested/payload.txt")).unwrap(),
        "before"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn staging_rejects_generation_artifacts_over_byte_entry_and_depth_limits() {
    let root = temporary_directory("copy-limits");
    let source = root.join("source");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join("first"), b"123").unwrap();
    fs::write(source.join("second"), b"456").unwrap();
    let byte_error = copy_tree_with_limits(
        &source,
        &root.join("byte-limit"),
        ArtifactCopyLimits {
            max_bytes: 5,
            max_entries: 10,
            max_depth: 10,
        },
    )
    .unwrap_err();
    assert!(byte_error.to_string().contains("size limit"));

    let entry_error = copy_tree_with_limits(
        &source,
        &root.join("entry-limit"),
        ArtifactCopyLimits {
            max_bytes: 100,
            max_entries: 1,
            max_depth: 10,
        },
    )
    .unwrap_err();
    assert!(entry_error.to_string().contains("entry-count limit"));

    let deep_source = root.join("deep-source");
    fs::create_dir_all(deep_source.join("one/two")).unwrap();
    fs::write(deep_source.join("one/two/payload"), b"small").unwrap();
    let depth_error = copy_tree_with_limits(
        &deep_source,
        &root.join("depth-limit"),
        ArtifactCopyLimits {
            max_bytes: 100,
            max_entries: 10,
            max_depth: 1,
        },
    )
    .unwrap_err();
    assert!(depth_error.to_string().contains("directory-depth limit"));

    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn staging_refuses_symbolic_links() {
    use std::os::unix::fs::symlink;
    let root = temporary_directory("symlink");
    let source = root.join("source");
    fs::create_dir_all(&source).unwrap();
    symlink("/etc/passwd", source.join("bad-link")).unwrap();
    assert!(copy_tree_without_links(&source, &root.join("destination")).is_err());
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn interrupted_job_staging_is_recovered_without_following_symlinks() {
    use std::os::unix::fs::symlink;

    let root = temporary_directory("staging-recovery");
    let staging = root.join(Uuid::new_v4().to_string());
    fs::create_dir_all(staging.join("partial/nested")).unwrap();
    fs::write(staging.join("partial/nested/payload"), b"interrupted").unwrap();

    prepare_job_staging(&staging).unwrap();
    assert!(!staging.exists());
    let source = root.join("source");
    fs::create_dir_all(source.join("nested")).unwrap();
    fs::write(source.join("nested/payload"), b"fresh").unwrap();
    copy_tree_without_links(&source, &staging).unwrap();
    assert_eq!(fs::read(staging.join("nested/payload")).unwrap(), b"fresh");

    let protected = root.join("protected");
    fs::write(&protected, b"keep").unwrap();
    fs::remove_dir_all(&staging).unwrap();
    symlink(&protected, &staging).unwrap();
    assert!(prepare_job_staging(&staging).is_err());
    assert_eq!(fs::read(&protected).unwrap(), b"keep");

    fs::remove_file(staging).unwrap();
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn hardening_preserves_executable_payloads_while_removing_write_for_others() {
    use std::os::unix::fs::PermissionsExt;
    let root = temporary_directory("permissions");
    fs::create_dir_all(&root).unwrap();
    let executable = root.join("daemon");
    let regular = root.join("manifest.json");
    fs::write(&executable, "binary").unwrap();
    fs::write(&regular, "{}").unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
    harden_tree(&root).unwrap();
    assert_eq!(
        fs::metadata(&executable).unwrap().permissions().mode() & 0o777,
        0o755
    );
    assert_eq!(
        fs::metadata(&regular).unwrap().permissions().mode() & 0o777,
        0o644
    );
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn receipt_publication_replaces_a_symlink_without_following_its_target() {
    use std::os::unix::fs::symlink;

    // The production writer intentionally requires root-owned trust material. Root is
    // required here to exercise the same checks as the service-managed integration test.
    // SAFETY: geteuid has no pointer arguments or memory safety preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let root = temporary_directory("receipt-link");
    fs::create_dir_all(&root).unwrap();
    let protected = root.join("protected");
    fs::write(&protected, "unchanged").unwrap();
    let id = Uuid::new_v4();
    symlink(&protected, root.join(format!("{id}.json"))).unwrap();

    publish_result(&root, id, "failed", None).unwrap();
    assert_eq!(fs::read_to_string(&protected).unwrap(), "unchanged");
    assert!(
        !fs::symlink_metadata(root.join(format!("{id}.json")))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(fs::read_dir(&root).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp")
    }));
    fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn receipt_contains_only_the_workers_job_and_is_published_durably() {
    // SAFETY: geteuid has no pointer arguments or memory safety preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let root = temporary_directory("receipt");
    fs::create_dir_all(&root).unwrap();
    let id = Uuid::new_v4();
    let generation_id = Uuid::new_v4();
    publish_result(&root, id, "completed", Some(generation_id)).unwrap();
    let value: serde_json::Value =
        serde_json::from_slice(&fs::read(root.join(format!("{id}.json"))).unwrap()).unwrap();
    assert_eq!(value["job_id"], id.to_string());
    assert_eq!(value["generation_id"], generation_id.to_string());
    assert_eq!(value["state"], "completed");
    let metadata = fs::metadata(root.join(format!("{id}.json"))).unwrap();
    use std::os::unix::fs::MetadataExt;
    assert_eq!(metadata.uid(), 0);
    assert_eq!(metadata.mode() & 0o777, 0o644);
    fs::remove_dir_all(root).unwrap();
}
