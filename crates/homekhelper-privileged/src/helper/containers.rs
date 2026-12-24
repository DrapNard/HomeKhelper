//! Containers.

use super::*;

pub(crate) const HOMEKHELPER_MANAGED_NETWORK_LABEL: &str = "io.homekhelper.managed";
pub(crate) const HOMEKHELPER_MANAGED_NETWORK_VALUE: &str = "true";

pub(crate) fn homekhelper_network_create_arguments(network: &str) -> [String; 5] {
    [
        "network".into(),
        "create".into(),
        "--label".into(),
        format!("{HOMEKHELPER_MANAGED_NETWORK_LABEL}={HOMEKHELPER_MANAGED_NETWORK_VALUE}"),
        network.to_owned(),
    ]
}

pub(crate) fn container_network_is_homekhelper_owned(
    binary: &str,
    network: &str,
) -> Result<Option<bool>> {
    let mut child = system_command(binary)
        .args([
            "network",
            "inspect",
            "--format",
            "{{json .Labels}}",
            network,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("inspect container network {network}"))?;
    let stdout = child
        .stdout
        .take()
        .context("container network label stdout was not captured")?;
    let capture = std::thread::spawn(move || drain_bounded(stdout, 64 * 1024));
    let status = wait_for_child_with_timeout(
        &mut child,
        Duration::from_secs(30),
        "inspect container network",
    )?;
    if !status.success() {
        let _ = capture.join();
        return Ok(None);
    }
    let output = join_capture(capture, "container network label inspection")?;
    if output.exceeded {
        bail!("container network labels exceed the inspection limit")
    }
    Ok(Some(parse_homekhelper_managed_network_labels(
        &output.bytes,
    )?))
}

pub(crate) fn parse_homekhelper_managed_network_labels(bytes: &[u8]) -> Result<bool> {
    let labels: serde_json::Value =
        serde_json::from_slice(bytes).context("container network labels are not valid JSON")?;
    let Some(labels) = labels.as_object() else {
        if labels.is_null() {
            return Ok(false);
        }
        bail!("container network labels have an unexpected format")
    };
    Ok(labels
        .get(HOMEKHELPER_MANAGED_NETWORK_LABEL)
        .and_then(serde_json::Value::as_str)
        == Some(HOMEKHELPER_MANAGED_NETWORK_VALUE))
}

/// Lifecycle operations used by the UI's transactional Compose flow must converge after a
/// transport failure: the helper may complete the runtime command before its reply is lost.
/// `Create` and `Rename` intentionally do not participate because an existing object does not
/// prove that it has the requested immutable image or the requested destination identity.
pub(crate) fn container_action_already_satisfied(
    action: &ContainerAction,
    exists: bool,
    running: bool,
) -> bool {
    match action {
        ContainerAction::Start => exists && running,
        ContainerAction::Stop => !exists || !running,
        ContainerAction::Remove => !exists,
        _ => false,
    }
}

/// Ask the selected runtime for names with a fixed, non-inspecting format. A runtime error is
/// not treated as "absent": deleting data while the runtime is unavailable would be unsafe.
pub(crate) fn container_runtime_has_id(binary: &str, id: &str) -> Result<bool> {
    let mut command = system_command(binary);
    command
        .args(["ps", "--all", "--format", "{{.Names}}"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command
        .spawn()
        .context("list containers before purging managed volumes")?;
    let stdout = child
        .stdout
        .take()
        .context("container list stdout was not captured")?;
    let captured = std::thread::spawn(move || drain_bounded(stdout, 32 * 1024));
    let status_result = wait_for_child_with_timeout(
        &mut child,
        Duration::from_secs(30),
        "container list before managed volume purge",
    );
    let captured_result = join_capture(captured, "container list before managed volume purge");
    let status = status_result?;
    let captured = captured_result?;
    if captured.exceeded {
        bail!("container list before managed volume purge exceeds its limit")
    }
    if !status.success() {
        bail!("container runtime could not confirm workload absence")
    }
    let output = std::str::from_utf8(&captured.bytes)
        .context("container runtime list output is not UTF-8")?;
    Ok(runtime_name_list_contains(output, id))
}

pub(crate) fn runtime_name_list_contains(output: &str, runtime_name: &str) -> bool {
    output.lines().any(|name| name == runtime_name)
}

pub(crate) fn homekhelper_workload_label(workload_id: &str) -> Result<String> {
    if !valid_container_component(workload_id) {
        bail!("invalid stable HomeKhelper workload identity")
    }
    Ok(format!("io.homekhelper.workload-id={workload_id}"))
}

pub(crate) fn container_runtime_has_runtime_id(binary: &str, runtime_id: &str) -> Result<bool> {
    homekhelper_privileged::validate_expected_container_runtime_id(runtime_id)?;
    let mut child = system_command(binary)
        .args(["ps", "--all", "--no-trunc", "--format", "{{.ID}}"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("list full container IDs from {binary}"))?;
    let stdout = child
        .stdout
        .take()
        .context("container ID list stdout was not captured")?;
    let capture = std::thread::spawn(move || drain_bounded(stdout, 256 * 1024));
    let status_result = wait_for_child_with_timeout(
        &mut child,
        Duration::from_secs(30),
        "list full container IDs",
    );
    let capture_result = join_capture(capture, "full container ID list");
    let status = status_result?;
    let capture = capture_result?;
    if capture.exceeded {
        bail!("container runtime full ID list exceeds its response limit")
    }
    if !status.success() {
        bail!("container runtime could not confirm the pinned workload state")
    }
    let output = std::str::from_utf8(&capture.bytes)
        .context("container runtime full ID list is not UTF-8")?;
    runtime_id_list_contains(output, runtime_id)
}

pub(crate) fn runtime_id_list_contains(output: &str, runtime_id: &str) -> Result<bool> {
    homekhelper_privileged::validate_expected_container_runtime_id(runtime_id)?;
    for id in output.lines().map(str::trim).filter(|id| !id.is_empty()) {
        homekhelper_privileged::validate_expected_container_runtime_id(id)?;
        if id.eq_ignore_ascii_case(runtime_id) {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn container_runtime_target_exists(
    binary: &str,
    logical_id: &str,
    captured_runtime_id: Option<&str>,
) -> Result<bool> {
    target_presence_from_lookups(
        logical_id,
        captured_runtime_id,
        |id| container_runtime_has_id(binary, id),
        |runtime_id| container_runtime_has_runtime_id(binary, runtime_id),
    )
}

pub(crate) fn container_runtime_action_target<'a>(
    logical_id: &'a str,
    resolved_runtime_id: Option<&'a str>,
) -> &'a str {
    resolved_runtime_id.unwrap_or(logical_id)
}

pub(crate) fn target_presence_from_lookups(
    logical_id: &str,
    captured_runtime_id: Option<&str>,
    by_name: impl FnOnce(&str) -> Result<bool>,
    by_runtime_id: impl FnOnce(&str) -> Result<bool>,
) -> Result<bool> {
    match captured_runtime_id {
        Some(runtime_id) => by_runtime_id(runtime_id),
        None => by_name(logical_id),
    }
}

pub(crate) fn ensure_shared_volume_consumers_stopped(source: &Path) -> Result<()> {
    for binary in ["/usr/bin/docker", "/usr/bin/podman"] {
        for id in container_runtime_all_ids(binary)? {
            if container_runtime_is_running(binary, &id)?
                && container_runtime_has_managed_source_mount(binary, &id, source)?
            {
                bail!(
                    "a running container still uses this shared Compose volume; stop every stack consumer before copying"
                )
            }
        }
    }
    Ok(())
}

pub(crate) fn ensure_managed_volume_copy_source_quiescent(
    shared_scope: Option<&str>,
    source: &Path,
    inspect_consumers: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    if shared_scope.is_some() {
        inspect_consumers(source)
    } else {
        Ok(())
    }
}

pub(crate) fn container_runtime_all_ids(binary: &str) -> Result<Vec<String>> {
    let output = system_command(binary)
        .args(["ps", "--all", "--format", "{{.Names}}"])
        .output()
        .with_context(|| format!("list workloads in {binary} before shared-volume migration"))?;
    if !output.status.success() {
        bail!("container runtime could not confirm shared-volume consumers are stopped")
    }
    let output = std::str::from_utf8(&output.stdout)
        .context("container runtime workload list is not UTF-8")?;
    Ok(output.lines().map(str::to_owned).collect())
}

#[derive(Deserialize)]
pub(crate) struct ContainerRuntimeMount {
    #[serde(rename = "Type", default)]
    pub(crate) mount_type: Option<String>,
    #[serde(rename = "Source")]
    pub(crate) source: String,
}

pub(crate) fn container_runtime_inspect(binary: &str, format: &str, id: &str) -> Result<String> {
    let mut child = system_command(binary)
        .args(["inspect", "--format", format, id])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("inspect managed-volume source workload")?;
    let stdout = child
        .stdout
        .take()
        .context("managed-volume workload inspect stdout was not captured")?;
    let captured = std::thread::spawn(move || drain_bounded(stdout, 64 * 1024));
    let status_result = wait_for_child_with_timeout(
        &mut child,
        Duration::from_secs(30),
        "inspect managed-volume source workload",
    );
    let captured_result = join_capture(captured, "managed-volume workload inspect");
    let status = status_result?;
    let captured = captured_result?;
    if captured.exceeded {
        bail!("managed-volume workload inspection exceeded its response limit")
    }
    if !status.success() {
        bail!("container runtime could not inspect the managed-volume source workload")
    }
    String::from_utf8(captured.bytes).context("managed-volume workload inspection is not UTF-8")
}

pub(crate) fn container_runtime_id_inspect_template(runtime: &ContainerRuntime) -> &'static str {
    match runtime {
        ContainerRuntime::Docker => "{{.Id}}",
        ContainerRuntime::Podman => "{{.ID}}",
    }
}

pub(crate) fn container_runtime_full_id(
    binary: &str,
    runtime: &ContainerRuntime,
    name: &str,
) -> Result<String> {
    let id =
        container_runtime_inspect(binary, container_runtime_id_inspect_template(runtime), name)?;
    let id = id.trim();
    homekhelper_privileged::validate_expected_container_runtime_id(id)?;
    Ok(id.to_ascii_lowercase())
}

pub(crate) fn verify_container_runtime_workload_id(
    binary: &str,
    runtime: &ContainerRuntime,
    runtime_name: &str,
    expected_workload_id: &str,
) -> Result<()> {
    let labels = container_runtime_inspect(binary, "{{json .Config.Labels}}", runtime_name)?;
    let labels = serde_json::from_str::<serde_json::Value>(labels.trim())
        .context("container runtime returned invalid labels while resolving workload identity")?;
    validate_container_runtime_workload_label(&labels, expected_workload_id).with_context(|| {
        format!(
            "{} container {runtime_name} is not bound to workload {expected_workload_id}",
            match runtime {
                ContainerRuntime::Docker => "Docker",
                ContainerRuntime::Podman => "Podman",
            }
        )
    })
}

pub(crate) fn validate_container_runtime_workload_label(
    labels: &serde_json::Value,
    expected_workload_id: &str,
) -> Result<()> {
    let actual = labels
        .as_object()
        .and_then(|labels| labels.get("io.homekhelper.workload-id"))
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow!("container has no HomeKhelper workload identity label"))?;
    if actual != expected_workload_id {
        bail!("container HomeKhelper workload identity does not match the requested workload")
    }
    Ok(())
}

pub(crate) fn verify_container_runtime_identity(expected: &str, actual: &str) -> Result<()> {
    homekhelper_privileged::validate_expected_container_runtime_id(expected)?;
    homekhelper_privileged::validate_expected_container_runtime_id(actual)?;
    if !actual.eq_ignore_ascii_case(expected) {
        bail!("container runtime identity changed after Compose preview; no mutation was made")
    }
    Ok(())
}

pub(crate) fn container_runtime_is_running(binary: &str, id: &str) -> Result<bool> {
    parse_container_runtime_running_state(&container_runtime_inspect(
        binary,
        "{{.State.Running}}",
        id,
    )?)
}

pub(crate) fn verify_expected_container_state(
    binary: &str,
    runtime: &ContainerRuntime,
    name: &str,
    expected_runtime_id: &str,
    expected_state: &ContainerRuntimeState,
) -> Result<()> {
    let actual_runtime_id = container_runtime_full_id(binary, runtime, name)?;
    verify_container_runtime_identity(expected_runtime_id, &actual_runtime_id)?;
    let actual_running = container_runtime_is_running(binary, &actual_runtime_id)?;
    validate_expected_container_running_state(expected_state, actual_running)
}

pub(crate) fn validate_expected_container_running_state(
    expected_state: &ContainerRuntimeState,
    actual_running: bool,
) -> Result<()> {
    let expected_running = matches!(expected_state, ContainerRuntimeState::Running);
    if actual_running == expected_running {
        Ok(())
    } else {
        bail!("container runtime state changed since the Compose operation was planned")
    }
}

pub(crate) fn parse_container_runtime_running_state(output: &str) -> Result<bool> {
    match output.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => bail!("container runtime returned an invalid workload running state"),
    }
}

pub(crate) fn container_runtime_has_managed_source_mount(
    binary: &str,
    id: &str,
    expected_source: &Path,
) -> Result<bool> {
    let output = container_runtime_inspect(binary, "{{json .Mounts}}", id)?;
    container_runtime_mounts_include_source(&output, expected_source)
}

pub(crate) fn managed_container_mount_paths_for_start(
    output: &str,
    roots: &BTreeMap<String, PathBuf>,
    mut validate: impl FnMut(&str, &Path) -> Result<()>,
) -> Result<BTreeSet<String>> {
    let mounts: Option<Vec<ContainerRuntimeMount>> =
        serde_json::from_str(output).context("parse workload mount inventory before start")?;
    let mut used_roots = BTreeSet::new();
    for mount in mounts.unwrap_or_default() {
        match mount.mount_type.as_deref() {
            Some("bind") => {}
            Some("volume" | "tmpfs" | "npipe") => continue,
            Some(_) => bail!("container runtime reported an unsupported mount type"),
            None => bail!("container runtime omitted a mount type before workload start"),
        }
        let source = PathBuf::from(&mount.source);
        if !source.is_absolute() {
            bail!("container runtime reported a relative bind mount source")
        }
        let matching_root = roots
            .iter()
            .filter(|(_, root)| source.starts_with(root))
            .max_by_key(|(_, root)| root.components().count());
        if let Some((root_id, _)) = matching_root {
            validate(root_id, &source)?;
            used_roots.insert(root_id.to_owned());
        }
    }
    Ok(used_roots)
}

/// Before starting a previously-created workload, revalidate every HomeKhelper managed bind
/// mount against the live storage root. This prevents a stopped container from starting against
/// an ordinary directory underneath an absent removable Btrfs mount after reboot or unplug.
#[cfg(target_os = "linux")]
pub(crate) fn managed_container_supervisor_mount_units(
    binary: &str,
    runtime: &ContainerRuntime,
    id: &str,
) -> Result<Option<BTreeSet<String>>> {
    let output = container_runtime_inspect(binary, "{{json .Mounts}}", id)?;
    let roots = configured_managed_volume_roots()?;
    // Discover only roots named by this workload before checking subvolumes: those paths cannot
    // be inspected until an external Btrfs root is mounted. Recovery temporarily suspends the
    // exact HomeKhelper mount Wants edges, verifies the block identity and mount, then restores
    // them without activating dependent workloads before their subvolumes have been checked.
    // This lets an app start its own external disk on demand.
    let declared_roots = managed_container_mount_paths_for_start(&output, &roots, |_, _| Ok(()))?;
    for (root_id, mount_path) in managed_container_root_mount_paths(&declared_roots, &roots)? {
        ensure_managed_root_mounted(&root_id, &mount_path)
            .with_context(|| format!("mount storage root {root_id} for workload {id}"))?;
    }
    let used_roots =
        managed_container_mount_paths_for_start(&output, &roots, |root_id, source| {
            validate_live_managed_container_mount(root_id, source)
        })?;
    if used_roots.is_empty() {
        let paths = container_supervisor_all_paths(id)?;
        let mut store = ContainerSupervisorFileStore;
        let existing_unit = container_supervision::FileStore::read(&mut store, &paths[0])?;
        return container_supervisor_mount_units_for_existing_unit(
            id,
            runtime,
            existing_unit.as_deref(),
        );
    }

    let registry = read_storage_mount_registry()?;
    let mut units = BTreeSet::new();
    for root_id in used_roots {
        let root = roots
            .get(&root_id)
            .context("managed container root disappeared from its registry")?;
        let Some(mount_path) = registered_managed_root_mount_path(&root_id, root)? else {
            continue;
        };
        let record = registry
            .values()
            .find(|record| record.mount_path == mount_path)
            .context("managed volume root has no registered HomeKhelper mount")?;
        if !verify_homekhelper_storage_mount(record)? {
            bail!("managed workload storage mount is unavailable")
        }
        units.insert(storage_mount_unit(&record.mount_path)?);
    }
    Ok(Some(units))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn managed_container_supervisor_mount_units(
    _binary: &str,
    _runtime: &ContainerRuntime,
    _id: &str,
) -> Result<Option<BTreeSet<String>>> {
    Ok(None)
}

#[cfg(target_os = "linux")]
pub(crate) fn container_supervisor_mount_units_for_existing_unit(
    id: &str,
    runtime: &ContainerRuntime,
    existing_unit: Option<&[u8]>,
) -> Result<Option<BTreeSet<String>>> {
    let Some(existing_unit) = existing_unit else {
        return Ok(None);
    };
    supervised_runtime_target(id, runtime, existing_unit)
        .context("existing container unit is not a valid HomeKhelper unit for this workload")?;
    Ok(Some(BTreeSet::new()))
}

#[cfg(target_os = "linux")]
pub(crate) fn ensure_managed_root_mounted(root_id: &str, mount_path: &Path) -> Result<()> {
    let registry = read_storage_mount_registry()?;
    let record = registry
        .values()
        .find(|record| record.mount_path == mount_path)
        .context("managed workload root has no registered HomeKhelper mount")?;
    if verify_homekhelper_storage_mount(record)? {
        return Ok(());
    }
    recover_managed_storage_mount(&homekhelper_privileged::StorageMountRecoveryCommand {
        id: record.id.clone(),
    })
    .with_context(|| format!("recover registered storage mount for root {root_id}"))?;
    if !verify_homekhelper_storage_mount(record)? {
        bail!("managed workload storage mount did not remain active after recovery")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn managed_container_root_mount_paths(
    root_ids: &BTreeSet<String>,
    roots: &BTreeMap<String, PathBuf>,
) -> Result<Vec<(String, PathBuf)>> {
    let mut mount_paths = Vec::new();
    for root_id in root_ids {
        let root = roots
            .get(root_id)
            .context("managed container root disappeared from registry")?;
        if let Some(mount_path) = registered_managed_root_mount_path(root_id, root)? {
            mount_paths.push((root_id.clone(), mount_path));
        }
    }
    Ok(mount_paths)
}

#[cfg(target_os = "linux")]
pub(crate) const CONTAINER_SUPERVISION_UNIT_ROOT: &str = "/etc/systemd/system";

#[cfg(target_os = "linux")]
pub(crate) struct ContainerSupervisorFileStore;

#[cfg(target_os = "linux")]
impl container_supervision::FileStore for ContainerSupervisorFileStore {
    fn read(&mut self, path: &Path) -> Result<Option<Vec<u8>>> {
        validate_container_supervisor_path(path)?;
        let parent = path.parent().context("container unit file has no parent")?;
        match fs::symlink_metadata(parent) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).context("inspect container unit directory"),
            Ok(metadata)
                if metadata.file_type().is_symlink()
                    || !metadata.is_dir()
                    || metadata.uid() != 0
                    || metadata.mode() & 0o022 != 0 =>
            {
                bail!("container unit directory is not securely root-owned")
            }
            Ok(_) => {}
        }
        let metadata = match fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).context("inspect container unit file"),
            Ok(metadata) => metadata,
        };
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o777 != 0o600
            || metadata.nlink() != 1
            || metadata.len() > 16 * 1024
        {
            bail!("container unit file has unsafe owner, mode, type, link count, or size")
        }
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .context("open container unit file without following symlinks")?;
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.read_to_end(&mut bytes)?;
        if !bytes.starts_with(b"# Managed by HomeKhelper. Do not edit.\n") {
            bail!("refusing to change a unit file not owned by HomeKhelper")
        }
        Ok(Some(bytes))
    }

    fn write(&mut self, path: &Path, bytes: &[u8]) -> Result<()> {
        validate_container_supervisor_path(path)?;
        if bytes.len() > 16 * 1024
            || !bytes.starts_with(b"# Managed by HomeKhelper. Do not edit.\n")
        {
            bail!("container unit content is invalid")
        }
        let parent = path.parent().context("container unit file has no parent")?;
        let parent_mode = match fs::symlink_metadata(parent) {
            Ok(metadata)
                if metadata.is_dir()
                    && !metadata.file_type().is_symlink()
                    && metadata.uid() == 0
                    && metadata.mode() & 0o022 == 0
                    && matches!(metadata.mode() & 0o777, 0o750 | 0o755) =>
            {
                metadata.mode() & 0o777
            }
            Ok(_) => 0o755,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0o755,
            Err(error) => return Err(error).context("inspect container supervision directory"),
        };
        ensure_root_owned_directory(parent, parent_mode)?;
        write_root_owned_atomic(path, bytes, 0o600)
    }

    fn remove(&mut self, path: &Path) -> Result<()> {
        validate_container_supervisor_path(path)?;
        if self.read(path)?.is_none() {
            return Ok(());
        }
        fs::remove_file(path).context("remove HomeKhelper container unit file")?;
        sync_directory(path.parent().context("container unit file has no parent")?)
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn validate_container_supervisor_path(path: &Path) -> Result<()> {
    let root = Path::new(CONTAINER_SUPERVISION_UNIT_ROOT);
    if !path.is_absolute() || !path.starts_with(root) || path == root {
        bail!("container supervision file is outside the system unit directory")
    }
    for component in path.components() {
        if matches!(component, Component::ParentDir | Component::CurDir) {
            bail!("container supervision file contains an unsafe path component")
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn container_supervisor_paths(
    id: &str,
    runtime: &ContainerRuntime,
    runtime_id: &str,
    active_mount_units: &BTreeSet<String>,
) -> Result<(PathBuf, Vec<container_supervision::FileChange>)> {
    if !valid_container_component(id) {
        bail!("container supervision id is invalid")
    }
    let root = Path::new(CONTAINER_SUPERVISION_UNIT_ROOT);
    let service_name = container_supervision::unit_name(id)?;
    let service_path = root.join(&service_name);
    let service_content =
        container_supervision::render_unit(id, runtime, runtime_id, active_mount_units)?;
    let mut changes = vec![container_supervision::FileChange {
        path: service_path.clone(),
        content: Some(service_content.into_bytes()),
    }];

    let roots = configured_managed_volume_roots()?;
    let dropin_name = container_supervision::mount_dropin_name(id)?;
    for (root_id, directory) in roots {
        let Some(mount_path) = registered_managed_root_mount_path(&root_id, &directory)? else {
            continue;
        };
        let mount_unit = storage_mount_unit(&mount_path)?;
        let path = root.join(format!("{mount_unit}.d")).join(&dropin_name);
        let content = active_mount_units
            .contains(&mount_unit)
            .then(|| container_supervision::render_mount_wants(&service_name))
            .transpose()?
            .map(String::into_bytes);
        changes.push(container_supervision::FileChange { path, content });
    }
    Ok((service_path, changes))
}

#[cfg(target_os = "linux")]
pub(crate) fn container_supervisor_all_paths(id: &str) -> Result<Vec<PathBuf>> {
    if !valid_container_component(id) {
        bail!("container supervision id is invalid")
    }
    let root = Path::new(CONTAINER_SUPERVISION_UNIT_ROOT);
    let service_name = container_supervision::unit_name(id)?;
    let dropin_name = container_supervision::mount_dropin_name(id)?;
    let mut paths = vec![root.join(service_name)];
    for (root_id, directory) in configured_managed_volume_roots()? {
        let Some(mount_path) = registered_managed_root_mount_path(&root_id, &directory)? else {
            continue;
        };
        let mount_unit = storage_mount_unit(&mount_path)?;
        paths.push(root.join(format!("{mount_unit}.d")).join(&dropin_name));
    }
    let service = paths.remove(0);
    paths.sort();
    paths.dedup();
    let mut all = Vec::with_capacity(paths.len() + 1);
    all.push(service);
    all.extend(paths);
    Ok(all)
}

#[cfg(target_os = "linux")]
pub(crate) fn reload_systemd_units() -> Result<()> {
    let status = system_command("/usr/bin/systemctl")
        .arg("daemon-reload")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("reload HomeKhelper systemd workload dependencies")?;
    if !status.success() {
        bail!("systemd refused to reload HomeKhelper workload dependencies")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn systemd_container_action(action: &str, unit: &str) -> Result<()> {
    if !matches!(action, "start" | "restart" | "stop")
        || !unit.starts_with("homekhelper-container-")
        || !unit.ends_with(".service")
        || !unit
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        bail!("HomeKhelper systemd container action is invalid")
    }
    let status = system_command("/usr/bin/systemctl")
        .args([action, unit])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .with_context(|| format!("{action} supervised HomeKhelper container"))?;
    if !status.success() {
        bail!("systemd refused to {action} the supervised HomeKhelper container")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn systemd_container_unit_is_active(unit: &str) -> Result<bool> {
    if !unit.starts_with("homekhelper-container-")
        || !unit.ends_with(".service")
        || !unit
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        bail!("HomeKhelper systemd container unit name is invalid")
    }
    let output = system_command("/usr/bin/systemctl")
        .args(["show", "--property=ActiveState", "--value", unit])
        .output()
        .context("inspect supervised HomeKhelper container state")?;
    if !output.status.success() {
        bail!("could not inspect supervised HomeKhelper container state")
    }
    match std::str::from_utf8(&output.stdout)
        .context("systemd returned a non-UTF-8 container unit state")?
        .trim()
    {
        "active" => Ok(true),
        "inactive" => Ok(false),
        state => bail!("supervised HomeKhelper container has unexpected systemd state {state:?}"),
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn validate_loaded_container_unit_target(
    output: &str,
    runtime: &ContainerRuntime,
    expected_runtime_id: &str,
) -> Result<()> {
    homekhelper_privileged::validate_expected_container_runtime_id(expected_runtime_id)?;
    let binary = binary_for_container_runtime(runtime);
    let mut path = None;
    let mut argv = None;
    for field in output
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .split(';')
    {
        let field = field.trim();
        if let Some(value) = field.strip_prefix("path=")
            && path.replace(value.trim()).is_some()
        {
            bail!("loaded container service has multiple ExecStart paths")
        }
        if let Some(value) = field.strip_prefix("argv[]=")
            && argv.replace(value.trim()).is_some()
        {
            bail!("loaded container service has multiple ExecStart argument lists")
        }
    }
    if path != Some(binary)
        || argv != Some(format!("{binary} start {expected_runtime_id}").as_str())
    {
        bail!("loaded container service does not start the expected runtime object")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn stop_container_runtime(runtime: &ContainerRuntime, id: &str) -> Result<()> {
    if !valid_container_component(id) {
        bail!("container id is invalid")
    }
    let binary = match runtime {
        ContainerRuntime::Docker => "/usr/bin/docker",
        ContainerRuntime::Podman => "/usr/bin/podman",
    };
    let status = system_command(binary)
        .args(["stop", "--time", "10", id])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .context("stop container outside an inactive systemd unit")?;
    if !status.success() {
        bail!("container runtime refused to stop the supervised workload")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn restore_container_supervisor_snapshot(
    store: &mut ContainerSupervisorFileStore,
    snapshot: &[container_supervision::FileChange],
) -> Result<()> {
    container_supervision::restore_file_changes(store, snapshot)?;
    reload_systemd_units()
}

#[cfg(target_os = "linux")]
pub(crate) fn canonicalized_container_supervisor_snapshot(
    id: &str,
    runtime: &ContainerRuntime,
    runtime_id: &str,
    original: &[container_supervision::FileChange],
) -> Result<Vec<container_supervision::FileChange>> {
    let mut snapshot = original.to_vec();
    if let Some(unit) = snapshot.first_mut()
        && let Some(content) = unit.content.as_deref()
    {
        let mount_units = supervised_mount_units_from_content(content)?;
        unit.content = Some(
            container_supervision::render_unit(id, runtime, runtime_id, &mount_units)?.into_bytes(),
        );
    }
    Ok(snapshot)
}

#[cfg(target_os = "linux")]
pub(crate) fn start_supervised_container(
    id: &str,
    runtime: &ContainerRuntime,
    runtime_id: &str,
    mount_units: &BTreeSet<String>,
) -> Result<()> {
    let (unit_path, changes) = container_supervisor_paths(id, runtime, runtime_id, mount_units)?;
    let mut store = ContainerSupervisorFileStore;
    let snapshot = container_supervision::apply_file_changes(&mut store, &changes)?;
    let unit = unit_path
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .context("HomeKhelper workload unit name is not UTF-8")?;
    if let Err(error) =
        reload_systemd_units().and_then(|()| systemd_container_action("restart", unit))
    {
        // A replacement may have taken over the logical workload name while the previous
        // runtime identity is still held under its rollback name. In that case restoring the
        // old unit would make the exact replacement impossible to remove during rollback. Keep
        // the new unit only when a fresh runtime inspection proves that the public name still
        // resolves to the exact ID this request was authorized for.
        let keep_requested_unit =
            container_runtime_full_id(binary_for_container_runtime(runtime), runtime, id)
                .is_ok_and(|current| {
                    !should_restore_supervisor_after_failed_start(
                        id,
                        runtime,
                        runtime_id,
                        &current,
                        snapshot.first().and_then(|file| file.content.as_deref()),
                    )
                });
        if keep_requested_unit {
            return Err(error).context(
                "supervised container start failed; requested runtime identity is still current and its unit was retained",
            );
        }
        return match restore_container_supervisor_snapshot(&mut store, &snapshot) {
            Ok(()) => Err(error).context("supervised container start failed; prior unit state restored"),
            Err(rollback_error) => Err(error).context(format!(
                "supervised container start failed and unit rollback also failed: {rollback_error:#}"
            )),
        };
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn binary_for_container_runtime(runtime: &ContainerRuntime) -> &'static str {
    match runtime {
        ContainerRuntime::Docker => "/usr/bin/docker",
        ContainerRuntime::Podman => "/usr/bin/podman",
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn should_restore_supervisor_after_failed_start(
    id: &str,
    runtime: &ContainerRuntime,
    requested_runtime_id: &str,
    current_runtime_id: &str,
    previous_unit: Option<&[u8]>,
) -> bool {
    if current_runtime_id != requested_runtime_id {
        return true;
    }
    let Some(previous_unit) = previous_unit else {
        return false;
    };
    match supervised_runtime_target(id, runtime, previous_unit) {
        Some(previous_runtime_id) => {
            previous_runtime_id.eq_ignore_ascii_case(requested_runtime_id)
                || previous_runtime_id == id
        }
        None => true,
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn stop_supervised_container(
    id: &str,
    runtime: &ContainerRuntime,
    runtime_id: &str,
    container_running: bool,
) -> Result<bool> {
    homekhelper_privileged::validate_expected_container_runtime_id(runtime_id)?;
    let paths = container_supervisor_all_paths(id)?;
    let mut store = ContainerSupervisorFileStore;
    let original = container_supervision::snapshot_files(&mut store, &paths)?;
    if original.iter().all(|file| file.content.is_none()) {
        return Ok(false);
    }
    let unit_exists = original.first().is_some_and(|file| file.content.is_some());
    if !unit_exists {
        return Ok(false);
    }
    if let Some(content) = original.first().and_then(|file| file.content.as_deref()) {
        validate_supervised_runtime_content(id, runtime, runtime_id, content)?;
    }
    let rollback_snapshot =
        canonicalized_container_supervisor_snapshot(id, runtime, runtime_id, &original)?;
    let service_name = paths[0]
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .context("HomeKhelper workload unit name is not UTF-8")?;
    let mount_units = original
        .first()
        .and_then(|file| file.content.as_deref())
        .map(supervised_mount_units_from_content)
        .transpose()?
        .unwrap_or_default();
    let unit_change = original
        .first()
        .filter(|file| file.content.is_some())
        .map(|file| {
            Ok::<_, anyhow::Error>(container_supervision::FileChange {
                path: file.path.clone(),
                content: Some(
                    container_supervision::render_unit(id, runtime, runtime_id, &mount_units)?
                        .into_bytes(),
                ),
            })
        })
        .transpose()?;
    let mut changes = unit_change.into_iter().collect::<Vec<_>>();
    changes.extend(
        paths[1..]
            .iter()
            .cloned()
            .map(|path| container_supervision::FileChange {
                path,
                content: None,
            }),
    );
    if let Err(error) = container_supervision::apply_file_changes(&mut store, &changes) {
        return match restore_container_supervisor_snapshot(&mut store, &rollback_snapshot) {
            Ok(()) => Err(error).context("container stop unit update failed; pinned unit restored"),
            Err(rollback_error) => Err(error).context(format!(
                "container stop unit update failed and pinned rollback also failed: {rollback_error:#}"
            )),
        };
    }
    let result = reload_systemd_units().and_then(|()| {
        if !unit_exists {
            return Ok(());
        }
        match container_supervision::choose_stop_action(
            systemd_container_unit_is_active(service_name)?,
            container_running,
        ) {
            container_supervision::StopAction::Systemd => {
                systemd_container_action("stop", service_name)
            }
            container_supervision::StopAction::Runtime => {
                stop_container_runtime(runtime, runtime_id)
            }
            container_supervision::StopAction::Noop => Ok(()),
        }
    });
    if let Err(error) = result {
        return match restore_container_supervisor_snapshot(&mut store, &rollback_snapshot) {
            Ok(()) => Err(error).context("container stop failed; mount restart links restored"),
            Err(rollback_error) => Err(error).context(format!(
                "container stop failed and mount-link rollback also failed: {rollback_error:#}"
            )),
        };
    }
    Ok(true)
}

#[cfg(target_os = "linux")]
pub(crate) fn remove_supervised_container(
    binary: &str,
    id: &str,
    runtime: &ContainerRuntime,
    runtime_id: &str,
) -> Result<bool> {
    homekhelper_privileged::validate_expected_container_runtime_id(runtime_id)?;
    let paths = container_supervisor_all_paths(id)?;
    let mut store = ContainerSupervisorFileStore;
    let original = container_supervision::snapshot_files(&mut store, &paths)?;
    if original.iter().all(|file| file.content.is_none()) {
        return Ok(false);
    }
    let unit_content = original.first().and_then(|unit| unit.content.as_deref());
    let unit_exists = unit_content.is_some();
    if let Some(content) = unit_content {
        validate_supervised_runtime_content(id, runtime, runtime_id, content)?;
    }
    let rollback_snapshot =
        canonicalized_container_supervisor_snapshot(id, runtime, runtime_id, &original)?;
    let service_name = paths[0]
        .file_name()
        .and_then(std::ffi::OsStr::to_str)
        .context("HomeKhelper workload unit name is not UTF-8")?;
    let mount_units = unit_content
        .map(supervised_mount_units_from_content)
        .transpose()?
        .unwrap_or_default();
    let service_change = if unit_content.is_some() {
        Some(container_supervision::FileChange {
            path: paths[0].clone(),
            content: Some(
                container_supervision::render_unit(id, runtime, runtime_id, &mount_units)?
                    .into_bytes(),
            ),
        })
    } else {
        None
    };
    let mut wants_changes = service_change.into_iter().collect::<Vec<_>>();
    wants_changes.extend(paths[1..].iter().cloned().map(|path| {
        container_supervision::FileChange {
            path,
            content: None,
        }
    }));
    if let Err(error) = container_supervision::apply_file_changes(&mut store, &wants_changes) {
        return match restore_container_supervisor_snapshot(&mut store, &rollback_snapshot) {
            Ok(()) => Err(error).context("container removal unit update failed; pinned unit restored"),
            Err(rollback_error) => Err(error).context(format!(
                "container removal unit update failed and pinned rollback also failed: {rollback_error:#}"
            )),
        };
    }
    let stop_result = reload_systemd_units().and_then(|()| {
        if unit_exists {
            systemd_container_action("stop", service_name)
        } else {
            Ok(())
        }
    });
    if let Err(error) = stop_result {
        return match restore_container_supervisor_snapshot(&mut store, &rollback_snapshot) {
            Ok(()) => Err(error).context("container removal stop failed; unit state restored"),
            Err(rollback_error) => Err(error).context(format!(
                "container removal stop failed and unit rollback also failed: {rollback_error:#}"
            )),
        };
    }

    let remove_changes = paths
        .iter()
        .cloned()
        .map(|path| container_supervision::FileChange {
            path,
            content: None,
        })
        .collect::<Vec<_>>();
    if let Err(error) = container_supervision::apply_file_changes(&mut store, &remove_changes)
        .and_then(|_| reload_systemd_units())
    {
        return match restore_container_supervisor_snapshot(&mut store, &rollback_snapshot) {
            Ok(()) => Err(error).context("container unit cleanup failed; unit state restored"),
            Err(rollback_error) => Err(error).context(format!(
                "container unit cleanup failed and unit rollback also failed: {rollback_error:#}"
            )),
        };
    }

    let exists = match container_runtime_has_runtime_id(binary, runtime_id) {
        Ok(exists) => exists,
        Err(error) => {
            return match restore_container_supervisor_snapshot(&mut store, &rollback_snapshot) {
                Ok(()) => Err(error).context("container lookup failed; prior unit state restored"),
                Err(rollback_error) => Err(error).context(format!(
                    "container lookup failed and unit rollback also failed: {rollback_error:#}"
                )),
            };
        }
    };
    if exists {
        let result = system_command(binary)
            .args(["rm", "--force", runtime_id])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("remove supervised container workload");
        let error = match result {
            Ok(status) if status.success() => None,
            Ok(_) => Some(anyhow::anyhow!(
                "container runtime refused to remove workload"
            )),
            Err(error) => Some(error),
        };
        if let Some(error) = error {
            return match restore_container_supervisor_snapshot(&mut store, &rollback_snapshot) {
                Ok(()) => Err(error).context("container removal failed; prior unit state restored"),
                Err(rollback_error) => Err(error).context(format!(
                    "container removal failed and unit rollback also failed: {rollback_error:#}"
                )),
            };
        }
    }
    Ok(true)
}

#[cfg(target_os = "linux")]
pub(crate) fn validate_supervised_runtime_content(
    id: &str,
    runtime: &ContainerRuntime,
    runtime_id: &str,
    content: &[u8],
) -> Result<()> {
    let target = supervised_runtime_target(id, runtime, content)
        .context("container service unit runtime does not match the requested workload")?;
    if !target.eq_ignore_ascii_case(runtime_id) && target != id {
        bail!("container service unit runtime does not match the requested workload")
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn supervised_runtime_target<'a>(
    id: &str,
    runtime: &ContainerRuntime,
    content: &'a [u8],
) -> Option<&'a str> {
    let content = std::str::from_utf8(content).ok()?;
    if !content.starts_with("# Managed by HomeKhelper. Do not edit.\n") {
        return None;
    }
    let binary = binary_for_container_runtime(runtime);
    let mut start_target = None;
    let mut stop_target = None;
    for line in content.lines() {
        if let Some(target) = line.strip_prefix(&format!("ExecStart={binary} start "))
            && start_target.replace(target).is_some()
        {
            return None;
        }
        if let Some(target) = line.strip_prefix(&format!("ExecStop={binary} stop --time 10 "))
            && stop_target.replace(target).is_some()
        {
            return None;
        }
    }
    let target = start_target?;
    if stop_target? != target
        || (target != id
            && homekhelper_privileged::validate_expected_container_runtime_id(target).is_err())
    {
        return None;
    }
    Some(target)
}

#[cfg(target_os = "linux")]
pub(crate) fn supervised_mount_units_from_content(content: &[u8]) -> Result<BTreeSet<String>> {
    let content = std::str::from_utf8(content).context("container service unit is not UTF-8")?;
    let mut units = BTreeSet::new();
    for line in content.lines() {
        if let Some(value) = line.strip_prefix("BindsTo=") {
            for unit in value.split_whitespace() {
                if !container_supervision::valid_mount_unit(unit) {
                    bail!("container service unit contains an invalid mount dependency")
                }
                units.insert(unit.to_owned());
            }
        }
    }
    Ok(units)
}

pub(crate) fn validate_live_managed_container_mount(root_id: &str, source: &Path) -> Result<()> {
    let root = managed_volume_root(Some(root_id))?;
    let (container_id, volume_id) = managed_volume_mount_identity(&root, source)?;
    let relative = source.strip_prefix(&root)?;
    let shared = relative.components().count() == 3;
    let container_parent = if shared {
        root.join(".homekhelper-shared")
    } else {
        root.clone()
    };
    if shared {
        let metadata = fs::symlink_metadata(&container_parent)
            .context("inspect managed shared-volume root before start")?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("managed shared-volume root is not a real directory")
        }
        if fs::canonicalize(&container_parent)?.parent() != Some(root.as_path()) {
            bail!("managed shared-volume root escaped its registered storage root")
        }
    }
    let container_root = container_parent.join(container_id);
    let volume_path = container_root.join(volume_id);
    let btrfs = filesystem_is_btrfs(&root)?;
    let container_metadata = fs::symlink_metadata(&container_root)
        .context("inspect managed workload container storage before start")?;
    if container_metadata.file_type().is_symlink() || !container_metadata.is_dir() {
        bail!("managed workload container storage is not a real directory")
    }
    let canonical_container = fs::canonicalize(&container_root)?;
    if canonical_container.parent() != Some(container_parent.as_path()) {
        bail!("managed workload container storage escaped its registered root")
    }
    if btrfs {
        ensure_btrfs_subvolume(&canonical_container)?;
    }

    let volume_metadata = fs::symlink_metadata(&volume_path)
        .context("inspect managed workload volume before start")?;
    if volume_metadata.file_type().is_symlink() || !volume_metadata.is_dir() {
        bail!("managed workload volume is not a real directory")
    }
    let canonical_volume = fs::canonicalize(&volume_path)?;
    if canonical_volume.parent() != Some(canonical_container.as_path()) {
        bail!("managed workload volume escaped its container storage")
    }
    if btrfs {
        validate_existing_managed_subvolume(&canonical_volume, &canonical_container)?;
        ensure_no_nested_btrfs_subvolumes(&canonical_volume)?;
    }
    Ok(())
}

pub(crate) fn managed_volume_mount_identity(
    root: &Path,
    source: &Path,
) -> Result<(String, String)> {
    let relative = source
        .strip_prefix(root)
        .context("managed workload bind mount is outside its registered root")?;
    let components: Vec<_> = relative.components().collect();
    let (container_id, volume_id) = match components.as_slice() {
        [
            Component::Normal(container_id),
            Component::Normal(volume_id),
        ] => (*container_id, *volume_id),
        [
            Component::Normal(shared_root),
            Component::Normal(scope),
            Component::Normal(volume_id),
        ] if *shared_root == ".homekhelper-shared" => (*scope, *volume_id),
        _ => bail!("managed workload bind mount is not one exact app volume"),
    };
    let container_id = container_id.to_string_lossy();
    let volume_id = volume_id.to_string_lossy();
    if !valid_container_component(&container_id) || !valid_container_component(&volume_id) {
        bail!("managed workload bind mount has an invalid app volume identity")
    }
    Ok((container_id.into_owned(), volume_id.into_owned()))
}

pub(crate) fn container_runtime_mounts_include_source(
    output: &str,
    expected_source: &Path,
) -> Result<bool> {
    // A running workload may expose the volume through a bind mount of its parent directory.
    // Exact path equality would miss that consumer and allow a shared-volume copy or retirement
    // to race with writes through the parent mount.
    container_runtime_mounts_overlap_source(output, expected_source)
}

pub(crate) fn container_runtime_mounts_overlap_source(
    output: &str,
    expected_source: &Path,
) -> Result<bool> {
    let mounts: Option<Vec<ContainerRuntimeMount>> =
        serde_json::from_str(output).context("parse managed-volume workload mount inventory")?;
    let expected_source = fs::canonicalize(expected_source)
        .context("canonicalize managed-volume source subvolume")?;
    for mount in mounts.unwrap_or_default() {
        let source = PathBuf::from(mount.source);
        if !source.is_absolute() {
            bail!("container runtime returned a relative bind mount")
        }
        let source = canonicalize_allow_missing_suffix(&source)?;
        if source.starts_with(&expected_source) || expected_source.starts_with(&source) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Resolve an absolute path even when its final bind-mount components have not been created.
/// Canonicalize each existing prefix to resolve symlinks, while normalizing `.` and `..` as the
/// path is walked. This also handles stopped containers whose missing bind source contains a
/// parent component that would resolve back into a managed subvolume if the runtime recreates it.
pub(crate) fn canonicalize_allow_missing_suffix(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        bail!("bind-mount path is not absolute")
    }

    let mut resolved = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir => resolved.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                if !resolved.pop() {
                    resolved.push(Path::new("/"));
                }
            }
            Component::Normal(name) => resolved.push(name),
            Component::Prefix(_) => bail!("bind-mount path has an unsupported prefix"),
        }

        match fs::canonicalize(&resolved) {
            Ok(canonical) => resolved = canonical,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("canonicalize bind-mount path prefix"),
        }
    }
    Ok(resolved)
}

/// Inspect only the runtime's compact network map before connecting or disconnecting a workload.
/// This makes the typed attachment operations retry-safe without exposing full container inspect
/// data or accepting caller-provided runtime arguments.
pub(crate) fn container_network_is_attached(
    binary: &str,
    container: &str,
    network: &str,
) -> Result<bool> {
    let mut command = system_command(binary);
    command
        .args([
            "inspect",
            "--format",
            "{{json .NetworkSettings.Networks}}",
            container,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command
        .spawn()
        .with_context(|| format!("inspect container network attachment for {container}"))?;
    let stdout = child
        .stdout
        .take()
        .context("container network inspection stdout was not captured")?;
    let stdout_capture = std::thread::spawn(move || drain_bounded(stdout, 32 * 1024));
    let status_result = wait_for_child_with_timeout(
        &mut child,
        Duration::from_secs(30),
        &format!("container network inspection for {container}"),
    );
    let stdout_result = join_capture(stdout_capture, "container network inspection");
    let status = status_result?;
    let stdout = stdout_result?;
    if stdout.exceeded {
        bail!("container network inspection output exceeds its limit")
    }
    if !status.success() {
        bail!("container network inspection failed")
    }
    network_map_contains(&stdout.bytes, network)
}

pub(crate) fn network_map_contains(output: &[u8], network: &str) -> Result<bool> {
    let networks: serde_json::Value = serde_json::from_slice(output)
        .context("container runtime returned invalid network inspection JSON")?;
    Ok(networks
        .as_object()
        .is_some_and(|networks| networks.contains_key(network)))
}
