//! Validate containers.

use super::*;

#[cfg(test)]
pub(crate) fn validate_container_request(
    action: &ContainerAction,
    id: Option<&str>,
    image: Option<&str>,
    devices: &[ContainerDevice],
    ports: &[ContainerPort],
    volumes: &[ContainerVolume],
    network: Option<&str>,
) -> Result<()> {
    validate_container_request_with_confirmation(
        action, id, image, devices, ports, volumes, network, None,
    )
}

pub(crate) fn validate_container_environment(environment: &[ContainerEnvironment]) -> Result<()> {
    if environment.len() > MAX_CONTAINER_ENVIRONMENT_VARIABLES {
        bail!("too many container environment variables")
    }
    let mut names = BTreeSet::new();
    let mut total_bytes = 0usize;
    for variable in environment {
        let mut bytes = variable.name.bytes();
        let valid_name = bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
            && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
        if !valid_name || variable.name.len() > 128 || !names.insert(&variable.name) {
            bail!("container environment variable name is invalid or duplicated")
        }
        if variable.value.as_bytes().contains(&0) {
            bail!("container environment value contains a null byte")
        }
        total_bytes = total_bytes
            .checked_add(variable.name.len())
            .and_then(|size| size.checked_add(variable.value.len()))
            .context("container environment size overflows")?;
        if total_bytes > MAX_CONTAINER_ENVIRONMENT_BYTES {
            bail!("container environment exceeds its size limit")
        }
    }
    Ok(())
}

/// Bound an image command as individual UTF-8 argv entries. These values are appended after the
/// immutable image reference and never pass through a shell, command string, or environment
/// expansion. Keep this separate from the host helper's fixed runtime command.
pub fn validate_container_command(command: &[String], allowed: bool) -> Result<()> {
    if !allowed && !command.is_empty() {
        bail!("container command is only valid during create")
    }
    if command.len() > MAX_CONTAINER_COMMAND_ARGUMENTS {
        bail!("container command has too many arguments")
    }
    let mut total_bytes = 0usize;
    for argument in command {
        if argument.is_empty()
            || argument.len() > MAX_CONTAINER_COMMAND_ARGUMENT_BYTES
            || argument.contains('\0')
        {
            bail!("container command argument is invalid")
        }
        total_bytes = total_bytes
            .checked_add(argument.len())
            .context("container command size overflows")?;
        if total_bytes > MAX_CONTAINER_COMMAND_BYTES {
            bail!("container command exceeds its size limit")
        }
    }
    Ok(())
}

/// Validate files that may be initialized in freshly prepared managed volumes. Only one
/// filename component is accepted; no path, device, host mount, or overwrite interface crosses
/// the privileged boundary.
pub fn validate_container_seed_files(
    seed_files: &[ContainerSeedFile],
    volumes: &[ContainerVolume],
    allowed: bool,
) -> Result<()> {
    if !allowed && !seed_files.is_empty() {
        bail!("container seed files are only valid during create")
    }
    if seed_files.len() > MAX_CONTAINER_SEED_FILES {
        bail!("too many container seed files")
    }
    let mut total = 0usize;
    let mut destinations = BTreeSet::new();
    for seed in seed_files {
        if !volumes.iter().any(|volume| volume.name == seed.volume_name)
            || seed.volume_name.is_empty()
            || seed.volume_name.len() > 64
            || !seed
                .volume_name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            || seed.filename.is_empty()
            || seed.filename.len() > 128
            || seed.filename == "."
            || seed.filename == ".."
            || !seed
                .filename
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            || seed.contents.contains('\0')
            || seed.contents.len() > MAX_CONTAINER_SEED_FILE_BYTES
            || !destinations.insert((seed.volume_name.as_str(), seed.filename.as_str()))
        {
            bail!("container seed file is invalid")
        }
        total = total
            .checked_add(seed.contents.len())
            .context("container seed file size overflows")?;
        if total > MAX_CONTAINER_SEED_BYTES {
            bail!("container seed files exceed their size limit")
        }
    }
    Ok(())
}

pub fn validate_container_tmpfs_mounts(mounts: &[ContainerTmpfs], allowed: bool) -> Result<()> {
    if !allowed && !mounts.is_empty() {
        bail!("container tmpfs mounts are only valid during create")
    }
    if mounts.len() > 2 {
        bail!("too many container tmpfs mounts")
    }
    let mut paths = BTreeSet::new();
    for mount in mounts {
        if !matches!(mount.mount_path.as_str(), "/tmp" | "/var/run/headscale")
            || !(1..=64).contains(&mount.size_mib)
            || !paths.insert(mount.mount_path.as_str())
        {
            bail!("container tmpfs mount is invalid")
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[cfg(test)]
pub(crate) fn validate_container_request_with_confirmation(
    action: &ContainerAction,
    id: Option<&str>,
    image: Option<&str>,
    devices: &[ContainerDevice],
    ports: &[ContainerPort],
    volumes: &[ContainerVolume],
    network: Option<&str>,
    confirmation: Option<&str>,
) -> Result<()> {
    validate_container_request_with_new_id_and_confirmation(
        action,
        id,
        None,
        image,
        devices,
        ports,
        volumes,
        &[],
        network,
        confirmation,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_container_request_with_new_id_and_confirmation(
    action: &ContainerAction,
    id: Option<&str>,
    new_id: Option<&str>,
    image: Option<&str>,
    devices: &[ContainerDevice],
    ports: &[ContainerPort],
    volumes: &[ContainerVolume],
    command: &[String],
    network: Option<&str>,
    confirmation: Option<&str>,
) -> Result<()> {
    if matches!(
        action,
        ContainerAction::List | ContainerAction::ImageList | ContainerAction::NetworkList
    ) && id.is_none()
        && new_id.is_none()
        && image.is_none()
        && devices.is_empty()
        && ports.is_empty()
        && volumes.is_empty()
        && command.is_empty()
        && network.is_none()
        && confirmation.is_none()
    {
        return Ok(());
    }
    if matches!(action, ContainerAction::PullImage)
        && id.is_none()
        && new_id.is_none()
        && image.is_some_and(|image| validate_container_image(image).is_ok())
        && devices.is_empty()
        && ports.is_empty()
        && volumes.is_empty()
        && command.is_empty()
        && network.is_none()
        && confirmation.is_none()
    {
        return Ok(());
    }
    let Some(id) = id else {
        bail!("container id is required")
    };
    if matches!(
        action,
        ContainerAction::List | ContainerAction::ImageList | ContainerAction::NetworkList
    ) || !valid_container_identifier(id)
    {
        bail!("invalid typed container request")
    }
    match action {
        ContainerAction::Create => {
            validate_container_image(image.context("container image is required")?)?;
            validate_container_devices(devices)?;
            validate_container_ports(ports)?;
            validate_container_volumes(volumes)?;
            validate_container_command(command, true)?;
            if new_id.is_some()
                || confirmation.is_some()
                || network.is_some_and(|network| !valid_container_identifier(network))
            {
                bail!("container network is invalid")
            }
            Ok(())
        }
        ContainerAction::NetworkCreate | ContainerAction::NetworkRemove
            if image.is_none()
                && devices.is_empty()
                && ports.is_empty()
                && volumes.is_empty()
                && command.is_empty()
                && network.is_none()
                && new_id.is_none()
                && confirmation.is_none() =>
        {
            Ok(())
        }
        ContainerAction::NetworkConnect | ContainerAction::NetworkDisconnect
            if image.is_none()
                && devices.is_empty()
                && ports.is_empty()
                && volumes.is_empty()
                && command.is_empty()
                && new_id.is_none()
                && network.is_some_and(valid_container_identifier)
                && confirmation.is_none() =>
        {
            Ok(())
        }
        ContainerAction::Rename
            if image.is_none()
                && new_id.is_some_and(valid_container_identifier)
                && new_id != Some(id)
                && devices.is_empty()
                && ports.is_empty()
                && volumes.is_empty()
                && network.is_none()
                && confirmation.is_none() =>
        {
            Ok(())
        }
        ContainerAction::Start
        | ContainerAction::Stop
        | ContainerAction::Restart
        | ContainerAction::Remove
        | ContainerAction::Logs
        | ContainerAction::Inspect
        | ContainerAction::Stats
            if image.is_none()
                && devices.is_empty()
                && ports.is_empty()
                && volumes.is_empty()
                && network.is_none()
                && new_id.is_none()
                && confirmation.is_none() =>
        {
            Ok(())
        }
        ContainerAction::ImageRemove
            if image.is_none()
                && id.len() == 64
                && id.bytes().all(|byte| byte.is_ascii_hexdigit())
                && devices.is_empty()
                && ports.is_empty()
                && volumes.is_empty()
                && command.is_empty()
                && network.is_none()
                && new_id.is_none()
                && confirmation
                    .is_some_and(|value| value == format!("REMOVE IMAGE sha256:{id}")) =>
        {
            Ok(())
        }
        ContainerAction::PurgeManagedVolumes => {
            bail!("managed-volume purge requires the receipt-based request protocol")
        }
        ContainerAction::SetManagedVolumeCompression
            if image.is_none()
                && devices.is_empty()
                && ports.is_empty()
                && network.is_none()
                && new_id.is_none()
                && volumes.len() == 1
                && validate_container_volumes(volumes).is_ok()
                && confirmation.is_some_and(|value| {
                    value
                        == format!(
                            "SET MANAGED VOLUME COMPRESSION {id}/{} {}",
                            volumes[0].name,
                            compression_confirmation_name(volumes[0].btrfs_compression.as_ref())
                        )
                }) =>
        {
            Ok(())
        }
        ContainerAction::RecompressManagedVolume
            if image.is_none()
                && devices.is_empty()
                && ports.is_empty()
                && network.is_none()
                && new_id.is_none()
                && volumes.len() == 1
                && validate_container_volumes(volumes).is_ok()
                && volumes[0].btrfs_compression.is_some()
                && confirmation.is_some_and(|value| {
                    value
                        == format!(
                            "RECOMPRESS MANAGED VOLUME {id}/{} {}",
                            volumes[0].name,
                            compression_name(
                                volumes[0].btrfs_compression.as_ref().expect("checked")
                            )
                        )
                }) =>
        {
            Ok(())
        }
        _ => bail!("invalid typed container request"),
    }
}

pub fn validate_managed_volume_purge_request(
    request_id: Uuid,
    container: &str,
    volumes: &[ContainerVolume],
    confirmation: &str,
) -> Result<()> {
    if request_id.is_nil() || !valid_container_identifier(container) {
        bail!("managed-volume purge request identity is invalid")
    }
    if volumes.is_empty() || volumes.len() > 32 {
        bail!("managed-volume purge requires between 1 and 32 volumes")
    }
    validate_container_volumes(volumes)?;
    let mut unique = BTreeSet::new();
    for volume in volumes {
        let key = (volume.shared_scope.as_deref(), volume.name.as_str());
        if !unique.insert(key) {
            bail!("managed-volume purge contains duplicate volume identity")
        }
    }
    if confirmation != format!("PURGE MANAGED VOLUMES {container}") {
        bail!("managed-volume purge confirmation does not match")
    }
    Ok(())
}

pub(crate) fn compression_name(compression: &ContainerVolumeBtrfsCompression) -> &'static str {
    match compression {
        ContainerVolumeBtrfsCompression::Zstd => "zstd",
        ContainerVolumeBtrfsCompression::Lzo => "lzo",
        ContainerVolumeBtrfsCompression::Zlib => "zlib",
    }
}

pub(crate) fn compression_confirmation_name(
    compression: Option<&ContainerVolumeBtrfsCompression>,
) -> &'static str {
    compression.map(compression_name).unwrap_or("default")
}

pub(crate) fn valid_container_identifier(value: &str) -> bool {
    !value.is_empty()
        && !matches!(value, "." | "..")
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Docker and Podman expose immutable full IDs as 64 hexadecimal characters. A short or
/// name-shaped value is not accepted here because it can resolve ambiguously after replacement.
pub fn validate_expected_container_runtime_id(value: &str) -> Result<()> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("expected container runtime ID must be a full 64-character hexadecimal ID")
    }
    Ok(())
}

pub fn validate_container_runtime_state_precondition(
    action: &ContainerAction,
    expected_runtime_id: Option<&str>,
    expected_runtime_state: Option<&ContainerRuntimeState>,
) -> Result<()> {
    if expected_runtime_state.is_none() {
        return Ok(());
    }
    if !matches!(
        action,
        ContainerAction::Start
            | ContainerAction::Stop
            | ContainerAction::Remove
            | ContainerAction::Rename
    ) {
        bail!("expected runtime state is only valid for start, stop, remove, or rename")
    }
    let runtime_id =
        expected_runtime_id.context("expected runtime state requires an expected runtime ID")?;
    validate_expected_container_runtime_id(runtime_id)
}

pub(crate) fn valid_managed_volume_identifier(value: &str) -> bool {
    valid_container_identifier(value)
        && !matches!(value, "." | "..")
        && !value.starts_with("homekhelper-copy-")
}

pub(crate) fn validate_managed_volume_copy_scope(
    container: &str,
    scope: Option<&str>,
) -> Result<()> {
    if let Some(scope) = scope
        && (!valid_container_identifier(scope) || scope != container)
    {
        bail!("shared managed-volume scope must match its stack identity")
    }
    Ok(())
}

pub(crate) fn validate_container_devices(devices: &[ContainerDevice]) -> Result<()> {
    if devices.len() > 16 {
        bail!("too many container device grants")
    }
    let mut seen = std::collections::BTreeSet::new();
    for device in devices {
        let path = &device.host_path;
        if !path.starts_with("/dev/")
            || path == Path::new("/dev")
            || !(3..=4).contains(&path.components().count())
            || path
                .components()
                .any(|component| matches!(component, Component::ParentDir | Component::CurDir))
            || !seen.insert(path)
            || !path.file_name().is_some_and(|name| {
                name.as_encoded_bytes()
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            })
        {
            bail!("container device grant is invalid")
        }
    }
    Ok(())
}

pub(crate) fn validate_container_ports(ports: &[ContainerPort]) -> Result<()> {
    if ports.len() > 32 {
        bail!("too many published container ports")
    }
    let mut seen = std::collections::BTreeSet::new();
    for port in ports {
        if port.host_port == 0
            || port.container_port == 0
            || !seen.insert((port.host_port, &port.protocol))
        {
            bail!("container port mapping is invalid")
        }
    }
    Ok(())
}

pub(crate) fn validate_container_volumes(volumes: &[ContainerVolume]) -> Result<()> {
    if volumes.len() > 32 {
        bail!("too many managed container volumes")
    }
    let mut names = std::collections::BTreeSet::new();
    let mut mount_paths = std::collections::BTreeSet::new();
    for volume in volumes {
        if !valid_managed_volume_identifier(&volume.name)
            || !names.insert(&volume.name)
            || volume
                .shared_scope
                .as_deref()
                .is_some_and(|scope| !valid_container_identifier(scope))
            || volume
                .storage_root
                .as_deref()
                .is_some_and(|root| !valid_container_identifier(root))
            || !volume.mount_path.starts_with('/')
            || volume.mount_path == "/"
            || volume.mount_path.len() > 512
            || volume.mount_path.contains("//")
            // `manage_container` passes bind mounts through the runtime's comma-separated
            // `--mount` grammar. Until that grammar can safely encode commas in both host and
            // container paths, reject them here instead of silently mounting a truncated path.
            || volume.mount_path.contains(',')
            || volume.mount_path.ends_with('/')
            || volume
                .mount_path
                .split('/')
                .any(|part| matches!(part, "." | ".."))
            || !mount_paths.insert(&volume.mount_path)
            || volume.owner_uid.is_some() != volume.owner_gid.is_some()
        {
            bail!("managed container volume is invalid")
        }
    }
    Ok(())
}

pub(crate) fn validate_container_image(image: &str) -> Result<()> {
    let Some((repository, digest)) = image.split_once("@sha256:") else {
        bail!("container image must be pinned to a SHA-256 digest")
    };
    if repository.is_empty()
        || repository.len() > 512
        || repository.contains("..")
        || repository.starts_with('/')
        || repository.ends_with('/')
        || !repository.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/' | b':')
        })
        || digest.len() != 64
        || !digest.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        bail!("container image reference is invalid")
    }
    Ok(())
}

pub(crate) fn bounded_response_message(value: String) -> String {
    if value.len() <= MAX_RESPONSE_MESSAGE_BYTES {
        return value;
    }
    let mut end = MAX_RESPONSE_MESSAGE_BYTES.saturating_sub('…'.len_utf8());
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &value[..end])
}

/// Redact common credential fields and cap an OpenVSCode diagnostic before it is written to a
/// service journal. Runtime stderr can contain user-controlled text, so diagnostics are never
/// copied unbounded or with obvious credentials intact.
pub fn redact_openvscode_diagnostic(input: &str) -> String {
    const REDACTED: &str = "<redacted>";
    const MAX_LOG_CHARS: usize = 1024;
    let mut output = String::with_capacity(input.len().min(MAX_LOG_CHARS));
    let mut redact_next = false;

    for (index, word) in input.split_whitespace().enumerate() {
        if index > 0 {
            output.push(' ');
        }
        let normalized = word.trim_matches(|character: char| {
            matches!(
                character,
                '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}' | ','
            )
        });
        let lower = normalized.to_ascii_lowercase();
        let key = lower
            .split_once('=')
            .or_else(|| lower.split_once(':'))
            .map(|(key, _)| key)
            .unwrap_or(lower.as_str())
            .trim_matches(['"', '\'']);
        // Runtime diagnostics may print credentials as JSON (`"private_key":"…"`),
        // environment-style assignments (`SSH_KEY=…`), or ordinary `name: value` text.
        // Redact key material by suffix as well as the common password/token fields so a new
        // credential provider name cannot accidentally bypass this journal boundary.
        let sensitive = matches!(
            key,
            "password" | "passwd" | "token" | "secret" | "authorization" | "credential"
        ) || key.ends_with("password")
            || key.ends_with("passwd")
            || key.ends_with("token")
            || key.ends_with("secret")
            || key.ends_with("credential")
            || key.ends_with("key");
        if redact_next {
            if lower == "bearer" {
                output.push_str("Bearer");
            } else {
                output.push_str(REDACTED);
                redact_next = false;
            }
        } else if lower == "bearer" {
            output.push_str("Bearer");
            redact_next = true;
        } else if sensitive {
            if let Some(separator) = word
                .find('=')
                .filter(|separator| *separator + 1 < word.len())
                .or_else(|| {
                    word.find(':')
                        .filter(|separator| *separator + 1 < word.len())
                })
            {
                output.push_str(&word[..=separator]);
                output.push_str(REDACTED);
            } else {
                output.push_str(word);
                redact_next = true;
            }
        } else {
            output.push_str(word);
        }
        if output.chars().count() > MAX_LOG_CHARS {
            let mut safe_prefix: String = output.chars().take(MAX_LOG_CHARS - 1).collect();
            safe_prefix.push('…');
            return safe_prefix;
        }
    }
    output
}
