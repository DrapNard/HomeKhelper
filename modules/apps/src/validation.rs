//! Validation.

use super::*;

pub(crate) fn read_transaction_namespace<T>(
    transaction: &rusqlite::Transaction<'_>,
    namespace: &str,
) -> Result<Vec<T>>
where
    T: DeserializeOwned,
{
    let mut statement =
        transaction.prepare("SELECT value FROM kv WHERE namespace=?1 ORDER BY key")?;
    let rows = statement.query_map([namespace], |row| row.get::<_, String>(0))?;
    rows.map(|row| Ok(serde_json::from_str(&row?)?)).collect()
}

pub(crate) fn validate_app_package(package: &AppPackage) -> Result<()> {
    if package.format_version != APP_PACKAGE_FORMAT_VERSION {
        return Err(anyhow!("app package format is incompatible"));
    }
    let Some((repository, digest)) = package.image.split_once("@sha256:") else {
        return Err(anyhow!(
            "app package image must be pinned to a SHA-256 digest"
        ));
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
        return Err(anyhow!("app package image reference is invalid"));
    }
    if let Some(deployment) = &package.deployment {
        validate_container_deployment(deployment)?;
    }
    Ok(())
}

pub(crate) fn validate_container_deployment(deployment: &ContainerDeployment) -> Result<()> {
    if deployment.ports.len() > MAX_DEPLOYMENT_PORTS
        || deployment.volumes.len() > MAX_DEPLOYMENT_VOLUMES
        || deployment.networks.len() > MAX_DEPLOYMENT_NETWORKS
        || deployment.secret_environment.len() > MAX_DEPLOYMENT_SECRETS
        || deployment.depends_on.len() > MAX_DEPLOYMENT_DEPENDENCIES
        || deployment.dependency_conditions.len() > MAX_DEPLOYMENT_DEPENDENCIES
        || deployment.requested_capabilities.len() > MAX_REQUESTED_CAPABILITIES
        || deployment.privileged_access.len() > MAX_PRIVILEGED_ACCESS_REQUESTS
        || deployment.devices.len() > 16
        || deployment.command.len() > MAX_DEPLOYMENT_COMMAND_ARGS
    {
        return Err(anyhow!("container deployment exceeds a manifest limit"));
    }
    let mut command_bytes = 0usize;
    for argument in &deployment.command {
        if argument.is_empty() || argument.contains('\0') || argument.len() > 4096 {
            bail!("container command argument is invalid");
        }
        command_bytes = command_bytes
            .checked_add(argument.len())
            .context("container command size overflows")?;
        if command_bytes > MAX_DEPLOYMENT_COMMAND_BYTES {
            bail!("container command exceeds its manifest limit");
        }
    }
    if deployment
        .runtime_name
        .as_deref()
        .is_some_and(|name| compose_runtime_name(Some(name)).is_err())
    {
        bail!("container runtime name is invalid")
    }
    if deployment
        .depends_on
        .iter()
        .any(|id| !portable_identifier(id))
        || deployment.depends_on.iter().collect::<BTreeSet<_>>().len()
            != deployment.depends_on.len()
    {
        bail!("container deployment dependencies are invalid");
    }
    let mut conditional_dependencies = BTreeSet::new();
    if deployment.dependency_conditions.iter().any(|dependency| {
        !portable_identifier(&dependency.service)
            || !deployment.depends_on.contains(&dependency.service)
            || !conditional_dependencies.insert(&dependency.service)
    }) {
        bail!("container deployment dependency conditions are invalid");
    }

    let mut published_ports = BTreeSet::new();
    for port in &deployment.ports {
        if port.container_port == 0 || port.host_port == Some(0) {
            return Err(anyhow!("container ports must be between 1 and 65535"));
        }
        if let Some(host_port) = port.host_port
            && !published_ports.insert((host_port, &port.protocol))
        {
            return Err(anyhow!(
                "a host port may only be published once per protocol"
            ));
        }
    }

    let mut volume_names = BTreeSet::new();
    let mut volume_mount_paths = BTreeSet::new();
    let mut apfs_ids = BTreeSet::new();
    for volume in &deployment.volumes {
        if let Some(apfs) = &volume.apfs {
            apfs.validate()?;
            if !apfs_ids.insert(apfs.id)
                || volume.storage_root.is_some()
                || volume.btrfs_compression.is_some()
                || volume.owner_uid.is_some()
                || volume.owner_gid.is_some()
            {
                bail!("APFS allocations must be unique and cannot select Btrfs or a storage root")
            }
        }
        if volume.owner_uid.is_some() != volume.owner_gid.is_some() {
            bail!("managed volume owner_uid and owner_gid must be specified together")
        }
        if volume
            .shared_scope
            .as_deref()
            .is_some_and(|scope| !portable_identifier(scope))
            || (volume.shared_scope.is_some() && volume.apfs.is_some())
        {
            bail!("shared managed volume scope is invalid for this storage provider")
        }
        if !portable_identifier(&volume.name)
            || !volume_names.insert(&volume.name)
            || !valid_container_path(&volume.mount_path)
            || !volume_mount_paths.insert(&volume.mount_path)
            || volume
                .storage_root
                .as_deref()
                .is_some_and(|root| !portable_identifier(root))
        {
            return Err(anyhow!(
                "managed volume has an invalid name, storage root, or mount path"
            ));
        }
    }

    let mut network_names = BTreeSet::new();
    for network in &deployment.networks {
        if !portable_identifier(&network.name) || !network_names.insert(&network.name) {
            return Err(anyhow!(
                "application network names must be unique identifiers"
            ));
        }
    }

    let mut environment_names = BTreeSet::new();
    for secret in &deployment.secret_environment {
        if !valid_environment_name(&secret.environment)
            || !portable_identifier(&secret.secret_ref)
            || !environment_names.insert(&secret.environment)
        {
            return Err(anyhow!("secret environment mappings are invalid"));
        }
    }

    if deployment
        .requested_capabilities
        .iter()
        .any(|capability| !valid_capability(capability))
    {
        return Err(anyhow!("requested application capability is invalid"));
    }
    if deployment
        .requested_capabilities
        .iter()
        .collect::<BTreeSet<_>>()
        .len()
        != deployment.requested_capabilities.len()
    {
        return Err(anyhow!("requested application capabilities must be unique"));
    }
    if deployment
        .privileged_access
        .iter()
        .collect::<BTreeSet<_>>()
        .len()
        != deployment.privileged_access.len()
    {
        return Err(anyhow!(
            "privileged container access requests must be unique"
        ));
    }

    let mut device_paths = BTreeSet::new();
    for device in &deployment.devices {
        let path = device.host_path.as_str();
        let relative = path.strip_prefix("/dev/");
        if relative.is_none()
            || path.len() > 256
            || relative
                .unwrap()
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
            || !path.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-')
            })
            || !device_paths.insert(path)
        {
            return Err(anyhow!("container device declaration is invalid"));
        }
    }
    if !deployment.devices.is_empty()
        && !deployment
            .privileged_access
            .contains(&PrivilegedContainerAccess::ManagedDeviceAccess)
    {
        return Err(anyhow!(
            "container devices require the managed_device_access declaration"
        ));
    }

    if let Some(launcher) = &deployment.launcher
        && (launcher.container_port == 0 || !valid_launcher_path(&launcher.path))
    {
        return Err(anyhow!("application launcher is invalid"));
    }
    Ok(())
}

/// Whether deploying this package must prompt for fresh administrator confirmation. Runtime
/// providers must also enforce this server-side; this helper only lets UIs present a precise
/// warning before they submit a deployment request.
pub fn package_requires_administrator_elevation(package: &AppPackage) -> bool {
    package
        .deployment
        .as_ref()
        .is_some_and(|deployment| !deployment.privileged_access.is_empty())
}

pub(crate) fn valid_container_path(value: &str) -> bool {
    value.len() > 1
        && value.len() <= 512
        && value.starts_with('/')
        && !value.contains('\0')
        && !value.contains("//")
        && !value.ends_with('/')
        && !value
            .split('/')
            .any(|segment| matches!(segment, "." | ".."))
        && !matches!(value, "/proc" | "/sys" | "/dev")
}

pub(crate) fn valid_environment_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().enumerate().all(|(index, byte)| {
            byte == b'_' || byte.is_ascii_uppercase() || (index > 0 && byte.is_ascii_digit())
        })
}

pub(crate) fn valid_capability(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':'))
}

pub(crate) fn valid_launcher_path(value: &str) -> bool {
    value.len() <= 512
        && value.starts_with('/')
        && !value.contains('\0')
        && !value.split('/').any(|segment| segment == "..")
}

pub(crate) fn portable_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

pub(crate) fn compose_runtime_name(value: Option<&str>) -> Result<Option<String>> {
    value
        .map(|name| {
            // Docker and Podman runtime names must begin with an ASCII letter or digit. The
            // broader portable identifier helper is also used for HomeKhelper catalog IDs,
            // where leading punctuation is harmless, but accepting it here only defers a
            // predictable runtime rejection until after an import has been saved.
            if !name.is_empty()
                && name.len() <= 96
                && name.as_bytes()[0].is_ascii_alphanumeric()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            {
                Ok(name.to_owned())
            } else {
                bail!("Compose runtime container name is invalid")
            }
        })
        .transpose()
}

pub(crate) fn validate_url(value: &str) -> Result<()> {
    let parsed = url::Url::parse(value).map_err(|_| anyhow!("app URL is invalid"))?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(anyhow!(
            "app URLs must be absolute http or https URLs without credentials"
        ));
    }
    Ok(())
}
