//! Compose parser.

use super::*;

/// Parse services, numeric ports, declared service dependencies, named networks, and managed volumes from a safe
/// Compose subset. Host bind mounts, environment literals, command overrides, explicit container
/// names, privileged mode, and native Compose device syntax are intentionally not accepted. The
/// `x-homekhelper` extension exposes a narrow typed contract for managed volumes, secret
/// references, and explicitly elevated device nodes.
pub fn parse_compose_subset(document: &str) -> Result<ComposeImport> {
    if document.len() > 1024 * 1024 {
        return Err(anyhow!("Compose document must contain at most 1 MiB"));
    }
    let options = serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_depth: 32,
            max_events: 32_768,
            max_nodes: 16_384,
            max_total_scalar_bytes: 1024 * 1024,
            max_aliases: 128,
            max_anchors: 128,
            max_documents: 1,
        },
    };
    let parsed: ComposeDocument = serde_saphyr::from_str_with_options(document, options)
        .map_err(|error| anyhow!("Compose document is not in the supported subset: {error}"))?;
    let _ = parsed.version;
    if parsed.name.as_deref().is_some_and(|name| {
        name.is_empty()
            || name.len() > 63
            || !name.as_bytes()[0].is_ascii_lowercase() && !name.as_bytes()[0].is_ascii_digit()
            || !name.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
            })
    }) {
        bail!(
            "Compose project name must start with a lowercase letter or digit and contain only lowercase letters, digits, underscores, or hyphens"
        );
    }
    if parsed.services.is_empty()
        || parsed.services.len() > 64
        || parsed.networks.len() > 32
        || parsed.volumes.len() > MAX_DEPLOYMENT_VOLUMES
    {
        return Err(anyhow!(
            "Compose document exceeds supported service or network limits"
        ));
    }
    if parsed
        .networks
        .values()
        .any(|configuration| !compose_network_declaration_is_empty(configuration))
    {
        bail!(
            "Compose network declarations must be empty; runtime-specific network options are unsupported"
        );
    }
    let declared_networks: BTreeSet<_> = parsed.networks.keys().cloned().collect();
    if declared_networks
        .iter()
        .any(|name| !portable_identifier(name))
    {
        return Err(anyhow!("Compose network name is invalid"));
    }
    let declared_volumes: BTreeSet<_> = parsed.volumes.keys().cloned().collect();
    if declared_volumes
        .iter()
        .any(|name| !portable_identifier(name))
    {
        return Err(anyhow!("Compose managed volume name is invalid"));
    }
    let mut used_volumes = BTreeSet::new();
    let service_ids: BTreeSet<_> = parsed.services.keys().cloned().collect();
    let mut dependency_graph = BTreeMap::new();
    for (service_id, service) in &parsed.services {
        let dependencies = service.depends_on.service_names()?;
        if dependencies.len() > MAX_DEPLOYMENT_DEPENDENCIES
            || dependencies
                .iter()
                .any(|dependency| dependency == service_id || !service_ids.contains(dependency))
            || dependencies.iter().collect::<BTreeSet<_>>().len() != dependencies.len()
        {
            bail!("Compose service dependency is missing, duplicated, or self-referential");
        }
        dependency_graph.insert(service_id.clone(), dependencies);
    }
    validate_dependency_graph(&dependency_graph)?;
    let mut services = Vec::with_capacity(parsed.services.len());
    for (id, service) in parsed.services {
        if service
            .restart
            .as_deref()
            .is_some_and(|policy| policy != "no")
        {
            bail!(
                "Compose restart policy {:?} is unsupported: runtime auto-restart could start a workload before HomeKhelper validates its managed storage mounts and central ACL; use HomeKhelper to start the workload",
                service.restart.as_deref().expect("checked above")
            )
        }
        if !portable_identifier(&id)
            || compose_runtime_name(service.container_name.as_deref()).is_err()
        {
            return Err(anyhow!("Compose service identifier is invalid"));
        }
        validate_app_package(&AppPackage {
            format_version: APP_PACKAGE_FORMAT_VERSION,
            image: service.image.clone(),
            deployment: None,
        })?;
        let service_networks = service.networks.names()?;
        if service_networks.len() > MAX_DEPLOYMENT_NETWORKS
            || service_networks
                .iter()
                .any(|network| !declared_networks.contains(network))
            || service_networks.iter().collect::<BTreeSet<_>>().len() != service_networks.len()
        {
            return Err(anyhow!("Compose service network assignment is invalid"));
        }
        let mut ports = Vec::with_capacity(service.ports.len() + service.expose.len());
        for port in service.ports {
            ports.push(parse_compose_port(&port, false)?);
        }
        for port in service.expose {
            ports.push(parse_compose_port(&port, true)?);
        }
        if ports.len() > MAX_DEPLOYMENT_PORTS {
            return Err(anyhow!("Compose service has too many ports"));
        }
        let mut volumes = Vec::with_capacity(service.volumes.len());
        let mut mount_paths = BTreeSet::new();
        for volume in service.volumes {
            let mut volume = parse_compose_managed_volume(&volume)?;
            if !mount_paths.insert(volume.mount_path.clone()) {
                bail!("Compose service maps multiple managed volumes to one container path")
            }
            if !declared_volumes.contains(&volume.name) {
                return Err(anyhow!(
                    "Compose service references an undeclared managed volume"
                ));
            }
            used_volumes.insert(volume.name.clone());
            let definition = parsed
                .volumes
                .get(&volume.name)
                .expect("declared Compose volume was checked above")
                .as_ref()
                .and_then(|definition| definition.homekhelper.as_ref());
            if let Some(definition) = definition {
                if definition.owner_uid.is_some() != definition.owner_gid.is_some() {
                    bail!(
                        "Compose managed volume owner_uid and owner_gid must be specified together"
                    )
                }
                if definition
                    .storage_root
                    .as_deref()
                    .is_some_and(|root| !portable_identifier(root))
                {
                    return Err(anyhow!("Compose managed volume storage root is invalid"));
                }
                volume.storage_root = definition.storage_root.clone();
                volume.shared_scope = definition.shared_scope.clone();
                volume.btrfs_compression = definition.btrfs_compression.clone();
                volume.owner_uid = definition.owner_uid;
                volume.owner_gid = definition.owner_gid;
                volume.apfs = definition.apfs.clone();
                if let Some(apfs) = &volume.apfs {
                    apfs.validate()?;
                    if volume.storage_root.is_some() || volume.btrfs_compression.is_some() {
                        bail!("APFS volume allocation cannot also select Btrfs or a storage root")
                    }
                }
            }
            volumes.push(volume);
        }
        if volumes.len() > MAX_DEPLOYMENT_VOLUMES
            || volumes
                .iter()
                .map(|volume| &volume.name)
                .collect::<BTreeSet<_>>()
                .len()
                != volumes.len()
        {
            return Err(anyhow!("Compose service managed volumes are invalid"));
        }
        let homekhelper_options = service.homekhelper.unwrap_or_default();
        if homekhelper_options
            .description
            .as_ref()
            .is_some_and(|description| description.trim().is_empty() || description.len() > 2048)
        {
            bail!("Compose service description must contain 1 to 2048 bytes")
        }
        let devices = homekhelper_options.devices;
        validate_compose_devices(&devices)?;
        let secret_environment = homekhelper_options
            .secret_environment
            .into_iter()
            .map(|(environment, secret_ref)| {
                if !valid_environment_name(&environment) || !portable_identifier(&secret_ref) {
                    bail!("Compose secret environment mapping is invalid")
                }
                Ok(SecretEnvironment {
                    environment,
                    secret_ref,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        if secret_environment.len() > MAX_DEPLOYMENT_SECRETS {
            bail!("Compose service has too many secret environment mappings")
        }
        services.push(ComposeService {
            id,
            image: service.image,
            description: homekhelper_options.description,
            container_name: service.container_name,
            networks: service_networks,
            depends_on: service.depends_on.service_names()?,
            dependency_conditions: service.depends_on.conditions(),
            ports,
            volumes,
            devices,
            secret_environment,
        });
    }
    if declared_volumes
        .iter()
        .any(|volume| !used_volumes.contains(volume))
    {
        bail!(
            "Compose declares an unused named volume; its managed storage policy would not be attached to a workload"
        );
    }
    Ok(ComposeImport {
        services,
        networks: declared_networks.into_iter().collect(),
    })
}

pub(crate) fn compose_network_declaration_is_empty(configuration: &serde_json::Value) -> bool {
    configuration.is_null()
        || configuration
            .as_object()
            .is_some_and(serde_json::Map::is_empty)
}

pub(crate) fn validate_compose_devices(devices: &[ManagedContainerDevice]) -> Result<()> {
    if devices.len() > 16 {
        bail!("Compose service requests too many device nodes")
    }
    let mut paths = BTreeSet::new();
    for device in devices {
        let path = device.host_path.as_str();
        let Some(relative) = path.strip_prefix("/dev/") else {
            bail!("Compose device paths must be exact paths below /dev")
        };
        if path.len() > 256
            || relative
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
            || !path.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-')
            })
            || !paths.insert(path)
        {
            bail!("Compose device declaration is invalid or duplicated")
        }
    }
    Ok(())
}

pub(crate) fn validate_dependency_graph(graph: &BTreeMap<String, Vec<String>>) -> Result<()> {
    let mut remaining: BTreeSet<_> = graph.keys().cloned().collect();
    let mut completed = BTreeSet::new();
    while !remaining.is_empty() {
        let next = remaining
            .iter()
            .find(|service| {
                graph.get(*service).is_some_and(|dependencies| {
                    dependencies.iter().all(|id| completed.contains(id))
                })
            })
            .cloned();
        let Some(next) = next else {
            bail!("Compose service dependencies contain a cycle");
        };
        remaining.remove(&next);
        completed.insert(next);
    }
    Ok(())
}

pub(crate) fn parse_compose_port(value: &str, allow_private: bool) -> Result<PublishedPort> {
    let (mapping, protocol) = match value.rsplit_once('/') {
        Some((mapping, "tcp")) => (mapping, TransportProtocol::Tcp),
        Some((mapping, "udp")) => (mapping, TransportProtocol::Udp),
        Some(_) => bail!("Compose port protocol must be tcp or udp"),
        None => (value, TransportProtocol::Tcp),
    };
    if mapping.contains('/') {
        bail!("Compose port mapping is invalid")
    }
    let (host_port, container_port) = match mapping.split_once(':') {
        Some((host_port, container_port)) => {
            if allow_private || host_port.contains(':') {
                bail!("Compose ports support numeric host:container mappings only")
            }
            let host_port = host_port
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or_else(|| anyhow!("Compose host port is invalid"))?;
            (Some(host_port), container_port)
        }
        None if allow_private => (None, mapping),
        None => bail!(
            "Compose published ports must use host:container syntax; use expose for private ports"
        ),
    };
    let container_port = container_port
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or_else(|| anyhow!("Compose container port is invalid"))?;
    Ok(PublishedPort {
        host_port,
        container_port,
        protocol,
    })
}

pub(crate) fn parse_compose_managed_volume(value: &str) -> Result<ManagedVolume> {
    let mut fields = value.split(':');
    let name = fields
        .next()
        .ok_or_else(|| anyhow!("Compose managed volume must use NAME:/container/path[:ro|rw]"))?;
    let mount_path = fields
        .next()
        .ok_or_else(|| anyhow!("Compose managed volume must use NAME:/container/path[:ro|rw]"))?;
    let read_only = match fields.next() {
        None | Some("rw") => false,
        Some("ro") => true,
        Some(_) => bail!("Compose managed volume mode must be ro or rw"),
    };
    if fields.next().is_some() {
        bail!("Compose managed volume has unsupported mount options");
    }
    if !portable_identifier(name) || !valid_container_path(mount_path) {
        return Err(anyhow!("Compose managed volume is invalid"));
    }
    Ok(ManagedVolume {
        name: name.into(),
        mount_path: mount_path.into(),
        shared_scope: None,
        read_only,
        storage_root: None,
        btrfs_compression: None,
        owner_uid: None,
        owner_gid: None,
        apfs: None,
    })
}

pub(crate) fn default_launcher_path() -> String {
    "/".into()
}

/// Compose is imported as catalog metadata only. Every runtime below consumes the same bounded,
/// provider-neutral deployment fields; platform-specific materialization happens later.
pub(crate) fn supported_compose_runtime(runtime: &str) -> bool {
    matches!(runtime, "docker" | "podman" | "apple_container")
}

/// Convert one constrained Compose project into catalog records without ever forwarding the
/// document to a runtime. Compose's implicit project namespace matters here: allowing imported
/// `backend` or `default` network names through unchanged could join an unrelated application
/// stack. Every materialized network is therefore namespaced by the reviewed import prefix.
///
/// Managed volumes are per-workload unless Compose explicitly reuses one named volume across
/// services. Shared declarations receive one stack-scoped identity, so every service mounts the
/// same managed directory and Btrfs subvolume.
pub(crate) fn compose_catalog_entries(
    runtime: &str,
    prefix: &str,
    document: &str,
) -> Result<Vec<AppCatalogEntry>> {
    let imported = parse_compose_subset(document)?;
    let mut runtime_names = BTreeSet::new();
    for service in &imported.services {
        let runtime_name = compose_runtime_name(service.container_name.as_deref())?;
        if runtime == "apple_container" && runtime_name.is_some() {
            bail!("Compose container_name is not supported by the Apple Container adapter")
        }
        let effective_name = runtime_name.unwrap_or_else(|| format!("{prefix}-{}", service.id));
        if !runtime_names.insert(effective_name.clone()) {
            bail!("Compose services resolve to duplicate runtime container name {effective_name}")
        }
    }
    let mut volume_owners = BTreeMap::new();
    let mut shared_volumes = BTreeSet::<String>::new();
    for service in &imported.services {
        for volume in &service.volumes {
            if let Some(owner) = volume_owners.insert(volume.name.as_str(), service.id.as_str())
                && owner != service.id
            {
                shared_volumes.insert(volume.name.clone());
            }
        }
    }
    if runtime == "apple_container" && !shared_volumes.is_empty() {
        bail!("shared Compose named volumes are currently available only for Docker and Podman")
    }

    imported
        .services
        .into_iter()
        .map(|mut service| {
            if runtime == "apple_container" && !service.devices.is_empty() {
                bail!("Compose device passthrough requires Docker or Podman")
            }
            for volume in &mut service.volumes {
                if shared_volumes.contains(&volume.name) {
                    if volume
                        .shared_scope
                        .as_deref()
                        .is_some_and(|scope| scope != prefix)
                    {
                        bail!("Compose shared volume scope must match its stack identifier")
                    }
                    volume.shared_scope = Some(prefix.to_owned());
                } else if volume
                    .shared_scope
                    .as_deref()
                    .is_some_and(|scope| scope != prefix)
                {
                    bail!("Compose shared volume scope must match its stack identifier")
                }
            }
            let networks = if service.networks.is_empty() {
                vec![compose_project_network(prefix, "default")?]
            } else {
                service
                    .networks
                    .into_iter()
                    .map(|network| compose_project_network(prefix, &network))
                    .collect::<Result<Vec<_>>>()?
            };
            let requires_device_access = !service.devices.is_empty();
            let runtime_name = compose_runtime_name(service.container_name.as_deref())?;
            let entry = AppCatalogEntry {
                manifest_version: APP_MANIFEST_VERSION,
                id: format!("{prefix}-{}", service.id),
                name: service.id,
                runtime: runtime.into(),
                description: service
                    .description
                    .unwrap_or_else(|| format!("Imported Compose service in {prefix}")),
                package: Some(AppPackage {
                    format_version: APP_PACKAGE_FORMAT_VERSION,
                    image: service.image,
                    deployment: Some(ContainerDeployment {
                        runtime_name,
                        command: Vec::new(),
                        ports: service.ports,
                        volumes: service.volumes,
                        networks: networks
                            .into_iter()
                            .map(|name| AppNetwork {
                                name,
                                exposure: NetworkExposure::Internal,
                            })
                            .collect(),
                        depends_on: service
                            .depends_on
                            .iter()
                            .map(|dependency| format!("{prefix}-{dependency}"))
                            .collect(),
                        dependency_conditions: service
                            .dependency_conditions
                            .iter()
                            .map(|dependency| WorkloadDependency {
                                service: format!("{prefix}-{}", dependency.service),
                                condition: dependency.condition.clone(),
                            })
                            .collect(),
                        secret_environment: service.secret_environment,
                        requested_capabilities: Vec::new(),
                        privileged_access: if requires_device_access {
                            vec![PrivilegedContainerAccess::ManagedDeviceAccess]
                        } else {
                            Vec::new()
                        },
                        devices: service.devices,
                        launcher: None,
                    }),
                }),
            };
            AppsPlugin::validate_catalog(&entry)?;
            Ok(entry)
        })
        .collect()
}

pub(crate) fn compose_project_network(prefix: &str, network: &str) -> Result<String> {
    let name = format!("{prefix}-{network}");
    if !portable_identifier(&name) {
        bail!("Compose project network name is too long or invalid")
    }
    Ok(name)
}
