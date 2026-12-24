//! Vpn wireguard.

use super::*;

pub(crate) fn wireguard_config(interface: &WireGuardInterfaceApply) -> String {
    let mut config = format!(
        "[Interface]\nPrivateKey = {}\nListenPort = {}\n",
        interface.private_key, interface.listen_port
    );
    for peer in &interface.peers {
        config.push_str("\n[Peer]\n");
        config.push_str(&format!("PublicKey = {}\n", peer.public_key));
        config.push_str(&format!("AllowedIPs = {}\n", peer.allowed_ips.join(", ")));
        if let Some(endpoint) = &peer.endpoint {
            config.push_str(&format!("Endpoint = {endpoint}\n"));
        }
    }
    config
}

pub(crate) fn run_wireguard_status(command: &mut Command, action: &str) -> Result<()> {
    let status = command
        .status()
        .with_context(|| format!("run WireGuard {action}"))?;
    if !status.success() {
        bail!("WireGuard {action} failed")
    }
    Ok(())
}

pub(crate) fn delete_wireguard_interface(name: &str) -> Result<()> {
    let inspection = system_command("/usr/sbin/ip")
        .args(["link", "show", "dev", name])
        .output()
        .context("inspect WireGuard interface before removal")?;
    if !inspection.status.success()
        && String::from_utf8_lossy(&inspection.stderr).contains("does not exist")
    {
        return Ok(());
    }
    run_wireguard_status(
        system_command("/usr/sbin/ip").args(["link", "delete", "dev", name]),
        "rollback",
    )
}

pub(crate) fn validate_privileged_state_parent(
    path: &Path,
    require_root_owner: bool,
) -> Result<()> {
    let parent = path
        .parent()
        .context("privileged state file has no parent")?;
    let metadata = fs::symlink_metadata(parent).context("inspect privileged state directory")?;
    let permissions = metadata.mode() & 0o777;
    let private_mode_is_safe = !require_root_owner
        || permissions == 0o700
        || (permissions == 0o710 && has_only_homekhelper_traverse_acl(parent)?);
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || (require_root_owner && (metadata.uid() != 0 || !private_mode_is_safe))
    {
        bail!("privileged state directory has unsafe ownership, permissions, or ACLs")
    }
    Ok(())
}

/// Permit the unprivileged daemon to traverse the default app-volume snapshot path without
/// allowing it to list this directory or read any of the helper's private state files.
#[cfg(target_os = "linux")]
pub(crate) fn grant_daemon_traversal_to_privileged_state() -> Result<()> {
    let path = Path::new(PRIVILEGED_STATE_DIRECTORY);
    let metadata = fs::symlink_metadata(path).context("inspect privileged state directory")?;
    let permissions = metadata.mode() & 0o777;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != 0
        || (permissions != 0o700
            && !(permissions == 0o710 && has_only_homekhelper_traverse_acl(path)?))
    {
        bail!("privileged state directory has unexpected ownership, permissions, or ACLs")
    }
    if permissions == 0o700 {
        let status = system_command("/usr/bin/setfacl")
            .args(["-m", "u:homekhelper:--x", "--"])
            .arg(path)
            .status()
            .context("grant daemon traversal to privileged state directory")?;
        if !status.success() {
            bail!("could not grant daemon traversal to privileged state directory")
        }
    }
    let metadata = fs::symlink_metadata(path)?;
    if metadata.mode() & 0o777 != 0o710 || !has_only_homekhelper_traverse_acl(path)? {
        bail!("privileged state directory traversal ACL does not match policy")
    }
    Ok(())
}

pub(crate) fn open_checked_state_file(
    path: &Path,
    require_root_owner: bool,
) -> Result<Option<fs::File>> {
    validate_privileged_state_parent(path, require_root_owner)?;
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("open privileged state without following links"),
    };
    let metadata = file.metadata().context("inspect opened privileged state")?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.mode() & 0o777 != 0o600
        || (require_root_owner && metadata.uid() != 0)
    {
        bail!("privileged state file has unsafe owner, mode, type or link count")
    }
    Ok(Some(file))
}

pub(crate) fn publish_privileged_state(
    path: &Path,
    bytes: &[u8],
    require_root_owner: bool,
) -> Result<()> {
    validate_privileged_state_parent(path, require_root_owner)?;
    let parent = path
        .parent()
        .context("privileged state file has no parent")?;
    let name = path
        .file_name()
        .context("privileged state file has no name")?
        .to_string_lossy();
    let temporary = parent.join(format!(".{name}.{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .context("create temporary privileged state file")?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path).context("publish privileged state file")?;
        fs::File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

pub(crate) fn read_legacy_state_file(
    path: &Path,
    require_root_owner: bool,
) -> Result<Option<Vec<u8>>> {
    let parent = path
        .parent()
        .context("legacy privileged state file has no parent")?;
    let parent_metadata = match fs::symlink_metadata(parent) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect legacy state parent"),
    };
    if parent_metadata.file_type().is_symlink() || !parent_metadata.is_dir() {
        bail!("legacy privileged state parent is not a real directory")
    }
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).context("open legacy privileged state without following links");
        }
    };
    let metadata = file
        .metadata()
        .context("inspect opened legacy privileged state")?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.mode() & 0o777 != 0o600
        || (require_root_owner && metadata.uid() != 0)
        || metadata.len() > homekhelper_privileged::MAX_REQUEST_BYTES
    {
        bail!(
            "legacy privileged state has unsafe owner, mode, type, link count or size; preserve it and follow the documented recovery steps"
        )
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

pub(crate) fn migrate_legacy_firewall_state_at(
    legacy: &Path,
    current: &Path,
    backup: &Path,
    require_root_owner: bool,
) -> Result<bool> {
    if open_checked_state_file(current, require_root_owner)?.is_some() {
        return Ok(false);
    }
    let Some(bytes) = read_legacy_state_file(legacy, require_root_owner)? else {
        return Ok(false);
    };
    let parsed: Vec<ExternalFirewallBinding> = serde_json::from_slice(&bytes).context(
        "decode legacy external firewall intent; preserve it and follow recovery instructions",
    )?;
    homekhelper_privileged::validate_external_firewall_bindings(&parsed).context(
        "legacy external firewall intent is invalid; preserve it and follow recovery instructions",
    )?;
    if let Some(mut previous) = open_checked_state_file(backup, require_root_owner)? {
        let mut saved = Vec::new();
        previous.read_to_end(&mut saved)?;
        if saved != bytes {
            bail!(
                "legacy firewall migration backup conflicts with the source; preserve both for manual recovery"
            )
        }
    } else {
        publish_privileged_state(backup, &bytes, require_root_owner)?;
    }
    publish_privileged_state(current, &bytes, require_root_owner)?;
    Ok(true)
}

pub(crate) fn migrate_legacy_wireguard_state_at(
    legacy: &Path,
    current: &Path,
    backup: &Path,
    require_root_owner: bool,
) -> Result<bool> {
    if open_checked_state_file(current, require_root_owner)?.is_some() {
        return Ok(false);
    }
    let Some(bytes) = read_legacy_state_file(legacy, require_root_owner)? else {
        return Ok(false);
    };
    let contents = std::str::from_utf8(&bytes).context("legacy WireGuard intent is not UTF-8")?;
    valid_wireguard_inventory(contents).context(
        "legacy WireGuard intent is invalid; preserve it and follow recovery instructions",
    )?;
    if let Some(mut previous) = open_checked_state_file(backup, require_root_owner)? {
        let mut saved = Vec::new();
        previous.read_to_end(&mut saved)?;
        if saved != bytes {
            bail!(
                "legacy WireGuard migration backup conflicts with the source; preserve both for manual recovery"
            )
        }
    } else {
        publish_privileged_state(backup, &bytes, require_root_owner)?;
    }
    publish_privileged_state(current, &bytes, require_root_owner)?;
    Ok(true)
}

pub(crate) struct LegacyPrivilegedStatePaths<'a> {
    pub(crate) legacy_firewall: &'a Path,
    pub(crate) firewall: &'a Path,
    pub(crate) firewall_backup: &'a Path,
    pub(crate) legacy_wireguard: &'a Path,
    pub(crate) wireguard: &'a Path,
    pub(crate) wireguard_backup: &'a Path,
    pub(crate) completion_receipt: &'a Path,
}

pub(crate) fn migrate_legacy_privileged_state_at(
    paths: &LegacyPrivilegedStatePaths<'_>,
    require_root_owner: bool,
) -> Result<()> {
    if let Some(mut receipt) =
        open_checked_state_file(paths.completion_receipt, require_root_owner)?
    {
        let mut contents = String::new();
        receipt.read_to_string(&mut contents)?;
        if contents != "homekhelper-legacy-imports-complete-v1\n" {
            bail!(
                "privileged state migration receipt is invalid; preserve the state for manual recovery"
            )
        }
        return Ok(());
    }
    migrate_legacy_firewall_state_at(
        paths.legacy_firewall,
        paths.firewall,
        paths.firewall_backup,
        require_root_owner,
    )?;
    migrate_legacy_wireguard_state_at(
        paths.legacy_wireguard,
        paths.wireguard,
        paths.wireguard_backup,
        require_root_owner,
    )?;
    publish_privileged_state(
        paths.completion_receipt,
        b"homekhelper-legacy-imports-complete-v1\n",
        require_root_owner,
    )?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn migrate_legacy_privileged_state() -> Result<()> {
    let root = Path::new(PRIVILEGED_STATE_DIRECTORY);
    validate_privileged_state_parent(&root.join(".check"), true)?;
    let backup_directory = root.join("legacy-imports");
    if fs::symlink_metadata(&backup_directory).is_err() {
        fs::create_dir(&backup_directory)
            .context("create root-only legacy state backup directory")?;
        fs::set_permissions(&backup_directory, fs::Permissions::from_mode(0o700))?;
    }
    let backup_metadata = fs::symlink_metadata(&backup_directory)
        .context("inspect root-only legacy state backup directory")?;
    if backup_metadata.file_type().is_symlink()
        || !backup_metadata.is_dir()
        || backup_metadata.uid() != 0
        || backup_metadata.mode() & 0o777 != 0o700
    {
        bail!("legacy privileged state backup directory is not root-owned mode 0700")
    }
    let paths = LegacyPrivilegedStatePaths {
        legacy_firewall: Path::new(LEGACY_EXTERNAL_FIREWALL_STATE_FILE),
        firewall: Path::new(EXTERNAL_FIREWALL_STATE_FILE),
        firewall_backup: &backup_directory.join("external-firewall.json"),
        legacy_wireguard: Path::new(LEGACY_WIREGUARD_OWNERSHIP_FILE),
        wireguard: Path::new(WIREGUARD_OWNERSHIP_FILE),
        wireguard_backup: &backup_directory.join("wireguard-interfaces"),
        completion_receipt: &backup_directory.join("legacy-imports-complete-v1"),
    };
    migrate_legacy_privileged_state_at(&paths, true)
}

pub(crate) fn valid_wireguard_inventory(contents: &str) -> Result<BTreeSet<String>> {
    contents
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| {
            if line.len() > 15
                || !line
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
            {
                bail!("helper-owned WireGuard interface inventory is invalid")
            }
            Ok(line.to_owned())
        })
        .collect()
}

pub(crate) fn read_owned_wireguard_interfaces_at(
    path: &Path,
    require_root_owner: bool,
) -> Result<BTreeSet<String>> {
    let Some(mut file) = open_checked_state_file(path, require_root_owner)? else {
        return Ok(BTreeSet::new());
    };
    let mut contents = String::new();
    file.read_to_string(&mut contents)
        .context("read helper-owned WireGuard interface inventory")?;
    valid_wireguard_inventory(&contents)
}

pub(crate) fn owned_wireguard_interfaces() -> Result<BTreeSet<String>> {
    read_owned_wireguard_interfaces_at(Path::new(WIREGUARD_OWNERSHIP_FILE), true)
}

pub(crate) fn write_owned_wireguard_interfaces(names: &BTreeSet<String>) -> Result<()> {
    let path = Path::new(WIREGUARD_OWNERSHIP_FILE);
    validate_privileged_state_parent(path, true)?;
    let mut contents = Vec::new();
    for name in names {
        if name.len() > 15
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
        {
            bail!("helper-owned WireGuard interface inventory is invalid")
        }
        writeln!(contents, "{name}")?;
    }
    publish_privileged_state(path, &contents, true)
}

pub(crate) fn record_owned_wireguard_interface(name: &str) -> Result<()> {
    let mut names = owned_wireguard_interfaces()?;
    names.insert(name.to_owned());
    write_owned_wireguard_interfaces(&names)
}

pub(crate) fn forget_owned_wireguard_interfaces(remove: &[String]) -> Result<()> {
    let mut names = owned_wireguard_interfaces()?;
    for name in remove {
        names.remove(name);
    }
    write_owned_wireguard_interfaces(&names)
}

pub(crate) fn wireguard_interface_exists(name: &str) -> Result<bool> {
    let inspection = system_command("/usr/sbin/ip")
        .args(["link", "show", "dev", name])
        .output()
        .context("inspect WireGuard interface ownership")?;
    if inspection.status.success() {
        return Ok(true);
    }
    if String::from_utf8_lossy(&inspection.stderr).contains("does not exist") {
        return Ok(false);
    }
    bail!("could not determine whether WireGuard interface exists")
}

/// Create only a previously absent interface. A pre-existing interface could belong to an
/// administrator or another provider, and mutating it would make a failed apply impossible to
/// restore safely without retaining its private key.
pub(crate) fn apply_new_wireguard_interface(
    interface: &WireGuardInterfaceApply,
    dns_applier: &dyn WireGuardDnsApplier,
) -> Result<()> {
    if wireguard_interface_exists(&interface.name)? {
        bail!("WireGuard interface already exists and is not helper-owned")
    }
    run_wireguard_status(
        system_command("/usr/sbin/ip").args([
            "link",
            "add",
            "dev",
            &interface.name,
            "type",
            "wireguard",
        ]),
        "interface creation",
    )?;
    let result = (|| {
        let mut command = system_command("/usr/bin/wg");
        command.args(["setconf", &interface.name, "/dev/stdin"]);
        command.stdin(Stdio::piped());
        let mut child = command.spawn().context("start WireGuard configuration")?;
        child
            .stdin
            .take()
            .context("open WireGuard configuration input")?
            .write_all(wireguard_config(interface).as_bytes())
            .context("write WireGuard configuration")?;
        if !child.wait()?.success() {
            bail!("WireGuard configuration failed")
        }
        for address in &interface.addresses {
            run_wireguard_status(
                system_command("/usr/sbin/ip").args([
                    "address",
                    "add",
                    address,
                    "dev",
                    &interface.name,
                ]),
                "address configuration",
            )?;
        }
        run_wireguard_status(
            system_command("/usr/sbin/ip").args(["link", "set", "up", "dev", &interface.name]),
            "interface activation",
        )?;
        for peer in &interface.peers {
            for route in &peer.allowed_ips {
                run_wireguard_status(
                    system_command("/usr/sbin/ip").args([
                        "route",
                        "add",
                        route,
                        "dev",
                        &interface.name,
                    ]),
                    "route configuration",
                )?;
            }
        }
        if !interface.dns_resolvers.is_empty() || !interface.dns_domains.is_empty() {
            apply_wireguard_dns(
                dns_applier,
                &interface.name,
                &WireGuardDnsSnapshot {
                    resolvers: interface.dns_resolvers.clone(),
                    domains: interface.dns_domains.clone(),
                },
            )?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = dns_applier.revert(&interface.name);
        let _ = delete_wireguard_interface(&interface.name);
    }
    result
}

/// A short-lived snapshot of an interface owned by this helper.  `configuration` contains the
/// WireGuard private key returned by `wg showconf`, so it must remain in process memory only.
/// It is never logged, persisted, or sent back to the daemon.
pub(crate) struct WireGuardRuntimeSnapshot {
    pub(crate) configuration: Vec<u8>,
    pub(crate) addresses: Vec<String>,
    pub(crate) routes: Vec<String>,
    pub(crate) was_up: bool,
    pub(crate) dns: Option<WireGuardDnsSnapshot>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct WireGuardDnsSnapshot {
    pub(crate) resolvers: Vec<std::net::IpAddr>,
    pub(crate) domains: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct TailnetDnsManagedState {
    pub(crate) tailnet_self_id: String,
    pub(crate) previous: WireGuardDnsSnapshot,
    pub(crate) applied: WireGuardDnsSnapshot,
}

#[derive(Deserialize)]
pub(crate) struct TailnetStatusIdentity {
    #[serde(rename = "BackendState")]
    pub(crate) backend_state: String,
    #[serde(rename = "Self")]
    pub(crate) self_node: Option<TailnetSelfNode>,
}

#[derive(Deserialize)]
pub(crate) struct TailnetSelfNode {
    #[serde(rename = "ID")]
    pub(crate) id: String,
    #[serde(rename = "TailscaleIPs")]
    pub(crate) ips: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifiedTailnetIdentity {
    pub(crate) self_id: String,
    pub(crate) ips: BTreeSet<std::net::IpAddr>,
}

pub(crate) fn parse_tailnet_identity(bytes: &[u8]) -> Result<VerifiedTailnetIdentity> {
    if bytes.len() > 1024 * 1024 {
        bail!("Tailnet status response exceeds the size limit")
    }
    let status: TailnetStatusIdentity =
        serde_json::from_slice(bytes).context("parse local Tailnet identity status")?;
    let self_node = status
        .self_node
        .context("local Tailnet identity is unavailable")?;
    let ips: BTreeSet<_> = self_node
        .ips
        .iter()
        .filter_map(|ip| ip.parse::<std::net::IpAddr>().ok())
        .filter(|ip| is_tailnet_ip(*ip))
        .collect();
    if status.backend_state != "Running" || !valid_tailnet_self_id(&self_node.id) || ips.is_empty()
    {
        bail!("local Tailnet identity is not verified and running")
    }
    Ok(VerifiedTailnetIdentity {
        self_id: self_node.id,
        ips,
    })
}

pub(crate) fn valid_tailnet_self_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id.bytes().all(|byte| byte.is_ascii_graphic())
}

pub(crate) fn is_tailnet_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => ip.octets()[0] == 100 && (64..=127).contains(&ip.octets()[1]),
        std::net::IpAddr::V6(ip) => ip.octets()[..6] == [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0],
    }
}

pub(crate) fn verified_tailnet_identity() -> Result<VerifiedTailnetIdentity> {
    let mut command = system_command("/usr/bin/tailscale")
        .args(["status", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("start local Tailnet identity check")?;
    let stdout = command
        .stdout
        .take()
        .context("capture local Tailnet identity status")?;
    let capture = std::thread::spawn(move || drain_bounded(stdout, 1024 * 1024));
    let status = wait_for_child_with_timeout(
        &mut command,
        Duration::from_secs(2),
        "local Tailnet identity check",
    )?;
    if !status.success() {
        let _ = capture.join();
        bail!("local Tailnet identity check failed")
    }
    let output = join_capture(capture, "local Tailnet identity status")?;
    if output.exceeded {
        bail!("local Tailnet identity status exceeds the size limit")
    }
    parse_tailnet_identity(&output.bytes)
}

pub(crate) trait WireGuardDnsApplier: Send + Sync {
    fn snapshot(&self, interface: &str) -> Result<Option<WireGuardDnsSnapshot>>;
    fn apply(&self, interface: &str, snapshot: &WireGuardDnsSnapshot) -> Result<()>;
    fn revert(&self, interface: &str) -> Result<()>;
}

pub(crate) struct ResolvectlWireGuardDnsApplier;

impl WireGuardDnsApplier for ResolvectlWireGuardDnsApplier {
    fn snapshot(&self, interface: &str) -> Result<Option<WireGuardDnsSnapshot>> {
        if !Path::new("/usr/bin/resolvectl").is_file() {
            return Ok(None);
        }
        Ok(Some(WireGuardDnsSnapshot {
            resolvers: resolvectl_output_values(interface, "dns")?
                .into_iter()
                .map(|value| value.parse().context("parse resolved DNS server"))
                .collect::<Result<_>>()?,
            domains: resolvectl_output_values(interface, "domain")?,
        }))
    }

    fn apply(&self, interface: &str, snapshot: &WireGuardDnsSnapshot) -> Result<()> {
        if !Path::new("/usr/bin/resolvectl").is_file() {
            bail!("WireGuard split DNS requires systemd-resolved's resolvectl")
        }
        if snapshot.resolvers.is_empty() || snapshot.domains.is_empty() {
            bail!("WireGuard split DNS requires both resolver addresses and route domains")
        }
        let mut dns_arguments = vec!["dns".to_owned(), interface.to_owned()];
        dns_arguments.extend(snapshot.resolvers.iter().map(ToString::to_string));
        run_resolvectl(&dns_arguments, "set WireGuard link DNS servers")?;

        let mut domain_arguments = vec!["domain".to_owned(), interface.to_owned()];
        domain_arguments.extend(snapshot.domains.iter().map(|domain| {
            if domain.starts_with('~') {
                domain.clone()
            } else {
                format!("~{domain}")
            }
        }));
        run_resolvectl(&domain_arguments, "set WireGuard split-DNS route domains")
    }

    fn revert(&self, interface: &str) -> Result<()> {
        if !Path::new("/usr/bin/resolvectl").is_file() {
            return Ok(());
        }
        run_resolvectl(
            &["revert".into(), interface.into()],
            "revert HomeKhelper WireGuard link DNS",
        )
    }
}

pub(crate) fn read_tailnet_dns_state_at(
    path: &Path,
    require_root_owner: bool,
) -> Result<Option<TailnetDnsManagedState>> {
    let Some(file) = open_checked_state_file(path, require_root_owner)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.take(64 * 1024 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > 64 * 1024 {
        bail!("managed Tailnet DNS state exceeds the size limit")
    }
    Ok(Some(
        serde_json::from_slice(&bytes).context("parse managed Tailnet DNS state")?,
    ))
}

pub(crate) fn publish_tailnet_dns_state_at(
    path: &Path,
    state: &TailnetDnsManagedState,
    require_root_owner: bool,
) -> Result<()> {
    publish_privileged_state(path, &serde_json::to_vec(state)?, require_root_owner)
}

pub(crate) fn restore_link_dns(
    applier: &dyn WireGuardDnsApplier,
    interface: &str,
    snapshot: &WireGuardDnsSnapshot,
) -> Result<()> {
    if snapshot.resolvers.is_empty() && snapshot.domains.is_empty() {
        applier.revert(interface)
    } else {
        applier.apply(interface, snapshot)
    }
}

pub(crate) fn apply_tailnet_dns_at(
    path: &Path,
    require_root_owner: bool,
    self_id: &str,
    settings: &TailnetDnsApply,
    applier: &dyn WireGuardDnsApplier,
) -> Result<()> {
    if !valid_tailnet_self_id(self_id) {
        bail!("verified Tailnet identity is invalid")
    }
    let before = applier
        .snapshot("tailscale0")?
        .context("systemd-resolved is required for local Tailnet DNS")?;
    let existing = read_tailnet_dns_state_at(path, require_root_owner)?;
    let previous = if let Some(existing) = existing {
        if existing.tailnet_self_id != self_id {
            bail!("Tailnet identity changed; clear the existing DNS assignment before applying")
        }
        if before != existing.applied {
            bail!("Tailnet link DNS changed outside HomeKhelper; refusing to overwrite it")
        }
        existing.previous
    } else {
        before.clone()
    };
    let applied = WireGuardDnsSnapshot {
        resolvers: settings.resolvers.clone(),
        domains: settings
            .domains
            .iter()
            .map(|domain| {
                if domain.starts_with('~') {
                    domain.clone()
                } else {
                    format!("~{domain}")
                }
            })
            .collect(),
    };
    if let Err(error) = applier.apply("tailscale0", &applied) {
        return match restore_link_dns(applier, "tailscale0", &before) {
            Ok(()) => {
                Err(error).context("Tailnet DNS apply failed and prior link state was restored")
            }
            Err(rollback) => Err(error).context(format!(
                "Tailnet DNS apply failed; prior link-state rollback also failed: {rollback:#}"
            )),
        };
    }
    let state = TailnetDnsManagedState {
        tailnet_self_id: self_id.to_owned(),
        previous,
        applied,
    };
    if let Err(error) = publish_tailnet_dns_state_at(path, &state, require_root_owner) {
        return match restore_link_dns(applier, "tailscale0", &before) {
            Ok(()) => Err(error)
                .context("could not persist Tailnet DNS ownership; prior link state was restored"),
            Err(rollback) => Err(error).context(format!(
                "could not persist Tailnet DNS ownership; rollback also failed: {rollback:#}"
            )),
        };
    }
    Ok(())
}

pub(crate) fn clear_tailnet_dns_at(
    path: &Path,
    require_root_owner: bool,
    self_id: &str,
    applier: &dyn WireGuardDnsApplier,
) -> Result<()> {
    let state = read_tailnet_dns_state_at(path, require_root_owner)?
        .context("no HomeKhelper Tailnet DNS assignment is recorded")?;
    if state.tailnet_self_id != self_id {
        bail!("Tailnet identity changed; refusing to restore a different node's DNS snapshot")
    }
    let current = applier
        .snapshot("tailscale0")?
        .context("systemd-resolved is required to clear local Tailnet DNS")?;
    if current != state.applied {
        bail!("Tailnet link DNS changed outside HomeKhelper; refusing to clear it")
    }
    if let Err(error) = restore_link_dns(applier, "tailscale0", &state.previous) {
        return match applier.apply("tailscale0", &state.applied) {
            Ok(()) => Err(error).context("restoring prior Tailnet DNS failed; managed settings were reapplied"),
            Err(rollback) => Err(error).context(format!(
                "restoring prior Tailnet DNS failed and reapplying managed settings also failed: {rollback:#}"
            )),
        };
    }
    if let Err(error) = fs::remove_file(path)
        .context("remove Tailnet DNS ownership snapshot")
        .and_then(|()| {
            File::open(path.parent().context("Tailnet DNS state has no parent")?)?.sync_all()?;
            Ok(())
        })
    {
        return match applier.apply("tailscale0", &state.applied) {
            Ok(()) => {
                let persist = publish_tailnet_dns_state_at(path, &state, require_root_owner);
                match persist {
                    Ok(()) => Err(error).context(
                        "could not remove Tailnet DNS ownership snapshot; managed settings were restored",
                    ),
                    Err(rollback) => Err(error).context(format!(
                        "could not remove Tailnet DNS ownership snapshot and could not restore it: {rollback:#}"
                    )),
                }
            }
            Err(rollback) => Err(error).context(format!(
                "could not remove Tailnet DNS ownership snapshot; reapplying managed settings failed: {rollback:#}"
            )),
        };
    }
    Ok(())
}

pub(crate) fn verify_tailnet_dns_link() -> Result<String> {
    let identity = verified_tailnet_identity()?;
    let output = system_command("/usr/sbin/ip")
        .args(["link", "show", "dev", "tailscale0"])
        .output()
        .context("inspect verified Tailnet interface")?;
    if !output.status.success() {
        bail!("verified Tailnet interface tailscale0 is unavailable")
    }
    let link = String::from_utf8_lossy(&output.stdout);
    let flags = link
        .split_once('<')
        .and_then(|(_, remainder)| remainder.split_once('>'))
        .map(|(flags, _)| flags.split(',').any(|flag| flag == "UP"))
        .unwrap_or(false);
    if !flags {
        bail!("verified Tailnet interface tailscale0 is not up")
    }
    let addresses = system_command("/usr/sbin/ip")
        .args(["-o", "address", "show", "dev", "tailscale0"])
        .output()
        .context("verify addresses on local Tailnet interface")?;
    if !addresses.status.success() {
        bail!("could not verify addresses on local Tailnet interface")
    }
    let link_ips: BTreeSet<_> = String::from_utf8_lossy(&addresses.stdout)
        .split_ascii_whitespace()
        .filter_map(|word| word.split('/').next())
        .filter_map(|word| word.parse::<std::net::IpAddr>().ok())
        .filter(|ip| is_tailnet_ip(*ip))
        .collect();
    if identity.ips.is_disjoint(&link_ips) {
        bail!("tailscale0 does not contain an address from the verified local Tailnet identity")
    }
    Ok(identity.self_id)
}

pub(crate) fn run_resolvectl(arguments: &[String], action: &str) -> Result<()> {
    let status = system_command("/usr/bin/resolvectl")
        .args(arguments)
        .status()
        .with_context(|| format!("run {action}"))?;
    if !status.success() {
        bail!("{action} failed")
    }
    Ok(())
}

pub(crate) fn resolvectl_output_values(interface: &str, property: &str) -> Result<Vec<String>> {
    let output = system_command("/usr/bin/resolvectl")
        .args([property, interface])
        .output()
        .with_context(|| format!("read WireGuard link {property}"))?;
    if !output.status.success() {
        bail!("could not read WireGuard link {property}")
    }
    let text = String::from_utf8(output.stdout).context("resolvectl output is not UTF-8")?;
    let Some((_, values)) = text.trim().split_once("):") else {
        bail!("resolvectl returned an invalid per-link {property} row")
    };
    Ok(values
        .trim()
        .split_ascii_whitespace()
        .map(str::to_owned)
        .collect())
}

pub(crate) fn apply_wireguard_dns(
    applier: &dyn WireGuardDnsApplier,
    interface: &str,
    snapshot: &WireGuardDnsSnapshot,
) -> Result<()> {
    if snapshot.resolvers.is_empty() && snapshot.domains.is_empty() {
        applier.revert(interface)
    } else {
        applier.apply(interface, snapshot)
    }
}

pub(crate) fn restore_wireguard_dns(
    applier: &dyn WireGuardDnsApplier,
    interface: &str,
    snapshot: Option<&WireGuardDnsSnapshot>,
) -> Result<()> {
    if let Some(snapshot) = snapshot {
        if snapshot.resolvers.is_empty() && snapshot.domains.is_empty() {
            applier.revert(interface)
        } else {
            applier.apply(interface, snapshot)
        }
    } else {
        applier.revert(interface)
    }
}

pub(crate) fn remove_wireguard_interface_with_dns(
    interface: &str,
    dns_applier: &dyn WireGuardDnsApplier,
    remove_interface: impl FnOnce(&str) -> Result<()>,
) -> Result<()> {
    let previous_dns = dns_applier.snapshot(interface)?;
    dns_applier.revert(interface)?;
    if let Err(error) = remove_interface(interface) {
        return match restore_wireguard_dns(dns_applier, interface, previous_dns.as_ref()) {
            Ok(()) => Err(error),
            Err(rollback) => Err(error.context(format!(
                "WireGuard interface removal failed and per-link DNS rollback also failed: {rollback:#}"
            ))),
        };
    }
    Ok(())
}

pub(crate) fn wireguard_command_output(command: &mut Command, action: &str) -> Result<Vec<u8>> {
    let output = command
        .output()
        .with_context(|| format!("run WireGuard {action}"))?;
    if !output.status.success() {
        bail!("WireGuard {action} failed")
    }
    if output.stdout.len() > 256 * 1024 {
        bail!("WireGuard {action} returned too much output")
    }
    Ok(output.stdout)
}

pub(crate) fn owned_wireguard_snapshot(
    name: &str,
    dns_applier: &dyn WireGuardDnsApplier,
) -> Result<WireGuardRuntimeSnapshot> {
    let configuration = wireguard_command_output(
        system_command("/usr/bin/wg").args(["showconf", name]),
        "configuration snapshot",
    )?;
    let addresses = wireguard_command_output(
        system_command("/usr/sbin/ip").args(["-o", "address", "show", "dev", name]),
        "address snapshot",
    )?;
    let routes = wireguard_command_output(
        system_command("/usr/sbin/ip").args(["-o", "route", "show", "dev", name]),
        "route snapshot",
    )?;
    let link = wireguard_command_output(
        system_command("/usr/sbin/ip").args(["link", "show", "dev", name]),
        "link-state snapshot",
    )?;

    let addresses = String::from_utf8(addresses)
        .context("WireGuard address snapshot is not UTF-8")?
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            while let Some(field) = fields.next() {
                if matches!(field, "inet" | "inet6") {
                    return fields.next().map(str::to_owned);
                }
            }
            None
        })
        .collect();
    // HomeKhelper only creates CIDR routes from validated peer allowed-IPs.  Do not attempt to
    // replay policy-routing attributes or a default route from an older/manual configuration.
    let routes = String::from_utf8(routes)
        .context("WireGuard route snapshot is not UTF-8")?
        .lines()
        .filter_map(|line| line.split_ascii_whitespace().next())
        .filter_map(normalise_wireguard_route)
        .collect();
    let link = String::from_utf8(link).context("WireGuard link-state snapshot is not UTF-8")?;
    let was_up = link.contains('<') && link.contains("UP");
    Ok(WireGuardRuntimeSnapshot {
        configuration,
        addresses,
        routes,
        was_up,
        dns: dns_applier.snapshot(name)?,
    })
}

pub(crate) fn valid_wireguard_cidr(value: &str) -> bool {
    let Some((address, prefix)) = value.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    match address.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => prefix <= 32,
        Ok(std::net::IpAddr::V6(_)) => prefix <= 128,
        Err(_) => false,
    }
}

/// `ip route show dev` shortens host routes to a bare address (for example `10.44.0.2`).
/// Convert that presentation back to a CIDR before rollback so the route is not silently lost.
pub(crate) fn normalise_wireguard_route(value: &str) -> Option<String> {
    if valid_wireguard_cidr(value) {
        return Some(value.to_owned());
    }
    match value.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => Some(format!("{value}/32")),
        Ok(std::net::IpAddr::V6(_)) => Some(format!("{value}/128")),
        Err(_) => None,
    }
}

pub(crate) fn set_wireguard_configuration(
    name: &str,
    configuration: &[u8],
    action: &str,
) -> Result<()> {
    let mut command = system_command("/usr/bin/wg");
    command.args(["setconf", name, "/dev/stdin"]);
    command.stdin(Stdio::piped());
    let mut child = command
        .spawn()
        .with_context(|| format!("start WireGuard {action}"))?;
    child
        .stdin
        .take()
        .context("open WireGuard configuration input")?
        .write_all(configuration)
        .with_context(|| format!("write WireGuard {action}"))?;
    if !child.wait()?.success() {
        bail!("WireGuard {action} failed")
    }
    Ok(())
}

pub(crate) fn flush_wireguard_network(name: &str) -> Result<()> {
    run_wireguard_status(
        system_command("/usr/sbin/ip").args(["address", "flush", "dev", name, "scope", "global"]),
        "address replacement",
    )?;
    run_wireguard_status(
        system_command("/usr/sbin/ip").args(["route", "flush", "dev", name]),
        "route replacement",
    )
}

pub(crate) fn configure_wireguard_network(
    name: &str,
    addresses: &[String],
    routes: impl Iterator<Item = String>,
    up: bool,
    replace_routes: bool,
) -> Result<()> {
    for address in addresses {
        run_wireguard_status(
            system_command("/usr/sbin/ip").args(["address", "add", address, "dev", name]),
            "address configuration",
        )?;
    }
    for route in routes {
        run_wireguard_status(
            system_command("/usr/sbin/ip").args([
                "route",
                if replace_routes { "replace" } else { "add" },
                &route,
                "dev",
                name,
            ]),
            "route configuration",
        )?;
    }
    run_wireguard_status(
        system_command("/usr/sbin/ip").args([
            "link",
            "set",
            if up { "up" } else { "down" },
            "dev",
            name,
        ]),
        "interface activation",
    )
}

pub(crate) fn restore_wireguard_snapshot(
    name: &str,
    snapshot: &WireGuardRuntimeSnapshot,
    dns_applier: &dyn WireGuardDnsApplier,
) -> Result<()> {
    set_wireguard_configuration(name, &snapshot.configuration, "configuration rollback")?;
    flush_wireguard_network(name)?;
    configure_wireguard_network(
        name,
        &snapshot.addresses,
        snapshot.routes.clone().into_iter(),
        snapshot.was_up,
        true,
    )?;
    restore_wireguard_dns(dns_applier, name, snapshot.dns.as_ref())
}

/// Update an interface only when it was created by this helper. The old private key is kept only
/// in an in-memory `wg showconf` snapshot and is restored if any replacement step fails.
pub(crate) fn update_owned_wireguard_interface(
    interface: &WireGuardInterfaceApply,
    dns_applier: &dyn WireGuardDnsApplier,
) -> Result<()> {
    let snapshot = owned_wireguard_snapshot(&interface.name, dns_applier)?;
    let new_configuration = wireguard_config(interface);
    let new_routes = interface
        .peers
        .iter()
        .flat_map(|peer| peer.allowed_ips.iter().cloned())
        .collect::<Vec<_>>();
    apply_with_rollback(
        || {
            set_wireguard_configuration(
                &interface.name,
                new_configuration.as_bytes(),
                "configuration replacement",
            )?;
            flush_wireguard_network(&interface.name)?;
            configure_wireguard_network(
                &interface.name,
                &interface.addresses,
                new_routes.into_iter(),
                true,
                false,
            )?;
            apply_wireguard_dns(
                dns_applier,
                &interface.name,
                &WireGuardDnsSnapshot {
                    resolvers: interface.dns_resolvers.clone(),
                    domains: interface.dns_domains.clone(),
                },
            )
        },
        || restore_wireguard_snapshot(&interface.name, &snapshot, dns_applier),
        "WireGuard rollback also failed",
    )
}

pub(crate) fn apply_with_rollback(
    apply: impl FnOnce() -> Result<()>,
    rollback: impl FnOnce() -> Result<()>,
    rollback_context: &str,
) -> Result<()> {
    match apply() {
        Ok(()) => Ok(()),
        Err(error) => match rollback() {
            Ok(()) => Err(error),
            Err(rollback) => Err(error.context(format!("{rollback_context}: {rollback:#}"))),
        },
    }
}
