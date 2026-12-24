//! Vpn openvpn.

use super::*;

pub(crate) fn openvpn_server_config(
    server: &OpenVpnServerApply,
    directory: &Path,
) -> Result<String> {
    // OpenVPN's `server` directive takes a network address and a dotted netmask, not CIDR
    // notation. Keep the public typed protocol in CIDR form, then perform this fixed rendering
    // in the privileged helper after its independent validation.
    let network = server
        .network
        .parse::<ipnet::IpNet>()
        .context("parse validated OpenVPN network")?;
    let ipnet::IpNet::V4(network) = network else {
        bail!("OpenVPN server network must be IPv4")
    };
    let prefix = directory.join(&server.id);
    Ok(format!(
        "proto udp\nlocal {}\nport {}\ndev tun\ntopology subnet\nserver {} {}\ndh none\nca {}\ncert {}\nkey {}\npersist-key\npersist-tun\n",
        server.bind_address,
        server.port,
        network.network(),
        network.netmask(),
        prefix.join("ca.crt").display(),
        prefix.join("server.crt").display(),
        prefix.join("server.key").display(),
    ))
}

/// Store transient root-only OpenVPN inputs, then hand them to an administrator-provisioned
/// template unit. OpenVPN's `--test-crypto` only supports static-key configurations and rejects
/// valid TLS server plans, so the controlled systemd restart is the authoritative validation.
/// The old directory is retained until that service is up and is restored if it fails.
pub(crate) fn apply_openvpn_runtime(
    id: &str,
    config: String,
    ca_certificate: &str,
    certificate: &str,
    private_key: &str,
    runtime: &Path,
    unit: &str,
) -> Result<()> {
    ensure_private_openvpn_directory(runtime)?;
    apply_openvpn_runtime_with(
        OpenVpnRuntimeApply {
            id,
            config,
            ca_certificate,
            certificate,
            private_key,
            runtime,
            unit,
        },
        restart_openvpn_service,
    )
}

pub(crate) struct OpenVpnRuntimeApply<'a> {
    pub(crate) id: &'a str,
    pub(crate) config: String,
    pub(crate) ca_certificate: &'a str,
    pub(crate) certificate: &'a str,
    pub(crate) private_key: &'a str,
    pub(crate) runtime: &'a Path,
    pub(crate) unit: &'a str,
}

pub(crate) fn apply_openvpn_runtime_with(
    apply: OpenVpnRuntimeApply<'_>,
    mut restart: impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    let OpenVpnRuntimeApply {
        id,
        config,
        ca_certificate,
        certificate,
        private_key,
        runtime,
        unit,
    } = apply;
    let live = runtime.join(id);
    let staged = runtime.join(format!(".{id}-{}.new", std::process::id()));
    let backup = runtime.join(format!(".{id}-{}.old", std::process::id()));
    if staged.exists() || backup.exists() {
        bail!("OpenVPN staging path already exists")
    }
    let had_previous_runtime = live.exists();
    fs::create_dir(&staged).context("create OpenVPN staging directory")?;
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o700))?;
    let write = |name: &str, value: &[u8]| -> Result<()> {
        let path = staged.join(name);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        file.write_all(value)?;
        file.sync_all()?;
        Ok(())
    };
    let result = (|| {
        write("ca.crt", ca_certificate.as_bytes())?;
        write("server.crt", certificate.as_bytes())?;
        write("server.key", private_key.as_bytes())?;
        write("server.conf", config.as_bytes())?;
        if live.exists() {
            fs::rename(&live, &backup).context("backup active OpenVPN runtime")?;
        }
        fs::rename(&staged, &live).context("activate OpenVPN runtime")?;
        restart(unit)?;
        if backup.exists() {
            fs::remove_dir_all(&backup).context("remove OpenVPN runtime backup")?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        let rollback = if backup.exists() {
            let failed = runtime.join(format!(".{id}-{}.failed", std::process::id()));
            restore_openvpn_runtime_files(&live, &backup, &failed).and_then(|displaced| {
                let restart = restart(unit);
                let cleanup = if displaced {
                    fs::remove_dir_all(&failed).context("remove failed OpenVPN runtime")
                } else {
                    Ok(())
                };
                match (restart, cleanup) {
                    (Ok(()), Ok(())) => Ok(()),
                    (Err(restart), Ok(())) => Err(restart),
                    (Ok(()), Err(cleanup)) => Err(cleanup),
                    (Err(restart), Err(cleanup)) => Err(restart.context(format!(
                        "OpenVPN failed-runtime cleanup also failed: {cleanup:#}"
                    ))),
                }
            })
        } else if !had_previous_runtime && live.exists() {
            let status = system_command("/usr/bin/systemctl")
                .args(["stop", unit])
                .status()
                .context("stop failed first OpenVPN activation");
            match status {
                Ok(status) if status.success() => {
                    fs::remove_dir_all(&live).context("remove failed OpenVPN runtime")
                }
                Ok(_) => Err(anyhow::anyhow!(
                    "failed first OpenVPN activation could not be stopped"
                )),
                Err(error) => Err(error),
            }
        } else if live.exists() {
            // The old live directory is still in place if the rename to backup did not happen.
            Ok(())
        } else {
            Ok(())
        };
        let staging_cleanup = if staged.exists() {
            fs::remove_dir_all(&staged).context("remove failed OpenVPN staging directory")
        } else {
            Ok(())
        };
        return match (rollback, staging_cleanup) {
            (Ok(()), Ok(())) => Err(error),
            (Err(rollback), Ok(())) => Err(error.context(format!(
                "OpenVPN rollback also failed: {rollback:#}"
            ))),
            (Ok(()), Err(cleanup)) => Err(error.context(format!(
                "OpenVPN staging cleanup also failed: {cleanup:#}"
            ))),
            (Err(rollback), Err(cleanup)) => Err(error.context(format!(
                "OpenVPN rollback also failed: {rollback:#}; staging cleanup also failed: {cleanup:#}"
            ))),
        };
    }
    Ok(())
}

/// Restore the prior helper-owned runtime even when activation failed after the old directory
/// was moved aside but before the staged replacement became the live directory.
pub(crate) fn restore_openvpn_runtime_files(
    live: &Path,
    backup: &Path,
    failed: &Path,
) -> Result<bool> {
    if !backup.is_dir() {
        bail!("OpenVPN backup runtime is unavailable for rollback")
    }
    if failed.exists() {
        bail!("OpenVPN failed-runtime rollback path already exists")
    }
    let displaced = live.exists();
    if displaced {
        fs::rename(live, failed).context("move failed OpenVPN runtime aside")?;
    }
    if let Err(error) = fs::rename(backup, live) {
        if displaced && let Err(restore_error) = fs::rename(failed, live) {
            return Err(error).context(format!(
                "restore prior OpenVPN runtime failed; recovery of displaced runtime also failed: {restore_error}"
            ));
        }
        return Err(error).context("restore previous OpenVPN runtime directory");
    }
    Ok(displaced)
}

/// `systemctl restart` succeeds once a `Type=simple` process has been spawned, even when
/// OpenVPN exits moments later after parsing a bad credential. Wait briefly, then query the unit
/// state so a malformed replacement triggers the runtime-directory rollback instead of replacing
/// an otherwise healthy VPN with a failed service.
pub(crate) fn restart_openvpn_service(unit: &str) -> Result<()> {
    let status = system_command("/usr/bin/systemctl")
        .args(["restart", unit])
        .status()
        .context("restart OpenVPN service")?;
    if !status.success() {
        bail!("OpenVPN service restart failed")
    }
    std::thread::sleep(std::time::Duration::from_millis(300));
    let status = system_command("/usr/bin/systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .context("check OpenVPN service health")?;
    if !status.success() {
        bail!("OpenVPN service did not remain active after restart")
    }
    Ok(())
}

pub(crate) fn apply_openvpn_server(server: &OpenVpnServerApply, runtime: &Path) -> Result<()> {
    apply_openvpn_runtime(
        &server.id,
        openvpn_server_config(server, runtime)?,
        &server.ca_certificate,
        &server.certificate,
        &server.private_key,
        runtime,
        &format!("homekhelper-openvpn@{}.service", server.id),
    )
}

pub(crate) fn openvpn_client_device_name(id: &str) -> String {
    // Stable 48-bit FNV-1a suffix, prefixed with `hk`; the resulting Linux interface name is
    // always 14 characters and deterministic across daemon restarts/builds.
    let hash = id.bytes().fold(0xcbf29ce484222325u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3)
    });
    format!("hk{:012x}", hash & 0x0000_ffff_ffff_ffff)
}

pub(crate) fn openvpn_client_config(client: &OpenVpnClientApply, directory: &Path) -> String {
    let prefix = directory.join(&client.id);
    format!(
        "client\nnobind\nproto udp\nremote {} {}\ndev {}\nca {}\ncert {}\nkey {}\npersist-key\npersist-tun\n",
        client.remote_host,
        client.remote_port,
        openvpn_client_device_name(&client.id),
        prefix.join("ca.crt").display(),
        prefix.join("server.crt").display(),
        prefix.join("server.key").display(),
    )
}

pub(crate) fn apply_openvpn_client(client: &OpenVpnClientApply, runtime: &Path) -> Result<()> {
    ensure_private_openvpn_directory(runtime)?;
    let client_runtime = runtime.join("clients");
    ensure_openvpn_client_device_name_is_unique(&client_runtime, &client.id)?;
    apply_openvpn_runtime(
        &client.id,
        openvpn_client_config(client, &client_runtime),
        &client.ca_certificate,
        &client.certificate,
        &client.private_key,
        &client_runtime,
        &format!("homekhelper-openvpn-client@{}.service", client.id),
    )
}

pub(crate) fn ensure_private_openvpn_directory(directory: &Path) -> Result<()> {
    fs::create_dir_all(directory).context("create HomeKhelper OpenVPN runtime directory")?;
    let metadata =
        fs::symlink_metadata(directory).context("inspect HomeKhelper OpenVPN runtime directory")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() || metadata.uid() != 0 {
        bail!("HomeKhelper OpenVPN runtime directory is not a root-owned directory")
    }
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
        .context("restrict HomeKhelper OpenVPN runtime directory")?;
    ensure_root_owned_directory(directory, 0o700)
}

pub(crate) fn ensure_openvpn_client_device_name_is_unique(runtime: &Path, id: &str) -> Result<()> {
    if !valid_openvpn_client_id(id) {
        bail!("OpenVPN client id is invalid")
    }
    if !runtime.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(runtime).context("inspect managed OpenVPN clients")? {
        let entry = entry?;
        let other_id = entry.file_name();
        let Some(other_id) = other_id.to_str() else {
            bail!("managed OpenVPN client id is not UTF-8")
        };
        if other_id != id
            && valid_openvpn_client_id(other_id)
            && openvpn_client_device_name(other_id) == openvpn_client_device_name(id)
        {
            bail!("OpenVPN client tunnel interface name collides with another managed client")
        }
    }
    Ok(())
}

pub(crate) fn validate_owned_openvpn_client_runtime(id: &str, runtime: &Path) -> Result<String> {
    if !valid_openvpn_client_id(id) {
        bail!("OpenVPN client id is invalid")
    }
    let clients = runtime.join("clients");
    let client_directory = clients.join(id);
    for directory in [runtime, &clients, &client_directory] {
        let metadata = fs::symlink_metadata(directory).with_context(|| {
            format!(
                "inspect HomeKhelper OpenVPN directory {}",
                directory.display()
            )
        })?;
        if metadata.file_type().is_symlink()
            || !metadata.is_dir()
            || metadata.uid() != 0
            || metadata.mode() & 0o777 != 0o700
        {
            bail!("OpenVPN client runtime directory is not root-owned and private")
        }
    }
    let config = client_directory.join("server.conf");
    let metadata =
        fs::symlink_metadata(&config).context("inspect managed OpenVPN client config")?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o777 != 0o600
        || metadata.len() > 64 * 1024
    {
        bail!("OpenVPN client config is not a root-owned private regular file")
    }
    let contents = fs::read_to_string(config).context("read managed OpenVPN client config")?;
    let expected = format!("dev {}\n", openvpn_client_device_name(id));
    if !contents.lines().any(|line| line == expected.trim_end()) {
        bail!("OpenVPN client config does not declare its HomeKhelper tunnel interface")
    }
    Ok(openvpn_client_device_name(id))
}

pub(crate) fn valid_openvpn_client_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

pub(crate) fn apply_openvpn_client_dns(
    request: &OpenVpnClientDnsApply,
    runtime: &Path,
) -> Result<()> {
    let interface = validate_owned_openvpn_client_runtime(&request.id, runtime)?;
    if !wireguard_interface_exists(&interface)? {
        bail!("OpenVPN client tunnel link is not active; split DNS was not applied")
    }
    let dns = ResolvectlWireGuardDnsApplier;
    let previous = dns.snapshot(&interface)?.unwrap_or_default();
    let desired = WireGuardDnsSnapshot {
        resolvers: request.resolvers.clone(),
        domains: request.domains.clone(),
    };
    if let Err(error) = dns.apply(&interface, &desired) {
        let rollback = if previous.resolvers.is_empty() && previous.domains.is_empty() {
            dns.revert(&interface)
        } else {
            dns.apply(&interface, &previous)
        };
        return match rollback {
            Ok(()) => Err(error).context("OpenVPN split-DNS apply failed and previous link DNS was restored"),
            Err(rollback_error) => Err(error).context(format!(
                "OpenVPN split-DNS apply failed; restoring previous link DNS also failed: {rollback_error:#}"
            )),
        };
    }
    Ok(())
}

pub(crate) fn clear_openvpn_client_dns(id: &str, runtime: &Path) -> Result<()> {
    let interface = validate_owned_openvpn_client_runtime(id, runtime)?;
    if !wireguard_interface_exists(&interface)? {
        return Ok(());
    }
    ResolvectlWireGuardDnsApplier.revert(&interface)
}

pub(crate) fn remove_openvpn_runtime(
    ids: &[String],
    runtime_directory: &Path,
    unit_prefix: &str,
) -> Result<()> {
    remove_openvpn_runtime_with(ids, runtime_directory, unit_prefix, |unit| {
        let status = system_command("/usr/bin/systemctl")
            .args(["stop", unit])
            .status()
            .context("stop OpenVPN service")?;
        if !status.success() {
            bail!("OpenVPN service stop failed")
        }
        Ok(())
    })
}

pub(crate) fn remove_openvpn_runtime_with(
    ids: &[String],
    runtime_directory: &Path,
    unit_prefix: &str,
    mut stop: impl FnMut(&str) -> Result<()>,
) -> Result<()> {
    for id in ids {
        if id.is_empty()
            || id.len() > 64
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        {
            bail!("OpenVPN runtime id is invalid")
        }
        let live = runtime_directory.join(id);
        if !live.is_dir() {
            bail!("OpenVPN runtime is not owned by the privileged helper")
        }
        stop(&format!("{unit_prefix}@{id}.service"))?;
        fs::remove_dir_all(&live).context("remove OpenVPN runtime material")?;
    }
    Ok(())
}
