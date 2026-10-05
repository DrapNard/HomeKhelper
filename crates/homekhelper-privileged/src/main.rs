//! Platform-specific action backends intentionally share this binary's typed socket transport.
//! Linux-only implementation helpers remain compiled for the Linux backend; macOS selects its
//! own narrow backend below.
#![cfg_attr(target_os = "macos", allow(dead_code, unused_imports))]

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use homekhelper_privileged::{
    ContainerAction, ContainerCommand, ContainerPortProtocol, ContainerRuntime, ContainerVolume,
    ContainerVolumeBtrfsCompression, HelperPaths, HostFilesystemEntry, HostFilesystemEntryKind,
    OpenVpnClientApply, OpenVpnServerApply, PowerAction, PrivilegedResponse, SambaAccountApply,
    ShareDefinition, ShareProvider, StorageFilesystemFormat, StorageFormatCommand, SystemActions,
    WireGuardInterfaceApply, handle_request, plan, request_from_reader,
};
use serde::Deserialize;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::fd::AsRawFd;
#[cfg(target_os = "macos")]
use std::os::unix::fs::DirBuilderExt;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

/// Root-owned inventory of interfaces the helper itself created. It is intentionally separate
/// from daemon state: losing daemon state must never turn an administrator interface into a
/// deletable one.
const WIREGUARD_OWNERSHIP_FILE: &str = "/var/lib/homekhelper/privileged-wireguard-interfaces";
/// Administrator-owned registry of named managed container storage roots. The daemon can select
/// a name, but never supplies a path. The built-in `default` remains available when this file is
/// absent so upgrades retain the original managed-volume boundary.
const CONTAINER_VOLUME_ROOTS_FILE: &str = "/etc/homekhelper/container-volume-roots.json";
const DEFAULT_CONTAINER_VOLUME_ROOT: &str = "/var/lib/homekhelper/privileged-containers";

/// macOS build deployments always use this root-owned worker.  The daemon can submit only an
/// opaque UUID over the local authenticated socket; it never controls a program, a path, or
/// worker flags.
#[cfg(target_os = "macos")]
const MACOS_BUILDD_PATH: &str = "/usr/local/libexec/homekhelper-buildd";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContainerVolumeRootRegistry {
    roots: BTreeMap<String, PathBuf>,
}

struct BoundedCapture {
    bytes: Vec<u8>,
    exceeded: bool,
}

/// A directory created while preparing a container.  Container runtimes do not have a
/// transaction spanning `create` and the helper-created bind mounts, so this small record lets
/// us roll back only paths made by the failing request.  Existing application data is never
/// included here.
struct NewlyCreatedManagedVolume {
    path: PathBuf,
    is_btrfs_subvolume: bool,
}

/// Drain a child pipe completely while retaining only a bounded prefix. Draining after the limit
/// is essential: stopping the reader would leave the child blocked on a full pipe.
fn drain_bounded<R: Read>(mut reader: R, limit: usize) -> std::io::Result<BoundedCapture> {
    let mut capture = BoundedCapture {
        bytes: Vec::with_capacity(limit.min(8192)),
        exceeded: false,
    };
    let mut buffer = [0_u8; 8192];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            return Ok(capture);
        }
        let remaining = limit.saturating_sub(capture.bytes.len());
        let retained = remaining.min(count);
        capture.bytes.extend_from_slice(&buffer[..retained]);
        capture.exceeded |= retained != count;
    }
}

fn join_capture(
    capture: std::thread::JoinHandle<std::io::Result<BoundedCapture>>,
    name: &str,
) -> Result<BoundedCapture> {
    Ok(capture
        .join()
        .map_err(|_| anyhow::anyhow!("{name} capture thread panicked"))??)
}

#[derive(Parser)]
#[command(
    name = "homekhelper-privileged",
    about = "HomeKhelper restricted privileged helper"
)]
struct Cli {
    #[command(subcommand)]
    command: CommandName,
}

#[derive(Subcommand)]
enum CommandName {
    /// Read exactly one typed JSON request from stdin and apply it.
    Apply,
    /// Read a typed JSON request and print its safe rendered plan without changing the system.
    Plan,
    /// Serve one typed request per connection on a restricted local Unix socket.
    Serve {
        #[arg(long, default_value = default_socket_path())]
        socket: PathBuf,
        /// Only this unprivileged daemon account may submit typed requests over the socket.
        #[arg(long, default_value = "homekhelper")]
        allowed_user: String,
    },
}

struct LinuxActions;

const fn default_socket_path() -> &'static str {
    if cfg!(target_os = "macos") {
        "/var/run/homekhelper/privileged.sock"
    } else {
        "/run/homekhelper/privileged.sock"
    }
}

#[cfg(target_os = "macos")]
fn prepare_macos_socket_directory(socket: &Path) -> Result<()> {
    if socket != Path::new(default_socket_path()) {
        bail!("macOS helper requires the fixed privileged socket path")
    }
    let parent = socket.parent().context("privileged socket parent")?;
    match fs::symlink_metadata(parent) {
        Ok(metadata) => {
            if !metadata.is_dir()
                || metadata.file_type().is_symlink()
                || metadata.uid() != 0
                || metadata.mode() & 0o022 != 0
            {
                bail!("macOS privileged socket directory must be root-owned and non-writable")
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            // /var/run is recreated on boot. The fixed parent is created by the root helper,
            // never from an API-provided path, before accepting any daemon requests.
            std::fs::DirBuilder::new().mode(0o755).create(parent)?;
        }
        Err(error) => return Err(error).context("inspect macOS socket directory"),
    }
    Ok(())
}

/// Named provider commands must not inherit a caller-controlled execution environment. The
/// helper intentionally has no generic command API, and its fixed PATH prevents binary shadowing
/// when it is launched by a service manager or a future local transport.
fn system_command(program: &str) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LANG", "C");
    command
}

fn wireguard_config(interface: &WireGuardInterfaceApply) -> String {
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

fn run_wireguard_status(command: &mut Command, action: &str) -> Result<()> {
    let status = command
        .status()
        .with_context(|| format!("run WireGuard {action}"))?;
    if !status.success() {
        bail!("WireGuard {action} failed")
    }
    Ok(())
}

fn delete_wireguard_interface(name: &str) -> Result<()> {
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

fn owned_wireguard_interfaces() -> Result<BTreeSet<String>> {
    match fs::read_to_string(WIREGUARD_OWNERSHIP_FILE) {
        Ok(contents) => contents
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
            .collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(error) => Err(error).context("read helper-owned WireGuard interface inventory"),
    }
}

fn write_owned_wireguard_interfaces(names: &BTreeSet<String>) -> Result<()> {
    let path = Path::new(WIREGUARD_OWNERSHIP_FILE);
    fs::create_dir_all(path.parent().context("WireGuard inventory parent")?)?;
    let temporary = path.with_extension(format!("tmp-{}", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .context("create helper-owned WireGuard interface inventory")?;
    for name in names {
        writeln!(file, "{name}")?;
    }
    file.sync_all()?;
    fs::rename(&temporary, path).context("atomically update WireGuard interface inventory")?;
    Ok(())
}

fn record_owned_wireguard_interface(name: &str) -> Result<()> {
    let mut names = owned_wireguard_interfaces()?;
    names.insert(name.to_owned());
    write_owned_wireguard_interfaces(&names)
}

fn forget_owned_wireguard_interfaces(remove: &[String]) -> Result<()> {
    let mut names = owned_wireguard_interfaces()?;
    for name in remove {
        names.remove(name);
    }
    write_owned_wireguard_interfaces(&names)
}

fn wireguard_interface_exists(name: &str) -> Result<bool> {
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
fn apply_new_wireguard_interface(interface: &WireGuardInterfaceApply) -> Result<()> {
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
        Ok(())
    })();
    if result.is_err() {
        let _ = delete_wireguard_interface(&interface.name);
    }
    result
}

/// A short-lived snapshot of an interface owned by this helper.  `configuration` contains the
/// WireGuard private key returned by `wg showconf`, so it must remain in process memory only.
/// It is never logged, persisted, or sent back to the daemon.
struct WireGuardRuntimeSnapshot {
    configuration: Vec<u8>,
    addresses: Vec<String>,
    routes: Vec<String>,
    was_up: bool,
}

fn wireguard_command_output(command: &mut Command, action: &str) -> Result<Vec<u8>> {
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

fn owned_wireguard_snapshot(name: &str) -> Result<WireGuardRuntimeSnapshot> {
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
    })
}

fn valid_wireguard_cidr(value: &str) -> bool {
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
fn normalise_wireguard_route(value: &str) -> Option<String> {
    if valid_wireguard_cidr(value) {
        return Some(value.to_owned());
    }
    match value.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => Some(format!("{value}/32")),
        Ok(std::net::IpAddr::V6(_)) => Some(format!("{value}/128")),
        Err(_) => None,
    }
}

fn set_wireguard_configuration(name: &str, configuration: &[u8], action: &str) -> Result<()> {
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

fn flush_wireguard_network(name: &str) -> Result<()> {
    run_wireguard_status(
        system_command("/usr/sbin/ip").args(["address", "flush", "dev", name, "scope", "global"]),
        "address replacement",
    )?;
    run_wireguard_status(
        system_command("/usr/sbin/ip").args(["route", "flush", "dev", name]),
        "route replacement",
    )
}

fn configure_wireguard_network(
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

fn restore_wireguard_snapshot(name: &str, snapshot: &WireGuardRuntimeSnapshot) -> Result<()> {
    set_wireguard_configuration(name, &snapshot.configuration, "configuration rollback")?;
    flush_wireguard_network(name)?;
    configure_wireguard_network(
        name,
        &snapshot.addresses,
        snapshot.routes.clone().into_iter(),
        snapshot.was_up,
        true,
    )
}

/// Update an interface only when it was created by this helper. The old private key is kept only
/// in an in-memory `wg showconf` snapshot and is restored if any replacement step fails.
fn update_owned_wireguard_interface(interface: &WireGuardInterfaceApply) -> Result<()> {
    let snapshot = owned_wireguard_snapshot(&interface.name)?;
    let new_configuration = wireguard_config(interface);
    let new_routes = interface
        .peers
        .iter()
        .flat_map(|peer| peer.allowed_ips.iter().cloned())
        .collect::<Vec<_>>();
    let result = (|| {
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
        )
    })();
    if let Err(error) = result {
        if let Err(rollback) = restore_wireguard_snapshot(&interface.name, &snapshot) {
            return Err(error.context(format!("WireGuard rollback also failed: {rollback:#}")));
        }
        return Err(error);
    }
    Ok(())
}

fn openvpn_server_config(server: &OpenVpnServerApply, directory: &Path) -> Result<String> {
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
fn apply_openvpn_runtime(
    id: &str,
    config: String,
    ca_certificate: &str,
    certificate: &str,
    private_key: &str,
    runtime: &Path,
    unit: &str,
) -> Result<()> {
    let live = runtime.join(id);
    let staged = runtime.join(format!(".{id}-{}.new", std::process::id()));
    let backup = runtime.join(format!(".{id}-{}.old", std::process::id()));
    fs::create_dir_all(runtime).context("create OpenVPN runtime directory")?;
    if staged.exists() || backup.exists() {
        bail!("OpenVPN staging path already exists")
    }
    fs::create_dir(&staged).context("create OpenVPN staging directory")?;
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
        restart_openvpn_service(unit)?;
        if backup.exists() {
            fs::remove_dir_all(&backup).context("remove OpenVPN runtime backup")?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        if live.exists() && backup.exists() {
            let failed = runtime.join(format!(".{id}-{}.failed", std::process::id()));
            let _ = fs::rename(&live, &failed);
            let _ = fs::rename(&backup, &live);
            let _ = system_command("/usr/bin/systemctl")
                .args(["restart", unit])
                .status();
            let _ = fs::remove_dir_all(failed);
        } else if live.exists() {
            // A first activation has no previous runtime to restore.  Do not leave its failed
            // credential material on disk or let systemd retry a configuration we rejected.
            let _ = system_command("/usr/bin/systemctl")
                .args(["stop", unit])
                .status();
            let _ = fs::remove_dir_all(&live);
        }
        let _ = fs::remove_dir_all(&staged);
        return Err(error);
    }
    Ok(())
}

/// `systemctl restart` succeeds once a `Type=simple` process has been spawned, even when
/// OpenVPN exits moments later after parsing a bad credential. Wait briefly, then query the unit
/// state so a malformed replacement triggers the runtime-directory rollback instead of replacing
/// an otherwise healthy VPN with a failed service.
fn restart_openvpn_service(unit: &str) -> Result<()> {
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

fn apply_openvpn_server(server: &OpenVpnServerApply, runtime: &Path) -> Result<()> {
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

fn openvpn_client_config(client: &OpenVpnClientApply, directory: &Path) -> String {
    let prefix = directory.join(&client.id);
    format!(
        "client\nnobind\nproto udp\nremote {} {}\ndev tun\nca {}\ncert {}\nkey {}\npersist-key\npersist-tun\n",
        client.remote_host,
        client.remote_port,
        prefix.join("ca.crt").display(),
        prefix.join("server.crt").display(),
        prefix.join("server.key").display(),
    )
}

fn apply_openvpn_client(client: &OpenVpnClientApply, runtime: &Path) -> Result<()> {
    apply_openvpn_runtime(
        &client.id,
        openvpn_client_config(client, runtime),
        &client.ca_certificate,
        &client.certificate,
        &client.private_key,
        runtime,
        &format!("homekhelper-openvpn-client@{}.service", client.id),
    )
}

fn remove_openvpn_runtime(
    ids: &[String],
    runtime_directory: &Path,
    unit_prefix: &str,
) -> Result<()> {
    for id in ids {
        let live = runtime_directory.join(id);
        if !live.is_dir() {
            bail!("OpenVPN runtime is not owned by the privileged helper")
        }
        let status = system_command("/usr/bin/systemctl")
            .args(["stop", &format!("{unit_prefix}@{id}.service")])
            .status()
            .context("stop OpenVPN service")?;
        if !status.success() {
            bail!("OpenVPN service stop failed")
        }
        fs::remove_dir_all(&live).context("remove OpenVPN runtime material")?;
    }
    Ok(())
}

impl SystemActions for LinuxActions {
    fn validate_samba(&self, configuration: &Path) -> Result<()> {
        let status = system_command("testparm")
            .args([
                "--suppress-prompt",
                configuration.to_str().context("Samba path")?,
            ])
            .status()?;
        if !status.success() {
            bail!("Samba configuration validation failed")
        }
        Ok(())
    }

    fn reload_samba(&self) -> Result<()> {
        let status = system_command("systemctl")
            .args(["reload", "smb"])
            .status()?;
        if !status.success() {
            bail!("Samba reload failed")
        }
        Ok(())
    }

    fn apply_samba_accounts(&self, accounts: &[SambaAccountApply]) -> Result<()> {
        for account in accounts {
            // `smbpasswd -a` requires a pre-existing Unix account. Check it explicitly so this
            // narrow API cannot become an unexpected host-account provisioning mechanism.
            let exists = system_command("/usr/bin/getent")
                .args(["passwd", &account.username])
                .status()
                .context("check local Samba account identity")?;
            if !exists.success() {
                bail!("local account {} does not exist", account.username)
            }

            let mut child = system_command("/usr/bin/smbpasswd")
                .args(["-a", "-s", &account.username])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .context("start Samba account provisioning")?;
            let mut stdin = child.stdin.take().context("open Samba password input")?;
            // smbpasswd reads the password twice. It is never passed through argv, a file, or a
            // log, and the child is waited on before this transient buffer is dropped.
            stdin
                .write_all(account.password.as_bytes())
                .and_then(|()| stdin.write_all(b"\n"))
                .and_then(|()| stdin.write_all(account.password.as_bytes()))
                .and_then(|()| stdin.write_all(b"\n"))
                .context("write Samba password input")?;
            drop(stdin);
            let status = child
                .wait()
                .context("wait for Samba account provisioning")?;
            if !status.success() {
                bail!("Samba account provisioning failed")
            }
        }
        Ok(())
    }

    fn samba_account_exists(&self, username: &str) -> Result<bool> {
        let status = system_command("/usr/bin/pdbedit")
            .args(["-L", "-u", username])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("inspect Samba account")?;
        Ok(status.success())
    }

    fn reload_nfs(&self) -> Result<()> {
        let status = system_command("exportfs").arg("-ra").status()?;
        if !status.success() {
            bail!("NFS export reload failed")
        }
        Ok(())
    }

    fn manage_webdav(&self, configuration: &Path) -> Result<()> {
        let action = if webdav_sidecar_should_run(configuration)? {
            "restart"
        } else {
            "stop"
        };
        let status = system_command("systemctl")
            .args([action, "homekhelper-webdav"])
            .status()?;
        if !status.success() {
            bail!("WebDAV sidecar {action} failed")
        }
        Ok(())
    }

    fn validate_caddy(&self, configuration: &Path) -> Result<()> {
        let status = system_command("caddy")
            .args([
                "validate",
                "--config",
                configuration.to_str().context("Caddy configuration path")?,
                "--adapter",
                "caddyfile",
            ])
            .status()?;
        if !status.success() {
            bail!("Caddy configuration validation failed")
        }
        Ok(())
    }

    fn reload_caddy(&self) -> Result<()> {
        let status = system_command("systemctl")
            .args(["reload", "caddy"])
            .status()?;
        if !status.success() {
            bail!("Caddy reload failed")
        }
        Ok(())
    }

    fn validate_traefik(&self, configuration: &Path) -> Result<()> {
        let status = system_command("traefik")
            .args(["check-config", "--configFile"])
            .arg(configuration)
            .status()
            .context("run Traefik configuration validation")?;
        if !status.success() {
            bail!("Traefik configuration validation failed")
        }
        Ok(())
    }

    fn reload_traefik(&self) -> Result<()> {
        let status = system_command("systemctl")
            .args(["reload", "traefik"])
            .status()?;
        if !status.success() {
            bail!("Traefik reload failed")
        }
        Ok(())
    }

    fn validate_dnsmasq(&self, configuration: &Path) -> Result<()> {
        let status = system_command("/usr/sbin/dnsmasq")
            .arg("--test")
            .arg(format!(
                "--conf-file={}",
                configuration
                    .to_str()
                    .context("dnsmasq configuration path")?
            ))
            .status()
            .context("run dnsmasq configuration validation")?;
        if !status.success() {
            bail!("dnsmasq configuration validation failed")
        }
        Ok(())
    }

    fn reload_dnsmasq(&self) -> Result<()> {
        let status = system_command("/usr/bin/systemctl")
            // dnsmasq SIGHUP refreshes hosts and resolver data but does not reliably reread
            // generated `conf-file` directives. A bounded service restart is therefore the
            // only honest apply boundary for this provider.
            .args(["restart", "dnsmasq.service"])
            .status()
            .context("reload dnsmasq")?;
        if !status.success() {
            bail!("dnsmasq reload failed")
        }
        Ok(())
    }

    fn validate_unbound(&self, configuration: &Path) -> Result<()> {
        let status = system_command("/usr/sbin/unbound-checkconf")
            .arg(configuration)
            .status()
            .context("run Unbound configuration validation")?;
        if !status.success() {
            bail!("Unbound configuration validation failed")
        }
        Ok(())
    }

    fn reload_unbound(&self) -> Result<()> {
        let status = system_command("/usr/bin/systemctl")
            // Generated includes are read at process startup on common Unbound packages. A
            // restart is therefore the narrow, honest transactional apply boundary.
            .args(["restart", "unbound.service"])
            .status()
            .context("reload Unbound")?;
        if !status.success() {
            bail!("Unbound reload failed")
        }
        Ok(())
    }

    fn apply_wireguard(&self, interfaces: &[WireGuardInterfaceApply]) -> Result<()> {
        let mut created: Vec<&str> = Vec::new();
        for interface in interfaces {
            let owned = owned_wireguard_interfaces()?;
            let exists = wireguard_interface_exists(&interface.name)?;
            let result = if owned.contains(&interface.name) && exists {
                update_owned_wireguard_interface(interface)
            } else {
                apply_new_wireguard_interface(interface)
            };
            if let Err(error) = result {
                for name in created.iter().rev() {
                    let _ = delete_wireguard_interface(name);
                    let _ = forget_owned_wireguard_interfaces(&[(*name).to_owned()]);
                }
                return Err(error);
            }
            // An already-owned interface retains its ownership record. New interfaces are
            // recorded only after their complete configuration succeeds.
            if owned.contains(&interface.name) {
                continue;
            }
            if let Err(error) = record_owned_wireguard_interface(&interface.name) {
                let _ = delete_wireguard_interface(&interface.name);
                for name in created.iter().rev() {
                    let _ = delete_wireguard_interface(name);
                    let _ = forget_owned_wireguard_interfaces(&[(*name).to_owned()]);
                }
                return Err(error);
            }
            created.push(interface.name.as_str());
        }
        Ok(())
    }

    fn remove_wireguard(&self, names: &[String]) -> Result<()> {
        let owned = owned_wireguard_interfaces()?;
        if names.iter().any(|name| !owned.contains(name)) {
            bail!("WireGuard interface is not owned by the privileged helper")
        }
        for name in names {
            delete_wireguard_interface(name)?;
        }
        forget_owned_wireguard_interfaces(names)
    }

    fn apply_openvpn(
        &self,
        servers: &[OpenVpnServerApply],
        runtime_directory: &Path,
    ) -> Result<()> {
        for server in servers {
            // Each server retains its prior runtime directory until its own restart completes.
            // Independently managed VPNs are not interrupted because another endpoint is bad.
            apply_openvpn_server(server, runtime_directory)?;
        }
        Ok(())
    }

    fn remove_openvpn(&self, ids: &[String], runtime_directory: &Path) -> Result<()> {
        remove_openvpn_runtime(ids, runtime_directory, "homekhelper-openvpn")
    }

    fn apply_openvpn_clients(
        &self,
        clients: &[OpenVpnClientApply],
        runtime_directory: &Path,
    ) -> Result<()> {
        for client in clients {
            apply_openvpn_client(client, runtime_directory)?;
        }
        Ok(())
    }

    fn remove_openvpn_clients(&self, ids: &[String], runtime_directory: &Path) -> Result<()> {
        remove_openvpn_runtime(ids, runtime_directory, "homekhelper-openvpn-client")
    }

    fn manage_container(&self, request: ContainerCommand<'_>) -> Result<String> {
        let ContainerCommand {
            runtime,
            action,
            id,
            image,
            devices,
            ports,
            volumes,
            network,
            confirmation: _,
        } = request;
        let (binary, display_name) = match runtime {
            ContainerRuntime::Docker => ("/usr/bin/docker", "Docker"),
            ContainerRuntime::Podman => ("/usr/bin/podman", "Podman"),
        };
        let rollback_after_failure = matches!(action, ContainerAction::Create);
        let mut newly_created_volumes = Vec::new();
        let result = (|| -> Result<String> {
            let mut command = system_command(binary);
            match action {
                ContainerAction::PurgeManagedVolumes => {
                    let id = id.expect("validated container id");
                    if container_runtime_has_id(binary, id)? {
                        bail!("remove the container before purging its managed volumes")
                    }
                    purge_managed_container_volumes(id, volumes)?;
                    return Ok(String::new());
                }
                ContainerAction::SetManagedVolumeCompression => {
                    let id = id.expect("validated container id");
                    // A runtime can keep file handles and create new files while this policy is
                    // being changed. Requiring a removed workload makes this a deliberate
                    // prepare-before-recreate action rather than a racy live mutation.
                    if container_runtime_has_id(binary, id)? {
                        bail!("remove the container before changing managed volume compression")
                    }
                    let volume = volumes.first().expect("validated single managed volume");
                    set_managed_volume_compression(id, volume)?;
                    return Ok(String::new());
                }
                ContainerAction::List => {
                    command.args(["ps", "--all", "--format", "{{json .}}"]);
                }
                ContainerAction::NetworkList => {
                    command.args(["network", "ls", "--format", "{{json .}}"]);
                }
                ContainerAction::PullImage => {
                    command.args(["image", "pull", image.expect("validated container image")]);
                }
                ContainerAction::Create => {
                    command.args([
                        "create",
                        "--pull",
                        "never",
                        "--name",
                        id.expect("validated container id"),
                    ]);
                    if let Some(network) = network {
                        command.args(["--network", network]);
                    }
                    for device in devices {
                        let device_path = verified_device_path(&device.host_path)?;
                        let access = if device.read_only { "r" } else { "rwm" };
                        command.arg("--device").arg(format!(
                            "{}:{}:{access}",
                            device_path.display(),
                            device_path.display()
                        ));
                    }
                    for port in ports {
                        let protocol = match port.protocol {
                            ContainerPortProtocol::Tcp => "",
                            ContainerPortProtocol::Udp => "/udp",
                        };
                        command.arg("--publish").arg(format!(
                            "{}:{}{protocol}",
                            port.host_port, port.container_port
                        ));
                    }
                    for volume in volumes {
                        let source =
                            managed_volume_path(id.expect("validated container id"), volume)?;
                        newly_created_volumes.extend(source.created);
                        let mode = if volume.read_only { ",readonly" } else { "" };
                        command.arg("--mount").arg(format!(
                            "type=bind,src={},dst={}{}",
                            source.path.display(),
                            volume.mount_path,
                            mode
                        ));
                    }
                    command.arg(image.expect("validated container image"));
                }
                ContainerAction::Logs => {
                    command.args(["logs", "--tail", "200", id.expect("validated container id")]);
                }
                ContainerAction::NetworkCreate => {
                    let network = id.expect("validated network id");
                    if container_network_exists(binary, network)? {
                        return Ok(String::new());
                    }
                    command.args(["network", "create", network]);
                }
                ContainerAction::NetworkRemove => {
                    command.args(["network", "rm", id.expect("validated network id")]);
                }
                ContainerAction::NetworkConnect => {
                    let container = id.expect("validated container id");
                    let network = network.expect("validated network id");
                    if container_network_is_attached(binary, container, network)? {
                        return Ok(String::new());
                    }
                    command.args(["network", "connect", network, container]);
                }
                ContainerAction::NetworkDisconnect => {
                    let container = id.expect("validated container id");
                    let network = network.expect("validated network id");
                    if !container_network_is_attached(binary, container, network)? {
                        return Ok(String::new());
                    }
                    command.args(["network", "disconnect", network, container]);
                }
                ContainerAction::Start => {
                    command.args(["start", id.expect("validated container id")]);
                }
                ContainerAction::Stop => {
                    command.args(["stop", "--time", "10", id.expect("validated container id")]);
                }
                ContainerAction::Restart => {
                    command.args([
                        "restart",
                        "--time",
                        "10",
                        id.expect("validated container id"),
                    ]);
                }
                ContainerAction::Remove => {
                    command.args(["rm", "--force", id.expect("validated container id")]);
                }
            };
            command.stdout(Stdio::piped()).stderr(Stdio::piped());
            let mut child = command
                .spawn()
                .with_context(|| format!("run {display_name} lifecycle command"))?;
            let stdout = child
                .stdout
                .take()
                .context("container runtime stdout was not captured")?;
            let stderr = child
                .stderr
                .take()
                .context("container runtime stderr was not captured")?;
            let stdout_capture = std::thread::spawn(move || {
                drain_bounded(stdout, homekhelper_privileged::MAX_CONTAINER_OUTPUT_BYTES)
            });
            // Error details are useful for an authorized administrator, but only a small prefix is
            // retained. The rest is still drained to avoid deadlocking a noisy runtime process.
            let stderr_capture = std::thread::spawn(move || drain_bounded(stderr, 1024));
            let status = child
                .wait()
                .with_context(|| format!("wait for {display_name} lifecycle command"))?;
            let stdout = join_capture(stdout_capture, "container runtime stdout")?;
            let stderr = join_capture(stderr_capture, "container runtime stderr")?;
            if stdout.exceeded {
                bail!("{display_name} lifecycle command output exceeds its limit")
            }
            if !status.success() {
                let stderr = String::from_utf8_lossy(&stderr.bytes);
                let detail = stderr.trim();
                if detail.is_empty() {
                    bail!("{display_name} lifecycle command failed")
                }
                // This response crosses back to an authorized container administrator. Bound it so
                // a malicious image/runtime cannot turn an error into an unbounded helper response.
                let detail: String = detail.chars().take(1024).collect();
                bail!("{display_name} lifecycle command failed: {detail}")
            }
            String::from_utf8(stdout.bytes)
                .with_context(|| format!("{display_name} lifecycle output is not UTF-8"))
        })();
        if rollback_after_failure && result.is_err() {
            rollback_newly_created_managed_volumes(&newly_created_volumes);
        }
        result
    }

    fn format_storage(&self, command: &StorageFormatCommand) -> Result<()> {
        let metadata = fs::metadata(&command.device)
            .with_context(|| format!("inspect storage device {}", command.device.display()))?;
        if !metadata.file_type().is_block_device() {
            bail!("storage format target is not a block device")
        }
        ensure_storage_device_is_unmounted(&command.device)?;
        let (program, force) = match command.filesystem {
            StorageFilesystemFormat::Btrfs => ("/usr/sbin/mkfs.btrfs", "-f"),
            StorageFilesystemFormat::Ext4 => ("/usr/sbin/mkfs.ext4", "-F"),
            StorageFilesystemFormat::Ntfs => ("/usr/sbin/mkfs.ntfs", "-F"),
        };
        let mut format = system_command(program);
        format.arg(force);
        if let Some(label) = &command.label {
            format.args(["-L", label]);
        }
        let status = format.arg(&command.device).status()?;
        if !status.success() {
            bail!("storage formatting command failed")
        }
        Ok(())
    }

    fn power(&self, action: &PowerAction) -> Result<()> {
        let verb = match action {
            PowerAction::Poweroff => "poweroff",
            PowerAction::Reboot => "reboot",
        };
        let status = system_command("/usr/bin/systemctl")
            .args([verb, "--no-wall"])
            .status()
            .context("request host power transition")?;
        if !status.success() {
            bail!("host power transition request failed")
        }
        Ok(())
    }

    fn run_generation_job(&self, job_id: uuid::Uuid) -> Result<()> {
        let unit = format!("homekhelper-buildd@{job_id}.service");
        let status = system_command("/usr/bin/systemctl")
            .args(["start", "--wait", &unit])
            .status()
            .context("run signed generation deployment job")?;
        if !status.success() {
            bail!("signed generation deployment job failed")
        }
        Ok(())
    }

    fn list_host_directory(&self, path: &Path) -> Result<Vec<HostFilesystemEntry>> {
        let metadata = fs::symlink_metadata(path)
            .with_context(|| format!("inspect host directory {}", path.display()))?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("host filesystem path must be a real directory")
        }
        let mut entries = Vec::new();
        for entry in
            fs::read_dir(path).with_context(|| format!("read host directory {}", path.display()))?
        {
            if entries.len() == homekhelper_privileged::MAX_HOST_DIRECTORY_ENTRIES {
                break;
            }
            let entry = entry?;
            let file_type = entry.file_type()?;
            let kind = if file_type.is_dir() {
                HostFilesystemEntryKind::Directory
            } else if file_type.is_file() {
                HostFilesystemEntryKind::File
            } else if file_type.is_symlink() {
                HostFilesystemEntryKind::Symlink
            } else {
                HostFilesystemEntryKind::Other
            };
            entries.push(HostFilesystemEntry {
                name: entry.file_name().to_string_lossy().into_owned(),
                path: entry.path(),
                kind,
            });
        }
        entries.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(entries)
    }

    fn write_host_text_file(&self, path: &Path, content: &str) -> Result<usize> {
        let parent = path.parent().context("host file has no parent directory")?;
        let parent = fs::canonicalize(parent)
            .with_context(|| format!("resolve host parent directory {}", parent.display()))?;
        for prohibited in ["/dev", "/proc", "/sys", "/run"] {
            if parent == Path::new(prohibited) || parent.starts_with(prohibited) {
                bail!("host filesystem path is not writeable")
            }
        }
        let name = path.file_name().context("host file has no name")?;
        let target = parent.join(name);
        if let Ok(metadata) = fs::symlink_metadata(&target)
            && (metadata.file_type().is_symlink() || !metadata.is_file())
        {
            bail!("host write target must be a regular file")
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            // The parent is canonicalized above; O_NOFOLLOW closes the final-component race.
            .custom_flags(libc::O_NOFOLLOW)
            .open(&target)
            .with_context(|| format!("open host write target {}", target.display()))?;
        file.write_all(content.as_bytes())?;
        file.sync_data()?;
        Ok(content.len())
    }
}

/// Narrow macOS privileged backend.  It deliberately implements only operations with a reviewed
/// macOS equivalent.  In particular, generation jobs are executed by the fixed root-owned
/// build worker, which in turn activates a generation through `corec activate-launchd` when the
/// submitted job requests activation.  There is no generic command execution surface.
#[cfg(target_os = "macos")]
struct MacosActions;

#[cfg(target_os = "macos")]
fn macos_system_command(program: &str) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LANG", "C");
    command
}

#[cfg(target_os = "macos")]
fn validate_macos_buildd() -> Result<()> {
    let path = Path::new(MACOS_BUILDD_PATH);
    let metadata = fs::metadata(path).context("inspect fixed macOS generation worker")?;
    if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        bail!("fixed macOS generation worker is not a root-owned non-writable executable")
    }
    if metadata.mode() & 0o111 == 0 {
        bail!("fixed macOS generation worker is not executable")
    }
    Ok(())
}

#[cfg(target_os = "macos")]
impl SystemActions for MacosActions {
    fn manage_apfs_volume(
        &self,
        command: &homekhelper_privileged::ApfsVolumeCommand,
    ) -> Result<homekhelper_privileged::ManagedApfsVolume> {
        homekhelper_privileged::apfs::manage(command)
    }

    fn validate_samba(&self, _: &Path) -> Result<()> {
        bail!("Samba configuration is unavailable through the macOS helper")
    }

    fn reload_samba(&self) -> Result<()> {
        bail!("Samba configuration is unavailable through the macOS helper")
    }

    fn reload_nfs(&self) -> Result<()> {
        bail!("NFS configuration is unavailable through the macOS helper")
    }

    fn manage_webdav(&self, _: &Path) -> Result<()> {
        bail!("WebDAV service management is unavailable through the macOS helper")
    }

    fn validate_caddy(&self, _: &Path) -> Result<()> {
        bail!("Caddy configuration is unavailable through the macOS helper")
    }

    fn reload_caddy(&self) -> Result<()> {
        bail!("Caddy configuration is unavailable through the macOS helper")
    }

    fn validate_dnsmasq(&self, _: &Path) -> Result<()> {
        bail!("dnsmasq configuration is unavailable through the macOS helper")
    }

    fn reload_dnsmasq(&self) -> Result<()> {
        bail!("dnsmasq configuration is unavailable through the macOS helper")
    }

    fn validate_unbound(&self, _: &Path) -> Result<()> {
        bail!("Unbound configuration is unavailable through the macOS helper")
    }

    fn reload_unbound(&self) -> Result<()> {
        bail!("Unbound configuration is unavailable through the macOS helper")
    }

    fn apply_wireguard(&self, _: &[WireGuardInterfaceApply]) -> Result<()> {
        bail!("WireGuard configuration is unavailable through the macOS helper")
    }

    fn remove_wireguard(&self, _: &[String]) -> Result<()> {
        bail!("WireGuard configuration is unavailable through the macOS helper")
    }

    fn apply_openvpn(&self, _: &[OpenVpnServerApply], _: &Path) -> Result<()> {
        bail!("OpenVPN configuration is unavailable through the macOS helper")
    }

    fn remove_openvpn(&self, _: &[String], _: &Path) -> Result<()> {
        bail!("OpenVPN configuration is unavailable through the macOS helper")
    }

    fn apply_openvpn_clients(&self, _: &[OpenVpnClientApply], _: &Path) -> Result<()> {
        bail!("OpenVPN configuration is unavailable through the macOS helper")
    }

    fn remove_openvpn_clients(&self, _: &[String], _: &Path) -> Result<()> {
        bail!("OpenVPN configuration is unavailable through the macOS helper")
    }

    fn manage_container(&self, _: ContainerCommand<'_>) -> Result<String> {
        bail!("container management is unavailable through the macOS helper")
    }

    fn list_host_directory(&self, _: &Path) -> Result<Vec<HostFilesystemEntry>> {
        bail!("host filesystem browsing is unavailable through the macOS helper")
    }

    fn write_host_text_file(&self, _: &Path, _: &str) -> Result<usize> {
        bail!("host filesystem writing is unavailable through the macOS helper")
    }

    fn format_storage(&self, _: &StorageFormatCommand) -> Result<()> {
        bail!("storage formatting is unavailable through the macOS helper")
    }

    fn power(&self, action: &PowerAction) -> Result<()> {
        let arguments = match action {
            PowerAction::Poweroff => ["-h", "now"],
            PowerAction::Reboot => ["-r", "now"],
        };
        let status = macos_system_command("/sbin/shutdown")
            .args(arguments)
            .status()
            .context("request macOS host power transition")?;
        if !status.success() {
            bail!("macOS host power transition request failed")
        }
        Ok(())
    }

    fn run_generation_job(&self, job_id: uuid::Uuid) -> Result<()> {
        validate_macos_buildd()?;
        let status = macos_system_command(MACOS_BUILDD_PATH)
            .arg(job_id.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("run fixed macOS signed generation deployment job")?;
        if !status.success() {
            bail!("macOS signed generation deployment job failed")
        }
        Ok(())
    }
}

/// `lsblk` is used only as a preflight check, never as a source of an argument. We fail closed
/// if it cannot prove that neither the selected device nor one of its children is mounted.
fn ensure_storage_device_is_unmounted(device: &Path) -> Result<()> {
    let output = system_command("/usr/bin/lsblk")
        .args([
            "--json",
            "--output",
            "PATH,MOUNTPOINTS",
            "--",
            &device.display().to_string(),
        ])
        .output()?;
    if !output.status.success() {
        bail!("could not inspect storage device mounts")
    }
    if output.stdout.len() > 256 * 1024 {
        bail!("storage mount inspection output exceeds its limit")
    }
    let value: serde_json::Value = serde_json::from_slice(&output.stdout)
        .context("storage mount inspection returned invalid JSON")?;
    if storage_mounts_present(&value) {
        bail!("refusing to format a mounted storage device")
    }
    Ok(())
}

fn storage_mounts_present(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(map) => {
            map.get("mountpoints").is_some_and(|mounts| match mounts {
                serde_json::Value::String(path) => !path.is_empty(),
                serde_json::Value::Array(paths) => paths
                    .iter()
                    .any(|path| path.as_str().is_some_and(|path| !path.is_empty())),
                serde_json::Value::Null => false,
                _ => true,
            }) || map.values().any(storage_mounts_present)
        }
        serde_json::Value::Array(values) => values.iter().any(storage_mounts_present),
        _ => false,
    }
}

/// Network creation is an `ensure` operation at the plugin API. Check through the fixed runtime
/// command first so a retry or another workload in the same stack never fails merely because the
/// named network already exists.
fn container_network_exists(binary: &str, network: &str) -> Result<bool> {
    let status = system_command(binary)
        .args(["network", "inspect", network])
        // Runtime network inspection may include arbitrary container metadata. This check only
        // needs the exit status, so never stream it to the helper journal or buffer it in memory.
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .with_context(|| format!("inspect container network {network}"))?;
    Ok(status.success())
}

/// Ask the selected runtime for names with a fixed, non-inspecting format. A runtime error is
/// not treated as "absent": deleting data while the runtime is unavailable would be unsafe.
fn container_runtime_has_id(binary: &str, id: &str) -> Result<bool> {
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
    let status = child
        .wait()
        .context("wait for container list before managed volume purge")?;
    let captured = join_capture(captured, "container list before managed volume purge")?;
    if captured.exceeded {
        bail!("container list before managed volume purge exceeds its limit")
    }
    if !status.success() {
        bail!("container runtime could not confirm workload absence")
    }
    let output = std::str::from_utf8(&captured.bytes)
        .context("container runtime list output is not UTF-8")?;
    Ok(output.lines().any(|name| name == id))
}

/// Inspect only the runtime's compact network map before connecting or disconnecting a workload.
/// This makes the typed attachment operations retry-safe without exposing full container inspect
/// data or accepting caller-provided runtime arguments.
fn container_network_is_attached(binary: &str, container: &str, network: &str) -> Result<bool> {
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
    let status = child
        .wait()
        .with_context(|| format!("wait for container network inspection for {container}"))?;
    let stdout = join_capture(stdout_capture, "container network inspection")?;
    if stdout.exceeded {
        bail!("container network inspection output exceeds its limit")
    }
    if !status.success() {
        bail!("container network inspection failed")
    }
    network_map_contains(&stdout.bytes, network)
}

fn network_map_contains(output: &[u8], network: &str) -> Result<bool> {
    let networks: serde_json::Value = serde_json::from_slice(output)
        .context("container runtime returned invalid network inspection JSON")?;
    Ok(networks
        .as_object()
        .is_some_and(|networks| networks.contains_key(network)))
}

struct ManagedVolumePath {
    path: PathBuf,
    created: Vec<NewlyCreatedManagedVolume>,
}

fn managed_volume_path(container: &str, volume: &ContainerVolume) -> Result<ManagedVolumePath> {
    let root = managed_volume_root(volume.storage_root.as_deref())?;
    let btrfs = filesystem_is_btrfs(&root)?;
    let container_root = root.join(container);
    let mut created = Vec::new();
    // A failure after creating a directory or subvolume used to leak it when, for example, a
    // requested Btrfs compression property was invalid. The caller only receives `created` on
    // success, so perform compensation here for every later validation or property error.
    let result = (|| -> Result<PathBuf> {
        if !container_root.exists() {
            if btrfs {
                run_btrfs([
                    "subvolume",
                    "create",
                    container_root
                        .to_str()
                        .context("managed container root path")?,
                ])?;
            } else {
                fs::create_dir(&container_root)?;
            }
            created.push(NewlyCreatedManagedVolume {
                path: container_root.clone(),
                is_btrfs_subvolume: btrfs,
            });
        }
        let container_metadata = fs::symlink_metadata(&container_root)?;
        if container_metadata.file_type().is_symlink() || !container_metadata.is_dir() {
            bail!("managed container root is not a real directory")
        }
        let path = container_root.join(&volume.name);
        if !path.exists() {
            if btrfs {
                run_btrfs([
                    "subvolume",
                    "create",
                    path.to_str().context("managed volume path")?,
                ])?;
            } else {
                fs::create_dir(&path)?;
            }
            created.push(NewlyCreatedManagedVolume {
                path: path.clone(),
                is_btrfs_subvolume: btrfs,
            });
        }
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("managed container volume is not a real directory")
        }
        let path = fs::canonicalize(path)?;
        if !path.starts_with(&root) {
            bail!("managed container volume escaped its root")
        }
        if let Some(compression) = &volume.btrfs_compression {
            if !btrfs {
                bail!("Btrfs compression was requested for a non-Btrfs managed volume root")
            }
            let algorithm = match compression {
                ContainerVolumeBtrfsCompression::Zstd => "zstd",
                ContainerVolumeBtrfsCompression::Lzo => "lzo",
                ContainerVolumeBtrfsCompression::Zlib => "zlib",
            };
            run_btrfs([
                "property",
                "set",
                path.to_str().context("managed volume path")?,
                "compression",
                algorithm,
            ])?;
        }
        Ok(path)
    })();
    match result {
        Ok(path) => Ok(ManagedVolumePath {
            path,
            created: std::mem::take(&mut created),
        }),
        Err(error) => {
            rollback_newly_created_managed_volumes(&created);
            Err(error)
        }
    }
}

/// Apply a Btrfs compression policy only to a retained immediate child volume. Unlike creation,
/// this never creates a path: a typo must not manufacture storage outside the workload lifecycle.
fn set_managed_volume_compression(container: &str, volume: &ContainerVolume) -> Result<()> {
    let root = managed_volume_root(volume.storage_root.as_deref())?;
    if !filesystem_is_btrfs(&root)? {
        bail!("Btrfs compression is unavailable because the managed volume root is not Btrfs")
    }
    let container_root = root.join(container);
    let container_metadata = fs::symlink_metadata(&container_root)
        .context("inspect retained managed container volume root")?;
    if container_metadata.file_type().is_symlink() || !container_metadata.is_dir() {
        bail!("managed container volume root is not a real directory")
    }
    let container_root = fs::canonicalize(container_root)?;
    if container_root.parent() != Some(root.as_path()) {
        bail!("managed container volume root escaped its boundary")
    }
    let path = container_root.join(&volume.name);
    let metadata = fs::symlink_metadata(&path).context("inspect retained managed volume")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed container volume is not a real directory")
    }
    let path = fs::canonicalize(path)?;
    if path.parent() != Some(container_root.as_path()) {
        bail!("managed container volume escaped its boundary")
    }
    let compression = volume
        .btrfs_compression
        .as_ref()
        .expect("validated compression request");
    let algorithm = match compression {
        ContainerVolumeBtrfsCompression::Zstd => "zstd",
        ContainerVolumeBtrfsCompression::Lzo => "lzo",
        ContainerVolumeBtrfsCompression::Zlib => "zlib",
    };
    run_btrfs([
        "property",
        "set",
        path.to_str().context("managed volume path")?,
        "compression",
        algorithm,
    ])
}

/// Resolve a managed container root by an opaque key. The registry itself is root-owned and the
/// daemon never controls paths in it, so a compromised API cannot turn a named volume into an
/// arbitrary host bind mount.
fn managed_volume_root(requested_root: Option<&str>) -> Result<PathBuf> {
    let root_id = requested_root.unwrap_or("default");
    if !valid_container_component(root_id) {
        bail!("managed container storage root identifier is invalid")
    }
    let mut roots = configured_managed_volume_roots()?;
    let root = roots
        .remove(root_id)
        .ok_or_else(|| anyhow::anyhow!("managed container storage root is not registered"))?;
    let metadata = fs::symlink_metadata(&root)
        .context("inspect managed container volume root; rerun the HomeKhelper installer")?;
    if metadata.file_type().is_symlink()
        || !metadata.is_dir()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
    {
        bail!("managed container volume root is not securely owned")
    }
    fs::canonicalize(&root).context("canonicalize managed container volume root")
}

fn configured_managed_volume_roots() -> Result<BTreeMap<String, PathBuf>> {
    let roots = BTreeMap::from([(
        "default".to_owned(),
        PathBuf::from(DEFAULT_CONTAINER_VOLUME_ROOT),
    )]);
    let registry_path = Path::new(CONTAINER_VOLUME_ROOTS_FILE);
    let metadata = match fs::symlink_metadata(registry_path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(roots),
        Err(error) => return Err(error).context("inspect managed container storage root registry"),
    };
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
    {
        bail!("managed container storage root registry is not securely owned")
    }
    let registry: ContainerVolumeRootRegistry = serde_json::from_slice(
        &fs::read(registry_path).context("read managed container storage root registry")?,
    )
    .context("parse managed container storage root registry")?;
    merge_configured_managed_volume_roots(roots, registry)
}

fn merge_configured_managed_volume_roots(
    mut roots: BTreeMap<String, PathBuf>,
    registry: ContainerVolumeRootRegistry,
) -> Result<BTreeMap<String, PathBuf>> {
    if registry.roots.len() > 64 {
        bail!("managed container storage root registry exceeds its limit")
    }
    for (id, path) in registry.roots {
        if !valid_container_component(&id) || !path.is_absolute() || path == Path::new("/") {
            bail!("managed container storage root registry entry is invalid")
        }
        roots.insert(id, path);
    }
    Ok(roots)
}

/// Permanently delete data belonging to a *removed* workload. `remove` itself intentionally
/// retains data, so this is only reached after a separately-confirmed purge request.  On Btrfs
/// every immediate managed volume is a child subvolume; deleting children before the container
/// subvolume avoids recursive delete semantics and refuses unexpected layouts.
fn purge_managed_container_volumes(container: &str, volumes: &[ContainerVolume]) -> Result<()> {
    // Legacy requests without volume declarations retain the default-root behavior. A workload
    // which selected another root must name each of those volumes explicitly, preventing an old
    // client from accidentally traversing a newly registered storage location.
    if volumes.is_empty() {
        return purge_managed_container_root(container, &managed_volume_root(None)?);
    }
    for volume in volumes {
        let root = managed_volume_root(volume.storage_root.as_deref())?;
        purge_one_managed_container_volume(container, volume, &root)?;
    }
    Ok(())
}

fn purge_managed_container_root(container: &str, root: &Path) -> Result<()> {
    let container_root = root.join(container);
    let metadata = match fs::symlink_metadata(&container_root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect managed container volume root"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed container volume root is not a real directory")
    }
    let canonical = fs::canonicalize(&container_root)?;
    if canonical.parent() != Some(root) {
        bail!("managed container volume root escaped its boundary")
    }
    if !filesystem_is_btrfs(root)? {
        // `remove_dir_all` unlinks symlinks rather than traversing them. The canonical parent
        // check above is still essential because workload contents are otherwise untrusted.
        fs::remove_dir_all(&canonical).context("remove managed container volume directory")?;
        return Ok(());
    }

    for entry in fs::read_dir(&canonical).context("list managed container volumes")? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name
            .to_str()
            .filter(|name| valid_container_component(name))
            .context("managed container volume has an invalid name")?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            bail!("managed container volume has an unexpected non-directory entry")
        }
        let path = fs::canonicalize(path)?;
        if path.parent() != Some(canonical.as_path()) || name.is_empty() {
            bail!("managed container volume escaped its root")
        }
        run_btrfs([
            "subvolume",
            "delete",
            path.to_str().context("managed volume path")?,
        ])?;
    }
    run_btrfs([
        "subvolume",
        "delete",
        canonical.to_str().context("managed container root path")?,
    ])
}

fn purge_one_managed_container_volume(
    container: &str,
    volume: &ContainerVolume,
    root: &Path,
) -> Result<()> {
    let container_root = root.join(container);
    let path = container_root.join(&volume.name);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect managed container volume"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed container volume is not a real directory")
    }
    let canonical = fs::canonicalize(&path)?;
    if canonical.parent() != Some(container_root.as_path()) {
        bail!("managed container volume escaped its boundary")
    }
    if filesystem_is_btrfs(root)? {
        run_btrfs([
            "subvolume",
            "delete",
            canonical.to_str().context("managed volume path")?,
        ])?;
    } else {
        fs::remove_dir_all(&canonical).context("remove managed container volume directory")?;
    }
    remove_empty_managed_container_root(&container_root, root)
}

fn remove_empty_managed_container_root(container_root: &Path, root: &Path) -> Result<()> {
    let metadata = match fs::symlink_metadata(container_root) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("inspect managed container root"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("managed container root is not a real directory")
    }
    let canonical = fs::canonicalize(container_root)?;
    if canonical.parent() != Some(root) || fs::read_dir(&canonical)?.next().is_some() {
        return Ok(());
    }
    if filesystem_is_btrfs(root)? {
        run_btrfs([
            "subvolume",
            "delete",
            canonical.to_str().context("managed container root path")?,
        ])
    } else {
        fs::remove_dir(canonical).context("remove empty managed container root")
    }
}

fn valid_container_component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// Best-effort compensation for a failed container creation.  The paths were freshly created
/// by this request, live below a root-owned helper directory, and are deleted in reverse order
/// so a future nested layout remains safe.  We intentionally preserve the original runtime
/// error: a cleanup failure must not make the browser believe the workload was created.
fn rollback_newly_created_managed_volumes(volumes: &[NewlyCreatedManagedVolume]) {
    for volume in volumes.iter().rev() {
        let result = if volume.is_btrfs_subvolume {
            run_btrfs([
                "subvolume",
                "delete",
                volume.path.to_string_lossy().as_ref(),
            ])
        } else {
            fs::remove_dir(&volume.path).map_err(Into::into)
        };
        if result.is_err() {
            eprintln!(
                "homekhelper-privileged: could not roll back newly created managed volume {}",
                volume.path.display()
            );
        }
    }
}

#[cfg(target_os = "linux")]
fn filesystem_is_btrfs(path: &Path) -> Result<bool> {
    let path = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())
        .context("managed volume path contains a NUL byte")?;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `path` is NUL-terminated and `stat` supplies enough writable memory for libc to
    // initialize. Neither pointer escapes this call.
    let result = unsafe { libc::statfs(path.as_ptr(), stat.as_mut_ptr()) };
    if result != 0 {
        return Err(std::io::Error::last_os_error()).context("inspect managed volume filesystem");
    }
    // Linux's BTRFS_SUPER_MAGIC from <linux/magic.h>.
    const BTRFS_SUPER_MAGIC: libc::c_long = 0x9123_683e_u32 as libc::c_long;
    // SAFETY: `statfs` returned success above, so libc initialized the entire `stat` value.
    Ok(unsafe { stat.assume_init() }.f_type == BTRFS_SUPER_MAGIC)
}

/// Btrfs is a Linux-only managed-volume backend.  macOS uses the APFS SnapshotFS backend and
/// must report that a path is not Btrfs rather than depending on Linux `statfs` layout details.
#[cfg(not(target_os = "linux"))]
fn filesystem_is_btrfs(_: &Path) -> Result<bool> {
    Ok(false)
}

fn run_btrfs<const N: usize>(arguments: [&str; N]) -> Result<()> {
    let status = system_command("/usr/bin/btrfs").args(arguments).status()?;
    if !status.success() {
        bail!("Btrfs managed-volume operation failed")
    }
    Ok(())
}

fn verified_device_path(path: &Path) -> Result<PathBuf> {
    let resolved = fs::canonicalize(path).context("resolve requested container device")?;
    if !resolved.starts_with("/dev/") {
        bail!("resolved container device escapes /dev")
    }
    let file_type = fs::metadata(&resolved)?.file_type();
    if !file_type.is_char_device() && !file_type.is_block_device() {
        bail!("requested container path is not a device")
    }
    Ok(resolved)
}

/// The privileged helper, not the daemon, decides whether the optional service should run. This
/// revalidates the typed file written by the helper and makes an empty configuration a stop
/// request, so a removed final share cannot leave a stale listener behind.
fn webdav_sidecar_should_run(configuration: &Path) -> Result<bool> {
    let metadata = fs::symlink_metadata(configuration)
        .with_context(|| format!("inspect WebDAV configuration {}", configuration.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        bail!("WebDAV configuration must be a regular file")
    }
    let shares: Vec<ShareDefinition> = serde_json::from_slice(&fs::read(configuration)?)
        .context("WebDAV configuration is not typed share JSON")?;
    if shares
        .iter()
        .any(|share| share.provider != ShareProvider::Webdav)
    {
        bail!("WebDAV configuration contains a non-WebDAV share")
    }
    Ok(!shares.is_empty())
}

fn bind_socket(path: &Path, allowed_gid: libc::gid_t) -> Result<UnixListener> {
    let socket_path = path.to_path_buf();
    let parent = socket_path
        .parent()
        .context("privileged socket must have a parent directory")?;
    let metadata = fs::symlink_metadata(parent).context("inspect privileged socket directory")?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("privileged socket parent must be a real directory")
    }
    match fs::symlink_metadata(&socket_path) {
        Ok(existing) if existing.file_type().is_socket() => fs::remove_file(&socket_path)?,
        Ok(_) => bail!("refusing to replace a non-socket privileged socket path"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let listener = UnixListener::bind(&socket_path).context("bind privileged Unix socket")?;
    // The helper remains root-owned; only the daemon account's primary group receives connect
    // permission. Peer credentials are independently verified for every request.
    let path = std::ffi::CString::new(socket_path.as_os_str().as_encoded_bytes())?;
    // SAFETY: `path` is NUL-terminated and remains alive for the complete libc call.
    if unsafe { libc::chown(path.as_ptr(), 0, allowed_gid) } != 0 {
        bail!(
            "set privileged socket ownership: {}",
            std::io::Error::last_os_error()
        )
    }
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660))
        .context("restrict privileged Unix socket permissions")?;
    Ok(listener)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn uid_for_user(name: &str) -> Result<libc::uid_t> {
    if name.is_empty() || name.len() > 256 || name.as_bytes().contains(&0) {
        bail!("allowed daemon account name is invalid")
    }
    let name = std::ffi::CString::new(name).context("allowed daemon account name contains NUL")?;
    // Safety: `name` is a NUL-terminated CString; getpwnam reads it during this call. The helper
    // resolves the account once at startup and never retains the returned libc-owned pointer.
    let entry = unsafe { libc::getpwnam(name.as_ptr()) };
    if entry.is_null() {
        bail!("allowed daemon account does not exist")
    }
    // Safety: getpwnam returned a non-null passwd structure valid until the next libc lookup.
    Ok(unsafe { (*entry).pw_uid })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn gid_for_user(name: &str) -> Result<libc::gid_t> {
    let name = std::ffi::CString::new(name).context("allowed daemon account name contains NUL")?;
    // SAFETY: `name` is a NUL-terminated CString used only for this libc lookup.
    let entry = unsafe { libc::getpwnam(name.as_ptr()) };
    if entry.is_null() {
        bail!("allowed daemon account does not exist")
    }
    // SAFETY: the passwd result is valid until the next libc account lookup.
    Ok(unsafe { (*entry).pw_gid })
}

#[cfg(target_os = "linux")]
fn peer_uid(stream: &UnixStream) -> Result<libc::uid_t> {
    // SAFETY: `libc::ucred` is a plain C credentials struct; zero is a valid initial buffer for
    // `getsockopt`, which fills every field before this value is observed.
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // Safety: all pointers refer to writable local values of the supplied sizes; `stream` owns a
    // valid Unix socket file descriptor for the duration of this call.
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut credentials as *mut libc::ucred as *mut libc::c_void,
            &mut length,
        )
    };
    if status != 0 || length != std::mem::size_of::<libc::ucred>() as libc::socklen_t {
        let error = std::io::Error::last_os_error();
        bail!(
            "could not read Unix socket peer credentials (status {status}, length {length}, error {error})"
        )
    }
    Ok(credentials.uid)
}

#[cfg(target_os = "macos")]
fn peer_uid(stream: &UnixStream) -> Result<libc::uid_t> {
    let mut uid = 0;
    let mut gid = 0;
    // Safety: `stream` owns a valid Unix socket descriptor and both output pointers are valid
    // for the duration of `getpeereid`. macOS fills the effective credentials atomically.
    let status = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    if status != 0 {
        bail!(
            "could not read Unix socket peer credentials: {}",
            std::io::Error::last_os_error()
        )
    }
    Ok(uid)
}

fn authorize_peer_uid(peer_uid: libc::uid_t, allowed_uid: libc::uid_t) -> Result<()> {
    if peer_uid != allowed_uid {
        bail!("privileged helper caller is not the daemon account")
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn uid_for_user(_: &str) -> Result<u32> {
    bail!("peer credential checks require a supported Unix platform")
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn peer_uid(_: &UnixStream) -> Result<u32> {
    bail!("peer credential checks require a supported Unix platform")
}

#[cfg(target_os = "linux")]
fn platform_actions() -> Box<dyn SystemActions> {
    Box::new(LinuxActions)
}

#[cfg(target_os = "macos")]
fn platform_actions() -> Box<dyn SystemActions> {
    Box::new(MacosActions)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn platform_actions() -> Box<dyn SystemActions> {
    Box::new(UnsupportedActions)
}

fn serve_connection(
    stream: &mut UnixStream,
    allowed_uid: libc::uid_t,
    paths: &HelperPaths,
    actions: &dyn SystemActions,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let response = match peer_uid(stream) {
        Ok(uid) => match authorize_peer_uid(uid, allowed_uid) {
            Ok(()) => match request_from_reader(stream) {
                Ok(request) => handle_request(&request, paths, actions),
                Err(error) => PrivilegedResponse::Rejected {
                    message: error.to_string(),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: error.to_string(),
            },
        },
        Err(_) => PrivilegedResponse::Rejected {
            message: "could not verify privileged helper caller".into(),
        },
    };
    if let Ok(response) = serde_json::to_vec(&response) {
        let _ = stream.write_all(&response);
    }
}

fn serve(socket: &Path, allowed_user: &str) -> Result<()> {
    let allowed_uid = uid_for_user(allowed_user)?;
    let allowed_gid = gid_for_user(allowed_user)?;
    #[cfg(target_os = "macos")]
    prepare_macos_socket_directory(socket)?;
    let listener = bind_socket(socket, allowed_gid)?;
    let paths = HelperPaths::default();
    let actions = platform_actions();
    loop {
        let (mut stream, _) = listener
            .accept()
            .context("accept privileged socket request")?;
        serve_connection(&mut stream, allowed_uid, &paths, actions.as_ref());
    }
}

fn main() -> Result<()> {
    let actions = platform_actions();
    let command = Cli::parse().command;
    match command {
        CommandName::Plan => {
            let request = request_from_reader(&mut std::io::stdin())?;
            let plan = plan(&request, &HelperPaths::default())?;
            for file in plan.files {
                println!("{}", file.target.display());
            }
        }
        CommandName::Apply => {
            let request = request_from_reader(&mut std::io::stdin())?;
            match handle_request(&request, &HelperPaths::default(), actions.as_ref()) {
                PrivilegedResponse::Applied => {}
                PrivilegedResponse::Containers { output } => println!("{output}"),
                PrivilegedResponse::HostFilesystemEntries { entries } => {
                    println!("{}", serde_json::to_string(&entries)?);
                }
                PrivilegedResponse::HostFilesystemWritten { bytes } => println!("{bytes}"),
                PrivilegedResponse::StorageFormatted { device, filesystem } => {
                    println!(
                        "{} {}",
                        device.display(),
                        serde_json::to_string(&filesystem)?
                    );
                }
                PrivilegedResponse::PowerScheduled { action } => {
                    println!("{}", serde_json::to_string(&action)?);
                }
                PrivilegedResponse::GenerationJobStarted { job_id } => println!("{job_id}"),
                PrivilegedResponse::ApfsVolumeManaged { volume } => {
                    println!("{}", serde_json::to_string(&volume)?);
                }
                PrivilegedResponse::Rejected { message } => bail!(message),
            }
        }
        CommandName::Serve {
            socket,
            allowed_user,
        } => serve(&socket, &allowed_user)?,
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn system_commands_use_a_fixed_minimal_environment() {
        let command = system_command("testparm");
        let environment: Vec<_> = command
            .get_envs()
            .map(|(key, value)| {
                (
                    key.to_string_lossy().into_owned(),
                    value.map(|value| value.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(
            environment,
            vec![
                ("LANG".into(), Some("C".into())),
                ("PATH".into(), Some("/usr/sbin:/usr/bin:/sbin:/bin".into())),
            ]
        );
    }

    #[test]
    fn openvpn_server_renders_cidr_as_network_and_netmask() {
        let directory = Path::new("/run/homekhelper/openvpn");
        let server = OpenVpnServerApply {
            id: "home".into(),
            bind_address: "127.0.0.1".parse().unwrap(),
            port: 1194,
            network: "10.24.0.0/24".into(),
            ca_certificate: "ca".into(),
            certificate: "certificate".into(),
            private_key: "private-key".into(),
        };
        let rendered = openvpn_server_config(&server, directory).unwrap();
        assert!(rendered.contains("server 10.24.0.0 255.255.255.0\n"));
        assert!(!rendered.contains("server 10.24.0.0/24\n"));
        assert!(rendered.contains("dev tun\n"));
        assert!(rendered.contains("dh none\n"));
    }

    #[test]
    fn wireguard_snapshot_routes_accept_only_concrete_cidrs() {
        assert!(valid_wireguard_cidr("10.44.0.2/32"));
        assert!(valid_wireguard_cidr("fd42::2/128"));
        assert!(!valid_wireguard_cidr("default"));
        assert!(!valid_wireguard_cidr("10.44.0.2/99"));
        assert!(!valid_wireguard_cidr("not-an-address/24"));
        assert_eq!(
            normalise_wireguard_route("10.44.0.2").as_deref(),
            Some("10.44.0.2/32")
        );
        assert_eq!(
            normalise_wireguard_route("fd42::2").as_deref(),
            Some("fd42::2/128")
        );
        assert!(normalise_wireguard_route("default").is_none());
    }

    #[test]
    fn storage_format_preflight_detects_mounted_children() {
        let unmounted = serde_json::json!({
            "blockdevices": [{"path":"/dev/vdb", "mountpoints":[null], "children":[{"path":"/dev/vdb1", "mountpoints":[null]}]}]
        });
        let mounted_child = serde_json::json!({
            "blockdevices": [{"path":"/dev/vdb", "mountpoints":[null], "children":[{"path":"/dev/vdb1", "mountpoints":["/"]}]}]
        });
        assert!(!storage_mounts_present(&unmounted));
        assert!(storage_mounts_present(&mounted_child));
    }

    #[test]
    fn bounded_capture_drains_without_retaining_unbounded_runtime_output() {
        let output = drain_bounded(std::io::Cursor::new(vec![b'x'; 32]), 8).unwrap();
        assert!(output.exceeded);
        assert_eq!(output.bytes, vec![b'x'; 8]);

        let exact = drain_bounded(std::io::Cursor::new(vec![b'y'; 8]), 8).unwrap();
        assert!(!exact.exceeded);
        assert_eq!(exact.bytes, vec![b'y'; 8]);
    }

    #[test]
    fn network_attachment_inspection_accepts_only_a_runtime_network_map() {
        assert!(network_map_contains(br#"{"private": {"NetworkID": "id"}}"#, "private").unwrap());
        assert!(!network_map_contains(br#"{"private": null}"#, "other").unwrap());
        assert!(network_map_contains(br#"[]"#, "private").is_ok());
        assert!(network_map_contains(b"not JSON", "private").is_err());
    }

    #[test]
    fn webdav_sidecar_runs_only_for_typed_webdav_shares() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-webdav-config-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let config = root.join("webdav.json");
        fs::write(&config, "[]").unwrap();
        assert!(!webdav_sidecar_should_run(&config).unwrap());
        let share = ShareDefinition {
            id: "family".into(),
            name: "Family".into(),
            path: PathBuf::from("/srv/homekhelper/shares/family"),
            provider: ShareProvider::Webdav,
            read_only: true,
            allowed_clients: vec![],
            allowed_users: vec![],
        };
        fs::write(&config, serde_json::to_vec(&vec![share]).unwrap()).unwrap();
        assert!(webdav_sidecar_should_run(&config).unwrap());
        fs::write(&config, "not JSON").unwrap();
        assert!(webdav_sidecar_should_run(&config).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn binding_refuses_to_replace_a_regular_file() {
        let path = std::env::temp_dir().join(format!(
            "homekhelper-privileged-socket-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::write(&path, "not a socket").unwrap();
        assert!(bind_socket(&path, 0).is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn failed_container_cleanup_removes_only_new_directory_volumes() {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-managed-volume-rollback-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let new_volume = root.join("new");
        let existing_volume = root.join("existing");
        fs::create_dir_all(&new_volume).unwrap();
        fs::create_dir_all(&existing_volume).unwrap();
        fs::write(existing_volume.join("keep"), "application data").unwrap();

        rollback_newly_created_managed_volumes(&[NewlyCreatedManagedVolume {
            path: new_volume.clone(),
            is_btrfs_subvolume: false,
        }]);

        assert!(!new_volume.exists());
        assert_eq!(
            fs::read_to_string(existing_volume.join("keep")).unwrap(),
            "application data"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn configured_container_roots_require_opaque_ids_and_absolute_paths() {
        let defaults = BTreeMap::from([("default".into(), PathBuf::from("/var/lib/homekhelper"))]);
        let registry = ContainerVolumeRootRegistry {
            roots: BTreeMap::from([("fast-btrfs".into(), PathBuf::from("/srv/containers"))]),
        };
        let merged = merge_configured_managed_volume_roots(defaults.clone(), registry).unwrap();
        assert_eq!(
            merged.get("fast-btrfs"),
            Some(&PathBuf::from("/srv/containers"))
        );
        assert_eq!(
            merged.get("default"),
            Some(&PathBuf::from("/var/lib/homekhelper"))
        );

        let unsafe_id = ContainerVolumeRootRegistry {
            roots: BTreeMap::from([("../../etc".into(), PathBuf::from("/srv/containers"))]),
        };
        assert!(merge_configured_managed_volume_roots(defaults.clone(), unsafe_id).is_err());
        let relative_path = ContainerVolumeRootRegistry {
            roots: BTreeMap::from([("fast-btrfs".into(), PathBuf::from("relative"))]),
        };
        assert!(merge_configured_managed_volume_roots(defaults, relative_path).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_the_configured_daemon_uid_is_authorized() {
        assert!(authorize_peer_uid(1000, 1000).is_ok());
        assert!(authorize_peer_uid(1001, 1000).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn daemon_account_names_reject_nul_bytes() {
        assert!(uid_for_user("homekhelper\0other").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn invalid_daemon_account_does_not_create_a_listening_socket() {
        let path = std::env::temp_dir().join(format!(
            "homekhelper-privileged-invalid-account-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        assert!(serve(&path, "homekhelper-account-that-must-not-exist").is_err());
        assert!(!path.exists());
    }
}
