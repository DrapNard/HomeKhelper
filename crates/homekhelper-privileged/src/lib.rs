use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs,
    io::{Read, Write},
    net::IpAddr,
    path::{Component, Path, PathBuf},
};
use uuid::Uuid;

pub mod apfs;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod hostfs;

/// One helper request is intentionally small: it contains typed share definitions, never file
/// contents or arbitrary commands.
pub const MAX_REQUEST_BYTES: u64 = 1024 * 1024;
const MAX_RESPONSE_MESSAGE_BYTES: usize = 4 * 1024;
pub const MAX_CONTAINER_OUTPUT_BYTES: usize = 256 * 1024;
/// Host directory listings are deliberately bounded so a privileged request cannot turn into an
/// unbounded memory transfer through the daemon.
pub const MAX_HOST_DIRECTORY_ENTRIES: usize = 512;
pub const MAX_HOST_TEXT_WRITE_BYTES: usize = 512 * 1024;

/// Managed APFS mutations identify workload volumes by opaque UUID, never by a caller-selected
/// disk path. Containers must be enrolled in a root-owned registry before creation is allowed.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ApfsVolumeCommand {
    Create {
        id: Uuid,
        container: Uuid,
        quota_bytes: u64,
        reserve_bytes: u64,
    },
    Mount {
        id: Uuid,
    },
    Unmount {
        id: Uuid,
    },
    Delete {
        id: Uuid,
        confirmation: String,
    },
}

impl ApfsVolumeCommand {
    pub fn id(&self) -> Uuid {
        match self {
            Self::Create { id, .. }
            | Self::Mount { id }
            | Self::Unmount { id }
            | Self::Delete { id, .. } => *id,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.id().is_nil() {
            bail!("APFS workload identifier cannot be nil")
        }
        match self {
            Self::Create {
                container,
                quota_bytes,
                reserve_bytes,
                ..
            } => {
                if container.is_nil() || *quota_bytes < 1024 * 1024 || reserve_bytes > quota_bytes {
                    bail!("APFS container, quota, or reserve is invalid")
                }
            }
            Self::Delete { id, confirmation } if confirmation != &format!("delete-apfs:{id}") => {
                bail!("APFS deletion confirmation does not match the workload")
            }
            _ => {}
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ManagedApfsVolume {
    pub id: Uuid,
    pub volume_uuid: Uuid,
    pub container_uuid: Uuid,
    pub mount_path: PathBuf,
    pub quota_bytes: u64,
    pub reserve_bytes: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct HostFilesystemEntry {
    pub name: String,
    pub path: PathBuf,
    pub kind: HostFilesystemEntryKind,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostFilesystemEntryKind {
    Directory,
    File,
    Symlink,
    Other,
}

/// The only share transports understood by the privileged helper. It deliberately
/// does not offer arbitrary command execution or arbitrary file writes.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ShareProvider {
    Smb,
    Nfs,
    Webdav,
}

/// The only lifecycle actions a container runtime plugin may request.  This is deliberately not
/// an argv-shaped API: the privileged helper never accepts arbitrary Docker subcommands.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ContainerAction {
    List,
    /// List runtime networks without returning their potentially large inspection metadata.
    NetworkList,
    /// Pull one immutable OCI image reference. Tags and arbitrary runtime arguments are refused.
    PullImage,
    /// Create from an image already present locally.
    Create,
    /// Read a bounded recent log tail for one container.
    Logs,
    /// Create one isolated, named container network.
    NetworkCreate,
    /// Remove one isolated, named container network.
    NetworkRemove,
    /// Attach one existing container to one existing, named runtime network.
    NetworkConnect,
    /// Detach one container from one existing, named runtime network.
    NetworkDisconnect,
    Start,
    Stop,
    Restart,
    Remove,
    /// Permanently delete helper-managed data after the workload has been removed. This is
    /// deliberately separate from `remove`: deleting a runtime workload must not silently
    /// delete its data volumes.
    PurgeManagedVolumes,
    /// Change the per-subvolume Btrfs compression policy of one *retained* managed volume.
    /// This is separate from container creation so an administrator can tune data before a
    /// workload is recreated. The helper refuses it while the named workload still exists.
    SetManagedVolumeCompression,
}

/// Explicitly selects one reviewed container runtime. The default preserves compatibility with
/// version-one daemon requests that predate the field, while the helper still owns the command
/// path and exact argv for each runtime.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ContainerRuntime {
    #[default]
    Docker,
    Podman,
}

/// The helper recognizes only these two host-power transitions. It intentionally has no generic
/// systemctl, command, sleep, or suspend escape hatch.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PowerAction {
    Poweroff,
    Reboot,
}

/// A single device explicitly granted to one container. This is intentionally not a host bind
/// mount: the helper rejects `/dev` itself, traversal, and paths outside the device namespace.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ContainerDevice {
    pub host_path: PathBuf,
    #[serde(default)]
    pub read_only: bool,
}

/// A single explicit host port mapping. The helper assembles the runtime argument itself; callers
/// never provide raw `--publish` values.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct ContainerPort {
    pub host_port: u16,
    pub container_port: u16,
    pub protocol: ContainerPortProtocol,
}

/// A named data directory whose host path is derived exclusively by the privileged helper.
/// Callers cannot choose a host source path.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ContainerVolume {
    pub name: String,
    pub mount_path: String,
    #[serde(default)]
    pub read_only: bool,
    /// A root-owned storage registry key, never a caller-provided host path. The privileged
    /// helper resolves this against its local registry immediately before mounting the volume.
    /// Missing means the built-in `default` root for backwards-compatible manifests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_root: Option<String>,
    /// Applied only to managed Btrfs subvolumes. A request on another filesystem is rejected.
    #[serde(default)]
    pub btrfs_compression: Option<ContainerVolumeBtrfsCompression>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ContainerVolumeBtrfsCompression {
    Zstd,
    Lzo,
    Zlib,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ContainerPortProtocol {
    Tcp,
    Udp,
}

/// Filesystems the reviewed Linux formatting provider can create. This deliberately is not an
/// arbitrary `mkfs` command selector: every supported format has a fixed executable and argv
/// shape in the privileged helper.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum StorageFilesystemFormat {
    Btrfs,
    Ext4,
    Ntfs,
}

/// A destructive request for one direct block device. The confirmation is repeated and checked
/// in the privileged helper so a compromised daemon cannot turn a generic storage request into a
/// silent erase.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct StorageFormatCommand {
    pub device: PathBuf,
    pub filesystem: StorageFilesystemFormat,
    #[serde(default)]
    pub label: Option<String>,
    pub confirmation: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ShareDefinition {
    pub id: String,
    pub name: String,
    pub path: PathBuf,
    pub provider: ShareProvider,
    pub read_only: bool,
    #[serde(default)]
    pub allowed_clients: Vec<String>,
    /// Existing Samba account names permitted by this share. This is meaningful only for SMB;
    /// credentials are supplied to Samba directly and never enter generated configuration.
    #[serde(default)]
    pub allowed_users: Vec<String>,
}

/// Transient password material for one existing local Samba identity. The password is resolved
/// from SecretStore by the daemon immediately before this request and is never persisted by the
/// helper or represented in a share definition.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct SambaAccountApply {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for SambaAccountApply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SambaAccountApply")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

/// One fully validated reverse-proxy site. The helper renders this narrow representation itself;
/// callers never provide Caddyfile text, command arguments, certificate paths, or shell input.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct CaddyPublication {
    pub id: String,
    pub hostname: String,
    pub bind_address: IpAddr,
    pub upstream_port: u16,
    pub external_tls: bool,
}

/// A single DNS answer rendered by the dnsmasq provider. This deliberately models records,
/// rather than accepting dnsmasq configuration fragments from the unprivileged daemon.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum DnsmasqRecordType {
    A,
    Aaaa,
    Cname,
    Txt,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct DnsmasqRecord {
    pub name: String,
    pub record_type: DnsmasqRecordType,
    pub value: String,
}

/// `allow` is retained in the typed request so the helper, not a daemon-side renderer, decides
/// which rules result in an NXDOMAIN directive. Allow rules win over equivalent deny rules.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct DnsmasqFilterRule {
    pub domain: String,
    pub allow: bool,
}

/// A deliberately narrow Unbound local answer. The helper renders the configuration itself,
/// preventing arbitrary Unbound directives or listener changes from crossing the privilege
/// boundary.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum UnboundRecordType {
    A,
    Aaaa,
    Cname,
    Txt,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct UnboundRecord {
    pub name: String,
    pub record_type: UnboundRecordType,
    pub value: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct UnboundFilterRule {
    pub domain: String,
    pub allow: bool,
}

/// Split-DNS forwarding that applies only to the provider-neutral `any` VPN DNS scope. A local
/// resolver cannot safely infer the client transport, so Tailnet/WireGuard/OpenVPN-scoped intent
/// remains for those respective transport providers.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct UnboundForwardZone {
    pub domain: String,
    pub resolvers: Vec<IpAddr>,
}

/// One transient, helper-only WireGuard interface configuration. Private key material is never
/// persisted by this protocol and its Debug implementation is deliberately redacted.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct WireGuardInterfaceApply {
    pub name: String,
    pub addresses: Vec<String>,
    pub listen_port: u16,
    pub private_key: String,
    pub peers: Vec<WireGuardPeerApply>,
}

impl std::fmt::Debug for WireGuardInterfaceApply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WireGuardInterfaceApply")
            .field("name", &self.name)
            .field("addresses", &self.addresses)
            .field("listen_port", &self.listen_port)
            .field("private_key", &"[REDACTED]")
            .field("peers", &self.peers)
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct WireGuardPeerApply {
    pub public_key: String,
    pub allowed_ips: Vec<String>,
    pub endpoint: Option<String>,
}

/// A transient OpenVPN server configuration.  Certificate and key values come from the daemon's
/// SecretStore immediately before this request is sent; they are never part of a persisted plan
/// or logged through `Debug`.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct OpenVpnServerApply {
    pub id: String,
    pub bind_address: IpAddr,
    pub port: u16,
    pub network: String,
    pub ca_certificate: String,
    pub certificate: String,
    pub private_key: String,
}

impl std::fmt::Debug for OpenVpnServerApply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OpenVpnServerApply")
            .field("id", &self.id)
            .field("bind_address", &self.bind_address)
            .field("port", &self.port)
            .field("network", &self.network)
            .field("ca_certificate", &"[REDACTED]")
            .field("certificate", &"[REDACTED]")
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

/// Transient client endpoint material.  A client has the same credential boundary as a server:
/// opaque SecretStore references are resolved only by the trusted daemon immediately before the
/// typed helper request.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct OpenVpnClientApply {
    pub id: String,
    pub remote_host: String,
    pub remote_port: u16,
    pub ca_certificate: String,
    pub certificate: String,
    pub private_key: String,
}

impl std::fmt::Debug for OpenVpnClientApply {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OpenVpnClientApply")
            .field("id", &self.id)
            .field("remote_host", &self.remote_host)
            .field("remote_port", &self.remote_port)
            .field("ca_certificate", &"[REDACTED]")
            .field("certificate", &"[REDACTED]")
            .field("private_key", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegedRequest {
    ApplyShares {
        shares: Vec<ShareDefinition>,
    },
    /// Set a Samba password for an existing local account. The helper accepts no account
    /// creation flags or arbitrary command line, and consumes the password only through stdin.
    ApplySambaAccounts {
        accounts: Vec<SambaAccountApply>,
    },
    /// Atomically render, validate, and reload the helper-owned Caddy include. Caddy must be
    /// explicitly configured by its administrator to import that include.
    ApplyCaddy {
        publications: Vec<CaddyPublication>,
    },
    /// Atomically render, validate and reload an administrator-enabled Traefik dynamic file.
    /// The static Traefik configuration, entrypoints and certificate resolvers remain
    /// administrator-owned.
    ApplyTraefik {
        publications: Vec<CaddyPublication>,
    },
    /// Atomically render, validate, and reload the administrator-enabled dnsmasq include.
    /// This has no raw configuration, command, resolver, or listener parameters.
    ApplyDnsmasq {
        records: Vec<DnsmasqRecord>,
        filter_rules: Vec<DnsmasqFilterRule>,
    },
    /// Atomically render, validate, and reload the administrator-enabled Unbound include.
    /// The helper does not accept arbitrary options, interfaces, access controls, or upstreams.
    ApplyUnbound {
        records: Vec<UnboundRecord>,
        filter_rules: Vec<UnboundFilterRule>,
        forward_zones: Vec<UnboundForwardZone>,
    },
    /// Apply a complete, validated WireGuard runtime configuration. It is intentionally typed:
    /// callers cannot provide `wg`, `ip`, systemd, or shell arguments.
    ApplyWireGuard {
        interfaces: Vec<WireGuardInterfaceApply>,
    },
    /// Stop and delete only WireGuard interfaces previously recorded as helper-owned. This is
    /// deliberately separate from plan deletion: a caller cannot use this protocol to remove
    /// an administrator-managed interface.
    RemoveWireGuard {
        names: Vec<String>,
    },
    /// Render and activate a server using the administrator-installed
    /// `homekhelper-openvpn@.service` unit.  No argv, config fragments, or credential paths are
    /// supplied by the daemon.
    ApplyOpenVpn {
        servers: Vec<OpenVpnServerApply>,
    },
    /// Stop only a server with helper-owned runtime material.
    RemoveOpenVpn {
        ids: Vec<String>,
    },
    ApplyOpenVpnClients {
        clients: Vec<OpenVpnClientApply>,
    },
    RemoveOpenVpnClients {
        ids: Vec<String>,
    },
    /// Container management is opt-in and restricted to a portable container identifier.
    Container {
        #[serde(default)]
        runtime: ContainerRuntime,
        action: ContainerAction,
        #[serde(default)]
        id: Option<String>,
        /// Required for `pull_image` and `create`; it must be an immutable `@sha256:` image
        /// reference.
        #[serde(default)]
        image: Option<String>,
        /// Explicit per-device grants for `create`. They are approved by the API before this
        /// request reaches the helper and are verified again by the helper.
        #[serde(default)]
        devices: Vec<ContainerDevice>,
        /// Explicit host port mappings for `create`. A mapping has no raw address or runtime
        /// argument field, which keeps this protocol free of argv injection.
        #[serde(default)]
        ports: Vec<ContainerPort>,
        #[serde(default)]
        volumes: Vec<ContainerVolume>,
        /// An existing isolated runtime network, used only for workload creation.
        #[serde(default)]
        network: Option<String>,
        /// Repeated destructive confirmation required only for `purge_managed_volumes`.
        /// It is verified by the privileged helper rather than trusted from the daemon.
        #[serde(default)]
        confirmation: Option<String>,
    },
    /// Read-only directory discovery for the explicit host-files provider. This is intentionally
    /// not an arbitrary filesystem API: mutations and file contents use separate reviewed
    /// request variants when their symlink-safe implementations are ready.
    HostFilesystemList {
        path: PathBuf,
    },
    /// Write a bounded UTF-8 text file after the helper has rejected unsafe host paths.
    HostFilesystemWriteText {
        path: PathBuf,
        content: String,
    },
    /// Format exactly one unmounted direct block device after the helper has repeated all
    /// preflight checks. It is intentionally separate from inventory and mount management.
    FormatStorage {
        command: StorageFormatCommand,
    },
    ManageApfsVolume {
        command: ApfsVolumeCommand,
    },
    /// Request one confirmed host power transition. Authorization is enforced by the daemon;
    /// this exact confirmation is independently checked here before the fixed platform action.
    Power {
        action: PowerAction,
        confirmation: String,
    },
    /// Start the fixed systemd generation worker for an opaque job identifier. The worker owns
    /// all artifact paths and invokes only fixed corec subcommands.
    RunGenerationJob {
        job_id: Uuid,
    },
}

/// The only response accepted by the daemon-side transport. Errors are descriptive but do not
/// expose rendered provider configuration or secrets.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegedResponse {
    Applied,
    Containers {
        output: String,
    },
    HostFilesystemEntries {
        entries: Vec<HostFilesystemEntry>,
    },
    HostFilesystemWritten {
        bytes: usize,
    },
    StorageFormatted {
        device: PathBuf,
        filesystem: StorageFilesystemFormat,
    },
    ApfsVolumeManaged {
        volume: ManagedApfsVolume,
    },
    PowerScheduled {
        action: PowerAction,
    },
    GenerationJobStarted {
        job_id: Uuid,
    },
    Rejected {
        message: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderedFile {
    pub target: PathBuf,
    pub content: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyPlan {
    pub files: Vec<RenderedFile>,
    pub reload_samba: bool,
    pub reload_nfs: bool,
    pub manage_webdav: bool,
}

#[derive(Clone, Debug)]
pub struct HelperPaths {
    /// The only directory tree from which the helper may publish shares.
    pub managed_share_root: PathBuf,
    pub samba_include: PathBuf,
    /// The administrator-owned Samba configuration that must explicitly include
    /// `samba_include`. The helper never rewrites this file.
    pub samba_main: PathBuf,
    pub nfs_exports: PathBuf,
    pub webdav_config: PathBuf,
    pub caddy_include: PathBuf,
    /// Administrator-owned main configuration. It is only inspected for an `import` directive.
    pub caddy_main: PathBuf,
    /// Administrator-owned static Traefik configuration. It must explicitly reference the
    /// generated dynamic file; the helper never alters static entrypoints, certificates or ACME.
    pub traefik_dynamic: PathBuf,
    pub traefik_main: PathBuf,
    pub dnsmasq_include: PathBuf,
    /// Administrator-owned base configuration. It must explicitly include the generated file
    /// directly or through its `conf-dir`; the helper never rewrites it.
    pub dnsmasq_main: PathBuf,
    /// Helper-owned generated include. The administrator-owned main configuration must include
    /// this exact file before HomeKhelper can apply any state.
    pub unbound_include: PathBuf,
    pub unbound_main: PathBuf,
    /// Root-only volatile OpenVPN configuration and credentials.  `/run` prevents OpenVPN
    /// private keys from becoming durable plaintext state; the unit must be explicitly enabled
    /// by the administrator before it can consume this tree.
    pub openvpn_runtime_directory: PathBuf,
    pub backup_directory: PathBuf,
}

impl Default for HelperPaths {
    fn default() -> Self {
        Self {
            managed_share_root: PathBuf::from("/srv/homekhelper/shares"),
            samba_include: PathBuf::from("/etc/samba/smb.conf.d/homekhelper.conf"),
            samba_main: PathBuf::from("/etc/samba/smb.conf"),
            nfs_exports: PathBuf::from("/etc/exports.d/homekhelper.exports"),
            webdav_config: PathBuf::from("/etc/homekhelper/webdav.json"),
            caddy_include: PathBuf::from("/etc/caddy/Caddyfile.d/homekhelper.caddy"),
            caddy_main: PathBuf::from("/etc/caddy/Caddyfile"),
            traefik_dynamic: PathBuf::from("/etc/traefik/dynamic/homekhelper.yml"),
            traefik_main: PathBuf::from("/etc/traefik/traefik.yml"),
            dnsmasq_include: PathBuf::from("/etc/dnsmasq.d/homekhelper.conf"),
            dnsmasq_main: PathBuf::from("/etc/dnsmasq.conf"),
            unbound_include: PathBuf::from("/etc/unbound/unbound.conf.d/homekhelper.conf"),
            unbound_main: PathBuf::from("/etc/unbound/unbound.conf"),
            openvpn_runtime_directory: PathBuf::from("/run/homekhelper/openvpn"),
            backup_directory: PathBuf::from("/var/lib/homekhelper/privileged-backups"),
        }
    }
}

/// Borrowed, fully validated container lifecycle values passed across the final helper boundary.
/// Grouping the values makes the narrow interface less error-prone than a long positional list.
pub struct ContainerCommand<'a> {
    pub runtime: &'a ContainerRuntime,
    pub action: &'a ContainerAction,
    pub id: Option<&'a str>,
    pub image: Option<&'a str>,
    pub devices: &'a [ContainerDevice],
    pub ports: &'a [ContainerPort],
    pub volumes: &'a [ContainerVolume],
    pub network: Option<&'a str>,
    pub confirmation: Option<&'a str>,
}

/// The helper's narrow system boundary. Production implementations may only perform
/// these named actions after a typed share configuration has been rendered and written.
pub trait SystemActions {
    fn validate_samba(&self, configuration: &Path) -> Result<()>;
    fn reload_samba(&self) -> Result<()>;
    /// Provision a Samba password for an existing local identity. Implementations must not put
    /// the password in argv, a generated configuration file, or a log.
    fn apply_samba_accounts(&self, _: &[SambaAccountApply]) -> Result<()> {
        bail!("Samba account provisioning is unavailable")
    }
    /// Check that an SMB identity exists in Samba's passdb. A default error is safer than
    /// silently accepting an account restriction when a platform cannot verify it.
    fn samba_account_exists(&self, _: &str) -> Result<bool> {
        bail!("Samba account verification is unavailable")
    }
    fn reload_nfs(&self) -> Result<()>;
    fn manage_webdav(&self, configuration: &Path) -> Result<()>;
    fn validate_caddy(&self, configuration: &Path) -> Result<()>;
    fn reload_caddy(&self) -> Result<()>;
    fn validate_traefik(&self, _: &Path) -> Result<()> {
        bail!("Traefik support is unavailable")
    }
    fn reload_traefik(&self) -> Result<()> {
        bail!("Traefik support is unavailable")
    }
    fn validate_dnsmasq(&self, configuration: &Path) -> Result<()>;
    fn reload_dnsmasq(&self) -> Result<()>;
    fn validate_unbound(&self, configuration: &Path) -> Result<()>;
    fn reload_unbound(&self) -> Result<()>;
    fn apply_wireguard(&self, interfaces: &[WireGuardInterfaceApply]) -> Result<()>;
    fn remove_wireguard(&self, names: &[String]) -> Result<()>;
    fn apply_openvpn(&self, servers: &[OpenVpnServerApply], runtime_directory: &Path)
    -> Result<()>;
    fn remove_openvpn(&self, ids: &[String], runtime_directory: &Path) -> Result<()>;
    fn apply_openvpn_clients(
        &self,
        clients: &[OpenVpnClientApply],
        runtime_directory: &Path,
    ) -> Result<()>;
    fn remove_openvpn_clients(&self, ids: &[String], runtime_directory: &Path) -> Result<()>;
    fn manage_container(&self, command: ContainerCommand<'_>) -> Result<String>;
    fn list_host_directory(&self, path: &Path) -> Result<Vec<HostFilesystemEntry>>;
    fn write_host_text_file(&self, path: &Path, content: &str) -> Result<usize>;
    fn format_storage(&self, command: &StorageFormatCommand) -> Result<()>;
    fn manage_apfs_volume(&self, _: &ApfsVolumeCommand) -> Result<ManagedApfsVolume> {
        bail!("managed APFS volumes are unavailable on this platform")
    }
    fn power(&self, _: &PowerAction) -> Result<()> {
        bail!("host power management is unavailable")
    }
    fn run_generation_job(&self, _: Uuid) -> Result<()> {
        bail!("generation deployment is unavailable")
    }
}

/// Decode exactly one bounded JSON request. Both stdin mode and the Unix-socket service use this
/// function so their input limits cannot drift apart.
pub fn request_from_reader(reader: &mut impl Read) -> Result<PrivilegedRequest> {
    let mut input = String::new();
    reader
        .take(MAX_REQUEST_BYTES + 1)
        .read_to_string(&mut input)?;
    if input.len() as u64 > MAX_REQUEST_BYTES {
        bail!("privileged helper request exceeds 1 MiB")
    }
    serde_json::from_str(&input).context("invalid privileged helper request")
}

/// Apply a request and produce the deliberately small transport response.
pub fn handle_request(
    request: &PrivilegedRequest,
    paths: &HelperPaths,
    actions: &dyn SystemActions,
) -> PrivilegedResponse {
    match request {
        PrivilegedRequest::ApplyShares { .. } => match apply(request, paths, actions) {
            Ok(()) => PrivilegedResponse::Applied,
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::ApplySambaAccounts { accounts } => {
            match validate_samba_accounts(accounts) {
                Ok(()) => match actions.apply_samba_accounts(accounts) {
                    Ok(()) => PrivilegedResponse::Applied,
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ApplyCaddy { publications } => {
            match apply_caddy(publications, paths, actions) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ApplyTraefik { publications } => {
            match apply_traefik(publications, paths, actions) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ApplyDnsmasq {
            records,
            filter_rules,
        } => match apply_dnsmasq(records, filter_rules, paths, actions) {
            Ok(()) => PrivilegedResponse::Applied,
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::ApplyUnbound {
            records,
            filter_rules,
            forward_zones,
        } => match apply_unbound(records, filter_rules, forward_zones, paths, actions) {
            Ok(()) => PrivilegedResponse::Applied,
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::ApplyWireGuard { interfaces } => {
            match validate_wireguard_apply(interfaces) {
                Ok(()) => match actions.apply_wireguard(interfaces) {
                    Ok(()) => PrivilegedResponse::Applied,
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::RemoveWireGuard { names } => match validate_wireguard_remove(names) {
            Ok(()) => match actions.remove_wireguard(names) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::ApplyOpenVpn { servers } => match validate_openvpn_apply(servers) {
            Ok(()) => match actions.apply_openvpn(servers, &paths.openvpn_runtime_directory) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::RemoveOpenVpn { ids } => match validate_openvpn_remove(ids) {
            Ok(()) => match actions.remove_openvpn(ids, &paths.openvpn_runtime_directory) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::ApplyOpenVpnClients { clients } => {
            match validate_openvpn_clients(clients) {
                Ok(()) => {
                    match actions.apply_openvpn_clients(clients, &paths.openvpn_runtime_directory) {
                        Ok(()) => PrivilegedResponse::Applied,
                        Err(error) => PrivilegedResponse::Rejected {
                            message: bounded_response_message(error.to_string()),
                        },
                    }
                }
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::RemoveOpenVpnClients { ids } => match validate_openvpn_remove(ids) {
            Ok(()) => match actions.remove_openvpn_clients(ids, &paths.openvpn_runtime_directory) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::Container {
            runtime,
            action,
            id,
            image,
            devices,
            ports,
            volumes,
            network,
            confirmation,
        } => match validate_container_request_with_confirmation(
            action,
            id.as_deref(),
            image.as_deref(),
            devices,
            ports,
            volumes,
            network.as_deref(),
            confirmation.as_deref(),
        ) {
            Ok(()) => {
                match actions.manage_container(ContainerCommand {
                    runtime,
                    action,
                    id: id.as_deref(),
                    image: image.as_deref(),
                    devices,
                    ports,
                    volumes,
                    network: network.as_deref(),
                    confirmation: confirmation.as_deref(),
                }) {
                    Ok(output) if output.len() <= MAX_CONTAINER_OUTPUT_BYTES => {
                        PrivilegedResponse::Containers { output }
                    }
                    Ok(_) => PrivilegedResponse::Rejected {
                        message: "container runtime response exceeds its limit".into(),
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                }
            }
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::HostFilesystemList { path } => {
            match validate_host_directory_path(path) {
                Ok(path) => match actions.list_host_directory(&path) {
                    Ok(entries) if entries.len() <= MAX_HOST_DIRECTORY_ENTRIES => {
                        // Do not advertise a child that a later request must reject. Kernel
                        // pseudo-filesystems are intentionally outside the browser surface.
                        let entries = entries
                            .into_iter()
                            .filter(|entry| validate_host_directory_path(&entry.path).is_ok())
                            .collect();
                        PrivilegedResponse::HostFilesystemEntries { entries }
                    }
                    Ok(_) => PrivilegedResponse::Rejected {
                        message: "host directory listing exceeds its limit".into(),
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::HostFilesystemWriteText { path, content } => {
            if content.len() > MAX_HOST_TEXT_WRITE_BYTES {
                return PrivilegedResponse::Rejected {
                    message: "host text content exceeds its limit".into(),
                };
            }
            match validate_host_file_path(path) {
                Ok(path) => match actions.write_host_text_file(&path, content) {
                    Ok(bytes) if bytes <= MAX_HOST_TEXT_WRITE_BYTES => {
                        PrivilegedResponse::HostFilesystemWritten { bytes }
                    }
                    Ok(_) => PrivilegedResponse::Rejected {
                        message: "host text write exceeds its limit".into(),
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ManageApfsVolume { command } => match command
            .validate()
            .and_then(|()| actions.manage_apfs_volume(command))
        {
            Ok(volume) => PrivilegedResponse::ApfsVolumeManaged { volume },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::FormatStorage { command } => match validate_storage_format(command) {
            Ok(()) => match actions.format_storage(command) {
                Ok(()) => PrivilegedResponse::StorageFormatted {
                    device: command.device.clone(),
                    filesystem: command.filesystem.clone(),
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::Power {
            action,
            confirmation,
        } => match validate_power_confirmation(action, confirmation) {
            Ok(()) => match actions.power(action) {
                Ok(()) => PrivilegedResponse::PowerScheduled {
                    action: action.clone(),
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::RunGenerationJob { job_id } => match actions.run_generation_job(*job_id)
        {
            Ok(()) => PrivilegedResponse::GenerationJobStarted { job_id: *job_id },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
    }
}

fn validate_storage_format(command: &StorageFormatCommand) -> Result<()> {
    let name = command.device.file_name().and_then(|part| part.to_str());
    if !command.device.is_absolute()
        || command.device.parent() != Some(Path::new("/dev"))
        || !name.is_some_and(|name| {
            !name.is_empty()
                && name.len() <= 64
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        })
    {
        bail!("storage format target must be one direct portable /dev device path")
    }
    if command.confirmation != format!("ERASE {}", command.device.display()) {
        bail!("storage format confirmation does not match the selected device")
    }
    if let Some(label) = &command.label
        && (label.is_empty()
            || label.len() > 63
            || !label.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b' ' | b'_' | b'-' | b'.')
            }))
    {
        bail!("storage format label is invalid")
    }
    Ok(())
}

fn validate_power_confirmation(action: &PowerAction, confirmation: &str) -> Result<()> {
    let expected = match action {
        PowerAction::Poweroff => "POWER OFF THIS HOST",
        PowerAction::Reboot => "REBOOT THIS HOST",
    };
    if confirmation != expected {
        bail!("host power confirmation does not match the requested action")
    }
    Ok(())
}

fn validate_host_directory_path(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute()
        || path.as_os_str().is_empty()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        bail!("host filesystem path is invalid")
    }
    #[cfg(target_os = "macos")]
    if path.starts_with("/System/Volumes/Data") {
        bail!("use the canonical host namespace instead of the APFS Data-volume alias")
    }
    // Kernel virtual filesystems are not a file-browser surface. In particular, browsing them
    // can expose volatile process data or block on device-backed pseudo-files.
    for prohibited in [
        "/dev",
        "/proc",
        "/sys",
        "/run",
        "/var/run",
        "/private/var/run",
        "/System/Volumes/Data/private/var/run",
        "/System/Volumes/Data/dev",
    ] {
        if path == Path::new(prohibited) || path.starts_with(prohibited) {
            bail!("host filesystem path is not browseable")
        }
    }
    Ok(path.to_path_buf())
}

fn validate_host_file_path(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute()
        || path.as_os_str().is_empty()
        || path.file_name().is_none()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        bail!("host filesystem path is invalid")
    }
    #[cfg(target_os = "macos")]
    if path.starts_with("/System/Volumes/Data") {
        bail!("use the canonical host namespace instead of the APFS Data-volume alias")
    }
    for prohibited in [
        "/dev",
        "/proc",
        "/sys",
        "/run",
        "/var/run",
        "/private/var/run",
        "/System/Volumes/Data/private/var/run",
        "/System/Volumes/Data/dev",
    ] {
        if path == Path::new(prohibited) || path.starts_with(prohibited) {
            bail!("host filesystem path is not writeable")
        }
    }
    Ok(path.to_path_buf())
}

#[cfg(test)]
fn validate_container_request(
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

#[allow(clippy::too_many_arguments)]
fn validate_container_request_with_confirmation(
    action: &ContainerAction,
    id: Option<&str>,
    image: Option<&str>,
    devices: &[ContainerDevice],
    ports: &[ContainerPort],
    volumes: &[ContainerVolume],
    network: Option<&str>,
    confirmation: Option<&str>,
) -> Result<()> {
    if matches!(action, ContainerAction::List | ContainerAction::NetworkList)
        && id.is_none()
        && image.is_none()
        && devices.is_empty()
        && ports.is_empty()
        && volumes.is_empty()
        && network.is_none()
        && confirmation.is_none()
    {
        return Ok(());
    }
    if matches!(action, ContainerAction::PullImage)
        && id.is_none()
        && image.is_some_and(|image| validate_container_image(image).is_ok())
        && devices.is_empty()
        && ports.is_empty()
        && volumes.is_empty()
        && network.is_none()
        && confirmation.is_none()
    {
        return Ok(());
    }
    let Some(id) = id else {
        bail!("container id is required")
    };
    if matches!(action, ContainerAction::List | ContainerAction::NetworkList)
        || !valid_container_identifier(id)
    {
        bail!("invalid typed container request")
    }
    match action {
        ContainerAction::Create => {
            validate_container_image(image.context("container image is required")?)?;
            validate_container_devices(devices)?;
            validate_container_ports(ports)?;
            validate_container_volumes(volumes)?;
            if confirmation.is_some()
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
                && network.is_none()
                && confirmation.is_none() =>
        {
            Ok(())
        }
        ContainerAction::NetworkConnect | ContainerAction::NetworkDisconnect
            if image.is_none()
                && devices.is_empty()
                && ports.is_empty()
                && volumes.is_empty()
                && network.is_some_and(valid_container_identifier)
                && confirmation.is_none() =>
        {
            Ok(())
        }
        ContainerAction::Start
        | ContainerAction::Stop
        | ContainerAction::Restart
        | ContainerAction::Remove
        | ContainerAction::Logs
            if image.is_none()
                && devices.is_empty()
                && ports.is_empty()
                && volumes.is_empty()
                && network.is_none()
                && confirmation.is_none() =>
        {
            Ok(())
        }
        ContainerAction::PurgeManagedVolumes
            if image.is_none()
                && devices.is_empty()
                && ports.is_empty()
                && validate_container_volumes(volumes).is_ok()
                && network.is_none()
                && confirmation
                    .is_some_and(|value| value == format!("PURGE MANAGED VOLUMES {id}")) =>
        {
            Ok(())
        }
        ContainerAction::SetManagedVolumeCompression
            if image.is_none()
                && devices.is_empty()
                && ports.is_empty()
                && network.is_none()
                && volumes.len() == 1
                && validate_container_volumes(volumes).is_ok()
                && volumes[0].btrfs_compression.is_some()
                && confirmation.is_some_and(|value| {
                    value
                        == format!(
                            "SET MANAGED VOLUME COMPRESSION {id}/{} {}",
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

fn compression_name(compression: &ContainerVolumeBtrfsCompression) -> &'static str {
    match compression {
        ContainerVolumeBtrfsCompression::Zstd => "zstd",
        ContainerVolumeBtrfsCompression::Lzo => "lzo",
        ContainerVolumeBtrfsCompression::Zlib => "zlib",
    }
}

fn valid_container_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn validate_container_devices(devices: &[ContainerDevice]) -> Result<()> {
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

fn validate_container_ports(ports: &[ContainerPort]) -> Result<()> {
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

fn validate_container_volumes(volumes: &[ContainerVolume]) -> Result<()> {
    if volumes.len() > 32 {
        bail!("too many managed container volumes")
    }
    let mut names = std::collections::BTreeSet::new();
    for volume in volumes {
        if !valid_container_identifier(&volume.name)
            || !names.insert(&volume.name)
            || volume
                .storage_root
                .as_deref()
                .is_some_and(|root| !valid_container_identifier(root))
            || !volume.mount_path.starts_with('/')
            || volume.mount_path == "/"
            || volume.mount_path.len() > 512
            || volume.mount_path.contains("//")
            || volume.mount_path.split('/').any(|part| part == "..")
        {
            bail!("managed container volume is invalid")
        }
    }
    Ok(())
}

fn validate_container_image(image: &str) -> Result<()> {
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

fn bounded_response_message(value: String) -> String {
    if value.len() <= MAX_RESPONSE_MESSAGE_BYTES {
        return value;
    }
    let mut end = MAX_RESPONSE_MESSAGE_BYTES.saturating_sub('…'.len_utf8());
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &value[..end])
}

pub fn plan(request: &PrivilegedRequest, paths: &HelperPaths) -> Result<ApplyPlan> {
    let PrivilegedRequest::ApplyShares { shares } = request else {
        bail!("a container request has no share apply plan")
    };
    let shares: Vec<_> = shares
        .iter()
        .map(|share| normalize_share(share, paths))
        .collect::<Result<_>>()?;
    let smb: Vec<_> = shares
        .iter()
        .filter(|share| share.provider == ShareProvider::Smb)
        .collect();
    let nfs: Vec<_> = shares
        .iter()
        .filter(|share| share.provider == ShareProvider::Nfs)
        .collect();
    let webdav: Vec<_> = shares
        .iter()
        .filter(|share| share.provider == ShareProvider::Webdav)
        .collect();
    let mut files = Vec::new();
    // A provider's first configuration must not require another optional provider to be
    // installed or pre-authorized. Existing files are still rendered empty on final-share
    // removal so a previously active provider is reconciled and stopped safely.
    if !smb.is_empty() || samba_include_is_active(paths) {
        files.push(RenderedFile {
            target: paths.samba_include.clone(),
            content: render_samba(&smb),
        });
    }
    if !nfs.is_empty() || paths.nfs_exports.exists() {
        files.push(RenderedFile {
            target: paths.nfs_exports.clone(),
            content: render_nfs(&nfs),
        });
    }
    if !webdav.is_empty() || paths.webdav_config.exists() {
        files.push(RenderedFile {
            target: paths.webdav_config.clone(),
            content: serde_json::to_string_pretty(&webdav)?,
        });
    }
    Ok(ApplyPlan {
        files,
        reload_samba: !smb.is_empty(),
        reload_nfs: !nfs.is_empty(),
        manage_webdav: !webdav.is_empty(),
    })
}

fn validate_samba_accounts(accounts: &[SambaAccountApply]) -> Result<()> {
    if accounts.is_empty() || accounts.len() > 64 {
        bail!("Samba account request must contain between one and 64 accounts")
    }
    let mut users = BTreeSet::new();
    for account in accounts {
        if !samba_username(&account.username) || !users.insert(&account.username) {
            bail!("Samba account username is invalid or duplicated")
        }
        // Samba accepts passwords through stdin. Bound them here before an implementation can
        // allocate or forward an unbounded secret supplied by a compromised daemon.
        if account.password.is_empty()
            || account.password.len() > 1024
            || account.password.contains(['\0', '\n', '\r'])
        {
            bail!("Samba account password is invalid")
        }
    }
    Ok(())
}

/// A stale generated include is not evidence that Samba itself was configured to use it. This
/// lets an unrelated provider recover cleanly if an interrupted apply left an empty include
/// behind, while retaining final-SMB-share reconciliation after Samba was actually activated.
fn samba_include_is_active(paths: &HelperPaths) -> bool {
    fs::read_to_string(&paths.samba_main)
        .map(|content| {
            content.lines().any(|line| {
                let Some((key, value)) = line.split_once('=') else {
                    return false;
                };
                key.trim().eq_ignore_ascii_case("include")
                    && Path::new(value.trim()) == paths.samba_include
            })
        })
        .unwrap_or(false)
}

/// Apply one fully validated plan. Existing files are copied to the helper-owned backup
/// directory before replacement. Any service action failure restores both files and the live
/// provider state from those restored files.
pub fn apply(
    request: &PrivilegedRequest,
    paths: &HelperPaths,
    actions: &dyn SystemActions,
) -> Result<()> {
    if let PrivilegedRequest::ApplyShares { shares } = request {
        // `valid users` is only meaningful when it names an account in Samba's passdb. Verify
        // it in the root helper immediately before publishing the configuration, so stale or
        // fabricated names cannot make a share appear protected while Samba falls back to a
        // different authentication path.
        for username in shares
            .iter()
            .filter(|share| matches!(share.provider, ShareProvider::Smb))
            .flat_map(|share| &share.allowed_users)
        {
            if !actions.samba_account_exists(username)? {
                bail!("Samba account {username} does not exist")
            }
        }
    }
    let plan = plan(request, paths)?;
    let mut changed_files = Vec::new();
    for file in &plan.files {
        if file_needs_update(file)? {
            changed_files.push(file);
        }
    }
    if changed_files.is_empty() {
        return Ok(());
    }
    let samba_changed = changed_files
        .iter()
        .any(|file| file.target == paths.samba_include);
    let nfs_changed = changed_files
        .iter()
        .any(|file| file.target == paths.nfs_exports);
    let webdav_changed = changed_files
        .iter()
        .any(|file| file.target == paths.webdav_config);
    // A fresh SMB/NFS-only deployment also renders an empty WebDAV configuration, but it must
    // not require an optional sidecar that was never installed. Conversely, removing the final
    // WebDAV share must notify an already configured sidecar so it stops serving stale routes.
    let webdav_managed = webdav_changed && (plan.manage_webdav || paths.webdav_config.exists());
    if samba_changed {
        let samba = plan
            .files
            .iter()
            .find(|file| file.target == paths.samba_include)
            .context("missing Samba configuration")?;
        verify_samba_include(paths)?;
        let temporary = temporary_path(&samba.target)?;
        write_file_atomic(&temporary, samba.content.as_bytes())?;
        let validation = actions.validate_samba(&temporary);
        let _ = fs::remove_file(&temporary);
        validation?;
    }

    let mut backups = Vec::new();
    for file in &changed_files {
        backups.push((
            file.target.clone(),
            backup_file(&file.target, &paths.backup_directory)?,
        ));
        if let Err(error) = write_file_atomic(&file.target, file.content.as_bytes()) {
            restore_backups(&backups)?;
            return Err(error);
        }
    }
    let result = (|| {
        if samba_changed {
            actions.reload_samba()?;
        }
        if nfs_changed {
            actions.reload_nfs()?;
        }
        if webdav_managed {
            let webdav = plan
                .files
                .iter()
                .find(|file| file.target == paths.webdav_config)
                .context("missing WebDAV configuration")?;
            actions.manage_webdav(&webdav.target)?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        restore_backups(&backups).context("restore share configuration after failed apply")?;
        restore_live_provider_state(actions, paths, samba_changed, nfs_changed, webdav_managed)
            .context("restore live share providers after failed apply")?;
        return Err(error);
    }
    Ok(())
}

/// Apply the generated Caddy include with the same atomic replacement and rollback discipline as
/// shares. It is deliberately separate from `ApplyShares`: enabling a reverse proxy must never
/// make Samba, NFS, or WebDAV configuration mutable as a side effect.
pub fn apply_caddy(
    publications: &[CaddyPublication],
    paths: &HelperPaths,
    actions: &dyn SystemActions,
) -> Result<()> {
    for publication in publications {
        validate_caddy_publication(publication)?;
    }
    let mut ordered = publications.to_vec();
    ordered.sort_by(|left, right| left.id.cmp(&right.id));
    if ordered.windows(2).any(|pair| pair[0].id == pair[1].id) {
        bail!("Caddy publication identifiers must be unique")
    }
    verify_caddy_include(paths)?;
    let content = render_caddy(&ordered);
    if !file_needs_update(&RenderedFile {
        target: paths.caddy_include.clone(),
        content: content.clone(),
    })? {
        // The helper may previously have written this exact include under a restrictive
        // service umask. Keeping the content avoids an unnecessary reload, but Caddy still
        // needs to be able to read the generated file.
        return set_caddy_include_readable(&paths.caddy_include);
    }
    let temporary = temporary_path(&paths.caddy_include)?;
    write_file_atomic(&temporary, content.as_bytes())?;
    let validation = actions.validate_caddy(&temporary);
    let _ = fs::remove_file(&temporary);
    validation?;
    let backup = backup_file(&paths.caddy_include, &paths.backup_directory)?;
    if let Err(error) = write_caddy_include(&paths.caddy_include, content.as_bytes()) {
        let _ = restore_backups(&[(paths.caddy_include.clone(), backup)]);
        return Err(error);
    }
    if let Err(error) = actions.reload_caddy() {
        restore_backups(&[(paths.caddy_include.clone(), backup)])
            .context("restore Caddy include after failed reload")?;
        set_caddy_include_readable(&paths.caddy_include)?;
        actions
            .reload_caddy()
            .context("reload Caddy after restored configuration")?;
        return Err(error);
    }
    Ok(())
}

/// Apply a Traefik *dynamic* configuration.  Traefik's listeners are deliberately static
/// configuration: this provider cannot create a public listener.  Before writing, the helper
/// verifies that the administrator's static file references the exact dynamic file and contains
/// every requested bind address.  This prevents a dynamic route from silently widening a
/// VPN-only publication onto a catch-all entrypoint.
pub fn apply_traefik(
    publications: &[CaddyPublication],
    paths: &HelperPaths,
    actions: &dyn SystemActions,
) -> Result<()> {
    for publication in publications {
        validate_caddy_publication(publication)?;
    }
    let mut ordered = publications.to_vec();
    ordered.sort_by(|left, right| left.id.cmp(&right.id));
    if ordered.windows(2).any(|pair| pair[0].id == pair[1].id) {
        bail!("Traefik publication identifiers must be unique")
    }
    verify_traefik_static(&ordered, paths)?;
    let content = render_traefik(&ordered);
    let file = RenderedFile {
        target: paths.traefik_dynamic.clone(),
        content: content.clone(),
    };
    if !file_needs_update(&file)? {
        return Ok(());
    }
    let temporary = temporary_path(&paths.traefik_dynamic)?;
    write_file_atomic(&temporary, content.as_bytes())?;
    let validation = actions.validate_traefik(&temporary);
    let _ = fs::remove_file(&temporary);
    validation?;
    let backup = backup_file(&paths.traefik_dynamic, &paths.backup_directory)?;
    if let Err(error) = write_file_atomic(&paths.traefik_dynamic, content.as_bytes()) {
        let _ = restore_backups(&[(paths.traefik_dynamic.clone(), backup)]);
        return Err(error);
    }
    if let Err(error) = actions.reload_traefik() {
        restore_backups(&[(paths.traefik_dynamic.clone(), backup)])
            .context("restore Traefik configuration after failed reload")?;
        actions
            .reload_traefik()
            .context("reload Traefik after restored configuration")?;
        return Err(error);
    }
    Ok(())
}

/// Apply only the generated dnsmasq include. The base resolver configuration stays
/// administrator-owned, so enabling this provider cannot silently take over port 53 or alter
/// upstream DNS. A failed reload restores both the include and the previously live service.
pub fn apply_dnsmasq(
    records: &[DnsmasqRecord],
    filter_rules: &[DnsmasqFilterRule],
    paths: &HelperPaths,
    actions: &dyn SystemActions,
) -> Result<()> {
    validate_dnsmasq_state(records, filter_rules)?;
    verify_dnsmasq_include(paths)?;
    let content = render_dnsmasq(records, filter_rules)?;
    let file = RenderedFile {
        target: paths.dnsmasq_include.clone(),
        content: content.clone(),
    };
    if !file_needs_update(&file)? {
        return Ok(());
    }

    let temporary = temporary_path(&paths.dnsmasq_include)?;
    write_file_atomic(&temporary, content.as_bytes())?;
    let validation = actions.validate_dnsmasq(&temporary);
    let _ = fs::remove_file(&temporary);
    validation?;

    let backup = backup_file(&paths.dnsmasq_include, &paths.backup_directory)?;
    if let Err(error) = write_file_atomic(&paths.dnsmasq_include, content.as_bytes()) {
        let _ = restore_backups(&[(paths.dnsmasq_include.clone(), backup)]);
        return Err(error);
    }
    if let Err(error) = actions.reload_dnsmasq() {
        restore_backups(&[(paths.dnsmasq_include.clone(), backup)])
            .context("restore dnsmasq include after failed reload")?;
        actions
            .reload_dnsmasq()
            .context("reload dnsmasq after restored configuration")?;
        return Err(error);
    }
    Ok(())
}

/// Apply only the generated Unbound include. The base configuration, listener addresses, access
/// controls, root hints and DNSSEC policy remain administrator-owned. As with dnsmasq, an apply
/// is rejected until the administrator explicitly includes this file, and a failed reload puts
/// the prior include back before retrying the service.
pub fn apply_unbound(
    records: &[UnboundRecord],
    filter_rules: &[UnboundFilterRule],
    forward_zones: &[UnboundForwardZone],
    paths: &HelperPaths,
    actions: &dyn SystemActions,
) -> Result<()> {
    validate_unbound_state(records, filter_rules, forward_zones)?;
    verify_unbound_include(paths)?;
    let content = render_unbound(records, filter_rules, forward_zones)?;
    let file = RenderedFile {
        target: paths.unbound_include.clone(),
        content: content.clone(),
    };
    if !file_needs_update(&file)? {
        return Ok(());
    }
    let temporary = temporary_path(&paths.unbound_include)?;
    write_file_atomic(&temporary, content.as_bytes())?;
    let validation = actions.validate_unbound(&temporary);
    let _ = fs::remove_file(&temporary);
    validation?;

    let backup = backup_file(&paths.unbound_include, &paths.backup_directory)?;
    if let Err(error) = write_file_atomic(&paths.unbound_include, content.as_bytes()) {
        let _ = restore_backups(&[(paths.unbound_include.clone(), backup)]);
        return Err(error);
    }
    if let Err(error) = actions.reload_unbound() {
        restore_backups(&[(paths.unbound_include.clone(), backup)])
            .context("restore Unbound include after failed reload")?;
        actions
            .reload_unbound()
            .context("reload Unbound after restored configuration")?;
        return Err(error);
    }
    Ok(())
}

fn valid_unbound_domain(value: &str) -> bool {
    valid_dnsmasq_domain(value)
}

fn validate_unbound_state(
    records: &[UnboundRecord],
    rules: &[UnboundFilterRule],
    forward_zones: &[UnboundForwardZone],
) -> Result<()> {
    if records.len() > 4096 || rules.len() > 65_536 || forward_zones.len() > 256 {
        bail!("Unbound state exceeds provider limits")
    }
    let mut names = BTreeSet::new();
    for record in records {
        if !valid_unbound_domain(&record.name) || record.value.len() > 1024 {
            bail!("Unbound record is invalid")
        }
        match record.record_type {
            UnboundRecordType::A => {
                if !matches!(record.value.parse::<IpAddr>(), Ok(IpAddr::V4(_))) {
                    bail!("Unbound A record must contain an IPv4 address")
                }
            }
            UnboundRecordType::Aaaa => {
                if !matches!(record.value.parse::<IpAddr>(), Ok(IpAddr::V6(_))) {
                    bail!("Unbound AAAA record must contain an IPv6 address")
                }
            }
            UnboundRecordType::Cname => {
                if !valid_unbound_domain(&record.value) {
                    bail!("Unbound CNAME target is invalid")
                }
            }
            UnboundRecordType::Txt => {
                if record.value.is_empty()
                    || record.value.contains('\0')
                    || record.value.contains('\n')
                    || record.value.contains('\r')
                {
                    bail!("Unbound TXT record is invalid")
                }
            }
        }
        if !names.insert((record.name.as_str(), &record.record_type)) {
            bail!("Unbound record name and type must be unique")
        }
    }
    let mut domains = BTreeSet::new();
    for rule in rules {
        if !valid_unbound_domain(&rule.domain) || !domains.insert(rule.domain.as_str()) {
            bail!("Unbound filter rule is invalid or duplicated")
        }
    }
    for zone in forward_zones {
        if !valid_unbound_domain(&zone.domain)
            || zone.resolvers.is_empty()
            || zone.resolvers.len() > 8
            || zone.resolvers.iter().any(IpAddr::is_unspecified)
            || !domains.insert(zone.domain.as_str())
        {
            bail!("Unbound forward zone is invalid or conflicts with another zone")
        }
        let unique: BTreeSet<_> = zone.resolvers.iter().collect();
        if unique.len() != zone.resolvers.len() {
            bail!("Unbound forward zone resolvers must be unique")
        }
    }
    Ok(())
}

fn render_unbound(
    records: &[UnboundRecord],
    rules: &[UnboundFilterRule],
    forward_zones: &[UnboundForwardZone],
) -> Result<String> {
    validate_unbound_state(records, rules, forward_zones)?;
    let mut records = records.to_vec();
    records.sort_by(|left, right| {
        (&left.name, &left.record_type, &left.value).cmp(&(
            &right.name,
            &right.record_type,
            &right.value,
        ))
    });
    let mut rules = rules.to_vec();
    rules.sort_by(|left, right| left.domain.cmp(&right.domain));
    let mut zones = forward_zones.to_vec();
    zones.sort_by(|left, right| left.domain.cmp(&right.domain));

    let mut output = String::from("# Managed by HomeKhelper. Do not edit.\nserver:\n");
    for record in records {
        // The owner name is an FQDN, but record data is type-specific. Appending a dot to the
        // complete presentation would turn an IPv4 address into `192.0.2.56.`, which Unbound
        // correctly rejects. CNAME targets are DNS names and therefore need their own FQDN dot.
        let value = match record.record_type {
            UnboundRecordType::A => format!("{}. IN A {}", record.name, record.value),
            UnboundRecordType::Aaaa => format!("{}. IN AAAA {}", record.name, record.value),
            UnboundRecordType::Cname => {
                format!("{}. IN CNAME {}.", record.name, record.value)
            }
            UnboundRecordType::Txt => format!(
                "{}. IN TXT \"{}\"",
                record.name,
                record.value.replace('\\', "\\\\").replace('\"', "\\\"")
            ),
        };
        output.push_str(&format!("  local-data: \"{value}\"\n"));
    }
    for rule in rules.into_iter().filter(|rule| !rule.allow) {
        output.push_str(&format!(
            "  local-zone: \"{}.\" always_nxdomain\n",
            rule.domain
        ));
    }
    for zone in zones {
        output.push_str("forward-zone:\n");
        output.push_str(&format!(
            "  name: \"{}.\"\n  forward-first: no\n",
            zone.domain
        ));
        for resolver in zone.resolvers {
            output.push_str(&format!("  forward-addr: {}\n", resolver));
        }
    }
    Ok(output)
}

fn verify_unbound_include(paths: &HelperPaths) -> Result<()> {
    let main = fs::read_to_string(&paths.unbound_main).with_context(|| {
        format!(
            "read administrator-owned Unbound configuration {}",
            paths.unbound_main.display()
        )
    })?;
    let include = paths.unbound_include.to_string_lossy();
    let configured = main.lines().map(str::trim).any(|line| {
        if line.starts_with('#') {
            return false;
        }
        line.strip_prefix("include:")
            .is_some_and(|value| value.trim().trim_matches('\"').trim_matches('\'') == include)
    });
    if !configured {
        bail!(
            "administrator-owned Unbound configuration does not explicitly include the HomeKhelper file"
        )
    }
    Ok(())
}

fn valid_dnsmasq_domain(value: &str) -> bool {
    value.len() <= 253
        && value.contains('.')
        && !value.starts_with('.')
        && !value.ends_with('.')
        && !value.contains("..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

fn validate_dnsmasq_state(records: &[DnsmasqRecord], rules: &[DnsmasqFilterRule]) -> Result<()> {
    if records.len() > 4096 || rules.len() > 65_536 {
        bail!("dnsmasq state exceeds provider limits")
    }
    let mut names = BTreeSet::new();
    for record in records {
        if !valid_dnsmasq_domain(&record.name) || record.value.len() > 1024 {
            bail!("dnsmasq record is invalid")
        }
        match record.record_type {
            DnsmasqRecordType::A => {
                if !matches!(record.value.parse::<IpAddr>(), Ok(IpAddr::V4(_))) {
                    bail!("dnsmasq A record must contain an IPv4 address")
                }
            }
            DnsmasqRecordType::Aaaa => {
                if !matches!(record.value.parse::<IpAddr>(), Ok(IpAddr::V6(_))) {
                    bail!("dnsmasq AAAA record must contain an IPv6 address")
                }
            }
            DnsmasqRecordType::Cname => {
                if !valid_dnsmasq_domain(&record.value) {
                    bail!("dnsmasq CNAME target is invalid")
                }
            }
            DnsmasqRecordType::Txt => {
                if record.value.is_empty()
                    || record.value.contains('\0')
                    || record.value.contains('\n')
                    || record.value.contains('\r')
                {
                    bail!("dnsmasq TXT record is invalid")
                }
            }
        }
        if !names.insert((record.name.as_str(), &record.record_type)) {
            bail!("dnsmasq record name and type must be unique")
        }
    }
    let mut domains = BTreeSet::new();
    for rule in rules {
        if !valid_dnsmasq_domain(&rule.domain) || !domains.insert(rule.domain.as_str()) {
            bail!("dnsmasq filter rule is invalid or duplicated")
        }
    }
    Ok(())
}

fn render_dnsmasq(records: &[DnsmasqRecord], rules: &[DnsmasqFilterRule]) -> Result<String> {
    validate_dnsmasq_state(records, rules)?;
    let mut records = records.to_vec();
    records.sort_by(|left, right| {
        (&left.name, &left.record_type, &left.value).cmp(&(
            &right.name,
            &right.record_type,
            &right.value,
        ))
    });
    let mut rules = rules.to_vec();
    rules.sort_by(|left, right| left.domain.cmp(&right.domain));
    let mut output = String::from("# Managed by HomeKhelper. Do not edit.\n");
    for record in records {
        match record.record_type {
            DnsmasqRecordType::A | DnsmasqRecordType::Aaaa => {
                output.push_str(&format!("address=/{}/{}\n", record.name, record.value));
            }
            DnsmasqRecordType::Cname => {
                output.push_str(&format!("cname={},{}\n", record.name, record.value));
            }
            DnsmasqRecordType::Txt => {
                let value = record.value.replace('\\', "\\\\").replace('"', "\\\"");
                output.push_str(&format!("txt-record={},\"{}\"\n", record.name, value));
            }
        }
    }
    for rule in rules.into_iter().filter(|rule| !rule.allow) {
        // A bare address directive makes dnsmasq answer NXDOMAIN for this exact suffix.
        output.push_str(&format!("address=/{}/\n", rule.domain));
    }
    Ok(output)
}

fn verify_dnsmasq_include(paths: &HelperPaths) -> Result<()> {
    let main = fs::read_to_string(&paths.dnsmasq_main).with_context(|| {
        format!(
            "read administrator-owned dnsmasq configuration {}",
            paths.dnsmasq_main.display()
        )
    })?;
    let include = paths.dnsmasq_include.to_string_lossy();
    let include_parent = paths
        .dnsmasq_include
        .parent()
        .context("dnsmasq include has no parent")?
        .to_string_lossy();
    let configured = main.lines().map(str::trim).any(|line| {
        if line.starts_with('#') {
            return false;
        }
        line.strip_prefix("conf-file=")
            .is_some_and(|value| value.trim() == include)
            || line.strip_prefix("conf-dir=").is_some_and(|value| {
                value
                    .split(',')
                    .next()
                    .is_some_and(|directory| directory.trim() == include_parent)
            })
    });
    if !configured {
        bail!(
            "administrator-owned dnsmasq configuration does not include the HomeKhelper directory"
        )
    }
    Ok(())
}

/// Caddy runs as its own unprivileged service account, so its generated include is explicitly
/// world-readable. It contains only the already validated public hostname, bind address, and
/// loopback port — never credentials, private keys, upstream headers, or arbitrary snippets.
fn write_caddy_include(target: &Path, content: &[u8]) -> Result<()> {
    write_file_atomic(target, content)?;
    set_caddy_include_readable(target)
}

#[cfg(unix)]
fn set_caddy_include_readable(target: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    reject_symlink(target)?;
    fs::set_permissions(target, fs::Permissions::from_mode(0o644))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_caddy_include_readable(_: &Path) -> Result<()> {
    bail!("Caddy include permissions are unsupported on this platform")
}

fn verify_caddy_include(paths: &HelperPaths) -> Result<()> {
    let main = fs::read_to_string(&paths.caddy_main).with_context(|| {
        format!(
            "read administrator-owned Caddy configuration {}",
            paths.caddy_main.display()
        )
    })?;
    let expected = paths.caddy_include.to_string_lossy();
    let included = main.lines().any(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        fields.len() == 2 && fields[0] == "import" && fields[1] == expected
    });
    if !included {
        bail!(
            "Caddy configuration {} must explicitly import {} before HomeKhelper can apply publications",
            paths.caddy_main.display(),
            paths.caddy_include.display()
        )
    }
    Ok(())
}

fn valid_proxy_hostname(value: &str) -> bool {
    value.len() <= 253
        && value.contains('.')
        && value.parse::<IpAddr>().is_err()
        && !value.starts_with('.')
        && !value.ends_with('.')
        && !value.contains("..")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
}

fn validate_caddy_publication(publication: &CaddyPublication) -> Result<()> {
    if !portable_identifier(&publication.id) || !valid_proxy_hostname(&publication.hostname) {
        bail!("Caddy publication identity or hostname is invalid")
    }
    if publication.upstream_port == 0 {
        bail!("Caddy upstream port is invalid")
    }
    if !publication.external_tls {
        let private_or_loopback = match publication.bind_address {
            IpAddr::V4(address) => {
                address.is_private()
                    || address.is_loopback()
                    || (address.octets()[0] == 100 && (64..=127).contains(&address.octets()[1]))
            }
            IpAddr::V6(address) => address.is_unique_local() || address.is_loopback(),
        };
        if !private_or_loopback {
            bail!("VPN-only Caddy publication bind address must be private")
        }
    } else if publication.bind_address.is_loopback() {
        bail!("external Caddy publication cannot bind loopback")
    }
    Ok(())
}

fn validate_wireguard_apply(interfaces: &[WireGuardInterfaceApply]) -> Result<()> {
    if interfaces.is_empty() || interfaces.len() > 32 {
        bail!("WireGuard interface count is invalid")
    }
    let mut names = std::collections::BTreeSet::new();
    for interface in interfaces {
        if !valid_wireguard_name(&interface.name)
            || interface.listen_port == 0
            || !valid_wireguard_key(&interface.private_key)
            || interface.addresses.is_empty()
            || interface.addresses.len() > 16
            || interface
                .addresses
                .iter()
                .any(|address| !ip_or_cidr(address))
            || interface.peers.len() > 512
            || !names.insert(&interface.name)
        {
            bail!("WireGuard interface configuration is invalid")
        }
        let unique_addresses: std::collections::BTreeSet<_> = interface.addresses.iter().collect();
        if unique_addresses.len() != interface.addresses.len() {
            bail!("WireGuard interface addresses must be unique")
        }
        let mut peer_keys = std::collections::BTreeSet::new();
        for peer in &interface.peers {
            if !valid_wireguard_key(&peer.public_key)
                || peer.allowed_ips.is_empty()
                || peer.allowed_ips.len() > 64
                || peer.allowed_ips.iter().any(|cidr| !ip_or_cidr(cidr))
                || !peer_keys.insert(&peer.public_key)
                || peer
                    .endpoint
                    .as_deref()
                    .is_some_and(|endpoint| !valid_wireguard_endpoint(endpoint))
            {
                bail!("WireGuard peer configuration is invalid")
            }
            let unique_allowed_ips: std::collections::BTreeSet<_> =
                peer.allowed_ips.iter().collect();
            if unique_allowed_ips.len() != peer.allowed_ips.len() {
                bail!("WireGuard peer allowed IPs must be unique")
            }
            if peer
                .allowed_ips
                .iter()
                .any(|cidr| matches!(cidr.as_str(), "0.0.0.0/0" | "::/0"))
            {
                bail!("WireGuard default routes require a dedicated future gateway provider")
            }
        }
    }
    Ok(())
}

fn validate_wireguard_remove(names: &[String]) -> Result<()> {
    if names.is_empty() || names.len() > 16 {
        bail!("WireGuard removal requires between one and sixteen interface names")
    }
    let mut unique = std::collections::BTreeSet::new();
    for name in names {
        if !valid_wireguard_name(name) || !unique.insert(name) {
            bail!("invalid or duplicate WireGuard interface name")
        }
    }
    Ok(())
}

fn validate_openvpn_apply(servers: &[OpenVpnServerApply]) -> Result<()> {
    if servers.is_empty() || servers.len() > 16 {
        bail!("OpenVPN apply requires between one and sixteen servers")
    }
    let mut ids = BTreeSet::new();
    let mut bindings = BTreeSet::new();
    for server in servers {
        if !portable_identifier(&server.id)
            || server.port == 0
            || server.network.parse::<ipnet::Ipv4Net>().is_err()
            || server.ca_certificate.is_empty()
            || server.certificate.is_empty()
            || server.private_key.is_empty()
            || server.ca_certificate.len() > 128 * 1024
            || server.certificate.len() > 128 * 1024
            || server.private_key.len() > 128 * 1024
        {
            bail!("OpenVPN server configuration is invalid")
        }
        let network = server.network.parse::<ipnet::Ipv4Net>()?;
        if network.prefix_len() > 30 {
            bail!("OpenVPN server network is too small")
        }
        if !ids.insert(&server.id) || !bindings.insert((server.bind_address, server.port)) {
            bail!("OpenVPN server identifiers and bind addresses must be unique")
        }
    }
    Ok(())
}

fn validate_openvpn_remove(ids: &[String]) -> Result<()> {
    if ids.is_empty() || ids.len() > 16 {
        bail!("OpenVPN removal requires between one and sixteen server identifiers")
    }
    let mut unique = BTreeSet::new();
    for id in ids {
        if !portable_identifier(id) || !unique.insert(id) {
            bail!("OpenVPN server identifier is invalid")
        }
    }
    Ok(())
}

fn validate_openvpn_clients(clients: &[OpenVpnClientApply]) -> Result<()> {
    if clients.is_empty() || clients.len() > 16 {
        bail!("OpenVPN apply requires between one and sixteen clients")
    }
    let mut ids = BTreeSet::new();
    for client in clients {
        let hostname = client.remote_host.as_bytes();
        if !portable_identifier(&client.id)
            || client.remote_port == 0
            || client.remote_host.is_empty()
            || client.remote_host.len() > 253
            || !hostname
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':'))
            || client.ca_certificate.is_empty()
            || client.certificate.is_empty()
            || client.private_key.is_empty()
            || client.ca_certificate.len() > 128 * 1024
            || client.certificate.len() > 128 * 1024
            || client.private_key.len() > 128 * 1024
            || !ids.insert(&client.id)
        {
            bail!("OpenVPN client configuration is invalid")
        }
    }
    Ok(())
}

fn valid_wireguard_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 15
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_wireguard_key(value: &str) -> bool {
    value.len() == 44
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
}

fn valid_wireguard_endpoint(value: &str) -> bool {
    let Some((host, port)) = value.rsplit_once(':') else {
        return false;
    };
    !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':' | b'[' | b']')
        })
        && port.parse::<u16>().is_ok_and(|port| port != 0)
}

fn render_caddy(publications: &[CaddyPublication]) -> String {
    let mut output = String::from("# Managed by HomeKhelper. Do not edit.\n");
    for publication in publications {
        output.push_str(&format!(
            "\n# publication: {}\nhttps://{} {{\n",
            publication.id, publication.hostname
        ));
        output.push_str(&format!("\tbind {}\n", publication.bind_address));
        if !publication.external_tls {
            // VPN routes use Caddy's local CA. They never request a public certificate merely
            // because a Tailnet hostname appears in the desired state.
            output.push_str("\ttls internal\n");
        }
        output.push_str(&format!(
            "\treverse_proxy 127.0.0.1:{}\n}}\n",
            publication.upstream_port
        ));
    }
    output
}

fn verify_traefik_static(publications: &[CaddyPublication], paths: &HelperPaths) -> Result<()> {
    let static_config = fs::read_to_string(&paths.traefik_main).with_context(|| {
        format!(
            "read administrator-owned Traefik configuration {}",
            paths.traefik_main.display()
        )
    })?;
    let dynamic = paths
        .traefik_dynamic
        .to_str()
        .context("Traefik dynamic configuration path")?;
    if !static_config.contains(dynamic) {
        bail!(
            "Traefik configuration {} must explicitly reference {} before HomeKhelper can apply routes",
            paths.traefik_main.display(),
            paths.traefik_dynamic.display()
        )
    }
    for publication in publications {
        let address = publication.bind_address.to_string();
        if !static_config.contains(&address) {
            bail!(
                "Traefik static configuration must explicitly bind {} before HomeKhelper can publish {}",
                address,
                publication.id
            )
        }
    }
    Ok(())
}

fn render_traefik(publications: &[CaddyPublication]) -> String {
    let mut output = String::from("# Managed by HomeKhelper. Do not edit.\nhttp:\n  routers:\n");
    for publication in publications {
        output.push_str(&format!(
            "    hkh-{}:\n      rule: \"Host(`{}`)\"\n      entryPoints: [\"websecure\"]\n      service: \"hkh-{}\"\n      tls: {{}}\n",
            publication.id, publication.hostname, publication.id
        ));
    }
    output.push_str("  services:\n");
    for publication in publications {
        output.push_str(&format!(
            "    hkh-{}:\n      loadBalancer:\n        servers:\n          - url: \"http://127.0.0.1:{}\"\n",
            publication.id, publication.upstream_port
        ));
    }
    output
}

fn verify_samba_include(paths: &HelperPaths) -> Result<()> {
    let main = fs::read_to_string(&paths.samba_main).with_context(|| {
        format!(
            "read administrator-owned Samba configuration {}",
            paths.samba_main.display()
        )
    })?;
    let included = main.lines().any(|line| {
        let Some((key, value)) = line.split_once('=') else {
            return false;
        };
        key.trim().eq_ignore_ascii_case("include") && Path::new(value.trim()) == paths.samba_include
    });
    if !included {
        bail!(
            "Samba configuration {} must explicitly include {} before HomeKhelper can apply shares",
            paths.samba_main.display(),
            paths.samba_include.display()
        )
    }
    Ok(())
}

fn restore_live_provider_state(
    actions: &dyn SystemActions,
    paths: &HelperPaths,
    samba_changed: bool,
    nfs_changed: bool,
    webdav_managed: bool,
) -> Result<()> {
    if samba_changed {
        actions.reload_samba()?;
    }
    if nfs_changed {
        actions.reload_nfs()?;
    }
    if webdav_managed {
        // The sidecar implementation must treat a missing/empty config as a stop request. This
        // makes deleting the final WebDAV share fail closed instead of leaving it serving stale
        // authorization settings.
        actions.manage_webdav(&paths.webdav_config)?;
    }
    Ok(())
}

fn normalize_share(share: &ShareDefinition, paths: &HelperPaths) -> Result<ShareDefinition> {
    const MAX_ALLOWED_CLIENTS: usize = 64;
    const MAX_SMB_USERS: usize = 64;
    if !portable_identifier(&share.id) {
        bail!("share id must be a portable identifier")
    }
    if share.name.trim().is_empty()
        || share.name.len() > 80
        || share.name.contains(['\n', '\r', '[', ']', '"'])
    {
        bail!("share name contains unsafe characters")
    }
    if !share.path.is_absolute()
        || share
            .path
            .components()
            .any(|component| matches!(component, Component::ParentDir | Component::Prefix(_)))
    {
        bail!("share path must be an absolute normalized managed path")
    }
    if share.allowed_clients.len() > MAX_ALLOWED_CLIENTS {
        bail!("share has too many allowed clients")
    }
    if share.allowed_users.len() > MAX_SMB_USERS
        || (!matches!(share.provider, ShareProvider::Smb) && !share.allowed_users.is_empty())
    {
        bail!("share has invalid Samba account restrictions")
    }
    let mut users = BTreeSet::new();
    for user in &share.allowed_users {
        if !samba_username(user) || !users.insert(user) {
            bail!("share has an invalid or duplicate Samba username")
        }
    }
    for client in &share.allowed_clients {
        validate_client(&share.provider, client)?;
    }
    if matches!(share.provider, ShareProvider::Nfs) && share.allowed_clients.is_empty() {
        bail!("NFS shares require at least one explicit client")
    }
    let root =
        fs::canonicalize(&paths.managed_share_root).context("canonicalize managed share root")?;
    let path = fs::canonicalize(&share.path).context("canonicalize share path")?;
    if !path.starts_with(&root) || !path.is_dir() {
        bail!("share path must be a directory inside the managed share root")
    }
    let mut normalized = share.clone();
    normalized.path = path;
    Ok(normalized)
}

fn portable_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn samba_username(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn validate_client(provider: &ShareProvider, value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 253
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b':' | b'/' | b'-'))
    {
        bail!("share client is not a safe hostname or CIDR")
    }
    if matches!(provider, ShareProvider::Nfs) && matches!(value, "*" | "0.0.0.0/0" | "::/0") {
        bail!("broad NFS exports are refused by default")
    }
    if matches!(provider, ShareProvider::Webdav) && !ip_or_cidr(value) {
        bail!("WebDAV clients must be IP addresses or CIDRs")
    }
    Ok(())
}

fn ip_or_cidr(value: &str) -> bool {
    let (address, prefix) = value
        .split_once('/')
        .map_or((value, None), |(address, prefix)| (address, Some(prefix)));
    let Ok(address) = address.parse::<IpAddr>() else {
        return false;
    };
    match prefix {
        None => true,
        Some(prefix) => prefix
            .parse::<u8>()
            .is_ok_and(|prefix| prefix <= if address.is_ipv4() { 32 } else { 128 }),
    }
}

fn render_samba(shares: &[&ShareDefinition]) -> String {
    shares
        .iter()
        .map(|share| {
            let allowed_clients = if share.allowed_clients.is_empty() {
                String::new()
            } else {
                format!("  hosts allow = {}\n", share.allowed_clients.join(" "))
            };
            let allowed_users = if share.allowed_users.is_empty() {
                String::new()
            } else {
                format!("  valid users = {}\n", share.allowed_users.join(" "))
            };
            format!(
                "[{}]\n  path = {}\n  read only = {}\n  browseable = yes\n{allowed_clients}{allowed_users}",
                share.name,
                share.path.display(),
                if share.read_only { "yes" } else { "no" }
            )
        })
        .collect()
}

fn render_nfs(shares: &[&ShareDefinition]) -> String {
    shares
        .iter()
        .map(|share| {
            let options = if share.read_only {
                "ro,sync"
            } else {
                "rw,sync"
            };
            let clients = share
                .allowed_clients
                .iter()
                .map(|client| format!(" {client}({options})"))
                .collect::<String>();
            format!("{}{}\n", share.path.display(), clients)
        })
        .collect()
}

fn temporary_path(target: &Path) -> Result<PathBuf> {
    let parent = target
        .parent()
        .context("configuration path has no parent")?;
    Ok(parent.join(format!(
        ".{}.{}.validate",
        target
            .file_name()
            .context("configuration filename")?
            .to_string_lossy(),
        Uuid::new_v4(),
    )))
}

fn write_file_atomic(target: &Path, content: &[u8]) -> Result<()> {
    reject_symlink(target)?;
    let parent = target
        .parent()
        .context("configuration path has no parent")?;
    fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(
        ".{}.{}.tmp",
        target
            .file_name()
            .context("configuration filename")?
            .to_string_lossy(),
        Uuid::new_v4(),
    ));
    let result = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(content)?;
        file.sync_all()?;
        fs::rename(&temporary, target)?;
        sync_directory(parent)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn file_needs_update(file: &RenderedFile) -> Result<bool> {
    reject_symlink(&file.target)?;
    match fs::read(&file.target) {
        Ok(current) => Ok(current != file.content.as_bytes()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error.into()),
    }
}

fn reject_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!("privileged configuration target must not be a symbolic link")
        }
        Ok(metadata) if !metadata.is_file() => {
            bail!("privileged configuration target must be a regular file")
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        fs::File::open(path)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn backup_file(target: &Path, backup_directory: &Path) -> Result<Option<PathBuf>> {
    reject_symlink(target)?;
    if !target.exists() {
        return Ok(None);
    }
    fs::create_dir_all(backup_directory)?;
    let backup = backup_directory.join(format!(
        "{}.bak",
        target
            .file_name()
            .context("configuration filename")?
            .to_string_lossy()
    ));
    fs::copy(target, &backup)?;
    Ok(Some(backup))
}

fn restore_backups(backups: &[(PathBuf, Option<PathBuf>)]) -> Result<()> {
    for (target, backup) in backups {
        match backup {
            Some(backup) => {
                let content = fs::read(backup)?;
                write_file_atomic(target, &content)?;
            }
            None => match fs::symlink_metadata(target) {
                Ok(metadata) if metadata.file_type().is_symlink() => {
                    bail!("privileged configuration target must not be a symbolic link")
                }
                Ok(_) => fs::remove_file(target)?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            },
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::Cell,
        time::{SystemTime, UNIX_EPOCH},
    };

    fn paths(label: &str) -> HelperPaths {
        let root = std::env::temp_dir().join(format!(
            "homekhelper-privileged-{label}-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&root).unwrap();
        let samba_include = root.join("samba.conf");
        let samba_main = root.join("smb.conf");
        let caddy_include = root.join("homekhelper.caddy");
        let caddy_main = root.join("Caddyfile");
        let traefik_dynamic = root.join("homekhelper.yml");
        let traefik_main = root.join("traefik.yml");
        let dnsmasq_include = root.join("dnsmasq.d/homekhelper.conf");
        let dnsmasq_main = root.join("dnsmasq.conf");
        let unbound_include = root.join("unbound/homekhelper.conf");
        let unbound_main = root.join("unbound.conf");
        fs::write(
            &samba_main,
            format!("[global]\ninclude = {}\n", samba_include.display()),
        )
        .unwrap();
        fs::write(&caddy_main, format!("import {}\n", caddy_include.display())).unwrap();
        fs::write(&traefik_main, format!("providers:\n  file:\n    filename: {}\nentryPoints:\n  websecure:\n    address: 100.64.0.2:443\n", traefik_dynamic.display())).unwrap();
        fs::write(
            &dnsmasq_main,
            format!(
                "conf-dir={},*.conf\n",
                dnsmasq_include.parent().unwrap().display()
            ),
        )
        .unwrap();
        fs::write(
            &unbound_main,
            format!("include: \"{}\"\n", unbound_include.display()),
        )
        .unwrap();
        HelperPaths {
            // The fixtures only render/apply temporary configuration files; `/tmp` is an
            // existing managed-root stand-in and no share service is started by these tests.
            managed_share_root: PathBuf::from("/tmp"),
            samba_include,
            samba_main,
            nfs_exports: root.join("exports"),
            webdav_config: root.join("webdav.json"),
            caddy_include,
            caddy_main,
            traefik_dynamic,
            traefik_main,
            dnsmasq_include,
            dnsmasq_main,
            unbound_include,
            unbound_main,
            openvpn_runtime_directory: root.join("openvpn"),
            backup_directory: root.join("backups"),
        }
    }

    fn share(provider: ShareProvider) -> ShareDefinition {
        ShareDefinition {
            id: "family-media".into(),
            name: "Family Media".into(),
            path: PathBuf::from("/tmp"),
            provider,
            read_only: false,
            allowed_clients: vec!["192.168.1.0/24".into()],
            allowed_users: vec![],
        }
    }

    #[test]
    fn samba_renderer_limits_access_to_validated_existing_accounts() {
        let mut smb = share(ShareProvider::Smb);
        smb.allowed_users = vec!["family".into()];
        let rendered = render_samba(&[&smb]);
        assert!(rendered.contains("valid users = family"));

        smb.allowed_users = vec!["family\ninclude = /etc/shadow".into()];
        let paths = paths("unsafe-samba-account");
        fs::create_dir_all(&paths.managed_share_root).unwrap();
        assert!(normalize_share(&smb, &paths).is_err());
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    fn caddy_publication(external_tls: bool) -> CaddyPublication {
        CaddyPublication {
            id: "jellyfin".into(),
            hostname: "jellyfin.example.test".into(),
            bind_address: if external_tls {
                "192.168.1.10".parse().unwrap()
            } else {
                "100.64.0.2".parse().unwrap()
            },
            upstream_port: 8096,
            external_tls,
        }
    }

    fn dnsmasq_records() -> Vec<DnsmasqRecord> {
        vec![
            DnsmasqRecord {
                name: "home.example.test".into(),
                record_type: DnsmasqRecordType::A,
                value: "192.168.1.10".into(),
            },
            DnsmasqRecord {
                name: "note.example.test".into(),
                record_type: DnsmasqRecordType::Txt,
                value: "a \"quoted\" value".into(),
            },
        ]
    }

    #[test]
    fn dnsmasq_rendering_is_typed_and_deterministic() {
        let rendered = render_dnsmasq(
            &dnsmasq_records(),
            &[DnsmasqFilterRule {
                domain: "ads.example.test".into(),
                allow: false,
            }],
        )
        .unwrap();
        assert!(rendered.contains("address=/home.example.test/192.168.1.10"));
        assert!(rendered.contains("txt-record=note.example.test,\"a \\\"quoted\\\" value\""));
        assert!(rendered.contains("address=/ads.example.test/"));
        assert!(
            render_dnsmasq(
                &dnsmasq_records(),
                &[DnsmasqFilterRule {
                    domain: "ads.example.test".into(),
                    allow: true
                }]
            )
            .unwrap()
            .lines()
            .all(|line| line != "address=/ads.example.test/")
        );
    }

    #[test]
    fn unbound_rendering_uses_fqdn_owner_without_corrupting_ip_data() {
        let rendered = render_unbound(
            &[
                UnboundRecord {
                    name: "home.example.test".into(),
                    record_type: UnboundRecordType::A,
                    value: "192.0.2.56".into(),
                },
                UnboundRecord {
                    name: "alias.example.test".into(),
                    record_type: UnboundRecordType::Cname,
                    value: "home.example.test".into(),
                },
            ],
            &[],
            &[],
        )
        .unwrap();

        assert!(rendered.contains("local-data: \"home.example.test. IN A 192.0.2.56\""));
        assert!(
            rendered.contains("local-data: \"alias.example.test. IN CNAME home.example.test.\"")
        );
        assert!(!rendered.contains("192.0.2.56."));
    }

    #[test]
    fn dnsmasq_apply_rolls_back_after_reload_failure() {
        let paths = paths("dnsmasq-rollback");
        fs::create_dir_all(paths.dnsmasq_include.parent().unwrap()).unwrap();
        fs::write(
            &paths.dnsmasq_include,
            "address=/old.example.test/127.0.0.1\n",
        )
        .unwrap();
        struct FailingDnsmasq(TestActions);
        impl SystemActions for FailingDnsmasq {
            fn validate_samba(&self, path: &Path) -> Result<()> {
                self.0.validate_samba(path)
            }
            fn reload_samba(&self) -> Result<()> {
                self.0.reload_samba()
            }
            fn reload_nfs(&self) -> Result<()> {
                self.0.reload_nfs()
            }
            fn manage_webdav(&self, path: &Path) -> Result<()> {
                self.0.manage_webdav(path)
            }
            fn validate_caddy(&self, path: &Path) -> Result<()> {
                self.0.validate_caddy(path)
            }
            fn reload_caddy(&self) -> Result<()> {
                self.0.reload_caddy()
            }
            fn validate_dnsmasq(&self, path: &Path) -> Result<()> {
                self.0.validate_dnsmasq(path)
            }
            fn reload_dnsmasq(&self) -> Result<()> {
                self.0.dnsmasq_reloads.set(self.0.dnsmasq_reloads.get() + 1);
                if self.0.dnsmasq_reloads.get() == 1 {
                    bail!("intentional dnsmasq reload failure")
                }
                Ok(())
            }
            fn validate_unbound(&self, path: &Path) -> Result<()> {
                self.0.validate_unbound(path)
            }
            fn reload_unbound(&self) -> Result<()> {
                self.0.reload_unbound()
            }
            fn apply_wireguard(&self, v: &[WireGuardInterfaceApply]) -> Result<()> {
                self.0.apply_wireguard(v)
            }
            fn remove_wireguard(&self, v: &[String]) -> Result<()> {
                self.0.remove_wireguard(v)
            }
            fn apply_openvpn(&self, v: &[OpenVpnServerApply], p: &Path) -> Result<()> {
                self.0.apply_openvpn(v, p)
            }
            fn remove_openvpn(&self, v: &[String], p: &Path) -> Result<()> {
                self.0.remove_openvpn(v, p)
            }
            fn apply_openvpn_clients(&self, v: &[OpenVpnClientApply], p: &Path) -> Result<()> {
                self.0.apply_openvpn_clients(v, p)
            }
            fn remove_openvpn_clients(&self, v: &[String], p: &Path) -> Result<()> {
                self.0.remove_openvpn_clients(v, p)
            }
            fn manage_container(&self, v: ContainerCommand<'_>) -> Result<String> {
                self.0.manage_container(v)
            }
            fn list_host_directory(&self, p: &Path) -> Result<Vec<HostFilesystemEntry>> {
                self.0.list_host_directory(p)
            }
            fn write_host_text_file(&self, p: &Path, c: &str) -> Result<usize> {
                self.0.write_host_text_file(p, c)
            }
            fn format_storage(&self, c: &StorageFormatCommand) -> Result<()> {
                self.0.format_storage(c)
            }
        }
        let actions = FailingDnsmasq(TestActions::stable());
        assert!(apply_dnsmasq(&dnsmasq_records(), &[], &paths, &actions).is_err());
        assert_eq!(
            fs::read_to_string(&paths.dnsmasq_include).unwrap(),
            "address=/old.example.test/127.0.0.1\n"
        );
        assert_eq!(actions.0.dnsmasq_reloads.get(), 2);
        fs::remove_dir_all(paths.dnsmasq_main.parent().unwrap()).unwrap();
    }

    fn wireguard_interface() -> WireGuardInterfaceApply {
        WireGuardInterfaceApply {
            name: "wg-home".into(),
            addresses: vec!["10.7.0.1/24".into()],
            listen_port: 51820,
            private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            peers: vec![WireGuardPeerApply {
                public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".into(),
                allowed_ips: vec!["10.7.0.2/32".into()],
                endpoint: Some("peer.example.test:51820".into()),
            }],
        }
    }

    struct TestActions {
        samba_reloads: Cell<u8>,
        nfs_reloads: Cell<u8>,
        webdav_updates: Cell<u8>,
        caddy_reloads: Cell<u8>,
        dnsmasq_reloads: Cell<u8>,
        fail_first_nfs_reload: Cell<bool>,
        fail_first_caddy_reload: Cell<bool>,
        power_requests: Cell<u8>,
        generation_jobs: Cell<u8>,
    }

    impl TestActions {
        fn stable() -> Self {
            Self {
                samba_reloads: Cell::new(0),
                nfs_reloads: Cell::new(0),
                webdav_updates: Cell::new(0),
                caddy_reloads: Cell::new(0),
                dnsmasq_reloads: Cell::new(0),
                fail_first_nfs_reload: Cell::new(false),
                fail_first_caddy_reload: Cell::new(false),
                power_requests: Cell::new(0),
                generation_jobs: Cell::new(0),
            }
        }
    }

    impl SystemActions for TestActions {
        fn validate_samba(&self, _: &Path) -> Result<()> {
            Ok(())
        }

        fn reload_samba(&self) -> Result<()> {
            self.samba_reloads.set(self.samba_reloads.get() + 1);
            Ok(())
        }

        fn reload_nfs(&self) -> Result<()> {
            self.nfs_reloads.set(self.nfs_reloads.get() + 1);
            if self.fail_first_nfs_reload.replace(false) {
                bail!("intentional NFS reload failure")
            }
            Ok(())
        }

        fn manage_webdav(&self, _: &Path) -> Result<()> {
            self.webdav_updates.set(self.webdav_updates.get() + 1);
            Ok(())
        }

        fn validate_caddy(&self, _: &Path) -> Result<()> {
            Ok(())
        }

        fn reload_caddy(&self) -> Result<()> {
            self.caddy_reloads.set(self.caddy_reloads.get() + 1);
            if self.fail_first_caddy_reload.replace(false) {
                bail!("intentional Caddy reload failure")
            }
            Ok(())
        }

        fn validate_traefik(&self, _: &Path) -> Result<()> {
            Ok(())
        }

        fn reload_traefik(&self) -> Result<()> {
            Ok(())
        }

        fn validate_dnsmasq(&self, _: &Path) -> Result<()> {
            Ok(())
        }

        fn reload_dnsmasq(&self) -> Result<()> {
            self.dnsmasq_reloads.set(self.dnsmasq_reloads.get() + 1);
            Ok(())
        }

        fn validate_unbound(&self, _: &Path) -> Result<()> {
            Ok(())
        }

        fn reload_unbound(&self) -> Result<()> {
            Ok(())
        }

        fn apply_wireguard(&self, _: &[WireGuardInterfaceApply]) -> Result<()> {
            Ok(())
        }

        fn remove_wireguard(&self, _: &[String]) -> Result<()> {
            Ok(())
        }

        fn apply_openvpn(&self, _: &[OpenVpnServerApply], _: &Path) -> Result<()> {
            Ok(())
        }

        fn remove_openvpn(&self, _: &[String], _: &Path) -> Result<()> {
            Ok(())
        }

        fn apply_openvpn_clients(&self, _: &[OpenVpnClientApply], _: &Path) -> Result<()> {
            Ok(())
        }

        fn remove_openvpn_clients(&self, _: &[String], _: &Path) -> Result<()> {
            Ok(())
        }

        fn manage_container(&self, _: ContainerCommand<'_>) -> Result<String> {
            bail!("container runtime is unavailable")
        }

        fn list_host_directory(&self, _: &Path) -> Result<Vec<HostFilesystemEntry>> {
            Ok(Vec::new())
        }

        fn write_host_text_file(&self, _: &Path, content: &str) -> Result<usize> {
            Ok(content.len())
        }

        fn format_storage(&self, _: &StorageFormatCommand) -> Result<()> {
            Ok(())
        }

        fn power(&self, _: &PowerAction) -> Result<()> {
            self.power_requests.set(self.power_requests.get() + 1);
            Ok(())
        }

        fn run_generation_job(&self, _: Uuid) -> Result<()> {
            self.generation_jobs.set(self.generation_jobs.get() + 1);
            Ok(())
        }
    }

    #[test]
    fn wireguard_apply_protocol_validates_and_redacts_private_keys() {
        let interface = wireguard_interface();
        validate_wireguard_apply(std::slice::from_ref(&interface)).unwrap();
        let debug = format!("{interface:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));

        let mut invalid = interface;
        invalid.addresses = vec!["10.7.0.1/99".into()];
        assert!(validate_wireguard_apply(&[invalid]).is_err());
        let mut invalid = wireguard_interface();
        invalid.peers[0].allowed_ips = vec!["0.0.0.0/0".into()];
        assert!(validate_wireguard_apply(&[invalid]).is_err());
    }

    #[test]
    fn power_request_requires_exact_confirmation_before_system_action() {
        let actions = TestActions::stable();
        let rejected = handle_request(
            &PrivilegedRequest::Power {
                action: PowerAction::Poweroff,
                confirmation: "power off this host".into(),
            },
            &HelperPaths::default(),
            &actions,
        );
        assert!(matches!(rejected, PrivilegedResponse::Rejected { .. }));
        assert_eq!(actions.power_requests.get(), 0);

        let accepted = handle_request(
            &PrivilegedRequest::Power {
                action: PowerAction::Poweroff,
                confirmation: "POWER OFF THIS HOST".into(),
            },
            &HelperPaths::default(),
            &actions,
        );
        assert_eq!(
            accepted,
            PrivilegedResponse::PowerScheduled {
                action: PowerAction::Poweroff
            }
        );
        assert_eq!(actions.power_requests.get(), 1);
    }

    #[test]
    fn generation_job_request_carries_only_an_opaque_identifier() {
        let actions = TestActions::stable();
        let job_id = Uuid::new_v4();
        let response = handle_request(
            &PrivilegedRequest::RunGenerationJob { job_id },
            &HelperPaths::default(),
            &actions,
        );
        assert_eq!(
            response,
            PrivilegedResponse::GenerationJobStarted { job_id }
        );
        assert_eq!(actions.generation_jobs.get(), 1);
    }

    #[test]
    fn samba_account_protocol_redacts_and_rejects_unsafe_password_transport() {
        let account = SambaAccountApply {
            username: "family".into(),
            password: "correct horse battery staple".into(),
        };
        validate_samba_accounts(std::slice::from_ref(&account)).unwrap();
        let debug = format!("{account:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("correct horse battery staple"));

        let mut invalid = account;
        invalid.username = "family\ninclude".into();
        assert!(validate_samba_accounts(&[invalid]).is_err());
        let invalid = SambaAccountApply {
            username: "family".into(),
            password: "line\nbreak".into(),
        };
        assert!(validate_samba_accounts(&[invalid]).is_err());
    }

    #[test]
    fn wireguard_removal_protocol_rejects_empty_duplicate_and_invalid_names() {
        validate_wireguard_remove(&["wg-home".into()]).unwrap();
        assert!(validate_wireguard_remove(&[]).is_err());
        assert!(validate_wireguard_remove(&["wg-home".into(), "wg-home".into()]).is_err());
        assert!(validate_wireguard_remove(&["../../eth0".into()]).is_err());
    }

    fn openvpn_server() -> OpenVpnServerApply {
        OpenVpnServerApply {
            id: "home".into(),
            bind_address: "127.0.0.1".parse().unwrap(),
            port: 1194,
            network: "10.8.0.0/24".into(),
            ca_certificate: "CA PRIVATE TEST MATERIAL".into(),
            certificate: "CERTIFICATE PRIVATE TEST MATERIAL".into(),
            private_key: "PRIVATE KEY TEST MATERIAL".into(),
        }
    }

    #[test]
    fn openvpn_protocol_validates_and_redacts_credentials() {
        let server = openvpn_server();
        validate_openvpn_apply(std::slice::from_ref(&server)).unwrap();
        let debug = format!("{server:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("PRIVATE KEY TEST MATERIAL"));
        let mut invalid = server;
        invalid.network = "10.8.0.0/31".into();
        assert!(validate_openvpn_apply(&[invalid]).is_err());
        assert!(validate_openvpn_remove(&["home".into()]).is_ok());
        assert!(validate_openvpn_remove(&["home".into(), "home".into()]).is_err());
    }

    #[test]
    fn openvpn_client_protocol_rejects_unsafe_remote_and_redacts_credentials() {
        let client = OpenVpnClientApply {
            id: "laptop".into(),
            remote_host: "vpn.example.test".into(),
            remote_port: 1194,
            ca_certificate: "CA".into(),
            certificate: "CERT".into(),
            private_key: "PRIVATE".into(),
        };
        validate_openvpn_clients(std::slice::from_ref(&client)).unwrap();
        assert!(!format!("{client:?}").contains("PRIVATE"));
        let mut invalid = client;
        invalid.remote_host = "host;inject".into();
        assert!(validate_openvpn_clients(&[invalid]).is_err());
    }

    #[test]
    fn caddy_apply_requires_explicit_import_and_renders_internal_vpn_tls() {
        let paths = paths("caddy-apply");
        let actions = TestActions::stable();
        apply_caddy(&[caddy_publication(false)], &paths, &actions).unwrap();
        let rendered = fs::read_to_string(&paths.caddy_include).unwrap();
        assert!(rendered.contains("https://jellyfin.example.test"));
        assert!(rendered.contains("bind 100.64.0.2"));
        assert!(rendered.contains("tls internal"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&paths.caddy_include)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o644
            );
        }
        fs::write(&paths.caddy_main, "# no import\n").unwrap();
        assert!(apply_caddy(&[caddy_publication(true)], &paths, &actions).is_err());
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[test]
    fn traefik_apply_requires_explicit_static_dynamic_file_and_bind() {
        let paths = paths("traefik-apply");
        let publication = caddy_publication(false);
        apply_traefik(
            std::slice::from_ref(&publication),
            &paths,
            &TestActions::stable(),
        )
        .unwrap();
        let rendered = fs::read_to_string(&paths.traefik_dynamic).unwrap();
        assert!(rendered.contains("Host(`jellyfin.example.test`)"));
        assert!(rendered.contains("http://127.0.0.1:8096"));
        fs::write(&paths.traefik_main, "providers: {}\n").unwrap();
        assert!(apply_traefik(&[publication], &paths, &TestActions::stable()).is_err());
        fs::remove_dir_all(paths.traefik_main.parent().unwrap()).unwrap();
    }

    #[test]
    fn caddy_reload_failure_restores_the_previous_include_and_live_state() {
        let paths = paths("caddy-rollback");
        fs::write(&paths.caddy_include, "# prior include\n").unwrap();
        let actions = TestActions::stable();
        actions.fail_first_caddy_reload.set(true);
        assert!(apply_caddy(&[caddy_publication(false)], &paths, &actions).is_err());
        assert_eq!(
            fs::read_to_string(&paths.caddy_include).unwrap(),
            "# prior include\n"
        );
        assert_eq!(actions.caddy_reloads.get(), 2);
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn caddy_apply_repairs_permissions_when_the_include_is_already_current() {
        use std::os::unix::fs::PermissionsExt;

        let paths = paths("caddy-permissions");
        let actions = TestActions::stable();
        apply_caddy(&[caddy_publication(false)], &paths, &actions).unwrap();
        fs::set_permissions(&paths.caddy_include, fs::Permissions::from_mode(0o600)).unwrap();

        apply_caddy(&[caddy_publication(false)], &paths, &actions).unwrap();

        assert_eq!(
            fs::metadata(&paths.caddy_include)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o644
        );
        assert_eq!(actions.caddy_reloads.get(), 1);
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[test]
    fn container_runtime_is_explicit_and_legacy_requests_default_to_docker() {
        let legacy: PrivilegedRequest =
            serde_json::from_str(r#"{"container":{"action":"list"}}"#).unwrap();
        assert!(matches!(
            legacy,
            PrivilegedRequest::Container {
                runtime: ContainerRuntime::Docker,
                action: ContainerAction::List,
                id: None,
                image: None,
                devices: _,
                ports: _,
                volumes: _,
                network: _,
                confirmation: _,
            }
        ));
        let podman = PrivilegedRequest::Container {
            runtime: ContainerRuntime::Podman,
            action: ContainerAction::List,
            id: None,
            image: None,
            devices: Vec::new(),
            ports: Vec::new(),
            volumes: Vec::new(),
            network: None,
            confirmation: None,
        };
        assert!(
            serde_json::to_string(&podman)
                .unwrap()
                .contains(r#""runtime":"podman""#)
        );
    }

    #[test]
    fn formatting_requires_a_direct_device_and_matching_erase_confirmation() {
        let command = StorageFormatCommand {
            device: PathBuf::from("/dev/vdb"),
            filesystem: StorageFilesystemFormat::Btrfs,
            label: Some("HomeKhelper data".into()),
            confirmation: "ERASE /dev/vdb".into(),
        };
        assert!(validate_storage_format(&command).is_ok());
        let mut unsafe_path = command.clone();
        unsafe_path.device = PathBuf::from("/dev/disk/by-id/unsafe");
        assert!(validate_storage_format(&unsafe_path).is_err());
        let mut bad_confirmation = command.clone();
        bad_confirmation.confirmation = "ERASE /dev/vda".into();
        assert!(validate_storage_format(&bad_confirmation).is_err());
        let mut unsafe_label = command;
        unsafe_label.label = Some("label\nargument".into());
        assert!(validate_storage_format(&unsafe_label).is_err());
    }

    #[test]
    fn formatting_request_is_dispatched_only_after_validation() {
        let command = StorageFormatCommand {
            device: PathBuf::from("/dev/vdb"),
            filesystem: StorageFilesystemFormat::Ext4,
            label: None,
            confirmation: "ERASE /dev/vdb".into(),
        };
        assert_eq!(
            handle_request(
                &PrivilegedRequest::FormatStorage { command },
                &paths("format-storage"),
                &TestActions::stable(),
            ),
            PrivilegedResponse::StorageFormatted {
                device: PathBuf::from("/dev/vdb"),
                filesystem: StorageFilesystemFormat::Ext4,
            }
        );
    }

    #[test]
    fn host_filesystem_request_rejects_traversal_and_kernel_virtual_paths() {
        let actions = TestActions::stable();
        let paths = paths("host-filesystem-validation");
        for path in [
            PathBuf::from("relative"),
            PathBuf::from("/srv/../etc"),
            PathBuf::from("/proc"),
        ] {
            assert!(matches!(
                handle_request(
                    &PrivilegedRequest::HostFilesystemList { path: path.clone() },
                    &paths,
                    &actions,
                ),
                PrivilegedResponse::Rejected { .. }
            ));
            assert!(matches!(
                handle_request(
                    &PrivilegedRequest::HostFilesystemWriteText {
                        path,
                        content: "test".into(),
                    },
                    &paths,
                    &actions,
                ),
                PrivilegedResponse::Rejected { .. }
            ));
        }
    }

    #[test]
    fn host_filesystem_text_write_is_bounded_and_returns_written_bytes() {
        let actions = TestActions::stable();
        let paths = paths("host-filesystem-write");
        assert_eq!(
            handle_request(
                &PrivilegedRequest::HostFilesystemWriteText {
                    path: PathBuf::from("/tmp/example.txt"),
                    content: "hello".into(),
                },
                &paths,
                &actions,
            ),
            PrivilegedResponse::HostFilesystemWritten { bytes: 5 }
        );
        assert!(matches!(
            handle_request(
                &PrivilegedRequest::HostFilesystemWriteText {
                    path: PathBuf::from("/tmp/example.txt"),
                    content: "a".repeat(MAX_HOST_TEXT_WRITE_BYTES + 1),
                },
                &paths,
                &actions,
            ),
            PrivilegedResponse::Rejected { .. }
        ));
    }

    #[test]
    fn container_creation_requires_an_immutable_existing_image_reference() {
        let image = format!("registry.example/app@sha256:{}", "a".repeat(64));
        assert!(
            validate_container_request(
                &ContainerAction::Create,
                Some("app"),
                Some(&image),
                &[],
                &[],
                &[],
                None
            )
            .is_ok()
        );
        assert!(
            validate_container_request(
                &ContainerAction::Create,
                Some("app"),
                Some("registry.example/app:latest"),
                &[],
                &[],
                &[],
                None,
            )
            .is_err()
        );
        assert!(
            validate_container_request(
                &ContainerAction::Create,
                Some("app"),
                None,
                &[],
                &[],
                &[],
                None,
            )
            .is_err()
        );
        assert!(
            validate_container_request(
                &ContainerAction::Start,
                Some("app"),
                Some(&image),
                &[],
                &[],
                &[],
                None
            )
            .is_err()
        );
    }

    #[test]
    fn managed_volume_purge_requires_an_exact_repeated_confirmation() {
        assert!(
            validate_container_request_with_confirmation(
                &ContainerAction::PurgeManagedVolumes,
                Some("jellyfin"),
                None,
                &[],
                &[],
                &[],
                None,
                Some("PURGE MANAGED VOLUMES jellyfin"),
            )
            .is_ok()
        );
        for confirmation in [None, Some("PURGE MANAGED VOLUMES other"), Some("purge")] {
            assert!(
                validate_container_request_with_confirmation(
                    &ContainerAction::PurgeManagedVolumes,
                    Some("jellyfin"),
                    None,
                    &[],
                    &[],
                    &[],
                    None,
                    confirmation,
                )
                .is_err()
            );
        }
        assert!(
            validate_container_request_with_confirmation(
                &ContainerAction::PurgeManagedVolumes,
                Some("jellyfin"),
                None,
                &[],
                &[],
                &[],
                Some("not-allowed"),
                Some("PURGE MANAGED VOLUMES jellyfin"),
            )
            .is_err()
        );
    }

    #[test]
    fn managed_volume_compression_requires_one_btrfs_policy_and_exact_confirmation() {
        let volume = ContainerVolume {
            name: "config".into(),
            mount_path: "/config".into(),
            read_only: false,
            storage_root: Some("fast-btrfs".into()),
            btrfs_compression: Some(ContainerVolumeBtrfsCompression::Zstd),
        };
        assert!(
            validate_container_request_with_confirmation(
                &ContainerAction::SetManagedVolumeCompression,
                Some("jellyfin"),
                None,
                &[],
                &[],
                std::slice::from_ref(&volume),
                None,
                Some("SET MANAGED VOLUME COMPRESSION jellyfin/config zstd"),
            )
            .is_ok()
        );
        for confirmation in [
            None,
            Some("SET MANAGED VOLUME COMPRESSION jellyfin/config lzo"),
            Some("SET MANAGED VOLUME COMPRESSION other/config zstd"),
        ] {
            assert!(
                validate_container_request_with_confirmation(
                    &ContainerAction::SetManagedVolumeCompression,
                    Some("jellyfin"),
                    None,
                    &[],
                    &[],
                    std::slice::from_ref(&volume),
                    None,
                    confirmation,
                )
                .is_err()
            );
        }
        let no_policy = ContainerVolume {
            btrfs_compression: None,
            ..volume
        };
        assert!(
            validate_container_request_with_confirmation(
                &ContainerAction::SetManagedVolumeCompression,
                Some("jellyfin"),
                None,
                &[],
                &[],
                std::slice::from_ref(&no_policy),
                None,
                Some("SET MANAGED VOLUME COMPRESSION jellyfin/config zstd"),
            )
            .is_err()
        );
    }

    #[test]
    fn image_pull_accepts_only_a_digest_without_any_runtime_arguments() {
        let image = format!("registry.example/app@sha256:{}", "b".repeat(64));
        assert!(
            validate_container_request(
                &ContainerAction::PullImage,
                None,
                Some(&image),
                &[],
                &[],
                &[],
                None,
            )
            .is_ok()
        );
        assert!(
            validate_container_request(
                &ContainerAction::PullImage,
                None,
                Some("registry.example/app:latest"),
                &[],
                &[],
                &[],
                None,
            )
            .is_err()
        );
        assert!(
            validate_container_request(
                &ContainerAction::PullImage,
                Some("not-allowed"),
                Some(&image),
                &[],
                &[],
                &[],
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn network_listing_has_no_identifier_or_runtime_argument_surface() {
        assert!(
            validate_container_request(
                &ContainerAction::NetworkList,
                None,
                None,
                &[],
                &[],
                &[],
                None,
            )
            .is_ok()
        );
        assert!(
            validate_container_request(
                &ContainerAction::NetworkList,
                Some("not-allowed"),
                None,
                &[],
                &[],
                &[],
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn container_devices_are_explicit_and_never_grant_all_of_dev() {
        let allowed_shape = [ContainerDevice {
            host_path: PathBuf::from("/dev/dri/renderD128"),
            read_only: false,
        }];
        assert!(validate_container_devices(&allowed_shape).is_ok());
        for path in [
            "/dev",
            "/dev/../etc/passwd",
            "/etc/shadow",
            "/dev/dri/renderD128/extra",
        ] {
            assert!(
                validate_container_devices(&[ContainerDevice {
                    host_path: PathBuf::from(path),
                    read_only: false,
                }])
                .is_err()
            );
        }
    }

    #[test]
    fn published_ports_are_bounded_and_unique_per_protocol() {
        let tcp = ContainerPort {
            host_port: 8080,
            container_port: 80,
            protocol: ContainerPortProtocol::Tcp,
        };
        assert!(validate_container_ports(std::slice::from_ref(&tcp)).is_ok());
        assert!(validate_container_ports(&[tcp.clone(), tcp]).is_err());
        assert!(
            validate_container_ports(&[ContainerPort {
                host_port: 0,
                container_port: 80,
                protocol: ContainerPortProtocol::Tcp,
            }])
            .is_err()
        );
    }

    #[test]
    fn container_volumes_reject_unsupported_apfs_and_arbitrary_host_paths() {
        let valid = serde_json::json!({"name": "data", "mount_path": "/data"});
        assert!(serde_json::from_value::<ContainerVolume>(valid.clone()).is_ok());
        for (field, value) in [
            ("apfs", serde_json::json!({"id": "workload"})),
            ("host_path", serde_json::json!("/etc")),
        ] {
            let mut invalid = valid.clone();
            invalid[field] = value;
            assert!(serde_json::from_value::<ContainerVolume>(invalid).is_err());
        }
    }

    #[test]
    fn managed_volumes_reject_unsafe_mount_targets_and_duplicates() {
        let safe = ContainerVolume {
            name: "app-data".into(),
            mount_path: "/var/lib/app".into(),
            read_only: false,
            storage_root: Some("fast-btrfs".into()),
            btrfs_compression: Some(ContainerVolumeBtrfsCompression::Zstd),
        };
        assert!(validate_container_volumes(std::slice::from_ref(&safe)).is_ok());
        assert!(validate_container_volumes(&[safe.clone(), safe]).is_err());
        assert!(
            validate_container_volumes(&[ContainerVolume {
                name: "app-data".into(),
                mount_path: "/var/lib/app".into(),
                read_only: false,
                storage_root: Some("/etc".into()),
                btrfs_compression: None,
            }])
            .is_err()
        );
        assert!(
            validate_container_volumes(&[ContainerVolume {
                name: "app-data".into(),
                mount_path: "/var/../etc".into(),
                read_only: false,
                storage_root: None,
                btrfs_compression: None,
            }])
            .is_err()
        );
    }

    #[test]
    fn creation_accepts_only_a_portable_existing_network_name() {
        let image = format!("registry.example/app@sha256:{}", "c".repeat(64));
        assert!(
            validate_container_request(
                &ContainerAction::Create,
                Some("app"),
                Some(&image),
                &[],
                &[],
                &[],
                Some("media-private"),
            )
            .is_ok()
        );
        assert!(
            validate_container_request(
                &ContainerAction::Create,
                Some("app"),
                Some(&image),
                &[],
                &[],
                &[],
                Some("media;shutdown"),
            )
            .is_err()
        );
    }

    #[test]
    fn network_attachment_requires_a_valid_container_and_network() {
        assert!(
            validate_container_request(
                &ContainerAction::NetworkConnect,
                Some("app"),
                None,
                &[],
                &[],
                &[],
                Some("media-private"),
            )
            .is_ok()
        );
        assert!(
            validate_container_request(
                &ContainerAction::NetworkDisconnect,
                Some("app;shutdown"),
                None,
                &[],
                &[],
                &[],
                Some("media-private"),
            )
            .is_err()
        );
        assert!(
            validate_container_request(
                &ContainerAction::NetworkConnect,
                Some("app"),
                None,
                &[],
                &[],
                &[],
                Some("media;shutdown"),
            )
            .is_err()
        );
    }

    #[test]
    fn rendering_uses_only_typed_share_values() {
        let plan = plan(
            &PrivilegedRequest::ApplyShares {
                shares: vec![share(ShareProvider::Smb), share(ShareProvider::Nfs)],
            },
            &paths("render"),
        )
        .unwrap();
        assert!(plan.files[0].content.contains("[Family Media]"));
        assert!(
            plan.files[0]
                .content
                .contains("hosts allow = 192.168.1.0/24")
        );
        assert!(plan.files[1].content.contains("192.168.1.0/24(rw,sync)"));
    }

    #[test]
    fn helper_response_messages_are_bounded_on_utf8_boundaries() {
        let message = bounded_response_message("é".repeat(MAX_RESPONSE_MESSAGE_BYTES));
        assert!(message.ends_with('…'));
        assert!(message.len() <= MAX_RESPONSE_MESSAGE_BYTES);
        assert_eq!(message.chars().last(), Some('…'));
    }

    #[test]
    fn helper_revalidates_injection_and_unsafe_nfs_inputs() {
        let mut invalid = share(ShareProvider::Smb);
        invalid.name = "bad]\ninclude = /etc/shadow".into();
        assert!(
            plan(
                &PrivilegedRequest::ApplyShares {
                    shares: vec![invalid]
                },
                &paths("injection")
            )
            .is_err()
        );
        let mut nfs = share(ShareProvider::Nfs);
        nfs.allowed_clients = vec!["0.0.0.0/0".into()];
        assert!(
            plan(
                &PrivilegedRequest::ApplyShares {
                    shares: vec![nfs.clone()],
                },
                &paths("nfs")
            )
            .is_err()
        );
        nfs.allowed_clients = vec![];
        assert!(
            plan(
                &PrivilegedRequest::ApplyShares { shares: vec![nfs] },
                &paths("nfs-without-client")
            )
            .is_err()
        );
        let mut webdav = share(ShareProvider::Webdav);
        webdav.allowed_clients = vec!["files.example.test".into()];
        assert!(
            plan(
                &PrivilegedRequest::ApplyShares {
                    shares: vec![webdav]
                },
                &paths("webdav-hostname")
            )
            .is_err()
        );
        let mut many_clients = share(ShareProvider::Smb);
        many_clients.allowed_clients = vec!["192.0.2.1".into(); 65];
        assert!(
            plan(
                &PrivilegedRequest::ApplyShares {
                    shares: vec![many_clients]
                },
                &paths("too-many-clients")
            )
            .is_err()
        );
    }

    #[test]
    fn helper_refuses_paths_outside_the_managed_share_root() {
        let paths = paths("outside-root");
        let mut definition = share(ShareProvider::Smb);
        definition.path = PathBuf::from("/");
        assert!(
            plan(
                &PrivilegedRequest::ApplyShares {
                    shares: vec![definition],
                },
                &paths,
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    #[test]
    fn helper_refuses_a_symlink_that_escapes_the_managed_share_root() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!("homekhelper-share-root-{}", Uuid::new_v4()));
        let managed = root.join("managed");
        let outside = root.join("outside");
        fs::create_dir_all(&managed).unwrap();
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, managed.join("escape")).unwrap();
        let mut paths = paths("symlink-escape");
        paths.managed_share_root = managed.clone();
        let mut definition = share(ShareProvider::Smb);
        definition.path = managed.join("escape");
        assert!(
            plan(
                &PrivilegedRequest::ApplyShares {
                    shares: vec![definition],
                },
                &paths,
            )
            .is_err()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn apply_restores_files_and_live_providers_after_a_reload_failure() {
        let paths = paths("rollback");
        fs::create_dir_all(paths.samba_include.parent().unwrap()).unwrap();
        fs::create_dir_all(paths.nfs_exports.parent().unwrap()).unwrap();
        fs::create_dir_all(paths.webdav_config.parent().unwrap()).unwrap();
        fs::write(&paths.samba_include, "old samba").unwrap();
        fs::write(&paths.nfs_exports, "old nfs").unwrap();
        fs::write(&paths.webdav_config, "old webdav").unwrap();
        let actions = TestActions {
            fail_first_nfs_reload: Cell::new(true),
            ..TestActions::stable()
        };
        let request = PrivilegedRequest::ApplyShares {
            shares: vec![share(ShareProvider::Smb), share(ShareProvider::Nfs)],
        };
        assert!(apply(&request, &paths, &actions).is_err());
        assert_eq!(
            fs::read_to_string(&paths.samba_include).unwrap(),
            "old samba"
        );
        assert_eq!(fs::read_to_string(&paths.nfs_exports).unwrap(), "old nfs");
        assert_eq!(
            fs::read_to_string(&paths.webdav_config).unwrap(),
            "old webdav"
        );
        assert_eq!(actions.samba_reloads.get(), 2);
        assert_eq!(actions.nfs_reloads.get(), 2);
        // The previous WebDAV configuration existed, so a failed provider apply must reconcile
        // the sidecar with that restored file as well as restoring SMB/NFS.
        assert_eq!(actions.webdav_updates.get(), 1);
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[test]
    fn apply_skips_service_actions_when_rendered_configuration_is_unchanged() {
        let paths = paths("unchanged");
        let actions = TestActions::stable();
        let request = PrivilegedRequest::ApplyShares {
            shares: vec![share(ShareProvider::Smb)],
        };
        apply(&request, &paths, &actions).unwrap();
        let calls = (
            actions.samba_reloads.get(),
            actions.nfs_reloads.get(),
            actions.webdav_updates.get(),
        );
        apply(&request, &paths, &actions).unwrap();
        assert_eq!(
            (
                actions.samba_reloads.get(),
                actions.nfs_reloads.get(),
                actions.webdav_updates.get(),
            ),
            calls
        );
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[test]
    fn smb_apply_does_not_require_an_uninstalled_webdav_sidecar() {
        struct NoWebdav(TestActions);
        impl SystemActions for NoWebdav {
            fn validate_samba(&self, configuration: &Path) -> Result<()> {
                self.0.validate_samba(configuration)
            }
            fn reload_samba(&self) -> Result<()> {
                self.0.reload_samba()
            }
            fn reload_nfs(&self) -> Result<()> {
                self.0.reload_nfs()
            }
            fn manage_webdav(&self, _: &Path) -> Result<()> {
                bail!("WebDAV sidecar is unavailable")
            }
            fn validate_caddy(&self, path: &Path) -> Result<()> {
                self.0.validate_caddy(path)
            }
            fn reload_caddy(&self) -> Result<()> {
                self.0.reload_caddy()
            }
            fn validate_dnsmasq(&self, path: &Path) -> Result<()> {
                self.0.validate_dnsmasq(path)
            }
            fn reload_dnsmasq(&self) -> Result<()> {
                self.0.reload_dnsmasq()
            }
            fn validate_unbound(&self, path: &Path) -> Result<()> {
                self.0.validate_unbound(path)
            }
            fn reload_unbound(&self) -> Result<()> {
                self.0.reload_unbound()
            }
            fn apply_wireguard(&self, interfaces: &[WireGuardInterfaceApply]) -> Result<()> {
                self.0.apply_wireguard(interfaces)
            }
            fn remove_wireguard(&self, names: &[String]) -> Result<()> {
                self.0.remove_wireguard(names)
            }
            fn apply_openvpn(&self, servers: &[OpenVpnServerApply], runtime: &Path) -> Result<()> {
                self.0.apply_openvpn(servers, runtime)
            }
            fn remove_openvpn(&self, ids: &[String], runtime: &Path) -> Result<()> {
                self.0.remove_openvpn(ids, runtime)
            }
            fn apply_openvpn_clients(
                &self,
                clients: &[OpenVpnClientApply],
                runtime: &Path,
            ) -> Result<()> {
                self.0.apply_openvpn_clients(clients, runtime)
            }
            fn remove_openvpn_clients(&self, ids: &[String], runtime: &Path) -> Result<()> {
                self.0.remove_openvpn_clients(ids, runtime)
            }
            fn manage_container(&self, command: ContainerCommand<'_>) -> Result<String> {
                self.0.manage_container(command)
            }
            fn list_host_directory(&self, path: &Path) -> Result<Vec<HostFilesystemEntry>> {
                self.0.list_host_directory(path)
            }

            fn write_host_text_file(&self, path: &Path, content: &str) -> Result<usize> {
                self.0.write_host_text_file(path, content)
            }

            fn format_storage(&self, command: &StorageFormatCommand) -> Result<()> {
                self.0.format_storage(command)
            }
        }

        let paths = paths("smb-without-webdav");
        let actions = NoWebdav(TestActions::stable());
        apply(
            &PrivilegedRequest::ApplyShares {
                shares: vec![share(ShareProvider::Smb)],
            },
            &paths,
            &actions,
        )
        .unwrap();
        assert_eq!(actions.0.samba_reloads.get(), 1);
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[test]
    fn smb_apply_requires_an_administrator_configured_include() {
        let paths = paths("missing-samba-include");
        fs::write(&paths.samba_main, "[global]\n").unwrap();
        let actions = TestActions::stable();
        assert!(
            apply(
                &PrivilegedRequest::ApplyShares {
                    shares: vec![share(ShareProvider::Smb)],
                },
                &paths,
                &actions,
            )
            .is_err()
        );
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[test]
    fn webdav_apply_does_not_require_a_samba_configuration() {
        let paths = paths("webdav-without-samba");
        fs::remove_file(&paths.samba_main).unwrap();
        let actions = TestActions::stable();
        apply(
            &PrivilegedRequest::ApplyShares {
                shares: vec![share(ShareProvider::Webdav)],
            },
            &paths,
            &actions,
        )
        .unwrap();
        assert_eq!(actions.webdav_updates.get(), 1);
        assert!(!paths.samba_include.exists());
        assert!(!paths.nfs_exports.exists());
        fs::remove_dir_all(paths.webdav_config.parent().unwrap()).unwrap();
    }

    #[test]
    fn stale_samba_include_does_not_block_an_unrelated_webdav_apply() {
        let paths = paths("webdav-with-stale-samba-include");
        fs::write(&paths.samba_main, "[global]\n").unwrap();
        fs::write(&paths.samba_include, "# stale generated file\n").unwrap();
        let actions = TestActions::stable();
        apply(
            &PrivilegedRequest::ApplyShares {
                shares: vec![share(ShareProvider::Webdav)],
            },
            &paths,
            &actions,
        )
        .unwrap();
        assert_eq!(actions.webdav_updates.get(), 1);
        assert_eq!(
            fs::read_to_string(&paths.samba_include).unwrap(),
            "# stale generated file\n"
        );
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[test]
    fn removing_the_final_provider_share_reloads_the_provider_with_an_empty_config() {
        let paths = paths("remove-final-share");
        let actions = TestActions::stable();
        let smb = PrivilegedRequest::ApplyShares {
            shares: vec![share(ShareProvider::Smb)],
        };
        apply(&smb, &paths, &actions).unwrap();
        assert_eq!(actions.samba_reloads.get(), 1);

        apply(
            &PrivilegedRequest::ApplyShares { shares: vec![] },
            &paths,
            &actions,
        )
        .unwrap();

        assert_eq!(fs::read_to_string(&paths.samba_include).unwrap(), "");
        assert_eq!(actions.samba_reloads.get(), 2);
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[test]
    fn removing_the_final_webdav_share_notifies_an_existing_sidecar() {
        let paths = paths("remove-final-webdav");
        let actions = TestActions::stable();
        let webdav = PrivilegedRequest::ApplyShares {
            shares: vec![share(ShareProvider::Webdav)],
        };
        apply(&webdav, &paths, &actions).unwrap();
        assert_eq!(actions.webdav_updates.get(), 1);

        apply(
            &PrivilegedRequest::ApplyShares { shares: vec![] },
            &paths,
            &actions,
        )
        .unwrap();

        assert_eq!(fs::read_to_string(&paths.webdav_config).unwrap(), "[]");
        assert_eq!(actions.webdav_updates.get(), 2);
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn apply_refuses_symbolic_configuration_targets() {
        use std::os::unix::fs::symlink;

        let paths = paths("symlink");
        fs::create_dir_all(paths.samba_include.parent().unwrap()).unwrap();
        symlink("/tmp/not-homekhelper", &paths.samba_include).unwrap();
        let actions = TestActions::stable();
        let request = PrivilegedRequest::ApplyShares {
            shares: vec![share(ShareProvider::Smb)],
        };
        assert!(apply(&request, &paths, &actions).is_err());
        fs::remove_dir_all(paths.samba_include.parent().unwrap()).unwrap();
    }
}
