//! Protocol.

use super::*;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegedRequest {
    /// Enable or disable only the optional Podman adapter in the HomeKhelper systemd service.
    /// The helper owns the fixed drop-in and restarts only `homekhelperd.service`.
    SetPodmanRuntimeEnabled {
        enabled: bool,
    },
    /// Query only HomeKhelper's reviewed Debian package bundles.
    InspectSystemPackages {
        package_sets: Vec<SystemPackageSet>,
    },
    /// Return a bounded, live view of installed or searchable Debian packages.
    ListSystemPackages {
        query: String,
        offset: u32,
        limit: u16,
    },
    /// Install or remove reviewed Debian package bundles after exact plan confirmation.
    ApplySystemPackages {
        action: SystemPackageAction,
        package_sets: Vec<SystemPackageSet>,
        confirmation: String,
    },
    /// Install or remove individually reviewed Debian package names. Names are validated before
    /// they are passed as argv values; this is never a shell or command execution interface.
    ApplySystemPackageNames {
        action: SystemPackageAction,
        operation_id: uuid::Uuid,
        packages: Vec<String>,
        confirmation: String,
    },
    /// Encrypt transient secret bytes with the machine TPM using a fixed systemd-creds profile.
    EncryptTpmCredential {
        plaintext: TpmCredentialPayload,
    },
    /// Decrypt only a bounded TPM credential blob. No paths or arbitrary systemd-creds options
    /// cross the protocol boundary.
    DecryptTpmCredential {
        ciphertext: TpmCredentialPayload,
    },
    ApplyShares {
        shares: Vec<ShareDefinition>,
    },
    /// Set a Samba password for an existing local account. The helper accepts no account
    /// creation flags or arbitrary command line, and consumes the password only through stdin.
    ApplySambaAccounts {
        accounts: Vec<SambaAccountApply>,
    },
    /// Create or update only a HomeKhelper-managed local account. Password bytes are transient
    /// and consumed through stdin by the fixed helper implementation.
    SyncUnixUser {
        account: UnixUserApply,
    },
    /// Create a managed account for an external identity without enabling password login.
    EnsureUnixUserIdentity {
        username: String,
        display_name: String,
    },
    /// Create one HomeKhelper-managed Unix group. External Unix groups are never adopted.
    EnsureUnixGroup {
        name: String,
    },
    /// Remove one HomeKhelper-managed Unix group.
    RemoveUnixGroup {
        name: String,
    },
    /// Add or remove one member from one HomeKhelper-managed Unix group.
    SetUnixGroupMembership {
        username: String,
        group: String,
        member: bool,
    },
    /// Install or replace one HomeKhelper-managed Ed25519 public key for a managed account.
    SetUnixSshPublicKey {
        username: String,
        public_key: String,
    },
    /// Enable or disable a Samba login without changing the local Unix identity.
    SetSambaAccountEnabled {
        username: String,
        previous_enabled: bool,
        enabled: bool,
    },
    /// Remove Samba passdb entries only. This never deletes or disables the matching local Unix
    /// identities, and the helper accepts only validated names rather than arbitrary arguments.
    RemoveSambaAccounts {
        usernames: Vec<String>,
    },
    /// Atomically render, validate, and reload the helper-owned Caddy include. Caddy must be
    /// explicitly configured by its administrator to import that include.
    ApplyCaddy {
        publications: Vec<CaddyPublication>,
    },
    /// Replace only HomeKhelper-owned inbound HTTPS accept rules. The helper uses fixed
    /// iptables arguments and restores the prior managed set if an update fails.
    ApplyExternalFirewall {
        bindings: Vec<ExternalFirewallBinding>,
    },
    /// Check the configured firewall frontends and managed-rule shapes without applying rules.
    CheckExternalFirewall {
        bindings: Vec<ExternalFirewallBinding>,
    },
    /// Apply only the HomeKhelper-owned inbound HTTPS rules through Linux nftables.
    ApplyExternalNftables {
        bindings: Vec<ExternalFirewallBinding>,
    },
    /// Check nftables availability and the owned rule shapes without changing state.
    CheckExternalNftables {
        bindings: Vec<ExternalFirewallBinding>,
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
    /// Apply split DNS only to a client link derived from an active, helper-owned OpenVPN plan.
    ApplyOpenVpnClientDns {
        id: String,
        resolvers: Vec<IpAddr>,
        domains: Vec<String>,
    },
    /// Revert only the DNS settings assigned to a helper-managed OpenVPN client link.
    ClearOpenVpnClientDns {
        id: String,
    },
    /// Apply split DNS only to the verified local Tailscale interface. This never updates the
    /// Tailnet control plane or the host-wide resolver configuration.
    ApplyTailnetDns {
        settings: TailnetDnsApply,
    },
    /// Restore the exact resolver/domain state captured before HomeKhelper's Tailnet apply.
    ClearTailnetDns,
    /// Container management is opt-in and restricted to a portable container identifier.
    Container {
        #[serde(default)]
        runtime: ContainerRuntime,
        action: ContainerAction,
        /// Stable HomeKhelper workload identity. This remains the key for managed storage,
        /// locks, and supervision even when Docker/Podman use a different runtime name.
        #[serde(default)]
        id: Option<String>,
        /// Runtime-facing name. Older callers omit this and retain the historical `id` name.
        #[serde(default)]
        runtime_name: Option<String>,
        /// New identifier required only for the typed `rename` action.
        #[serde(default)]
        new_id: Option<String>,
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
        /// Short-lived values resolved by the daemon from SecretStore for this create request.
        /// The helper validates their bounds and passes them through the child environment, never
        /// through runtime command-line arguments or persistent configuration.
        #[serde(default)]
        environment: Vec<ContainerEnvironment>,
        /// Files initialized only inside the named managed volumes during create. The helper
        /// rejects traversal, symlinks, oversized content, and replacement of different data.
        #[serde(default)]
        seed_files: Vec<ContainerSeedFile>,
        /// Explicit bounded scratch mounts for fixed runtime paths; never host bind paths.
        #[serde(default)]
        tmpfs_mounts: Vec<ContainerTmpfs>,
        /// Optional typed argv passed to the image entrypoint after the immutable image name.
        /// It is never interpreted by a shell and is accepted only for `create`.
        #[serde(default)]
        command: Vec<String>,
        /// An existing isolated runtime network, used only for workload creation.
        #[serde(default)]
        network: Option<String>,
        /// Repeated destructive confirmation required only for `purge_managed_volumes`.
        /// It is verified by the privileged helper rather than trusted from the daemon.
        #[serde(default)]
        confirmation: Option<String>,
        /// Optional full runtime ID captured by a Compose inventory. Accepted only for stop,
        /// remove, and rename; the helper rechecks and targets this exact ID before mutation.
        #[serde(default)]
        expected_runtime_id: Option<String>,
        /// Optional running/stopped state captured in the same Compose plan. When provided it
        /// must match at the privileged mutation boundary; only stop/remove/rename accept it.
        #[serde(default)]
        expected_runtime_state: Option<ContainerRuntimeState>,
    },
    /// Destructive managed-volume deletion with helper-owned durable retry receipts.
    PurgeManagedVolumes {
        runtime: ContainerRuntime,
        request_id: Uuid,
        container: String,
        volumes: Vec<ContainerVolume>,
        confirmation: String,
    },
    AcknowledgeManagedVolumePurge {
        request_id: Uuid,
        receipt_id: Uuid,
    },
    /// OpenVSCode uses a dedicated allowlisted profile and fixed workspace root. This protocol
    /// cannot express devices, arbitrary mounts, env, networking, capabilities or extra flags.
    OpenVsCode {
        #[serde(default)]
        runtime: ContainerRuntime,
        command: OpenVsCodeAction,
    },
    /// Discover root-owned managed workload roots. This is metadata only and does not infer
    /// whether a disk is attached from daemon state.
    ListManagedVolumeRoots,
    /// List helper-verified, published migration receipts for one workload without returning
    /// host paths. The daemon applies per-volume and per-root ACL filtering before returning them.
    ListManagedVolumeCopies {
        container: String,
    },
    /// Register the fixed `.homekhelper/containers` directory on one exact live Btrfs mount.
    /// The caller can select a mountpoint but cannot choose the host directory or device.
    RegisterManagedVolumeRoot {
        id: String,
        mount_path: PathBuf,
    },
    /// Remove one registration only when its managed directory is empty. The helper never
    /// recursively deletes workload data as part of unregistering a storage root.
    UnregisterManagedVolumeRoot {
        id: String,
    },
    /// Read-only migration preflight. It verifies the managed roots and source/destination
    /// layout but does not require the current workload to be stopped or alter any files.
    PreflightManagedVolumeCopy {
        copy: ManagedVolumeCopy,
    },
    /// Return persisted managed mount intents with live state checked against PID 1 mountinfo.
    ListStorageMounts,
    /// Collect bounded read-only diagnostics for one registered and currently verified Btrfs mount.
    InspectBtrfsMount {
        id: String,
    },
    /// Copy a stopped workload's Btrfs subvolume to another registered Btrfs root. The source is
    /// retained, and the helper independently validates the exact confirmation phrase.
    CopyManagedVolume {
        copy: ManagedVolumeCopy,
    },
    /// Clean up only temporary Btrfs snapshots/receive subvolumes from an interrupted copy.
    RecoverManagedVolumeCopies {
        recovery: ManagedVolumeCopyRecovery,
    },
    /// Roll back one copied destination only when its Btrfs subvolume UUID matches the receipt.
    RollbackManagedVolumeCopy {
        rollback: ManagedVolumeCopyRollback,
    },
    /// Delete one old source only after an identical named volume exists at a different Btrfs
    /// root. If the workload still exists, the helper verifies it no longer mounts the old
    /// source; a separate exact confirmation is required.
    RetireManagedVolume {
        retirement: ManagedVolumeRetirement,
    },
    /// Create a temporary, read-only Btrfs snapshot for backup. The helper resolves the exact
    /// app volume beneath a registered storage root and records an opaque release lease.
    CreateManagedBackupSnapshot {
        lease_id: String,
        source: ManagedBackupVolumeSource,
    },
    /// Snapshot the fixed daemon state subvolume for a tree-consistent data/files backup.
    CreateManagedStateBackupSnapshot {
        lease_id: String,
        root: ManagedTreeBackupRoot,
    },
    /// Idempotently release a state-tree snapshot lease.
    ReleaseManagedStateBackupSnapshot {
        lease_id: String,
    },
    /// Release only the helper-owned snapshot selected by its opaque lease identifier.
    ReleaseManagedBackupSnapshot {
        lease_id: String,
    },
    /// List helper-owned snapshot leases without exposing host paths.
    ListManagedBackupSnapshots,
    /// List aged, read-only UUID snapshots that have no matching lease journal entry.
    ListUntrackedManagedBackupSnapshots,
    /// Explicitly remove a stale backup snapshot lease after operator confirmation.
    CleanupManagedBackupSnapshot {
        cleanup: ManagedBackupSnapshotCleanup,
    },
    /// Create a writable staging subvolume for one exact managed-volume restore.
    PrepareManagedBackupVolumeRestore {
        restore_id: String,
        target: ManagedBackupVolumeRestore,
    },
    /// Atomically publish a previously prepared, helper-owned staging subvolume.
    CommitManagedBackupVolumeRestore {
        restore_id: String,
        job_id: String,
        version: String,
        confirmation: String,
        target: ManagedBackupVolumeRestore,
    },
    /// Remove the retained original only after the daemon received the durable publish reply.
    FinalizeManagedBackupVolumeRestore {
        restore_id: String,
        target: ManagedBackupVolumeRestore,
    },
    /// Remove an unpublished helper-owned staging subvolume after explicit recovery.
    AbortManagedBackupVolumeRestore {
        restore_id: String,
        target: ManagedBackupVolumeRestore,
    },
    /// Resume a previously confirmed shared-volume restore without repeating its confirmation.
    ResumeManagedBackupVolumeRestore {
        restore_id: String,
        target: ManagedBackupVolumeRestore,
    },
    /// List recoverable restore transactions without exposing staging or host filesystem paths.
    ListManagedBackupVolumeRestores,
    /// Read-only directory discovery for the explicit host-files provider. This is intentionally
    /// not an arbitrary filesystem API: mutations and file contents use separate reviewed
    /// request variants when their symlink-safe implementations are ready.
    HostFilesystemList {
        path: PathBuf,
    },
    /// Read one bounded UTF-8 regular file without following its final symlink.
    HostFilesystemReadText {
        path: PathBuf,
    },
    /// Write a bounded UTF-8 text file after the helper has rejected unsafe host paths.
    HostFilesystemWriteText {
        path: PathBuf,
        content: String,
    },
    /// Create a bounded ZIP under a pinned host directory. The helper refuses links, special
    /// files, existing destinations and entries that exceed the fixed size/count limits.
    HostFilesystemCreateArchive {
        request: HostFilesystemArchiveRequest,
    },
    /// Format exactly one unmounted direct block device after the helper has repeated all
    /// preflight checks. It is intentionally separate from inventory and mount management.
    FormatStorage {
        command: StorageFormatCommand,
    },
    /// Create one md array from explicitly selected whole block devices. The helper accepts only
    /// fixed layouts and independently validates the exact destructive confirmation.
    CreateMdRaid {
        command: MdRaidCreateCommand,
    },
    /// Assemble a stopped md array only when every selected member's live on-disk identity matches.
    AssembleMdRaid {
        command: MdRaidAssembleCommand,
    },
    /// Mount/unmount requests are routed through systemd's host manager by the isolated storage
    /// provider. They cannot contain a source path, mountpoint, executable, or mount options.
    MountStorage {
        command: StorageMountCommand,
    },
    UnmountStorage {
        command: StorageUnmountCommand,
    },
    RecoverStorageMount {
        command: StorageMountRecoveryCommand,
    },
    LuksFormat {
        command: LuksFormatCommand,
    },
    LuksOpen {
        command: LuksOpenCommand,
    },
    LuksOpenAndMount {
        command: LuksOpenAndMountCommand,
    },
    /// Stage a TPM-sealed systemd credential and enable the fixed per-volume boot unit.
    EnableLuksBootUnlock {
        command: LuksBootUnlockProvisionCommand,
    },
    /// Disable and remove one previously registered boot credential by exact device identity.
    DisableLuksBootUnlock {
        command: LuksBootUnlockRevokeCommand,
    },
    LuksClose {
        command: LuksCloseCommand,
    },
    LuksStatus {
        command: LuksStatusCommand,
    },
    LuksRotateKey {
        command: LuksRotateKeyCommand,
    },
    LuksEnrollRecoveryKey {
        command: LuksEnrollRecoveryKeyCommand,
    },
    LuksRemoveRecoveryKey {
        command: LuksRemoveRecoveryKeyCommand,
    },
    LuksRotateRecoveryKey {
        command: LuksRotateRecoveryKeyCommand,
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
    /// Persistently fence one VM whose node-to-domain mapping is configured by the hypervisor
    /// administrator. This action is unavailable on platforms without a reviewed libvirt
    /// backend and never accepts arbitrary virsh arguments.
    FenceLibvirtNode {
        command: LibvirtFenceCommand,
    },
    /// Re-check the allowlisted domain and helper-owned durable fence record. A reboot-safe
    /// receipt is not inferred from daemon state.
    VerifyLibvirtFence {
        command: LibvirtFenceCommand,
    },
    /// Verify that an allowlisted local VM is eligible to hold authority and has no durable
    /// fencing record. Unknown/remote nodes fail closed.
    CheckLibvirtAuthority {
        command: LibvirtAuthorityCheckCommand,
    },
    /// Start the fixed systemd generation worker for an opaque job identifier. The worker owns
    /// all artifact paths and invokes only fixed corec subcommands.
    RunGenerationJob {
        job_id: Uuid,
    },
    /// Fetch the fixed HomeKhelper GitHub release manifest through a dedicated systemd
    /// one-shot. The helper accepts only a release tag; repository, target, URL, and output
    /// paths are selected by the installed service.
    RefreshCoreRelease {
        tag: String,
    },
    /// Fetch and prepare one root-pinned core release into the opaque build job's private inbox.
    /// The caller can choose when to invoke the existing offline generation worker afterward.
    PrepareCoreRelease {
        job_id: Uuid,
        tag: String,
    },
}

/// The only response accepted by the daemon-side transport. Errors are descriptive but do not
/// expose rendered provider configuration or secrets.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegedResponse {
    Applied,
    SystemPackages {
        package_sets: Vec<SystemPackageSetStatus>,
    },
    SystemPackageInventory {
        packages: Vec<SystemPackageInfo>,
    },
    TpmCredential {
        payload: TpmCredentialPayload,
    },
    Containers {
        output: String,
    },
    ManagedVolumesPurged {
        receipt: ManagedVolumePurgeReceipt,
    },
    ManagedVolumePurgeAcknowledged {
        request_id: Uuid,
    },
    ManagedVolumeRoots {
        roots: Vec<ManagedVolumeRoot>,
    },
    ManagedVolumeCopies {
        copies: Vec<ManagedVolumeCopyReceiptSummary>,
    },
    ManagedVolumeCopied {
        container: String,
        volume: String,
        source_root: String,
        target_root: String,
        target_subvolume_uuid: String,
    },
    ManagedVolumeCopyPreflight {
        container: String,
        volume: String,
        source_root: String,
        target_root: String,
    },
    ManagedVolumeCopiesRecovered {
        container: String,
        source_root: String,
        target_root: String,
        removed_subvolumes: usize,
    },
    ManagedVolumeCopyRolledBack {
        container: String,
        volume: String,
        source_root: String,
        target_root: String,
        already_rolled_back: bool,
    },
    ManagedVolumeRetired {
        container: String,
        volume: String,
        source_root: String,
        target_root: String,
    },
    ManagedBackupSnapshotCreated {
        lease: ManagedBackupSnapshotLease,
    },
    ManagedStateBackupSnapshotCreated {
        lease: ManagedBackupSnapshotLease,
    },
    ManagedStateBackupSnapshotReleased {
        lease_id: String,
        already_released: bool,
    },
    ManagedBackupSnapshotReleased {
        lease_id: String,
        already_released: bool,
    },
    ManagedBackupSnapshots {
        leases: Vec<ManagedBackupSnapshotLeaseSummary>,
    },
    ManagedBackupSnapshotOrphans {
        snapshots: Vec<ManagedBackupSnapshotOrphanSummary>,
    },
    ManagedBackupSnapshotCleaned {
        lease_id: String,
        already_released: bool,
    },
    ManagedBackupVolumeRestorePrepared {
        lease: ManagedBackupVolumeRestoreLease,
    },
    ManagedBackupVolumeRestoreCommitted {
        restore_id: String,
    },
    ManagedBackupVolumeRestoreFinalized {
        restore_id: String,
    },
    ManagedBackupVolumeRestoreAborted {
        restore_id: String,
        already_aborted: bool,
    },
    ManagedBackupVolumeRestoreResumed {
        restore_id: String,
    },
    ManagedBackupVolumeRestores {
        restores: Vec<ManagedBackupVolumeRestoreSummary>,
    },
    HostFilesystemEntries {
        entries: Vec<HostFilesystemEntry>,
    },
    HostFilesystemText {
        content: String,
        bytes: usize,
    },
    HostFilesystemWritten {
        bytes: usize,
    },
    HostFilesystemArchiveCreated {
        entries: usize,
        bytes: u64,
    },
    StorageFormatted {
        device: PathBuf,
        filesystem: StorageFilesystemFormat,
    },
    MdRaidCreated {
        array_device: PathBuf,
        level: MdRaidLevel,
        members: Vec<PathBuf>,
    },
    MdRaidAssembled {
        array_device: PathBuf,
        level: MdRaidLevel,
        array_uuid: String,
        members: Vec<MdRaidAssemblyMember>,
    },
    StorageMounted {
        id: String,
        mount_path: PathBuf,
        filesystem: ManagedStorageFilesystem,
    },
    StorageUnmounted {
        id: String,
        already_unmounted: bool,
    },
    StorageMountRecovered {
        id: String,
        mount_path: PathBuf,
        already_mounted: bool,
    },
    StorageMounts {
        mounts: Vec<ManagedStorageMount>,
    },
    BtrfsMountDiagnostics {
        diagnostics: BtrfsMountDiagnostics,
    },
    LuksFormatted {
        device: PathBuf,
        mapper: String,
    },
    LuksOpened {
        device: PathBuf,
        mapper: String,
        already_open: bool,
    },
    LuksMounted {
        device: PathBuf,
        mapper: String,
        mount_id: String,
        mount_path: PathBuf,
        already_open: bool,
        already_mounted: bool,
    },
    LuksBootUnlockEnabled {
        id: String,
        credential_name: String,
    },
    LuksBootUnlockDisabled {
        id: String,
    },
    LuksClosed {
        device: PathBuf,
        mapper: String,
        already_closed: bool,
    },
    LuksStatus {
        device: PathBuf,
        mapper: String,
        open: bool,
    },
    LuksKeyRotated {
        device: PathBuf,
    },
    LuksRecoveryKeyEnrolled {
        device: PathBuf,
    },
    LuksRecoveryKeyRemoved {
        device: PathBuf,
    },
    LuksRecoveryKeyRotated {
        device: PathBuf,
    },
    ApfsVolumeManaged {
        volume: ManagedApfsVolume,
    },
    PowerScheduled {
        action: PowerAction,
    },
    LibvirtNodeFenced {
        receipt: LibvirtFenceReceipt,
    },
    LibvirtFenceVerified {
        receipt: LibvirtFenceReceipt,
    },
    LibvirtAuthorityValid {
        cluster_id: String,
        node_id: String,
        authority_epoch: u64,
    },
    GenerationJobStarted {
        job_id: Uuid,
    },
    CoreReleaseRefreshed {
        tag: String,
        target: String,
    },
    CoreReleaseCandidatePrepared {
        job_id: Uuid,
        generation_id: Uuid,
    },
    Rejected {
        message: String,
    },
}

/// Typed client for the two machine-TPM credential operations. This client has no command,
/// filename, key-selection, or path parameter; the helper fixes all systemd-creds arguments.
#[derive(Clone)]
pub struct TpmCredentialClient {
    pub(crate) socket: PathBuf,
}

impl TpmCredentialClient {
    pub fn new(socket: impl Into<PathBuf>) -> Self {
        Self {
            socket: socket.into(),
        }
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if plaintext.len() > MAX_TPM_CREDENTIAL_BYTES {
            bail!("TPM plaintext exceeds its size limit")
        }
        self.request(
            PrivilegedRequest::EncryptTpmCredential {
                plaintext: TpmCredentialPayload::from_bytes(plaintext),
            },
            MAX_TPM_CIPHERTEXT_BYTES,
        )
    }

    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() > MAX_TPM_CIPHERTEXT_BYTES {
            bail!("TPM ciphertext exceeds its size limit")
        }
        self.request(
            PrivilegedRequest::DecryptTpmCredential {
                ciphertext: TpmCredentialPayload::from_bytes(ciphertext),
            },
            MAX_TPM_CREDENTIAL_BYTES,
        )
    }

    #[cfg(unix)]
    pub(crate) fn request(
        &self,
        request: PrivilegedRequest,
        maximum_payload: usize,
    ) -> Result<Vec<u8>> {
        use std::{
            io::{Read, Write},
            os::unix::net::UnixStream,
            time::Duration,
        };

        let mut request_bytes = serde_json::to_vec(&request)?;
        if request_bytes.len() as u64 > MAX_REQUEST_BYTES {
            use zeroize::Zeroize;
            request_bytes.zeroize();
            bail!("TPM request exceeds the helper transport limit")
        }
        let result = (|| -> Result<Vec<u8>> {
            let mut stream = UnixStream::connect(&self.socket)
                .context("connect to the privileged TPM credential helper")?;
            stream.set_read_timeout(Some(Duration::from_secs(10)))?;
            stream.set_write_timeout(Some(Duration::from_secs(10)))?;
            stream.write_all(&request_bytes)?;
            stream.shutdown(std::net::Shutdown::Write)?;
            let mut response_bytes = Vec::new();
            stream
                .take(MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response_bytes)?;
            if response_bytes.len() as u64 > MAX_REQUEST_BYTES {
                use zeroize::Zeroize;
                response_bytes.zeroize();
                bail!("TPM response exceeds the helper transport limit")
            }
            let response: PrivilegedResponse = serde_json::from_slice(&response_bytes)
                .context("decode privileged TPM credential response")?;
            use zeroize::Zeroize;
            response_bytes.zeroize();
            match response {
                PrivilegedResponse::TpmCredential { payload } => payload.decode(maximum_payload),
                PrivilegedResponse::Rejected { message } => {
                    bail!("privileged TPM credential operation rejected: {message}")
                }
                _ => bail!("privileged helper returned an unexpected TPM response"),
            }
        })();
        use zeroize::Zeroize;
        request_bytes.zeroize();
        result
    }

    #[cfg(not(unix))]
    pub(crate) fn request(&self, _: PrivilegedRequest, _: usize) -> Result<Vec<u8>> {
        bail!("TPM credential helper is available only on Unix")
    }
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
    /// Dedicated managed directory for ACL-approved, per-session OpenVSCode workspace copies.
    pub openvscode_workspace_root: PathBuf,
    /// Numeric identity of the unprivileged daemon. The helper fills these from the configured
    /// daemon account before dispatching OpenVSCode requests; the request cannot choose them.
    pub openvscode_uid: u32,
    pub openvscode_gid: u32,
}

impl Default for HelperPaths {
    fn default() -> Self {
        Self {
            managed_share_root: PathBuf::from("/srv/homekhelper/shares"),
            samba_include: PathBuf::from("/etc/samba/homekhelper.d/shares.conf"),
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
            backup_directory: PathBuf::from("/var/lib/homekhelper-privileged/provider-backups"),
            openvscode_workspace_root: PathBuf::from("/var/lib/homekhelper/files/openvscode"),
            openvscode_uid: 1000,
            openvscode_gid: 1000,
        }
    }
}
