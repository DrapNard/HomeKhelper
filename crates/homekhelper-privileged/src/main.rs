//! Platform-specific action backends intentionally share this binary's typed socket transport.
//! Linux-only implementation helpers remain compiled for the Linux backend; macOS selects its
//! own narrow backend below.
#![cfg_attr(target_os = "macos", allow(dead_code, unused_imports))]

#[cfg(target_os = "linux")]
mod container_supervision;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Parser, Subcommand};
#[cfg(target_os = "linux")]
use ed25519_dalek::{Signature, VerifyingKey};
use homekhelper_privileged::{
    BtrfsMountDiagnostics, ContainerAction, ContainerCommand, ContainerRuntime,
    ContainerRuntimeState, ContainerVolume, ContainerVolumeBtrfsCompression,
    ExternalFirewallBinding, HelperPaths, HostFilesystemArchiveRequest, HostFilesystemEntry,
    LibvirtAuthorityCheckCommand, LibvirtFenceCommand, LibvirtFenceReceipt,
    LuksBootUnlockProvisionCommand, LuksBootUnlockRevokeCommand, LuksCloseCommand,
    LuksEnrollRecoveryKeyCommand, LuksFormatCommand, LuksKeyMaterial, LuksOpenAndMountCommand,
    LuksOpenCommand, LuksRemoveRecoveryKeyCommand, LuksRotateKeyCommand,
    LuksRotateRecoveryKeyCommand, LuksStatusCommand, ManagedBackupSnapshotCleanup,
    ManagedBackupSnapshotLease, ManagedBackupSnapshotLeaseSummary,
    ManagedBackupSnapshotOrphanSummary, ManagedBackupVolumeRestore,
    ManagedBackupVolumeRestoreConsumer, ManagedBackupVolumeRestoreLease,
    ManagedBackupVolumeRestoreSummary, ManagedBackupVolumeSource, ManagedStorageFilesystem,
    ManagedStorageMount, ManagedTreeBackupRoot, ManagedVolumeCopy, ManagedVolumeCopyReceiptSummary,
    ManagedVolumeCopyRecovery, ManagedVolumeCopyRollback, ManagedVolumePurgeReceipt,
    ManagedVolumePurgeReceiptEntry, ManagedVolumePurgeState, ManagedVolumeRetirement,
    ManagedVolumeRoot, MdRaidAssembleCommand, MdRaidCreateCommand, MdRaidMemberIdentity,
    OPENVSCODE_HELPER_ACTION_TIMEOUT, OpenVpnClientApply, OpenVpnClientDnsApply,
    OpenVpnServerApply, OpenVsCodeAction, OpenVsCodeCommand, OpenVsCodeEndpoint, PowerAction,
    PrivilegedRequest, PrivilegedResponse, SambaAccountApply, ShareDefinition, ShareProvider,
    StorageFilesystemFormat, StorageFormatCommand, StorageMountCommand,
    StorageMountRecoveryCommand, StorageUnmountCommand, SystemActions, SystemPackageAction,
    SystemPackageInfo, SystemPackageSet, SystemPackageSetStatus, TailnetDnsApply, UnixUserApply,
    WireGuardInterfaceApply, handle_request, homekhelper_unix_group_name,
    md_raid_assemble_arguments, md_raid_create_arguments, parse_md_raid_member_identity, plan,
    redact_openvscode_diagnostic, request_from_reader, validate_md_raid_member_identities,
    validate_openvscode_endpoint,
};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use sha2::{Digest, Sha256};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Component, Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::Mutex,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[path = "helper/backup_restore.rs"]
mod backup_restore;
#[path = "helper/backup_snapshots.rs"]
mod backup_snapshots;
#[path = "helper/cli.rs"]
mod cli;
#[path = "helper/constants.rs"]
mod constants;
#[path = "helper/container_images.rs"]
mod container_images;
#[path = "helper/containers.rs"]
mod containers;
#[path = "helper/firewall.rs"]
mod firewall;
#[path = "helper/identity.rs"]
mod identity;
#[path = "helper/ledgers.rs"]
mod ledgers;
#[path = "helper/libvirt_types.rs"]
mod libvirt_types;
#[path = "helper/linux_actions.rs"]
mod linux_actions;
#[path = "helper/luks.rs"]
mod luks;
#[path = "helper/luks_boot_and_libvirt.rs"]
mod luks_boot_and_libvirt;
#[path = "helper/macos_actions.rs"]
mod macos_actions;
#[path = "helper/managed_volumes.rs"]
mod managed_volumes;
#[path = "helper/openvscode.rs"]
mod openvscode;
#[path = "helper/packages.rs"]
mod packages;
#[path = "helper/podman_config.rs"]
mod podman_config;
#[path = "helper/raid.rs"]
mod raid;
#[path = "helper/server.rs"]
mod server;
#[path = "helper/storage_mounts.rs"]
mod storage_mounts;
#[path = "helper/volume_ops.rs"]
mod volume_ops;
#[path = "helper/vpn_openvpn.rs"]
mod vpn_openvpn;
#[path = "helper/vpn_wireguard.rs"]
mod vpn_wireguard;

#[allow(unused_imports)]
use backup_restore::*;
#[allow(unused_imports)]
use backup_snapshots::*;
#[allow(unused_imports)]
use cli::*;
#[allow(unused_imports)]
use constants::*;
#[allow(unused_imports)]
use container_images::*;
#[allow(unused_imports)]
use containers::*;
#[allow(unused_imports)]
use firewall::*;
#[allow(unused_imports)]
use identity::*;
#[allow(unused_imports)]
use ledgers::*;
#[allow(unused_imports)]
use libvirt_types::*;
#[allow(unused_imports)]
use linux_actions::*;
#[allow(unused_imports)]
use luks::*;
#[allow(unused_imports)]
use luks_boot_and_libvirt::*;
#[allow(unused_imports)]
use macos_actions::*;
#[allow(unused_imports)]
use managed_volumes::*;
#[allow(unused_imports)]
use openvscode::*;
#[allow(unused_imports)]
use packages::*;
#[allow(unused_imports)]
use podman_config::*;
#[allow(unused_imports)]
use raid::*;
#[allow(unused_imports)]
use server::*;
#[allow(unused_imports)]
use storage_mounts::*;
#[allow(unused_imports)]
use volume_ops::*;
#[allow(unused_imports)]
use vpn_openvpn::*;
#[allow(unused_imports)]
use vpn_wireguard::*;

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
            let is_podman_runtime_change =
                matches!(&request, PrivilegedRequest::SetPodmanRuntimeEnabled { .. });
            let response = handle_request(&request, &HelperPaths::default(), actions.as_ref());
            if is_podman_runtime_change && matches!(&response, PrivilegedResponse::Applied) {
                actions.restart_homekhelper_after_podman_runtime_change()?;
            }
            match response {
                PrivilegedResponse::Applied => {}
                response @ PrivilegedResponse::SystemPackages { .. } => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                response @ PrivilegedResponse::SystemPackageInventory { .. } => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                PrivilegedResponse::Containers { output } => println!("{output}"),
                PrivilegedResponse::HostFilesystemEntries { entries } => {
                    println!("{}", serde_json::to_string(&entries)?);
                }
                PrivilegedResponse::HostFilesystemText { content, .. } => print!("{content}"),
                PrivilegedResponse::HostFilesystemWritten { bytes } => println!("{bytes}"),
                PrivilegedResponse::HostFilesystemArchiveCreated { entries, bytes } => {
                    println!("{} {}", entries, bytes);
                }
                PrivilegedResponse::StorageFormatted { device, filesystem } => {
                    println!(
                        "{} {}",
                        device.display(),
                        serde_json::to_string(&filesystem)?
                    );
                }
                response @ (PrivilegedResponse::StorageMounted { .. }
                | PrivilegedResponse::StorageUnmounted { .. }
                | PrivilegedResponse::StorageMountRecovered { .. }
                | PrivilegedResponse::StorageMounts { .. }
                | PrivilegedResponse::BtrfsMountDiagnostics { .. }
                | PrivilegedResponse::MdRaidCreated { .. }
                | PrivilegedResponse::MdRaidAssembled { .. }) => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                response @ (PrivilegedResponse::LuksFormatted { .. }
                | PrivilegedResponse::LuksOpened { .. }
                | PrivilegedResponse::LuksMounted { .. }
                | PrivilegedResponse::LuksBootUnlockEnabled { .. }
                | PrivilegedResponse::LuksBootUnlockDisabled { .. }
                | PrivilegedResponse::LuksClosed { .. }
                | PrivilegedResponse::LuksStatus { .. }
                | PrivilegedResponse::LuksKeyRotated { .. }
                | PrivilegedResponse::LuksRecoveryKeyEnrolled { .. }
                | PrivilegedResponse::LuksRecoveryKeyRemoved { .. }
                | PrivilegedResponse::LuksRecoveryKeyRotated { .. }) => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                response @ (PrivilegedResponse::ManagedBackupSnapshotCreated { .. }
                | PrivilegedResponse::ManagedBackupSnapshotReleased { .. }
                | PrivilegedResponse::ManagedStateBackupSnapshotCreated { .. }
                | PrivilegedResponse::ManagedStateBackupSnapshotReleased { .. }) => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                PrivilegedResponse::PowerScheduled { action } => {
                    println!("{}", serde_json::to_string(&action)?);
                }
                response @ (PrivilegedResponse::LibvirtNodeFenced { .. }
                | PrivilegedResponse::LibvirtFenceVerified { .. }
                | PrivilegedResponse::LibvirtAuthorityValid { .. }) => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                PrivilegedResponse::GenerationJobStarted { job_id } => println!("{job_id}"),
                response @ (PrivilegedResponse::CoreReleaseRefreshed { .. }
                | PrivilegedResponse::CoreReleaseCandidatePrepared { .. }) => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                PrivilegedResponse::ApfsVolumeManaged { volume } => {
                    println!("{}", serde_json::to_string(&volume)?);
                }
                PrivilegedResponse::ManagedVolumeRoots { roots } => {
                    println!("{}", serde_json::to_string(&roots)?);
                }
                response @ PrivilegedResponse::ManagedVolumeCopies { .. } => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                response @ (PrivilegedResponse::ManagedVolumesPurged { .. }
                | PrivilegedResponse::ManagedVolumePurgeAcknowledged { .. }
                | PrivilegedResponse::ManagedVolumeCopyPreflight { .. }
                | PrivilegedResponse::ManagedVolumeCopied { .. }) => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                response @ PrivilegedResponse::ManagedVolumeCopiesRecovered { .. } => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                response @ PrivilegedResponse::ManagedVolumeCopyRolledBack { .. } => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                response @ PrivilegedResponse::ManagedVolumeRetired { .. } => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                response @ (PrivilegedResponse::ManagedBackupSnapshots { .. }
                | PrivilegedResponse::ManagedBackupSnapshotOrphans { .. }
                | PrivilegedResponse::ManagedBackupSnapshotCleaned { .. }
                | PrivilegedResponse::ManagedBackupVolumeRestorePrepared { .. }
                | PrivilegedResponse::ManagedBackupVolumeRestoreCommitted { .. }
                | PrivilegedResponse::ManagedBackupVolumeRestoreFinalized { .. }
                | PrivilegedResponse::ManagedBackupVolumeRestoreAborted { .. }
                | PrivilegedResponse::ManagedBackupVolumeRestoreResumed { .. }
                | PrivilegedResponse::ManagedBackupVolumeRestores { .. }) => {
                    println!("{}", serde_json::to_string(&response)?);
                }
                PrivilegedResponse::TpmCredential { .. } => {
                    bail!("TPM credential payloads are available only on the authenticated socket")
                }
                PrivilegedResponse::Rejected { message } => bail!(message),
            }
        }
        CommandName::Serve {
            socket,
            allowed_user,
        } => serve(&socket, &allowed_user)?,
        CommandName::RestoreStorageMounts => restore_registered_storage_mounts(),
        CommandName::LuksBootUnlock { id } => {
            #[cfg(target_os = "linux")]
            run_luks_boot_unlock(&id)?;
            #[cfg(not(target_os = "linux"))]
            {
                let _ = id;
                bail!("LUKS systemd boot unlock is Linux-only")
            }
        }
        CommandName::RestoreStartupState => {
            #[cfg(target_os = "linux")]
            migrate_legacy_privileged_state()
                .context("privileged state migration failed; preserve all legacy files and follow the recovery instructions")?;
            restore_registered_storage_mounts();
            restore_registered_external_firewall();
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
