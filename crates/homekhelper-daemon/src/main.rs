mod application_proxy;
mod compose_recovery;
mod external_exposure;
mod openvscode;
mod openvscode_gateway;
mod plugin_builder;
mod scheduler_dispatch;
mod ssh_terminal;

use anyhow::{Context, Result};
use application_proxy::NodeApplicationProxy;
use ed25519_dalek::VerifyingKey;
use external_exposure::CoreExternalExposureIntegration;
use homekhelper_api::{
    ApiState, CoreReleaseRefreshResult, ExternalPluginController, ExternalPluginStatus,
    GenerationArtifactFile, GenerationJobController, GenerationJobStatus, OidcApiConfiguration,
    OidcProviderApiConfiguration, OpenVsCodeApiController, PasskeyApiConfiguration,
    PluginCatalogSnapshot, router,
};
use homekhelper_auth::HostAccessPolicy;
#[cfg(target_os = "linux")]
use homekhelper_backup_source::unix_helper::{
    UnixSocketAppVolumeSnapshotManager, UnixSocketManagedTreeSnapshotManager,
};
use homekhelper_backup_source::{
    AppVolumeRestoreManager, AppVolumeSnapshotManager, ManagedTreeSnapshotManager,
};
use homekhelper_config::Config;
use homekhelper_core::Core;
#[cfg(target_os = "macos")]
use homekhelper_module_apple_container::AppleContainerPlugin;
use homekhelper_module_apps::AppsPlugin;
use homekhelper_module_archive::ArchivePlugin;
use homekhelper_module_audit::AuditPlugin;
use homekhelper_module_backup::BackupPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_backup_removable::BackupRemovablePlugin;
use homekhelper_module_backup_s3::BackupS3Plugin;
use homekhelper_module_backup_sftp::{BackupSftpPlugin, OpenSshSftpAdapter};
#[cfg(target_os = "linux")]
use homekhelper_module_backup_smb::BackupSmbPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_devices::DevicesPlugin;
use homekhelper_module_dns_cloudflare::{CloudflareConfig, CloudflareDnsPlugin};
use homekhelper_module_dns_core::DnsCorePlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_dns_dnsmasq::{DnsmasqPlugin, UnixSocketDnsmasqApplier, dnsmasq_available};
use homekhelper_module_dns_filter::DnsFilterPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_dns_unbound::{UnboundPlugin, UnixSocketUnboundApplier, unbound_available};
use homekhelper_module_docker::DockerPlugin;
use homekhelper_module_docker_hub::DockerHubStorePlugin;
#[cfg(feature = "docker-hub-test-endpoints")]
use homekhelper_module_docker_hub::HttpDockerHubApi;
use homekhelper_module_external_exposure::{
    ExternalExposurePlugin, FIREWALL_PROVIDER_KEY, FIREWALL_PROVIDER_NAMESPACE, FirewallProvider,
    FirewallProviderSelection, NatProvider, ReadOnlyFirewallProvider, ReadOnlyNatProvider,
    UnixSocketFirewallProvider,
};
use homekhelper_module_files::FilesPlugin;
use homekhelper_module_files_host::{HostFilesPlugin, UnixSocketHostFilesystemApplier};
#[cfg(target_os = "linux")]
use homekhelper_module_kvm::KvmPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_lvm::LvmPlugin;
#[cfg(target_os = "macos")]
use homekhelper_module_macos_virtualization::MacosVirtualizationPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_monitoring::MonitoringPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_nat_pcp::{PcpConfig, PcpNatProvider};
#[cfg(target_os = "linux")]
use homekhelper_module_network::NetworkPlugin;
use homekhelper_module_nodes::consul_quorum::{
    ConsulMembershipRevision, ConsulPrimaryQuorumProvider, ConsulPrimaryQuorumSettings,
    ConsulQuorumConfig, ConsulQuorumKvClient,
};
use homekhelper_module_nodes::{HttpsNodeTransport, NodesPlugin, PrimaryAuthorityRegistry};
use homekhelper_module_nodes_mesh::NodesMeshPlugin;
use homekhelper_module_nodes_primary_secondary::NodesPrimarySecondaryPlugin;
use homekhelper_module_notifications::NotificationsPlugin;
use homekhelper_module_office_preview::OfficePreviewPlugin;
use homekhelper_module_openvpn::{OpenVpnPlugin, UnixSocketOpenVpnApplier};
use homekhelper_module_podman::PodmanPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_raid::RaidPlugin;
use homekhelper_module_reverse_proxy::ReverseProxyPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_reverse_proxy_caddy::{
    CaddyPlugin, UnixSocketCaddyApplier, caddy_available,
};
#[cfg(target_os = "linux")]
use homekhelper_module_reverse_proxy_traefik::{
    TraefikPlugin, UnixSocketTraefikApplier, traefik_available,
};
use homekhelper_module_shares::{SharesPlugin, UnixSocketShareApplier};
#[cfg(target_os = "linux")]
use homekhelper_module_smart::SmartPlugin;
use homekhelper_module_storage::StoragePlugin;
#[cfg(target_os = "macos")]
use homekhelper_module_storage_apfs::ApfsPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_storage_format::{StorageFormatPlugin, UnixSocketStorageFormatter};
#[cfg(target_os = "linux")]
use homekhelper_module_storage_luks::{StorageLuksPlugin, UnixSocketLuksManager};
#[cfg(target_os = "linux")]
use homekhelper_module_storage_mount::{StorageMountPlugin, UnixSocketStorageMountManager};
use homekhelper_module_sync::SyncPlugin;
use homekhelper_module_system::{
    SystemPlugin, UnixSocketPodmanRuntimeController, UnixSocketPowerController,
    UnixSocketSystemPackageController,
};
use homekhelper_module_tailnet_policy::TailnetPolicyPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_ups::UpsPlugin;
use homekhelper_module_vpn_core::VpnCorePlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_vpn_dns::UnixSocketTailnetLinkDnsApplier;
use homekhelper_module_vpn_dns::VpnDnsPlugin;
#[cfg(target_os = "linux")]
use homekhelper_module_wireguard::{UnixSocketWireGuardApplier, WireGuardPlugin};
#[cfg(target_os = "linux")]
use homekhelper_module_zfs::ZfsPlugin;
use homekhelper_oidc::{OidcService, ReqwestOidcHttpClient};
use homekhelper_oidc_provider::OidcProviderService;
use homekhelper_plugin_api::{Plugin, UiContribution, validate_plugin_package_version};
use homekhelper_plugin_runtime::{
    NativePluginAdapter, NativePluginLoader, NativePluginOperationContract, TrustedDigestVerifier,
};
use homekhelper_privileged::{ContainerRuntime, PrivilegedRequest, PrivilegedResponse};
use homekhelper_secrets::{SecretStore, platform_default};
use homekhelper_state::StateStore;
use homekhelper_wasm_runtime::{
    WasmCapabilities, WasmCapability, WasmLimits, WasmPlugin, WasmPluginOptions,
    WasmPluginResourceBinding, WasmRuntime, validate_wasm_resource_bindings,
};
use homekhelper_webauthn::PasskeyService;
use openvscode::{
    ManagedOpenVsCodeWorkspaceStore, OpenVsCodeSessions, UnixSocketOpenVsCodeProvider,
};
use openvscode_gateway::{OpenVsCodeGateway, OpenVsCodeGatewaySessions};
use plugin_builder::PluginBuilderClient;
use sha2::Digest;
use ssh_terminal::SshTerminalService;
#[cfg(target_os = "linux")]
use std::os::unix::fs::FileTypeExt;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    net::SocketAddr,
    path::{Component, Path, PathBuf},
    sync::Arc,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{error, info};

#[path = "daemon_impl/env_providers.rs"]
mod env_providers;
#[path = "daemon_impl/generation_jobs.rs"]
mod generation_jobs;
#[path = "daemon_impl/generation_plugins.rs"]
mod generation_plugins;

#[allow(unused_imports)]
use env_providers::*;
#[allow(unused_imports)]
use generation_jobs::*;
#[allow(unused_imports)]
use generation_plugins::*;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .compact()
        .with_max_level(tracing::Level::INFO)
        .init();
    let config = Config::from_environment()?;
    let plugin_profile = BuiltinPluginProfile::from_environment()?;
    let host_access_policy = HostAccessPolicy::from_environment()?;
    let managed_files_root = managed_files_root(&config.state_path);
    let generation = verified_current_generation(
        &std::env::var_os("HOMEKHELPER_GENERATION_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(GENERATION_ROOT)),
    )?;
    let state_store = StateStore::open(&config.state_path)?;
    let core = Arc::new(Core::new(state_store.clone()));
    plugin_profile.apply(&core);
    scheduler_dispatch::recover_abandoned(&core)?;
    let external_plugins = match generation {
        Some(generation) => Some(Arc::new(GenerationPluginController::new(
            Arc::clone(&core),
            Arc::new(generation),
        )?)),
        None => None,
    };
    let mut system_plugin = if config.power_runtime {
        SystemPlugin::with_power_controller(
            core.platform.clone(),
            Arc::new(UnixSocketPowerController::new(
                config
                    .privileged_socket
                    .as_ref()
                    .expect("validated power socket"),
            )),
        )
    } else {
        SystemPlugin::new(core.platform.clone())
    };
    #[cfg(target_os = "linux")]
    if let Some(helper_socket) = config.privileged_socket.as_ref() {
        system_plugin =
            system_plugin.with_podman_controller(Arc::new(UnixSocketPodmanRuntimeController::new(
                helper_socket,
                config.podman_runtime,
                PodmanPlugin::is_available(),
            )));
        if debian_package_backend_available() {
            system_plugin = system_plugin.with_package_controller(Arc::new(
                UnixSocketSystemPackageController::new(helper_socket),
            ));
        }
    }
    let system_plugin: Arc<dyn Plugin> = Arc::new(system_plugin);
    core.plugins.register(system_plugin).await?;
    core.plugins
        .register(Arc::new(AppsPlugin::default()))
        .await?;
    core.plugins
        .register(Arc::new(FilesPlugin::new(&managed_files_root)))
        .await?;
    core.plugins
        .register(Arc::new(ArchivePlugin::new(&managed_files_root)))
        .await?;
    core.plugins
        .register(Arc::new(OfficePreviewPlugin::new(&managed_files_root)))
        .await?;
    core.plugins
        .register(Arc::new(NotificationsPlugin::default()))
        .await?;
    core.plugins
        .register(Arc::new(AuditPlugin::default()))
        .await?;
    // Both are desired-state cores only. Enabling either cannot create a listener, alter a
    // resolver, or contact a remote provider; those effects belong to explicit provider plugins.
    core.plugins
        .register(Arc::new(DnsCorePlugin::default()))
        .await?;
    let cloudflare_config = cloudflare_dns_configuration_from_environment()?;
    let secrets_root = config
        .state_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("secrets");
    let secrets: Arc<dyn SecretStore> = Arc::from(platform_default(secrets_root));
    core.plugins
        .register(Arc::new(CloudflareDnsPlugin::new_with_initial_config(
            cloudflare_config,
            secrets,
        )?))
        .await?;
    core.plugins
        .register(Arc::new(DnsFilterPlugin::default()))
        .await?;
    #[cfg(target_os = "linux")]
    if config.dnsmasq_runtime {
        if dnsmasq_available() {
            core.plugins
                .register(Arc::new(DnsmasqPlugin::new(Arc::new(
                    UnixSocketDnsmasqApplier::new(
                        config
                            .privileged_socket
                            .as_ref()
                            .expect("validated dnsmasq socket"),
                    ),
                ))))
                .await?;
        } else {
            tracing::warn!("dnsmasq runtime was requested but /usr/sbin/dnsmasq is unavailable");
        }
    }
    #[cfg(target_os = "linux")]
    if config.unbound_runtime {
        if unbound_available() {
            core.plugins
                .register(Arc::new(UnboundPlugin::new(Arc::new(
                    UnixSocketUnboundApplier::new(
                        config
                            .privileged_socket
                            .as_ref()
                            .expect("validated Unbound socket"),
                    ),
                ))))
                .await?;
        } else {
            tracing::warn!(
                "Unbound runtime was requested but /usr/sbin/unbound-checkconf is unavailable"
            );
        }
    }
    core.plugins
        .register(Arc::new(ReverseProxyPlugin::default()))
        .await?;
    let (nat_provider, nat_enabled) = external_nat_provider_from_environment(state_store.clone())?;
    let integration_nat_provider = nat_provider.clone();
    let public_dns_provider = external_public_dns_provider_from_environment()?;
    let external_firewall_provider = external_firewall_provider_from_environment()?;
    let firewall_selection = if let Some(provider) = external_firewall_provider {
        Some(FirewallProviderSelection::parse(provider)?)
    } else {
        state_store
            .get(FIREWALL_PROVIDER_NAMESPACE, FIREWALL_PROVIDER_KEY)?
            .map(|provider| FirewallProviderSelection::parse(&provider))
            .transpose()?
    };
    let firewall_provider: Arc<dyn FirewallProvider> = {
        #[cfg(target_os = "linux")]
        {
            if let Some(socket) = config.privileged_socket.clone() {
                Arc::new(UnixSocketFirewallProvider::new_configurable(
                    socket,
                    firewall_selection,
                    external_firewall_provider.is_some(),
                ))
            } else {
                if external_firewall_provider.is_some() {
                    return Err(anyhow::anyhow!(
                        "external firewall provider requires the privileged helper socket"
                    ));
                }
                if firewall_selection.is_some() {
                    tracing::warn!(
                        "saved external firewall provider is unavailable without the privileged helper socket"
                    );
                }
                Arc::new(ReadOnlyFirewallProvider)
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            if external_firewall_provider.is_some() {
                anyhow::bail!("external host firewall providers are available only on Linux")
            }
            Arc::new(ReadOnlyFirewallProvider)
        }
    };
    let external_exposure =
        ExternalExposurePlugin::with_firewall(nat_provider, firewall_provider.clone());
    core.plugins
        .register(Arc::new(external_exposure.with_integration(Arc::new(
            CoreExternalExposureIntegration::with_public_dns_provider(
                core.clone(),
                integration_nat_provider,
                firewall_provider,
                nat_enabled,
                public_dns_provider,
            ),
        ))))
        .await?;
    core.plugins.register(Arc::new(VpnCorePlugin)).await?;
    let vpn_dns_secrets_root = config
        .state_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("secrets");
    let vpn_dns_secrets: Arc<dyn SecretStore> = Arc::from(platform_default(vpn_dns_secrets_root));
    #[cfg(target_os = "linux")]
    let vpn_dns = if let Some(socket) = config.privileged_socket.as_ref() {
        VpnDnsPlugin::with_secret_store_and_tailnet_link_applier(
            vpn_dns_secrets,
            Arc::new(UnixSocketTailnetLinkDnsApplier::new(socket)),
        )
    } else {
        VpnDnsPlugin::with_secret_store(vpn_dns_secrets)
    };
    #[cfg(not(target_os = "linux"))]
    let vpn_dns = VpnDnsPlugin::with_secret_store(vpn_dns_secrets);
    core.plugins.register(Arc::new(vpn_dns)).await?;
    #[cfg(target_os = "linux")]
    if config.caddy_runtime {
        if caddy_available() {
            core.plugins
                .register(Arc::new(CaddyPlugin::new(Arc::new(
                    UnixSocketCaddyApplier::new(
                        config
                            .privileged_socket
                            .as_ref()
                            .expect("validated Caddy socket"),
                    ),
                ))))
                .await?;
        } else {
            tracing::warn!("Caddy runtime was requested but /usr/bin/caddy is unavailable");
        }
    }
    #[cfg(target_os = "linux")]
    if config.traefik_runtime {
        if traefik_available() {
            core.plugins
                .register(Arc::new(TraefikPlugin::new(Arc::new(
                    UnixSocketTraefikApplier::new(
                        config
                            .privileged_socket
                            .as_ref()
                            .expect("validated Traefik socket"),
                    ),
                ))))
                .await?;
        } else {
            tracing::warn!("Traefik runtime was requested but /usr/bin/traefik is unavailable");
        }
    }
    if config.nodes_enabled {
        let primary_authority = Arc::new(PrimaryAuthorityRegistry::default());
        primary_authority.install_policy_guard(core.policy.as_ref())?;
        let secrets_root = config
            .state_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("secrets");
        let nodes_secrets: Arc<dyn SecretStore> = Arc::from(platform_default(secrets_root));
        register_configured_consul_observer(
            &config,
            core.state.clone(),
            Arc::clone(&nodes_secrets),
            &primary_authority,
        )?;
        core.plugins
            .register(Arc::new(
                NodesPlugin::with_secret_store_and_transport(
                    nodes_secrets,
                    Arc::new(HttpsNodeTransport::new_with_custom_ca(
                        config.nodes_transport_ca_certificate.as_deref(),
                    )?),
                )
                .with_primary_authority_registry(Arc::clone(&primary_authority)),
            ))
            .await?;
        core.plugins
            .register(Arc::new(NodesMeshPlugin::default()))
            .await?;
        core.plugins
            .register(Arc::new(
                NodesPrimarySecondaryPlugin::with_authority_registry(primary_authority),
            ))
            .await?;
    }
    #[cfg(target_os = "linux")]
    if config.wireguard_runtime && WireGuardPlugin::is_available() {
        let secrets_root = config
            .state_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("secrets");
        core.plugins
            .register(Arc::new(WireGuardPlugin::with_secret_store_and_applier(
                Arc::from(platform_default(secrets_root)),
                Arc::new(UnixSocketWireGuardApplier::new(
                    config
                        .privileged_socket
                        .as_ref()
                        .expect("validated WireGuard socket"),
                )),
            )))
            .await?;
    }
    if let Some(socket) = config.openvpn_management_socket.as_ref() {
        let secrets_root = config
            .state_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("secrets");
        let openvpn: Arc<dyn Plugin> =
            if let Some(helper_socket) = config.privileged_socket.as_ref() {
                Arc::new(OpenVpnPlugin::with_secret_store_and_applier(
                    socket,
                    Arc::from(platform_default(secrets_root)),
                    Arc::new(UnixSocketOpenVpnApplier::new(helper_socket)),
                )?)
            } else {
                Arc::new(OpenVpnPlugin::new(socket)?)
            };
        core.plugins.register(openvpn).await?;
    }
    #[cfg(target_os = "linux")]
    if config.kvm_runtime && KvmPlugin::is_available() {
        core.plugins.register(Arc::new(KvmPlugin)).await?;
    }
    #[cfg(target_os = "macos")]
    if config.macos_virtualization_runtime && MacosVirtualizationPlugin::is_available() {
        core.plugins
            .register(Arc::new(MacosVirtualizationPlugin))
            .await?;
    }
    // Managed user data belongs beside the state database. A systemd unit has no writable
    // working directory, so relative `data/` paths would otherwise point outside its declared
    // writable state and make backup, sync and SFTP appear available while always failing.
    let managed_data_root = config
        .state_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("data");
    std::fs::create_dir_all(&managed_data_root).context("create managed data root")?;
    let backup_data_root = managed_data_root.join("backups");
    let sync_data_root = managed_data_root.join("sync");
    #[cfg(target_os = "linux")]
    let app_volume_snapshot_manager: Option<Arc<dyn AppVolumeSnapshotManager>> = if config
        .backup_app_volume_snapshots
    {
        use std::os::unix::fs::FileTypeExt;
        match config.privileged_socket.as_ref() {
            Some(socket)
                if std::fs::symlink_metadata(socket)
                    .is_ok_and(|metadata| metadata.file_type().is_socket()) =>
            {
                Some(Arc::new(UnixSocketAppVolumeSnapshotManager::new(
                    socket.clone(),
                )))
            }
            _ => {
                tracing::warn!(
                    "app-volume backups are disabled because the configured privileged helper socket is unavailable"
                );
                None
            }
        }
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    let managed_tree_snapshot_manager: Option<Arc<dyn ManagedTreeSnapshotManager>> =
        match config.privileged_socket.as_ref() {
            Some(socket)
                if managed_data_root == std::path::Path::new("/var/lib/homekhelper/data")
                    && managed_files_root == std::path::Path::new("/var/lib/homekhelper/files")
                    && std::fs::symlink_metadata(socket)
                        .is_ok_and(|metadata| metadata.file_type().is_socket()) =>
            {
                Some(Arc::new(UnixSocketManagedTreeSnapshotManager::new(
                    socket.clone(),
                )))
            }
            _ => None,
        };
    #[cfg(not(target_os = "linux"))]
    let managed_tree_snapshot_manager: Option<Arc<dyn ManagedTreeSnapshotManager>> = None;
    #[cfg(not(target_os = "linux"))]
    let app_volume_snapshot_manager: Option<Arc<dyn AppVolumeSnapshotManager>> = None;

    #[cfg(target_os = "linux")]
    let app_volume_restore_manager: Option<Arc<dyn AppVolumeRestoreManager>> =
        if config.backup_app_volume_snapshots {
            use std::os::unix::fs::FileTypeExt;
            match config.privileged_socket.as_ref() {
                Some(socket)
                    if std::fs::symlink_metadata(socket)
                        .is_ok_and(|metadata| metadata.file_type().is_socket()) =>
                {
                    Some(Arc::new(UnixSocketAppVolumeSnapshotManager::new(
                        socket.clone(),
                    )))
                }
                _ => None,
            }
        } else {
            None
        };
    #[cfg(not(target_os = "linux"))]
    let app_volume_restore_manager: Option<Arc<dyn AppVolumeRestoreManager>> = None;

    let mut backup = BackupPlugin::new(&managed_data_root, &backup_data_root)
        .with_files_root(&managed_files_root);
    if let Some(manager) = managed_tree_snapshot_manager {
        backup = backup.with_tree_snapshot_manager(manager);
    }
    if let Some(manager) = app_volume_snapshot_manager.clone() {
        backup = backup.with_snapshot_manager(manager);
    }
    if let Some(manager) = app_volume_restore_manager {
        backup = backup.with_restore_manager(manager);
    }
    core.plugins.register(Arc::new(backup)).await?;
    let sftp_secrets_root = config
        .state_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("secrets");
    let sftp: Arc<dyn Plugin> = match OpenSshSftpAdapter::system() {
        Some(adapter) => {
            let mut plugin = BackupSftpPlugin::with_secret_store_and_adapter(
                &managed_data_root,
                Arc::from(platform_default(sftp_secrets_root)),
                Arc::new(adapter),
            )
            .with_files_root(&managed_files_root);
            if let Some(manager) = app_volume_snapshot_manager.clone() {
                plugin = plugin.with_snapshot_manager(manager);
            }
            Arc::new(plugin)
        }
        None => {
            tracing::warn!(
                "OpenSSH SFTP tools are unavailable; backup.sftp transfers will fail closed"
            );
            Arc::new(BackupSftpPlugin::default())
        }
    };
    core.plugins.register(sftp).await?;
    let s3_secrets_root = config
        .state_path
        .parent()
        .unwrap_or_else(|| std::path::Path::new("."))
        .join("secrets");
    let s3_ca_certificate =
        std::env::var_os("HOMEKHELPER_S3_CA_CERTIFICATE").map(std::path::PathBuf::from);
    let mut s3 = BackupS3Plugin::with_secret_store_and_ca(
        &managed_data_root,
        Arc::from(platform_default(s3_secrets_root)),
        s3_ca_certificate.as_deref(),
    )?
    .with_files_root(&managed_files_root);
    if let Some(manager) = app_volume_snapshot_manager.clone() {
        s3 = s3.with_snapshot_manager(manager);
    }
    core.plugins.register(Arc::new(s3)).await?;
    #[cfg(target_os = "linux")]
    {
        let mut smb =
            BackupSmbPlugin::new(&managed_data_root, managed_data_root.join("smb-mounts"))
                .with_files_root(&managed_files_root);
        if let Some(manager) = app_volume_snapshot_manager.clone() {
            smb = smb.with_snapshot_manager(manager);
        }
        core.plugins.register(Arc::new(smb)).await?;
    }
    #[cfg(target_os = "linux")]
    {
        let mut removable =
            BackupRemovablePlugin::new(&managed_data_root, "/mnt/homekhelper/storage")
                .with_files_root(&managed_files_root);
        if let Some(manager) = app_volume_snapshot_manager.clone() {
            removable = removable.with_snapshot_manager(manager);
        }
        core.plugins.register(Arc::new(removable)).await?;
    }
    core.plugins
        .register(Arc::new(SyncPlugin::new(
            &managed_data_root,
            &sync_data_root,
        )))
        .await?;
    core.plugins
        .register(Arc::new(StoragePlugin::with_helper_socket(
            config.privileged_socket.clone(),
        )))
        .await?;
    #[cfg(target_os = "linux")]
    if let Some(socket) = config.privileged_socket.as_ref() {
        core.plugins
            .register(Arc::new(StorageMountPlugin::new(Arc::new(
                UnixSocketStorageMountManager::new(socket.clone()),
            ))))
            .await?;
    }
    #[cfg(target_os = "macos")]
    core.plugins
        .register(Arc::new(ApfsPlugin::new(config.privileged_socket.clone())))
        .await?;
    #[cfg(target_os = "linux")]
    if config.storage_format_runtime {
        core.plugins
            .register(Arc::new(StorageFormatPlugin::with_formatter(Arc::new(
                UnixSocketStorageFormatter::new(
                    config
                        .privileged_socket
                        .as_ref()
                        .expect("validated storage format socket"),
                ),
            ))))
            .await?;
    }
    #[cfg(target_os = "linux")]
    if config.storage_luks_runtime {
        let secrets_root = config
            .state_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("secrets");
        let secrets: Arc<dyn SecretStore> = Arc::from(platform_default(secrets_root));
        core.plugins
            .register(Arc::new(StorageLuksPlugin::new(
                secrets,
                Arc::new(UnixSocketLuksManager::new(
                    config
                        .privileged_socket
                        .as_ref()
                        .expect("validated LUKS helper socket"),
                )),
            )))
            .await?;
    }
    #[cfg(target_os = "linux")]
    if !config.smart_devices.is_empty() && SmartPlugin::is_available() {
        core.plugins
            .register(Arc::new(SmartPlugin::new(config.smart_devices.clone())))
            .await?;
    }
    #[cfg(target_os = "linux")]
    core.plugins.register(Arc::new(MonitoringPlugin)).await?;
    #[cfg(target_os = "linux")]
    core.plugins.register(Arc::new(NetworkPlugin)).await?;
    #[cfg(target_os = "linux")]
    core.plugins
        .register(Arc::new(RaidPlugin::new(config.privileged_socket.clone())))
        .await?;
    #[cfg(target_os = "linux")]
    core.plugins.register(Arc::new(DevicesPlugin)).await?;
    #[cfg(target_os = "linux")]
    if config.zfs_runtime && ZfsPlugin::is_available() {
        core.plugins.register(Arc::new(ZfsPlugin)).await?;
    }
    #[cfg(target_os = "linux")]
    if config.lvm_runtime && LvmPlugin::is_available() {
        core.plugins.register(Arc::new(LvmPlugin)).await?;
    }
    #[cfg(target_os = "linux")]
    if let Some(target) = config.ups_target.as_deref()
        && UpsPlugin::is_available()
    {
        core.plugins
            .register(Arc::new(UpsPlugin::new(target)?))
            .await?;
    }
    let shares: Arc<SharesPlugin> = match config.privileged_socket.as_ref() {
        Some(socket) => {
            let transport = Arc::new(UnixSocketShareApplier::new(socket));
            let secrets_root = config
                .state_path
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("secrets");
            Arc::new(SharesPlugin::with_share_and_samba_appliers(
                config.managed_share_root.clone(),
                transport.clone(),
                Arc::from(platform_default(secrets_root)),
                transport,
            ))
        }
        None => Arc::new(SharesPlugin::new(config.managed_share_root.clone())),
    };
    core.plugins.register(shares).await?;
    if config.host_files_runtime {
        let socket = config
            .privileged_socket
            .as_ref()
            .expect("validated host filesystem socket");
        core.plugins
            .register(Arc::new(HostFilesPlugin::with_applier(Arc::new(
                UnixSocketHostFilesystemApplier::new(socket),
            ))))
            .await?;
    }
    let docker_runtime_available = config.docker_runtime && DockerPlugin::is_available();
    if config.docker_runtime {
        if docker_runtime_available {
            let secrets_root = config
                .state_path
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("secrets");
            core.plugins
                .register(Arc::new(DockerPlugin::with_secret_store(
                    config
                        .privileged_socket
                        .as_ref()
                        .expect("validated Docker socket"),
                    Arc::from(platform_default(secrets_root)),
                )))
                .await?;
        } else {
            tracing::warn!("Docker runtime was requested but /usr/bin/docker is unavailable");
        }
    }
    let podman_runtime_available = config.podman_runtime && PodmanPlugin::is_available();
    if config.podman_runtime {
        if podman_runtime_available {
            let secrets_root = config
                .state_path
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("secrets");
            core.plugins
                .register(Arc::new(PodmanPlugin::with_secret_store(
                    config.privileged_socket.clone().unwrap_or_default(),
                    Arc::from(platform_default(secrets_root)),
                )))
                .await?;
        } else {
            tracing::warn!(
                "Podman runtime was requested but its reviewed executable is unavailable"
            );
        }
    }
    // Catalog discovery is useful before a runtime is installed; only deploying an entry
    // requires Docker, Podman, or another supported runtime.
    core.plugins
        .register(Arc::new(docker_hub_store_from_environment()?))
        .await?;
    #[cfg(target_os = "macos")]
    if config.apple_container_runtime {
        if AppleContainerPlugin::is_available() {
            let secrets_root = config
                .state_path
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("secrets");
            core.plugins
                .register(Arc::new(
                    AppleContainerPlugin::with_apfs_helper(config.privileged_socket.clone())
                        .with_secret_store(Arc::from(platform_default(secrets_root))),
                ))
                .await?;
        } else {
            tracing::warn!(
                "Apple Container runtime was requested but /usr/local/bin/container is unavailable"
            );
        }
    }
    if config.tailnet_policy {
        let mut tailnet = config
            .tailnet_status_command
            .as_ref()
            .map(|path| TailnetPolicyPlugin::with_status_command(path.clone()))
            .unwrap_or_default();
        if (docker_runtime_available || podman_runtime_available)
            && let Some(socket) = config.privileged_socket.clone()
        {
            let secrets_root = config
                .state_path
                .parent()
                .unwrap_or_else(|| std::path::Path::new("."))
                .join("secrets");
            tailnet = tailnet.with_container_provisioning(
                socket,
                Arc::from(platform_default(secrets_root)),
                Arc::new(homekhelper_module_docker_hub::HttpDockerHubApi::new()?),
            );
        }
        let tailnet = Arc::new(tailnet);
        core.policy.register(tailnet.clone());
        core.plugins.register(tailnet).await?;
    }
    // Load independently installed community plugins after built-in registrations. The profile
    // allowlist does not apply to their separately validated generation packages.
    if let Some(controller) = external_plugins.as_ref() {
        register_generation_plugins(&core, &controller.generation).await?;
    }

    let active_generation = external_plugins
        .as_ref()
        .map(|controller| Arc::clone(&controller.generation));
    // Remote plugin builds stay disabled until generated artifacts can be independently verified.
    let openvscode_sessions = if config.openvscode_runtime {
        let settings = config
            .openvscode
            .as_ref()
            .expect("validated OpenVSCode settings");
        let helper_socket = config
            .privileged_socket
            .as_ref()
            .expect("validated OpenVSCode helper socket");
        let runtime = if config.podman_runtime {
            ContainerRuntime::Podman
        } else {
            ContainerRuntime::Docker
        };
        let workspaces = Arc::new(ManagedOpenVsCodeWorkspaceStore::new(
            managed_files_root.clone(),
        ));
        let provider = Arc::new(UnixSocketOpenVsCodeProvider::for_workspace_store(
            helper_socket,
            runtime,
            &workspaces,
        ));
        Some(Arc::new(OpenVsCodeSessions::new(
            provider,
            workspaces,
            settings.image.clone(),
            settings.origin_suffix.clone(),
            settings.public_port,
        )?))
    } else {
        None
    };
    let mut api_state = ApiState::new(
        Arc::clone(&core),
        config.dev_bootstrap_auth,
        config.external_tls,
    )
    .with_trusted_proxy_ips(config.trusted_proxy_ips.clone())
    .with_host_access_policy(host_access_policy)
    .with_persisted_host_access_policy()?;
    if let Some(sessions) = openvscode_sessions.as_ref() {
        let controller: Arc<dyn OpenVsCodeApiController> = sessions.clone();
        api_state = api_state.with_openvscode(controller);
    }
    #[cfg(target_os = "linux")]
    {
        let secrets_root = config
            .state_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("secrets");
        let ssh_secrets: Arc<dyn SecretStore> = Arc::from(platform_default(secrets_root));
        if let Some(helper_socket) = config.privileged_socket.clone() {
            let controller =
                SshTerminalService::new(state_store.clone(), ssh_secrets, helper_socket);
            api_state = api_state.with_ssh_terminal(Arc::new(controller));
        }
    }
    if let Some(controller) = external_plugins {
        api_state = api_state.with_external_plugins(controller);
    }
    if config.nodes_enabled {
        api_state = api_state.with_application_proxy(Arc::new(NodeApplicationProxy::new(
            Arc::clone(&core),
            config.nodes_transport_ca_certificate.as_deref(),
        )?));
    }
    let plugin_builder = match (
        config.plugin_builder_url.as_deref(),
        config.plugin_builder_catalog_url.as_deref(),
        config.plugin_builder_token_file.as_deref(),
    ) {
        (Some(endpoint), Some(catalog_url), Some(token_file)) => Some(PluginBuilderClient::new(
            endpoint,
            catalog_url,
            token_file,
            config.plugin_builder_ca_certificate.as_deref(),
        )?),
        _ => None,
    };
    if let Some(helper_socket) = config.privileged_socket.as_ref() {
        let mut controller =
            UnixSocketGenerationJobController::new(&config.state_path, helper_socket);
        if let Some(builder) = plugin_builder {
            controller = controller.with_plugin_builder(builder);
        }
        if let Some(generation) = active_generation {
            controller = controller.with_active_generation(generation);
        }
        api_state = api_state.with_generation_jobs(Arc::new(controller));
    }
    if let Some(oidc) = config.oidc {
        let secrets_root = config
            .state_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("secrets");
        let secrets: Arc<dyn SecretStore> = Arc::from(platform_default(secrets_root));
        let service = Arc::new(OidcService::new(state_store.clone(), secrets));
        let http = Arc::new(ReqwestOidcHttpClient::new_with_custom_ca(
            oidc.ca_certificate.as_deref(),
        )?);
        let provider = OidcService::discover_provider(
            http.as_ref(),
            oidc.provider_id,
            oidc.issuer,
            oidc.client_id,
            oidc.redirect_uri,
            oidc.client_secret_key,
        )
        .await?;
        api_state = api_state.with_oidc(OidcApiConfiguration {
            service,
            provider,
            http,
        });
    }
    // HomeKhelper as an OIDC provider is opt-in and separate from the optional external OIDC
    // relying-party configuration above. The issuer is non-secret, while the Ed25519 signing
    // key is generated lazily into SecretStore by the provider service.
    if let Some(oidc_provider) = config.oidc_provider {
        let secrets_root = config
            .state_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("secrets");
        let secrets: Arc<dyn SecretStore> = Arc::from(platform_default(secrets_root));
        api_state = api_state.with_oidc_provider(OidcProviderApiConfiguration {
            service: Arc::new(OidcProviderService::new(
                &oidc_provider.issuer,
                state_store.clone(),
                secrets,
            )?),
        });
    }
    if let Some(webauthn) = config.webauthn {
        api_state = api_state.with_passkeys(PasskeyApiConfiguration {
            service: Arc::new(PasskeyService::new(
                state_store,
                &webauthn.rp_id,
                &webauthn.origin,
                &webauthn.rp_name,
            )?),
        });
    }
    let app = router(api_state);
    let gateway = if let (Some(sessions), Some(settings)) =
        (openvscode_sessions.as_ref(), config.openvscode.as_ref())
    {
        let gateway_sessions: Arc<dyn OpenVsCodeGatewaySessions> = sessions.clone();
        let gateway = OpenVsCodeGateway::new(
            settings.origin_suffix.clone(),
            settings.public_port,
            gateway_sessions,
        )?;
        let listener = tokio::net::TcpListener::bind(settings.gateway_listen).await?;
        Some((listener, gateway, settings.gateway_listen))
    } else {
        None
    };
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    let scheduler_core = Arc::clone(&core);
    let scheduler_dispatch_task = tokio::spawn(async move {
        if let Err(error) = scheduler_dispatch::run(scheduler_core).await {
            error!(error = %error, "scheduled-operation dispatcher stopped");
        }
    });
    let compose_recovery_core = Arc::clone(&core);
    let compose_recovery_task = tokio::spawn(async move {
        if let Err(error) = compose_recovery::recover_pending(compose_recovery_core).await {
            error!(error = %error, "durable Compose recovery failed");
        }
    });
    let openvscode_reaper = openvscode_sessions
        .as_ref()
        .map(OpenVsCodeSessions::spawn_expiry_reaper);
    let gateway_task = gateway.map(|(gateway_listener, gateway, gateway_address)| {
        info!(address=%gateway_address, "OpenVSCode isolated-origin gateway started");
        tokio::spawn(async move {
            if let Err(error) = axum::serve(gateway_listener, gateway.router()).await {
                error!(error = %error, "OpenVSCode gateway stopped unexpectedly");
            }
        })
    });
    info!(address=%config.listen, "HomeKhelper daemon started");
    let server_result = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await;
    if let Some(task) = gateway_task {
        task.abort();
        let _ = task.await;
    }
    scheduler_dispatch_task.abort();
    let _ = scheduler_dispatch_task.await;
    compose_recovery_task.abort();
    let _ = compose_recovery_task.await;
    if let Some(sessions) = openvscode_sessions.as_ref()
        && let Err(error) = sessions.shutdown_all().await
    {
        error!(error = %error, "OpenVSCode graceful-shutdown cleanup failed");
    }
    if let Some(reaper) = openvscode_reaper {
        reaper.abort();
        let _ = reaper.await;
    }
    if let Err(error) = core.plugins.shutdown().await {
        error!(error = %error, "one or more plugins did not stop cleanly");
    }
    server_result?;
    Ok(())
}

/// Register only a read-only Consul observer from the current daemon configuration.
///
/// The configuration contains no private quorum key, activation provider, or cross-host fence
/// grant, so it must never register Consul as an enforcing authority provider. Keeping this in a
/// small function makes the runtime selection explicit and testable.
fn register_configured_consul_observer(
    config: &Config,
    state: homekhelper_state::StateStore,
    secrets: Arc<dyn SecretStore>,
    registry: &PrimaryAuthorityRegistry,
) -> Result<bool> {
    let Some(consul) = config.nodes_consul_quorum.as_ref() else {
        return Ok(false);
    };
    if !config.nodes_enabled {
        anyhow::bail!("Consul quorum observation requires nodes.core to be enabled")
    }

    let membership_anchor = read_consul_membership_anchor(&consul.membership_anchor_file)?;
    let authority_verifying_key = decode_consul_public_key(&consul.authority_public_key)?;
    let client = Arc::new(ConsulQuorumKvClient::new(
        ConsulQuorumConfig {
            api_origin: consul.api_origin.clone(),
            key_prefix: consul.key_prefix.clone(),
            bearer_secret_key: consul.bearer_secret_key.clone(),
        },
        secrets,
    )?);
    let observer = ConsulPrimaryQuorumProvider::new_observer(
        client,
        state,
        ConsulPrimaryQuorumSettings {
            cluster_id: consul.cluster_id.clone(),
            local_node_id: consul.local_node_id.clone(),
            trusted_membership_public_key: consul.trusted_membership_public_key.clone(),
            membership_anchor,
            initial_authority_epoch: consul.initial_authority_epoch,
        },
        authority_verifying_key,
    )?;
    registry.register_quorum_observer(Arc::new(observer))?;
    Ok(true)
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
