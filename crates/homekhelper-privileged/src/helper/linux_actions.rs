//! Linux actions.

use super::*;

impl SystemActions for LinuxActions {
    fn purge_managed_volumes(
        &self,
        runtime: &ContainerRuntime,
        request_id: uuid::Uuid,
        container: &str,
        volumes: &[ContainerVolume],
        confirmation: &str,
    ) -> Result<ManagedVolumePurgeReceipt> {
        purge_managed_volume_request(
            Path::new(MANAGED_VOLUME_PURGE_RECEIPTS_FILE),
            runtime,
            request_id,
            container,
            volumes,
            confirmation,
        )
    }

    fn acknowledge_managed_volume_purge(
        &self,
        request_id: uuid::Uuid,
        receipt_id: uuid::Uuid,
    ) -> Result<()> {
        acknowledge_managed_volume_purge_receipt(
            Path::new(MANAGED_VOLUME_PURGE_RECEIPTS_FILE),
            request_id,
            receipt_id,
        )
    }

    fn set_podman_runtime_enabled(&self, enabled: bool) -> Result<()> {
        if enabled && !Path::new("/usr/bin/podman").is_file() {
            bail!("Podman is not installed at the reviewed system path")
        }
        let mut pending = self
            .pending_podman_runtime_change
            .lock()
            .map_err(|_| anyhow!("Podman runtime transaction lock is unavailable"))?;
        if pending.is_some() {
            bail!("another Podman runtime transaction is still pending")
        }
        let change = with_podman_runtime_config_lock(|| {
            let change = homekhelper_privileged::podman_runtime::prepare_change(
                &mut LinuxPodmanRuntimeConfig,
                enabled,
            )?;
            Ok(change)
        })?;
        *pending = Some(change);
        Ok(())
    }

    fn restart_homekhelper_after_podman_runtime_change(&self) -> Result<()> {
        let change = self
            .pending_podman_runtime_change
            .lock()
            .map_err(|_| anyhow!("Podman runtime transaction lock is unavailable"))?
            .take()
            .context("no prepared Podman runtime transaction exists")?;
        with_podman_runtime_config_lock(|| {
            homekhelper_privileged::podman_runtime::finish_change(
                &mut LinuxPodmanRuntimeConfig,
                change,
            )
        })
    }

    fn inspect_system_packages(
        &self,
        package_sets: &[SystemPackageSet],
    ) -> Result<Vec<SystemPackageSetStatus>> {
        inspect_debian_system_packages(package_sets)
    }

    fn list_system_packages(
        &self,
        query: &str,
        offset: u32,
        limit: u16,
    ) -> Result<Vec<SystemPackageInfo>> {
        list_debian_system_packages(query, offset, limit)
    }

    fn apply_system_packages(
        &self,
        action: SystemPackageAction,
        package_sets: &[SystemPackageSet],
    ) -> Result<()> {
        apply_debian_system_packages(action, package_sets)
    }

    fn apply_system_package_names(
        &self,
        action: SystemPackageAction,
        operation_id: uuid::Uuid,
        packages: &[String],
    ) -> Result<()> {
        apply_debian_system_package_names(action, operation_id, packages)
    }

    fn encrypt_tpm_credential(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        if plaintext.len() > homekhelper_privileged::MAX_TPM_CREDENTIAL_BYTES {
            bail!("TPM plaintext exceeds its size limit")
        }
        systemd_creds_tpm(
            "encrypt",
            plaintext,
            homekhelper_privileged::MAX_TPM_CIPHERTEXT_BYTES,
        )
    }

    fn decrypt_tpm_credential(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() > homekhelper_privileged::MAX_TPM_CIPHERTEXT_BYTES {
            bail!("TPM ciphertext exceeds its size limit")
        }
        systemd_creds_tpm(
            "decrypt",
            ciphertext,
            homekhelper_privileged::MAX_TPM_CREDENTIAL_BYTES,
        )
    }

    #[cfg(target_os = "linux")]
    fn enable_luks_boot_unlock(&self, command: &LuksBootUnlockProvisionCommand) -> Result<()> {
        if !LUKS_BOOT_UNLOCK_SUPPORTED {
            bail!("LUKS boot unlock is only supported on Linux")
        }
        provision_luks_boot_unlock(command).map(|_| ())
    }

    #[cfg(target_os = "linux")]
    fn disable_luks_boot_unlock(&self, command: &LuksBootUnlockRevokeCommand) -> Result<()> {
        if !LUKS_BOOT_UNLOCK_SUPPORTED {
            bail!("LUKS boot unlock is only supported on Linux")
        }
        revoke_luks_boot_unlock(command)
    }

    fn apply_external_firewall(&self, bindings: &[ExternalFirewallBinding]) -> Result<()> {
        apply_external_firewall_rules(bindings)
    }

    fn check_external_firewall(&self, bindings: &[ExternalFirewallBinding]) -> Result<()> {
        check_external_firewall_live(bindings)
    }

    fn apply_external_nftables(&self, bindings: &[ExternalFirewallBinding]) -> Result<()> {
        apply_external_nftables_rules(bindings)
    }

    fn check_external_nftables(&self, bindings: &[ExternalFirewallBinding]) -> Result<()> {
        check_external_nftables_live(bindings)
    }

    fn validate_samba(&self, configuration: &Path) -> Result<()> {
        let mut command = system_command("testparm");
        command.args([
            "--suppress-prompt",
            configuration.to_str().context("Samba path")?,
        ]);
        run_samba_command(&mut command, "Samba configuration validation")
    }

    fn reload_samba(&self) -> Result<()> {
        let mut command = system_command("systemctl");
        command.args(["reload", "smb"]);
        run_samba_command(&mut command, "Samba reload")
    }

    fn apply_samba_accounts(&self, accounts: &[SambaAccountApply]) -> Result<()> {
        apply_samba_accounts_transactionally(
            accounts,
            |username| {
                let mut lookup = system_command("/usr/bin/getent")
                    .args(["passwd", username])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .context("start local account lookup for Samba provisioning")?;
                let status = wait_for_child_with_timeout(
                    &mut lookup,
                    SAMBA_ACCOUNT_COMMAND_TIMEOUT,
                    "local account lookup for Samba provisioning",
                )?;
                Ok(status.success())
            },
            |username| self.samba_account_exists(username),
            |account, existed| {
                apply_samba_account_with_compensation(
                    account,
                    existed,
                    |password, is_new| set_samba_password(&account.username, password, is_new),
                    |enabled| set_samba_enabled_state(&account.username, enabled),
                    || self.reload_samba(),
                    || {
                        remove_new_samba_account_if_present(
                            &account.username,
                            |username| self.samba_account_exists(username),
                            remove_samba_passdb_entry,
                        )
                    },
                )
            },
            |account, existed| {
                if existed {
                    let previous_password = account
                        .previous_password
                        .as_ref()
                        .context("Samba batch rollback lacks the previous password")?;
                    let previous_enabled = account
                        .previous_enabled
                        .context("Samba batch rollback lacks the previous enabled state")?;
                    let rollback = SambaAccountApply {
                        username: account.username.clone(),
                        password: previous_password.clone(),
                        previous_password: Some(account.password.clone()),
                        enabled: previous_enabled,
                        previous_enabled: Some(account.enabled),
                    };
                    apply_samba_account_with_compensation(
                        &rollback,
                        true,
                        |password, is_new| set_samba_password(&rollback.username, password, is_new),
                        |enabled| set_samba_enabled_state(&rollback.username, enabled),
                        || self.reload_samba(),
                        || Ok(false),
                    )
                } else {
                    let removed = remove_new_samba_account_if_present(
                        &account.username,
                        |username| self.samba_account_exists(username),
                        remove_samba_passdb_entry,
                    )?;
                    if removed { self.reload_samba() } else { Ok(()) }
                }
            },
        )
    }

    fn sync_unix_user(&self, account: &UnixUserApply) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            provision_homekhelper_unix_user(account)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = account;
            bail!("HomeKhelper Unix account provisioning is not available on this platform")
        }
    }

    fn ensure_unix_user_identity(&self, username: &str, display_name: &str) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            ensure_homekhelper_unix_user_identity(username, display_name)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (username, display_name);
            bail!("HomeKhelper Unix account provisioning is not available on this platform")
        }
    }

    fn ensure_unix_group(&self, name: &str) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            ensure_homekhelper_unix_group(name).map(|_| ())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = name;
            bail!("HomeKhelper Unix group provisioning is not available on this platform")
        }
    }

    fn remove_unix_group(&self, name: &str) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            remove_homekhelper_unix_group(name)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = name;
            bail!("HomeKhelper Unix group removal is not available on this platform")
        }
    }

    fn set_unix_group_membership(&self, username: &str, group: &str, member: bool) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            set_homekhelper_unix_membership(username, group, member)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (username, group, member);
            bail!("HomeKhelper Unix group membership is not available on this platform")
        }
    }

    fn set_unix_ssh_public_key(&self, username: &str, public_key: &str) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            install_homekhelper_ssh_key(username, public_key)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (username, public_key);
            bail!("HomeKhelper SSH key provisioning is not available on this platform")
        }
    }

    fn set_samba_account_enabled(
        &self,
        username: &str,
        previous_enabled: bool,
        enabled: bool,
    ) -> Result<()> {
        if !self.samba_account_exists(username)? {
            bail!("Samba account does not exist")
        }
        set_samba_account_enabled_with_compensation(
            previous_enabled,
            enabled,
            |state| set_samba_enabled_state(username, state),
            || self.reload_samba(),
        )
    }

    fn remove_samba_accounts(&self, usernames: &[String]) -> Result<()> {
        for username in usernames {
            // `pdbedit` mutates only Samba's password database. It must never delete the
            // corresponding Unix user, home directory, or files. Names were validated by the
            // helper protocol before reaching this method.
            if !self.samba_account_exists(username)? {
                continue;
            }
            let mut child = system_command("/usr/bin/pdbedit")
                .args(["-x", username])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .context("remove Samba passdb account")?;
            let status = wait_for_child_with_timeout(
                &mut child,
                SAMBA_ACCOUNT_COMMAND_TIMEOUT,
                "Samba passdb removal",
            )?;
            if !status.success() {
                bail!("Samba passdb removal failed for {username}")
            }
        }
        Ok(())
    }

    fn samba_account_exists(&self, username: &str) -> Result<bool> {
        let mut child = system_command("/usr/bin/pdbedit")
            .args(["-L"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("inspect Samba account")?;
        let stdout = child
            .stdout
            .take()
            .context("capture Samba account listing")?;
        let stdout_capture =
            std::thread::spawn(move || drain_bounded(stdout, SAMBA_ACCOUNT_LIST_OUTPUT_LIMIT));
        let status_result = wait_for_child_with_timeout(
            &mut child,
            SAMBA_ACCOUNT_COMMAND_TIMEOUT,
            "Samba passdb listing",
        );
        // The child is killed and reaped by the timeout path before its pipe reader is joined.
        // Always join so the bounded reader cannot outlive this request.
        let output_result = join_capture(stdout_capture, "Samba account listing");
        let status = status_result?;
        let output = output_result?;
        samba_account_exists_in_listing(status.success(), &output, username)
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
        let dns_applier = ResolvectlWireGuardDnsApplier;
        for interface in interfaces {
            let owned = owned_wireguard_interfaces()?;
            let exists = wireguard_interface_exists(&interface.name)?;
            let result = if owned.contains(&interface.name) && exists {
                update_owned_wireguard_interface(interface, &dns_applier)
            } else {
                apply_new_wireguard_interface(interface, &dns_applier)
            };
            if let Err(error) = result {
                for name in created.iter().rev() {
                    let _ = dns_applier.revert(name);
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
                let _ = dns_applier.revert(&interface.name);
                let _ = delete_wireguard_interface(&interface.name);
                for name in created.iter().rev() {
                    let _ = dns_applier.revert(name);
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
        let dns_applier = ResolvectlWireGuardDnsApplier;
        for name in names {
            remove_wireguard_interface_with_dns(name, &dns_applier, delete_wireguard_interface)?;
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
        for id in ids {
            clear_openvpn_client_dns(id, runtime_directory)?;
        }
        remove_openvpn_runtime(
            ids,
            &runtime_directory.join("clients"),
            "homekhelper-openvpn-client",
        )
    }

    fn apply_openvpn_client_dns(
        &self,
        request: &OpenVpnClientDnsApply,
        runtime_directory: &Path,
    ) -> Result<()> {
        apply_openvpn_client_dns(request, runtime_directory)
    }

    fn clear_openvpn_client_dns(&self, id: &str, runtime_directory: &Path) -> Result<()> {
        clear_openvpn_client_dns(id, runtime_directory)
    }

    fn apply_tailnet_dns(&self, settings: &TailnetDnsApply) -> Result<()> {
        let self_id = verify_tailnet_dns_link()?;
        apply_tailnet_dns_at(
            Path::new(TAILNET_DNS_STATE_FILE),
            true,
            &self_id,
            settings,
            &ResolvectlWireGuardDnsApplier,
        )
    }

    fn clear_tailnet_dns(&self) -> Result<()> {
        let self_id = verify_tailnet_dns_link()?;
        clear_tailnet_dns_at(
            Path::new(TAILNET_DNS_STATE_FILE),
            true,
            &self_id,
            &ResolvectlWireGuardDnsApplier,
        )
    }

    fn manage_container(&self, request: ContainerCommand<'_>) -> Result<String> {
        recover_pending_container_snapshot_quiescence()?;
        if !matches!(&request.action, ContainerAction::Create)
            && let (Some(workload_id), Some(runtime_name)) =
                (request.workload_id, request.runtime_name)
            && runtime_name != workload_id
        {
            let binary = binary_for_container_runtime(request.runtime);
            if container_runtime_has_id(binary, runtime_name)? {
                verify_container_runtime_workload_id(
                    binary,
                    request.runtime,
                    runtime_name,
                    workload_id,
                )?;
            }
        }
        let operation_locks = if matches!(
            &request.action,
            ContainerAction::Create
                | ContainerAction::Start
                | ContainerAction::Stop
                | ContainerAction::Restart
                | ContainerAction::Remove
                | ContainerAction::ImageRemove
                | ContainerAction::Rename
                | ContainerAction::NetworkCreate
                | ContainerAction::NetworkRemove
                | ContainerAction::PurgeManagedVolumes
                | ContainerAction::SetManagedVolumeCompression
                | ContainerAction::RecompressManagedVolume
        ) {
            let id = request
                .workload_id
                .context("container operation lock requires a container id")?;
            let mut ids = vec![id.to_owned()];
            if matches!(
                &request.action,
                ContainerAction::Create
                    | ContainerAction::PurgeManagedVolumes
                    | ContainerAction::SetManagedVolumeCompression
                    | ContainerAction::RecompressManagedVolume
            ) {
                ids.extend(
                    request
                        .volumes
                        .iter()
                        .filter_map(|volume| volume.shared_scope.clone()),
                );
            }
            if matches!(
                &request.action,
                ContainerAction::Start
                    | ContainerAction::Stop
                    | ContainerAction::Restart
                    | ContainerAction::Remove
                    | ContainerAction::Rename
            ) {
                let binary = match &request.runtime {
                    ContainerRuntime::Docker => "/usr/bin/docker",
                    ContainerRuntime::Podman => "/usr/bin/podman",
                };
                let runtime_name = request.runtime_name.unwrap_or(id);
                if container_runtime_has_id(binary, runtime_name)? {
                    let mounts =
                        container_runtime_inspect(binary, "{{json .Mounts}}", runtime_name)?;
                    ids.extend(managed_shared_scope_locks_from_mounts(&mounts)?);
                }
            }
            if matches!(&request.action, ContainerAction::Rename) {
                ids.push(
                    request
                        .new_id
                        .context("container rename operation lock requires a destination id")?
                        .to_owned(),
                );
            }
            let lock_ids = ids.iter().map(String::as_str).collect::<Vec<_>>();
            Some(managed_container_operation_locks(&lock_ids)?)
        } else {
            None
        };
        let _operation_locks = operation_locks;
        let ContainerCommand {
            runtime,
            action,
            workload_id: id,
            runtime_name,
            new_id,
            image,
            devices,
            ports,
            volumes,
            environment,
            seed_files,
            tmpfs_mounts,
            command: container_command,
            network,
            confirmation,
            expected_runtime_id,
            expected_runtime_state,
        } = request;
        let (binary, display_name) = match runtime {
            ContainerRuntime::Docker => ("/usr/bin/docker", "Docker"),
            ContainerRuntime::Podman => ("/usr/bin/podman", "Podman"),
        };
        let runtime_name = runtime_name.or(id);
        let resolved_runtime_id = if let Some(expected_runtime_id) = expected_runtime_id {
            let runtime_name =
                runtime_name.context("expected runtime identity requires a runtime name")?;
            let actual_runtime_id = container_runtime_full_id(binary, runtime, runtime_name)?;
            verify_container_runtime_identity(expected_runtime_id, &actual_runtime_id)?;
            Some(expected_runtime_id.to_ascii_lowercase())
        } else if matches!(
            action,
            ContainerAction::Start
                | ContainerAction::Stop
                | ContainerAction::Remove
                | ContainerAction::Rename
                | ContainerAction::NetworkConnect
                | ContainerAction::NetworkDisconnect
        ) {
            match runtime_name {
                Some(runtime_name) if container_runtime_has_id(binary, runtime_name)? => {
                    Some(container_runtime_full_id(binary, runtime, runtime_name)?)
                }
                _ => None,
            }
        } else {
            None
        };
        if let Some(expected_state) = expected_runtime_state {
            let id = runtime_name.context("expected runtime state requires a runtime name")?;
            let runtime_id = resolved_runtime_id
                .as_deref()
                .context("expected runtime state requires a resolved runtime identity")?;
            verify_expected_container_state(binary, runtime, id, runtime_id, expected_state)?;
        }
        let rollback_after_failure = matches!(action, ContainerAction::Create);
        let container_id_for_rollback = runtime_name.map(str::to_owned);
        let command_timeout = homekhelper_privileged::container_action_timeout(action);
        let mut newly_created_volumes = Vec::new();
        let result = (|| -> Result<String> {
            let mut command = system_command(binary);
            match action {
                ContainerAction::PurgeManagedVolumes => {
                    let id = id.expect("validated container id");
                    if container_runtime_has_id(binary, runtime_name.expect("runtime name"))? {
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
                    if container_runtime_has_id(binary, runtime_name.expect("runtime name"))? {
                        bail!("remove the container before changing managed volume compression")
                    }
                    let volume = volumes.first().expect("validated single managed volume");
                    with_container_volume_registry_lock(|| {
                        set_managed_volume_compression(id, volume)
                    })?;
                    return Ok(String::new());
                }
                ContainerAction::RecompressManagedVolume => {
                    let id = id.expect("validated container id");
                    if container_runtime_has_id(binary, runtime_name.expect("runtime name"))? {
                        bail!("remove the container before recompressing its managed volume")
                    }
                    let volume = volumes.first().expect("validated single managed volume");
                    with_container_volume_registry_lock(|| recompress_managed_volume(id, volume))?;
                    return Ok(String::new());
                }
                ContainerAction::List => {
                    command.args(["ps", "--all", "--no-trunc", "--format", "{{json .}}"]);
                }
                ContainerAction::NetworkList => {
                    command.args(["network", "ls", "--format", "{{json .}}"]);
                }
                ContainerAction::ImageList => {
                    command.args([
                        "image",
                        "ls",
                        "--digests",
                        "--no-trunc",
                        "--format",
                        "{{json .}}",
                    ]);
                }
                ContainerAction::ImageRemove => {
                    let id = id.expect("validated image id");
                    let image_id = format!("sha256:{id}");
                    if confirmation != Some(format!("REMOVE IMAGE {image_id}").as_str()) {
                        bail!("image removal confirmation does not match the requested image")
                    }
                    command.args(["image", "rm"]).arg(image_id);
                }
                ContainerAction::Inspect => {
                    let runtime_name = runtime_name.expect("validated runtime name");
                    let template = match runtime {
                        ContainerRuntime::Docker => {
                            r#"{"state":{{json .State.Status}},"exit_code":{{.State.ExitCode}},"has_healthcheck":{{if .Config.Healthcheck}}{{if .Config.Healthcheck.Test}}{{if eq (index .Config.Healthcheck.Test 0) "NONE"}}false{{else}}true{{end}}{{else}}false{{end}}{{else}}false{{end}},"health_status":{{if .State.Health}}{{json .State.Health.Status}}{{else}}null{{end}}}"#
                        }
                        ContainerRuntime::Podman => {
                            r#"{"state":{{json .State.Status}},"exit_code":{{.State.ExitCode}},"has_healthcheck":{{if .Config.Healthcheck}}{{if .Config.Healthcheck.Test}}{{if eq (index .Config.Healthcheck.Test 0) "NONE"}}false{{else}}true{{end}}{{else}}false{{end}}{{else}}false{{end}},"health_status":{{if .State.Healthcheck}}{{json .State.Healthcheck.Status}}{{else}}null{{end}}}"#
                        }
                    };
                    command.args(["inspect", "--format", template, runtime_name]);
                }
                ContainerAction::Stats => {
                    command.args([
                        "stats",
                        "--no-stream",
                        "--format",
                        "{{json .}}",
                        runtime_name.expect("validated runtime name"),
                    ]);
                }
                ContainerAction::PullImage => {
                    return pull_container_image_if_missing(
                        binary,
                        runtime,
                        display_name,
                        image.expect("validated container image"),
                    );
                }
                ContainerAction::Create => {
                    let id = id.expect("validated container id");
                    let runtime_name = runtime_name.expect("validated runtime name");
                    // Refuse a known runtime-name collision before provisioning managed storage.
                    // The rollback path intentionally preserves volumes when runtime state is
                    // ambiguous; allocating them first would strand a fresh subvolume beside an
                    // unrelated container that already owns this name.
                    if container_runtime_has_id(binary, runtime_name)? {
                        bail!("{display_name} container {runtime_name} already exists")
                    }
                    if let Some(network) = network
                        && container_network_is_homekhelper_owned(binary, network)? != Some(true)
                    {
                        bail!(
                            "container network {network} is not a verified HomeKhelper-managed network"
                        )
                    }
                    command.args(["create", "--pull", "never", "--name", runtime_name]);
                    command.arg("--label").arg(homekhelper_workload_label(id)?);
                    if let Some(network) = network {
                        command.args(["--network", network]);
                    }
                    for variable in environment {
                        command.arg("--env").arg(&variable.name);
                        command.env(&variable.name, &variable.value);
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
                        command.arg("--publish").arg(port.publish_argument());
                    }
                    for mount in tmpfs_mounts {
                        let mode = if mount.mount_path == "/tmp" {
                            "1777"
                        } else {
                            "0755"
                        };
                        command.arg("--tmpfs").arg(format!(
                            "{}:rw,noexec,nosuid,nodev,size={}m,mode={mode}",
                            mount.mount_path, mount.size_mib
                        ));
                    }
                    for volume in volumes {
                        let source = managed_volume_path(id, volume)?;
                        newly_created_volumes.extend(source.created);
                        let mode = if volume.read_only { ",readonly" } else { "" };
                        command.arg("--mount").arg(format!(
                            "type=bind,src={},dst={}{}",
                            source.path.display(),
                            volume.mount_path,
                            mode
                        ));
                    }
                    write_managed_container_seed_files(id, volumes, seed_files)?;
                    command.arg(image.expect("validated container image"));
                    command.args(container_command);
                }
                ContainerAction::Logs => {
                    command.args([
                        "logs",
                        "--tail",
                        "200",
                        runtime_name.expect("validated runtime name"),
                    ]);
                }
                ContainerAction::NetworkCreate => {
                    let network = id.expect("validated network id");
                    match container_network_is_homekhelper_owned(binary, network)? {
                        Some(true) => return Ok(String::new()),
                        Some(false) => {
                            bail!(
                                "container network {network} already exists but is not managed by HomeKhelper"
                            )
                        }
                        None => {}
                    }
                    command.args(homekhelper_network_create_arguments(network));
                }
                ContainerAction::NetworkRemove => {
                    let network = id.expect("validated network id");
                    // Network removal is used by rollback. A lost reply after a successful
                    // removal must not turn a retry into a false failure.
                    match container_network_is_homekhelper_owned(binary, network)? {
                        Some(true) => {}
                        Some(false) => {
                            bail!(
                                "refusing to remove container network {network}: it is not managed by HomeKhelper"
                            )
                        }
                        None => return Ok(String::new()),
                    }
                    command.args(["network", "rm", network]);
                }
                ContainerAction::NetworkConnect => {
                    let container = runtime_name.expect("validated runtime name");
                    let network = network.expect("validated network id");
                    let target =
                        container_runtime_action_target(container, resolved_runtime_id.as_deref());
                    if container_network_is_attached(binary, target, network)? {
                        return Ok(String::new());
                    }
                    command.args(["network", "connect", network, target]);
                }
                ContainerAction::NetworkDisconnect => {
                    let container = runtime_name.expect("validated runtime name");
                    let network = network.expect("validated network id");
                    let target =
                        container_runtime_action_target(container, resolved_runtime_id.as_deref());
                    if !container_network_is_attached(binary, target, network)? {
                        return Ok(String::new());
                    }
                    command.args(["network", "disconnect", network, target]);
                }
                ContainerAction::Start => {
                    let id = id.expect("validated container id");
                    let runtime_name = runtime_name.expect("validated runtime name");
                    let runtime_id = resolved_runtime_id.as_deref().unwrap_or(runtime_name);
                    let exists = container_runtime_target_exists(
                        binary,
                        runtime_name,
                        resolved_runtime_id.as_deref(),
                    )?;
                    let running = if exists {
                        container_runtime_is_running(binary, runtime_id)?
                    } else {
                        false
                    };
                    if container_action_already_satisfied(action, exists, running) {
                        return Ok(String::new());
                    }
                    if exists
                        && let Some(mount_units) =
                            managed_container_supervisor_mount_units(binary, runtime, id)?
                    {
                        start_supervised_container(id, runtime, runtime_id, &mount_units)?;
                        return Ok(String::new());
                    }
                    if exists {
                        command.args(["start", runtime_id]);
                    } else {
                        command.args(["start", runtime_name]);
                    }
                }
                ContainerAction::Stop => {
                    let id = id.expect("validated container id");
                    let runtime_name = runtime_name.expect("validated runtime name");
                    let runtime_id = resolved_runtime_id.as_deref().unwrap_or(runtime_name);
                    if let Some(expected_state) = expected_runtime_state {
                        verify_expected_container_state(
                            binary,
                            runtime,
                            runtime_name,
                            expected_runtime_id.unwrap_or(runtime_id),
                            expected_state,
                        )?;
                    }
                    let exists = container_runtime_target_exists(
                        binary,
                        runtime_name,
                        resolved_runtime_id.as_deref(),
                    )?;
                    if !exists {
                        return Ok(String::new());
                    }
                    let running = if exists {
                        container_runtime_is_running(binary, runtime_id)?
                    } else {
                        false
                    };
                    if container_action_already_satisfied(action, exists, running) {
                        #[cfg(target_os = "linux")]
                        if stop_supervised_container(id, runtime, runtime_id, running)? {
                            return Ok(String::new());
                        }
                        return Ok(String::new());
                    }
                    #[cfg(target_os = "linux")]
                    if stop_supervised_container(id, runtime, runtime_id, running)? {
                        return Ok(String::new());
                    }
                    command.args(["stop", "--time", "10", runtime_id]);
                }
                ContainerAction::Restart => {
                    let id = id.expect("validated container id");
                    let runtime_name = runtime_name.expect("validated runtime name");
                    if container_runtime_has_id(binary, runtime_name)? {
                        let runtime_id = container_runtime_full_id(binary, runtime, runtime_name)?;
                        if let Some(mount_units) =
                            managed_container_supervisor_mount_units(binary, runtime, id)?
                        {
                            start_supervised_container(id, runtime, &runtime_id, &mount_units)?;
                            return Ok(String::new());
                        }
                        command.args(["restart", "--time", "10", runtime_id.as_str()]);
                    } else {
                        command.args(["restart", "--time", "10", runtime_name]);
                    }
                }
                ContainerAction::Remove => {
                    let id = id.expect("validated container id");
                    let runtime_name = runtime_name.expect("validated runtime name");
                    let runtime_id = resolved_runtime_id.as_deref().unwrap_or(runtime_name);
                    if let Some(expected_state) = expected_runtime_state {
                        verify_expected_container_state(
                            binary,
                            runtime,
                            runtime_name,
                            expected_runtime_id.unwrap_or(runtime_id),
                            expected_state,
                        )?;
                    }
                    let exists = container_runtime_target_exists(
                        binary,
                        runtime_name,
                        resolved_runtime_id.as_deref(),
                    )?;
                    if !exists {
                        return Ok(String::new());
                    }
                    #[cfg(target_os = "linux")]
                    if remove_supervised_container(binary, id, runtime, runtime_id)? {
                        return Ok(String::new());
                    }
                    if container_action_already_satisfied(action, exists, false) {
                        return Ok(String::new());
                    }
                    command.args(["rm", "--force", runtime_id]);
                }
                ContainerAction::Rename => {
                    let id = id.expect("validated container id");
                    let _stable_workload_id = id;
                    let runtime_id = resolved_runtime_id
                        .as_deref()
                        .context("container identity was not captured before rename")?;
                    if let Some(expected_state) = expected_runtime_state {
                        verify_expected_container_state(
                            binary,
                            runtime,
                            id,
                            runtime_id,
                            expected_state,
                        )?;
                    }
                    command.args([
                        "rename",
                        runtime_id,
                        new_id.expect("validated new container id"),
                    ]);
                }
            };
            run_container_runtime_command(
                command,
                command_timeout,
                display_name,
                "lifecycle command",
            )
        })();
        if rollback_after_failure && result.is_err() {
            // A failed/lost runtime response does not prove that `create` failed. Query the fixed
            // runtime before deleting fresh subvolumes; if the workload exists or its state
            // cannot be inspected, retain its data and return an explicit ambiguous outcome.
            let absence_confirmed =
                container_id_for_rollback
                    .as_deref()
                    .is_some_and(|container_id| {
                        container_absence_allows_volume_rollback(container_runtime_has_id(
                            binary,
                            container_id,
                        ))
                    });
            if !absence_confirmed {
                return Err(result.expect_err("checked failed container operation").context(
                    "managed volumes were retained because container creation may have succeeded; inspect the runtime before retrying",
                ));
            }
            if let Err(cleanup_error) =
                rollback_newly_created_managed_volumes(&newly_created_volumes)
            {
                let operation_error = result.expect_err("checked failed container operation");
                return Err(operation_error.context(format!(
                    "cleanup of newly created managed volumes also failed: {cleanup_error:#}"
                )));
            }
        }
        result
    }

    fn manage_openvscode(&self, request: OpenVsCodeCommand<'_>) -> Result<String> {
        let binary = match request.runtime {
            ContainerRuntime::Docker => "/usr/bin/docker",
            ContainerRuntime::Podman => "/usr/bin/podman",
        };
        match request.action {
            OpenVsCodeAction::Create { id, image } => {
                let workspace = checked_openvscode_workspace(
                    request.workspace_root,
                    *id,
                    request.uid,
                    request.gid,
                )?;
                let container = openvscode_container_id(*id);
                let network = openvscode_network_id(*id);
                run_openvscode_stage(
                    binary,
                    openvscode_network_create_argv(&network),
                    "network_create",
                )?;
                if let Err(error) = run_openvscode_stage(
                    binary,
                    openvscode_create_argv(
                        &container,
                        &network,
                        image,
                        &workspace,
                        request.uid,
                        request.gid,
                    ),
                    "container_create",
                ) {
                    let _ = run_openvscode_argv(
                        binary,
                        vec!["network".into(), "rm".into(), network.into()],
                    );
                    return Err(error).context("create isolated OpenVSCode container");
                }
                if let Err(error) = run_openvscode_stage(
                    binary,
                    vec!["start".into(), container.clone().into()],
                    "container_start",
                ) {
                    let _ = run_openvscode_argv(
                        binary,
                        vec!["rm".into(), "--force".into(), container.into()],
                    );
                    let _ = run_openvscode_argv(
                        binary,
                        vec!["network".into(), "rm".into(), network.into()],
                    );
                    return Err(error).context("start OpenVSCode container");
                }
                match openvscode_container_endpoint(binary, *id) {
                    Ok(endpoint) => serde_json::to_string(&endpoint)
                        .context("encode isolated OpenVSCode endpoint"),
                    Err(error) => {
                        let _ = run_openvscode_argv(
                            binary,
                            vec!["rm".into(), "--force".into(), container.into()],
                        );
                        let _ = run_openvscode_argv(
                            binary,
                            vec!["network".into(), "rm".into(), network.into()],
                        );
                        Err(error).context("resolve isolated OpenVSCode endpoint")
                    }
                }
            }
            OpenVsCodeAction::Stop { id } => {
                let container = openvscode_container_id(*id);
                run_openvscode_argv(
                    binary,
                    vec!["stop".into(), "--time".into(), "5".into(), container.into()],
                )?;
                Ok(String::new())
            }
            OpenVsCodeAction::Remove { id } => {
                let container = openvscode_container_id(*id);
                let remove = run_openvscode_argv(
                    binary,
                    vec!["rm".into(), "--force".into(), container.into()],
                );
                let network_remove = run_openvscode_argv(
                    binary,
                    vec![
                        "network".into(),
                        "rm".into(),
                        openvscode_network_id(*id).into(),
                    ],
                );
                remove.context("remove OpenVSCode container")?;
                network_remove.context("remove isolated OpenVSCode network")?;
                Ok(String::new())
            }
        }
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

    fn create_md_raid(&self, command: &MdRaidCreateCommand) -> Result<()> {
        create_linux_md_raid(command)
    }

    fn assemble_md_raid(&self, command: &MdRaidAssembleCommand) -> Result<()> {
        assemble_linux_md_raid(command)
    }

    fn mount_storage(&self, command: &StorageMountCommand) -> Result<PathBuf> {
        mount_managed_storage(command)
    }

    fn unmount_storage(&self, command: &StorageUnmountCommand) -> Result<bool> {
        unmount_managed_storage(command)
    }

    fn recover_storage_mount(
        &self,
        command: &homekhelper_privileged::StorageMountRecoveryCommand,
    ) -> Result<(PathBuf, bool)> {
        recover_managed_storage_mount(command)
    }

    fn list_storage_mounts(&self) -> Result<Vec<ManagedStorageMount>> {
        list_managed_storage_mounts()
    }

    fn inspect_btrfs_mount(&self, id: &str) -> Result<BtrfsMountDiagnostics> {
        inspect_registered_btrfs_mount(id)
    }

    fn format_luks(&self, command: &LuksFormatCommand) -> Result<()> {
        verify_luks_device_identity(&command.device, &command.device_identity)?;
        ensure_storage_device_is_unmounted(&command.device)?;
        ensure_luks_device_has_no_holders(&command.device)?;
        let mapper = command.mapper_name();
        let status = luks_mapper_status(&command.device, &command.device_identity, &mapper)?;
        if status {
            bail!("cannot format a device while its HomeKhelper mapper is open")
        }
        let mut child = system_command("/usr/sbin/cryptsetup")
            .args([
                "luksFormat",
                "--batch-mode",
                "--type",
                "luks2",
                "--key-file",
                "-",
                "--",
            ])
            .arg(&command.device)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("start fixed LUKS formatter")?;
        write_luks_key(&mut child, &command.key.0)?;
        if !child
            .wait()
            .context("wait for fixed LUKS formatter")?
            .success()
        {
            bail!("LUKS formatting command failed")
        }
        Ok(())
    }

    fn open_luks(&self, command: &LuksOpenCommand) -> Result<bool> {
        verify_luks_device_identity(&command.device, &command.device_identity)?;
        let already_open =
            luks_mapper_status(&command.device, &command.device_identity, &command.mapper)?;
        if already_open {
            return Ok(true);
        }
        ensure_storage_device_is_unmounted(&command.device)?;
        ensure_luks_device_has_no_holders(&command.device)?;
        let mut child = system_command("/usr/sbin/cryptsetup")
            .args(["open", "--type", "luks", "--key-file", "-", "--"])
            .arg(&command.device)
            .arg(&command.mapper)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .context("start fixed LUKS opener")?;
        write_luks_key(&mut child, &command.key.0)?;
        if !child
            .wait()
            .context("wait for fixed LUKS opener")?
            .success()
        {
            bail!("LUKS open command failed")
        }
        if !luks_mapper_status(&command.device, &command.device_identity, &command.mapper)? {
            bail!("LUKS mapper did not become active")
        }
        Ok(false)
    }

    fn open_luks_and_mount(
        &self,
        command: &LuksOpenAndMountCommand,
    ) -> Result<(PathBuf, bool, bool)> {
        verify_luks_device_identity(&command.device, &command.device_identity)?;
        let existing_mount = list_managed_storage_mounts()?
            .into_iter()
            .find(|mount| mount.id == command.mount.id);
        if existing_mount.as_ref().is_some_and(|mount| {
            mount.filesystem_uuid != command.mount.filesystem_uuid
                || mount.filesystem != command.mount.filesystem
        }) {
            bail!("storage mount id is already registered to a different encrypted filesystem")
        }
        let already_mounted = existing_mount.as_ref().is_some_and(|mount| mount.mounted);
        let already_open = self.open_luks(&LuksOpenCommand {
            device: command.device.clone(),
            device_identity: command.device_identity.clone(),
            mapper: command.mapper.clone(),
            key: command.key.clone(),
        })?;
        let result = (|| {
            verify_luks_filesystem_matches_mount(command)?;
            if existing_mount.is_some() {
                recover_managed_storage_mount(&StorageMountRecoveryCommand {
                    id: command.mount.id.clone(),
                })
                .map(|(mount_path, _)| mount_path)
            } else {
                mount_managed_storage(&command.mount)
            }
        })();
        match result {
            Ok(mount_path) => Ok((mount_path, already_open, already_mounted)),
            Err(error) if already_open => Err(error).context(
                "encrypted filesystem was already open; mount failed and the mapper was left open",
            ),
            Err(error) => match self.close_luks(&LuksCloseCommand {
                device: command.device.clone(),
                device_identity: command.device_identity.clone(),
                mapper: command.mapper.clone(),
            }) {
                Ok(_) => {
                    Err(error).context("encrypted mount failed; newly opened mapper was closed")
                }
                Err(rollback_error) => Err(error).context(format!(
                    "encrypted mount failed and mapper rollback also failed: {rollback_error:#}"
                )),
            },
        }
    }

    fn close_luks(&self, command: &LuksCloseCommand) -> Result<bool> {
        verify_luks_device_identity(&command.device, &command.device_identity)?;
        if !luks_mapper_status(&command.device, &command.device_identity, &command.mapper)? {
            return Ok(true);
        }
        let mapper_device = Path::new("/dev/mapper").join(&command.mapper);
        ensure_storage_device_is_unmounted(&mapper_device)?;
        ensure_luks_device_has_no_holders(&mapper_device)?;
        let status = system_command("/usr/sbin/cryptsetup")
            .args(["close", "--", &command.mapper])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .context("close fixed HomeKhelper LUKS mapper")?;
        if !status.success() {
            bail!("LUKS close command failed")
        }
        if luks_mapper_status(&command.device, &command.device_identity, &command.mapper)? {
            bail!("LUKS mapper remained active after close")
        }
        Ok(false)
    }

    fn luks_status(&self, command: &LuksStatusCommand) -> Result<bool> {
        verify_luks_device_identity(&command.device, &command.device_identity)?;
        luks_mapper_status(&command.device, &command.device_identity, &command.mapper)
    }

    #[cfg(target_os = "linux")]
    fn rotate_luks_key(&self, command: &LuksRotateKeyCommand) -> Result<()> {
        with_luks_boot_registry_lock(|| rotate_luks_key_locked(command))
    }

    #[cfg(target_os = "linux")]
    fn enroll_luks_recovery_key(&self, command: &LuksEnrollRecoveryKeyCommand) -> Result<()> {
        verify_luks_device_identity(&command.device, &command.device_identity)?;
        ensure_storage_device_is_unmounted(&command.device)?;
        ensure_luks_device_has_no_holders(&command.device)?;
        if command.current_key.0 == command.recovery_key.0 {
            bail!("recovery LUKS key must differ from the current key")
        }
        if !test_luks_key(
            &command.device,
            &command.device_identity,
            &command.current_key.0,
        )? {
            bail!("current LUKS key is invalid")
        }
        // A lost response is safe to retry. Require the current key on every retry, then
        // confirm the recovery credential is present before reporting the desired state.
        if test_luks_key(
            &command.device,
            &command.device_identity,
            &command.recovery_key.0,
        )? {
            return Ok(());
        }
        add_luks_key(
            &command.device,
            &command.device_identity,
            &command.current_key.0,
            &command.recovery_key.0,
        )?;
        if !test_luks_key(
            &command.device,
            &command.device_identity,
            &command.recovery_key.0,
        )? {
            bail!("recovery LUKS key verification failed; the current key remains usable")
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn remove_luks_recovery_key(&self, command: &LuksRemoveRecoveryKeyCommand) -> Result<()> {
        verify_luks_device_identity(&command.device, &command.device_identity)?;
        ensure_storage_device_is_unmounted(&command.device)?;
        ensure_luks_device_has_no_holders(&command.device)?;
        if command.current_key.0 == command.recovery_key.0 {
            bail!("recovery LUKS key must differ from the current key")
        }
        remove_luks_recovery_key_slots(
            &command.device,
            &command.device_identity,
            &command.current_key.0,
            &command.recovery_key.0,
        )
    }

    #[cfg(target_os = "linux")]
    fn rotate_luks_recovery_key(&self, command: &LuksRotateRecoveryKeyCommand) -> Result<()> {
        verify_luks_device_identity(&command.device, &command.device_identity)?;
        ensure_storage_device_is_unmounted(&command.device)?;
        ensure_luks_device_has_no_holders(&command.device)?;
        rotate_luks_recovery_key_slots(
            &command.device,
            &command.device_identity,
            &command.current_key.0,
            &command.old_recovery_key.0,
            &command.new_recovery_key.0,
        )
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

    #[cfg(target_os = "linux")]
    fn fence_libvirt_node(&self, command: &LibvirtFenceCommand) -> Result<LibvirtFenceReceipt> {
        let backend = LibvirtFenceBackend {
            config_path: Path::new(LIBVIRT_FENCING_CONFIG_FILE),
            ledger_path: Path::new(LIBVIRT_FENCING_RECEIPTS_FILE),
            lock_path: Path::new(LIBVIRT_FENCING_LOCK_FILE),
            trust_path: Path::new(LIBVIRT_FENCING_TRUST_FILE),
            virsh: Path::new(LIBVIRT_VIRSH_PATH),
            owner_uid: 0,
            now_unix_seconds: unix_time_seconds()?,
        };
        fence_libvirt_domain_with(command, &backend)
    }

    #[cfg(target_os = "linux")]
    fn verify_libvirt_fence(&self, command: &LibvirtFenceCommand) -> Result<LibvirtFenceReceipt> {
        let backend = LibvirtFenceBackend {
            config_path: Path::new(LIBVIRT_FENCING_CONFIG_FILE),
            ledger_path: Path::new(LIBVIRT_FENCING_RECEIPTS_FILE),
            lock_path: Path::new(LIBVIRT_FENCING_LOCK_FILE),
            trust_path: Path::new(LIBVIRT_FENCING_TRUST_FILE),
            virsh: Path::new(LIBVIRT_VIRSH_PATH),
            owner_uid: 0,
            now_unix_seconds: unix_time_seconds()?,
        };
        verify_libvirt_fence_with(command, &backend)
    }

    #[cfg(target_os = "linux")]
    fn check_libvirt_authority(&self, command: &LibvirtAuthorityCheckCommand) -> Result<()> {
        let backend = LibvirtFenceBackend {
            config_path: Path::new(LIBVIRT_FENCING_CONFIG_FILE),
            ledger_path: Path::new(LIBVIRT_FENCING_RECEIPTS_FILE),
            lock_path: Path::new(LIBVIRT_FENCING_LOCK_FILE),
            trust_path: Path::new(LIBVIRT_FENCING_TRUST_FILE),
            virsh: Path::new(LIBVIRT_VIRSH_PATH),
            owner_uid: 0,
            now_unix_seconds: unix_time_seconds()?,
        };
        check_libvirt_authority_with(command, &backend)
    }

    fn run_generation_job(&self, job_id: uuid::Uuid) -> Result<()> {
        let unit = format!("homekhelper-buildd@{job_id}.service");
        let status = system_command("/usr/bin/systemctl")
            // The generation worker can hash and publish a large signed payload. Queue the
            // oneshot and let the daemon report its durable job state instead of holding the
            // privileged socket request open until the entire installation finishes.
            .args(["start", "--no-block", &unit])
            .status()
            .context("queue signed generation deployment job")?;
        if !status.success() {
            bail!("signed generation deployment job could not be queued")
        }
        Ok(())
    }

    fn refresh_core_release(&self, tag: &str, target: &str) -> Result<()> {
        // Network access for the GitHub request lives only in this dedicated, sandboxed
        // one-shot. The helper passes a validated semantic-version tag as a systemd instance;
        // repository, URL, corec path, target, and snapshot path are fixed by packaged units.
        let unit = match target {
            "linux-x86_64" => format!("homekhelper-core-release-refresh@{tag}.service"),
            "linux-aarch64" => {
                format!("homekhelper-core-release-refresh-arm64@{tag}.service")
            }
            _ => bail!("core release refresh target is unsupported"),
        };
        run_podman_systemctl(&["start", &unit], Duration::from_secs(110))
            .context("run the isolated HomeKhelper GitHub release verifier")
    }

    #[cfg(target_os = "linux")]
    fn prepare_core_release(
        &self,
        job_id: uuid::Uuid,
        tag: &str,
        target: &str,
    ) -> Result<uuid::Uuid> {
        use std::os::unix::fs::MetadataExt;

        let version = tag.strip_prefix('v').unwrap_or_default();
        if tag.len() > 128 || version.contains('+') || semver::Version::parse(version).is_err() {
            bail!("core release preparation tag is invalid")
        }
        let unit_template = match target {
            "linux-x86_64" => "homekhelper-core-release-prepare",
            "linux-aarch64" => "homekhelper-core-release-prepare-arm64",
            _ => bail!("core release preparation target is unsupported"),
        };

        let prepared_root = Path::new(CORE_RELEASE_PREPARED_ROOT);
        validate_privileged_state_parent(
            &Path::new(PRIVILEGED_STATE_DIRECTORY).join(".check"),
            true,
        )?;
        match fs::symlink_metadata(prepared_root) {
            Ok(metadata)
                if metadata.is_dir()
                    && !metadata.file_type().is_symlink()
                    && metadata.uid() == 0
                    && metadata.mode() & 0o777 == 0o700 => {}
            Ok(_) => bail!("core release candidate root has unsafe ownership or permissions"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(prepared_root).context("create root-only core release directory")?;
                fs::set_permissions(prepared_root, fs::Permissions::from_mode(0o700))?;
                sync_directory(
                    prepared_root
                        .parent()
                        .context("core release root has no parent")?,
                )?;
            }
            Err(error) => return Err(error).context("inspect core release candidate root"),
        }
        prune_expired_core_release_candidates(prepared_root, job_id)?;

        let job_directory = prepared_root.join(job_id.to_string());
        let candidate = job_directory.join("generation");
        if let Ok(metadata) = fs::symlink_metadata(&candidate) {
            if !metadata.is_dir()
                || metadata.file_type().is_symlink()
                || metadata.uid() != 0
                || metadata.mode() & 0o077 != 0
            {
                bail!("existing core release candidate has unsafe metadata")
            }
            if let Ok(id) = read_root_core_release_candidate_id(&candidate) {
                return Ok(id);
            }
        }
        if let Ok(metadata) = fs::symlink_metadata(&job_directory) {
            if !metadata.is_dir()
                || metadata.file_type().is_symlink()
                || metadata.uid() != 0
                || metadata.mode() & 0o077 != 0
            {
                bail!("existing core release job staging directory has unsafe metadata")
            }
            fs::remove_dir_all(&job_directory)
                .context("remove incomplete root-owned core release candidate")?;
        }
        fs::create_dir(&job_directory).context("create root-only core release job directory")?;
        fs::set_permissions(&job_directory, fs::Permissions::from_mode(0o700))?;

        let env_root = Path::new(CORE_RELEASE_PREPARE_ENV_ROOT);
        match fs::symlink_metadata(env_root) {
            Ok(metadata)
                if metadata.is_dir()
                    && !metadata.file_type().is_symlink()
                    && metadata.uid() == 0
                    && metadata.mode() & 0o777 == 0o700 => {}
            Ok(_) => bail!("core release service environment directory is unsafe"),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(env_root).context("create private core release env directory")?;
                fs::set_permissions(env_root, fs::Permissions::from_mode(0o700))?;
            }
            Err(error) => return Err(error).context("inspect core release service environment"),
        }
        let env_path = env_root.join(format!("{job_id}.env"));
        let env = format!("HOMEKHELPER_CORE_RELEASE_TAG={tag}\n");
        write_root_owned_atomic(&env_path, env.as_bytes(), 0o600)
            .context("write private core release service parameters")?;
        let unit = format!("{unit_template}@{job_id}.service");
        let start = run_podman_systemctl(&["start", &unit], Duration::from_secs(8 * 60));
        let remove_env = fs::remove_file(&env_path);
        start.context("run the isolated root-pinned core release preparer")?;
        remove_env.context("remove private core release service parameters")?;
        let generation_id = read_root_core_release_candidate_id(&candidate)?;
        Ok(generation_id)
    }

    fn list_managed_volume_roots(&self) -> Result<Vec<ManagedVolumeRoot>> {
        list_managed_volume_roots()
    }

    fn list_managed_volume_copies(
        &self,
        container: &str,
    ) -> Result<Vec<ManagedVolumeCopyReceiptSummary>> {
        list_managed_volume_copies(container)
    }

    fn register_managed_volume_root(
        &self,
        id: &str,
        mount_path: &Path,
    ) -> Result<ManagedVolumeRoot> {
        register_managed_volume_root(id, mount_path)
    }

    fn unregister_managed_volume_root(&self, id: &str) -> Result<()> {
        unregister_managed_volume_root(id)
    }

    fn preflight_managed_volume_copy(&self, copy: &ManagedVolumeCopy) -> Result<()> {
        preflight_managed_volume_copy(copy)
    }

    fn copy_managed_volume(&self, copy: &ManagedVolumeCopy) -> Result<String> {
        copy_managed_volume(copy)
    }

    fn recover_managed_volume_copies(&self, recovery: &ManagedVolumeCopyRecovery) -> Result<usize> {
        recover_managed_volume_copies(recovery)
    }

    fn rollback_managed_volume_copy(&self, rollback: &ManagedVolumeCopyRollback) -> Result<bool> {
        rollback_managed_volume_copy(rollback)
    }

    fn retire_managed_volume(&self, retirement: &ManagedVolumeRetirement) -> Result<()> {
        retire_managed_volume(retirement)
    }

    fn create_managed_backup_snapshot(
        &self,
        source: &ManagedBackupVolumeSource,
        lease_id: &str,
    ) -> Result<ManagedBackupSnapshotLease> {
        create_managed_backup_snapshot(source, lease_id)
    }

    fn create_managed_state_backup_snapshot(
        &self,
        root: ManagedTreeBackupRoot,
        lease_id: &str,
    ) -> Result<ManagedBackupSnapshotLease> {
        create_managed_state_backup_snapshot(root, lease_id)
    }

    fn release_managed_state_backup_snapshot(&self, lease_id: &str) -> Result<bool> {
        release_managed_state_backup_snapshot(lease_id)
    }

    fn release_managed_backup_snapshot(&self, lease_id: &str) -> Result<bool> {
        release_managed_backup_snapshot(lease_id)
    }

    fn list_managed_backup_snapshots(&self) -> Result<Vec<ManagedBackupSnapshotLeaseSummary>> {
        list_managed_backup_snapshots()
    }

    fn list_untracked_managed_backup_snapshots(
        &self,
    ) -> Result<Vec<ManagedBackupSnapshotOrphanSummary>> {
        list_untracked_managed_backup_snapshots()
    }

    fn cleanup_managed_backup_snapshot(
        &self,
        cleanup: &ManagedBackupSnapshotCleanup,
    ) -> Result<bool> {
        cleanup_managed_backup_snapshot(cleanup)
    }

    fn prepare_managed_backup_volume_restore(
        &self,
        target: &ManagedBackupVolumeRestore,
        restore_id: &str,
    ) -> Result<ManagedBackupVolumeRestoreLease> {
        prepare_managed_backup_volume_restore(target, restore_id)
    }

    fn commit_managed_backup_volume_restore(
        &self,
        target: &ManagedBackupVolumeRestore,
        restore_id: &str,
        job_id: &str,
        version: &str,
        confirmation: &str,
    ) -> Result<()> {
        commit_managed_backup_volume_restore(target, restore_id, job_id, version, confirmation)
    }

    fn finalize_managed_backup_volume_restore(
        &self,
        target: &ManagedBackupVolumeRestore,
        restore_id: &str,
    ) -> Result<()> {
        finalize_managed_backup_volume_restore(target, restore_id)
    }

    fn abort_managed_backup_volume_restore(
        &self,
        target: &ManagedBackupVolumeRestore,
        restore_id: &str,
    ) -> Result<bool> {
        abort_managed_backup_volume_restore(target, restore_id)
    }

    fn resume_managed_backup_volume_restore(
        &self,
        target: &ManagedBackupVolumeRestore,
        restore_id: &str,
    ) -> Result<()> {
        resume_managed_backup_volume_restore(target, restore_id)
    }

    fn list_managed_backup_volume_restores(
        &self,
    ) -> Result<Vec<ManagedBackupVolumeRestoreSummary>> {
        list_managed_backup_volume_restores()
    }

    fn list_host_directory(&self, path: &Path) -> Result<Vec<HostFilesystemEntry>> {
        homekhelper_privileged::hostfs::list(path)
    }

    fn read_host_text_file(&self, path: &Path) -> Result<String> {
        homekhelper_privileged::hostfs::read_text(path)
    }

    fn write_host_text_file(&self, path: &Path, content: &str) -> Result<usize> {
        homekhelper_privileged::hostfs::write_text(path, content)
    }

    fn create_host_archive(&self, request: &HostFilesystemArchiveRequest) -> Result<(usize, u64)> {
        homekhelper_privileged::hostfs::create_archive(request)
    }
}

pub(crate) fn managed_shared_scope_locks_from_mounts(output: &str) -> Result<Vec<String>> {
    let mounts: Option<Vec<ContainerRuntimeMount>> = serde_json::from_str(output)
        .context("parse runtime mount inventory for shared-volume lock")?;
    let roots = configured_managed_volume_roots()?;
    let mut scopes = BTreeSet::new();
    for mount in mounts.unwrap_or_default() {
        let source = Path::new(&mount.source);
        if !source.is_absolute() {
            continue;
        }
        let Some(root) = roots
            .values()
            .filter(|root| source.starts_with(root))
            .max_by_key(|root| root.components().count())
        else {
            continue;
        };
        let relative = source.strip_prefix(root)?;
        let components = relative.components().collect::<Vec<_>>();
        if let [
            Component::Normal(shared_root),
            Component::Normal(scope),
            Component::Normal(_),
        ] = components.as_slice()
            && *shared_root == std::ffi::OsStr::new(".homekhelper-shared")
        {
            let scope = scope.to_string_lossy().into_owned();
            if !valid_container_component(&scope) {
                bail!("runtime reports an invalid HomeKhelper shared-volume scope")
            }
            scopes.insert(scope);
        }
    }
    Ok(scopes.into_iter().collect())
}
