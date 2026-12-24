//! Dispatch.

use super::*;

/// Apply a request and produce the deliberately small transport response.
pub fn handle_request(
    request: &PrivilegedRequest,
    paths: &HelperPaths,
    actions: &dyn SystemActions,
) -> PrivilegedResponse {
    match request {
        PrivilegedRequest::SetPodmanRuntimeEnabled { enabled } => {
            match actions.set_podman_runtime_enabled(*enabled) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::InspectSystemPackages { package_sets } => {
            match validate_system_package_sets(package_sets)
                .and_then(|()| actions.inspect_system_packages(package_sets))
            {
                Ok(package_sets) => PrivilegedResponse::SystemPackages { package_sets },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ListSystemPackages {
            query,
            offset,
            limit,
        } => {
            match validate_system_package_query(query, *offset, *limit)
                .and_then(|()| actions.list_system_packages(query, *offset, *limit))
            {
                Ok(packages) => PrivilegedResponse::SystemPackageInventory { packages },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ApplySystemPackages {
            action,
            package_sets,
            confirmation,
        } => {
            let result = validate_system_package_sets(package_sets).and_then(|()| {
                let expected = system_package_confirmation(*action, package_sets);
                if confirmation != &expected {
                    bail!("system package plan confirmation does not match the selected packages")
                }
                actions.apply_system_packages(*action, package_sets)
            });
            match result {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ApplySystemPackageNames {
            action,
            operation_id,
            packages,
            confirmation,
        } => {
            let result = validate_system_package_names(packages).and_then(|()| {
                if operation_id.is_nil() {
                    bail!("system package operation id is invalid")
                }
                let expected = system_package_names_confirmation(*action, packages);
                if confirmation != &expected {
                    bail!("system package plan confirmation does not match the selected packages")
                }
                actions.apply_system_package_names(*action, *operation_id, packages)
            });
            match result {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::EncryptTpmCredential { plaintext } => {
            let mut plaintext = match plaintext.decode(MAX_TPM_CREDENTIAL_BYTES) {
                Ok(value) => value,
                Err(error) => {
                    return PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    };
                }
            };
            let result = actions.encrypt_tpm_credential(&plaintext);
            use zeroize::Zeroize;
            plaintext.zeroize();
            match result {
                Ok(mut ciphertext) if ciphertext.len() <= MAX_TPM_CIPHERTEXT_BYTES => {
                    let payload = TpmCredentialPayload::from_bytes(&ciphertext);
                    ciphertext.zeroize();
                    PrivilegedResponse::TpmCredential { payload }
                }
                Ok(mut ciphertext) => {
                    ciphertext.zeroize();
                    PrivilegedResponse::Rejected {
                        message: "TPM ciphertext exceeds its size limit".into(),
                    }
                }
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::DecryptTpmCredential { ciphertext } => {
            let mut ciphertext = match ciphertext.decode(MAX_TPM_CIPHERTEXT_BYTES) {
                Ok(value) => value,
                Err(error) => {
                    return PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    };
                }
            };
            let result = actions.decrypt_tpm_credential(&ciphertext);
            use zeroize::Zeroize;
            ciphertext.zeroize();
            match result {
                Ok(mut plaintext) if plaintext.len() <= MAX_TPM_CREDENTIAL_BYTES => {
                    let payload = TpmCredentialPayload::from_bytes(&plaintext);
                    plaintext.zeroize();
                    PrivilegedResponse::TpmCredential { payload }
                }
                Ok(mut plaintext) => {
                    plaintext.zeroize();
                    PrivilegedResponse::Rejected {
                        message: "TPM plaintext exceeds its size limit".into(),
                    }
                }
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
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
        PrivilegedRequest::SyncUnixUser { account } => match validate_unix_user_apply(account) {
            Ok(()) => match actions.sync_unix_user(account) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::EnsureUnixUserIdentity {
            username,
            display_name,
        } => {
            if !valid_unix_identity_username(username) || !valid_unix_display_name(display_name) {
                return PrivilegedResponse::Rejected {
                    message: "HomeKhelper Unix account identity is invalid".into(),
                };
            }
            match actions.ensure_unix_user_identity(username, display_name) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::EnsureUnixGroup { name } => {
            if !valid_homekhelper_group(name) {
                return PrivilegedResponse::Rejected {
                    message: "HomeKhelper group name is invalid".into(),
                };
            }
            match actions.ensure_unix_group(name) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::RemoveUnixGroup { name } => {
            if !valid_homekhelper_group(name) {
                return PrivilegedResponse::Rejected {
                    message: "HomeKhelper group name is invalid".into(),
                };
            }
            match actions.remove_unix_group(name) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::SetUnixGroupMembership {
            username,
            group,
            member,
        } => {
            if !samba_username(username) || !valid_homekhelper_group(group) {
                return PrivilegedResponse::Rejected {
                    message: "HomeKhelper Unix membership identity is invalid".into(),
                };
            }
            match actions.set_unix_group_membership(username, group, *member) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::SetUnixSshPublicKey {
            username,
            public_key,
        } => {
            if !samba_username(username) || !valid_unix_ssh_public_key(public_key) {
                return PrivilegedResponse::Rejected {
                    message: "HomeKhelper SSH public key is invalid".into(),
                };
            }
            match actions.set_unix_ssh_public_key(username, public_key) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::SetSambaAccountEnabled {
            username,
            previous_enabled,
            enabled,
        } => {
            if !samba_username(username) {
                return PrivilegedResponse::Rejected {
                    message: "Samba account username is invalid".into(),
                };
            }
            if previous_enabled == enabled {
                return PrivilegedResponse::Rejected {
                    message: "Samba account state transition must change state".into(),
                };
            }
            match actions.set_samba_account_enabled(username, *previous_enabled, *enabled) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::RemoveSambaAccounts { usernames } => {
            match validate_samba_account_removals(usernames) {
                Ok(()) => match actions.remove_samba_accounts(usernames) {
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
        PrivilegedRequest::ApplyExternalFirewall { bindings } => {
            match apply_external_firewall(bindings, actions) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::CheckExternalFirewall { bindings } => {
            match check_external_firewall(bindings, actions) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ApplyExternalNftables { bindings } => {
            match apply_external_nftables(bindings, actions) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::CheckExternalNftables { bindings } => {
            match check_external_nftables(bindings, actions) {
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
        PrivilegedRequest::ApplyOpenVpnClientDns {
            id,
            resolvers,
            domains,
        } => {
            let request = OpenVpnClientDnsApply {
                id: id.clone(),
                resolvers: resolvers.clone(),
                domains: domains.clone(),
            };
            match validate_openvpn_client_dns(&request) {
                Ok(()) => match actions
                    .apply_openvpn_client_dns(&request, &paths.openvpn_runtime_directory)
                {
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
        PrivilegedRequest::ClearOpenVpnClientDns { id } => {
            match validate_openvpn_remove(std::slice::from_ref(id)) {
                Ok(()) => {
                    match actions.clear_openvpn_client_dns(id, &paths.openvpn_runtime_directory) {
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
        PrivilegedRequest::ApplyTailnetDns { settings } => match validate_tailnet_dns(settings) {
            Ok(()) => match actions.apply_tailnet_dns(settings) {
                Ok(()) => PrivilegedResponse::Applied,
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::ClearTailnetDns => match actions.clear_tailnet_dns() {
            Ok(()) => PrivilegedResponse::Applied,
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::Container {
            runtime,
            action,
            id,
            runtime_name,
            new_id,
            image,
            devices,
            ports,
            volumes,
            environment,
            seed_files,
            tmpfs_mounts,
            command,
            network,
            confirmation,
            expected_runtime_id,
            expected_runtime_state,
        } => {
            let runtime_name =
                resolve_container_runtime_name(action, id.as_deref(), runtime_name.as_deref());
            match validate_container_environment(environment).and_then(|()| {
                if matches!(
                    action,
                    ContainerAction::NetworkCreate | ContainerAction::NetworkRemove
                ) && runtime_name.is_some()
                {
                    bail!("runtime container name is invalid for network operations")
                }
                if !matches!(action, ContainerAction::Create)
                    && (!environment.is_empty() || !seed_files.is_empty() || !tmpfs_mounts.is_empty())
                {
                    bail!("container environment, seed files, and tmpfs mounts are only valid during create")
                }
                validate_container_command(command, matches!(action, ContainerAction::Create))?;
                validate_container_seed_files(seed_files, volumes, matches!(action, ContainerAction::Create))?;
                validate_container_tmpfs_mounts(tmpfs_mounts, matches!(action, ContainerAction::Create))?;
                if let Some(expected_runtime_id) = expected_runtime_id.as_deref() {
                    if !matches!(
                        action,
                        ContainerAction::Start
                            | ContainerAction::Stop
                            | ContainerAction::Remove
                            | ContainerAction::Rename
                            | ContainerAction::NetworkConnect
                            | ContainerAction::NetworkDisconnect
                    ) {
                        bail!("expected runtime ID is only valid for start, stop, remove, rename, or network connect/disconnect")
                    }
                    validate_expected_container_runtime_id(expected_runtime_id)?;
                }
                validate_container_runtime_state_precondition(
                    action,
                    expected_runtime_id.as_deref(),
                    expected_runtime_state.as_ref(),
                )?;
                if let Some(name) = runtime_name.as_deref()
                    && !valid_container_identifier(name)
                {
                    bail!("invalid runtime container name")
                }
                validate_container_request_with_new_id_and_confirmation(
                    action,
                    id.as_deref(),
                    new_id.as_deref(),
                    image.as_deref(),
                    devices,
                    ports,
                    volumes,
                    command,
                    network.as_deref(),
                    confirmation.as_deref(),
                )
            }) {
                Ok(()) => {
                    match actions.manage_container(ContainerCommand {
                        runtime,
                        action,
                        workload_id: id.as_deref(),
                        runtime_name: runtime_name.as_deref(),
                        new_id: new_id.as_deref(),
                        image: image.as_deref(),
                        devices,
                        ports,
                        volumes,
                        environment,
                        seed_files,
                        tmpfs_mounts,
                        command,
                        network: network.as_deref(),
                        confirmation: confirmation.as_deref(),
                        expected_runtime_id: expected_runtime_id.as_deref(),
                        expected_runtime_state: expected_runtime_state.as_ref(),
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
            }
        }
        PrivilegedRequest::PurgeManagedVolumes {
            runtime,
            request_id,
            container,
            volumes,
            confirmation,
        } => match validate_managed_volume_purge_request(
            *request_id,
            container,
            volumes,
            confirmation,
        ) {
            Ok(()) => match actions.purge_managed_volumes(
                runtime,
                *request_id,
                container,
                volumes,
                confirmation,
            ) {
                Ok(receipt)
                    if receipt.request_id == *request_id
                        && receipt.runtime == *runtime
                        && receipt.container == *container
                        && receipt.complete
                        && !receipt.receipt_id.is_nil()
                        && receipt.volumes.len() == volumes.len()
                        && receipt.volumes.iter().zip(volumes.iter()).all(
                            |(evidence, requested)| {
                                evidence.name == requested.name
                                    && evidence.mount_path == requested.mount_path
                                    && evidence.shared_scope == requested.shared_scope
                                    && evidence.storage_root == requested.storage_root
                                    && matches!(
                                        evidence.state,
                                        ManagedVolumePurgeState::Removed
                                            | ManagedVolumePurgeState::AlreadyAbsent
                                    )
                                    && (evidence.state != ManagedVolumePurgeState::Removed
                                        || (evidence.device > 0
                                            && evidence.inode > 0
                                            && evidence.subvolume_uuid.as_ref().is_none_or(
                                                |subvolume_uuid| {
                                                    uuid::Uuid::parse_str(subvolume_uuid).is_ok_and(
                                                        |parsed| {
                                                            parsed.to_string() == *subvolume_uuid
                                                        },
                                                    )
                                                },
                                            )))
                            },
                        ) =>
                {
                    PrivilegedResponse::ManagedVolumesPurged { receipt }
                }
                Ok(_) => PrivilegedResponse::Rejected {
                    message: "helper returned incomplete or mismatched volume purge evidence"
                        .into(),
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::AcknowledgeManagedVolumePurge {
            request_id,
            receipt_id,
        } => {
            if request_id.is_nil() || receipt_id.is_nil() {
                PrivilegedResponse::Rejected {
                    message: "managed-volume purge receipt identity is invalid".into(),
                }
            } else {
                match actions.acknowledge_managed_volume_purge(*request_id, *receipt_id) {
                    Ok(()) => PrivilegedResponse::ManagedVolumePurgeAcknowledged {
                        request_id: *request_id,
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                }
            }
        }
        PrivilegedRequest::OpenVsCode { runtime, command } => {
            match validate_openvscode_action(command) {
                Ok(()) => match actions.manage_openvscode(OpenVsCodeCommand {
                    runtime,
                    action: command,
                    workspace_root: &paths.openvscode_workspace_root,
                    uid: paths.openvscode_uid,
                    gid: paths.openvscode_gid,
                }) {
                    Ok(output) if output.len() <= MAX_CONTAINER_OUTPUT_BYTES => {
                        PrivilegedResponse::Containers { output }
                    }
                    Ok(_) => PrivilegedResponse::Rejected {
                        message: "OpenVSCode runtime response exceeds its limit".into(),
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        // Preserve the bounded cause chain so runtime diagnostics survive the
                        // privileged protocol boundary without returning unbounded output.
                        message: bounded_response_message(format!("{error:#}")),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ListManagedVolumeRoots => match actions.list_managed_volume_roots() {
            Ok(roots) if roots.len() <= 64 => PrivilegedResponse::ManagedVolumeRoots { roots },
            Ok(_) => PrivilegedResponse::Rejected {
                message: "managed workload storage root list exceeds its limit".into(),
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::ListManagedVolumeCopies { container } => {
            match validate_managed_volume_copy_list_container(container)
                .and_then(|()| actions.list_managed_volume_copies(container))
            {
                Ok(copies) if copies.len() <= 256 => {
                    PrivilegedResponse::ManagedVolumeCopies { copies }
                }
                Ok(_) => PrivilegedResponse::Rejected {
                    message: "managed workload volume receipt list exceeds its limit".into(),
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::RegisterManagedVolumeRoot { id, mount_path } => {
            match validate_managed_volume_root_id(id)
                .and_then(|()| validate_managed_volume_mount_path(mount_path))
            {
                Ok(()) => match actions.register_managed_volume_root(id, mount_path) {
                    Ok(root) => PrivilegedResponse::ManagedVolumeRoots { roots: vec![root] },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::UnregisterManagedVolumeRoot { id } => {
            match validate_managed_volume_root_id(id) {
                Ok(()) => match actions.unregister_managed_volume_root(id) {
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
        PrivilegedRequest::CopyManagedVolume { copy } => match validate_managed_volume_copy(copy) {
            Ok(()) => match actions.copy_managed_volume(copy) {
                Ok(target_subvolume_uuid)
                    if uuid::Uuid::parse_str(&target_subvolume_uuid).is_ok_and(|uuid| {
                        !uuid.is_nil() && uuid.to_string() == target_subvolume_uuid
                    }) =>
                {
                    PrivilegedResponse::ManagedVolumeCopied {
                        container: copy.container.clone(),
                        volume: copy.volume.clone(),
                        source_root: copy.source_root.clone(),
                        target_root: copy.target_root.clone(),
                        target_subvolume_uuid,
                    }
                }
                Ok(_) => PrivilegedResponse::Rejected {
                    message: "helper returned an invalid managed volume copy receipt".into(),
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::PreflightManagedVolumeCopy { copy } => {
            match validate_managed_volume_copy(copy) {
                Ok(()) => match actions.preflight_managed_volume_copy(copy) {
                    Ok(()) => PrivilegedResponse::ManagedVolumeCopyPreflight {
                        container: copy.container.clone(),
                        volume: copy.volume.clone(),
                        source_root: copy.source_root.clone(),
                        target_root: copy.target_root.clone(),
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
        PrivilegedRequest::RecoverManagedVolumeCopies { recovery } => {
            match validate_managed_volume_copy_recovery(recovery) {
                Ok(()) => match actions.recover_managed_volume_copies(recovery) {
                    Ok(removed_subvolumes) => PrivilegedResponse::ManagedVolumeCopiesRecovered {
                        container: recovery.container.clone(),
                        source_root: recovery.source_root.clone(),
                        target_root: recovery.target_root.clone(),
                        removed_subvolumes,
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
        PrivilegedRequest::RollbackManagedVolumeCopy { rollback } => {
            match validate_managed_volume_copy_rollback(rollback) {
                Ok(()) => match actions.rollback_managed_volume_copy(rollback) {
                    Ok(already_rolled_back) => PrivilegedResponse::ManagedVolumeCopyRolledBack {
                        container: rollback.container.clone(),
                        volume: rollback.volume.clone(),
                        source_root: rollback.source_root.clone(),
                        target_root: rollback.target_root.clone(),
                        already_rolled_back,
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
        PrivilegedRequest::RetireManagedVolume { retirement } => {
            match validate_managed_volume_retirement(retirement) {
                Ok(()) => match actions.retire_managed_volume(retirement) {
                    Ok(()) => PrivilegedResponse::ManagedVolumeRetired {
                        container: retirement.container.clone(),
                        volume: retirement.volume.clone(),
                        source_root: retirement.source_root.clone(),
                        target_root: retirement.target_root.clone(),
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
        PrivilegedRequest::CreateManagedBackupSnapshot { lease_id, source } => {
            match validate_managed_backup_snapshot_lease_id(lease_id)
                .and_then(|()| validate_managed_backup_volume_source(source))
            {
                Ok(()) => match actions.create_managed_backup_snapshot(source, lease_id) {
                    Ok(lease)
                        if lease.lease_id.len() <= 64
                            && lease.snapshot_path.is_absolute()
                            && lease.snapshot_path.to_str().is_some() =>
                    {
                        PrivilegedResponse::ManagedBackupSnapshotCreated { lease }
                    }
                    Ok(_) => PrivilegedResponse::Rejected {
                        message: "helper returned an invalid managed backup snapshot lease".into(),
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
        PrivilegedRequest::CreateManagedStateBackupSnapshot { lease_id, root } => {
            match validate_managed_backup_snapshot_lease_id(lease_id) {
                Ok(()) => match actions.create_managed_state_backup_snapshot(*root, lease_id) {
                    Ok(lease)
                        if lease.lease_id == *lease_id
                            && lease.snapshot_path.is_absolute()
                            && lease.snapshot_path.to_str().is_some() =>
                    {
                        PrivilegedResponse::ManagedStateBackupSnapshotCreated { lease }
                    }
                    Ok(_) => PrivilegedResponse::Rejected {
                        message: "helper returned an invalid managed state snapshot lease".into(),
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
        PrivilegedRequest::ReleaseManagedStateBackupSnapshot { lease_id } => {
            match validate_managed_backup_snapshot_lease_id(lease_id) {
                Ok(()) => match actions.release_managed_state_backup_snapshot(lease_id) {
                    Ok(already_released) => {
                        PrivilegedResponse::ManagedStateBackupSnapshotReleased {
                            lease_id: lease_id.clone(),
                            already_released,
                        }
                    }
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ReleaseManagedBackupSnapshot { lease_id } => {
            match validate_managed_backup_snapshot_lease_id(lease_id) {
                Ok(()) => match actions.release_managed_backup_snapshot(lease_id) {
                    Ok(already_released) => PrivilegedResponse::ManagedBackupSnapshotReleased {
                        lease_id: lease_id.clone(),
                        already_released,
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
        PrivilegedRequest::ListManagedBackupSnapshots => {
            match actions.list_managed_backup_snapshots() {
                Ok(leases) if leases.len() <= 4096 => {
                    PrivilegedResponse::ManagedBackupSnapshots { leases }
                }
                Ok(_) => PrivilegedResponse::Rejected {
                    message: "managed backup snapshot inventory exceeds its limit".into(),
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::ListUntrackedManagedBackupSnapshots => {
            match actions.list_untracked_managed_backup_snapshots() {
                Ok(snapshots) if snapshots.len() <= 4096 => {
                    PrivilegedResponse::ManagedBackupSnapshotOrphans { snapshots }
                }
                Ok(_) => PrivilegedResponse::Rejected {
                    message: "untracked managed backup snapshot inventory exceeds its limit".into(),
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::CleanupManagedBackupSnapshot { cleanup } => {
            match validate_managed_backup_snapshot_cleanup(cleanup) {
                Ok(()) => match actions.cleanup_managed_backup_snapshot(cleanup) {
                    Ok(already_released) => PrivilegedResponse::ManagedBackupSnapshotCleaned {
                        lease_id: cleanup.lease_id.clone(),
                        already_released,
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
        PrivilegedRequest::PrepareManagedBackupVolumeRestore { restore_id, target } => {
            match validate_managed_backup_snapshot_lease_id(restore_id)
                .and_then(|()| validate_managed_backup_volume_restore_target(target))
            {
                Ok(()) => match actions.prepare_managed_backup_volume_restore(target, restore_id) {
                    Ok(lease)
                        if lease.restore_id == *restore_id
                            && lease.staging_path.is_absolute()
                            && lease.staging_path.to_str().is_some() =>
                    {
                        PrivilegedResponse::ManagedBackupVolumeRestorePrepared { lease }
                    }
                    Ok(_) => PrivilegedResponse::Rejected {
                        message: "helper returned an invalid app-volume restore lease".into(),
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
        PrivilegedRequest::CommitManagedBackupVolumeRestore {
            restore_id,
            job_id,
            version,
            confirmation,
            target,
        } => {
            match validate_managed_backup_snapshot_lease_id(restore_id)
                .and_then(|()| validate_managed_backup_volume_restore_target(target))
                .and_then(|()| {
                    validate_managed_backup_volume_restore_confirmation(
                        target,
                        job_id,
                        version,
                        confirmation,
                    )
                }) {
                Ok(()) => match actions.commit_managed_backup_volume_restore(
                    target,
                    restore_id,
                    job_id,
                    version,
                    confirmation,
                ) {
                    Ok(()) => PrivilegedResponse::ManagedBackupVolumeRestoreCommitted {
                        restore_id: restore_id.clone(),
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
        PrivilegedRequest::FinalizeManagedBackupVolumeRestore { restore_id, target } => {
            match validate_managed_backup_snapshot_lease_id(restore_id)
                .and_then(|()| validate_managed_backup_volume_restore_target(target))
            {
                Ok(()) => {
                    match actions.finalize_managed_backup_volume_restore(target, restore_id) {
                        Ok(()) => PrivilegedResponse::ManagedBackupVolumeRestoreFinalized {
                            restore_id: restore_id.clone(),
                        },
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
        PrivilegedRequest::AbortManagedBackupVolumeRestore { restore_id, target } => {
            match validate_managed_backup_snapshot_lease_id(restore_id)
                .and_then(|()| validate_managed_backup_volume_restore_target(target))
            {
                Ok(()) => match actions.abort_managed_backup_volume_restore(target, restore_id) {
                    Ok(already_aborted) => PrivilegedResponse::ManagedBackupVolumeRestoreAborted {
                        restore_id: restore_id.clone(),
                        already_aborted,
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
        PrivilegedRequest::ResumeManagedBackupVolumeRestore { restore_id, target } => {
            match validate_managed_backup_snapshot_lease_id(restore_id)
                .and_then(|()| validate_managed_backup_volume_restore_target(target))
            {
                Ok(()) => match actions.resume_managed_backup_volume_restore(target, restore_id) {
                    Ok(()) => PrivilegedResponse::ManagedBackupVolumeRestoreResumed {
                        restore_id: restore_id.clone(),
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
        PrivilegedRequest::ListManagedBackupVolumeRestores => {
            match actions.list_managed_backup_volume_restores() {
                Ok(restores) => PrivilegedResponse::ManagedBackupVolumeRestores { restores },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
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
        PrivilegedRequest::HostFilesystemReadText { path } => match validate_host_file_path(path) {
            Ok(path) => match actions.read_host_text_file(&path) {
                Ok(content) if content.len() <= MAX_HOST_TEXT_READ_BYTES => {
                    let bytes = content.len();
                    PrivilegedResponse::HostFilesystemText { content, bytes }
                }
                Ok(_) => PrivilegedResponse::Rejected {
                    message: "host text file exceeds its read limit".into(),
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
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
        PrivilegedRequest::HostFilesystemCreateArchive { request } => match request.validate() {
            Ok(()) => match actions.create_host_archive(request) {
                Ok((entries, bytes))
                    if entries <= MAX_HOST_ARCHIVE_ENTRIES && bytes <= MAX_HOST_ARCHIVE_BYTES =>
                {
                    PrivilegedResponse::HostFilesystemArchiveCreated { entries, bytes }
                }
                Ok(_) => PrivilegedResponse::Rejected {
                    message: "host archive exceeds its entry or byte limit".into(),
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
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
        PrivilegedRequest::CreateMdRaid { command } => match command
            .validate()
            .and_then(|()| actions.create_md_raid(command))
        {
            Ok(()) => PrivilegedResponse::MdRaidCreated {
                array_device: command.array_device.clone(),
                level: command.level,
                members: command.members.clone(),
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::AssembleMdRaid { command } => match command
            .validate()
            .and_then(|()| actions.assemble_md_raid(command))
        {
            Ok(()) => PrivilegedResponse::MdRaidAssembled {
                array_device: command.array_device.clone(),
                level: command.level,
                array_uuid: command.array_uuid.clone(),
                members: command.members.clone(),
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::MountStorage { command } => match command
            .validate()
            .and_then(|()| actions.mount_storage(command))
        {
            Ok(mount_path) => PrivilegedResponse::StorageMounted {
                id: command.id.clone(),
                mount_path,
                filesystem: command.filesystem.clone(),
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::UnmountStorage { command } => match command
            .validate()
            .and_then(|()| actions.unmount_storage(command))
        {
            Ok(already_unmounted) => PrivilegedResponse::StorageUnmounted {
                id: command.id.clone(),
                already_unmounted,
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::RecoverStorageMount { command } => match command
            .validate()
            .and_then(|()| actions.recover_storage_mount(command))
        {
            Ok((mount_path, already_mounted)) => PrivilegedResponse::StorageMountRecovered {
                id: command.id.clone(),
                mount_path,
                already_mounted,
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::ListStorageMounts => match actions.list_storage_mounts() {
            Ok(mounts) => PrivilegedResponse::StorageMounts { mounts },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::InspectBtrfsMount { id } => {
            match validate_storage_mount_id(id).and_then(|()| actions.inspect_btrfs_mount(id)) {
                Ok(diagnostics) => PrivilegedResponse::BtrfsMountDiagnostics { diagnostics },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::LuksFormat { command } => match validate_luks_format(command) {
            Ok(()) => match actions.format_luks(command) {
                Ok(()) => PrivilegedResponse::LuksFormatted {
                    device: command.device.clone(),
                    mapper: command.mapper_name(),
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::LuksOpen { command } => match validate_luks_open(command) {
            Ok(()) => match actions.open_luks(command) {
                Ok(already_open) => PrivilegedResponse::LuksOpened {
                    device: command.device.clone(),
                    mapper: command.mapper.clone(),
                    already_open,
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::LuksOpenAndMount { command } => {
            match validate_luks_open_and_mount(command) {
                Ok(()) => match actions.open_luks_and_mount(command) {
                    Ok((mount_path, already_open, already_mounted)) => {
                        PrivilegedResponse::LuksMounted {
                            device: command.device.clone(),
                            mapper: command.mapper.clone(),
                            mount_id: command.mount.id.clone(),
                            mount_path,
                            already_open,
                            already_mounted,
                        }
                    }
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::EnableLuksBootUnlock { command } => match command
            .validate()
            .and_then(|()| actions.enable_luks_boot_unlock(command))
        {
            Ok(()) => match command.credential_name() {
                Ok(credential_name) => PrivilegedResponse::LuksBootUnlockEnabled {
                    id: command.id.clone(),
                    credential_name,
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::DisableLuksBootUnlock { command } => match command
            .validate()
            .and_then(|()| actions.disable_luks_boot_unlock(command))
        {
            Ok(()) => PrivilegedResponse::LuksBootUnlockDisabled {
                id: command.id.clone(),
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::LuksClose { command } => match validate_luks_close(command) {
            Ok(()) => match actions.close_luks(command) {
                Ok(already_closed) => PrivilegedResponse::LuksClosed {
                    device: command.device.clone(),
                    mapper: command.mapper.clone(),
                    already_closed,
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::LuksStatus { command } => match validate_luks_status(command) {
            Ok(()) => match actions.luks_status(command) {
                Ok(open) => PrivilegedResponse::LuksStatus {
                    device: command.device.clone(),
                    mapper: command.mapper.clone(),
                    open,
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::LuksRotateKey { command } => match validate_luks_rotate_key(command) {
            Ok(()) => match actions.rotate_luks_key(command) {
                Ok(()) => PrivilegedResponse::LuksKeyRotated {
                    device: command.device.clone(),
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::LuksEnrollRecoveryKey { command } => {
            match validate_luks_recovery_enrollment(command) {
                Ok(()) => match actions.enroll_luks_recovery_key(command) {
                    Ok(()) => PrivilegedResponse::LuksRecoveryKeyEnrolled {
                        device: command.device.clone(),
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
        PrivilegedRequest::LuksRemoveRecoveryKey { command } => {
            match validate_luks_recovery_removal(command) {
                Ok(()) => match actions.remove_luks_recovery_key(command) {
                    Ok(()) => PrivilegedResponse::LuksRecoveryKeyRemoved {
                        device: command.device.clone(),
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
        PrivilegedRequest::LuksRotateRecoveryKey { command } => {
            match validate_luks_recovery_rotation(command) {
                Ok(()) => match actions.rotate_luks_recovery_key(command) {
                    Ok(()) => PrivilegedResponse::LuksRecoveryKeyRotated {
                        device: command.device.clone(),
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
        PrivilegedRequest::FenceLibvirtNode { command } => {
            match validate_libvirt_fence_command(command) {
                Ok(()) => match actions.fence_libvirt_node(command) {
                    Ok(receipt) => PrivilegedResponse::LibvirtNodeFenced { receipt },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::VerifyLibvirtFence { command } => {
            match validate_libvirt_fence_command(command) {
                Ok(()) => match actions.verify_libvirt_fence(command) {
                    Ok(receipt) => PrivilegedResponse::LibvirtFenceVerified { receipt },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
        PrivilegedRequest::CheckLibvirtAuthority { command } => {
            match validate_libvirt_authority_check(command) {
                Ok(()) => match actions.check_libvirt_authority(command) {
                    Ok(()) => PrivilegedResponse::LibvirtAuthorityValid {
                        cluster_id: command.cluster_id.clone(),
                        node_id: command.node_id.clone(),
                        authority_epoch: command.authority_epoch,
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
        PrivilegedRequest::RunGenerationJob { job_id } => match actions.run_generation_job(*job_id)
        {
            Ok(()) => PrivilegedResponse::GenerationJobStarted { job_id: *job_id },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::RefreshCoreRelease { tag } => match validate_core_release_tag(tag) {
            Ok(()) => match linux_core_release_target() {
                Some(target) => match actions.refresh_core_release(tag, target) {
                    Ok(()) => PrivilegedResponse::CoreReleaseRefreshed {
                        tag: tag.clone(),
                        target: target.to_owned(),
                    },
                    Err(error) => PrivilegedResponse::Rejected {
                        message: bounded_response_message(error.to_string()),
                    },
                },
                None => PrivilegedResponse::Rejected {
                    message: "core release refresh is unsupported on this platform".into(),
                },
            },
            Err(error) => PrivilegedResponse::Rejected {
                message: bounded_response_message(error.to_string()),
            },
        },
        PrivilegedRequest::PrepareCoreRelease { job_id, tag } => {
            match validate_core_release_tag(tag) {
                Ok(()) => match linux_core_release_target() {
                    Some(target) => match actions.prepare_core_release(*job_id, tag, target) {
                        Ok(generation_id) => PrivilegedResponse::CoreReleaseCandidatePrepared {
                            job_id: *job_id,
                            generation_id,
                        },
                        Err(error) => PrivilegedResponse::Rejected {
                            message: bounded_response_message(error.to_string()),
                        },
                    },
                    None => PrivilegedResponse::Rejected {
                        message: "core release preparation is unsupported on this platform".into(),
                    },
                },
                Err(error) => PrivilegedResponse::Rejected {
                    message: bounded_response_message(error.to_string()),
                },
            }
        }
    }
}
