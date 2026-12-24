use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
#[cfg(test)]
use ed25519_dalek::SigningKey;
use homekhelper_plugin_api::{
    NativePluginOperationContract, UiContribution, WasmPluginResourceBinding,
    validate_native_plugin_operation_contracts, validate_plugin_package_version,
    validate_wasm_resource_bindings,
};
use homekhelper_snapshotfs::{BtrfsSnapshotFs, Snapshot, SnapshotFs};
use homekhelper_state::StateStore;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    fs::File,
    future::Future,
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
    path::{Component, Path, PathBuf},
    pin::Pin,
    process::Command as ProcessCommand,
    time::Duration,
};
use url::{Host, Url};
use uuid::Uuid;

mod builder_server;
mod schema_bindings;
#[cfg(test)]
mod source_digest;
mod wit_bindings;

#[path = "corec_impl/activation.rs"]
mod activation;
#[path = "corec_impl/cli.rs"]
mod cli;
#[path = "corec_impl/core_release.rs"]
mod core_release;
#[path = "corec_impl/generation_build.rs"]
mod generation_build;
#[path = "corec_impl/github_source.rs"]
mod github_source;
#[path = "corec_impl/launchd_hooks.rs"]
mod launchd_hooks;
#[path = "corec_impl/manifest_io.rs"]
mod manifest_io;
#[path = "corec_impl/publish.rs"]
mod publish;
#[path = "corec_impl/registry_types.rs"]
mod registry_types;
#[path = "corec_impl/registry_validate.rs"]
mod registry_validate;
#[path = "corec_impl/systemd_hooks.rs"]
mod systemd_hooks;

#[allow(unused_imports)]
use activation::*;
#[allow(unused_imports)]
use cli::*;
#[allow(unused_imports)]
use core_release::*;
#[allow(unused_imports)]
use generation_build::*;
#[allow(unused_imports)]
use github_source::*;
#[allow(unused_imports)]
use launchd_hooks::*;
#[allow(unused_imports)]
use manifest_io::*;
#[allow(unused_imports)]
use publish::*;
#[allow(unused_imports)]
use registry_types::*;
#[allow(unused_imports)]
use registry_validate::*;
#[allow(unused_imports)]
use systemd_hooks::*;

fn main() -> Result<()> {
    match Cli::parse().command {
        Command::SchemaRust {
            schema,
            manifest,
            output,
        } => {
            let schema = if let Some(schema) = schema {
                let bytes = fs::read(&schema)
                    .with_context(|| format!("read JSON Schema {}", schema.display()))?;
                serde_json::from_slice(&bytes).context("parse JSON Schema")?
            } else {
                let manifest = manifest.context("provide --schema or --manifest")?;
                let bytes = fs::read(&manifest)
                    .with_context(|| format!("read plugin manifest {}", manifest.display()))?;
                let value: serde_json::Value =
                    serde_json::from_slice(&bytes).context("parse plugin manifest")?;
                value
                    .get("input_schema")
                    .cloned()
                    .context("plugin manifest has no input_schema")?
            };
            let generated = schema_bindings::generate_rust_value(&schema)?;
            schema_bindings::write_new_file(&output, generated.as_bytes())?;
            println!("generated Rust plugin input types at {}", output.display());
        }
        Command::WitRust {
            wit,
            record,
            ui_input,
            rust_output,
            schema_output,
        } => {
            let source = fs::read_to_string(&wit)
                .with_context(|| format!("read WIT source {}", wit.display()))?;
            let (rust, schema) = wit_bindings::generate_record(&source, &record)?;
            if ui_input {
                wit_bindings::validate_ui_input_schema(&schema)?;
            }
            wit_bindings::write_new_pair(&rust_output, rust.as_bytes(), &schema_output, &schema)?;
            println!(
                "generated WIT Rust bindings at {} and JSON Schema at {}",
                rust_output.display(),
                schema_output.display()
            );
        }
        Command::Build {
            output,
            daemon,
            plugins,
            plugin_closures,
            migrations,
            reproducible,
        } => {
            let mut all_plugins = plugins;
            all_plugins.extend(discover_plugin_closure_manifests(&plugin_closures)?);
            assemble_generation(&output, daemon.as_deref(), &all_plugins, &migrations)?;
            let id = build_hash_only(&output, reproducible)?;
            println!("created generation {id}")
        }
        Command::RegistryFetch {
            index_url,
            plugin,
            version,
            output,
            registry_ca_certificate,
            allow_insecure_loopback,
        } => {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(fetch_registry_package(
                    &index_url,
                    &plugin,
                    &version,
                    &output,
                    allow_insecure_loopback,
                    registry_ca_certificate.as_deref(),
                ))?;
        }
        Command::RegistryFetchClosure {
            index_url,
            plugin,
            version,
            output,
            registry_ca_certificate,
            allow_insecure_loopback,
        } => {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(fetch_registry_closure(
                    &index_url,
                    &plugin,
                    &version,
                    &output,
                    allow_insecure_loopback,
                    registry_ca_certificate.as_deref(),
                ))?;
        }
        Command::RegistryPublish {
            plugins,
            output,
            expires_in_secs,
        } => {
            publish_plugin_registry(&plugins, &output, expires_in_secs)?;
        }
        Command::BuilderServe {
            bind,
            base_cache,
            state_directory,
            auth_token_file,
            bootstrap_base_generation_id,
            registry_url,
            registry_ca_certificate,
        } => {
            builder_server::serve(builder_server::BuilderConfig {
                bind,
                base_cache,
                state_directory,
                auth_token_file,
                bootstrap_base_generation_id,
                registry_url,
                registry_ca_certificate,
            })?;
        }
        Command::BuilderImportBase {
            generation,
            base_cache,
        } => {
            let manifest = verify_generation_contents(&generation, false)?;
            verify_platform_compatibility(&manifest)?;
            let generation_id = manifest.unsigned.id;
            builder_server::import_base(&generation, &base_cache, generation_id)?;
            println!("imported verified base generation {generation_id}");
        }
        Command::Inspect { generation } => println!("{}", fs::read_to_string(generation)?),
        Command::VerifyPluginReleases {
            generation,
            catalog_snapshot,
            catalog_url,
            catalog_sha256,
            base_generation_root,
            base_generation_id,
        } => {
            match (
                catalog_snapshot,
                catalog_url,
                catalog_sha256,
                base_generation_root,
                base_generation_id,
            ) {
                (Some(snapshot), Some(url), Some(digest), Some(root), Some(base_id)) => {
                    verify_generation_plugins_against_catalog_snapshot(
                        &generation,
                        &snapshot,
                        &url,
                        &digest,
                        &root,
                        base_id,
                    )?;
                    println!("verified plugin generation against the root-pinned catalog");
                }
                (None, None, None, None, None) => {
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?
                        .block_on(verify_generation_plugin_releases(&generation))?;
                    println!("verified GitHub release assets for generation plugins");
                }
                _ => bail!(
                    "offline plugin verification requires all catalog and base-generation arguments"
                ),
            }
        }
        Command::VerifyPluginCatalog {
            index_url,
            snapshot,
        } => {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(fetch_and_verify_plugin_catalog_snapshot(
                    &index_url, &snapshot,
                ))?;
            println!(
                "verified GitHub plugin catalog and release metadata into a root-pinnable snapshot"
            );
        }
        Command::VerifyNoCoreChanges { generation, root } => {
            verify_generation_has_no_core_changes(&generation, &root)?;
            println!(
                "verified non-plugin generation payloads are unchanged from active generation"
            );
        }
        Command::RefreshCoreRelease {
            tag,
            target,
            repository,
            snapshot,
        } => {
            let verified = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(fetch_core_release_snapshot(&repository, &tag, &target))?;
            write_root_core_release_snapshot(&verified, &snapshot)?;
            println!(
                "root-pinned GitHub core release {} {} verified (asset SHA-256 {})",
                verified.manifest.tag, verified.manifest.target, verified.asset_sha256
            );
        }
        Command::VerifyCoreRelease {
            generation,
            root,
            snapshot,
        } => {
            verify_generation_against_core_release(&generation, &root, &snapshot)?;
            println!("generation payloads match the root-pinned GitHub core release");
        }
        Command::PrepareCoreRelease {
            tag,
            target,
            root,
            snapshot,
            output,
        } => {
            let id = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(prepare_core_release_from_github(
                    &tag, &target, &root, &snapshot, &output,
                ))?;
            println!("prepared verified GitHub core release generation {id}");
        }
        Command::VerifyPluginRemoval {
            generation,
            root,
            plugin_id,
            base_generation_id,
        } => {
            verify_plugin_removal_candidate(&generation, &root, &plugin_id, base_generation_id)?;
            println!("verified plugin removal preserves every unrelated generation payload");
        }
        Command::Verify {
            generation,
            installed_root,
        } => {
            let id = if let Some(root) = installed_root {
                verify_generation_for_runtime(&root, &generation)?
            } else {
                verify_artifact(&generation)?
            };
            println!("verified {id}");
        }
        Command::Install {
            generation,
            root,
            unsafe_skip_github_release_verification,
        } => {
            let skip_github_release_verification = unsafe_skip_github_release_verification
                && std::env::var("HOMEKHELPER_ALLOW_UNSAFE_LOCAL_PLUGIN_INSTALL").as_deref()
                    == Ok("1");
            if !skip_github_release_verification && generation_has_plugin_manifests(&generation)? {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
                    .block_on(verify_generation_plugin_releases(&generation))
                    .context(
                        "refuse plugin installation without matching public GitHub release digests",
                    )?;
            }
            let id = install_generation(&root, &generation)?;
            println!("installed {id}")
        }
        Command::Activate {
            id,
            root,
            unsafe_pointer_switch,
        } => {
            require_unsafe_pointer_switch(
                unsafe_pointer_switch,
                std::env::var("HOMEKHELPER_ALLOW_UNSAFE_POINTER_SWITCH").as_deref() == Ok("1"),
            )?;
            activate(&root, id)?;
            println!("pointer-switched to {id}")
        }
        Command::ActivateSystemd {
            id,
            root,
            state_subvolume,
            state_db,
            managed_parent,
            snapshot_dir,
            unit,
            health_url,
            recovery_health_url,
        } => {
            #[cfg(unix)]
            // SAFETY: `geteuid` has no pointer arguments or memory safety preconditions.
            if unsafe { libc::geteuid() } != 0 {
                bail!("systemd generation activation must run as root")
            }
            let mut hooks = SystemdActivationHooks::new(
                root.clone(),
                state_subvolume,
                state_db,
                managed_parent,
                snapshot_dir,
                unit,
                HealthEndpointConfig {
                    candidate: health_url,
                    recovery: recovery_health_url,
                },
            )?;
            activate_transactionally(&root, id, &mut hooks)?;
            println!("activated {id} through the systemd generation supervisor")
        }
        Command::RecoverSystemdActivation {
            root,
            state_subvolume,
            managed_parent,
            snapshot_dir,
        } => {
            #[cfg(unix)]
            // SAFETY: `geteuid` has no pointer arguments or memory safety preconditions.
            if unsafe { libc::geteuid() } != 0 {
                bail!("systemd generation recovery must run as root")
            }
            if recover_systemd_activation(&root, &state_subvolume, &managed_parent, &snapshot_dir)?
            {
                println!("recovered interrupted systemd generation activation")
            }
        }
        Command::ActivateLaunchd {
            id,
            root,
            state_db,
            state_directory,
            label,
            plist,
            health_url,
            recovery_health_url,
        } => {
            #[cfg(unix)]
            // SAFETY: `geteuid` has no pointer arguments or memory safety preconditions.
            if unsafe { libc::geteuid() } != 0 {
                bail!("launchd generation activation must run as root")
            }
            let mut hooks = LaunchdActivationHooks::new(
                root.clone(),
                state_db,
                state_directory,
                label,
                plist,
                HealthEndpointConfig {
                    candidate: health_url,
                    recovery: recovery_health_url,
                },
            )?;
            activate_transactionally(&root, id, &mut hooks)?;
            println!("activated {id} through the launchd generation supervisor")
        }
        Command::Rollback {
            root,
            unsafe_pointer_switch,
        } => {
            require_unsafe_pointer_switch(
                unsafe_pointer_switch,
                std::env::var("HOMEKHELPER_ALLOW_UNSAFE_POINTER_SWITCH").as_deref() == Ok("1"),
            )?;
            let previous = read_pointer(&root, "previous")?.context("no previous generation")?;
            activate(&root, previous)?;
            println!("pointer-switched back to {previous}")
        }
        Command::List { root } => {
            println!("current: {:?}", read_pointer(&root, "current")?);
            println!("previous: {:?}", read_pointer(&root, "previous")?);
            if root.exists() {
                for entry in fs::read_dir(root)? {
                    let entry = entry?;
                    if entry.path().is_dir() && entry.path().join("generation.json").exists() {
                        println!("{}", entry.file_name().to_string_lossy())
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
