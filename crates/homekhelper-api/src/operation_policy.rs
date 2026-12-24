//! Operation audit and elevation policy.

use super::*;

pub(crate) fn should_audit_plugin_operation(
    plugin_id: &str,
    operation_id: &str,
    kind: &OperationKind,
) -> bool {
    matches!(kind, OperationKind::Command) || (plugin_id == "files.host" && operation_id == "list")
}

pub(crate) fn additional_plugin_operation_acl_requirements(
    plugin_id: &str,
    operation_id: &str,
    input: &serde_json::Value,
) -> anyhow::Result<Vec<(String, String)>> {
    if matches!(plugin_id, "containers.docker" | "containers.podman")
        && operation_id == "purge_managed_volumes"
    {
        let app_id = input
            .get("id")
            .and_then(serde_json::Value::as_str)
            .filter(|id| valid_app_route_id(id))
            .context("managed-volume purge must identify a valid app")?;
        let volumes = input
            .get("volumes")
            .and_then(serde_json::Value::as_array)
            .filter(|volumes| !volumes.is_empty())
            .context("managed-volume purge must identify declared volumes")?;
        let mut requirements = vec![(format!("app:{app_id}"), "app.manage".into())];
        for volume in volumes {
            let name = volume
                .get("name")
                .and_then(serde_json::Value::as_str)
                .filter(|name| valid_app_route_id(name))
                .context("managed-volume purge contains an invalid volume name")?;
            let scope = volume
                .get("shared_scope")
                .and_then(serde_json::Value::as_str)
                .unwrap_or(app_id);
            anyhow::ensure!(
                valid_app_route_id(scope),
                "managed-volume purge contains an invalid volume scope"
            );
            requirements.push((
                format!("storage:workload-volume/{scope}/{name}"),
                "storage.manage".into(),
            ));
        }
        return Ok(requirements);
    }
    Ok(Vec::new())
}

pub(crate) fn plugin_operation_audit_action<'a>(plugin_id: &str, capability: &'a str) -> &'a str {
    if plugin_id == "files.host" {
        capability
    } else {
        "plugin.operation"
    }
}

pub(crate) async fn validate_declared_managed_volume_purge(
    core: &Core,
    runtime_plugin_id: &str,
    input: &serde_json::Value,
) -> anyhow::Result<()> {
    let apps = core
        .plugins
        .get("apps.core")
        .ok_or_else(|| anyhow::anyhow!("apps.core is unavailable"))?;
    let catalog = apps.invoke("list_catalog", serde_json::json!({})).await?;
    let stacks = apps.invoke("list_stacks", serde_json::json!({})).await?;
    validate_declared_managed_volume_purge_catalog(runtime_plugin_id, input, &catalog, &stacks)
}

pub(crate) fn validate_declared_managed_volume_purge_catalog(
    runtime_plugin_id: &str,
    input: &serde_json::Value,
    catalog: &serde_json::Value,
    stacks: &serde_json::Value,
) -> anyhow::Result<()> {
    let expected_runtime = match runtime_plugin_id {
        "containers.docker" => "docker",
        "containers.podman" => "podman",
        _ => anyhow::bail!("unsupported container runtime"),
    };
    let app_id = input
        .get("id")
        .and_then(serde_json::Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or_else(|| anyhow::anyhow!("workload id is required"))?;
    let requested = input
        .get("volumes")
        .and_then(serde_json::Value::as_array)
        .filter(|volumes| !volumes.is_empty() && volumes.len() <= 32)
        .ok_or_else(|| anyhow::anyhow!("purge must list declared managed volumes"))?;
    let entries = catalog
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("app catalog response is malformed"))?;
    let entry = entries
        .iter()
        .find(|entry| {
            entry.get("id").and_then(serde_json::Value::as_str) == Some(app_id)
                && entry.get("runtime").and_then(serde_json::Value::as_str)
                    == Some(expected_runtime)
        })
        .ok_or_else(|| anyhow::anyhow!("workload is not declared for this runtime"))?;
    let declared = entry
        .get("package")
        .and_then(|package| package.get("deployment"))
        .and_then(|deployment| deployment.get("volumes"))
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| anyhow::anyhow!("workload has no valid managed-volume declarations"))?;
    let mut seen = std::collections::BTreeSet::new();
    for volume in requested {
        let name = volume
            .get("name")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("purge volume name is invalid"))?;
        let mount_path = volume
            .get("mount_path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("purge volume mount path is invalid"))?;
        let storage_root = match volume.get("storage_root") {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => Some(
                value
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("purge volume storage root is invalid"))?,
            ),
        };
        let shared_scope = match volume.get("shared_scope") {
            None | Some(serde_json::Value::Null) => None,
            Some(value) => Some(
                value
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("purge shared volume scope is invalid"))?,
            ),
        };
        if volume.get("apfs").is_some_and(|value| !value.is_null()) || !seen.insert(name) {
            anyhow::bail!("purge volume is unsupported or duplicated")
        }
        let is_declared = declared.iter().any(|candidate| {
            candidate.get("name").and_then(serde_json::Value::as_str) == Some(name)
                && candidate
                    .get("mount_path")
                    .and_then(serde_json::Value::as_str)
                    == Some(mount_path)
                && candidate
                    .get("storage_root")
                    .and_then(serde_json::Value::as_str)
                    == storage_root
                && candidate
                    .get("shared_scope")
                    .and_then(serde_json::Value::as_str)
                    == shared_scope
                && candidate.get("apfs").is_none_or(serde_json::Value::is_null)
        });
        if !is_declared {
            anyhow::bail!("purge volume is not declared by the installed workload")
        }
        if let Some(shared_scope) = shared_scope {
            let stack_id = input
                .get("stack_id")
                .and_then(serde_json::Value::as_str)
                .filter(|id| *id == shared_scope)
                .ok_or_else(|| {
                    anyhow::anyhow!("shared volumes can only be purged through their owning stack")
                })?;
            if input
                .get("stack_confirmation")
                .and_then(serde_json::Value::as_str)
                != Some(format!("PURGE STACK DATA {stack_id}").as_str())
            {
                anyhow::bail!("shared stack data purge confirmation does not match")
            }
            let stack = stacks
                .as_array()
                .and_then(|stacks| {
                    stacks.iter().find(|stack| {
                        stack.get("id").and_then(serde_json::Value::as_str) == Some(stack_id)
                    })
                })
                .ok_or_else(|| anyhow::anyhow!("owning stack metadata is unavailable"))?;
            let members = stack
                .get("app_ids")
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| anyhow::anyhow!("owning stack membership is invalid"))?;
            if !members.iter().any(|member| member.as_str() == Some(app_id)) {
                anyhow::bail!("purge workload is not a member of the owning stack")
            }
            for other in entries {
                let other_id = other.get("id").and_then(serde_json::Value::as_str);
                let references_volume = other
                    .get("package")
                    .and_then(|package| package.get("deployment"))
                    .and_then(|deployment| deployment.get("volumes"))
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|volumes| {
                        volumes.iter().any(|candidate| {
                            candidate
                                .get("shared_scope")
                                .and_then(serde_json::Value::as_str)
                                == Some(shared_scope)
                                && candidate.get("name").and_then(serde_json::Value::as_str)
                                    == Some(name)
                                && candidate
                                    .get("storage_root")
                                    .and_then(serde_json::Value::as_str)
                                    == storage_root
                        })
                    });
                if references_volume && !members.iter().any(|member| member.as_str() == other_id) {
                    anyhow::bail!("shared volume is referenced outside its owning stack")
                }
            }
        }
    }
    Ok(())
}
