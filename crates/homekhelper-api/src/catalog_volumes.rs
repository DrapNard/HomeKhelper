//! Managed catalog volume retirement and purge.

use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RetireCatalogVolumeRequest {
    pub(crate) request_id: uuid::Uuid,
    pub(crate) expected_entry: serde_json::Value,
    pub(crate) confirmation: String,
}

pub(crate) const MANAGED_VOLUME_PURGE_API_NAMESPACE: &str = "api.managed_volume_purge_requests";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ManagedVolumePurgeApiJournal {
    pub(crate) request_id: uuid::Uuid,
    pub(crate) actor_id: uuid::Uuid,
    pub(crate) runtime_plugin: String,
    pub(crate) input_sha256: String,
    pub(crate) phase: String,
    pub(crate) response: Option<serde_json::Value>,
}

pub(crate) async fn invoke_durable_managed_volume_purge(
    state: &ApiState,
    plugin: &dyn Plugin,
    plugin_id: &str,
    operation_id: &str,
    input: serde_json::Value,
    context: InvocationContext,
    actor_id: uuid::Uuid,
) -> anyhow::Result<serde_json::Value> {
    let request_id: uuid::Uuid = serde_json::from_value(
        input
            .get("request_id")
            .cloned()
            .context("durable purge request_id is required")?,
    )?;
    anyhow::ensure!(!request_id.is_nil(), "purge request ID must not be nil");
    let input_sha256 = hex::encode(sha2::Sha256::digest(serde_json::to_vec(&input)?));
    let key = request_id.to_string();
    let mut journal = match state
        .core
        .state
        .get(MANAGED_VOLUME_PURGE_API_NAMESPACE, &key)?
    {
        Some(value) => {
            let journal: ManagedVolumePurgeApiJournal = serde_json::from_str(&value)
                .context("managed-volume purge recovery record is invalid")?;
            anyhow::ensure!(
                journal.request_id == request_id
                    && journal.actor_id == actor_id
                    && journal.runtime_plugin == plugin_id
                    && journal.input_sha256 == input_sha256,
                "purge request ID is already bound to another actor or volume request"
            );
            journal
        }
        None => {
            let journal = ManagedVolumePurgeApiJournal {
                request_id,
                actor_id,
                runtime_plugin: plugin_id.to_owned(),
                input_sha256,
                phase: "prepared".into(),
                response: None,
            };
            state.core.state.put(
                MANAGED_VOLUME_PURGE_API_NAMESPACE,
                &key,
                &serde_json::to_string(&journal)?,
            )?;
            journal
        }
    };
    if journal.phase == "complete" {
        return journal
            .response
            .context("completed purge journal is missing its helper receipt");
    }
    if journal.phase == "prepared" {
        let response = plugin
            .invoke_with_context(operation_id, input, context)
            .await?;
        let receipt = response
            .get("receipt")
            .context("container helper returned no durable purge receipt")?;
        anyhow::ensure!(
            receipt
                .get("request_id")
                .and_then(serde_json::Value::as_str)
                == Some(request_id.to_string().as_str()),
            "container helper receipt belongs to a different purge request"
        );
        anyhow::ensure!(
            receipt
                .get("receipt_id")
                .and_then(serde_json::Value::as_str)
                .and_then(|id| uuid::Uuid::parse_str(id).ok())
                .is_some(),
            "container helper receipt has no valid receipt ID"
        );
        journal.response = Some(response);
        journal.phase = "receipt_persisted".into();
        state.core.state.put(
            MANAGED_VOLUME_PURGE_API_NAMESPACE,
            &key,
            &serde_json::to_string(&journal)?,
        )?;
    }
    anyhow::ensure!(
        journal.phase == "receipt_persisted",
        "managed-volume purge recovery phase is invalid"
    );
    let receipt_id = journal
        .response
        .as_ref()
        .and_then(|response| response.get("receipt"))
        .and_then(|receipt| receipt.get("receipt_id"))
        .and_then(serde_json::Value::as_str)
        .context("persisted helper receipt has no receipt ID")?;
    let receipt_id = uuid::Uuid::parse_str(receipt_id)?;
    let runtime = state
        .core
        .plugins
        .get(plugin_id)
        .context("container runtime provider is unavailable for receipt acknowledgement")?;
    let acknowledgement = runtime
        .invoke(
            "acknowledge_managed_volume_purge",
            serde_json::json!({"request_id":request_id,"receipt_id":receipt_id}),
        )
        .await?;
    anyhow::ensure!(
        acknowledgement
            .get("acknowledged")
            .and_then(serde_json::Value::as_str)
            == Some(request_id.to_string().as_str()),
        "container helper did not confirm purge receipt acknowledgement"
    );
    journal.phase = "complete".into();
    state.core.state.put(
        MANAGED_VOLUME_PURGE_API_NAMESPACE,
        &key,
        &serde_json::to_string(&journal)?,
    )?;
    journal
        .response
        .context("completed purge journal is missing its helper receipt")
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct CatalogVolumeRetirementJournal {
    pub(crate) request_id: uuid::Uuid,
    pub(crate) actor_id: uuid::Uuid,
    pub(crate) app_id: String,
    pub(crate) volume_name: String,
    pub(crate) expected_revision: String,
    pub(crate) expected_entry: serde_json::Value,
    pub(crate) updated_entry: serde_json::Value,
    pub(crate) declaration: serde_json::Value,
    pub(crate) runtime_plugin: String,
    pub(crate) phase: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) helper_receipt: Option<serde_json::Value>,
}

impl CatalogVolumeRetirementJournal {
    pub(crate) fn is_bound_to(
        &self,
        actor_id: uuid::Uuid,
        app_id: &str,
        volume_name: &str,
        expected_entry: &serde_json::Value,
    ) -> bool {
        self.actor_id == actor_id
            && self.app_id == app_id
            && self.volume_name == volume_name
            && self.expected_entry == *expected_entry
    }

    pub(crate) fn can_resume_catalog_commit(
        &self,
        current_catalog_entry: &serde_json::Value,
    ) -> bool {
        matches!(self.phase.as_str(), "purged" | "catalog_updated")
            && self.updated_entry == *current_catalog_entry
            && self.helper_receipt.is_some()
    }
}

pub(crate) async fn finish_catalog_volume_retirement(
    state: &ApiState,
    journal: &mut CatalogVolumeRetirementJournal,
) -> anyhow::Result<()> {
    let receipt = journal
        .helper_receipt
        .clone()
        .context("retirement journal is missing helper evidence")?;
    let apps = state
        .core
        .plugins
        .get("apps.core")
        .context("Apps service is unavailable")?;
    apps.invoke(
        "commit_catalog_volume_retirement",
        serde_json::json!({
            "request_id": journal.request_id,
            "actor_id": journal.actor_id,
            "app_id": journal.app_id,
            "volume_name": journal.volume_name,
            "expected_revision": journal.expected_revision,
            "expected_entry": journal.expected_entry,
            "updated_entry": journal.updated_entry,
            "helper_receipt": receipt
        }),
    )
    .await?;
    journal.phase = "catalog_updated".into();
    let namespace = "api.catalog_volume_retirements";
    let key = journal.request_id.to_string();
    state
        .core
        .state
        .put(namespace, &key, &serde_json::to_string(journal)?)?;

    let runtime = state
        .core
        .plugins
        .get(&journal.runtime_plugin)
        .context("container runtime provider is unavailable")?;
    let receipt_id = receipt
        .get("receipt_id")
        .and_then(serde_json::Value::as_str)
        .context("helper receipt identifier is invalid")?;
    runtime
        .invoke(
            "acknowledge_managed_volume_purge",
            serde_json::json!({"request_id":journal.request_id,"receipt_id":receipt_id}),
        )
        .await?;
    journal.phase = "complete".into();
    state
        .core
        .state
        .put(namespace, &key, &serde_json::to_string(journal)?)?;
    Ok(())
}

pub(crate) async fn retire_catalog_volume(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path((app_id, volume_name)): Path<(String, String)>,
    Json(request): Json<RetireCatalogVolumeRequest>,
) -> Response {
    if request.request_id.is_nil()
        || !valid_app_route_id(&app_id)
        || !valid_app_route_id(&volume_name)
        || !request.expected_entry.is_object()
        || request
            .expected_entry
            .get("id")
            .and_then(serde_json::Value::as_str)
            != Some(app_id.as_str())
        || request.confirmation != format!("RETIRE MANAGED VOLUME {app_id}/{volume_name}")
    {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "retirement identity or confirmation is invalid",
        )
        .into_response();
    }
    let app_resource = format!("app:{app_id}");
    let subject = match authorize_mutating(&state, &headers, &app_resource, "app.manage").await {
        Ok(subject) => subject,
        Err(error) => return error.into_response(),
    };
    let Some(cookie) = headers
        .get("cookie")
        .and_then(|header| header.to_str().ok())
        .and_then(|header| {
            header
                .split(';')
                .map(str::trim)
                .find_map(|part| part.strip_prefix("homekhelper_session="))
        })
    else {
        return ApiErrorResponse::new(
            StatusCode::UNAUTHORIZED,
            "browser session required for volume retirement",
        )
        .into_response();
    };
    let Some(token) = headers
        .get("x-homekhelper-host-access-token")
        .and_then(|header| header.to_str().ok())
    else {
        return ApiErrorResponse::new(
            StatusCode::FORBIDDEN,
            "fresh administrator elevation required to purge app data",
        )
        .into_response();
    };
    match state
        .core
        .auth
        .authenticate_host_access_token(cookie, token)
    {
        Ok(elevated) if elevated.id == subject.id && elevated.roles.contains("administrator") => {}
        _ => {
            return ApiErrorResponse::new(
                StatusCode::FORBIDDEN,
                "valid fresh administrator elevation required",
            )
            .into_response();
        }
    }

    let journal_namespace = "api.catalog_volume_retirements";
    let journal_key = request.request_id.to_string();
    let existing_journal = match state.core.state.get(journal_namespace, &journal_key) {
        Ok(Some(value)) => match serde_json::from_str::<CatalogVolumeRetirementJournal>(&value) {
            Ok(journal)
                if journal.is_bound_to(
                    subject.id,
                    &app_id,
                    &volume_name,
                    &request.expected_entry,
                ) =>
            {
                Some(journal)
            }
            _ => {
                return ApiErrorResponse::new(
                    StatusCode::CONFLICT,
                    "retirement request ID is already bound to different input",
                )
                .into_response();
            }
        },
        Ok(None) => None,
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "retirement journal could not be read",
            )
            .into_response();
        }
    };
    if let Some(journal) = existing_journal.as_ref() {
        let scope = journal
            .declaration
            .get("shared_scope")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(&journal.app_id);
        let resource = format!("storage:workload-volume/{scope}/{}", journal.volume_name);
        if let Err(error) = authorize_mutating(&state, &headers, &resource, "storage.manage").await
        {
            return error.into_response();
        }
        if journal.phase == "complete" {
            return Json(serde_json::json!({
                "request_id": request.request_id,
                "phase": journal.phase,
                "entry": journal.updated_entry
            }))
            .into_response();
        }
    }

    let Some(apps) = state.core.plugins.get("apps.core") else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "Apps service is unavailable",
        )
        .into_response();
    };
    let catalog = match apps.invoke("list_catalog", serde_json::json!({})).await {
        Ok(value) => value,
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "app catalog could not be read",
            )
            .into_response();
        }
    };
    let Some(mut entry) = catalog
        .as_array()
        .and_then(|entries| {
            entries
                .iter()
                .find(|entry| entry.get("id").and_then(serde_json::Value::as_str) == Some(&app_id))
        })
        .cloned()
    else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "app catalog entry was not found")
            .into_response();
    };
    let old_revision = match serde_json::to_vec(&entry) {
        Ok(serialized) => hex::encode(sha2::Sha256::digest(serialized)),
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "catalog entry could not be fingerprinted",
            )
            .into_response();
        }
    };
    if entry != request.expected_entry {
        if let Some(mut journal) = existing_journal.clone()
            && journal.can_resume_catalog_commit(&entry)
        {
            match finish_catalog_volume_retirement(&state, &mut journal).await {
                Ok(()) => return Json(serde_json::json!({"request_id":request.request_id,"phase":journal.phase,"entry":journal.updated_entry})).into_response(),
                Err(error) => {
                    tracing::warn!(request_id = %request.request_id, error = %error, "retirement replay could not finish catalog/receipt acknowledgement");
                    return ApiErrorResponse::new(StatusCode::SERVICE_UNAVAILABLE, "retirement is recoverable; retry with the same request ID").into_response();
                }
            }
        }
        return ApiErrorResponse::new(
            StatusCode::CONFLICT,
            "app catalog changed; reload before retiring this volume",
        )
        .into_response();
    }
    let expected_entry = entry.clone();
    let runtime = match entry.get("runtime").and_then(serde_json::Value::as_str) {
        Some("docker") => ("containers.docker", "docker"),
        Some("podman") => ("containers.podman", "podman"),
        _ => {
            return ApiErrorResponse::new(
                StatusCode::BAD_REQUEST,
                "only Docker and Podman app volumes can be retired here",
            )
            .into_response();
        }
    };
    let Some(volumes) = entry
        .pointer_mut("/package/deployment/volumes")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "app has no managed volume declarations",
        )
        .into_response();
    };
    let Some(volume_index) = volumes.iter().position(|volume| {
        volume.get("name").and_then(serde_json::Value::as_str) == Some(&volume_name)
    }) else {
        return ApiErrorResponse::new(
            StatusCode::NOT_FOUND,
            "managed volume was not declared by this app",
        )
        .into_response();
    };
    let declaration = volumes[volume_index].clone();
    if declaration
        .get("apfs")
        .is_some_and(|value| !value.is_null())
    {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "this retirement flow supports Docker or Podman managed volumes only",
        )
        .into_response();
    }
    let scope = declaration
        .get("shared_scope")
        .and_then(serde_json::Value::as_str)
        .unwrap_or(&app_id);
    let storage_resource = format!("storage:workload-volume/{scope}/{volume_name}");
    if let Err(error) =
        authorize_mutating(&state, &headers, &storage_resource, "storage.manage").await
    {
        return error.into_response();
    }
    let apps_list = match apps.invoke("list", serde_json::json!({})).await {
        Ok(value) => value,
        Err(_) => {
            return ApiErrorResponse::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "workload inventory could not be checked",
            )
            .into_response();
        }
    };
    if apps_list.as_array().is_some_and(|apps| {
        apps.iter()
            .any(|app| app.get("id").and_then(serde_json::Value::as_str) == Some(&app_id))
    }) {
        return ApiErrorResponse::new(
            StatusCode::CONFLICT,
            "remove the workload before retiring its data declaration",
        )
        .into_response();
    }
    // Do not delete a shared named volume while any catalog entry still declares it.
    if catalog.as_array().is_some_and(|entries| {
        entries.iter().any(|candidate| {
            candidate.get("id").and_then(serde_json::Value::as_str) != Some(&app_id)
                && candidate
                    .pointer("/package/deployment/volumes")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|other_volumes| {
                        other_volumes.iter().any(|other| {
                            other.get("name") == declaration.get("name")
                                && other.get("storage_root") == declaration.get("storage_root")
                                && other.get("shared_scope") == declaration.get("shared_scope")
                        })
                    })
        })
    }) {
        return ApiErrorResponse::new(
            StatusCode::CONFLICT,
            "another app catalog entry still declares this shared volume",
        )
        .into_response();
    }
    let updated = {
        let Some(volumes) = entry
            .pointer_mut("/package/deployment/volumes")
            .and_then(serde_json::Value::as_array_mut)
        else {
            return ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "validated catalog volume list disappeared",
            )
            .into_response();
        };
        volumes.remove(volume_index);
        entry
    };
    let mut journal = CatalogVolumeRetirementJournal {
        request_id: request.request_id,
        actor_id: subject.id,
        app_id: app_id.clone(),
        volume_name: volume_name.clone(),
        expected_revision: old_revision,
        expected_entry: expected_entry.clone(),
        updated_entry: updated.clone(),
        declaration: declaration.clone(),
        runtime_plugin: runtime.0.to_owned(),
        phase: "prepared".into(),
        helper_receipt: None,
    };
    match existing_journal {
        Some(existing)
            if existing.expected_entry == journal.expected_entry
                && existing.updated_entry == journal.updated_entry
                && existing.declaration == journal.declaration
                && existing.runtime_plugin == journal.runtime_plugin =>
        {
            journal = existing
        }
        Some(_) => {
            return ApiErrorResponse::new(
                StatusCode::CONFLICT,
                "retirement request ID is already bound to different volume data",
            )
            .into_response();
        }
        None => {
            let serialized = match serde_json::to_string(&journal) {
                Ok(serialized) => serialized,
                Err(_) => {
                    return ApiErrorResponse::new(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "retirement journal could not be serialized",
                    )
                    .into_response();
                }
            };
            if state
                .core
                .state
                .put(journal_namespace, &journal_key, &serialized)
                .is_err()
            {
                return ApiErrorResponse::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "could not persist retirement journal",
                )
                .into_response();
            }
        }
    }
    if journal.phase == "prepared" {
        let Some(runtime_plugin) = state.core.plugins.get(runtime.0) else {
            return ApiErrorResponse::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "container runtime provider is unavailable",
            )
            .into_response();
        };
        let purge_input = serde_json::json!({
            "id": app_id,
            "volumes": [declaration],
            "confirmation": format!("PURGE MANAGED VOLUMES {app_id}"),
            "request_id": request.request_id
        });
        let context = InvocationContext::new(
            subject.clone(),
            core_invocation_authorizer(state.core.clone(), subject.clone()),
        );
        match runtime_plugin
            .invoke_with_context("purge_managed_volumes", purge_input, context)
            .await
        {
            Ok(result) => {
                let Some(receipt) = result.get("receipt").cloned() else {
                    return ApiErrorResponse::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "runtime helper returned no purge receipt",
                    )
                    .into_response();
                };
                journal.phase = "purged".into();
                journal.helper_receipt = Some(receipt);
                let serialized = match serde_json::to_string(&journal) {
                    Ok(serialized) => serialized,
                    Err(_) => {
                        return ApiErrorResponse::new(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "purge completed; recovery record could not be serialized",
                        )
                        .into_response();
                    }
                };
                if state
                    .core
                    .state
                    .put(journal_namespace, &journal_key, &serialized)
                    .is_err()
                {
                    return ApiErrorResponse::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "purge completed but its recovery record could not be saved",
                    )
                    .into_response();
                }
            }
            Err(error) => {
                tracing::warn!(app_id = %app_id, volume = %volume_name, error = %error, "managed-volume retirement purge did not complete");
                return ApiErrorResponse::new(StatusCode::SERVICE_UNAVAILABLE, "volume purge did not complete; declaration remains unchanged and retry with the same request ID").into_response();
            }
        }
    }
    if let Err(error) = authorize_mutating(&state, &headers, &app_resource, "app.manage").await {
        return error.into_response();
    }
    if let Err(error) =
        authorize_mutating(&state, &headers, &storage_resource, "storage.manage").await
    {
        return error.into_response();
    }
    match finish_catalog_volume_retirement(&state, &mut journal).await {
        Ok(()) => Json(serde_json::json!({"request_id": request.request_id, "phase": journal.phase, "entry": updated})).into_response(),
        Err(error) => {
            tracing::warn!(app_id = %app_id, volume = %volume_name, error = %error, "managed-volume retirement catalog commit did not complete");
            ApiErrorResponse::new(StatusCode::SERVICE_UNAVAILABLE, "retirement is recoverable; retry with the same request ID").into_response()
        }
    }
}
