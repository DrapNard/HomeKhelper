//! Generation jobs, core releases and plugin builder handlers.

use super::*;

#[derive(Deserialize)]
pub(crate) struct CreateGenerationJobRequest {
    pub(crate) activate: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InstallPluginRequest {
    pub(crate) job_id: String,
    pub(crate) plugin_id: String,
    #[serde(default = "default_plugin_version_requirement")]
    pub(crate) version_requirement: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RemovePluginRequest {
    pub(crate) job_id: String,
    pub(crate) plugin_id: String,
    pub(crate) confirmation: String,
}

pub(crate) fn default_plugin_version_requirement() -> String {
    "*".to_owned()
}

#[derive(Deserialize)]
pub(crate) struct GenerationArtifactUpload {
    pub(crate) files: Vec<GenerationArtifactUploadFile>,
}

#[derive(Deserialize)]
pub(crate) struct GenerationArtifactUploadFile {
    pub(crate) path: String,
    pub(crate) data_base64: String,
}

pub(crate) fn decode_generation_artifact(
    upload: GenerationArtifactUpload,
) -> Result<Vec<GenerationArtifactFile>, ApiErrorResponse> {
    if upload.files.is_empty() || upload.files.len() > MAX_GENERATION_ARTIFACT_FILES {
        return Err(ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "invalid generation artifact file count",
        ));
    }
    let mut total = 0usize;
    let mut files = Vec::with_capacity(upload.files.len());
    for file in upload.files {
        let contents = BASE64.decode(file.data_base64).map_err(|_| {
            ApiErrorResponse::new(
                StatusCode::BAD_REQUEST,
                "generation artifact file is not base64",
            )
        })?;
        total = total.checked_add(contents.len()).ok_or_else(|| {
            ApiErrorResponse::new(StatusCode::BAD_REQUEST, "generation artifact is too large")
        })?;
        if total > MAX_GENERATION_ARTIFACT_BYTES {
            return Err(ApiErrorResponse::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "generation artifact is too large",
            ));
        }
        files.push(GenerationArtifactFile {
            path: file.path,
            contents,
        });
    }
    Ok(files)
}

pub(crate) async fn generation_jobs(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Err(response) = authorize(&state, &headers, "generations", "generation.manage").await {
        return response.into_response();
    }
    let Some(controller) = state.generation_jobs.as_ref() else {
        return Json(Vec::<GenerationJobStatus>::new()).into_response();
    };
    match controller.list() {
        Ok(jobs) => Json(jobs).into_response(),
        Err(error) => {
            tracing::warn!(error = %error, "could not list generation jobs");
            ApiErrorResponse::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "generation job status unavailable",
            )
            .into_response()
        }
    }
}

pub(crate) async fn available_core_releases(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Response {
    if let Err(error) = authorize(&state, &headers, "generations", "generation.manage").await {
        return error.into_response();
    }
    if !cfg!(target_os = "linux") {
        return ApiErrorResponse::new(
            StatusCode::NOT_IMPLEMENTED,
            "Linux HomeKhelper releases are not applicable to this server",
        )
        .into_response();
    }
    let target_arch = match std::env::consts::ARCH {
        "x86_64" => "x86_64",
        "aarch64" => "aarch64",
        _ => {
            return ApiErrorResponse::new(
                StatusCode::NOT_IMPLEMENTED,
                "HomeKhelper releases are not published for this architecture",
            )
            .into_response();
        }
    };
    let target = format!("linux-{target_arch}");
    static RELEASE_CACHE: OnceLock<Mutex<Option<(Instant, serde_json::Value)>>> = OnceLock::new();
    let cache = RELEASE_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(cache) = cache.lock()
        && let Some((created, snapshot)) = cache.as_ref()
        && created.elapsed() < Duration::from_secs(900)
    {
        return Json(snapshot.clone()).into_response();
    }
    let result = async {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(8))
            .user_agent(concat!("HomeKhelper/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let response = client
            .get("https://api.github.com/repos/DrapNard/HomeKhelper/releases?per_page=30")
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .send()
            .await?
            .error_for_status()?;
        let bytes = response.bytes().await?;
        if bytes.len() > 2 * 1024 * 1024 {
            anyhow::bail!("GitHub release metadata exceeded its size limit")
        }
        let releases: serde_json::Value = serde_json::from_slice(&bytes)?;
        let rows = releases.as_array().ok_or_else(|| anyhow::anyhow!("invalid GitHub releases response"))?;
        let mut available = Vec::new();
        for release in rows {
            let Some(tag) = release.get("tag_name").and_then(serde_json::Value::as_str) else { continue };
            let Some(version) = tag.strip_prefix('v').and_then(|tag| semver::Version::parse(tag).ok()) else { continue };
            let expected_asset = format!("homekhelper-{tag}-{target}.tar");
            let Some(asset) = release
                .get("assets")
                .and_then(serde_json::Value::as_array)
                .and_then(|assets| assets.iter().find(|asset| asset.get("name").and_then(serde_json::Value::as_str) == Some(expected_asset.as_str())))
            else { continue };
            let digest = asset.get("digest").and_then(serde_json::Value::as_str).unwrap_or_default();
            if !digest.starts_with("sha256:") || digest.len() != 71 { continue; }
            available.push(serde_json::json!({
                "tag": tag,
                "version": version.to_string(),
                "published_at": release.get("published_at").and_then(serde_json::Value::as_str),
                "prerelease": release.get("prerelease").and_then(serde_json::Value::as_bool).unwrap_or(false),
                "asset": expected_asset,
                "digest": digest,
            }));
        }
        available.sort_by(|left, right| {
            let left_version = left.get("version").and_then(serde_json::Value::as_str).and_then(|value| semver::Version::parse(value).ok());
            let right_version = right.get("version").and_then(serde_json::Value::as_str).and_then(|value| semver::Version::parse(value).ok());
            right_version.cmp(&left_version)
        });
        Ok::<_, anyhow::Error>(serde_json::json!({
            "current_version": env!("CARGO_PKG_VERSION"),
            "target": target,
            "checked_at_unix": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs(),
            "releases": available,
        }))
    }.await;
    match result {
        Ok(releases) => {
            if let Ok(mut cache) = cache.lock() {
                *cache = Some((Instant::now(), releases.clone()));
            }
            Json(releases).into_response()
        }
        Err(error) => {
            tracing::warn!(error = %error, "could not refresh HomeKhelper GitHub release information");
            ApiErrorResponse::new(
                StatusCode::BAD_GATEWAY,
                "HomeKhelper release information is unavailable",
            )
            .into_response()
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RefreshCoreReleaseRequest {
    pub(crate) tag: String,
}

pub(crate) async fn refresh_core_release(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<RefreshCoreReleaseRequest>,
) -> Response {
    let subject =
        match authorize_mutating(&state, &headers, "generations", "generation.manage").await {
            Ok(subject) => subject,
            Err(response) => return response.into_response(),
        };
    let valid_tag = request.tag.len() <= 128
        && request.tag.strip_prefix('v').is_some_and(|version| {
            !version.contains('+') && semver::Version::parse(version).is_ok()
        });
    if !valid_tag {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "release tag must be a semantic version such as v1.2.3 (without build metadata)",
        )
        .into_response();
    }
    let Some(controller) = state.generation_jobs.as_ref() else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "core release verification is unavailable",
        )
        .into_response();
    };
    match controller.refresh_core_release(&request.tag).await {
        Ok(result) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                "generations",
                "generation.core_release.refresh",
                true,
            );
            Json(result).into_response()
        }
        Err(error) => {
            tracing::warn!(tag = %request.tag, error = %error, "core release verification failed");
            let _ = record_operation_outcome(
                &state,
                &subject,
                "generations",
                "generation.core_release.refresh",
                false,
            );
            ApiErrorResponse::new(
                StatusCode::BAD_GATEWAY,
                "HomeKhelper GitHub release could not be verified",
            )
            .into_response()
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PrepareCoreReleaseRequest {
    pub(crate) job_id: String,
    pub(crate) tag: String,
}

pub(crate) async fn prepare_core_release(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<PrepareCoreReleaseRequest>,
) -> Response {
    let subject =
        match authorize_mutating(&state, &headers, "generations", "generation.manage").await {
            Ok(subject) => subject,
            Err(response) => return response.into_response(),
        };
    let version = request.tag.strip_prefix('v').unwrap_or_default();
    let valid_tag = request.tag.len() <= 128
        && !version.contains('+')
        && semver::Version::parse(version).is_ok();
    if uuid::Uuid::parse_str(&request.job_id).is_err() || !valid_tag {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "preparation requires an existing generation job ID and a semantic-version tag",
        )
        .into_response();
    }
    let Some(controller) = state.generation_jobs.as_ref() else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "core release preparation is unavailable",
        )
        .into_response();
    };
    match controller
        .prepare_core_release(&request.job_id, &request.tag)
        .await
    {
        Ok(job) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                "generations",
                "generation.core_release.prepare",
                true,
            );
            Json(serde_json::json!({"tag": request.tag, "job": job})).into_response()
        }
        Err(error) => {
            tracing::warn!(tag = %request.tag, job_id = %request.job_id, error = %error, "core release candidate preparation failed");
            let _ = record_operation_outcome(
                &state,
                &subject,
                "generations",
                "generation.core_release.prepare",
                false,
            );
            ApiErrorResponse::new(
                StatusCode::BAD_GATEWAY,
                "HomeKhelper release could not be prepared as a generation candidate",
            )
            .into_response()
        }
    }
}

pub(crate) async fn plugin_builder_status(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Response {
    if let Err(response) = authorize(&state, &headers, "generations", "generation.manage").await {
        return response.into_response();
    }
    let configured = state
        .generation_jobs
        .as_ref()
        .is_some_and(|controller| controller.plugin_builder_configured());
    Json(serde_json::json!({
        "configured": configured,
        "install_available": configured,
        "reason": if configured { serde_json::Value::Null } else {
            serde_json::Value::String("Configure the local GitHub-verified plugin build service to install plugins.".into())
        }
    })).into_response()
}

pub(crate) async fn plugin_catalog(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    let subject = match authorize(&state, &headers, "generations", "generation.manage").await {
        Ok(subject) => subject,
        Err(response) => return response.into_response(),
    };
    let Some(controller) = state.generation_jobs.as_ref() else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "generation deployment is unavailable",
        )
        .into_response();
    };
    if !controller.plugin_builder_configured() {
        // TODO(plugins): wire default/example verified plugin catalog and buildd path for admin installs.
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "verified plugin catalog is not configured",
        )
        .into_response();
    }
    match controller.plugin_catalog().await {
        Ok(catalog) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                "generations",
                "plugin.catalog.list",
                true,
            );
            Json(catalog).into_response()
        }
        Err(error) => {
            tracing::warn!(error = %error, "validated plugin catalog is unavailable");
            let _ = record_operation_outcome(
                &state,
                &subject,
                "generations",
                "plugin.catalog.list",
                false,
            );
            ApiErrorResponse::new(
                StatusCode::BAD_GATEWAY,
                "HomeKhelper could not load its verified plugin catalog",
            )
            .into_response()
        }
    }
}

pub(crate) async fn install_plugin_from_builder(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<InstallPluginRequest>,
) -> Response {
    let subject =
        match authorize_mutating(&state, &headers, "generations", "generation.manage").await {
            Ok(subject) => subject,
            Err(response) => return response.into_response(),
        };
    let valid_plugin_id = !request.plugin_id.is_empty()
        && request.plugin_id.len() <= 128
        && request
            .plugin_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if !valid_plugin_id
        || uuid::Uuid::parse_str(&request.job_id).is_err()
        || request.version_requirement.is_empty()
        || request.version_requirement.len() > 128
        || semver::VersionReq::parse(&request.version_requirement).is_err()
    {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "plugin identifier or version requirement is invalid",
        )
        .into_response();
    }
    let Some(controller) = state.generation_jobs.as_ref() else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "generation deployment is unavailable",
        )
        .into_response();
    };
    if !controller.plugin_builder_configured() {
        // TODO(plugins): wire default/example verified plugin catalog and buildd path for admin installs.
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "verified plugin build service is not configured",
        )
        .into_response();
    }
    let resource = format!("plugin:{}", request.plugin_id);
    match controller
        .install_plugin(
            &request.job_id,
            &request.plugin_id,
            &request.version_requirement,
        )
        .await
    {
        Ok(job) => {
            let _ = record_operation_outcome(&state, &subject, &resource, "plugin.install", true);
            Json(job).into_response()
        }
        Err(error) => {
            tracing::warn!(plugin_id = %request.plugin_id, error = %error, "trusted builder plugin installation failed");
            let _ = record_operation_outcome(&state, &subject, &resource, "plugin.install", false);
            ApiErrorResponse::new(
                StatusCode::BAD_GATEWAY,
                "plugin build service could not produce a verified generation",
            )
            .into_response()
        }
    }
}

pub(crate) async fn remove_plugin_from_builder(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<RemovePluginRequest>,
) -> Response {
    let subject =
        match authorize_mutating(&state, &headers, "generations", "generation.manage").await {
            Ok(subject) => subject,
            Err(response) => return response.into_response(),
        };
    let valid_plugin_id = !request.plugin_id.is_empty()
        && request.plugin_id.len() <= 128
        && request
            .plugin_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if !valid_plugin_id
        || uuid::Uuid::parse_str(&request.job_id).is_err()
        || request.confirmation != format!("REMOVE PLUGIN {}", request.plugin_id)
    {
        return ApiErrorResponse::new(
            StatusCode::BAD_REQUEST,
            "plugin removal request or confirmation is invalid",
        )
        .into_response();
    }
    let Some(plugins) = state.external_plugins.as_ref() else {
        return ApiErrorResponse::new(
            StatusCode::CONFLICT,
            "external plugin generation is unavailable",
        )
        .into_response();
    };
    if let Err(error) = plugins.validate_removal(&request.plugin_id) {
        tracing::info!(plugin_id = %request.plugin_id, error = %error, "plugin removal was not eligible");
        return ApiErrorResponse::new(
            StatusCode::CONFLICT,
            "plugin is absent or required by another installed plugin",
        )
        .into_response();
    }
    let Some(jobs) = state.generation_jobs.as_ref() else {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "generation deployment is unavailable",
        )
        .into_response();
    };
    if !jobs.plugin_builder_configured() {
        return ApiErrorResponse::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "verified plugin build service is not configured",
        )
        .into_response();
    }
    let resource = format!("plugin:{}", request.plugin_id);
    match jobs
        .remove_plugin(&request.job_id, &request.plugin_id)
        .await
    {
        Ok(job) => {
            let _ = record_operation_outcome(&state, &subject, &resource, "plugin.remove", true);
            Json(job).into_response()
        }
        Err(error) => {
            tracing::warn!(plugin_id = %request.plugin_id, error = %error, "trusted builder plugin removal failed");
            let _ = record_operation_outcome(&state, &subject, &resource, "plugin.remove", false);
            ApiErrorResponse::new(
                StatusCode::BAD_GATEWAY,
                "plugin build service could not produce a safe removal generation",
            )
            .into_response()
        }
    }
}

pub(crate) async fn create_generation_job(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(request): Json<CreateGenerationJobRequest>,
) -> Response {
    let subject =
        match authorize_mutating(&state, &headers, "generations", "generation.manage").await {
            Ok(subject) => subject,
            Err(response) => return response.into_response(),
        };
    let Some(controller) = state.generation_jobs.as_ref() else {
        return ApiErrorResponse::new(
            StatusCode::NOT_FOUND,
            "generation deployment is unavailable",
        )
        .into_response();
    };
    match controller.create(request.activate).await {
        Ok(job) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                "generations",
                "generation.create",
                true,
            );
            (StatusCode::CREATED, Json(job)).into_response()
        }
        Err(error) => {
            tracing::warn!(error = %error, "could not create generation job");
            let _ = record_operation_outcome(
                &state,
                &subject,
                "generations",
                "generation.create",
                false,
            );
            ApiErrorResponse::new(StatusCode::CONFLICT, "could not create generation job")
                .into_response()
        }
    }
}

pub(crate) async fn stage_generation_artifact(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(upload): Json<GenerationArtifactUpload>,
) -> Response {
    let subject = match authorize_mutating(
        &state,
        &headers,
        &format!("generation:{id}"),
        "generation.manage",
    )
    .await
    {
        Ok(subject) => subject,
        Err(response) => return response.into_response(),
    };
    let files = match decode_generation_artifact(upload) {
        Ok(files) => files,
        Err(response) => return response.into_response(),
    };
    let Some(controller) = state.generation_jobs.as_ref() else {
        return ApiErrorResponse::new(
            StatusCode::NOT_FOUND,
            "generation deployment is unavailable",
        )
        .into_response();
    };
    match controller.stage(&id, files).await {
        Ok(job) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                &format!("generation:{id}"),
                "generation.stage",
                true,
            );
            Json(job).into_response()
        }
        Err(error) => {
            tracing::warn!(generation_job = %id, error = %error, "could not stage generation artifact");
            let _ = record_operation_outcome(
                &state,
                &subject,
                &format!("generation:{id}"),
                "generation.stage",
                false,
            );
            ApiErrorResponse::new(
                StatusCode::BAD_REQUEST,
                "could not stage generation artifact",
            )
            .into_response()
        }
    }
}

pub(crate) async fn start_generation_job(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let subject = match authorize_mutating(
        &state,
        &headers,
        &format!("generation:{id}"),
        "generation.manage",
    )
    .await
    {
        Ok(subject) => subject,
        Err(response) => return response.into_response(),
    };
    let Some(controller) = state.generation_jobs.as_ref() else {
        return ApiErrorResponse::new(
            StatusCode::NOT_FOUND,
            "generation deployment is unavailable",
        )
        .into_response();
    };
    match controller.start(&id).await {
        Ok(job) => {
            let _ = record_operation_outcome(
                &state,
                &subject,
                &format!("generation:{id}"),
                "generation.start",
                true,
            );
            Json(job).into_response()
        }
        Err(error) => {
            tracing::warn!(generation_job = %id, error = %error, "could not start generation job");
            let _ = record_operation_outcome(
                &state,
                &subject,
                &format!("generation:{id}"),
                "generation.start",
                false,
            );
            ApiErrorResponse::new(StatusCode::CONFLICT, "could not start generation job")
                .into_response()
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct ExternalPluginEnabledRequest {
    pub(crate) enabled: bool,
}

pub(crate) async fn set_external_plugin_enabled(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Path(plugin_id): Path<String>,
    Json(request): Json<ExternalPluginEnabledRequest>,
) -> Response {
    if let Err(response) = authorize(
        &state,
        &headers,
        &format!("plugin:{plugin_id}"),
        "plugin.manage",
    )
    .await
    {
        return response.into_response();
    }
    let Some(controller) = state.external_plugins.as_ref() else {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "external plugin not found")
            .into_response();
    };
    if !controller.contains(&plugin_id) {
        return ApiErrorResponse::new(StatusCode::NOT_FOUND, "external plugin not found")
            .into_response();
    }
    match controller.set_enabled(&plugin_id, request.enabled).await {
        Ok(()) => {
            Json(serde_json::json!({"id": plugin_id, "enabled": request.enabled})).into_response()
        }
        Err(error) => {
            tracing::warn!(plugin = %plugin_id, enabled = request.enabled, error = %error, "external plugin lifecycle request failed");
            ApiErrorResponse::new(
                StatusCode::CONFLICT,
                "external plugin lifecycle change failed",
            )
            .into_response()
        }
    }
}
