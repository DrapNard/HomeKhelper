//! Generation jobs.

use super::*;

pub(crate) const GENERATION_JOB_FORMAT_VERSION: u32 = 1;
pub(crate) const MAX_GENERATION_JOB_FILES: usize = 4096;

#[cfg(target_os = "macos")]
pub(crate) fn default_build_results_directory() -> PathBuf {
    PathBuf::from("/Library/Application Support/HomeKhelper/build-results")
}
#[cfg(not(target_os = "macos"))]
pub(crate) fn default_build_results_directory() -> PathBuf {
    PathBuf::from("/var/lib/homekhelper-build-results")
}

#[cfg(unix)]
pub(crate) fn result_file_is_trusted(metadata: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    (cfg!(test) || metadata.uid() == 0)
        && metadata.mode() & 0o022 == 0
        && metadata.mode() & 0o004 != 0
}

#[cfg(not(unix))]
pub(crate) fn result_file_is_trusted(_: &fs::Metadata) -> bool {
    false
}

#[derive(serde::Deserialize, serde::Serialize)]
pub(crate) struct GenerationJobFile {
    pub(crate) format_version: u32,
    pub(crate) activate: bool,
    #[serde(default)]
    pub(crate) core_release_tag: Option<String>,
    #[serde(default)]
    pub(crate) core_release_prepared: bool,
    #[serde(default)]
    pub(crate) plugin_operation: Option<String>,
    #[serde(default)]
    pub(crate) plugin_id: Option<String>,
    #[serde(default)]
    pub(crate) version_requirement: Option<String>,
    /// Exact generation bound into the trusted builder request for replay-safe retries.
    #[serde(default)]
    pub(crate) builder_base_generation_id: Option<uuid::Uuid>,
    #[serde(default)]
    pub(crate) builder_base_generation_pinned: bool,
    #[serde(default)]
    pub(crate) state: Option<String>,
    #[serde(default)]
    pub(crate) generation_id: Option<uuid::Uuid>,
    #[serde(default)]
    pub(crate) message: Option<String>,
}

#[derive(serde::Deserialize, serde::Serialize)]
pub(crate) struct GenerationJobResultFile {
    pub(crate) job_id: uuid::Uuid,
    #[serde(default)]
    pub(crate) state: Option<String>,
    #[serde(default)]
    pub(crate) generation_id: Option<uuid::Uuid>,
    #[serde(default)]
    pub(crate) message: Option<String>,
}

/// Daemon-side intake for generation jobs. It stores only regular files below the daemon
/// state directory; the privileged worker later copies and verifies them again in root-owned
/// staging before installation.
pub(crate) struct UnixSocketGenerationJobController {
    pub(crate) inbox: PathBuf,
    pub(crate) results: PathBuf,
    pub(crate) socket: PathBuf,
    pub(crate) base_generation_id: Option<uuid::Uuid>,
    pub(crate) base_generation: Option<Arc<VerifiedGeneration>>,
    pub(crate) plugin_builder: Option<PluginBuilderClient>,
    pub(crate) generation_mutation_lock: tokio::sync::Mutex<()>,
    #[cfg(test)]
    pub(crate) install_locks: tokio::sync::Mutex<
        std::collections::HashMap<uuid::Uuid, std::sync::Weak<tokio::sync::Mutex<()>>>,
    >,
}

impl UnixSocketGenerationJobController {
    pub(crate) fn new(state_path: &Path, socket: impl Into<PathBuf>) -> Self {
        let state_root = state_path.parent().unwrap_or_else(|| Path::new("."));
        let results = if cfg!(test) {
            state_root.join("build-results-fixture")
        } else {
            std::env::var_os("HOMEKHELPER_BUILD_RESULTS")
                .map(PathBuf::from)
                .unwrap_or_else(default_build_results_directory)
        };
        #[cfg(test)]
        let _ = fs::create_dir_all(&results);
        Self {
            inbox: state_root.join("build-inbox"),
            // This root-owned directory is outside daemon-writable state and generation payloads.
            // The daemon only reads worker receipts; the fixed worker is their sole writer.
            results,
            socket: socket.into(),
            base_generation_id: None,
            base_generation: None,
            plugin_builder: None,
            generation_mutation_lock: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            install_locks: tokio::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    pub(crate) fn with_active_generation(mut self, generation: Arc<VerifiedGeneration>) -> Self {
        self.base_generation_id = Some(generation.manifest.unsigned.id);
        self.base_generation = Some(generation);
        self
    }

    pub(crate) fn with_plugin_builder(mut self, builder: PluginBuilderClient) -> Self {
        self.plugin_builder = Some(builder);
        self
    }

    #[cfg(test)]
    pub(crate) async fn install_lock(&self, id: uuid::Uuid) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.install_locks.lock().await;
        locks.retain(|_, lock| lock.strong_count() > 0);
        if let Some(lock) = locks.get(&id).and_then(std::sync::Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(id, Arc::downgrade(&lock));
        lock
    }

    pub(crate) fn job_path(&self, id: uuid::Uuid) -> PathBuf {
        self.inbox.join(format!("{id}.json"))
    }

    /// Keep the worker inbox private even when the daemon inherits a permissive umask or
    /// encounters a directory created by an older daemon version. The worker independently
    /// enforces this boundary, so any path that creates or consumes inbox data must uphold it.
    pub(crate) fn ensure_private_inbox(&self) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

            match fs::DirBuilder::new().mode(0o700).create(&self.inbox) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error).context("create private generation job inbox"),
            }

            // O_NOFOLLOW and O_DIRECTORY make validation apply to the object we actually
            // chmod, not to a symlink target that could be substituted between metadata calls.
            let directory = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
                .open(&self.inbox)
                .context("open private generation job inbox without following symlinks")?;
            let metadata = directory.metadata()?;
            // SAFETY: geteuid has no pointer arguments or side effects and is safe to query here.
            let daemon_uid = unsafe { libc::geteuid() };
            if !metadata.is_dir() || metadata.uid() != daemon_uid {
                anyhow::bail!("generation job inbox must be a real directory owned by the daemon")
            }

            if metadata.mode() & 0o7777 != 0o700 {
                directory.set_permissions(fs::Permissions::from_mode(0o700))?;
            }

            let metadata = directory.metadata()?;
            let path_metadata =
                fs::symlink_metadata(&self.inbox).context("recheck generation job inbox path")?;
            if !metadata.is_dir()
                || metadata.uid() != daemon_uid
                || metadata.mode() & 0o7777 != 0o700
                || !path_metadata.is_dir()
                || path_metadata.file_type().is_symlink()
                || path_metadata.dev() != metadata.dev()
                || path_metadata.ino() != metadata.ino()
            {
                anyhow::bail!("generation job inbox must be a private real directory")
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            anyhow::bail!("generation job inbox requires Unix directory permission semantics")
        }
    }

    pub(crate) async fn start_generation_job(&self, id: uuid::Uuid) -> Result<GenerationJobStatus> {
        let job = self.read_job(id)?;
        let current_status = self.status(id, &job);
        if current_status.state == "completed" {
            return Ok(current_status);
        }
        let generation_id = if job.core_release_prepared {
            job.generation_id
                .context("prepared core release job has no candidate generation ID")?
        } else {
            if !self
                .inbox
                .join(id.to_string())
                .join("generation/generation.json")
                .is_file()
            {
                anyhow::bail!("generation artifact is not staged")
            }
            self.staged_generation_id(id)?
        };
        self.update_job(id, "installing", Some(generation_id), None)?;
        if let Err(error) = self.start_worker(id).await {
            self.update_job(
                id,
                "failed",
                Some(generation_id),
                Some(format!("Deployment failed; inspect homekhelper-buildd@{id}.service in the server journal.")),
            )?;
            return Err(error);
        }
        let job = self.update_job(id, "installing", Some(generation_id), None)?;
        Ok(self.status(id, &job))
    }

    pub(crate) fn read_job(&self, id: uuid::Uuid) -> Result<GenerationJobFile> {
        self.ensure_private_inbox()?;
        let path = self.job_path(id);
        let metadata = fs::symlink_metadata(&path).context("inspect generation job")?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            anyhow::bail!("generation job is not a regular file")
        }
        let job: GenerationJobFile = serde_json::from_slice(&fs::read(path)?)?;
        if job.format_version != GENERATION_JOB_FORMAT_VERSION {
            anyhow::bail!("unsupported generation job format")
        }
        Ok(job)
    }

    pub(crate) fn status(&self, id: uuid::Uuid, job: &GenerationJobFile) -> GenerationJobStatus {
        if let Some(result) = self.read_result(id).filter(|result| {
            result.state.as_deref() == Some("failed") || result.generation_id == job.generation_id
        }) {
            let generation_id = result
                .generation_id
                .or(job.generation_id)
                .map(|id| id.to_string());
            if result.state.as_deref() == Some("failed") {
                return GenerationJobStatus {
                    id: id.to_string(),
                    activate: job.activate,
                    core_release_tag: job.core_release_tag.clone(),
                    state: "failed".into(),
                    generation_id,
                    message: result.message.or_else(|| {
                        Some("Deployment failed; inspect the server journal for details.".into())
                    }),
                    plugin_id: job.plugin_id.clone(),
                    version_requirement: job.version_requirement.clone(),
                    plugin_operation: job.plugin_operation.clone(),
                };
            }
            if generation_id.is_some()
                && result
                    .state
                    .as_deref()
                    .is_none_or(|state| state == "completed")
            {
                return GenerationJobStatus {
                    id: id.to_string(),
                    activate: job.activate,
                    core_release_tag: job.core_release_tag.clone(),
                    state: "completed".into(),
                    generation_id,
                    message: None,
                    plugin_id: job.plugin_id.clone(),
                    version_requirement: job.version_requirement.clone(),
                    plugin_operation: job.plugin_operation.clone(),
                };
            }
        }
        let artifact = self
            .inbox
            .join(id.to_string())
            .join("generation/generation.json");
        GenerationJobStatus {
            id: id.to_string(),
            activate: job.activate,
            core_release_tag: job.core_release_tag.clone(),
            state: if let Some(state) = &job.state {
                state.clone()
            } else if artifact.is_file() {
                "staged".into()
            } else {
                "draft".into()
            },
            generation_id: job.generation_id.map(|id| id.to_string()),
            message: job.message.clone(),
            plugin_id: job.plugin_id.clone(),
            version_requirement: job.version_requirement.clone(),
            plugin_operation: job
                .plugin_operation
                .clone()
                .or_else(|| job.plugin_id.as_ref().map(|_| "install".into())),
        }
    }

    pub(crate) fn read_result(&self, id: uuid::Uuid) -> Option<GenerationJobResultFile> {
        let path = self.results.join(format!("{id}.json"));
        self.valid_result_directory().ok()?;
        let metadata = fs::symlink_metadata(&path).ok()?;
        if !metadata.is_file()
            || metadata.file_type().is_symlink()
            || metadata.len() > 4096
            || !result_file_is_trusted(&metadata)
        {
            return None;
        }
        let result: GenerationJobResultFile = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
        (result.job_id == id).then_some(result)
    }

    pub(crate) fn valid_result_directory(&self) -> Result<()> {
        let metadata = fs::symlink_metadata(&self.results)
            .context("inspect root-owned generation result directory")?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            anyhow::bail!("generation result directory must be a real directory")
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if (!cfg!(test) && metadata.uid() != 0)
                || metadata.mode() & 0o022 != 0
                || (!cfg!(test) && metadata.mode() & 0o005 != 0o005)
            {
                anyhow::bail!(
                    "generation result directory must be root-owned and not writable by group or others"
                )
            }
        }
        Ok(())
    }

    pub(crate) fn persist_job(&self, id: uuid::Uuid, job: &GenerationJobFile) -> Result<()> {
        self.ensure_private_inbox()?;
        let path = self.job_path(id);
        let temporary = self
            .inbox
            .join(format!(".{id}.{}.tmp", uuid::Uuid::new_v4()));
        let bytes = serde_json::to_vec(job)?;
        let result = (|| -> Result<()> {
            #[cfg(unix)]
            let mut file = {
                use std::os::unix::fs::OpenOptionsExt;
                fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&temporary)?
            };
            #[cfg(not(unix))]
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)?;
            file.write_all(&bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
                let metadata = file.metadata()?;
                if !metadata.is_file()
                    // SAFETY: geteuid has no pointer arguments or side effects.
                    || metadata.uid() != unsafe { libc::geteuid() }
                    || metadata.mode() & 0o7777 != 0o600
                {
                    anyhow::bail!("generation job file must be a private regular file")
                }
            }
            file.sync_all()?;
            fs::rename(&temporary, &path)?;
            fs::File::open(&self.inbox)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(temporary);
        }
        result
    }

    pub(crate) fn update_job(
        &self,
        id: uuid::Uuid,
        state: &str,
        generation_id: Option<uuid::Uuid>,
        message: Option<String>,
    ) -> Result<GenerationJobFile> {
        let mut job = self.read_job(id)?;
        job.state = Some(state.to_owned());
        job.generation_id = generation_id;
        job.message = message;
        self.persist_job(id, &job)?;
        Ok(job)
    }

    pub(crate) fn staged_generation_id(&self, id: uuid::Uuid) -> Result<uuid::Uuid> {
        let manifest = self
            .inbox
            .join(id.to_string())
            .join("generation/generation.json");
        let metadata = fs::symlink_metadata(&manifest).context("inspect staged generation")?;
        if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > 1024 * 1024
        {
            anyhow::bail!("staged generation manifest is not a bounded regular file")
        }
        let manifest: GenerationIdentity = serde_json::from_slice(&fs::read(manifest)?)?;
        Ok(manifest.id)
    }

    pub(crate) fn artifact_destination(&self, id: uuid::Uuid, path: &str) -> Result<PathBuf> {
        let relative = Path::new(path);
        if path.is_empty()
            || path.len() > 512
            || !relative
                .components()
                .all(|component| matches!(component, Component::Normal(_)))
        {
            anyhow::bail!("generation artifact path must be a bounded relative file path")
        }
        Ok(self
            .inbox
            .join(id.to_string())
            .join("generation")
            .join(relative))
    }

    pub(crate) async fn start_worker(&self, id: uuid::Uuid) -> Result<()> {
        let request = serde_json::to_vec(&PrivilegedRequest::RunGenerationJob { job_id: id })?;
        let socket = self.socket.clone();
        tokio::time::timeout(std::time::Duration::from_secs(120), async move {
            let mut stream = tokio::net::UnixStream::connect(&socket)
                .await
                .with_context(|| format!("connect privileged helper {}", socket.display()))?;
            stream.write_all(&request).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            if response.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
                anyhow::bail!("generation helper response exceeds limit")
            }
            match serde_json::from_slice::<PrivilegedResponse>(&response)? {
                PrivilegedResponse::GenerationJobStarted { job_id } if job_id == id => Ok(()),
                PrivilegedResponse::Rejected { message } => {
                    anyhow::bail!("generation worker rejected job: {message}")
                }
                _ => anyhow::bail!("generation helper returned unexpected response"),
            }
        })
        .await
        .context("generation deployment worker timed out")?
    }

    pub(crate) async fn refresh_core_release(&self, tag: &str) -> Result<CoreReleaseRefreshResult> {
        let request = serde_json::to_vec(&PrivilegedRequest::RefreshCoreRelease {
            tag: tag.to_owned(),
        })?;
        let socket = self.socket.clone();
        tokio::time::timeout(std::time::Duration::from_secs(115), async move {
            let mut stream = tokio::net::UnixStream::connect(&socket)
                .await
                .with_context(|| format!("connect privileged helper {}", socket.display()))?;
            stream.write_all(&request).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            if response.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
                anyhow::bail!("core release helper response exceeds limit")
            }
            match serde_json::from_slice::<PrivilegedResponse>(&response)? {
                PrivilegedResponse::CoreReleaseRefreshed {
                    tag: actual,
                    target,
                } if actual == tag => Ok(CoreReleaseRefreshResult {
                    tag: actual,
                    target,
                    state: "snapshot_refreshed".into(),
                }),
                PrivilegedResponse::Rejected { message } => {
                    anyhow::bail!("core release verification was rejected: {message}")
                }
                _ => anyhow::bail!("core release helper returned unexpected response"),
            }
        })
        .await
        .context("core release verification timed out")?
    }

    pub(crate) async fn prepare_core_release_worker(
        &self,
        job_id: uuid::Uuid,
        tag: &str,
    ) -> Result<uuid::Uuid> {
        let request = serde_json::to_vec(&PrivilegedRequest::PrepareCoreRelease {
            job_id,
            tag: tag.to_owned(),
        })?;
        let socket = self.socket.clone();
        tokio::time::timeout(std::time::Duration::from_secs(9 * 60), async move {
            let mut stream = tokio::net::UnixStream::connect(&socket)
                .await
                .with_context(|| format!("connect privileged helper {}", socket.display()))?;
            stream.write_all(&request).await?;
            stream.shutdown().await?;
            let mut response = Vec::new();
            stream
                .take(homekhelper_privileged::MAX_REQUEST_BYTES + 1)
                .read_to_end(&mut response)
                .await?;
            if response.len() as u64 > homekhelper_privileged::MAX_REQUEST_BYTES {
                anyhow::bail!("core release preparation response exceeds limit")
            }
            match serde_json::from_slice::<PrivilegedResponse>(&response)? {
                PrivilegedResponse::CoreReleaseCandidatePrepared {
                    job_id: actual_job,
                    generation_id,
                } if actual_job == job_id => Ok(generation_id),
                PrivilegedResponse::Rejected { message } => {
                    anyhow::bail!("core release preparation was rejected: {message}")
                }
                _ => anyhow::bail!("core release helper returned unexpected response"),
            }
        })
        .await
        .context("core release candidate preparation timed out")?
    }
}

#[async_trait::async_trait]
impl GenerationJobController for UnixSocketGenerationJobController {
    fn list(&self) -> Result<Vec<GenerationJobStatus>> {
        let mut jobs = Vec::new();
        match fs::symlink_metadata(&self.inbox) {
            Ok(_) => self.ensure_private_inbox()?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(jobs),
            Err(error) => return Err(error).context("inspect generation job inbox"),
        }
        for entry in fs::read_dir(&self.inbox)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|extension| extension.to_str()) != Some("json") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|stem| stem.to_str()) else {
                continue;
            };
            let Ok(id) = uuid::Uuid::parse_str(stem) else {
                continue;
            };
            if let Ok(job) = self.read_job(id) {
                jobs.push(self.status(id, &job));
            }
        }
        jobs.sort_by(|left, right| right.id.cmp(&left.id));
        Ok(jobs)
    }

    async fn refresh_core_release(&self, tag: &str) -> Result<CoreReleaseRefreshResult> {
        UnixSocketGenerationJobController::refresh_core_release(self, tag).await
    }

    async fn prepare_core_release(
        &self,
        raw_job_id: &str,
        tag: &str,
    ) -> Result<GenerationJobStatus> {
        let _mutation_guard = self.generation_mutation_lock.lock().await;
        let id = uuid::Uuid::parse_str(raw_job_id).context("invalid core release job ID")?;
        let version = tag.strip_prefix('v').unwrap_or_default();
        if tag.len() > 128 || version.contains('+') || semver::Version::parse(version).is_err() {
            anyhow::bail!("core release tag must be a semantic version without build metadata")
        }
        self.valid_result_directory()?;
        self.ensure_private_inbox()?;
        let mut job = self.read_job(id)?;
        if job.plugin_operation.is_some() {
            anyhow::bail!("core release preparation cannot reuse a plugin generation job")
        }
        if let Some(existing_tag) = job.core_release_tag.as_deref()
            && existing_tag != tag
        {
            anyhow::bail!("core release job is already bound to another tag")
        }
        if job.core_release_prepared {
            return Ok(self.status(id, &job));
        }
        if matches!(job.state.as_deref(), Some("installing" | "completed")) {
            anyhow::bail!("core release job has already entered deployment")
        }

        let job_directory = self.inbox.join(id.to_string());
        match fs::create_dir(&job_directory) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&job_directory, fs::Permissions::from_mode(0o700))?;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error).context("create core release job directory"),
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let metadata = fs::symlink_metadata(&job_directory)?;
            // SAFETY: `geteuid` has no pointer arguments and reads the current process identity.
            let daemon_uid = unsafe { libc::geteuid() };
            if !metadata.is_dir()
                || metadata.file_type().is_symlink()
                || metadata.uid() != daemon_uid
                || metadata.mode() & 0o7777 != 0o700
            {
                anyhow::bail!("core release job directory must be a private daemon-owned directory")
            }
        }

        job.core_release_tag = Some(tag.to_owned());
        job.state = Some("preparing".into());
        job.message = None;
        self.persist_job(id, &job)?;
        match self.prepare_core_release_worker(id, tag).await {
            Ok(generation_id) => {
                job.core_release_prepared = true;
                job.generation_id = Some(generation_id);
                job.state = Some("staged".into());
                job.message = None;
                self.persist_job(id, &job)?;
                Ok(self.status(id, &job))
            }
            Err(error) => {
                job.state = Some("failed".into());
                job.message = Some(
                    "Core release candidate preparation failed; retry the same job or inspect the server journal.".into(),
                );
                self.persist_job(id, &job)?;
                Err(error)
            }
        }
    }

    fn plugin_builder_configured(&self) -> bool {
        self.plugin_builder.is_some()
    }

    async fn plugin_catalog(&self) -> Result<PluginCatalogSnapshot> {
        self.plugin_builder
            .as_ref()
            .context("verified plugin builder is not configured")?
            .catalog_snapshot()
            .await
    }

    async fn install_plugin(
        &self,
        raw_job_id: &str,
        plugin_id: &str,
        version_requirement: &str,
    ) -> Result<GenerationJobStatus> {
        let _mutation_guard = self.generation_mutation_lock.lock().await;
        let id = uuid::Uuid::parse_str(raw_job_id).context("invalid plugin installation job ID")?;
        self.valid_result_directory()?;
        self.ensure_private_inbox()?;
        let requirement = semver::VersionReq::parse(version_requirement)
            .context("invalid plugin version requirement")?
            .to_string();
        let base_id = self
            .base_generation_id
            .context("plugin installation requires an active base generation")?;
        let job_path = self.job_path(id);
        let mut job = if job_path.exists() {
            let job = self.read_job(id)?;
            if job.plugin_operation.as_deref() != Some("install")
                || job.plugin_id.as_deref() != Some(plugin_id)
                || job.version_requirement.as_deref() != Some(requirement.as_str())
            {
                anyhow::bail!("job ID is already bound to another plugin operation")
            }
            job
        } else {
            let job = GenerationJobFile {
                format_version: GENERATION_JOB_FORMAT_VERSION,
                activate: true,
                core_release_tag: None,
                core_release_prepared: false,
                plugin_operation: Some("install".into()),
                plugin_id: Some(plugin_id.to_owned()),
                version_requirement: Some(requirement.clone()),
                builder_base_generation_id: Some(base_id),
                builder_base_generation_pinned: true,
                state: Some("building".into()),
                generation_id: None,
                message: None,
            };
            self.persist_job(id, &job)?;
            job
        };
        if job.builder_base_generation_id != Some(base_id) {
            anyhow::bail!("plugin install job is bound to a stale base generation")
        }
        let current_status = self.status(id, &job);
        if matches!(current_status.state.as_str(), "completed" | "installing") {
            return Ok(current_status);
        }
        let builder = self
            .plugin_builder
            .as_ref()
            .context("verified local plugin builder is not configured")?;
        let staged = self
            .inbox
            .join(id.to_string())
            .join("generation/generation.json");
        if !staged.is_file() {
            job.state = Some("building".into());
            job.message = None;
            self.persist_job(id, &job)?;
            let base_generation = self
                .base_generation
                .as_deref()
                .context("active base generation is unavailable")?;
            if base_generation.manifest.unsigned.id != base_id {
                anyhow::bail!("active base generation differs from the plugin install request")
            }
            let (generation_id, files) = match builder
                .install(
                    plugin_id,
                    &requirement,
                    Some(base_id),
                    Some(&base_generation.directory),
                    id,
                )
                .await
            {
                Ok(result) => result,
                Err(error) => {
                    self.update_job(
                        id,
                        "failed",
                        None,
                        Some("GitHub-verified plugin build failed; retry the job or inspect the server log.".into()),
                    )?;
                    return Err(error);
                }
            };
            if job
                .generation_id
                .is_some_and(|previous| previous != generation_id)
            {
                anyhow::bail!("retry returned a different generation for the same plugin job")
            }
            job.generation_id = Some(generation_id);
            job.state = Some("staging".into());
            self.persist_job(id, &job)?;
            self.stage(raw_job_id, files).await?;
        }
        let generation_id = self.staged_generation_id(id)?;
        if job
            .generation_id
            .is_some_and(|expected| expected != generation_id)
        {
            anyhow::bail!("staged plugin generation differs from its builder response")
        }
        job.generation_id = Some(generation_id);
        let staged_directory = self.inbox.join(id.to_string()).join("generation");
        validate_plugin_install_generation(
            self.base_generation.as_deref(),
            plugin_id,
            &requirement,
            generation_id,
            &staged_directory,
        )
        .context("verify plugin candidate preserves the base and requested plugin")?;
        job.state = Some("staged".into());
        self.persist_job(id, &job)?;
        self.start_generation_job(id).await
    }

    async fn remove_plugin(
        &self,
        raw_job_id: &str,
        plugin_id: &str,
    ) -> Result<GenerationJobStatus> {
        let _mutation_guard = self.generation_mutation_lock.lock().await;
        let id = uuid::Uuid::parse_str(raw_job_id).context("invalid plugin removal job ID")?;
        self.valid_result_directory()?;
        self.ensure_private_inbox()?;
        let base_id = self
            .base_generation_id
            .context("plugin removal requires an active base generation")?;
        let job_path = self.job_path(id);
        let mut job = if job_path.exists() {
            let job = self.read_job(id)?;
            if job.plugin_operation.as_deref() != Some("remove")
                || job.plugin_id.as_deref() != Some(plugin_id)
            {
                anyhow::bail!("job ID is already bound to another plugin operation")
            }
            job
        } else {
            let job = GenerationJobFile {
                format_version: GENERATION_JOB_FORMAT_VERSION,
                activate: true,
                core_release_tag: None,
                core_release_prepared: false,
                plugin_operation: Some("remove".into()),
                plugin_id: Some(plugin_id.to_owned()),
                version_requirement: None,
                builder_base_generation_id: Some(base_id),
                builder_base_generation_pinned: true,
                state: Some("building".into()),
                generation_id: None,
                message: None,
            };
            self.persist_job(id, &job)?;
            job
        };
        if job.builder_base_generation_id != Some(base_id) {
            anyhow::bail!("plugin removal job is bound to a stale base generation")
        }
        let current_status = self.status(id, &job);
        if matches!(current_status.state.as_str(), "completed" | "installing") {
            return Ok(current_status);
        }
        let builder = self
            .plugin_builder
            .as_ref()
            .context("verified local plugin builder is not configured")?;
        let staged = self
            .inbox
            .join(id.to_string())
            .join("generation/generation.json");
        if !staged.is_file() {
            job.state = Some("building".into());
            job.message = None;
            self.persist_job(id, &job)?;
            let (generation_id, files) = builder.remove(plugin_id, base_id, id).await?;
            if job
                .generation_id
                .is_some_and(|previous| previous != generation_id)
            {
                anyhow::bail!("retry returned a different generation for the same removal job")
            }
            job.generation_id = Some(generation_id);
            job.state = Some("staging".into());
            self.persist_job(id, &job)?;
            self.stage(raw_job_id, files).await?;
        }
        let generation_id = self.staged_generation_id(id)?;
        if job
            .generation_id
            .is_some_and(|expected| expected != generation_id)
        {
            anyhow::bail!("staged removal generation differs from its builder response")
        }
        job.generation_id = Some(generation_id);
        let staged_directory = self.inbox.join(id.to_string()).join("generation");
        validate_plugin_removal_generation(
            self.base_generation
                .as_deref()
                .context("active base generation is unavailable")?,
            plugin_id,
            generation_id,
            &staged_directory,
        )?;
        job.state = Some("staged".into());
        self.persist_job(id, &job)?;
        self.start_generation_job(id).await
    }

    async fn create(&self, activate: bool) -> Result<GenerationJobStatus> {
        self.ensure_private_inbox()?;
        self.valid_result_directory()?;
        let id = uuid::Uuid::new_v4();
        let job = GenerationJobFile {
            format_version: GENERATION_JOB_FORMAT_VERSION,
            activate,
            core_release_tag: None,
            core_release_prepared: false,
            plugin_operation: None,
            plugin_id: None,
            version_requirement: None,
            builder_base_generation_id: None,
            builder_base_generation_pinned: false,
            state: None,
            generation_id: None,
            message: None,
        };
        self.persist_job(id, &job)?;
        Ok(self.status(id, &job))
    }

    async fn stage(
        &self,
        raw_id: &str,
        files: Vec<GenerationArtifactFile>,
    ) -> Result<GenerationJobStatus> {
        let id = uuid::Uuid::parse_str(raw_id).context("invalid generation job id")?;
        let job = self.read_job(id)?;
        if files.is_empty() || files.len() > MAX_GENERATION_JOB_FILES {
            anyhow::bail!("invalid generation artifact file count")
        }
        let root = self.inbox.join(id.to_string()).join("generation");
        if root.exists() {
            anyhow::bail!("generation artifact is already staged")
        }
        fs::create_dir_all(&root)?;
        let result = (|| -> Result<()> {
            let mut paths = BTreeSet::new();
            for file in files {
                let destination = self.artifact_destination(id, &file.path)?;
                if !paths.insert(file.path.clone()) {
                    anyhow::bail!("generation artifact contains a duplicate path")
                }
                let parent = destination
                    .parent()
                    .context("generation artifact has no parent")?;
                fs::create_dir_all(parent)?;
                write_staged_generation_artifact(&destination, &file.path, &file.contents)?;
            }
            let manifest = root.join("generation.json");
            if !manifest.is_file() || fs::symlink_metadata(manifest)?.file_type().is_symlink() {
                anyhow::bail!("generation artifact must include a regular generation.json")
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&root);
        }
        result?;
        Ok(self.status(id, &job))
    }

    async fn start(&self, raw_id: &str) -> Result<GenerationJobStatus> {
        let _mutation_guard = self.generation_mutation_lock.lock().await;
        let id = uuid::Uuid::parse_str(raw_id).context("invalid generation job id")?;
        self.start_generation_job(id).await
    }
}
