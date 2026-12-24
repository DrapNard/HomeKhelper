//! Systemd hooks.

use super::*;

/// Linux deployment hooks. The command deliberately has no arbitrary command or URL execution
/// surface: only HomeKhelper's service unit and a loopback health endpoint are accepted.
pub(crate) struct SystemdActivationHooks {
    pub(crate) generation_root: PathBuf,
    pub(crate) state_subvolume: PathBuf,
    pub(crate) state_db: PathBuf,
    pub(crate) snapshots: BtrfsSnapshotFs,
    pub(crate) unit: String,
    pub(crate) health_url: Url,
    pub(crate) recovery_health_url: Url,
}

pub(crate) struct HealthEndpointConfig {
    pub(crate) candidate: String,
    pub(crate) recovery: String,
}

pub(crate) const MAX_GENERATION_HEALTH_RESPONSE_BYTES: usize = 16 * 1024;

/// Generation health probes must never be redirected to an arbitrary host. Both the candidate
/// and recovery probes use this exact boundary; they may differ only in the loopback port so a
/// deliberately failed candidate probe cannot mask a successful rollback.
pub(crate) fn loopback_health_url(value: &str) -> Result<Url> {
    let health_url = Url::parse(value).context("invalid health URL")?;
    let loopback_host = match health_url.host() {
        Some(Host::Ipv4(address)) => address.is_loopback(),
        Some(Host::Ipv6(address)) => address.is_loopback(),
        Some(Host::Domain(_)) | None => false,
    };
    if health_url.scheme() != "http"
        || !loopback_host
        || health_url.path() != "/api/v1/health"
        || health_url.query().is_some()
        || health_url.fragment().is_some()
        || health_url.username() != ""
        || health_url.password().is_some()
    {
        bail!("generation health URL must be a plain loopback /api/v1/health HTTP URL")
    }
    Ok(health_url)
}

pub(crate) fn validate_generation_health_response(response: &[u8]) -> Result<()> {
    if response.len() > MAX_GENERATION_HEALTH_RESPONSE_BYTES {
        bail!("generation health response exceeds its size limit")
    }
    let response =
        std::str::from_utf8(response).context("generation health response is not UTF-8")?;
    let (headers, body) = response
        .split_once("\r\n\r\n")
        .context("generation health response has no HTTP header terminator")?;
    let status_line = headers
        .lines()
        .next()
        .context("generation health response has no HTTP status line")?;
    let mut status_fields = status_line.split_ascii_whitespace();
    if !matches!(status_fields.next(), Some("HTTP/1.0" | "HTTP/1.1"))
        || status_fields.next() != Some("200")
    {
        bail!("generation health endpoint did not return HTTP 200")
    }
    let payload: serde_json::Value =
        serde_json::from_str(body).context("generation health endpoint returned invalid JSON")?;
    if payload.get("status").and_then(serde_json::Value::as_str) != Some("ok") {
        bail!("generation health endpoint did not report status ok")
    }
    Ok(())
}

impl SystemdActivationHooks {
    #[cfg(target_os = "linux")]
    pub(crate) fn new(
        generation_root: PathBuf,
        state_subvolume: PathBuf,
        state_db: Option<PathBuf>,
        managed_parent: PathBuf,
        snapshot_dir: PathBuf,
        unit: String,
        health_endpoints: HealthEndpointConfig,
    ) -> Result<Self> {
        if unit != "homekhelperd.service" {
            bail!("only homekhelperd.service may be controlled by corec")
        }
        let health_url = loopback_health_url(&health_endpoints.candidate)?;
        let recovery_health_url = loopback_health_url(&health_endpoints.recovery)?;
        Ok(Self {
            generation_root,
            state_db: state_db.unwrap_or_else(|| state_subvolume.join("homekhelper.db")),
            state_subvolume,
            snapshots: BtrfsSnapshotFs::new(managed_parent, snapshot_dir)?,
            unit,
            health_url,
            recovery_health_url,
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub(crate) fn new(
        _generation_root: PathBuf,
        _state_subvolume: PathBuf,
        _state_db: Option<PathBuf>,
        _managed_parent: PathBuf,
        _snapshot_dir: PathBuf,
        _unit: String,
        _health_endpoints: HealthEndpointConfig,
    ) -> Result<Self> {
        bail!("systemd generation activation is only available on Linux")
    }

    pub(crate) fn systemctl(&self, action: &str) -> Result<()> {
        if !matches!(action, "start" | "stop" | "restart") {
            bail!("invalid fixed systemd action")
        }
        let output = ProcessCommand::new("systemctl")
            .args([action, self.unit.as_str()])
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .output()
            .context("execute systemctl")?;
        if !output.status.success() {
            bail!(
                "systemctl {action} failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )
        }
        Ok(())
    }

    pub(crate) fn snapshot_name(generation: Option<Uuid>) -> String {
        let prefix = generation
            .map(|id| format!("before-generation-{id}"))
            .unwrap_or_else(|| "before-first-generation".into());
        format!("{prefix}-{}", Uuid::new_v4())
    }

    pub(crate) fn health_once(&self, health_url: &Url) -> Result<()> {
        let host = health_url.host_str().context("health URL host")?;
        let port = health_url
            .port_or_known_default()
            .context("health URL port")?;
        let address = (host, port)
            .to_socket_addrs()?
            .find(|address| address.ip().is_loopback())
            .context("health URL did not resolve to loopback")?;
        let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(1))?;
        stream.set_read_timeout(Some(Duration::from_secs(1)))?;
        stream.set_write_timeout(Some(Duration::from_secs(1)))?;
        stream.write_all(
            format!(
                "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
                health_url.path(),
                host
            )
            .as_bytes(),
        )?;
        let mut response = Vec::with_capacity(1024);
        stream
            .take((MAX_GENERATION_HEALTH_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut response)?;
        validate_generation_health_response(&response)
    }

    pub(crate) fn wait_for_health(&self, health_url: &Url) -> Result<()> {
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        let mut last_error = None;
        while std::time::Instant::now() < deadline {
            match self.health_once(health_url) {
                Ok(()) => return Ok(()),
                Err(error) => last_error = Some(error),
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("health check timed out")))
    }
}

impl ActivationHooks for SystemdActivationHooks {
    type Snapshot = Snapshot;

    fn snapshot(&mut self, current: Option<Uuid>) -> Result<Option<Self::Snapshot>> {
        self.systemctl("stop")?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime
            .block_on(
                self.snapshots
                    .create(&self.state_subvolume, &Self::snapshot_name(current)),
            )
            .map(Some)
    }

    fn run_migrations(&mut self, generation: Uuid) -> Result<()> {
        let migrations = migration_documents(&self.generation_root.join(generation.to_string()))?;
        if migrations.is_empty() {
            return Ok(());
        }
        let state = StateStore::open(&self.state_db)
            .context("open managed state for declarative generation migration")?;
        run_state_migrations(&state, generation, &migrations)?;
        drop(state);
        // Activation is root-owned but the running daemon is not. SQLite can be first created
        // by a declarative migration, so restore the managed subvolume owner's access before
        // systemd starts the selected generation.
        for path in [
            self.state_db.clone(),
            PathBuf::from(format!("{}-wal", self.state_db.display())),
            PathBuf::from(format!("{}-shm", self.state_db.display())),
        ] {
            if path.exists() {
                let output = ProcessCommand::new("chown")
                    .arg("--reference")
                    .arg(&self.state_subvolume)
                    .arg(&path)
                    .output()
                    .context("restore managed state ownership after migration")?;
                if !output.status.success() {
                    bail!(
                        "could not restore managed state ownership: {}",
                        String::from_utf8_lossy(&output.stderr).trim()
                    )
                }
            }
        }
        Ok(())
    }

    fn restart(&mut self, _: Option<Uuid>) -> Result<()> {
        self.systemctl("start")
    }

    fn health_check(&mut self, _: Uuid) -> Result<()> {
        self.wait_for_health(&self.health_url)
    }

    fn recovery_health_check(&mut self, _: Option<Uuid>) -> Result<()> {
        self.wait_for_health(&self.recovery_health_url)
    }

    fn persist_activation_intent(
        &mut self,
        root: &Path,
        target: Uuid,
        old_current: Option<Uuid>,
        old_previous: Option<Uuid>,
    ) -> Result<()> {
        write_activation_intent(root, target, old_current, old_previous)
    }

    fn persist_activation_journal(
        &mut self,
        root: &Path,
        target: Uuid,
        old_current: Option<Uuid>,
        old_previous: Option<Uuid>,
        snapshot: &Self::Snapshot,
    ) -> Result<()> {
        write_activation_journal(
            root,
            &ActivationJournal {
                format_version: ACTIVATION_JOURNAL_VERSION,
                target,
                old_current,
                old_previous,
                snapshot: Some(snapshot.clone()),
            },
        )
    }

    fn clear_activation_journal(&mut self, root: &Path) -> Result<()> {
        remove_activation_journal(root)
    }

    fn restore_snapshot(&mut self, snapshot: &Self::Snapshot) -> Result<()> {
        // The replacement daemon may have passed `systemctl start` but failed the health gate.
        // Its SQLite handles must be closed before the Btrfs subvolume is atomically replaced;
        // otherwise a still-running process could write into an unlinked former subvolume.
        self.systemctl("stop")?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(self.snapshots.restore(&self.state_subvolume, snapshot))?;
        Ok(())
    }

    fn commit_snapshot(&mut self, snapshot: &Self::Snapshot) -> Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(self.snapshots.delete(&self.state_subvolume, snapshot))
    }
}
