//! Launchd hooks.

use super::*;

/// macOS deployment hooks.  APFS volume snapshots are intentionally not used here: the public
/// command-line surface cannot create a snapshot scoped to just HomeKhelper state.  A private,
/// byte-for-byte SQLite backup still gives generation migrations an atomic rollback boundary.
pub(crate) struct LaunchdActivationHooks {
    pub(crate) generation_root: PathBuf,
    pub(crate) state_db: PathBuf,
    pub(crate) state_directory: PathBuf,
    pub(crate) label: String,
    pub(crate) plist: PathBuf,
    pub(crate) runtime_link: PathBuf,
    pub(crate) health_url: Url,
    pub(crate) recovery_health_url: Url,
    pub(crate) working_state: Option<StateBackup>,
}

pub(crate) struct StateBackup {
    pub(crate) directory: PathBuf,
    pub(crate) state_directory: fs::File,
    pub(crate) files: Vec<BackedUpStateFile>,
}

pub(crate) struct BackedUpStateFile {
    pub(crate) name: std::ffi::OsString,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
    pub(crate) mode: u32,
}

#[cfg(unix)]
pub(crate) fn open_state_entry(
    directory: &fs::File,
    name: &std::ffi::OsStr,
    create: bool,
) -> Result<fs::File> {
    use std::os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
    };
    let name = std::ffi::CString::new(name.as_bytes())?;
    let flags = if create {
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL
    } else {
        libc::O_RDONLY | libc::O_NONBLOCK
    };
    // SAFETY: the borrowed directory descriptor remains live and name is NUL-terminated.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: openat returned a new descriptor and this File becomes its sole owner.
    let file = unsafe { fs::File::from_raw_fd(fd) };
    if !file.metadata()?.is_file() {
        bail!("managed state entry must be a regular file");
    }
    Ok(file)
}

#[cfg(unix)]
pub(crate) fn open_state_directory(path: &Path) -> Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    Ok(fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?)
}

#[cfg(unix)]
pub(crate) fn backup_state(
    state_directory: &Path,
    state_db: &Path,
    backup_parent: &Path,
) -> Result<StateBackup> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if state_db.parent() != Some(state_directory) {
        bail!("state database must be a direct child of the managed state directory");
    }
    let state = open_state_directory(state_directory)?;
    let parent = fs::symlink_metadata(backup_parent)?;
    // SAFETY: geteuid has no pointer arguments or memory preconditions.
    let caller_uid = unsafe { libc::geteuid() };
    if !parent.is_dir()
        || parent.file_type().is_symlink()
        || parent.mode() & 0o022 != 0
        || parent.uid() != caller_uid
    {
        bail!("backup parent must be a protected directory");
    }
    let directory = backup_parent.join(format!(".state-backup-{}", Uuid::new_v4()));
    fs::create_dir(&directory)?;
    fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
    let backup = open_state_directory(&directory)?;
    let mut files = Vec::new();
    let result = (|| -> Result<()> {
        for path in state_file_paths(state_db) {
            let name = path.file_name().context("state file name")?;
            let mut source = match open_state_entry(&state, name, false) {
                Ok(file) => file,
                Err(error)
                    if error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            };
            let metadata = source.metadata()?;
            if metadata.nlink() != 1 {
                bail!("managed state files must not have hard links");
            }
            let mut destination = open_state_entry(&backup, name, true)?;
            std::io::copy(&mut source, &mut destination)?;
            destination.sync_all()?;
            files.push(BackedUpStateFile {
                name: name.to_owned(),
                uid: metadata.uid(),
                gid: metadata.gid(),
                mode: metadata.mode() & 0o777,
            });
        }
        backup.sync_all()?;
        Ok(())
    })();
    if let Err(error) = result {
        let _ = fs::remove_dir_all(&directory);
        return Err(error);
    }
    Ok(StateBackup {
        directory,
        state_directory: state,
        files,
    })
}

pub(crate) fn state_file_paths(state_db: &Path) -> [PathBuf; 3] {
    [
        state_db.to_owned(),
        PathBuf::from(format!("{}-wal", state_db.display())),
        PathBuf::from(format!("{}-shm", state_db.display())),
    ]
}

#[cfg(unix)]
pub(crate) fn restore_state(snapshot: &StateBackup, state_db: &Path) -> Result<()> {
    use std::os::{fd::AsRawFd, unix::ffi::OsStrExt};
    let backup = open_state_directory(&snapshot.directory)?;
    // Clear every SQLite sidecar, including those created only by the failed generation.
    for path in state_file_paths(state_db) {
        let name = std::ffi::CString::new(path.file_name().context("state file name")?.as_bytes())?;
        // SAFETY: the pinned directory descriptor is live; unlinkat never follows the entry.
        if unsafe { libc::unlinkat(snapshot.state_directory.as_raw_fd(), name.as_ptr(), 0) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::NotFound {
                return Err(error.into());
            }
        }
    }
    for file in &snapshot.files {
        let mut source = open_state_entry(&backup, &file.name, false)?;
        let mut destination = open_state_entry(&snapshot.state_directory, &file.name, true)?;
        std::io::copy(&mut source, &mut destination)?;
        // SAFETY: destination owns its live descriptor; UID/GID/mode came from the original fd.
        if unsafe { libc::fchown(destination.as_raw_fd(), file.uid, file.gid) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: same live descriptor; restoring only ordinary permission bits.
        if unsafe { libc::fchmod(destination.as_raw_fd(), file.mode as libc::mode_t) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        destination.sync_all()?;
    }
    snapshot.state_directory.sync_all()?;
    Ok(())
}

impl LaunchdActivationHooks {
    #[cfg(target_os = "macos")]
    pub(crate) fn new(
        generation_root: PathBuf,
        state_db: PathBuf,
        state_directory: PathBuf,
        label: String,
        plist: PathBuf,
        health_endpoints: HealthEndpointConfig,
    ) -> Result<Self> {
        validate_launchd_activation_config(&label, &plist, &health_endpoints.candidate)?;
        let recovery_health_url = loopback_health_url(&health_endpoints.recovery)?;
        let state_directory = fs::canonicalize(state_directory)
            .context("canonicalize managed launchd state directory")?;
        if !state_db.starts_with(&state_directory) {
            bail!("launchd state database must be inside the managed state directory")
        }
        Ok(Self {
            generation_root,
            state_db,
            state_directory,
            auth_token_file,
            bootstrap_base_generation_id,
            label,
            plist,
            runtime_link: PathBuf::from("/Library/Application Support/HomeKhelper/current-daemon"),
            health_url: loopback_health_url(&health_endpoints.candidate)?,
            recovery_health_url,
            working_state: None,
        })
    }

    #[cfg(not(target_os = "macos"))]
    pub(crate) fn new(
        _generation_root: PathBuf,
        _state_db: PathBuf,
        _state_directory: PathBuf,
        _label: String,
        _plist: PathBuf,
        _health_endpoints: HealthEndpointConfig,
    ) -> Result<Self> {
        bail!("launchd generation activation is only available on macOS")
    }

    pub(crate) fn launchctl(&self, arguments: &[&str], required: bool) -> Result<()> {
        let output = ProcessCommand::new("/bin/launchctl")
            .args(arguments)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .output()
            .context("execute launchctl")?;
        if required && !output.status.success() {
            bail!(
                "launchctl {} failed: {}",
                arguments.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            )
        }
        Ok(())
    }

    pub(crate) fn service_target(&self) -> String {
        format!("system/{}", self.label)
    }

    pub(crate) fn stop_service(&self, required: bool) -> Result<()> {
        let target = self.service_target();
        self.launchctl(&["bootout", &target], required)?;
        self.wait_for_service_exit()
    }

    /// `launchctl bootout` acknowledges the request before the former daemon has
    /// necessarily released its TCP listener.  Starting the recovered generation
    /// immediately can therefore make it lose the bind race and leave launchd to
    /// retry only after this activation command has already returned.
    pub(crate) fn wait_for_service_exit(&self) -> Result<()> {
        let target = self.service_target();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            let output = ProcessCommand::new("/bin/launchctl")
                .args(["print", &target])
                .env_clear()
                .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
                .output()
                .context("inspect launchd service during stop")?;
            if !output.status.success() {
                return Ok(());
            }
            if std::time::Instant::now() >= deadline {
                bail!("launchd service did not exit after bootout")
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    pub(crate) fn resolve_generation(&self, generation: Option<Uuid>) -> Result<()> {
        // Invoke the fixed root-owned one-shot resolver synchronously. launchd may
        // throttle repeated kickstarts, leaving a stale link during rollback.
        let status = ProcessCommand::new("/usr/local/libexec/homekhelper-generation-resolver")
            .env_clear()
            .arg("--generation-root")
            .arg(&self.generation_root)
            .arg("--runtime-link")
            .arg(&self.runtime_link)
            .arg("--fallback-daemon")
            .arg("/usr/local/libexec/homekhelperd")
            .status()
            .context("execute fixed generation resolver")?;
        if !status.success() {
            bail!("generation resolver verification failed");
        }
        let expected = generation.map_or_else(
            || PathBuf::from("/usr/local/libexec/homekhelperd"),
            |id| {
                self.generation_root
                    .join(id.to_string())
                    .join("bin/homekhelperd")
            },
        );
        if fs::read_link(&self.runtime_link)? == expected {
            return Ok(());
        }
        bail!("launchd generation resolver did not select the expected daemon")
    }

    pub(crate) fn start_service(&self, generation: Option<Uuid>) -> Result<()> {
        self.resolve_generation(generation)?;
        // A completed `bootout` makes this deterministic; bootstrap only accepts the reviewed
        // system plist and never receives a caller-provided service path.
        self.stop_service(false)?;
        self.launchctl(
            &[
                "bootstrap",
                "system",
                self.plist.to_str().context("launchd plist")?,
            ],
            true,
        )?;
        // `bootstrap` validates and registers the reviewed plist, but a rapid
        // rollback can leave its RunAtLoad launch deferred. This fixed kickstart
        // targets only HomeKhelper's reviewed label and makes every generation
        // switch wait for an actual newly spawned daemon.
        let target = self.service_target();
        self.launchctl(&["kickstart", "-k", &target], true)?;
        Ok(())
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
        let mut response = String::new();
        stream.read_to_string(&mut response)?;
        if !response.starts_with("HTTP/1.1 200 ") && !response.starts_with("HTTP/1.0 200 ") {
            bail!("generation health endpoint did not return HTTP 200")
        }
        Ok(())
    }

    pub(crate) fn wait_for_health(&self, health_url: &Url) -> Result<()> {
        // `bootstrap system` returns once launchd has accepted the plist, not once the daemon
        // has bound its listener. Keep activation bounded, but give both candidate and recovery
        // services a realistic window to become observable.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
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

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn validate_launchd_activation_config(
    label: &str,
    plist: &Path,
    health_url: &str,
) -> Result<()> {
    if label != "org.homekhelper.daemon" {
        bail!("only org.homekhelper.daemon may be controlled by corec")
    }
    if plist != Path::new("/Library/LaunchDaemons/org.homekhelper.daemon.plist") {
        bail!("launchd generation activation plist is fixed")
    }
    loopback_health_url(health_url)?;
    Ok(())
}

impl ActivationHooks for LaunchdActivationHooks {
    type Snapshot = StateBackup;

    fn snapshot(&mut self, _: Option<Uuid>) -> Result<Option<Self::Snapshot>> {
        self.stop_service(true)?;
        #[cfg(unix)]
        {
            let snapshot =
                backup_state(&self.state_directory, &self.state_db, &self.generation_root)?;
            match backup_state(&self.state_directory, &self.state_db, &self.generation_root) {
                Ok(working) => self.working_state = Some(working),
                Err(error) => {
                    let _ = fs::remove_dir_all(snapshot.directory);
                    return Err(error);
                }
            }
            Ok(Some(snapshot))
        }
        #[cfg(not(unix))]
        bail!("launchd state backup requires Unix")
    }

    fn run_migrations(&mut self, generation: Uuid) -> Result<()> {
        let migrations = migration_documents(&self.generation_root.join(generation.to_string()))?;
        if migrations.is_empty() {
            return Ok(());
        }
        let working = self
            .working_state
            .as_mut()
            .context("activation state backup missing")?;
        let working_db = working
            .directory
            .join(self.state_db.file_name().context("state file name")?);
        let state = StateStore::open(&working_db)
            .context("open managed state for declarative generation migration")?;
        run_state_migrations(&state, generation, &migrations)?;
        drop(state);
        let database = working
            .files
            .iter()
            .find(|file| file.name == self.state_db.file_name().unwrap())
            .context("managed database backup missing")?;
        let (uid, gid, mode) = (database.uid, database.gid, database.mode);
        working.files.clear();
        for path in state_file_paths(&working_db) {
            if path.try_exists()? {
                working.files.push(BackedUpStateFile {
                    name: path.file_name().context("state file name")?.to_owned(),
                    uid,
                    gid,
                    mode,
                });
            }
        }
        #[cfg(unix)]
        restore_state(working, &self.state_db)?;
        Ok(())
    }

    fn restart(&mut self, generation: Option<Uuid>) -> Result<()> {
        self.start_service(generation)
    }

    fn health_check(&mut self, _: Uuid) -> Result<()> {
        self.wait_for_health(&self.health_url)
    }

    fn recovery_health_check(&mut self, _: Option<Uuid>) -> Result<()> {
        if self.wait_for_health(&self.recovery_health_url).is_ok() {
            return Ok(());
        }

        // Some launchd versions defer a RunAtLoad restart after a rapid
        // bootout/bootstrap rollback. The recovered daemon is already selected
        // by the fixed resolver and its state has been restored at this point, so
        // a fixed kickstart is safe and makes the recovery outcome deterministic.
        let target = self.service_target();
        self.launchctl(&["kickstart", "-k", &target], true)?;
        self.wait_for_health(&self.recovery_health_url)
    }

    fn persist_activation_intent(
        &mut self,
        _root: &Path,
        _target: Uuid,
        _old_current: Option<Uuid>,
        _old_previous: Option<Uuid>,
    ) -> Result<()> {
        // launchd's separate state-backup activation path is outside the Linux Btrfs journal.
        Ok(())
    }

    fn persist_activation_journal(
        &mut self,
        _root: &Path,
        _target: Uuid,
        _old_current: Option<Uuid>,
        _old_previous: Option<Uuid>,
        _snapshot: &Self::Snapshot,
    ) -> Result<()> {
        // The Linux-only durable activation journal stores a Btrfs Snapshot handle. launchd
        // currently has its own state backup path and no boot-time recovery contract.
        Ok(())
    }

    fn clear_activation_journal(&mut self, _root: &Path) -> Result<()> {
        Ok(())
    }

    fn restore_snapshot(&mut self, snapshot: &Self::Snapshot) -> Result<()> {
        self.stop_service(false)?;
        if let Some(working) = self.working_state.take() {
            fs::remove_dir_all(working.directory)?;
        }
        #[cfg(unix)]
        restore_state(snapshot, &self.state_db)?;
        #[cfg(not(unix))]
        bail!("launchd state restore requires Unix");
        Ok(())
    }

    fn commit_snapshot(&mut self, snapshot: &Self::Snapshot) -> Result<()> {
        if let Some(working) = self.working_state.take() {
            fs::remove_dir_all(working.directory)?;
        }
        fs::remove_dir_all(&snapshot.directory).context("remove completed launchd state backup")
    }
}
