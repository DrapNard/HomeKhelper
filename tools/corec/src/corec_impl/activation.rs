//! Activation.

use super::*;

/// The generation root owns the trust anchor and all pointer files. It must not be writable by
/// another local account: a writable root would permit pointer replacement, staged-install denial
/// of service, or races during activation. Payloads contain executables and public UI assets,
/// never secrets, so the daemon account needs read/search access in order for systemd to execute a
/// selected immutable generation.
pub(crate) fn ensure_private_generation_root(root: &Path) -> Result<()> {
    if root.as_os_str().is_empty() {
        bail!("generation root cannot be empty")
    }
    let created = match fs::symlink_metadata(root) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!("generation root must not be a symbolic link")
        }
        Ok(metadata) if !metadata.is_dir() => bail!("generation root must be a directory"),
        Ok(_) => false,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(root)?;
            true
        }
        Err(error) => return Err(error.into()),
    };
    let metadata = fs::symlink_metadata(root)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        bail!("generation root changed while being prepared")
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if created {
            fs::set_permissions(root, fs::Permissions::from_mode(0o755))?;
        } else {
            let mode = metadata.permissions().mode();
            if mode & 0o022 != 0 {
                bail!("generation root must not be writable by group or others")
            }
            if mode & 0o055 != 0o055 {
                bail!("generation root must be readable and searchable by the daemon account")
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = created;
    }
    Ok(())
}

/// Serialize mutations to one generation root across separate `corec` processes.
/// Installation and activation use distinct locks: installation only publishes immutable,
/// content-addressed generation directories plus the root trust anchor; activation/recovery
/// mutate the current/previous pointers and transaction journal. An activation can safely race
/// an install of a different generation (it either sees the completed immutable directory or
/// reports that it is not installed). The activation lock must remain held through systemd's
/// restart: its `ExecStartPre` recovery command uses a non-blocking acquisition and skips only
/// while that live activation owns the journal.
pub(crate) struct GenerationRootLock {
    #[cfg(unix)]
    pub(crate) file: File,
}

impl GenerationRootLock {
    pub(crate) fn acquire(root: &Path, lock_name: &str) -> Result<Self> {
        Self::acquire_inner(root, lock_name, false)?.context("generation root lock was busy")
    }

    pub(crate) fn try_acquire(root: &Path, lock_name: &str) -> Result<Option<Self>> {
        Self::acquire_inner(root, lock_name, true)
    }

    pub(crate) fn acquire_inner(
        root: &Path,
        lock_name: &str,
        nonblocking: bool,
    ) -> Result<Option<Self>> {
        ensure_private_generation_root(root)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

            let path = root.join(lock_name);
            let mut options = fs::OpenOptions::new();
            options.read(true).write(true).create(true).mode(0o600);
            options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
            let file = options
                .open(&path)
                .with_context(|| format!("open generation lock {}", path.display()))?;
            let metadata = file.metadata()?;
            if !metadata.is_file() || metadata.nlink() != 1 {
                bail!("generation lock must be a regular file")
            }
            file.set_permissions(fs::Permissions::from_mode(0o600))?;

            let mut operation = libc::LOCK_EX;
            if nonblocking {
                operation |= libc::LOCK_NB;
            }
            loop {
                // SAFETY: `file` owns a live descriptor. `flock` only changes its advisory lock.
                if unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&file), operation) } == 0 {
                    return Ok(Some(Self { file }));
                }
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                if nonblocking
                    && (error.raw_os_error() == Some(libc::EWOULDBLOCK)
                        || error.raw_os_error() == Some(libc::EAGAIN))
                {
                    return Ok(None);
                }
                return Err(error).context("lock generation root");
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (root, lock_name, nonblocking);
            bail!("generation lifecycle locks require a Unix platform")
        }
    }
}

impl Drop for GenerationRootLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // SAFETY: `file` still owns the descriptor; unlock errors cannot be recovered in Drop.
            let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
        }
    }
}

/// A pointer is executable state, not merely history. Re-verify every generation it references
/// before retaining or restoring it so a corrupted previous pointer cannot become a rollback
/// target after an otherwise valid update.
pub(crate) fn verify_installed_generation(root: &Path, id: Uuid) -> Result<()> {
    let dir = root.join(id.to_string());
    if !dir.is_dir() {
        bail!("generation {id} is not installed")
    }
    // The managed root is private and the entry is required to be a real child directory.
    // This is the only path where v2 local generations remain accepted during upgrade.
    let metadata = fs::symlink_metadata(&dir)?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() || dir.parent() != Some(root) {
        bail!("installed generation must be a real directory directly under its managed root")
    }
    let manifest = verify_generation_contents(&dir, true)?;
    verify_platform_compatibility(&manifest)
}

pub(crate) fn activate(root: &Path, id: Uuid) -> Result<()> {
    let _lock = GenerationRootLock::acquire(root, GENERATION_ACTIVATION_LOCK)?;
    ensure_private_generation_root(root)?;
    verify_installed_generation(root, id)?;
    if let Some(current) = read_pointer(root, "current")? {
        verify_installed_generation(root, current)?;
        write_pointer(root, "previous", current)?;
    }
    write_pointer(root, "current", id)
}

pub(crate) fn require_unsafe_pointer_switch(
    acknowledged: bool,
    environment_enabled: bool,
) -> Result<()> {
    if !acknowledged || !environment_enabled {
        bail!(
            "pointer-only generation switching has no snapshot, migration, restart, or health gate; use the transactional deployment supervisor (recovery only requires --unsafe-pointer-switch and HOMEKHELPER_ALLOW_UNSAFE_POINTER_SWITCH=1)"
        )
    }
    Ok(())
}

/// Platform integration point for a complete generation switch. Implementations own the actual
/// managed-state snapshot, migration runner, and service manager; corec owns only the verified,
/// durable generation pointer transaction. Keeping this boundary explicit prevents the builder
/// from pretending that a pointer-only switch is a healthy deployment.
pub trait ActivationHooks {
    type Snapshot;

    fn snapshot(&mut self, current: Option<Uuid>) -> Result<Option<Self::Snapshot>>;
    fn run_migrations(&mut self, generation: Uuid) -> Result<()>;
    fn restart(&mut self, generation: Option<Uuid>) -> Result<()>;
    fn health_check(&mut self, generation: Uuid) -> Result<()>;
    /// Verify that the recovered daemon is actually serving before activation reports rollback.
    /// A fallback package has no generation UUID; platform hooks may still override this method
    /// to health-check it directly.
    fn recovery_health_check(&mut self, generation: Option<Uuid>) -> Result<()> {
        if let Some(generation) = generation {
            self.health_check(generation)?;
        }
        Ok(())
    }
    fn persist_activation_intent(
        &mut self,
        root: &Path,
        target: Uuid,
        old_current: Option<Uuid>,
        old_previous: Option<Uuid>,
    ) -> Result<()>;
    fn persist_activation_journal(
        &mut self,
        root: &Path,
        target: Uuid,
        old_current: Option<Uuid>,
        old_previous: Option<Uuid>,
        snapshot: &Self::Snapshot,
    ) -> Result<()>;
    fn clear_activation_journal(&mut self, root: &Path) -> Result<()>;
    fn restore_snapshot(&mut self, snapshot: &Self::Snapshot) -> Result<()>;
    /// Release a snapshot that is no longer required after a healthy activation. Implementations
    /// may retain it when cleanup fails, but must never discard it before the health gate.
    fn commit_snapshot(&mut self, snapshot: &Self::Snapshot) -> Result<()>;
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ActivationJournal {
    pub(crate) format_version: u32,
    pub(crate) target: Uuid,
    pub(crate) old_current: Option<Uuid>,
    pub(crate) old_previous: Option<Uuid>,
    pub(crate) snapshot: Option<Snapshot>,
}

pub(crate) fn activation_journal_path(root: &Path) -> PathBuf {
    root.join(ACTIVATION_JOURNAL_FILE)
}

pub(crate) fn write_activation_intent(
    root: &Path,
    target: Uuid,
    old_current: Option<Uuid>,
    old_previous: Option<Uuid>,
) -> Result<()> {
    ensure_private_generation_root(root)?;
    let path = activation_journal_path(root);
    if fs::symlink_metadata(&path).is_ok() {
        bail!("an interrupted generation activation must be recovered before another activation")
    }
    let journal = ActivationJournal {
        format_version: ACTIVATION_JOURNAL_VERSION,
        target,
        old_current,
        old_previous,
        snapshot: None,
    };
    write_activation_journal(root, &journal)
}

pub(crate) fn write_activation_journal(root: &Path, journal: &ActivationJournal) -> Result<()> {
    ensure_private_generation_root(root)?;
    let path = activation_journal_path(root);
    let existing = read_activation_journal(root)?;
    if let Some(existing) = existing {
        if existing.snapshot.is_some()
            || existing.target != journal.target
            || existing.old_current != journal.old_current
            || existing.old_previous != journal.old_previous
            || journal.snapshot.is_none()
        {
            bail!("generation activation journal does not match the pending activation intent")
        }
    } else if journal.snapshot.is_some() {
        bail!("generation activation snapshot has no durable intent record")
    }
    let data = serde_json::to_vec(journal)?;
    if data.len() > 16 * 1024 {
        bail!("generation activation journal exceeds its size limit")
    }
    write_protected_metadata(&path, &data)
}

pub(crate) fn read_activation_journal(root: &Path) -> Result<Option<ActivationJournal>> {
    let path = activation_journal_path(root);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).context("inspect generation activation journal"),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > 16 * 1024 {
        bail!("generation activation journal must be a bounded regular file")
    }
    let journal: ActivationJournal =
        serde_json::from_slice(&fs::read(&path)?).context("parse generation activation journal")?;
    if journal.format_version != ACTIVATION_JOURNAL_VERSION
        || journal.snapshot.as_ref().is_some_and(|snapshot| {
            !snapshot.readonly || snapshot.name.is_empty() || snapshot.name.len() > 96
        })
    {
        bail!("generation activation journal contains unsupported or invalid fields")
    }
    Ok(Some(journal))
}

pub(crate) fn remove_activation_journal(root: &Path) -> Result<()> {
    let path = activation_journal_path(root);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            bail!("generation activation journal must be a regular file")
        }
        Ok(_) => {
            fs::remove_file(path)?;
            sync_directory(root)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn recover_systemd_activation(
    root: &Path,
    state_subvolume: &Path,
    managed_parent: &Path,
    snapshot_dir: &Path,
) -> Result<bool> {
    let Some(_lock) = GenerationRootLock::try_acquire(root, GENERATION_ACTIVATION_LOCK)? else {
        // The activation coordinator holds this lock while restarting systemd. Its service
        // `ExecStartPre` invokes this recovery command, which must leave the live transaction's
        // journal intact so the candidate can pass its health gate.
        return Ok(false);
    };
    ensure_private_generation_root(root)?;
    let Some(journal) = read_activation_journal(root)? else {
        return Ok(false);
    };
    for generation in [
        Some(journal.target),
        journal.old_current,
        journal.old_previous,
    ]
    .into_iter()
    .flatten()
    {
        verify_installed_generation(root, generation)?;
    }

    // A crash can occur after either pointer update. Refuse to overwrite pointers changed by
    // another actor, while accepting every prefix of this transaction's own pointer sequence.
    let current = read_pointer(root, "current")?;
    let previous = read_pointer(root, "previous")?;
    if current != journal.old_current && current != Some(journal.target) {
        bail!("activation recovery found an unexpected current generation pointer")
    }
    if previous != journal.old_previous && previous != journal.old_current {
        bail!("activation recovery found an unexpected previous generation pointer")
    }

    if let Some(snapshot) = journal.snapshot.as_ref() {
        let snapshots =
            BtrfsSnapshotFs::new(managed_parent.to_path_buf(), snapshot_dir.to_path_buf())?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(snapshots.restore(state_subvolume, snapshot))?;
    }
    restore_pointers(root, journal.old_current, journal.old_previous)?;
    // Keep the journal until both state and generation pointers are restored. Re-running after
    // a crash here is safe because Btrfs restore is idempotent for the same snapshot.
    remove_activation_journal(root)?;
    if let Some(snapshot) = journal.snapshot.as_ref() {
        let snapshots =
            BtrfsSnapshotFs::new(managed_parent.to_path_buf(), snapshot_dir.to_path_buf())?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        if let Err(error) = runtime.block_on(snapshots.delete(state_subvolume, snapshot)) {
            eprintln!("warning: recovered generation snapshot could not be pruned: {error:#}");
        }
    }
    Ok(true)
}

pub(crate) fn remove_pointer(root: &Path, name: &str) -> Result<()> {
    let path = pointer(root, name);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!("generation pointer {name} must not be a symbolic link")
        }
        Ok(_) => {
            fs::remove_file(path)?;
            sync_directory(root)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn restore_pointers(
    root: &Path,
    current: Option<Uuid>,
    previous: Option<Uuid>,
) -> Result<()> {
    match current {
        Some(id) => write_pointer(root, "current", id)?,
        None => remove_pointer(root, "current")?,
    }
    match previous {
        Some(id) => write_pointer(root, "previous", id)?,
        None => remove_pointer(root, "previous")?,
    }
    Ok(())
}

/// Activate only after the generation has been verified, migrations have succeeded, and the
/// replacement service answers its health check. Any post-snapshot failure restores pointers,
/// restores managed state where supported, and restarts the previous generation.
pub fn activate_transactionally<H: ActivationHooks>(
    root: &Path,
    id: Uuid,
    hooks: &mut H,
) -> Result<()> {
    let _lock = GenerationRootLock::acquire(root, GENERATION_ACTIVATION_LOCK)?;
    ensure_private_generation_root(root)?;
    verify_installed_generation(root, id)?;

    let old_current = read_pointer(root, "current")?;
    let old_previous = read_pointer(root, "previous")?;
    for pointed_generation in old_current.into_iter().chain(old_previous) {
        verify_installed_generation(root, pointed_generation)?;
    }
    if read_activation_journal(root)?.is_some() {
        bail!("an interrupted generation activation must be recovered before another activation")
    }
    hooks.persist_activation_intent(root, id, old_current, old_previous)?;
    let snapshot = match hooks.snapshot(old_current) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            // Snapshot hooks are allowed to stop the service first so SQLite/WAL state is
            // coherent. A failure at that point must not leave the existing generation down.
            match hooks.restart(old_current) {
                Ok(()) => {
                    if let Err(health_error) = hooks.recovery_health_check(old_current) {
                        return Err(error.context(format!(
                            "could not create activation snapshot; existing generation recovery health check failed: {health_error:#}"
                        )));
                    }
                    hooks.clear_activation_journal(root)?;
                    return Err(error.context("could not create activation snapshot"));
                }
                Err(restart_error) => {
                    return Err(error.context(format!(
                        "could not create activation snapshot; could not restart existing generation: {restart_error:#}"
                    )));
                }
            }
        }
    };

    let result = (|| -> Result<()> {
        if let Some(snapshot) = snapshot.as_ref() {
            hooks.persist_activation_journal(root, id, old_current, old_previous, snapshot)?;
        }
        // A migration mutates the managed state, so it belongs inside the transaction. Keeping
        // it here ensures a failed migration takes the same snapshot-restoration path as a
        // failed restart or health check.
        hooks.run_migrations(id)?;
        if let Some(current) = old_current {
            write_pointer(root, "previous", current)?;
        } else {
            remove_pointer(root, "previous")?;
        }
        write_pointer(root, "current", id)?;
        hooks.restart(Some(id))?;
        hooks.health_check(id)
    })();
    if result.is_ok() {
        if let Err(error) = hooks.clear_activation_journal(root) {
            let rollback = (|| -> Result<()> {
                restore_pointers(root, old_current, old_previous)?;
                if let Some(snapshot) = snapshot.as_ref() {
                    hooks.restore_snapshot(snapshot)?;
                }
                hooks.restart(old_current)?;
                hooks.recovery_health_check(old_current)?;
                hooks.clear_activation_journal(root)?;
                if let Some(snapshot) = snapshot.as_ref() {
                    hooks.commit_snapshot(snapshot)?;
                }
                Ok(())
            })();
            return match rollback {
                Ok(()) => {
                    Err(error
                        .context("could not clear activation journal; activation was rolled back"))
                }
                Err(rollback_error) => Err(error.context(format!(
                    "could not clear activation journal; rollback also failed: {rollback_error:#}"
                ))),
            };
        }
        if let Some(snapshot) = snapshot.as_ref()
            && let Err(error) = hooks.commit_snapshot(snapshot)
        {
            eprintln!(
                "warning: generation activated but its completed snapshot could not be pruned: {error:#}"
            );
        }
        return Ok(());
    }

    let activation_error = result.expect_err("success returned early");
    let rollback = (|| -> Result<()> {
        restore_pointers(root, old_current, old_previous)?;
        if let Some(snapshot) = snapshot.as_ref() {
            hooks.restore_snapshot(snapshot)?;
        }
        hooks.restart(old_current)?;
        hooks.recovery_health_check(old_current)?;
        hooks.clear_activation_journal(root)?;
        if let Some(snapshot) = snapshot.as_ref() {
            hooks.commit_snapshot(snapshot)?;
        }
        Ok(())
    })();
    match rollback {
        Ok(()) => Err(activation_error.context("generation activation failed and was rolled back")),
        Err(rollback_error) => Err(activation_error.context(format!(
            "generation activation failed; rollback also failed: {rollback_error:#}"
        ))),
    }
}

pub(crate) fn migration_documents(generation_dir: &Path) -> Result<Vec<StateMigration>> {
    let directory = generation_dir.join("migrations");
    let metadata = match fs::symlink_metadata(&directory) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        bail!("generation migrations must be a regular directory")
    }

    let mut paths = fs::read_dir(directory)?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    paths.sort();
    let mut ids = std::collections::BTreeSet::new();
    let mut migrations = Vec::with_capacity(paths.len());
    for path in paths {
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            bail!("generation migration must be a regular file")
        }
        let migration: StateMigration = serde_json::from_slice(&fs::read(&path)?)
            .with_context(|| format!("parse migration {}", path.display()))?;
        validate_state_migration(&migration)?;
        if !ids.insert(migration.id.clone()) {
            bail!(
                "generation declares duplicate migration id {}",
                migration.id
            )
        }
        migrations.push(migration);
    }
    Ok(migrations)
}

pub(crate) fn run_state_migrations(
    state: &StateStore,
    generation: Uuid,
    migrations: &[StateMigration],
) -> Result<()> {
    state.transaction(|transaction| {
        for migration in migrations {
            let recorded: Option<String> = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (MIGRATION_NAMESPACE, migration.id.as_str()),
                    |row| row.get(0),
                )
                .optional()?;
            if recorded.is_some() {
                continue;
            }
            for operation in &migration.operations {
                match operation {
                    StateMigrationOperation::SetIfAbsent {
                        namespace,
                        key,
                        value,
                    } => {
                        transaction.execute(
                            "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) \
                             ON CONFLICT(namespace,key) DO NOTHING",
                            (namespace, key, value),
                        )?;
                    }
                    StateMigrationOperation::Delete { namespace, key } => {
                        transaction.execute(
                            "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                            (namespace, key),
                        )?;
                    }
                    StateMigrationOperation::Rename {
                        from_namespace,
                        from_key,
                        to_namespace,
                        to_key,
                    } => {
                        let value: Option<String> = transaction
                            .query_row(
                                "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                                (from_namespace, from_key),
                                |row| row.get(0),
                            )
                            .optional()?;
                        let value = value.context("migration rename source is absent")?;
                        let destination_exists: Option<i64> = transaction
                            .query_row(
                                "SELECT 1 FROM kv WHERE namespace=?1 AND key=?2",
                                (to_namespace, to_key),
                                |row| row.get(0),
                            )
                            .optional()?;
                        if destination_exists.is_some() {
                            bail!("migration rename destination already exists")
                        }
                        transaction.execute(
                            "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                            (to_namespace, to_key, value),
                        )?;
                        transaction.execute(
                            "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                            (from_namespace, from_key),
                        )?;
                    }
                }
            }
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                (
                    MIGRATION_NAMESPACE,
                    migration.id.as_str(),
                    generation.to_string(),
                ),
            )?;
        }
        Ok(())
    })
}
