use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, Transaction};
use std::{
    cell::RefCell,
    fs,
    future::Future,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

tokio::task_local! {
    static HELD_OPERATION_COORDINATORS: RefCell<Vec<Arc<()>>>;
}

/// A per-StateStore asynchronous mutation gate shared by every plugin using that store.
/// Nested provider calls in the same task inherit the lease instead of deadlocking, while
/// independent API invocations wait until the complete provider reconciliation finishes.
#[derive(Clone)]
pub struct OperationCoordinator {
    identity: Arc<()>,
    gate: Arc<tokio::sync::Mutex<()>>,
}

impl Default for OperationCoordinator {
    fn default() -> Self {
        Self {
            identity: Arc::new(()),
            gate: Arc::new(tokio::sync::Mutex::new(())),
        }
    }
}

impl OperationCoordinator {
    pub async fn run_exclusive<T>(&self, operation: impl Future<Output = T>) -> T {
        let inherited = HELD_OPERATION_COORDINATORS
            .try_with(|held| held.borrow().clone())
            .unwrap_or_default();
        if inherited
            .iter()
            .any(|identity| Arc::ptr_eq(identity, &self.identity))
        {
            return operation.await;
        }

        let _guard = Arc::clone(&self.gate).lock_owned().await;
        let mut held = inherited;
        held.push(Arc::clone(&self.identity));
        HELD_OPERATION_COORDINATORS
            .scope(RefCell::new(held), operation)
            .await
    }
}

#[derive(Clone)]
pub struct StateStore {
    inner: Arc<Mutex<Connection>>,
    path: Option<Arc<PathBuf>>,
    operations: OperationCoordinator,
}

impl StateStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let on_disk_path = (path != Path::new(":memory:")).then(|| path.to_owned());
        if let Some(path) = &on_disk_path {
            reject_unsafe_state_path(path)?;
        }
        let conn = Connection::open(path)?;
        // State includes credentials/session hashes, ACLs, and generation metadata. FULL
        // synchronous mode makes a successful commit durable across normal power loss; the
        // small single-connection store keeps this cost out of idle runtime behavior.
        conn.execute_batch(
            r#"
            PRAGMA journal_mode=WAL;
            PRAGMA cache_size=-1024;
            PRAGMA synchronous=FULL;
            PRAGMA busy_timeout=5000;
            CREATE TABLE IF NOT EXISTS kv (
                namespace TEXT NOT NULL,
                key TEXT NOT NULL,
                value TEXT NOT NULL,
                PRIMARY KEY(namespace, key)
            );
        "#,
        )?;
        let store = Self {
            inner: Arc::new(Mutex::new(conn)),
            path: on_disk_path.map(Arc::new),
            operations: OperationCoordinator::default(),
        };
        store.harden_file_permissions()?;
        Ok(store)
    }

    pub fn put(&self, namespace: &str, key: &str, value: &str) -> Result<()> {
        let conn = self.inner.lock().expect("state mutex poisoned");
        conn.execute("INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value", (namespace,key,value))?;
        drop(conn);
        self.harden_file_permissions()?;
        Ok(())
    }

    /// Inserts a value only when the key is absent. This is used for security-sensitive
    /// first-write flows such as account creation, where replacing another record would
    /// be unsafe.
    pub fn insert_if_absent(&self, namespace: &str, key: &str, value: &str) -> Result<bool> {
        let conn = self.inner.lock().expect("state mutex poisoned");
        let changed = conn.execute(
            "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO NOTHING",
            (namespace, key, value),
        )?;
        drop(conn);
        self.harden_file_permissions()?;
        Ok(changed == 1)
    }

    pub fn delete(&self, namespace: &str, key: &str) -> Result<()> {
        let conn = self.inner.lock().expect("state mutex poisoned");
        conn.execute(
            "DELETE FROM kv WHERE namespace=?1 AND key=?2",
            (namespace, key),
        )?;
        drop(conn);
        self.harden_file_permissions()?;
        Ok(())
    }

    /// Atomically consume a state value. Authentication ceremonies use this for their
    /// server-held challenge state so a captured browser response cannot be replayed in a second
    /// completion request.
    pub fn take(&self, namespace: &str, key: &str) -> Result<Option<String>> {
        let value = self.transaction(|transaction| {
            let value = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (namespace, key),
                    |row| row.get(0),
                )
                .optional()?;
            if value.is_some() {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (namespace, key),
                )?;
            }
            Ok(value)
        })?;
        Ok(value)
    }

    /// Execute a small state transition atomically on the single SQLite connection. This is for
    /// related security records such as group deletion and membership cleanup; callers must keep
    /// the closure bounded and must not perform I/O while the state lock is held.
    pub fn transaction<T>(
        &self,
        operation: impl FnOnce(&Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        let output = {
            let mut conn = self.inner.lock().expect("state mutex poisoned");
            let transaction = conn.transaction()?;
            let output = operation(&transaction)?;
            transaction.commit()?;
            output
        };
        self.harden_file_permissions()?;
        Ok(output)
    }

    pub fn list(&self, namespace: &str) -> Result<Vec<(String, String)>> {
        let conn = self.inner.lock().expect("state mutex poisoned");
        let mut stmt = conn.prepare("SELECT key,value FROM kv WHERE namespace=?1 ORDER BY key")?;
        let rows = stmt.query_map([namespace], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn get(&self, namespace: &str, key: &str) -> Result<Option<String>> {
        let conn = self.inner.lock().expect("state mutex poisoned");
        let mut stmt = conn.prepare("SELECT value FROM kv WHERE namespace=?1 AND key=?2")?;
        let mut rows = stmt.query((namespace, key))?;
        Ok(rows.next()?.map(|r| r.get(0)).transpose()?)
    }

    /// Readiness check used by the daemon health endpoint. It deliberately performs a real
    /// SQLite round trip rather than reporting readiness merely because the process accepted a
    /// TCP connection.
    pub fn check_ready(&self) -> Result<()> {
        let conn = self.inner.lock().expect("state mutex poisoned");
        conn.query_row("SELECT 1", [], |_| Ok(()))?;
        Ok(())
    }

    pub fn operation_coordinator(&self) -> OperationCoordinator {
        self.operations.clone()
    }

    fn harden_file_permissions(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        harden_file_permissions(path)
    }
}

fn reject_unsafe_state_path(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            bail!("state database path must not be a symbolic link")
        }
        Ok(metadata) if !metadata.is_file() => bail!("state database path must be a regular file"),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => {
            Err(error).with_context(|| format!("inspect state database {}", path.display()))
        }
    }
}

fn sqlite_sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut sidecar = path.as_os_str().to_os_string();
    sidecar.push(suffix);
    sidecar.into()
}

#[cfg(unix)]
fn harden_file_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    for path in [
        path.to_owned(),
        sqlite_sidecar(path, "-wal"),
        sqlite_sidecar(path, "-shm"),
    ] {
        match fs::metadata(&path) {
            Ok(_) => fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).with_context(
                || format!("restrict state file permissions for {}", path.display()),
            )?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn harden_file_permissions(_: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[tokio::test]
    async fn clones_share_exclusive_and_nested_operation_leases() {
        let store = StateStore::open(":memory:").unwrap();
        let first = store.operation_coordinator();
        let nested = store.clone().operation_coordinator();
        let second = store.operation_coordinator();
        let first_entered = Arc::new(tokio::sync::Notify::new());
        let release_first = Arc::new(tokio::sync::Notify::new());
        let second_entered = Arc::new(tokio::sync::Notify::new());

        let first_task = tokio::spawn({
            let first_entered = Arc::clone(&first_entered);
            let release_first = Arc::clone(&release_first);
            async move {
                first
                    .run_exclusive(async move {
                        nested
                            .run_exclusive(async {
                                first_entered.notify_one();
                                release_first.notified().await;
                            })
                            .await;
                    })
                    .await;
            }
        });
        first_entered.notified().await;

        let second_task = tokio::spawn({
            let second_entered = Arc::clone(&second_entered);
            async move {
                second
                    .run_exclusive(async move {
                        second_entered.notify_one();
                    })
                    .await;
            }
        });

        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(20),
                second_entered.notified()
            )
            .await
            .is_err(),
            "another request entered while the provider lease was held"
        );
        release_first.notify_one();
        first_task.await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), second_entered.notified())
            .await
            .expect("waiting invocation did not resume");
        second_task.await.unwrap();
    }

    fn temporary_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "homekhelper-state-{name}-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }
    #[test]
    fn kv_roundtrip() {
        let s = StateStore::open(":memory:").unwrap();
        s.check_ready().unwrap();
        s.put("x", "a", "1").unwrap();
        assert_eq!(s.get("x", "a").unwrap().as_deref(), Some("1"));
        assert_eq!(s.list("x").unwrap().len(), 1);
        s.delete("x", "a").unwrap();
        assert!(s.get("x", "a").unwrap().is_none());
    }

    #[test]
    fn insert_if_absent_does_not_replace_a_value() {
        let s = StateStore::open(":memory:").unwrap();
        assert!(s.insert_if_absent("x", "a", "first").unwrap());
        assert!(!s.insert_if_absent("x", "a", "second").unwrap());
        assert_eq!(s.get("x", "a").unwrap().as_deref(), Some("first"));
    }

    #[test]
    fn take_is_single_use() {
        let store = StateStore::open(":memory:").unwrap();
        store.put("ceremony", "state", "value").unwrap();
        assert_eq!(
            store.take("ceremony", "state").unwrap().as_deref(),
            Some("value")
        );
        assert!(store.take("ceremony", "state").unwrap().is_none());
    }

    #[test]
    fn transaction_commits_related_changes_or_rolls_them_back() {
        let store = StateStore::open(":memory:").unwrap();
        store
            .transaction(|transaction| {
                transaction.execute(
                    "INSERT INTO kv(namespace,key,value) VALUES('x','one','1')",
                    [],
                )?;
                transaction.execute(
                    "INSERT INTO kv(namespace,key,value) VALUES('x','two','2')",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        assert_eq!(store.list("x").unwrap().len(), 2);
        assert!(
            store
                .transaction(|transaction| -> Result<()> {
                    transaction.execute("DELETE FROM kv WHERE namespace='x'", [])?;
                    bail!("test rollback")
                })
                .is_err()
        );
        assert_eq!(store.list("x").unwrap().len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn disk_state_and_sidecars_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let path = temporary_path("permissions.db");
        let state = StateStore::open(&path).unwrap();
        state.put("x", "a", "1").unwrap();
        for file in [
            path.clone(),
            sqlite_sidecar(&path, "-wal"),
            sqlite_sidecar(&path, "-shm"),
        ] {
            if file.exists() {
                assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o077, 0);
            }
        }
        drop(state);
        let _ = fs::remove_file(sqlite_sidecar(&path, "-wal"));
        let _ = fs::remove_file(sqlite_sidecar(&path, "-shm"));
        let _ = fs::remove_file(path);
    }

    #[cfg(unix)]
    #[test]
    fn symbolic_state_path_is_refused() {
        use std::os::unix::fs::symlink;

        let target = temporary_path("target.db");
        let link = temporary_path("link.db");
        fs::write(&target, b"not a database").unwrap();
        symlink(&target, &link).unwrap();
        assert!(StateStore::open(&link).is_err());
        let _ = fs::remove_file(link);
        let _ = fs::remove_file(target);
    }
}
