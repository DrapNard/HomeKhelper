use anyhow::Result;
use rusqlite::Connection;
use std::{
    path::Path,
    sync::{Arc, Mutex},
};

#[derive(Clone)]
pub struct StateStore {
    inner: Arc<Mutex<Connection>>,
}

impl StateStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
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
        Ok(Self {
            inner: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn put(&self, namespace: &str, key: &str, value: &str) -> Result<()> {
        let conn = self.inner.lock().expect("state mutex poisoned");
        conn.execute("INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value", (namespace,key,value))?;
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
        Ok(changed == 1)
    }

    pub fn delete(&self, namespace: &str, key: &str) -> Result<()> {
        let conn = self.inner.lock().expect("state mutex poisoned");
        conn.execute(
            "DELETE FROM kv WHERE namespace=?1 AND key=?2",
            (namespace, key),
        )?;
        Ok(())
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
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn kv_roundtrip() {
        let s = StateStore::open(":memory:").unwrap();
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
}
