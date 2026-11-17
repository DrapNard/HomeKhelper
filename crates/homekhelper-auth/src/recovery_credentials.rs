use anyhow::{Context, Result};
use rusqlite::Transaction;
use serde::Deserialize;
use uuid::Uuid;

#[derive(Deserialize)]
struct RecoveryCodeOwner {
    user_id: Uuid,
}

#[derive(Deserialize)]
struct RecoverySessionOwner {
    user_id: Uuid,
}

/// Revoke outstanding root-issued browser recovery codes inside the caller's credential
/// transaction. A password reset or account security change must not leave a bearer code alive.
pub(super) fn revoke_browser_recovery_codes(
    transaction: &Transaction<'_>,
    user_id: Uuid,
) -> Result<()> {
    let mut statement = transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1")?;
    let entries = statement
        .query_map([crate::BROWSER_RECOVERY_CODES_NAMESPACE], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(statement);

    for (key, value) in entries {
        let owner: RecoveryCodeOwner =
            serde_json::from_str(&value).context("stored browser recovery code is invalid")?;
        if owner.user_id == user_id {
            transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (crate::BROWSER_RECOVERY_CODES_NAMESPACE, key),
            )?;
        }
    }
    Ok(())
}

pub(super) fn revoke_browser_recovery_sessions(
    transaction: &Transaction<'_>,
    user_id: Uuid,
) -> Result<()> {
    let mut statement = transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1")?;
    let entries = statement
        .query_map([crate::BROWSER_RECOVERY_SESSIONS_NAMESPACE], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(statement);

    for (key, value) in entries {
        let owner: RecoverySessionOwner =
            serde_json::from_str(&value).context("stored browser recovery session is invalid")?;
        if owner.user_id == user_id {
            transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (crate::BROWSER_RECOVERY_SESSIONS_NAMESPACE, key),
            )?;
        }
    }
    Ok(())
}
