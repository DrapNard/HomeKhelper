use anyhow::{Context, Result, bail};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use getrandom::fill as random_fill;
use homekhelper_capabilities::{Capability, CapabilitySet};
use homekhelper_state::StateStore;
use rusqlite::{OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

mod recovery_credentials;

const USERS_NAMESPACE: &str = "auth.users";
const GROUPS_NAMESPACE: &str = "auth.groups";
const SESSIONS_NAMESPACE: &str = "auth.sessions";
const API_TOKENS_NAMESPACE: &str = "auth.api-tokens";
const HOST_ACCESS_TOKENS_NAMESPACE: &str = "auth.host-access-tokens";
const EXTERNAL_IDENTITIES_NAMESPACE: &str = "auth.external-identities";
const MIN_PASSWORD_CHARS: usize = 12;
/// Hashing input is deliberately bounded even though the API body has its own limit. A password
/// larger than this adds no meaningful protection for a local interactive account, while making
/// a malicious account-creation or reset request needlessly expensive to retain and hash.
const MAX_PASSWORD_CHARS: usize = 1024;
const SESSION_LIFETIME: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// A home server should never accumulate an unbounded session table. This remains generous for
/// browser and API clients while keeping a password/OIDC login from growing SQLite indefinitely.
const MAX_ACTIVE_SESSIONS: usize = 4_096;
/// Automation credentials are separate from browser sessions so an HttpOnly browser cookie
/// cannot accidentally become a bearer credential. Issuance, rather than a timer, bounds this
/// namespace to keep the embedded state store small at idle.
const MAX_ACTIVE_API_TOKENS: usize = 1_024;
/// Host filesystem elevation is browser-only, scarce, and deliberately short-lived.
const HOST_ACCESS_TOKEN_LIFETIME: Duration = Duration::from_secs(5 * 60);
const MAX_ACTIVE_HOST_ACCESS_TOKENS: usize = 256;
/// Browser recovery is only unlocked by a short-lived code issued through root-only `homectl`.
/// A code is single-use and the database contains only its SHA-256 digest.
const BROWSER_RECOVERY_CODE_LIFETIME: Duration = Duration::from_secs(10 * 60);
const MAX_ACTIVE_BROWSER_RECOVERY_CODES: usize = 64;
const BROWSER_RECOVERY_CODES_NAMESPACE: &str = "auth.browser-recovery-codes";
const BROWSER_RECOVERY_SESSIONS_NAMESPACE: &str = "auth.browser-recovery-sessions";
const BROWSER_RECOVERY_SESSION_LIFETIME: Duration = Duration::from_secs(5 * 60);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Subject {
    pub id: Uuid,
    pub username: String,
    pub groups: BTreeSet<String>,
    pub roles: BTreeSet<String>,
    pub capabilities: CapabilitySet,
}

impl Subject {
    pub fn bootstrap_admin() -> Self {
        let mut roles = BTreeSet::new();
        roles.insert("administrator".into());
        let mut caps = CapabilitySet::default();
        caps.0.insert(Capability("*".into()));
        Self {
            id: Uuid::nil(),
            username: "bootstrap".into(),
            groups: BTreeSet::new(),
            roles,
            capabilities: caps,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UserRecord {
    pub id: Uuid,
    pub username: String,
    pub display_name: String,
    pub enabled: bool,
    pub groups: BTreeSet<String>,
    pub roles: BTreeSet<String>,
    pub capabilities: CapabilitySet,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GroupRecord {
    pub name: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub photo_data_url: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct UserUpdate {
    pub display_name: Option<String>,
    pub enabled: Option<bool>,
    pub password: Option<String>,
    pub administrator: Option<bool>,
}

impl UserRecord {
    pub fn subject(&self) -> Subject {
        Subject {
            id: self.id,
            username: self.username.clone(),
            groups: self.groups.clone(),
            roles: self.roles.clone(),
            capabilities: self.capabilities.clone(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredUser {
    #[serde(flatten)]
    user: UserRecord,
    password_hash: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredSession {
    user_id: Uuid,
    expires_at_unix: u64,
    csrf_token: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredApiToken {
    user_id: Uuid,
    expires_at_unix: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct StoredHostAccessToken {
    user_id: Uuid,
    /// Hash of the browser session which minted this elevation. The raw session token remains
    /// HttpOnly and is never persisted here.
    session_token_hash: String,
    expires_at_unix: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct StoredBrowserRecoveryCode {
    user_id: Uuid,
    expires_at_unix: u64,
    #[serde(default)]
    claimed_by_session_hash: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct StoredBrowserRecoverySession {
    user_id: Uuid,
    username: String,
    recovery_code_hash: String,
    csrf_token_hash: String,
    expires_at_unix: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct StoredExternalIdentity {
    user_id: Uuid,
}

#[derive(Clone, Debug)]
pub struct Session {
    pub token: String,
    pub csrf_token: String,
    pub subject: Subject,
    pub expires_at_unix: u64,
}

/// An opaque automation credential. The raw value is available only to the issuer; SQLite holds
/// its SHA-256 digest and never the bearer value itself.
#[derive(Clone, Debug)]
pub struct ApiToken {
    pub token: String,
    pub subject: Subject,
    pub expires_at_unix: u64,
}

/// A short-lived opaque credential which must accompany a browser session before host filesystem
/// operations are permitted. SQLite retains only its SHA-256 digest.
#[derive(Clone, Debug)]
pub struct HostAccessToken {
    pub token: String,
    pub expires_at_unix: u64,
}

/// Server-owned policy for the sensitive host-filesystem elevation flow.
///
/// `WhenAvailable` always uses a registered passkey when the WebAuthn backend is configured;
/// `Required` additionally refuses password-only elevation when that backend is unavailable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HostAccessPolicy {
    lifetime_seconds: u64,
    second_factor: SecondFactorRequirement,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecondFactorRequirement {
    WhenAvailable,
    Required,
}

impl HostAccessPolicy {
    pub const MIN_LIFETIME_SECONDS: u64 = 30;
    pub const MAX_LIFETIME_SECONDS: u64 = 15 * 60;

    pub fn new(lifetime_seconds: u64, second_factor: SecondFactorRequirement) -> Result<Self> {
        let policy = Self {
            lifetime_seconds,
            second_factor,
        };
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(self) -> Result<()> {
        if !(Self::MIN_LIFETIME_SECONDS..=Self::MAX_LIFETIME_SECONDS)
            .contains(&self.lifetime_seconds)
        {
            bail!(
                "host access lifetime must be between {} and {} seconds",
                Self::MIN_LIFETIME_SECONDS,
                Self::MAX_LIFETIME_SECONDS
            )
        }
        Ok(())
    }

    pub fn lifetime_seconds(self) -> u64 {
        self.lifetime_seconds
    }

    pub fn second_factor(self) -> SecondFactorRequirement {
        self.second_factor
    }

    /// Read the typed server policy from explicit environment settings. An absent setting keeps
    /// the compatibility default; malformed or out-of-range values fail daemon startup.
    pub fn from_environment() -> Result<Self> {
        let lifetime_seconds = match std::env::var("HOMEKHELPER_HOST_ACCESS_TTL_SECONDS") {
            Ok(value) => Some(value),
            Err(std::env::VarError::NotPresent) => None,
            Err(error) => return Err(error.into()),
        };
        let require_second_factor = match std::env::var("HOMEKHELPER_HOST_ACCESS_REQUIRE_2FA") {
            Ok(value) => Some(value),
            Err(std::env::VarError::NotPresent) => None,
            Err(error) => return Err(error.into()),
        };
        Self::from_values(
            lifetime_seconds.as_deref(),
            require_second_factor.as_deref(),
        )
    }

    fn from_values(
        lifetime_seconds: Option<&str>,
        require_second_factor: Option<&str>,
    ) -> Result<Self> {
        let lifetime_seconds = match lifetime_seconds {
            Some(value) => value.parse().context(
                "HOMEKHELPER_HOST_ACCESS_TTL_SECONDS must be an integer number of seconds",
            )?,
            None => HOST_ACCESS_TOKEN_LIFETIME.as_secs(),
        };
        let second_factor = match require_second_factor {
            Some(value) if value.eq_ignore_ascii_case("true") || value == "1" => {
                SecondFactorRequirement::Required
            }
            Some(value) if value.eq_ignore_ascii_case("false") || value == "0" => {
                SecondFactorRequirement::WhenAvailable
            }
            Some(_) => bail!("HOMEKHELPER_HOST_ACCESS_REQUIRE_2FA must be true, false, 1, or 0"),
            None => SecondFactorRequirement::WhenAvailable,
        };
        Self::new(lifetime_seconds, second_factor)
    }
}

impl Default for HostAccessPolicy {
    fn default() -> Self {
        Self {
            lifetime_seconds: HOST_ACCESS_TOKEN_LIFETIME.as_secs(),
            second_factor: SecondFactorRequirement::WhenAvailable,
        }
    }
}

/// Browser-safe session data. The opaque session token remains in its HttpOnly cookie and is
/// deliberately not returned to application JavaScript.
#[derive(Clone, Debug)]
pub struct BrowserSession {
    pub csrf_token: String,
    pub subject: Subject,
    pub expires_at_unix: u64,
}

/// A short-lived, recovery-only browser context. The cookie and CSRF token are returned once;
/// only their digests are stored.
#[derive(Clone, Debug)]
pub struct BrowserRecoverySession {
    pub token: String,
    pub csrf_token: String,
    pub expires_at_unix: u64,
}

#[derive(Clone)]
pub struct AuthService {
    state: StateStore,
}

impl AuthService {
    pub const HOST_ACCESS_POLICY_NAMESPACE: &'static str = "server.security";
    pub const HOST_ACCESS_POLICY_KEY: &'static str = "host_access_policy";

    pub fn new(state: StateStore) -> Self {
        Self { state }
    }

    pub fn has_users(&self) -> Result<bool> {
        Ok(!self.state.list(USERS_NAMESPACE)?.is_empty())
    }

    pub fn list_users(&self) -> Result<Vec<UserRecord>> {
        let mut users: Vec<_> = self
            .state
            .list(USERS_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| {
                serde_json::from_str::<StoredUser>(&value)
                    .map(|stored| stored.user)
                    .map_err(Into::into)
            })
            .collect::<Result<_>>()?;
        users.sort_by(|left, right| left.username.cmp(&right.username));
        Ok(users)
    }

    pub fn create_group(&self, name: &str, display_name: &str) -> Result<GroupRecord> {
        let name = normalize_group(name)?;
        let group = GroupRecord {
            name: name.clone(),
            display_name: normalize_display_name(display_name)?,
            icon: None,
            color: None,
            photo_data_url: None,
        };
        if !self
            .state
            .insert_if_absent(GROUPS_NAMESPACE, &name, &serde_json::to_string(&group)?)?
        {
            bail!("group already exists")
        }
        Ok(group)
    }

    pub fn list_groups(&self) -> Result<Vec<GroupRecord>> {
        let mut groups: Vec<GroupRecord> = self
            .state
            .list(GROUPS_NAMESPACE)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str(&value).map_err(Into::into))
            .collect::<Result<_>>()?;
        groups.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(groups)
    }

    /// Change the human-readable label while keeping the stable group identifier unchanged.
    /// Membership and ACL subjects therefore continue to refer to the same group.
    pub fn update_group(&self, name: &str, display_name: &str) -> Result<GroupRecord> {
        let name = normalize_group(name)?;
        let display_name = normalize_display_name(display_name)?;
        self.state.transaction(|transaction| {
            let value: String = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (GROUPS_NAMESPACE, &name),
                    |row| row.get(0),
                )
                .context("group does not exist")?;
            let mut group: GroupRecord = serde_json::from_str(&value)?;
            group.display_name = display_name;
            transaction.execute(
                "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                (GROUPS_NAMESPACE, &name, serde_json::to_string(&group)?),
            )?;
            Ok(group)
        })
    }

    /// Persist the administrator-selected group icon, accent color, and optional avatar.
    pub fn update_group_appearance(
        &self,
        name: &str,
        icon: Option<String>,
        color: Option<String>,
        photo_data_url: Option<String>,
    ) -> Result<GroupRecord> {
        let name = normalize_group(name)?;
        self.state.transaction(|transaction| {
            let value: String = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (GROUPS_NAMESPACE, &name),
                    |row| row.get(0),
                )
                .context("group does not exist")?;
            let mut group: GroupRecord = serde_json::from_str(&value)?;
            group.icon = icon.filter(|value| !value.trim().is_empty());
            group.color = color.filter(|value| !value.trim().is_empty());
            group.photo_data_url = photo_data_url.filter(|value| !value.trim().is_empty());
            transaction.execute(
                "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                (GROUPS_NAMESPACE, &name, serde_json::to_string(&group)?),
            )?;
            Ok(group)
        })
    }

    /// Delete a local group and atomically remove it from every local account. The group record
    /// and memberships share one SQLite transaction so authorization never observes a dangling
    /// group reference after a successful deletion.
    pub fn delete_group(&self, name: &str) -> Result<()> {
        let name = normalize_group(name)?;
        self.state.transaction(|transaction| {
            let deleted = transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (GROUPS_NAMESPACE, &name),
            )?;
            if deleted != 1 {
                bail!("group does not exist")
            }
            let mut statement =
                transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1")?;
            let rows = statement.query_map([USERS_NAMESPACE], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            let mut users = Vec::new();
            for user in rows {
                users.push(user?);
            }
            drop(statement);
            for (username, value) in users {
                let mut stored: StoredUser =
                    serde_json::from_str(&value).context("stored user is invalid")?;
                if stored.user.groups.remove(&name) {
                    transaction.execute(
                        "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                        (USERS_NAMESPACE, username, serde_json::to_string(&stored)?),
                    )?;
                }
            }
            Ok(())
        })
    }

    pub fn set_group_membership(
        &self,
        username: &str,
        group: &str,
        member: bool,
    ) -> Result<UserRecord> {
        let username = normalize_username(username)?;
        let group = normalize_group(group)?;
        self.state.transaction(|transaction| {
            let group_exists = transaction
                .query_row(
                    "SELECT 1 FROM kv WHERE namespace=?1 AND key=?2",
                    (GROUPS_NAMESPACE, &group),
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            if !group_exists {
                bail!("group does not exist")
            }
            let value: String = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (USERS_NAMESPACE, &username),
                    |row| row.get(0),
                )
                .context("user does not exist")?;
            let mut stored: StoredUser = serde_json::from_str(&value)?;
            if member {
                stored.user.groups.insert(group);
            } else {
                stored.user.groups.remove(&group);
            }
            transaction.execute(
                "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                (USERS_NAMESPACE, &username, serde_json::to_string(&stored)?),
            )?;
            Ok(stored.user)
        })
    }

    pub fn set_user_groups(&self, username: &str, groups: BTreeSet<String>) -> Result<UserRecord> {
        let username = normalize_username(username)?;
        let groups = groups
            .into_iter()
            .map(|group| normalize_group(&group))
            .collect::<Result<BTreeSet<_>>>()?;
        self.state.transaction(|transaction| {
            for group in &groups {
                let group_exists = transaction
                    .query_row(
                        "SELECT 1 FROM kv WHERE namespace=?1 AND key=?2",
                        (GROUPS_NAMESPACE, group),
                        |_| Ok(()),
                    )
                    .optional()?
                    .is_some();
                if !group_exists {
                    bail!("group does not exist")
                }
            }
            let value: String = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (USERS_NAMESPACE, &username),
                    |row| row.get(0),
                )
                .context("user does not exist")?;
            let mut stored: StoredUser = serde_json::from_str(&value)?;
            let external_groups = stored
                .user
                .groups
                .iter()
                .filter(|group| group.starts_with("oidc:"))
                .cloned()
                .collect::<BTreeSet<_>>();
            stored.user.groups = groups;
            stored.user.groups.extend(external_groups);
            transaction.execute(
                "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                (USERS_NAMESPACE, &username, serde_json::to_string(&stored)?),
            )?;
            Ok(stored.user)
        })
    }

    pub fn create_user(
        &self,
        username: &str,
        display_name: &str,
        password: &str,
        administrator: bool,
    ) -> Result<UserRecord> {
        let username = normalize_username(username)?;
        let display_name = normalize_display_name(display_name)?;
        validate_password(password)?;

        let password_hash = hash_password(password)?;
        let mut roles = BTreeSet::new();
        if administrator {
            roles.insert("administrator".into());
        }
        let user = UserRecord {
            id: Uuid::new_v4(),
            username: username.clone(),
            display_name,
            enabled: true,
            groups: BTreeSet::new(),
            roles,
            capabilities: CapabilitySet::default(),
        };
        let stored = serde_json::to_string(&StoredUser {
            user: user.clone(),
            password_hash,
        })?;
        if !self
            .state
            .insert_if_absent(USERS_NAMESPACE, &username, &stored)?
        {
            bail!("username already exists")
        }
        Ok(user)
    }

    pub fn bootstrap_administrator(
        &self,
        username: &str,
        display_name: &str,
        password: &str,
    ) -> Result<UserRecord> {
        if self.has_users()? {
            bail!("initial administrator has already been created")
        }
        let username = normalize_username(username)?;
        let display_name = normalize_display_name(display_name)?;
        validate_password(password)?;
        let password_hash = hash_password(password)?;
        let mut roles = BTreeSet::new();
        roles.insert("administrator".into());
        let user = UserRecord {
            id: Uuid::new_v4(),
            username: username.clone(),
            display_name,
            enabled: true,
            groups: BTreeSet::new(),
            roles,
            capabilities: CapabilitySet::default(),
        };
        let stored = serde_json::to_string(&StoredUser {
            user: user.clone(),
            password_hash,
        })?;

        // Keep the empty-database check and first administrator insert in one transaction.
        // Separate has_users/create_user calls let simultaneous bootstrap requests create
        // multiple initial administrators with different usernames.
        self.state.transaction(|transaction| {
            let has_users: bool = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM kv WHERE namespace=?1)",
                [USERS_NAMESPACE],
                |row| row.get(0),
            )?;
            if has_users {
                bail!("initial administrator has already been created")
            }
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                (USERS_NAMESPACE, &username, &stored),
            )?;
            Ok(())
        })?;
        Ok(user)
    }

    pub fn update_user(&self, username: &str, update: UserUpdate) -> Result<UserRecord> {
        if update.display_name.is_none()
            && update.enabled.is_none()
            && update.password.is_none()
            && update.administrator.is_none()
        {
            bail!("user update contains no changes")
        }
        let display_name = update
            .display_name
            .as_deref()
            .map(normalize_display_name)
            .transpose()?;
        let password_changed = update.password.is_some();
        let password_hash = update
            .password
            .as_deref()
            .map(|password| {
                validate_password(password)?;
                hash_password(password)
            })
            .transpose()?;
        let username = normalize_username(username)?;
        let user = self.state.transaction(|transaction| {
            let value: String = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (USERS_NAMESPACE, &username),
                    |row| row.get(0),
                )
                .context("user does not exist")?;
            let mut stored: StoredUser = serde_json::from_str(&value)?;
            let was_administrator = stored.user.roles.contains("administrator");
            let will_be_enabled = update.enabled.unwrap_or(stored.user.enabled);
            let will_be_administrator = update.administrator.unwrap_or(was_administrator);
            if stored.user.enabled
                && was_administrator
                && (!will_be_enabled || !will_be_administrator)
            {
                let mut statement =
                    transaction.prepare("SELECT value FROM kv WHERE namespace=?1 AND key<>?2")?;
                let values = statement
                    .query_map((USERS_NAMESPACE, &username), |row| row.get::<_, String>(0))?;
                let mut another_enabled_administrator = false;
                for value in values {
                    let candidate: StoredUser = serde_json::from_str(&value?)?;
                    if candidate.user.enabled && candidate.user.roles.contains("administrator") {
                        another_enabled_administrator = true;
                        break;
                    }
                }
                if !another_enabled_administrator {
                    bail!("cannot disable or demote the final enabled administrator")
                }
            }
            if let Some(enabled) = update.enabled {
                stored.user.enabled = enabled;
            }
            if let Some(display_name) = &display_name {
                stored.user.display_name.clone_from(display_name);
            }
            if let Some(administrator) = update.administrator {
                if administrator {
                    stored.user.roles.insert("administrator".into());
                } else {
                    stored.user.roles.remove("administrator");
                }
            }
            if let Some(password_hash) = &password_hash {
                stored.password_hash = password_hash.clone();
            }
            let administrator_changed =
                was_administrator != stored.user.roles.contains("administrator");
            let revoke_credentials =
                update.enabled == Some(false) || password_changed || administrator_changed;
            transaction.execute(
                "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                (USERS_NAMESPACE, &username, serde_json::to_string(&stored)?),
            )?;
            if revoke_credentials {
                Self::revoke_user_credentials_in_transaction(transaction, stored.user.id)?;
            }
            Ok(stored.user)
        })?;
        Ok(user)
    }

    /// Issue a one-time browser recovery code for use only after a local root administrator
    /// explicitly invokes `homectl recovery issue-browser-code`. Reissuing replaces that user's
    /// earlier codes; raw codes are returned once and never persisted.
    pub fn issue_browser_recovery_code(&self, username: &str) -> Result<(String, u64)> {
        let user = self.load_user_by_username(username)?.user;
        if !user.enabled {
            bail!("cannot issue browser recovery credentials for a disabled user")
        }
        let now = now_unix()?;
        let expires_at_unix = now + BROWSER_RECOVERY_CODE_LIFETIME.as_secs();
        let token = random_token()?;
        let key = token_hash(&token)?;
        self.state.transaction(|transaction| {
            let mut statement =
                transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1 ORDER BY key")?;
            let rows = statement.query_map([BROWSER_RECOVERY_CODES_NAMESPACE], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            let mut existing = Vec::new();
            for row in rows {
                existing.push(row?);
            }
            drop(statement);

            let mut active_count = 0;
            for (existing_key, value) in existing {
                let code: StoredBrowserRecoveryCode = serde_json::from_str(&value)
                    .context("stored browser recovery code is invalid")?;
                if code.expires_at_unix <= now || code.user_id == user.id {
                    transaction.execute(
                        "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                        (BROWSER_RECOVERY_CODES_NAMESPACE, existing_key),
                    )?;
                } else {
                    active_count += 1;
                }
            }
            recovery_credentials::revoke_browser_recovery_sessions(transaction, user.id)?;
            if active_count >= MAX_ACTIVE_BROWSER_RECOVERY_CODES {
                bail!("too many active browser recovery codes")
            }
            let value = serde_json::to_string(&StoredBrowserRecoveryCode {
                user_id: user.id,
                expires_at_unix,
                claimed_by_session_hash: None,
            })?;
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                (BROWSER_RECOVERY_CODES_NAMESPACE, key, value),
            )?;
            Ok(())
        })?;
        Ok((token, expires_at_unix))
    }

    /// Claim a root-issued recovery code into a short-lived browser-only session. The code is
    /// bound to the generated cookie hash and the session's CSRF token in one SQLite transaction.
    pub fn begin_browser_recovery(
        &self,
        username: &str,
        code: &str,
    ) -> Result<BrowserRecoverySession> {
        let username = normalize_username(username)?;
        let code_hash = token_hash(code)?;
        let session_token = random_token()?;
        let csrf_token = random_token()?;
        let session_hash = token_hash(&session_token)?;
        let csrf_token_hash = token_hash(&csrf_token)?;
        let now = now_unix()?;

        let expires_at_unix = self.state.transaction(|transaction| {
            let code_value = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (BROWSER_RECOVERY_CODES_NAMESPACE, &code_hash),
                    |row| row.get::<_, String>(0),
                )
                .optional()?;
            let Some(code_value) = code_value else {
                return Ok(None);
            };
            let mut recovery: StoredBrowserRecoveryCode = serde_json::from_str(&code_value)
                .context("stored browser recovery code is invalid")?;
            if recovery.expires_at_unix <= now {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (BROWSER_RECOVERY_CODES_NAMESPACE, &code_hash),
                )?;
                return Ok(None);
            }
            if let Some(claimed_session_hash) = recovery.claimed_by_session_hash.as_deref() {
                let previous_session = transaction
                    .query_row(
                        "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                        (BROWSER_RECOVERY_SESSIONS_NAMESPACE, claimed_session_hash),
                        |row| row.get::<_, String>(0),
                    )
                    .optional()?;
                if let Some(previous_session) = previous_session {
                    let previous_session: StoredBrowserRecoverySession =
                        serde_json::from_str(&previous_session)
                            .context("stored browser recovery session is invalid")?;
                    if previous_session.expires_at_unix > now {
                        return Ok(None);
                    }
                    transaction.execute(
                        "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                        (BROWSER_RECOVERY_SESSIONS_NAMESPACE, claimed_session_hash),
                    )?;
                }
                recovery.claimed_by_session_hash = None;
            }
            let user_value = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (USERS_NAMESPACE, &username),
                    |row| row.get::<_, String>(0),
                )
                .optional()?;
            let Some(user_value) = user_value else {
                return Ok(None);
            };
            let user: StoredUser =
                serde_json::from_str(&user_value).context("stored user is invalid")?;
            if user.user.id != recovery.user_id || !user.user.enabled {
                return Ok(None);
            }

            let session_expiry = now.saturating_add(BROWSER_RECOVERY_SESSION_LIFETIME.as_secs());
            let expires_at_unix = recovery.expires_at_unix.min(session_expiry);
            recovery.claimed_by_session_hash = Some(session_hash.clone());
            transaction.execute(
                "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                (
                    BROWSER_RECOVERY_CODES_NAMESPACE,
                    &code_hash,
                    serde_json::to_string(&recovery)?,
                ),
            )?;
            let stored_session = StoredBrowserRecoverySession {
                user_id: user.user.id,
                username: username.clone(),
                recovery_code_hash: code_hash.clone(),
                csrf_token_hash: csrf_token_hash.clone(),
                expires_at_unix,
            };
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                (
                    BROWSER_RECOVERY_SESSIONS_NAMESPACE,
                    &session_hash,
                    serde_json::to_string(&stored_session)?,
                ),
            )?;
            Ok(Some(expires_at_unix))
        })?;

        let Some(expires_at_unix) = expires_at_unix else {
            bail!("invalid or expired browser recovery code")
        };

        Ok(BrowserRecoverySession {
            token: session_token,
            csrf_token,
            expires_at_unix,
        })
    }

    /// Complete browser recovery with the cookie and CSRF token from `begin_browser_recovery`.
    /// Password update, recovery-code consumption, and credential revocation commit atomically.
    pub fn recover_password_with_browser_session(
        &self,
        username: &str,
        recovery_code: &str,
        session_token: &str,
        csrf_token: &str,
        password: &str,
    ) -> Result<UserRecord> {
        let username = normalize_username(username)?;
        validate_password(password)?;
        let password_hash = hash_password(password)?;
        let session_hash = token_hash(session_token)?;
        let csrf_token_hash = token_hash(csrf_token)?;
        let recovery_code_hash = token_hash(recovery_code)?;
        let now = now_unix()?;
        let recovered = self.state.transaction(|transaction| {
            let session_value = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (BROWSER_RECOVERY_SESSIONS_NAMESPACE, &session_hash),
                    |row| row.get::<_, String>(0),
                )
                .optional()?;
            let Some(session_value) = session_value else {
                bail!("invalid or expired browser recovery session")
            };
            let session: StoredBrowserRecoverySession = serde_json::from_str(&session_value)
                .context("stored browser recovery session is invalid")?;
            if session.expires_at_unix <= now {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (BROWSER_RECOVERY_SESSIONS_NAMESPACE, &session_hash),
                )?;
                if let Some(code_value) = transaction
                    .query_row(
                        "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                        (
                            BROWSER_RECOVERY_CODES_NAMESPACE,
                            &session.recovery_code_hash,
                        ),
                        |row| row.get::<_, String>(0),
                    )
                    .optional()?
                {
                    let mut recovery: StoredBrowserRecoveryCode = serde_json::from_str(&code_value)
                        .context("stored browser recovery code is invalid")?;
                    if recovery.claimed_by_session_hash.as_deref() == Some(&session_hash) {
                        recovery.claimed_by_session_hash = None;
                        transaction.execute(
                            "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                            (
                                BROWSER_RECOVERY_CODES_NAMESPACE,
                                &session.recovery_code_hash,
                                serde_json::to_string(&recovery)?,
                            ),
                        )?;
                    }
                }
                return Ok(None);
            }
            if session.csrf_token_hash != csrf_token_hash {
                bail!("invalid browser recovery CSRF token")
            }
            if session.username != username || session.recovery_code_hash != recovery_code_hash {
                bail!("invalid browser recovery session")
            }

            let code_value = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (
                        BROWSER_RECOVERY_CODES_NAMESPACE,
                        &session.recovery_code_hash,
                    ),
                    |row| row.get::<_, String>(0),
                )
                .optional()?;
            let Some(code_value) = code_value else {
                bail!("invalid or expired browser recovery code")
            };
            let recovery: StoredBrowserRecoveryCode = serde_json::from_str(&code_value)
                .context("stored browser recovery code is invalid")?;
            if recovery.expires_at_unix <= now
                || recovery.user_id != session.user_id
                || recovery.claimed_by_session_hash.as_deref() != Some(&session_hash)
            {
                bail!("invalid or expired browser recovery code")
            }

            let user_value = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (USERS_NAMESPACE, &session.username),
                    |row| row.get::<_, String>(0),
                )
                .optional()?;
            let Some(user_value) = user_value else {
                bail!("invalid or expired browser recovery code")
            };
            let mut stored: StoredUser =
                serde_json::from_str(&user_value).context("stored user is invalid")?;
            if stored.user.id != session.user_id || !stored.user.enabled {
                bail!("invalid or expired browser recovery code")
            }
            stored.password_hash = password_hash.clone();
            transaction.execute(
                "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                (
                    USERS_NAMESPACE,
                    &session.username,
                    serde_json::to_string(&stored)?,
                ),
            )?;
            Self::revoke_user_credentials_in_transaction(transaction, session.user_id)?;
            Ok(Some(stored.user))
        })?;
        recovered.ok_or_else(|| anyhow::anyhow!("invalid or expired browser recovery session"))
    }

    /// Consume a root-issued browser recovery code, atomically change the password and revoke
    /// every session/API/elevation credential. A successful response cannot be replayed.
    pub fn recover_password_with_browser_code(
        &self,
        username: &str,
        code: &str,
        password: &str,
    ) -> Result<UserRecord> {
        let username = normalize_username(username)?;
        validate_password(password)?;
        let password_hash = hash_password(password)?;
        let code_key = token_hash(code)?;
        let now = now_unix()?;

        let recovered = self.state.transaction(|transaction| {
            let code_value = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (BROWSER_RECOVERY_CODES_NAMESPACE, &code_key),
                    |row| row.get::<_, String>(0),
                )
                .optional()?;
            let Some(code_value) = code_value else {
                bail!("invalid or expired browser recovery code")
            };
            let recovery: StoredBrowserRecoveryCode = serde_json::from_str(&code_value)
                .context("stored browser recovery code is invalid")?;
            if recovery.expires_at_unix <= now {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (BROWSER_RECOVERY_CODES_NAMESPACE, &code_key),
                )?;
                // Commit removal of expired credentials. Returning an error from the transaction
                // closure would roll this deletion back and leave stale recovery records behind.
                return Ok(None);
            }
            if recovery.claimed_by_session_hash.is_some() {
                bail!("browser recovery code is already bound to a recovery session")
            }

            let user_value = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (USERS_NAMESPACE, &username),
                    |row| row.get::<_, String>(0),
                )
                .optional()?;
            let Some(user_value) = user_value else {
                bail!("invalid or expired browser recovery code")
            };
            let mut stored: StoredUser =
                serde_json::from_str(&user_value).context("stored user is invalid")?;
            if stored.user.id != recovery.user_id {
                bail!("invalid or expired browser recovery code")
            }
            stored.password_hash = password_hash.clone();
            transaction.execute(
                "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                (USERS_NAMESPACE, &username, serde_json::to_string(&stored)?),
            )?;
            for namespace in [
                SESSIONS_NAMESPACE,
                API_TOKENS_NAMESPACE,
                HOST_ACCESS_TOKENS_NAMESPACE,
            ] {
                let mut statement =
                    transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1")?;
                let rows = statement.query_map([namespace], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?;
                let mut keys = Vec::new();
                for row in rows {
                    let (key, value) = row?;
                    let user_id = match namespace {
                        SESSIONS_NAMESPACE => {
                            serde_json::from_str::<StoredSession>(&value)?.user_id
                        }
                        API_TOKENS_NAMESPACE => {
                            serde_json::from_str::<StoredApiToken>(&value)?.user_id
                        }
                        HOST_ACCESS_TOKENS_NAMESPACE => {
                            serde_json::from_str::<StoredHostAccessToken>(&value)?.user_id
                        }
                        _ => unreachable!(),
                    };
                    if user_id == recovery.user_id {
                        keys.push(key);
                    }
                }
                drop(statement);
                for key in keys {
                    transaction.execute(
                        "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                        (namespace, key),
                    )?;
                }
            }
            recovery_credentials::revoke_browser_recovery_codes(transaction, recovery.user_id)?;
            recovery_credentials::revoke_browser_recovery_sessions(transaction, recovery.user_id)?;
            Ok(Some(stored.user))
        })?;
        recovered.ok_or_else(|| anyhow::anyhow!("invalid or expired browser recovery code"))
    }

    pub fn delete_user(&self, username: &str) -> Result<()> {
        let username = normalize_username(username)?;
        self.state.transaction(|transaction| {
            let value: String = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (USERS_NAMESPACE, &username),
                    |row| row.get(0),
                )
                .context("user does not exist")?;
            let stored: StoredUser =
                serde_json::from_str(&value).context("stored user is invalid")?;
            if stored.user.enabled && stored.user.roles.contains("administrator") {
                let mut statement = transaction
                    .prepare("SELECT key,value FROM kv WHERE namespace=?1 AND key<>?2")?;
                let candidates = statement
                    .query_map((USERS_NAMESPACE, &username), |row| row.get::<_, String>(1))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                drop(statement);
                let mut has_another_enabled_administrator = false;
                for value in candidates {
                    let candidate: StoredUser =
                        serde_json::from_str(&value).context("stored user is invalid")?;
                    if candidate.user.enabled && candidate.user.roles.contains("administrator") {
                        has_another_enabled_administrator = true;
                        break;
                    }
                }
                if !has_another_enabled_administrator {
                    bail!("cannot disable or delete the final enabled administrator")
                }
            }
            transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (USERS_NAMESPACE, &username),
            )?;
            Self::revoke_user_credentials_in_transaction(transaction, stored.user.id)
        })
    }

    pub fn authenticate_password(&self, username: &str, password: &str) -> Result<Session> {
        let stored = self.verify_password_record(username, password)?;
        self.issue_session_with_expected_password_hash(&stored.user, Some(&stored.password_hash))
    }

    /// Verify a local password without issuing another browser session. This supplies fresh user
    /// presence for the deliberately dangerous host-filesystem elevation flow.
    pub fn verify_password(&self, username: &str, password: &str) -> Result<UserRecord> {
        Ok(self.verify_password_record(username, password)?.user)
    }

    fn verify_password_record(&self, username: &str, password: &str) -> Result<StoredUser> {
        validate_password(password)?;
        let stored = self.load_user_by_username(username)?;
        if !stored.user.enabled {
            bail!("user is disabled")
        }
        let hash = PasswordHash::new(&stored.password_hash)
            .map_err(|error| anyhow::anyhow!("stored password hash is invalid: {error}"))?;
        Argon2::default()
            .verify_password(password.as_bytes(), &hash)
            .map_err(|_| anyhow::anyhow!("invalid username or password"))?;
        Ok(stored)
    }

    /// Issue the normal opaque browser session after an independently verified authentication
    /// ceremony such as WebAuthn. Disabled accounts remain unavailable to every credential type.
    pub fn authenticate_user_id(&self, user_id: Uuid) -> Result<Session> {
        let user = self.load_user_by_id(user_id)?;
        if !user.enabled {
            bail!("user is disabled")
        }
        self.issue_session(&user)
    }

    pub fn user_by_username(&self, username: &str) -> Result<UserRecord> {
        Ok(self.load_user_by_username(username)?.user)
    }

    /// Look up an account by its stable local ID for explicitly configured federated identity
    /// bindings. Callers must still check `enabled` before granting access.
    pub fn user_by_id(&self, user_id: Uuid) -> Result<UserRecord> {
        self.load_user_by_id(user_id)
    }

    /// Resolve a verified external identity to a stable local account and issue a normal HomeKhelper
    /// session. Automatic external provisioning never grants administrative roles or capabilities.
    /// External groups are refreshed on each sign-in while locally assigned groups remain intact.
    pub fn authenticate_external_identity(
        &self,
        issuer: &str,
        subject: &str,
        display_name: Option<&str>,
        groups: BTreeSet<String>,
    ) -> Result<Session> {
        validate_external_identity_component("issuer", issuer, 2048)?;
        validate_external_identity_component("subject", subject, 255)?;
        let external_groups = groups
            .into_iter()
            .map(|group| normalize_group(&group))
            .collect::<Result<BTreeSet<_>>>()?;
        if external_groups
            .iter()
            .any(|group| !group.starts_with("oidc:"))
        {
            bail!("external identity groups must use a namespaced OIDC group")
        }
        let identity_key = external_identity_key(issuer, subject);
        let user = match self
            .state
            .get(EXTERNAL_IDENTITIES_NAMESPACE, &identity_key)?
        {
            Some(value) => {
                let identity: StoredExternalIdentity =
                    serde_json::from_str(&value).context("stored external identity is invalid")?;
                let mut stored = self.load_user_by_id_stored(identity.user_id)?;
                if !stored.user.enabled {
                    bail!("user is disabled")
                }
                refresh_external_user(&mut stored.user, display_name, external_groups)?;
                self.state.put(
                    USERS_NAMESPACE,
                    &stored.user.username,
                    &serde_json::to_string(&stored)?,
                )?;
                stored.user
            }
            None => self.provision_external_user(&identity_key, display_name, external_groups)?,
        };
        if !user.enabled {
            bail!("user is disabled")
        }
        self.issue_session(&user)
    }

    pub fn authenticate_session(&self, token: &str) -> Result<Subject> {
        let session = self.load_session(token)?;
        let user = self.load_user_by_id(session.user_id)?;
        if !user.enabled {
            bail!("user is disabled")
        }
        Ok(user.subject())
    }

    /// Issue an opaque bearer credential for a non-browser client. It intentionally has a
    /// distinct store from browser sessions, so presenting a browser cookie as a Bearer token is
    /// never accepted. Account validation, capacity enforcement, and insertion share one SQLite
    /// transaction with password/role/disable revocation, so a token cannot be inserted after a
    /// concurrent account change has already revoked credentials.
    pub fn issue_api_token(&self, user_id: Uuid) -> Result<ApiToken> {
        let token = random_token()?;
        let now = now_unix()?;
        let expires_at_unix = now + SESSION_LIFETIME.as_secs();
        let key = token_hash(&token)?;
        let encoded = serde_json::to_string(&StoredApiToken {
            user_id,
            expires_at_unix,
        })?;
        let user = self.state.transaction(|transaction| {
            let user = Self::load_user_by_id_in_transaction(transaction, user_id)?;
            if !user.user.enabled {
                bail!("user is disabled")
            }

            let existing = {
                let mut statement =
                    transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1")?;
                let rows = statement.query_map([API_TOKENS_NAMESPACE], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            let mut active = Vec::new();
            for (existing_key, value) in existing {
                let existing: StoredApiToken =
                    serde_json::from_str(&value).context("stored API token is invalid")?;
                if existing.expires_at_unix <= now {
                    transaction.execute(
                        "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                        (API_TOKENS_NAMESPACE, existing_key),
                    )?;
                } else {
                    active.push((existing.expires_at_unix, existing_key));
                }
            }
            active.sort_unstable_by_key(|(expiry, _)| *expiry);
            while active.len() >= MAX_ACTIVE_API_TOKENS {
                let (_, oldest_key) = active.remove(0);
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (API_TOKENS_NAMESPACE, oldest_key),
                )?;
            }
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                (API_TOKENS_NAMESPACE, key, encoded),
            )?;
            Ok(user.user)
        })?;
        Ok(ApiToken {
            token,
            subject: user.subject(),
            expires_at_unix,
        })
    }

    pub fn authenticate_api_token(&self, token: &str) -> Result<Subject> {
        let token = self.load_api_token(token)?;
        let user = self.load_user_by_id(token.user_id)?;
        if !user.enabled {
            bail!("user is disabled")
        }
        Ok(user.subject())
    }

    pub fn revoke_api_token(&self, token: &str) -> Result<()> {
        let key = token_hash(token)?;
        if self.state.get(API_TOKENS_NAMESPACE, &key)?.is_none() {
            bail!("invalid or expired API token")
        }
        self.state.delete(API_TOKENS_NAMESPACE, &key)
    }

    /// Mint an elevation credential only for an active administrator's browser session. The
    /// caller must authenticate the session with CSRF and verify the local password before
    /// calling this; role enforcement is repeated here so callers cannot accidentally bypass it.
    pub fn issue_host_access_token(
        &self,
        user_id: Uuid,
        browser_session_token: &str,
    ) -> Result<HostAccessToken> {
        self.issue_host_access_token_with_lifetime(
            user_id,
            browser_session_token,
            HOST_ACCESS_TOKEN_LIFETIME.as_secs(),
        )
    }

    pub fn issue_host_access_token_with_lifetime(
        &self,
        user_id: Uuid,
        browser_session_token: &str,
        lifetime_seconds: u64,
    ) -> Result<HostAccessToken> {
        let _ = HostAccessPolicy::new(lifetime_seconds, SecondFactorRequirement::WhenAvailable)?;
        let token = random_token()?;
        let now = now_unix()?;
        let expires_at_unix = now
            .checked_add(lifetime_seconds)
            .context("host access token expiry overflow")?;
        let session_key = token_hash(browser_session_token)?;
        let stored = StoredHostAccessToken {
            user_id,
            session_token_hash: session_key.clone(),
            expires_at_unix,
        };
        let key = token_hash(&token)?;
        let value = serde_json::to_string(&stored)?;
        // Keep pruning, capacity enforcement, and insertion in one SQLite transaction. Separate
        // list/delete/put calls allowed concurrent step-up requests to exceed the bounded token
        // table, even though every individual request checked the same cap.
        let inserted = self.state.transaction(|transaction| {
            // Session validation, current account-role validation, pruning and token insertion
            // must be one state transition. Checking the session before this transaction allowed
            // logout/demotion to revoke credentials, then a racing step-up request to insert an
            // orphan elevation after the revocation had completed.
            let session_value = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (SESSIONS_NAMESPACE, &session_key),
                    |row| row.get::<_, String>(0),
                )
                .optional()?
                .context("invalid or expired session")?;
            let session: StoredSession =
                serde_json::from_str(&session_value).context("stored session is invalid")?;
            if session.expires_at_unix <= now {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (SESSIONS_NAMESPACE, &session_key),
                )?;
                return Ok(false);
            }
            if session.user_id != user_id {
                bail!("browser session does not belong to the requested user")
            }
            let current_user = Self::load_user_by_id_in_transaction(transaction, user_id)?;
            if !current_user.user.enabled {
                bail!("user is disabled")
            }
            if !current_user.user.roles.contains("administrator") {
                bail!("host filesystem elevation requires administrator role")
            }

            let existing = {
                let mut statement =
                    transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1")?;
                let rows = statement.query_map([HOST_ACCESS_TOKENS_NAMESPACE], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            let mut active = Vec::new();
            for (existing_key, encoded) in existing {
                // A malformed row cannot authenticate as an elevation token. Remove it during
                // the bounded-table sweep so one damaged record cannot permanently prevent an
                // administrator from completing a fresh, verified step-up.
                let elevation: StoredHostAccessToken = match serde_json::from_str(&encoded) {
                    Ok(elevation) => elevation,
                    Err(_) => {
                        transaction.execute(
                            "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                            (HOST_ACCESS_TOKENS_NAMESPACE, existing_key),
                        )?;
                        continue;
                    }
                };
                if elevation.expires_at_unix <= now {
                    transaction.execute(
                        "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                        (HOST_ACCESS_TOKENS_NAMESPACE, existing_key),
                    )?;
                } else {
                    active.push((elevation.expires_at_unix, existing_key));
                }
            }
            active.sort_unstable_by_key(|(expires_at, _)| *expires_at);
            while active.len() >= MAX_ACTIVE_HOST_ACCESS_TOKENS {
                let (_, oldest_key) = active.remove(0);
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (HOST_ACCESS_TOKENS_NAMESPACE, oldest_key),
                )?;
            }
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                (HOST_ACCESS_TOKENS_NAMESPACE, key, value),
            )?;
            Ok(true)
        })?;
        if !inserted {
            bail!("invalid or expired session")
        }
        Ok(HostAccessToken {
            token,
            expires_at_unix,
        })
    }

    /// Elevation values are not bearer credentials: they work only with the exact active
    /// administrator browser session which minted them and are rejected when expired, logged
    /// out, demoted, or copied elsewhere.
    pub fn authenticate_host_access_token(
        &self,
        browser_session_token: &str,
        token: &str,
    ) -> Result<Subject> {
        let session_key = token_hash(browser_session_token)?;
        let elevation_key = token_hash(token)?;
        let now = now_unix()?;
        let subject = self.state.transaction(|transaction| {
            Self::authenticate_host_access_token_in_transaction(
                transaction,
                &session_key,
                &elevation_key,
                now,
            )
        })?;
        subject.context("invalid or expired host filesystem elevation token")
    }

    fn authenticate_host_access_token_in_transaction(
        transaction: &Transaction<'_>,
        session_key: &str,
        elevation_key: &str,
        now: u64,
    ) -> Result<Option<Subject>> {
        let session_value = transaction
            .query_row(
                "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                (SESSIONS_NAMESPACE, session_key),
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        let Some(session_value) = session_value else {
            return Ok(None);
        };
        let session: StoredSession =
            serde_json::from_str(&session_value).context("stored session is invalid")?;
        if session.expires_at_unix <= now {
            transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (SESSIONS_NAMESPACE, session_key),
            )?;
            return Ok(None);
        }

        let user = Self::load_user_by_id_in_transaction(transaction, session.user_id)?;
        if !user.user.enabled || !user.user.roles.contains("administrator") {
            return Ok(None);
        }

        let elevation_value = transaction
            .query_row(
                "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                (HOST_ACCESS_TOKENS_NAMESPACE, elevation_key),
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        let Some(elevation_value) = elevation_value else {
            return Ok(None);
        };
        let elevation: StoredHostAccessToken = serde_json::from_str(&elevation_value)
            .context("stored host filesystem elevation token is invalid")?;
        if elevation.expires_at_unix <= now {
            transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (HOST_ACCESS_TOKENS_NAMESPACE, elevation_key),
            )?;
            return Ok(None);
        }
        if elevation.user_id != session.user_id || elevation.session_token_hash != session_key {
            return Ok(None);
        }

        Ok(Some(user.user.subject()))
    }

    /// Immediately revoke a host-filesystem elevation minted by this exact administrator
    /// browser session. This backs the UI's explicit "Lock now" action without ending the
    /// broader authenticated session.
    pub fn revoke_host_access_token(&self, browser_session_token: &str, token: &str) -> Result<()> {
        let subject = self.authenticate_session(browser_session_token)?;
        if !subject.roles.contains("administrator") {
            bail!("host filesystem elevation requires administrator role")
        }
        let key = token_hash(token)?;
        let session_hash = token_hash(browser_session_token)?;
        self.state.transaction(|transaction| {
            let value = transaction
                .query_row(
                    "SELECT value FROM kv WHERE namespace=?1 AND key=?2",
                    (HOST_ACCESS_TOKENS_NAMESPACE, &key),
                    |row| row.get::<_, String>(0),
                )
                .optional()?;
            let Some(value) = value else {
                bail!("invalid or expired host filesystem elevation token")
            };
            let stored: StoredHostAccessToken = serde_json::from_str(&value)
                .context("stored host filesystem elevation token is invalid")?;
            if stored.user_id != subject.id || stored.session_token_hash != session_hash {
                bail!("invalid or expired host filesystem elevation token")
            }
            let deleted = transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (HOST_ACCESS_TOKENS_NAMESPACE, &key),
            )?;
            if deleted != 1 {
                bail!("invalid or expired host filesystem elevation token")
            }
            Ok(())
        })
    }

    pub fn authenticate_browser_session(&self, token: &str, csrf_token: &str) -> Result<Subject> {
        let session = self.browser_session(token)?;
        if csrf_token != session.csrf_token {
            bail!("invalid CSRF token")
        }
        Ok(session.subject)
    }

    pub fn browser_session(&self, token: &str) -> Result<BrowserSession> {
        let session = self.load_session(token)?;
        let user = self.load_user_by_id(session.user_id)?;
        if !user.enabled {
            bail!("user is disabled")
        }
        Ok(BrowserSession {
            csrf_token: session.csrf_token,
            subject: user.subject(),
            expires_at_unix: session.expires_at_unix,
        })
    }

    pub fn revoke_sessions_for_user(&self, user_id: Uuid) -> Result<()> {
        self.state.transaction(|transaction| {
            Self::revoke_user_credentials_in_transaction(transaction, user_id)
        })
    }

    /// Persist the server elevation policy and revoke outstanding elevated host-filesystem
    /// credentials as one state transition. Tokens retain the TTL and second-factor decision
    /// made when minted, so they must not survive a policy change.
    pub fn store_host_access_policy(
        &self,
        serialized_policy: &str,
        revoke_existing_elevations: bool,
    ) -> Result<()> {
        self.state.transaction(|transaction| {
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                (
                    Self::HOST_ACCESS_POLICY_NAMESPACE,
                    Self::HOST_ACCESS_POLICY_KEY,
                    serialized_policy,
                ),
            )?;
            if revoke_existing_elevations {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1",
                    [HOST_ACCESS_TOKENS_NAMESPACE],
                )?;
            }
            Ok(())
        })
    }

    fn revoke_user_credentials_in_transaction(
        transaction: &Transaction<'_>,
        user_id: Uuid,
    ) -> Result<()> {
        for namespace in [
            SESSIONS_NAMESPACE,
            API_TOKENS_NAMESPACE,
            HOST_ACCESS_TOKENS_NAMESPACE,
        ] {
            let mut statement =
                transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1")?;
            let rows = statement.query_map([namespace], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            let mut keys = Vec::new();
            for row in rows {
                let (key, value) = row?;
                let credential_user_id = match namespace {
                    SESSIONS_NAMESPACE => serde_json::from_str::<StoredSession>(&value)?.user_id,
                    API_TOKENS_NAMESPACE => serde_json::from_str::<StoredApiToken>(&value)?.user_id,
                    HOST_ACCESS_TOKENS_NAMESPACE => {
                        serde_json::from_str::<StoredHostAccessToken>(&value)?.user_id
                    }
                    _ => unreachable!(),
                };
                if credential_user_id == user_id {
                    keys.push(key);
                }
            }
            drop(statement);
            for key in keys {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (namespace, key),
                )?;
            }
        }
        recovery_credentials::revoke_browser_recovery_codes(transaction, user_id)?;
        recovery_credentials::revoke_browser_recovery_sessions(transaction, user_id)?;
        Ok(())
    }

    pub fn revoke_session(&self, token: &str) -> Result<()> {
        let key = token_hash(token)?;
        self.state.transaction(|transaction| {
            let session_exists: bool = transaction.query_row(
                "SELECT EXISTS(SELECT 1 FROM kv WHERE namespace=?1 AND key=?2)",
                (SESSIONS_NAMESPACE, &key),
                |row| row.get(0),
            )?;
            if !session_exists {
                bail!("invalid or expired session")
            }

            // Logging out must still succeed if an unrelated elevation row was corrupted. A
            // malformed row cannot be authenticated and has no trustworthy session binding, so
            // discard it while removing every valid token bound to this session atomically.
            let elevations = {
                let mut statement =
                    transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1")?;
                let rows = statement.query_map([HOST_ACCESS_TOKENS_NAMESPACE], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            let elevation_keys = elevations
                .into_iter()
                .filter_map(|(elevation_key, value)| {
                    match serde_json::from_str::<StoredHostAccessToken>(&value) {
                        Ok(elevation) if elevation.session_token_hash != key => None,
                        // A malformed elevation is unusable; deleting it also prevents corrupted
                        // rows from blocking future step-up issuance at the table capacity limit.
                        Ok(_) | Err(_) => Some(elevation_key),
                    }
                })
                .collect::<Vec<_>>();
            for elevation_key in elevation_keys {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (HOST_ACCESS_TOKENS_NAMESPACE, elevation_key),
                )?;
            }
            transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (SESSIONS_NAMESPACE, key),
            )?;
            Ok(())
        })
    }

    fn issue_session(&self, user: &UserRecord) -> Result<Session> {
        self.issue_session_with_expected_password_hash(user, None)
    }

    fn issue_session_with_expected_password_hash(
        &self,
        user: &UserRecord,
        expected_password_hash: Option<&str>,
    ) -> Result<Session> {
        let token = random_token()?;
        let mut bytes = [0u8; 32];
        random_fill(&mut bytes)
            .map_err(|error| anyhow::anyhow!("could not generate CSRF token: {error}"))?;
        let csrf_token = hex(&bytes);
        let now = now_unix()?;
        let expires_at_unix = now
            .checked_add(SESSION_LIFETIME.as_secs())
            .context("session expiry overflow")?;
        let encoded = serde_json::to_string(&StoredSession {
            user_id: user.id,
            expires_at_unix,
            csrf_token: csrf_token.clone(),
        })?;
        let key = token_hash(&token)?;
        let current_user = self.state.transaction(|transaction| {
            let current = Self::load_user_by_id_in_transaction(transaction, user.id)?;
            if !current.user.enabled {
                bail!("user is disabled")
            }
            if expected_password_hash.is_some_and(|hash| current.password_hash != hash) {
                bail!("password changed during sign-in; authenticate again")
            }
            Self::prune_sessions_in_transaction(transaction, now)?;
            transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                (SESSIONS_NAMESPACE, key, encoded),
            )?;
            Ok(current.user)
        })?;
        Ok(Session {
            token,
            csrf_token,
            subject: current_user.subject(),
            expires_at_unix,
        })
    }

    /// Remove expired sessions and evict the oldest active sessions in the same transaction as
    /// insertion, so concurrent logins cannot exceed the global session bound.
    fn prune_sessions_in_transaction(transaction: &Transaction<'_>, now: u64) -> Result<()> {
        let mut active = Vec::new();
        let sessions = {
            let mut statement =
                transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1")?;
            statement
                .query_map([SESSIONS_NAMESPACE], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        for (key, value) in sessions {
            let session: StoredSession =
                serde_json::from_str(&value).context("stored session is invalid")?;
            if session.expires_at_unix <= now {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (SESSIONS_NAMESPACE, key),
                )?;
            } else {
                active.push((session.expires_at_unix, key));
            }
        }
        let evictions = active.len().saturating_sub(MAX_ACTIVE_SESSIONS - 1);
        if evictions > 0 {
            active.sort_unstable();
            for (_, key) in active.into_iter().take(evictions) {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (SESSIONS_NAMESPACE, key),
                )?;
            }
        }
        Ok(())
    }

    fn load_session(&self, token: &str) -> Result<StoredSession> {
        let token_hash = token_hash(token)?;
        let Some(encoded) = self.state.get(SESSIONS_NAMESPACE, &token_hash)? else {
            bail!("invalid or expired session")
        };
        let session: StoredSession =
            serde_json::from_str(&encoded).context("stored session is invalid")?;
        if session.expires_at_unix <= now_unix()? {
            self.state.delete(SESSIONS_NAMESPACE, &token_hash)?;
            bail!("invalid or expired session")
        }
        Ok(session)
    }

    fn load_api_token(&self, token: &str) -> Result<StoredApiToken> {
        let token_hash = token_hash(token)?;
        let Some(encoded) = self.state.get(API_TOKENS_NAMESPACE, &token_hash)? else {
            bail!("invalid or expired API token")
        };
        let token: StoredApiToken =
            serde_json::from_str(&encoded).context("stored API token is invalid")?;
        if token.expires_at_unix <= now_unix()? {
            self.state.delete(API_TOKENS_NAMESPACE, &token_hash)?;
            bail!("invalid or expired API token")
        }
        Ok(token)
    }

    fn load_user_by_username(&self, username: &str) -> Result<StoredUser> {
        let username = normalize_username(username)?;
        let value = self
            .state
            .get(USERS_NAMESPACE, &username)?
            .context("invalid username or password")?;
        serde_json::from_str(&value).context("stored user is invalid")
    }

    fn load_user_by_id(&self, id: Uuid) -> Result<UserRecord> {
        Ok(self.load_user_by_id_stored(id)?.user)
    }

    fn load_user_by_id_stored(&self, id: Uuid) -> Result<StoredUser> {
        for (_, value) in self.state.list(USERS_NAMESPACE)? {
            let stored: StoredUser =
                serde_json::from_str(&value).context("stored user is invalid")?;
            if stored.user.id == id {
                return Ok(stored);
            }
        }
        bail!("session user no longer exists")
    }

    fn load_user_by_id_in_transaction(
        transaction: &Transaction<'_>,
        id: Uuid,
    ) -> Result<StoredUser> {
        let mut statement = transaction.prepare("SELECT value FROM kv WHERE namespace=?1")?;
        let rows = statement.query_map([USERS_NAMESPACE], |row| row.get::<_, String>(0))?;
        for value in rows {
            let stored: StoredUser =
                serde_json::from_str(&value?).context("stored user is invalid")?;
            if stored.user.id == id {
                return Ok(stored);
            }
        }
        bail!("session user no longer exists")
    }

    fn provision_external_user(
        &self,
        identity_key: &str,
        display_name: Option<&str>,
        groups: BTreeSet<String>,
    ) -> Result<UserRecord> {
        let username = format!("oidc-{}", &identity_key[..24]);
        let mut password_material = [0_u8; 32];
        random_fill(&mut password_material)
            .map_err(|error| anyhow::anyhow!("generate external account credential: {error}"))?;
        let user = UserRecord {
            id: Uuid::new_v4(),
            username: username.clone(),
            display_name: normalized_external_display_name(display_name)?,
            enabled: true,
            groups,
            roles: BTreeSet::new(),
            capabilities: CapabilitySet::default(),
        };
        let stored = StoredUser {
            user: user.clone(),
            // No caller receives this random material. Its only purpose is to retain the same
            // storage shape as local accounts while preventing password login for auto-provisioned
            // external users until an administrator explicitly sets a local password.
            password_hash: hash_password(&hex(&password_material))?,
        };
        let encoded = serde_json::to_string(&stored)?;
        if !self
            .state
            .insert_if_absent(USERS_NAMESPACE, &username, &encoded)?
        {
            bail!("external identity username is already in use")
        }
        let inserted = self.state.insert_if_absent(
            EXTERNAL_IDENTITIES_NAMESPACE,
            identity_key,
            &serde_json::to_string(&StoredExternalIdentity { user_id: user.id })?,
        )?;
        if inserted {
            return Ok(user);
        }
        let mapping = self
            .state
            .get(EXTERNAL_IDENTITIES_NAMESPACE, identity_key)?
            .context("external identity mapping disappeared")?;
        let mapping: StoredExternalIdentity = serde_json::from_str(&mapping)?;
        let mut existing = self.load_user_by_id_stored(mapping.user_id)?;
        refresh_external_user(&mut existing.user, display_name, stored.user.groups)?;
        self.state.put(
            USERS_NAMESPACE,
            &existing.user.username,
            &serde_json::to_string(&existing)?,
        )?;
        Ok(existing.user)
    }
}

fn validate_external_identity_component(label: &str, value: &str, maximum: usize) -> Result<()> {
    if value.is_empty()
        || value.len() > maximum
        || value.bytes().any(|byte| byte.is_ascii_control())
    {
        bail!("external identity {label} is invalid")
    }
    Ok(())
}

fn external_identity_key(issuer: &str, subject: &str) -> String {
    let mut identity = Vec::with_capacity(issuer.len() + subject.len() + 1);
    identity.extend_from_slice(issuer.as_bytes());
    identity.push(0);
    identity.extend_from_slice(subject.as_bytes());
    format!("{:x}", Sha256::digest(identity))
}

fn normalized_external_display_name(display_name: Option<&str>) -> Result<String> {
    let display_name = display_name.unwrap_or("OIDC user").trim();
    if display_name.is_empty()
        || display_name.len() > 128
        || display_name.contains(char::is_control)
    {
        bail!("external identity display name is invalid")
    }
    Ok(display_name.into())
}

fn refresh_external_user(
    user: &mut UserRecord,
    display_name: Option<&str>,
    external_groups: BTreeSet<String>,
) -> Result<()> {
    if user.roles.contains("administrator") {
        bail!("external identity maps to an administrator account")
    }
    user.groups.retain(|group| !group.starts_with("oidc:"));
    user.groups.extend(external_groups);
    user.display_name = normalized_external_display_name(display_name)?;
    Ok(())
}

fn normalize_username(username: &str) -> Result<String> {
    let username = username.trim().to_ascii_lowercase();
    if !(3..=64).contains(&username.len())
        || !username.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
    {
        bail!(
            "username must be 3-64 lowercase ASCII characters using letters, digits, '.', '_' or '-'"
        )
    }
    Ok(username)
}

fn normalize_group(group: &str) -> Result<String> {
    let group = group.trim().to_ascii_lowercase();
    if !(3..=96).contains(&group.len())
        || !group.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'.' | b'_' | b'-' | b':')
        })
    {
        bail!(
            "group must be 3-96 lowercase ASCII characters using letters, digits, '.', '_', '-' or ':'"
        )
    }
    Ok(group)
}

fn normalize_display_name(display_name: &str) -> Result<String> {
    let display_name = display_name.trim();
    if display_name.is_empty()
        || display_name.chars().count() > 128
        || display_name.chars().any(char::is_control)
    {
        bail!("display name must contain between 1 and 128 printable characters")
    }
    Ok(display_name.into())
}

fn validate_password(password: &str) -> Result<()> {
    let length = password.chars().count();
    if !(MIN_PASSWORD_CHARS..=MAX_PASSWORD_CHARS).contains(&length) {
        bail!(
            "password must contain between {MIN_PASSWORD_CHARS} and {MAX_PASSWORD_CHARS} characters"
        )
    }
    Ok(())
}

fn hash_password(password: &str) -> Result<String> {
    let mut salt_bytes = [0u8; 16];
    random_fill(&mut salt_bytes)
        .map_err(|error| anyhow::anyhow!("could not generate password salt: {error}"))?;
    let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|error| anyhow::anyhow!("could not encode password salt: {error}"))?;
    Ok(Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|error| anyhow::anyhow!("could not hash password: {error}"))?
        .to_string())
}

fn token_hash(token: &str) -> Result<String> {
    if token.len() != 64 || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("invalid session token")
    }
    Ok(format!("{:x}", Sha256::digest(token.as_bytes())))
}

fn random_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    random_fill(&mut bytes)
        .map_err(|error| anyhow::anyhow!("could not generate opaque token: {error}"))?;
    Ok(hex(&bytes))
}

fn now_unix() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    fn service() -> AuthService {
        AuthService::new(StateStore::open(":memory:").unwrap())
    }

    #[test]
    fn password_and_session_round_trip() {
        let auth = service();
        let user = auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = auth
            .authenticate_password("ADMIN", "correct horse battery staple")
            .unwrap();
        assert_eq!(session.subject.id, user.id);
        assert_eq!(
            auth.authenticate_session(&session.token).unwrap().id,
            user.id
        );
        assert!(
            auth.authenticate_password("admin", "not the password")
                .is_err()
        );
    }

    #[test]
    fn bootstrap_is_single_use_and_session_tokens_are_not_stored_plaintext() {
        let auth = service();
        auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        assert!(
            auth.bootstrap_administrator("other", "Other", "correct horse battery staple")
                .is_err()
        );
        let session = auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        assert!(
            !auth
                .state
                .list(SESSIONS_NAMESPACE)
                .unwrap()
                .iter()
                .any(|(_, value)| value.contains(&session.token))
        );
    }

    #[test]
    fn concurrent_bootstrap_requests_create_only_one_initial_administrator() {
        let state = StateStore::open(":memory:").unwrap();
        let auth = AuthService::new(state);
        let barrier = Arc::new(Barrier::new(3));
        let workers = ["first-admin", "second-admin"].map(|username| {
            let auth = auth.clone();
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                auth.bootstrap_administrator(
                    username,
                    "Initial Administrator",
                    "a sufficiently long bootstrap password",
                )
            })
        });

        barrier.wait();
        let results = workers.map(|worker| worker.join().unwrap());
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(auth.list_users().unwrap().len(), 1);
    }

    #[test]
    fn api_tokens_are_hashed_separate_from_browser_sessions_and_revocable() {
        let auth = service();
        let user = auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let browser = auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let token = auth.issue_api_token(user.id).unwrap();

        assert_eq!(
            auth.authenticate_api_token(&token.token).unwrap().id,
            user.id
        );
        assert!(auth.authenticate_api_token(&browser.token).is_err());
        assert!(auth.authenticate_session(&token.token).is_err());
        assert!(
            !auth
                .state
                .list(API_TOKENS_NAMESPACE)
                .unwrap()
                .iter()
                .any(|(_, value)| value.contains(&token.token))
        );

        auth.revoke_api_token(&token.token).unwrap();
        assert!(auth.authenticate_api_token(&token.token).is_err());
    }

    #[test]
    fn password_changes_revoke_api_tokens_as_well_as_browser_sessions() {
        let auth = service();
        let user = auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let token = auth.issue_api_token(user.id).unwrap();
        auth.update_user(
            "admin",
            UserUpdate {
                display_name: None,
                enabled: None,
                password: Some("new correct horse battery staple".into()),
                administrator: None,
            },
        )
        .unwrap();
        assert!(auth.authenticate_api_token(&token.token).is_err());
    }

    #[test]
    fn administrator_role_changes_revoke_existing_sessions_and_api_tokens() {
        let auth = service();
        auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let user = auth
            .create_user(
                "casey",
                "Casey",
                "another correct horse battery staple",
                false,
            )
            .unwrap();
        let session = auth
            .authenticate_password("casey", "another correct horse battery staple")
            .unwrap();
        let api_token = auth.issue_api_token(user.id).unwrap();

        let promoted = auth
            .update_user(
                "casey",
                UserUpdate {
                    administrator: Some(true),
                    ..UserUpdate::default()
                },
            )
            .unwrap();
        assert!(promoted.roles.contains("administrator"));
        assert!(auth.authenticate_session(&session.token).is_err());
        assert!(auth.authenticate_api_token(&api_token.token).is_err());

        let promoted_session = auth
            .authenticate_password("casey", "another correct horse battery staple")
            .unwrap();
        let host_access = auth
            .issue_host_access_token(user.id, &promoted_session.token)
            .unwrap();
        let demoted = auth
            .update_user(
                "casey",
                UserUpdate {
                    administrator: Some(false),
                    ..UserUpdate::default()
                },
            )
            .unwrap();
        assert!(!demoted.roles.contains("administrator"));
        assert!(auth.authenticate_session(&promoted_session.token).is_err());
        assert!(
            auth.authenticate_host_access_token(&promoted_session.token, &host_access.token)
                .is_err()
        );
    }

    #[test]
    fn failed_credential_revocation_rolls_back_administrator_role_change() {
        let auth = service();
        let admin = auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        auth.state
            .put(SESSIONS_NAMESPACE, "malformed-session-fixture", "not-json")
            .unwrap();

        assert!(
            auth.update_user(
                "admin",
                UserUpdate {
                    administrator: Some(false),
                    ..UserUpdate::default()
                },
            )
            .is_err()
        );
        assert!(
            auth.load_user_by_username("admin")
                .unwrap()
                .user
                .roles
                .contains("administrator")
        );
        assert_eq!(
            auth.authenticate_session(&session.token).unwrap().id,
            admin.id
        );
    }

    #[test]
    fn browser_recovery_code_is_root_issued_single_use_and_revokes_all_credentials() {
        let auth = service();
        let user = auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let api_token = auth.issue_api_token(user.id).unwrap();
        let host_token = auth
            .issue_host_access_token(user.id, &session.token)
            .unwrap();
        let (code, expires_at_unix) = auth.issue_browser_recovery_code("ADMIN").unwrap();

        assert_eq!(code.len(), 64);
        assert!(expires_at_unix > now_unix().unwrap());
        assert!(
            auth.state
                .list(BROWSER_RECOVERY_CODES_NAMESPACE)
                .unwrap()
                .iter()
                .all(|(key, value)| key != &code && !value.contains(&code))
        );
        assert!(
            auth.recover_password_with_browser_code(
                "different-user",
                &code,
                "a new recovery password"
            )
            .is_err()
        );

        let recovered = auth
            .recover_password_with_browser_code("admin", &code, "a new recovery password")
            .unwrap();
        assert_eq!(recovered.id, user.id);
        assert!(auth.authenticate_session(&session.token).is_err());
        assert!(auth.authenticate_api_token(&api_token.token).is_err());
        assert!(
            auth.authenticate_host_access_token(&session.token, &host_token.token)
                .is_err()
        );
        assert!(
            auth.authenticate_password("admin", "correct horse battery staple")
                .is_err()
        );
        assert!(
            auth.authenticate_password("admin", "a new recovery password")
                .is_ok()
        );
        assert!(
            auth.recover_password_with_browser_code("admin", &code, "another recovery password")
                .is_err()
        );
    }

    #[test]
    fn disabled_user_cannot_be_issued_an_unusable_browser_recovery_code() {
        let auth = service();
        auth.create_user(
            "disabled",
            "Disabled",
            "correct horse battery staple",
            false,
        )
        .unwrap();
        auth.update_user(
            "disabled",
            UserUpdate {
                enabled: Some(false),
                ..UserUpdate::default()
            },
        )
        .unwrap();

        assert!(auth.issue_browser_recovery_code("disabled").is_err());
        assert!(
            auth.state
                .list(BROWSER_RECOVERY_CODES_NAMESPACE)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn browser_recovery_session_binds_code_cookie_and_csrf_then_consumes_atomically() {
        let auth = service();
        let user = auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let old_session = auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let api_token = auth.issue_api_token(user.id).unwrap();
        let elevation = auth
            .issue_host_access_token(user.id, &old_session.token)
            .unwrap();
        let (code, _) = auth.issue_browser_recovery_code("admin").unwrap();
        let recovery = auth.begin_browser_recovery("admin", &code).unwrap();

        assert!(auth.begin_browser_recovery("admin", &code).is_err());
        let stored_session = auth
            .state
            .get(
                BROWSER_RECOVERY_SESSIONS_NAMESPACE,
                &token_hash(&recovery.token).unwrap(),
            )
            .unwrap()
            .unwrap();
        assert!(!stored_session.contains(&recovery.token));
        assert!(!stored_session.contains(&recovery.csrf_token));
        assert!(!stored_session.contains(&code));

        assert!(
            auth.recover_password_with_browser_session(
                "admin",
                &code,
                &recovery.token,
                "wrong-csrf-token",
                "a new browser recovery password",
            )
            .is_err()
        );
        assert!(auth.authenticate_session(&old_session.token).is_ok());

        let recovered = auth
            .recover_password_with_browser_session(
                "admin",
                &code,
                &recovery.token,
                &recovery.csrf_token,
                "a new browser recovery password",
            )
            .unwrap();
        assert_eq!(recovered.id, user.id);
        assert!(auth.authenticate_session(&old_session.token).is_err());
        assert!(auth.authenticate_api_token(&api_token.token).is_err());
        assert!(
            auth.authenticate_host_access_token(&old_session.token, &elevation.token)
                .is_err()
        );
        assert!(
            auth.state
                .list(BROWSER_RECOVERY_CODES_NAMESPACE)
                .unwrap()
                .is_empty()
        );
        assert!(
            auth.state
                .list(BROWSER_RECOVERY_SESSIONS_NAMESPACE)
                .unwrap()
                .is_empty()
        );
        assert!(
            auth.recover_password_with_browser_session(
                "admin",
                &code,
                &recovery.token,
                &recovery.csrf_token,
                "another browser recovery password",
            )
            .is_err()
        );
    }

    #[test]
    fn password_change_revokes_outstanding_browser_recovery_codes_atomically() {
        let auth = service();
        auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let (recovery_code, _) = auth.issue_browser_recovery_code("admin").unwrap();

        auth.update_user(
            "admin",
            UserUpdate {
                password: Some("replacement password for admin".into()),
                ..UserUpdate::default()
            },
        )
        .unwrap();

        assert!(
            auth.state
                .list(BROWSER_RECOVERY_CODES_NAMESPACE)
                .unwrap()
                .is_empty()
        );
        assert!(
            auth.recover_password_with_browser_code(
                "admin",
                &recovery_code,
                "attacker-selected recovery password",
            )
            .is_err()
        );
        assert!(
            auth.authenticate_password("admin", "replacement password for admin")
                .is_ok()
        );
    }

    #[test]
    fn reissuing_browser_recovery_code_invalidates_the_previous_code() {
        let auth = service();
        auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let (old_code, _) = auth.issue_browser_recovery_code("admin").unwrap();
        let (new_code, _) = auth.issue_browser_recovery_code("admin").unwrap();
        assert_ne!(old_code, new_code);
        assert!(
            auth.recover_password_with_browser_code(
                "admin",
                &old_code,
                "new correct horse battery"
            )
            .is_err()
        );
        auth.recover_password_with_browser_code("admin", &new_code, "new correct horse battery")
            .unwrap();
    }

    #[test]
    fn expired_browser_recovery_code_is_rejected_and_removed() {
        let auth = service();
        auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let (code, _) = auth.issue_browser_recovery_code("admin").unwrap();
        let code_hash = token_hash(&code).unwrap();
        let value = serde_json::to_string(&StoredBrowserRecoveryCode {
            user_id: auth.load_user_by_username("admin").unwrap().user.id,
            expires_at_unix: 0,
            claimed_by_session_hash: None,
        })
        .unwrap();
        auth.state
            .put(BROWSER_RECOVERY_CODES_NAMESPACE, &code_hash, &value)
            .unwrap();

        assert!(
            auth.recover_password_with_browser_code("admin", &code, "a new recovery password")
                .is_err()
        );
        assert!(
            auth.state
                .get(BROWSER_RECOVERY_CODES_NAMESPACE, &code_hash)
                .unwrap()
                .is_none(),
            "expired recovery credentials should be deleted, not retained by a rolled-back transaction"
        );
        assert!(
            auth.authenticate_password("admin", "correct horse battery staple")
                .is_ok()
        );
        assert!(
            auth.authenticate_password("admin", "a new recovery password")
                .is_err()
        );
    }

    #[test]
    fn issuing_a_session_purges_expired_records_and_bounds_active_sessions() {
        let state = StateStore::open(":memory:").unwrap();
        let auth = AuthService::new(state.clone());
        let administrator = auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        state
            .put(
                SESSIONS_NAMESPACE,
                "expired",
                &serde_json::to_string(&StoredSession {
                    user_id: administrator.id,
                    expires_at_unix: now_unix().unwrap().saturating_sub(1),
                    csrf_token: "expired".into(),
                })
                .unwrap(),
            )
            .unwrap();
        for index in 0..MAX_ACTIVE_SESSIONS {
            state
                .put(
                    SESSIONS_NAMESPACE,
                    &format!("active-{index:05}"),
                    &serde_json::to_string(&StoredSession {
                        user_id: administrator.id,
                        expires_at_unix: now_unix().unwrap()
                            + SESSION_LIFETIME.as_secs()
                            + index as u64,
                        csrf_token: format!("csrf-{index}"),
                    })
                    .unwrap(),
                )
                .unwrap();
        }
        auth.issue_session(&administrator).unwrap();
        let sessions = state.list(SESSIONS_NAMESPACE).unwrap();
        assert_eq!(sessions.len(), MAX_ACTIVE_SESSIONS);
        assert!(!sessions.iter().any(|(key, _)| key == "expired"));
    }

    #[test]
    fn stale_password_verification_cannot_issue_a_session_after_password_change() {
        let auth = service();
        auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let verified = auth
            .verify_password_record("admin", "correct horse battery staple")
            .unwrap();

        auth.update_user(
            "admin",
            UserUpdate {
                password: Some("a replacement password value".into()),
                ..UserUpdate::default()
            },
        )
        .unwrap();

        assert!(
            auth.issue_session_with_expected_password_hash(
                &verified.user,
                Some(&verified.password_hash)
            )
            .is_err()
        );
        assert!(auth.state.list(SESSIONS_NAMESPACE).unwrap().is_empty());
        assert!(
            auth.authenticate_password("admin", "correct horse battery staple")
                .is_err()
        );
        assert!(
            auth.authenticate_password("admin", "a replacement password value")
                .is_ok()
        );
    }

    #[test]
    fn group_membership_is_reflected_in_new_sessions() {
        let auth = service();
        auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        auth.create_user("alice", "Alice", "correct horse battery staple", false)
            .unwrap();
        auth.create_group("family", "Family").unwrap();
        auth.set_group_membership("alice", "family", true).unwrap();
        let session = auth
            .authenticate_password("alice", "correct horse battery staple")
            .unwrap();
        assert!(session.subject.groups.contains("family"));
    }

    #[test]
    fn display_name_edits_keep_stable_ids_memberships_and_sessions() {
        let auth = service();
        auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let user = auth
            .create_user("alice", "Alice", "correct horse battery staple", false)
            .unwrap();
        let group = auth.create_group("family", "Family").unwrap();
        auth.set_group_membership("alice", "family", true).unwrap();
        let session = auth
            .authenticate_password("alice", "correct horse battery staple")
            .unwrap();

        let updated_user = auth
            .update_user(
                "alice",
                UserUpdate {
                    display_name: Some("  Alice Example  ".into()),
                    ..UserUpdate::default()
                },
            )
            .unwrap();
        assert_eq!(updated_user.id, user.id);
        assert_eq!(updated_user.username, "alice");
        assert_eq!(updated_user.display_name, "Alice Example");
        assert_eq!(updated_user.groups, BTreeSet::from(["family".into()]));
        assert!(auth.authenticate_session(&session.token).is_ok());

        let updated_group = auth.update_group("family", "  Household  ").unwrap();
        assert_eq!(updated_group.name, group.name);
        assert_eq!(updated_group.display_name, "Household");
        let groups = auth.list_groups().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].name, "family");
        assert_eq!(groups[0].display_name, "Household");
        assert_eq!(
            auth.authenticate_session(&session.token).unwrap().groups,
            BTreeSet::from(["family".into()])
        );

        let too_long = "x".repeat(129);
        assert!(normalize_display_name(&"🙂".repeat(128)).is_ok());
        assert!(normalize_display_name(&"🙂".repeat(129)).is_err());
        for invalid in ["", "  ", "bad\nlabel", too_long.as_str()] {
            assert!(auth.update_group("family", invalid).is_err());
            assert!(
                auth.update_user(
                    "alice",
                    UserUpdate {
                        display_name: Some(invalid.into()),
                        ..UserUpdate::default()
                    }
                )
                .is_err()
            );
        }
        assert_eq!(auth.list_groups().unwrap()[0].display_name, "Household");
        assert_eq!(
            auth.list_users()
                .unwrap()
                .into_iter()
                .find(|candidate| candidate.username == "alice")
                .unwrap()
                .display_name,
            "Alice Example"
        );
    }

    #[test]
    fn existing_sessions_resolve_current_group_membership() {
        let auth = service();
        auth.create_user("alice", "Alice", "correct horse battery staple", false)
            .unwrap();
        auth.create_group("family", "Family").unwrap();
        let session = auth
            .authenticate_password("alice", "correct horse battery staple")
            .unwrap();
        assert!(
            !auth
                .authenticate_session(&session.token)
                .unwrap()
                .groups
                .contains("family")
        );

        auth.set_group_membership("alice", "family", true).unwrap();
        assert!(
            auth.authenticate_session(&session.token)
                .unwrap()
                .groups
                .contains("family")
        );

        auth.delete_group("family").unwrap();
        assert!(
            !auth
                .authenticate_session(&session.token)
                .unwrap()
                .groups
                .contains("family")
        );
    }

    #[test]
    fn deleting_a_group_atomically_removes_membership_from_users() {
        let auth = service();
        auth.create_group("family", "Family").unwrap();
        auth.create_user("alice", "Alice", "correct horse battery staple", false)
            .unwrap();
        auth.set_group_membership("alice", "family", true).unwrap();
        auth.delete_group("family").unwrap();
        assert!(auth.list_groups().unwrap().is_empty());
        let session = auth
            .authenticate_password("alice", "correct horse battery staple")
            .unwrap();
        assert!(!session.subject.groups.contains("family"));
        assert!(auth.delete_group("family").is_err());
    }

    #[test]
    fn replacing_groups_rejects_unknown_groups_without_partial_changes() {
        let state = StateStore::open(":memory:").unwrap();
        let auth = AuthService::new(state);
        auth.create_group("family", "Family").unwrap();
        auth.create_user("alice", "Alice", "correct horse battery staple", false)
            .unwrap();
        auth.set_group_membership("alice", "family", true).unwrap();
        let groups = BTreeSet::from(["family".into(), "missing".into()]);
        assert!(auth.set_user_groups("alice", groups).is_err());
        let session = auth
            .authenticate_password("alice", "correct horse battery staple")
            .unwrap();
        assert_eq!(session.subject.groups, BTreeSet::from(["family".into()]));
    }

    #[test]
    fn concurrent_membership_additions_preserve_both_groups() {
        let auth = service();
        auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        auth.create_group("family", "Family").unwrap();
        auth.create_group("media", "Media").unwrap();
        let user = auth
            .create_user("casey", "Casey", "correct horse battery staple", false)
            .unwrap();
        let barrier = Arc::new(Barrier::new(3));
        let workers = ["family", "media"].map(|group| {
            let auth = auth.clone();
            let barrier = Arc::clone(&barrier);
            let username = user.username.clone();
            std::thread::spawn(move || {
                barrier.wait();
                auth.set_group_membership(&username, group, true).unwrap();
            })
        });

        barrier.wait();
        for worker in workers {
            worker.join().unwrap();
        }

        let updated = auth
            .list_users()
            .unwrap()
            .into_iter()
            .find(|candidate| candidate.username == user.username)
            .unwrap();
        assert_eq!(
            updated.groups,
            BTreeSet::from(["family".into(), "media".into()])
        );
    }

    #[test]
    fn host_filesystem_elevation_is_bound_to_its_browser_session_and_revoked_on_logout() {
        let auth = service();
        let administrator = auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let first = auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let second = auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let elevation = auth
            .issue_host_access_token(administrator.id, &first.token)
            .unwrap();
        assert_eq!(
            auth.authenticate_host_access_token(&first.token, &elevation.token)
                .unwrap()
                .id,
            administrator.id
        );
        assert!(
            auth.authenticate_host_access_token(&second.token, &elevation.token)
                .is_err()
        );
        auth.revoke_session(&first.token).unwrap();
        assert!(
            auth.authenticate_host_access_token(&first.token, &elevation.token)
                .is_err()
        );
    }

    #[test]
    fn host_access_authentication_checks_current_session_role_and_token_atomically() {
        let auth = service();
        let administrator = auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let elevation = auth
            .issue_host_access_token(administrator.id, &session.token)
            .unwrap();
        let session_key = token_hash(&session.token).unwrap();
        let elevation_key = token_hash(&elevation.token).unwrap();
        let now = now_unix().unwrap();

        // Model logout committing after an earlier session read but before elevation lookup.
        // The atomic authenticator must see the missing session while the token still exists.
        auth.state
            .transaction(|transaction| {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (SESSIONS_NAMESPACE, &session_key),
                )?;
                assert!(
                    AuthService::authenticate_host_access_token_in_transaction(
                        transaction,
                        &session_key,
                        &elevation_key,
                        now,
                    )?
                    .is_none()
                );
                Ok(())
            })
            .unwrap();
        assert!(
            auth.state
                .get(HOST_ACCESS_TOKENS_NAMESPACE, &elevation_key)
                .unwrap()
                .is_some(),
            "a mismatched session must not delete another credential as a side effect"
        );

        // Reinstall the same session row and model an account demotion in the transaction
        // while leaving the elevation row present. Authentication must load the current role,
        // rather than trust a Subject loaded before the demotion committed.
        let stored_session = serde_json::to_string(&StoredSession {
            user_id: administrator.id,
            expires_at_unix: now + SESSION_LIFETIME.as_secs(),
            csrf_token: "test-session-csrf-token".into(),
        })
        .unwrap();
        auth.state
            .transaction(|transaction| {
                transaction.execute(
                    "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
                    (SESSIONS_NAMESPACE, &session_key, stored_session),
                )?;
                let mut stored =
                    AuthService::load_user_by_id_in_transaction(transaction, administrator.id)?;
                stored.user.roles.remove("administrator");
                transaction.execute(
                    "UPDATE kv SET value=?3 WHERE namespace=?1 AND key=?2",
                    (
                        USERS_NAMESPACE,
                        &stored.user.username,
                        serde_json::to_string(&stored)?,
                    ),
                )?;
                assert!(
                    AuthService::authenticate_host_access_token_in_transaction(
                        transaction,
                        &session_key,
                        &elevation_key,
                        now,
                    )?
                    .is_none()
                );
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn elevation_cannot_be_issued_from_a_session_revoked_before_insert() {
        let auth = service();
        let administrator = auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        auth.revoke_session(&session.token).unwrap();

        assert!(
            auth.issue_host_access_token(administrator.id, &session.token)
                .is_err()
        );
        assert!(
            auth.state
                .list(HOST_ACCESS_TOKENS_NAMESPACE)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn logout_revokes_session_and_elevation_even_with_corrupt_unrelated_elevation_row() {
        let auth = service();
        let administrator = auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let elevation = auth
            .issue_host_access_token(administrator.id, &session.token)
            .unwrap();
        auth.state
            .put(HOST_ACCESS_TOKENS_NAMESPACE, "corrupt-row", "not-json")
            .unwrap();

        auth.revoke_session(&session.token).unwrap();

        assert!(auth.authenticate_session(&session.token).is_err());
        assert!(
            auth.authenticate_host_access_token(&session.token, &elevation.token)
                .is_err()
        );
        assert!(
            auth.state
                .get(HOST_ACCESS_TOKENS_NAMESPACE, "corrupt-row")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn host_access_token_issuance_cleans_corrupt_rows_without_blocking_step_up() {
        let auth = service();
        let administrator = auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        auth.state
            .put(HOST_ACCESS_TOKENS_NAMESPACE, "corrupt-row", "not-json")
            .unwrap();

        let elevation = auth
            .issue_host_access_token(administrator.id, &session.token)
            .unwrap();

        assert_eq!(
            auth.authenticate_host_access_token(&session.token, &elevation.token)
                .unwrap()
                .id,
            administrator.id
        );
        assert!(
            auth.state
                .get(HOST_ACCESS_TOKENS_NAMESPACE, "corrupt-row")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn host_access_policy_bounds_lifetime_and_parses_required_second_factor() {
        let policy = HostAccessPolicy::from_values(Some("120"), Some("true")).unwrap();
        assert_eq!(policy.lifetime_seconds(), 120);
        assert_eq!(policy.second_factor(), SecondFactorRequirement::Required);
        assert!(HostAccessPolicy::from_values(Some("29"), None).is_err());
        assert!(HostAccessPolicy::from_values(Some("901"), None).is_err());
        assert!(HostAccessPolicy::from_values(Some("invalid"), None).is_err());
        assert!(HostAccessPolicy::from_values(None, Some("maybe")).is_err());
        assert_eq!(
            HostAccessPolicy::from_values(None, Some("false"))
                .unwrap()
                .second_factor(),
            SecondFactorRequirement::WhenAvailable
        );
    }

    #[test]
    fn configured_host_access_lifetime_is_used_for_token_expiry() {
        let auth = service();
        let administrator = auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let issued_at = now_unix().unwrap();
        let token = auth
            .issue_host_access_token_with_lifetime(administrator.id, &session.token, 90)
            .unwrap();
        let completed_at = now_unix().unwrap();
        assert!((issued_at + 90..=completed_at + 90).contains(&token.expires_at_unix));
    }

    #[test]
    fn host_access_token_issuance_keeps_the_store_bounded() {
        let auth = service();
        let administrator = auth
            .bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();

        let mut issued = Vec::new();
        for _ in 0..(MAX_ACTIVE_HOST_ACCESS_TOKENS + 1) {
            issued.push(
                auth.issue_host_access_token(administrator.id, &session.token)
                    .unwrap(),
            );
        }

        assert_eq!(
            auth.state.list(HOST_ACCESS_TOKENS_NAMESPACE).unwrap().len(),
            MAX_ACTIVE_HOST_ACCESS_TOKENS
        );
    }

    #[test]
    fn host_filesystem_elevation_cannot_be_minted_by_a_non_administrator() {
        let auth = service();
        let user = auth
            .create_user("alice", "Alice", "correct horse battery staple", false)
            .unwrap();
        let session = auth
            .authenticate_password("alice", "correct horse battery staple")
            .unwrap();

        assert!(
            auth.issue_host_access_token(user.id, &session.token)
                .is_err()
        );
    }

    #[test]
    fn external_group_namespaces_are_supported_without_relaxing_group_safety() {
        assert_eq!(
            normalize_group("oidc:authentik:family").unwrap(),
            "oidc:authentik:family"
        );
        for value in ["oidc:../admin", "oidc:group with space", "a"] {
            assert!(
                normalize_group(value).is_err(),
                "{value:?} must be rejected"
            );
        }
    }

    #[test]
    fn verified_external_identity_is_stable_non_admin_and_refreshes_only_external_groups() {
        let auth = service();
        let first = auth
            .authenticate_external_identity(
                "https://id.example",
                "user-123",
                Some("Alice"),
                BTreeSet::from(["oidc:authentik:family".into()]),
            )
            .unwrap();
        assert!(!first.subject.roles.contains("administrator"));
        assert!(first.subject.groups.contains("oidc:authentik:family"));
        assert!(
            auth.authenticate_password(&first.subject.username, "correct horse battery staple")
                .is_err()
        );
        auth.create_group("local", "Local").unwrap();
        auth.create_group("other", "Other").unwrap();
        auth.set_group_membership(&first.subject.username, "local", true)
            .unwrap();
        let locally_updated = auth
            .set_user_groups(&first.subject.username, BTreeSet::from(["other".into()]))
            .unwrap();
        assert!(locally_updated.groups.contains("other"));
        assert!(!locally_updated.groups.contains("local"));
        assert!(locally_updated.groups.contains("oidc:authentik:family"));

        let refreshed = auth
            .authenticate_external_identity(
                "https://id.example",
                "user-123",
                Some("Alice Updated"),
                BTreeSet::from(["oidc:authentik:guests".into()]),
            )
            .unwrap();
        assert_eq!(refreshed.subject.id, first.subject.id);
        assert!(refreshed.subject.groups.contains("other"));
        assert!(refreshed.subject.groups.contains("oidc:authentik:guests"));
        assert!(!refreshed.subject.groups.contains("oidc:authentik:family"));

        auth.update_user(
            &first.subject.username,
            UserUpdate {
                display_name: None,
                enabled: Some(false),
                password: None,
                administrator: None,
            },
        )
        .unwrap();
        assert!(
            auth.authenticate_external_identity(
                "https://id.example",
                "user-123",
                Some("Alice"),
                BTreeSet::new(),
            )
            .is_err()
        );
    }

    #[test]
    fn browser_sessions_require_the_session_bound_csrf_token() {
        let auth = service();
        auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let session = auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        assert!(
            auth.authenticate_browser_session(&session.token, &session.csrf_token)
                .is_ok()
        );
        assert!(
            auth.authenticate_browser_session(&session.token, "not-the-session-token")
                .is_err()
        );
    }

    #[test]
    fn account_creation_validates_names_and_prevents_duplicates() {
        let auth = service();
        assert!(
            auth.create_user("../admin", "Admin", "correct horse battery staple", false)
                .is_err()
        );
        assert!(
            auth.create_user("shortpass", "Short password", "too short", false)
                .is_err()
        );
        assert!(
            auth.create_user("longpass", "Long password", &"p".repeat(1025), false)
                .is_err()
        );
        auth.create_user("admin", "Admin", "correct horse battery staple", false)
            .unwrap();
        assert!(
            auth.authenticate_password("admin", &"p".repeat(1025))
                .is_err()
        );
        assert!(
            auth.create_user("ADMIN", "Admin", "correct horse battery staple", false)
                .is_err()
        );
        assert!(auth.create_group("family", "Family").is_ok());
        assert!(auth.create_group("family", "Family").is_err());
    }

    #[test]
    fn password_changes_and_disabling_users_revoke_sessions() {
        let auth = service();
        auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        let user = auth
            .create_user("alice", "Alice", "correct horse battery staple", false)
            .unwrap();
        let session = auth
            .authenticate_password("alice", "correct horse battery staple")
            .unwrap();
        auth.update_user(
            "alice",
            UserUpdate {
                display_name: None,
                enabled: None,
                password: Some("new correct horse battery staple".into()),
                administrator: None,
            },
        )
        .unwrap();
        assert!(auth.authenticate_session(&session.token).is_err());
        assert!(
            auth.authenticate_password("alice", "correct horse battery staple")
                .is_err()
        );
        let fresh = auth
            .authenticate_password("alice", "new correct horse battery staple")
            .unwrap();
        auth.update_user(
            "alice",
            UserUpdate {
                display_name: None,
                enabled: Some(false),
                password: None,
                administrator: None,
            },
        )
        .unwrap();
        assert_eq!(user.id, fresh.subject.id);
        assert!(auth.authenticate_session(&fresh.token).is_err());
    }

    #[test]
    fn final_enabled_administrator_cannot_be_disabled_or_deleted() {
        let auth = service();
        auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        assert!(
            auth.update_user(
                "admin",
                UserUpdate {
                    administrator: Some(false),
                    ..UserUpdate::default()
                },
            )
            .is_err()
        );
        assert!(
            auth.update_user(
                "admin",
                UserUpdate {
                    display_name: None,
                    enabled: Some(false),
                    password: None,
                    administrator: None,
                },
            )
            .is_err()
        );
        assert!(auth.delete_user("admin").is_err());
        auth.create_user("second", "Second", "correct horse battery staple", true)
            .unwrap();
        assert!(
            auth.update_user(
                "admin",
                UserUpdate {
                    display_name: None,
                    enabled: Some(false),
                    password: None,
                    administrator: None,
                },
            )
            .is_ok()
        );
    }

    #[test]
    fn deleting_an_administrator_atomically_revokes_its_sessions_and_tokens() {
        let auth = service();
        auth.bootstrap_administrator("admin", "Administrator", "correct horse battery staple")
            .unwrap();
        auth.create_user("second", "Second", "correct horse battery staple", true)
            .unwrap();

        let session = auth
            .authenticate_password("admin", "correct horse battery staple")
            .unwrap();
        let api_token = auth.issue_api_token(session.subject.id).unwrap();
        assert!(auth.authenticate_session(&session.token).is_ok());
        assert!(auth.authenticate_api_token(&api_token.token).is_ok());

        auth.delete_user("admin").unwrap();

        assert!(auth.authenticate_session(&session.token).is_err());
        assert!(auth.authenticate_api_token(&api_token.token).is_err());
        assert!(auth.user_by_username("admin").is_err());
        assert!(auth.user_by_username("second").is_ok());
    }
}
