use anyhow::{Context, Result, bail};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use getrandom::fill as random_fill;
use homekhelper_capabilities::{Capability, CapabilitySet};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use uuid::Uuid;

const USERS_NAMESPACE: &str = "auth.users";
const GROUPS_NAMESPACE: &str = "auth.groups";
const SESSIONS_NAMESPACE: &str = "auth.sessions";
const SESSION_LIFETIME: Duration = Duration::from_secs(30 * 24 * 60 * 60);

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
}

#[derive(Clone, Debug, Default)]
pub struct UserUpdate {
    pub enabled: Option<bool>,
    pub password: Option<String>,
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

#[derive(Clone, Debug)]
pub struct Session {
    pub token: String,
    pub csrf_token: String,
    pub subject: Subject,
    pub expires_at_unix: u64,
}

/// Browser-safe session data. The opaque session token remains in its HttpOnly cookie and is
/// deliberately not returned to application JavaScript.
#[derive(Clone, Debug)]
pub struct BrowserSession {
    pub csrf_token: String,
    pub subject: Subject,
    pub expires_at_unix: u64,
}

#[derive(Clone)]
pub struct AuthService {
    state: StateStore,
}

impl AuthService {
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
        if display_name.trim().is_empty() || display_name.len() > 128 {
            bail!("group display name must contain between 1 and 128 characters")
        }
        let group = GroupRecord {
            name: name.clone(),
            display_name: display_name.trim().into(),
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

    pub fn set_group_membership(
        &self,
        username: &str,
        group: &str,
        member: bool,
    ) -> Result<UserRecord> {
        let username = normalize_username(username)?;
        let group = normalize_group(group)?;
        if self.state.get(GROUPS_NAMESPACE, &group)?.is_none() {
            bail!("group does not exist")
        }
        let mut stored = self.load_user_by_username(&username)?;
        if member {
            stored.user.groups.insert(group);
        } else {
            stored.user.groups.remove(&group);
        }
        self.state
            .put(USERS_NAMESPACE, &username, &serde_json::to_string(&stored)?)?;
        Ok(stored.user)
    }

    pub fn set_user_groups(&self, username: &str, groups: BTreeSet<String>) -> Result<UserRecord> {
        let username = normalize_username(username)?;
        let groups = groups
            .into_iter()
            .map(|group| normalize_group(&group))
            .collect::<Result<BTreeSet<_>>>()?;
        for group in &groups {
            if self.state.get(GROUPS_NAMESPACE, group)?.is_none() {
                bail!("group does not exist")
            }
        }
        let mut stored = self.load_user_by_username(&username)?;
        stored.user.groups = groups;
        self.state
            .put(USERS_NAMESPACE, &username, &serde_json::to_string(&stored)?)?;
        Ok(stored.user)
    }

    pub fn create_user(
        &self,
        username: &str,
        display_name: &str,
        password: &str,
        administrator: bool,
    ) -> Result<UserRecord> {
        let username = normalize_username(username)?;
        if display_name.trim().is_empty() || display_name.len() > 128 {
            bail!("display name must contain between 1 and 128 characters")
        }
        if password.chars().count() < 12 {
            bail!("password must contain at least 12 characters")
        }

        let password_hash = hash_password(password)?;
        let mut roles = BTreeSet::new();
        if administrator {
            roles.insert("administrator".into());
        }
        let user = UserRecord {
            id: Uuid::new_v4(),
            username: username.clone(),
            display_name: display_name.trim().into(),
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
        self.create_user(username, display_name, password, true)
    }

    pub fn update_user(&self, username: &str, update: UserUpdate) -> Result<UserRecord> {
        if update.enabled.is_none() && update.password.is_none() {
            bail!("user update contains no changes")
        }
        let password_changed = update.password.is_some();
        if let Some(password) = &update.password
            && password.chars().count() < 12
        {
            bail!("password must contain at least 12 characters")
        }
        let username = normalize_username(username)?;
        let mut stored = self.load_user_by_username(&username)?;
        let will_be_enabled = update.enabled.unwrap_or(stored.user.enabled);
        if stored.user.roles.contains("administrator") && stored.user.enabled && !will_be_enabled {
            self.ensure_another_enabled_administrator(stored.user.id)?;
        }
        if let Some(enabled) = update.enabled {
            stored.user.enabled = enabled;
        }
        if let Some(password) = update.password {
            stored.password_hash = hash_password(&password)?;
        }
        self.state
            .put(USERS_NAMESPACE, &username, &serde_json::to_string(&stored)?)?;
        if update.enabled == Some(false) || password_changed {
            self.revoke_sessions_for_user(stored.user.id)?;
        }
        Ok(stored.user)
    }

    pub fn delete_user(&self, username: &str) -> Result<()> {
        let username = normalize_username(username)?;
        let stored = self.load_user_by_username(&username)?;
        if stored.user.roles.contains("administrator") && stored.user.enabled {
            self.ensure_another_enabled_administrator(stored.user.id)?;
        }
        self.state.delete(USERS_NAMESPACE, &username)?;
        self.revoke_sessions_for_user(stored.user.id)
    }

    pub fn authenticate_password(&self, username: &str, password: &str) -> Result<Session> {
        let stored = self.load_user_by_username(username)?;
        if !stored.user.enabled {
            bail!("user is disabled")
        }
        let hash = PasswordHash::new(&stored.password_hash)
            .map_err(|error| anyhow::anyhow!("stored password hash is invalid: {error}"))?;
        Argon2::default()
            .verify_password(password.as_bytes(), &hash)
            .map_err(|_| anyhow::anyhow!("invalid username or password"))?;
        self.issue_session(&stored.user)
    }

    pub fn authenticate_session(&self, token: &str) -> Result<Subject> {
        let session = self.load_session(token)?;
        let user = self.load_user_by_id(session.user_id)?;
        if !user.enabled {
            bail!("user is disabled")
        }
        Ok(user.subject())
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
        for (key, value) in self.state.list(SESSIONS_NAMESPACE)? {
            let session: StoredSession =
                serde_json::from_str(&value).context("stored session is invalid")?;
            if session.user_id == user_id {
                self.state.delete(SESSIONS_NAMESPACE, &key)?;
            }
        }
        Ok(())
    }

    pub fn revoke_session(&self, token: &str) -> Result<()> {
        let key = token_hash(token)?;
        if self.state.get(SESSIONS_NAMESPACE, &key)?.is_none() {
            bail!("invalid or expired session")
        }
        self.state.delete(SESSIONS_NAMESPACE, &key)
    }

    fn ensure_another_enabled_administrator(&self, excluded_user_id: Uuid) -> Result<()> {
        let has_another = self.list_users()?.into_iter().any(|user| {
            user.id != excluded_user_id && user.enabled && user.roles.contains("administrator")
        });
        if !has_another {
            bail!("cannot disable or delete the final enabled administrator")
        }
        Ok(())
    }

    fn issue_session(&self, user: &UserRecord) -> Result<Session> {
        let mut bytes = [0u8; 32];
        random_fill(&mut bytes)
            .map_err(|error| anyhow::anyhow!("could not generate session token: {error}"))?;
        let token = hex(&bytes);
        random_fill(&mut bytes)
            .map_err(|error| anyhow::anyhow!("could not generate CSRF token: {error}"))?;
        let csrf_token = hex(&bytes);
        let expires_at_unix = now_unix()? + SESSION_LIFETIME.as_secs();
        let encoded = serde_json::to_string(&StoredSession {
            user_id: user.id,
            expires_at_unix,
            csrf_token: csrf_token.clone(),
        })?;
        self.state
            .put(SESSIONS_NAMESPACE, &token_hash(&token)?, &encoded)?;
        Ok(Session {
            token,
            csrf_token,
            subject: user.subject(),
            expires_at_unix,
        })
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

    fn load_user_by_username(&self, username: &str) -> Result<StoredUser> {
        let username = normalize_username(username)?;
        let value = self
            .state
            .get(USERS_NAMESPACE, &username)?
            .context("invalid username or password")?;
        serde_json::from_str(&value).context("stored user is invalid")
    }

    fn load_user_by_id(&self, id: Uuid) -> Result<UserRecord> {
        for (_, value) in self.state.list(USERS_NAMESPACE)? {
            let stored: StoredUser =
                serde_json::from_str(&value).context("stored user is invalid")?;
            if stored.user.id == id {
                return Ok(stored.user);
            }
        }
        bail!("session user no longer exists")
    }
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
        auth.create_user("admin", "Admin", "correct horse battery staple", false)
            .unwrap();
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
                enabled: None,
                password: Some("new correct horse battery staple".into()),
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
                enabled: Some(false),
                password: None,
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
                    enabled: Some(false),
                    password: None,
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
                    enabled: Some(false),
                    password: None,
                },
            )
            .is_ok()
        );
    }
}
