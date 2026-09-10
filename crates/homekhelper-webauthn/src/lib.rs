//! Server-side passkey ceremony state. Browser/API routes deliberately live elsewhere; this
//! crate owns the replay-sensitive storage boundary and uses the maintained WebAuthn verifier.

use anyhow::{Context, Result, bail};
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::{
    CreationChallengeResponse, Passkey, PasskeyAuthentication, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, RequestChallengeResponse, Webauthn,
    WebauthnBuilder,
};

const AUTHENTICATION_NAMESPACE: &str = "webauthn.authentication";
const REGISTRATION_NAMESPACE: &str = "webauthn.registration";
const PASSKEY_NAMESPACE: &str = "webauthn.passkeys";
const CEREMONY_LIFETIME_SECONDS: u64 = 10 * 60;
/// Ceremony state is short-lived but attacker-controlled login attempts must not turn it into an
/// unbounded SQLite namespace. Expired records are reclaimed lazily when a new ceremony starts.
const MAX_PENDING_CEREMONIES: usize = 4_096;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingRegistration {
    user_id: Uuid,
    expires_at_unix: u64,
    state: PasskeyRegistration,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredPasskey {
    user_id: Uuid,
    passkey: Passkey,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PendingAuthentication {
    user_id: Uuid,
    expires_at_unix: u64,
    state: PasskeyAuthentication,
}

pub struct PasskeyService {
    state: StateStore,
    webauthn: Webauthn,
}

#[derive(Clone, Debug, Serialize)]
pub struct PasskeySummary {
    pub id: String,
}

impl PasskeyService {
    pub fn new(state: StateStore, rp_id: &str, origin: &str, rp_name: &str) -> Result<Self> {
        if rp_name.trim().is_empty() || rp_name.len() > 128 {
            bail!("WebAuthn relying-party name is invalid")
        }
        let origin = Url::parse(origin).context("WebAuthn origin is malformed")?;
        if origin.scheme() != "https"
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
        {
            bail!("WebAuthn origin must be an HTTPS origin without a path, query, or fragment")
        }
        let webauthn = WebauthnBuilder::new(rp_id, &origin)
            .context("WebAuthn relying-party configuration is invalid")?
            .rp_name(rp_name)
            .build()
            .context("build WebAuthn relying party")?;
        Ok(Self { state, webauthn })
    }

    pub fn begin_registration(
        &self,
        user_id: Uuid,
        username: &str,
        display_name: &str,
    ) -> Result<(String, CreationChallengeResponse)> {
        self.prepare_new_ceremony()?;
        let credentials = self.credentials_for_user(user_id)?;
        let excluded = credentials
            .iter()
            .map(|credential| credential.cred_id().clone())
            .collect();
        let (challenge, registration) = self
            .webauthn
            .start_passkey_registration(user_id, username, display_name, Some(excluded))
            .context("start passkey registration")?;
        let id = Uuid::new_v4().to_string();
        let pending = PendingRegistration {
            user_id,
            expires_at_unix: now_unix()? + CEREMONY_LIFETIME_SECONDS,
            state: registration,
        };
        self.state
            .insert_if_absent(
                REGISTRATION_NAMESPACE,
                &id,
                &serde_json::to_string(&pending)?,
            )?
            .then_some(())
            .context("WebAuthn ceremony identifier collision")?;
        Ok((id, challenge))
    }

    /// Completes a registration exactly once. The pending state is consumed before credential
    /// validation, so even a malformed response cannot be replayed against the same challenge.
    pub fn finish_registration(
        &self,
        ceremony_id: &str,
        user_id: Uuid,
        response: &RegisterPublicKeyCredential,
    ) -> Result<()> {
        let pending = self
            .state
            .take(REGISTRATION_NAMESPACE, ceremony_id)?
            .context("unknown or already consumed WebAuthn registration ceremony")?;
        let pending: PendingRegistration = serde_json::from_str(&pending)
            .context("stored WebAuthn registration state is invalid")?;
        if pending.user_id != user_id {
            bail!("WebAuthn registration ceremony belongs to another user")
        }
        if pending.expires_at_unix < now_unix()? {
            bail!("WebAuthn registration ceremony has expired")
        }
        let passkey = self
            .webauthn
            .finish_passkey_registration(response, &pending.state)
            .context("complete passkey registration")?;
        if self
            .state
            .list(PASSKEY_NAMESPACE)?
            .into_iter()
            .map(|(_, stored)| serde_json::from_str::<StoredPasskey>(&stored))
            .collect::<std::result::Result<Vec<_>, _>>()?
            .iter()
            .any(|stored| stored.passkey.cred_id() == passkey.cred_id())
        {
            bail!("WebAuthn credential is already registered")
        }
        self.state.put(
            PASSKEY_NAMESPACE,
            &Uuid::new_v4().to_string(),
            &serde_json::to_string(&StoredPasskey { user_id, passkey })?,
        )
    }

    pub fn begin_authentication(
        &self,
        user_id: Uuid,
    ) -> Result<(String, RequestChallengeResponse)> {
        self.prepare_new_ceremony()?;
        let credentials = self.credentials_for_user(user_id)?;
        if credentials.is_empty() {
            bail!("user has no registered passkeys")
        }
        let (challenge, authentication) = self
            .webauthn
            .start_passkey_authentication(&credentials)
            .context("start passkey authentication")?;
        let id = Uuid::new_v4().to_string();
        let pending = PendingAuthentication {
            user_id,
            expires_at_unix: now_unix()? + CEREMONY_LIFETIME_SECONDS,
            state: authentication,
        };
        self.state
            .insert_if_absent(
                AUTHENTICATION_NAMESPACE,
                &id,
                &serde_json::to_string(&pending)?,
            )?
            .then_some(())
            .context("WebAuthn ceremony identifier collision")?;
        Ok((id, challenge))
    }

    pub fn finish_authentication(
        &self,
        ceremony_id: &str,
        response: &PublicKeyCredential,
    ) -> Result<Uuid> {
        let pending = self
            .state
            .take(AUTHENTICATION_NAMESPACE, ceremony_id)?
            .context("unknown or already consumed WebAuthn authentication ceremony")?;
        let pending: PendingAuthentication = serde_json::from_str(&pending)
            .context("stored WebAuthn authentication state is invalid")?;
        if pending.expires_at_unix < now_unix()? {
            bail!("WebAuthn authentication ceremony has expired")
        }
        let result = self
            .webauthn
            .finish_passkey_authentication(response, &pending.state)
            .context("complete passkey authentication")?;
        for (key, value) in self.state.list(PASSKEY_NAMESPACE)? {
            let mut stored: StoredPasskey =
                serde_json::from_str(&value).context("stored WebAuthn credential is invalid")?;
            if stored.user_id != pending.user_id {
                continue;
            }
            if let Some(changed) = stored.passkey.update_credential(&result) {
                if changed {
                    self.state
                        .put(PASSKEY_NAMESPACE, &key, &serde_json::to_string(&stored)?)?;
                }
                return Ok(pending.user_id);
            }
        }
        bail!("WebAuthn credential is not associated with this user")
    }

    /// Lists only server-generated record identifiers, never credential material or public-key
    /// data. The identifiers are scoped again by `delete_passkey` before a mutation is allowed.
    pub fn list_passkeys(&self, user_id: Uuid) -> Result<Vec<PasskeySummary>> {
        self.state
            .list(PASSKEY_NAMESPACE)?
            .into_iter()
            .map(|(id, value)| {
                let stored: StoredPasskey = serde_json::from_str(&value)
                    .context("stored WebAuthn credential is invalid")?;
                Ok((id, stored))
            })
            .filter_map(|result: Result<(String, StoredPasskey)>| match result {
                Ok((id, stored)) if stored.user_id == user_id => Some(Ok(PasskeySummary { id })),
                Ok(_) => None,
                Err(error) => Some(Err(error)),
            })
            .collect()
    }

    pub fn delete_passkey(&self, user_id: Uuid, id: &str) -> Result<()> {
        Uuid::parse_str(id).context("WebAuthn credential identifier is invalid")?;
        let stored = self
            .state
            .get(PASSKEY_NAMESPACE, id)?
            .context("WebAuthn credential was not found")?;
        let stored: StoredPasskey =
            serde_json::from_str(&stored).context("stored WebAuthn credential is invalid")?;
        if stored.user_id != user_id {
            bail!("WebAuthn credential belongs to another user")
        }
        self.state.delete(PASSKEY_NAMESPACE, id)
    }

    fn credentials_for_user(&self, user_id: Uuid) -> Result<Vec<Passkey>> {
        let mut credentials = Vec::new();
        for (_, stored) in self.state.list(PASSKEY_NAMESPACE)? {
            let stored: StoredPasskey =
                serde_json::from_str(&stored).context("stored WebAuthn credential is invalid")?;
            if stored.user_id == user_id {
                credentials.push(stored.passkey);
            }
        }
        Ok(credentials)
    }

    fn prepare_new_ceremony(&self) -> Result<()> {
        let now = now_unix()?;
        let registration = self.state.list(REGISTRATION_NAMESPACE)?;
        let mut pending_count = 0_usize;
        for (id, value) in &registration {
            let pending: PendingRegistration = serde_json::from_str(value)
                .context("stored WebAuthn registration state is invalid")?;
            if pending.expires_at_unix < now {
                self.state.delete(REGISTRATION_NAMESPACE, id)?;
            } else {
                pending_count = pending_count.saturating_add(1);
            }
        }
        let authentication = self.state.list(AUTHENTICATION_NAMESPACE)?;
        for (id, value) in &authentication {
            let pending: PendingAuthentication = serde_json::from_str(value)
                .context("stored WebAuthn authentication state is invalid")?;
            if pending.expires_at_unix < now {
                self.state.delete(AUTHENTICATION_NAMESPACE, id)?;
            } else {
                pending_count = pending_count.saturating_add(1);
            }
        }
        if pending_count >= MAX_PENDING_CEREMONIES {
            bail!("too many pending WebAuthn ceremonies")
        }
        Ok(())
    }
}

fn now_unix() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_state_is_persisted_server_side_with_a_unique_id() {
        let state = StateStore::open(":memory:").unwrap();
        let service = PasskeyService::new(
            state.clone(),
            "home.example",
            "https://home.example",
            "HomeKhelper",
        )
        .unwrap();
        let user = Uuid::new_v4();
        let (first, _) = service.begin_registration(user, "alice", "Alice").unwrap();
        let (second, _) = service.begin_registration(user, "alice", "Alice").unwrap();
        assert_ne!(first, second);
        assert_eq!(state.list(REGISTRATION_NAMESPACE).unwrap().len(), 2);
    }

    #[test]
    fn relying_party_requires_an_https_origin() {
        let state = StateStore::open(":memory:").unwrap();
        assert!(
            PasskeyService::new(state, "home.example", "http://home.example", "HomeKhelper")
                .is_err()
        );
    }

    #[test]
    fn passkey_listing_is_empty_and_deletion_rejects_an_invalid_identifier() {
        let state = StateStore::open(":memory:").unwrap();
        let service =
            PasskeyService::new(state, "home.example", "https://home.example", "HomeKhelper")
                .unwrap();
        let user = Uuid::new_v4();
        assert!(service.list_passkeys(user).unwrap().is_empty());
        assert!(service.delete_passkey(user, "not-a-uuid").is_err());
    }
}
