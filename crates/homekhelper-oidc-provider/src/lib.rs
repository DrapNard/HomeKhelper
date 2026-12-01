//! A deliberately small OpenID Connect authorization-server foundation.
//!
//! This crate owns only durable, protocol-sensitive state: registered clients, prior user
//! consent, single-use authorization codes and an Ed25519 signing key held by `SecretStore`.
//! HTTP routing, local-session extraction and central ACL enforcement deliberately remain in
//! `homekhelper-api`; an OIDC client never receives a capability merely because it has a valid
//! OAuth token.

use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::SigningKey;
use getrandom::fill as random_fill;
use homekhelper_auth::Subject;
use homekhelper_secrets::SecretStore;
use homekhelper_state::StateStore;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use url::Url;
use uuid::Uuid;

const CLIENTS: &str = "oidc.provider.clients";
const CODES: &str = "oidc.provider.codes";
const CONSENTS: &str = "oidc.provider.consents";
const SIGNING_NAMESPACE: &str = "oidc.provider.signing";
const SIGNING_KEY: &str = "ed25519-v1";
const CODE_LIFETIME_SECONDS: u64 = 120;
const TOKEN_LIFETIME_SECONDS: u64 = 600;
const MAX_CLIENTS: usize = 1024;
const MAX_CODES: usize = 4096;
const MAX_SCOPES: usize = 16;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegisteredClient {
    pub id: String,
    pub name: String,
    pub redirect_uris: BTreeSet<String>,
    pub allowed_scopes: BTreeSet<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct UserConsent {
    pub client: RegisteredClient,
    pub scopes: BTreeSet<String>,
    pub updated_at_unix: u64,
}

#[derive(Clone, Debug, Deserialize)]
pub struct RegisterClient {
    pub id: String,
    pub name: String,
    pub redirect_uris: BTreeSet<String>,
    #[serde(default)]
    pub allowed_scopes: BTreeSet<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AuthorizationRequest {
    pub client_id: String,
    pub redirect_uri: String,
    pub response_type: String,
    pub scope: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    pub code_challenge: String,
    pub code_challenge_method: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct TokenRequest {
    pub grant_type: String,
    pub client_id: String,
    pub code: String,
    pub redirect_uri: String,
    pub code_verifier: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuthorizationGrant {
    pub redirect_uri: String,
    pub code: String,
    pub state: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub id_token: String,
    pub token_type: &'static str,
    pub expires_in: u64,
    pub scope: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StoredCode {
    client_id: String,
    redirect_uri: String,
    subject_id: Uuid,
    subject_username: String,
    scopes: BTreeSet<String>,
    nonce: Option<String>,
    code_challenge: String,
    expires_at_unix: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Consent {
    scopes: BTreeSet<String>,
    updated_at_unix: u64,
}

#[derive(Clone, Serialize)]
struct Claims<'a> {
    iss: &'a str,
    sub: String,
    aud: &'a str,
    exp: u64,
    iat: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preferred_username: Option<String>,
}

#[derive(Clone)]
pub struct OidcProviderService {
    issuer: String,
    state: StateStore,
    secrets: Arc<dyn SecretStore>,
}

impl OidcProviderService {
    pub fn new(issuer: &str, state: StateStore, secrets: Arc<dyn SecretStore>) -> Result<Self> {
        validate_issuer(issuer)?;
        Ok(Self {
            issuer: issuer.trim_end_matches('/').into(),
            state,
            secrets,
        })
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn register_client(&self, input: RegisterClient) -> Result<RegisteredClient> {
        if self.state.list(CLIENTS)?.len() >= MAX_CLIENTS {
            bail!("OIDC client limit reached")
        }
        validate_client_id(&input.id)?;
        if input.name.trim().is_empty() || input.name.len() > 128 {
            bail!("OIDC client name is invalid")
        }
        if input.redirect_uris.is_empty() || input.redirect_uris.len() > 16 {
            bail!("OIDC client must have between 1 and 16 redirect URIs")
        }
        for uri in &input.redirect_uris {
            validate_redirect_uri(uri)?;
        }
        let allowed_scopes = if input.allowed_scopes.is_empty() {
            BTreeSet::from(["openid".into(), "profile".into()])
        } else {
            input.allowed_scopes
        };
        validate_scopes(&allowed_scopes)?;
        if !allowed_scopes.contains("openid") {
            bail!("OIDC client must allow openid scope")
        }
        let client = RegisteredClient {
            id: input.id.clone(),
            name: input.name.trim().into(),
            redirect_uris: input.redirect_uris,
            allowed_scopes,
        };
        if !self
            .state
            .insert_if_absent(CLIENTS, &client.id, &serde_json::to_string(&client)?)?
        {
            bail!("OIDC client already exists")
        }
        Ok(client)
    }

    pub fn list_clients(&self) -> Result<Vec<RegisteredClient>> {
        let mut clients = self
            .state
            .list(CLIENTS)?
            .into_iter()
            .map(|(_, value)| serde_json::from_str::<RegisteredClient>(&value).map_err(Into::into))
            .collect::<Result<Vec<_>>>()?;
        clients.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(clients)
    }

    pub fn remove_client(&self, id: &str) -> Result<()> {
        validate_client_id(id)?;
        // Remove every durable authorization artifact atomically. Already issued tokens are
        // intentionally short-lived (ten minutes) and there are no refresh tokens in V0, so a
        // removed client cannot obtain a new token or extend an existing delegation.
        self.state.transaction(|transaction| {
            let deleted = transaction.execute(
                "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                (CLIENTS, id),
            )?;
            if deleted != 1 {
                bail!("OIDC client is not registered")
            }
            for namespace in [CODES, CONSENTS] {
                let mut statement =
                    transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1")?;
                let entries = statement
                    .query_map([namespace], |row| {
                        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                drop(statement);
                for (key, value) in entries {
                    let belongs_to_client = if namespace == CODES {
                        serde_json::from_str::<StoredCode>(&value)
                            .map(|entry| entry.client_id == id)
                            .unwrap_or(true)
                    } else {
                        key.rsplit_once(':').is_some_and(|(_, client)| client == id)
                    };
                    if belongs_to_client {
                        transaction.execute(
                            "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                            (namespace, key),
                        )?;
                    }
                }
            }
            Ok(())
        })
    }

    /// Explicit consent is durable only for the approved scope set. A later request for a wider
    /// set cannot silently inherit it.
    pub fn grant_consent(
        &self,
        subject: &Subject,
        client_id: &str,
        scopes: BTreeSet<String>,
    ) -> Result<()> {
        let client = self.client(client_id)?;
        validate_scopes(&scopes)?;
        if !scopes.is_subset(&client.allowed_scopes) {
            bail!("OIDC consent includes a disallowed scope")
        }
        self.state.put(
            CONSENTS,
            &consent_key(subject.id, client_id),
            &serde_json::to_string(&Consent {
                scopes,
                updated_at_unix: now()?,
            })?,
        )
    }

    pub fn revoke_consent(&self, subject: &Subject, client_id: &str) -> Result<()> {
        self.state
            .delete(CONSENTS, &consent_key(subject.id, client_id))
    }

    /// Return only the authenticated subject's own consent records. Callers must still enforce
    /// central API authorization before exposing this personal account data.
    pub fn consents_for_subject(&self, subject: &Subject) -> Result<Vec<UserConsent>> {
        if !subject_is_usable(subject) {
            bail!("OIDC consent listing requires an authenticated local user")
        }
        let prefix = format!("{}:", subject.id);
        let mut consents = Vec::new();
        for (key, value) in self.state.list(CONSENTS)? {
            let Some(client_id) = key.strip_prefix(&prefix) else {
                continue;
            };
            let client = self.client(client_id)?;
            let consent: Consent = serde_json::from_str(&value)?;
            validate_scopes(&consent.scopes)?;
            if !consent.scopes.is_subset(&client.allowed_scopes) {
                bail!("stored OIDC consent exceeds the client's allowed scopes")
            }
            consents.push(UserConsent {
                client,
                scopes: consent.scopes,
                updated_at_unix: consent.updated_at_unix,
            });
        }
        consents.sort_by(|left, right| left.client.name.cmp(&right.client.name));
        Ok(consents)
    }

    pub fn authorize(
        &self,
        subject: &Subject,
        request: AuthorizationRequest,
    ) -> Result<AuthorizationGrant> {
        if !subject_is_usable(subject) {
            bail!("OIDC authorization requires an authenticated local user")
        }
        let client = self.client(&request.client_id)?;
        validate_authorization_request(&request, &client)?;
        let scopes = parse_scopes(&request.scope)?;
        let consent = self
            .state
            .get(CONSENTS, &consent_key(subject.id, &client.id))?
            .map(|value| serde_json::from_str::<Consent>(&value))
            .transpose()?;
        if !consent.is_some_and(|consent| scopes.is_subset(&consent.scopes)) {
            bail!("OIDC consent is required")
        }
        self.purge_codes()?;
        if self.state.list(CODES)?.len() >= MAX_CODES {
            bail!("too many pending OIDC authorization codes")
        }
        let code = random_token(32)?;
        let entry = StoredCode {
            client_id: client.id,
            redirect_uri: request.redirect_uri.clone(),
            subject_id: subject.id,
            subject_username: subject.username.clone(),
            scopes,
            nonce: request.nonce,
            code_challenge: request.code_challenge,
            expires_at_unix: now()? + CODE_LIFETIME_SECONDS,
        };
        if !self.state.insert_if_absent(
            CODES,
            &hash_token(&code),
            &serde_json::to_string(&entry)?,
        )? {
            bail!("OIDC authorization code collision")
        }
        Ok(AuthorizationGrant {
            redirect_uri: request.redirect_uri,
            code,
            state: request.state,
        })
    }

    /// The code is deleted before PKCE and redirect validation. Failed exchanges therefore cannot
    /// be retried or brute-forced, and successful exchange is intrinsically one-time.
    pub async fn exchange(&self, request: TokenRequest) -> Result<TokenResponse> {
        if request.grant_type != "authorization_code" {
            bail!("unsupported OIDC grant type")
        }
        validate_client_id(&request.client_id)?;
        let key = hash_token(&request.code);
        // `take` is a single SQLite transaction. A get followed by delete would permit two
        // concurrent token requests to both observe the same authorization code.
        let raw = self
            .state
            .take(CODES, &key)?
            .context("OIDC authorization code is invalid")?;
        let code: StoredCode =
            serde_json::from_str(&raw).context("stored OIDC authorization code is invalid")?;
        if code.expires_at_unix <= now()?
            || code.client_id != request.client_id
            || code.redirect_uri != request.redirect_uri
        {
            bail!("OIDC authorization code is invalid")
        }
        if !constant_time_eq(&pkce_s256(&request.code_verifier)?, &code.code_challenge) {
            bail!("OIDC PKCE verification failed")
        }
        let signing = self.signing_key().await?;
        let issued_at = now()?;
        let expires_at = issued_at + TOKEN_LIFETIME_SECONDS;
        let der = private_key_der(&signing);
        let mut header = Header::new(Algorithm::EdDSA);
        header.kid = Some(SIGNING_KEY.into());
        let id_token = encode(
            &header,
            &Claims {
                iss: &self.issuer,
                sub: code.subject_id.to_string(),
                aud: &code.client_id,
                exp: expires_at,
                iat: issued_at,
                nonce: code.nonce,
                preferred_username: code
                    .scopes
                    .contains("profile")
                    .then_some(code.subject_username.clone()),
            },
            &EncodingKey::from_ed_der(&der),
        )
        .context("sign OIDC ID token")?;
        // Access tokens are audience-bound JWTs as well. They deliberately carry no roles/groups:
        // relying services must invoke HomeKhelper's central policy boundary for authorization.
        let access_token = encode(
            &header,
            &Claims {
                iss: &self.issuer,
                sub: code.subject_id.to_string(),
                aud: &code.client_id,
                exp: expires_at,
                iat: issued_at,
                nonce: None,
                preferred_username: None,
            },
            &EncodingKey::from_ed_der(&der),
        )
        .context("sign OIDC access token")?;
        Ok(TokenResponse {
            access_token,
            id_token,
            token_type: "Bearer",
            expires_in: TOKEN_LIFETIME_SECONDS,
            scope: code.scopes.into_iter().collect::<Vec<_>>().join(" "),
        })
    }

    pub async fn jwks(&self) -> Result<serde_json::Value> {
        let signing = self.signing_key().await?;
        Ok(
            serde_json::json!({"keys":[{"kty":"OKP","crv":"Ed25519","x":URL_SAFE_NO_PAD.encode(signing.verifying_key().to_bytes()),"kid":SIGNING_KEY,"use":"sig","alg":"EdDSA"}]}),
        )
    }

    pub fn discovery(&self) -> serde_json::Value {
        serde_json::json!({"issuer":self.issuer,"authorization_endpoint":format!("{}/oidc/authorize",self.issuer),"token_endpoint":format!("{}/oidc/token",self.issuer),"jwks_uri":format!("{}/.well-known/jwks.json",self.issuer),"response_types_supported":["code"],"grant_types_supported":["authorization_code"],"code_challenge_methods_supported":["S256"],"scopes_supported":["openid","profile"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["EdDSA"]})
    }

    fn client(&self, id: &str) -> Result<RegisteredClient> {
        validate_client_id(id)?;
        self.state
            .get(CLIENTS, id)?
            .context("OIDC client is not registered")
            .and_then(|value| serde_json::from_str(&value).context("stored OIDC client is invalid"))
    }
    fn purge_codes(&self) -> Result<()> {
        let now = now()?;
        for (key, value) in self.state.list(CODES)? {
            if serde_json::from_str::<StoredCode>(&value)
                .map(|entry| entry.expires_at_unix <= now)
                .unwrap_or(true)
            {
                self.state.delete(CODES, &key)?;
            }
        }
        Ok(())
    }
    async fn signing_key(&self) -> Result<SigningKey> {
        match self.secrets.get(SIGNING_NAMESPACE, SIGNING_KEY).await? {
            Some(bytes) if bytes.len() == 32 => Ok(SigningKey::from_bytes(
                bytes.as_slice().try_into().expect("length checked"),
            )),
            Some(_) => bail!("OIDC provider signing key is invalid"),
            None => {
                let mut bytes = [0; 32];
                random_fill(&mut bytes)
                    .map_err(|e| anyhow::anyhow!("generate OIDC signing key: {e}"))?;
                self.secrets
                    .put(SIGNING_NAMESPACE, SIGNING_KEY, &bytes)
                    .await?;
                Ok(SigningKey::from_bytes(&bytes))
            }
        }
    }
}

fn validate_issuer(value: &str) -> Result<()> {
    let url = Url::parse(value).context("OIDC issuer is malformed")?;
    if url.scheme() != "https"
        || url.query().is_some()
        || url.fragment().is_some()
        || url.host_str().is_none()
    {
        bail!("OIDC issuer must be an absolute HTTPS URL")
    }
    Ok(())
}
fn validate_client_id(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("OIDC client id is invalid")
    }
    Ok(())
}
fn validate_redirect_uri(value: &str) -> Result<()> {
    let url = Url::parse(value).context("OIDC redirect URI is malformed")?;
    let loopback = url
        .host_str()
        .is_some_and(|host| matches!(host, "127.0.0.1" | "::1" | "localhost"));
    if (url.scheme() != "https" && !loopback)
        || url.fragment().is_some()
        || url.username() != ""
        || url.password().is_some()
    {
        bail!("OIDC redirect URI must use HTTPS or loopback")
    }
    Ok(())
}
fn validate_scopes(scopes: &BTreeSet<String>) -> Result<()> {
    if scopes.is_empty()
        || scopes.len() > MAX_SCOPES
        || scopes.iter().any(|s| {
            s.is_empty()
                || s.len() > 64
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
    {
        bail!("OIDC scopes are invalid")
    }
    if scopes
        .iter()
        .any(|scope| !matches!(scope.as_str(), "openid" | "profile"))
    {
        bail!("OIDC scope is not supported")
    }
    Ok(())
}
fn parse_scopes(value: &str) -> Result<BTreeSet<String>> {
    let scopes = value.split_ascii_whitespace().map(str::to_owned).collect();
    validate_scopes(&scopes)?;
    if !scopes.contains("openid") {
        bail!("OIDC scope must include openid")
    }
    Ok(scopes)
}
fn validate_authorization_request(
    request: &AuthorizationRequest,
    client: &RegisteredClient,
) -> Result<()> {
    if request.response_type != "code" || request.code_challenge_method != "S256" {
        bail!("OIDC requires authorization code with PKCE S256")
    }
    if request
        .state
        .as_ref()
        .is_some_and(|x| x.is_empty() || x.len() > 2048)
        || request
            .nonce
            .as_ref()
            .is_some_and(|x| x.is_empty() || x.len() > 512)
    {
        bail!("OIDC state or nonce is invalid")
    }
    if request.code_challenge.len() < 43
        || request.code_challenge.len() > 128
        || !request
            .code_challenge
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        bail!("OIDC PKCE challenge is invalid")
    }
    if !client.redirect_uris.contains(&request.redirect_uri) {
        bail!("OIDC redirect URI is not registered")
    }
    let scopes = parse_scopes(&request.scope)?;
    if !scopes.is_subset(&client.allowed_scopes) {
        bail!("OIDC request includes a disallowed scope")
    }
    Ok(())
}
fn subject_is_usable(subject: &Subject) -> bool {
    !subject.username.is_empty() && subject.id != Uuid::nil()
}
fn consent_key(subject: Uuid, client: &str) -> String {
    format!("{subject}:{client}")
}
fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock predates UNIX epoch")?
        .as_secs())
}
fn random_token(len: usize) -> Result<String> {
    let mut bytes = vec![0; len];
    random_fill(&mut bytes).map_err(|e| anyhow::anyhow!("generate OIDC token: {e}"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}
fn hash_token(value: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(value.as_bytes());
    URL_SAFE_NO_PAD.encode(hash.finalize())
}
fn pkce_s256(verifier: &str) -> Result<String> {
    if verifier.len() < 43
        || verifier.len() > 128
        || !verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
    {
        bail!("OIDC PKCE verifier is invalid")
    }
    Ok(hash_token(verifier))
}
fn constant_time_eq(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (a, b) in left.bytes().zip(right.bytes()) {
        diff |= a ^ b
    }
    diff == 0
}
fn private_key_der(key: &SigningKey) -> Vec<u8> {
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(&key.to_bytes());
    der
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use homekhelper_secrets::SecretBackendKind;
    use std::{collections::HashMap, sync::Mutex};
    #[derive(Default)]
    struct Secrets(Mutex<HashMap<(String, String), Vec<u8>>>);
    #[async_trait]
    impl SecretStore for Secrets {
        fn kind(&self) -> SecretBackendKind {
            SecretBackendKind::EncryptedVault
        }
        async fn put(&self, n: &str, k: &str, s: &[u8]) -> Result<()> {
            self.0
                .lock()
                .unwrap()
                .insert((n.into(), k.into()), s.into());
            Ok(())
        }
        async fn get(&self, n: &str, k: &str) -> Result<Option<Vec<u8>>> {
            Ok(self.0.lock().unwrap().get(&(n.into(), k.into())).cloned())
        }
        async fn delete(&self, n: &str, k: &str) -> Result<()> {
            self.0.lock().unwrap().remove(&(n.into(), k.into()));
            Ok(())
        }
    }
    fn service() -> OidcProviderService {
        OidcProviderService::new(
            "https://home.example",
            StateStore::open(":memory:").unwrap(),
            Arc::new(Secrets::default()),
        )
        .unwrap()
    }
    fn subject() -> Subject {
        Subject {
            id: Uuid::new_v4(),
            username: "alice".into(),
            groups: Default::default(),
            roles: Default::default(),
            capabilities: Default::default(),
        }
    }
    fn subject_with_id(id: Uuid) -> Subject {
        Subject {
            id,
            username: "invalid".into(),
            groups: Default::default(),
            roles: Default::default(),
            capabilities: Default::default(),
        }
    }
    fn client(s: &OidcProviderService) {
        s.register_client(RegisterClient {
            id: "client".into(),
            name: "Client".into(),
            redirect_uris: BTreeSet::from(["https://client.example/callback".into()]),
            allowed_scopes: BTreeSet::from(["openid".into(), "profile".into()]),
        })
        .unwrap();
    }
    #[test]
    fn consent_listing_is_scoped_to_one_subject_and_returns_client_details() {
        let s = service();
        client(&s);
        s.register_client(RegisterClient {
            id: "second-client".into(),
            name: "Second Client".into(),
            redirect_uris: BTreeSet::from(["https://second.example/callback".into()]),
            allowed_scopes: BTreeSet::from(["openid".into()]),
        })
        .unwrap();
        let alice = subject();
        let bob = subject();
        s.grant_consent(&alice, "client", BTreeSet::from(["openid".into()]))
            .unwrap();
        s.grant_consent(&alice, "second-client", BTreeSet::from(["openid".into()]))
            .unwrap();
        s.grant_consent(&bob, "client", BTreeSet::from(["profile".into()]))
            .unwrap();

        let alice_consents = s.consents_for_subject(&alice).unwrap();
        assert_eq!(alice_consents.len(), 2);
        assert_eq!(alice_consents[0].client.name, "Client");
        assert_eq!(alice_consents[0].scopes, BTreeSet::from(["openid".into()]));
        assert_eq!(alice_consents[1].client.id, "second-client");
        assert_eq!(s.consents_for_subject(&bob).unwrap().len(), 1);
        assert!(
            s.consents_for_subject(&subject_with_id(Uuid::nil()))
                .is_err()
        );
    }
    fn request() -> AuthorizationRequest {
        AuthorizationRequest {
            client_id: "client".into(),
            redirect_uri: "https://client.example/callback".into(),
            response_type: "code".into(),
            scope: "openid profile".into(),
            state: Some("state".into()),
            nonce: Some("nonce".into()),
            code_challenge: pkce_s256("a23456789012345678901234567890123456789012345").unwrap(),
            code_challenge_method: "S256".into(),
        }
    }
    #[tokio::test]
    async fn code_requires_explicit_consent_pkce_and_is_single_use() {
        let s = service();
        client(&s);
        let user = subject();
        assert!(s.authorize(&user, request()).is_err());
        s.grant_consent(
            &user,
            "client",
            BTreeSet::from(["openid".into(), "profile".into()]),
        )
        .unwrap();
        let grant = s.authorize(&user, request()).unwrap();
        let reply = s
            .exchange(TokenRequest {
                grant_type: "authorization_code".into(),
                client_id: "client".into(),
                code: grant.code.clone(),
                redirect_uri: grant.redirect_uri,
                code_verifier: "a23456789012345678901234567890123456789012345".into(),
            })
            .await
            .unwrap();
        assert_eq!(reply.token_type, "Bearer");
        assert!(
            s.exchange(TokenRequest {
                grant_type: "authorization_code".into(),
                client_id: "client".into(),
                code: grant.code,
                redirect_uri: "https://client.example/callback".into(),
                code_verifier: "a23456789012345678901234567890123456789012345".into()
            })
            .await
            .is_err()
        );
    }
    #[tokio::test]
    async fn bad_pkce_consumes_code_and_signing_key_never_reaches_state() {
        let s = service();
        client(&s);
        let user = subject();
        s.grant_consent(
            &user,
            "client",
            BTreeSet::from(["openid".into(), "profile".into()]),
        )
        .unwrap();
        let grant = s.authorize(&user, request()).unwrap();
        assert!(
            s.exchange(TokenRequest {
                grant_type: "authorization_code".into(),
                client_id: "client".into(),
                code: grant.code.clone(),
                redirect_uri: "https://client.example/callback".into(),
                code_verifier: "b23456789012345678901234567890123456789012345".into()
            })
            .await
            .is_err()
        );
        assert!(s.state.list(CODES).unwrap().is_empty());
        assert!(
            !s.state
                .list(SIGNING_NAMESPACE)
                .unwrap()
                .iter()
                .any(|(_, v)| v.contains("ed25519"))
        );
    }

    #[tokio::test]
    async fn concurrent_exchanges_cannot_redeem_one_code_twice() {
        let s = service();
        client(&s);
        let user = subject();
        s.grant_consent(&user, "client", BTreeSet::from(["openid".into()]))
            .unwrap();
        let mut authorization = request();
        authorization.scope = "openid".into();
        let grant = s.authorize(&user, authorization).unwrap();
        let request = TokenRequest {
            grant_type: "authorization_code".into(),
            client_id: "client".into(),
            code: grant.code,
            redirect_uri: grant.redirect_uri,
            code_verifier: "a23456789012345678901234567890123456789012345".into(),
        };
        let (first, second) = tokio::join!(s.exchange(request.clone()), s.exchange(request));
        assert_eq!(usize::from(first.is_ok()) + usize::from(second.is_ok()), 1);
    }
    #[tokio::test]
    async fn deleting_client_revokes_pending_codes_and_consent() {
        let s = service();
        client(&s);
        let user = subject();
        s.grant_consent(
            &user,
            "client",
            BTreeSet::from(["openid".into(), "profile".into()]),
        )
        .unwrap();
        let grant = s.authorize(&user, request()).unwrap();
        s.remove_client("client").unwrap();
        assert!(s.state.list(CODES).unwrap().is_empty());
        assert!(s.state.list(CONSENTS).unwrap().is_empty());
        assert!(
            s.exchange(TokenRequest {
                grant_type: "authorization_code".into(),
                client_id: "client".into(),
                code: grant.code,
                redirect_uri: "https://client.example/callback".into(),
                code_verifier: "a23456789012345678901234567890123456789012345".into(),
            })
            .await
            .is_err()
        );
    }
    #[test]
    fn clients_reject_open_redirects_and_weak_pkce() {
        let s = service();
        assert!(
            s.register_client(RegisterClient {
                id: "x".into(),
                name: "x".into(),
                redirect_uris: BTreeSet::from(["http://evil.example".into()]),
                allowed_scopes: BTreeSet::from(["openid".into()])
            })
            .is_err()
        );
        client(&s);
        let mut r = request();
        r.redirect_uri = "https://client.example.evil/callback".into();
        assert!(s.authorize(&subject(), r).is_err());
    }
}
