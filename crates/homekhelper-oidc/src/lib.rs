use anyhow::{Context, Result, bail};
use getrandom::fill as random_fill;
use homekhelper_secrets::SecretStore;
use homekhelper_state::StateStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const OIDC_STATE_NAMESPACE: &str = "oidc.authorization-state";
const OIDC_PENDING_SECRET_NAMESPACE: &str = "oidc.pending";
const OIDC_STATE_LIFETIME: Duration = Duration::from_secs(10 * 60);

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OidcProviderConfig {
    pub id: String,
    pub issuer: String,
    pub client_id: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub redirect_uri: String,
    /// A SecretStore key; the secret itself is intentionally not serializable here.
    pub client_secret_key: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AuthorizationStart {
    pub authorization_url: String,
    pub state: String,
    pub expires_at_unix: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct PendingAuthorization {
    provider_id: String,
    expires_at_unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizationCompletion {
    pub provider_id: String,
    pub code_verifier: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct OidcClaims {
    pub subject: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExternalIdentity {
    pub issuer: String,
    pub subject: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub groups: Vec<String>,
}

pub struct OidcService {
    state: StateStore,
    secrets: Arc<dyn SecretStore>,
}

impl OidcService {
    pub fn new(state: StateStore, secrets: Arc<dyn SecretStore>) -> Self {
        Self { state, secrets }
    }

    pub async fn begin_authorization(
        &self,
        provider: &OidcProviderConfig,
    ) -> Result<AuthorizationStart> {
        validate_provider(provider)?;
        let state = random_token()?;
        let verifier = random_verifier()?;
        let state_key = token_hash(&state);
        let expires_at_unix = now_unix()? + OIDC_STATE_LIFETIME.as_secs();
        self.secrets
            .put(
                OIDC_PENDING_SECRET_NAMESPACE,
                &state_key,
                verifier.as_bytes(),
            )
            .await
            .context("store OIDC PKCE verifier")?;
        let pending = PendingAuthorization {
            provider_id: provider.id.clone(),
            expires_at_unix,
        };
        let inserted = match self.state.insert_if_absent(
            OIDC_STATE_NAMESPACE,
            &state_key,
            &serde_json::to_string(&pending)?,
        ) {
            Ok(inserted) => inserted,
            Err(error) => {
                let _ = self
                    .secrets
                    .delete(OIDC_PENDING_SECRET_NAMESPACE, &state_key)
                    .await;
                return Err(error);
            }
        };
        if !inserted {
            let _ = self
                .secrets
                .delete(OIDC_PENDING_SECRET_NAMESPACE, &state_key)
                .await;
            bail!("OIDC authorization state collision")
        }
        Ok(AuthorizationStart {
            authorization_url: authorization_url(provider, &state, &pkce_challenge(&verifier))?,
            state,
            expires_at_unix,
        })
    }

    /// Consume an authorization state once. The associated PKCE verifier is stored in
    /// SecretStore, never SQLite, and is deleted before this method returns.
    pub async fn consume_authorization_state(
        &self,
        state: &str,
    ) -> Result<AuthorizationCompletion> {
        let state_key = token_hash(state);
        let pending = self
            .state
            .get(OIDC_STATE_NAMESPACE, &state_key)?
            .context("unknown OIDC authorization state")?;
        self.state.delete(OIDC_STATE_NAMESPACE, &state_key)?;
        let verifier = self
            .secrets
            .get(OIDC_PENDING_SECRET_NAMESPACE, &state_key)
            .await
            .context("load OIDC PKCE verifier")?;
        self.secrets
            .delete(OIDC_PENDING_SECRET_NAMESPACE, &state_key)
            .await
            .context("delete OIDC PKCE verifier")?;
        let pending: PendingAuthorization = serde_json::from_str(&pending)?;
        if pending.expires_at_unix <= now_unix()? {
            bail!("OIDC authorization state has expired")
        }
        let verifier = verifier.context("OIDC PKCE verifier is missing")?;
        let verifier = String::from_utf8(verifier).context("OIDC PKCE verifier was not UTF-8")?;
        if !valid_verifier(&verifier) {
            bail!("OIDC PKCE verifier is invalid")
        }
        Ok(AuthorizationCompletion {
            provider_id: pending.provider_id,
            code_verifier: verifier,
        })
    }

    pub fn map_identity(
        provider: &OidcProviderConfig,
        claims: OidcClaims,
    ) -> Result<ExternalIdentity> {
        validate_provider(provider)?;
        if claims.subject.trim().is_empty() || claims.subject.len() > 255 {
            bail!("OIDC subject is invalid")
        }
        let groups = claims
            .groups
            .into_iter()
            .map(|group| external_group(&provider.id, &group))
            .collect::<Result<Vec<_>>>()?;
        Ok(ExternalIdentity {
            issuer: provider.issuer.clone(),
            subject: claims.subject,
            display_name: claims.display_name,
            email: claims.email,
            groups,
        })
    }
}

pub fn validate_provider(provider: &OidcProviderConfig) -> Result<()> {
    if !portable_identifier(&provider.id) {
        bail!("OIDC provider id must be a portable identifier")
    }
    for (label, url) in [
        ("issuer", &provider.issuer),
        ("authorization endpoint", &provider.authorization_endpoint),
        ("token endpoint", &provider.token_endpoint),
    ] {
        validate_https_url(label, url)?;
    }
    validate_redirect_uri(&provider.redirect_uri)?;
    if provider.client_id.trim().is_empty() || provider.client_id.len() > 512 {
        bail!("OIDC client id is invalid")
    }
    if let Some(key) = &provider.client_secret_key
        && !portable_identifier(key)
    {
        bail!("OIDC client secret key must be a portable SecretStore key")
    }
    Ok(())
}

fn authorization_url(
    provider: &OidcProviderConfig,
    state: &str,
    challenge: &str,
) -> Result<String> {
    let query = BTreeMap::from([
        ("client_id", provider.client_id.as_str()),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
        ("redirect_uri", provider.redirect_uri.as_str()),
        ("response_type", "code"),
        ("scope", "openid profile email"),
        ("state", state),
    ]);
    let encoded = query
        .into_iter()
        .map(|(key, value)| format!("{key}={}", percent_encode(value)))
        .collect::<Vec<_>>()
        .join("&");
    let separator = if provider.authorization_endpoint.contains('?') {
        "&"
    } else {
        "?"
    };
    Ok(format!(
        "{}{separator}{encoded}",
        provider.authorization_endpoint
    ))
}

fn external_group(provider_id: &str, group: &str) -> Result<String> {
    let group = group.trim().to_ascii_lowercase();
    if !portable_identifier(&group) {
        bail!("OIDC group claim is not portable")
    }
    let value = format!("oidc:{provider_id}:{group}");
    if value.len() > 96 {
        bail!("OIDC namespaced group is too long")
    }
    Ok(value)
}

fn validate_https_url(label: &str, value: &str) -> Result<()> {
    if !value.starts_with("https://")
        || value.len() > 2048
        || value.contains(char::is_whitespace)
        || value.contains(['#'])
        || value[8..].is_empty()
    {
        bail!("OIDC {label} must be a safe HTTPS URL")
    }
    Ok(())
}

fn validate_redirect_uri(value: &str) -> Result<()> {
    if value.starts_with("https://") {
        return validate_https_url("redirect URI", value);
    }
    if value.starts_with("http://127.0.0.1/") || value.starts_with("http://localhost/") {
        return Ok(());
    }
    bail!("OIDC redirect URI must use HTTPS or a local loopback callback")
}

fn portable_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
}

fn random_token() -> Result<String> {
    let mut bytes = [0_u8; 32];
    random_fill(&mut bytes).map_err(|error| anyhow::anyhow!("generate OIDC token: {error}"))?;
    Ok(hex(&bytes))
}

fn random_verifier() -> Result<String> {
    let mut bytes = [0_u8; 48];
    random_fill(&mut bytes).map_err(|error| anyhow::anyhow!("generate PKCE verifier: {error}"))?;
    Ok(base64_url(&bytes))
}

fn valid_verifier(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~'))
}

fn pkce_challenge(verifier: &str) -> String {
    base64_url(&Sha256::digest(verifier.as_bytes()))
}

fn token_hash(token: &str) -> String {
    hex(&Sha256::digest(token.as_bytes()))
}

fn now_unix() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut value = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        value.push(HEX[(byte >> 4) as usize] as char);
        value.push(HEX[(byte & 0xf) as usize] as char);
    }
    value
}

fn base64_url(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let value = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        output.push(TABLE[((value >> 18) & 0x3f) as usize] as char);
        output.push(TABLE[((value >> 12) & 0x3f) as usize] as char);
        if chunk.len() >= 2 {
            output.push(TABLE[((value >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() == 3 {
            output.push(TABLE[(value & 0x3f) as usize] as char);
        }
    }
    output
}

fn percent_encode(value: &str) -> String {
    value
        .bytes()
        .flat_map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                vec![byte as char]
            }
            _ => format!("%{byte:02X}").chars().collect(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use homekhelper_secrets::SecretBackendKind;
    use std::{collections::HashMap, sync::Mutex};

    #[derive(Default)]
    struct TestSecrets(Mutex<HashMap<(String, String), Vec<u8>>>);

    #[async_trait]
    impl SecretStore for TestSecrets {
        fn kind(&self) -> SecretBackendKind {
            SecretBackendKind::EncryptedVault
        }
        async fn put(&self, namespace: &str, key: &str, secret: &[u8]) -> Result<()> {
            self.0
                .lock()
                .unwrap()
                .insert((namespace.into(), key.into()), secret.into());
            Ok(())
        }
        async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
            Ok(self
                .0
                .lock()
                .unwrap()
                .get(&(namespace.into(), key.into()))
                .cloned())
        }
        async fn delete(&self, namespace: &str, key: &str) -> Result<()> {
            self.0
                .lock()
                .unwrap()
                .remove(&(namespace.into(), key.into()));
            Ok(())
        }
    }

    fn provider() -> OidcProviderConfig {
        OidcProviderConfig {
            id: "authentik".into(),
            issuer: "https://id.example".into(),
            client_id: "homekhelper".into(),
            authorization_endpoint: "https://id.example/authorize".into(),
            token_endpoint: "https://id.example/token".into(),
            redirect_uri: "https://home.example/api/v1/oidc/callback".into(),
            client_secret_key: Some("oidc.authentik".into()),
        }
    }

    #[tokio::test]
    async fn state_is_single_use_and_pkce_verifier_never_enters_sqlite() {
        let state = StateStore::open(":memory:").unwrap();
        let secrets = Arc::new(TestSecrets::default());
        let service = OidcService::new(state.clone(), secrets);
        let start = service.begin_authorization(&provider()).await.unwrap();
        assert!(
            start
                .authorization_url
                .contains("code_challenge_method=S256")
        );
        assert!(
            !state.list(OIDC_STATE_NAMESPACE).unwrap()[0]
                .1
                .contains("code_verifier")
        );
        let completion = service
            .consume_authorization_state(&start.state)
            .await
            .unwrap();
        assert!(valid_verifier(&completion.code_verifier));
        assert!(
            service
                .consume_authorization_state(&start.state)
                .await
                .is_err()
        );
    }

    #[test]
    fn invalid_state_and_pkce_or_provider_inputs_are_rejected() {
        let mut invalid = provider();
        invalid.authorization_endpoint = "http://id.example/authorize".into();
        assert!(validate_provider(&invalid).is_err());
        assert_ne!(
            pkce_challenge("first-verifier-that-is-long-enough-to-be-valid-1234"),
            pkce_challenge("second-verifier-that-is-long-enough-to-be-valid-123")
        );
    }

    #[test]
    fn claims_map_to_namespaced_groups_without_admin_elevation() {
        let identity = OidcService::map_identity(
            &provider(),
            OidcClaims {
                subject: "user-123".into(),
                display_name: Some("Alice".into()),
                email: None,
                groups: vec!["family".into()],
            },
        )
        .unwrap();
        assert_eq!(identity.groups, vec!["oidc:authentik:family"]);
        assert!(!identity.groups.iter().any(|group| group.contains("admin")));
    }
}
