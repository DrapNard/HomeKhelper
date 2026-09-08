use anyhow::{Context, Result, bail};
use async_trait::async_trait;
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
const OIDC_DISCOVERY_SUFFIX: &str = "/.well-known/openid-configuration";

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

/// The subset of OpenID Connect discovery metadata HomeKhelper needs. Metadata is validated
/// before it becomes provider configuration; it is not trusted merely because an HTTPS request
/// returned JSON.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct OidcDiscoveryDocument {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub userinfo_endpoint: Option<String>,
}

/// A token response deliberately has no `Serialize` implementation. Callers must validate the
/// ID token before deriving an identity, and must never put token values into API responses/logs.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct OidcTokenResponse {
    pub access_token: String,
    pub id_token: String,
    pub token_type: String,
    pub expires_in: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizationCodeExchange {
    pub code: String,
    pub code_verifier: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub client_secret: Option<Vec<u8>>,
}

/// HTTP is abstracted so protocol validation is unit-tested without making network calls. The
/// production client refuses redirects, preventing an issuer endpoint from redirecting an
/// administrator-configured request to another host.
#[async_trait]
pub trait OidcHttpClient: Send + Sync {
    async fn discover(&self, url: &str) -> Result<OidcDiscoveryDocument>;
    async fn exchange_code(
        &self,
        endpoint: &str,
        request: AuthorizationCodeExchange,
    ) -> Result<OidcTokenResponse>;
}

#[derive(Clone)]
pub struct ReqwestOidcHttpClient {
    client: reqwest::Client,
}

impl ReqwestOidcHttpClient {
    pub fn new() -> Result<Self> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true)
            .build()
            .context("create OIDC HTTP client")?;
        Ok(Self { client })
    }
}

#[async_trait]
impl OidcHttpClient for ReqwestOidcHttpClient {
    async fn discover(&self, url: &str) -> Result<OidcDiscoveryDocument> {
        validate_https_url("discovery URL", url)?;
        self.client
            .get(url)
            .send()
            .await
            .context("request OIDC discovery document")?
            .error_for_status()
            .context("OIDC discovery endpoint returned an error")?
            .json()
            .await
            .context("decode OIDC discovery document")
    }

    async fn exchange_code(
        &self,
        endpoint: &str,
        request: AuthorizationCodeExchange,
    ) -> Result<OidcTokenResponse> {
        validate_https_url("token endpoint", endpoint)?;
        let mut form = vec![
            ("grant_type", "authorization_code".to_owned()),
            ("code", request.code),
            ("code_verifier", request.code_verifier),
            ("client_id", request.client_id),
            ("redirect_uri", request.redirect_uri),
        ];
        if let Some(secret) = request.client_secret {
            let secret = String::from_utf8(secret).context("OIDC client secret was not UTF-8")?;
            form.push(("client_secret", secret));
        }
        let response: OidcTokenResponse = self
            .client
            .post(endpoint)
            .form(&form)
            .send()
            .await
            .context("exchange OIDC authorization code")?
            .error_for_status()
            .context("OIDC token endpoint returned an error")?
            .json()
            .await
            .context("decode OIDC token response")?;
        validate_token_response(&response)?;
        Ok(response)
    }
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

    /// Resolve an administrator-supplied issuer through its standard discovery document. The
    /// returned endpoints are accepted only when the discovery issuer exactly matches the issuer
    /// requested by the administrator (apart from a harmless trailing slash).
    pub async fn discover_provider(
        http: &dyn OidcHttpClient,
        id: String,
        issuer: String,
        client_id: String,
        redirect_uri: String,
        client_secret_key: Option<String>,
    ) -> Result<OidcProviderConfig> {
        validate_https_url("issuer", &issuer)?;
        let discovery_url = format!("{}{}", issuer.trim_end_matches('/'), OIDC_DISCOVERY_SUFFIX);
        let discovery = http.discover(&discovery_url).await?;
        if normalize_issuer(&discovery.issuer) != normalize_issuer(&issuer) {
            bail!("OIDC discovery issuer does not match the configured issuer")
        }
        let provider = OidcProviderConfig {
            id,
            issuer: discovery.issuer,
            client_id,
            authorization_endpoint: discovery.authorization_endpoint,
            token_endpoint: discovery.token_endpoint,
            redirect_uri,
            client_secret_key,
        };
        validate_provider(&provider)?;
        validate_https_url("JWKS URI", &discovery.jwks_uri)?;
        if let Some(userinfo_endpoint) = discovery.userinfo_endpoint {
            validate_https_url("UserInfo endpoint", &userinfo_endpoint)?;
        }
        Ok(provider)
    }

    /// Consume a single-use authorization state and exchange its code with the configured
    /// provider. The token response is intentionally not treated as an authenticated identity;
    /// callers must validate its ID token signature, issuer, audience, nonce, and expiration.
    pub async fn exchange_authorization_code(
        &self,
        http: &dyn OidcHttpClient,
        provider: &OidcProviderConfig,
        state: &str,
        code: &str,
    ) -> Result<OidcTokenResponse> {
        validate_provider(provider)?;
        validate_authorization_code(code)?;
        let completion = self.consume_authorization_state(state).await?;
        if completion.provider_id != provider.id {
            bail!("OIDC authorization state belongs to another provider")
        }
        let client_secret = match &provider.client_secret_key {
            Some(key) => Some(
                self.secrets
                    .get("oidc.client-secret", key)
                    .await
                    .context("load OIDC client secret")?
                    .context("OIDC client secret is missing")?,
            ),
            None => None,
        };
        let response = http
            .exchange_code(
                &provider.token_endpoint,
                AuthorizationCodeExchange {
                    code: code.into(),
                    code_verifier: completion.code_verifier,
                    client_id: provider.client_id.clone(),
                    redirect_uri: provider.redirect_uri.clone(),
                    client_secret,
                },
            )
            .await?;
        validate_token_response(&response)?;
        Ok(response)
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

fn normalize_issuer(value: &str) -> &str {
    value.trim_end_matches('/')
}

fn validate_authorization_code(code: &str) -> Result<()> {
    if code.is_empty()
        || code.len() > 4096
        || code
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        bail!("OIDC authorization code is invalid")
    }
    Ok(())
}

fn validate_token_response(response: &OidcTokenResponse) -> Result<()> {
    if response.access_token.is_empty()
        || response.access_token.len() > 16 * 1024
        || response.id_token.is_empty()
        || response.id_token.len() > 16 * 1024
        || !response.token_type.eq_ignore_ascii_case("bearer")
    {
        bail!("OIDC token response is invalid")
    }
    Ok(())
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
    if value.len() > 2048 || value.contains(char::is_whitespace) {
        bail!("OIDC {label} must be a safe HTTPS URL")
    }
    let parsed = url::Url::parse(value).context("OIDC URL is malformed")?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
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

    struct TestHttp {
        discovery: OidcDiscoveryDocument,
        exchange: Mutex<Option<AuthorizationCodeExchange>>,
    }

    #[async_trait]
    impl OidcHttpClient for TestHttp {
        async fn discover(&self, _: &str) -> Result<OidcDiscoveryDocument> {
            Ok(self.discovery.clone())
        }

        async fn exchange_code(
            &self,
            _: &str,
            request: AuthorizationCodeExchange,
        ) -> Result<OidcTokenResponse> {
            *self.exchange.lock().unwrap() = Some(request);
            Ok(OidcTokenResponse {
                access_token: "access-token".into(),
                id_token: "unvalidated-id-token".into(),
                token_type: "Bearer".into(),
                expires_in: Some(3600),
            })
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

    fn discovery() -> OidcDiscoveryDocument {
        OidcDiscoveryDocument {
            issuer: "https://id.example".into(),
            authorization_endpoint: "https://id.example/authorize".into(),
            token_endpoint: "https://id.example/token".into(),
            jwks_uri: "https://id.example/jwks".into(),
            userinfo_endpoint: Some("https://id.example/userinfo".into()),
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

    #[tokio::test]
    async fn discovery_requires_matching_issuer_and_safe_endpoints() {
        let http = TestHttp {
            discovery: discovery(),
            exchange: Mutex::new(None),
        };
        let discovered = OidcService::discover_provider(
            &http,
            "authentik".into(),
            "https://id.example/".into(),
            "homekhelper".into(),
            "https://home.example/api/v1/oidc/callback".into(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(discovered.token_endpoint, "https://id.example/token");

        let mismatched = TestHttp {
            discovery: OidcDiscoveryDocument {
                issuer: "https://other.example".into(),
                ..discovery()
            },
            exchange: Mutex::new(None),
        };
        assert!(
            OidcService::discover_provider(
                &mismatched,
                "authentik".into(),
                "https://id.example".into(),
                "homekhelper".into(),
                "https://home.example/api/v1/oidc/callback".into(),
                None,
            )
            .await
            .is_err()
        );
    }

    #[tokio::test]
    async fn code_exchange_uses_secret_store_and_consumes_state_once() {
        let state = StateStore::open(":memory:").unwrap();
        let secrets = Arc::new(TestSecrets::default());
        secrets
            .put("oidc.client-secret", "oidc.authentik", b"client-secret")
            .await
            .unwrap();
        let service = OidcService::new(state, secrets);
        let start = service.begin_authorization(&provider()).await.unwrap();
        let http = TestHttp {
            discovery: discovery(),
            exchange: Mutex::new(None),
        };
        let tokens = service
            .exchange_authorization_code(&http, &provider(), &start.state, "opaque-code")
            .await
            .unwrap();
        assert_eq!(tokens.token_type, "Bearer");
        let exchange = http.exchange.lock().unwrap().clone().unwrap();
        assert_eq!(exchange.client_secret, Some(b"client-secret".to_vec()));
        assert!(valid_verifier(&exchange.code_verifier));
        assert!(
            service
                .exchange_authorization_code(&http, &provider(), &start.state, "opaque-code")
                .await
                .is_err()
        );
    }

    #[test]
    fn invalid_state_and_pkce_or_provider_inputs_are_rejected() {
        let mut invalid = provider();
        invalid.authorization_endpoint = "http://id.example/authorize".into();
        assert!(validate_provider(&invalid).is_err());
        invalid.authorization_endpoint = "https://id.example@attacker.example/authorize".into();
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
