use super::*;
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use homekhelper_secrets::SecretBackendKind;
use jsonwebtoken::{EncodingKey, Header, encode};
use std::{collections::HashMap, sync::Mutex};

#[test]
fn private_ca_path_must_be_readable() {
    assert!(
        ReqwestOidcHttpClient::new_with_custom_ca(Some(Path::new(
            "/definitely/not/a/homekhelper-ca.pem",
        )))
        .is_err()
    );
}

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

struct ValidatingHttp {
    token_response: OidcTokenResponse,
    jwks: JwkSet,
}

#[async_trait]
impl OidcHttpClient for TestHttp {
    async fn discover(&self, _: &str) -> Result<OidcDiscoveryDocument> {
        Ok(self.discovery.clone())
    }

    async fn jwks(&self, _: &str) -> Result<JwkSet> {
        Ok(JwkSet::default())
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

#[async_trait]
impl OidcHttpClient for ValidatingHttp {
    async fn discover(&self, _: &str) -> Result<OidcDiscoveryDocument> {
        bail!("discovery is not expected during authorization completion")
    }

    async fn jwks(&self, _: &str) -> Result<JwkSet> {
        Ok(self.jwks.clone())
    }

    async fn exchange_code(
        &self,
        _: &str,
        _: AuthorizationCodeExchange,
    ) -> Result<OidcTokenResponse> {
        Ok(self.token_response.clone())
    }
}

fn provider() -> OidcProviderConfig {
    OidcProviderConfig {
        id: "authentik".into(),
        issuer: "https://id.example".into(),
        client_id: "homekhelper".into(),
        authorization_endpoint: "https://id.example/authorize".into(),
        token_endpoint: "https://id.example/token".into(),
        jwks_uri: "https://id.example/jwks".into(),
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

fn signed_id_token(nonce: &str, audience: serde_json::Value) -> (String, JwkSet) {
    let secret = [11_u8; 32];
    let signing = SigningKey::from_bytes(&secret);
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend_from_slice(&secret);
    let mut header = Header::new(Algorithm::EdDSA);
    header.kid = Some("oidc-test-key".into());
    let token = encode(
        &header,
        &serde_json::json!({
            "iss": "https://id.example",
            "sub": "user-123",
            "aud": audience,
            "exp": now_unix().unwrap() + 60,
            "nonce": nonce,
            "name": "Alice",
            "email": "alice@example.invalid",
            "groups": ["family"],
        }),
        &EncodingKey::from_ed_der(&der),
    )
    .unwrap();
    let jwks: JwkSet = serde_json::from_value(serde_json::json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "x": base64_url(&signing.verifying_key().to_bytes()),
            "kid": "oidc-test-key",
            "use": "sig",
            "alg": "EdDSA",
        }]
    }))
    .unwrap();
    (token, jwks)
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

#[tokio::test]
async fn authorization_completion_verifies_the_signed_id_token_before_identity_mapping() {
    let state = StateStore::open(":memory:").unwrap();
    let secrets = Arc::new(TestSecrets::default());
    secrets
        .put("oidc.client-secret", "oidc.authentik", b"client-secret")
        .await
        .unwrap();
    let service = OidcService::new(state, secrets);
    let start = service.begin_authorization(&provider()).await.unwrap();
    let nonce = url::Url::parse(&start.authorization_url)
        .unwrap()
        .query_pairs()
        .find(|(key, _)| key == "nonce")
        .map(|(_, value)| value.into_owned())
        .unwrap();
    let (id_token, jwks) = signed_id_token(&nonce, serde_json::json!("homekhelper"));
    let http = ValidatingHttp {
        token_response: OidcTokenResponse {
            access_token: "access-token".into(),
            id_token,
            token_type: "Bearer".into(),
            expires_in: Some(60),
        },
        jwks,
    };
    let identity = service
        .complete_authorization(&http, &provider(), &start.state, "opaque-code")
        .await
        .unwrap();
    assert_eq!(identity.subject, "user-123");
    assert_eq!(identity.groups, vec!["oidc:authentik:family"]);
    assert!(
        service
            .complete_authorization(&http, &provider(), &start.state, "opaque-code")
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
    assert!(validate_redirect_uri("http://127.0.0.1:9081/callback").is_ok());
    assert!(validate_redirect_uri("http://[::1]:9081/callback").is_ok());
    assert!(validate_redirect_uri("http://localhost:9081/callback").is_ok());
    assert!(validate_redirect_uri("http://192.168.1.10:9081/callback").is_err());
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

#[test]
fn identity_mapping_bounds_and_deduplicates_provider_groups() {
    let duplicate_groups = vec!["family".into(), "family".into(), "media".into()];
    let identity = OidcService::map_identity(
        &provider(),
        OidcClaims {
            subject: "user-123".into(),
            display_name: None,
            email: None,
            groups: duplicate_groups,
        },
    )
    .unwrap();
    assert_eq!(
        identity.groups,
        vec!["oidc:authentik:family", "oidc:authentik:media"]
    );
    assert!(
        OidcService::map_identity(
            &provider(),
            OidcClaims {
                subject: "user-123".into(),
                display_name: None,
                email: None,
                groups: (0..=MAX_OIDC_GROUPS)
                    .map(|index| format!("group-{index}"))
                    .collect(),
            },
        )
        .is_err()
    );
}

#[test]
fn signed_id_token_requires_matching_key_claims_and_nonce() {
    let (token, jwks) = signed_id_token("expected-nonce", serde_json::json!("homekhelper"));
    let claims = validate_id_token(&provider(), &jwks, &token, "expected-nonce").unwrap();
    assert_eq!(claims.subject, "user-123");
    assert_eq!(claims.groups, vec!["family"]);
    assert!(validate_id_token(&provider(), &jwks, &token, "other-nonce").is_err());
    assert!(validate_id_token(&provider(), &JwkSet::default(), &token, "expected-nonce").is_err());
    let tampered = format!("{token}x");
    assert!(validate_id_token(&provider(), &jwks, &tampered, "expected-nonce").is_err());
}

#[test]
fn multiple_id_token_audiences_require_matching_authorized_party() {
    let (token, jwks) = signed_id_token(
        "expected-nonce",
        serde_json::json!(["homekhelper", "another-client"]),
    );
    assert!(validate_id_token(&provider(), &jwks, &token, "expected-nonce").is_err());
}
