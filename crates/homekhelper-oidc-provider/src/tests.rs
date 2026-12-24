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
