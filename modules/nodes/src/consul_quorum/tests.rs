use super::*;
use crate::PrimaryQuorumLeaseProvider;
use async_trait::async_trait;
use homekhelper_secrets::SecretBackendKind;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

struct FixtureSecrets;

struct FixtureFenceProvider {
    receipt: super::super::PrimaryTransferFenceReceipt,
}

#[async_trait]
impl super::super::PrimaryFencingProvider for FixtureFenceProvider {
    fn provider_id(&self) -> &str {
        &self.receipt.provider_id
    }

    async fn fence_primary(
        &self,
        _request: &super::super::PrimaryTransferFenceRequest,
    ) -> Result<super::super::PrimaryTransferFenceReceipt> {
        bail!("recovery test must not fence again")
    }

    async fn verify_receipt(
        &self,
        request: &super::super::PrimaryTransferFenceRequest,
        receipt: &super::super::PrimaryTransferFenceReceipt,
    ) -> Result<()> {
        receipt.validate_binding(request, self.provider_id())?;
        if receipt != &self.receipt {
            bail!("fixture fence receipt differs from the durable proof")
        }
        Ok(())
    }

    fn validate_node_policy_authority(&self, _node_id: &str, _authority_epoch: u64) -> Result<()> {
        Ok(())
    }

    async fn ensure_node_unfenced(&self, node_id: &str, epoch: u64) -> Result<()> {
        if node_id == self.receipt.replacement_primary_id && epoch == self.receipt.authority_epoch {
            Ok(())
        } else {
            bail!("fixture only authorizes the replacement primary")
        }
    }
}

#[async_trait]
impl SecretStore for FixtureSecrets {
    fn kind(&self) -> SecretBackendKind {
        SecretBackendKind::Unavailable
    }

    async fn put(&self, _namespace: &str, _key: &str, _secret: &[u8]) -> Result<()> {
        bail!("fixture is read-only")
    }

    async fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>> {
        Ok((namespace == CONSUL_TOKEN_NAMESPACE && key == "test-token")
            .then(|| b"loopback-token".to_vec()))
    }

    async fn delete(&self, _namespace: &str, _key: &str) -> Result<()> {
        bail!("fixture is read-only")
    }
}

fn test_config(origin: String) -> ConsulQuorumConfig {
    ConsulQuorumConfig {
        api_origin: origin,
        key_prefix: "homekhelper/authority/v1".into(),
        bearer_secret_key: "test-token".into(),
    }
}

fn test_membership_anchor(
    primary: &SigningKey,
    secondary: &SigningKey,
) -> ConsulMembershipRevision {
    ConsulMembershipRevision::sign(
        "cluster-a".into(),
        "node-a".into(),
        1,
        vec![
            ConsulMembershipMember {
                node_id: "node-a".into(),
                identity_public_key: encode_hex(&primary.verifying_key().to_bytes()),
            },
            ConsulMembershipMember {
                node_id: "node-b".into(),
                identity_public_key: encode_hex(&secondary.verifying_key().to_bytes()),
            },
        ],
        primary,
    )
    .expect("sign membership anchor")
}

fn test_quorum_provider(
    signing_key: SigningKey,
    anchor: ConsulMembershipRevision,
    initial_authority_epoch: u64,
) -> ConsulPrimaryQuorumProvider {
    let trusted_membership_public_key = anchor
        .members
        .iter()
        .find(|member| member.node_id == anchor.authority_node_id)
        .expect("membership anchor contains its authority")
        .identity_public_key
        .clone();
    let client = ConsulQuorumKvClient::for_test_loopback(
        test_config("http://127.0.0.1:9".into()),
        Arc::new(FixtureSecrets),
    )
    .expect("build loopback Consul client");
    ConsulPrimaryQuorumProvider::new(
        Arc::new(client),
        homekhelper_state::StateStore::open(":memory:").expect("open fixture state"),
        ConsulPrimaryQuorumSettings {
            cluster_id: "cluster-a".into(),
            local_node_id: "node-a".into(),
            trusted_membership_public_key,
            membership_anchor: anchor,
            initial_authority_epoch,
        },
        signing_key,
    )
    .expect("build fixture Consul quorum provider")
}

#[tokio::test]
async fn read_only_observer_cannot_renew_a_primary_lease() {
    let primary = SigningKey::from_bytes(&[101; 32]);
    let secondary = SigningKey::from_bytes(&[102; 32]);
    let anchor = test_membership_anchor(&primary, &secondary);
    let trusted_membership_public_key = anchor
        .members
        .iter()
        .find(|member| member.node_id == anchor.authority_node_id)
        .expect("anchor authority exists")
        .identity_public_key
        .clone();
    let client = Arc::new(
        ConsulQuorumKvClient::for_test_loopback(
            test_config("http://127.0.0.1:8500".into()),
            Arc::new(FixtureSecrets),
        )
        .expect("loopback test client"),
    );
    let provider = ConsulPrimaryQuorumProvider::new_observer(
        client,
        homekhelper_state::StateStore::open(":memory:").expect("state store"),
        ConsulPrimaryQuorumSettings {
            cluster_id: "cluster-a".into(),
            local_node_id: "node-a".into(),
            trusted_membership_public_key,
            membership_anchor: anchor.clone(),
            initial_authority_epoch: 1,
        },
        primary.verifying_key(),
    )
    .expect("read-only observer");
    assert!(provider.signing_key.is_none());
    let now = unix_time_seconds().expect("system clock");
    let record =
        ConsulAuthorityRecord::sign("cluster-a".into(), "node-a".into(), 1, now + 5, &primary)
            .expect("authority record");
    *provider.cache.lock().expect("cache lock") = Some(CachedConsulAuthority {
        record,
        modify_index: 1,
        membership_revision: anchor.revision,
        membership_digest: anchor.membership_digest,
        observed_at: Instant::now(),
    });
    let error = provider
        .renew_current_authority()
        .await
        .expect_err("observer has no authority signing key");
    assert!(error.to_string().contains("read-only"));
}

#[test]
fn consul_local_high_water_accepts_same_epoch_renewal_but_rejects_epoch_promotion() {
    let cluster_signing_key = SigningKey::from_bytes(&[61; 32]);
    let secondary_signing_key = SigningKey::from_bytes(&[62; 32]);
    let provider_signing_key = SigningKey::from_bytes(&[63; 32]);
    let anchor = test_membership_anchor(&cluster_signing_key, &secondary_signing_key);
    let provider = test_quorum_provider(provider_signing_key, anchor.clone(), 7);
    let key_record = ConsulAuthorityHighWater {
        version: 1,
        cluster_id: "cluster-a".into(),
        authority_epoch: 7,
        consul_modify_index: 41,
        primary_node_id: "node-a".into(),
        lease_expires_at_unix_seconds: 4_000_000_000,
        membership: anchor.clone(),
    };
    provider
        .persist_high_water(&key_record)
        .expect("persist administrator-anchored epoch");

    let renewed = ConsulAuthorityHighWater {
        consul_modify_index: 42,
        lease_expires_at_unix_seconds: 4_000_000_030,
        ..key_record.clone()
    };
    provider
        .persist_high_water(&renewed)
        .expect("accept a monotonic same-primary lease renewal");

    let promoted = ConsulAuthorityHighWater {
        authority_epoch: 8,
        primary_node_id: "node-b".into(),
        consul_modify_index: 43,
        lease_expires_at_unix_seconds: 4_000_000_060,
        ..renewed
    };
    assert!(
        provider
            .persist_high_water(&promoted)
            .unwrap_err()
            .to_string()
            .contains("activation and fencing")
    );

    let rolled_back = ConsulAuthorityHighWater {
        authority_epoch: 6,
        consul_modify_index: 40,
        ..key_record
    };
    assert!(provider.persist_high_water(&rolled_back).is_err());
}

#[tokio::test]
async fn consul_quorum_provider_refreshes_only_signed_linearizable_state() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback Consul fixture");
    let origin = format!("http://{}", listener.local_addr().expect("fixture address"));
    let primary = SigningKey::from_bytes(&[71; 32]);
    let secondary = SigningKey::from_bytes(&[72; 32]);
    let provider_key = SigningKey::from_bytes(&[73; 32]);
    let anchor = test_membership_anchor(&primary, &secondary);
    let now = unix_time_seconds().expect("clock");
    let authority = ConsulAuthorityRecord::sign(
        "cluster-a".into(),
        "node-a".into(),
        7,
        now + 60,
        &provider_key,
    )
    .expect("sign authority");
    let authority_entry = serde_json::json!([{
        "Key": "homekhelper/authority/v1/authority/cluster-a",
        "Value": BASE64.encode(serde_json::to_vec(&authority).expect("serialize authority")),
        "ModifyIndex": 41
    }]);
    let membership_entry = serde_json::json!([{
        "Key": "homekhelper/authority/v1/membership/cluster-a",
        "Value": BASE64.encode(serde_json::to_vec(&anchor).expect("serialize membership")),
        "ModifyIndex": 9
    }]);
    let server = tokio::spawn(async move {
        for (expected_path, value) in [
            (
                "/v1/kv/homekhelper/authority/v1/authority/cluster-a?consistent",
                authority_entry,
            ),
            (
                "/v1/kv/homekhelper/authority/v1/membership/cluster-a?consistent",
                membership_entry,
            ),
        ] {
            let (mut stream, _) = listener.accept().await.expect("accept consistent read");
            let (headers, _) = fixture_request_from_stream(&mut stream).await;
            assert!(headers.starts_with(&format!("GET {expected_path} ")));
            respond(&mut stream, "200 OK", value.to_string().as_bytes()).await;
        }
    });
    let client =
        ConsulQuorumKvClient::for_test_loopback(test_config(origin), Arc::new(FixtureSecrets))
            .expect("build loopback-only Consul client");
    let state = homekhelper_state::StateStore::open(":memory:").expect("open fixture state");
    // The observation path may advance its own anti-rollback high-water record. It must not
    // write policy ACLs or replace the authority record consumed by the central policy gate.
    state
        .put("policy.acl", "sentinel-rule", r#"{"id":"sentinel-rule"}"#)
        .expect("seed ACL sentinel");
    state
        .put("policy.metadata", "revision", "17")
        .expect("seed ACL revision");
    state
        .put(
            homekhelper_core::NODE_AUTHORITY_STATE_NAMESPACE,
            homekhelper_core::NODE_AUTHORITY_STATE_KEY,
            r#"{"sentinel":"existing-authority"}"#,
        )
        .expect("seed current authority sentinel");
    let provider = ConsulPrimaryQuorumProvider::new(
        Arc::new(client),
        state.clone(),
        ConsulPrimaryQuorumSettings {
            cluster_id: "cluster-a".into(),
            local_node_id: "node-a".into(),
            trusted_membership_public_key: encode_hex(&primary.verifying_key().to_bytes()),
            membership_anchor: anchor,
            initial_authority_epoch: 7,
        },
        provider_key,
    )
    .expect("build provider from pinned membership and authority epoch");
    let lease = provider
        .refresh()
        .await
        .expect("refresh signed Consul lease");
    server.await.expect("fixture server completes");
    assert_eq!(lease.authority_epoch, 7);
    assert_eq!(lease.local_node_id, "node-a");
    provider.verify_lease(&lease).expect("verify cached lease");
    provider
        .ensure_current_quorum_lease(&lease)
        .expect("fresh linearizable observation is current");
    assert!(provider.quorum_available("cluster-a").unwrap());
    assert!(!provider.quorum_available("cluster-other").unwrap());
    assert_eq!(
        state.get("policy.acl", "sentinel-rule").unwrap().as_deref(),
        Some(r#"{"id":"sentinel-rule"}"#),
        "a Consul observation must never mutate ACL rules"
    );
    assert_eq!(
        state.get("policy.metadata", "revision").unwrap().as_deref(),
        Some("17"),
        "a Consul observation must never advance the ACL revision"
    );
    assert_eq!(
        state
            .get(
                homekhelper_core::NODE_AUTHORITY_STATE_NAMESPACE,
                homekhelper_core::NODE_AUTHORITY_STATE_KEY,
            )
            .unwrap()
            .as_deref(),
        Some(r#"{"sentinel":"existing-authority"}"#),
        "an observation is not activation and must not replace current authority"
    );
    assert!(
        state
            .get(
                CONSUL_HIGH_WATER_NAMESPACE,
                &format!("{}cluster-a", CONSUL_HIGH_WATER_KEY_PREFIX),
            )
            .unwrap()
            .is_some(),
        "validated observations may advance only their dedicated anti-rollback record"
    );
}

#[test]
fn consul_quorum_cache_rejects_observations_older_than_the_short_window() {
    let cluster_signing_key = SigningKey::from_bytes(&[64; 32]);
    let secondary_signing_key = SigningKey::from_bytes(&[65; 32]);
    let provider = test_quorum_provider(
        SigningKey::from_bytes(&[66; 32]),
        test_membership_anchor(&cluster_signing_key, &secondary_signing_key),
        1,
    );
    let record = ConsulAuthorityRecord::sign(
        "cluster-a".into(),
        "node-a".into(),
        1,
        unix_time_seconds().unwrap() + 60,
        provider
            .signing_key
            .as_ref()
            .expect("test authority provider has a signing key"),
    )
    .expect("sign lease");
    let policy_state = record
        .to_policy_authority_state("cluster-a", &provider.verifying_key, &provider.client.clock)
        .expect("validate current lease");
    provider
        .persist_high_water(&ConsulAuthorityHighWater {
            version: 1,
            cluster_id: "cluster-a".into(),
            authority_epoch: 1,
            consul_modify_index: 3,
            primary_node_id: "node-a".into(),
            lease_expires_at_unix_seconds: record.lease_expires_at_unix_seconds,
            membership: provider.membership_anchor.clone(),
        })
        .expect("persist the current authority high-water");
    *provider.cache.lock().unwrap() = Some(CachedConsulAuthority {
        record,
        modify_index: 3,
        membership_revision: provider.membership_anchor.revision,
        membership_digest: provider.membership_anchor.membership_digest.clone(),
        observed_at: Instant::now() - MAX_AUTHORITY_CACHE_AGE - Duration::from_millis(1),
    });
    assert!(provider.ensure_current_quorum_lease(&policy_state).is_err());
    assert!(!provider.quorum_available("cluster-a").unwrap());
}

async fn respond(stream: &mut tokio::net::TcpStream, status: &str, body: &[u8]) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n",
        body.len()
    );
    stream
        .write_all(response.as_bytes())
        .await
        .expect("write fixture response header");
    stream
        .write_all(body)
        .await
        .expect("write fixture response");
}

#[tokio::test]
async fn consistent_read_verifies_signed_cluster_epoch_and_secretstore_bearer() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let origin = format!("http://{}", listener.local_addr().expect("fixture address"));
    let signing_key = SigningKey::from_bytes(&[7; 32]);
    let record = ConsulAuthorityRecord::sign(
        "cluster-a".into(),
        "node-a".into(),
        12,
        4_000_000_000,
        &signing_key,
    )
    .expect("sign record");
    let encoded = BASE64.encode(serde_json::to_vec(&record).expect("serialize record"));
    let value = serde_json::json!([{
        "Key": "homekhelper/authority/v1/authority/cluster-a",
        "Value": encoded,
        "ModifyIndex": 19
    }]);
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept request");
        let (headers, _) = fixture_request_from_stream(&mut stream).await;
        assert!(
            headers
                .starts_with("GET /v1/kv/homekhelper/authority/v1/authority/cluster-a?consistent ")
        );
        assert!(
            headers
                .lines()
                .any(|line| line.eq_ignore_ascii_case("X-Consul-Token: loopback-token"))
        );
        respond(&mut stream, "200 OK", value.to_string().as_bytes()).await;
    });
    let client =
        ConsulQuorumKvClient::for_test_loopback(test_config(origin), Arc::new(FixtureSecrets))
            .expect("build loopback-only fixture client");
    let result = client
        .read_authority("cluster-a", &signing_key.verifying_key())
        .await
        .expect("read verified authority");
    server.await.expect("fixture completes");
    let result = result.expect("authority entry exists");
    assert_eq!(result.modify_index, 19);
    assert_eq!(result.value.authority_epoch, 12);
    let live_lease = result
        .value
        .to_policy_authority_state_at("cluster-a", &signing_key.verifying_key(), 3_999_999_900)
        .expect("live verified record converts to policy authority state");
    assert_eq!(live_lease.local_node_id, "node-a");
    assert!(
        result
            .value
            .to_policy_authority_state_at("cluster-a", &signing_key.verifying_key(), 4_000_000_000)
            .is_err()
    );
    assert!(
        result
            .value
            .to_policy_authority_state_at("cluster-b", &signing_key.verifying_key(), 3_999_999_900)
            .is_err()
    );
    assert!(
        record
            .verify("cluster-b", &signing_key.verifying_key())
            .is_err()
    );
}

async fn fixture_request_from_stream(stream: &mut tokio::net::TcpStream) -> (String, Vec<u8>) {
    let mut received = Vec::new();
    let header_end = loop {
        let mut chunk = [0_u8; 1024];
        let length = stream.read(&mut chunk).await.expect("read request");
        assert_ne!(length, 0);
        received.extend_from_slice(&chunk[..length]);
        if let Some(index) = received.windows(4).position(|window| window == b"\r\n\r\n") {
            break index + 4;
        }
    };
    let headers = String::from_utf8(received[..header_end].to_vec()).expect("headers");
    let content_length = headers
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().expect("content length"))
        })
        .unwrap_or(0);
    while received.len() - header_end < content_length {
        let mut chunk = [0_u8; 1024];
        let length = stream.read(&mut chunk).await.expect("read HTTP body");
        assert_ne!(length, 0, "client closed before sending body");
        received.extend_from_slice(&chunk[..length]);
    }
    (
        headers,
        received[header_end..header_end + content_length].to_vec(),
    )
}

#[tokio::test]
async fn authority_cas_is_bound_to_modify_index_and_signed_epoch() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let origin = format!("http://{}", listener.local_addr().expect("fixture address"));
    let signing_key = SigningKey::from_bytes(&[8; 32]);
    let record = ConsulAuthorityRecord::sign(
        "cluster-a".into(),
        "node-b".into(),
        13,
        4_000_000_000,
        &signing_key,
    )
    .expect("sign record");
    // Exercise a consistent read followed by CAS using one isolated loopback fixture.
    let expected_body = serde_json::to_vec(&record).expect("serialize record");
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept consistent read");
        let (read_headers, _) = fixture_request_from_stream(&mut stream).await;
        assert!(
            read_headers
                .starts_with("GET /v1/kv/homekhelper/authority/v1/authority/cluster-a?consistent ")
        );
        let prior = ConsulAuthorityRecord::sign(
            "cluster-a".into(),
            "node-a".into(),
            12,
            1,
            &SigningKey::from_bytes(&[8; 32]),
        )
        .expect("sign prior record");
        let prior = BASE64.encode(serde_json::to_vec(&prior).expect("serialize prior"));
        let response = serde_json::json!([{
            "Key": "homekhelper/authority/v1/authority/cluster-a",
            "Value": prior,
            "ModifyIndex": 19
        }]);
        respond(&mut stream, "200 OK", response.to_string().as_bytes()).await;
        let (mut stream, _) = listener.accept().await.expect("accept CAS write");
        let (headers, body) = fixture_request_from_stream(&mut stream).await;
        assert!(
            headers.starts_with("PUT /v1/kv/homekhelper/authority/v1/authority/cluster-a?cas=19 ")
        );
        assert!(
            headers
                .lines()
                .any(|line| line.eq_ignore_ascii_case("X-Consul-Token: loopback-token"))
        );
        assert_eq!(body, expected_body);
        respond(&mut stream, "200 OK", b"true").await;
    });
    let client =
        ConsulQuorumKvClient::for_test_loopback(test_config(origin), Arc::new(FixtureSecrets))
            .expect("build loopback fixture client");
    assert!(
        client
            .advance_authority(&record, 12, &signing_key.verifying_key())
            .await
            .expect("CAS write")
    );
    server.await.expect("fixture completes");
}

#[tokio::test]
async fn authority_cas_lost_to_concurrent_writer_fails_closed() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let origin = format!("http://{}", listener.local_addr().expect("fixture address"));
    let signing_key = SigningKey::from_bytes(&[10; 32]);
    let record = ConsulAuthorityRecord::sign(
        "cluster-a".into(),
        "node-b".into(),
        13,
        unix_time_seconds().expect("clock") + 60,
        &signing_key,
    )
    .expect("sign next epoch");
    let server_key = signing_key.clone();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept consistent read");
        let (headers, _) = fixture_request_from_stream(&mut stream).await;
        assert!(
            headers
                .starts_with("GET /v1/kv/homekhelper/authority/v1/authority/cluster-a?consistent ")
        );
        let prior =
            ConsulAuthorityRecord::sign("cluster-a".into(), "node-a".into(), 12, 1, &server_key)
                .expect("sign prior");
        let prior = BASE64.encode(serde_json::to_vec(&prior).expect("serialize prior"));
        let response = serde_json::json!([{
            "Key": "homekhelper/authority/v1/authority/cluster-a",
            "Value": prior,
            "ModifyIndex": 19
        }]);
        respond(&mut stream, "200 OK", response.to_string().as_bytes()).await;
        let (mut stream, _) = listener.accept().await.expect("accept contended CAS");
        let (headers, _) = fixture_request_from_stream(&mut stream).await;
        assert!(
            headers.starts_with("PUT /v1/kv/homekhelper/authority/v1/authority/cluster-a?cas=19 ")
        );
        respond(&mut stream, "200 OK", b"false").await;
    });
    let client =
        ConsulQuorumKvClient::for_test_loopback(test_config(origin), Arc::new(FixtureSecrets))
            .expect("build loopback fixture client");
    assert!(
        !client
            .advance_authority(&record, 12, &signing_key.verifying_key())
            .await
            .expect("a lost CAS is represented as false")
    );
    server.await.expect("fixture completes");
}

#[tokio::test]
async fn membership_revision_bootstrap_requires_an_external_admin_anchor() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let origin = format!("http://{}", listener.local_addr().expect("fixture address"));
    let primary = SigningKey::from_bytes(&[21; 32]);
    let secondary = SigningKey::from_bytes(&[22; 32]);
    let primary_public_key = encode_hex(&primary.verifying_key().to_bytes());
    let revision = ConsulMembershipRevision::sign(
        "cluster-a".into(),
        "node-a".into(),
        1,
        vec![
            ConsulMembershipMember {
                node_id: "node-a".into(),
                identity_public_key: primary_public_key.clone(),
            },
            ConsulMembershipMember {
                node_id: "node-b".into(),
                identity_public_key: encode_hex(&secondary.verifying_key().to_bytes()),
            },
        ],
        &primary,
    )
    .expect("sign candidate revision");
    let server =
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept consistent read");
            let (headers, _) = fixture_request_from_stream(&mut stream).await;
            assert!(headers.starts_with(
                "GET /v1/kv/homekhelper/authority/v1/membership/cluster-a?consistent "
            ));
            respond(&mut stream, "404 Not Found", b"").await;
        });
    let client =
        ConsulQuorumKvClient::for_test_loopback(test_config(origin), Arc::new(FixtureSecrets))
            .expect("build loopback client");
    let error = client
        .advance_membership_revision(&revision, 0, &primary_public_key)
        .await
        .expect_err("Consul must not establish the initial trust anchor");
    assert!(error.to_string().contains("administrator-approved"));
    server.await.expect("fixture completes");
}

#[test]
fn membership_revision_requires_an_immediate_successor_of_the_anchor() {
    let primary = SigningKey::from_bytes(&[31; 32]);
    let secondary = SigningKey::from_bytes(&[32; 32]);
    let primary_public_key = encode_hex(&primary.verifying_key().to_bytes());
    let members = || {
        vec![
            ConsulMembershipMember {
                node_id: "node-a".into(),
                identity_public_key: primary_public_key.clone(),
            },
            ConsulMembershipMember {
                node_id: "node-b".into(),
                identity_public_key: encode_hex(&secondary.verifying_key().to_bytes()),
            },
        ]
    };
    let anchored =
        ConsulMembershipRevision::sign("cluster-a".into(), "node-a".into(), 4, members(), &primary)
            .expect("sign anchored membership");
    let next =
        ConsulMembershipRevision::sign("cluster-a".into(), "node-a".into(), 5, members(), &primary)
            .expect("sign next membership");
    next.verify_successor(&anchored, &primary_public_key)
        .expect("verify immediate successor");

    let skipped =
        ConsulMembershipRevision::sign("cluster-a".into(), "node-a".into(), 6, members(), &primary)
            .expect("sign skipped membership");
    assert!(
        skipped
            .verify_successor(&anchored, &primary_public_key)
            .is_err()
    );

    let other_cluster =
        ConsulMembershipRevision::sign("cluster-b".into(), "node-a".into(), 5, members(), &primary)
            .expect("sign membership for another cluster");
    assert!(
        other_cluster
            .verify_successor(&anchored, &primary_public_key)
            .is_err()
    );
}

#[tokio::test]
async fn transfer_receipt_rejects_binding_replay_and_duplicate_acknowledgements() {
    let key = SigningKey::from_bytes(&[9; 32]);
    let member_a = SigningKey::from_bytes(&[11; 32]);
    let member_b = SigningKey::from_bytes(&[12; 32]);
    let member_c = SigningKey::from_bytes(&[13; 32]);
    let now = unix_time_seconds().expect("clock");
    let request = super::super::PrimaryTransferFenceRequest {
        version: 1,
        cluster_id: "cluster-a".into(),
        current_primary_id: "node-a".into(),
        replacement_primary_id: "node-b".into(),
        next_authority_epoch: 21,
        operation_id: "transfer-21".into(),
    };
    let trusted_primary_key = encode_hex(&member_a.verifying_key().to_bytes());
    let membership = ConsulMembershipRevision::sign(
        "cluster-a".into(),
        "node-a".into(),
        7,
        vec![
            ConsulMembershipMember {
                node_id: "node-a".into(),
                identity_public_key: trusted_primary_key.clone(),
            },
            ConsulMembershipMember {
                node_id: "node-b".into(),
                identity_public_key: encode_hex(&member_b.verifying_key().to_bytes()),
            },
            ConsulMembershipMember {
                node_id: "node-c".into(),
                identity_public_key: encode_hex(&member_c.verifying_key().to_bytes()),
            },
        ],
        &member_a,
    )
    .expect("sign active membership revision");
    assert!(
        membership
            .verify(
                "cluster-a",
                "node-a",
                &encode_hex(&member_b.verifying_key().to_bytes()),
            )
            .is_err()
    );
    let mut altered_membership = membership.clone();
    altered_membership.revision += 1;
    assert!(
        altered_membership
            .verify("cluster-a", "node-a", &trusted_primary_key)
            .is_err()
    );
    let mut altered_membership = membership.clone();
    altered_membership.members[1].identity_public_key =
        encode_hex(&member_c.verifying_key().to_bytes());
    assert!(
        altered_membership
            .verify("cluster-a", "node-a", &trusted_primary_key)
            .is_err()
    );
    let signed_ack = |node_id: &str, signing_key: &SigningKey| {
        let mut acknowledgement = super::super::PrimaryTransferMemberAcknowledgement {
            version: 1,
            node_id: node_id.into(),
            cluster_id: request.cluster_id.clone(),
            current_primary_id: request.current_primary_id.clone(),
            replacement_primary_id: request.replacement_primary_id.clone(),
            authority_epoch: request.next_authority_epoch,
            operation_id: request.operation_id.clone(),
            issued_at_unix_seconds: now,
            signature: String::new(),
        };
        acknowledgement.signature = encode_hex(
            &signing_key
                .sign(&acknowledgement.signing_bytes())
                .to_bytes(),
        );
        acknowledgement
    };
    let receipt = ConsulTransferReceipt::sign(
        &request,
        &membership,
        &trusted_primary_key,
        vec![
            signed_ack("node-a", &member_a),
            signed_ack("node-b", &member_b),
        ],
        now,
        &key,
    )
    .expect("sign transfer receipt");
    let enrolled = BTreeMap::from([
        (
            "node-a".into(),
            encode_hex(&member_a.verifying_key().to_bytes()),
        ),
        (
            "node-b".into(),
            encode_hex(&member_b.verifying_key().to_bytes()),
        ),
        (
            "node-c".into(),
            encode_hex(&member_c.verifying_key().to_bytes()),
        ),
    ]);
    assert_eq!(membership.public_keys().unwrap(), enrolled);
    let clock = LeaseClockGuard::default();
    receipt
        .verify(
            &request,
            &membership,
            &trusted_primary_key,
            &clock,
            &key.verifying_key(),
        )
        .expect("verify member majority and transfer receipt");
    assert!(
        receipt
            .validate_members(
                &request,
                &enrolled,
                now + MAX_TRANSFER_RECEIPT_AGE_SECONDS + 1,
                true
            )
            .is_err()
    );
    assert!(
        receipt
            .verify(
                &request,
                &membership,
                &encode_hex(&member_b.verifying_key().to_bytes()),
                &clock,
                &key.verifying_key(),
            )
            .is_err()
    );
    let mut forged = receipt.clone();
    forged.member_acknowledgements[0].signature = encode_hex(&[0; 64]);
    assert!(
        forged
            .verify(
                &request,
                &membership,
                &trusted_primary_key,
                &clock,
                &key.verifying_key(),
            )
            .is_err()
    );
    let replay = super::super::PrimaryTransferFenceRequest {
        operation_id: "transfer-replay".into(),
        ..request.clone()
    };
    assert!(
        receipt
            .verify(
                &replay,
                &membership,
                &trusted_primary_key,
                &clock,
                &key.verifying_key(),
            )
            .is_err()
    );

    // The immutable Consul key records one planned transfer. A consistent read verifies
    // what was committed, and CAS index zero rejects a second attempt with the same ID.
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let origin = format!("http://{}", listener.local_addr().expect("fixture address"));
    let expected_body = serde_json::to_vec(&receipt).expect("serialize signed receipt");
    let encoded_receipt = BASE64.encode(&expected_body);
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept initial CAS");
        let (headers, body) = fixture_request_from_stream(&mut stream).await;
        assert!(headers.starts_with(
            "PUT /v1/kv/homekhelper/authority/v1/transfers/cluster-a/transfer-21?cas=0 "
        ));
        assert_eq!(body, expected_body);
        respond(&mut stream, "200 OK", b"true").await;

        let (mut stream, _) = listener.accept().await.expect("accept consistent read");
        let (headers, _) = fixture_request_from_stream(&mut stream).await;
        assert!(headers.starts_with(
            "GET /v1/kv/homekhelper/authority/v1/transfers/cluster-a/transfer-21?consistent "
        ));
        let value = serde_json::json!([{
            "Key": "homekhelper/authority/v1/transfers/cluster-a/transfer-21",
            "Value": encoded_receipt,
            "ModifyIndex": 23
        }]);
        respond(&mut stream, "200 OK", value.to_string().as_bytes()).await;

        let (mut stream, _) = listener.accept().await.expect("accept replay CAS");
        let (headers, body) = fixture_request_from_stream(&mut stream).await;
        assert!(headers.starts_with(
            "PUT /v1/kv/homekhelper/authority/v1/transfers/cluster-a/transfer-21?cas=0 "
        ));
        assert_eq!(body, expected_body);
        respond(&mut stream, "200 OK", b"false").await;
    });
    let client =
        ConsulQuorumKvClient::for_test_loopback(test_config(origin), Arc::new(FixtureSecrets))
            .expect("build loopback-only fixture client");
    assert!(
        client
            .persist_transfer_receipt(
                &receipt,
                &request,
                &membership,
                &trusted_primary_key,
                &key.verifying_key(),
            )
            .await
            .expect("persist one-use transfer receipt")
    );
    let persisted = client
        .read_transfer_receipt(
            "cluster-a",
            "transfer-21",
            &request,
            &membership,
            &trusted_primary_key,
            &key.verifying_key(),
        )
        .await
        .expect("consistent read verifies receipt")
        .expect("receipt exists");
    assert_eq!(persisted.modify_index, 23);
    assert_eq!(persisted.value, receipt);
    assert!(
        !client
            .persist_transfer_receipt(
                &receipt,
                &request,
                &membership,
                &trusted_primary_key,
                &key.verifying_key(),
            )
            .await
            .expect("replay CAS response")
    );
    server.await.expect("fixture completes");
}

#[test]
fn committed_transfer_can_recover_a_historical_quorum_receipt_only_if_commit_was_prompt() {
    let primary = SigningKey::from_bytes(&[21; 32]);
    let secondary = SigningKey::from_bytes(&[22; 32]);
    let now = unix_time_seconds().expect("clock");
    let issued_at = now.saturating_sub(MAX_TRANSFER_RECEIPT_AGE_SECONDS + 600);
    let request = super::super::PrimaryTransferFenceRequest {
        version: 1,
        cluster_id: "cluster-recovery".into(),
        current_primary_id: "node-old".into(),
        replacement_primary_id: "node-new".into(),
        next_authority_epoch: 9,
        operation_id: "committed-recovery-9".into(),
    };
    let primary_key = encode_hex(&primary.verifying_key().to_bytes());
    let membership = ConsulMembershipRevision::sign(
        request.cluster_id.clone(),
        request.current_primary_id.clone(),
        4,
        vec![
            ConsulMembershipMember {
                node_id: request.current_primary_id.clone(),
                identity_public_key: primary_key.clone(),
            },
            ConsulMembershipMember {
                node_id: request.replacement_primary_id.clone(),
                identity_public_key: encode_hex(&secondary.verifying_key().to_bytes()),
            },
        ],
        &primary,
    )
    .expect("sign membership");
    let sign_ack = |node_id: &str, key: &SigningKey| {
        let mut ack = super::super::PrimaryTransferMemberAcknowledgement {
            version: 1,
            node_id: node_id.into(),
            cluster_id: request.cluster_id.clone(),
            current_primary_id: request.current_primary_id.clone(),
            replacement_primary_id: request.replacement_primary_id.clone(),
            authority_epoch: request.next_authority_epoch,
            operation_id: request.operation_id.clone(),
            issued_at_unix_seconds: issued_at,
            signature: String::new(),
        };
        ack.signature = encode_hex(&key.sign(&ack.signing_bytes()).to_bytes());
        ack
    };
    let receipt = ConsulTransferReceipt::sign(
        &request,
        &membership,
        &primary_key,
        vec![
            sign_ack(&request.current_primary_id, &primary),
            sign_ack(&request.replacement_primary_id, &secondary),
        ],
        issued_at,
        &primary,
    )
    .expect("sign historical quorum receipt");

    assert!(
        receipt
            .verify(
                &request,
                &membership,
                &primary_key,
                &LeaseClockGuard::default(),
                &primary.verifying_key(),
            )
            .is_err()
    );
    receipt
        .verify_for_committed_transfer(
            &request,
            &membership,
            &primary_key,
            issued_at + 1,
            &primary.verifying_key(),
        )
        .expect("historical receipt remains valid evidence for its prompt durable commit");
    assert!(
        receipt
            .verify_for_committed_transfer(
                &request,
                &membership,
                &primary_key,
                issued_at + MAX_TRANSFER_RECEIPT_AGE_SECONDS + 1,
                &primary.verifying_key(),
            )
            .is_err()
    );
}

#[tokio::test]
async fn enforcing_consul_provider_persists_and_reverifies_transfer_majority() {
    use crate::PrimaryQuorumLeaseProvider;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback Consul fixture");
    let origin = format!("http://{}", listener.local_addr().expect("fixture address"));
    let primary = SigningKey::from_bytes(&[71; 32]);
    let secondary = SigningKey::from_bytes(&[72; 32]);
    let witness = SigningKey::from_bytes(&[73; 32]);
    let trusted_primary_key = encode_hex(&primary.verifying_key().to_bytes());
    let membership = ConsulMembershipRevision::sign(
        "cluster-a".into(),
        "node-a".into(),
        3,
        vec![
            ConsulMembershipMember {
                node_id: "node-a".into(),
                identity_public_key: trusted_primary_key.clone(),
            },
            ConsulMembershipMember {
                node_id: "node-b".into(),
                identity_public_key: encode_hex(&secondary.verifying_key().to_bytes()),
            },
            ConsulMembershipMember {
                node_id: "node-c".into(),
                identity_public_key: encode_hex(&witness.verifying_key().to_bytes()),
            },
        ],
        &primary,
    )
    .expect("sign membership revision");
    let state = homekhelper_state::StateStore::open(":memory:").expect("open state");
    let now = unix_time_seconds().expect("clock");
    let authority =
        ConsulAuthorityRecord::sign("cluster-a".into(), "node-a".into(), 4, now + 60, &primary)
            .expect("sign live authority");
    state
        .put(
            CONSUL_HIGH_WATER_NAMESPACE,
            "cluster.cluster-a",
            &serde_json::to_string(&ConsulAuthorityHighWater {
                version: 1,
                cluster_id: "cluster-a".into(),
                authority_epoch: 4,
                consul_modify_index: 9,
                primary_node_id: "node-a".into(),
                lease_expires_at_unix_seconds: authority.lease_expires_at_unix_seconds,
                membership: membership.clone(),
            })
            .expect("serialize authority high-water"),
        )
        .expect("seed verified high-water");
    let client = Arc::new(
        ConsulQuorumKvClient::for_test_loopback(test_config(origin), Arc::new(FixtureSecrets))
            .expect("build loopback Consul client"),
    );
    let provider = ConsulPrimaryQuorumProvider::new(
        Arc::clone(&client),
        state,
        ConsulPrimaryQuorumSettings {
            cluster_id: "cluster-a".into(),
            local_node_id: "node-a".into(),
            trusted_membership_public_key: trusted_primary_key,
            membership_anchor: membership.clone(),
            initial_authority_epoch: 4,
        },
        primary.clone(),
    )
    .expect("build enforcing provider");
    *provider.cache.lock().expect("cache lock") = Some(CachedConsulAuthority {
        record: authority,
        modify_index: 9,
        membership_revision: membership.revision,
        membership_digest: membership.membership_digest.clone(),
        observed_at: Instant::now(),
    });

    let request = super::super::PrimaryTransferFenceRequest {
        version: 1,
        cluster_id: "cluster-a".into(),
        current_primary_id: "node-a".into(),
        replacement_primary_id: "node-b".into(),
        next_authority_epoch: 5,
        operation_id: "transfer-five".into(),
    };
    let sign_ack = |node_id: &str, key: &SigningKey| {
        let mut acknowledgement = super::super::PrimaryTransferMemberAcknowledgement {
            version: 1,
            node_id: node_id.into(),
            cluster_id: request.cluster_id.clone(),
            current_primary_id: request.current_primary_id.clone(),
            replacement_primary_id: request.replacement_primary_id.clone(),
            authority_epoch: request.next_authority_epoch,
            operation_id: request.operation_id.clone(),
            issued_at_unix_seconds: now,
            signature: String::new(),
        };
        acknowledgement.signature =
            encode_hex(&key.sign(&acknowledgement.signing_bytes()).to_bytes());
        acknowledgement
    };
    let acknowledgements = vec![sign_ack("node-a", &primary), sign_ack("node-b", &secondary)];
    let expected_key = "homekhelper/authority/v1/transfers/cluster-a/transfer-five";
    let expected_acknowledgements = acknowledgements.clone();

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept receipt write");
        let (headers, body) = fixture_request_from_stream(&mut stream).await;
        assert!(headers.starts_with(
            "PUT /v1/kv/homekhelper/authority/v1/transfers/cluster-a/transfer-five?cas=0 "
        ));
        let receipt: ConsulTransferReceipt =
            serde_json::from_slice(&body).expect("decode persisted receipt");
        assert_eq!(receipt.member_acknowledgements, expected_acknowledgements);
        respond(&mut stream, "200 OK", b"true").await;

        let (mut stream, _) = listener
            .accept()
            .await
            .expect("accept receipt verification");
        let (headers, _) = fixture_request_from_stream(&mut stream).await;
        assert!(headers.starts_with(
            "GET /v1/kv/homekhelper/authority/v1/transfers/cluster-a/transfer-five?consistent "
        ));
        let value = serde_json::json!([{
            "Key": expected_key,
            "Value": BASE64.encode(body),
            "ModifyIndex": 10
        }]);
        respond(&mut stream, "200 OK", value.to_string().as_bytes()).await;
    });

    let receipt = provider
        .authorize_primary_transfer(&request, &acknowledgements)
        .await
        .expect("persist majority-backed transfer receipt");
    assert_eq!(receipt.acknowledged_node_ids, ["node-a", "node-b"]);
    provider
        .verify_primary_transfer_quorum(&request, &acknowledgements, &receipt)
        .await
        .expect("verify durable receipt against Consul");
    server.await.expect("fixture completes");
}

#[tokio::test]
async fn enforcing_consul_provider_commits_epoch_with_receipt_cas_and_reads_it_back() {
    use crate::PrimaryQuorumLeaseProvider;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback Consul fixture");
    let origin = format!("http://{}", listener.local_addr().expect("fixture address"));
    let primary = SigningKey::from_bytes(&[81; 32]);
    let secondary = SigningKey::from_bytes(&[82; 32]);
    let witness = SigningKey::from_bytes(&[83; 32]);
    let primary_public_key = encode_hex(&primary.verifying_key().to_bytes());
    let membership = ConsulMembershipRevision::sign(
        "cluster-a".into(),
        "node-a".into(),
        6,
        vec![
            ConsulMembershipMember {
                node_id: "node-a".into(),
                identity_public_key: primary_public_key.clone(),
            },
            ConsulMembershipMember {
                node_id: "node-b".into(),
                identity_public_key: encode_hex(&secondary.verifying_key().to_bytes()),
            },
            ConsulMembershipMember {
                node_id: "node-c".into(),
                identity_public_key: encode_hex(&witness.verifying_key().to_bytes()),
            },
        ],
        &primary,
    )
    .expect("sign membership revision");
    let request = super::super::PrimaryTransferFenceRequest {
        version: 1,
        cluster_id: "cluster-a".into(),
        current_primary_id: "node-a".into(),
        replacement_primary_id: "node-b".into(),
        next_authority_epoch: 5,
        operation_id: "transfer-epoch-five".into(),
    };
    let now = unix_time_seconds().expect("clock");
    let sign_ack = |node_id: &str, key: &SigningKey| {
        let mut acknowledgement = super::super::PrimaryTransferMemberAcknowledgement {
            version: 1,
            node_id: node_id.into(),
            cluster_id: request.cluster_id.clone(),
            current_primary_id: request.current_primary_id.clone(),
            replacement_primary_id: request.replacement_primary_id.clone(),
            authority_epoch: request.next_authority_epoch,
            operation_id: request.operation_id.clone(),
            issued_at_unix_seconds: now,
            signature: String::new(),
        };
        acknowledgement.signature =
            encode_hex(&key.sign(&acknowledgement.signing_bytes()).to_bytes());
        acknowledgement
    };
    let acknowledgements = vec![sign_ack("node-a", &primary), sign_ack("node-b", &secondary)];
    let quorum_receipt = ConsulTransferReceipt::sign(
        &request,
        &membership,
        &primary_public_key,
        acknowledgements.clone(),
        now,
        &primary,
    )
    .expect("sign majority transfer receipt");
    let fencing_receipt = super::super::PrimaryTransferFenceReceipt {
        version: 1,
        provider_id: "fence.test".into(),
        cluster_id: request.cluster_id.clone(),
        fenced_node_id: request.current_primary_id.clone(),
        replacement_primary_id: request.replacement_primary_id.clone(),
        authority_epoch: request.next_authority_epoch,
        operation_id: request.operation_id.clone(),
        issued_at_unix_seconds: now,
        provider_proof: "test-only verified persistent fence record".into(),
    };
    let mut acknowledged_node_ids = vec!["node-a".to_owned(), "node-b".to_owned()];
    acknowledged_node_ids.sort();
    let outer_quorum_receipt = super::super::PrimaryTransferQuorumReceipt {
        version: 1,
        provider_id: "quorum.consul".into(),
        cluster_id: request.cluster_id.clone(),
        current_primary_id: request.current_primary_id.clone(),
        replacement_primary_id: request.replacement_primary_id.clone(),
        authority_epoch: request.next_authority_epoch,
        operation_id: request.operation_id.clone(),
        acknowledged_node_ids,
        issued_at_unix_seconds: now,
        provider_proof: serde_json::to_string(&quorum_receipt).unwrap(),
    };

    let state = homekhelper_state::StateStore::open(":memory:").expect("open state");
    let old_authority =
        ConsulAuthorityRecord::sign("cluster-a".into(), "node-a".into(), 4, now + 60, &primary)
            .expect("sign old authority");
    let old_authority_index = 19_u64;
    state
        .put(
            CONSUL_HIGH_WATER_NAMESPACE,
            "cluster.cluster-a",
            &serde_json::to_string(&ConsulAuthorityHighWater {
                version: 1,
                cluster_id: "cluster-a".into(),
                authority_epoch: 4,
                consul_modify_index: old_authority_index,
                primary_node_id: "node-a".into(),
                lease_expires_at_unix_seconds: old_authority.lease_expires_at_unix_seconds,
                membership: membership.clone(),
            })
            .expect("serialize high-water"),
        )
        .expect("seed local high-water");
    let client = Arc::new(
        ConsulQuorumKvClient::for_test_loopback(test_config(origin), Arc::new(FixtureSecrets))
            .expect("build loopback Consul client"),
    );
    let provider = ConsulPrimaryQuorumProvider::new(
        Arc::clone(&client),
        state.clone(),
        ConsulPrimaryQuorumSettings {
            cluster_id: "cluster-a".into(),
            local_node_id: "node-a".into(),
            trusted_membership_public_key: primary_public_key.clone(),
            membership_anchor: membership.clone(),
            initial_authority_epoch: 4,
        },
        primary.clone(),
    )
    .expect("build enforcing provider");
    *provider.cache.lock().expect("cache lock") = Some(CachedConsulAuthority {
        record: old_authority.clone(),
        modify_index: old_authority_index,
        membership_revision: membership.revision,
        membership_digest: membership.membership_digest.clone(),
        observed_at: Instant::now(),
    });
    let old_authority_body = BASE64.encode(serde_json::to_vec(&old_authority).unwrap());
    let quorum_receipt_body = BASE64.encode(serde_json::to_vec(&quorum_receipt).unwrap());
    let receipt_key = "homekhelper/authority/v1/transfers/cluster-a/transfer-epoch-five";
    let authority_key = "homekhelper/authority/v1/authority/cluster-a";
    let commit_key = "homekhelper/authority/v1/commits/cluster-a/transfer-epoch-five";
    let server = tokio::spawn(async move {
        // Read and verify the exact quorum receipt before assembling the transaction.
        let (mut stream, _) = listener.accept().await.expect("accept receipt read");
        let (headers, _) = fixture_request_from_stream(&mut stream).await;
        assert!(headers.starts_with(
            "GET /v1/kv/homekhelper/authority/v1/transfers/cluster-a/transfer-epoch-five?consistent "
        ));
        let receipt_response = serde_json::json!([{
            "Key": receipt_key,
            "Value": quorum_receipt_body,
            "ModifyIndex": 23
        }]);
        respond(
            &mut stream,
            "200 OK",
            receipt_response.to_string().as_bytes(),
        )
        .await;

        // The current authority is read consistently and its ModifyIndex is included in CAS.
        let (mut stream, _) = listener.accept().await.expect("accept authority read");
        let (headers, _) = fixture_request_from_stream(&mut stream).await;
        assert!(
            headers
                .starts_with("GET /v1/kv/homekhelper/authority/v1/authority/cluster-a?consistent ")
        );
        let authority_response = serde_json::json!([{
            "Key": authority_key,
            "Value": old_authority_body,
            "ModifyIndex": old_authority_index
        }]);
        respond(
            &mut stream,
            "200 OK",
            authority_response.to_string().as_bytes(),
        )
        .await;

        // Consul applies the old-authority check, exact receipt check, immutable commit-key
        // check, and both writes atomically.
        let (mut stream, _) = listener.accept().await.expect("accept atomic transaction");
        let (headers, body) = fixture_request_from_stream(&mut stream).await;
        assert!(headers.starts_with("PUT /v1/txn "));
        let transaction: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let operations = transaction["Transactions"].as_array().unwrap();
        assert_eq!(operations.len(), 5);
        assert_eq!(operations[0]["KV"]["Verb"], "check-index");
        assert_eq!(operations[0]["KV"]["Key"], authority_key);
        assert_eq!(operations[0]["KV"]["Index"], old_authority_index);
        assert_eq!(operations[1]["KV"]["Verb"], "check-index");
        assert_eq!(operations[1]["KV"]["Key"], receipt_key);
        assert_eq!(operations[1]["KV"]["Index"], 23);
        assert_eq!(operations[2]["KV"]["Verb"], "check-index");
        assert_eq!(operations[2]["KV"]["Key"], commit_key);
        assert_eq!(operations[2]["KV"]["Index"], 0);
        assert_eq!(operations[3]["KV"]["Verb"], "set");
        let next_authority_bytes = BASE64
            .decode(operations[3]["KV"]["Value"].as_str().unwrap())
            .unwrap();
        let next_authority: ConsulAuthorityRecord =
            serde_json::from_slice(&next_authority_bytes).unwrap();
        assert_eq!(next_authority.primary_node_id, "node-b");
        assert_eq!(next_authority.authority_epoch, 5);
        assert_eq!(operations[4]["KV"]["Verb"], "set");
        let commit_bytes = BASE64
            .decode(operations[4]["KV"]["Value"].as_str().unwrap())
            .unwrap();
        let commit: ConsulAuthorityTransferCommit = serde_json::from_slice(&commit_bytes).unwrap();
        assert_eq!(commit.operation_id, "transfer-epoch-five");
        let recovery_values = (next_authority.clone(), commit.clone());
        let next_authority_body = BASE64.encode(next_authority_bytes);
        let commit_body = BASE64.encode(commit_bytes);
        respond(&mut stream, "200 OK", br#"{"Results":[],"Errors":null}"#).await;

        // A post-transaction consistent read proves the new lease is the durable current value.
        let (mut stream, _) = listener.accept().await.expect("accept post-commit read");
        let (headers, _) = fixture_request_from_stream(&mut stream).await;
        assert!(
            headers
                .starts_with("GET /v1/kv/homekhelper/authority/v1/authority/cluster-a?consistent ")
        );
        let authority_response = serde_json::json!([{
            "Key": authority_key,
            "Value": next_authority_body,
            "ModifyIndex": 24
        }]);
        respond(
            &mut stream,
            "200 OK",
            authority_response.to_string().as_bytes(),
        )
        .await;

        // The immutable audit record is read back and checked against both receipts.
        let (mut stream, _) = listener.accept().await.expect("accept commit audit read");
        let (headers, _) = fixture_request_from_stream(&mut stream).await;
        assert!(headers.starts_with(
            "GET /v1/kv/homekhelper/authority/v1/commits/cluster-a/transfer-epoch-five?consistent "
        ));
        let commit_response = serde_json::json!([{
            "Key": commit_key,
            "Value": commit_body,
            "ModifyIndex": 25
        }]);
        respond(
            &mut stream,
            "200 OK",
            commit_response.to_string().as_bytes(),
        )
        .await;
        recovery_values
    });

    let lease = provider
        .commit_primary_transfer(&request, &outer_quorum_receipt, &fencing_receipt)
        .await
        .expect("commit new epoch after verified quorum and fence receipts");
    assert_eq!(lease.local_node_id, "node-b");
    assert_eq!(lease.authority_epoch, 5);
    provider
        .verify_lease(&lease)
        .expect("post-commit provider cache accepts the durable new lease");
    assert_eq!(
        serde_json::from_str::<ConsulAuthorityHighWater>(
            &state
                .get(CONSUL_HIGH_WATER_NAMESPACE, "cluster.cluster-a")
                .unwrap()
                .unwrap()
        )
        .unwrap()
        .authority_epoch,
        5
    );
    let (committed_authority, durable_commit) = server.await.expect("fixture completes");

    // A replacement daemon that restarted with only the previous high-water can recover the
    // already committed epoch, but only after independently verifying the durable fence.
    let recovery_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind transfer-recovery Consul fixture");
    let recovery_origin = format!(
        "http://{}",
        recovery_listener
            .local_addr()
            .expect("recovery fixture address")
    );
    let recovery_state =
        homekhelper_state::StateStore::open(":memory:").expect("open replacement recovery state");
    recovery_state
        .put(
            CONSUL_HIGH_WATER_NAMESPACE,
            "cluster.cluster-a",
            &serde_json::to_string(&ConsulAuthorityHighWater {
                version: 1,
                cluster_id: "cluster-a".into(),
                authority_epoch: 4,
                consul_modify_index: old_authority_index,
                primary_node_id: "node-a".into(),
                lease_expires_at_unix_seconds: old_authority.lease_expires_at_unix_seconds,
                membership: membership.clone(),
            })
            .expect("serialize replacement's previous high-water"),
        )
        .expect("seed replacement's previous high-water");
    let recovery_client = Arc::new(
        ConsulQuorumKvClient::for_test_loopback(
            test_config(recovery_origin),
            Arc::new(FixtureSecrets),
        )
        .expect("build recovery Consul client"),
    );
    let replacement = ConsulPrimaryQuorumProvider::new_observer(
        recovery_client,
        recovery_state.clone(),
        ConsulPrimaryQuorumSettings {
            cluster_id: "cluster-a".into(),
            local_node_id: "node-b".into(),
            trusted_membership_public_key: primary_public_key,
            membership_anchor: membership.clone(),
            initial_authority_epoch: 4,
        },
        primary.verifying_key(),
    )
    .expect("build replacement's read-only recovery verifier");
    let recovery_quorum_body = BASE64.encode(serde_json::to_vec(&quorum_receipt).unwrap());
    let recovery_authority_body = BASE64.encode(serde_json::to_vec(&committed_authority).unwrap());
    let recovery_commit_body = BASE64.encode(serde_json::to_vec(&durable_commit).unwrap());
    let recovery_membership_body = BASE64.encode(serde_json::to_vec(&membership).unwrap());
    let recovery_server = tokio::spawn(async move {
        let (mut stream, _) = recovery_listener
            .accept()
            .await
            .expect("accept current membership read");
        let (headers, _) = fixture_request_from_stream(&mut stream).await;
        assert!(
            headers.starts_with(
                "GET /v1/kv/homekhelper/authority/v1/membership/cluster-a?consistent "
            )
        );
        let response = serde_json::json!([{
            "Key": "homekhelper/authority/v1/membership/cluster-a",
            "Value": recovery_membership_body,
            "ModifyIndex": 12
        }]);
        respond(&mut stream, "200 OK", response.to_string().as_bytes()).await;

        let (mut stream, _) = recovery_listener
            .accept()
            .await
            .expect("accept durable commit read");
        let (headers, _) = fixture_request_from_stream(&mut stream).await;
        assert!(headers.starts_with(
            "GET /v1/kv/homekhelper/authority/v1/commits/cluster-a/transfer-epoch-five?consistent "
        ));
        let response = serde_json::json!([{
            "Key": commit_key,
            "Value": recovery_commit_body,
            "ModifyIndex": 25
        }]);
        respond(&mut stream, "200 OK", response.to_string().as_bytes()).await;

        let (mut stream, _) = recovery_listener
            .accept()
            .await
            .expect("accept quorum receipt read");
        let (headers, _) = fixture_request_from_stream(&mut stream).await;
        assert!(headers.starts_with(
            "GET /v1/kv/homekhelper/authority/v1/transfers/cluster-a/transfer-epoch-five?consistent "
        ));
        let response = serde_json::json!([{
            "Key": receipt_key,
            "Value": recovery_quorum_body,
            "ModifyIndex": 23
        }]);
        respond(&mut stream, "200 OK", response.to_string().as_bytes()).await;

        let (mut stream, _) = recovery_listener
            .accept()
            .await
            .expect("accept current authority read");
        let (headers, _) = fixture_request_from_stream(&mut stream).await;
        assert!(
            headers
                .starts_with("GET /v1/kv/homekhelper/authority/v1/authority/cluster-a?consistent ")
        );
        let response = serde_json::json!([{
            "Key": authority_key,
            "Value": recovery_authority_body,
            "ModifyIndex": 24
        }]);
        respond(&mut stream, "200 OK", response.to_string().as_bytes()).await;
    });
    let fence_provider = FixtureFenceProvider {
        receipt: fencing_receipt.clone(),
    };
    let recovered = replacement
        .recover_committed_primary_transfer(&request, &fence_provider)
        .await
        .expect("recover replacement's high-water only from the committed quorum and fence");
    assert_eq!(recovered.local_node_id, "node-b");
    assert_eq!(recovered.authority_epoch, 5);
    replacement
        .verify_lease(&recovered)
        .expect("recovered provider cache accepts the committed authority");
    assert_eq!(
        serde_json::from_str::<ConsulAuthorityHighWater>(
            &recovery_state
                .get(CONSUL_HIGH_WATER_NAMESPACE, "cluster.cluster-a")
                .unwrap()
                .unwrap()
        )
        .unwrap()
        .authority_epoch,
        5
    );
    recovery_server.await.expect("recovery fixture completes");
}

#[tokio::test]
async fn consul_epoch_transaction_reports_compare_index_conflicts() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback Consul fixture");
    let origin = format!("http://{}", listener.local_addr().expect("fixture address"));
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept transaction");
        let (headers, body) = fixture_request_from_stream(&mut stream).await;
        assert!(headers.starts_with("PUT /v1/txn "));
        let transaction: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(transaction["Transactions"].as_array().unwrap().len(), 5);
        respond(
            &mut stream,
            "409 Conflict",
            br#"{"Errors":[{"OpIndex":0,"What":"index precondition failed"}]}"#,
        )
        .await;
    });
    let client =
        ConsulQuorumKvClient::for_test_loopback(test_config(origin), Arc::new(FixtureSecrets))
            .expect("build loopback Consul client");
    let key = SigningKey::from_bytes(&[84; 32]);
    let authority = ConsulAuthorityRecord::sign(
        "cluster-a".into(),
        "node-b".into(),
        5,
        unix_time_seconds().unwrap() + 30,
        &key,
    )
    .unwrap();
    let request = super::super::PrimaryTransferFenceRequest {
        version: 1,
        cluster_id: "cluster-a".into(),
        current_primary_id: "node-a".into(),
        replacement_primary_id: "node-b".into(),
        next_authority_epoch: 5,
        operation_id: "transfer-conflict".into(),
    };
    let commit = ConsulAuthorityTransferCommit {
        version: 2,
        cluster_id: request.cluster_id.clone(),
        current_primary_id: request.current_primary_id.clone(),
        replacement_primary_id: request.replacement_primary_id.clone(),
        current_epoch: 4,
        next_epoch: 5,
        operation_id: request.operation_id.clone(),
        membership_revision: 1,
        membership_digest: "a".repeat(64),
        quorum_receipt: Some(ConsulTransferReceipt {
            version: 1,
            cluster_id: request.cluster_id.clone(),
            current_primary_id: request.current_primary_id.clone(),
            replacement_primary_id: request.replacement_primary_id.clone(),
            current_epoch: 4,
            next_epoch: 5,
            operation_id: request.operation_id.clone(),
            membership_revision: 1,
            membership_digest: "a".repeat(64),
            member_acknowledgements: Vec::new(),
            issued_at_unix_seconds: 1,
            signature: "test-only".into(),
        }),
        fencing_receipt: Some(super::super::PrimaryTransferFenceReceipt {
            version: 1,
            provider_id: "fence.test".into(),
            cluster_id: request.cluster_id.clone(),
            fenced_node_id: request.current_primary_id.clone(),
            replacement_primary_id: request.replacement_primary_id.clone(),
            authority_epoch: 5,
            operation_id: request.operation_id.clone(),
            issued_at_unix_seconds: 1,
            provider_proof: "test-only".into(),
        }),
        quorum_receipt_sha256: "b".repeat(64),
        fencing_provider_id: "fence.test".into(),
        fencing_receipt_sha256: "c".repeat(64),
        committed_at_unix_seconds: 1,
        signature: "test-only".into(),
    };
    assert!(
        !client
            .commit_authority_transfer_transaction(&request, 19, 23, &authority, &commit,)
            .await
            .expect("CAS conflict is returned as non-commit")
    );
    server.await.expect("fixture completes");
}

#[tokio::test]
async fn pre_embedded_v1_transfer_commit_still_verifies_but_cannot_recover() {
    use ed25519_dalek::Signer;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback Consul fixture");
    let origin = format!("http://{}", listener.local_addr().expect("fixture address"));
    let primary = SigningKey::from_bytes(&[91; 32]);
    let secondary = SigningKey::from_bytes(&[92; 32]);
    let now = unix_time_seconds().expect("clock");
    let request = super::super::PrimaryTransferFenceRequest {
        version: 1,
        cluster_id: "cluster-v1".into(),
        current_primary_id: "node-a".into(),
        replacement_primary_id: "node-b".into(),
        next_authority_epoch: 2,
        operation_id: "transfer-v1".into(),
    };
    let primary_key = encode_hex(&primary.verifying_key().to_bytes());
    let membership = ConsulMembershipRevision::sign(
        request.cluster_id.clone(),
        request.current_primary_id.clone(),
        1,
        vec![
            ConsulMembershipMember {
                node_id: request.current_primary_id.clone(),
                identity_public_key: primary_key.clone(),
            },
            ConsulMembershipMember {
                node_id: request.replacement_primary_id.clone(),
                identity_public_key: encode_hex(&secondary.verifying_key().to_bytes()),
            },
        ],
        &primary,
    )
    .expect("sign anchored membership");
    let sign_ack = |node_id: &str, key: &SigningKey| {
        let mut ack = super::super::PrimaryTransferMemberAcknowledgement {
            version: 1,
            node_id: node_id.into(),
            cluster_id: request.cluster_id.clone(),
            current_primary_id: request.current_primary_id.clone(),
            replacement_primary_id: request.replacement_primary_id.clone(),
            authority_epoch: request.next_authority_epoch,
            operation_id: request.operation_id.clone(),
            issued_at_unix_seconds: now,
            signature: String::new(),
        };
        ack.signature = encode_hex(&key.sign(&ack.signing_bytes()).to_bytes());
        ack
    };
    let quorum_receipt = ConsulTransferReceipt::sign(
        &request,
        &membership,
        &primary_key,
        vec![
            sign_ack(&request.current_primary_id, &primary),
            sign_ack(&request.replacement_primary_id, &secondary),
        ],
        now,
        &primary,
    )
    .expect("sign transfer quorum receipt");
    let fencing_receipt = super::super::PrimaryTransferFenceReceipt {
        version: 1,
        provider_id: "fence.test".into(),
        cluster_id: request.cluster_id.clone(),
        fenced_node_id: request.current_primary_id.clone(),
        replacement_primary_id: request.replacement_primary_id.clone(),
        authority_epoch: request.next_authority_epoch,
        operation_id: request.operation_id.clone(),
        issued_at_unix_seconds: now,
        provider_proof: "persisted-test-fence".into(),
    };
    let mut legacy_commit = ConsulAuthorityTransferCommit {
        version: 1,
        cluster_id: request.cluster_id.clone(),
        current_primary_id: request.current_primary_id.clone(),
        replacement_primary_id: request.replacement_primary_id.clone(),
        current_epoch: 1,
        next_epoch: 2,
        operation_id: request.operation_id.clone(),
        membership_revision: membership.revision,
        membership_digest: membership.membership_digest.clone(),
        quorum_receipt: None,
        fencing_receipt: None,
        quorum_receipt_sha256: digest_json(&quorum_receipt).unwrap(),
        fencing_provider_id: fencing_receipt.provider_id.clone(),
        fencing_receipt_sha256: digest_json(&fencing_receipt).unwrap(),
        committed_at_unix_seconds: now,
        signature: String::new(),
    };
    legacy_commit.signature = encode_hex(&primary.sign(&legacy_commit.signing_bytes()).to_bytes());
    let mut legacy_json = serde_json::to_value(&legacy_commit).unwrap();
    let legacy_object = legacy_json.as_object_mut().unwrap();
    legacy_object.remove("quorum_receipt");
    legacy_object.remove("fencing_receipt");
    let legacy_body = BASE64.encode(serde_json::to_vec(&legacy_json).unwrap());
    let commit_key = "homekhelper/authority/v1/commits/cluster-v1/transfer-v1";
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().await.expect("accept commit read");
            let (headers, _) = fixture_request_from_stream(&mut stream).await;
            assert!(headers.starts_with(
                "GET /v1/kv/homekhelper/authority/v1/commits/cluster-v1/transfer-v1?consistent "
            ));
            let response = serde_json::json!([{
                "Key": commit_key,
                "Value": legacy_body.clone(),
                "ModifyIndex": 40
            }]);
            respond(&mut stream, "200 OK", response.to_string().as_bytes()).await;
        }
    });
    let client =
        ConsulQuorumKvClient::for_test_loopback(test_config(origin), Arc::new(FixtureSecrets))
            .expect("build loopback Consul client");
    let legacy = client
        .read_transfer_commit(
            &request,
            &membership,
            &quorum_receipt,
            &fencing_receipt,
            &primary.verifying_key(),
        )
        .await
        .expect("read and verify old v1 commit")
        .expect("v1 commit exists");
    assert_eq!(legacy.value.version, 1);
    assert!(legacy.value.quorum_receipt.is_none());
    assert!(legacy.value.fencing_receipt.is_none());
    assert!(
        client
            .read_transfer_commit_for_recovery(&request, &membership, &primary.verifying_key(),)
            .await
            .is_err()
    );
    server.await.expect("fixture completes");
}

#[tokio::test]
async fn enforcing_consul_provider_rejects_old_epoch_before_network_io() {
    use crate::PrimaryQuorumLeaseProvider;

    let primary = SigningKey::from_bytes(&[85; 32]);
    let secondary = SigningKey::from_bytes(&[86; 32]);
    let anchor = test_membership_anchor(&primary, &secondary);
    let provider = test_quorum_provider(primary.clone(), anchor.clone(), 4);
    let now = unix_time_seconds().expect("clock");
    let authority =
        ConsulAuthorityRecord::sign("cluster-a".into(), "node-a".into(), 4, now + 60, &primary)
            .expect("sign current authority");
    provider
        .state
        .put(
            CONSUL_HIGH_WATER_NAMESPACE,
            "cluster.cluster-a",
            &serde_json::to_string(&ConsulAuthorityHighWater {
                version: 1,
                cluster_id: "cluster-a".into(),
                authority_epoch: 4,
                consul_modify_index: 9,
                primary_node_id: "node-a".into(),
                lease_expires_at_unix_seconds: authority.lease_expires_at_unix_seconds,
                membership: anchor.clone(),
            })
            .unwrap(),
        )
        .unwrap();
    *provider.cache.lock().unwrap() = Some(CachedConsulAuthority {
        record: authority,
        modify_index: 9,
        membership_revision: anchor.revision,
        membership_digest: anchor.membership_digest.clone(),
        observed_at: Instant::now(),
    });
    let request = super::super::PrimaryTransferFenceRequest {
        version: 1,
        cluster_id: "cluster-a".into(),
        current_primary_id: "node-a".into(),
        replacement_primary_id: "node-b".into(),
        next_authority_epoch: 4,
        operation_id: "stale-epoch".into(),
    };
    let stale_receipt = ConsulTransferReceipt {
        version: 1,
        cluster_id: "cluster-a".into(),
        current_primary_id: "node-a".into(),
        replacement_primary_id: "node-b".into(),
        current_epoch: 3,
        next_epoch: 4,
        operation_id: request.operation_id.clone(),
        membership_revision: anchor.revision,
        membership_digest: anchor.membership_digest.clone(),
        member_acknowledgements: Vec::new(),
        issued_at_unix_seconds: now,
        signature: String::new(),
    };
    let quorum_receipt = super::super::PrimaryTransferQuorumReceipt {
        version: 1,
        provider_id: "quorum.consul".into(),
        cluster_id: request.cluster_id.clone(),
        current_primary_id: request.current_primary_id.clone(),
        replacement_primary_id: request.replacement_primary_id.clone(),
        authority_epoch: request.next_authority_epoch,
        operation_id: request.operation_id.clone(),
        acknowledged_node_ids: Vec::new(),
        issued_at_unix_seconds: now,
        provider_proof: serde_json::to_string(&stale_receipt).unwrap(),
    };
    let fencing_receipt = super::super::PrimaryTransferFenceReceipt {
        version: 1,
        provider_id: "fence.test".into(),
        cluster_id: request.cluster_id.clone(),
        fenced_node_id: request.current_primary_id.clone(),
        replacement_primary_id: request.replacement_primary_id.clone(),
        authority_epoch: request.next_authority_epoch,
        operation_id: request.operation_id.clone(),
        issued_at_unix_seconds: now,
        provider_proof: "test-only".into(),
    };
    let error = provider
        .commit_primary_transfer(&request, &quorum_receipt, &fencing_receipt)
        .await
        .expect_err("old epoch must not trigger Consul reads or writes");
    assert!(error.to_string().contains("stale"));
}

#[test]
fn production_config_requires_https_and_safe_key_and_secret_references() {
    let https = ConsulQuorumConfig {
        api_origin: "https://consul.example:8501".into(),
        key_prefix: "homekhelper/authority/v1".into(),
        bearer_secret_key: "consul-token".into(),
    };
    https.validate().expect("valid HTTPS config");
    let mut invalid = https;
    invalid.api_origin = "http://consul.example:8500".into();
    assert!(invalid.validate().is_err());
    invalid.api_origin = "https://consul.example".into();
    invalid.key_prefix = "homekhelper/../escape".into();
    assert!(invalid.validate().is_err());
}

#[test]
fn lease_clock_guard_fails_closed_on_wall_clock_rollback_or_large_step() {
    let guard = LeaseClockGuard::default();
    let start = Instant::now();
    assert_eq!(
        guard.observe(1_000, start).expect("initial trusted sample"),
        1_000
    );
    assert_eq!(
        guard
            .observe(1_010, start + Duration::from_secs(10))
            .expect("wall clock tracks monotonic time"),
        1_010
    );
    assert!(
        guard
            .observe(1_000, start + Duration::from_secs(15))
            .is_err()
    );
}
