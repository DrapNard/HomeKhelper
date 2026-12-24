//! Endpoints.

use super::*;

pub(crate) fn validate_node_id(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 96
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("node identifier is not portable")
    }
    Ok(())
}

pub(crate) async fn send_node_message(
    store: StateStore,
    secrets: Option<Arc<dyn SecretStore>>,
    transport: Option<Arc<dyn NodeTransport>>,
    node_id: String,
    operation: String,
    input: serde_json::Value,
) -> Result<serde_json::Value> {
    validate_transport_operation(&operation)?;
    validate_node_id(&node_id)?;
    let peer: NodePeer = store
        .get(PEERS_NAMESPACE, &node_id)?
        .context("node peer does not exist")
        .and_then(|value| serde_json::from_str(&value).map_err(Into::into))?;
    if peer.revoked {
        bail!("refusing to contact a revoked node")
    }
    let configuration: NodeTransportConfiguration = store
        .get(TRANSPORT_CONFIG_NAMESPACE, &node_id)?
        .context("node transport is not configured")
        .and_then(|value| serde_json::from_str(&value).map_err(Into::into))?;
    validate_transport_endpoint(&configuration.endpoint)?;
    validate_secret_key_reference(&configuration.credential_secret_key)?;
    let endpoint = url::Url::parse(&configuration.endpoint)?;
    let secrets = secrets.context("nodes transport requires a configured SecretStore")?;
    let token = secrets
        .get(
            TRANSPORT_SECRET_NAMESPACE,
            &configuration.credential_secret_key,
        )
        .await?
        .context("node transport credential does not exist")?;
    let token = std::str::from_utf8(&token).context("node transport credential is not UTF-8")?;
    if token.is_empty() {
        bail!("node transport credential is empty")
    }
    let transport = transport.context("no nodes transport provider is deployed")?;
    transport.invoke(&endpoint, token, &operation, input).await
}

pub(crate) fn spawn_endpoint_discovery(
    workers: &mut tokio::task::JoinSet<(String, Result<Vec<NodeEndpointAdvertisement>>)>,
    remaining: &mut std::vec::IntoIter<String>,
    store: StateStore,
    secrets: Option<Arc<dyn SecretStore>>,
    transport: Option<Arc<dyn NodeTransport>>,
    resource: String,
) {
    let Some(node_id) = remaining.next() else {
        return;
    };
    workers.spawn(async move {
        let response = send_node_message(
            store,
            secrets,
            transport,
            node_id.clone(),
            "list_endpoint_advertisements".into(),
            json!({"resource":resource}),
        )
        .await
        .and_then(|value| {
            let advertisements: Vec<NodeEndpointAdvertisement> =
                serde_json::from_value(value).context("decode peer endpoint advertisements")?;
            if advertisements.len() > MAX_ENDPOINT_ADVERTISEMENTS_PER_RESPONSE {
                bail!("peer endpoint response exceeds its advertisement limit")
            }
            Ok(advertisements)
        });
        (node_id, response)
    });
}

pub(crate) fn spawn_endpoint_relay(
    workers: &mut tokio::task::JoinSet<(String, bool)>,
    remaining: &mut std::vec::IntoIter<String>,
    store: StateStore,
    secrets: Option<Arc<dyn SecretStore>>,
    transport: Option<Arc<dyn NodeTransport>>,
    advertisement: serde_json::Value,
) {
    let Some(node_id) = remaining.next() else {
        return;
    };
    workers.spawn(async move {
        let delivered = send_node_message(
            store,
            secrets,
            transport,
            node_id.clone(),
            "publish_endpoint".into(),
            advertisement,
        )
        .await
        .is_ok();
        (node_id, delivered)
    });
}

pub(crate) fn spawn_endpoint_probe(
    workers: &mut tokio::task::JoinSet<(String, Result<u32>)>,
    remaining: &mut std::vec::IntoIter<String>,
    store: StateStore,
    secrets: Option<Arc<dyn SecretStore>>,
    transport: Option<Arc<dyn NodeTransport>>,
    semaphore: Arc<tokio::sync::Semaphore>,
) {
    let Some(node_id) = remaining.next() else {
        return;
    };
    workers.spawn(async move {
        let permit = tokio::time::timeout(ENDPOINT_PROBE_TIMEOUT, semaphore.acquire_owned()).await;
        let Ok(Ok(_permit)) = permit else {
            return (node_id, Err(anyhow!("node probe capacity is unavailable")));
        };
        let started = Instant::now();
        let probe = tokio::time::timeout(
            ENDPOINT_PROBE_TIMEOUT,
            send_node_message(
                store,
                secrets,
                transport,
                node_id.clone(),
                "probe".into(),
                serde_json::json!({}),
            ),
        )
        .await;
        let result = match probe {
            Ok(Ok(response)) if response == serde_json::json!({"reachable": true}) => {
                Ok(started.elapsed().as_millis().min(u32::MAX as u128) as u32)
            }
            Ok(Ok(_)) => Err(anyhow!("node probe response was invalid")),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(anyhow!("node probe timed out")),
        };
        (node_id, result)
    });
}

pub(crate) fn endpoint_affinity_key(subject_id: uuid::Uuid, resource: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(subject_id.as_bytes());
    hasher.update([0]);
    hasher.update(resource.as_bytes());
    hex_encode(&hasher.finalize())
}

pub(crate) fn endpoint_affinity_key_for_client(
    subject_id: uuid::Uuid,
    resource: &str,
    source_ip: Option<&str>,
) -> String {
    let Some(source_ip) = source_ip
        .and_then(|value| value.parse::<std::net::IpAddr>().ok())
        .map(|value| value.to_string())
    else {
        return endpoint_affinity_key(subject_id, resource);
    };
    let mut hasher = Sha256::new();
    hasher.update(b"client-affinity-v1\0");
    hasher.update(subject_id.as_bytes());
    hasher.update([0]);
    hasher.update(source_ip.as_bytes());
    hasher.update([0]);
    hasher.update(resource.as_bytes());
    hex_encode(&hasher.finalize())
}

pub(crate) fn endpoint_conflict_key(node_id: &str, resource: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update((node_id.len() as u64).to_be_bytes());
    hasher.update(node_id.as_bytes());
    hasher.update((resource.len() as u64).to_be_bytes());
    hasher.update(resource.as_bytes());
    hex_encode(&hasher.finalize())
}

pub(crate) fn endpoint_affinity_tie_break(
    subject_id: uuid::Uuid,
    resource: &str,
    node_id: &str,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(subject_id.as_bytes());
    hasher.update([0]);
    hasher.update(resource.as_bytes());
    hasher.update([0]);
    hasher.update(node_id.as_bytes());
    hasher.finalize().into()
}

/// Balance new sessions only among the fresher measured routes when any exist, or among
/// advertised-latency routes otherwise. The two-times-plus-25ms envelope avoids assigning a
/// session to an endpoint that is materially slower than the best available candidate.
pub(crate) fn latency_eligible_endpoint_candidates(
    candidates: Vec<serde_json::Value>,
) -> Vec<serde_json::Value> {
    let has_measurements = candidates
        .iter()
        .any(|candidate| candidate["latency_source"] == "measured");
    let mut preferred = candidates
        .into_iter()
        .filter(|candidate| !has_measurements || candidate["latency_source"] == "measured")
        .collect::<Vec<_>>();
    let best_latency = preferred
        .iter()
        .filter_map(|candidate| candidate["selection_latency_millis"].as_u64())
        .min()
        .unwrap_or_default();
    let latency_limit = best_latency
        .saturating_mul(u64::from(MAX_ENDPOINT_LATENCY_RATIO))
        .saturating_add(u64::from(MAX_ENDPOINT_LATENCY_SKEW_MILLIS));
    preferred.retain(|candidate| {
        candidate["selection_latency_millis"]
            .as_u64()
            .is_some_and(|latency| latency <= latency_limit)
    });
    preferred
}

pub(crate) fn endpoint_observation_key(
    node_id: &str,
    identity_public_key: &str,
    resource: &str,
) -> String {
    hex_encode(&Sha256::digest(
        format!("{node_id}\n{identity_public_key}\n{resource}").as_bytes(),
    ))
}

pub(crate) fn persist_endpoint_observation(
    store: &StateStore,
    key: &str,
    observation: &EndpointLatencyObservation,
    now: u64,
) -> Result<bool> {
    persist_endpoint_observation_update(store, key, Some(observation.clone()), now)
}

pub(crate) fn persist_endpoint_transport_failure_observation(
    store: &StateStore,
    key: &str,
    now: u64,
) -> Result<bool> {
    // Allocate the observation generation and insert the bounded failure marker in one
    // transaction. An overlapping successful probe therefore either precedes or supersedes
    // this marker according to its durable sequence, never by an interleaved check/write.
    persist_endpoint_observation_update(store, key, None, now)
}

pub(crate) fn persist_endpoint_observation_update(
    store: &StateStore,
    key: &str,
    observation: Option<EndpointLatencyObservation>,
    now: u64,
) -> Result<bool> {
    store.transaction(|transaction| {
        let observation = match observation {
            Some(observation) => observation,
            None => {
                let previous = transaction
                    .query_row(
                        "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '0')",
                        (ENDPOINT_PROBE_SEQUENCE_NAMESPACE, ENDPOINT_PROBE_SEQUENCE_KEY),
                        |row| row.get::<_, String>(0),
                    )?
                    .parse::<u64>()
                    .context("stored endpoint probe sequence is invalid")?;
                let next = previous
                    .checked_add(1)
                    .context("endpoint probe sequence is exhausted")?;
                transaction.execute(
                    "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
                    (ENDPOINT_PROBE_SEQUENCE_NAMESPACE, ENDPOINT_PROBE_SEQUENCE_KEY, next.to_string()),
                )?;
                EndpointLatencyObservation {
                    probe_sequence: next,
                    measured_at_unix_seconds: now,
                    latency_millis: 0,
                    reachable: false,
                }
            }
        };
        let serialized = serde_json::to_string(&observation)?;
        let entries = {
            let mut statement =
                transaction.prepare("SELECT key,value FROM kv WHERE namespace=?1 ORDER BY key")?;
            let rows = statement.query_map([ENDPOINT_OBSERVATIONS_NAMESPACE], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        let mut oldest: Option<(String, u64)> = None;
        let mut count = 0;
        let mut contains_key = false;
        for (existing_key, value) in entries {
            let Ok(existing) = serde_json::from_str::<EndpointLatencyObservation>(&value) else {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (ENDPOINT_OBSERVATIONS_NAMESPACE, &existing_key),
                )?;
                continue;
            };
            if existing.measured_at_unix_seconds > now
                || now.saturating_sub(existing.measured_at_unix_seconds)
                    > MAX_ENDPOINT_OBSERVATION_AGE_SECONDS
            {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (ENDPOINT_OBSERVATIONS_NAMESPACE, &existing_key),
                )?;
                continue;
            }
            count += 1;
            if existing_key == key {
                contains_key = true;
                // Compare and replace under one SQLite transaction so simultaneous probe batches
                // cannot interleave the stale check and write and let an older result win.
                if existing.probe_sequence > observation.probe_sequence {
                    return Ok(false);
                }
            } else if oldest
                .as_ref()
                .is_none_or(|(_, timestamp)| existing.measured_at_unix_seconds < *timestamp)
            {
                oldest = Some((existing_key, existing.measured_at_unix_seconds));
            }
        }
        if count >= MAX_ENDPOINT_OBSERVATIONS && !contains_key {
            if let Some((oldest_key, _)) = oldest {
                transaction.execute(
                    "DELETE FROM kv WHERE namespace=?1 AND key=?2",
                    (ENDPOINT_OBSERVATIONS_NAMESPACE, oldest_key),
                )?;
            } else {
                bail!("endpoint observation cache is at capacity")
            }
        }
        transaction.execute(
            "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
            (ENDPOINT_OBSERVATIONS_NAMESPACE, key, serialized),
        )?;
        Ok(true)
    })
}

pub(crate) fn next_endpoint_probe_sequence(store: &StateStore) -> Result<u64> {
    store.transaction(|transaction| {
        let previous = transaction
            .query_row(
                "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '0')",
                (ENDPOINT_PROBE_SEQUENCE_NAMESPACE, ENDPOINT_PROBE_SEQUENCE_KEY),
                |row| row.get::<_, String>(0),
            )?
            .parse::<u64>()
            .context("stored endpoint probe sequence is invalid")?;
        let next = previous
            .checked_add(1)
            .context("endpoint probe sequence is exhausted")?;
        transaction.execute(
            "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
            (ENDPOINT_PROBE_SEQUENCE_NAMESPACE, ENDPOINT_PROBE_SEQUENCE_KEY, next.to_string()),
        )?;
        Ok(next)
    })
}

/// Merge one revision into an inventory and return whether it changed the stored state.
pub(crate) fn merge_endpoint_advertisement(
    entries: &mut Vec<NodeEndpointAdvertisement>,
    advertisement: NodeEndpointAdvertisement,
) -> Result<bool> {
    if let Some(existing) = entries
        .iter()
        .find(|entry| entry.resource == advertisement.resource)
    {
        let is_older = existing.version > advertisement.version
            || (existing.version >= 2 && advertisement.version == 1)
            || (existing.version >= 2
                && advertisement.version >= 2
                && existing.sequence > advertisement.sequence);
        if is_older {
            bail!("stale node endpoint advertisement conflicts with a newer revision")
        }
        if existing.version >= 2
            && advertisement.version >= 2
            && existing.sequence == advertisement.sequence
            && existing != &advertisement
        {
            bail!("node endpoint advertisement revision conflicts with different content")
        }
        if existing == &advertisement {
            return Ok(false);
        }
    } else if entries.len() >= MAX_ENDPOINT_ADVERTISEMENTS_PER_RESPONSE {
        bail!("node endpoint inventory exceeds its advertisement limit")
    }

    entries.retain(|entry| entry.resource != advertisement.resource);
    entries.push(advertisement);
    entries.sort_by(|left, right| left.resource.cmp(&right.resource));
    Ok(true)
}

pub(crate) fn retain_unexpired_endpoint_advertisements(
    entries: &mut Vec<NodeEndpointAdvertisement>,
    now: u64,
) {
    entries.retain(|entry| entry.expires_at_unix_seconds > now);
}
