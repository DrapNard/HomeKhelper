//! Validation.

use super::*;

pub(crate) fn validate_public_key(value: &str) -> Result<()> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("node identity key must be a 32-byte hexadecimal public key")
    }
    Ok(())
}

pub(crate) fn validate_secret_key_reference(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("node transport credential key is invalid")
    }
    Ok(())
}

pub(crate) fn validate_transport_endpoint(value: &str) -> Result<()> {
    let endpoint =
        url::Url::parse(value).map_err(|_| anyhow!("node transport endpoint is invalid"))?;
    if endpoint.scheme() != "https"
        || endpoint.host_str().is_none()
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.path() != "/"
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
    {
        bail!(
            "node transport endpoint must be an absolute HTTPS origin without a path, credentials, query, or fragment"
        )
    }
    Ok(())
}

pub(crate) fn validate_transport_operation(operation: &str) -> Result<()> {
    match operation {
        "accept_enrollment"
        | "apply_policy_snapshot"
        | "prepare_graceful_handover"
        | "commit_graceful_handover"
        | "publish_endpoint"
        | "list_endpoint_advertisements"
        | "probe" => Ok(()),
        _ => bail!("nodes transport operation is not allowed"),
    }
}

pub(crate) fn validate_resource(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 256
        || value
            .split('/')
            .any(|component| matches!(component, "." | ".."))
        || !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'.' | b'_' | b'-' | b'/')
        })
    {
        bail!("node endpoint resource is invalid")
    }
    Ok(())
}

pub(crate) fn advertisement_signing_bytes(advertisement: &NodeEndpointAdvertisement) -> Vec<u8> {
    if advertisement.version == 1 {
        // Keep verification compatible with endpoint hints already persisted by V1 nodes.
        format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            advertisement.version,
            advertisement.node_id,
            advertisement.resource,
            advertisement.endpoint,
            advertisement.latency_millis,
            advertisement.expires_at_unix_seconds,
        )
    } else if advertisement.version == 2 {
        format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            advertisement.version,
            advertisement.node_id,
            advertisement.resource,
            advertisement.endpoint,
            advertisement.latency_millis,
            advertisement.sequence,
            advertisement.issued_at_unix_seconds,
            advertisement.expires_at_unix_seconds,
        )
    } else {
        format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            advertisement.version,
            advertisement.node_id,
            advertisement.resource,
            advertisement.endpoint,
            advertisement.latency_millis,
            advertisement.capacity_weight,
            advertisement.sequence,
            advertisement.issued_at_unix_seconds,
            advertisement.expires_at_unix_seconds,
        )
    }
    .into_bytes()
}

/// Canonical bytes used by a joining node to sign its enrollment request. This is public so
/// optional transports can construct the request without importing a private Rust API.
pub fn enrollment_request_signing_bytes(request: &NodeEnrollmentRequest) -> Vec<u8> {
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        request.version,
        request.node_id,
        request.identity_public_key,
        request.issued_at_unix_seconds,
        request.expires_at_unix_seconds,
        request.nonce,
    )
    .into_bytes()
}

/// Canonical bytes used by the configured primary to sign a policy snapshot. Rules are encoded
/// as JSON after sorting by their original id, making the signature independent of input order.
pub fn policy_snapshot_signing_bytes(snapshot: &NodePolicySnapshot) -> Result<Vec<u8>> {
    let mut rules = snapshot.rules.clone();
    rules.sort_by(|left, right| left.id.cmp(&right.id));
    if snapshot.version == 1 {
        return Ok(format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            snapshot.version,
            snapshot.authority_node_id,
            snapshot.sequence,
            snapshot.issued_at_unix_seconds,
            snapshot.expires_at_unix_seconds,
            serde_json::to_string(&rules)?,
        )
        .into_bytes());
    }
    Ok(format!(
        "homekhelper/policy-snapshot/v2\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        snapshot.authority_node_id,
        snapshot.sequence,
        snapshot.issued_at_unix_seconds,
        snapshot.expires_at_unix_seconds,
        serde_json::to_string(&snapshot.authority_lease)?,
        serde_json::to_string(&rules)?,
        snapshot.version,
    )
    .into_bytes())
}

/// Canonical, domain-separated bytes for the app-open handoff signature. Its claims are kept
/// deliberately small and ordered explicitly so Rust/serde implementation details do not leak
/// into the peer protocol.
pub fn app_open_handoff_signing_bytes(handoff: &AppOpenAuthorizationHandoff) -> Vec<u8> {
    format!(
        "homekhelper/app-open-handoff/v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        handoff.version,
        handoff.issuer_node_id,
        handoff.audience_node_id,
        handoff.subject_id,
        handoff.subject_username,
        handoff.resource,
        handoff.endpoint,
        handoff.action,
        handoff.issued_at_unix_seconds,
        handoff.expires_at_unix_seconds,
        handoff.nonce,
    )
    .into_bytes()
}

/// Canonical, domain-separated bytes for a one-use remote power authorization. Bind every
/// authority, target, confirmation and replay field explicitly rather than serializing JSON.
pub fn remote_power_handoff_signing_bytes(handoff: &RemotePowerAuthorizationHandoff) -> Vec<u8> {
    format!(
        "homekhelper/remote-power-handoff/v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        handoff.version,
        handoff.issuer_node_id,
        handoff.audience_node_id,
        handoff.subject_id,
        handoff.subject_username,
        handoff.resource,
        handoff.action,
        handoff.confirmation,
        handoff.request_id,
        handoff.issued_at_unix_seconds,
        handoff.expires_at_unix_seconds,
        handoff.nonce,
    )
    .into_bytes()
}

pub fn remote_power_confirmation(action: &str, node_id: &str) -> Result<String> {
    validate_node_id(node_id)?;
    match action {
        "power.reboot" => Ok(format!("REBOOT NODE {node_id}")),
        "power.shutdown" => Ok(format!("SHUT DOWN NODE {node_id}")),
        _ => bail!("remote power action is not allowed"),
    }
}

/// Verify the enrolled source signature and exact target/action/confirmation binding. This is
/// identity evidence only; target ACL evaluation and one-use consumption remain separate steps.
pub fn validate_remote_power_handoff(
    handoff: &RemotePowerAuthorizationHandoff,
    peer: &NodePeer,
    local_node_id: &str,
    now: u64,
) -> Result<()> {
    if peer.revoked {
        bail!("revoked node peers cannot issue remote power handoffs")
    }
    validate_node_id(local_node_id)?;
    validate_node_id(&handoff.issuer_node_id)?;
    validate_node_id(&handoff.audience_node_id)?;
    if handoff.version != REMOTE_POWER_HANDOFF_VERSION
        || handoff.issuer_node_id != peer.node_id
        || handoff.audience_node_id != local_node_id
        || handoff.issuer_node_id == handoff.audience_node_id
    {
        bail!("remote power handoff has an incompatible version or node identity")
    }
    let expected_resource = format!("node:{local_node_id}");
    let expected_confirmation = remote_power_confirmation(&handoff.action, local_node_id)?;
    if handoff.resource != expected_resource || handoff.confirmation != expected_confirmation {
        bail!("remote power handoff target or confirmation does not match")
    }
    uuid::Uuid::parse_str(&handoff.subject_id)
        .map_err(|_| anyhow!("remote power handoff subject id is invalid"))?;
    validate_handoff_username(&handoff.subject_username)?;
    uuid::Uuid::parse_str(&handoff.request_id)
        .map_err(|_| anyhow!("remote power handoff request id is invalid"))?;
    if handoff.nonce.len() != 64
        || !handoff
            .nonce
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        bail!("remote power handoff nonce must be lowercase 32-byte hexadecimal")
    }
    if handoff.issued_at_unix_seconds > now.saturating_add(5)
        || handoff.expires_at_unix_seconds <= now
        || handoff.expires_at_unix_seconds <= handoff.issued_at_unix_seconds
        || handoff
            .expires_at_unix_seconds
            .saturating_sub(handoff.issued_at_unix_seconds)
            > MAX_REMOTE_POWER_HANDOFF_LIFETIME_SECONDS
        || handoff.expires_at_unix_seconds
            > now.saturating_add(MAX_REMOTE_POWER_HANDOFF_LIFETIME_SECONDS)
    {
        bail!("remote power handoff expiry is invalid")
    }
    let public_key = decode_hex::<32>(&peer.identity_public_key, "node peer public key")?;
    let verifying_key = VerifyingKey::from_bytes(&public_key)
        .map_err(|_| anyhow!("node peer public key is invalid"))?;
    let signature = decode_hex::<64>(&handoff.signature, "remote power handoff signature")?;
    verifying_key
        .verify(
            &remote_power_handoff_signing_bytes(handoff),
            &Signature::from_bytes(&signature),
        )
        .map_err(|_| anyhow!("remote power handoff signature does not match peer identity"))
}

pub(crate) fn consume_remote_power_handoff(
    state: &StateStore,
    handoff: &RemotePowerAuthorizationHandoff,
    now: u64,
) -> Result<()> {
    let nonce_key = Sha256::digest(
        format!(
            "remote-power-nonce\n{}\n{}\n{}",
            handoff.issuer_node_id, handoff.audience_node_id, handoff.nonce
        )
        .as_bytes(),
    );
    let request_key = Sha256::digest(
        format!(
            "remote-power-request\n{}\n{}\n{}",
            handoff.issuer_node_id, handoff.audience_node_id, handoff.request_id
        )
        .as_bytes(),
    );
    let to_hex = |digest: &[u8]| {
        digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let nonce_key = to_hex(&nonce_key);
    let request_key = to_hex(&request_key);
    let now_sql = i64::try_from(now).context("Unix timestamp exceeds SQLite integer range")?;
    state.transaction(|transaction| {
        transaction.execute(
            "DELETE FROM kv WHERE namespace=?1 AND CAST(value AS INTEGER)<=?2",
            (REMOTE_POWER_HANDOFF_NONCES_NAMESPACE, now_sql),
        )?;
        let active: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM kv WHERE namespace=?1",
            [REMOTE_POWER_HANDOFF_NONCES_NAMESPACE],
            |row| row.get(0),
        )?;
        if active >= MAX_ACTIVE_REMOTE_POWER_HANDOFFS {
            bail!("remote power handoff replay cache is at capacity")
        }
        let expires = handoff.expires_at_unix_seconds.to_string();
        for key in [&nonce_key, &request_key] {
            let inserted = transaction.execute(
                "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO NOTHING",
                (REMOTE_POWER_HANDOFF_NONCES_NAMESPACE, key, &expires),
            )?;
            if inserted != 1 {
                bail!("remote power handoff was already used")
            }
        }
        Ok(())
    })
}

/// Canonical, domain-separated bytes for one signed app proxy request. Every field is included
/// explicitly so a ticket cannot be retargeted to another node, app, method, URI, or body.
pub fn app_proxy_ticket_signing_bytes(ticket: &AppProxyAuthorizationTicket) -> Vec<u8> {
    if ticket.version == 1 {
        format!(
            "homekhelper/app-proxy-ticket/v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            ticket.version,
            ticket.issuer_node_id,
            ticket.audience_node_id,
            ticket.subject_id,
            ticket.subject_username,
            ticket.resource,
            ticket.action,
            ticket.method,
            ticket.path_and_query,
            ticket.issued_at_unix_seconds,
            ticket.expires_at_unix_seconds,
            ticket.nonce,
        )
        .into_bytes()
    } else {
        format!(
            "homekhelper/app-proxy-ticket/v2\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
            ticket.version,
            ticket.issuer_node_id,
            ticket.audience_node_id,
            ticket.subject_id,
            ticket.subject_username,
            ticket.resource,
            ticket.action,
            ticket.method,
            ticket.path_and_query,
            ticket.body_sha256,
            ticket.issued_at_unix_seconds,
            ticket.expires_at_unix_seconds,
            ticket.nonce,
        )
        .into_bytes()
    }
}

/// Validate a peer signature and exact app-proxy request binding. The source node's short-lived
/// signed ticket carries its `app.open` decision across the proxy boundary; destination identity
/// matching and nonce consumption are performed by `NodesPlugin` after this check succeeds.
pub fn validate_app_proxy_ticket(
    ticket: &AppProxyAuthorizationTicket,
    peer: &NodePeer,
    local_node_id: &str,
    request: AppProxyRequestBinding<'_>,
    now: u64,
) -> Result<()> {
    if peer.revoked {
        bail!("revoked node peers cannot issue app proxy tickets")
    }
    validate_node_id(local_node_id)?;
    validate_node_id(&ticket.issuer_node_id)?;
    validate_node_id(&ticket.audience_node_id)?;
    if !matches!(ticket.version, 1 | APP_PROXY_TICKET_VERSION)
        || ticket.issuer_node_id != peer.node_id
        || ticket.audience_node_id != local_node_id
    {
        bail!("app proxy ticket has an incompatible version or node identity")
    }
    validate_app_resource(&ticket.resource)?;
    validate_app_resource(request.resource)?;
    validate_app_proxy_request_target(&ticket.method, &ticket.path_and_query)?;
    validate_app_proxy_request_target(request.method, request.path_and_query)?;
    validate_app_proxy_body_digest(&ticket.body_sha256)?;
    validate_app_proxy_body_digest(request.body_sha256)?;
    if ticket.resource != request.resource
        || ticket.action != "app.open"
        || ticket.method != request.method
        || ticket.path_and_query != request.path_and_query
    {
        bail!("app proxy ticket does not match the requested app, method or target")
    }
    if ticket.version == 1 {
        // Old peers did not sign a body digest. Accept their tickets only for bodyless safe
        // requests, where there is no payload whose content could be changed in transit.
        if ticket.body_sha256 != EMPTY_APP_PROXY_BODY_SHA256
            || request.body_sha256 != EMPTY_APP_PROXY_BODY_SHA256
            || !matches!(request.method, "GET" | "HEAD" | "OPTIONS")
        {
            bail!("legacy app proxy tickets cannot authorize request bodies or unsafe methods")
        }
    } else if ticket.body_sha256 != request.body_sha256 {
        bail!("app proxy ticket body digest does not match the request body")
    }
    uuid::Uuid::parse_str(&ticket.subject_id)
        .map_err(|_| anyhow!("app proxy ticket subject id is invalid"))?;
    validate_handoff_username(&ticket.subject_username)?;
    if ticket.nonce.len() != 64
        || !ticket
            .nonce
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        bail!("app proxy ticket nonce must be lowercase 32-byte hexadecimal")
    }
    if ticket.issued_at_unix_seconds > now.saturating_add(5)
        || ticket.expires_at_unix_seconds <= now
        || ticket.expires_at_unix_seconds <= ticket.issued_at_unix_seconds
        || ticket
            .expires_at_unix_seconds
            .saturating_sub(ticket.issued_at_unix_seconds)
            > MAX_APP_PROXY_TICKET_LIFETIME_SECONDS
        || ticket.expires_at_unix_seconds
            > now.saturating_add(MAX_APP_PROXY_TICKET_LIFETIME_SECONDS)
    {
        bail!("app proxy ticket expiry is invalid")
    }
    let public_key = decode_hex::<32>(&peer.identity_public_key, "node peer public key")?;
    let verifying_key = VerifyingKey::from_bytes(&public_key)
        .map_err(|_| anyhow!("node peer public key is invalid"))?;
    let signature = decode_hex::<64>(&ticket.signature, "app proxy ticket signature")?;
    verifying_key
        .verify(
            &app_proxy_ticket_signing_bytes(ticket),
            &Signature::from_bytes(&signature),
        )
        .map_err(|_| anyhow!("app proxy ticket signature does not match peer identity"))
}

pub(crate) fn validate_app_proxy_body_digest(value: &str) -> Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        bail!("app proxy body digest must be lowercase SHA-256 hexadecimal")
    }
    Ok(())
}

pub(crate) fn validate_app_proxy_request_target(method: &str, path_and_query: &str) -> Result<()> {
    if !matches!(
        method,
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
    ) {
        bail!("app proxy HTTP method is not allowed")
    }
    if path_and_query.is_empty()
        || path_and_query.len() > MAX_APP_PROXY_TARGET_BYTES
        || !path_and_query.starts_with('/')
        || path_and_query.starts_with("//")
        || path_and_query.contains('#')
        || path_and_query.contains('\\')
        || !path_and_query
            .bytes()
            .all(|byte| (0x21..=0x7e).contains(&byte))
    {
        bail!("app proxy target must be a bounded origin-form URI")
    }
    let bytes = path_and_query.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                bail!("app proxy target contains invalid percent encoding")
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    Ok(())
}

pub(crate) fn validate_app_resource(resource: &str) -> Result<()> {
    validate_resource(resource)?;
    let Some(app_id) = resource.strip_prefix("app:") else {
        bail!("app-open handoff resource must be an app resource")
    };
    if app_id.is_empty()
        || app_id.len() > 128
        || !app_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("app-open handoff resource is invalid")
    }
    Ok(())
}

pub(crate) fn validate_handoff_username(username: &str) -> Result<()> {
    if !(3..=64).contains(&username.len())
        || !username.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
    {
        bail!("app-open handoff subject username is invalid")
    }
    Ok(())
}

/// Validate a handoff's issuer signature and the exact destination request. This does not
/// authorize a user; the caller must authenticate that user and apply the destination's ACL.
pub fn validate_app_open_handoff(
    handoff: &AppOpenAuthorizationHandoff,
    peer: &NodePeer,
    local_node_id: &str,
    requested_resource: &str,
    requested_action: &str,
    now: u64,
) -> Result<()> {
    if peer.revoked {
        bail!("revoked node peers cannot issue app-open handoffs")
    }
    validate_node_id(local_node_id)?;
    validate_node_id(&handoff.issuer_node_id)?;
    validate_node_id(&handoff.audience_node_id)?;
    if handoff.version != APP_OPEN_HANDOFF_VERSION
        || handoff.issuer_node_id != peer.node_id
        || handoff.audience_node_id != local_node_id
    {
        bail!("app-open handoff has an incompatible version or node identity")
    }
    validate_app_resource(&handoff.resource)?;
    validate_app_resource(requested_resource)?;
    if handoff.resource != requested_resource
        || validate_app_endpoint(&handoff.endpoint).is_err()
        || handoff.action != "app.open"
        || requested_action != "app.open"
    {
        bail!("app-open handoff resource or action does not match the request")
    }
    uuid::Uuid::parse_str(&handoff.subject_id)
        .map_err(|_| anyhow!("app-open handoff subject id is invalid"))?;
    validate_handoff_username(&handoff.subject_username)?;
    if handoff.nonce.len() != 64
        || !handoff
            .nonce
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        bail!("app-open handoff nonce must be lowercase 32-byte hexadecimal")
    }
    if handoff.issued_at_unix_seconds > now.saturating_add(5)
        || handoff.expires_at_unix_seconds <= now
        || handoff.expires_at_unix_seconds <= handoff.issued_at_unix_seconds
        || handoff
            .expires_at_unix_seconds
            .saturating_sub(handoff.issued_at_unix_seconds)
            > MAX_APP_OPEN_HANDOFF_LIFETIME_SECONDS
        || handoff.expires_at_unix_seconds
            > now.saturating_add(MAX_APP_OPEN_HANDOFF_LIFETIME_SECONDS)
    {
        bail!("app-open handoff expiry is invalid")
    }
    let public_key = decode_hex::<32>(&peer.identity_public_key, "node peer public key")?;
    let verifying_key = VerifyingKey::from_bytes(&public_key)
        .map_err(|_| anyhow!("node peer public key is invalid"))?;
    let signature = decode_hex::<64>(&handoff.signature, "app-open handoff signature")?;
    verifying_key
        .verify(
            &app_open_handoff_signing_bytes(handoff),
            &Signature::from_bytes(&signature),
        )
        .map_err(|_| anyhow!("app-open handoff signature does not match peer identity"))
}

pub(crate) fn validate_app_endpoint(value: &str) -> Result<()> {
    let endpoint = url::Url::parse(value).map_err(|_| anyhow!("app endpoint is invalid"))?;
    if !matches!(endpoint.scheme(), "http" | "https")
        || endpoint.host_str().is_none()
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
    {
        bail!("app endpoint must be an absolute HTTP(S) URL without credentials or query data")
    }
    Ok(())
}

pub(crate) fn consume_app_open_handoff_nonce(
    state: &StateStore,
    handoff: &AppOpenAuthorizationHandoff,
    now: u64,
) -> Result<()> {
    let digest = Sha256::digest(
        format!(
            "{}\n{}\n{}",
            handoff.issuer_node_id, handoff.audience_node_id, handoff.nonce
        )
        .as_bytes(),
    );
    let key: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    let now_sql = i64::try_from(now).context("Unix timestamp exceeds SQLite integer range")?;
    state.transaction(|transaction| {
        transaction.execute(
            "DELETE FROM kv WHERE namespace=?1 AND CAST(value AS INTEGER)<=?2",
            (APP_OPEN_HANDOFF_NONCES_NAMESPACE, now_sql),
        )?;
        let active: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM kv WHERE namespace=?1",
            [APP_OPEN_HANDOFF_NONCES_NAMESPACE],
            |row| row.get(0),
        )?;
        if active >= MAX_ACTIVE_APP_OPEN_HANDOFFS {
            bail!("app-open handoff replay cache is at capacity")
        }
        let inserted = transaction.execute(
            "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO NOTHING",
            (
                APP_OPEN_HANDOFF_NONCES_NAMESPACE,
                key,
                handoff.expires_at_unix_seconds.to_string(),
            ),
        )?;
        if inserted != 1 {
            bail!("app-open handoff was already used")
        }
        Ok(())
    })
}

pub(crate) fn consume_app_proxy_ticket_nonce(
    state: &StateStore,
    ticket: &AppProxyAuthorizationTicket,
    now: u64,
) -> Result<()> {
    let digest = Sha256::digest(
        format!(
            "app-proxy\n{}\n{}\n{}",
            ticket.issuer_node_id, ticket.audience_node_id, ticket.nonce
        )
        .as_bytes(),
    );
    let key: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    let now_sql = i64::try_from(now).context("Unix timestamp exceeds SQLite integer range")?;
    state.transaction(|transaction| {
        transaction.execute(
            "DELETE FROM kv WHERE namespace=?1 AND CAST(value AS INTEGER)<=?2",
            (APP_PROXY_TICKET_NONCES_NAMESPACE, now_sql),
        )?;
        let active: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM kv WHERE namespace=?1",
            [APP_PROXY_TICKET_NONCES_NAMESPACE],
            |row| row.get(0),
        )?;
        if active >= MAX_ACTIVE_APP_PROXY_TICKETS {
            bail!("app proxy ticket replay cache is at capacity")
        }
        let inserted = transaction.execute(
            "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO NOTHING",
            (
                APP_PROXY_TICKET_NONCES_NAMESPACE,
                key,
                ticket.expires_at_unix_seconds.to_string(),
            ),
        )?;
        if inserted != 1 {
            bail!("app proxy ticket was already used")
        }
        Ok(())
    })
}

pub(crate) fn accept_enrollment_once(
    state: &StateStore,
    request: &NodeEnrollmentRequest,
    peer: &NodePeer,
    now: u64,
    signing_key: Option<&SigningKey>,
) -> Result<()> {
    let digest = Sha256::digest(
        format!("node-enrollment\n{}\n{}", request.node_id, request.nonce).as_bytes(),
    );
    let key = hex_encode(&digest);
    let now_sql = i64::try_from(now).context("Unix timestamp exceeds SQLite integer range")?;
    let peer_json = serde_json::to_string(peer)?;
    state.transaction(|transaction| {
        transaction.execute(
            "DELETE FROM kv WHERE namespace=?1 AND CAST(value AS INTEGER)<=?2",
            (ENROLLMENT_REQUEST_NONCES_NAMESPACE, now_sql),
        )?;
        let existing_peer: String = transaction.query_row(
            "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '')",
            (PEERS_NAMESPACE, &request.node_id),
            |row| row.get(0),
        )?;
        if !existing_peer.is_empty() {
            let existing: NodePeer = serde_json::from_str(&existing_peer)?;
            if !existing
                .identity_public_key
                .eq_ignore_ascii_case(&peer.identity_public_key)
            {
                bail!("node identity key conflict; remove the existing peer before re-enrollment")
            }
            if existing.revoked {
                bail!("revoked node peers require explicit administrator reactivation")
            }
        }
        let nonce_used: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM kv WHERE namespace=?1 AND key=?2",
            (ENROLLMENT_REQUEST_NONCES_NAMESPACE, &key),
            |row| row.get(0),
        )?;
        if nonce_used != 0 {
            bail!("node enrollment request was already accepted")
        }
        let active: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM kv WHERE namespace=?1",
            [ENROLLMENT_REQUEST_NONCES_NAMESPACE],
            |row| row.get(0),
        )?;
        if active >= MAX_ACTIVE_ENROLLMENT_REQUESTS {
            bail!("node enrollment replay cache is at capacity")
        }
        transaction.execute(
            "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3)",
            (
                ENROLLMENT_REQUEST_NONCES_NAMESPACE,
                key,
                request.expires_at_unix_seconds.to_string(),
            ),
        )?;
        transaction.execute(
            "INSERT INTO kv(namespace,key,value) VALUES(?1,?2,?3) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value",
            (PEERS_NAMESPACE, &peer.node_id, peer_json),
        )?;
        let anchored: String = transaction.query_row(
            "SELECT COALESCE((SELECT value FROM kv WHERE namespace=?1 AND key=?2), '')",
            (CLUSTER_ANCHOR_NAMESPACE, CLUSTER_ANCHOR_KEY),
            |row| row.get(0),
        )?;
        if !anchored.is_empty() {
            let signing_key = signing_key.context(
                "accepting enrollment into an anchored cluster requires the primary identity key",
            )?;
            update_cluster_membership_in_transaction(transaction, signing_key)?;
        }
        Ok(())
    })
}

/// Verify a self-signed request before it is presented to an administrator for acceptance.
pub fn validate_enrollment_request(request: &NodeEnrollmentRequest, now: u64) -> Result<()> {
    if request.version != ENROLLMENT_REQUEST_VERSION {
        bail!("node enrollment request has an incompatible version")
    }
    validate_node_id(&request.node_id)?;
    validate_public_key(&request.identity_public_key)?;
    if request.nonce.len() != 64 || !request.nonce.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("node enrollment nonce must be a 32-byte hexadecimal value")
    }
    if request.expires_at_unix_seconds <= now
        || request.expires_at_unix_seconds <= request.issued_at_unix_seconds
        || request.expires_at_unix_seconds > now + MAX_ENROLLMENT_LIFETIME_SECONDS
    {
        bail!("node enrollment request expiry is invalid")
    }
    let key = decode_hex::<32>(&request.identity_public_key, "node enrollment public key")?;
    let signature = decode_hex::<64>(&request.signature, "node enrollment signature")?;
    VerifyingKey::from_bytes(&key)
        .map_err(|_| anyhow!("node enrollment public key is invalid"))?
        .verify(
            &enrollment_request_signing_bytes(request),
            &Signature::from_bytes(&signature),
        )
        .map_err(|_| anyhow!("node enrollment signature does not match identity"))
}

pub(crate) fn validate_policy_snapshot(
    snapshot: &NodePolicySnapshot,
    peer: &NodePeer,
    now: u64,
) -> Result<()> {
    if peer.revoked {
        bail!("revoked nodes cannot synchronize policy")
    }
    if !matches!(snapshot.version, 1 | POLICY_SNAPSHOT_VERSION)
        || snapshot.authority_node_id != peer.node_id
    {
        bail!("policy snapshot has an incompatible authority or version")
    }
    if snapshot.version == 1 && snapshot.authority_lease.is_some() {
        bail!("legacy policy snapshots cannot carry an authority lease")
    }
    if snapshot.authority_lease.as_ref().is_some_and(|lease| {
        lease.version != 1
            || lease.cluster_id.is_empty()
            || lease.local_node_id != snapshot.authority_node_id
            || lease.authority_epoch == 0
            || lease.lease_expires_at_unix_seconds <= now
            || lease.provider_id.is_empty()
            || lease.provider_proof.is_empty()
    }) {
        bail!("policy snapshot authority lease is invalid or expired")
    }
    if snapshot.sequence == 0 || snapshot.rules.len() > MAX_POLICY_SNAPSHOT_RULES {
        bail!("policy snapshot has an invalid sequence or rule count")
    }
    if snapshot.expires_at_unix_seconds <= now
        || snapshot.expires_at_unix_seconds <= snapshot.issued_at_unix_seconds
        || snapshot.expires_at_unix_seconds > now + MAX_POLICY_SNAPSHOT_LIFETIME_SECONDS
    {
        bail!("policy snapshot expiry is invalid")
    }
    let mut ids = std::collections::BTreeSet::new();
    for rule in &snapshot.rules {
        if !ids.insert(&rule.id) {
            bail!("policy snapshot contains duplicate rule ids")
        }
    }
    let key = decode_hex::<32>(&peer.identity_public_key, "policy authority public key")?;
    let signature = decode_hex::<64>(&snapshot.signature, "policy snapshot signature")?;
    VerifyingKey::from_bytes(&key)
        .map_err(|_| anyhow!("policy authority public key is invalid"))?
        .verify(
            &policy_snapshot_signing_bytes(snapshot)?,
            &Signature::from_bytes(&signature),
        )
        .map_err(|_| anyhow!("policy snapshot signature does not match authority"))
}

pub(crate) fn replicated_rule_id(authority_node_id: &str, source_rule_id: &str) -> String {
    let digest = Sha256::digest(format!("{authority_node_id}\n{source_rule_id}").as_bytes());
    let suffix: String = digest[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("node-policy.{suffix}")
}

pub(crate) fn now_unix_seconds() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| anyhow!("system clock is before Unix epoch"))?
        .as_secs())
}

pub(crate) fn validate_advertisement(
    advertisement: &NodeEndpointAdvertisement,
    peer: &NodePeer,
    now: u64,
) -> Result<()> {
    if peer.revoked {
        bail!("revoked node peers cannot advertise endpoints")
    }
    if !matches!(
        advertisement.version,
        1 | 2 | ENDPOINT_ADVERTISEMENT_VERSION
    ) || advertisement.node_id != peer.node_id
    {
        bail!("node endpoint advertisement has an incompatible identity or version")
    }
    validate_resource(&advertisement.resource)?;
    if advertisement.version >= 3 {
        validate_capacity_weight(advertisement.capacity_weight)?;
    } else if advertisement.capacity_weight != DEFAULT_ENDPOINT_CAPACITY_WEIGHT {
        bail!("legacy node endpoint capacity weight must use the default")
    }
    let endpoint = url::Url::parse(&advertisement.endpoint)
        .map_err(|_| anyhow!("node endpoint URL is invalid"))?;
    if endpoint.scheme() != "https"
        || endpoint.host_str().is_none()
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
    {
        bail!("node endpoint must be an absolute HTTPS URL without credentials")
    }
    if advertisement.expires_at_unix_seconds <= now
        || advertisement.expires_at_unix_seconds > now + MAX_ENDPOINT_LIFETIME_SECONDS
    {
        bail!("node endpoint advertisement expiry is invalid")
    }
    if advertisement.version >= 2
        && (advertisement.sequence == 0
            || advertisement.issued_at_unix_seconds > now.saturating_add(30)
            || now.saturating_sub(advertisement.issued_at_unix_seconds)
                > MAX_ENDPOINT_LIFETIME_SECONDS
            || advertisement.expires_at_unix_seconds <= advertisement.issued_at_unix_seconds
            || advertisement
                .expires_at_unix_seconds
                .saturating_sub(advertisement.issued_at_unix_seconds)
                > MAX_ENDPOINT_LIFETIME_SECONDS)
    {
        bail!("node endpoint advertisement revision or issue time is invalid")
    }
    let public_key = decode_hex::<32>(&peer.identity_public_key, "node peer public key")?;
    let verifying_key = VerifyingKey::from_bytes(&public_key)
        .map_err(|_| anyhow!("node peer public key is invalid"))?;
    let signature = decode_hex::<64>(&advertisement.signature, "node endpoint signature")?;
    verifying_key
        .verify(
            &advertisement_signing_bytes(advertisement),
            &Signature::from_bytes(&signature),
        )
        .map_err(|_| anyhow!("node endpoint signature does not match peer identity"))
}

pub(crate) fn validate_capacity_weight(weight: u16) -> Result<()> {
    if !(1..=MAX_ENDPOINT_CAPACITY_WEIGHT).contains(&weight) {
        bail!("node endpoint capacity weight must be between 1 and {MAX_ENDPOINT_CAPACITY_WEIGHT}")
    }
    Ok(())
}

pub(crate) fn decode_hex<const N: usize>(value: &str, label: &str) -> Result<[u8; N]> {
    if value.len() != N * 2 {
        bail!("{label} is invalid")
    }
    let mut output = [0_u8; N];
    for (index, byte) in output.iter_mut().enumerate() {
        let pair = &value[index * 2..index * 2 + 2];
        *byte = u8::from_str_radix(pair, 16).map_err(|_| anyhow!("{label} is invalid"))?;
    }
    Ok(output)
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
