//! Env providers.

use super::*;

/// Generation manifests bind file paths and contents by SHA-256, not host filesystem metadata. Apply a
/// narrow, deterministic permission policy while staging: only the fixed runtime daemon entry
/// may be executable; every other payload is regular data. This preserves the daemon execute bit
/// through the builder's JSON/base64 transport without allowing arbitrary plugin payloads to
/// become host executables.
#[cfg(unix)]
pub(crate) fn write_staged_generation_artifact(
    destination: &Path,
    relative_path: &str,
    contents: &[u8],
) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mode = if relative_path == "bin/homekhelperd" {
        0o755
    } else {
        0o644
    };
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(destination)?;
    file.write_all(contents)?;
    file.sync_all()?;
    fs::set_permissions(destination, fs::Permissions::from_mode(mode))?;
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn write_staged_generation_artifact(
    _destination: &Path,
    _relative_path: &str,
    _contents: &[u8],
) -> Result<()> {
    anyhow::bail!("generation staging requires Unix file permissions")
}

pub(crate) async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

pub(crate) fn optional_utf8_environment(name: &str) -> Result<Option<String>> {
    std::env::var_os(name)
        .map(|value| {
            value
                .into_string()
                .map_err(|_| anyhow::anyhow!("{name} must be valid UTF-8"))
        })
        .transpose()
}

pub(crate) const MAX_CONSUL_MEMBERSHIP_ANCHOR_BYTES: u64 = 64 * 1024;

#[cfg(unix)]
pub(crate) fn read_consul_membership_anchor(path: &Path) -> Result<ConsulMembershipRevision> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("open Consul membership trust anchor {}", path.display()))?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_CONSUL_MEMBERSHIP_ANCHOR_BYTES {
        anyhow::bail!("Consul membership trust anchor must be a bounded regular file")
    }
    // SAFETY: geteuid has no preconditions and only reads the process credentials.
    let daemon_uid = unsafe { libc::geteuid() };
    if metadata.uid() != 0 && metadata.uid() != daemon_uid {
        anyhow::bail!("Consul membership trust anchor must be owned by root or the daemon user")
    }
    if metadata.permissions().mode() & 0o022 != 0 {
        anyhow::bail!("Consul membership trust anchor cannot be group or world writable")
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_CONSUL_MEMBERSHIP_ANCHOR_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CONSUL_MEMBERSHIP_ANCHOR_BYTES {
        anyhow::bail!("Consul membership trust anchor exceeds its size limit")
    }
    serde_json::from_slice(&bytes).context("decode signed Consul membership trust anchor")
}

#[cfg(not(unix))]
pub(crate) fn read_consul_membership_anchor(path: &Path) -> Result<ConsulMembershipRevision> {
    use std::io::Read;

    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink()
        || !metadata.is_file()
        || metadata.len() > MAX_CONSUL_MEMBERSHIP_ANCHOR_BYTES
    {
        anyhow::bail!("Consul membership trust anchor must be a bounded regular file")
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    fs::File::open(path)?
        .take(MAX_CONSUL_MEMBERSHIP_ANCHOR_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CONSUL_MEMBERSHIP_ANCHOR_BYTES {
        anyhow::bail!("Consul membership trust anchor exceeds its size limit")
    }
    serde_json::from_slice(&bytes).context("decode signed Consul membership trust anchor")
}

pub(crate) fn decode_consul_public_key(value: &str) -> Result<VerifyingKey> {
    if value.len() != 64 || !value.is_ascii() {
        anyhow::bail!("Consul authority public key must be 32-byte hexadecimal")
    }
    let mut bytes = [0_u8; 32];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .context("decode Consul authority public key")?;
    }
    VerifyingKey::from_bytes(&bytes).context("parse Consul authority public key")
}

pub(crate) fn cloudflare_dns_configuration_from_environment() -> Result<Option<CloudflareConfig>> {
    let zone_id = optional_utf8_environment("HOMEKHELPER_DNS_CLOUDFLARE_ZONE_ID")?;
    let zone_name = optional_utf8_environment("HOMEKHELPER_DNS_CLOUDFLARE_ZONE_NAME")?;
    let token_secret_key = optional_utf8_environment("HOMEKHELPER_DNS_CLOUDFLARE_TOKEN_KEY")?;
    match (zone_id, zone_name, token_secret_key) {
        (None, None, None) => Ok(None),
        (Some(zone_id), Some(zone_name), Some(token_secret_key)) => Ok(Some(CloudflareConfig {
            zone_id,
            zone_name,
            token_secret_key,
        })),
        _ => anyhow::bail!(
            "Cloudflare DNS requires HOMEKHELPER_DNS_CLOUDFLARE_ZONE_ID, HOMEKHELPER_DNS_CLOUDFLARE_ZONE_NAME, and HOMEKHELPER_DNS_CLOUDFLARE_TOKEN_KEY together"
        ),
    }
}

pub(crate) fn external_firewall_provider_from_environment() -> Result<Option<&'static str>> {
    match std::env::var("HOMEKHELPER_EXTERNAL_FIREWALL") {
        Ok(provider) if provider == "iptables" => Ok(Some("iptables")),
        Ok(provider) if provider == "nftables" => Ok(Some("nftables")),
        Ok(_) => {
            anyhow::bail!("HOMEKHELPER_EXTERNAL_FIREWALL supports only `iptables` or `nftables`")
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(error).context("read external firewall provider setting"),
    }
}

pub(crate) fn external_nat_provider_from_environment(
    state: StateStore,
) -> Result<(Arc<dyn NatProvider>, bool)> {
    match std::env::var("HOMEKHELPER_EXTERNAL_NAT") {
        Ok(provider) if provider == "pcp" => {
            #[cfg(target_os = "linux")]
            {
                let config = PcpConfig::from_environment()?;
                Ok((Arc::new(PcpNatProvider::new(config, state)), true))
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = state;
                anyhow::bail!("the PCP router NAT provider is currently available only on Linux")
            }
        }
        Ok(_) => anyhow::bail!(
            "HOMEKHELPER_EXTERNAL_NAT supports only the explicit value `pcp`; omit it for manual router configuration"
        ),
        Err(std::env::VarError::NotPresent) => Ok((Arc::new(ReadOnlyNatProvider), false)),
        Err(error) => Err(error).context("read external NAT provider setting"),
    }
}

pub(crate) fn external_public_dns_provider_from_environment() -> Result<Option<String>> {
    match std::env::var("HOMEKHELPER_EXTERNAL_DNS_PROVIDER") {
        Ok(provider)
            if provider.starts_with("dns.")
                && provider.len() <= 96
                && provider.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-')
                }) =>
        {
            Ok(Some(provider))
        }
        Ok(_) => anyhow::bail!(
            "HOMEKHELPER_EXTERNAL_DNS_PROVIDER must name an explicitly installed dns.* provider"
        ),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(error) => Err(error).context("read external public DNS provider setting"),
    }
}

pub(crate) fn docker_hub_store_from_environment() -> Result<DockerHubStorePlugin> {
    #[cfg(feature = "docker-hub-test-endpoints")]
    if let Some(base) = std::env::var_os("HOMEKHELPER_DOCKER_HUB_TEST_BASE_URL") {
        let base = base
            .into_string()
            .map_err(|_| anyhow::anyhow!("Docker Hub test endpoint is not valid UTF-8"))?;
        let base = url::Url::parse(&base).context("parse Docker Hub test endpoint")?;
        return Ok(DockerHubStorePlugin::new(
            HttpDockerHubApi::with_loopback_test_base(base)?,
        ));
    }

    #[cfg(not(feature = "docker-hub-test-endpoints"))]
    if std::env::var_os("HOMEKHELPER_DOCKER_HUB_TEST_BASE_URL").is_some() {
        anyhow::bail!(
            "HOMEKHELPER_DOCKER_HUB_TEST_BASE_URL requires a daemon built with docker-hub-test-endpoints"
        );
    }

    Ok(DockerHubStorePlugin::default())
}
