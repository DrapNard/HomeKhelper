use anyhow::Result;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use homekhelper_api::{ApiState, OidcApiConfiguration, PasskeyApiConfiguration, router};
use homekhelper_config::Config;
use homekhelper_core::Core;
use homekhelper_module_apps::AppsPlugin;
use homekhelper_module_audit::AuditPlugin;
use homekhelper_module_files::FilesPlugin;
use homekhelper_module_notifications::NotificationsPlugin;
use homekhelper_module_shares::{SharesPlugin, UnixSocketShareApplier};
use homekhelper_module_system::SystemPlugin;
use homekhelper_module_tailnet_policy::TailnetPolicyPlugin;
use homekhelper_oidc::{OidcService, ReqwestOidcHttpClient};
use homekhelper_secrets::{SecretStore, platform_default};
use homekhelper_state::StateStore;
use homekhelper_webauthn::PasskeyService;
use sha2::Digest;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};
use tracing::{error, info};

const GENERATION_ROOT: &str = "/var/lib/homekhelper-generations";

#[derive(serde::Serialize, serde::Deserialize)]
struct UnsignedGenerationManifest {
    id: uuid::Uuid,
    format_version: u32,
    homekhelper_version: String,
    target_os: String,
    target_arch: String,
    source_digest: String,
    payload_sha256: BTreeMap<String, String>,
    signing_public_key: String,
}

#[derive(serde::Deserialize)]
struct GenerationManifest {
    #[serde(flatten)]
    unsigned: UnsignedGenerationManifest,
    signature: String,
}

fn decode_hex(value: &str) -> Result<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        anyhow::bail!("invalid hexadecimal generation value")
    }
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
        .collect()
}

/// Revalidate a selected immutable generation in the daemon as defense in depth. Absence of a
/// current pointer is the supported OS-package bootstrap state; a present pointer is never
/// trusted merely because systemd resolved it earlier.
fn verify_current_generation(root: &Path) -> Result<()> {
    let current = root.join("current");
    let current_metadata = match fs::symlink_metadata(&current) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if current_metadata.file_type().is_symlink() || !current_metadata.is_file() {
        anyhow::bail!("generation current pointer is a symlink")
    }
    let id: uuid::Uuid = fs::read_to_string(&current)?.trim().parse()?;
    let directory = root.join(id.to_string());
    if fs::symlink_metadata(&directory)?.file_type().is_symlink() {
        anyhow::bail!("selected generation is a symlink")
    }
    let manifest: GenerationManifest =
        serde_json::from_slice(&fs::read(directory.join("generation.json"))?)?;
    if manifest.unsigned.id != id
        || manifest.unsigned.format_version != 2
        || manifest.unsigned.target_os != std::env::consts::OS
        || manifest.unsigned.target_arch != std::env::consts::ARCH
    {
        anyhow::bail!("generation manifest is incompatible")
    }
    let trusted =
        decode_hex(fs::read_to_string(root.join("trusted-generation-public-key"))?.trim())?;
    let declared = decode_hex(&manifest.unsigned.signing_public_key)?;
    let trusted: [u8; 32] = trusted
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid trusted generation key"))?;
    if declared.as_slice() != trusted {
        anyhow::bail!("generation signer is not trusted")
    }
    let key = VerifyingKey::from_bytes(&trusted)?;
    let signature = Signature::from_slice(&decode_hex(&manifest.signature)?)?;
    key.verify(&serde_json::to_vec(&manifest.unsigned)?, &signature)?;
    for (relative, expected) in manifest.unsigned.payload_sha256 {
        let path = Path::new(&relative);
        if path.is_absolute()
            || path
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
        {
            anyhow::bail!("unsafe generation payload path")
        }
        let metadata = fs::symlink_metadata(directory.join(path))?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            anyhow::bail!("generation payload is not a regular file")
        }
        let actual = format!(
            "{:x}",
            sha2::Sha256::digest(fs::read(directory.join(path))?)
        );
        if actual != expected {
            anyhow::bail!("generation payload hash mismatch")
        }
    }
    Ok(())
}

async fn shutdown_signal() {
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

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .compact()
        .with_max_level(tracing::Level::INFO)
        .init();
    let config = Config::from_environment()?;
    verify_current_generation(
        &std::env::var_os("HOMEKHELPER_GENERATION_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(GENERATION_ROOT)),
    )?;
    let state_store = StateStore::open(&config.state_path)?;
    let core = Arc::new(Core::new(state_store.clone()));
    core.plugins
        .register(Arc::new(SystemPlugin::new(core.platform.clone())))
        .await?;
    core.plugins
        .register(Arc::new(AppsPlugin::default()))
        .await?;
    core.plugins
        .register(Arc::new(FilesPlugin::new("data")))
        .await?;
    core.plugins
        .register(Arc::new(NotificationsPlugin::default()))
        .await?;
    core.plugins.register(Arc::new(AuditPlugin)).await?;
    let shares: Arc<SharesPlugin> = match config.privileged_socket.as_ref() {
        Some(socket) => Arc::new(SharesPlugin::with_applier(
            config.managed_share_root.clone(),
            Arc::new(UnixSocketShareApplier::new(socket)),
        )),
        None => Arc::new(SharesPlugin::new(config.managed_share_root.clone())),
    };
    core.plugins.register(shares).await?;
    if config.tailnet_policy {
        let tailnet = Arc::new(TailnetPolicyPlugin);
        core.policy.register(tailnet.clone());
        core.plugins.register(tailnet).await?;
    }

    let mut api_state = ApiState::new(
        Arc::clone(&core),
        config.dev_bootstrap_auth,
        config.external_tls,
    );
    if let Some(oidc) = config.oidc {
        let secrets_root = config
            .state_path
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("secrets");
        let secrets: Arc<dyn SecretStore> = Arc::from(platform_default(secrets_root));
        let service = Arc::new(OidcService::new(state_store.clone(), secrets));
        let http = Arc::new(ReqwestOidcHttpClient::new_with_custom_ca(
            oidc.ca_certificate.as_deref(),
        )?);
        let provider = OidcService::discover_provider(
            http.as_ref(),
            oidc.provider_id,
            oidc.issuer,
            oidc.client_id,
            oidc.redirect_uri,
            oidc.client_secret_key,
        )
        .await?;
        api_state = api_state.with_oidc(OidcApiConfiguration {
            service,
            provider,
            http,
        });
    }
    if let Some(webauthn) = config.webauthn {
        api_state = api_state.with_passkeys(PasskeyApiConfiguration {
            service: Arc::new(PasskeyService::new(
                state_store,
                &webauthn.rp_id,
                &webauthn.origin,
                &webauthn.rp_name,
            )?),
        });
    }
    let app = router(api_state);
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    info!(address=%config.listen, "HomeKhelper daemon started");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    if let Err(error) = core.plugins.shutdown().await {
        error!(error = %error, "one or more plugins did not stop cleanly");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn temporary_root() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("homekhelper-daemon-generation-{nonce}"))
    }

    #[cfg(unix)]
    #[test]
    fn daemon_refuses_a_symbolic_generation_pointer() {
        let root = temporary_root();
        fs::create_dir_all(&root).unwrap();
        std::os::unix::fs::symlink("elsewhere", root.join("current")).unwrap();
        assert!(verify_current_generation(&root).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn daemon_accepts_a_signed_generation_then_rejects_a_tampered_payload() {
        let root = temporary_root();
        let id = uuid::Uuid::new_v4();
        let directory = root.join(id.to_string());
        let payload = directory.join("bin/homekhelperd");
        fs::create_dir_all(payload.parent().unwrap()).unwrap();
        fs::write(&payload, b"known-good daemon payload").unwrap();

        let signing_key = SigningKey::from_bytes(&[42; 32]);
        let public_key = signing_key.verifying_key().to_bytes();
        let mut payload_sha256 = BTreeMap::new();
        payload_sha256.insert(
            "bin/homekhelperd".to_owned(),
            format!("{:x}", sha2::Sha256::digest(fs::read(&payload).unwrap())),
        );
        let unsigned = UnsignedGenerationManifest {
            id,
            format_version: 2,
            homekhelper_version: "test".to_owned(),
            target_os: std::env::consts::OS.to_owned(),
            target_arch: std::env::consts::ARCH.to_owned(),
            source_digest: "test".to_owned(),
            payload_sha256,
            signing_public_key: hex(&public_key),
        };
        let signature = signing_key.sign(&serde_json::to_vec(&unsigned).unwrap());
        let manifest = serde_json::json!({
            "id": unsigned.id,
            "format_version": unsigned.format_version,
            "homekhelper_version": unsigned.homekhelper_version,
            "target_os": unsigned.target_os,
            "target_arch": unsigned.target_arch,
            "source_digest": unsigned.source_digest,
            "payload_sha256": unsigned.payload_sha256,
            "signing_public_key": unsigned.signing_public_key,
            "signature": hex(&signature.to_bytes()),
        });
        fs::write(
            directory.join("generation.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
        fs::write(root.join("current"), id.to_string()).unwrap();
        fs::write(root.join("trusted-generation-public-key"), hex(&public_key)).unwrap();

        assert!(verify_current_generation(&root).is_ok());
        fs::write(&payload, b"tampered daemon payload").unwrap();
        assert!(verify_current_generation(&root).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
