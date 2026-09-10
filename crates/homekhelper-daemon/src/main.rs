use anyhow::Result;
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
use std::sync::Arc;
use tracing::{error, info};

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
