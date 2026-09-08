use anyhow::Result;
use homekhelper_api::{ApiState, router};
use homekhelper_config::Config;
use homekhelper_core::Core;
use homekhelper_module_apps::AppsPlugin;
use homekhelper_module_audit::AuditPlugin;
use homekhelper_module_files::FilesPlugin;
use homekhelper_module_notifications::NotificationsPlugin;
use homekhelper_module_shares::SharesPlugin;
use homekhelper_module_system::SystemPlugin;
use homekhelper_module_tailnet_policy::TailnetPolicyPlugin;
use homekhelper_state::StateStore;
use std::sync::Arc;
use tracing::info;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .compact()
        .with_max_level(tracing::Level::INFO)
        .init();
    let config = Config::from_environment()?;
    let state_store = StateStore::open(&config.state_path)?;
    let core = Arc::new(Core::new(state_store));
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
    core.plugins
        .register(Arc::new(SharesPlugin::default()))
        .await?;
    let tailnet = Arc::new(TailnetPolicyPlugin);
    core.policy.register(tailnet.clone());
    core.plugins.register(tailnet).await?;

    let app = router(ApiState::new(
        core,
        config.dev_bootstrap_auth,
        config.external_tls,
    ));
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    info!(address=%config.listen, "HomeKhelper daemon started");
    axum::serve(listener, app).await?;
    Ok(())
}
