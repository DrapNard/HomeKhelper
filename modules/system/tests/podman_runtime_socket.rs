use anyhow::Result;
use homekhelper_module_system::{
    PodmanRuntimeController, SystemPlugin, UnixSocketPodmanRuntimeController,
};
use homekhelper_plugin_api::Plugin;
use homekhelper_privileged::{PrivilegedRequest, PrivilegedResponse};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn podman_controller_uses_the_typed_helper_protocol() -> Result<()> {
    let socket_path = std::env::temp_dir().join(format!(
        "homekhelper-podman-helper-{}-{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    let listener = tokio::net::UnixListener::bind(&socket_path)?;

    let helper = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut request = Vec::new();
        stream.read_to_end(&mut request).await?;
        let request: PrivilegedRequest = serde_json::from_slice(&request)?;
        assert!(matches!(
            request,
            PrivilegedRequest::SetPodmanRuntimeEnabled { enabled: true }
        ));
        stream
            .write_all(&serde_json::to_vec(&PrivilegedResponse::Applied)?)
            .await?;
        stream.shutdown().await?;
        Result::<()>::Ok(())
    });

    let plugin = SystemPlugin::new(homekhelper_platform::current()).with_podman_controller(
        std::sync::Arc::new(UnixSocketPodmanRuntimeController::new(
            &socket_path,
            false,
            true,
        )),
    );
    let configure = plugin
        .operations()
        .into_iter()
        .find(|operation| operation.id == "podman.configure")
        .expect("controller exposes the Podman configure operation");
    assert_eq!(configure.capability, "system.runtime.manage");
    assert_eq!(
        plugin.operation_resource("podman.configure", &serde_json::json!({"enabled":true}))?,
        "host:runtime:podman"
    );
    let result = plugin
        .invoke("podman.configure", serde_json::json!({"enabled":true}))
        .await?;
    assert_eq!(result, serde_json::json!({"enabled":true,"applied":true}));
    assert_eq!(
        plugin
            .invoke("podman.status", serde_json::json!({}))
            .await?,
        serde_json::json!({"enabled":false,"installed":true}),
        "the running daemon keeps reporting its startup state until restarted"
    );
    helper.await??;
    tokio::fs::remove_file(socket_path).await?;
    Ok(())
}

#[tokio::test]
async fn podman_controller_surfaces_a_typed_helper_rejection() -> Result<()> {
    let socket_path = std::env::temp_dir().join(format!(
        "homekhelper-podman-reject-{}-{}.sock",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    ));
    let listener = tokio::net::UnixListener::bind(&socket_path)?;

    let helper = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await?;
        let mut request = Vec::new();
        stream.read_to_end(&mut request).await?;
        let _: PrivilegedRequest = serde_json::from_slice(&request)?;
        stream
            .write_all(&serde_json::to_vec(&PrivilegedResponse::Rejected {
                message: "injected systemd restart failure; configuration rolled back".into(),
            })?)
            .await?;
        stream.shutdown().await?;
        Result::<()>::Ok(())
    });

    let controller = UnixSocketPodmanRuntimeController::new(&socket_path, false, true);
    let error = controller.configure(true).await.unwrap_err();
    assert!(error.to_string().contains("rolled back"));
    helper.await??;
    tokio::fs::remove_file(socket_path).await?;
    Ok(())
}
