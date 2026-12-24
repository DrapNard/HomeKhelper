use super::*;
#[derive(Clone)]
struct TestResolver(Option<TailnetIdentity>);
#[async_trait]
impl TailnetIdentityResolver for TestResolver {
    async fn resolve_source(&self, _: IpAddr) -> Result<Option<TailnetIdentity>> {
        Ok(self.0.clone())
    }
}
fn subject() -> Subject {
    Subject {
        id: uuid::Uuid::nil(),
        username: "alice".into(),
        groups: Default::default(),
        roles: Default::default(),
        capabilities: Default::default(),
    }
}
#[tokio::test]
async fn verified_tailnet_identity_enriches_context() {
    let plugin = TailnetPolicyPlugin::new(Arc::new(TestResolver(Some(TailnetIdentity {
        login: Some("alice@example.test".into()),
        node: Some("node:alice-laptop".into()),
        tags: vec!["tag:family".into(), "tag:media".into()],
    }))));
    let mut request = PolicyRequest {
        resource: "share:photos".into(),
        action: "share.connect".into(),
        context: [("source_ip".into(), "100.64.0.12".into())]
            .into_iter()
            .collect(),
    };
    plugin
        .enrich_context(&subject(), &mut request)
        .await
        .unwrap();
    assert_eq!(
        request.context.get("network_login").map(String::as_str),
        Some("alice@example.test")
    );
    assert_eq!(
        request.context.get("network_node").map(String::as_str),
        Some("node:alice-laptop")
    );
    assert_eq!(
        request.context.get("network_tags").map(String::as_str),
        Some("tag:family,tag:media")
    );
}
#[test]
fn status_maps_only_verified_source_node() {
    let status: TailnetStatus = serde_json::from_str(r#"{"Self":{"ID":"self","TailscaleIPs":["100.64.0.1"]},"Peer":{"peer":{"ID":"peer-id","TailscaleIPs":["100.64.0.12"],"LoginName":"alice@example.test","Tags":["tag:family","tag:family"]}}}"#).unwrap();
    let identity = status
        .identity_for("100.64.0.12".parse().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(identity.node.as_deref(), Some("node:peer-id"));
    assert_eq!(identity.login.as_deref(), Some("alice@example.test"));
    assert_eq!(identity.tags, ["tag:family"]);
    assert!(
        status
            .identity_for("100.64.0.99".parse().unwrap())
            .unwrap()
            .is_none()
    );
}
#[test]
fn status_snapshot_exposes_only_routing_safe_summary() {
    let status: TailnetStatus = serde_json::from_str(
        r#"{"BackendState":"Running","Self":{"ID":"self-id","TailscaleIPs":["100.64.0.1"]},"Peer":{"peer-a":{"ID":"a","TailscaleIPs":["100.64.0.2"]},"peer-b":{"ID":"b","TailscaleIPs":["100.64.0.3"]}}}"#,
    )
    .unwrap();
    assert_eq!(
        status.snapshot(),
        TailnetStatusSnapshot {
            backend_state: Some("Running".into()),
            self_node: Some("node:self-id".into()),
            peers: 2,
        }
    );
}
#[test]
fn status_accepts_headscale_null_tags() {
    let status: TailnetStatus = serde_json::from_str(
        r#"{"Self":{"ID":"headscale-node","TailscaleIPs":["100.64.0.1"],"Tags":null}}"#,
    )
    .unwrap();
    let identity = status
        .identity_for("100.64.0.1".parse().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(identity.node.as_deref(), Some("node:headscale-node"));
    assert!(identity.tags.is_empty());
}
#[test]
fn status_accepts_headscale_without_peers() {
    let status: TailnetStatus = serde_json::from_str(
        r#"{"Self":{"ID":"headscale-node","TailscaleIPs":["100.64.0.1"]},"Peer":null}"#,
    )
    .unwrap();
    assert_eq!(
        status
            .identity_for("100.64.0.1".parse().unwrap())
            .unwrap()
            .unwrap()
            .node
            .as_deref(),
        Some("node:headscale-node")
    );
}
#[test]
fn only_tailscale_ranges_trigger_resolution() {
    assert!(is_tailnet_ip("100.64.0.1".parse().unwrap()));
    assert!(is_tailnet_ip("fd7a:115c:a1e0::1".parse().unwrap()));
    assert!(!is_tailnet_ip("127.0.0.1".parse().unwrap()));
    assert!(!is_tailnet_ip("192.168.1.2".parse().unwrap()));
}

#[test]
fn setup_urls_require_clean_https_origin() {
    assert_eq!(
        validated_https_url("https://control.example.test/").unwrap(),
        "https://control.example.test"
    );
    for invalid in [
        "http://control.example.test",
        "https://user:password@control.example.test",
        "https://control.example.test/path?query=yes",
        "https://control.example.test/#fragment",
        "not a url",
    ] {
        assert!(validated_https_url(invalid).is_err(), "accepted {invalid}");
    }
}

#[tokio::test]
async fn client_setup_declares_central_container_and_secret_authorization() {
    let plugin = TailnetPolicyPlugin::default();
    let schema = plugin.operation_input_schema("setup_client").unwrap();
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(
        schema["properties"]["runtime"]["enum"],
        serde_json::json!(["docker", "podman"])
    );
    assert_eq!(schema["properties"]["login_server"]["type"], "string");
    assert_eq!(
        plugin
            .operation_input_schema("store_client_auth_key")
            .unwrap()["properties"]["auth_secret"]["type"],
        "string"
    );
    let requirements = plugin
        .authorization_requirements(
            "setup_client",
            &serde_json::json!({"login_server":"https://control.example.test"}),
        )
        .await
        .unwrap();
    assert_eq!(requirements.len(), 2);
    assert_eq!(requirements[0].resource, "container:homekhelper-tailscale");
    assert_eq!(requirements[0].action, "containers.manage");
    assert_eq!(
        requirements[1].resource,
        "secret:vpn.tailnet/client-auth-key"
    );
    assert_eq!(requirements[1].action, "secret.use");
    let store_requirements = plugin
        .authorization_requirements(
            "store_client_auth_key",
            &serde_json::json!({"auth_secret":"one-time-key"}),
        )
        .await
        .unwrap();
    assert_eq!(store_requirements.len(), 1);
    assert_eq!(
        store_requirements[0].resource,
        "secret:vpn.tailnet/client-auth-key"
    );
    assert_eq!(store_requirements[0].action, "secret.write");
}

#[cfg(unix)]
#[tokio::test]
async fn command_resolver_parses_status_once_then_uses_its_short_cache() {
    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        time::{SystemTime, UNIX_EPOCH},
    };

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("homekhelper-tailnet-status-{nonce}"));
    fs::create_dir_all(&root).unwrap();
    let command = root.join("tailscale-status");
    fs::write(
        &command,
        "#!/bin/sh\nprintf '%s\\n' '{\"Peer\":{\"peer\":{\"ID\":\"peer-id\",\"TailscaleIPs\":[\"100.64.0.12\"],\"Tags\":[\"tag:family\"]}}}'\n",
    )
    .unwrap();
    fs::set_permissions(&command, fs::Permissions::from_mode(0o700)).unwrap();

    let resolver = CommandTailnetResolver::new(&command);
    let source = "100.64.0.12".parse().unwrap();
    assert_eq!(
        resolver
            .resolve_source(source)
            .await
            .unwrap()
            .unwrap()
            .node
            .as_deref(),
        Some("node:peer-id")
    );
    fs::remove_file(&command).unwrap();
    // The command is gone, so this successful second lookup proves that the cache rather
    // than a permanent polling task supplies a recent identity.
    assert!(resolver.resolve_source(source).await.unwrap().is_some());
    fs::remove_dir_all(root).unwrap();
}
