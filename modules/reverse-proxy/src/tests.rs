use super::*;
use homekhelper_events::EventBus;
#[test]
fn rejects_ssrf_and_public_vpn_inputs() {
    let mut p = Publication {
        id: "a".into(),
        app_id: "app".into(),
        provider_id: Some("vpn.reverse-proxy.caddy".into()),
        hostname: "safe.example".into(),
        bind_address: "100.64.0.2".into(),
        upstream_port: 8080,
        mode: ExposureMode::VpnOnly,
    };
    assert!(validate(&p).is_ok());
    p.hostname = "http://evil".into();
    assert!(validate(&p).is_err());
    p.hostname = "safe.example".into();
    p.bind_address = "8.8.8.8".into();
    assert!(validate(&p).is_err());
    p.bind_address = "100.64.0.2".into();
    p.hostname = "127.0.0.1".into();
    assert!(validate(&p).is_err());
}

#[test]
fn legacy_publications_without_provider_remain_readable() {
    let publication: Publication = serde_json::from_value(serde_json::json!({
        "id": "legacy-vpn",
        "app_id": "media",
        "hostname": "media.tailnet.example",
        "bind_address": "100.64.0.2",
        "upstream_port": 8096,
        "mode": "vpn_only"
    }))
    .unwrap();
    assert_eq!(publication.provider_id, None);
    assert!(validate(&publication).is_ok());
}

#[test]
fn provider_identifier_is_validated_as_a_plugin_identifier() {
    let mut publication: Publication = serde_json::from_value(serde_json::json!({
        "id": "vpn",
        "app_id": "media",
        "provider_id": "vpn.reverse-proxy.caddy",
        "hostname": "media.tailnet.example",
        "bind_address": "100.64.0.2",
        "upstream_port": 8096,
        "mode": "vpn_only"
    }))
    .unwrap();
    assert!(validate(&publication).is_ok());
    publication.provider_id = Some("../unsafe".into());
    assert!(validate(&publication).is_err());
}

#[tokio::test]
async fn provider_snapshot_excludes_other_providers_and_has_one_legacy_fallback() {
    let state = StateStore::open(":memory:").unwrap();
    let core = ReverseProxyPlugin::default();
    core.init(PluginContext {
        events: EventBus::default(),
        state: state.clone(),
    })
    .await
    .unwrap();
    for (id, provider_id) in [
        ("legacy", None),
        ("caddy-route", Some("vpn.reverse-proxy.caddy")),
        ("traefik-route", Some("vpn.reverse-proxy.traefik")),
    ] {
        let mut input = serde_json::json!({
            "id": id,
            "app_id": "app",
            "hostname": format!("{id}.example.test"),
            "bind_address": "100.64.0.2",
            "upstream_port": 8080,
            "mode": "vpn_only"
        });
        if let Some(provider_id) = provider_id {
            input["provider_id"] = serde_json::json!(provider_id);
        }
        core.invoke("upsert", input).await.unwrap();
    }

    let caddy = load_publications_for_provider(
        &state,
        "vpn.reverse-proxy.caddy",
        Some("vpn.reverse-proxy.caddy"),
    )
    .unwrap();
    let traefik =
        load_publications_for_provider(&state, "vpn.reverse-proxy.traefik", None).unwrap();

    assert_eq!(
        caddy
            .iter()
            .map(|route| route.id.as_str())
            .collect::<Vec<_>>(),
        ["caddy-route", "legacy"]
    );
    assert_eq!(
        traefik
            .iter()
            .map(|route| route.id.as_str())
            .collect::<Vec<_>>(),
        ["traefik-route"]
    );
}

#[tokio::test]
async fn publication_is_persisted() {
    let plugin = ReverseProxyPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    plugin.invoke("upsert",serde_json::json!({"id":"vpn","app_id":"app","hostname":"app.tailnet.example","bind_address":"100.64.0.2","upstream_port":8080,"mode":"vpn_only"})).await.unwrap();
    assert_eq!(
        plugin.invoke("list", serde_json::json!({})).await.unwrap()[0]["id"],
        "vpn"
    );
}

fn publication(id: &str, hostname: &str, upstream_port: u16) -> Publication {
    Publication {
        id: id.into(),
        app_id: "media-app".into(),
        provider_id: Some("vpn.reverse-proxy.caddy".into()),
        hostname: hostname.into(),
        bind_address: "100.64.0.2".into(),
        upstream_port,
        mode: ExposureMode::VpnOnly,
    }
}

fn cas_input(expected: Option<&Publication>, next: Option<&Publication>) -> serde_json::Value {
    serde_json::json!({
        "expected": expected,
        "next": next,
    })
}

#[tokio::test]
async fn compose_publication_compare_and_swap_covers_create_update_delete_and_retries() {
    let plugin = ReverseProxyPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();

    let first = publication("media-caddy", "media.example.test", 8096);
    let first_input = cas_input(None, Some(&first));
    assert_eq!(
        plugin
            .operation_resource("replace_if_unchanged", &first_input)
            .unwrap(),
        "proxy:media-caddy",
        "the CAS operation checks the same proxy.manage resource as direct route edits",
    );
    let created = plugin
        .invoke("replace_if_unchanged", first_input.clone())
        .await
        .unwrap();
    assert_eq!(created["applied"], true);
    assert_eq!(
        plugin
            .invoke("replace_if_unchanged", first_input)
            .await
            .unwrap()["applied"],
        false,
        "a lost create response can be retried without changing route state",
    );

    let second = publication("media-caddy", "media.example.test", 8181);
    let update_input = cas_input(Some(&first), Some(&second));
    assert_eq!(
        plugin
            .invoke("replace_if_unchanged", update_input.clone())
            .await
            .unwrap()["applied"],
        true,
    );
    assert_eq!(
        plugin
            .invoke("replace_if_unchanged", update_input)
            .await
            .unwrap()["applied"],
        false,
        "a lost update response can be retried against the already-published next state",
    );
    assert_eq!(
        plugin.invoke("list", serde_json::json!({})).await.unwrap()[0]["upstream_port"],
        8181
    );

    let delete_input = cas_input(Some(&second), None);
    assert_eq!(
        plugin
            .invoke("replace_if_unchanged", delete_input.clone())
            .await
            .unwrap()["applied"],
        true,
    );
    assert_eq!(
        plugin
            .invoke("replace_if_unchanged", delete_input)
            .await
            .unwrap()["applied"],
        false,
        "a lost delete response can be retried without deleting a later route",
    );
    assert!(
        plugin
            .invoke("list", serde_json::json!({}))
            .await
            .unwrap()
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn compose_publication_compare_and_swap_rejects_stale_create_update_delete_and_identity() {
    let plugin = ReverseProxyPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    let first = publication("media-caddy", "media.example.test", 8096);
    let changed_by_another_admin = publication("media-caddy", "new.example.test", 8443);
    plugin
        .invoke(
            "upsert",
            serde_json::to_value(&changed_by_another_admin).unwrap(),
        )
        .await
        .unwrap();

    let stale_update = cas_input(
        Some(&first),
        Some(&publication("media-caddy", "media.example.test", 8181)),
    );
    assert!(
        plugin
            .invoke("replace_if_unchanged", stale_update)
            .await
            .unwrap_err()
            .to_string()
            .contains("refusing stale update")
    );
    assert_eq!(
        plugin.invoke("list", serde_json::json!({})).await.unwrap()[0]["hostname"],
        "new.example.test",
        "a stale Compose plan cannot overwrite another administrator's publication",
    );

    let conflicting_create = cas_input(None, Some(&first));
    assert!(
        plugin
            .invoke("replace_if_unchanged", conflicting_create)
            .await
            .unwrap_err()
            .to_string()
            .contains("refusing stale update")
    );

    let stale_delete = cas_input(Some(&first), None);
    assert!(
        plugin
            .invoke("replace_if_unchanged", stale_delete)
            .await
            .unwrap_err()
            .to_string()
            .contains("refusing stale update")
    );

    let mut different_identity = changed_by_another_admin.clone();
    different_identity.id = "other-route".into();
    let invalid_identity = cas_input(Some(&changed_by_another_admin), Some(&different_identity));
    assert!(
        plugin
            .invoke("replace_if_unchanged", invalid_identity)
            .await
            .unwrap_err()
            .to_string()
            .contains("cannot change route identity")
    );
}

#[tokio::test]
async fn compare_and_swap_operation_rejects_missing_or_extra_fields() {
    let plugin = ReverseProxyPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    for input in [
        serde_json::json!({"next": publication("route", "media.example.test", 8096)}),
        serde_json::json!({"expected": null, "next": publication("route", "media.example.test", 8096), "id":"route"}),
        serde_json::json!({"expected": null, "next": null}),
    ] {
        assert!(
            plugin
                .operation_resource("replace_if_unchanged", &input)
                .is_err()
        );
        assert!(plugin.invoke("replace_if_unchanged", input).await.is_err());
    }
}

#[tokio::test]
async fn compare_and_swap_preflight_checks_acl_resource_and_rejects_stale_state() {
    let plugin = ReverseProxyPlugin::default();
    plugin
        .init(PluginContext {
            events: EventBus::default(),
            state: StateStore::open(":memory:").unwrap(),
        })
        .await
        .unwrap();
    let preflight = plugin
        .operations()
        .into_iter()
        .find(|operation| operation.id == "preflight_replace_if_unchanged")
        .unwrap();
    assert_eq!(preflight.capability, "proxy.manage");
    let first = publication("media-caddy", "media.example.test", 8096);
    let desired = publication("media-caddy", "media.example.test", 8181);
    let request = cas_input(Some(&first), Some(&desired));
    assert_eq!(
        plugin
            .operation_resource("preflight_replace_if_unchanged", &request)
            .unwrap(),
        "proxy:media-caddy",
        "the core authorizes preflight against the same route resource as the mutation",
    );

    // A preflight of a missing route is refused before a caller can stop the workload.
    assert!(
        plugin
            .invoke("preflight_replace_if_unchanged", request.clone())
            .await
            .unwrap_err()
            .to_string()
            .contains("refusing stale update")
    );

    plugin
        .invoke("upsert", serde_json::to_value(&first).unwrap())
        .await
        .unwrap();
    assert_eq!(
        plugin
            .invoke("preflight_replace_if_unchanged", request.clone())
            .await
            .unwrap()["ready"],
        true,
        "a matching expected state is authorized for the planned replacement",
    );

    let changed = publication("media-caddy", "changed.example.test", 8443);
    plugin
        .invoke("upsert", serde_json::to_value(&changed).unwrap())
        .await
        .unwrap();
    assert!(
        plugin
            .invoke("preflight_replace_if_unchanged", request)
            .await
            .unwrap_err()
            .to_string()
            .contains("refusing stale update")
    );
}
